using System.Diagnostics;
using Aeg.Core.Install;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestCoreRelease()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-core-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var source = Path.Combine(root, "source.exe");
            File.WriteAllText(source, "fixture-one");
            var hash = CoreRelease.Hash(source);
            var expected = new CoreReleaseInfo("fixture", "windows-x64", "source.exe", hash, "", "");
            Check("core hash matches", CoreRelease.Verify(source, expected));
            Check("core missing fails", !CoreRelease.Verify(Path.Combine(root, "absent"), expected));
            Check("core placeholder fails closed", !CoreRelease.Verify(source, expected with { Sha256 = "TODO" }));
            var stamp = File.GetLastWriteTimeUtc(source);
            File.WriteAllText(source, "fixture-two"); File.SetLastWriteTimeUtc(source, stamp);
            Check("core equal length and timestamp still detects corruption", !CoreRelease.Verify(source, expected));
            File.WriteAllText(source, "fixture-one");
            var installed = CoreRelease.InstallCopy(source, root, hash);
            Check("core copied and verified", CoreRelease.Verify(installed, expected) && installed != source);
            using (var locked = new FileStream(installed, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                var testCopy = CoreRelease.InstallCopy(installed, Path.Combine(root, "test-copy"), hash);
                Check("core locked main uses independent test copy", testCopy != installed && CoreRelease.Verify(testCopy, expected));
            }
            File.WriteAllText(source, "fixture-new");
            var newer = CoreRelease.Hash(source);
            var interrupted = false;
            try
            {
                CoreRelease.InstallCopy(source, root, newer, copy: (_, stage) => { File.WriteAllText(stage, "partial"); throw new IOException(); });
            }
            catch (IOException) { interrupted = true; }
            Check("core interrupted copy preserves previous version", interrupted && CoreRelease.Verify(installed, expected)
                && !Directory.EnumerateFiles(root, "*.tmp", SearchOption.AllDirectories).Any());
            var badCopy = false;
            try { CoreRelease.InstallCopy(source, root, newer, copy: (_, stage) => File.WriteAllText(stage, "bad")); }
            catch (InvalidDataException) { badCopy = true; }
            Check("core rejects corrupt staging before replacement", badCopy && CoreRelease.Verify(installed, expected));
            using var cancel = new CancellationTokenSource(); cancel.Cancel();
            var reuseCancelled = false;
            try { CoreRelease.InstallCopy(installed, root, hash, cancel.Token); }
            catch (OperationCanceledException) { reuseCancelled = true; }
            Check("core cached copy still honors cancellation", reuseCancelled && CoreRelease.Verify(installed, expected));
            var cancelled = false;
            try { CoreRelease.InstallCopy(source, root, newer, cancel.Token); }
            catch (OperationCanceledException) { cancelled = true; }
            Check("core copying is cancellable", cancelled && CoreRelease.Verify(installed, expected));
            var unavailable = false;
            try { CoreRelease.EnsureInstalled(root, root); }
            catch (InvalidDataException) { unavailable = true; }
            Check("core missing official release fails explicitly", unavailable);
            Check("core embedded release version", CoreRelease.Expected.Version == "v1.19.33" && CoreRelease.Expected.Architecture == "windows-x64");
        }
        finally { Directory.Delete(root, true); }
    }

    private static ProcessStarter.OwnedProcess StartOwnedFixture(string root, bool exit = false)
    {
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables()) env[(string)entry.Key] = (string)entry.Value!;
        foreach (var key in new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY" }) env.Remove(key);
        var start = TestFixtureStart(exit ? "--owned-exit" : "--owned-child");
        return ProcessStarter.StartInJob(start.FileName, start.Arguments, root, env);
    }

    // Use the same host as the parent when the suite is invoked as `dotnet Aeg.Tests.dll`.
    // This also keeps Job ownership tests independent of native apphost initialization.
    private static ProcessStartInfo TestFixtureStart(string args)
    {
        var host = Environment.ProcessPath!;
        var viaDotnet = Path.GetFileNameWithoutExtension(host).Equals("dotnet", StringComparison.OrdinalIgnoreCase);
        return new(viaDotnet ? host : Path.Combine(AppContext.BaseDirectory, "Aeg.Tests.exe"),
            viaDotnet ? "\"" + typeof(Program).Assembly.Location + "\" " + args : args)
            { UseShellExecute = false, CreateNoWindow = true };
    }

    private static void TestAssessmentLifecycle()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-lifecycle-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        string Session() { var dir = Path.Combine(root, "assess", Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir); return dir; }
        try
        {
            var dir = Session(); var statuses = new List<string>();
            var file = Path.Combine(dir, "fixture"); File.WriteAllText(file, "fixture");
            using (var locked = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var timer = Stopwatch.StartNew();
                Check("assessment locked file reports bounded cleanup failure", !AssessmentCore.DeleteDirectory(dir, statuses.Add)
                    && statuses.SequenceEqual(["cleanup-pending"]) && timer.Elapsed < TimeSpan.FromSeconds(1));
            }
            AssessmentCore.CleanupStale(root, statuses.Add);
            Check("assessment stale cleanup retries next launch", !Directory.Exists(dir));
            dir = Session(); file = Path.Combine(dir, "fixture"); File.WriteAllText(file, "fixture");
            var lockFile = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None);
            var release = Task.Run(() => { Thread.Sleep(70); lockFile.Dispose(); });
            Check("assessment deletion retries transient file lock", AssessmentCore.DeleteDirectory(dir, statuses.Add)); release.Wait();

            dir = Session();
            using (var lease = new FileStream(Path.Combine(dir, ".active"), FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            {
                File.WriteAllText(Path.Combine(dir, "retained"), "fixture");
                AssessmentCore.CleanupStale(root, statuses.Add);
                Check("assessment active session is untouched", File.Exists(Path.Combine(dir, "retained")));
            }
            Check("assessment normal directory cleanup", AssessmentCore.DeleteDirectory(dir, statuses.Add));
            var outside = Path.Combine(root, "outside"); Directory.CreateDirectory(outside);
            Check("assessment rejects out of bounds directory", !AssessmentCore.DeleteDirectory(outside, statuses.Add) && Directory.Exists(outside));
            // A junction is a Windows reparse point and needs no symlink privilege.
            dir = Session(); var link = Path.Combine(dir, "redirect");
            var junction = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{outside}\"")
                { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })!;
            junction.WaitForExit();
            Check("assessment reparse fixture created", junction.ExitCode == 0); junction.Dispose();
            Check("assessment refuses nested reparse directory", !AssessmentCore.DeleteDirectory(dir, statuses.Add) && Directory.Exists(outside));
            Directory.Delete(link); Directory.Delete(dir);

            using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
            var startCancelled = false;
            try { AssessmentCore.Start("absent", "absent", [], root, cancelled.Token, TimeSpan.FromMinutes(2)); }
            catch (OperationCanceledException) { startCancelled = true; }
            Check("assessment startup cancellation before file access", startCancelled);
            var exhausted = false;
            try { AssessmentCore.Start("absent", "absent", [], root, CancellationToken.None, TimeSpan.Zero); }
            catch (TimeoutException) { exhausted = true; }
            Check("assessment startup exhausted total budget", exhausted);

            using (var child = StartOwnedFixture(root, exit: true))
            {
                using var budget = new AssessmentBudget(CancellationToken.None, TimeSpan.FromSeconds(5));
                AssessmentCore.WaitForValidation(child.Process, budget);
                Check("owned validation normal exit", child.Process.HasExited);
            }
            using (var child = StartOwnedFixture(root))
            {
                var pid = child.Process.Id;
                using var observer = Process.GetProcessById(pid);
                using var cancel = new CancellationTokenSource(80);
                var stopped = false;
                try { using var budget = new AssessmentBudget(cancel.Token, TimeSpan.FromSeconds(5)); AssessmentCore.WaitForValidation(child.Process, budget); }
                catch (OperationCanceledException) { stopped = true; }
                child.Dispose(); child.Dispose();
                Check("owned startup cancellation terminates only owned child", stopped && observer.WaitForExit(1000));
            }
            using (var child = StartOwnedFixture(root))
            {
                using var observer = Process.GetProcessById(child.Process.Id);
                var timer = Stopwatch.StartNew(); var timedOut = false;
                try { using var budget = new AssessmentBudget(CancellationToken.None, TimeSpan.FromMilliseconds(2080)); AssessmentCore.WaitForValidation(child.Process, budget); }
                catch (TimeoutException) { timedOut = true; }
                child.Dispose();
                Check("owned startup total budget includes reserved cleanup", timedOut && observer.WaitForExit(1000) && timer.Elapsed < TimeSpan.FromSeconds(2));
            }
            Process? observed = null;
            try
            {
                using var child = StartOwnedFixture(root);
                observed = Process.GetProcessById(child.Process.Id);
                throw new InvalidOperationException("fixture");
            }
            catch (InvalidOperationException) { Check("owned exception releases job", observed!.WaitForExit(1000)); }
            finally { observed?.Dispose(); }
        }
        finally { Directory.Delete(root, true); }
    }
}
