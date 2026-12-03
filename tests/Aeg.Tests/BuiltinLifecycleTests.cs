using System.Diagnostics;
using Aeg.Core.Monitor;
using Aeg.Core.Win;
using Aeg.Core.Clash;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestBuiltinLifecycle()
    {
        var calls = new List<string>();
        bool Stop(string step, bool ok = true) { calls.Add(step); return ok; }
        Check("B5 quit order core tests host observers", BuiltinLifecycle.Quit(() => Stop("core"), () => Stop("tests"), () => calls.Add("host"), () => calls.Add("observers")) && string.Join(",", calls) == "core,tests,host,observers");
        calls.Clear();
        Check("B5 stop failure keeps observers", !BuiltinLifecycle.Quit(() => Stop("core", false), () => Stop("tests"), () => calls.Add("host"), () => calls.Add("observers")) && calls.SequenceEqual(new[] { "core" }));
        calls.Clear();
        Check("B5 test core stop failure keeps host", !BuiltinLifecycle.Quit(() => Stop("core"), () => Stop("tests", false), () => calls.Add("host"), () => calls.Add("observers")) && calls.SequenceEqual(new[] { "core", "tests" }));
        Check("B5 exceptions prevent quit", !BuiltinLifecycle.Quit(() => throw new IOException(), () => true, () => { }, () => { }));
        calls.Clear();
        Check("B5 reset failure verified rejection keeps core", BuiltinLifecycle.RejectOrStop(() => Stop("reject"), () => Stop("stop")) && calls.SequenceEqual(new[] { "reject" }));
        calls.Clear();
        Check("B5 reset rejection failure stops core", BuiltinLifecycle.RejectOrStop(() => Stop("reject", false), () => Stop("stop")) && calls.SequenceEqual(new[] { "reject", "stop" }));
        calls.Clear();
        Check("B5 reset readback exception stops core", BuiltinLifecycle.RejectOrStop(() => throw new IOException(), () => Stop("stop")) && calls.SequenceEqual(new[] { "stop" }));
        Check("B5 reset containment failure reported", !BuiltinLifecycle.RejectOrStop(() => false, () => false));
        var root = Path.Combine(Path.GetTempPath(), "aeg-b5-job-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(root);
        try {
            CoreHost.WriteQuarantined(root, true);
            Check("B5 quarantine persists across new read", CoreHost.ReadQuarantined(root));
            CoreHost.WriteQuarantined(root, false);
            Check("B5 explicit reset clears persisted quarantine", !CoreHost.ReadQuarantined(root));
            File.WriteAllText(BuiltinPaths.For(root).State, "broken");
            Check("B5 broken isolation state fails closed", CoreHost.ReadQuarantined(root));
            using (var child = StartOwnedFixture(root)) {
                var id = child.Process.Id;
                Check("B5 all owned test cores stopped and confirmed", ProcessStarter.StopAllOwned() && Gone(id));
            }
            var pidFile = Path.Combine(root, "pid");
            using var owner = Process.Start(TestFixtureStart("--b5-job-owner \"" + pidFile + "\""));
            Check("B5 abnormal owner exits", owner!.WaitForExit(5000) && owner.ExitCode == 0);
            var pid = int.Parse(File.ReadAllText(pidFile));
            Check("B5 Job closes child on owner exit", SpinWait.SpinUntil(() => Gone(pid), 3000));
        } finally { DeleteWithRetry(root); }
    }
    // A child that just exited can hold its working directory for a moment.
    private static void DeleteWithRetry(string path)
    {
        for (var i = 0; ; i++)
        {
            try { if (Directory.Exists(path)) Directory.Delete(path, true); return; }
            catch (IOException) when (i < 20) { Thread.Sleep(100); }
            catch (UnauthorizedAccessException) when (i < 20) { Thread.Sleep(100); }
        }
    }
    private static bool Gone(int pid)
    {
        try { using var p = Process.GetProcessById(pid); return p.HasExited; } catch (ArgumentException) { return true; }
    }
}
