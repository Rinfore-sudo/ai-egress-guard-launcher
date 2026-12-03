using System.Text.Json;
using Aeg.Core.Clash;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestBuiltinUninstall()
    {
        var snapshot = new UninstallSnapshot(null, ScriptState.Missing, null, []);
        var plan = Uninstaller.Plan(snapshot, "builtin");
        Check("B5 builtin uninstall order", string.Join(",", plan.Steps.Select(s => s.Id)) == "preflight,stop-core,disarm,timezone,code,browser,shortcuts,core-files,files,accounts,data");
        Check("B5 builtin has no Verge side effects", plan.Steps.All(s => !s.RestartClash && s.Id is not ("script" or "verge" or "restart")));
        Check("B5 legacy uninstall snapshot unchanged", Uninstaller.Plan(snapshot, "verge").Steps.SequenceEqual(Uninstaller.Plan(snapshot).Steps));
        foreach (var id in new[] { "preflight", "stop-core", "disarm", "core-files" })
        foreach (var status in new[] { UninstallStatus.Cancelled, UninstallStatus.Failed }) {
            var fake = new FakeUninstall { Fail = id, Status = status };
            var result = Uninstaller.Execute(plan, fake, "unused", new Dictionary<string, bool> { ["data"] = true });
            Check("B5 uninstall failure retains recovery " + id + status, fake.Calls.Last() == id && !fake.Calls.Contains("files") && (id == "core-files" || !fake.Calls.Contains("shortcuts")) && result.Steps.Last().Status == UninstallStatus.Skipped);
        }
        var root = Path.Combine(Path.GetTempPath(), "aeg-b5-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(root, "core"));
        try {
            var file = Path.Combine(root, "core", "config.yaml"); File.WriteAllText(file, "fixture");
            Check("B5 owned file accepted", BuiltinInstallManifest.SafeFile(root, file));
            Check("B5 path escape rejected", !BuiltinInstallManifest.SafeFile(root, Path.Combine(root, "core", "..", "outside")));
            Check("B5 relative path rejected", !BuiltinInstallManifest.SafeFile(root, "core/config.yaml"));
            Check("B5 directory not an owned file", !BuiltinInstallManifest.SafeFile(root, Path.Combine(root, "core")));
            File.WriteAllText(BuiltinInstallManifest.FilePath(root), "{}");
            var failed = false; try { BuiltinInstallManifest.Read(root); } catch { failed = true; }
            Check("B5 incomplete manifest refused", failed && File.Exists(file));
            var link = Path.Combine(root, "core", "link");
            var outside = Path.Combine(root, "outside"); Directory.CreateDirectory(outside);
            // Directory junctions are available without symlink privilege on Windows.
            using (var cmd = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c mklink /J \"" + link + "\" \"" + outside + "\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })) { cmd!.WaitForExit(); }
            try { Check("B5 reparse traversal refused", Directory.Exists(link) && !BuiltinInstallManifest.SafeFile(root, Path.Combine(link, "file"))); }
            finally { if (Directory.Exists(link)) Directory.Delete(link); }
            BuiltinInstallManifest.Write(root, "fixture", new string('a', 64));
            Check("B5 manifest roundtrip includes all owned files", BuiltinInstallManifest.Read(root).OwnedFiles.Contains(file));
        } finally { Directory.Delete(root, true); }
    }
}
