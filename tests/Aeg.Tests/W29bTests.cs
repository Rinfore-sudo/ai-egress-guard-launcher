using System.Net;
using System.Net.Sockets;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    // Only OS-facing actions are simulated; core/account/data/app operations use disposable files.
    private sealed class W29bUninstall(UninstallExecutor real) : IUninstallExecutor
    {
        public readonly List<string> Calls = [];
        public bool RecoveryDeleted;
        public UninstallStepResult Execute(UninstallStep step)
        {
            Calls.Add(step.Id);
            return step.Id is "timezone" or "disarm" or "code" or "browser" or "shortcuts"
                ? new(step.Id, UninstallStatus.Success, "fixture") : real.Execute(step);
        }
        public void Log(string path, string message) => real.Log(path, message);
        public void DeleteRecovery() => RecoveryDeleted = true;
    }

    private static void TestW29b()
    {
        foreach (var scenario in new[] { "absent", "empty", "residual", "running", "port", "pipe", "missing-owned", "locked", "invalid" })
        {
            using var f = new AccountFixture();
            var data = Path.Combine(f.DirectoryPath, "data");
            var core = Path.Combine(data, "core");
            var app = Path.Combine(data, "app");
            var version = Path.Combine(app, "0.19.17");
            Directory.CreateDirectory(version);
            File.WriteAllText(Path.Combine(app, "current.txt"), "0.19.17");
            var config = Config(); config.Clash.Mode = "builtin";
            config.Path = Path.Combine(data, "guard.config.json");
            File.WriteAllText(config.Path, "fixture");
            var exe = BuiltinPaths.For(data).Exe;
            if (scenario != "absent") Directory.CreateDirectory(core);
            if (scenario is "residual" or "missing-owned" or "locked") File.WriteAllText(exe, "fixture");
            if (scenario is "missing-owned" or "locked") BuiltinInstallManifest.Write(data, "fixture", new string('a', 64));
            if (scenario == "missing-owned") File.Delete(exe);
            if (scenario == "invalid") File.WriteAllText(BuiltinInstallManifest.FilePath(data), "{}");
            BuiltinInstallManifest? manifest = null;
            try { manifest = BuiltinInstallManifest.Read(data); } catch (IOException) { }
            var plan = Uninstaller.Plan(new(null, ScriptState.Missing, null, [], BuiltinManifest: manifest), "builtin");
            var deferred = new List<string>();
            var paths = scenario == "running" ? new[] { exe } : Array.Empty<string>();
            OwnedEndpoint[] listeners = scenario == "port"
                ? [new(AddressFamily.InterNetwork, ProtocolType.Tcp, new(IPAddress.Loopback, config.Mihomo.ProtectedListener.Port), 123, 1, exe)] : [];
            var real = new UninstallExecutor(config, plan, data, version, "unused", deferred.Add, () => true, f.Store)
            {
                RunningProcessesOverride = () => [], CleanupStaleOverride = () => { },
                ConfirmCoreStoppedOverride = () => CoreHost.NoUninstallCore(config, data, paths, listeners, scenario == "pipe")
            };
            var executor = new W29bUninstall(real);
            using var locked = scenario == "locked" ? new FileStream(exe, FileMode.Open, FileAccess.ReadWrite, FileShare.None) : null;
            var result = Uninstaller.Execute(plan, executor, data,
                new Dictionary<string, bool> { ["accounts"] = true, ["data"] = true }, f.DirectoryPath);
            var blocked = scenario is "running" or "port" or "pipe" or "locked" or "invalid";
            if (blocked)
            {
                var failedId = scenario is "locked" or "invalid" ? "core-files" : "preflight";
                Check("w29b actual failure stops and preserves accounts data recovery " + scenario,
                    result.Steps.Single(s => s.Id == failedId).Status == UninstallStatus.Failed
                    && File.Exists(config.Path) && f.Store.Enabled && Directory.Exists(f.Claimed)
                    && deferred.Count == 0 && !executor.RecoveryDeleted
                    && !executor.Calls.Contains("accounts") && !executor.Calls.Contains("data"));
                continue;
            }
            Check("w29b missing core does not fail preflight or remaining steps " + scenario,
                result.Steps.First().Status == UninstallStatus.Success
                && result.Steps.All(s => s.Status is UninstallStatus.Success or UninstallStatus.Skipped)
                && executor.Calls.SequenceEqual(plan.Steps.Select(s => s.Id)));
            Check("w29b selected accounts and profiles deleted " + scenario,
                !f.Store.Enabled && !Directory.Exists(f.Claimed) && !Directory.Exists(f.To.BrowserProfile));
            if (scenario == "residual")
            {
                Check("w29b missing manifest preserves executable while removing other data and app",
                    result.Steps.Single(s => s.Id == "core-files") is { Status: UninstallStatus.Skipped } retained
                    && retained.Detail.Contains("保留以便重试") && File.Exists(exe) && !File.Exists(config.Path)
                    && deferred.SequenceEqual([app]) && result.Steps.Last().Status == UninstallStatus.Success);
            }
            else
            {
                Check("w29b missing files are already complete and data deletion is scheduled last " + scenario,
                    !File.Exists(exe) && deferred.SequenceEqual([app, data])
                    && (scenario == "missing-owned" || result.Steps.Single(s => s.Id == "core-files").Detail.Contains("已不存在")));
                foreach (var target in deferred)
                {
                    if (target != app && target != data) throw new InvalidOperationException("Unexpected fixture cleanup target");
                    if (Directory.Exists(target)) Directory.Delete(target, true);
                }
                Check("w29b selected data and app removed " + scenario, !Directory.Exists(data));
            }
        }
    }
}
