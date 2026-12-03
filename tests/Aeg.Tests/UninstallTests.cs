using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Clash;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class FakeUninstall : IUninstallExecutor
    {
        public List<string> Calls = new();
        public List<string> Logs = new();
        public string? Fail;
        public UninstallStatus Status = UninstallStatus.Failed;
        public bool Changed = true, Throw;
        public bool RecoveryDeleted;
        public void DeleteRecovery() => RecoveryDeleted = true;
        public UninstallStepResult Execute(UninstallStep step) {
            Calls.Add(step.Id);
            if (step.Id == Fail && Throw) throw new IOException("fake failure");
            return new(step.Id, step.Id == Fail ? Status : UninstallStatus.Success, "fake", Changed && step.Id is "script" or "verge");
        }
        public void Log(string path, string message) => Logs.Add(path);
    }

    private static void TestUninstaller()
    {
        var backup = Encoding.UTF8.GetBytes("original script");
        var manifest = new InstallManifest("committed", "fixture", "script.js", "backup.js", Convert.ToHexString(SHA256.HashData(backup)), "global", true, false, new());
        UninstallSnapshot Snapshot(ScriptState state = ScriptState.Current) => new(manifest, state, backup, Array.Empty<string>());
        var plan = Uninstaller.Plan(Snapshot());
        var recoveryTemp = Path.Combine(Path.GetTempPath(), "aeg-recovery-test-" + Guid.NewGuid().ToString("N"));
        try {
            var recoveryDir = Path.Combine(recoveryTemp, "recovery"); var installRoot = Path.Combine(recoveryTemp, "install");
            Recovery.Write(recoveryDir); File.WriteAllText(Path.Combine(recoveryDir, "recover-network.ps1"), "old"); Recovery.Write(recoveryDir);
            var bytes = File.ReadAllBytes(Path.Combine(recoveryDir, "recover-network.ps1"));
            Check("recovery ascii and rules", bytes.All(b => b < 128) && Encoding.ASCII.GetString(bytes).Contains("AiEgressGuard") && Encoding.ASCII.GetString(bytes).Contains("AEG"));
            Check("recovery outside root and overwrite", !recoveryDir.StartsWith(installRoot, StringComparison.OrdinalIgnoreCase) && Encoding.ASCII.GetString(bytes) == Recovery.Script);
            var success = new FakeUninstall(); Uninstaller.Execute(plan, success, recoveryTemp); Check("recovery success deletes", success.RecoveryDeleted);
            var failure = new FakeUninstall { Fail = "disarm" }; var failedResult = Uninstaller.Execute(plan, failure, recoveryTemp); Check("recovery failure preserves", !failure.RecoveryDeleted && failedResult.Summary.Contains("Aegis 恢复网络"));
        } finally { if (Directory.Exists(recoveryTemp)) Directory.Delete(recoveryTemp, true); }
        Check("uninstall twelve ordered steps", string.Join(",", plan.Steps.Select(s => s.Id)) == "preflight,script,verge,restart,disarm,timezone,code,browser,shortcuts,files,accounts,data");
        Check("uninstall plan flags", plan.Steps.Single(s => s.Id == "disarm").Administrator && plan.Steps.Single(s => s.Id == "script").RestartClash && plan.Steps.Single(s => s.Id == "browser").DefaultExecute && !plan.Steps.Single(s => s.Id == "data").DefaultExecute);
        var missing = Uninstaller.Plan(Snapshot() with { Manifest = null });
        Check("uninstall no manifest skips both restorations", missing.Steps.Where(s => s.Id is "script" or "verge").All(s => s.SkipReason!.Contains("没有找到 Aegis 改过的 Clash 设置")));
        foreach (var state in new[] { ScriptState.Current, ScriptState.Stale, ScriptState.HandEdited, ScriptState.Foreign, ScriptState.Missing }) {
            var step = Uninstaller.Plan(Snapshot(state)).Steps.Single(s => s.Id == "script");
            Check("uninstall script plan " + state, state switch {
                ScriptState.Current or ScriptState.Stale => step.DefaultExecute && step.SkipReason is null,
                ScriptState.HandEdited => step.Optional && !step.DefaultExecute && step.SkipReason is null,
                _ => step.SkipReason is not null
            });
        }
        foreach (var bytes in new byte[]?[] { null, Encoding.UTF8.GetBytes("wrong hash") })
            Check("uninstall backup fallback plan " + (bytes is null ? "missing" : "hash"), Uninstaller.Plan(Snapshot() with { Backup = bytes }).Steps.First(s => s.Id == "script").Description.Contains("改回 Verge 默认脚本"));
        Check("uninstall running Claude listed", Uninstaller.Plan(Snapshot() with { Processes = new[] { "Claude", "node.exe (Claude Code)" } }).Steps[0].Description.Contains("node.exe (Claude Code)"));
        var temp = Path.Combine(Path.GetTempPath(), "aeg-uninstall-test-" + Guid.NewGuid().ToString("N"));
        var data = Path.Combine(temp, "data"); var logs = Path.Combine(temp, "temp");
        for (var browser = 0; browser < 2; browser++) for (var remove = 0; remove < 2; remove++) {
            var fake = new FakeUninstall();
            var result = Uninstaller.Execute(plan, fake, data, new Dictionary<string, bool> { ["browser"] = browser == 1, ["data"] = remove == 1 }, logs);
            Check($"uninstall options {browser}/{remove}", fake.Calls.Contains("browser") == (browser == 1) && fake.Calls.Contains("data") == (remove == 1) && Path.GetDirectoryName(result.LogPath) == (remove == 1 ? logs : data) && fake.Logs.All(p => p == result.LogPath));
            Check($"uninstall data last {browser}/{remove}", remove == 0 || fake.Calls.Last() == "data");
        }
        Check("uninstall fake executor no writes", !Directory.Exists(temp));
        foreach (var id in plan.Steps.Select(s => s.Id)) foreach (var status in new[] { UninstallStatus.Failed, UninstallStatus.Cancelled }) {
            var fake = new FakeUninstall { Fail = id, Status = status };
            var result = Uninstaller.Execute(plan, fake, data, new Dictionary<string, bool> { ["data"] = true, ["accounts"] = true });
            Check("uninstall failure recorded " + id + status, result.Steps.Single(r => r.Id == id).Status == status && result.Summary.Contains(id));
            Check("uninstall continue " + id + status, id == "preflight" ? fake.Calls.Count == 1 && result.Steps.Skip(1).All(s => s.Status == UninstallStatus.Skipped) : fake.Calls.Last() == "data");
            if (id == "disarm") Check("uninstall rules remain " + status, result.Summary.Contains(Uninstaller.RulesRemain));
        }
        var thrown = new FakeUninstall { Fail = "script", Throw = true };
        Check("uninstall exception continues", Uninstaller.Execute(plan, thrown, data).Steps.Single(s => s.Id == "script").Status == UninstallStatus.Failed && thrown.Calls.Contains("files"));
        var unchanged = new FakeUninstall { Changed = false };
        Check("uninstall no restart without changes", Uninstaller.Execute(plan, unchanged, data).Steps.Single(s => s.Id == "restart").Status == UninstallStatus.Skipped && !unchanged.Calls.Contains("restart"));
        var noManifest = new FakeUninstall(); Uninstaller.Execute(missing, noManifest, data);
        Check("uninstall no manifest no restoration calls", !noManifest.Calls.Contains("script") && !noManifest.Calls.Contains("verge") && !noManifest.Calls.Contains("restart"));
        var edited = new FakeUninstall(); var editedPlan = Uninstaller.Plan(Snapshot(ScriptState.HandEdited)); Uninstaller.Execute(editedPlan, edited, data);
        Check("uninstall hand edited preserved by default", !edited.Calls.Contains("script"));
        var optIn = new FakeUninstall(); Uninstaller.Execute(editedPlan, optIn, data, new Dictionary<string, bool> { ["script"] = true });
        Check("uninstall hand edited explicit choice", optIn.Calls.Contains("script"));

        var pinned = CodeProxy.WithProxy("{\"env\":{\"CUSTOM\":\"keep\"},\"theme\":\"dark\"}", 7901)!;
        var root = JsonNode.Parse(CodeProxy.WithoutProxy(pinned, 7901)!)!;
        Check("uninstall settings remove five proxy keys by default", root["env"]!.AsObject().Count == 1 && root["env"]!["CUSTOM"]!.GetValue<string>() == "keep" && root["theme"]!.GetValue<string>() == "dark");
        var pinnedWithPrivacy = CodeProxy.WithProxy("{\"env\":{\"CUSTOM\":\"keep\"},\"theme\":\"dark\"}", 7901,
            new CodePrivacyEnv { DISABLE_TELEMETRY = true, DISABLE_ERROR_REPORTING = true, DisableNonessentialTraffic = true })!;
        root = JsonNode.Parse(CodeProxy.WithoutProxy(pinnedWithPrivacy, 7901)!)!;
        Check("uninstall settings remove eight exact keys when privacy enabled", root["env"]!.AsObject().Count == 1 && root["env"]!["CUSTOM"]!.GetValue<string>() == "keep" && root["theme"]!.GetValue<string>() == "dark");
        root = JsonNode.Parse(pinnedWithPrivacy)!; root["env"]!["HTTPS_PROXY"] = "http://user:1234"; root["env"]!["DISABLE_TELEMETRY"] = 1; root["env"]!["NO_PROXY"] = "*";
        var cleaned = JsonNode.Parse(CodeProxy.WithoutProxy(root.ToJsonString(), 7901)!)!;
        Check("uninstall settings preserve changed values and types", cleaned["env"]!["HTTPS_PROXY"]!.GetValue<string>() == "http://user:1234" && cleaned["env"]!["DISABLE_TELEMETRY"]!.GetValue<int>() == 1 && cleaned["env"]!["NO_PROXY"]!.GetValue<string>() == "*");
        Check("uninstall settings malformed untouched", CodeProxy.WithoutProxy("{bad", 7901) is null && CodeProxy.WithoutProxy("[]", 7901) is null);
        var yaml = "current: a\nitems:\n- uid: a\n  selected:\n  - name: AEG-GENERAL\n    now: DIRECT\n  - name: User\n    now: chosen\n  option:\n    name: AEG-keep\n- uid: b\n  selected:\n  - name: 'AEG-PROBE'\n    now: REJECT\n  - name: Other\n    now: old\n";
        var removed = Uninstaller.RemoveSelections(yaml);
        Check("uninstall selected AEG only", !removed.Contains("AEG-GENERAL") && !removed.Contains("AEG-PROBE") && removed.Contains("name: User\n    now: chosen") && removed.Contains("name: Other\n    now: old") && removed.Contains("name: AEG-keep"));
        Check("uninstall selected idempotent", Uninstaller.RemoveSelections(removed) == removed);
        Check("old versions numerical ordering", VersionSwitch.DirectoriesToRemove(new[] { "0.9.0", "0.9.1", "0.10.0" }, "0.10.0").SequenceEqual(new[] { "0.9.0" }));
        Check("old versions single", VersionSwitch.DirectoriesToRemove(new[] { "0.9.0" }, "0.9.0").Count == 0);
        Check("old versions current not maximum", VersionSwitch.DirectoriesToRemove(new[] { "0.9.0", "0.9.1", "0.10.0" }, "0.9.1").SequenceEqual(new[] { "0.10.0" }));
        Check("old versions no previous", VersionSwitch.DirectoriesToRemove(new[] { "0.9.0", "0.10.0", "staging" }, "0.9.0").SequenceEqual(new[] { "0.10.0" }));

        // Real restore actions are exercised only against disposable fixture files.
        Directory.CreateDirectory(temp);
        try {
            var config = Config(pipe: "uninstall-fixture", port: 7901);
            config.Clash.ScriptFile = Path.Combine(temp, "script.js"); config.Clash.VergeDir = temp;
            var fixture = manifest with { ScriptPath = config.Clash.ScriptFile, BackupFile = Path.Combine(temp, "backup.js") };
            foreach (var backupState in new[] { "valid", "missing", "bad" }) {
                File.WriteAllText(config.Clash.ScriptFile, ClashProvisioner.BuildScript(config));
                if (File.Exists(fixture.BackupFile)) File.Delete(fixture.BackupFile);
                if (backupState != "missing") File.WriteAllBytes(fixture.BackupFile, backupState == "valid" ? backup : Encoding.UTF8.GetBytes("bad"));
                var fixturePlan = Uninstaller.Plan(new(fixture, ScriptState.Current, backup, Array.Empty<string>()));
                var executor = new UninstallExecutor(config, fixturePlan, data, temp, "unused", _ => throw new Exception("unexpected delete"));
                var result = executor.Execute(fixturePlan.Steps.First(s => s.Id == "script"));
                Check("uninstall fixture restores " + backupState, result.Status == UninstallStatus.Success && File.ReadAllText(config.Clash.ScriptFile) == (backupState == "valid" ? "original script" : Uninstaller.DefaultScript));
            }
            File.WriteAllText(Path.Combine(temp, "config.yaml"), "mode: rule\nkeep: yes\n");
            File.WriteAllText(Path.Combine(temp, "verge.yaml"), "enable_system_proxy: false\nkeep: yes\n");
            File.WriteAllText(Path.Combine(temp, "profiles.yaml"), yaml);
            var realPlan = Uninstaller.Plan(new(fixture, ScriptState.Current, backup, Array.Empty<string>()));
            var real = new UninstallExecutor(config, realPlan, data, temp, "unused", _ => { });
            Check("uninstall fixture Verge restore", real.Execute(realPlan.Steps.First(s => s.Id == "verge")).Changed && File.ReadAllText(Path.Combine(temp, "config.yaml")).Contains("mode: global") && File.ReadAllText(Path.Combine(temp, "verge.yaml")).Contains("enable_system_proxy: true") && File.ReadAllText(Path.Combine(temp, "profiles.yaml")) == removed);
            var logfile = Path.Combine(temp, "fixture.log"); real.Log(logfile, "fixture"); Check("uninstall executor logs", File.ReadAllText(logfile).Contains("fixture"));
        } finally { Directory.Delete(temp, true); }
    }
}
