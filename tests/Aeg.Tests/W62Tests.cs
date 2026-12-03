using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Clash;

namespace Aeg.Tests;

internal static partial class Program
{
    // W62 (1.1.10)：修复 profiles.yaml 激活订阅脚本解析、切换新订阅后优先命中新脚本并回写配置、RollbackScript 失败自动退回 Reprovision。
    private static void TestW62()
    {
        TestW62ResolveScriptFileYaml();
        TestW62ResolveScriptPathPriorityAndConfigSync();
        TestW62RollbackFallbackToReprovision();
    }

    private static void TestW62ResolveScriptFileYaml()
    {
        var temp = Path.Combine(Path.GetTempPath(), "aeg-w62-yaml-" + Guid.NewGuid().ToString("N"));
        try
        {
            var profilesDir = Path.Combine(temp, "profiles");
            Directory.CreateDirectory(profilesDir);

            // 验证多订阅场景（包含 option.script 条目在 items 中显式指定 file，以及旧订阅排在前面的情况）。
            var yaml = """
                current: RPkyGWZkdQhQ
                items:
                - uid: s4qdnF6l4GGL
                  type: script
                  file: s4qdnF6l4GGL.js
                - uid: R4DK5tcjc43w
                  type: remote
                  name: OldSub
                  option:
                    script: s4qdnF6l4GGL
                - uid: snVpwAC9pcOZ
                  type: script
                  file: custom-active.js
                - uid: RPkyGWZkdQhQ
                  type: remote
                  name: NewSub
                  option:
                    merge: m1
                    script: snVpwAC9pcOZ
                """.ReplaceLineEndings("\n");
            File.WriteAllText(Path.Combine(temp, "profiles.yaml"), yaml, new UTF8Encoding(false));

            var resolved = ClashProvisioner.ResolveScriptFile(temp);
            Check("W62 ResolveScriptFile parses active profile option.script and file mapping",
                resolved is not null
                && string.Equals(Path.GetFullPath(resolved), Path.GetFullPath(Path.Combine(profilesDir, "custom-active.js")), StringComparison.OrdinalIgnoreCase));

            // 当 option.script 指向未列在 items 里的 uid 时回退到 <uid>.js。
            File.WriteAllText(Path.Combine(temp, "profiles.yaml"), """
                current: p1
                items:
                - uid: p1
                  type: remote
                  option:
                    script: snVpwAC9pcOZ
                """.ReplaceLineEndings("\n"), new UTF8Encoding(false));
            var fallback = ClashProvisioner.ResolveScriptFile(temp);
            Check("W62 ResolveScriptFile falls back to <scriptUid>.js when item entry absent",
                fallback is not null
                && string.Equals(Path.GetFullPath(fallback), Path.GetFullPath(Path.Combine(profilesDir, "snVpwAC9pcOZ.js")), StringComparison.OrdinalIgnoreCase));

            // 拒绝路径穿越。
            File.WriteAllText(Path.Combine(temp, "profiles.yaml"), """
                current: p1
                items:
                - uid: p1
                  type: remote
                  option:
                    script: ..\evil
                """.ReplaceLineEndings("\n"), new UTF8Encoding(false));
            Check("W62 ResolveScriptFile rejects path traversal in script uid",
                ClashProvisioner.ResolveScriptFile(temp) is null);
        }
        finally
        {
            try { if (Directory.Exists(temp)) Directory.Delete(temp, true); } catch { }
        }
    }

    private static void TestW62ResolveScriptPathPriorityAndConfigSync()
    {
        var temp = Path.Combine(Path.GetTempPath(), "aeg-w62-sync-" + Guid.NewGuid().ToString("N"));
        var prevCfgBackup = GuardConfigStore.BackupDirectoryOverride;
        var prevClashBackup = ClashProvisioner.BackupDirOverride;
        try
        {
            var vergeDir = Path.Combine(temp, "verge");
            var profilesDir = Path.Combine(vergeDir, "profiles");
            Directory.CreateDirectory(profilesDir);
            GuardConfigStore.BackupDirectoryOverride = Path.Combine(temp, "cfg-backup");
            ClashProvisioner.BackupDirOverride = Path.Combine(temp, "clash-backup");

            var oldScript = Path.Combine(profilesDir, "s4qdnF6l4GGL.js");
            var newScript = Path.Combine(profilesDir, "snVpwAC9pcOZ.js");
            File.WriteAllText(oldScript, "// AEG-MANAGED v3\nfunction main(config) { return config; }\n", new UTF8Encoding(false));
            File.WriteAllText(newScript, "function main(config) { return config; }\n", new UTF8Encoding(false));

            File.WriteAllText(Path.Combine(vergeDir, "profiles.yaml"), """
                current: RPkyGWZkdQhQ
                items:
                - uid: snVpwAC9pcOZ
                  type: script
                  file: snVpwAC9pcOZ.js
                - uid: RPkyGWZkdQhQ
                  type: remote
                  option:
                    script: snVpwAC9pcOZ
                """.ReplaceLineEndings("\n"), new UTF8Encoding(false));

            var cfgPath = Path.Combine(temp, "guard.config.json");
            var cfg = new GuardConfig { Path = cfgPath };
            cfg.Clash.Mode = "verge";
            cfg.Clash.VergeDir = vergeDir;
            cfg.Clash.ScriptFile = oldScript; // 旧配置仍指向旧订阅脚本（且旧文件仍在磁盘上）
            cfg.Mihomo.PinnedEgress = "Taiwan-01";
            File.WriteAllText(cfgPath, JsonSerializer.Serialize(cfg, GuardConfig.JsonOptions), new UTF8Encoding(false));

            var resolved = ClashProvisioner.ResolveScriptPath(cfg);
            Check("W62 ResolveScriptPath prefers active subscription script over stale ScriptFile on disk",
                resolved is not null
                && string.Equals(Path.GetFullPath(resolved), Path.GetFullPath(newScript), StringComparison.OrdinalIgnoreCase));

            var write = ClashProvisioner.WriteScript(cfg, overwriteTampered: false);
            var diskAfter = JsonSerializer.Deserialize<GuardConfig>(File.ReadAllText(cfgPath), GuardConfig.JsonOptions)!;
            var secondCfg = new GuardConfig { Path = cfgPath };
            secondCfg.Clash.ScriptFile = oldScript;
            GuardConfigStore.Refresh(secondCfg);

            Check("W62 WriteScript persists new active ScriptFile to guard.config.json and Refresh syncs it",
                write.Ok
                && string.Equals(cfg.Clash.ScriptFile, newScript, StringComparison.OrdinalIgnoreCase)
                && string.Equals(diskAfter.Clash.ScriptFile, newScript, StringComparison.OrdinalIgnoreCase)
                && string.Equals(secondCfg.Clash.ScriptFile, newScript, StringComparison.OrdinalIgnoreCase)
                && File.ReadAllText(newScript).StartsWith("// AEG-MANAGED", StringComparison.Ordinal));
        }
        finally
        {
            GuardConfigStore.BackupDirectoryOverride = prevCfgBackup;
            ClashProvisioner.BackupDirOverride = prevClashBackup;
            try { if (Directory.Exists(temp)) Directory.Delete(temp, true); } catch { }
        }
    }

    private static void TestW62RollbackFallbackToReprovision()
    {
        var cfg = new GuardConfig();
        cfg.Clash.Mode = "verge";
        cfg.Mihomo.PinnedEgress = "Taiwan-01";

        var outcomeWithBoth = new PreflightOutcome(
            [
                new CheckResult { Id = "PF-28", Title = "脚本", Status = CheckStatus.Fail, Detail = "增强脚本在 Clash Verge 中执行失败" },
                new CheckResult { Id = "PF-02", Title = "监听器", Status = CheckStatus.Fail, Detail = "缺少监听器" }
            ],
            [],
            null,
            null);

        var withoutSkip = Remediation.ForOutcome(outcomeWithBoth, cfg);
        Check("W62 ForOutcome keeps RollbackScript priority when not skipped",
            withoutSkip.Any(r => r.Kind == RemedyKind.RollbackScript)
            && !withoutSkip.Any(r => r.Kind == RemedyKind.Reprovision));

        var withSkip = Remediation.ForOutcome(outcomeWithBoth, cfg, new HashSet<RemedyKind> { RemedyKind.RollbackScript });
        Check("W62 ForOutcome retains Reprovision fallback once RollbackScript is skipped",
            withSkip.Any(r => r.Kind == RemedyKind.Reprovision));

        // 模拟实际一键修复循环：第 1 步执行 RollbackScript 失败并跳过，第 2 步自动退回执行 Reprovision 并成功收官。
        var passOutcome = new PreflightOutcome(
            [new CheckResult { Id = "PF-28", Title = "脚本", Status = CheckStatus.Pass, Detail = "ok" }],
            [],
            "1.19",
            null);
        var executed = new List<RemedyKind>();
        var checkCalls = 0;
        var finalOutcome = LaunchFlow.RepairAsync(
            cfg,
            () =>
            {
                checkCalls++;
                return Task.FromResult<PreflightOutcome?>(executed.Contains(RemedyKind.Reprovision) ? passOutcome : outcomeWithBoth);
            },
            () => Task.FromResult(false),
            step =>
            {
                foreach (var f in step.Fixes) executed.Add(f.Kind);
                if (step.Fixes.Any(f => f.Kind == RemedyKind.RollbackScript))
                    return Task.FromResult(new RepairAttempt([RemedyKind.RollbackScript]));
                return Task.FromResult(new RepairAttempt(Array.Empty<RemedyKind>()));
            },
            () => false,
            _ => { }).GetAwaiter().GetResult();

        Check("W62 LaunchFlow.RepairAsync automatically falls back to Reprovision when RollbackScript fails",
            finalOutcome is { BlocksLaunch: false }
            && executed.SequenceEqual([RemedyKind.RollbackScript, RemedyKind.Reprovision])
            && checkCalls >= 3);
    }
}
