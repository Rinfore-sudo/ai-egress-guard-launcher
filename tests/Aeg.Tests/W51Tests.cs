using System.Text;
using System.Text.Json.Nodes;
using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Usage;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    // W51：修复 CodeProxy 硬编码隐私变量阻断 Remote Control 初始化的问题，并将流量与 token 用量拓展至 30 天。
    private static void TestW51()
    {
        TestW51CodeProxyAndMigration();
        TestW51UsageThirtyDays();
    }

    private static void TestW51CodeProxyAndMigration()
    {
        // 默认配置下，WithProxy 只写 5 个代理固定键，不再强写会阻断 Remote Control 的 3 个隐私变量。
        var defaultPinned = CodeProxy.WithProxy("{\"theme\":\"dark\",\"env\":{\"CUSTOM\":\"keep\"}}", 7901)!;
        var defaultEnv = JsonNode.Parse(defaultPinned)!["env"]!.AsObject();
        Check("w51 default WithProxy pins proxy without privacy flags",
            CodeProxy.IsPinned(defaultPinned, 7901)
            && defaultEnv.Count == 6
            && defaultEnv["CUSTOM"]!.GetValue<string>() == "keep"
            && !defaultEnv.ContainsKey("DISABLE_TELEMETRY")
            && !defaultEnv.ContainsKey("DISABLE_ERROR_REPORTING")
            && !defaultEnv.ContainsKey("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"));

        // 显式开启 CodePrivacyEnv 时，仅写入对应开启的变量。
        var partialPrivacy = new CodePrivacyEnv { DISABLE_TELEMETRY = true };
        var partialPinned = CodeProxy.WithProxy(null, 7901, partialPrivacy)!;
        var partialEnv = JsonNode.Parse(partialPinned)!["env"]!.AsObject();
        Check("w51 explicit CodePrivacyEnv writes only enabled flags",
            CodeProxy.IsPinned(partialPinned, 7901)
            && partialEnv["DISABLE_TELEMETRY"]!.GetValue<string>() == "1"
            && !partialEnv.ContainsKey("DISABLE_ERROR_REPORTING")
            && !partialEnv.ContainsKey("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"));

        // 用户单独手工设置的单个隐私键（非旧版 Aegis 三件套）在重新固定代理时保持原样。
        var userSingle = "{\"env\":{\"DISABLE_TELEMETRY\":\"1\",\"CUSTOM\":\"keep\"}}";
        var repinnedUser = JsonNode.Parse(CodeProxy.WithProxy(userSingle, 7901)!)!["env"]!.AsObject();
        Check("w51 user-only single privacy key is preserved",
            repinnedUser["DISABLE_TELEMETRY"]!.GetValue<string>() == "1"
            && !repinnedUser.ContainsKey("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"));

        // 旧版 Aegis 强写的三件套在重新固定或升级迁移时会被清理，代理固定键与自定义键保持不动。
        var legacyAllThree = CodeProxy.WithProxy("{\"theme\":\"dark\",\"env\":{\"CUSTOM\":\"keep\"}}", 7901,
            new CodePrivacyEnv { DISABLE_TELEMETRY = true, DISABLE_ERROR_REPORTING = true, DisableNonessentialTraffic = true })!;
        var repinnedLegacy = JsonNode.Parse(CodeProxy.WithProxy(legacyAllThree, 7901, new CodePrivacyEnv())!)!;
        Check("w51 WithProxy clears legacy all-three privacy flags when config has them off",
            CodeProxy.IsPinned(repinnedLegacy.ToJsonString(), 7901)
            && repinnedLegacy["theme"]!.GetValue<string>() == "dark"
            && repinnedLegacy["env"]!["CUSTOM"]!.GetValue<string>() == "keep"
            && !repinnedLegacy["env"]!.AsObject().ContainsKey("DISABLE_TELEMETRY")
            && !repinnedLegacy["env"]!.AsObject().ContainsKey("DISABLE_ERROR_REPORTING")
            && !repinnedLegacy["env"]!.AsObject().ContainsKey("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"));

        var migrated = CodeProxy.MigrateLegacyPrivacyEnv(legacyAllThree, 7901, new CodePrivacyEnv());
        var migratedNode = migrated is null ? null : JsonNode.Parse(migrated);
        Check("w51 migrate removes all three legacy flags and keeps proxy pinned",
            migrated is not null && CodeProxy.IsPinned(migrated, 7901)
            && migratedNode!["theme"]!.GetValue<string>() == "dark"
            && migratedNode["env"]!["CUSTOM"]!.GetValue<string>() == "keep"
            && !migratedNode["env"]!.AsObject().ContainsKey("DISABLE_TELEMETRY")
            && !migratedNode["env"]!.AsObject().ContainsKey("DISABLE_ERROR_REPORTING")
            && !migratedNode["env"]!.AsObject().ContainsKey("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"));

        var migratedPartial = CodeProxy.MigrateLegacyPrivacyEnv(legacyAllThree, 7901, new CodePrivacyEnv { DISABLE_TELEMETRY = true });
        var migratedPartialEnv = migratedPartial is null ? null : JsonNode.Parse(migratedPartial)!["env"]!.AsObject();
        Check("w51 migrate respects partially enabled CodePrivacyEnv",
            migratedPartialEnv is not null
            && migratedPartialEnv["DISABLE_TELEMETRY"]!.GetValue<string>() == "1"
            && !migratedPartialEnv.ContainsKey("DISABLE_ERROR_REPORTING")
            && !migratedPartialEnv.ContainsKey("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"));

        Check("w51 migrate skips when all three are explicitly enabled in config",
            CodeProxy.MigrateLegacyPrivacyEnv(legacyAllThree, 7901,
                new CodePrivacyEnv { DISABLE_TELEMETRY = true, DISABLE_ERROR_REPORTING = true, DisableNonessentialTraffic = true }) is null);

        var twoOnly = JsonNode.Parse(legacyAllThree)!;
        twoOnly["env"]!.AsObject().Remove("DISABLE_ERROR_REPORTING");
        Check("w51 migrate skips when fewer than all three legacy flags exist",
            CodeProxy.MigrateLegacyPrivacyEnv(twoOnly.ToJsonString(), 7901, new CodePrivacyEnv()) is null);

        var wrongType = JsonNode.Parse(legacyAllThree)!;
        wrongType["env"]!["DISABLE_TELEMETRY"] = 1;
        Check("w51 migrate skips non-string flag values",
            CodeProxy.MigrateLegacyPrivacyEnv(wrongType.ToJsonString(), 7901, new CodePrivacyEnv()) is null);

        Check("w51 migrate skips unpinned or malformed settings",
            CodeProxy.MigrateLegacyPrivacyEnv(legacyAllThree, 7999, new CodePrivacyEnv()) is null
            && CodeProxy.MigrateLegacyPrivacyEnv("{bad", 7901, new CodePrivacyEnv()) is null
            && CodeProxy.MigrateLegacyPrivacyEnv(null, 7901, new CodePrivacyEnv()) is null);

        // 文件级迁移测试：使用临时目录，验证备份写入与幂等性。
        var dir = Path.Combine(Path.GetTempPath(), "aeg-w51-codeproxy-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            var settingsFile = Path.Combine(dir, "settings.json");
            var backupDir = Path.Combine(dir, "backups");
            File.WriteAllText(settingsFile, legacyAllThree, new UTF8Encoding(false));
            var changedFirst = CodeProxy.MigrateLegacyPrivacyFile(7901, new CodePrivacyEnv(), settingsFile, backupDir);
            var afterText = File.ReadAllText(settingsFile);
            var changedSecond = CodeProxy.MigrateLegacyPrivacyFile(7901, new CodePrivacyEnv(), settingsFile, backupDir);
            Check("w51 file migration backs up, strips legacy flags, and is idempotent",
                changedFirst && !changedSecond
                && CodeProxy.IsPinned(afterText, 7901)
                && !afterText.Contains("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
                && Directory.Exists(backupDir)
                && Directory.GetFiles(backupDir, "claude-settings-migrate-*.json").Length == 1
                && File.ReadAllText(Directory.GetFiles(backupDir, "claude-settings-migrate-*.json")[0]) == legacyAllThree);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    private static void TestW51UsageThirtyDays()
    {
        // 1. 流量账本 30 天视图：包含 15 天前与 29 天前，排除在 7d 外，且超过 30 天的文件被清理。
        var trafficDir = Path.Combine(Path.GetTempPath(), "aeg-w51-traffic-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(trafficDir);
            var now = LocalAt(29, 12, 0);
            void WriteDay(int daysAgo, long up, long down)
            {
                var d = TrafficLedger.DayOf(now.AddDays(-daysAgo));
                File.WriteAllText(Path.Combine(trafficDir, "traffic-" + d + ".json"),
                    "{\"version\":1,\"date\":\"" + d + "\",\"groups\":{\"claude\":{\"upload\":" + up + ",\"download\":" + down + ",\"apps\":{\"Claude Desktop\":[" + up + "," + down + "]},\"hosts\":{\"claude.ai\":[" + up + "," + down + "]},\"exits\":{\"node-a\":[" + up + "," + down + "]}}}}");
            }
            WriteDay(3, 10, 20);
            WriteDay(15, 100, 200);
            WriteDay(29, 1000, 2000);
            WriteDay(30, 9999, 9999); // 超出 30 天窗口（今天 + 过去 29 天），应被清理

            var ledger = new TrafficLedger(trafficDir, now);
            ledger.Ingest([LC("a", 0, 0)], now, KeyFor);
            ledger.Ingest([LC("a", 1, 2)], now.AddSeconds(2), KeyFor);

            var vToday = ledger.View("today", now).Groups.Single(g => g.Id == "claude");
            var v7 = ledger.View("7d", now).Groups.Single(g => g.Id == "claude");
            var v30 = ledger.View("30d", now).Groups.Single(g => g.Id == "claude");
            Check("w51 traffic ledger 30d merges up to 29 days ago while 7d stays 7 days",
                vToday.Upload == 1 && vToday.Download == 2
                && v7.Upload == 11 && v7.Download == 22
                && v30.Upload == 1111 && v30.Download == 2222
                && !File.Exists(Path.Combine(trafficDir, "traffic-" + TrafficLedger.DayOf(now.AddDays(-30)) + ".json")));
        }
        finally { try { Directory.Delete(trafficDir, true); } catch { } }

        // 2. Claude Code token 用量 30 天视图。
        var usageDir = Path.Combine(Path.GetTempPath(), "aeg-w51-ccusage-" + Guid.NewGuid().ToString("N"));
        try
        {
            var projects = Path.Combine(usageDir, "projects", "D--proj");
            Directory.CreateDirectory(projects);
            var now = DateTimeOffset.Now;
            var file = Path.Combine(projects, "s.jsonl");
            File.WriteAllText(file, string.Join("\n", new[]
            {
                CodeLine("d0", "r0", "claude-opus-5-5", now, 10, 5),
                CodeLine("d4", "r4", "claude-opus-5-5", now.AddDays(-4), 20, 10),
                CodeLine("d12", "r12", "claude-opus-5-5", now.AddDays(-12), 100, 50),
                CodeLine("d29", "r29", "claude-opus-5-5", now.AddDays(-29), 300, 150),
                CodeLine("d31", "r31", "claude-opus-5-5", now.AddDays(-31), 5000, 5000),
            }) + "\n");

            var usage = new ClaudeCodeUsage(() => [Path.Combine(usageDir, "projects")]);
            usage.Refresh(now, true);
            var week = usage.View("7d", now);
            var month = usage.View("30d", now);
            Check("w51 token usage WindowDays is 30 and 30d view returns 30 ordered days",
                ClaudeCodeUsage.WindowDays == 30
                && week.Totals.Input == 30 && week.Days.Count == 7
                && month.Totals.Input == 430 && month.Totals.Output == 215
                && month.Days.Count == 30
                && string.CompareOrdinal(month.Days[0].Date, month.Days[29].Date) < 0);

            var emptyDir = Path.Combine(usageDir, "empty-projects");
            Directory.CreateDirectory(emptyDir);
            var emptyUsage = new ClaudeCodeUsage(() => [emptyDir]);
            emptyUsage.Refresh(now, true);
            Check("w51 empty 30d token usage gives 30-day plain reason",
                emptyUsage.View("30d", now) is { Available: false, Reason: "近 30 天没有使用 Claude Code" });
        }
        finally { try { Directory.Delete(usageDir, true); } catch { } }

        // 3. 协议与 WebUI 静态检查。
        Check("w51 getUsage accepts today, 7d, 30d and rejects others",
            CommandSchema.ValidateArgs(UiCommandKind.GetUsage, new Dictionary<string, string> { ["range"] = "today" }, out _)
            && CommandSchema.ValidateArgs(UiCommandKind.GetUsage, new Dictionary<string, string> { ["range"] = "7d" }, out _)
            && CommandSchema.ValidateArgs(UiCommandKind.GetUsage, new Dictionary<string, string> { ["range"] = "30d" }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.GetUsage, new Dictionary<string, string> { ["range"] = "90d" }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.GetUsage, new Dictionary<string, string> { ["range"] = "14d" }, out _));

        var html = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "webui", "index.html"), Encoding.UTF8);
        var js = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "webui", "assets", "js", "main.js"), Encoding.UTF8);
        Check("w51 webui includes 30d usage range button and renderer",
            html.Contains("id=\"usage-range-30d\"") && html.Contains("近 30 天")
            && js.Contains("usageRange30d") && js.Contains("'30d'") && js.Contains("usage-day-list-long"));
    }
}
