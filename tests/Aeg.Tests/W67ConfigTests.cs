using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Aeg.Core.Apps;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW67Config()
    {
        var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "aeg-w67-config-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            var home = Directory.CreateDirectory(Path.Combine(root, "home")).FullName;
            var roaming = Directory.CreateDirectory(Path.Combine(root, "roaming", "Claude")).Parent!.FullName;
            var desktopPath = Path.Combine(roaming, "Claude", "claude_desktop_config.json");
            var settingsPath = Path.Combine(home, ".claude", "settings.json");
            var store = Path.Combine(root, "store");
            bool running = false, traditional = true, alternate = false;
            var config = Config(pipe: "pipe", port: 7901);
            const string secret = "fixture-only-sensitive-value-08234";
            File.WriteAllText(desktopPath, """
                {"mcpServers":{"local-tool":{"command":"fixture","env":{"TOKEN":"#fixture-secret#"},"customMetadata":23},
                "remote-tool":{"type":"http","url":"https://fixture.example/mcp"}},
                "other":{"keep":true}}
                """.Replace("#fixture-secret#", secret, StringComparison.Ordinal));
            File.WriteAllText(Path.Combine(home, ".claude.json"), """{"mcpServers":{"code-tool":{"command":"fixture"}}}""");
            foreach (var name in new[] { "personal-tool", "already-off" })
            {
                var skill = Directory.CreateDirectory(Path.Combine(home, ".claude", "skills", name)).FullName;
                File.WriteAllText(Path.Combine(skill, "SKILL.md"), "合成的测试项");
            }
            var options = """{"skillOverrides":{"personal-tool":"name-only","already-off":"off"},"teamKeep":true,"env":{"TEAM_MARKER":"keep"}}""";
            File.WriteAllText(settingsPath, CodeProxy.WithProxy(options, 7901)!);
            ClaudeConfigSwitches Controller() => new(
                () => (home, roaming, alternate), store, () => traditional, () => running, () => new MemoryStream());
            var switches = Controller();
            var view = switches.Read(config);
            var desktopKey = view.Servers.Single(s => s.Name == "local-tool").Key;
            var skillKey = view.Skills.Single(s => s.Name == "personal-tool").Key;
            Check("W67 开关仅开放旧版 Desktop 本地 stdio 和个人 Skill，不返回敏感配置",
                desktopKey is not null && skillKey is not null && view.Servers.Where(s => s.Name != "local-tool").All(s => !s.CanToggle)
                && view.Skills.Single(s => s.Name == "already-off") is { CanToggle: false, Enabled: false }
                && !UiJson.Serialize(view).Contains(secret, StringComparison.Ordinal));
            if (desktopKey is null || skillKey is null) return;

            var original = File.ReadAllText(desktopPath);
            running = true;
            var busyRefused = !switches.SetEnabled(desktopKey, false, config).Ok;
            running = false;
            var paused = switches.SetEnabled(desktopKey, false, config);
            var pausedText = File.ReadAllText(desktopPath);
            var raw = File.Exists(Path.Combine(store, "desktop.dpapi")) ? File.ReadAllBytes(Path.Combine(store, "desktop.dpapi")) : [];
            var reopened = Controller();
            var restoreKey = reopened.Read(config).Servers.Single(s => s.Name == "local-tool").Key;
            File.WriteAllText(desktopPath, original);
            var changedRefused = restoreKey is not null && !reopened.SetEnabled(restoreKey, true, config).Ok
                && File.ReadAllText(desktopPath) == original;
            File.WriteAllText(desktopPath, pausedText);
            restoreKey = reopened.Read(config).Servers.Single(s => s.Name == "local-tool").Key;
            var restored = restoreKey is not null && reopened.SetEnabled(restoreKey, true, config).Ok;
            var after = JsonNode.Parse(File.ReadAllText(desktopPath))!;
            Check("W67 Desktop 单项停用加密备份、跨实例恢复，并拒绝进程运行和外部替换",
                busyRefused && paused.Ok && changedRefused && restored && !pausedText.Contains("local-tool", StringComparison.Ordinal)
                && raw.Length > 0 && !Encoding.UTF8.GetString(raw).Contains(secret, StringComparison.Ordinal)
                && Encoding.UTF8.GetString(ProtectedData.Unprotect(raw, null, DataProtectionScope.CurrentUser)).Contains(secret, StringComparison.Ordinal)
                && after["other"]!["keep"]!.GetValue<bool>() && after["mcpServers"]!["local-tool"]!["customMetadata"]!.GetValue<int>() == 23);

            skillKey = reopened.Read(config).Skills.Single(s => s.Name == "personal-tool").Key;
            var hidden = skillKey is not null && reopened.SetEnabled(skillKey, false, config).Ok;
            var hiddenText = File.ReadAllText(settingsPath);
            var hiddenJson = JsonNode.Parse(hiddenText)!;
            skillKey = reopened.Read(config).Skills.Single(s => s.Name == "personal-tool").Key;
            var skillRestored = skillKey is not null && reopened.SetEnabled(skillKey, true, config).Ok;
            var finalText = File.ReadAllText(settingsPath);
            var final = JsonNode.Parse(finalText)!;
            alternate = true;
            traditional = false;
            var readOnly = reopened.Read(config);
            Check("W67 Skill 仅恢复工具写入前的可见性，保留代理锁、外部关闭项和其他设置",
                hidden && skillRestored && CodeProxy.IsPinned(hiddenText, 7901) && CodeProxy.IsPinned(finalText, 7901)
                && hiddenJson["skillOverrides"]!["personal-tool"]!.GetValue<string>() == "off"
                && final["skillOverrides"]!["personal-tool"]!.GetValue<string>() == "name-only"
                && final["skillOverrides"]!["already-off"]!.GetValue<string>() == "off"
                && final["env"]!["TEAM_MARKER"]!.GetValue<string>() == "keep" && final["teamKeep"]!.GetValue<bool>()
                && readOnly.Skills.Count == 0 && readOnly.Servers.All(s => !s.CanToggle)
                && !reopened.SetEnabled("m-../invalid-command-key", false, config).Ok);
        }
        finally { try { Directory.Delete(root, recursive: true); } catch { } }
    }
}
