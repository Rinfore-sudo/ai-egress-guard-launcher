using Aeg.Core.Apps;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW65Inventory()
    {
        var fixture = Path.Combine(Path.GetTempPath(), "aeg-w65-inventory-" + Guid.NewGuid().ToString("N"));
        try
        {
            var home = Directory.CreateDirectory(Path.Combine(fixture, "home")).FullName;
            var roam = Directory.CreateDirectory(Path.Combine(fixture, "roam", "Claude")).Parent!.FullName;
            File.WriteAllText(Path.Combine(home, ".claude.json"), """
                {
                  "account": {"email":"PRIVATE-account"},
                  "mcpServers":{
                    "remote-tools":{"type":"streamable-http","url":"https://PRIVATE-host/mcp","headers":{"Authorization":"PRIVATE-token"}},
                    "local-tools":{"command":"PRIVATE-executable","args":["PRIVATE-arg"],"env":{"API_KEY":"PRIVATE-key"}},
                    "name/with/path":{"type":"sse"}
                  },
                  "projects":{"PRIVATE-project":{"mcpServers":{"unselected-project":{"type":"http"}}}}
                }
                """);
            File.WriteAllText(Path.Combine(roam, "Claude", "claude_desktop_config.json"), """
                {"mcpServers":{"desktop-tools":{"type":"sse","url":"https://PRIVATE-desktop"}}}
                """);
            var skills = Path.Combine(home, ".claude", "skills");
            var skill = Directory.CreateDirectory(Path.Combine(skills, "fixture-skill")).FullName;
            var synced = Directory.CreateDirectory(Path.Combine(skills, "synced")).FullName;
            _ = Directory.CreateDirectory(Path.Combine(skills, "no-entry"));
            File.WriteAllText(Path.Combine(skill, "SKILL.md"), "PRIVATE-skill-body");
            File.WriteAllText(Path.Combine(synced, "SKILL.md"), "PRIVATE-synced-body");

            var view = ClaudeConfigInventory.ReadLocal(home, roam, alternateCodeConfig: false);
            var wire = UiJson.Serialize(view);
            var alternate = ClaudeConfigInventory.ReadLocal(home, roam, alternateCodeConfig: true);
            Check("W65 配置清单仅按作用域返回名称和传输类型，不泄露配置、密钥或 Skill 正文",
                view.Servers.SequenceEqual([
                    new("local-tools", "code", "user", "stdio", false),
                    new("remote-tools", "code", "user", "http", true),
                    new("desktop-tools", "desktop", "local", "sse", true)])
                && view.Skills.SequenceEqual([new("fixture-skill", "personal")])
                && wire.Contains("\"external\":true") && !wire.Contains("PRIVATE-", StringComparison.OrdinalIgnoreCase)
                && !wire.Contains("name/with/path") && !wire.Contains("unselected-project")
                && alternate.Servers.SequenceEqual([new("desktop-tools", "desktop", "local", "sse", true)])
                && alternate.Skills.Count == 0 && !string.IsNullOrEmpty(alternate.Reason));
        }
        finally { try { Directory.Delete(fixture, recursive: true); } catch { } }
    }
}
