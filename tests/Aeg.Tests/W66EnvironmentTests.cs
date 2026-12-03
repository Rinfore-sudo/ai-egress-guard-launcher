using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aeg.Core.Apps;
using Microsoft.Win32;
using Entry = Aeg.Core.Apps.CodeEnvironmentInspector.RegistryEntry;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW66Environment()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-w66-env-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            const string proxy = "HTTP_PROXY", fixtureKey = "fixture-api-key-3194";
            var store = Path.Combine(root, "private-backups");
            var userValue = new Entry(RegistryValueKind.ExpandString, "http://%FIXTURE_PROXY_HOST%:7901");
            var fixture = new Dictionary<(string Name, bool Machine), Entry>
            {
                [(proxy, false)] = userValue,
                [(proxy, true)] = new(RegistryValueKind.String, "http://proxy.example.invalid:7901"),
                [("HTTPS_PROXY", false)] = new(RegistryValueKind.String, "http://127.0.0.1:7901"),
                [("ALL_PROXY", false)] = new(RegistryValueKind.String, "http://localhost:7901/"),
                [("ANTHROPIC_BASE_URL", false)] = new(RegistryValueKind.String, "https://api.anthropic.com/"),
                [("ANTHROPIC_API_KEY", false)] = new(RegistryValueKind.String, fixtureKey),
                [("NO_PROXY", true)] = new(RegistryValueKind.String, "*")
            };
            var writes = 0;
            var backupVerifiedBeforeDelete = false;
            var race = false;
            var otherValue = new Entry(RegistryValueKind.String, "http://changed.example.invalid:7000");
            var service = new CodeEnvironmentInspector((name, machine) => fixture.GetValueOrDefault((name, machine)),
                (name, expected, next) =>
                {
                    if (race && next is null) { fixture[(name, false)] = otherValue; race = false; }
                    if (fixture.GetValueOrDefault((name, false)) != expected) return false;
                    writes++;
                    if (next is not null) fixture[(name, false)] = next;
                    else
                    {
                        var bytes = File.ReadAllBytes(Path.Combine(store, name + ".pending"));
                        backupVerifiedBeforeDelete = !Encoding.UTF8.GetString(bytes).Contains("%FIXTURE_PROXY_HOST%", StringComparison.Ordinal)
                            && Encoding.UTF8.GetString(ProtectedData.Unprotect(bytes, null, DataProtectionScope.CurrentUser))
                                .Contains("%FIXTURE_PROXY_HOST%", StringComparison.Ordinal);
                        fixture.Remove((name, false));
                    }
                    return true;
                }, store);

            var view = service.Read(7901);
            var payload = JsonSerializer.Serialize(view);
            Check("W66 environment scan separates scope and redacts values",
                view.Items.Count == 4
                && view.Items.Any(r => r.Name == proxy && r.Scope == "user" && r.Key == proxy && r.CanClear)
                && view.Items.Any(r => r.Name == proxy && r.Scope == "machine" && r.Key.Length == 0 && !r.CanClear && !r.CanRestore)
                && view.Items.Any(r => r.Name == "ANTHROPIC_API_KEY" && r.Reason.Contains("不代表", StringComparison.Ordinal))
                && !payload.Contains(fixtureKey, StringComparison.Ordinal)
                && !payload.Contains("example.invalid", StringComparison.Ordinal)
                && !payload.Contains("FIXTURE_PROXY_HOST", StringComparison.Ordinal));

            // 确认期间类型变化、备份落盘后内容变化，都不能删除外部写入的新值。
            fixture[(proxy, false)] = userValue with { Kind = RegistryValueKind.String };
            var staleType = !service.ClearUser(proxy, 7901).Ok && !Directory.Exists(store);
            fixture[(proxy, false)] = userValue;
            service.Read(7901);
            race = true;
            var staleAfterBackup = !service.ClearUser(proxy, 7901).Ok && fixture[(proxy, false)] == otherValue && writes == 0;
            fixture[(proxy, false)] = userValue;
            service.Read(7901);
            var cleared = service.ClearUser(proxy, 7901).Ok && !fixture.ContainsKey((proxy, false)) && backupVerifiedBeforeDelete;
            var offersRestore = service.Read(7901).Items.Any(r => r.Key == proxy && r.CanRestore && !r.CanClear);
            fixture[(proxy, false)] = otherValue;
            var refusesOverwrite = !service.RestoreUser(proxy).Ok && fixture[(proxy, false)] == otherValue;
            fixture.Remove((proxy, false));
            service.Read(7901);
            var restoresExact = service.RestoreUser(proxy).Ok && fixture[(proxy, false)] == userValue;
            Check("W66 environment cleanup verifies backup, rejects stale writes, and restores raw type",
                staleType && staleAfterBackup && cleared && offersRestore && refusesOverwrite && restoresExact && writes == 2
                && fixture[(proxy, true)].Value == "http://proxy.example.invalid:7901");
        }
        finally { try { Directory.Delete(root, recursive: true); } catch { } }
    }
}
