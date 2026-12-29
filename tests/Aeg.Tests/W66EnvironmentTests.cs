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

            // W70：镜像源变量检出且不回显原值；子会话环境自动剥离镜像变量并支持 Desktop --lang 对齐。
            const string mirrorSecret = "https://mirror.example.invalid/simple";
            fixture[("PIP_INDEX_URL", false)] = new(RegistryValueKind.String, mirrorSecret);
            fixture[("NPM_CONFIG_REGISTRY", false)] = new(RegistryValueKind.String, "https://npm.example.invalid/");
            var mirrorView = service.Read(7901);
            var mirrorJson = JsonSerializer.Serialize(mirrorView);
            Check("W70 code environment detects mirror vars without leaking values",
                mirrorView.Items.Any(r => r.Name == "PIP_INDEX_URL" && r.CanClear)
                && mirrorView.Items.Any(r => r.Name == "NPM_CONFIG_REGISTRY" && r.CanClear)
                && !mirrorJson.Contains(mirrorSecret, StringComparison.Ordinal)
                && !mirrorJson.Contains("npm.example.invalid", StringComparison.Ordinal));
            var cleanedEnv = AppLauncher.BuildClaudeEnvironment(new Dictionary<string, string>
            {
                ["NPM_CONFIG_REGISTRY"] = "https://npm.example.invalid/",
                ["PIP_INDEX_URL"] = mirrorSecret,
                ["GOPROXY"] = "https://goproxy.example.invalid"
            }, 7901, new Aeg.Core.CodePrivacyEnv());
            var consoleInfo = AppLauncher.BuildCodeConsoleStartInfo(Config(pipe: "pipe", port: 7901), AppLauncher.NativeCodePath(@"C:\Users\Example"), null, null);
            Check("W70 launcher strips mirror env vars and passes desktop lang",
                !cleanedEnv.ContainsKey("NPM_CONFIG_REGISTRY") && !cleanedEnv.ContainsKey("PIP_INDEX_URL") && !cleanedEnv.ContainsKey("GOPROXY")
                && consoleInfo.Arguments.Contains("set \"PIP_INDEX_URL=\"", StringComparison.Ordinal)
                && AppLauncher.DesktopProxyArguments(7901, "en-US").Contains("--lang=en-US", StringComparison.Ordinal));

            // W70：宿主机防关联体检（注入假数据，不改动真实注册表）与代理残留加密备份/清理/恢复。
            var hygieneState = new Aeg.Core.Checks.HostHygieneInspector.ProxyRegistrySnapshot(false, "127.0.0.1:7897", "<local>", null, false);
            var hygieneBackup = Path.Combine(root, "hygiene-proxy-remnant.dat");
            var hygiene = new Aeg.Core.Checks.HostHygieneInspector(
                () => new(hygieneState, ["verge-mihomo"], [new(7897, true)], [], new(0, 0, []), 0, "time.windows.com,0x9", "CN", "zh-CN"),
                () => hygieneState,
                _ => hygieneState = hygieneState with { ProxyServer = null, AutoConfigUrl = null },
                p => hygieneState = new(false, p.ProxyServer, p.ProxyOverride, p.AutoConfigUrl, false),
                hygieneBackup);
            var hCfg = Config(pipe: "pipe", port: 7901); hCfg.Egress.AllowedCountries = ["US"];
            var hBefore = hygiene.Inspect(hCfg);
            var hJson = JsonSerializer.Serialize(hBefore);
            var hClear = hygiene.ClearInactiveProxyRemnant();
            var clearedServer = hygieneState.ProxyServer;
            var hAfter = hygiene.Inspect(hCfg);
            var hRestore = hygiene.RestoreProxyRemnant();
            Check("W70 host hygiene detects exposures, redacts values, and backs up/restores proxy remnant",
                hBefore.HighCount == 1 && hBefore.MediumCount == 2
                && !hJson.Contains("127.0.0.1:7897", StringComparison.Ordinal)
                && hClear.Ok && clearedServer is null && File.Exists(hygieneBackup)
                && hAfter.Items.Any(i => i.Id == "proxy-remnant" && i.CanRestore && !i.CanClear)
                && hRestore.Ok && hygieneState.ProxyServer == "127.0.0.1:7897"
                && Aeg.Core.WebUi.CommandSchema.ValidateArgs(Aeg.Core.WebUi.UiCommandKind.GetHostHygiene, new Dictionary<string, string>(), out _));

            // W71：旧配置默认网段平滑升级至 5 个官方独占网段（不含共享云 34.8.0.0/16），且 KYC/反欺诈辅助域名受保护防误拦。
            var legacyCfgPath = Path.Combine(root, "legacy-guard.config.json");
            var legacyCfg = Config(pipe: "pipe", port: 7901);
            legacyCfg.Dns.BlockedCidrs = ["160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48"];
            legacyCfg.Dns.AdditionalBlockedDomains = ["claudemcpcontent.com"];
            File.WriteAllText(legacyCfgPath, JsonSerializer.Serialize(legacyCfg, Aeg.Core.GuardConfig.JsonOptions));
            var migratedCfg = Aeg.Core.GuardConfig.Load(legacyCfgPath);
            Check("W71 legacy config migrates exclusive Anthropic ranges and protects KYC/fraud hosts",
                !migratedCfg.Dns.BlockedCidrs.Contains("160.79.104.0/23")
                && !migratedCfg.Dns.BlockedCidrs.Contains("34.8.0.0/16")
                && Aeg.Core.Policy.FirewallPolicy.AnthropicRanges.All(r => migratedCfg.Dns.BlockedCidrs.Contains(r))
                && migratedCfg.Dns.AdditionalBlockedDomains.Contains("clau.de")
                && !Aeg.Core.Monitor.HostRoutePolicy.CanOverride(migratedCfg, "withpersona.com", out _, out _)
                && !Aeg.Core.Monitor.HostRoutePolicy.CanOverride(migratedCfg, "siftscience.com", out _, out _)
                && !Aeg.Core.Monitor.HostRoutePolicy.CanOverride(migratedCfg, "hcaptcha.com", out _, out _));
        }
        finally { try { Directory.Delete(root, recursive: true); } catch { } }
    }
}
