using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;
using Aeg.Core.Probe;
using Aeg.Core.Usage;
using Aeg.Core.WebUi;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    // W52：安全漏洞修补、单机高阶防护与反风控一致性、UI/文案大扫除与用量页 2.0 / 设置页测试。
    private static void TestW52()
    {
        // 1. Anthropic 新增入站 IPv4 段 153.61.224.0/22 覆盖检查。
        var cfg = new GuardConfig();
        Check("w52 anthropic ranges include 153.61.224.0/22",
            FirewallPolicy.AnthropicRanges.Contains("153.61.224.0/22")
            && cfg.Dns.BlockedCidrs.Contains("153.61.224.0/22"));

        // 2. 多源出口查询解析（ipinfo.io / ipwho.is / ipapi.co）。
        var ipwho = EgressProbe.ParseLookup("""{"success":true,"ip":"198.51.100.10","country_code":"JP","city":"Tokyo","connection":{"asn":15169,"isp":"Example ISP"},"timezone":{"id":"Asia/Tokyo"}}""", out var ipwhoDesc);
        Check("w52 parse lookup supports ipwho.is format",
            ipwho is { Ip: "198.51.100.10", Country: "JP", Asn: "AS15169", TimeZone: "Asia/Tokyo" }
            && ipwhoDesc is not null && ipwhoDesc.Contains("JP"));
        var ipapi = EgressProbe.ParseLookup("""{"ip":"203.0.113.20","country_code":"US","city":"Seattle","asn":"AS13335","org":"Cloudflare","timezone":"America/Los_Angeles"}""", out _);
        Check("w52 parse lookup supports ipapi.co format",
            ipapi is { Ip: "203.0.113.20", Country: "US", Asn: "AS13335", TimeZone: "America/Los_Angeles" });
        Check("w52 parse lookup rejects error responses",
            EgressProbe.ParseLookup("""{"success":false,"ip":"198.51.100.10"}""", out _) is null
            && EgressProbe.ParseLookup("""{"error":true,"ip":"198.51.100.10"}""", out _) is null);

        // 3. DNS 配置解析：flow-style YAML 与 #tag 明文 UDP。
        var dnsTmp = Path.Combine(Path.GetTempPath(), "aeg-w52-dns-" + Guid.NewGuid().ToString("N") + ".yaml");
        try
        {
            File.WriteAllText(dnsTmp, "dns:\n  listen: 127.0.0.1:53\n  default-nameserver: [system, 223.5.5.5#DIRECT]\n  nameserver: [\"tls://1.1.1.1:853\"]\n");
            var parsedDns = RuntimeDnsConfig.TryLoad(dnsTmp);
            Check("w52 runtime dns parses flow-style arrays and flags tagged plain udp",
                parsedDns is not null
                && parsedDns.DefaultNameserver.Contains("system")
                && parsedDns.DefaultNameserver.Contains("223.5.5.5#DIRECT")
                && RuntimeDnsConfig.IsPlainUdp("223.5.5.5#DIRECT")
                && !RuntimeDnsConfig.IsPlainUdp("tls://1.1.1.1:853#DIRECT"));
        }
        finally { try { File.Delete(dnsTmp); } catch { } }

        // 4. Squirrel 版 Claude Desktop 识别（发现、流量归属、看门狗候选）与 --disable-quic。
        const string squirrelExe = @"C:\Users\u\AppData\Local\AnthropicClaude\app-1.2.3\Claude.exe";
        Check("w52 squirrel desktop recognized across discovery, traffic and watchdog",
            ClaudeProcessDiscovery.IsUnprotected(squirrelExe, "\"" + squirrelExe + "\"", 7901)
            && !ClaudeProcessDiscovery.IsUnprotected(squirrelExe, "\"" + squirrelExe + "\" --proxy-server=http://127.0.0.1:7901", 7901)
            && TrafficWatch.IsClaude(squirrelExe, Array.Empty<string>())
            && WatchdogLeasePolicy.IsProtectedClientCandidate(new WatchdogCandidateProcess(100, "S-1-5-21-1", squirrelExe, "Claude.exe", 1), "S-1-5-21-1", Array.Empty<string>()));
        Check("w52 desktop launch disables QUIC", AppLauncher.DesktopProxyArguments(7901).Contains("--disable-quic"));

        // 5. 回环代理识别扩展（xray/sing-box/FlClash + PAC 端口提取）。
        var fakeListeners = new[]
        {
            new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Tcp, new IPEndPoint(IPAddress.Loopback, 10808), 42, 100, @"D:\tools\v2rayN\bin\xray.exe"),
            new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Tcp, new IPEndPoint(IPAddress.Loopback, 7890), 43, 100, @"D:\tools\FlClash\FlClashCore.exe")
        };
        var discovered = ProxyEntryDiscovery.Classify(fakeListeners, Array.Empty<string>(), "127.0.0.1:10809",
            "http://127.0.0.1:10810/pac", ProxyEntryDiscovery.RecognizedCoreFileNames);
        var pacPorts = ProxyEntryDiscovery.ParsePacEndpoints("http://127.0.0.1:10810/pac", "function FindProxyForURL(){ return 'PROXY 127.0.0.1:10811; SOCKS5 [::1]:10812'; }");
        Check("w52 proxy discovery covers mainstream proxy cores and PAC ports",
            discovered.Any(e => e.Endpoint.Port == 10808)
            && discovered.Any(e => e.Endpoint.Port == 7890)
            && discovered.Any(e => e.Endpoint.Port == 10809)
            && discovered.Any(e => e.Endpoint.Port == 10810)
            && pacPorts.Any(p => p.Port == 10811)
            && pacPorts.Any(p => p.Port == 10812));

        // 6. 浏览器策略补锁 geo/http3/trr 且对旧版保持 Outdated 平滑升级；非华语出口语言头纯英文。
        var policyJson = BrowserManager.BuildPoliciesJson(7901, false);
        var beforeW52 = JsonNode.Parse(policyJson)!.AsObject();
        beforeW52["policies"]!["Preferences"]!.AsObject().Remove("geo.enabled");
        beforeW52["policies"]!["Preferences"]!.AsObject().Remove("network.http.http3.enable");
        beforeW52["policies"]!["Preferences"]!.AsObject().Remove("network.trr.mode");
        Check("w52 browser policy locks geo/http3/trr and treats older policy as outdated",
            policyJson.Contains("\"geo.enabled\"")
            && policyJson.Contains("\"network.http.http3.enable\"")
            && policyJson.Contains("\"network.trr.mode\"")
            && BrowserManager.ComparePolicies(beforeW52.ToJsonString(), policyJson) == BrowserManager.PolicyState.Outdated);
        Check("w52 non-Chinese exits send pure English Accept-Language",
            BrowserLanguage.For("America/Los_Angeles") == "en-US, en"
            && BrowserLanguage.For("Europe/London") == "en-GB, en"
            && BrowserLanguage.For("Asia/Tokyo") == "en-US, en"
            && BrowserLanguage.For("Asia/Taipei").StartsWith("zh-TW"));

        // 7. 时区映射表扩充与单账号横幅措辞。
        Check("w52 expanded IANA timezone table resolves extra cities",
            TimeZoneSync.WindowsIdFor("Europe/Vienna") == "W. Europe Standard Time"
            && TimeZoneSync.WindowsIdFor("America/Seattle") == "Pacific Standard Time"
            && TimeZoneSync.WindowsIdFor("Australia/Perth") == "W. Australia Standard Time"
            && TimeZoneSync.WindowsIdFor("Asia/Jerusalem") == "Israel Standard Time");
        var singleTz = MainTimeZone.Build("America/New_York", TimeZoneInfo.FindSystemTimeZoneById("China Standard Time"),
            new DateTimeOffset(2026, 11, 29, 0, 0, 0, TimeSpan.Zero), new TimeZoneSection(), null, false, false, region: "美国", multiAccount: false);
        Check("w52 single-account timezone prompt avoids calling it an account",
            singleTz.Prompt is not null && singleTz.Prompt.Contains("当前线路的出口在") && !singleTz.Prompt.Contains("这个账号"));

        // 8. 多账号调色板轮换与 /24 同子网预警。
        var accA = new Account("a", "A", AccountStore.Palette[0], new("n1", []), new(), [], "p1", DateTimeOffset.UtcNow, true,
            new Dictionary<string, string> { ["n1"] = "203.0.113.10" });
        var accB = new Account("b", "B", AccountStore.Palette[1], new("n2", []), new(), [], "p2", DateTimeOffset.UtcNow, true,
            new Dictionary<string, string> { ["n2"] = "203.0.113.88" });
        var accC = new Account("c", "C", AccountStore.Palette[2], new("n3", []), new(), [], "p3", DateTimeOffset.UtcNow, true,
            new Dictionary<string, string> { ["n3"] = "198.51.100.5" });
        var store = new AccountStore(Path.Combine(Path.GetTempPath(), "aeg-w52-acc-" + Guid.NewGuid().ToString("N")), "p1");
        Check("w52 account palette rotates colors and detects /24 subnet overlap",
            AccountStore.NextColor([accA]) == AccountStore.Palette[1]
            && AccountStore.NextColor([accA, accB]) == AccountStore.Palette[2]
            && AccountStore.Ipv4Prefix24("203.0.113.10") == "203.0.113.0/24"
            && store.SameSubnetWith(accA, [accA, accB, accC]).SequenceEqual(["b"]));

        // 9. 流量账本每日趋势数组 + 新命令协议校验 + WebUI 静态检查。
        var now = LocalAt(29, 12, 0);
        var ledger = new TrafficLedger(null, now);
        ledger.Ingest([LC("c1", 0, 0)], now, KeyFor);
        ledger.Ingest([LC("c1", 100, 300)], now.AddSeconds(2), KeyFor);
        var monthView = ledger.View("30d", now);
        Check("w52 traffic ledger emits 30 daily totals and recordedDays",
            monthView.Days is { Count: 30 }
            && monthView.RecordedDays == 1
            && monthView.Days[^1].ClaudeUpload == 100
            && monthView.Days[^1].ClaudeDownload == 300);

        Check("w52 new settings commands validated by CommandSchema",
            CommandSchema.ValidateArgs(UiCommandKind.SetCodePrivacy, new Dictionary<string, string> { ["key"] = "nonessential", ["on"] = "false" }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.SetCodePrivacy, new Dictionary<string, string> { ["key"] = "unknown", ["on"] = "true" }, out _)
            && CommandSchema.ValidateArgs(UiCommandKind.SetFailoverMode, new Dictionary<string, string> { ["mode"] = "auto" }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.SetFailoverMode, new Dictionary<string, string> { ["mode"] = "invalid" }, out _));

        var html = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "webui", "index.html"), Encoding.UTF8);
        var css = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "webui", "assets", "styles", "main.css"), Encoding.UTF8);
        var js = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "webui", "assets", "js", "main.js"), Encoding.UTF8);
        Check("w52 webui settings view, login link button, clean css and CSP compliance",
            html.Contains("id=\"nav-settings\"")
            && html.Contains("id=\"settings-view\"")
            && html.Contains("id=\"open-login-link-btn\"")
            && !css.Contains("var(--muted)")
            && css.Contains(".btn.subtle")
            && !js.Contains("innerHTML")
            && !System.Text.RegularExpressions.Regex.IsMatch(ExtractUsageSection(js), "7901|7903|端口|内核"));
    }
}
