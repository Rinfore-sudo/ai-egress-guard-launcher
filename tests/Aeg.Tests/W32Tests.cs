using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Experiments;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Probe;
using Aeg.Core.WebUi;
using YamlDotNet.RepresentationModel;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW32()
    {
        TestW33ToolsRoutingHeldBack();
        // The W32 cases below exercise the full B8 mechanism, including the held-back "tools" action.
        HostRoutePolicy.ToolsRoutingEnabled = true;
        try
        {
            TestW32RepairAndBrowserPolicies();
            TestW32HostRoutePolicyAndNewHosts();
            TestW32B8AndC3ProvisioningAndChecks();
            TestW32WatchdogLease();
            TestW32IpAdviceAndNetCoffee();
            TestW32ExperimentsAndGate();
            TestW32WebUiAndMainView();
        }
        finally { HostRoutePolicy.ToolsRoutingEnabled = false; }
    }

    private static void TestW33ToolsRoutingHeldBack()
    {
        var cfg = Config(pipe: "pipe", port: 7901);
        cfg.Traffic.HostRoutes = [new() { Host = "cdn-tools.example", Action = "tools" }];
        Check("W33 tools routing is off by default", !HostRoutePolicy.ToolsRoutingEnabled);
        Check("W33 stored tools route has no effect (no B8 structure, 7901 stays pinned)",
            !HostRoutePolicy.IsB8Active(cfg)
            && HostRoutePolicy.ResolveEffectiveAction(cfg, "cdn-tools.example", out _, out _) == HostRoutePolicy.ActionClaude
            && !ClashProvisioner.BuildScript(cfg).Contains("v3-b8"));
        Check("W33 applying tools is refused", !HostRoutePolicy.IsValidAction("tools")
            && HostRouteService.Apply(cfg, "cdn-tools.example", "tools", null).Code == "invalid-action");
        cfg.Traffic.HostRoutes = [new() { Host = "drop.example", Action = "reject" }];
        Check("W33 reject routes still activate B8", HostRoutePolicy.IsB8Active(cfg));
        Check("W33 tools/reject without live 7901 evidence is refused", HostRouteService.Apply(cfg, "drop.example", "reject", null).Code == "no-7901-evidence");

        // Host upgrade (Verge mode): after a watchdog fallback the protected group sits on REJECT. That is
        // the contained state, not a leak, so reopening Aegis must not isolate (and close) Claude.
        var inner = new GroupSnapshot(["node"], "node");
        var rejected = new GroupSnapshot([ClashProvisioner.PinnedGroupName, "REJECT"], "REJECT");
        var open = rejected with { Now = ClashProvisioner.PinnedGroupName };
        var extra = rejected with { Members = [ClashProvisioner.PinnedGroupName, "REJECT", "DIRECT"] };
        Check("W33 REJECT selection is reported as contained, not as a leak",
            Preflight.EvaluateProtectedPath(rejected, inner, ClashProvisioner.PinnedGroupName, "node", "REJECT") == (CheckStatus.Fail, Preflight.RejectedDetail));
        Check("W33 open path still passes; extra member still fails as before",
            Preflight.EvaluateProtectedPath(open, inner, ClashProvisioner.PinnedGroupName, "node", "REJECT").Status == CheckStatus.Pass
            && Preflight.EvaluateProtectedPath(extra with { Now = "REJECT" }, inner, ClashProvisioner.PinnedGroupName, "node", "REJECT").Detail != Preflight.RejectedDetail);

        var generic = new CheckResult { Id = "PF-26", Title = "x", Status = CheckStatus.Fail, Detail = "d" };
        Check("W33 next-step text never points at the removed 导出状态 button",
            LaunchFlow.NextStepFor(generic, true) == "点「一键修复」" && LaunchFlow.NextStepFor(generic, false).Contains("复制求助信息")
            && !LaunchFlow.NextStepFor(generic, false).Contains("导出状态"));
        Check("W33 host shortcuts from the old create-shortcuts.ps1 are retired",
            ShortcutManager.ManagedPaths(@"C:\d", @"C:\p").Contains(@"C:\d\Claude (protected).lnk")
            && ShortcutManager.ManagedPaths(@"C:\d", @"C:\p").Contains(@"C:\d\Claude Web (protected).lnk"));
    }

    private static void TestW32RepairAndBrowserPolicies()
    {
        // A1: 一键修复按阶段给出动态忙碌文案
        var rootStep = new RepairStep(RepairStage.Root, [new Remedy(RemedyKind.Reprovision, "重写脚本", false, true)]);
        var adminStep = new RepairStep(RepairStage.Admin, [new Remedy(RemedyKind.ArmPolicy, "写入保护规则", true, false)]);
        var browserStep = new RepairStep(RepairStage.Decide, [new Remedy(RemedyKind.InstallBrowser, "安装浏览器", false, false)]);
        var idleStep = new RepairStep(RepairStage.None, Array.Empty<Remedy>());

        Check("W32 A1 root busy text", LaunchFlow.RepairProgressText(rootStep).Contains("重写脚本"));
        Check("W32 A1 admin busy text", LaunchFlow.RepairProgressText(adminStep).Contains("点「是」"));
        Check("W32 A1 browser busy text", LaunchFlow.RepairProgressText(browserStep).Contains("专用浏览器"));
        Check("W32 A1 recheck busy text", LaunchFlow.RepairProgressText(idleStep).Contains("复查"));

        // A2: Firefox policies.json 禁用后台探测/更新/遥测
        var policiesJson = BrowserManager.BuildPoliciesJson(7901, privateMode: false);
        using var doc = JsonDocument.Parse(policiesJson);
        var policies = doc.RootElement.GetProperty("policies");
        Check("W32 A2 disables telemetry and app updates",
            policies.GetProperty("DisableTelemetry").GetBoolean()
            && policies.GetProperty("DisableAppUpdate").GetBoolean()
            && policies.GetProperty("DisableFirefoxStudies").GetBoolean()
            && policies.GetProperty("DisablePocket").GetBoolean());
        var prefs = policies.GetProperty("Preferences");
        Check("W32 A2 disables normandy, aus5, safebrowsing, addons and openh264",
            prefs.GetProperty("app.normandy.enabled").GetProperty("Value").GetBoolean() == false
            && prefs.GetProperty("app.update.enabled").GetProperty("Value").GetBoolean() == false
            && prefs.GetProperty("browser.safebrowsing.malware.enabled").GetProperty("Value").GetBoolean() == false
            && prefs.GetProperty("extensions.update.enabled").GetProperty("Value").GetBoolean() == false
            && prefs.GetProperty("media.gmp-gmpopenh264.enabled").GetProperty("Value").GetBoolean() == false
            && prefs.GetProperty("toolkit.telemetry.enabled").GetProperty("Value").GetBoolean() == false);
    }

    private static void TestW32HostRoutePolicyAndNewHosts()
    {
        Check("W32 B8 normalize uppercase and trailing dot",
            HostRoutePolicy.NormalizeHost(" API.Claude.AI. ", out var norm1) && norm1 == "api.claude.ai");
        Check("W32 B8 normalize IDN punycode",
            HostRoutePolicy.NormalizeHost("例子.测试", out var idn) && idn.StartsWith("xn--", StringComparison.Ordinal));
        Check("W32 B8 reject IPv4/IPv6/wildcards/paths/ports/control",
            !HostRoutePolicy.NormalizeHost("192.0.2.1", out _)
            && !HostRoutePolicy.NormalizeHost("[2001:db8::1]", out _)
            && !HostRoutePolicy.NormalizeHost("*.claude.ai", out _)
            && !HostRoutePolicy.NormalizeHost("claude.ai/login", out _)
            && !HostRoutePolicy.NormalizeHost("claude.ai:443", out _)
            && !HostRoutePolicy.NormalizeHost("bad\nhost.com", out _));

        var cfg = Bootstrap.CreateBuiltinDraft("");
        cfg.Traffic.HostRoutes =
        [
            new() { Host = "claude.ai", Action = "tools" },
            new() { Host = "ipinfo.io", Action = "reject" },
            new() { Host = "cdn-ok.example", Action = "tools" },
            new() { Host = "telemetry.example", Action = "reject" }
        ];
        Check("W32 B8 refuses overriding blocked domain or probe host",
            !HostRoutePolicy.CanOverride(cfg, "api.claude.ai", out _, out var knownReason) && knownReason.Contains("拒绝清单")
            && !HostRoutePolicy.CanOverride(cfg, "ipinfo.io", out _, out var probeReason) && probeReason.Contains("探测"));
        Check("W32 B8 effective action forces claude when known list matches",
            HostRoutePolicy.ResolveEffectiveAction(cfg, "claude.ai", out var over1, out _) == "claude" && over1
            && HostRoutePolicy.ResolveEffectiveAction(cfg, "cdn-ok.example", out var over2, out _) == "tools" && !over2
            && HostRoutePolicy.ResolveEffectiveAction(cfg, "telemetry.example", out var over3, out _) == "reject" && !over3);
        // W70：验证、支付与核心特性风控域名禁止手动改为拒绝，历史误配自动回退走保护出口。
        Check("W70 B8 protects challenge, statsig, and stripe auxiliary domains",
            !HostRoutePolicy.CanOverride(cfg, "challenges.cloudflare.com", out _, out _)
            && !HostRoutePolicy.CanOverride(cfg, "api.statsigapi.net", out _, out _)
            && !HostRoutePolicy.CanOverride(cfg, "js.stripe.com", out _, out _)
            && HostRoutePolicy.ResolveEffectiveAction(cfg, "challenges.cloudflare.com", out _, out _) == "claude");

        // NewHostsTable 精确域名、多 user 合并、无域名计数与 5000 上限
        var tempDir = Path.Combine(Path.GetTempPath(), "aeg-w32-newhosts-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var table = new NewHostsTable("scope-a");
            var now = DateTimeOffset.UtcNow;
            table.RecordSnapshot("c1", "1111111111111111.example.com", "aeg-protected-in", now, @"C:\Apps\Claude.exe", "claude");
            table.RecordSnapshot("c2", "1111111111111111.example.com", "aeg-protected-in", now.AddSeconds(1), @"C:\Tools\curl.exe", "other");
            table.RecordSnapshot("c3", "203.0.113.5", "aeg-protected-in", now.AddSeconds(2), @"C:\Apps\Claude.exe", "claude");

            var entry = table.Entries.Single();
            Check("W32 B8 keeps exact host without wildcard",
                entry.Host == "1111111111111111.example.com" && entry.SnapshotCount == 2 && entry.Evidence == "snapshot");
            Check("W32 B8 keeps all users on 7901",
                entry.Users.Contains("Claude.exe") && entry.Users.Contains("curl.exe"));
            Check("W32 B8 increments NoDomainCount for IP-only", table.NoDomainCount == 1);

            for (var i = 0; i < 5010; i++)
                table.RecordVerifiedLog($"h{i}.example", "aeg-protected-in", now.AddSeconds(i), "claude.exe", "claude");
            Check("W32 B8 caps NewHostsTable at 5000", table.Entries.Count == NewHostsTable.MaxEntries);

            var nhPath = Path.Combine(tempDir, "new-hosts.json");
            var (saved, _) = NewHostsStore.TrySave(table, nhPath);
            var loadedSame = new NewHostsTable("scope-a");
            var loadedOther = new NewHostsTable("scope-other");
            NewHostsStore.LoadInto(loadedSame, nhPath);
            NewHostsStore.LoadInto(loadedOther, nhPath);
            Check("W32 B8 NewHostsStore isolates by scope",
                saved && loadedSame.Entries.Count == NewHostsTable.MaxEntries && loadedOther.Entries.Count == 0);

            // TrafficWatch.ObserveLogEntry: 非 7901 来源端口绝不进入 new-hosts.json
            var cfgPath = Path.Combine(tempDir, "guard.config.json");
            var cfg2 = Bootstrap.CreateBuiltinDraft(cfgPath);
            var watchNhPath = Path.Combine(tempDir, "watch-newhosts.json");
            using var watch = new TrafficWatch(cfg2, new AuditLog(tempDir), () => [], () => false, watchNhPath);
            watch.ObserveLogEntry(new LogConnection(45678, "claude.exe", "unverified.example", 443, "AEG-PROTECTED"), _ => false);
            watch.ObserveLogEntry(new LogConnection(45679, "other.exe", "verified7901.example", 443, "DIRECT"), p => p == 45679);
            var snap = watch.NewHostsSnapshot();
            Check("W32 B8 ObserveLogEntry requires verified 7901 source port",
                snap.Entries.Count == 1 && snap.Entries[0].Host == "verified7901.example");
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    private static void TestW32B8AndC3ProvisioningAndChecks()
    {
        Check("W32 C3 CIDR validation",
            DnsSection.IsValidCidr("160.79.104.0/23") && DnsSection.CidrRuleType("160.79.104.0/23") == "IP-CIDR"
            && DnsSection.IsValidCidr("2607:6bc0::/48") && DnsSection.CidrRuleType("2607:6bc0::/48") == "IP-CIDR6"
            && !DnsSection.IsValidCidr("not-a-cidr"));

        var cfg = Bootstrap.CreateBuiltinDraft("");
        cfg.Mihomo.PinnedEgress = "fixture";
        var cidrs = cfg.Dns.EffectiveBlockedCidrs();
        Check("W32 C3 default CIDRs populated", cidrs.Contains("160.79.104.0/21") && cidrs.Contains("153.61.208.0/20") && cidrs.Contains("2607:6bc0::/48") && cidrs.Contains("2607:6bc0:11::/48"));

        var nodes = ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]");
        var nonB8Yaml = BuiltinConfig.Build(cfg, nodes);
        var nonB8Root = ReadYaml(nonB8Yaml);
        var nonB8Listeners = ((YamlSequenceNode)nonB8Root["listeners"]).Children.Cast<YamlMappingNode>().ToArray();
        Check("W32 non-B8 builtin pins 7901 and adds C3 CIDRs",
            Value(nonB8Listeners[0]["proxy"]) == ClashProvisioner.ProtectedGroupName
            && Values(nonB8Root["rules"]).Any(r => r == "IP-CIDR,160.79.104.0/21,REJECT,no-resolve")
            && Values(nonB8Root["rules"]).Any(r => r == "IP-CIDR6,2607:6bc0::/48,REJECT,no-resolve"));

        cfg.Traffic.HostRoutes =
        [
            new() { Host = "tools-host.example", Action = "tools" },
            new() { Host = "reject-host.example", Action = "reject" }
        ];
        Check("W32 B8 active flag", HostRoutePolicy.IsB8Active(cfg));
        var b8Yaml = BuiltinConfig.Build(cfg, nodes);
        var b8Root = ReadYaml(b8Yaml);
        var b8Listeners = ((YamlSequenceNode)b8Root["listeners"]).Children.Cast<YamlMappingNode>().ToArray();
        var b8Rules = Values(b8Root["rules"]);
        Check("W32 B8 unpins 7901 in BuiltinConfig", !b8Listeners[0].Children.ContainsKey("proxy") && !b8Listeners[0].Children.ContainsKey("rule"));
        Check("W32 B8 places AND prefix rules before reject rules",
            Array.IndexOf(b8Rules, "AND,((IN-NAME,aeg-protected-in),(DOMAIN-SUFFIX,claude.ai)),AEG-PROTECTED") >= 0
            && Array.IndexOf(b8Rules, "AND,((IN-NAME,aeg-protected-in),(DOMAIN,tools-host.example)),AEG-TOOLS")
                < Array.IndexOf(b8Rules, "DOMAIN-SUFFIX,claude.ai,REJECT")
            && Array.IndexOf(b8Rules, "AND,((IN-NAME,aeg-protected-in),(DOMAIN,reject-host.example)),REJECT")
                < Array.IndexOf(b8Rules, "DOMAIN-SUFFIX,claude.ai,REJECT")
            && Array.IndexOf(b8Rules, "IN-NAME,aeg-protected-in,AEG-PROTECTED")
                < Array.IndexOf(b8Rules, "DOMAIN-SUFFIX,claude.ai,REJECT"));

        var vergeB8 = Config(pipe: "pipe", port: 7901);
        vergeB8.Traffic.HostRoutes = cfg.Traffic.HostRoutes.ToList();
        var vergeB8Script = ClashProvisioner.BuildScript(vergeB8);
        Check("W32 B8 Verge script emits v3-b8 marker and aegProtectedPrefixRules",
            vergeB8Script.Contains("// AEG-MANAGED v3-b8", StringComparison.Ordinal)
            && vergeB8Script.Contains("var aegProtectedPrefixRules = [", StringComparison.Ordinal));
        var legacyScript = ClashProvisioner.BuildLegacyV2ForTests(vergeB8);
        Check("W32 B8 leaves legacyV2 untouched",
            !legacyScript.Contains("aegProtectedPrefixRules", StringComparison.Ordinal)
            && !legacyScript.Contains("160.79.104.0/23", StringComparison.Ordinal));

        var runtimeRules = BuiltinConfig.ExpectedRules(cfg).ToArray();
        var probeGroup = new GroupSnapshot(["REJECT", "fixture"], "REJECT");
        var toolsGroup = new GroupSnapshot(["DIRECT", "fixture"], "DIRECT");
        var listeners = new[]
        {
            new RuntimeListener { Name = cfg.Mihomo.ProtectedListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7901 },
            new RuntimeListener { Name = cfg.Mihomo.ProbeListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7902, Proxy = ClashProvisioner.ProbeGroupName },
            new RuntimeListener { Name = cfg.Mihomo.ToolsListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7903 }
        };
        Check("W32 B8 PF-26 accepts unpinned 7901 + managed prefix",
            Preflight.EvaluateBuiltinAuxiliary(cfg, listeners, probeGroup, toolsGroup, runtimeRules, "always").Status == CheckStatus.Pass);
        Check("W32 C3 EvaluateCidrRejectRules rejects missing CIDR",
            !ClaudeRejectRules.EvaluateCidrRejectRules(
                runtimeRules.Where(r => !r.Type.StartsWith("IP-CIDR", StringComparison.Ordinal)).ToArray(),
                cfg.Dns.EffectiveBlockedCidrs(),
                cfg.Mihomo.RejectName,
                out _));

        // 真实 Mihomo GET /rules 对 IP-CIDR 和 IP-CIDR6 均返回 type="IPCIDR"
        var mihomoReportedRules = runtimeRules.Select(r =>
            r.Type is "IP-CIDR" or "IP-CIDR6" ? r with { Type = "IPCIDR" } : r).ToArray();
        Check("W32 C3 real Mihomo IPCIDR type matches IPv4 and IPv6 CIDRs",
            BuiltinConfig.RuntimeRulesMatch(cfg, mihomoReportedRules)
            && ClaudeRejectRules.TryStripManagedPrefix(cfg, mihomoReportedRules, out var strippedMihomo, out _)
            && ClaudeRejectRules.EvaluateCidrRejectRules(strippedMihomo, cfg.Dns.EffectiveBlockedCidrs(), cfg.Mihomo.RejectName, out _));

        // B8 RT-03 connection chain checks: explicit tools allowed, unknown blocked, reject non-REJECT blocked
        Check("W32 B8 RT-03 chain enforcement",
            MonitorRunner.IsProtectedChainAllowed(cfg, "tools-host.example", ["fixture", "AEG-TOOLS"])
            && !MonitorRunner.IsProtectedChainAllowed(cfg, "other-host.example", ["fixture", "AEG-TOOLS"])
            && !MonitorRunner.IsProtectedChainAllowed(cfg, "reject-host.example", ["fixture", "AEG-TOOLS"])
            && MonitorRunner.IsProtectedChainAllowed(cfg, "other-host.example", ["fixture", ClashProvisioner.ProtectedGroupName]));

        // B8 Finalize.ValidateRuntime accepts unpinned 7901 when B8 active
        var runtime = new FinalizeRuntime(
            listeners,
            new([ClashProvisioner.PinnedGroupName, "REJECT"], ClashProvisioner.PinnedGroupName),
            new(["fixture", "REJECT"], "fixture"),
            probeGroup,
            false,
            runtimeRules,
            "always",
            ScriptState.Current);
        Check("W32 B8 Finalize.ValidateRuntime accepts B8 unpinned 7901 + prefix",
            Aeg.Core.Install.Finalize.ValidateRuntime(cfg, runtime) is null);
        // 真实 Mihomo GET /rules 对 AND 返回 "((InName,...) && (DomainSuffix,...))"
        var mihomoB8Rules = runtimeRules.Select(r =>
        {
            if (r.Type is "IP-CIDR" or "IP-CIDR6") return r with { Type = "IPCIDR" };
            if (r.Type != "AND") return r;
            var p = r.Payload
                .Replace("),(", ") && (", StringComparison.Ordinal)
                .Replace("(IN-NAME,", "(InName,", StringComparison.Ordinal)
                .Replace("(DOMAIN-SUFFIX,", "(DomainSuffix,", StringComparison.Ordinal)
                .Replace("(DOMAIN,", "(Domain,", StringComparison.Ordinal);
            return r with { Payload = p };
        }).ToArray();
        Check("W32 B8 Finalize.ValidateRuntime accepts real Mihomo AND rule formatting",
            BuiltinConfig.RuntimeRulesMatch(cfg, mihomoB8Rules)
            && Aeg.Core.Install.Finalize.ValidateRuntime(cfg, runtime with { Rules = mihomoB8Rules }) is null);
        var badAndRules = mihomoB8Rules.Select((r, idx) =>
            idx == 0 ? r with { Payload = "((InName,aeg-tools-in) && (DomainSuffix,anthropic.com))" } : r).ToArray();
        Check("W32 B8 Finalize.ValidateRuntime rejects mismatched inbound inside real Mihomo AND rule",
            Aeg.Core.Install.Finalize.ValidateRuntime(cfg, runtime with { Rules = badAndRules }) is not null);
        var badRuntime = runtime with { Rules = runtimeRules.Skip(1).ToArray() };
        Check("W32 B8 Finalize.ValidateRuntime rejects stripped B8 prefix",
            Aeg.Core.Install.Finalize.ValidateRuntime(cfg, badRuntime) is not null);

        // B8 HostRouteService.CloseMatchingProtectedConnections only closes 7901 + exact host
        var conns = new TrafficConn[]
        {
            new("a1", "tools-host.example", "aeg-protected-in", "", 1000),
            new("a2", "tools-host.example", "aeg-tools-in", "", 1001),
            new("a3", "sub.tools-host.example", "aeg-protected-in", "", 1002)
        };
        var closedIds = new List<string>();
        var call = 0;
        var (remaining, closeErr) = HostRouteService.CloseMatchingProtectedConnections(
            cfg,
            "tools-host.example",
            () => call++ == 0 ? conns : conns.Skip(1).ToArray(),
            id => { closedIds.Add(id); return true; });
        Check("W32 B8 closes only 7901 + exact host",
            remaining == 0 && !closeErr && closedIds.SequenceEqual(["a1"]));
    }

    private static void TestW32WatchdogLease()
    {
        var now = DateTimeOffset.UtcNow;
        var lease = new WatchdogLeaseState(
            LeaseId: "lease-1",
            OwnerPid: 1000,
            OwnerStartTicks: 100,
            OwnerSid: "S-1-5-21-100-100-100-1001",
            WatchdogPid: 2000,
            WatchdogStartTicks: 200,
            ProtectedPaths: [@"C:\FirefoxPortable\firefox.exe"],
            Mode: "verge",
            ConfigPath: @"C:\aeg\guard.config.json",
            CreatedAtUtc: now.AddSeconds(-5),
            LastHeartbeatUtc: now.AddSeconds(-2),
            WatchdogHeartbeatUtc: now.AddSeconds(-2),
            LeaseTtlSec: 15,
            GracefulExit: false,
            ShutdownReason: null,
            UpdatedAtUtc: now);

        Check("W32 C1/C2 healthy lease",
            !WatchdogLeasePolicy.EvaluateOwnerState(lease, now, (_, _) => true).TriggerFallback
            && !WatchdogLeasePolicy.EvaluateWatchdogState(lease, now, (_, _) => true).BidirectionalLoss);

        Check("W32 C1/C2 triggers verge-close-fallback when owner disappears",
            WatchdogLeasePolicy.EvaluateOwnerState(lease, now, (pid, _) => pid != 1000) == (true, WatchdogLeasePolicy.ReasonVergeCloseFallback));

        Check("W32 C1/C2 triggers launcher-lost-fallback when owner heartbeat expires",
            WatchdogLeasePolicy.EvaluateOwnerState(lease with { LastHeartbeatUtc = now.AddSeconds(-30) }, now, (_, _) => true)
            == (true, WatchdogLeasePolicy.ReasonLauncherLostFallback));

        Check("W32 C1/C2 triggers watchdog-lost-quarantine on bidirectional loss",
            WatchdogLeasePolicy.EvaluateWatchdogState(lease, now, (pid, _) => pid != 2000)
            == (true, WatchdogLeasePolicy.ReasonWatchdogLostQuarantine));

        Check("W32 C1/C2 graceful exit suppresses fallback",
            WatchdogLeasePolicy.EvaluateOwnerState(lease with { GracefulExit = true }, now.AddMinutes(5), (_, _) => false).TriggerFallback == false);

        var candidates = new[]
        {
            new WatchdogCandidateProcess(10, "S-1-5-21-100-100-100-1001", @"C:\FirefoxPortable\firefox.exe"),
            new WatchdogCandidateProcess(11, "S-1-5-21-100-100-100-1001", @"C:\Program Files\Clash Verge\clash-verge.exe"),
            new WatchdogCandidateProcess(12, "S-1-5-21-100-100-100-1001", @"C:\Program Files\Clash Verge\verge-mihomo.exe"),
            new WatchdogCandidateProcess(13, "S-1-5-21-999-999-999-1002", @"C:\FirefoxPortable\firefox.exe"),
            new WatchdogCandidateProcess(14, "S-1-5-21-100-100-100-1001", @"C:\Tools\git.exe")
        };
        var targets = WatchdogLeasePolicy.SelectCloseFallbackTargets(candidates, lease.OwnerSid, lease.ProtectedPaths);
        Check("W32 C1/C2 close fallback filters strictly by UserSid + ProtectedPaths",
            targets.Select(t => t.Pid).SequenceEqual([10]));

        Check("W32 C1/C2 reports fallback shutdown reason even when GracefulExit=true",
            WatchdogLeasePolicy.ShouldReportPreviousShutdown(lease with { GracefulExit = true, ShutdownReason = WatchdogLeasePolicy.ReasonBuiltinStopFallback }));
        Check("W32 C1/C2 skips reporting clean graceful exit",
            !WatchdogLeasePolicy.ShouldReportPreviousShutdown(lease with { GracefulExit = true, ShutdownReason = WatchdogLeasePolicy.ReasonGraceful })
            && !WatchdogLeasePolicy.ShouldReportPreviousShutdown(null));

        // W33: waking from sleep must not be judged as the peer being lost.
        var ttl = TimeSpan.FromSeconds(15);
        var guard = new WatchdogLeasePolicy.SuspendGuard();
        var t0 = now;
        var steadyOk = !guard.InGrace(t0, ttl) && !guard.InGrace(t0.AddSeconds(2), ttl) && !guard.InGrace(t0.AddSeconds(4), ttl);
        var resumed = t0.AddMinutes(30);
        var graceAfterResume = guard.InGrace(resumed, ttl) && guard.InGrace(resumed.AddSeconds(2), ttl) && guard.InGrace(resumed.AddSeconds(14), ttl);
        var judgedAgain = !guard.InGrace(resumed.AddSeconds(16), ttl);
        var clockBack = guard.InGrace(resumed.AddSeconds(10), ttl);
        Check("W33 SuspendGuard: steady loop judges normally", steadyOk);
        Check("W33 SuspendGuard: first TTL after a sleep gap is grace", graceAfterResume);
        Check("W33 SuspendGuard: judging resumes after the grace TTL", judgedAgain);
        Check("W33 SuspendGuard: clock moving backwards also starts grace", clockBack);
    }

    private static void TestW32IpAdviceAndNetCoffee()
    {
        var report = IpAdviceEvaluator.Evaluate("198.51.100.1", new IpAdviceSignals("hosting", "US", "AS14618", "Amazon AWS", true, true, 85), "test");
        Check("W32 C6a IpAdviceReport DisplayOnly=true and warns on hosting",
            report.DisplayOnly && report.IpType == "机房/数据中心" && report.RiskLevel == "高" && report.WarningText is not null);

        var judgeCfg = Bootstrap.CreateBuiltinDraft("");
        judgeCfg.Egress.AllowedCountries = ["US"];
        judgeCfg.Egress.AllowedAsns = ["AS14618"];
        var verdict = EgressPolicy.Judge(judgeCfg.Egress, "fixture", new EgressInfo("198.51.100.1", "US", "AS14618"), out _);
        Check("W32 C6a EgressPolicy.Judge does not fail on high-risk advice", verdict == EgressVerdict.Allowed);

        var t0 = DateTimeOffset.UtcNow;
        var currentTime = t0;
        var remoteCalls = 0;
        var client = new NetCoffeeClient(
            cacheTtl: TimeSpan.FromMinutes(10),
            minInterval: TimeSpan.FromSeconds(30),
            timeout: TimeSpan.FromSeconds(2),
            clock: () => currentTime,
            fetcherOverride: (_, _) =>
            {
                remoteCalls++;
                return Task.FromResult<string?>("""{"ip":"198.51.100.2","country":"JP","asn":"AS2516","org":"KDDI ISP","ip_type":"isp","risk_score":15}""");
            });

        var first = client.QueryAsync(7901, "198.51.100.2", "https://advice.example/{ip}", null).GetAwaiter().GetResult();
        var cached = client.QueryAsync(7901, "198.51.100.2", "https://advice.example/{ip}", null).GetAwaiter().GetResult();
        currentTime = currentTime.AddSeconds(5);
        var throttled = client.QueryAsync(7901, "198.51.100.3", "https://advice.example/{ip}", new EgressInfo("198.51.100.3", "SG", "AS45102")).GetAwaiter().GetResult();
        Check("W32 C6b NetCoffee cache and rate-limit work",
            remoteCalls == 1 && !first.FromCache && first.IpType == "住宅/家宽" && cached.FromCache && throttled.Source == "rate-limited");
    }

    private static void TestW32ExperimentsAndGate()
    {
        var cfg = Bootstrap.CreateBuiltinDraft("");
        var e1Fail = AppContainerWfpExperiment.Run(cfg, id => (id != "mcp", id == "mcp" ? "fail" : "ok"), elevatedOverride: true);
        var e2Fail = PerClientTimeZoneExperiment.Run(id => (id == "claude-code", true, id));
        var gateBlocked = new ExperimentSuiteReport(1, e1Fail, e2Fail);
        Check("W32 E3 blocks unlock when any E1 scenario or E2 client fails",
            !ExperimentStore.CanEnableAppContainerWfp(gateBlocked) && !ExperimentStore.CanEnablePerClientTimeZone(gateBlocked));

        var e1AllPass = AppContainerWfpExperiment.Run(cfg, _ => (true, "ok"), elevatedOverride: true);
        var e2AllPass = PerClientTimeZoneExperiment.Run(_ => (true, true, "ok"));
        var gateOpen = new ExperimentSuiteReport(1, e1AllPass, e2AllPass);
        Check("W32 E3 unlocks only when all scenarios/clients pass",
            e1AllPass.Scenarios.Count == 5 && ExperimentStore.CanEnableAppContainerWfp(gateOpen)
            && e2AllPass.Clients.Count == 3 && ExperimentStore.CanEnablePerClientTimeZone(gateOpen));
    }

    private static void TestW32WebUiAndMainView()
    {
        Check("W32 WebUI contracts validate SetHostRoute",
            CommandSchema.ValidateArgs(UiCommandKind.SetHostRoute, new Dictionary<string, string> { ["host"] = "api.example.com", ["action"] = "reject" }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.SetHostRoute, new Dictionary<string, string> { ["host"] = "api.example.com", ["action"] = "tools" }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.SetHostRoute, new Dictionary<string, string> { ["host"] = "bad\nhost", ["action"] = "reject" }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.SetHostRoute, new Dictionary<string, string> { ["host"] = "api.example.com", ["action"] = "direct" }, out _));
        Check("W32 WebUI menu actions include newHosts",
            SessionSnapshot.MenuActions.Contains("newHosts"));

        var cfg = Bootstrap.CreateBuiltinDraft("");
        cfg.Traffic.HostRoutes = [new() { Host = "claude.ai", Action = "tools" }, new() { Host = "api.example.com", Action = "tools" }];
        var nhSnap = new NewHostsSnapshot("scope-1", 2, [
            new NewHostEntry("claude.ai", "aeg-protected-in", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 1, "snapshot", ["Firefox"], "claude", "scope-1"),
            new NewHostEntry("api.example.com", "aeg-protected-in", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 3, "snapshot", ["curl.exe"], "other", "scope-1")
        ], null);
        var nhView = MainViewBuilder.BuildNewHosts(cfg, nhSnap, "US-Node-01", new Dictionary<string, string> { ["api.example.com"] = "待关闭旧连接" });
        Check("W32 MainViewBuilder.BuildNewHosts surfaces locked/editable state",
            nhView.Items.Count == 2
            && !nhView.Items[0].Editable && nhView.Items[0].OverriddenByKnownList
            && nhView.Items[1].Editable && nhView.Items[1].EffectiveAction == "tools" && nhView.Items[1].ApplyStatus == "待关闭旧连接");

        var wdView = MainViewBuilder.BuildWatchdog(new WatchdogLeaseSummary(true, false, "警告", "l1", DateTimeOffset.UtcNow, null, WatchdogLeasePolicy.ReasonLauncherLostFallback, WatchdogLeasePolicy.FormatShutdownReason(WatchdogLeasePolicy.ReasonLauncherLostFallback)));
        var advView = MainViewBuilder.BuildIpAdvice(IpAdviceEvaluator.Evaluate("1.2.3.4", new IpAdviceSignals("isp", "US", "AS1", "Test ISP", false, false, 10), "test"));
        var expView = MainViewBuilder.BuildExperiments(new ExperimentSuiteReport(1, null, null));
        Check("W32 MainViewBuilder Watchdog/IpAdvice/Experiments",
            wdView.Active && !wdView.Healthy && advView.DisplayOnly && !expView.CanUnlockProductionToggles);
        Check("W32 GuardConfig default EncryptedNameservers includes 443 DoH fallback",
            cfg.Dns.EncryptedNameservers.Contains("https://223.5.5.5/dns-query")
            && cfg.Dns.EncryptedNameservers.All(RuntimeDnsConfig.IsEncrypted)
            && cfg.Dns.EncryptedNameservers.Any(e => Aeg.Core.Probe.DnsReachability.Endpoint(e).port == 443));
    }
}
