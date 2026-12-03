using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.Probe;
using Aeg.Core.Win;

namespace Aeg.Tests;

// W43 security fixes, group D. See artifacts/plan-v3/pkg/security-w43-spec.md.
internal static partial class Program
{
    private static void TestW43D()
    {
        var temp = Path.Combine(Path.GetTempPath(), "aeg-w43d-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try
        {
            W43D1MonitorFailures();
            W43D2LoopbackAndDesktop();
            W43D3BrowserPolicies();
            W43D4EgressRecord(temp);
            W43D5MaintenanceStreak();
            W43D6OrdinaryAppsDns();
            W43D7Masking();
            W43D8WatchdogIdentity();
            W43D9PurgeRemoved(temp);
            W43D10FullPaths();
        }
        finally { try { Directory.Delete(temp, true); } catch { } }
    }

    // ---------------------------------------------------------------- D1
    private static void W43D1MonitorFailures()
    {
        var config = new GuardConfig();
        config.Clash.Mode = "verge";
        using var controller = new GuardController(config, new AuditLog(memoryOnly: true));
        var messages = new List<string>();
        controller.Message += messages.Add;
        controller.TickRoundOverride = () => throw new IOException("boom");
        var before = controller.State;
        controller.Tick(); controller.Tick();
        Check("W43 D1 two failed rounds keep the state", controller.State == before && controller.MonitorNotice is null);
        controller.Tick();
        Check("W43 D1 third failed round degrades with a plain notice",
            controller.State == GuardState.Degraded && controller.MonitorNotice == GuardController.MonitorFailureNotice
            && controller.LastError == GuardController.MonitorFailureNotice && messages.Any(m => m.StartsWith(GuardController.MonitorFailureNotice, StringComparison.Ordinal))
            && !GuardController.MonitorFailureNotice.Contains("RT-", StringComparison.Ordinal));
        controller.Tick();
        Check("W43 D1 further failures never isolate", controller.State == GuardState.Degraded);
        controller.TickRoundOverride = () => false;
        controller.Tick();
        Check("W43 D1 a round that did not run does not clear", controller.MonitorNotice is not null);
        controller.TickRoundOverride = () => true;
        controller.Tick();
        Check("W43 D1 one good round clears the count", controller.MonitorNotice is null && controller.LastError is null);
        controller.TickRoundOverride = () => throw new IOException("boom");
        controller.Tick(); controller.Tick();
        Check("W43 D1 count restarted after recovery", controller.MonitorNotice is null);
        controller.StopMonitoring();
        controller.Tick();
        Check("W43 D1 stopping resets the count", controller.MonitorNotice is null);

        var poll = new GuardConfig();
        poll.Monitor.PollIntervalSec = 3600;
        var high = MonitorRunner.PollIntervalSec(poll);
        poll.Monitor.PollIntervalSec = 0;
        var low = MonitorRunner.PollIntervalSec(poll);
        poll.Monitor.PollIntervalSec = 5;
        Check("W43 D1 poll interval capped at 60s", high == 60 && low == 1 && MonitorRunner.PollIntervalSec(poll) == 5);
    }

    // ---------------------------------------------------------------- D2
    private static void W43D2LoopbackAndDesktop()
    {
        var now = DateTimeOffset.UtcNow;
        const string path = @"C:\fixture\protected.exe";
        var proxy = new IPEndPoint(IPAddress.Loopback, 31000);
        var mcp = new IPEndPoint(IPAddress.Loopback, 31500);
        OwnedConnection C(IPEndPoint remote, int port = 30000) => new(AddressFamily.InterNetwork, ProtocolType.Tcp,
            new(IPAddress.Loopback, port), remote, 100, 123, path, TcpState.Established);
        var paths = new[] { path };
        var entries = new[] { new ProxyEntry(@"C:\fixture\proxy.exe", proxy, 200) };

        var watch = new LoopbackProxyWatch();
        var first = watch.Tick(now, [C(proxy)], entries, paths);
        Check("W43 D2 a new connection to another proxy only degrades", MonitorRunner.EvaluateLoopback(first) is { Ok: false, IsViolation: false });
        var at19 = watch.Tick(now.AddSeconds(19), [C(proxy)], entries, paths);
        Check("W43 D2 under 20 seconds still only degrades", at19.PersistentKnown == 0 && !MonitorRunner.EvaluateLoopback(at19).IsViolation);
        var at20 = watch.Tick(now.AddSeconds(20), [C(proxy)], entries, paths);
        Check("W43 D2 one connection held 20 seconds isolates", at20.PersistentKnown == 1 && MonitorRunner.EvaluateLoopback(at20).IsViolation);
        var at90 = watch.Tick(now.AddSeconds(90), [C(proxy)], entries, paths);
        Check("W43 D2 still isolating after the one-minute window expired", at90.KnownInLastMinute == 0 && MonitorRunner.EvaluateLoopback(at90).IsViolation);
        var failed = watch.Failed(now.AddSeconds(91));
        Check("W43 D2 failed observation never isolates", !MonitorRunner.EvaluateLoopback(failed).IsViolation);
        var gone = watch.Tick(now.AddSeconds(92), [], entries, paths);
        Check("W43 D2 closed connection stops counting", gone.PersistentKnown == 0);
        var back = watch.Tick(now.AddSeconds(93), [C(proxy)], entries, paths);
        Check("W43 D2 reconnect starts a new clock", back.PersistentKnown == 0);

        var local = new LoopbackProxyWatch();
        local.Tick(now, [C(mcp)], entries, paths);
        var mcpLong = local.Tick(now.AddSeconds(300), [C(mcp)], entries, paths);
        Check("W43 D2 long connection to an unknown local port (MCP) is left alone",
            mcpLong.PersistentKnown == 0 && MonitorRunner.EvaluateLoopback(mcpLong) is { Ok: true, IsViolation: false });

        var reused = new LoopbackProxyWatch();
        reused.Tick(now, [C(proxy)], entries, paths);
        var otherInstance = reused.Tick(now.AddSeconds(30), [C(proxy) with { StartTimeUtcTicks = 999 }], entries, paths);
        Check("W43 D2 a new process instance on the same tuple is a new connection", otherInstance.PersistentKnown == 0);
        Check("W43 D2 clock stepping back does not count as old", new Func<bool>(() =>
        {
            var w = new LoopbackProxyWatch();
            w.Tick(now, [C(proxy)], entries, paths);
            return w.Tick(now.AddSeconds(-100), [C(proxy)], entries, paths).PersistentKnown == 0;
        })());

        const string desktop = @"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__abc\app\Claude.exe";
        bool Unprotected(string cmd) => ClaudeProcessDiscovery.IsUnprotected(desktop, cmd, 7901);
        const string ours = "\"" + desktop + "\" --proxy-server=http://127.0.0.1:7901 --force-webrtc-ip-handling-policy=disable_non_proxied_udp";
        Check("W43 D2 Aegis launch arguments count as protected", !Unprotected(ours) && !Unprotected("\"" + desktop + "\" " + AppLauncher.DesktopProxyArguments(7901)));
        Check("W43 D2 proxy-defeating switches mark Desktop unprotected",
            Unprotected(ours + " --no-proxy-server") && Unprotected(ours + " --proxy-bypass-list=*") && Unprotected(ours + " --proxy-bypass-list *")
            && Unprotected(ours + " --proxy-pac-url=http://127.0.0.1/x.pac") && Unprotected(ours + " --proxy-auto-detect")
            && Unprotected(ours + " \"--proxy-bypass-list=<-loopback>\"") && Unprotected(ours + " --PROXY-AUTO-DETECT"));
        Check("W43 D2 single-dash and slash switch prefixes count too",
            Unprotected(ours + " -no-proxy-server") && Unprotected(ours + " /proxy-auto-detect") && Unprotected(ours + " -proxy-server=http://127.0.0.1:7897"));
        Check("W43 D2 a second proxy-server overrides ours", Unprotected(ours + " --proxy-server=http://127.0.0.1:7897") && Unprotected(ours + " --proxy-server=socks5://127.0.0.1:7901"));
        Check("W43 D2 look-alike text is not a switch", !Unprotected(ours + " --user-data-dir=C:\\x--no-proxy-server") && !Unprotected(ours + " --proxy-bypass-listx"));
        Check("W43 D2 renderer children are not judged", !ClaudeProcessDiscovery.IsUnprotected(desktop, "Claude.exe --type=renderer --no-proxy-server", 7901));
    }

    // ---------------------------------------------------------------- D3
    /// <summary>BuildPoliciesJson as 1.0.0 shipped it (copied from the unmodified baseline).</summary>
    private static string W43DPolicies100(int listenerPort, bool? privateMode = null, bool skipTermsOfUse = false)
    {
        var policies = new
        {
            policies = new Dictionary<string, object?>
            {
                ["Proxy"] = new { Mode = "manual", HTTPProxy = $"127.0.0.1:{listenerPort}", UseHTTPProxyForAllProtocols = true, UseProxyForDNS = true, Locked = true },
                ["DNSOverHTTPS"] = new { Enabled = false, Locked = true },
                ["Preferences"] = new Dictionary<string, object>
                {
                    ["media.peerconnection.enabled"] = new { Value = false, Status = "locked" },
                    ["network.dns.disablePrefetch"] = new { Value = true, Status = "locked" },
                    ["network.prefetch-next"] = new { Value = false, Status = "locked" },
                    ["network.http.speculative-parallel-limit"] = new { Value = 0, Status = "locked" },
                    ["network.captive-portal-service.enabled"] = new { Value = false, Status = "locked" },
                    ["network.connectivity-service.enabled"] = new { Value = false, Status = "locked" },
                    ["dom.push.enabled"] = new { Value = false, Status = "locked" },
                    ["privacy.fingerprintingProtection"] = new { Value = true, Status = "locked" },
                    ["privacy.globalprivacycontrol.enabled"] = new { Value = true, Status = "locked" },
                    ["app.normandy.enabled"] = new { Value = false, Status = "locked" },
                    ["app.normandy.api_url"] = new { Value = "", Status = "locked" },
                    ["app.shield.optoutstudies.enabled"] = new { Value = false, Status = "locked" },
                    ["app.update.auto"] = new { Value = false, Status = "locked" },
                    ["app.update.enabled"] = new { Value = false, Status = "locked" },
                    ["app.update.service.enabled"] = new { Value = false, Status = "locked" },
                    ["browser.safebrowsing.downloads.enabled"] = new { Value = false, Status = "locked" },
                    ["browser.safebrowsing.downloads.remote.enabled"] = new { Value = false, Status = "locked" },
                    ["browser.safebrowsing.phishing.enabled"] = new { Value = false, Status = "locked" },
                    ["browser.safebrowsing.malware.enabled"] = new { Value = false, Status = "locked" },
                    ["browser.safebrowsing.provider.google4.updateURL"] = new { Value = "", Status = "locked" },
                    ["browser.safebrowsing.provider.google4.gethashURL"] = new { Value = "", Status = "locked" },
                    ["browser.safebrowsing.provider.mozilla.updateURL"] = new { Value = "", Status = "locked" },
                    ["browser.safebrowsing.provider.mozilla.gethashURL"] = new { Value = "", Status = "locked" },
                    ["extensions.update.enabled"] = new { Value = false, Status = "locked" },
                    ["extensions.systemAddon.update.enabled"] = new { Value = false, Status = "locked" },
                    ["extensions.getAddons.cache.enabled"] = new { Value = false, Status = "locked" },
                    ["media.gmp-gmpopenh264.enabled"] = new { Value = false, Status = "locked" },
                    ["media.gmp-manager.url"] = new { Value = "", Status = "locked" },
                    ["media.gmp-provider.enabled"] = new { Value = false, Status = "locked" },
                    ["datareporting.policy.dataSubmissionEnabled"] = new { Value = false, Status = "locked" },
                    ["datareporting.healthreport.uploadEnabled"] = new { Value = false, Status = "locked" },
                    ["toolkit.telemetry.enabled"] = new { Value = false, Status = "locked" },
                    ["toolkit.telemetry.unified"] = new { Value = false, Status = "locked" },
                    ["toolkit.telemetry.server"] = new { Value = "", Status = "locked" }
                },
                ["DisableTelemetry"] = true,
                ["DisableFirefoxStudies"] = true,
                ["DisablePocket"] = true,
                ["DisableAppUpdate"] = true,
                ["DisableSystemAddonUpdate"] = true,
                ["DisableFirefoxAccounts"] = true,
                ["Homepage"] = new { URL = "https://claude.ai", Locked = true, StartPage = "homepage" },
                ["OverrideFirstRunPage"] = "",
                ["OverridePostUpdatePage"] = "",
                ["DontCheckDefaultBrowser"] = true,
                ["NewTabPage"] = false,
                ["ExtensionSettings"] = new Dictionary<string, object> { ["*"] = new { installation_mode = "blocked" } }
            }
        };
        if (privateMode ?? true)
            ((Dictionary<string, object>)policies.policies["Preferences"]!)["browser.privatebrowsing.autostart"] = new { Value = true, Status = "locked" };
        if (skipTermsOfUse) policies.policies["SkipTermsOfUse"] = true;
        return JsonSerializer.Serialize(policies, new JsonSerializerOptions { WriteIndented = true });
    }

    private static void W43D3BrowserPolicies()
    {
        var combos = new[] { (true, false), (false, false), (true, true), (false, true) };
        Check("W43 D3 a 1.0.0 policies.json is Outdated (rewrite, no isolation), never Differs",
            combos.All(c => BrowserManager.ComparePolicies(W43DPolicies100(7901, c.Item1, c.Item2), BrowserManager.BuildPoliciesJson(7901, c.Item1, c.Item2)) == BrowserManager.PolicyState.Outdated));
        Check("W43 D3 current policies match themselves", BrowserManager.ComparePolicies(BrowserManager.BuildPoliciesJson(7901), BrowserManager.BuildPoliciesJson(7901)) == BrowserManager.PolicyState.Matches);

        var current = JsonNode.Parse(BrowserManager.BuildPoliciesJson(7901))!["policies"]!.AsObject();
        var legacy = JsonNode.Parse(W43DPolicies100(7901))!["policies"]!.AsObject();
        Check("W43 D3 the Proxy object is exactly what 1.0.0 wrote", JsonNode.DeepEquals(current["Proxy"], legacy["Proxy"]));
        var prefs = current["Preferences"]!.AsObject();
        Check("W43 D3 bypass prefs locked to safe values",
            prefs["network.proxy.no_proxies_on"]?["Value"]?.GetValue<string>() == "" && prefs["network.proxy.no_proxies_on"]?["Status"]?.GetValue<string>() == "locked"
            && prefs["network.proxy.failover_direct"]?["Value"]?.GetValue<bool>() == false && prefs["network.proxy.failover_direct"]?["Status"]?.GetValue<string>() == "locked"
            && prefs["network.proxy.allow_bypass"]?["Value"]?.GetValue<bool>() == false && prefs["network.proxy.allow_bypass"]?["Status"]?.GetValue<string>() == "locked"
            && current["BlockAboutConfig"]?.GetValue<bool>() == true);
        var added = current.Select(p => p.Key).Where(k => k != "Preferences").Except(legacy.Select(p => p.Key)).Select(k => k)
            .Concat(prefs.Select(p => p.Key).Except(legacy["Preferences"]!.AsObject().Select(p => p.Key)).Select(k => "Preferences/" + k)).ToList();
        Check("W43 D3 every new setting is on the AddedPolicySettings list", added.Count == 7 && added.All(BrowserManager.AddedPolicySettings.Contains));

        string Edit(string json, Action<JsonObject> change) { var root = JsonNode.Parse(json)!.AsObject(); change(root["policies"]!.AsObject()); return root.ToJsonString(); }
        var expected = BrowserManager.BuildPoliciesJson(7901);
        Check("W43 D3 an exception list on a 1.0.0 file is tampering",
            BrowserManager.ComparePolicies(Edit(W43DPolicies100(7901), p => p["Preferences"]!.AsObject()["network.proxy.no_proxies_on"] = JsonNode.Parse("{\"Value\":\"claude.ai\",\"Status\":\"locked\"}")), expected) == BrowserManager.PolicyState.Differs);
        Check("W43 D3 direct failover switched on is tampering",
            BrowserManager.ComparePolicies(Edit(expected, p => p["Preferences"]!["network.proxy.failover_direct"]!["Value"] = true), expected) == BrowserManager.PolicyState.Differs);
        Check("W43 D3 about:config unblocked is tampering",
            BrowserManager.ComparePolicies(Edit(expected, p => p["BlockAboutConfig"] = false), expected) == BrowserManager.PolicyState.Differs);
        Check("W43 D3 an emptied Proxy object is still tampering",
            BrowserManager.ComparePolicies(Edit(W43DPolicies100(7901), p => p["Proxy"] = new JsonObject()), expected) == BrowserManager.PolicyState.Differs);

        var script = BrowserManager.ScriptWithValues("Write-Output $path\n", ["path", "root"]);
        Check("W43 D3 script values come from the spec file, script text stays ASCII",
            script.StartsWith("param([string]$SpecPath)", StringComparison.Ordinal) && script.All(ch => ch < 128)
            && script.Contains("$path = ", StringComparison.Ordinal) && script.Contains("$root = ", StringComparison.Ordinal));
        var threw = false;
        try { BrowserManager.ScriptWithValues("", ["pa'th"]); } catch (ArgumentException) { threw = true; }
        Check("W43 D3 value names must be plain letters", threw);

        Check("W43 D3 Mozilla signer: exact CN accepted",
            BrowserManager.IsMozillaSigner(new X500DistinguishedName("CN=Mozilla Corporation, OU=Firefox Engineering Operations, O=Mozilla Corporation, L=San Francisco, S=California, C=US")));
        Check("W43 D3 Mozilla signer: look-alikes refused",
            !BrowserManager.IsMozillaSigner(new X500DistinguishedName("CN=Mozilla Corporation Ltd, O=Mozilla Corporation, C=US"))
            && !BrowserManager.IsMozillaSigner(new X500DistinguishedName("CN=Example Signer, O=Mozilla Corporation, C=US"))
            && !BrowserManager.IsMozillaSigner(new X500DistinguishedName("CN=Example Signer, OU=Mozilla Corporation, C=US"))
            && !BrowserManager.IsMozillaSigner(new X500DistinguishedName("CN=mozilla corporation, C=US"))
            && !BrowserManager.IsMozillaSigner(new X500DistinguishedName("CN=Mozilla Corporation, CN=Example, C=US"))
            && !BrowserManager.IsMozillaSigner(new X500DistinguishedName("O=Mozilla Corporation, C=US")));
    }

    // ---------------------------------------------------------------- D4
    private static void W43D4EgressRecord(string temp)
    {
        static byte[] Same(byte[] b) => b.ToArray();
        var recordPath = Path.Combine(temp, "egress-pass.json");
        var record = new EgressPassRecord(recordPath, Same, Same);
        var config = new GuardConfig();
        config.Egress.AllowedAsns.Add("AS64500");
        config.Egress.AllowedCountries.Add("US");
        var ctx = new PreflightContext { Config = config, Facts = default, IncludeProbe = true };

        var unknownFirst = Preflight.CheckEgressProbe(ctx, () => 1, () => new EgressInfo("192.0.2.10", null, null), record);
        Check("W43 D4 no record + no labels: cannot confirm, blocks, not a leak",
            unknownFirst.Status == CheckStatus.Unverified && unknownFirst.BlocksLaunch && !unknownFirst.Leak && unknownFirst.Detail == Preflight.EgressUnconfirmedDetail);
        var pass = Preflight.CheckEgressProbe(ctx, () => 1, () => new EgressInfo("192.0.2.10", "US", "AS64500"), record);
        Check("W43 D4 a passing exit is remembered, only as a hash",
            pass.Status == CheckStatus.Pass && File.Exists(recordPath) && !File.ReadAllText(recordPath).Contains("192.0.2", StringComparison.Ordinal));
        var same = Preflight.CheckEgressProbe(ctx, () => 1, () => new EgressInfo("192.0.2.10", null, null), record);
        Check("W43 D4 same exit + lookup outage passes", same.Status == CheckStatus.Pass && !same.BlocksLaunch);
        var changed = Preflight.CheckEgressProbe(ctx, () => 1, () => new EgressInfo("192.0.2.11", null, null), record);
        Check("W43 D4 changed exit + lookup outage cannot confirm", changed.Status == CheckStatus.Unverified && changed.BlocksLaunch && !changed.Leak);
        var outcome = new PreflightOutcome([changed], [], null, null);
        Check("W43 D4 lookup outage offers a recheck, never an automatic node switch",
            Remediation.For(changed, config, outcome).Select(r => r.Kind).SequenceEqual([RemedyKind.Recheck])
            && LaunchFlow.AutoFixes(Remediation.ForOutcome(outcome, config), false).Count == 0 &&!LaunchFlow.ProblemTitle(changed).Contains("PF-", StringComparison.Ordinal));
        var rejected = Preflight.CheckEgressProbe(ctx, () => 1, () => new EgressInfo("192.0.2.10", "JP", "AS64501"), record);
        Check("W43 D4 a known IP with wrong labels is still rejected", rejected.Status == CheckStatus.Fail && rejected.Leak);
        Check("W43 D4 the record survives a rejection of the same IP", record.Matches(config.Egress, "192.0.2.10"));

        var otherRule = new GuardConfig();
        otherRule.Egress.AllowedAsns.Add("AS64500");
        otherRule.Egress.AllowedCountries.Add("JP");
        Check("W43 D4 a record does not carry over to another rule", !record.Matches(otherRule.Egress, "192.0.2.10") && record.Matches(config.Egress, " 192.0.2.10 "));
        Check("W43 D4 another salt / user cannot match", !new EgressPassRecord(recordPath, Same, _ => new byte[32]).Matches(config.Egress, "192.0.2.10"));
        File.WriteAllText(recordPath, "{broken");
        Check("W43 D4 a broken record matches nothing", !record.Matches(config.Egress, "192.0.2.10"));
        var injected = Preflight.CheckEgressProbe(ctx, () => 1, () => new EgressInfo("192.0.2.10", null, null));
        Check("W43 D4 injected probes without a record never use the real one", injected.Status == CheckStatus.Unverified);

        var monitorRecord = new EgressPassRecord(Path.Combine(temp, "rt06.json"), Same, Same);
        var rtUnknown = MonitorRunner.JudgeProbe(config, new EgressInfo("198.51.100.1", null, null), monitorRecord);
        Check("W43 D4 RT-06 lookup outage without record degrades, never isolates", rtUnknown is { Ok: false, IsViolation: false });
        var rtPass = MonitorRunner.JudgeProbe(config, new EgressInfo("198.51.100.1", "US", "AS64500"), monitorRecord);
        var rtSame = MonitorRunner.JudgeProbe(config, new EgressInfo("198.51.100.1", null, null), monitorRecord);
        var rtChanged = MonitorRunner.JudgeProbe(config, new EgressInfo("198.51.100.2", null, null), monitorRecord);
        var rtBad = MonitorRunner.JudgeProbe(config, new EgressInfo("198.51.100.2", "JP", "AS64501"), monitorRecord);
        Check("W43 D4 RT-06 same exit passes, changed exit degrades, wrong exit isolates",
            rtPass.Ok && rtSame.Ok && rtChanged is { Ok: false, IsViolation: false } && rtBad.IsViolation);
        var confirmedIp = new GuardConfig();
        Check("W43 D4 confirmed-IP mode is unchanged (no record written)",
            MonitorRunner.JudgeProbe(confirmedIp, new EgressInfo("198.51.100.3", null, null), new EgressPassRecord(Path.Combine(temp, "none.json"), Same, Same)).IsViolation
            && !File.Exists(Path.Combine(temp, "none.json")));

        var watch = new RuntimeConfigWatch();
        var t = new DateTime(2026, 11, 17, 0, 0, 0, DateTimeKind.Utc);
        var sequence = new[] { watch.Changed((t, 10)), watch.Changed((t, 10)), watch.Changed((t.AddSeconds(5), 12)), watch.Changed((t.AddSeconds(5), 12)), watch.Changed((t.AddSeconds(5), 12)), watch.Changed(null) };
        Check("W43 D4 runtime config change fires once, after it held for one tick", sequence.SequenceEqual([false, false, false, true, false, false]));
        var jitter = new RuntimeConfigWatch();
        jitter.Changed((t, 10)); jitter.Changed((t.AddSeconds(1), 11));
        Check("W43 D4 a change that reverted does not fire", !jitter.Changed((t, 10)) && !jitter.Changed((t, 10)));
        var stampFile = Path.Combine(temp, "runtime.yaml");
        File.WriteAllText(stampFile, "a");
        Check("W43 D4 runtime stamp reads the file, missing file gives none",
            MonitorRunner.RuntimeStamp(stampFile) is { Length: 1 } && MonitorRunner.RuntimeStamp(Path.Combine(temp, "missing.yaml")) is null && MonitorRunner.RuntimeStamp(null) is null);
    }

    // ---------------------------------------------------------------- D5
    private static void W43D5MaintenanceStreak()
    {
        var s = new MaintenanceWindow.MaintenanceStreak();
        var t0 = DateTimeOffset.UtcNow;
        var honoured = true;
        for (var sec = 0; sec <= 300; sec += 5) honoured &= s.Accept(true, t0.AddSeconds(sec));
        Check("W43 D5 five minutes of maintenance are honoured", honoured && !s.Exhausted);
        Check("W43 D5 past five minutes the marker is ignored", !s.Accept(true, t0.AddSeconds(305)) && s.Exhausted);
        var renewed = false;
        for (var sec = 310; sec <= 400; sec += 5) renewed |= s.Accept(true, t0.AddSeconds(sec));
        Check("W43 D5 rewriting the marker does not renew it", !renewed && s.Exhausted);
        Check("W43 D5 gaps under a minute do not reset", !s.Accept(false, t0.AddSeconds(430)) && !s.Accept(true, t0.AddSeconds(455)));
        Check("W43 D5 a minute without the marker resets", !s.Accept(false, t0.AddSeconds(500)) && s.Accept(true, t0.AddSeconds(520)) && !s.Exhausted);

        var gaps = new MaintenanceWindow.MaintenanceStreak();
        var all = true;
        for (var sec = 0; sec < 400; sec += 50) { all &= gaps.Accept(true, t0.AddSeconds(sec)); gaps.Accept(false, t0.AddSeconds(sec + 30)); }
        Check("W43 D5 on-off rewriting with short pauses is one stretch", !all && gaps.Exhausted);

        var separate = new MaintenanceWindow.MaintenanceStreak();
        var ok = separate.Accept(true, t0) && separate.Accept(true, t0.AddSeconds(120));
        separate.Accept(false, t0.AddSeconds(130));
        ok &= separate.Accept(true, t0.AddSeconds(200)) && separate.Accept(true, t0.AddSeconds(320));
        Check("W43 D5 two operations a minute apart are separate stretches", ok && !separate.Exhausted);
        Check("W43 D5 no marker is never maintenance", !new MaintenanceWindow.MaintenanceStreak().Accept(false, t0));
        Check("W43 D5 the cap is 5 minutes / 60 seconds", MaintenanceWindow.MaxContinuous == TimeSpan.FromMinutes(5) && MaintenanceWindow.QuietToReset == TimeSpan.FromSeconds(60));
    }

    // ---------------------------------------------------------------- D6
    private static void W43D6OrdinaryAppsDns()
    {
        var config = new GuardConfig();
        config.Clash.Mode = "verge";
        var ctx = new PreflightContext { Config = config, Facts = default };
        var asked = new List<string>();
        IPAddress[]? Resolve(string host) { asked.Add(host); return Array.Empty<IPAddress>(); }
        var skipped = Preflight.CheckOrdinaryAppsBlocked(ctx, systemDnsProtected: false, resolve: Resolve);
        Check("W43 D6 no system DNS query while the protection is unconfirmed", asked.Count == 0 && skipped.BlocksLaunch && !skipped.Leak
            && skipped.Evidence.Any(e => e.Contains("skipped", StringComparison.Ordinal)));
        Preflight.CheckOrdinaryAppsBlocked(ctx, systemDnsProtected: true, resolve: Resolve);
        Check("W43 D6 the query runs once the protection is confirmed", asked.Count == config.Dns.BlockedDomains().Count && asked.Count > 0);
        IPAddress[]? Leaky(string host) => [IPAddress.Parse("192.0.2.1")];
        Check("W43 D6 a resolvable Claude domain is still a leak", Preflight.CheckOrdinaryAppsBlocked(ctx, true, Leaky).Leak);
        var unverified = new CheckResult { Id = "PF-25", Title = "t", Status = CheckStatus.Unverified, Detail = Preflight.OrdinaryAppsDnsUnconfirmedDetail };
        Check("W43 D6 plain wording for the unconfirmed case", !LaunchFlow.ProblemTitle(unverified).Contains("NRPT", StringComparison.Ordinal)
            && !Preflight.OrdinaryAppsDnsUnconfirmedDetail.Contains("NRPT", StringComparison.Ordinal) && !Preflight.OrdinaryAppsDnsUnconfirmedDetail.Contains("PF-", StringComparison.Ordinal));
    }

    // ---------------------------------------------------------------- D7
    private static void W43D7Masking()
    {
        var text = "exit 198.51.100.77, v6 2001:db8::1 and [2001:db8:0:0:0:0:0:2]:443, mapped ::ffff:203.0.113.5, link fe80::1%12, "
                   + "loop 127.0.0.1:7901 [::1]:7901, dns tls://1.1.1.1:853, at 22:00:00 on 2026-11-17T12:34:56+08:00, end 203.0.113.9.";
        var masked = StatusReport.MaskIps(text);
        Check("W43 D7 every IPv4 / IPv6 masked whole",
            !masked.Contains("198.51", StringComparison.Ordinal) && !masked.Contains("2001:db8", StringComparison.Ordinal) && !masked.Contains("203.0.113", StringComparison.Ordinal)
            && !masked.Contains("fe80", StringComparison.Ordinal) && !masked.Contains("1.1.1.1", StringComparison.Ordinal) && !masked.Contains(".*.*", StringComparison.Ordinal));
        Check("W43 D7 loopback and clock times kept",
            masked.Contains("127.0.0.1:7901", StringComparison.Ordinal) && masked.Contains("[::1]:7901", StringComparison.Ordinal)
            && masked.Contains("22:00:00", StringComparison.Ordinal) && masked.Contains("12:34:56+08:00", StringComparison.Ordinal) && masked.EndsWith("end <ip>.", StringComparison.Ordinal));
        Check("W43 D7 status report and help text mask the same way", masked == HelpInfo.ScrubIps(text) && HelpInfo.Scrub(text).Contains("[::1]:7901", StringComparison.Ordinal)
            && !HelpInfo.Scrub(text).Contains("198.51", StringComparison.Ordinal));
        var report = StatusReport.Build(new StatusReport.Input(DateTimeOffset.Now, new GuardConfig(), GuardState.Running, "运行中", null, null, false,
            ["[12:00:00] observed 198.51.100.8 and 2001:db8::8"]));
        Check("W43 D7 status report carries no address", !report.Contains("198.51", StringComparison.Ordinal) && !report.Contains("2001:db8", StringComparison.Ordinal) && report.Contains("[12:00:00]", StringComparison.Ordinal));
    }

    // ---------------------------------------------------------------- D8
    private static void W43D8WatchdogIdentity()
    {
        var c = new WatchdogCandidateProcess(42, "S-1-5-21-1-1-1-1001", @"C:\Program Files\WindowsApps\Claude_1\app\Claude.exe", "Claude", 1234567);
        Check("W43 D8 same path and start time: same process", WatchdogRunner.IsSameProcess(c, @"c:\program files\windowsapps\claude_1\app\claude.exe", 1234567));
        Check("W43 D8 a reused pid is not the candidate",
            !WatchdogRunner.IsSameProcess(c, c.ExecutablePath, 1234568) && !WatchdogRunner.IsSameProcess(c, @"C:\Windows\explorer.exe", 1234567)
            && !WatchdogRunner.IsSameProcess(c, null, 1234567) && !WatchdogRunner.IsSameProcess(c, c.ExecutablePath, 0));
        Check("W43 D8 unknown start time is never killed", !WatchdogRunner.IsSameProcess(c with { StartTimeUtcTicks = 0 }, c.ExecutablePath, 0));
    }

    // ---------------------------------------------------------------- D9
    private static void W43D9PurgeRemoved(string temp)
    {
        var root = Path.Combine(temp, "accounts");
        var store = new AccountStore(root, Path.Combine(temp, "claimed-profile"));
        var now = DateTimeOffset.UtcNow;
        Check("W43 D9 nothing removed yet", store.PurgeRemoved(now) == 0);
        var removed = Path.Combine(root, "removed");
        string Entry(TimeSpan age, string? id = null)
        {
            var dir = Path.Combine(removed, (id ?? Guid.NewGuid().ToString()) + "-" + (now - age).ToUnixTimeMilliseconds());
            Directory.CreateDirectory(Path.Combine(dir, "sub"));
            File.WriteAllText(Path.Combine(dir, "prefs.js"), "x");
            File.WriteAllText(Path.Combine(dir, "sub", "cookies.sqlite"), "y");
            File.SetAttributes(Path.Combine(dir, "sub", "cookies.sqlite"), FileAttributes.ReadOnly);
            return dir;
        }
        var old = Entry(TimeSpan.FromDays(31));
        var recent = Entry(TimeSpan.FromDays(29));
        var foreign = Path.Combine(removed, "keep-me");
        Directory.CreateDirectory(foreign);
        var outside = Path.Combine(temp, "outside");
        Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "precious.txt"), "z");
        var linked = Entry(TimeSpan.FromDays(40));
        var junctionMade = false;
        try
        {
            using var mk = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
            { ArgumentList = { "/c", "mklink", "/J", Path.Combine(linked, "sub", "link"), outside }, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })!;
            mk.WaitForExit(10000);
            junctionMade = Directory.Exists(Path.Combine(linked, "sub", "link"))
                && (File.GetAttributes(Path.Combine(linked, "sub", "link")) & FileAttributes.ReparsePoint) != 0;
        }
        catch { }

        var purged = store.PurgeRemoved(now);
        Check("W43 D9 entries older than 30 days are deleted, newer ones and foreign names kept",
            !Directory.Exists(old) && Directory.Exists(recent) && Directory.Exists(foreign));
        if (junctionMade)
            Check("W43 D9 a link inside an entry is never followed", purged == 1 && File.Exists(Path.Combine(outside, "precious.txt")) && File.Exists(Path.Combine(linked, "prefs.js")));
        else
            Check("W43 D9 (junction could not be created here; plain purge counted)", purged >= 1 && File.Exists(Path.Combine(outside, "precious.txt")));
        Check("W43 D9 retention is 30 days", AccountStore.RemovedRetention == TimeSpan.FromDays(30) && store.PurgeRemoved(now.AddDays(-60)) == 0);
    }

    // ---------------------------------------------------------------- D10
    private static void W43D10FullPaths()
    {
        const string profile = @"C:\Users\Example";
        var native = AppLauncher.NativeCodePath(profile);
        var embedded = @"C:\Users\Example\AppData\Local\Claude-Data\x\claude-code\1.0\bin\claude.exe";
        var apps = new List<ResolvedApp> { new() { Id = "code", Kind = "claude-code", Executables = [embedded, native] } };
        Check("W43 D10 Claude Code starts from the resolved native path",
            AppLauncher.ConsoleCodePath(apps, profile, _ => true) == native && AppLauncher.ConsoleCodePath(null, profile, p => p == native) == native);
        Check("W43 D10 no native install: nothing to start (never a bare name, never Desktop's copy)",
            AppLauncher.ConsoleCodePath(apps, profile, p => p == embedded) is null && AppLauncher.ConsoleCodePath(null, profile, _ => false) is null
            && AppLauncher.ConsoleCodePath([new() { Id = "code", Kind = "claude-code", Executables = [embedded] }], profile, _ => true) is null);
        Check("W43 D10 cmd-unsafe paths refused", AppLauncher.IsCmdSafePath(native) && !AppLauncher.IsCmdSafePath(@"C:\Users\a%PATH%b\claude.exe") && !AppLauncher.IsCmdSafePath("claude.exe"));
        Check("W43 D10 cmd.exe from System32", Path.IsPathFullyQualified(AppLauncher.CmdExe)
            && AppLauncher.CmdExe.StartsWith(Environment.SystemDirectory, StringComparison.OrdinalIgnoreCase));
    }
}
