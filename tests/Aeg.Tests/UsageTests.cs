using System.Text;
using System.Text.Json;
using Aeg.Core.Clash;
using Aeg.Core.Monitor;
using Aeg.Core.Usage;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestUsage()
    {
        TestUsageLedger();
        TestUsageLedgerFiles();
        TestUsageClassification();
        TestClaudeCodeUsage();
        TestUsageProtocol();
        TestBrowserPolicyOutdated();
        TestLegacyUninstallManifest();
        TestStartupGuards();
        TestBrowserLanguage();
        TestAnthropicFirewallRule();
        TestModelPricing();
        TestLargeSubscriptionProfile();
        TestSetupCheckWording();
        TestW44();
        TestW45();
        TestW46();
        TestW47();
        TestW47Fixes();
        TestW48();
        TestW49();
        TestW50();
        TestW51();
        TestW52();
        TestW53();
        TestW54();
        TestW55();
        TestW58();
        TestW59();
        TestW60();
        TestW61();
        TestW62();
    }

    // 2026-11-17: a real provider profile (about 170 nodes, 31 groups that each list every node,
    // 3,500 rules) was rejected as "invalid" because the whole document counted against one limit.
    private static void TestLargeSubscriptionProfile()
    {
        var yaml = new StringBuilder("port: 7890\nmixed-port: 7893\nmode: Rule\ndns:\n    enable: true\n    listen: '0.0.0.0:1053'\nproxies:\n");
        for (var i = 0; i < 172; i++)
            yaml.Append("    - { name: 'line-").Append(i).Append("', type: anytls, server: n").Append(i)
                .Append(".example.com, port: 8443, password: p, client-fingerprint: chrome, udp: true, idle-session-check-interval: 30, idle-session-timeout: 30, sni: s.example.com, skip-cert-verify: false }\n");
        yaml.Append("proxy-groups:\n");
        for (var g = 0; g < 31; g++)
        {
            yaml.Append("    - { name: 'group-").Append(g).Append("', type: select, proxies: [");
            for (var i = 0; i < 172; i++) yaml.Append(i == 0 ? "" : ", ").Append("'line-").Append(i).Append('\'');
            yaml.Append("] }\n");
        }
        yaml.Append("rules:\n");
        for (var r = 0; r < 3500; r++) yaml.Append("    - 'DOMAIN-SUFFIX,site").Append(r).Append(".example,group-0'\n");
        SubscriptionNodes? parsed = null;
        try { parsed = ClashSubscription.Parse(yaml.ToString()); } catch { }
        Check("subscription: a full profile with thousands of rules and groups is read (only proxies count)",
            parsed is { Names.Count: 172, SkippedCount: 0 } && parsed.Names[0] == "line-0" && parsed.Names[171] == "line-171"
            && !parsed.ToYaml().Contains("rules") && !parsed.ToYaml().Contains("group-0"));

        bool Invalid(string text) { try { ClashSubscription.Parse(text); return false; } catch (InvalidDataException) { return true; } catch { return false; } }
        // Alias bomb aimed at the proxies list: still stopped by the expansion limit.
        var bomb = new StringBuilder("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for (var level = 1; level <= 6; level++)
            bomb.Append('a').Append(level).Append(": &a").Append(level).Append(" [").Append(string.Join(", ", Enumerable.Repeat("*a" + (level - 1), 10))).Append("]\n");
        bomb.Append("proxies: *a6\n");
        Check("subscription: an alias bomb in proxies is still rejected", Invalid(bomb.ToString()));
        // The same bomb outside proxies is never expanded, so it cannot cost anything.
        Check("subscription: an alias bomb elsewhere is ignored, the proxies are still read", !Invalid(bomb.ToString().Replace("proxies: *a6\n", "junk: *a6\nproxies:\n  - { name: one, type: ss, server: s.example.com, port: 1, cipher: aes-128-gcm, password: p }\n")));
        Check("subscription: an anchor defined outside proxies can be merged into a proxy",
            !Invalid("base: &base { type: ss, server: s.example.com, port: 1, cipher: aes-128-gcm, password: p }\nproxies:\n  - { <<: *base, name: one }\n"));
        Check("subscription: no proxies key, or not a mapping, is invalid", Invalid("rules:\n  - MATCH,DIRECT\n") && Invalid("- a\n- b\n") && Invalid("dHJvamFuOi8v"));
        var huge = new StringBuilder("proxies:\n  - { name: one, type: ss, server: s.example.com, port: 1, cipher: aes-128-gcm, password: p }\nrules:\n");
        for (var r = 0; r < ClashSubscription.MaxParsedNodes; r++) huge.Append("  - r\n");
        Check("subscription: a document with more nodes than the read limit is rejected", Invalid(huge.ToString()));
    }

    private static void TestSetupCheckWording()
    {
        var facts = new Aeg.Core.Install.DiscoveryFacts { X64 = true, WindowsVersion = "test", CoreVerified = true, EndpointSnapshotValid = true, DnsCandidateAvailable = true };
        var clean = Aeg.Core.Install.EnvironmentDiscovery.Evaluate(facts, "builtin");
        Aeg.Core.Install.DiscoveryItem Item(Aeg.Core.Install.DiscoveryReport report, string id) => report.Items.Single(i => i.Id == id);
        Check("setup check: nothing blocks on a normal computer; the other-proxy note is information, not a warning",
            !clean.HasBlock && Item(clean, "external").Level == Aeg.Core.Install.DiscoveryLevel.Info
            && clean.Items.Count(i => i.Level == Aeg.Core.Install.DiscoveryLevel.Warn) == 1 && Item(clean, "claude").Level == Aeg.Core.Install.DiscoveryLevel.Warn
            && Item(clean, "claude").Detail.Contains("不影响继续"));
        facts.ClaudeDesktop = true;
        Check("setup check: with Claude installed there is nothing to show",
            Aeg.Core.Install.EnvironmentDiscovery.Evaluate(facts, "builtin").Items.All(i => i.Level is Aeg.Core.Install.DiscoveryLevel.Ok or Aeg.Core.Install.DiscoveryLevel.Info));
        facts.PortConflicts.Add("端口 7901 正被 other.exe 占用");
        var ports = Aeg.Core.Install.EnvironmentDiscovery.Evaluate(facts, "builtin");
        Check("setup check: a port conflict says which program and what to do",
            ports.HasBlock && Item(ports, "ports").Detail.Contains("other.exe") && Item(ports, "ports").Detail.Contains("重新检查"));
        facts.PortConflicts.Clear(); facts.DnsCandidateAvailable = false;
        var dns = Aeg.Core.Install.EnvironmentDiscovery.Evaluate(facts, "builtin");
        Check("setup check: an occupied DNS port explains the usual cause", dns.HasBlock && Item(dns, "dns").Detail.Contains("53") && Item(dns, "dns").Detail.Contains("重新检查"));
        facts.DnsCandidateAvailable = true; facts.EndpointSnapshotValid = false;
        var blind = Aeg.Core.Install.EnvironmentDiscovery.Evaluate(facts, "builtin");
        Check("setup check: an unreadable port list is one block, not two",
            blind.Items.Count(i => i.Level == Aeg.Core.Install.DiscoveryLevel.Block) == 1 && Item(blind, "ports").Level == Aeg.Core.Install.DiscoveryLevel.Block);
        facts.EndpointSnapshotValid = true; facts.CoreVerified = false; facts.X64 = false;
        var all = Aeg.Core.Install.EnvironmentDiscovery.Evaluate(facts, "builtin");
        Check("setup check: no internal terms in what the person reads",
            all.Items.Concat(dns.Items).Concat(ports.Items).Concat(blind.Items).Concat(clean.Items)
                .All(i => !new[] { "候选", "摘要", "快照", "守护", "受管", "内核", "PID", "InterNetwork" }.Any(term => (i.Title + i.Detail).Contains(term))));
        var wizard = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "webui", "assets", "js", "wizard.js"));
        Check("setup check page: no unconditional fix button, and a blocked check offers 重新检查",
            !wizard.Contains("|| '处理'") && wizard.Contains("label = '重新检查'") && wizard.Contains("if (fixLabel) {"));
    }

    private static void TestModelPricing()
    {
        // Prices as published on 2026-11-17 (ModelPricing.AsOf).
        Check("pricing: Opus 5.5 message (1h cache write, 0.05x cache read)",
            ModelPricing.Cost("claude-opus-5-5", 150, 61_000, 0, 153_100, 54_900_000) == 13.4254m);
        Check("pricing: Fable 5.2 message (0.025x cache read)",
            ModelPricing.Cost("claude-fable-5-2", 274, 2_900, 0, 569_000, 35_300_000) == (274 * 8m + 2_900 * 40m + 569_000 * 16m + 35_300_000 * 0.2m) / 1_000_000m);
        Check("pricing: 5-minute writes cost 1.25x input",
            ModelPricing.Cost("claude-opus-5-5", 0, 0, 1_000_000, 0, 0) == 5m && ModelPricing.Cost("claude-opus-5-5", 0, 0, 0, 1_000_000, 0) == 8m);
        Check("pricing: fast mode rates, with cache multipliers on top",
            ModelPricing.Cost("claude-opus-5-5", 1_000_000, 1_000_000, 0, 0, 1_000_000, "fast") == 8m + 40m + 0.4m
            && ModelPricing.Cost("claude-fable-5-2", 1_000_000, 0, 0, 0, 0, "fast") == 16m
            && ModelPricing.Cost("claude-sonnet-5-5", 1_000_000, 0, 0, 0, 0, "fast") == 2m);
        Check("pricing: US-only inference is 1.1x on 4.6 and later, not before",
            ModelPricing.Cost("claude-opus-5-5", 1_000_000, 0, 0, 0, 0, "standard", "us") == 4.4m
            && ModelPricing.Cost("claude-haiku-4-5", 1_000_000, 0, 0, 0, 0, null, "us") == 1m
            && ModelPricing.Cost("claude-opus-5-5", 1_000_000, 0, 0, 0, 0, null, "global") == 4m);
        Check("pricing: Haiku 5.5 switches to the higher price above 100,000 prompt tokens",
            ModelPricing.Cost("claude-haiku-5-5", 100_000, 1_000_000, 0, 0, 0) == 0.01m + 0.5m
            && ModelPricing.Cost("claude-haiku-5-5", 1, 1_000_000, 0, 0, 100_000) == (1 * 0.5m + 100_000 * 0.05m) / 1_000_000m + 2.5m);
        Check("pricing: dated ids and the [1m] marker resolve; a newer unknown version is not guessed",
            ModelPricing.Find("claude-haiku-4-5-20251001") is { Input: 1m } && ModelPricing.Find("claude-opus-4-5-20251101") is { Input: 5m }
            && ModelPricing.Find("claude-opus-4-20250514") is { Input: 15m } && ModelPricing.Find("claude-sonnet-4-5[1m]") is { Input: 3m }
            && ModelPricing.Find("claude-opus-5-6") is null && ModelPricing.Find("claude-opus-9") is null && ModelPricing.Find("gpt-4") is null
            && ModelPricing.Find("") is null && ModelPricing.Cost("claude-opus-5-6", 1, 1, 1, 1, 1) is null);

        var usage = new ClaudeCodeUsage(() => Array.Empty<string>());
        var now = DateTimeOffset.Now;
        string Line(string id, string model, string usageJson) =>
            "{\"type\":\"assistant\",\"timestamp\":\"" + now.UtcDateTime.ToString("o") + "\",\"requestId\":\"r-" + id + "\",\"message\":{\"id\":\"" + id + "\",\"model\":\"" + model + "\",\"usage\":" + usageJson + "}}";
        usage.ProcessLine(Encoding.UTF8.GetBytes(Line("m1", "claude-opus-5-5",
            "{\"input_tokens\":1000000,\"output_tokens\":0,\"cache_creation_input_tokens\":1000000,\"cache_read_input_tokens\":0,\"cache_creation\":{\"ephemeral_1h_input_tokens\":400000,\"ephemeral_5m_input_tokens\":600000},\"speed\":\"standard\",\"inference_geo\":\"global\"}")));
        usage.ProcessLine(Encoding.UTF8.GetBytes(Line("m2", "claude-opus-5-5", "{\"input_tokens\":0,\"output_tokens\":1000000,\"cache_creation_input_tokens\":1000000}")));
        var priced = usage.View("today", now);
        // 4 + 0.6*5 + 0.4*8 = 10.2; then 20 + 5 (no split recorded: counted as 5-minute writes) = 25
        Check("pricing: view totals per model, 1h/5m split read from the log", priced.Totals.Cost == 35.2m && priced.Totals.CostComplete
            && priced.Models.Single().Cost == 35.2m && priced.PricingAsOf == ModelPricing.AsOf);
        usage.ProcessLine(Encoding.UTF8.GetBytes(Line("m3", "claude-opus-5-6", "{\"input_tokens\":10,\"output_tokens\":10}")));
        var partial = usage.View("today", now);
        Check("pricing: an unpriced model is shown without a price and flags the total as incomplete",
            partial.Totals.Cost == 35.2m && !partial.Totals.CostComplete && partial.Models.Single(m => m.Model == "claude-opus-5-6").Cost is null
            && partial.Models.Single(m => m.Model == "claude-opus-5-5").Cost == 35.2m);
        var json = JsonSerializer.Serialize(partial, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Check("pricing: serialized for the page as numbers / null", json.Contains("\"cost\":35.2") && json.Contains("\"cost\":null") && json.Contains("\"costComplete\":false") && json.Contains("\"pricingAsOf\":\"2026-11-17\""));
    }

    private static void TestAnthropicFirewallRule()
    {
        var apps = new List<Aeg.Core.Apps.ResolvedApp> { new() { Id = "web", Kind = "dedicated-browser", Executables = [@"C:\b\firefox.exe"] } };
        var armed = Aeg.Core.Policy.FirewallPolicy.BuildArmed(apps);
        var rule = armed.SingleOrDefault(r => r.Name == Aeg.Core.Policy.FirewallPolicy.AnthropicRuleName);
        Check("W42 armed set blocks every program from Anthropic's ranges", rule is { Program: "Any", Direction: "Outbound", Action: "Block" }
            && rule.Remote.SequenceEqual(new Aeg.Core.GuardConfig().Dns.BlockedCidrs));
        Check("W42 quarantine keeps the Anthropic rule (Apply drops what a set leaves out)",
            Aeg.Core.Policy.FirewallPolicy.BuildQuarantine(apps).Count(r => r.Name == Aeg.Core.Policy.FirewallPolicy.AnthropicRuleName) == 1);
        Aeg.Core.Policy.FirewallPolicy.CoverageRule Read(string program, params string[] remote) => new(Aeg.Core.Policy.FirewallPolicy.AnthropicRuleName, program, "Outbound", "Block", true, remote);
        Check("W42 COM readback (no program, mask form) counts as the rule",
            Aeg.Core.Policy.FirewallPolicy.HasAnthropicRule([Read("Any", "160.79.104.0/255.255.248.0", "153.61.208.0/255.255.240.0", "153.61.224.0/255.255.252.0", "2607:6bc0::/48", "2607:6bc0:11::/48")])
            && Aeg.Core.Policy.FirewallPolicy.HasAnthropicRule([Read("", "160.79.104.0-160.79.111.255", "153.61.208.0-153.61.223.255", "153.61.224.0-153.61.227.255", "2607:6bc0::-2607:6bc0:0:ffff:ffff:ffff:ffff:ffff", "2607:6bc0:11::-2607:6bc0:11:ffff:ffff:ffff:ffff:ffff")]));
        Check("W42 a rule tied to one program or missing a range is not the rule",
            !Aeg.Core.Policy.FirewallPolicy.HasAnthropicRule([Read(@"C:\x.exe", "160.79.104.0/21", "153.61.208.0/20", "153.61.224.0/22", "2607:6bc0::/48", "2607:6bc0:11::/48")])
            && !Aeg.Core.Policy.FirewallPolicy.HasAnthropicRule([Read("Any", "160.79.104.0/21", "2607:6bc0::/48")])
            && !Aeg.Core.Policy.FirewallPolicy.HasAnthropicRule([]));
        Check("W42 readback match treats a missing program as every program",
            Aeg.Core.Policy.FirewallNativeRules.Matches(Read("Any", "160.79.104.0/21", "153.61.208.0/20", "153.61.224.0/22", "2607:6bc0::/48", "2607:6bc0:11::/48") with { Profiles = int.MaxValue }, rule!));
        var missingRule = new Aeg.Core.CheckResult { Id = "PF-10", Title = "防火墙规则覆盖当前可执行文件路径", Status = Aeg.Core.CheckStatus.Fail, Detail = Aeg.Core.Checks.Preflight.AnthropicRuleMissingDetail };
        Check("W42 missing rule: plain headline, fixed by writing the rules (one Windows prompt)",
            Aeg.Core.Checks.LaunchFlow.ProblemTitle(missingRule) == "防火墙要补一条新规则（不会泄露）"
            && Aeg.Core.Checks.Remediation.For(missingRule, Config(pipe: "pipe", port: 7901)).Any(r => r.Kind == Aeg.Core.Checks.RemedyKind.ArmPolicy)
            && !missingRule.Leak);
    }

    private static void TestBrowserLanguage()
    {
        Check("W40 Taiwan exit prefers Taiwan Chinese", Aeg.Core.Browser.BrowserLanguage.For("Asia/Taipei").StartsWith("zh-TW"));
        Check("W40 Hong Kong exit prefers Hong Kong Chinese", Aeg.Core.Browser.BrowserLanguage.For("Asia/Hong_Kong").StartsWith("zh-HK"));
        Check("W40 other exits prefer English, never zh-CN first", Aeg.Core.Browser.BrowserLanguage.For("Asia/Tokyo").StartsWith("en-US")
            && !Aeg.Core.Browser.BrowserLanguage.For("America/Los_Angeles").Contains("zh-CN"));
        Check("W40 unknown exit keeps the build default", Aeg.Core.Browser.BrowserLanguage.For(null) == Aeg.Core.Browser.BrowserLanguage.BuildDefault);
        var merged = Aeg.Core.Browser.BrowserLanguage.Merge("user_pref(\"a\", 1);\n", "zh-TW, zh");
        var again = Aeg.Core.Browser.BrowserLanguage.Merge(merged, "en-US, en");
        Check("W40 user.js keeps other prefs and replaces only its own block", again.Contains("user_pref(\"a\", 1);") && again.Contains("\"en-US, en\"")
            && !again.Contains("zh-TW, zh\"") && again.Split(Aeg.Core.Browser.BrowserLanguage.BeginMarker).Length == 2);
        Check("W40 language value cannot break out of the pref string", !Aeg.Core.Browser.BrowserLanguage.Merge(null, "x\"); user_pref(\"evil\", 1").Contains("\"evil\""));
        Check("W70 user.js aligns Intl locale and disables OS locale fallback",
            again.Contains("user_pref(\"intl.regional_prefs.use_os_locales\", false);")
            && again.Contains("user_pref(\"intl.locale.requested\", \"en-US\");")
            && again.Contains("user_pref(\"javascript.use_us_english_locale\", true);")
            && Aeg.Core.Browser.BrowserLanguage.PrimaryLocaleFor("Asia/Taipei") == "zh-TW"
            && Aeg.Core.Browser.BrowserLanguage.PrimaryLocaleFor("Asia/Tokyo") == "en-US");
    }

    private static void TestStartupGuards()
    {
        const string desktop = @"C:\Program Files\WindowsApps\Claude_1.0.3.0_x64__pzs8sxrjxfjjc\app\Claude.exe";
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(new object[]
        {
            new { ProcessId = 11, ExecutablePath = desktop, CommandLine = "\"" + desktop + "\"" },
            new { ProcessId = 12, ExecutablePath = desktop, CommandLine = "\"" + desktop + "\" --type=renderer" },
            new { ProcessId = 13, ExecutablePath = desktop, CommandLine = "\"" + desktop + "\" --proxy-server=http://127.0.0.1:7901 --force-webrtc-ip-handling-policy=disable_non_proxied_udp" },
            new { ProcessId = 14, ExecutablePath = @"C:\Users\u\.local\bin\claude.exe", CommandLine = "claude" }
        }));
        var stray = Aeg.Core.Apps.ClaudeProcessDiscovery.ParseUnprotected(doc.RootElement, 7901);
        Check("W39 only a Desktop main process without Aegis's proxy is stray", stray.SequenceEqual(new[] { 11 }));
        using var single = JsonDocument.Parse(JsonSerializer.Serialize(new { ProcessId = 21, ExecutablePath = desktop, CommandLine = "\"" + desktop + "\" --proxy-server=http://127.0.0.1:7897" }));
        Check("W39 a Desktop pinned to another proxy port is stray too", Aeg.Core.Apps.ClaudeProcessDiscovery.ParseUnprotected(single.RootElement, 7901).SequenceEqual(new[] { 21 }));
        Check("W39 sign-in start runs the installed launcher hidden",
            Aeg.Core.Install.AutoStart.Command(@"C:\Users\u\AppData\Local\AiEgressGuard\app\0.21.8") == "\"C:\\Users\\u\\AppData\\Local\\AiEgressGuard\\app\\0.21.8\\AegLauncher.exe\" --background");
        Check("W39 remembered login: normal profile, no private session, no private-browsing lock",
            !Aeg.Core.Browser.BrowserManager.LaunchArguments("https://claude.ai", false).Contains("-private")
            && Aeg.Core.Browser.BrowserManager.LaunchArguments("https://claude.ai", null).Contains("-private")
            && !Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, false).Contains("browser.privatebrowsing.autostart"));
        Check("W41 fingerprint protection and privacy signal are locked on without forcing UTC",
            Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, false).Contains("privacy.fingerprintingProtection")
            && Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, false).Contains("privacy.globalprivacycontrol.enabled")
            && !Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, false).Contains("privacy.resistFingerprinting"));
        var beforeW41 = System.Text.Json.Nodes.JsonNode.Parse(Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, false))!.AsObject();
        beforeW41["policies"]!["Preferences"]!.AsObject().Remove("privacy.fingerprintingProtection");
        beforeW41["policies"]!["Preferences"]!.AsObject().Remove("privacy.globalprivacycontrol.enabled");
        Check("W41 a 0.21.11 policy file is only outdated after the upgrade", Aeg.Core.Browser.BrowserManager.ComparePolicies(beforeW41.ToJsonString(), Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, false)) == Aeg.Core.Browser.BrowserManager.PolicyState.Outdated);
        Check("W39 new-host tools routing is cancelled", !Aeg.Core.Monitor.HostRoutePolicy.IsValidAction("tools")
            && !CommandSchema.ValidateArgs(UiCommandKind.SetHostRoute, new Dictionary<string, string> { ["host"] = "github.com", ["action"] = "tools" }, out _));
    }

    private static void TestLegacyUninstallManifest()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-legacy-uninstall-" + Guid.NewGuid().ToString("N"));
        try
        {
            var backups = Path.Combine(root, "clash-backup"); Directory.CreateDirectory(backups);
            var script = Path.Combine(root, "verge-script.js");
            File.WriteAllText(script, Aeg.Core.Clash.ClashProvisioner.ManagedMarker + "\nfunction main(c){return c;}");
            File.WriteAllText(Path.Combine(backups, "script-20261102-013236.js"), "function main(config, profileName) {\n  return config;\n}");
            File.WriteAllText(Path.Combine(backups, "script-20261102-013539.js"), Aeg.Core.Clash.ClashProvisioner.ManagedMarker + "\nold aeg");
            File.WriteAllText(Path.Combine(backups, "script-20261102-015247.js"), "// marker test\nfunction main(c){return c;}");
            var cfg = new Aeg.Core.GuardConfig(); cfg.Clash.Mode = "verge"; cfg.Clash.ScriptFile = script;
            var legacy = Aeg.Core.Install.Uninstaller.LegacyManifest(root, cfg);
            Check("W37 install without a manifest still restores the Verge script", legacy is not null && legacy.State == Aeg.Core.Install.Uninstaller.LegacyState && legacy.ScriptPath == script);
            Check("W37 the oldest non-Aegis backup is the original", legacy?.BackupFile.EndsWith("script-20261102-013236.js") == true
                && legacy.BackupSha256 == Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(legacy.BackupFile))));
            Check("W37 legacy restore leaves mode and system proxy alone", legacy is { Mode: null, SystemProxy: null });
            foreach (var f in Directory.GetFiles(backups)) File.Delete(f);
            Check("W37 no backup falls back to the default template", Aeg.Core.Install.Uninstaller.LegacyManifest(root, cfg) is { BackupFile: "" });
            File.WriteAllText(script, "function main(c){return c;}");
            Check("W37 a script that is not Aegis's is left alone", Aeg.Core.Install.Uninstaller.LegacyManifest(root, cfg) is null);
            cfg.Clash.Mode = "builtin";
            Check("W37 builtin mode has no Verge script to restore", Aeg.Core.Install.Uninstaller.LegacyManifest(root, cfg) is null);
        }
        finally { try { Directory.Delete(root, true); } catch { } }
    }

    private static void TestBrowserPolicyOutdated()
    {
        var expected = Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, true);
        static string Edit(string json, Action<System.Text.Json.Nodes.JsonObject> change)
        {
            var node = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsObject();
            change(node["policies"]!.AsObject());
            return node.ToJsonString();
        }
        var compare = Aeg.Core.Browser.BrowserManager.ComparePolicies;
        Check("W35 generated policies match", compare(expected, expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Matches);
        var older = Edit(expected, p => p["Preferences"]!.AsObject().Remove("dom.push.enabled"));
        Check("W35 an older file that only lacks a new setting is outdated, not tampered", compare(older, expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Outdated);
        Check("W35 a changed proxy is tampering", compare(Edit(older, p => p["Proxy"]!["HTTPProxy"] = "127.0.0.1:7897"), expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        Check("W35 an added setting is tampering", compare(Edit(expected, p => p["Preferences"]!["network.trr.mode"] = 2), expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        Check("W35 a file without the WebRTC lock is never just outdated", compare(Edit(older, p => p["Preferences"]!.AsObject().Remove("media.peerconnection.enabled")), expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        Check("W35 a file without the extension lock is never just outdated", compare(Edit(older, p => p.Remove("ExtensionSettings")), expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        Check("W36 a hollowed proxy policy is tampering, not outdated", compare(Edit(older, p => p["Proxy"] = new System.Text.Json.Nodes.JsonObject()), expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        Check("W36 a proxy without its lock is tampering", compare(Edit(older, p => p["Proxy"]!.AsObject().Remove("Locked")), expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        Check("W36 a missing setting that was not added later is tampering", compare(Edit(older, p => p["Preferences"]!.AsObject().Remove("app.update.auto")), expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        Check("W36 a missing top-level policy that was not added later is tampering", compare(Edit(older, p => p.Remove("DisableTelemetry")), expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        Check("W36 an extra root entry is tampering", compare(older.TrimEnd().TrimEnd('}') + ",\"x\":1}", expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        Check("W35 unreadable policies are tampering", compare("{", expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        var outdated = new Aeg.Core.CheckResult { Id = "PF-24", Title = "专用浏览器完好", Status = Aeg.Core.CheckStatus.Fail, Detail = Aeg.Core.Checks.Preflight.BrowserPolicyOutdatedDetail };
        Check("W35 outdated policies are fixed by rewriting them", Aeg.Core.Checks.Remediation.For(outdated, Config(pipe: "pipe", port: 7901)).Any(r => r.Kind == Aeg.Core.Checks.RemedyKind.RewriteBrowserPolicies));
        Check("W35 outdated policies hint says to close the browser first", Aeg.Core.Checks.LaunchFlow.NextStepFor(outdated, true) == "先关掉专用浏览器，再点「一键修复」");
        Check("W36 issue headline states the problem", Aeg.Core.Checks.LaunchFlow.ProblemTitle(outdated) == "专用浏览器的设置需要更新（不会泄露）"
            && Aeg.Core.Checks.LaunchFlow.ProblemTitle(new Aeg.Core.CheckResult { Id = "PF-03", Title = "保护组成员恰好是固定出口", Status = Aeg.Core.CheckStatus.Fail, Detail = Aeg.Core.Checks.Preflight.RejectedDetail }) == "Claude 已断网（安全）"
            && Aeg.Core.Checks.LaunchFlow.ProblemTitle(new Aeg.Core.CheckResult { Id = "PF-03", Title = "保护组成员恰好是固定出口", Status = Aeg.Core.CheckStatus.Fail, Detail = "x" }) == "Claude 的线路设置被改动");
        Check("W36 every check has a problem headline", Enumerable.Range(1, 29).Select(i => $"PF-{i:00}").All(id => Aeg.Core.Checks.LaunchFlow.ProblemTitle(new Aeg.Core.CheckResult { Id = id, Title = "T", Status = Aeg.Core.CheckStatus.Fail, Detail = "x" }) != "T"));
        Check("W36 Firefox terms dialog is skipped only when the user chose it", !expected.Contains("SkipTermsOfUse")
            && Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, true, skipTermsOfUse: true).Contains("\"SkipTermsOfUse\": true"));
        Check("W36 switching the terms choice is never mistaken for an outdated file",
            compare(expected, Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, true, skipTermsOfUse: true)) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs
            && compare(Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, true, skipTermsOfUse: true), expected) == Aeg.Core.Browser.BrowserManager.PolicyState.Differs);
        Check("W35 outdated detail avoids file names", !Aeg.Core.Checks.Preflight.BrowserPolicyOutdatedDetail.Contains("json"));
    }

    private static LedgerConn LC(string id, long up, long down, string inbound = "aeg-protected-in", string host = "claude.ai", string exit = "node-a")
        => new(id, inbound, host, "", 0, up, down, exit);
    private static LedgerKey? KeyFor(LedgerConn c) => c.Inbound switch
    {
        "aeg-probe-in" => null,
        "aeg-protected-in" => new(TrafficLedger.Claude, "专用浏览器"),
        "aeg-tools-in" => new(TrafficLedger.Tools, "git"),
        _ => new(TrafficLedger.Other, "app")
    };
    private static DateTimeOffset LocalAt(int day, int hour, int minute) => new(new DateTime(2026, 11, day, hour, minute, 0, DateTimeKind.Local));

    private static void TestUsageLedger()
    {
        var t0 = LocalAt(16, 10, 0);
        var ledger = new TrafficLedger(null, t0);
        ledger.Ingest([LC("a", 1000, 5000)], t0, KeyFor);
        var v = ledger.View("today", t0);
        Check("U1 first round only records a baseline", v.Groups.Count == 0 && ledger.BaselineDone);
        ledger.Ingest([LC("a", 1500, 9000), LC("b", 100, 200, host: "api.anthropic.com")], t0.AddSeconds(2), KeyFor);
        var claude = ledger.View("today", t0).Groups.Single(g => g.Id == "claude");
        Check("U1 delta of a known connection plus all bytes of a new one", claude.Upload == 600 && claude.Download == 4200);
        Check("U1 hosts booked separately", claude.Hosts.Single(h => h.Name == "claude.ai").Download == 4000 && claude.Hosts.Single(h => h.Name == "api.anthropic.com").Upload == 100);
        Check("U1 exit booked", claude.Exits.Single().Name == "node-a" && claude.Exits.Single().Upload == 600);
        Check("U1 app booked", claude.Apps.Single().Name == "专用浏览器");
        ledger.Ingest([LC("b", 100, 200, host: "api.anthropic.com")], t0.AddSeconds(4), KeyFor);
        ledger.Ingest([LC("a", 9999, 9999)], t0.AddSeconds(6), KeyFor);
        claude = ledger.View("today", t0).Groups.Single(g => g.Id == "claude");
        Check("U1 a connection that vanished and comes back with the same id counts as new", claude.Upload == 600 + 9999);
        ledger.Ingest([LC("a", 5, 5)], t0.AddSeconds(8), KeyFor);
        Check("U1 counter going backwards books nothing", ledger.View("today", t0).Groups.Single(g => g.Id == "claude").Upload == 600 + 9999);

        ledger.Ingest([LC("p", 1, 1, inbound: "aeg-probe-in")], t0.AddSeconds(10), KeyFor);
        ledger.Ingest([LC("p", 500, 500, inbound: "aeg-probe-in")], t0.AddSeconds(12), KeyFor);
        Check("U1 probe connections are not counted", ledger.View("today", t0).Groups.All(g => g.Upload + g.Download < 30000));

        ledger.Ingest([LC("o", 10, 10, inbound: "mixed", host: "example.com"), LC("t", 10, 10, inbound: "aeg-tools-in", host: "github.com")], t0.AddSeconds(14), KeyFor);
        var view = ledger.View("today", t0);
        var other = view.Groups.Single(g => g.Id == "other");
        Check("U1 ordinary apps keep totals but no destinations", other.Upload == 10 && other.Hosts.Count == 0 && other.Apps.Single().Name == "app");
        Check("U1 tools group keeps destinations", view.Groups.Single(g => g.Id == "tools").Hosts.Single().Name == "github.com");
        Check("U1 group order claude, tools, other", string.Join(",", view.Groups.Select(g => g.Id)) == "claude,tools,other");

        var capped = new TrafficLedger(null, t0);
        capped.Ingest([], t0, KeyFor);
        capped.Ingest(Enumerable.Range(0, TrafficLedger.MaxHosts + 5).Select(i => LC("c" + i, 1, 1, host: "h" + i + ".example")).ToList(), t0, KeyFor);
        var cappedHosts = capped.View("today", t0).Groups.Single().Hosts;
        Check("U1 host list capped with an overflow bucket", cappedHosts.Count == 10 && capped.View("today", t0).Groups.Single().Upload == TrafficLedger.MaxHosts + 5);
        var ipOnly = new TrafficLedger(null, t0);
        ipOnly.Ingest([], t0, KeyFor);
        ipOnly.Ingest([LC("i", 1, 1, host: "160.79.104.10")], t0, KeyFor);
        Check("U1 connections without a host name are grouped", ipOnly.View("today", t0).Groups.Single().Hosts.Single().Name == TrafficLedger.NoHost);
        Check("U1 note explains the baseline on the first day", view.Note == "Aegis 启动前已有的连接不计入");
        Check("U1 before the first round the view says counting is starting", new TrafficLedger(null, t0).View("today", t0) is { Available: false, Note: "正在开始统计…" });
    }

    private static void TestUsageLedgerFiles()
    {
        var dir = Path.Combine(Path.GetTempPath(), "aeg-usage-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            var t0 = LocalAt(16, 23, 59);
            File.WriteAllText(Path.Combine(dir, "traffic-" + TrafficLedger.DayOf(t0.AddDays(-40)) + ".json"), "{}");
            var keep = Path.Combine(dir, "traffic-" + TrafficLedger.DayOf(t0.AddDays(-5)) + ".json");
            File.WriteAllText(keep, "{\"version\":1,\"date\":\"" + TrafficLedger.DayOf(t0.AddDays(-5)) + "\",\"groups\":{\"claude\":{\"upload\":7,\"download\":3,\"apps\":{\"专用浏览器\":[7,3]},\"hosts\":{},\"exits\":{}},\"bogus\":{\"upload\":99,\"download\":99}}}");
            var ledger = new TrafficLedger(dir, t0);
            Check("U1 files older than the retention period are deleted", Directory.GetFiles(dir, "traffic-*.json").Length == 1 && File.Exists(keep));

            ledger.Ingest([LC("a", 0, 0)], t0, KeyFor);
            ledger.Ingest([LC("a", 100, 100)], t0.AddSeconds(30), KeyFor);
            var t1 = LocalAt(17, 0, 1);
            ledger.Ingest([LC("a", 150, 300)], t1, KeyFor);
            var day1 = Path.Combine(dir, "traffic-" + TrafficLedger.DayOf(t0) + ".json");
            Check("U1 the old day is written when the day changes", File.Exists(day1));
            Check("U1 bytes after midnight go to the new day", ledger.View("today", t1).Groups.Single().Upload == 50);
            var week = ledger.View("7d", t1).Groups.Single(g => g.Id == "claude");
            Check("U1 seven-day view merges the stored days", week.Upload == 50 + 100 + 7 && week.Download == 200 + 100 + 3);
            Check("U1 unknown groups in a stored file are ignored", ledger.View("7d", t1).Groups.Count == 1);

            ledger.Save();
            var restarted = new TrafficLedger(dir, t1.AddMinutes(1));
            restarted.Ingest([LC("a", 999, 999)], t1.AddMinutes(1), KeyFor);
            Check("U1 restart reloads today and does not count running connections again", restarted.View("today", t1.AddMinutes(1)).Groups.Single().Upload == 50);
            restarted.Ingest([LC("a", 1000, 1000)], t1.AddMinutes(2), KeyFor);
            Check("U1 after restart only new bytes are added", restarted.View("today", t1.AddMinutes(2)).Groups.Single().Upload == 51);

            File.WriteAllText(Path.Combine(dir, "traffic-" + TrafficLedger.DayOf(t1.AddDays(-2)) + ".json"), "{not json");
            Check("U1 a damaged day file is skipped", restarted.View("7d", t1.AddMinutes(3)).Groups.Single().Upload == 51 + 100 + 7);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    private static void TestUsageClassification()
    {
        var cfg = Config(pipe: "pipe", port: 7901);
        var exes = new[] { @"C:\Users\u\AppData\Local\AiEgressGuard\browser\firefox.exe" };
        TrafficConn Conn(string inbound) => new("1", "claude.ai", inbound, "", 0);
        Check("U1 protected listener books to Claude", TrafficWatch.UsageKey(Conn(cfg.Mihomo.ProtectedListener.Name), cfg, exes[0], exes) == new LedgerKey("claude", "专用浏览器"));
        Check("U1 tools listener books to tools", TrafficWatch.UsageKey(Conn(cfg.Mihomo.ToolsListener.Name), cfg, @"C:\Git\bin\git.exe", exes) == new LedgerKey("tools", "git"));
        Check("U1 probe listener is not booked", TrafficWatch.UsageKey(Conn(cfg.Mihomo.ProbeListener.Name), cfg, null, exes) is null);
        Check("U1 other inbounds book to other apps", TrafficWatch.UsageKey(Conn("mixed"), cfg, null, exes) == new LedgerKey("other", "未知程序"));
        Check("U1 Claude Desktop name", TrafficLedger.AppName(@"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__abc\app\Claude.exe", exes) == "Claude Desktop");
        Check("U1 Claude Code name", TrafficLedger.AppName(@"C:\Users\u\AppData\Local\claude-code\2.1.0\bin\claude.exe", exes) == "Claude Code");
        Check("U1 dedicated browser named by its folder even before the protected apps are known",
            TrafficLedger.AppName(Aeg.Core.Browser.BrowserManager.FirefoxExe, Array.Empty<string>()) == "专用浏览器");
        Check("U1 dedicated browser blocks Web Push", Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901).Contains("\"dom.push.enabled\""));
        Check("U1 Aegis name", TrafficLedger.AppName(@"C:\x\AegLauncher.exe", exes) == "Aegis");
        Check("U1 a non-dedicated Firefox keeps its file name", TrafficLedger.AppName(@"C:\Program Files\Mozilla Firefox\firefox.exe", exes) == "firefox");

        using var doc = JsonDocument.Parse("{\"connections\":[{\"id\":\"x\",\"upload\":12,\"download\":34,\"chains\":[\"node-b\",\"AEG-PROTECTED\"],\"metadata\":{\"host\":\"claude.ai\",\"inboundName\":\"aeg-protected-in\",\"processPath\":\"\",\"sourcePort\":\"50000\"}}]}");
        var parsed = TrafficWatch.ParseConnections(doc.RootElement).Single();
        Check("U1 connection counters and exit are parsed", parsed.Upload == 12 && parsed.Download == 34 && parsed.Exit == "node-b" && parsed.SourcePort == 50000);
    }

    private static string CodeLine(string id, string request, string model, DateTimeOffset at, int input, int output, int create = 0, int read = 0, string type = "assistant")
        => JsonSerializer.Serialize(new
        {
            type, requestId = request, timestamp = at.ToUniversalTime().ToString("o"),
            message = new { id, model, role = "assistant", content = new[] { new { type = "text", text = "secret conversation text" } },
                usage = new { input_tokens = input, output_tokens = output, cache_creation_input_tokens = create, cache_read_input_tokens = read } }
        });

    private static void TestClaudeCodeUsage()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-ccusage-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var none = new ClaudeCodeUsage(() => [Path.Combine(root, "missing")]);
            none.Refresh(DateTimeOffset.Now, true);
            Check("U2 no Claude Code folder gives a plain reason", none.View("today", DateTimeOffset.Now) is { Available: false, Reason: "这台电脑上还没有 Claude Code 的使用记录" });

            var projects = Path.Combine(root, "projects", "D--proj");
            Directory.CreateDirectory(Path.Combine(projects, "sess", "subagents"));
            var now = DateTimeOffset.Now;
            var a = Path.Combine(projects, "a.jsonl");
            File.WriteAllText(a, string.Join("\n", new[]
            {
                CodeLine("m1", "r1", "claude-opus-5-5", now, 10, 20, 30, 40),
                CodeLine("m2", "r2", "claude-sonnet-5-5", now, 1, 2),
                CodeLine("s1", "r3", "<synthetic>", now, 1000, 1000),
                CodeLine("u1", "r4", "claude-opus-5-5", now, 5000, 5000, type: "user"),
                "{\"type\":\"assistant\",\"usage\": broken",
                CodeLine("old", "r5", "claude-opus-5-5", now.AddDays(-9), 7000, 7000),
                CodeLine("w1", "r6", "claude-opus-5-5", now.AddDays(-3), 100, 200),
            }) + "\n");
            // A resumed session copies m1 into another file.
            File.WriteAllText(Path.Combine(projects, "sess", "subagents", "b.jsonl"), CodeLine("m1", "r1", "claude-opus-5-5", now, 10, 20, 30, 40) + "\n" + CodeLine("m3", "r7", "claude-opus-5-5", now, 3, 4));
            var usage = new ClaudeCodeUsage(() => [Path.Combine(root, "projects")]);
            usage.Refresh(now, true);
            var today = usage.View("today", now);
            Check("U2 duplicates, synthetic, user and broken lines are skipped", today.Totals.Input == 11 && today.Totals.Output == 22 && today.Totals.Messages == 2);
            Check("U2 cache fields read", today.Totals.CacheCreate == 30 && today.Totals.CacheRead == 40);
            Check("U2 grouped by model, largest first", today.Models.Count == 2 && today.Models[0].Model == "claude-opus-5-5");
            var week = usage.View("7d", now);
            Check("U2 seven-day view has seven days in order", week.Days.Count == 7 && string.CompareOrdinal(week.Days[0].Date, week.Days[6].Date) < 0);
            Check("U2 entries older than seven days are left out", week.Totals.Input == 111);

            File.AppendAllText(Path.Combine(projects, "sess", "subagents", "b.jsonl"), "\n");
            usage.Refresh(now.AddSeconds(1), true);
            Check("U2 an unterminated last line is read once it is complete", usage.View("today", now).Totals.Input == 14);
            File.AppendAllText(a, CodeLine("m4", "r8", "claude-opus-5-5", now, 1000, 0) + "\n");
            usage.Refresh(now.AddSeconds(2));
            Check("U2 refresh is throttled", usage.View("today", now).Totals.Input == 14);
            usage.Refresh(now.AddSeconds(20));
            Check("U2 appended lines are read incrementally", usage.View("today", now).Totals.Input == 1014);
            File.WriteAllText(a, CodeLine("m1", "r1", "claude-opus-5-5", now, 10, 20, 30, 40) + "\n");
            usage.Refresh(now.AddSeconds(40));
            Check("U2 a rewritten file does not double count", usage.View("today", now).Totals.Input == 1014);
            Check("U2 nothing from message content is kept", !JsonSerializer.Serialize(usage.View("7d", now)).Contains("secret"));
            Check("U2 empty range reason", new ClaudeCodeUsage(() => [Path.Combine(root, "projects")]).View("today", now) is { Available: false });
        }
        finally { try { Directory.Delete(root, true); } catch { } }
    }

    private static void TestUsageProtocol()
    {
        Check("U3 getUsage accepts today, 7d and 30d", CommandSchema.ValidateArgs(UiCommandKind.GetUsage, new Dictionary<string, string> { ["range"] = "30d" }, out _)
            && CommandSchema.ValidateArgs(UiCommandKind.GetUsage, new Dictionary<string, string> { ["range"] = "7d" }, out _)
            && CommandSchema.ValidateArgs(UiCommandKind.GetUsage, new Dictionary<string, string> { ["range"] = "today" }, out _));
        Check("U3 getUsage rejects other ranges and missing range", !CommandSchema.ValidateArgs(UiCommandKind.GetUsage, new Dictionary<string, string> { ["range"] = "90d" }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.GetUsage, new Dictionary<string, string>(), out _));
        Check("U3 usage message type", MainMessages.Usage(new { range = "today" }).StartsWith("{\"type\":\"usage\""));
        var js = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "webui", "assets", "js", "main.js"), Encoding.UTF8);
        Check("U3 usage page links only to the claude.ai usage page", js.Contains("https://claude.ai/settings/usage") && !js.Contains("api.anthropic.com/v1"));
        Check("U3 page copy avoids port numbers", !System.Text.RegularExpressions.Regex.IsMatch(ExtractUsageSection(js), "7901|7903|端口|内核"));
    }

    private static string RepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "Directory.Build.props"))) return dir.FullName;
        return Directory.GetCurrentDirectory();
    }

    private static string ExtractUsageSection(string js)
    {
        var start = js.IndexOf("function renderUsageTraffic", StringComparison.Ordinal);
        var end = js.IndexOf("function renderUsage(", StringComparison.Ordinal);
        return start >= 0 && end > start ? js[start..end] : "";
    }
}
