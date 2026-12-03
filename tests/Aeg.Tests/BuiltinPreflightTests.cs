using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestBuiltinPreflight()
    {
        var config = Bootstrap.CreateBuiltinDraft("");
        var host = new HostSnapshot("builtin", ScriptState.Current, true, true, "fixture");
        Check("B4 PF28 current and runtime matches", Preflight.EvaluateBuiltinConfig(host, true).Status == CheckStatus.Pass);
        foreach (var state in new[] { ScriptState.Missing, ScriptState.Foreign, ScriptState.HandEdited, ScriptState.Stale })
            Check("B4 PF28 rejects " + state, Preflight.EvaluateBuiltinConfig(host with { ConfigState = state }, true).BlocksLaunch);
        Check("B4 PF28 runtime mismatch", Preflight.EvaluateBuiltinConfig(host, false).BlocksLaunch);
        Check("B4 PF28 identity mismatch", Preflight.EvaluateBuiltinConfig(host with { IdentityTrusted = false }, true).BlocksLaunch);
        Check("B4 PF28 stopped core", Preflight.EvaluateBuiltinConfig(host with { Running = false }, true).BlocksLaunch);
        var rules = config.Mihomo.ProtectedProcessPatterns.Select(p => new RuntimeRule("ProcessPathRegex", p, "REJECT"))
            .Concat(config.Dns.BlockedDomains().Select(d => new RuntimeRule("DomainSuffix", d, "REJECT")))
            .Concat(config.Dns.EffectiveBlockedCidrs().Select(c => new RuntimeRule(DnsSection.CidrRuleType(c), c, "REJECT")))
            .Concat(new[] { new RuntimeRule("InName", config.Mihomo.ToolsListener.Name, ClashProvisioner.ToolsGroupName), new RuntimeRule("Match", "", "REJECT") }).ToArray();
        var probe = new GroupSnapshot(new[] { "REJECT", "fixture" }, "REJECT");
        var tools = new GroupSnapshot(new[] { "DIRECT", "fixture" }, "DIRECT");
        var listeners = new[] { new RuntimeListener { Name = config.Mihomo.ProbeListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7902, Proxy = ClashProvisioner.ProbeGroupName },
            new RuntimeListener { Name = config.Mihomo.ToolsListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7903 } };
        Check("B4 PF26 no general group required", Preflight.EvaluateBuiltinAuxiliary(config, listeners, probe, tools, rules, "always").Status == CheckStatus.Pass);
        Check("B4 PF26 no probe rejected", Preflight.EvaluateBuiltinAuxiliary(config, listeners, null, tools, rules, "always").BlocksLaunch);
        Check("B4 PF26 no tools rejected", Preflight.EvaluateBuiltinAuxiliary(config, listeners, probe, null, rules, "always").BlocksLaunch);
        Check("B4 PF26 open probe rejected", Preflight.EvaluateBuiltinAuxiliary(config, listeners, probe with { Now = "fixture" }, tools, rules, "always").BlocksLaunch);
        Check("B4 PF26 missing listener rejected", Preflight.EvaluateBuiltinAuxiliary(config, listeners.Take(1).ToArray(), probe, tools, rules, "always").BlocksLaunch);
        Check("B4 PF26 missing reject prefix rejected", Preflight.EvaluateBuiltinAuxiliary(config, listeners, probe, tools, rules.Skip(1).ToArray(), "always").BlocksLaunch);
        Check("B4 PF26 process query required", Preflight.EvaluateBuiltinAuxiliary(config, listeners, probe, tools, rules, "off").BlocksLaunch);
        config.Dns.MihomoDnsListen = "127.0.0.2:53";
        JsonDocument Facts(string[] addresses) => JsonDocument.Parse(JsonSerializer.Serialize(new { nrptEffective = config.Dns.NrptNamespaces().Select(ns => new { @namespace = ns, servers = addresses }) }));
        using var correct = Facts(new[] { "127.0.0.2" });
        using var old = Facts(new[] { "127.0.0.1" });
        using var mixed = Facts(new[] { "127.0.0.2", "127.0.0.1" });
        using var empty = JsonDocument.Parse("{}");
        Check("B4 PF16 exact selected address", Preflight.EvaluateBuiltinNrpt(config, correct.RootElement).Status == CheckStatus.Pass);
        Check("B4 PF16 old address rejected", Preflight.EvaluateBuiltinNrpt(config, old.RootElement).BlocksLaunch);
        Check("B4 PF16 additional server rejected", Preflight.EvaluateBuiltinNrpt(config, mixed.RootElement).BlocksLaunch);
        Check("B4 PF16 missing policy rejected", Preflight.EvaluateBuiltinNrpt(config, empty.RootElement).BlocksLaunch);
        JsonDocument OverrideFacts(string name, string server) => JsonDocument.Parse(JsonSerializer.Serialize(new
        {
            nrptEffective = config.Dns.NrptNamespaces().Select(ns => new { @namespace = ns, servers = new[] { "127.0.0.2" } })
                .Append(new { @namespace = name, servers = new[] { server } })
        }));
        var protectedDomain = config.Dns.BlockedDomains().First();
        using var shadow = OverrideFacts(".api." + protectedDomain, "127.0.0.1");
        using var same = OverrideFacts(".api." + protectedDomain, "127.0.0.2");
        using var unrelated = OverrideFacts(".unrelated.invalid", "127.0.0.1");
        using var boundary = OverrideFacts(".not" + protectedDomain, "127.0.0.1");
        Check("B4 PF16 rejects conflicting child policy", Preflight.EvaluateBuiltinNrpt(config, shadow.RootElement).BlocksLaunch);
        Check("B4 PF16 accepts child using selected DNS", !Preflight.EvaluateBuiltinNrpt(config, same.RootElement).BlocksLaunch);
        Check("B4 PF16 ignores unrelated policy", !Preflight.EvaluateBuiltinNrpt(config, unrelated.RootElement).BlocksLaunch);
        Check("B4 PF16 respects domain boundary", !Preflight.EvaluateBuiltinNrpt(config, boundary.RootElement).BlocksLaunch);
        var coverage = new CheckResult { Id = "PF-10", Title = "coverage", Status = CheckStatus.Pass, Detail = "original evidence", Evidence = new[] { "original fact" } };
        config.ProtectionIncomplete = true;
        var blocked = PreflightRunner.ApplyCompletionGate(config, new[] { coverage });
        Check("B4 UAC cancellation blocks completion", blocked.Single().BlocksLaunch && blocked.Single().Evidence.Contains("original fact")
            && blocked.Single().Evidence.Any(e => e.Contains("original evidence")));
        config.Clash.Mode = "verge";
        Check("B4 verge completion gate unchanged", ReferenceEquals(coverage, PreflightRunner.ApplyCompletionGate(config, new[] { coverage }).Single()));
        config.Clash.Mode = "builtin"; config.ProtectionIncomplete = false; config.BuiltinScopeAccepted = true; config.SetupStage = null;
        config.Egress.AllowedAsns.Add("AS64500");
        Check("B4 completed gate preserves coverage", ReferenceEquals(coverage, PreflightRunner.ApplyCompletionGate(config, new[] { coverage }).Single()));
        var path = Path.Combine(Path.GetTempPath(), "aeg-b4-flags-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            config.Path = path;
            File.WriteAllText(path, JsonSerializer.Serialize(config, GuardConfig.JsonOptions));
            var stale = GuardConfig.Load(path);
            config.ProtectionIncomplete = true;
            File.WriteAllText(path, JsonSerializer.Serialize(config, GuardConfig.JsonOptions));
            GuardConfigStore.Refresh(stale);
            Check("B4 persisted cancellation refresh blocks stale GUI", stale.ProtectionIncomplete
                && PreflightRunner.ApplyCompletionGate(stale, new[] { coverage }).Single().BlocksLaunch);
        }
        finally { File.Delete(path); }
        // Exercise registration and mode dispatch for every PF with no controller, no valid
        // DNS endpoint and an empty block list, so this test cannot issue network requests.
        IReadOnlyList<CheckResult> RunMode(string mode)
        {
            var c = Bootstrap.CreateBuiltinDraft(""); c.Clash.Mode = mode;
            c.ProtectedApps.Clear();
            c.Mihomo.RuntimeConfigPath = null; c.Dns.MihomoDnsListen = "invalid";
            c.Dns.ClaudeDomains.Clear(); c.Dns.AdditionalBlockedDomains.Clear();
            c.Dns.BlockedCidrs.Clear(); c.Dns.AdditionalBlockedCidrs.Clear();
            return Preflight.Run(new PreflightContext { Config = c, Facts = empty.RootElement });
        }
        var builtin = RunMode("builtin"); var verge = RunMode("verge");
        for (var number = 1; number <= 28; number++)
        {
            var id = "PF-" + number.ToString("00");
            var b = builtin.Single(r => r.Id == id); var v = verge.Single(r => r.Id == id);
            Check("B4 both mode dispatch " + id, b.Id == v.Id && b.Title.Length > 0 && v.Title.Length > 0);
        }
        Check("B4 PF22 still blocks missing controller", builtin.Single(r => r.Id == "PF-22").BlocksLaunch);
        foreach (var mode in new[] { "rule", "global", "direct", null })
            Check("B4 PF22 mode " + mode, Preflight.EvaluateRuleMode(mode).BlocksLaunch == (mode != "rule"));
        Check("B4 PF23 not applicable not Pass", builtin.Single(r => r.Id == "PF-23").Status == CheckStatus.Untested);
        Check("B4 PF25 boundary not Pass", builtin.Single(r => r.Id == "PF-25").Status == CheckStatus.Verified);
        Check("B4 PF25 no external software remedy", Remediation.For(new CheckResult { Id = "PF-25", Title = "", Status = CheckStatus.Fail }, config).Count == 0);
        Check("B4 builtin labels", Remediation.For(new CheckResult { Id = "PF-01", Title = "", Status = CheckStatus.Fail }, config).Single().Label == "启动线路服务");
    }
}
