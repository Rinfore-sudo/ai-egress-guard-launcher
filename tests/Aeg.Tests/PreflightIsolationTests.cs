using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Monitor;
using Aeg.Core.Probe;
using Aeg.Core.Quarantine;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestPreflightIsolation()
    {
        CheckResult Item(string id, CheckStatus status, bool leak = false) => new() { Id = id, Title = id, Status = status, Leak = leak };
        var outcome = new PreflightOutcome([Item("PF-10", CheckStatus.Fail, true), Item("PF-11", CheckStatus.Pass, true), Item("PF-01", CheckStatus.Fail)], [], null, null);
        var safe = new PreflightOutcome([Item("PF-17", CheckStatus.Fail), Item("PF-01", CheckStatus.Fail), Item("PF-20", CheckStatus.Fail)], [], null, null);
        Check("preflight isolation leak ids", PreflightIsolation.LeakIds(outcome).SequenceEqual(["PF-10"]));
        Check("preflight isolation running", PreflightIsolation.ShouldIsolate(outcome, true));
        Check("preflight isolation stopped", !PreflightIsolation.ShouldIsolate(outcome, false));
        Check("preflight isolation nonleak", !PreflightIsolation.ShouldIsolate(safe, true));
        foreach (var id in new[] { "PF-02", "PF-03", "PF-04", "PF-05", "PF-06", "PF-11", "PF-22", "PF-10", "PF-12", "PF-14", "PF-16", "PF-17" })
        {
            var item = new PreflightOutcome([Item(id, CheckStatus.Fail, true)], [], null, null);
            var osSide = id is "PF-10" or "PF-12" or "PF-14" or "PF-16" or "PF-17";
            Check("preflight maintenance " + id, PreflightIsolation.ShouldIsolate(item, true, true) == osSide && PreflightIsolation.ShouldIsolate(item, true));
            var calls = 0;
            PreflightIsolation.ExecuteIfNeeded(item, true, new MonitorReport(), trigger => { calls++; return QuarantineRunner.ExecuteWithActions(new FakeQuarantine(), trigger); }, true);
            Check("preflight maintenance execution " + id, calls == (osSide ? 1 : 0));
        }
        var fake = new FakeQuarantine();
        var report = new MonitorReport();
        var q = PreflightIsolation.ExecuteIfNeeded(outcome, true, report, trigger => QuarantineRunner.ExecuteWithActions(fake, trigger));
        Check("preflight isolation invokes quarantine", q?.Trigger == "preflight:PF-10" && fake.Calls.Contains("stop") && report.State == GuardState.Quarantined && report.LastQuarantine == q);
        var noCall = new FakeQuarantine();
        Check("preflight isolation skips quarantine", PreflightIsolation.ExecuteIfNeeded(safe, true, new MonitorReport(), trigger => QuarantineRunner.ExecuteWithActions(noCall, trigger)) is null && noCall.Calls.Count == 0);
        DnsQuery.Answer Leak(string h, int p, string n, int t) => new(0, 1);
        DnsQuery.Answer Timeout(string h, int p, string n, int t) => new(-1, 0);
        var leaked = DnsPathVerdict.Evaluate("127.0.0.1", 53, ["claude.ai"], Leak, Leak, _ => false, false);
        var timeout = DnsPathVerdict.Evaluate("127.0.0.1", 53, ["claude.ai"], Timeout, Timeout, _ => false, false);
        Check("preflight isolation DNS leak", Preflight.DnsPathCheckResult(leaked.Ok, leaked.Code, leaked.Detail, leaked.Evidence, []).Leak);
        Check("preflight isolation DNS timeout", !Preflight.DnsPathCheckResult(timeout.Ok, timeout.Code, timeout.Detail, timeout.Evidence, []).Leak);
        var config = new GuardConfig();
        config.Egress.AllowedAsns.Add("AS64500");
        config.Egress.AllowedCountries.Add("US");
        var ctx = new PreflightContext { Config = config, Facts = default, IncludeProbe = true };
        Check("preflight isolation egress mismatch", Preflight.CheckEgressProbe(ctx, () => 1, () => new EgressInfo("192.0.2.1", "JP", "AS64501")).Leak);
        Check("preflight isolation egress timeout", !Preflight.CheckEgressProbe(ctx, () => null, () => null).Leak && !Preflight.CheckEgressProbe(ctx, () => 1, () => null).Leak);
        Preflight.CheckEgressProbe(ctx, () => 1, () => new EgressInfo("192.0.2.1", "US", "AS64500") { TimeZone = "Asia/Taipei" });
        Check("egress accepted timezone", ctx.EgressTimeZone == "Asia/Taipei");
        Preflight.CheckEgressProbe(ctx, () => 1, () => new EgressInfo("192.0.2.1", "JP", "AS64501") { TimeZone = "Asia/Tokyo" });
        Check("egress rejected timezone cleared", ctx.EgressTimeZone is null);
        Preflight.CheckEgressProbe(ctx, () => 1, () => new EgressInfo("192.0.2.1", null, null) { TimeZone = "Asia/Tokyo" });
        Check("egress unknown timezone cleared", ctx.EgressTimeZone is null);
    }
}
