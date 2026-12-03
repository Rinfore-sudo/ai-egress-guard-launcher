using Aeg.Core.Policy;
using CoverageRule = Aeg.Core.Policy.FirewallPolicy.CoverageRule;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestFirewallNative()
    {
        var spec = new FirewallRuleSpec { Name = "AEG-B6-test", Program = @"C:\Test\app.exe", Remote = FirewallPolicy.BlockedV6.ToList() };
        // Existing real ActiveStore samples: Program.cs, "coverage accepts real ActiveStore addresses".
        var actual = new CoverageRule(spec.Name, spec.Program, "Outbound", "Block", true,
            ["::-::", "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]);
        var plan = FirewallNativeRules.Plan([actual, actual], [spec], "generation");
        Check("firewall native rotation order", plan.Forward.Select(s => s.Operation).SequenceEqual(
            ["rename", "rename", "create", "verify", "delete-old", "delete-old"]));
        Check("firewall native duplicate old names unique", plan.Forward.Take(2).Select(s => s.Name).Distinct().Count() == 2);
        Check("firewall native verification rollback", plan.Rollback.Select(s => s.Operation).SequenceEqual(["delete-new", "restore", "restore"])
            && plan.Rollback.Skip(1).All(s => s.PreviousName == spec.Name)
            && plan.Rollback.Skip(1).Select(s => s.Index).SequenceEqual([1, 0]));
        Check("firewall native no old rules", FirewallNativeRules.Plan([], [spec], "g").Forward.Select(s => s.Operation).SequenceEqual(["create", "verify"]));
        Check("firewall native real readback matches", FirewallNativeRules.Matches(actual, spec));
        Check("firewall native program ignores case", FirewallNativeRules.Matches(actual with { Program = spec.Program.ToUpperInvariant() }, spec));
        Check("firewall native disabled rejected", !FirewallNativeRules.Matches(actual with { Enabled = false }, spec));
        Check("firewall native direction rejected", !FirewallNativeRules.Matches(actual with { Direction = "Inbound" }, spec));
        Check("firewall native action rejected", !FirewallNativeRules.Matches(actual with { Action = "Allow" }, spec));
        Check("firewall native group rejected", !FirewallNativeRules.Matches(actual with { Grouping = "Other" }, spec));
        Check("firewall native name rejected", !FirewallNativeRules.Matches(actual with { Name = "Other" }, spec));
        Check("firewall native profiles rejected", !FirewallNativeRules.Matches(actual with { Profiles = 1 }, spec));
        Check("firewall native remote rejected", !FirewallNativeRules.Matches(actual with { Remote = ["*"] }, spec));
        var pairs = new[] {
            ("::-::", "::"), ("::/128", "::"), ("1.2.3.4-1.2.3.4", "1.2.3.4"),
            ("1.2.3.4/32", "1.2.3.4"), ("1.2.3.4/255.255.255.255", "1.2.3.4"),
            ("192.0.2.0/24", "192.0.2.0-192.0.2.255"), ("Any", "*"),
            ("0000:0000:0000:0000:0000:0000:0000:0002-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", spec.Remote[1]) };
        foreach (var (a, b) in pairs)
            Check("firewall native normalize " + a, FirewallPolicy.NormalizeRemote(a) == FirewallPolicy.NormalizeRemote(b));
        Check("firewall native ranges differ", FirewallPolicy.NormalizeRemote("1.2.3.4-1.2.3.5") != FirewallPolicy.NormalizeRemote("1.2.3.4"));
        var any = new FirewallRuleSpec { Name = "AEG-Q-test", Program = spec.Program, Remote = ["Any"] };
        Check("firewall native quarantine any matches", FirewallNativeRules.Matches(actual with { Name = any.Name, Remote = ["*"] }, any));
        var exe = spec.Program;
        var tag = FirewallPolicy.StableTag(exe);
        Check("firewall native GUID instance coverage", FirewallPolicy.CoverageProblems(exe, [
            actual with { Name = "AEG-B4-" + tag, Remote = FirewallPolicy.BlockedV4, InstanceName = "{FD9CBAA1-15CC-4DD0-941F-A3EE6C7B8711}" },
            actual with { Name = "AEG-B6-" + tag, InstanceName = "{FD9CBAA1-15CC-4DD0-941F-A3EE6C7B8712}" }]).Count == 0);
        foreach (bool throws in new[] { true, false })
        {
            var native = new FakeFirewallBackend { Throws = throws, Ok = false };
            var ps = new FakeFirewallBackend();
            var events = new List<string>();
            var backend = new FirewallBackendFallback(native, ps, (op, reason) => events.Add(op + ":" + reason));
            var result = backend.Execute(b => b.Apply([spec]));
            Check("firewall native fallback " + (throws ? "exception" : "verification"), result.Ok && ps.Writes == 1 && native.Writes == 1
                && result.Detail.Contains("（已改用 PowerShell 方式）") && events.Count == 1
                && events[0].Contains(throws ? "InvalidOperationException" : "verification_failed"));
        }
        var successfulPs = new FakeFirewallBackend();
        var eventCount = 0;
        var successful = new FirewallBackendFallback(new FakeFirewallBackend(), successfulPs, (_, _) => eventCount++);
        Check("firewall native success skips fallback", successful.Execute(b => b.Remove()).Ok && successfulPs.Writes == 0 && eventCount == 0);
        var reading = new FirewallBackendFallback(new FakeFirewallBackend { Throws = true }, successfulPs, (_, _) => eventCount++);
        Check("firewall native read fallback audited", reading.Read().Count == 0 && eventCount == 1 && successfulPs.Reads == 1);
    }

    private sealed class FakeFirewallBackend : IFirewallBackend
    {
        public bool Throws, Ok = true;
        public int Writes, Reads;
        public PolicyResult Apply(IReadOnlyList<FirewallRuleSpec> rules) { Writes++; if (Throws) throw new InvalidOperationException(); return new(Ok, "fake", []); }
        public PolicyResult Remove() => Apply([]);
        public IReadOnlyList<CoverageRule> Read() { Reads++; if (Throws) throw new InvalidOperationException(); return []; }
    }
}
