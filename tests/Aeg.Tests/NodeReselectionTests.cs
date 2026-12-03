using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestNodeReselection()
    {
        var last = Path.Combine("data", "clash-backup", "last-good.js");
        (GuardConfig Config, FakeFinalizeFiles Files, FakeFinalizeRuntime Runtime, NodeSelection Next) Fixture()
        {
            var c = Bootstrap.CreateDraft("verge.exe", "verge", "script.js", "config.json"); c.SetupStage = null;
            c.Mihomo.PinnedEgress = "old-b"; c.Mihomo.CandidateEgress = ["old-b", "old-a"];
            c.Mihomo.CandidateRule = new() { Include = ["old"], RequireAll = ["old"], Exclude = ["bad"] };
            c.Mihomo.CandidateSource = "rule"; c.Mihomo.FailoverMode = "fixed";
            c.Egress.AllowedAsns = ["AS64501"]; c.Egress.AllowedCountries = ["JP"];
            var listeners = new[] {
                new RuntimeListener { Name = c.Mihomo.ProtectedListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7901, Proxy = ClashProvisioner.ProtectedGroupName },
                new RuntimeListener { Name = c.Mihomo.ProbeListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7902, Proxy = ClashProvisioner.ProbeGroupName },
                new RuntimeListener { Name = c.Mihomo.ToolsListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7903 } };
            var rules = c.Mihomo.ProtectedProcessPatterns.Select(p => new RuntimeRule("ProcessPathRegex", p, "REJECT"))
                .Concat(c.Dns.BlockedDomains().Select(d => new RuntimeRule("DomainSuffix", d, "REJECT")))
                .Concat(c.Dns.EffectiveBlockedCidrs().Select(cidr => new RuntimeRule(DnsSection.CidrRuleType(cidr), cidr, "REJECT")))
                .Append(new RuntimeRule("IN-NAME", c.Mihomo.ToolsListener.Name, ClashProvisioner.ToolsGroupName)).ToArray();
            var runtime = new FakeFinalizeRuntime(new(listeners,
                new(new[] { ClashProvisioner.PinnedGroupName, "REJECT" }, ClashProvisioner.PinnedGroupName),
                new(new[] { "new-a", "REJECT" }, "new-a"), new(new[] { "REJECT" }, "REJECT"), false, rules, "always", ScriptState.Current));
            var files = new FakeFinalizeFiles();
            files.Data["config.json"] = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(c, GuardConfig.JsonOptions));
            var root = JsonNode.Parse(files.Data["config.json"])!; root["preserveUnknown"] = 42; files.Data["config.json"] = Encoding.UTF8.GetBytes(root.ToJsonString());
            files.Data["script.js"] = Encoding.UTF8.GetBytes(ClashProvisioner.BuildScript(c));
            files.Data[last] = files.Data["script.js"].ToArray();
            var next = new NodeSelection("new-a", ["new-a", "new-b"], new() { RequireAll = ["new"] }, ["AS64500"], ["US"], "list", "auto");
            return (c, files, runtime, next);
        }
        ReselectionResult Run((GuardConfig Config, FakeFinalizeFiles Files, FakeFinalizeRuntime Runtime, NodeSelection Next) f,
            Action<int, IReadOnlyList<string>>? audit = null) => NodeReselection.Run(f.Config, f.Next, "data", f.Runtime, f.Files, () => new FinalizeScope(), audit);

        var initialFixture = Fixture(); var initial = NodeSelection.FromConfig(initialFixture.Config);
        Check("reselection initial from current config", initial.Pinned == "old-b" && initial.Candidates.SequenceEqual(new[] { "old-b", "old-a" }) && initial.Countries.SequenceEqual(new[] { "JP" }) && initial.Asns.SequenceEqual(new[] { "AS64501" }) && initial.Source == "rule" && initial.Failover == "fixed" && initial.Rule.Exclude.SequenceEqual(new[] { "bad" }));
        initialFixture.Config.Mihomo.CandidateEgress.Reverse(); initialFixture.Config.Mihomo.CandidateRule.RequireAll.Add("changed");
        Check("reselection initial is independent snapshot", initial.Candidates[0] == "old-b" && initial.Rule.RequireAll.Count == 1);
        var unchanged = Fixture(); unchanged.Next = NodeSelection.FromConfig(unchanged.Config);
        var noChange = Run(unchanged);
        Check("reselection unchanged no restart or writes", noChange.Ok && !noChange.Changed && noChange.Detail == "没有变化" && unchanged.Files.Writes.Count == 0 && unchanged.Runtime.RestartCount == 0 && unchanged.Runtime.Windows == 0);
        var success = Fixture(); int auditCount = 0; string auditCountries = "";
        var succeeded = Run(success, (count, countries) => { auditCount = count; auditCountries = string.Join(",", countries); });
        var saved = JsonNode.Parse(success.Files.Read("config.json"), new JsonNodeOptions { PropertyNameCaseInsensitive = true })!;
        Check("reselection success writes last good", succeeded.Ok && succeeded.Changed && success.Runtime.RestartCount == 1 && success.Runtime.Reads == 1 && success.Runtime.Probes == 1 && success.Files.Read(last).SequenceEqual(success.Files.Read("script.js")) && success.Files.Read(last).SequenceEqual(Encoding.UTF8.GetBytes(ClashProvisioner.BuildScript(success.Config))));
        Check("reselection persists full policy and unknown keys", success.Next.SameAs(NodeSelection.FromConfig(success.Config)) && saved["mihomo"]!["pinnedEgress"]!.GetValue<string>() == "new-a" && saved["mihomo"]!["candidateEgress"]!.AsArray().Count == 2 && saved["mihomo"]!["candidateRule"]!["requireAll"]![0]!.GetValue<string>() == "new" && saved["egress"]!["allowedAsns"]![0]!.GetValue<string>() == "AS64500" && saved["egress"]!["allowedCountries"]![0]!.GetValue<string>() == "US" && saved["setupStage"] is null && saved["preserveUnknown"]!.GetValue<int>() == 42);
        Check("reselection backs up before config writes", success.Files.Writes[0].Contains("config-backup") && success.Files.Read(success.Files.Writes[0]).SequenceEqual(Fixture().Files.Read("config.json")));
        Check("reselection audit count and country only", auditCount == 2 && auditCountries == "US");
        var persisted = JsonSerializer.Deserialize<GuardConfig>(success.Files.Read("config.json"), GuardConfig.JsonOptions)!;
        Check("reselection persisted policy loads with original connection", success.Next.SameAs(NodeSelection.FromConfig(persisted)) && persisted.Mihomo.ControllerPipe == success.Config.Mihomo.ControllerPipe && persisted.Clash.ScriptFile == success.Config.Clash.ScriptFile);
        foreach (var failure in new[] { "runtime", "rejected", "unknown", "restart", "commit" }) {
            var f = Fixture(); var before = NodeSelection.FromConfig(f.Config); var oldJson = f.Files.Read("config.json").ToArray(); var oldGood = f.Files.Read(last).ToArray();
            if (failure == "runtime") f.Runtime.State = f.Runtime.State with { SafeMode = true };
            if (failure == "rejected") f.Runtime.Observations.Enqueue(new("192.0.2.1", "US", "AS64599"));
            if (failure == "unknown") for (var i = 0; i < 3; i++) f.Runtime.Observations.Enqueue(null);
            if (failure == "restart") f.Runtime.Restarts.Enqueue(false);
            if (failure == "commit") f.Files.FailWrite = last;
            var result = Run(f);
            Check("reselection rollback " + failure, !result.Ok && (failure == "commit" || result.RolledBack) && before.SameAs(NodeSelection.FromConfig(f.Config)) && f.Files.Read("config.json").SequenceEqual(oldJson) && f.Files.Read("script.js").SequenceEqual(oldGood) && f.Files.Read(last).SequenceEqual(oldGood) && f.Runtime.RestartCount == 2);
            if (failure == "runtime") Check("reselection rollback message", result.Detail == "新选择未通过验证，已恢复原来的节点" && f.Runtime.Probes == 0);
            if (failure == "rejected") Check("reselection rejected stops probing", f.Runtime.Probes == 1);
        }
        var locked = Fixture(); var lockedBefore = NodeSelection.FromConfig(locked.Config);
        var lockResult = NodeReselection.Run(locked.Config, locked.Next, "data", locked.Runtime, locked.Files, () => null);
        Check("reselection lock unavailable no mutation", !lockResult.Ok && locked.Files.Writes.Count == 0 && locked.Runtime.Windows == 0 && locked.Runtime.RestartCount == 0 && lockedBefore.SameAs(NodeSelection.FromConfig(locked.Config)));
        var stale = Fixture(); var staleResult = NodeReselection.Run(stale.Config, stale.Next, "data", stale.Runtime, stale.Files, () => new FinalizeScope(), expected: stale.Next);
        Check("reselection stale window rejected", !staleResult.Ok && stale.Files.Writes.Count == 0 && stale.Runtime.RestartCount == 0);
        var missing = Fixture(); missing.Files.Data.Remove(last);
        Check("reselection missing last good no changes", !Run(missing).Ok && missing.Files.Writes.Count == 0 && missing.Runtime.RestartCount == 0);
        var edited = Fixture(); edited.Files.Data["script.js"] = Encoding.UTF8.GetBytes("hand edited");
        Check("reselection foreign script preserved", !Run(edited).Ok && edited.Files.Writes.Count == 0 && edited.Runtime.RestartCount == 0);
    }
}
