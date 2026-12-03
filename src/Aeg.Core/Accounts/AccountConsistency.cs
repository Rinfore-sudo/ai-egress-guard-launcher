using System.Text.Json.Nodes;
using System.Text.Json;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;

namespace Aeg.Core.Accounts;

public sealed record AccountConsistency(bool Ok, string? Message = null)
{
    public const string CheckId = "AC-01";
    public CheckResult Result => new() { Id = CheckId, Title = "当前账号与线路和规则一致", Status = Ok ? CheckStatus.Pass : CheckStatus.Fail,
        Detail = Message ?? "当前账号的固定线路、出口规则和程序归属规则一致", Leak = !Ok };
    public static AccountConsistency Check(GuardConfig config, AccountStore store, FinalizeRuntime runtime, IEnumerable<string> ownerPaths)
    {
        if (store.HasJournal) return new(true);
        var current = store.Current;
        if (!current.Line.Nodes.Contains(config.Mihomo.PinnedEgress) || runtime.Pinned is not { } pinned ||
            !current.Line.Nodes.Contains(pinned.Now) || !NodeFailover.PinnedMemberMatches(pinned, config.Mihomo.PinnedEgress))
            return new(false, "固定节点不属于当前账号，请重新同步账号");
        if (!JsonNode.DeepEquals(JsonSerializer.SerializeToNode(current.EgressRules, AccountStore.Json), JsonSerializer.SerializeToNode(config.Egress, AccountStore.Json)))
            return new(false, "出口规则与当前账号不一致，请重新同步账号");
        if (config.Accounts is { DesktopSwap: true, DesktopSwapExperimentsPassed: true }) ownerPaths = ownerPaths.Where(OwnerRules.Standalone);
        var expected = store.IsOwner(current.Id) ? Array.Empty<string>() : ownerPaths.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (!(config.Mihomo.OwnerRejectPaths ?? []).ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(expected))
            return new(false, "Desktop / Code 拒绝规则与当前账号归属不一致，请重新同步账号");
        var policy = AccountStore.Clone(config); policy.Mihomo.OwnerRejectPaths = expected.ToList();
        var expectedRules = BuiltinConfig.OwnerRejectRules(policy);
        if (!runtime.Rules.Take(expectedRules.Length).Select(r => r.Type.Replace("-", "").Equals("ProcessPathRegex", StringComparison.OrdinalIgnoreCase) ? "PROCESS-PATH-REGEX," + r.Payload + "," + r.Proxy : "invalid").SequenceEqual(expectedRules) ||
            !BuiltinConfig.ListenerTargets(policy, runtime.Listeners.FirstOrDefault(l => l.Name == config.Mihomo.ProtectedListener.Name), config.Mihomo.ProtectedGroup))
            return new(false, "实际运行的 Desktop / Code 拒绝规则与当前账号归属不一致，请重新同步账号");
        return new(true);
    }
}
