using Aeg.Core.Mihomo;

namespace Aeg.Core.Clash;

public enum NodeSyncState
{
    /// <summary>No rule configured: the hand-written list stays as it is.</summary>
    NoRule,
    /// <summary>Could not read the node list, or another change is running. Nothing changed.</summary>
    Failed,
    Unchanged,
    Updated
}

public sealed record NodeSyncResult(NodeSyncState State, int Added, int Removed, bool PinnedMissing, string Detail);

/// <summary>
/// Keeps the candidate list in step with the subscription. Providers rename nodes, and a name in
/// the config that no longer exists is a candidate that can never be used. A rule (name keywords)
/// says which nodes qualify; every candidate still has to pass the exit check before it is pinned,
/// so a misleading name cannot get traffic onto a wrong exit.
/// </summary>
public static class NodeSync
{
    public static bool Matches(CandidateRule rule, string node)
        => !ClashSubscription.HasControlCharacters(node) // W43 C6: also for names read from a Verge controller
           && (rule.Include.Count == 0 || rule.Include.Any(k => node.Contains(k, StringComparison.OrdinalIgnoreCase)))
           && rule.RequireAll.All(k => node.Contains(k, StringComparison.OrdinalIgnoreCase))
           && (rule.Include.Count > 0 || rule.RequireAll.Count > 0)
           && !rule.Exclude.Any(k => node.Contains(k, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Pure: surviving candidates keep the user's order, newly matching nodes follow in name
    /// order, vanished or no longer matching ones drop out.
    /// </summary>
    public static IReadOnlyList<string> Merge(IReadOnlyList<string> current, IReadOnlyList<string> available, CandidateRule rule)
    {
        var qualifying = available.Where(n => Matches(rule, n)).ToHashSet(StringComparer.Ordinal);
        var kept = current.Where(qualifying.Contains).Distinct(StringComparer.Ordinal).ToList();
        var added = qualifying.Except(kept).OrderBy(n => n, StringComparer.Ordinal);
        return kept.Concat(added).ToList();
    }

    public static NodeSyncResult? EvaluateListMode(string source, IReadOnlyList<string> available, string pinned)
    {
        if (source != "list") return null;
        var missing = !available.Contains(pinned);
        return new NodeSyncResult(NodeSyncState.NoRule, 0, 0, missing, missing ? "固定节点已不在订阅里，候选保持手选列表" : "固定节点仍在订阅里，候选保持手选列表");
    }

    /// <summary>Reads the running node list and rewrites the candidates when they changed.</summary>
    public static NodeSyncResult Sync(GuardConfig config, MihomoClient client, AuditLog audit, int lockWaitMs = 0)
    {
        using var change = ChangeLock.TryEnter(config, lockWaitMs);
        if (change is null) return new NodeSyncResult(NodeSyncState.Failed, 0, 0, false, "其他操作正在进行，稍后再更新节点");

        var available = client.TryListNodes();
        if (available is null)
            return new NodeSyncResult(NodeSyncState.Failed, 0, 0, false, "读不到节点列表，候选保持不变");

        if (config.Clash.Mode == "builtin" && Accounts.AccountStore.HasState())
        {
            try { new Accounts.AccountStore().ValidateLines(available); }
            catch { return new NodeSyncResult(NodeSyncState.Failed, 0, 0, false, "账号记录需要恢复，线路保持不变"); }
        }

        var listResult = EvaluateListMode(config.Mihomo.CandidateSource, available, config.Mihomo.PinnedEgress);
        if (listResult is not null) return listResult;
        if (available.Count == 0)
            return new NodeSyncResult(NodeSyncState.Failed, 0, 0, false, "读不到节点列表，候选保持不变");

        var pinnedMissing = !available.Contains(config.Mihomo.PinnedEgress);
        var rule = config.Mihomo.CandidateRule;
        if (rule.Include.Count == 0 && rule.RequireAll.Count == 0)
            return new NodeSyncResult(NodeSyncState.NoRule, 0, 0, pinnedMissing, "未配置候选规则，候选保持手写列表");

        var current = config.Mihomo.CandidateEgress;
        var merged = Merge(current, available, rule);
        if (merged.Count == 0)
            return new NodeSyncResult(NodeSyncState.Unchanged, 0, 0, pinnedMissing, "订阅里没有符合候选规则的节点，候选保持不变");
        if (merged.SequenceEqual(current))
            return new NodeSyncResult(NodeSyncState.Unchanged, 0, 0, pinnedMissing, $"候选节点已是最新（{merged.Count} 个）");

        var added = merged.Except(current).Count();
        var removed = current.Except(merged).Count();
        GuardConfigStore.SetCandidates(config, merged);
        audit.Write("node_sync", new { added, removed, total = merged.Count, pinnedMissing });
        return new NodeSyncResult(NodeSyncState.Updated, added, removed, pinnedMissing,
            $"候选节点已更新：新增 {added} 个，移除 {removed} 个，共 {merged.Count} 个");
    }
}
