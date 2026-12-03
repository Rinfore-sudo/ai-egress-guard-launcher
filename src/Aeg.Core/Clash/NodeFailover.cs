using Aeg.Core.Mihomo;
using Aeg.Core.Probe;

namespace Aeg.Core.Clash;

public sealed record CandidateProbe(string Node, int? DelayMs, string? Verdict = null);

public sealed record FailoverResult(
    bool Ok,
    bool Switched,
    string? NewNode,
    string Detail,
    IReadOnlyList<CandidateProbe> Probes);

/// <summary>Outcome of testing candidates: the node to pin (if any), and what was tried.</summary>
public sealed record VetResult(string? Node, string Detail, IReadOnlyList<CandidateProbe> Probes);

/// <summary>
/// Candidate-node failover (PLAN-v2 3.4, 3.5). The campus network intermittently blocks the
/// pinned node's high port; same-region nodes on other ports are the fallbacks.
///
/// The protected group still holds exactly one node. A candidate is tested first, through the
/// probe channel, and only one whose exit passes the network rule is pinned: Claude's connections
/// never reach a node that has not been judged, and a bad candidate costs no Clash restart.
/// Switching rewrites the script and restarts Clash inside a maintenance window; PF-11 / RT-06
/// then check the exit again through the protected listener.
/// </summary>
public static class NodeFailover
{
    public static bool PinnedMemberMatches(GroupSnapshot group, string pinned) => group.Members.Contains(pinned) && group.Members.All(m => m == pinned || m == "REJECT") && group.Now == pinned;
    /// <summary>Whole-candidate-walk limit. Claude stays cut off meanwhile, which is safe.</summary>
    public static readonly TimeSpan VetBudget = TimeSpan.FromSeconds(45);
    private const int LookupTimeoutSec = 8;

    /// <summary>Candidates in the user's order, minus the current node and duplicates.</summary>
    public static IReadOnlyList<string> Order(GuardConfig config, Accounts.AccountStore? accounts = null)
        => CandidatePool(config, accounts)
            .Where(n => !string.IsNullOrWhiteSpace(n) && n != config.Mihomo.PinnedEgress)
            .Distinct(StringComparer.Ordinal)
            .ToList();

    public static IReadOnlyList<string> CandidatePool(GuardConfig config, Accounts.AccountStore? accounts = null)
    {
        if (config.Clash.Mode != "builtin") return config.Mihomo.CandidateEgress;
        if (accounts is null && !Accounts.AccountStore.HasState()) return config.Mihomo.CandidateEgress;
        try { accounts ??= new(); return accounts.Enabled ? accounts.FailoverPool() : config.Mihomo.CandidateEgress; }
        catch { return []; }
    }

    /// <summary>
    /// Pure selection: tests candidates in order and stops at the first that answers. Every test
    /// made is appended to <paramref name="probes"/> for the log.
    /// </summary>
    public static string? PickFirstReachable(IEnumerable<string> order, Func<string, int?> delay, List<CandidateProbe> probes)
    {
        foreach (var node in order)
        {
            var d = delay(node);
            probes.Add(new CandidateProbe(node, d));
            if (d is not null) return node;
        }
        return null;
    }

    /// <summary>
    /// Pure selection for the network rule: the first candidate that answers AND whose exit is
    /// Allowed. Unknown is not good enough for a node nobody has vetted. Stops when
    /// <paramref name="outOfTime"/> says so.
    /// </summary>
    public static string? PickFirstAllowed(IEnumerable<string> order, Func<string, int?> delay,
        Func<string, (EgressVerdict Verdict, string Reason)> judge, Func<bool> outOfTime, List<CandidateProbe> probes)
    {
        foreach (var node in order)
        {
            if (outOfTime()) return null;
            var d = delay(node);
            if (d is null) { probes.Add(new CandidateProbe(node, null)); continue; }
            var (verdict, reason) = judge(node);
            probes.Add(new CandidateProbe(node, d, reason));
            if (verdict == EgressVerdict.Allowed) return node;
        }
        return null;
    }

    /// <summary>Tests candidates and returns the one to pin. Changes nothing but the probe group.</summary>
    public static VetResult Vet(GuardConfig config, MihomoClient client, AuditLog audit)
    {
        var order = Order(config);
        var probes = new List<CandidateProbe>();
        if (order.Count == 0) return new VetResult(null, "未配置候选节点，无法自动切换", probes);

        // Per-node confirmed IPs cannot vet a node seen for the first time. That mode keeps the
        // old order of events: switch to the first that answers, PF-11 then asks for confirmation.
        if (!EgressPolicy.UsesNetworkRule(config.Egress) && !(config.Clash.Mode == "builtin" && Accounts.AccountStore.HasState()))
        {
            var reachableStarted = DateTimeOffset.Now;
            var reachable = PickFirstReachable(
                order.TakeWhile(_ => DateTimeOffset.Now - reachableStarted <= VetBudget),
                n => client.TestNodeDelay(n, 4000), probes);
            return new VetResult(reachable, reachable is null ? NoneDetail : "", probes);
        }

        if (!ProbeChannel.Available(client))
            return new VetResult(null, "探测通道不存在，需要先\"重新写入 Clash 配置\"", probes);

        var started = DateTimeOffset.Now;
        var next = PickFirstAllowed(order, n => client.TestNodeDelay(n, 4000),
            n => ProbeChannel.Judge(config, client, n, LookupTimeoutSec),
            () => DateTimeOffset.Now - started > VetBudget, probes);

        if (next is null)
        {
            audit.Write("failover_none_allowed", new { tried = probes.Count });
            return new VetResult(null, probes.Any(p => p.DelayMs is not null)
                ? "能连上的候选节点出口都没有通过判定，保持断网（不会改走其他出口）"
                : NoneDetail, probes);
        }
        return new VetResult(next, "", probes);
    }

    private const string NoneDetail = "所有候选节点都连不上，保持断网（不会改走其他出口）";

    /// <summary>Switches to the first candidate that passes. Call only after the pinned node failed.</summary>
    public static FailoverResult TryFailover(GuardConfig config, MihomoClient client, AuditLog audit, bool automatic = false)
    {
        if (Accounts.AccountTransaction.BlocksRelease(out var accountReason)) return new(false, false, null, accountReason!, []);
        if (automatic && config.Mihomo.FailoverMode == "fixed")
            return new FailoverResult(false, false, null, "已设为不自动切换", Array.Empty<CandidateProbe>());

        // W54 P0-3: 不持有全局 ChangeLock 执行耗时网络测速（Vet）；先选出可用节点并记录原节点，
        // 真正切换与写配置时由 SwitchTo 持有 ChangeLock 并校验 expectedPinned 防并发覆盖。
        var expectedPinned = config.Mihomo.PinnedEgress;
        var vet = Vet(config, client, audit);
        return vet.Node is null
            ? new FailoverResult(false, false, null, vet.Detail, vet.Probes)
            : SwitchTo(config, vet.Node, audit, expectedPinned: expectedPinned, automatic: automatic) with { Probes = vet.Probes };
    }

    /// <summary>
    /// Makes <paramref name="node"/> the pinned node and restarts Clash to apply it. With
    /// <paramref name="expectedPinned"/>, gives up if the pinned node moved since the candidate
    /// was tested: that result answered a question nobody is asking any more.
    /// </summary>
    public static FailoverResult SwitchTo(GuardConfig config, string node, AuditLog audit, string? expectedPinned = null, bool automatic = false)
    {
        var none = Array.Empty<CandidateProbe>();
        if (Accounts.AccountTransaction.BlocksRelease(out var accountReason)) return new(false, false, null, accountReason!, none);
        if (config.Clash.Mode == "builtin" && Accounts.AccountStore.HasState() && !CandidatePool(config).Contains(node)) return new(false, false, null, "不能使用其他账号的线路", none);
        using var change = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (change is null) return new FailoverResult(false, false, null, "其他操作正在进行，稍后再试", none);

        if (automatic && config.Mihomo.FailoverMode == "fixed") return new FailoverResult(false, false, null, "已设为不自动切换", none);

        var previous = config.Mihomo.PinnedEgress;
        if (expectedPinned is not null && previous != expectedPinned)
            return new FailoverResult(false, false, null, "固定节点已被其他操作更换，本次切换取消", none);

        if (config.Clash.Mode == "builtin")
        {
            if (!CoreHost.HasLocalOwner(config)) return new(false, false, null, "先打开启动器", none);
            var selection = Aeg.Core.Install.NodeSelection.FromConfig(config) with { Pinned = node };
            var applied = new BuiltinTransaction().Apply(config, null, selection, false, Aeg.Core.Install.NodeSelection.FromConfig(config));
            return new(applied.Ok, applied.Ok, applied.Ok ? node : null, applied.Detail, none);
        }

        // Refuse to overwrite a script someone edited by hand; the explicit provision path asks.
        if (ClashProvisioner.Inspect(config) is not (ScriptState.Current or ScriptState.Stale))
            return new FailoverResult(false, false, null,
                "增强脚本被手动修改过或找不到，未自动切换。请先\"重新写入 Clash 配置\"。", none);

        // Opened before the config changes: from that moment the monitor compares the new name
        // with the old runtime group, and without this window it would quarantine Claude.
        using var maintenance = Monitor.MaintenanceWindow.Begin("switch pinned node", 90, audit);

        GuardConfigStore.SetPinnedEgress(config, node);
        var write = ClashProvisioner.WriteScript(config, overwriteTampered: true);
        if (!write.Ok)
        {
            GuardConfigStore.SetPinnedEgress(config, previous);
            return new FailoverResult(false, false, null, "写入脚本失败: " + write.Detail, none);
        }

        var restart = ClashManager.Restart(config, readyTimeoutSec: 30);
        if (restart.Ok && ScriptRecovery.RuntimeHealthy(config)) ScriptRecovery.SaveLastGood(config);
        else
        {
            GuardConfigStore.SetPinnedEgress(config, previous);
            var restored = ScriptRecovery.Rollback(config);
            return new FailoverResult(false, false, null, restored.Detail, none);
        }
        // Audit log stays free of node names: record the candidate position only.
        audit.Write("failover_switch", new
        {
            candidateIndex = config.Mihomo.CandidateEgress.IndexOf(node),
            ok = restart.Ok,
            detail = restart.Detail
        });

        return restart.Ok
            ? new FailoverResult(true, true, node, "已切换并重启 Clash", none)
            // The config and script already name the new node; Clash state is unknown, and every
            // check fails closed until it is back, so there is nothing safer to roll back to.
            : new FailoverResult(false, true, node, "已切换，但 Clash 重启未就绪: " + restart.Detail, none);
    }
}

/// <summary>
/// A second loopback listener, bound to a group that normally selects REJECT. It lets the guard
/// see a candidate's exit from outside without touching the protected group. While a node is
/// selected (a few seconds) any local process could use the port, the same exposure 7901 has all
/// the time, so a probe always ends by selecting REJECT, reading that back and closing its
/// connections. A process that died mid-probe is cleaned up by <see cref="EnsureClosed"/>.
/// </summary>
public static class ProbeChannel
{
    /// <summary>Reads only the candidate listener; always closes its group and connections.</summary>
    public static EgressInfo? Lookup(GuardConfig config, MihomoClient client, string node, int timeoutSec,
        Func<int, int, EgressInfo?>? lookup = null)
    {
        using var probeHold = ProbeLock.TryEnter(ProbeLock.DefaultWaitMs);
        if (probeHold is null) return null;
        EgressInfo? info = null;
        try
        {
            if (config.Mihomo.ProbeListener.Port == 7902
                && client.SelectProxy(ClashProvisioner.ProbeGroupName, node)
                && client.GetGroupNow(ClashProvisioner.ProbeGroupName) == node)
                info = (lookup ?? EgressProbe.LookupThroughListener)(7902, timeoutSec);
        }
        catch { }
        finally { if (!Close(config, client)) info = null; }
        return info;
    }

    public static bool Available(MihomoClient client)
    {
        try { return client.TryGetGroup(ClashProvisioner.ProbeGroupName) is not null; }
        catch { return false; }
    }

    /// <summary>Selects the node, reads its exit through the probe listener, closes the channel.</summary>
    public static (EgressVerdict Verdict, string Reason) Judge(GuardConfig config, MihomoClient client, string node, int timeoutSec)
        => Judge(config, client, node, timeoutSec, acquireProbeLock: null);

    internal static (EgressVerdict Verdict, string Reason) Judge(GuardConfig config, MihomoClient client, string node, int timeoutSec, Func<IDisposable?>? acquireProbeLock)
    {
        using var probeHold = acquireProbeLock is not null ? acquireProbeLock() : ProbeLock.TryEnter(ProbeLock.DefaultWaitMs);
        if (probeHold is null) return (EgressVerdict.Unknown, "探测通道正忙，请稍后重试");
        var group = ClashProvisioner.ProbeGroupName;
        (EgressVerdict Verdict, string Reason) result = (EgressVerdict.Unknown, "查不到出口");
        try
        {
            if (!client.SelectProxy(group, node) || client.GetGroupNow(group) != node)
                return result = (EgressVerdict.Unknown, "探测通道切换失败");
            for (var attempt = 0; attempt < 2; attempt++)
            {
                var info = EgressProbe.LookupThroughListener(config.Mihomo.ProbeListener.Port, timeoutSec);
                if (info is null) continue;
                var verdict = EgressPolicy.Judge(config.Egress, node, info, out var reason);
                if (verdict != EgressVerdict.Unknown || attempt == 1) { result = (verdict, reason); break; }
            }
        }
        catch (Exception ex)
        {
            result = (EgressVerdict.Unknown, "探测失败: " + ex.GetType().Name);
        }
        finally
        {
            // W43 C2: an answer counts only if the channel is confirmed closed again.
            if (!Close(config, client) && result.Verdict == EgressVerdict.Allowed) result = (EgressVerdict.Unknown, "探测通道没能关闭");
        }
        return result;
    }

    public static bool Close(GuardConfig config, MihomoClient client)
    {
        var group = ClashProvisioner.ProbeGroupName;
        try
        {
            var closed = client.SelectProxy(group, config.Mihomo.RejectName) && client.GetGroupNow(group) == config.Mihomo.RejectName;
            foreach (var id in client.ConnectionsThrough(group)) closed = client.CloseConnection(id) && closed;
            return closed;
        }
        catch { return false; }
    }

    /// <summary>
    /// Selects REJECT again if a probe was left open, and clears connections left behind (REJECT
    /// only stops new ones). Takes the change lock without waiting: an open channel while someone
    /// else holds the lock may be their probe in progress.
    /// </summary>
    public static void EnsureClosed(GuardConfig config, MihomoClient client, AuditLog audit)
    {
        try
        {
            var now = client.TryGetGroup(ClashProvisioner.ProbeGroupName)?.Now;
            if (now is null) return;
            if (now == config.Mihomo.RejectName && client.ConnectionsThrough(ClashProvisioner.ProbeGroupName).Count == 0) return;
            using var change = ChangeLock.TryEnter(config, 0);
            if (change is null) return;
            using var probeHold = ProbeLock.TryEnter(0);
            if (probeHold is null) return;
            audit.Write("probe_channel_closed", new { ok = Close(config, client) });
        }
        catch { }
    }
}
