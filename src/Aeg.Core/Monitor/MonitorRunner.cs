using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aeg.Core.Apps;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.Policy;
using Aeg.Core.Probe;
using Aeg.Core.Quarantine;
using Aeg.Core.Win;

namespace Aeg.Core.Monitor;

public enum GuardState
{
    Unarmed, Armed, Preflighting, Blocked, Ready, Launching,
    Running, Degraded, Quarantining, Quarantined
}

public sealed record InvariantResult(string Id, bool Ok, string Detail, bool IsViolation);

/// <summary>
/// Debounced change detector for the core's runtime config file (W43 D4). A new stamp must hold for
/// one more observation before it counts, so a probe is not fired while the core is still reloading.
/// </summary>
internal sealed class RuntimeConfigWatch
{
    private (DateTime Written, long Length)? _stamp;
    private (DateTime Written, long Length)? _pending;

    public bool Changed((DateTime Written, long Length)? stamp)
    {
        if (stamp is null) return false;
        if (_stamp is null) { _stamp = stamp; return false; }
        if (stamp == _stamp) { _pending = null; return false; }
        if (_pending != stamp) { _pending = stamp; return false; }
        _stamp = stamp;
        _pending = null;
        return true;
    }
}

public sealed class MonitorReport
{
    public GuardState State { get; internal set; } = GuardState.Armed;
    public List<InvariantResult> Invariants { get; } = new();
    public string? LastProbeObserved { get; internal set; }
    public bool ProbeOk { get; internal set; }
    public QuarantineReport? LastQuarantine { get; internal set; }
    public DateTimeOffset? DegradedSince { get; internal set; }
    /// <summary>Last tick at which every invariant passed; basis for the exposure window.</summary>
    public DateTimeOffset? LastCleanAt { get; internal set; }
    /// <summary>Most recent candidate failover attempt (null until one happens). Display only.</summary>
    public Clash.FailoverResult? LastFailover { get; internal set; }
    /// <summary>Increments on every failover attempt so callers can tell a new one from the last.</summary>
    public int FailoverAttempts { get; internal set; }
}

/// <summary>
/// Watches configuration drift, not packets. A violation isolates; "can't tell" (network down,
/// probe unreachable) degrades instead, because quarantining for a captive-portal timeout would
/// punish the user for the campus network's behaviour.
/// </summary>
public sealed class MonitorRunner : IDisposable
{
    public event Action<string>? ModeNotice;
    private readonly GuardConfig _config;
    private readonly AuditLog _audit;
    private List<ResolvedApp> _apps;
    private readonly DesktopUpdateSession _desktopUpdate;
    public void AcceptPaths(List<ResolvedApp> apps) => _apps = apps;
    private MihomoClient? _mihomo;
    private int _ticksSinceProbe;
    private int _probeIntervalTicks;

    // RT-12 network-change debounce: a signature change must hold across two consecutive
    // ticks before it is treated as real, so DHCP renew jitter does not trigger spurious checks.
    private string? _lastNetworkSignature;
    private string? _pendingNetworkSignature;
    private bool _forceProbeNext;

    // Candidate failover: the pinned node must fail its delay test on this many consecutive
    // ticks before switching, so one dropped packet does not restart Clash.
    private const int FailoverAfterFailedTicks = 2;
    private int _nodeFailStreak;
    private DateTime? _maintenanceEndedAt = DateTime.MinValue; // MinValue: no maintenance seen yet, no grace
    private Task<(VetResult Vet, string PinnedAtStart)>? _vetJob;
    private static readonly TimeSpan NodeSyncInterval = TimeSpan.FromMinutes(10);
    private DateTimeOffset _lastNodeSync = DateTimeOffset.MinValue;

    // RT-17 baseline: the browser policy hash when monitoring started (PF-24 vouched for it then).
    // Null until a policy file exists; an install during the session sets it on first sight.
    private readonly BrowserPolicyBaseline _browserPolicy = new(Browser.BrowserManager.PolicyHash());

    /// <summary>
    /// When true, transient Clash-side failures (controller gone, listener not yet up, group
    /// missing) are reported as "inconclusive" rather than "violation", so a scheduled restart of
    /// Clash Verge degrades the guard instead of quarantining Claude. Firewall and NRPT failures
    /// are NOT demoted: the block rules stay up during maintenance, so losing them is still real.
    /// </summary>
    public bool MaintenanceMode { get; set; }

    // Effective maintenance for the current tick: the in-process flag OR a cross-process marker
    // written by whoever is restarting Clash (see MaintenanceWindow). Evaluated at the start of
    // the tick and re-checked before a Clash-side violation stands; once on, it stays on for the
    // rest of the tick.
    private bool _inMaintenance;
    private bool _wasInMaintenance;
    private bool _maintenanceExhausted;

    /// <summary>True while the last tick ran under maintenance (either source).</summary>
    public bool InMaintenance => _inMaintenance;

    public MonitorReport Report { get; } = new();
    public TrafficWatch? Watch { get; set; }

    internal const string FailoverClosedTrigger = "failover_closed";
    internal const string BuiltinQuarantinedTrigger = "builtin_quarantined";
    internal Func<GuardConfig, string, AuditLog, string?, bool, FailoverResult>? SwitchFailoverOverride { get; set; }
    internal Func<bool>? ConnectControllerOverride { get; set; }
    internal Func<GuardConfig, bool>? IsBuiltinQuarantinedOverride { get; set; }
    internal Func<string, QuarantineReport>? QuarantineOverride { get; set; }

    public static InvariantResult EvaluateLoopback(LoopbackSnapshot snapshot)
    {
        if (snapshot.ObservationFailed) return new("RT-19", false, "回环连接观察失败", false);
        if (snapshot.KnownInLastMinute >= 3) return new("RT-19", false, "一分钟内发现至少三条外部代理连接", true);
        // One connection that stays up is the same leak as several short ones (W43 D2). Only entries
        // known to be proxies count; a long connection to an unknown local port (an MCP server) does not.
        if (snapshot.PersistentKnown > 0) return new("RT-19", false, "Claude 程序一直连着别的代理入口，没有走固定线路", true);
        if (snapshot.KnownInLastMinute > 0) return new("RT-19", false, "发现受保护程序连接其他代理入口", false);
        return new("RT-19", true, snapshot.UnknownConnections > 0 ? "发现未知回环连接，未计入隔离阈值" : "未发现其他代理入口连接", false);
    }

    public static InvariantResult EvaluateTraffic(TrafficSnapshot snapshot)
        => EvaluateTrafficHealth(new(snapshot.ControllerLost, snapshot.ViolationsInLastMinute));

    internal static InvariantResult EvaluateTrafficHealth(TrafficHealth health)
    {
        if (health.ControllerLost) return new("RT-18", false, "流量观察器连不上控制器", false);
        if (health.ViolationsLastMinute >= 3) return new("RT-18", false, "Claude 程序反复没走固定线路", true);
        if (health.ViolationsLastMinute > 0) return new("RT-18", false, "Claude 程序没走固定线路", false);
        return new("RT-18", true, "流量走向正常", false);
    }

    public MonitorRunner(GuardConfig config, List<ResolvedApp> apps, AuditLog? audit = null, DesktopUpdateSession? desktopUpdate = null)
    {
        _audit = audit ?? new AuditLog(AuditLog.UserDataDir());
        _config = config;
        _apps = apps;
        _desktopUpdate = desktopUpdate ?? new();
        _probeIntervalTicks = Math.Max(1, config.Egress.ProbeIntervalSec / PollIntervalSec(config));
    }

    /// <summary>
    /// The poll interval every caller must use (W43 D1). A config value of hours would switch the
    /// monitor off in all but name, so it is capped; below one second makes no sense either.
    /// </summary>
    public const int MaxPollIntervalSec = 60;
    public static int PollIntervalSec(GuardConfig config) => Math.Clamp(config.Monitor.PollIntervalSec, 1, MaxPollIntervalSec);

    public bool ConnectController()
    {
        try
        {
            _mihomo?.Dispose();
            _mihomo = MihomoClient.FromConfig(_config);
            return _mihomo.TryGetVersion() is not null;
        }
        catch
        {
            _mihomo = null;
            return false;
        }
    }

    // 统一汇总本轮证据：明确违规优先于证据不足；无法确认的轮次不能刷新最后通过时间。
    internal sealed class TickFindings(MonitorReport report)
    {
        internal List<string> Violations { get; } = new();
        private bool _inconclusive;

        internal void Record(InvariantResult result, bool countInconclusive = true)
        {
            report.Invariants.Add(result);
            if (result.IsViolation) Violations.Add(result.Id);
            else if (countInconclusive && !result.Ok) _inconclusive = true;
        }

        internal void CheckFirewall(JsonElement facts, IReadOnlyList<ResolvedApp> apps, DesktopUpdateSession desktopUpdate)
        {
            // RT-04 观察独立的进程连接证据；RT-05 核对防火墙规则。
            Record(EvaluateProcessConnections(facts, apps.Any(a => a.Found)));
            Record(EvaluateFirewallRules(facts, apps, desktopUpdate));
        }

        internal bool TryCompleteWithoutQuarantine(DateTimeOffset now)
        {
            if (Violations.Count > 0) return false;
            if (_inconclusive)
            {
                report.State = GuardState.Degraded;
                report.DegradedSince ??= now;
            }
            else
            {
                report.State = GuardState.Running;
                report.DegradedSince = null;
                report.LastCleanAt = now;
            }
            return true;
        }
    }

    public void Tick(JsonElement facts)
    {
        Report.Invariants.Clear();
        _desktopUpdate.Reconcile(DesktopUpdateClassifier.Rules(facts));
        _desktopUpdate.Observe(DesktopUpdateClassifier.Discover(ProtectedAppResolver.Resolve(_config, facts), facts), DesktopUpdateSession.Stop);
        var findings = new TickFindings(Report);

        // The CLI or a second process may have switched the pinned node; judging the healthy new
        // group against the old name would quarantine Claude.
        GuardConfigStore.Refresh(_config);

        _inMaintenance = MaintenanceMode | MaintenanceWindow.IsActive(out var maintenanceReason);
        NoteMaintenanceTransition(maintenanceReason);
        if (MaintenanceWindow.Exhausted != _maintenanceExhausted)
        {
            _maintenanceExhausted = !_maintenanceExhausted;
            if (_maintenanceExhausted) _audit.Write("maintenance_marker_ignored", new { maxContinuousSec = (int)MaintenanceWindow.MaxContinuous.TotalSeconds });
        }

        // Clash restarts can change the controller pipe name (verge-mihomo-<mode>-<hash>), and a
        // transport resolves that name once. Re-resolve before judging, otherwise the monitor
        // keeps knocking on a dead pipe and, once maintenance ends, quarantines a healthy setup.
        EnsureController();

        // Pinned node down for a while and candidates configured: switch before judging, so the
        // checks below (and the forced egress probe) see the new node.
        if (MaybeFailover()) return;

        // 若自带内核已处于受控闭门隔离态（core/state.json Quarantined=true），同步收口隔离态并结束本轮，
        // 避免 CheckGroup 将自家闭门 REJECT 误判为 RT-01（外部篡改不会将 state.json 写为 true）。
        if (IsBuiltinQuarantined())
        {
            EnterControlledQuarantine(BuiltinQuarantinedTrigger);
            return;
        }

        // RT-12: detect network change first; it may force an immediate probe this tick.
        CheckNetworkChange(facts);
        // W43 D4: Verge refreshed the subscription (or anything else rewrote the core's config): re-probe soon.
        if (CheckRuntimeConfigChange(RuntimeStamp(_config.Mihomo.RuntimeConfigPath)))
        {
            _audit.Write("runtime_config_changed", new { forcedProbe = true });
            Report.Invariants.Add(new("RT-12", true, "运行配置有变化，本轮复查出口", false));
        }

        // RT-01: group membership and current selection
        findings.Record(DemoteClashSide(CheckGroup()));

        // RT-02: listener still present, still bound to loopback, still pins to the group
        findings.Record(DemoteClashSide(CheckListener()));

        // RT-03: protected connections all end at the pinned egress
        findings.Record(DemoteClashSide(CheckConnectionChains()));

        findings.CheckFirewall(facts, _apps, _desktopUpdate);

        // RT-06: egress hasn't drifted (on the configured cadence, or forced by a network change)
        var rt06 = MaybeProbe();
        if (rt06 is not null)
            findings.Record(rt06);

        // RT-07: protected paths unchanged
        findings.Record(CheckPaths(facts));

        // RT-09: controller alive
        findings.Record(DemoteClashSide(CheckController()));

        // RT-11: our NRPT rules are still effective; try to restore, isolate only if that fails.
        var rt11 = CheckNrpt(facts);
        if (!rt11.IsViolation)
            findings.Record(rt11);
        else
        {
            Report.Invariants.Add(rt11);
            var restored = TryRestoreNrpt();
            if (restored) Report.Invariants.Add(new("RT-11", true, "NRPT was missing and has been restored", false));
            else findings.Violations.Add(rt11.Id);
        }

        // RT-14: no plaintext/system/DHCP nameservers crept into the runtime config
        findings.Record(CheckDnsDrift(), countInconclusive: false);

        // RT-15: rule mode; restored automatically, isolate only if that fails
        findings.Record(DemoteClashSide(CheckRuleMode()));

        // RT-16: the Claude-domain REJECT rules still lead the enforced rule list
        findings.Record(DemoteClashSide(CheckClaudeRejectRules()));

        if (Watch is { } watch)
            findings.Record(EvaluateTrafficHealth(watch.HealthSnapshot()));

        if (_config.Clash.Mode == "builtin")
            findings.Record(EvaluateLoopback(Watch?.Loopback.Snapshot() ?? new(0, 0, true)));

        // RT-17: dedicated browser policies untouched (not Clash-side: never demoted)
        findings.Record(CheckBrowserPolicies(), countInconclusive: false);

        // Decide state.
        if (!findings.TryCompleteWithoutQuarantine(DateTimeOffset.Now))
        {
            var ids = string.Join(",", findings.Violations);
            Report.State = GuardState.Quarantining;
            var report = ExecuteQuarantine(ids);
            Report.LastQuarantine = report;
            Report.State = GuardState.Quarantined;
            _audit.Write("rt_violation", new
            {
                ids,
                contained = report.Contained,
                exposureWindowSec = report.ExposureWindowSec
            });
        }
    }

    // ------------------------------------------------------------- RT-01
    /// <summary>
    /// v2 two-level shape: AEG-PROTECTED = {AEG-PINNED-EGRESS, REJECT} selecting the pinned group,
    /// and AEG-PINNED-EGRESS = {pinned node} selecting that node. config.Mihomo.PinnedEgress is the
    /// NODE name in v2; comparing it against the protected group's members (as v0.3 did) flags
    /// the pinned group itself as an unexpected member and quarantines a healthy setup.
    /// </summary>
    private InvariantResult CheckGroup()
    {
        if (_mihomo is null) return new("RT-01", false, "controller unavailable", false);
        var outer = _mihomo.TryGetGroup(_config.Mihomo.ProtectedGroup);
        if (outer is null) return new("RT-01", false, "group missing", true);
        var pinnedGroup = Clash.ClashProvisioner.PinnedGroupName;
        var inner = _mihomo.TryGetGroup(pinnedGroup);
        if (inner is null) return new("RT-01", false, "pinned group missing", true);
        return EvaluateGroup(outer, inner, _config.Mihomo.PinnedEgress, _config.Mihomo.RejectName, _config.Mihomo.AllowRejectMember);
    }

    public static InvariantResult EvaluateGroup(GroupSnapshot outer, GroupSnapshot inner, string pinned, string reject, bool allowRejectMember = true)
    {
        var pinnedGroup = Clash.ClashProvisioner.PinnedGroupName;
        if (outer.Members.Concat(inner.Members).Append(outer.Now).Append(inner.Now).Any(m => m is "COMPATIBLE" or "DIRECT" or "PASS"))
            return new("RT-01", false, "protected path has unsafe member or selection", true);
        var allowedOuter = new List<string> { pinnedGroup };
        if (allowRejectMember) allowedOuter.Add(reject);

        var unexpected = outer.Members.Where(m => !allowedOuter.Contains(m)).ToList();
        if (unexpected.Count > 0)
            return new("RT-01", false, $"protected group has unexpected members: {unexpected.Count}", true);
        if (!outer.Members.Contains(pinnedGroup))
            return new("RT-01", false, "pinned group missing from protected group", true);
        if (outer.Now != pinnedGroup)
            return new("RT-01", false, "protected group selection drifted", true);

        // The script's own fallback for a node that left the subscription: already fail-closed,
        // and exactly the shape failover repairs, so isolating would only get in its way.
        if (inner.Members.Count == 0 || inner.Members.Any(m => m != pinned && m != reject))
            return new("RT-01", false, "pinned group has unexpected members", true);
        if ((inner.Now != pinned && inner.Now != reject) || !inner.Members.Contains(inner.Now))
            return new("RT-01", false, "pinned group selection drifted", true);
        if (inner.Now == reject) return new("RT-01", false, "pinned group rejects", false);

        return new("RT-01", true, "group members and selection unchanged", false);
    }

    // ------------------------------------------------------------- RT-02
    private InvariantResult CheckListener()
    {
        var spec = _config.Mihomo.ProtectedListener;
        var listeners = RuntimeListeners.TryLoad(_config.Mihomo.RuntimeConfigPath);
        var listener = listeners.FirstOrDefault(l => l.Name.Equals(spec.Name, StringComparison.OrdinalIgnoreCase));
        if (listener is null) return new("RT-02", false, "dedicated listener missing from runtime config", true);
        var b8Active = HostRoutePolicy.IsB8Active(_config);
        var targetOk = _config.Clash.Mode == "builtin"
            ? Clash.BuiltinConfig.ListenerTargets(_config, listener, _config.Mihomo.ProtectedGroup)
            : (b8Active
                ? string.IsNullOrEmpty(listener.Proxy) && string.IsNullOrEmpty(listener.Rule)
                : listener.Proxy.Equals(_config.Mihomo.ProtectedGroup, StringComparison.Ordinal));
        if (!targetOk)
            return new("RT-02", false, b8Active ? "listener binding mismatch under B8 mode" : "listener no longer pins to protected group", true);
        if (listener.Port != spec.Port)
            return new("RT-02", false, "listener port changed", true);
        if (listener.Listen is not ("127.0.0.1" or "::1" or "localhost"))
            return new("RT-02", false, "listener not bound to loopback", true);
        return new("RT-02", true, "listener unchanged", false);
    }

    public static bool IsProtectedChainAllowed(GuardConfig config, string? host, IReadOnlyList<string> chain)
    {
        if (chain.Count == 0) return true;
        var action = HostRoutePolicy.ResolveEffectiveAction(config, host, out _, out _);
        return action switch
        {
            HostRoutePolicy.ActionReject => chain[^1].Equals(config.Mihomo.RejectName, StringComparison.OrdinalIgnoreCase),
            HostRoutePolicy.ActionTools => chain[^1].Equals(Clash.ClashProvisioner.ToolsGroupName, StringComparison.Ordinal),
            _ => chain[^1].Equals(config.Mihomo.ProtectedGroup, StringComparison.Ordinal)
        };
    }

    // ------------------------------------------------------------- RT-03
    /// <summary>
    /// Protected connections must end at the protected group (or AEG-TOOLS ONLY when B8 overrides
    /// that exact host to tools; reject overrides must never establish an allowed connection).
    /// </summary>
    private InvariantResult CheckConnectionChains()
    {
        if (_mihomo is null) return new("RT-03", false, "controller unavailable", false);
        try
        {
            using var doc = _mihomo.GetConnections();

            var group = _config.Mihomo.ProtectedGroup;
            var bad = 0;
            var considered = 0;
            var uncertain = 0;

            foreach (var conn in MihomoClient.ReadConnections(doc.RootElement))
            {
                var metadata = conn.TryGetProperty("metadata", out var m) ? m : default;
                var inboundName = metadata.ValueKind == JsonValueKind.Object
                                  && metadata.TryGetProperty("inboundName", out var iname)
                    ? iname.GetString() ?? "" : "";

                if (!inboundName.Equals(_config.Mihomo.ProtectedListener.Name, StringComparison.OrdinalIgnoreCase))
                    continue;

                var host = metadata.ValueKind == JsonValueKind.Object
                           && metadata.TryGetProperty("host", out var hprop)
                    ? hprop.GetString() ?? "" : "";

                considered++;

                var chain = conn.TryGetProperty("chains", out var chains) && chains.ValueKind == JsonValueKind.Array
                    ? chains.EnumerateArray().Select(c => c.GetString() ?? "").Where(s => s.Length > 0).ToList()
                    : new List<string>();

                if (chain.Count == 0) { uncertain++; continue; }

                if (!IsProtectedChainAllowed(_config, host, chain))
                    bad++;
            }

            if (bad > 0)
                return new("RT-03", false, $"{bad} protected connections do not match their allowed chain", true);

            return new("RT-03", true,
                uncertain > 0
                    ? $"{considered} protected connections, {uncertain} without chain metadata (inconclusive)"
                    : $"{considered} protected connections match their allowed chains",
                false);
        }
        catch { return new("RT-03", false, "connection list unavailable", false); }
    }

    // ------------------------------------------------------------- RT-04
    private static InvariantResult EvaluateProcessConnections(JsonElement facts, bool hasProtectedPaths)
    {
        if (!hasProtectedPaths) return new("RT-04", true, "no protected executables resolved", false);

        var queryUnavailable = FirewallQueryUnavailable(facts);
        if (!queryUnavailable && WindowsFacts.Int(facts, "aegRuleCount") == 0)
            return new("RT-04", false, "no firewall rules armed for protected processes", true);

        var pidCount = WindowsFacts.Int(facts, "protectedPidCount");
        if (pidCount != 0)
        {
            var externalCount = 0;
            var v6 = 0;
            foreach (var connection in WindowsFacts.Arr(facts, "protectedConnections"))
            {
                // socket 证据独立采集。规则查询失败时仅接受明确的非回环证据；
                // 查询成功时保留现有对缺失标记的保守判定。
                var outsideLoopback = queryUnavailable
                    ? connection.TryGetProperty("loopback", out var loopback) && loopback.ValueKind == JsonValueKind.False
                    : !WindowsFacts.Bool(connection, "loopback");
                if (!outsideLoopback) continue;
                externalCount++;
                if (WindowsFacts.Str(connection, "family") == "v6") v6++;
            }
            if (externalCount > 0)
                return new("RT-04", false,
                    $"{externalCount} non-loopback connections from protected processes (v4={externalCount - v6}, v6={v6}) — firewall not holding",
                    true);
        }

        // W54 P1-3：查询抖动且没有独立违规证据，只降级，不误判规则缺失。
        if (queryUnavailable)
            return new("RT-04", false, "firewall rule query unavailable (transient WMI error)", false);

        return new("RT-04", true, pidCount == 0 ? "no protected processes running"
            : $"{pidCount} protected processes, no non-loopback connections", false);
    }

    // ------------------------------------------------------------- RT-05
    private static bool FirewallQueryUnavailable(JsonElement facts)
        => facts.TryGetProperty("firewallReadOk", out var fwOk) && fwOk.ValueKind == JsonValueKind.False;

    private static InvariantResult EvaluateFirewallRules(JsonElement facts, IReadOnlyList<ResolvedApp> apps, DesktopUpdateSession desktopUpdate)
    {
        if (FirewallQueryUnavailable(facts))
            return new("RT-05", false, "firewall rule query unavailable (transient WMI error)", false);
        var ruleCount = WindowsFacts.Int(facts, "aegRuleCount");
        var names = WindowsFacts.StrArr(facts, "aegRuleNames");
        // The every-program Anthropic rule is defence in depth (PF-10 asks for it); a session armed before it
        // existed must not be isolated for lacking it.
        var expected = FirewallPolicy.BuildArmed(apps).Where(r => r.Name != FirewallPolicy.AnthropicRuleName && !desktopUpdate.Paths.Contains(r.Program, StringComparer.OrdinalIgnoreCase)).Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var missing = expected.Except(names, StringComparer.OrdinalIgnoreCase).ToList();
        if ((expected.Count == 0 && !desktopUpdate.BlocksDesktop) || ruleCount == 0 || missing.Count > 0)
            return new("RT-05", false, "firewall rules missing: " + string.Join(",", missing), true);
        return new("RT-05", true, $"{ruleCount} rules present", false);
    }

    // ------------------------------------------------------------- RT-06
    private InvariantResult? MaybeProbe()
    {
        _ticksSinceProbe++;
        if (!_forceProbeNext && _ticksSinceProbe < _probeIntervalTicks) return null;
        _forceProbeNext = false;
        _ticksSinceProbe = 0;

        var info = EgressProbe.Observe(_config.Egress, _config.Mihomo.ProtectedListener.Port, out _);
        if (info is null)
        {
            Report.ProbeOk = false;
            return new("RT-06", false, "probe endpoint unreachable", false); // not a violation
        }

        Report.LastProbeObserved = info.Ip;
        var result = JudgeProbe(_config, info, _passRecord);
        Report.ProbeOk = result.Ok;
        return result;
    }

    /// <summary>Last egress that passed the network rule (W43 D4).</summary>
    private readonly EgressPassRecord _passRecord = new();

    /// <summary>RT-06 verdict for one observed egress (pure apart from the record; unit-tested).</summary>
    internal static InvariantResult JudgeProbe(GuardConfig config, EgressInfo info, EgressPassRecord record)
    {
        var verdict = EgressPolicy.Judge(config.Egress, config.Mihomo.PinnedEgress, info, out var reason);
        if (verdict == EgressVerdict.Allowed && EgressPolicy.UsesNetworkRule(config.Egress)) record.Remember(config.Egress, info.Ip);
        // Labels unavailable: allowed only when the exit is the one that last passed this rule.
        // Otherwise degrade, never quarantine on a lookup outage.
        var sameAsLastPass = verdict == EgressVerdict.Unknown && record.Matches(config.Egress, info.Ip);
        if (sameAsLastPass) verdict = EgressVerdict.Allowed;
        return verdict switch
        {
            EgressVerdict.Allowed => new("RT-06", true, sameAsLastPass ? "egress labels unavailable, same exit as the last pass" : "egress allowed", false),
            EgressVerdict.Unknown => new("RT-06", false, "egress labels unavailable and the exit changed since the last pass", false),
            _ => new("RT-06", false, "egress not allowed: " + reason, true)
        };
    }

    // ------------------------------------------------------------- runtime config change (W43 D4)
    /// <summary>
    /// Clash Verge rewrites its runtime config whenever it regenerates the core's config, which is
    /// what a subscription refresh does (and the only way new node data reaches the core). The file
    /// is read every tick anyway, so its stamp is a free signal: once it changed and has held for a
    /// tick (the core reloads after the write), the next probe is forced instead of waiting for the
    /// regular interval. Our own rewrites trigger it too; that costs one extra probe, nothing more.
    /// </summary>
    private readonly RuntimeConfigWatch _runtimeConfig = new();

    private bool CheckRuntimeConfigChange((DateTime Written, long Length)? stamp)
    {
        if (!_runtimeConfig.Changed(stamp)) return false;
        _forceProbeNext = true;
        _ticksSinceProbe = 0;
        return true;
    }

    internal static (DateTime Written, long Length)? RuntimeStamp(string? path)
    {
        try
        {
            if (string.IsNullOrEmpty(path)) return null;
            var info = new FileInfo(path);
            return info.Exists ? (info.LastWriteTimeUtc, info.Length) : null;
        }
        catch { return null; }
    }

    // ------------------------------------------------------------- RT-07
    private InvariantResult CheckPaths(JsonElement facts)
    {
        var current = _apps.Where(a => a.Found).SelectMany(a => a.Executables).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // A new versioned directory (e.g. an MSIX update) shows up as a path that is no longer
        // covered by an armed rule. We detect by comparing the live Desktop package path to what
        // we armed at startup.
        var candidates = new List<string>();
        if (facts.TryGetProperty("claudeDesktop", out var desktop)
            && desktop.TryGetProperty("appx", out var appx) && appx.ValueKind == JsonValueKind.Array)
        {
            foreach (var pkg in appx.EnumerateArray())
            {
                var location = WindowsFacts.Str(pkg, "location");
                if (location.Length == 0) continue;
                var exe = Path.Combine(location, "app", "Claude.exe");
                if (File.Exists(exe)) candidates.Add(exe);
            }
        }
        var rules = DesktopUpdateClassifier.Rules(facts);
        var desktopResult = EvaluateDesktopPaths(current, candidates, rules, _desktopUpdate.Paths);
        if (desktopResult.IsViolation) return desktopResult;
        if (_apps.Any(a => a.Kind == "claude-code"))
        {
            var embeddedResult = EvaluateEmbeddedCodePaths(
                current,
                ProtectedAppResolver.EmbeddedCodePaths(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)),
                rules,
                _desktopUpdate);
            if (embeddedResult.IsViolation) return embeddedResult;
        }
        return _desktopUpdate.Paths.Count > 0 ? DesktopUpdateClassifier.PathResult(true) : desktopResult;
    }

    /// <summary>
    /// 检查内置 Claude Code 路径变化：合法同根同签名更新由更新会话停进程并引导补写规则（不触发全局隔离），
    /// 未签名或未经旧规则根保护的新路径仍按 RT-07 触发隔离。
    /// </summary>
    internal static InvariantResult EvaluateEmbeddedCodePaths(
        IReadOnlySet<string> baseline,
        IEnumerable<string> embeddedPaths,
        IReadOnlyList<FirewallPolicy.CoverageRule> rules,
        DesktopUpdateSession updateSession,
        Func<string, DesktopSignature>? signature = null,
        Func<IReadOnlyList<string>, bool>? stop = null)
    {
        var stopAction = stop ?? DesktopUpdateSession.Stop;
        var hasPendingUpdate = updateSession.Paths.Count > 0;
        foreach (var path in embeddedPaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            // W61 RT-07: 不得仅因 path 曾进入 baseline 就跳过未受防火墙覆盖的内置 Code 路径。
            if (FirewallPolicy.CoverageProblems(path, rules).Count == 0)
                continue;
            if (updateSession.Paths.Contains(path, StringComparer.OrdinalIgnoreCase))
            {
                if (!stopAction([path]))
                    return new("RT-07", false, "发现新的内置 Claude Code 版本，且未能停止新版本进程，需要重新写入防火墙规则", true);
                hasPendingUpdate = true;
                continue;
            }
            if (DesktopUpdateClassifier.IsUpdate(path, rules, signature))
            {
                updateSession.Observe([path], stopAction);
                if (updateSession.View?.State == "failed")
                    return new("RT-07", false, "发现新的内置 Claude Code 版本，且未能停止新版本进程，需要重新写入防火墙规则", true);
                hasPendingUpdate = true;
                continue;
            }
            return new("RT-07", false, "发现新的内置 Claude Code 版本，需要重新写入防火墙规则", true);
        }
        return hasPendingUpdate ? DesktopUpdateClassifier.PathResult(true) : new("RT-07", true, "protected paths unchanged", false);
    }

    public static InvariantResult EvaluateDesktopPaths(IReadOnlySet<string> baseline, IEnumerable<string> candidates,
        IReadOnlyList<FirewallPolicy.CoverageRule> rules, IReadOnlyList<string> updates)
    {
        foreach (var path in candidates)
            if (!baseline.Contains(path) && FirewallPolicy.CoverageProblems(path, rules).Count != 0
                && !updates.Contains(path, StringComparer.OrdinalIgnoreCase)) return DesktopUpdateClassifier.PathResult(false);
        return updates.Count > 0 ? DesktopUpdateClassifier.PathResult(true) : new("RT-07", true, "protected paths unchanged", false);
    }

    // ------------------------------------------------------------- RT-09
    private InvariantResult CheckController()
    {
        if (_mihomo is null) return new("RT-09", false, "controller not connected", true);
        var version = _mihomo.TryGetVersion();
        return version is not null
            ? new("RT-09", true, $"controller alive ({version})", false)
            : new("RT-09", false, "controller stopped answering", true);
    }

    // ------------------------------------------------------------- RT-14
    private InvariantResult CheckDnsDrift()
    {
        var dns = RuntimeDnsConfig.TryLoad(_config.Mihomo.RuntimeConfigPath);
        // Verge rewrites the runtime file during a restart, so "unreadable" is expected inside a
        // maintenance window. Forbidden entries actually present are never demoted.
        if (dns is null) return DemoteClashSide(new("RT-14", false, "runtime config unreadable", true));

        var forbidden = _config.Dns.ForbiddenNameserverSchemes;
        var all = dns.DefaultNameserver
            .Concat(dns.Nameserver)
            .Concat(dns.ProxyServerNameserver)
            .Concat(dns.DirectNameserver)
            .Concat(dns.Fallback)
            .ToList();
        var bad = all.Count(s => RuntimeDnsConfig.IsForbiddenScheme(s, forbidden) || RuntimeDnsConfig.IsPlainUdp(s));

        return bad == 0
            ? new("RT-14", true, "no forbidden nameserver schemes", false)
            : new("RT-14", false, $"{bad} forbidden/plaintext nameserver entries", true);
    }

    // ------------------------------------------------------------- RT-11
    /// <summary>
    /// Our NRPT rules must still be effective. A missing namespace means someone removed the
    /// rule or the OS dropped it; this is a violation, but we attempt a restore first because
    /// the remedy is known and cheap, and only isolate when that fails (e.g. not elevated).
    /// </summary>
    private InvariantResult CheckNrpt(JsonElement facts)
    {
        if (facts.TryGetProperty("nrptReadOk", out var nrptOk) && nrptOk.ValueKind == JsonValueKind.False)
            return new("RT-11", false, "NRPT 查询暂时失败（WMI 瞬时异常，降级等待复查）", false);
        if (_config.Clash.Mode == "builtin")
        {
            var check = Checks.Preflight.EvaluateBuiltinNrpt(_config, facts);
            return new("RT-11", !check.BlocksLaunch, check.Detail, check.BlocksLaunch);
        }
        var effective = WindowsFacts.Arr(facts, "nrptEffective");
        var missing = new List<string>();

        var namespaces = _config.Dns.NrptNamespaces();
        foreach (var ns in namespaces)
        {
            var want = NrptPolicy.Normalize(ns);
            var hits = effective.Where(e => NrptPolicy.Normalize(WindowsFacts.Str(e, "namespace")) == want).ToArray();
            var covered = effective.Where(e =>
            {
                var name = NrptPolicy.Normalize(WindowsFacts.Str(e, "namespace"));
                return name == want || name.EndsWith("." + want, StringComparison.Ordinal);
            });
            if (hits.Length == 0 || covered.Any(e =>
                {
                    var servers = WindowsFacts.StrArr(e, "servers");
                    return servers.Count == 0 || servers.Any(s => s != "127.0.0.1" && s != "::1");
                }))
                missing.Add(ns);
        }

        if (missing.Count > 0)
            return new("RT-11", false, "NRPT 定向缺失: " + string.Join(",", missing), true);

        return new("RT-11", true, $"{namespaces.Count} 个命名空间仍定向到本机", false);
    }

    private bool TryRestoreNrpt()
    {
        if (!AdminCheck.IsElevated()) return false;
        try
        {
            var namespaces = _config.Dns.NrptNamespaces().ToList();
            var result = _config.Clash.Mode == "builtin"
                ? NrptPolicy.Apply(namespaces, Probe.DnsEndpoint.Parse(_config.Dns.MihomoDnsListen).Address.ToString())
                : NrptPolicy.Apply(namespaces);
            if (result.Ok && _config.Clash.Mode == "builtin")
            {
                using var refreshed = WindowsFacts.FactsLight(Array.Empty<string>());
                if (Checks.Preflight.EvaluateBuiltinNrpt(_config, refreshed.RootElement).BlocksLaunch)
                {
                    _audit.Write("nrpt_restore_failed", new { reason = "effective-policy-mismatch" });
                    return false;
                }
            }
            if (result.Ok)
            {
                _audit.Write("nrpt_restored", new { count = namespaces.Count });
                return true;
            }
            _audit.Write("nrpt_restore_failed", new { reason = result.Detail });
            return false;
        }
        catch (Exception ex)
        {
            _audit.Write("nrpt_restore_failed", new { reason = ex.GetType().Name });
            return false;
        }
    }

    // ------------------------------------------------------------- RT-12
    /// <summary>
    /// Campus DHCP rotates DNS servers on renew, and the SSID/gateway change on roaming. A change
    /// must trigger an immediate egress re-check (debounced across two ticks), but is never itself
    /// a violation — the campus network doing what it always does is not an attack.
    /// </summary>
    private void CheckNetworkChange(JsonElement facts)
    {
        var signature = ComputeNetworkSignature(facts);
        if (signature.Length == 0) return; // no active network, nothing to compare

        if (_lastNetworkSignature is null)
        {
            _lastNetworkSignature = signature;
            return;
        }

        if (signature == _lastNetworkSignature)
        {
            _pendingNetworkSignature = null; // jitter settled back
            return;
        }

        if (_pendingNetworkSignature == signature)
        {
            // Same new signature held across two ticks: treat it as a real change.
            _audit.Write("network_change", new { from = "changed" });
            _lastNetworkSignature = signature;
            _pendingNetworkSignature = null;
            _forceProbeNext = true;
            _ticksSinceProbe = 0;
            Report.Invariants.Add(new("RT-12", true, "网络变化已确认，本 tick 强制复查出口", false));
        }
        else
        {
            _pendingNetworkSignature = signature; // first sighting, wait one more tick
        }
    }

    private static string ComputeNetworkSignature(JsonElement facts)
    {
        var parts = new List<string>();
        foreach (var nic in WindowsFacts.Arr(facts, "network"))
        {
            var dnsV4 = string.Join(",", WindowsFacts.StrArr(nic, "dnsV4").OrderBy(x => x));
            var dnsV6 = string.Join(",", WindowsFacts.StrArr(nic, "dnsV6").OrderBy(x => x));
            var gateway = string.Join(",", WindowsFacts.StrArr(nic, "gateway").OrderBy(x => x));
            parts.Add($"{WindowsFacts.Str(nic, "alias")}|{gateway}|{dnsV4}|{dnsV6}|{WindowsFacts.Str(nic, "ssid")}|{WindowsFacts.Str(nic, "category")}");
        }
        parts.Sort(StringComparer.Ordinal);
        return string.Join(";", parts);
    }

    public void Dispose() => _mihomo?.Dispose();

    /// <summary>
    /// During maintenance, a Clash-side failure is a transient condition we are causing ourselves
    /// (restart), not a sign the guard broke. Demote its violation to "inconclusive" so the tick
    /// degrades instead of quarantining. The detail keeps a marker so it is obvious in logs.
    /// </summary>
    private InvariantResult DemoteClashSide(InvariantResult result)
    {
        // The marker is read at the start of the tick, but a tick takes many seconds (the egress
        // probe alone can take several) while a Clash restart can be over in ~5s. A restart that
        // begins mid-tick would otherwise be judged without the window and quarantine Claude.
        // Re-read the marker before letting a Clash-side violation stand.
        if (result.IsViolation && !_inMaintenance && MaintenanceWindow.IsActive(out var reason))
        {
            _inMaintenance = true;
            NoteMaintenanceTransition(reason);
        }
        return MaintenancePolicy.Demote(_inMaintenance, result);
    }

    private void NoteMaintenanceTransition(string? reason)
    {
        if (_inMaintenance == _wasInMaintenance) return;
        _audit.Write(_inMaintenance ? "monitor_maintenance_enter" : "monitor_maintenance_exit",
            new { reason = reason ?? (MaintenanceMode ? "in-process" : null) });
        _wasInMaintenance = _inMaintenance;
    }

    // ------------------------------------------------------------- RT-15
    /// <summary>
    /// Outside rule mode the Claude REJECT rules do nothing for ordinary apps. The remedy is
    /// known and harmless, so restore first and only isolate when the core refuses.
    /// </summary>
    private InvariantResult CheckRuleMode()
    {
        if (_mihomo is null) return new("RT-15", false, "controller unavailable", false);
        var mode = _mihomo.GetMode();
        if (mode is null) return new("RT-15", false, "mode unreadable", false);
        if (mode.Equals("rule", StringComparison.OrdinalIgnoreCase)) return new("RT-15", true, "rule mode", false);

        if (_inMaintenance || MaintenanceWindow.IsActive()) return new("RT-15", false, "维护中，暂不恢复规则模式", false);
        var global = mode.Equals("global", StringComparison.OrdinalIgnoreCase) ? _mihomo.TryGetGroup("GLOBAL")?.Now : null;
        if (!ModePolicy.MustRestore(_config, mode, global)) return new("RT-15", false, "Clash 现在是「全局」模式，其他程序可能连到 Claude。请切回「规则」模式；开发工具请用「开发工具出口」。", false);
        using var held = ChangeLock.TryEnter(_config, 0);
        if (held is null || MaintenanceWindow.IsActive()) return new("RT-15", false, "其他操作进行中，下一轮再恢复规则模式", false);
        var restored = ModePolicy.Change(_config, _mihomo, _audit, "RT-15");
        if (restored) ModeNotice?.Invoke(ModePolicy.RestoredNotice(_config, mode, global));
        return restored
            ? new("RT-15", true, $"mode was {mode}, restored to rule", false)
            : new("RT-15", false, $"mode is {mode} and could not be restored", true);
    }

    // ------------------------------------------------------------- RT-16
    private InvariantResult CheckClaudeRejectRules()
    {
        if (_mihomo is null) return new("RT-16", false, "controller unavailable", false);
        IReadOnlyList<RuntimeRule> rules;
        try { rules = _mihomo.GetRules(); }
        catch { return new("RT-16", false, "rules unreadable", false); }
        if (!ClaudeRejectRules.TryStripManagedPrefix(_config, rules, out var effectiveRules, out var prefixError))
            return new("RT-16", false, prefixError!, true);
        if (!ClaudeRejectRules.Evaluate(effectiveRules, _config.Dns.BlockedDomains(), _config.Mihomo.RejectName, out var detail))
            return new("RT-16", false, detail, true);
        if (!ClaudeRejectRules.EvaluateProcessRules(effectiveRules, _config.Mihomo.ProtectedProcessPatterns, _config.Mihomo.RejectName, out var processDetail))
            return new("RT-16", false, processDetail, true);
        return ClaudeRejectRules.EvaluateCidrRejectRules(effectiveRules, _config.Dns.EffectiveBlockedCidrs(), _config.Mihomo.RejectName, out var cidrDetail)
            ? new("RT-16", true, detail + "；" + processDetail + "；" + cidrDetail, false)
            : new("RT-16", false, cidrDetail, true);
    }

    // ------------------------------------------------------------- RT-17
    /// <summary>
    /// policies.json is what pins the browser to the listener and keeps WebRTC off. A change
    /// mid-session takes effect on the browser's next start, so it is treated like a firewall
    /// rule disappearing: quarantine (which stops the browser with the other protected apps).
    /// </summary>
    private InvariantResult CheckBrowserPolicies()
    {
        var installed = Browser.BrowserManager.IsInstalled;
        return _browserPolicy.Evaluate(installed, installed ? Browser.BrowserManager.PolicyHash() : null,
            Browser.BrowserManager.IsRunning,
            () => Browser.BrowserManager.CheckPolicies(_config.Mihomo.ProtectedListener.Port, _config.BrowserPrivateMode, _config.SkipFirefoxTerms) == Browser.BrowserManager.PolicyState.Matches);
    }

    /// <summary>The policy file on disk is our own fresh write: make it the baseline.</summary>
    public void AcceptBrowserPolicies() => _browserPolicy.Accept(Browser.BrowserManager.PolicyHash());

    private bool IsPinnedGone(GroupSnapshot pinnedGroup)
        => pinnedGroup.Members.Count == 1 && pinnedGroup.Members[0] == _config.Mihomo.RejectName;

    private void MaybeSyncNodes()
    {
        if (_mihomo is null || DateTimeOffset.Now - _lastNodeSync < NodeSyncInterval) return;
        _lastNodeSync = DateTimeOffset.Now;
        NodeSync.Sync(_config, _mihomo, _audit);
    }

    /// <summary>
    /// Testing candidates can take most of a minute, far too long to hold up the firewall and NRPT
    /// checks, so it runs beside the ticks: one tick starts it, a later tick acts on the result.
    /// Claude stays cut off meanwhile (the pinned node is down), so nothing is exposed by waiting.
    /// </summary>
    private bool MaybeFailover()
    {
        if (Accounts.AccountTransaction.BlocksRelease(out _)) return false;
        if (_mihomo is null) return false;
        ProbeChannel.EnsureClosed(_config, _mihomo, _audit);
        MaybeSyncNodes();

        if (_config.Mihomo.FailoverMode == "fixed") { if (_vetJob?.IsCompleted == true) _vetJob = null; return false; }

        if (_vetJob is not null)
        {
            if (!_vetJob.IsCompleted) return false;
            var (vet, pinnedAtStart) = _vetJob.Result;
            _vetJob = null;
            return FinishFailover(vet, pinnedAtStart);
        }

        // 内置内核已处于受控闭门态时不再发起新的后台切线测速。
        if (IsBuiltinQuarantined()) return false;

        if (NodeFailover.Order(_config).Count == 0) return false;

        // A maintenance window means our own operation is restarting / rewriting the core: delay tests
        // fail for reasons that say nothing about the node. Counting them switched Claude's fixed node
        // right after a harmless rule change (VM, 0.20.1). Start counting afresh once it is over.
        if (_inMaintenance)
        {
            _nodeFailStreak = 0;
            _maintenanceEndedAt = null;
            return false;
        }
        _maintenanceEndedAt ??= DateTime.UtcNow;
        if (DateTime.UtcNow - _maintenanceEndedAt < TimeSpan.FromSeconds(30)) return false; // core just restarted

        GroupSnapshot? inner = null;
        try { inner = _mihomo.TryGetGroup(ClashProvisioner.PinnedGroupName); } catch { }
        var gone = inner is not null && IsPinnedGone(inner);
        if (!gone && _mihomo.TestNodeDelay(_config.Mihomo.PinnedEgress, 5000) is not null)
        {
            _nodeFailStreak = 0;
            return false;
        }
        if (!gone && ++_nodeFailStreak < FailoverAfterFailedTicks) return false;
        _nodeFailStreak = 0;

        var pinned = _config.Mihomo.PinnedEgress;
        _vetJob = Task.Run(() =>
        {
            // Own client: this runs beside the tick. The lock is taken and released on this thread.
            try
            {
                using var change = ChangeLock.TryEnter(_config, 0);
                if (change is null) return (new VetResult(null, "其他操作正在进行，下一轮再试", Array.Empty<CandidateProbe>()), pinned);
                using var client = MihomoClient.FromConfig(_config);
                return (NodeFailover.Vet(_config, client, _audit), pinned);
            }
            catch (Exception ex)
            {
                return (new VetResult(null, "测试候选节点失败: " + ex.GetType().Name, Array.Empty<CandidateProbe>()), pinned);
            }
        });
        return false;
    }

    private bool ReconnectController()
        => ConnectControllerOverride is { } connect ? connect() : ConnectController();

    private bool IsBuiltinQuarantined()
        => _config.Clash.Mode == "builtin"
            && (IsBuiltinQuarantinedOverride is { } check ? check(_config) : ClashHost.IsQuarantined(_config));

    private QuarantineReport ExecuteQuarantine(string trigger)
    {
        if (QuarantineOverride is { } execute)
            return execute(trigger);
        // 跨进程事务重启进入闭门态时，旧管道身份可能已失效，隔离前先确保连接到当前内核。
        if (_mihomo is null || _mihomo.TryGetVersion() is null)
            ConnectController();
        return QuarantineRunner.Execute(_config, _apps, _mihomo, trigger, _audit, Report.LastCleanAt);
    }

    /// <summary>同步执行受控闭门隔离收口（确认断网并停止受保护进程），避免将自家闭门 REJECT 误报为 RT-01。</summary>
    internal void EnterControlledQuarantine(string trigger)
    {
        Report.State = GuardState.Quarantining;
        var report = ExecuteQuarantine(trigger);
        Report.LastQuarantine = report;
        Report.State = GuardState.Quarantined;
        _audit.Write("controlled_quarantine", new
        {
            trigger,
            contained = report.Contained,
            exposureWindowSec = report.ExposureWindowSec
        });
    }

    /// <summary>
    /// 落地候选取线切换。返回 true 表示切换回滚已落入内置内核受控闭门态并完成隔离收口，
    /// 调用方应立即结束本轮 Tick，避免后续 CheckGroup 把自家闭门 REJECT 误判为 RT-01。
    /// </summary>
    internal bool FinishFailover(VetResult vet, string pinnedAtStart)
    {
        if (Accounts.AccountTransaction.BlocksRelease(out _)) return false;
        if (_config.Mihomo.FailoverMode == "fixed") return false;
        var switchAttempted = vet.Node is not null;
        var result = vet.Node is null
            ? new FailoverResult(false, false, null, vet.Detail, vet.Probes)
            : (SwitchFailoverOverride is { } switchFailover
                ? switchFailover(_config, vet.Node, _audit, pinnedAtStart, true)
                : NodeFailover.SwitchTo(_config, vet.Node, _audit, pinnedAtStart, automatic: true)) with { Probes = vet.Probes };
        Report.LastFailover = result;
        Report.FailoverAttempts++;

        // 只要执行过切线事务（即便切换失败回滚），内置内核/Clash 均可能已重启并更换 PID/管道，
        // 必须先重连控制器绑定最新管道，避免同轮 CheckGroup 使用旧管道抛出 InvalidOperationException。
        if (switchAttempted)
        {
            if (ReconnectController())
                _audit.Write("controller_reconnected", new { reason = result.Switched ? "failover_switched" : "failover_rollback" });
            if (!_inMaintenance && MaintenanceWindow.IsActive(out var reason))
            {
                _inMaintenance = true;
                NoteMaintenanceTransition(reason);
            }
        }

        if (!result.Switched)
        {
            // 内置模式切换失败回滚时，若旧节点同样不可用/出口不符导致 RecoverLocked 落入受控闭门态，
            // 立即在同轮完成隔离收口（停进程、同步状态并关闭持续检查），不再留到维护窗后误判 RT-01。
            if (switchAttempted && IsBuiltinQuarantined())
            {
                EnterControlledQuarantine(FailoverClosedTrigger);
                return true;
            }
            return false;
        }

        // Clash was restarted: the new exit must be proven in this very tick (RT-06).
        _forceProbeNext = true;
        return false;
    }

    /// <summary>Reconnects (re-resolving the pipe name) only when the current client is dead.</summary>
    private void EnsureController()
    {
        try
        {
            if (_mihomo is not null && _mihomo.TryGetVersion() is not null) return;
        }
        catch { /* fall through to reconnect */ }

        if (ReconnectController())
            _audit.Write("controller_reconnected", new { });
    }
}
