using System.Text.Json;
using Aeg.Core.Apps;
using Aeg.Core.Checks;
using Aeg.Core.Quarantine;
using Aeg.Core.Install;

namespace Aeg.Core.Monitor;

/// <summary>
/// The launch-gate state machine from DESIGN.md section 7.
///
/// Two rules carry all the weight:
///  - Quarantined never auto-recovers. A person has to reset and pass the gate again, so a
///    flapping network cannot walk the guard back open on its own.
///  - "Cannot tell" degrades rather than isolates. A campus auth expiry makes everything
///    unreachable; quarantining for that would train the user to ignore the alert.
/// </summary>
public sealed class GuardController : IDisposable
{
    private readonly GuardConfig _config;
    private readonly AuditLog _audit;
    private MonitorRunner? _monitor;
    private readonly MonitorReport _offlineReport = new();
    public TrafficWatch? Watch { get; private set; }
    /// <summary>Usage page byte accounting; lives across traffic-watch restarts.</summary>
    public Usage.TrafficLedger? Ledger { get; set; }
    /// <summary>W46 A5: which development tools were seen on the tools listener.</summary>
    public ToolLaunchWatch ToolLaunches { get; } = new();
    public event Action? ClaudeBlocked;
    public event Action<string>? ModeNotice;
    public event Action? ModeCleared;
    private List<ResolvedApp> _apps = new();
    private DateTimeOffset _maintenanceUntil;
    private bool _monitorWasInMaintenance;

    public GuardState State { get; private set; } = GuardState.Armed;
    public sealed record RecoveryResult(bool Ok, string Phase, string Code, string Detail, PreflightOutcome? Outcome, bool QuarantineConfirmed = true);
    public sealed record DiagSnapshot(PreflightOutcome? Outcome, HelpFactsSnapshot? Facts);
    private sealed record FailoverExhaustedState(DateTimeOffset At, string Node, long? CoreStartTicks, string Reason);

    public PreflightOutcome? LastPreflight { get; private set; }
    public HelpFactsSnapshot? LastHelpFacts { get; private set; }
    public DiagSnapshot CurrentDiagSnapshot => Volatile.Read(ref _diagSnapshot);
    private DiagSnapshot _diagSnapshot = new(null, null);
    public MonitorReport? MonitorReport => _monitor?.Report ?? (_offlineReport.LastQuarantine is null ? null : _offlineReport);
    public string? LastError { get; private set; }
    public string? LastRecoveryError { get; private set; }
    public RecoveryResult? LastRecovery { get; private set; }
    private FailoverExhaustedState? _lastFailoverDown;
    private (PreflightOutcome Outcome, DateTimeOffset StartedAt, string? StartFingerprint)? _lastCheckTiming;
    /// <summary>Plain-language reason for the current isolation (W44); null when not isolated or unknown.</summary>
    public string? IsolationReason { get; private set; }
    public bool ProtectionRemoved { get; private set; }
    public bool NeedsProtectionRecovery => ProtectionRemoved || State is GuardState.Quarantined or GuardState.Quarantining
        || IsHostQuarantined();
    internal Action<string>? ProtectionIsolationOverride { get; set; }
    internal Func<GuardConfig, bool>? IsBuiltinQuarantinedOverride { get; set; }

    private bool IsBuiltinQuarantined()
        => _config.Clash.Mode == "builtin"
            && (IsBuiltinQuarantinedOverride is { } check ? check(_config) : Clash.ClashHost.IsQuarantined(_config));

    private bool IsHostQuarantined()
        => _config.Clash.Mode == "builtin"
            ? IsBuiltinQuarantined()
            : Clash.ClashHost.IsQuarantined(_config);

    /// <summary>判断当前状态是否应跳过监控 tick，避免预检并发抢态或隔离态重复轮询。</summary>
    internal static bool ShouldSkipTickRound(GuardState state)
        => state is GuardState.Quarantined or GuardState.Quarantining or GuardState.Preflighting;

    /// <summary>计算预检结束后的最终状态：若预检期间已进入隔离/隔离中，绝不覆写回 Blocked 或 Ready。</summary>
    internal static GuardState ResolvePreflightEndState(
        GuardState currentState,
        bool alreadyQuarantined,
        bool preflightQuarantined,
        bool protectionRemoved,
        bool hostQuarantined,
        bool blocksLaunch)
    {
        if (currentState is GuardState.Quarantined or GuardState.Quarantining)
            return currentState;
        if (preflightQuarantined || alreadyQuarantined || protectionRemoved || hostQuarantined)
            return GuardState.Quarantined;
        return blocksLaunch ? GuardState.Blocked : GuardState.Ready;
    }

    internal void SetStateForTest(GuardState state) => State = state;
    internal void AttachMonitorForTest(MonitorRunner? monitor) => _monitor = monitor;

    private void PublishDiagSnapshot(PreflightOutcome? outcome, HelpFactsSnapshot? facts)
    {
        LastPreflight = outcome;
        LastHelpFacts = facts;
        Volatile.Write(ref _diagSnapshot, new DiagSnapshot(outcome, facts));
    }

    public void OnProtectionRemoved(ProtectionRemoval removal)
    {
        if (ProtectionRemoved) return;
        ProtectionRemoved = true; // Close every launch gate before any blocking containment work.
        IsolationReason = IsolationText.Reason("protection_removed");
        SetState(GuardState.Quarantining);
        try { IsolateRemovedProtection(); }
        finally
        {
            _audit.Write("protection_removed", new { source = removal.Source, firewall = removal.Firewall, nrpt = removal.Nrpt });
            LastError = ProtectionWatch.RemovedNotice;
            SetState(GuardState.Quarantined);
            Message?.Invoke(ProtectionWatch.RemovedNotice);
        }
    }

    private void IsolateRemovedProtection() => IsolateWithTrigger("protection_removed");

    private void IsolateWithTrigger(string trigger)
    {
        if (ProtectionIsolationOverride is { } isolate) { isolate(trigger); return; }
        Mihomo.MihomoClient? client = null;
        try { client = Mihomo.MihomoClient.FromConfig(_config); } catch { }
        using (client) _offlineReport.LastQuarantine = QuarantineRunner.Execute(_config, _apps, client, trigger, _audit);
    }

    /// <summary>V3-C2 看门狗进程失联（双端失联）时立即执行隔离并阻断受保护出口。</summary>
    public void QuarantineFromWatchdog(string reason)
    {
        if (State == GuardState.Quarantined) return;
        IsolationReason = IsolationText.Reason("watchdog_lost");
        SetState(GuardState.Quarantining);
        try
        {
            if (ProtectionIsolationOverride is { } isolate) { isolate("watchdog_lost"); }
            else
            {
                Mihomo.MihomoClient? client = null;
                try { client = Mihomo.MihomoClient.FromConfig(_config); } catch { }
                using (client) _offlineReport.LastQuarantine = QuarantineRunner.Execute(_config, _apps, client, "watchdog_lost", _audit);
            }
            if (_config.Clash.Mode == "builtin") Clash.ClashHost.SetQuarantined(_config, true);
        }
        finally
        {
            _audit.Write("watchdog_quarantined", new { reason });
            LastError = reason;
            SetState(GuardState.Quarantined);
            Message?.Invoke(reason);
        }
    }

    // Only the explicit recheck/repair path calls this. First validate while the gate is closed,
    // then verify the real open route; failures re-enter the same containment path.
    internal bool RecoverProtection(PreflightOutcome? closedCheck, Func<bool> release, Func<PreflightOutcome?> recheck)
        => RecoverProtectionDetailed(closedCheck, release, recheck).Ok;

    internal RecoveryResult RecoverProtectionDetailed(PreflightOutcome? closedCheck, Func<bool> release, Func<PreflightOutcome?> recheck)
        => RecoverProtectionCore(closedCheck,
            () => release() ? Clash.HostResult.Success() : Clash.HostResult.Failure("release-failed", "未能切换到固定线路"),
            recheck, manageHostQuarantine: false);

    public bool RecoverProtection(PreflightOutcome? closedCheck)
        => RecoverProtectionDetailed(closedCheck).Ok;

    public RecoveryResult RecoverProtectionDetailed(PreflightOutcome? closedCheck)
    {
        string? vergeTarget = null;
        var res = RecoverProtectionCore(closedCheck, () =>
        {
            if (Accounts.AccountTransaction.BlocksRelease(out var accountReason))
                return Clash.HostResult.Failure("account-transaction", accountReason);
            using var held = ChangeLock.TryEnter(_config, ChangeLock.GuiWaitMs);
            if (held is null) return Clash.HostResult.Failure("lock");
            if (File.Exists(ProtectionWatch.MarkerPath))
                return Clash.HostResult.Failure("protection-incomplete", "检测到保护规则解除标记，请先点「一键修复」恢复系统保护");

            // 若本轮 FailoverIfPinnedDown 已证实当前固定线路与所有候选均不可达，且内核身份与配置未变，
            // 直接给出明确提示而不重复等待 6–12 秒探测超时。
            if (_lastFailoverDown is { } down
                && DateTimeOffset.Now - down.At < TimeSpan.FromSeconds(30)
                && down.Node == _config.Mihomo.PinnedEgress
                && down.CoreStartTicks == CurrentCoreStartTicks())
                return Clash.HostResult.Failure(Clash.CoreHost.ExitUnknown, down.Reason);

            if (_config.Clash.Mode == "builtin")
            {
                held.Dispose();
                return Clash.ClashHost.For(_config).ReleaseForRecovery();
            }

            using var client = Mihomo.MihomoClient.FromConfig(_config);
            vergeTarget = client.GetGroupMembers(_config.Mihomo.ProtectedGroup).Contains(Clash.ClashProvisioner.PinnedGroupName)
                ? Clash.ClashProvisioner.PinnedGroupName : _config.Mihomo.PinnedEgress;
            if (!client.SelectProxy(_config.Mihomo.ProtectedGroup, vergeTarget) || client.GetGroupNow(_config.Mihomo.ProtectedGroup) != vergeTarget)
                return Clash.HostResult.Failure("finalize", "代理软件未能切回固定线路，请重试");
            return Clash.HostResult.Success();
        }, () => RunPreflight(true, protectionRecovery: false, skipPreActions: true, reuseFromClosed: closedCheck, quarantineRelease: true),
        manageHostQuarantine: true,
        commitHost: () =>
        {
            Clash.ClashHost.SetQuarantined(_config, false);
            if (_config.Clash.Mode == "verge" && vergeTarget == Clash.ClashProvisioner.PinnedGroupName)
                Clash.ClashHost.For(_config).PersistSelection((_config.Mihomo.ProtectedGroup, vergeTarget), (Clash.ClashProvisioner.PinnedGroupName, _config.Mihomo.PinnedEgress));
        });
        return res;
    }

    private RecoveryResult RecoverProtectionCore(PreflightOutcome? closedCheck, Func<Clash.HostResult> release,
        Func<PreflightOutcome?> recheck, bool manageHostQuarantine, Action? commitHost = null)
    {
        if (!NeedsProtectionRecovery || closedCheck is null || closedCheck.BlocksLaunch)
        {
            var reason = closedCheck is { BlocksLaunch: true } ? "关闭门禁下的前置检查未通过" : "当前不需要恢复隔离";
            var skipped = new RecoveryResult(false, "closed-check", "blocked", reason, LastPreflight, QuarantineConfirmed: true);
            if (closedCheck is { BlocksLaunch: true }) LastRecovery = skipped;
            return skipped;
        }

        LastRecoveryError = null;
        LastRecovery = null;
        var preservedIsolationReason = IsolationReason;
        var released = false;
        var passed = false;
        var failPhase = "release";
        var failCode = "release-failed";
        var failDetail = "未能通过放行前线路核验";
        PreflightOutcome? recheckOutcome = null;
        var quarantineConfirmed = true;

        try
        {
            var releaseResult = release();
            if (!releaseResult.Ok)
            {
                ForgetPassedCheck();
                failPhase = "release";
                failCode = releaseResult.Code;
                failDetail = string.IsNullOrWhiteSpace(releaseResult.Detail)
                    ? Clash.HostResult.DescribeFailure(releaseResult.Code)
                    : releaseResult.Detail;
                return FinalizeFailure();
            }

            released = true;
            recheckOutcome = recheck();
            if (recheckOutcome is null || recheckOutcome.BlocksLaunch)
            {
                ForgetPassedCheck();
                failPhase = "recheck";
                failCode = "recheck-blocked";
                failDetail = recheckOutcome is null
                    ? "放行后全面检查未能完成，已重新隔离"
                    : "放行后全面检查未通过（" + string.Join("、", recheckOutcome.Blocking.Select(LaunchFlow.ProblemTitle).Distinct()) + "）";
                return FinalizeFailure();
            }

            if (Accounts.AccountTransaction.BlocksRelease(out var accountReason))
            {
                ForgetPassedCheck();
                failPhase = "commit";
                failCode = "account-transaction";
                failDetail = accountReason ?? "账号操作尚未完成";
                return FinalizeFailure();
            }

            if (manageHostQuarantine && File.Exists(ProtectionWatch.MarkerPath))
            {
                ForgetPassedCheck();
                failPhase = "commit";
                failCode = "protection-incomplete";
                failDetail = "检测到保护规则解除标记，请先修复系统保护";
                return FinalizeFailure();
            }

            commitHost?.Invoke();
            ProtectionRemoved = false;
            _offlineReport.LastQuarantine = null;
            if (_monitor is not null) _monitor.Report.LastQuarantine = null;
            LastError = null;
            LastRecoveryError = null;
            IsolationReason = null;
            SetState(GuardState.Ready);
            if (!ReferenceEquals(LastPreflight, recheckOutcome))
                PublishDiagSnapshot(recheckOutcome, LastHelpFacts);
            if (_lastCheckTiming is { } timing && ReferenceEquals(timing.Outcome, recheckOutcome))
                RememberPassedCheck(recheckOutcome, timing.StartedAt, timing.StartFingerprint);
            else
                RememberPassedCheck(recheckOutcome);
            passed = true;
            LastRecovery = new RecoveryResult(true, "complete", "ok", "已恢复 Claude 联网", recheckOutcome, QuarantineConfirmed: true);
            return LastRecovery;
        }
        finally
        {
            if (!passed)
            {
                try { _audit.Write("recovery_failed", new { phase = failPhase, code = failCode, detail = failDetail }); } catch { }
                LastRecoveryError = failDetail;
                LastError = failDetail;
                var trigger = ProtectionRemoved
                    ? "protection_removed"
                    : failPhase == "recheck" ? "recovery_recheck_failed" : "recovery_release_failed";
                if (released || ProtectionRemoved || !IsProtectedGroupConfirmedRejected())
                {
                    IsolateWithTrigger(trigger);
                    if (manageHostQuarantine && _config.Clash.Mode == "builtin")
                    {
                        quarantineConfirmed = Clash.ClashHost.EnforceQuarantine(_config);
                        if (!quarantineConfirmed) Message?.Invoke("隔离恢复失败，请手动关闭 Claude");
                    }
                    else if (manageHostQuarantine && _config.Clash.Mode == "verge")
                    {
                        try { Clash.ClashHost.SetQuarantined(_config, true); } catch { }
                    }
                }
                else if (manageHostQuarantine && _config.Clash.Mode == "builtin")
                {
                    try { Clash.ClashHost.SetQuarantined(_config, true); } catch { }
                }
                IsolationReason = preservedIsolationReason ?? IsolationText.Reason(trigger, recheckOutcome ?? closedCheck, _config.Clash.Mode == "builtin");
                SetState(GuardState.Quarantined);
                Message?.Invoke($"解除隔离未通过：{failDetail}");
                if (LastRecovery is null)
                    LastRecovery = new RecoveryResult(false, failPhase, failCode, failDetail, recheckOutcome ?? closedCheck, quarantineConfirmed);
            }
        }

        RecoveryResult FinalizeFailure()
        {
            LastRecovery = new RecoveryResult(false, failPhase, failCode, failDetail, recheckOutcome ?? closedCheck, QuarantineConfirmed: true);
            return LastRecovery;
        }
    }

    private bool IsProtectedGroupConfirmedRejected()
    {
        try
        {
            using var client = Mihomo.MihomoClient.FromConfig(_config);
            return client.GetGroupNow(_config.Mihomo.ProtectedGroup) == _config.Mihomo.RejectName;
        }
        catch { return false; }
    }

    private long? CurrentCoreStartTicks()
        => _config.Clash.Mode == "builtin" ? Clash.CoreHost.ReadIdentity(_config)?.StartTimeUtcTicks : null;
    public Accounts.AccountConsistency AccountConsistency { get; private set; } = new(true);
    public bool CheckAccountConsistency(bool isolate = true)
        => CheckAccountConsistency(isolate, preloadedFacts: null);

    internal bool CheckAccountConsistency(bool isolate, JsonElement? preloadedFacts)
    {
        if (_config.Clash.Mode != "builtin" || !Accounts.AccountStore.HasState()) { AccountConsistency = new(true); return true; }
        if (Accounts.AccountTransaction.BlocksRelease(out _)) { AccountConsistency = new(true); return true; }
        try
        {
            GuardConfigStore.Refresh(_config);
            if (!string.IsNullOrEmpty(_config.Path) && File.Exists(_config.Path)) _config.Egress = GuardConfig.Load(_config.Path).Egress;
            using var ownedFacts = preloadedFacts is null ? Win.WindowsFacts.Facts() : null;
            var factsElement = preloadedFacts ?? ownedFacts!.RootElement;
            _apps = ProtectedAppResolver.Resolve(_config, factsElement);
            var updates = DesktopUpdateClassifier.Discover(_apps, factsElement);
            DesktopUpdate.Observe(updates, DesktopUpdateSession.Stop);
            AccountConsistency = Accounts.AccountConsistency.Check(_config, new(), new Clash.CoreRuntime().Read(_config),
                DesktopUpdateClassifier.AccountPaths(_apps.Where(a => a.Kind is "claude-desktop" or "claude-code").SelectMany(a => a.Executables), updates, _config.Mihomo.OwnerRejectPaths ?? []));
        }
        catch { AccountConsistency = new(false, "账号记录或实际线路规则读取失败，请重试恢复或重新同步账号"); }
        if (AccountConsistency.Ok || !isolate) return AccountConsistency.Ok;
        var monitor = _monitor;
        lock ((object?)monitor ?? _offlineReport)
        {
            var outcome = new PreflightOutcome([AccountConsistency.Result], _apps, null, null);
            PreflightIsolation.ExecuteIfNeeded(outcome, false, monitor?.Report ?? _offlineReport, trigger =>
            {
                Mihomo.MihomoClient? client = null;
                try { client = Mihomo.MihomoClient.FromConfig(_config); } catch { }
                using (client) return QuarantineRunner.Execute(_config, _apps, client, trigger, _audit, monitor?.Report.LastCleanAt);
            });
        }
        IsolationReason = IsolationText.Reason(Accounts.AccountConsistency.CheckId);
        SetState(GuardState.Quarantined); return false;
    }
    /// <summary>
    /// In-process window only. The monitor additionally honours the cross-process marker
    /// (MaintenanceWindow) on its own each tick; <see cref="InMaintenanceAny"/> reports both.
    /// </summary>
    public bool InMaintenance => DateTimeOffset.Now < _maintenanceUntil;

    /// <summary>For display: either this process or another one (e.g. aeg provision) is in maintenance.</summary>
    public bool InMaintenanceAny => InMaintenance || MaintenanceWindow.IsActive();

    public event Action<GuardState>? StateChanged;
    public event Action<string>? Message;

    public GuardController(GuardConfig config, AuditLog? audit = null)
    {
        _config = config;
        _audit = audit ?? new AuditLog(AuditLog.UserDataDir());
        if (Clash.ClashHost.IsQuarantined(config)) State = GuardState.Quarantined;
    }

    public List<ResolvedApp> Apps => _apps;
    public DesktopUpdateSession DesktopUpdate { get; } = new();
    public void CheckDesktopUpdate()
    {
        using var facts = Win.WindowsFacts.FactsLight(_apps.SelectMany(a => a.Executables).ToArray());
        DesktopUpdate.Reconcile(DesktopUpdateClassifier.Rules(facts.RootElement));
        DesktopUpdate.Observe(DesktopUpdateClassifier.Discover(ProtectedAppResolver.Resolve(_config, facts.RootElement), facts.RootElement), DesktopUpdateSession.Stop);
    }

    private void SetState(GuardState next)
    {
        if (State == next) return;
        var previous = State;
        State = next;
        _audit.Write("state_change", new { from = previous.ToString(), to = next.ToString() });
        StateChanged?.Invoke(next);
        Message?.Invoke($"状态: {previous} → {next}");
    }

    /// <summary>Armed is the floor state: rules stay on. Only uninstalling goes below it.</summary>
    public void MarkArmed() => SetState(ProtectionRemoved ? GuardState.Quarantined : GuardState.Armed);

    public void AccountError(string kind, Exception ex)
    {
        var message = Accounts.AccountDiagnostics.Message(ex);
        try { _audit.Write(kind, new { type = ex.GetType().Name, message }); } catch { }
        Message?.Invoke("原因：" + message);
    }

    internal void AccountTimeZoneChanged(string from, string to, bool result)
    {
        try { _audit.Write("timezone_switch", new { from, to, result }); } catch { }
    }
    internal void AccountTimeZoneRestored(string from, string to, bool result)
    {
        try { _audit.Write("timezone_restore", new { from, to, result }); } catch { }
    }

    public void AccountReleased()
    {
        _offlineReport.LastQuarantine = null;
        if (_monitor is { } monitor) lock (monitor) { monitor.Report.LastQuarantine = null; monitor.Report.State = GuardState.Armed; }
        LastError = null;
        IsolationReason = null;
        AccountConsistency = new(true);
        MarkArmed();
    }

    public PreflightOutcome? RunPreflight(bool includeProbe, bool? protectionRecovery = null)
        => RunPreflight(includeProbe, protectionRecovery, skipPreActions: false, reuseFromClosed: null, quarantineRelease: false);

    internal PreflightOutcome? RunPreflight(bool includeProbe, bool? protectionRecovery, bool skipPreActions,
        PreflightOutcome? reuseFromClosed, bool quarantineRelease = false)
    {
        if (Accounts.AccountTransaction.BlocksRelease(out var accountReason)) { ForgetPassedCheck(); LastError = accountReason; Message?.Invoke(accountReason!); return null; }
        var alreadyQuarantined = State is GuardState.Quarantined or GuardState.Quarantining;
        SetState(GuardState.Preflighting);
        try
        {
            // W61 #7: 在采集任何事实之前记录开始时间、配置指纹和跨进程维护完成态，避免跨维护的旧证据被误记为新证据。
            var startedAt = DateTimeOffset.Now;
            var startFingerprint = CheckFingerprint();
            if (!skipPreActions) _lastFailoverDown = null;

            using var facts = Win.WindowsFacts.Facts();
            var consistent = CheckAccountConsistency(isolate: false, preloadedFacts: facts.RootElement);
            if (!skipPreActions)
            {
                if (consistent) SyncNodes();
                if (consistent && includeProbe) FailoverIfPinnedDown();
            }
            DesktopUpdate.Reconcile(DesktopUpdateClassifier.Rules(facts.RootElement));
            DesktopUpdate.Observe(DesktopUpdateClassifier.Discover(ProtectedAppResolver.Resolve(_config, facts.RootElement), facts.RootElement), DesktopUpdateSession.Stop);

            var isClosedRecovery = protectionRecovery ?? (ProtectionRemoved || alreadyQuarantined || IsHostQuarantined());
            var reused20 = !isClosedRecovery ? PickReusableStaticCheck(reuseFromClosed, "PF-20") : null;
            var reused24 = !isClosedRecovery ? PickReusableStaticCheck(reuseFromClosed, "PF-24") : null;
            var outcome = isClosedRecovery
                ? PreflightRunner.RunForProtectionRecovery(_config, facts.RootElement)
                : PreflightRunner.Run(_config, facts.RootElement, includeProbe, reused20, reused24, quarantineRelease: quarantineRelease);
            if (_config.Clash.Mode == "builtin" && Accounts.AccountStore.HasState()) outcome = outcome with { Results = outcome.Results.Append(AccountConsistency.Result).ToArray() };
            var helpFacts = HelpFactsSnapshot.Capture(facts.RootElement, startedAt.LocalDateTime, _config);
            _apps = outcome.Apps;
            // W61 #6: 仅当 PF-10 明确通过或已验证覆盖时更新监控白名单基线，防止失败预检把未覆盖路径注入基线。
            if (outcome.Results.Any(r => r.Id == "PF-10" && r.Status is CheckStatus.Pass or CheckStatus.Verified))
                _monitor?.AcceptPaths(_apps);
            PublishDiagSnapshot(outcome, helpFacts);
            _lastCheckTiming = (outcome, startedAt, startFingerprint);
            var running = outcome.Apps.SelectMany(a => a.Executables).Any(path => QuarantineRunner.FindProcessesByPath(path).Count > 0);
            QuarantineReport? quarantine;
            var monitor = _monitor;
            var maintenance = InMaintenanceAny;
            lock ((object?)monitor ?? _offlineReport)
            {
            quarantine = PreflightIsolation.ExecuteIfNeeded(outcome, running, monitor?.Report ?? _offlineReport, trigger =>
            {
                Mihomo.MihomoClient? client = null;
                try { client = Mihomo.MihomoClient.FromConfig(_config); } catch { }
                using (client) return QuarantineRunner.Execute(_config, outcome.Apps, client, trigger, _audit, monitor?.Report.LastCleanAt);
            }, maintenance);
            }
            if (maintenance && PreflightIsolation.LeakIds(outcome).Except(PreflightIsolation.LeakIds(outcome, true)).Any())
                _audit.Write("preflight_maintenance_leaks", new { ids = PreflightIsolation.LeakIds(outcome) });
            if (quarantine is not null)
            {
                var ids = string.Join(",", PreflightIsolation.LeakIds(outcome, maintenance));
                _audit.Write("preflight_isolation", new { ids, contained = quarantine.Contained });
                IsolationReason = IsolationText.Reason(quarantine.Trigger, outcome, _config.Clash.Mode == "builtin");
                Message?.Invoke(IsolationText.LogLine(IsolationReason, quarantine.Contained));
            }
            // 预检结束前重新检查实时状态与宿主闭门隔离态，绝不用陈旧的 alreadyQuarantined 将 Quarantined 覆写回 Blocked/Ready。
            SetState(ResolvePreflightEndState(State, alreadyQuarantined, quarantine is not null,
                ProtectionRemoved, IsHostQuarantined(), outcome.BlocksLaunch));
            // Only a full check (with the exit probe, not the isolation-recovery variant) that passed and
            // isolated nothing may be reused by the next launch (W44).
            if (includeProbe && quarantine is null && !alreadyQuarantined && !outcome.BlocksLaunch && protectionRecovery != true
                && State == GuardState.Ready && startFingerprint is not null && CheckFingerprint() == startFingerprint)
                RememberPassedCheck(outcome, startedAt, startFingerprint);
            else ForgetPassedCheck();

            if (outcome.BlocksLaunch)
            {
                var ids = string.Join(",", outcome.Blocking.Select(b => b.Id));
                LastError = $"未通过: {ids}";
                Message?.Invoke($"启动前检查未通过（{outcome.Blocking.Count()} 项）");
            }
            else if (quarantineRelease && quarantine is null)
            {
                // 放行后全面复核已通过，状态仍保持隔离直到 RecoverProtectionCore 统一清 core/state.json 并切换至 Ready。
                LastError = null;
                Message?.Invoke($"放行后全面检查通过（{outcome.Results.Count} 项）");
            }
            else if (isClosedRecovery || State is GuardState.Quarantined or GuardState.Quarantining)
            {
                // 闭门检查（未测 PF-11）或仍处隔离态时，不提前宣布「可以启动」。
                LastError = null;
                Message?.Invoke($"保护规则检查通过（{outcome.Results.Count} 项），正在验证线路放行…");
            }
            else
            {
                LastError = null;
                Message?.Invoke($"启动前检查通过（{outcome.Results.Count} 项）");
            }
            return outcome;
        }
        catch (Exception ex)
        {
            ForgetPassedCheck();
            LastError = ex.GetType().Name + ": " + ex.Message;
            SetState(ResolvePreflightEndState(State, alreadyQuarantined, preflightQuarantined: false,
                ProtectionRemoved, IsHostQuarantined(), blocksLaunch: true));
            Message?.Invoke("检查失败: " + LastError);
            return null;
        }
    }

    private CheckResult? PickReusableStaticCheck(PreflightOutcome? reuseFromClosed, string id)
    {
        if (reuseFromClosed is null || reuseFromClosed.BlocksLaunch) return null;
        if (_lastCheckTiming is not { } timing || !ReferenceEquals(timing.Outcome, reuseFromClosed)) return null;
        if (DateTimeOffset.Now - timing.StartedAt > TimeSpan.FromSeconds(30)) return null;
        if (timing.StartFingerprint is null || timing.StartFingerprint != CheckFingerprint()) return null;
        var hit = reuseFromClosed.Results.FirstOrDefault(r => r.Id == id && r.Status == CheckStatus.Pass);
        return hit;
    }

    /// <summary>
    /// One-click preparation (PLAN-v2 4.6): gate, auto-fix what is safe, gate again. Returns the
    /// final outcome; the caller launches only if it no longer blocks.
    /// </summary>
    public PreflightOutcome? PrepareLaunch()
    {
        var outcome = RunPreflight(includeProbe: true);
        var skipReprovision = false;
        for (var round = 0; round < LaunchFlow.MaxRounds && outcome is { BlocksLaunch: true } && State != GuardState.Quarantined; round++)
        {
            var fixes = LaunchFlow.AutoFixes(outcome, _config).Where(f => !skipReprovision || f.Kind != RemedyKind.Reprovision).ToArray();
            if (fixes.Length == 0) break;
            var results = ApplyFixes(fixes);
            if (results.Any(r => r.Remedy.Kind == RemedyKind.Reprovision && !r.Result.Ok)) skipReprovision = true;
            outcome = RunPreflight(includeProbe: true);
        }
        return outcome;
    }

    private readonly object _reuseSync = new();
    private DateTimeOffset? _lastPassedAt;
    private string? _lastPassedFingerprint;
    private PreflightOutcome? _lastPassedOutcome;

    private void ForgetPassedCheck() { lock (_reuseSync) { _lastPassedAt = null; _lastPassedFingerprint = null; _lastPassedOutcome = null; } }

    private void RememberPassedCheck(PreflightOutcome outcome, DateTimeOffset? passedAt = null, string? verifiedFingerprint = null)
    {
        if (CheckFingerprint() is { } fingerprint && (verifiedFingerprint is null || verifiedFingerprint == fingerprint))
            lock (_reuseSync) { _lastPassedAt = passedAt ?? DateTimeOffset.Now; _lastPassedFingerprint = fingerprint; _lastPassedOutcome = outcome; }
        else ForgetPassedCheck();
    }

    /// <summary>
    /// What a passed check depends on besides the computer itself: mode, the whole line / listener / rule
    /// section, the exit rules and the current account. Any change means the old result no longer applies.
    /// Null (never reusable) when it cannot be read.
    /// </summary>
    internal string? CheckFingerprint()
    {
        try
        {
            var account = "";
            if (Accounts.AccountStore.HasState())
            {
                var store = new Accounts.AccountStore();
                account = store.Enabled ? JsonSerializer.Serialize(store.Active()) + JsonSerializer.Serialize(store.Current) : "no-catalog";
            }
            return string.Join("\n", _config.Clash.Mode, account, _config.Path ?? "",
                JsonSerializer.Serialize(_config.Mihomo), JsonSerializer.Serialize(_config.Egress), JsonSerializer.Serialize(_config.Dns));
        }
        catch { return null; }
    }

    /// <summary>
    /// W44: true when the last full check can stand for this launch (see <see cref="LaunchReuse"/>);
    /// <paramref name="outcome"/> is that check's result. False means run the full check as before.
    /// </summary>
    public bool TryReuseRecentCheck(out PreflightOutcome? outcome)
    {
        DateTimeOffset? passedAt; string? fingerprint; PreflightOutcome? passed;
        lock (_reuseSync) { passedAt = _lastPassedAt; fingerprint = _lastPassedFingerprint; passed = _lastPassedOutcome; }
        outcome = LastPreflight;
        try
        {
            var monitor = _monitor;
            var facts = new LaunchReuseFacts(DateTimeOffset.Now, passedAt, fingerprint, CheckFingerprint(),
                outcome is { BlocksLaunch: false } && ReferenceEquals(outcome, passed), State, ProtectionRemoved,
                State is GuardState.Quarantined or GuardState.Quarantining || Clash.ClashHost.IsQuarantined(_config),
                InMaintenance || MaintenanceWindow.BlocksLaunchReuse(passedAt), DesktopUpdate.BlocksDesktop, Accounts.AccountTransaction.BlocksRelease(out _),
                monitor is not null, monitor?.Report.State, monitor?.Report.LastCleanAt, MonitorNotice is not null);
            return LaunchReuse.CanSkip(facts);
        }
        catch { return false; }
    }

    /// <summary>Runs fixes that need no decision, logging each. Blocking; call off the UI thread.</summary>
    public IReadOnlyList<(Remedy Remedy, RemedyResult Result)> ApplyFixes(IEnumerable<Remedy> fixes, bool overwriteScript = false)
    {
        var results = new List<(Remedy, RemedyResult)>();
        foreach (var fix in fixes)
        {
            Message?.Invoke($"修复：{fix.Label}…");
            var r = ApplyRemedy(fix.Kind, overwriteScript);
            results.Add((fix, r));
            Message?.Invoke((r.Ok ? "  完成：" : "  失败：") + r.Detail);
        }
        return results;
    }

    /// <summary>
    /// Every fix goes through here so the monitor learns about our own policy rewrite at once. It
    /// could not tell that from tampering if the browser were started before its next tick.
    /// </summary>
    public RemedyResult ApplyRemedy(RemedyKind kind, bool overwriteScript = false)
    {
        if (Accounts.AccountTransaction.BlocksRelease(out var accountReason)) return new(false, accountReason!);
        var r = Remediation.Apply(kind, _config, _audit, overwriteScript);
        if (r.Ok && kind is RemedyKind.RewriteBrowserPolicies or RemedyKind.InstallBrowser)
            _monitor?.AcceptBrowserPolicies();
        return r;
    }

    /// <summary>
    /// Call right after Aegis itself has written the dedicated browser's policies.json (W44). The running
    /// monitor then takes the new file as its baseline instead of reporting it as tampering once the
    /// browser starts. Never call it for a change Aegis did not make.
    /// </summary>
    public void AcceptBrowserPolicies() => _monitor?.AcceptBrowserPolicies();

    internal RemedyResult ApplyAccountRecoveryRemedy(RemedyKind kind)
    {
        Message?.Invoke($"恢复自动修复：{kind}…");
        var result = Remediation.ApplyForAccountRecovery(kind, _config, _audit);
        if (result.Ok && kind is RemedyKind.RewriteBrowserPolicies or RemedyKind.InstallBrowser) _monitor?.AcceptBrowserPolicies();
        Message?.Invoke((result.Ok ? "  完成：" : "  失败：") + result.Detail);
        return result;
    }

    /// <summary>
    /// Brings the candidate list up to date and closes a probe channel a crash left open. Runs
    /// before every check, so a rename shows up as a candidate instead of a dead name. Controller
    /// down: nothing to read, PF-01 reports it.
    /// </summary>
    public Clash.NodeSyncResult? SyncNodes(int lockWaitMs = 0)
    {
        try
        {
            using var client = Mihomo.MihomoClient.FromConfig(_config);
            if (client.TryGetVersion() is null) return null;
            Clash.ProbeChannel.EnsureClosed(_config, client, _audit);
            var result = Clash.NodeSync.Sync(_config, client, _audit, lockWaitMs);
            if (result.State == Clash.NodeSyncState.Updated) Message?.Invoke(result.Detail);
            return result;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Before the gate: if the pinned node fails two delay tests and candidates are configured,
    /// switch to the first reachable one (PLAN-v2 3.4). PF-11 then judges the new node's exit.
    /// </summary>
    private void FailoverIfPinnedDown()
    {
        if (Accounts.AccountTransaction.BlocksRelease(out _)) return;
        if (_config.Mihomo.FailoverMode == "fixed") return;
        if (Clash.NodeFailover.Order(_config).Count == 0) return;
        if (_config.Clash.Mode == "builtin" && Clash.CoreHost.ReadIdentity(_config) is null) return;
        try
        {
            using var client = Mihomo.MihomoClient.FromConfig(_config);
            if (client.TryGetVersion() is null) return; // controller down: PF-01 reports it
            if (client.TestNodeDelay(_config.Mihomo.PinnedEgress) is not null) return;
            if (client.TestNodeDelay(_config.Mihomo.PinnedEgress) is not null) return;

            Message?.Invoke("固定节点连不上，正在按候选顺序寻找可用节点…");
            var failover = Clash.NodeFailover.TryFailover(_config, client, _audit, automatic: true);
            ReportFailover(failover);
            if (!failover.Switched && IsBuiltinQuarantined() && IsolationReason is null)
                IsolationReason = IsolationText.Reason(MonitorRunner.FailoverClosedTrigger, null, builtin: true);
            if (!failover.Switched && failover.Probes.All(p => p.DelayMs is null))
                _lastFailoverDown = new(DateTimeOffset.Now, _config.Mihomo.PinnedEgress, CurrentCoreStartTicks(),
                    "固定线路与已试备用线路当前均未连通，保持断网（不会改走其他出口）");
        }
        catch (Exception ex)
        {
            Message?.Invoke("自动切换节点失败: " + ex.GetType().Name);
        }
    }

    private void ReportFailover(Clash.FailoverResult result)
    {
        foreach (var p in result.Probes)
            Message?.Invoke($"  候选 {p.Node}: {(p.DelayMs is { } d ? $"{d}ms" : "不通")}{(p.Verdict is null ? "" : "，" + p.Verdict)}");
        Message?.Invoke(result.Switched
            ? $"已自动切换固定节点到 {result.NewNode}。{(result.Ok ? "" : result.Detail)}"
            : result.Detail);
    }

    public bool MarkLaunching()
    {
        if (Accounts.AccountTransaction.BlocksRelease(out var accountReason)) { Message?.Invoke(accountReason!); return false; }
        if (ProtectionRemoved || NeedsProtectionRecovery || State is GuardState.Quarantined or GuardState.Quarantining)
        {
            Message?.Invoke("处于隔离或保护未完整状态，需先恢复后再启动");
            return false;
        }
        SetState(GuardState.Launching);
        return true;
    }

    /// <summary>Starts the monitor loop's controller connection. Safe to call repeatedly.</summary>
    public bool StartMonitoring()
    {
        if (State is GuardState.Quarantined or GuardState.Quarantining || IsHostQuarantined())
        {
            LastError = "当前处于隔离状态，无法开启持续检查。请先点「重新检查」或「一键修复」恢复后再开启。";
            Message?.Invoke(LastError);
            return false;
        }
        if (_monitor is not null) return true;
        if (_apps.Count == 0)
        {
            using var facts = Win.WindowsFacts.Facts();
            _apps = ProtectedAppResolver.Resolve(_config, facts.RootElement);
        }
        _monitor = new MonitorRunner(_config, _apps, _audit, DesktopUpdate) { Watch = Watch };
        _monitor.ModeNotice += text => ModeNotice?.Invoke(text);
        if (!_monitor.ConnectController())
        {
            _monitor.Dispose();
            _monitor = null;
            LastError = "无法连接 Mihomo 控制器";
            Message?.Invoke(LastError);
            return false;
        }
        return true;
    }

    public void StartTrafficWatch()
    {
        if (Watch is not null) return;
        if (_config.Clash.Mode == "builtin" && _apps.Count == 0)
        {
            using var facts = Win.WindowsFacts.Facts();
            _apps = ProtectedAppResolver.Resolve(_config, facts.RootElement);
        }
        Watch = new TrafficWatch(_config, _audit, () => _apps.SelectMany(a => a.Executables).ToArray(), () => InMaintenanceAny);
        Watch.Ledger = Ledger;
        Watch.ToolLaunches = ToolLaunches;
        Watch.Message += text => Message?.Invoke(text + (_config.Clash.Mode == "builtin" && _monitor is null ? "（持续检查未开，不会自动断网）" : ""));
        Watch.ClaudeBlocked += () => ClaudeBlocked?.Invoke();
        Watch.ModeNotice += text => ModeNotice?.Invoke(text);
        Watch.ModeCleared += () => ModeCleared?.Invoke();
        Watch.Start();
        if (_monitor is not null) _monitor.Watch = Watch;
    }

    public void StopTrafficWatch()
    {
        if (_monitor is not null) _monitor.Watch = null;
        Watch?.Dispose();
        Watch = null;
    }

    public void StopMonitoring()
    {
        var monitor = Interlocked.Exchange(ref _monitor, null);
        if (monitor is not null) lock (monitor) monitor.Dispose();
        // A stopped monitor has no "keeps failing" to report.
        if (Interlocked.Exchange(ref _tickFailures, 0) >= MonitorFailureThreshold && LastError == MonitorFailureNotice) LastError = null;
    }

    /// <summary>Consecutive failed monitor rounds after which the state drops to Degraded (W43 D1).</summary>
    public const int MonitorFailureThreshold = 3;
    public const string MonitorFailureNotice = "持续检查没能完成，保护状态无法确认";
    private int _tickFailures;
    /// <summary>Non-null while the monitor keeps failing: the checks did not run, so nothing is known.</summary>
    public string? MonitorNotice => Volatile.Read(ref _tickFailures) >= MonitorFailureThreshold ? MonitorFailureNotice : null;
    /// <summary>Test seam: replaces one monitor round. Returns true when a round really ran.</summary>
    internal Func<bool>? TickRoundOverride { get; set; }

    /// <summary>
    /// One monitor pass. Returns the resulting state. A round that throws is not "fine": after
    /// <see cref="MonitorFailureThreshold"/> in a row the state drops to Degraded, because the checks that
    /// would notice a leak are not running. It never isolates (nothing was observed); one good round clears it.
    /// </summary>
    public GuardState Tick()
    {
        bool completed;
        try { completed = (TickRoundOverride ?? TickRound)(); }
        catch (Exception ex) { return NoteTickFailure(ex); }
        if (completed) NoteTickSuccess();
        return State;
    }

    internal GuardState NoteTickFailure(Exception ex)
    {
        var count = Interlocked.Increment(ref _tickFailures);
        var type = ex.GetType().Name;
        if (count < MonitorFailureThreshold)
        {
            LastError = type;
            Message?.Invoke("监控异常: " + type);
            return State;
        }
        LastError = MonitorFailureNotice;
        if (count == MonitorFailureThreshold)
        {
            try { _audit.Write("monitor_round_failing", new { count, type }); } catch { }
            Message?.Invoke(MonitorFailureNotice + "。可以点「重新检查」；一直这样的话请复制求助信息。");
        }
        if (State is not (GuardState.Quarantined or GuardState.Quarantining)) SetState(GuardState.Degraded);
        return State;
    }

    internal void NoteTickSuccess()
    {
        if (Interlocked.Exchange(ref _tickFailures, 0) < MonitorFailureThreshold) return;
        if (LastError == MonitorFailureNotice) LastError = null;
        try { _audit.Write("monitor_round_recovered", new { }); } catch { }
        Message?.Invoke("持续检查恢复正常。");
    }

    private void SyncQuarantinedFromMonitor(MonitorReport report)
    {
        var q = report.LastQuarantine;
        // The check ids stay in the audit log (rt_violation); the person reads the reason (W44).
        IsolationReason = q?.Trigger == MonitorRunner.BuiltinQuarantinedTrigger && !string.IsNullOrWhiteSpace(IsolationReason)
            ? IsolationReason
            : IsolationText.Reason(q?.Trigger, null, _config.Clash.Mode == "builtin");
        if (q is not null) Message?.Invoke(IsolationText.LogLine(IsolationReason, q.Contained));
        SetState(GuardState.Quarantined);
    }

    /// <summary>False when no round ran (account operation in progress, preflighting, isolated, monitor off).</summary>
    private bool TickRound()
    {
        if (Accounts.AccountTransaction.BlocksRelease(out _)) return false;
        if (ShouldSkipTickRound(State)) return false;
        var monitor = _monitor;
        if (monitor is null) return false;
        lock (monitor)
        {
        if (!ReferenceEquals(_monitor, monitor)) return false;
        // 拿到 monitor 锁后复核一次状态，避免锁等待期间切入预检或已隔离态。
        if (ShouldSkipTickRound(State)) return false;

        // 运行态下若内置内核已进入受控闭门隔离态（core/state.json Quarantined=true），
        // 立即同步执行隔离收口（停受保护进程、切入 Quarantined 并交由上层关闭持续检查），
        // 避免状态僵死在 Running，也绝不进入 CheckGroup 将自家闭门 REJECT 误报为 RT-01。
        if (IsBuiltinQuarantined())
        {
            monitor.EnterControlledQuarantine(MonitorRunner.BuiltinQuarantinedTrigger);
            SyncQuarantinedFromMonitor(monitor.Report);
            return true;
        }

        // A maintenance window that has expired needs no special handling here: the next tick
        // simply sees the (now non-demoted) invariants again. But if it expired this tick and the
        // controller still isn't back, the normal path below will quarantine — which is correct.
        monitor.MaintenanceMode = InMaintenance;

        {
            // Light snapshot: the monitor only needs rules, protected sockets and package path.
            // The protected executable paths are passed so the snapshot matches the OS
            // connection table against the actual apps, including the dedicated browser.
            // 若账号一致性校验因暂未初始化完整 _apps 需要先解析一次应用列表，也复用同一个轻量快照，避免每 5 秒冷启全量 Facts()。
            var paths = _apps.SelectMany(a => a.Executables).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            using var facts = Win.WindowsFacts.FactsLight(paths);
            if (!CheckAccountConsistency(isolate: true, preloadedFacts: facts.RootElement)) return false;
            var failoversBefore = monitor.Report.FailoverAttempts;
            monitor.Tick(facts.RootElement);
            var report = monitor.Report;
            if (report.FailoverAttempts != failoversBefore && report.LastFailover is not null)
            {
                Message?.Invoke("运行中检测到固定节点连续不通。");
                ReportFailover(report.LastFailover);
            }

            if (monitor.InMaintenance != _monitorWasInMaintenance)
            {
                _monitorWasInMaintenance = monitor.InMaintenance;
                Message?.Invoke(monitor.InMaintenance
                    ? "维护中：Clash 正在重启，期间 Clash 侧异常只降级、不隔离（防火墙仍生效）"
                    : "维护结束，恢复正常判定");
            }

            if (report.State == GuardState.Quarantined)
            {
                SyncQuarantinedFromMonitor(report);
            }
            else if (report.State == GuardState.Degraded)
            {
                if (State is not (GuardState.Quarantined or GuardState.Quarantining))
                    SetState(GuardState.Degraded);
            }
            else if (State is GuardState.Launching or GuardState.Degraded or GuardState.Running)
            {
                SetState(GuardState.Running);
            }
            return true;
        }
        }
    }

    /// <summary>
    /// The user confirmed the egress PF-11 just observed as legitimate for the current node.
    /// Only the exact IP from the last probe can be confirmed; nothing is typed in by hand.
    /// </summary>
    public bool ConfirmObservedEgress()
    {
        var ip = LastPreflight?.ProbeObserved;
        if (LastPreflight is null || !LastPreflight.NeedsEgressConfirmation || ip is null) return false;
        GuardConfigStore.AddConfirmedEgress(_config, _config.Mihomo.PinnedEgress, ip);
        _audit.Write("egress_confirmed", new { candidateIndex = _config.Mihomo.CandidateEgress.IndexOf(_config.Mihomo.PinnedEgress) });
        Message?.Invoke($"已把 {ip} 加入节点 {_config.Mihomo.PinnedEgress} 的已确认出口。");
        return true;
    }

    /// <summary>Leaves quarantine. Refuses while the gate still fails.</summary>
    public bool Reset()
    {
        if (Accounts.AccountTransaction.BlocksRelease(out var accountReason)) { LastError = accountReason; Message?.Invoke(accountReason!); return false; }
        // W54 P0-3: 先停止监控线程（释放 monitor 锁）再获取 ChangeLock，彻底消除与 TickRound 的 AB-BA 死锁。
        StopMonitoring();
        PreflightOutcome? closedOutcome;
        using (var held = _config.Clash.Mode == "builtin" ? ChangeLock.TryEnter(_config, ChangeLock.GuiWaitMs) : null)
        {
            if (_config.Clash.Mode == "builtin" && held is null) return false;
            using var facts = Win.WindowsFacts.Facts();
            var apps = ProtectedAppResolver.Resolve(_config, facts.RootElement);
            var rules = Policy.FirewallPolicy.BuildArmedOnly(apps);
            var applied = Policy.FirewallPolicy.Apply(rules);

            if (!applied.Ok)
            {
                LastError = "防火墙规则未恢复: " + applied.Detail;
                Message?.Invoke(LastError);
                return false;
            }

            // W61 P0 #2: 先保持 AEG-PROTECTED=REJECT 与持久隔离标记不变，做闭门复核；通过后再经 C2/开门复核放行。
            _audit.Write("reset", new { rules = rules.Count, mode = _config.Clash.Mode });
            _offlineReport.LastQuarantine = null;
            SetState(GuardState.Quarantined);
            closedOutcome = RunPreflight(includeProbe: false, protectionRecovery: true);
            if (closedOutcome is null || closedOutcome.BlocksLaunch)
            {
                SetState(GuardState.Quarantined);
                return false;
            }
        }

        if (_config.Clash.Mode == "builtin")
        {
            var passed = RecoverProtectionDetailed(closedOutcome).Ok;
            if (!passed && !Clash.ClashHost.EnforceQuarantine(_config))
                Message?.Invoke("隔离恢复失败，请手动关闭 Claude");
            return passed;
        }

        // Verge 模式由 RecoverProtectionDetailed 跑开门全检（protectionRecovery: false）后再清除磁盘隔离标记。
        {
            var passed = RecoverProtectionDetailed(closedOutcome).Ok;
            if (!passed)
            {
                try { Clash.ClashHost.SetQuarantined(_config, !passed); } catch { }
            }
            return passed;
        }
    }

    /// <summary>
    /// Enters maintenance mode for a bounded time. During it, transient Clash-side failures
    /// degrade instead of isolating. Call this before restarting Clash Verge; call
    /// EndMaintenance when the core is back (or let it expire).
    /// </summary>
    public void BeginMaintenance(string reason, int timeoutSec = 60)
    {
        _maintenanceUntil = DateTimeOffset.Now.AddSeconds(Math.Max(5, timeoutSec));
        _audit.Write("maintenance_begin", new { reason, timeoutSec });
        Message?.Invoke($"进入维护模式（{timeoutSec}s）：{reason}");
    }

    /// <summary>Leaves maintenance mode immediately and re-runs the gate.</summary>
    public void EndMaintenance()
    {
        _maintenanceUntil = DateTimeOffset.MinValue;
        _audit.Write("maintenance_end", new { });
        Message?.Invoke("退出维护模式");
    }

    public void Dispose()
    {
        StopMonitoring();
        StopTrafficWatch();
    }
}
