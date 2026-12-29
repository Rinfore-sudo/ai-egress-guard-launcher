using System.Diagnostics;
using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.WebUi;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.Probe;
using Aeg.Core.Win;

namespace Aeg.Launcher;


internal interface IGuardSessionUi
{
    string? PickProgram();
    Uri? AskSubscriptionUrl();
    string? PickConfigFile();
    string? AskText(string title, string prompt, string okText = "确定", string? initialText = null);
    bool Confirm(string text, GuardPrompt? prompt = null);
    void ShowInfo(string text);
    void CopyText(string text);
    void ShowLoginLinkInput();
    bool ReselectLine(GuardConfig config, AuditLog audit);
    void ShowEnvironment(string configPath);
    void ShowFirewallReport(Aeg.Core.Policy.SelfTestReport report);
}

internal sealed partial class GuardSession : IDisposable
{
    private IDisposable? _builtinHost;
    private readonly GuardConfig _config;
    internal int CodeProtectedListenerPort => _config.Mihomo.ProtectedListener.Port;
    internal GuardConfig CodeConfiguration => _config;
    private readonly GuardController _controller;
    private readonly AuditLog _audit;
    private readonly IGuardSessionUi _ui;
    private readonly object _sync = new();
    private readonly object _desktopOperationSync = new();
    private readonly Queue<string> _logs = new();
    private readonly System.Threading.Timer _monitorTimer;
    private bool _busy;
    private string? _busyText;
    private bool _monitorBusy;
    private bool _monitorManuallyDisabled;
    private bool _quittingBuiltin;
    private CancellationTokenSource _exitCancellation = new();
    private bool _disposed;
    private bool _started;
    private PreflightOutcome? _lastOutcome;
    private string? _routeNode;
    private string? _vergeRemnantWarning;
    private readonly TimeZoneSync _timeZone = TimeZoneSync.CreateDefault(enabled =>
        ToolPaths.AegCli is { } aeg && ToolPaths.RunElevated(aeg, "auto-timezone --mode " + (enabled ? "on" : "off")).ok);
    private bool _timeZoneRestartDesktop;
    private readonly object _timeZoneSync = new();
    private readonly System.Threading.Timer _desktopUpdateTimer;
    private readonly System.Threading.Timer _watchdogTimer;
    private WatchdogLeaseState? _previousWatchdogLease;
    private WatchdogLeaseState? _currentWatchdogLease;
    private Process? _watchdogProcess;
    private bool _watchdogGaveUp;
    private int _watchdogTickBusy;
    private readonly WatchdogLeasePolicy.SuspendGuard _watchdogSuspend = new();
    private readonly List<DateTimeOffset> _watchdogRespawns = new();
    private bool _layoutOnly;
    private readonly Dictionary<string, string> _hostApplyStatuses = new(StringComparer.OrdinalIgnoreCase);
    private ProtectionWatch? _protectionWatch;
    private bool _protectionDisarmed;

    public GuardSession(string configPath, IGuardSessionUi ui, bool layoutOnly = false)
    {
        _ui = ui;
        _config = Program.LoadConfig(configPath);
        _audit = new AuditLog(AuditLog.UserDataDir(), memoryOnly: layoutOnly);
        _controller = new GuardController(_config, _audit);
        _controller.Message += Log;
        _controller.StateChanged += _ => Publish();
        _controller.ClaudeBlocked += () => Notice?.Invoke("Claude 不是从 Aegis 打开的，连接已被拦下。请关掉它，再从 Aegis 打开。", true);
        _controller.ModeNotice += text => Notice?.Invoke(text, false);
        if (!layoutOnly)
            try { _controller.Ledger = _usageLedger = new Aeg.Core.Usage.TrafficLedger(Aeg.Core.Usage.TrafficLedger.DefaultDir, DateTimeOffset.Now); } catch { }
        _monitorTimer = new System.Threading.Timer(_ => MonitorTick(), null, Timeout.Infinite, Timeout.Infinite);
        _watchdogTimer = new System.Threading.Timer(_ => WatchdogTick(), null, Timeout.Infinite, Timeout.Infinite);
        try { _previousWatchdogLease = WatchdogLeaseStore.TryRead(); } catch { }
        if (WatchdogLeasePolicy.ShouldReportPreviousShutdown(_previousWatchdogLease))
            Log("上次退出：" +WatchdogLeasePolicy.FormatShutdownReason(_previousWatchdogLease!.ShutdownReason));
        _desktopUpdateTimer = new System.Threading.Timer(_ => CheckDesktopUpdate(), null, Timeout.Infinite, Timeout.Infinite);
        _accountTimeZoneBackfillTimer = new System.Threading.Timer(_ => BackfillAccountTimeZone(), null, Timeout.Infinite, Timeout.Infinite);
        _layoutOnly = layoutOnly;
        InitializeKyc(layoutOnly);
        if (!layoutOnly)
            _protectionWatch = new ProtectionWatch(
                () => ProtectionWatch.ShouldSuppress(!_started || _busy || _monitorBusy, _controller.InMaintenanceAny,
                    _accountSwitching || Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _), _disposed || _quittingBuiltin, _protectionDisarmed),
                removal =>
                {
                    try { _controller.OnProtectionRemoved(removal); }
                    catch (Exception ex) { Log("保护解除处理失败：" + ex.Message); }
                    Publish();
                }, () => { TimeZoneInfo.ClearCachedData(); _timeZoneRestartDesktop = false; });
    }

    public GuardConfig Config => _config;
    internal AuditLog Audit => _audit;
    internal GuardController Controller => _controller;
    internal bool HasBuiltinHost => _builtinHost is not null;
    public bool MonitorEnabled { get; private set; }
    public event Action<SessionSnapshot>? Changed;
    public event Action<string>? Logged;
    public event Action<string, bool>? Notice;
    public event Action? ExitRequested;
    public event Action? TrafficViolation;
    public IReadOnlyList<ToolsExitOption> ToolsChoices { get; private set; } = [new("direct", "直连")];
    public sealed record SessionRouteChoice(string Mode, string? Node, string Text);
    public IReadOnlyList<SessionRouteChoice> RouteChoices { get; private set; } = [];
    public string? RouteMode { get; private set; }
    public string? RouteNode => _routeNode;
    public string RouteStatus { get; private set; } = "";
    public string ToolsStatus { get; private set; } = "";

    public SessionSnapshot Snapshot
    {
        get
        {
            lock (_sync)
            {
                var summary = _lastOutcome?.EgressSummary?.Split('·', StringSplitOptions.TrimEntries);
                var country = summary?.FirstOrDefault();
                return new(_controller.State, _lastOutcome, BuiltinSetup.CanLaunch(_config),
                    new(_config.Mihomo.PinnedEgress, country is null ? null : ClaudeRegions.Name(country), summary?.Skip(1).FirstOrDefault()),
                    MonitorEnabled, _busyText, _logs.TakeLast(100).ToArray(), ToolsChoices,
                    _config.Mihomo.ToolsNode is { } node ? "node:" + node : "direct", _config.Mihomo.ToolsListener.Port,
                    BrowserManager.IsInstalled, _lastOutcome?.Apps.Any(a => a.Kind == "claude-desktop" && a.Found) == true,
                    _lastOutcome?.Apps.Any(a => a.Kind == "claude-code" && a.Found) == true,
                    _controller.DesktopUpdate.BlocksDesktop || _lastOutcome is { } o && Remediation.ForOutcome(o, _config).Count > 0, _config.Mihomo.ToolsPrograms.ToArray(), _config.Mihomo.ToolsRestrict, _config.Clash.Mode == "builtin", _controller.LastPreflight is not null || _lastOutcome is not null, TimeZoneView(), _controller.DesktopUpdate.View,
                    // Startup holds the account gate but is not a recovery; a real one shows through BlocksRelease.
                    AccountRecoveryPending: _accountSwitching && !_startingSession || _accountRecoveryFailed || Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _),
                    Quarantined: ClashHost.IsQuarantined(_config),
                    ProtectionRemoved: _controller.ProtectionRemoved,
                    AccountSwitching: _accountSwitching && _busyText == SwitchBusyText,
                    IsolationReason: _controller.IsolationReason,
                    BuiltinStartError: _config.Clash.Mode == "builtin" && CoreHost.ReadIdentity(_config) is null ? CoreHost.LastStartFailure?.Detail : null,
                    RecoveryError: _controller.LastRecoveryError,
                    VergeRemnantWarning: _vergeRemnantWarning);
            }
        }
    }
    private void Publish() { if (!_disposed) Changed?.Invoke(Snapshot); }

    public async Task StartAsync()
    {
        if (_started) return;
        _started = true;
        // W46: a switch to the bundled core that was finished from here (not in the wizard) leaves its note behind.
        if (!_layoutOnly && _config.Clash.Mode == "builtin" && BuiltinSetup.CanLaunch(_config)) ConversionCarry.Delete(AuditLog.UserDataDir());
        // First thing: a Desktop that started by itself at sign-in must not keep running unpinned while the
        // rest of start-up (builtin core, checks) takes its time.
        await Task.Run(() => CloseStrayDesktop(true));
        await Task.Run(MigrateBrowserKeepLogin);
        await Task.Run(RefreshOutdatedBrowserPolicies);
        await Task.Run(MigrateLegacyCodePrivacy);
        // Firefox creates its own "Private Browsing" shortcut on first run, after the install-time
        // cleanup; and older versions left extra desktop shortcuts. Tidy both on every start.
        _ = Task.Run(() =>
        {
            try { Aeg.Core.Browser.BrowserManager.RemoveInstallerShortcuts(); } catch { }
            try { Aeg.Core.Install.ShortcutManager.DeleteExtraDesktop(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)); } catch { }
            try { Aeg.Core.Install.ShortcutManager.DeleteRetiredStartMenu(Environment.GetFolderPath(Environment.SpecialFolder.Programs)); } catch { }
        });
        // 0.19.23 VM: every normal start showed "上次账号切换没有完成" and "已隔离：账号恢复未完成"
        // for ~20 s because startup holds the account gate. Only a real recovery may say so.
        lock (_sync) _startingSession = true;
        if (!BeginBusy("正在启动保护会话…", accountOperation: true)) { lock (_sync) _startingSession = false; return; }
        try
        {
        if (BuiltinSetup.NeedsCoreReinstall(_config, AuditLog.UserDataDir()))
        {
            Log("正在从安装包恢复自带内核…");
            try
            {
                // Register ownership before the existing transaction starts its core.
                _builtinHost ??= BuiltinHostChannel.Serve(_config);
                var restored = await Task.Run(() => BuiltinSetup.RestoreCore(_config, AuditLog.UserDataDir()));
                Log(restored.Ok ? "自带内核已恢复，请一键修复防火墙和 DNS 规则" : "内核恢复需要处理：" + restored.Detail);
            }
            catch (Exception ex) { Log("内核恢复需要处理：" + ex.Message); }
        }
        // Start the builtin host closed, then recover before hints, checks or release-capable work.
        if (_config.Clash.Mode == "builtin" && Aeg.Core.Accounts.AccountStore.HasState())
        {
            try
            {
                if (_builtinHost is null) await Task.Run(StartBuiltinHost);
                await Task.Run(_controller.StartTrafficWatch);
                if (!_layoutOnly && _currentWatchdogLease is null) StartWatchdogLease();
                if (Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _))
                {
                    lock (_sync) _busyText = "正在恢复账号…";
                    Publish();
                    var recovered = await new Aeg.Core.Accounts.AccountRecovery(CreateAccountTransaction()).RecoverAsync();
                    SetAccountResult(recovered, recovery: true);
                    if (Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _)) { Log(recovered.Message); return; }
                }
                _controller.MarkArmed();
                if (!await Task.Run(() => _controller.CheckAccountConsistency())) { Publish(); return; }
                // W43 D9: login data of accounts removed more than 30 days ago does not stay on disk forever.
                _ = Task.Run(() =>
                {
                    try
                    {
                        if (Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _)) return;
                        var purged = new Aeg.Core.Accounts.AccountStore().PurgeRemoved(DateTimeOffset.UtcNow);
                        if (purged > 0) _audit.Write("accounts_removed_purged", new { count = purged });
                    }
                    catch { }
                });
            }
            catch (Exception ex)
            {
                _accountRecoveryFailed = Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _);
                _accountLastError = new("other", "账号恢复失败，保持隔离。原因：" + Aeg.Core.Accounts.AccountDiagnostics.Message(ex), DateTime.Now.ToString("HH:mm"));
                if (_accountRecoveryFailed) { _controller.AccountError("account_recovery_error", ex); Log(_accountLastError.Message); return; }
                Log("启动检查需要修复：" + Aeg.Core.Accounts.AccountDiagnostics.Message(ex));
                _accountLastError = null;
            }
        }
        if (AccountStore.Enabled)
        {
            _accountExitTimeZone = AccountStore.Current.ExitTimeZone;
            SyncAccountTimeZoneChoice(_accountExitTimeZone);
        }
        if (!_config.LauncherHintShown)
        {
            try
            {
                await Task.Run(() => GuardConfigStore.SetCompletionFlags(_config, launcherHintShown: true));
                _ui.ShowInfo("以后请只从这里打开 Claude");
            }
            catch (Exception ex) { Log("无法保存首次提示：" + ex.Message); }
        }
        try { _audit.Write("session_start", new { config = _config.Path, port = _config.Mihomo.ProtectedListener.Port, group = _config.Mihomo.ProtectedGroup }); } catch { }
        if (_config.Clash.Mode == "builtin" && _builtinHost is null)
        {
            try { await Task.Run(StartBuiltinHost); }
            catch { Log("自带内核未能启动，请检查内核文件和配置后重试"); }
        }
        // 旧版 1.1.12 升级至 1.1.13 时无感切换为中性内核名、随机控制器管道与 Bearer 鉴权密钥。
        if (!_layoutOnly && _config.Clash.Mode == "builtin" && _builtinHost is not null
            && BuiltinSetup.CanLaunch(_config) && !Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _)
            && (_config.Mihomo.ControllerPipe == "aeg-mihomo" || string.IsNullOrEmpty(_config.Mihomo.Secret)))
        {
            try
            {
                var migrated = await Task.Run(() => new BuiltinTransaction().Apply(_config, null, null, overwriteTampered: true));
                if (migrated.Ok)
                {
                    try
                    {
                        var legacy = BuiltinPaths.For(AuditLog.UserDataDir()).LegacyExe;
                        if (File.Exists(legacy)) File.Delete(legacy);
                    }
                    catch { }
                    Log("已自动升级自带内核控制器为随机管道与密钥鉴权。");
                }
            }
            catch { /* 当前节点不可达等情况保持原状安全运行，后续修复/换线时自动完成升级。 */ }
        }
        await Task.Run(_controller.StartTrafficWatch);
        if (!_layoutOnly && _currentWatchdogLease is null) StartWatchdogLease();
        StartStrayDesktopWatch();
        if (_controller.Watch is { } watch) watch.Violation += () => TrafficViolation?.Invoke();
        _desktopUpdateTimer.Change(TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
        if (!_layoutOnly && _config.Clash.Mode == "builtin") await Task.Run(RefreshVergeRemnantWarning);
        Publish();
        }
        finally { EndBusy(); _protectionWatch?.Start(); }
    }

    public async Task<PreflightOutcome?> RecheckAsync(CancellationToken cancellationToken = default)
    { cancellationToken.ThrowIfCancellationRequested(); _exitCancellation.Token.ThrowIfCancellationRequested(); await CheckAsync(true); return _lastOutcome; }
    public async Task<LaunchResult> LaunchAsync(string target, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var kind = target switch { "web" => Target.Browser, "desktop" => Target.Desktop, "code" => Target.Code, _ => throw new ArgumentException("Unknown target", nameof(target)) };
        return await LaunchCoreAsync(kind);
    }
    private bool BeginBusy(string text, bool accountOperation = false)
    {
        if (!accountOperation && AccountsBlocked()) return false;
        lock (_sync)
        {
            if (_busy || _quittingBuiltin || _disposed || _controller.State == GuardState.Quarantining) return false;
            _busy = true; _busyText = text;
            if (accountOperation)
            {
                _accountSwitching = true;
                _accountRecoveryFailed = false;
                _accountLastError = null;
            }
        }
        Log(text); Publish(); return true;
    }

    /// <summary>在不释放忙碌锁的情况下更新当前操作阶段提示并通知界面。</summary>
    private void SetBusyText(string text)
    {
        lock (_sync)
        {
            if (!_busy || string.Equals(_busyText, text, StringComparison.Ordinal)) return;
            _busyText = text;
        }
        Publish();
    }
    private void EndBusy()
    {
        _protectionWatch?.ResetSamples();
        lock (_sync)
        {
            _accountSwitching = false;
            _startingSession = false;
            _busy = false; _busyText = null;
            if (!_accountTimeZoneBackfillStarted && !_disposed && !_quittingBuiltin && _started && _lastOutcome is not null)
            {
                _accountTimeZoneBackfillStarted = true;
                _accountTimeZoneBackfillTimer.Change(1000, 5000);
            }
        }
        Publish();
    }
    /// <summary>返回启动器可读文本日志与导出排障包所在的 logs 目录。</summary>
    internal static string LauncherLogDir() => DiagArchive.LauncherLogDir();

    public void Log(string message)
    {
        var line = $"[{DateTime.Now:HH:mm:ss}] {message}";
        lock (_sync) { if (_disposed) return; _logs.Enqueue(line); while (_logs.Count > 500) _logs.Dequeue(); }
        try
        {
            var dir = LauncherLogDir(); Directory.CreateDirectory(dir);
            var now = DateTime.Now;
            foreach (var file in Directory.EnumerateFiles(dir, "launcher-*.log"))
                if (DateTime.TryParseExact(Path.GetFileNameWithoutExtension(file)[9..], "yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var day) && day.Date < now.Date.AddDays(-13)) File.Delete(file);
            File.AppendAllText(Path.Combine(dir, "launcher-" + now.ToString("yyyyMMdd") + ".log"), line + Environment.NewLine, new System.Text.UTF8Encoding(true));
        }
        catch { }
        Logged?.Invoke(message); Publish();
    }
    private List<string> RecentLog(int count) { lock (_sync) return _logs.TakeLast(count).ToList(); }
    private void RenderOutcome(PreflightOutcome outcome)
    {
        if (outcome.EgressTimeZone is null && _accountExitTimeZone is not null)
            outcome = outcome with { EgressTimeZone = _accountExitTimeZone };
        lock (_timeZoneSync)
        {
            ReconcileTimeZone(outcome.EgressTimeZone);
        }
        var tzCheck = Preflight.EvaluateTimeZone(outcome.EgressTimeZone, TimeZoneInfo.Local, _config.TimeZone,
            choice: CurrentTimeZoneChoice(outcome.EgressTimeZone));
        outcome = outcome with { Results = outcome.Results.Select(r => r.Id == "PF-29" ? tzCheck : r).ToArray() };
        lock (_sync) _lastOutcome = outcome;
        Publish();
        if (outcome.NeedsEgressConfirmation) Log($"出口 {outcome.ProbeObserved} 尚未确认（节点 {_config.Mihomo.PinnedEgress}）。核对无误可点\"确认为新出口\"。");
        var blocking = outcome.Blocking.ToList();
        var isolated = _controller.NeedsProtectionRecovery || _controller.State is GuardState.Quarantined or GuardState.Quarantining;
        // The "last time Aegis crashed" notice has done its job once a full check passes (it stays in the log).
        if (blocking.Count == 0 && !isolated) _previousWatchdogLease = null;
        if (!_controller.ProtectionRemoved && new[] { "PF-10", "PF-16", "PF-17" }.All(id =>
                outcome.Results.Any(r => r.Id == id && r.Status is CheckStatus.Pass or CheckStatus.Verified)))
            _protectionWatch?.MarkIntact(DateTime.UtcNow.AddMinutes(-2)); // margin: a marker written during the check still counts
        Log(LaunchFlow.CheckSummary(outcome, _controller.ProtectionRemoved, isolated, _controller.LastRecoveryError));
    }

    private void ApplyTimeZone(string? exit)
    {
        if (_controller.ProtectionRemoved) return;
        var plan = _timeZone.Reconcile(exit, TimeZoneInfo.Local, DateTimeOffset.UtcNow, _config.TimeZone,
            CurrentTimeZoneChoice(exit), (from, to, ok) =>
            {
                _audit.Write("timezone_switch", new { from, to, result = ok });
                if (ok) _timeZoneRestartDesktop = System.Diagnostics.Process.GetProcessesByName("Claude").Length > 0;
                if (ok) Log($"已把电脑时区改为{TimeZoneGate.City(to)}");
            });
        if (plan.State == TimeZonePlanState.AutoSwitch) _timeZoneAutoAttempted = plan.TargetId;
    }
    /// <summary>W50: settle the time zone before opening Claude (question first when the offsets differ).</summary>
    private TimeZoneGateResult TimeZoneGateBeforeLaunch()
    {
        TimeZoneInfo.ClearCachedData(); // the zone may have been changed outside Aegis
        var exit = _lastOutcome?.EgressTimeZone ?? _accountExitTimeZone;
        return TimeZoneGate.Run(
            () => TimeZoneSync.Plan(exit, TimeZoneInfo.Local, DateTimeOffset.UtcNow, _config.TimeZone, CurrentTimeZoneChoice(exit)),
            plan =>
            {
                // The confirm has only two answers (cancel / Esc / timeout = false), so "keep" needs a second, explicit yes.
                var q = TimeZoneGate.Prompt(plan.TargetId!, TimeZoneInfo.Local);
                return TimeZoneGate.Answer(
                    _ui.Confirm(q.Text, new GuardPrompt(q.Title, OkText: q.OkText, CancelText: q.CancelText)),
                    () =>
                    {
                        var k = TimeZoneGate.KeepPrompt(plan.TargetId!, TimeZoneInfo.Local);
                        return _ui.Confirm(k.Text, new GuardPrompt(k.Title, OkText: k.OkText, CancelText: k.CancelText));
                    });
            },
            SetTimeZoneChoice,
            () => { lock (_timeZoneSync) ReconcileTimeZone(exit); },
            id => string.Equals(TimeZoneInfo.Local.Id, id, StringComparison.OrdinalIgnoreCase));
    }
    // Target of the last automatic same-offset switch that ran; until then the page shows "pending".
    private volatile string? _timeZoneAutoAttempted;
    private string? CurrentTimeZoneChoice(string? exit)
    {
        // Display only: an unreadable account record mid-transaction means "unknown", never a crash.
        try
        {
            return AccountStore.Enabled
                ? Aeg.Core.Accounts.AccountTimeZone.Choice(AccountStore.Current, exit)
                : Aeg.Core.Accounts.AccountTimeZone.SameTarget(exit, _accountExitTimeZone) ? _accountTimeZoneDecision : null;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or InvalidOperationException or System.Text.Json.JsonException or UnauthorizedAccessException) { return null; }
    }
    private void SyncAccountTimeZoneChoice(string? exit)
    {
        if (!AccountStore.Enabled) return;
        var legacyCount = _config.TimeZone.Decisions.Count;
        AccountStore.SyncCurrentTimeZone(exit, _config.TimeZone);
        _accountExitTimeZone = AccountStore.Current.ExitTimeZone;
        if (legacyCount != _config.TimeZone.Decisions.Count) GuardConfigStore.SetTimeZone(_config, _config.TimeZone);
    }
    private void ReconcileTimeZone(string? exit)
    {
        if (_accountSwitching || Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _)) return;
        SyncAccountTimeZoneChoice(exit);
        ApplyTimeZone(exit);
    }
    private bool ProtectedProgramsRunning()
    {
        var apps = _lastOutcome?.Apps ?? _controller.Apps;
        if (apps.Count == 0)
        {
            using var facts = Aeg.Core.Win.WindowsFacts.Facts();
            apps = ProtectedAppResolver.Resolve(_config, facts.RootElement);
        }
        return apps.SelectMany(a => a.Executables).Any(path => Aeg.Core.Quarantine.QuarantineRunner.FindProcessesByPath(path).Count > 0);
    }
    private bool _timeZoneExitHandled;
    private void RestoreTimeZoneOnExit()
    {
        if (_timeZoneExitHandled) return; // quit already handled it; Dispose must not say it a second time
        _timeZoneExitHandled = true;
        if (_config.Clash.Mode != "builtin" && ProtectedProgramsRunning() && _timeZone.ReadState() is not null)
        {
            const string text = "关闭 Claude 后，下次打开 Aegis 时会恢复电脑时区；也可以用开始菜单的「Aegis 恢复网络」立即恢复";
            Log(text); Notice?.Invoke(text, false);
            return;
        }
        RestoreTimeZone();
    }
    private void RestoreTimeZone()
    {
        if (Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _)) return;
        var state = _timeZone.ReadState();
        if (state is null) return;
        // Restore() without restoreAutomatic puts the zone back but keeps Windows automatic time
        // zone off and its ownership record (re-enabled only by uninstall / recovery / the menu).
        var from = TimeZoneInfo.Local.Id;
        var ok = _timeZone.Restore();
        _audit.Write("timezone_restore", new { from, to = state.Original, result = ok });
        if (!ok) Log("恢复电脑时区失败");
        _timeZoneRestartDesktop = false;
    }
    public void SetTimeZoneChoice(string choice)
    {
        if (AccountsBlocked()) return;
        var exit = _lastOutcome?.EgressTimeZone ?? _accountExitTimeZone;
        var plan = TimeZoneSync.Plan(exit, TimeZoneInfo.Local, DateTimeOffset.UtcNow, _config.TimeZone);
        if (plan.TargetId is null) throw new InvalidOperationException("出口时区未知");
        if (AccountStore.Enabled) AccountStore.SetCurrentTimeZoneChoice(exit, choice);
        else
        {
            _accountExitTimeZone = exit;
            _accountTimeZoneDecision = choice == "accept" ? "switch" : "keep";
        }
        if (choice != "accept") Log("电脑时区保持不变");
        ReconcileTimeZone(exit); Publish();
    }
    public void DismissAutoTimeZoneNotice()
    { lock (_timeZoneSync) _timeZone.DismissAutoTimeZoneNotice(); Publish(); }
    public void RestoreWindowsAutoTimeZone()
    {
        if (AccountsBlocked()) return;
        lock (_timeZoneSync)
        {
            if (!_timeZone.Restore(restoreAutomatic: true)) Log("恢复 Windows 自动设置时区失败");
            else { _config.TimeZone.Mode = "off"; GuardConfigStore.SetTimeZone(_config, _config.TimeZone); }
        }
        Publish();
    }
    public void RetryDisableAutoTimeZone()
    {
        if (AccountsBlocked()) return;
        lock (_timeZoneSync)
        {
            var exit = _lastOutcome?.EgressTimeZone ?? _accountExitTimeZone;
            var plan = TimeZoneSync.Plan(exit, TimeZoneInfo.Local, DateTimeOffset.UtcNow, _config.TimeZone, CurrentTimeZoneChoice(exit));
            if (plan.State == TimeZonePlanState.AutoSwitch && plan.TargetId is { } target && _timeZone.PrepareForChange(target, retry: true))
            {
                var from = TimeZoneInfo.Local.Id;
                var ok = _timeZone.Apply(target);
                _audit.Write("timezone_switch", new { from, to = target, result = ok });
            }
            if (plan.State == TimeZonePlanState.AutoSwitch) _timeZoneAutoAttempted = plan.TargetId;
        }
        Publish();
    }
    public void SetTimeZoneMode(string mode)
    {
        if (AccountsBlocked()) return;
        _config.TimeZone.Mode = mode;
        GuardConfigStore.SetTimeZone(_config, _config.TimeZone);
        if (mode == "off") RestoreTimeZone(); else ApplyTimeZone(_lastOutcome?.EgressTimeZone);
        Publish();
    }
    private MainTimeZone TimeZoneView()
    {
        var country = _config.Egress.AllowedCountries.FirstOrDefault();
        var exit = _lastOutcome?.EgressTimeZone ?? _accountExitTimeZone;
        return MainTimeZone.Build(exit, TimeZoneInfo.Local, DateTimeOffset.UtcNow,
            _config.TimeZone, _timeZone.ReadState(), _timeZone.AutoTimeZoneEnabled, _timeZoneRestartDesktop,
            _accountSwitching || Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _), country is null ? null : ClaudeRegions.Name(country),
            CurrentTimeZoneChoice(exit),
            autoAttempted: target => _timeZoneAutoAttempted is { } tried && string.Equals(tried, target, StringComparison.OrdinalIgnoreCase),
            multiAccount: Aeg.Core.Accounts.AccountStore.HasState())
            with { AutoDisableBlocked = _timeZone.AutoDisableBlocked };
    }

    public void SetMonitor(bool on)
    {
        if (on && AccountsBlocked()) return;
        if (_disposed || _quittingBuiltin) return;
        if (on && MonitorEnabled) return;
        // Under _sync: the automatic start (W43 E2) re-reads this flag after its own start and backs out.
        if (!on) lock (_sync) _monitorManuallyDisabled = true;
        if (on)
        {
            var started = false;
            var blockedByQuarantine = false;
            lock (_monitorStartSync)
            {
                // 隔离态或自带内核处于受控闭门隔离态时禁止开启持续检查，避免闭门期并发监控误报 RT-01。
                if (_controller.State is GuardState.Quarantined or GuardState.Quarantining || ClashHost.IsQuarantined(_config))
                    blockedByQuarantine = true;
                else
                    started = _controller.StartMonitoring();
            }
            if (blockedByQuarantine)
            {
                const string blocked = "当前处于隔离状态，无法开启持续检查。请先点「重新检查」或「一键修复」恢复后再开启。";
                Log(blocked);
                Notice?.Invoke(blocked, false);
                Publish();
                return;
            }
            MonitorEnabled = started;
            if (MonitorEnabled)
            {
                lock (_sync) _monitorManuallyDisabled = false; // turned on again: an earlier "off" no longer stands
                var period = Math.Max(5000, MonitorRunner.PollIntervalSec(_config) * 1000); _monitorTimer.Change(period, period); Log("持续检查已开启。");
            }
            else
            {
                lock (_sync) _monitorManuallyDisabled = true;
                _controller.StopMonitoring();
                Log("持续检查已关闭。");
                if (_config.Clash.Mode == "builtin") Notice?.Invoke("持续检查已关闭：发现问题时只提醒，不会自动断网。", false);
            }
        }
        else
        {
            _monitorTimer.Change(Timeout.Infinite, Timeout.Infinite); MonitorEnabled = false;
            _controller.StopMonitoring(); Log("持续检查已关闭。");
            if (_config.Clash.Mode == "builtin") Notice?.Invoke("持续检查已关闭：发现问题时只提醒，不会自动断网。", false);
        }
        Publish();
    }
    private void MonitorTick()
    {
        if (SystemShutdown.IsShuttingDown) return;
        // 预检、修复或启动进行中（_busy）跳过本轮监控 tick，避免与预检并发抢态。
        lock (_sync) { if (_monitorBusy || _busy || _quittingBuiltin || _disposed || !MonitorEnabled || _controller.DesktopUpdate.View?.State == "working") return; _monitorBusy = true; }
        try
        {
            GuardState state;
            lock (_desktopOperationSync) state = _controller.Tick();
            if (state != GuardState.Quarantined) return;
            var q = _controller.MonitorReport?.LastQuarantine;
            SetMonitor(false);
            if (q is not null)
            {
                try { _audit.Write("quarantine_seen", new { trigger = q.Trigger.ToString(), q.Contained, q.ContainmentReason, q.ExposureWindowSec }); } catch { }
                if (!q.Contained) Notice?.Invoke("发现风险，但没能完全断开 Claude。请手动关闭 Claude，再点「复制求助信息」。", true);
            }
            // With a report the controller has already logged the reason and what to do (W44).
            if (q is null) Log(IsolationText.LogLine(_controller.IsolationReason ?? IsolationText.Generic, false));
        }
        catch (Exception ex) { Log("监控异常: " + ex.Message); }
        finally { lock (_sync) _monitorBusy = false; Publish(); }
    }

    private void CheckDesktopUpdate()
    {
        if (SystemShutdown.IsShuttingDown) return;
        lock (_sync)
        {
            if (_monitorBusy || _busy || _quittingBuiltin || _disposed || MonitorEnabled) return;
            _monitorBusy = true;
        }
        try { lock (_desktopOperationSync) _controller.CheckDesktopUpdate(); }
        catch (Exception ex) { Log("Desktop 更新检查失败：" + ex.GetType().Name); }
        finally { lock (_sync) _monitorBusy = false; Publish(); }
    }

    public async Task RefreshRouteAsync(IReadOnlyDictionary<string, int>? delays = null)
    {
        await Task.Run(() =>
        {
            try
            {
                using var client = MihomoClient.FromConfig(_config);
                var nodes = GeneralRoute.Choices(_config, client);
                if (nodes is null) throw new InvalidOperationException("No route choices");
                string Label(string n) => delays is null ? n : delays.TryGetValue(n, out var d) ? $"{n}  {d}ms" : $"{n}  不通";
                ToolsChoices = new[] { new ToolsExitOption("direct", "直连") }.Concat(nodes.Select(n => new ToolsExitOption("node:" + n, Label(n), n))).ToArray();
                if (_config.Clash.Mode != "builtin")
                {
                    var status = GeneralRoute.Read(_config, client);
                    RouteMode = status.Mode; _routeNode = status.Node;
                    RouteChoices = new[] { new SessionRouteChoice("subscription", null, "按订阅规则（推荐）"), new("direct", null, "全部直连") }.Concat(nodes.Select(n => new SessionRouteChoice("node", n, Label(n)))).ToArray();
                    RouteStatus = status.Describe() + "，Claude 节点不受影响" + (status.Unwrapped > 0 ? $"；有 {status.Unwrapped} 条订阅规则未能接管，选'全部走节点'时它们仍按订阅走" : "");
                }
                ToolsStatus = _config.Clash.Mode == "builtin" ? "开发工具使用所选出口；Claude 进程和域名在此入口拒绝。" : "使用本机开发工具端口，按所选路由访问；Claude 进程仍会被拦截。";
            }
            catch { if (_config.Clash.Mode == "builtin") ToolsStatus = "读不到自带内核，请先修复内核状态"; else RouteStatus = "读不到 Clash，暂时不能切换"; }
        });
        Publish();
    }
    private Task RefreshToolsAsync(IReadOnlyDictionary<string, int>? delays = null) => RefreshRouteAsync(delays);

    internal HostResult StartBuiltinHost()
    {
        _builtinHost = BuiltinHostService.Start(Config, out var startResult);
        if (!startResult.Ok)
            Log("自带内核未能启动：" + startResult.Detail);
        else if (startResult.Code == "started-closed")
            Log(startResult.Detail);
        return startResult;
    }
    internal void StopBuiltinHost()
    {
        _builtinHost?.Dispose();
        _builtinHost = null;
    }

    internal GuardState Tick() => Controller.Tick();
    internal void DisposeController() => Controller.Dispose();

    private void StartWatchdogLease()
    {
        if (_disposed || _quittingBuiltin || SystemShutdown.IsShuttingDown) return;
        try
        {
            var aeg = ToolPaths.AegCli;
            var protectedPaths = _controller.Apps.SelectMany(a => a.Executables)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            var lease = WatchdogLeaseStore.AcquireNew(_config, protectedPaths);
            _currentWatchdogLease = lease;
            if (aeg is null)
            {
                Log("后台看护没能启动（找不到 aeg.exe），Aegis 自身的检查仍在运行。");
                return;
            }
            if (_disposed || _quittingBuiltin || SystemShutdown.IsShuttingDown) return;
            _watchdogProcess = Process.Start(new ProcessStartInfo
            {
                FileName = aeg,
                Arguments = $"watchdog --lease-id \"{lease.LeaseId}\" --config \"{_config.Path}\"",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            _watchdogTimer.Change(3000, 3000);
            Log("后台看护已启动：Aegis 意外退出时它会让 Claude 断网。");
        }
        catch (Exception ex)
        {
            if (!SystemShutdown.IsShuttingDown)
                Log("后台看护没能启动：" + ex.Message);
        }
    }

    private void WatchdogTick()
    {
        var lease = _currentWatchdogLease;
        // Keep renewing while quitting: a slow exit (up to 30 s waiting for an operation) must not look like a crash.
        if (lease is null || _disposed || _watchdogGaveUp || SystemShutdown.IsShuttingDown) return;
        if (Interlocked.Exchange(ref _watchdogTickBusy, 1) == 1) return;
        try
        {
            var now = DateTimeOffset.UtcNow;
            // Client paths are only known after the first check (Verge mode starts with none); keep them current
            // so the Verge last-resort close can find the dedicated browser too.
            var paths = _controller.Apps.SelectMany(a => a.Executables)
                .Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var updated = WatchdogLeaseStore.Update(lease.LeaseId, s => s with
            {
                LastHeartbeatUtc = now,
                UpdatedAtUtc = now,
                ProtectedPaths = paths.Count > 0 ? paths : s.ProtectedPaths
            });
            if (updated is null) return;
            _currentWatchdogLease = updated;
            if (_watchdogSuspend.InGrace(now, TimeSpan.FromSeconds(Math.Max(5, updated.LeaseTtlSec)))) return;

            var (lost, _) = WatchdogLeasePolicy.EvaluateWatchdogState(updated, now);
            if (!lost || _disposed || _quittingBuiltin || SystemShutdown.IsShuttingDown) return;
            // The launcher itself (the primary guard) is alive and still monitoring, so losing the backup
            // process is not a leak: restart it instead of cutting Claude off. Bounded so a watchdog that
            // dies on every start cannot spin.
            try { if (_watchdogProcess is { HasExited: false } old) old.Kill(); } catch { }
            try { _watchdogProcess?.Dispose(); } catch { }
            _watchdogProcess = null;
            _watchdogRespawns.RemoveAll(t => now - t > TimeSpan.FromMinutes(10));
            if (_watchdogRespawns.Count >= 3)
            {
                _watchdogGaveUp = true;
                _watchdogTimer.Change(Timeout.Infinite, Timeout.Infinite);
                const string warn = "后台看护反复退出，已停止自动重启；Aegis 自身的持续检查仍在运行。建议重新打开 Aegis。";
                Log(warn);
                Notice?.Invoke(warn, true);
                Publish();
                return;
            }
            if (SystemShutdown.IsShuttingDown) return;
            _watchdogRespawns.Add(now);
            Log("后台看护没有响应，已重新启动它。");
            StartWatchdogLease();
            Publish();
        }
        catch { }
        finally { Interlocked.Exchange(ref _watchdogTickBusy, 0); }
    }

    public WatchdogLeaseSummary WatchdogView()
    {
        var current = _currentWatchdogLease;
        // Only an abnormal previous exit is worth showing; a normal exit leaves "graceful" behind every time.
        var prevReason = WatchdogLeasePolicy.ShouldReportPreviousShutdown(_previousWatchdogLease) ? _previousWatchdogLease!.ShutdownReason : null;
        if (current is null)
            return new(false, false, "后台看护未启动", null, null, null, prevReason, WatchdogLeasePolicy.FormatShutdownReason(prevReason));

        var (lost, _) = WatchdogLeasePolicy.EvaluateWatchdogState(current, DateTimeOffset.UtcNow);
        var active = !current.GracefulExit && !lost && current.WatchdogPid > 0;
        var status = _watchdogGaveUp ? "后台看护反复退出，已停止重启；Aegis 自身的检查仍在运行"
            : lost ? "后台看护没有响应，正在重新启动"
            : current.WatchdogPid > 0 ? "运行中"
            : "正在启动…";
        return new(active, !lost, status, current.LeaseId, current.LastHeartbeatUtc, current.WatchdogHeartbeatUtc,
            prevReason,
            WatchdogLeasePolicy.FormatShutdownReason(prevReason));
    }

    public MainWatchdog WatchdogMainView() => MainViewBuilder.BuildWatchdog(WatchdogView());

    public MainNewHosts NewHostsMainView()
    {
        var snapshot = _controller.Watch?.NewHostsSnapshot();
        if (snapshot is null)
        {
            var table = new NewHostsTable(NewHostsTable.ComputeScope(_config.Path));
            try { NewHostsStore.LoadInto(table); } catch { }
            snapshot = new NewHostsSnapshot(table.Scope, table.NoDomainCount, table.Entries, null);
        }
        IReadOnlyDictionary<string, string> statuses;
        lock (_sync) statuses = new Dictionary<string, string>(_hostApplyStatuses, StringComparer.OrdinalIgnoreCase);
        return MainViewBuilder.BuildNewHosts(_config, snapshot, _config.Mihomo.ToolsNode ?? "DIRECT", statuses);
    }

    public async Task<(bool Ok, string Detail)> SetHostRouteAsync(string host, string action)
    {
        var snapshot = _controller.Watch?.NewHostsSnapshot();
        var res = await Task.Run(() => HostRouteService.Apply(_config, host, action, snapshot));
        var normalized = HostRoutePolicy.NormalizeHost(host, out var nh) ? nh : host;
        var status = res.Ok
            ? (res.AllEffective
                ? (HostRoutePolicy.NormalizeAction(action) == HostRoutePolicy.ActionClaude ? "默认（已撤回改道）" : "已应用并全部生效")
                : $"旧连接待关闭（{res.PendingCloseCount}）")
            : res.Detail;
        lock (_sync) _hostApplyStatuses[normalized] = status;
        Log($"{normalized} 改为「{(HostRoutePolicy.NormalizeAction(action) == HostRoutePolicy.ActionClaude ? "走 Claude 线路" : "拒绝")}」：{res.Detail}");
        Publish();
        return (res.Ok, res.Detail);
    }

    public void OpenNewHostsDir()
    {
        try
        {
            var dir = Path.GetDirectoryName(NewHostsStore.DefaultPath)!;
            Directory.CreateDirectory(dir);
            OpenFolder(dir);
        }
        catch (Exception ex) { Log("打开新网址记录目录失败：" + ex.Message); }
    }

    /// <summary>W43 E4: Explorer by its full path, folder as its argument; never the bare path through the shell.</summary>
    internal static void OpenFolder(string directory)
    {
        var command = FolderOpener.Command(directory, Environment.GetFolderPath(Environment.SpecialFolder.Windows))
            ?? throw new IOException("这个文件夹路径不能直接打开");
        Process.Start(new ProcessStartInfo(command.FileName, command.Arguments) { UseShellExecute = false })?.Dispose();
    }

    /// <summary>
    /// 收到 Windows 关机/重启/注销通知时调用：立即停止后台定时器并把看门狗租约标为正常退出，
    /// 防止关机阶段拉起新的 aeg.exe（0xC0000142）或被看门狗误判为主程序崩溃并写入隔离状态。
    /// </summary>
    public void BeginSystemShutdown()
    {
        SystemShutdown.MarkShuttingDown();
        lock (_sync) _quittingBuiltin = true;
        try { _exitCancellation.Cancel(); } catch { }
        try { _watchdogTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
        try { _strayDesktopTimer?.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
        try { _monitorTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
        try { _desktopUpdateTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
        try { _accountTimeZoneBackfillTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }

        if (_currentWatchdogLease is { } activeLease)
        {
            try
            {
                WatchdogLeaseStore.Update(activeLease.LeaseId, s => s with
                {
                    GracefulExit = true,
                    ShutdownReason = WatchdogLeasePolicy.ReasonGraceful,
                    UpdatedAtUtc = DateTimeOffset.UtcNow
                });
            }
            catch { }
        }
        try
        {
            if (_watchdogProcess is { HasExited: false } wp) wp.Kill(entireProcessTree: true);
        }
        catch { }
        try { _watchdogProcess?.Dispose(); } catch { }
        _watchdogProcess = null;

        try { StopBuiltinHost(); } catch { }
        try { RestoreTimeZoneOnExit(); } catch { }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _quittingBuiltin = true;
        _watchdogTimer.Dispose();
        _strayDesktopTimer?.Dispose();
        if (_currentWatchdogLease is { } activeLease)
        {
            try
            {
                WatchdogLeaseStore.Update(activeLease.LeaseId, s => s with
                {
                    GracefulExit = true,
                    ShutdownReason = WatchdogLeasePolicy.ReasonGraceful,
                    UpdatedAtUtc = DateTimeOffset.UtcNow
                });
            }
            catch { }
        }
        try { if (_watchdogProcess is { HasExited: false } wp) wp.Kill(entireProcessTree: true); } catch { }
        try { _watchdogProcess?.Dispose(); } catch { }
        _watchdogProcess = null;
        _protectionWatch?.Dispose();
        _accountTimeZoneBackfillTimer.Dispose();
        // W54 P0-7: 避免在 UI 线程或系统关机路径上无限期同步等待异步清理和 TrafficWatch 停止导致 WinForms 互锁。
        try { Task.Run(CancelKycAndWaitAsync).Wait(1500); } catch { }
        try { StopBuiltinHost(); } catch { }
        try { RestoreTimeZoneOnExit(); } catch { }
        _monitorTimer.Dispose();
        _desktopUpdateTimer.Dispose();
        _exitCancellation.Dispose();
        foreach (var (wait, handle) in _requests) { wait.Unregister(null); handle.Dispose(); }
        try
        {
            if (SystemShutdown.IsShuttingDown) Task.Run(DisposeController).Wait(1500);
            else Task.Run(DisposeController).Wait(3000);
        }
        catch { }
        _disposed = true;
    }
}
