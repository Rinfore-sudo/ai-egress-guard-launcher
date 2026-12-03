using System.Diagnostics;
using Aeg.Core.Apps;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.WebUi;
using Aeg.Core.Win;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    internal const string StrayDesktopClosedText =
        "Claude Desktop 不是从 Aegis 打开的（可能是开机自动启动），已把它关掉，以免它走别的线路。请从 Aegis 打开。"
        + "不想每次被关的话，请在 Windows 设置 → 应用 → 启动 里关掉 Claude。";
    internal const string StrayDesktopBlockedText = "Claude 不是从 Aegis 打开的，连接已被拦下。请关掉它，再从 Aegis 打开。";

    private System.Threading.Timer? _strayDesktopTimer;
    private int _strayDesktopBusy;

    /// <summary>
    /// A Claude Desktop started outside Aegis has no proxy pinned to the protected listener. In Verge mode
    /// it cannot get out (firewall blocks direct, Verge's own port rejects Claude), so it is only reported.
    /// In builtin mode Verge is untouched: with Verge's system proxy on, such a Desktop would reach Claude
    /// through Verge's current node, a second IP. Close it (2026-11-17, user decision).
    /// </summary>
    private void CloseStrayDesktop(bool atStartup)
    {
        if (_disposed || _layoutOnly || SystemShutdown.IsShuttingDown) return;
        if (Interlocked.Exchange(ref _strayDesktopBusy, 1) == 1) return;
        try
        {
            var pids = ClaudeProcessDiscovery.UnprotectedDesktopPids(_config.Mihomo.ProtectedListener.Port);
            if (pids.Count == 0) return;
            if (_config.Clash.Mode != "builtin")
            {
                if (atStartup) Notice?.Invoke(StrayDesktopBlockedText, true);
                return;
            }
            var closed = 0;
            var changed = 0;
            foreach (var pid in pids)
            {
                try
                {
                    // W43 E3: the list is a second or two old. Look at this number again through an open
                    // handle (path + command line) and end exactly the process examined.
                    using var process = Process.GetProcessById(pid);
                    if (!StrayDesktopCheck.StillStray(process, _config.Mihomo.ProtectedListener.Port)) { changed++; continue; }
                    process.Kill(entireProcessTree: true); closed++;
                }
                catch { }
            }
            try { _audit.Write("stray_desktop_closed", new { found = pids.Count, closed, changed, atStartup }); } catch { }
            if (closed > 0) Notice?.Invoke(StrayDesktopClosedText, true);
        }
        catch { }
        finally { Interlocked.Exchange(ref _strayDesktopBusy, 0); }
    }

    private int _strayMonitorTicks;

    private void StartStrayDesktopWatch()
    {
        if (_layoutOnly) return;
        // W52：裸启 Desktop 检查从 15 秒缩短为 3 秒，显著压缩自带内核模式下的开机/误点泄漏窗口；
        // 自动开启持续检查仍保持每 15 秒（每 5 轮）触发一次，避免多余进程扫描负担。
        _strayDesktopTimer ??= new System.Threading.Timer(_ => StrayDesktopTick(), null, TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(3));
    }

    private void StrayDesktopTick()
    {
        CloseStrayDesktop(false);
        if (Interlocked.Increment(ref _strayMonitorTicks) % 5 == 0)
            MaybeAutoStartMonitor();
    }

    // ---- W43 E2: switch the continuous check on when a protected Claude program is running ----

    private readonly object _monitorStartSync = new();
    private int _monitorAutoBusy;
    private PreflightOutcome? _monitorAutoFailedFor;

    private MonitorAutoStartState ReadAutoStartState()
    {
        bool started, stopping, enabled, manual, busy, accountSwitching, recoveryFailed;
        PreflightOutcome? shown;
        lock (_sync)
        {
            started = _started; stopping = _disposed || _quittingBuiltin; enabled = MonitorEnabled;
            manual = _monitorManuallyDisabled; busy = _busy || _monitorBusy; shown = _lastOutcome;
            accountSwitching = _accountSwitching; recoveryFailed = _accountRecoveryFailed;
        }
        var check = _controller.LastPreflight;
        return new(started, stopping, enabled, manual, BuiltinSetup.CanLaunch(_config), busy, _controller.State,
            MonitorAutoStart.CheckPassed(shown, check), _controller.ProtectionRemoved,
            Aeg.Core.Clash.ClashHost.IsQuarantined(_config),
            accountSwitching || recoveryFailed || Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _),
            _controller.InMaintenanceAny, _controller.DesktopUpdate.View?.State == "working",
            check is not null && ReferenceEquals(check, _monitorAutoFailedFor),
            _protectionDisarmed, MonitorAutoStart.TrafficUnhealthy(_controller.Watch?.Snapshot()));
    }

    /// <summary>
    /// Runs on the 15-second timer. Never starts a program and never isolates by itself: it only starts
    /// the same continuous check a launch from Aegis starts, and only after a launch check passed.
    /// </summary>
    private void MaybeAutoStartMonitor()
    {
        if (_disposed || _layoutOnly || SystemShutdown.IsShuttingDown) return;
        if (Interlocked.Exchange(ref _monitorAutoBusy, 1) == 1) return;
        try
        {
            // Cheap conditions first: the process scan only runs when a start is possible at all.
            if (MonitorAutoStart.Blocker(ReadAutoStartState()) is not null) return;
            var apps = _controller.Apps.ToList();
            if (apps.Count == 0) return;
            var scan = ScanProtectedPrograms(apps);
            if (!MonitorAutoStart.Triggered(scan)) return;
            // The scan took a moment: judge again with fresh facts, then claim the monitor slot.
            var check = _controller.LastPreflight;
            if (MonitorAutoStart.Blocker(ReadAutoStartState()) is not null) return;
            lock (_sync)
            {
                if (_busy || _monitorBusy || MonitorEnabled || _monitorManuallyDisabled || _disposed || _quittingBuiltin) return;
                _monitorBusy = true;
            }
            var started = false;
            var failed = false;
            try
            {
                lock (_monitorStartSync)
                {
                    started = _controller.StartMonitoring();
                    var backOut = false;
                    lock (_sync)
                    {
                        if (!started) { failed = true; _monitorAutoFailedFor = check; }
                        else if (MonitorEnabled) { started = false; } // someone turned it on meanwhile; nothing to do
                        else if (_monitorManuallyDisabled || _disposed || _quittingBuiltin) { backOut = true; started = false; }
                        else
                        {
                            MonitorEnabled = true;
                            var period = Math.Max(5000, Aeg.Core.Monitor.MonitorRunner.PollIntervalSec(_config) * 1000);
                            _monitorTimer.Change(period, period);
                        }
                    }
                    // Outside _sync: the monitor's own lock is taken by Tick, which logs (and so takes _sync).
                    if (backOut) _controller.StopMonitoring();
                }
            }
            finally { lock (_sync) _monitorBusy = false; }
            if (started)
            {
                try { _audit.Write("monitor_auto_start", new { kinds = scan.Kinds.OrderBy(k => k, StringComparer.Ordinal).ToArray() }); } catch { }
                Log("发现 Claude 正在运行，已自动开启持续检查。不想要的话可以在主界面关掉。");
            }
            else if (failed)
                Log("发现 Claude 正在运行，但暂时连不上" + (_config.Clash.Mode == "builtin" ? "自带内核" : " Clash")
                    + "，持续检查没有开启。下次检查通过后会再试。");
            Publish();
        }
        catch (Exception ex) { try { Log("自动开启持续检查失败：" + ex.GetType().Name); } catch { } }
        finally { Interlocked.Exchange(ref _monitorAutoBusy, 0); }
    }

    /// <summary>Protected programs running now, read by name and then by full path through a limited handle.</summary>
    private MonitorAutoStartScan ScanProtectedPrograms(IReadOnlyList<ResolvedApp> apps)
    {
        var found = new List<RunningProcess>();
        foreach (var name in MonitorAutoStart.ProcessNames(apps))
        {
            Process[] processes;
            try { processes = Process.GetProcessesByName(name); } catch { continue; }
            foreach (var process in processes)
            {
                try { found.Add(ProcessProbe.Read(process.Id)); }
                catch { }
                finally { process.Dispose(); }
            }
        }
        return MonitorAutoStart.Scan(apps, found, _config.Mihomo.ProtectedListener.Port);
    }

    /// <summary>
    /// 升级自愈：旧版 Aegis 会把 DISABLE_TELEMETRY / DISABLE_ERROR_REPORTING /
    /// CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC 硬编码写入 ~/.claude/settings.json，
    /// 导致 Claude Code 无法初始化 Remote Control。启动时自动备份并清理这 3 个未在配置中开启的旧键。
    /// </summary>
    private void MigrateLegacyCodePrivacy()
    {
        if (_layoutOnly) return;
        try
        {
            var port = _config.Mihomo.ProtectedListener.Port;
            if (!CodeProxy.MigrateLegacyPrivacyFile(port, _config.CodePrivacyEnv)) return;
            try { _audit.Write("code_proxy_privacy_migrated", new { port }); } catch { }
            Log("已更新 Claude Code 设置以支持远程控制，重新打开 Claude 会话后生效。");
        }
        catch (Exception ex) { Log("没能更新 Claude Code 设置：" + ex.Message); }
    }

    public bool AutoStartEnabled => AutoStart.IsEnabled();

    public MainSettings SettingsView()
    {
        var privacy = _config.CodePrivacyEnv ?? new Aeg.Core.CodePrivacyEnv();
        var backups = _config.Mihomo.CandidateEgress?.Count(c => !string.IsNullOrWhiteSpace(c) && !string.Equals(c, _config.Mihomo.PinnedEgress, StringComparison.Ordinal)) ?? 0;
        return new MainSettings(
            AutoStart: AutoStartEnabled,
            DisableTelemetry: privacy.DISABLE_TELEMETRY,
            DisableErrorReporting: privacy.DISABLE_ERROR_REPORTING,
            DisableNonessentialTraffic: privacy.DisableNonessentialTraffic,
            BrowserKeepLogin: _config.BrowserPrivateMode == false,
            SkipFirefoxTerms: _config.SkipFirefoxTerms,
            FailoverMode: string.Equals(_config.Mihomo.FailoverMode, "fixed", StringComparison.OrdinalIgnoreCase) ? "fixed" : "auto",
            BuiltinMode: _config.Clash.Mode == "builtin",
            BackupCount: backups);
    }

    public void SetCodePrivacy(string key, bool on)
    {
        if (AccountsBlocked()) return;
        var next = new Aeg.Core.CodePrivacyEnv
        {
            DISABLE_TELEMETRY = key == "telemetry" ? on : _config.CodePrivacyEnv.DISABLE_TELEMETRY,
            DISABLE_ERROR_REPORTING = key == "errorReporting" ? on : _config.CodePrivacyEnv.DISABLE_ERROR_REPORTING,
            DisableNonessentialTraffic = key == "nonessential" ? on : _config.CodePrivacyEnv.DisableNonessentialTraffic
        };
        try
        {
            Aeg.Core.GuardConfigStore.SetCodePrivacy(_config, next);
            var pin = CodeProxy.Pin(_config.Mihomo.ProtectedListener.Port, _config.CodePrivacyEnv);
            var label = key switch
            {
                "telemetry" => "关闭 Claude Code 遥测上报",
                "errorReporting" => "关闭 Claude Code 错误上报",
                _ => "禁用 Claude Code 非必需流量（会同时关闭 Remote Control）"
            };
            Log((on ? "已开启「" : "已关闭「") + label + "」，重新打开 Claude 会话后生效。" + (pin.Ok ? "" : "（同步 settings.json 失败：" + pin.Detail + "）"));
            Publish();
        }
        catch (Exception ex) { Log("没能保存 Claude Code 设置：" + ex.Message); }
    }

    public void SetFailoverMode(string mode)
    {
        if (AccountsBlocked()) return;
        try
        {
            Aeg.Core.GuardConfigStore.SetFailoverMode(_config, mode);
            Log(mode == "fixed" ? "已设为「仅固定主线路」，主线路不通时不会自动切换。" : "已设为「主线路不通时自动切换备用线路」。");
            Publish();
        }
        catch (Exception ex) { Log("没能修改故障切换方式：" + ex.Message); }
    }

    public void ToggleAutoStart()
    {
        var on = AutoStart.IsEnabled();
        var text = on
            ? "现在 Aegis 会在开机登录后自动在后台启动。\n\n关掉后，Claude Desktop 如果开机自己启动，要等你打开 Aegis 才会被发现。确定关闭吗？"
            : "开机登录后自动在后台启动 Aegis？\n\n这样 Claude Desktop 开机自己启动时，几秒内就会被发现并处理。";
        if (!_ui.Confirm(text, on
            ? new("关闭开机自动启动？", OkText: "关闭", CancelText: "不改")
            : new("开机自动启动 Aegis？", OkText: "开启", CancelText: "不改"))) return;
        try
        {
            AutoStart.SetEnabled(!on, AppContext.BaseDirectory);
            Log(!on ? "已设置开机自动启动 Aegis。" : "已关闭开机自动启动。");
        }
        catch (Exception ex) { Log("没能修改开机自动启动：" + ex.Message); }
    }
}
