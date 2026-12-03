using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Launcher;

/// <summary>
/// The launcher window, organised by what the user wants to do (PLAN-v2 4.1): three main
/// buttons that check, auto-fix what is safe and launch (4.6); a fix row and a problem list for
/// what still needs the user; maintenance actions tucked into a "more" menu.
/// </summary>
internal sealed partial class MainForm : Form, IGuardSessionUi
{
    private enum Target { Browser, Desktop, Code }

    private readonly GuardSession _session;
    private readonly GuardConfig _config;
    private readonly GuardController _controller;
    private readonly AuditLog _audit;

    private readonly Label _stateDot;
    private readonly Label _stateText;
    private readonly Label _egressText;
    private readonly Label _versionText;
    private readonly Button _btnWeb;
    private readonly Button _btnDesktop;
    private readonly Button _btnCode;
    private readonly Panel _linkPanel;
    private readonly TextBox _linkBox;
    private readonly FlowLayoutPanel _fixPanel;
    private readonly TableLayoutPanel _root;
    private readonly ListView _results;
    private readonly Panel _logPanel;
    private readonly TextBox _log;
    private readonly Button _btnCheck;
    private readonly CheckBox _chkAllChecks;
    private readonly CheckBox _chkMonitor;
    private readonly CheckBox _chkLog;
    private readonly Button _btnMore;
    private readonly ContextMenuStrip _moreMenu;
    private readonly FlowLayoutPanel _routePanel;
    private readonly ComboBox _routeBox;
    private readonly Label _routeStatus;
    private readonly FlowLayoutPanel _toolsPanel;
    private readonly ComboBox _toolsBox;
    private readonly Label _toolsStatus;
    private readonly FlowLayoutPanel _notice;
    private readonly Label _noticeText;
    private readonly Button _noticeRestart;
    private readonly Button _noticeRule;
    private readonly Button _noticeKeep;
    private readonly Button _btnRepair;
    private readonly Label _repairHint;
    private readonly Button _btnSingleFixes;
    private readonly ContextMenuStrip _singleFixMenu;
    private readonly NotifyIcon _tray;

    private PreflightOutcome? _lastOutcome;
    private string? _pendingRequest;
    private bool _busy => _session.Snapshot.Busy is not null;
    private DateTimeOffset _lastTrafficBalloon = DateTimeOffset.MinValue;
    private bool _reallyQuit;
    private string? _pendingModeNotice;

    public MainForm(string configPath, string? launchOnStart = null, bool layoutOnly = false)
    {
        _session = new GuardSession(configPath, this, layoutOnly);
        _config = _session.Config;
        _audit = _session.Audit;
        _controller = _session.Controller;
        _controller.StateChanged += OnStateChanged;
        _session.Logged += OnMessage;
        _session.Changed += OnSessionChanged;

        Text = "Aegis · Clavis";
        AppIcon.ApplyTo(this);
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(1000, 680);
        // Below this the main buttons and the bottom bar wrap to two lines and squeeze the check
        // list to a sliver (measured with --layout-check); at this size the list keeps ~220 px.
        MinimumSize = new Size(800, 680);
        Font = new Font("Microsoft YaHei UI", 9f);

        // ---------------------------------------------------------------- status
        var header = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Height = 70,
            Padding = new Padding(14, 10, 14, 4),
            ColumnCount = 3,
            RowCount = 2
        };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 28));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        header.RowStyles.Add(new RowStyle(SizeType.Absolute, 32));
        header.RowStyles.Add(new RowStyle(SizeType.Absolute, 22));

        _stateDot = new Label { AutoSize = false, Width = 20, Height = 20, Margin = new Padding(0, 7, 0, 0) };
        _stateText = new Label
        {
            Text = TrayIcons.StateText(GuardState.Armed),
            Font = new Font("Microsoft YaHei UI", 15f, FontStyle.Bold),
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft
        };
        _egressText = new Label
        {
            Text = "出口：" + _config.Mihomo.PinnedEgress + "（未核验）",
            Dock = DockStyle.Fill,
            ForeColor = Color.DimGray,
            TextAlign = ContentAlignment.MiddleLeft
        };
        _versionText = new Label { Text = "控制器: —", AutoSize = true, Margin = new Padding(8, 10, 0, 0), ForeColor = Color.DimGray };

        header.Controls.Add(_stateDot, 0, 0);
        header.Controls.Add(_stateText, 1, 0);
        header.Controls.Add(_versionText, 2, 0);
        header.Controls.Add(_egressText, 1, 1);
        header.SetColumnSpan(_egressText, 2);
        _stateDot.BackColor = TrayIcons.StateColor(_controller.State);
        _notice = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(14, 4, 14, 4), Visible = false, WrapContents = true };
        _noticeText = new Label { AutoSize = true, MaximumSize = new Size(730, 0) };
        _noticeRestart = new Button { Text = "通过保护器重新打开 Claude", AutoSize = true };
        _noticeRule = new Button { Text = "切回规则模式", AutoSize = true };
        _noticeKeep = new Button { Text = "保持全局", AutoSize = true };
        var noticeExport = new Button { Text = "导出状态", AutoSize = true };
        var noticeClose = new Button { Text = "关闭提示", AutoSize = true };
        _noticeRestart.Click += (_, _) => { if (MessageBox.Show("会关闭当前 Claude 窗口，未保存的内容请先保存。确定继续吗？", "重新打开 Claude", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes) _ = LaunchAsync(Target.Desktop); };
        _noticeRule.Click += (_, _) => _ = RunRemedyAsync(Remediation.SetRuleMode);
        _noticeKeep.Click += (_, _) => _notice.Visible = false; noticeClose.Click += (_, _) => { _notice.Visible = false; if (_pendingModeNotice is { } pending) { _pendingModeNotice = null; ShowNotice(pending, false); } }; noticeExport.Click += (_, _) => ExportStatus();
        _notice.Controls.AddRange([_noticeText, _noticeRestart, _noticeRule, _noticeKeep, noticeExport, noticeClose]);
        _session.Notice += ShowNotice;
        _session.TrafficViolation += () =>
        {
            if (IsDisposed || !IsHandleCreated) return;
            BeginInvoke(() =>
            {
                if (IsDisposed || DateTimeOffset.UtcNow - _lastTrafficBalloon < TimeSpan.FromSeconds(60)) return;
                _lastTrafficBalloon = DateTimeOffset.UtcNow;
                _tray!.ShowBalloonTip(5000, "AI Egress Guard", "发现普通端口违规连接，已记录；进程拒绝规则可能未生效。详情见日志。", ToolTipIcon.Warning);
            });
        };
        _controller.ModeCleared += () => { if (IsDisposed || !IsHandleCreated) return; BeginInvoke(() => { _pendingModeNotice = null; if (_notice.BackColor == Color.LemonChiffon) _notice.Visible = false; }); };

        // ---------------------------------------------------------------- main actions
        var mainButtons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(14, 6, 14, 4),
            WrapContents = true
        };
        _btnWeb = MakeMainButton("打开 Claude 网页", () => _ = LaunchAsync(Target.Browser));
        _btnDesktop = MakeMainButton("启动 Claude Desktop", () => _ = LaunchAsync(Target.Desktop));
        _btnCode = MakeMainButton("启动 Claude Code", () => _ = LaunchAsync(Target.Code));
        mainButtons.Controls.AddRange(new Control[] { _btnWeb, _btnDesktop, _btnCode });

        // ---------------------------------------------------------------- other apps (3.5)
        _routePanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(14, 2, 14, 2),
            WrapContents = false
        };
        _routeBox = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 300, Margin = new Padding(0, 4, 8, 4) };
        // Committed, not Changed: filling the list from code must not switch anything.
        _routeBox.SelectionChangeCommitted += (_, _) => _ = ApplyRouteAsync();
        // Padding, not Margin: AddRow clears the margin of every row control, which left these
        // two explanation lines hugging the window edge instead of lining up with the rows above.
        _routeStatus = new Label { AutoSize = true, Padding = new Padding(16, 0, 14, 4), ForeColor = Color.DimGray };
        _routePanel.Controls.AddRange(new Control[]
        {
            new Label { Text = "其他应用：", AutoSize = true, Margin = new Padding(0, 9, 4, 0) },
            _routeBox,
            MakeButton("测速", 64, (_, _) => _ = TestRouteDelayAsync()),
            MakeButton("更新节点", 84, (_, _) => _ = UpdateNodesAsync())
        });
        _routeStatus.MaximumSize = new Size(720, 0);
        _toolsPanel = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(14, 2, 14, 2), WrapContents = false };
        _toolsBox = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 300, Margin = new Padding(0, 4, 8, 4) };
        _toolsBox.SelectionChangeCommitted += (_, _) => _ = ApplyToolsAsync();
        _toolsStatus = new Label { AutoSize = true, Padding = new Padding(16, 0, 14, 4), ForeColor = Color.DimGray, MaximumSize = new Size(720, 0) };
        _toolsPanel.Controls.AddRange([new Label { Text = $"开发工具（端口 {_config.Mihomo.ToolsListener.Port}）：", AutoSize = true, Margin = new Padding(0, 9, 4, 0) }, _toolsBox, MakeButton("测速", 64, (_, _) => _ = TestToolsDelayAsync())]);

        // ---------------------------------------------------------------- link opener (2.5)
        _linkPanel = new Panel { Dock = DockStyle.Fill, Height = 38, Padding = new Padding(14, 4, 14, 4), Visible = false };
        var linkLabel = new Label { Text = "在受保护浏览器中打开链接：", AutoSize = true, Dock = DockStyle.Left, Padding = new Padding(0, 6, 4, 0) };
        _linkBox = new TextBox { Dock = DockStyle.Fill, PlaceholderText = "粘贴 Claude Code 终端里显示的登录链接（https://claude.ai/... 等）" };
        _linkBox.KeyDown += (_, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; OpenLink(); } };
        var linkGo = new Button { Text = "打开", Dock = DockStyle.Right, Width = 72 };
        linkGo.Click += (_, _) => OpenLink();
        _linkPanel.Controls.Add(_linkBox);
        _linkPanel.Controls.Add(linkGo);
        _linkPanel.Controls.Add(linkLabel);

        // ---------------------------------------------------------------- fixes
        _fixPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(14, 2, 14, 4),
            WrapContents = true,
            Visible = false
        };
        _btnRepair = MakeButton("一键修复", 110, (_, _) => _ = RepairAsync());
        _btnRepair.Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold);
        _repairHint = new Label { AutoSize = true, Margin = new Padding(4, 9, 12, 0), ForeColor = Color.FromArgb(180, 83, 9) };
        _singleFixMenu = new ContextMenuStrip();
        _btnSingleFixes = MakeButton("单项修复 ▾", 96, (_, _) => _singleFixMenu.Show(_btnSingleFixes!, new Point(0, _btnSingleFixes!.Height)));
        _fixPanel.Controls.AddRange(new Control[] { _btnRepair, _btnSingleFixes, _repairHint });

        // ---------------------------------------------------------------- problems / all checks
        _results = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            GridLines = true,
            MultiSelect = false
        };
        _results.Columns.Add("状态", 84);
        _results.Columns.Add("ID", 64);
        _results.Columns.Add("检查项", 190);
        _results.Columns.Add("说明", 560);

        // ---------------------------------------------------------------- log
        _logPanel = new Panel { Dock = DockStyle.Fill, Height = 130, Padding = new Padding(14, 2, 14, 8) };
        _log = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Dock = DockStyle.Fill,
            BackColor = Color.White,
            BorderStyle = BorderStyle.FixedSingle
        };
        _logPanel.Controls.Add(_log);

        // ---------------------------------------------------------------- bottom bar
        var bar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(14, 6, 14, 2),
            WrapContents = true
        };
        _btnCheck = MakeButton("重新检查", 96, (_, _) => _ = CheckAsync(true));
        _chkAllChecks = MakeCheck("显示全部检查明细", false, (_, _) => RenderResults());
        _chkMonitor = MakeCheck(_config.Clash.Mode == "builtin" ? "运行时监控（动态隔离未启用）" : "运行时监控", false, OnMonitorToggle);
        _chkLog = MakeCheck("显示日志", true, (_, _) => SetRowVisible(_logPanel, _chkLog!.Checked, 130));

        _moreMenu = new ContextMenuStrip();
        _moreMenu.Items.Add("复制求助信息", null, async (_, _) => { try { await _session.CopyHelpInfoAsync(); } catch (Exception ex) { Log("复制求助信息失败：" + ex.Message); } });
        _moreMenu.Items.Add("环境检查…", null, (_, _) => _session.EnvironmentCheck());
        _moreMenu.Items.Add("重新写入 Clash 配置", null, (_, _) => _ = RunRemedyAsync(Remediation.Reprovision));
        _moreMenu.Items.Add("重新选择节点…", null, (_, _) => _ = _session.ReselectLineAsync());
        _moreMenu.Items.Add("切换固定节点（按候选顺序）", null, (_, _) => _ = _session.SwitchPinnedAsync());
        var failoverMenu = new ToolStripMenuItem("节点不通时");
        var candidatesMenu = new ToolStripMenuItem("候选来源");
        void AddPolicy(ToolStripMenuItem menu, string label, string value, bool failover)
        {
            var item = new ToolStripMenuItem(label);
            menu.DropDownItems.Add(item);
            item.Click += (_, _) => _session.SetNodePolicy(failover ? value : null, failover ? null : value);
            menu.DropDownOpening += (_, _) => item.Checked = (failover ? _config.Mihomo.FailoverMode : _config.Mihomo.CandidateSource) == value;
        }
        AddPolicy(failoverMenu, "自动换候选", "auto", true); AddPolicy(failoverMenu, "保持断网", "fixed", true);
        AddPolicy(candidatesMenu, "按规则自动", "rule", false); AddPolicy(candidatesMenu, "只用我选的", "list", false);
        _moreMenu.Items.Add(failoverMenu); _moreMenu.Items.Add(candidatesMenu);
        _moreMenu.Items.Add(new ToolStripSeparator());
        _moreMenu.Items.Add("写入防火墙规则和 DNS 定向（需管理员）", null, (_, _) => RunPolicy("protect", "写入防火墙规则和 DNS 定向"));
        _moreMenu.Items.Add("防火墙自检（需管理员）…", null, async (_, _) => { try { await RunFirewallSelfTestAsync(); } catch (Exception ex) { Log("防火墙自检失败：" + ex.Message); } });
        if (BuiltinSetup.ShowExternalControls(_config)) _moreMenu.Items.Add("启动 Clash Verge 服务（需管理员）", null, (_, _) =>
        {
            RunPolicy("clash-service", "启动 Clash Verge 服务");
            Log("服务启动后，需要重启一次 Clash 才会改用服务模式（\"更多 → 重新写入 Clash 配置\"即可）。");
        });
        _moreMenu.Items.Add("重置隔离（需管理员）", null, (_, _) => OnReset());
        _moreMenu.Items.Add("撤销全部保护（需管理员）", null, (_, _) => OnDisarm());
        _moreMenu.Items.Add(new ToolStripSeparator());
        _moreMenu.Items.Add("修复专用浏览器", null, (_, _) => _ = RunRemedyAsync(Remediation.ReinstallBrowser));
        _moreMenu.Items.Add("在受保护浏览器中打开链接…", null, (_, _) => ShowLinkPanel());
        _moreMenu.Items.Add("停止受保护进程", null, (_, _) => _ = StopAsync());
        _moreMenu.Items.Add("打开 Claude 访问记录", null, (_, _) => _session.OpenHistory());
        _moreMenu.Items.Add("打开 Claude 新网址目录", null, (_, _) => _session.OpenNewHostsDir());
        _moreMenu.Items.Add("打开日志目录", null, (_, _) => OpenLogDir());
        _moreMenu.Items.Add("导出排障日志包", null, (_, _) => _session.ExportDiagLogs());
        if (_config.Clash.Mode == "builtin")
        {
            _moreMenu.Items.Add("更新订阅", null, (_, _) => _ = UpdateSubscriptionAsync());
            _moreMenu.Items.Add("清理旧版 Clash Verge 残留", null, (_, _) => _ = _session.CleanVergeRemnantAsync());
            _moreMenu.Items.Add("完成保护 / 重试", null, (_, _) => RetryBuiltinCompletion());
        }
        _btnMore = MakeButton("更多 ▾", 84, (_, _) => _moreMenu.Show(_btnMore!, new Point(0, _btnMore!.Height)));

        var btnExport = MakeButton("导出状态", 96, (_, _) => ExportStatus());
        bar.Controls.AddRange(new Control[] { _btnCheck, btnExport, _chkAllChecks, _chkMonitor, _chkLog, _btnMore });

        // ---------------------------------------------------------------- tray
        _tray = new NotifyIcon
        {
            Text = "Aegis · Clavis",
            Icon = TrayIcons.For(TrayIcons.StateColor(_controller.State)),
            Visible = !layoutOnly,
            ContextMenuStrip = BuildTrayMenu()
        };
        _tray.DoubleClick += (_, _) => ShowFromTray();



        // layout: one column of rows. Every row sizes to its content except the check list, which
        // takes whatever height is left and scrolls inside itself, so the status, the main
        // buttons, the log and the bottom bar always stay in view (W8 feedback: the earlier
        // whole-window scroll pushed the bottom bar off screen instead). A hidden row (link box,
        // fixes, log) collapses to zero.
        // Plain panels (header, link box, log) have no reliable preferred height, so their rows are
        // fixed and set to 0 while hidden; the flow panels size themselves.
        _root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 12, Margin = Padding.Empty };
        _root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        // Explicit cell positions: auto-placement skips controls that are hidden at that moment
        // (link box, fixes), which shifted every later row up by one and left the check list in
        // an auto-height row with the stretching row empty (seen in W8 acceptance).
        void AddRow(Control c, RowStyle style)
        {
            c.Margin = Padding.Empty;
            _root.RowStyles.Add(style);
            _root.Controls.Add(c, 0, _root.RowStyles.Count - 1);
        }
        AddRow(header, new RowStyle(SizeType.Absolute, header.Height));
        var protectionReminder = new Label { AutoSize = true, MaximumSize = new Size(900, 0), ForeColor = Color.DarkRed,
            Text = Aeg.Core.Install.Completion.ProtectionWarning, Visible = _config.ProtectionIncomplete };
        AddRow(protectionReminder, new RowStyle(SizeType.AutoSize));
        AddRow(_notice, new RowStyle(SizeType.AutoSize));
        AddRow(mainButtons, new RowStyle(SizeType.AutoSize));
        AddRow(_routePanel, new RowStyle(SizeType.AutoSize));
        AddRow(_routeStatus, new RowStyle(SizeType.AutoSize));
        AddRow(_toolsPanel, new RowStyle(SizeType.AutoSize));
        AddRow(_toolsStatus, new RowStyle(SizeType.AutoSize));
        AddRow(_linkPanel, new RowStyle(SizeType.Absolute, 0));
        AddRow(_fixPanel, new RowStyle(SizeType.AutoSize));
        AddRow(_results, new RowStyle(SizeType.Percent, 100));
        AddRow(_logPanel, new RowStyle(SizeType.Absolute, _logPanel.Height));
        AddRow(bar, new RowStyle(SizeType.AutoSize));
        Controls.Add(_root);

        void OnSessionEnding(object? _, Microsoft.Win32.SessionEndingEventArgs __)
        {
            _reallyQuit = true;
            _session.BeginSystemShutdown();
        }
        Microsoft.Win32.SystemEvents.SessionEnding += OnSessionEnding;
        FormClosing += OnFormClosing;
        FormClosed += (_, _) => Microsoft.Win32.SystemEvents.SessionEnding -= OnSessionEnding;

        Load += async (_, _) =>
        {
            try
            {
                UpdateVersionLabel();
                ListenForRequests();
                await _session.StartAsync();
                _routePanel.Visible = _routeStatus.Visible = BuiltinSetup.ShowExternalControls(_config);
                // A shortcut start goes straight to the one-click flow (it runs the gate itself).
                if (launchOnStart is not null) await HandleRequest(launchOnStart);
                else await CheckAsync(includeProbe: true);
            }
            catch (Exception ex) { Log("初始化失败：" + ex.Message); }
        };
    }

    /// <summary>
    /// Requests from a second launcher start (desktop shortcuts): one named auto-reset event per
    /// request, waited on by background threads and marshalled onto the UI thread.
    /// </summary>
    private void ListenForRequests() => _session.ListenForRequests(request =>
    {
        if (IsDisposed || !IsHandleCreated) return;
        try { BeginInvoke(() => _ = HandleRequest(request)); } catch (InvalidOperationException) { }
    });

    private async Task HandleRequest(string request)
    {
        ShowFromTray();
        // A shortcut clicked while a check is running must not be dropped (seen in W8: the
        // startup check swallowed the first request). Keep the latest one and run it when idle.
        if (_busy)
        {
            if (request != "show")
            {
                _pendingRequest = request;
                Log("已收到快捷方式的请求，当前操作结束后执行。");
            }
            return;
        }
        switch (request)
        {
            case "web": await LaunchAsync(Target.Browser); break;
            case "desktop": await LaunchAsync(Target.Desktop); break;
            case "code": await LaunchAsync(Target.Code); break;
        }
    }

    // ================================================================ UI helpers

    private static Button MakeButton(string text, int width, EventHandler onClick)
    {
        var b = new Button { Text = text, Width = width, Height = 32, Margin = new Padding(0, 0, 8, 6) };
        b.Click += onClick;
        return b;
    }

    private Button MakeMainButton(string text, Action onClick)
    {
        var b = new Button
        {
            Text = text,
            Width = 200,
            Height = 48,
            Margin = new Padding(0, 0, 12, 6),
            Font = new Font("Microsoft YaHei UI", 11f, FontStyle.Bold)
        };
        b.Click += (_, _) => onClick();
        return b;
    }

    private static CheckBox MakeCheck(string text, bool isChecked, EventHandler onChanged)
    {
        var c = new CheckBox { Text = text, AutoSize = true, Checked = isChecked, Margin = new Padding(8, 8, 8, 6) };
        c.CheckedChanged += onChanged;
        return c;
    }

    private ContextMenuStrip BuildTrayMenu()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("打开窗口", null, (_, _) => ShowFromTray());
        menu.Items.Add("重新检查", null, (_, _) => _ = CheckAsync(true));
        menu.Items.Add("打开 Claude 网页", null, (_, _) => _ = LaunchAsync(Target.Browser));
        menu.Items.Add("启动 Claude Desktop", null, (_, _) => _ = LaunchAsync(Target.Desktop));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("退出", null, async (_, _) => { try { await QuitAsync(); } catch (Exception ex) { Log("退出失败：" + ex.Message); } });
        return menu;
    }

    private void ShowFromTray()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private bool _quitting;
    private bool _trayDisposed;
    private async Task QuitAsync()
    {
        if (_quitting) return;
        if (_session.AccountOperationRunning)
        {
            MessageBox.Show(this, GuardSession.QuitDuringSwitchText, "Aegis · Clavis", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        _quitting = true;
        Hide(); _tray.Visible = false;
        using var progress = new ExitProgressForm();
        progress.Show();
        var success = false;
        try
        {
            if (!await _session.QuitBuiltinAsync()) return;
            success = true; _reallyQuit = true; Close();
        }
        catch { Log("自有内核未确认退出，请重试退出"); }
        finally { progress.Close(); if (!success) { _tray.Visible = true; MessageBox.Show("退出失败，请查看日志后重试。", "退出失败", MessageBoxButtons.OK, MessageBoxIcon.Warning); } _quitting = false; }
    }
    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        if (e.CloseReason is CloseReason.WindowsShutDown or CloseReason.ApplicationExitCall)
        {
            _reallyQuit = true;
            _session.BeginSystemShutdown();
            try { _tray.Visible = false; } catch { }
            try { _session.Dispose(); } catch { }
            _trayDisposed = true;
            try { _tray.Dispose(); } catch { }
            return;
        }
        if (_reallyQuit)
        {
            if (_session.HasBuiltinHost)
            {
                try { _session.StopBuiltinHost(); }
                catch { e.Cancel = true; _reallyQuit = false; Log("自有内核未确认退出，请重试退出"); return; }
            }
            // W54 P1-11：先释放 _session 再释放 _tray，避免退出收尾事件访问已释放的 NotifyIcon。
            try { _tray.Visible = false; } catch { }
            try { _session.Dispose(); } catch { }
            _trayDisposed = true;
            try { _tray.Dispose(); } catch { }
            return;
        }
        e.Cancel = true;
        Hide();
        if (!_trayDisposed) try { _tray.ShowBalloonTip(2000, "Aegis · Clavis", "已最小化到托盘，仍在运行。右键托盘图标可退出。", ToolTipIcon.Info); } catch { }
    }

    // ================================================================ state events

    private void OnStateChanged(GuardState state)
    {
        if (IsDisposed || Disposing || _trayDisposed) return;
        if (InvokeRequired) { try { BeginInvoke(() => OnStateChanged(state)); } catch { } return; }
        if (IsDisposed || Disposing || _trayDisposed) return;

        _stateDot.BackColor = TrayIcons.StateColor(state);
        _stateText.Text = TrayIcons.StateText(state);
        _tray.Icon = TrayIcons.For(TrayIcons.StateColor(state));
        _tray.Text = "Aegis · Clavis";
        UpdateMainButtons();
    }

    private void OnMessage(string message)
    {
        if (IsDisposed || Disposing) return;
        if (InvokeRequired) { try { BeginInvoke(() => OnMessage(message)); } catch { } return; }
        if (IsDisposed || Disposing) return;
        _log.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}" + Environment.NewLine);
        if (_log.Lines.Length > 500) { _log.Select(0, _log.GetFirstCharIndexFromLine(1)); _log.SelectedText = ""; }
    }

    /// <summary>
    /// Main buttons stay clickable whenever we are idle: they run the gate and the safe fixes
    /// themselves. Only quarantine disables them, because leaving it needs an explicit reset.
    /// </summary>
    private void UpdateMainButtons()
    {
        var enabled = !_busy && _controller.State is not (GuardState.Quarantined or GuardState.Quarantining) && BuiltinSetup.CanLaunch(_config);
        _btnWeb.Enabled = enabled && (_config.Clash.Mode != "builtin" || BrowserManager.IsInstalled);
        _btnDesktop.Enabled = enabled;
        _btnCode.Enabled = enabled;
        _btnCheck.Enabled = !_busy;
        _btnMore.Enabled = !_busy;
        _btnRepair.Enabled = !_busy;
        _btnSingleFixes.Enabled = !_busy;
        _routePanel.Enabled = !_busy;
        _toolsPanel.Enabled = !_busy;
    }

    // ================================================================ one-click launch (4.6)

    private Task LaunchAsync(Target target) => _session.LaunchAsync(target switch { Target.Browser => "web", Target.Desktop => "desktop", _ => "code" });

    // ================================================================ link opener (2.5)

    private void ShowLinkPanel()
    {
        SetRowVisible(_linkPanel, true, 38);
        _linkBox.Focus();
    }

    /// <summary>
    /// Headless layout check ("--layout-check"): lays the window out at a given client size and
    /// reports each row's height, so layout regressions show up without anyone opening the UI.
    /// </summary>
    internal string DescribeLayout(Size client, bool showFixes)
    {
        ClientSize = client;
        _fixPanel.Visible = showFixes;
        _routeStatus.Text = "按订阅规则，Claude 节点不受影响；有 12 条订阅规则未能接管，选'全部走节点'时它们仍按订阅走。";
        _toolsStatus.Text = "使用本机开发工具端口，按所选路由访问；Claude 进程仍会被拦截。";
        if (showFixes) _repairHint.Text = "发现 3 个问题，最先要处理：示例检查项";
        PerformLayout();
        _root.PerformLayout();
        var heights = _root.GetRowHeights();
        var names = new[] { "状态", "提示", "主按钮", "其他应用", "其他应用说明", "开发工具", "开发工具说明", "链接框", "修复", "检查列表", "日志", "底栏" };
        return $"client={client.Width}x{client.Height} root={_root.Height} | " +
               string.Join(" ", names.Select((n, i) => $"{n}={heights[i]}")) +
               $" | 列表实际高度={_results.Height}";
    }

    /// <summary>Shows or hides a fixed-height row; a hidden row takes no space.</summary>
    private void SetRowVisible(Control row, bool visible, int height)
    {
        row.Visible = visible;
        var index = _root.GetRow(row);
        if (index >= 0) _root.RowStyles[index].Height = visible ? height : 0;
    }

    private void OpenLink() { if (_session.OpenLoginLink(_linkBox.Text)) _linkBox.Clear(); }

    // ================================================================ checks & fixes

    private Task CheckAsync(bool includeProbe) => _session.CheckAsync(includeProbe);

    // ================================================================ one-click repair (4.7)

    /// <summary>
    /// Works through the failures one stage at a time, re-checking in between, so the user never
    /// has to work out which fix comes first. Stops with a plain account of what is left when
    /// nothing more can be done: no fix, a declined dialog, a fix that changed nothing, or time.
    /// </summary>
    private Task RepairAsync() => _session.RepairAsync();





    // ================================================================ other apps (3.5)

    private sealed record RouteChoice(string Mode, string? Node, string Text)
    {
        public override string ToString() => Text;
    }

    /// <summary>Reloads the node list and shows what the core is really doing.</summary>
    private async Task RefreshRouteAsync(IReadOnlyDictionary<string, int>? delays = null)
    { await _session.RefreshRouteAsync(delays); RenderRouteChoices(); }

    private void RenderRouteChoices()
    {
        if (IsDisposed) return;
        var choices = _session.RouteChoices.Select(c => new RouteChoice(c.Mode, c.Node, c.Text)).ToList();
        _routeBox.BeginUpdate(); _routeBox.Items.Clear(); _routeBox.Items.AddRange(choices.Cast<object>().ToArray());
        _routeBox.SelectedItem = choices.FirstOrDefault(c => c.Mode == _session.RouteMode && c.Node == _session.RouteNode) ?? choices.FirstOrDefault(); _routeBox.EndUpdate();
        _routeStatus.Text = _session.RouteStatus;
        var tools = _session.ToolsChoices.Select(c => new RouteChoice(c.Node is null ? "direct" : "node", c.Node, c.Name)).ToList();
        _toolsBox.BeginUpdate(); _toolsBox.Items.Clear(); _toolsBox.Items.AddRange(tools.Cast<object>().ToArray());
        _toolsBox.SelectedItem = tools.FirstOrDefault(c => c.Node == _config.Mihomo.ToolsNode) ?? tools.FirstOrDefault(); _toolsBox.EndUpdate();
        _toolsStatus.Text = _session.ToolsStatus;
    }

    private async Task ApplyToolsAsync() { if (_toolsBox.SelectedItem is RouteChoice c) await _session.SetToolsExitAsync(c.Node is null ? "direct" : "node:" + c.Node); }

    private async Task ApplyRouteAsync() { if (_routeBox.SelectedItem is RouteChoice c) await _session.ApplyRouteAsync(c.Mode, c.Node); }

    private async Task TestRouteDelayAsync() { await _session.TestRouteDelayAsync(); RenderRouteChoices(); }

    private async Task UpdateNodesAsync() { await _session.UpdateNodesAsync(); RenderRouteChoices(); }

    // ================================================================ single fixes

    private Task RunRemedyAsync(Remedy remedy) => _session.RunRemedyAsync(remedy);

    /// <summary>The questions a fix needs answered first. False = the user said no.</summary>






    private void OnReset() => _ = _session.ResetQuarantineAsync();

    private void OnDisarm() => _ = _session.DisarmAsync();

    private Task StopAsync() => _session.StopAsync();

    /// <summary>
    /// Writes a shareable status report (IPs masked) and puts it on the clipboard, so the user
    /// can paste one block instead of stitching screenshots.
    /// </summary>
    private void ExportStatus() => _session.ExportStatus();

    private void OpenLogDir() => _session.OpenLogDir();

    private void RunPolicy(string command, string label) => _ = _session.RunPolicyAsync(command, label);

    private Task RunFirewallSelfTestAsync() => _session.RunFirewallSelfTestAsync();

    // ================================================================ monitor

    private void OnMonitorToggle(object? sender, EventArgs e)
    {
        if (_syncingMonitor) return;
        _session.SetMonitor(_chkMonitor.Checked);
    }





    // ================================================================ rendering



    /// <summary>Problems only by default (PLAN-v2 4.1); the full table behind a checkbox.</summary>
    private void RenderResults()
    {
        var outcome = _lastOutcome;
        _results.BeginUpdate();
        _results.Items.Clear();
        if (outcome is not null)
        {
            var rows = _chkAllChecks.Checked
                ? outcome.Results
                : outcome.Results.Where(r => r.BlocksLaunch || Remediation.For(r, _config, outcome).Count > 0).ToList();

            foreach (var r in rows)
            {
                var item = new ListViewItem(StatusLabel(r.Status)) { ForeColor = StatusColor(r.Status) };
                item.SubItems.Add(r.Id);
                item.SubItems.Add(r.Title);
                item.SubItems.Add(r.Detail);
                _results.Items.Add(item);
            }

            if (rows.Count == 0)
            {
                var ok = new ListViewItem("—") { ForeColor = StatusColor(CheckStatus.Pass) };
                ok.SubItems.Add("");
                ok.SubItems.Add("没有需要处理的问题");
                ok.SubItems.Add($"全部 {outcome.Results.Count} 项检查已通过或仅为提示。勾选\"显示全部检查明细\"可查看每一项。");
                _results.Items.Add(ok);
            }
        }
        _results.EndUpdate();
    }

    private void RenderFixes(PreflightOutcome outcome)
    {
        var fixes = Remediation.ForOutcome(outcome, _config);
        _singleFixMenu.Items.Clear();
        foreach (var fix in fixes)
            _singleFixMenu.Items.Add(fix.Label + (fix.NeedsAdmin ? "（需管理员）" : ""), null, (_, _) => _ = RunRemedyAsync(fix));

        var blocking = outcome.Blocking.ToList();
        _repairHint.Text = blocking.Count > 0
            ? $"发现 {blocking.Count} 个问题，最先要处理：{blocking[0].Title}"
            : "有可选的修复项";
        _btnSingleFixes.Visible = fixes.Count > 1;
        _fixPanel.Visible = fixes.Count > 0;
    }

    private void UpdateEgressLabel()
    {
        var summary = _lastOutcome?.EgressSummary;
        _egressText.Text = "出口：" + _config.Mihomo.PinnedEgress +
                           (string.IsNullOrEmpty(summary) ? "（未核验）" : "  ·  " + summary);
    }

    private void UpdateVersionLabel()
    {
        var v = _controller.LastPreflight?.MihomoVersion;
        _versionText.Text = v is null ? "控制器: —" : $"控制器: {v}";
    }

    private static string StatusLabel(CheckStatus s) => s switch
    {
        CheckStatus.Pass => "PASS",
        CheckStatus.Verified => "VERIFIED",
        CheckStatus.Untested => "UNTESTED",
        CheckStatus.Gap => "GAP",
        CheckStatus.Fail => "FAIL",
        CheckStatus.Unverified => "UNVERIFIED",
        _ => s.ToString().ToUpperInvariant()
    };

    private static Color StatusColor(CheckStatus s) => s switch
    {
        CheckStatus.Pass => Color.FromArgb(22, 163, 74),
        CheckStatus.Verified => Color.FromArgb(21, 94, 117),
        CheckStatus.Fail => Color.FromArgb(220, 38, 38),
        CheckStatus.Unverified => Color.FromArgb(180, 83, 9),
        CheckStatus.Gap => Color.FromArgb(147, 51, 234),
        _ => Color.FromArgb(113, 113, 122)
    };

    // ================================================================ helpers





    private void Log(string message) => _session.Log(message);

    private bool _syncingMonitor;
    private IReadOnlyList<ToolsExitOption>? _renderedTools;
    private IReadOnlyList<GuardSession.SessionRouteChoice>? _renderedRoutes;
    private string? _renderedToolsStatus, _renderedRouteStatus;
    private void OnSessionChanged(SessionSnapshot snapshot)
    {
        if (IsDisposed || !IsHandleCreated) return;
        if (InvokeRequired) { BeginInvoke(() => OnSessionChanged(snapshot)); return; }
        if (snapshot.Outcome is { } outcome && !ReferenceEquals(_lastOutcome, outcome))
        { _lastOutcome = outcome; RenderResults(); RenderFixes(outcome); UpdateEgressLabel(); UpdateVersionLabel(); }
        if (!ReferenceEquals(_renderedTools, snapshot.ToolsOptions) || !ReferenceEquals(_renderedRoutes, _session.RouteChoices)
            || _renderedToolsStatus != _session.ToolsStatus || _renderedRouteStatus != _session.RouteStatus)
        {
            _renderedTools = snapshot.ToolsOptions; _renderedRoutes = _session.RouteChoices;
            _renderedToolsStatus = _session.ToolsStatus; _renderedRouteStatus = _session.RouteStatus;
            RenderRouteChoices();
        }
        _syncingMonitor = true;
        _chkMonitor.Checked = snapshot.MonitorEnabled;
        _syncingMonitor = false;
        if (_config.Clash.Mode == "builtin") _chkMonitor.Text = snapshot.MonitorEnabled ? "运行时监控" : "运行时监控（动态隔离未启用）";
        _stateDot.BackColor = snapshot.Busy is null ? TrayIcons.StateColor(snapshot.State) : Color.FromArgb(37, 99, 235);
        UpdateMainButtons();
        if (snapshot.Busy is null && _pendingRequest is { } next)
        { _pendingRequest = null; BeginInvoke(() => _ = HandleRequest(next)); }
    }


    private void ShowNotice(string message, bool blocked)
    {
        if (IsDisposed || !IsHandleCreated) return;
        if (InvokeRequired) { BeginInvoke(() => ShowNotice(message, blocked)); return; }
        if (!blocked && _notice.Visible && _notice.BackColor == Color.MistyRose) { _pendingModeNotice = message; return; }
        _notice.BackColor = blocked ? Color.MistyRose : Color.LemonChiffon;
        _noticeText.ForeColor = blocked ? Color.DarkRed : Color.DarkGoldenrod;
        _noticeText.Text = message; _noticeRestart.Visible = blocked && !message.StartsWith("未完全切断", StringComparison.Ordinal);
        _noticeRule.Visible = !blocked && !message.Contains("已切回", StringComparison.Ordinal);
        _noticeKeep.Visible = _noticeRule.Visible; _notice.Visible = true;
        if (blocked && DateTimeOffset.UtcNow - _lastTrafficBalloon >= TimeSpan.FromSeconds(60)) { _lastTrafficBalloon = DateTimeOffset.UtcNow; _tray.ShowBalloonTip(5000, "Aegis · Clavis", message, ToolTipIcon.Warning); }
    }

    private GuardSessionDialogs Dialogs => new(this);
    string? IGuardSessionUi.AskText(string title, string prompt, string okText, string? initialText) => Dialogs.AskText(title, prompt, okText, initialText);
    string? IGuardSessionUi.PickProgram() => Dialogs.PickProgram();
    Uri? IGuardSessionUi.AskSubscriptionUrl() => Dialogs.AskSubscriptionUrl();
    string? IGuardSessionUi.PickConfigFile() => Dialogs.PickConfigFile();
    bool IGuardSessionUi.Confirm(string text, GuardPrompt? prompt) => Dialogs.Confirm(text, prompt);
    void IGuardSessionUi.ShowInfo(string text) => Dialogs.ShowInfo(text);
    void IGuardSessionUi.CopyText(string text) => Dialogs.CopyText(text);
    void IGuardSessionUi.ShowLoginLinkInput()
    {
        if (InvokeRequired) { Invoke(ShowLinkPanel); return; }
        ShowLinkPanel();
    }
    bool IGuardSessionUi.ReselectLine(GuardConfig config, AuditLog audit) => Dialogs.ReselectLine(config, audit);
    void IGuardSessionUi.ShowEnvironment(string configPath) => Dialogs.ShowEnvironment(configPath);
    void IGuardSessionUi.ShowFirewallReport(Aeg.Core.Policy.SelfTestReport report) => Dialogs.ShowFirewallReport(report);
}
