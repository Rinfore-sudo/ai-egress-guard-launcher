using Aeg.Core.WebUi;
using Aeg.Core;
using Aeg.Core.Monitor;
using Aeg.Core.Win;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;

namespace Aeg.Launcher;

internal sealed class MainWebForm : Form, IGuardSessionUi
{
    private readonly MainWebBackend backend;
    private readonly WebConfirm confirm;
    private readonly GuardSession session;
    private readonly NotifyIcon tray;
    private readonly Label statusLabel;
    private readonly Panel fallbackBar;
    private readonly ToolStripMenuItem trayAccountsMenu;
    private bool reallyQuit, quitting, quitAfterSwitch, trayDisposed;
    private DateTimeOffset lastBalloon = DateTimeOffset.MinValue;
    private readonly bool devTools;
    private readonly Panel content = new() { Dock = DockStyle.Fill };
    private readonly Panel failure = new() { Dock = DockStyle.Fill, Visible = false };
    private WebView2? webView;
    private bool started;
    private bool initializing;
    private volatile bool pageReady;

    internal MainWebForm(string configPath, string? launchOnStart = null, bool devTools = false, bool startHidden = false)
    {
        // Started at sign-in (--background): run the session and checks, but stay in the tray.
        if (startHidden) Shown += (_, _) => Hide();
        session = new GuardSession(configPath, this);
        var uiThread = Environment.CurrentManagedThreadId;
        confirm = new WebConfirm(message => backend.Send(message), () => Environment.CurrentManagedThreadId == uiThread);
        backend = new MainWebBackend(session, confirm);
        this.devTools = devTools;
        Text = "Aegis · Clavis";
        ClientSize = new Size(960, 640);
        MinimumSize = SizeFromClientSize(new Size(910, 510));
        StartPosition = FormStartPosition.CenterScreen;
        AppIcon.ApplyTo(this);

        var bar = new Panel { Dock = DockStyle.Top, Height = 36, BackColor = ColorTranslator.FromHtml("#fff7f0") };
        fallbackBar = bar;
        var label = new Label { Text = "正在检查保护状态…", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(12, 0, 0, 0), Font = new Font("Microsoft YaHei UI", 9), ForeColor = ColorTranslator.FromHtml("#7a6656") };
        statusLabel = label;
        var buttonBox = new Panel { Dock = DockStyle.Right, Width = 132, Padding = new Padding(0, 4, 12, 4) };
        var button = new Button { Text = "让 Claude 断网", Dock = DockStyle.Fill, FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = ColorTranslator.FromHtml("#2b1d12") };
        button.FlatAppearance.BorderColor = ColorTranslator.FromHtml("#e6d3c2");
        button.Click += async (_, _) => { try { await session.DisconnectAsync(); } catch (Exception ex) { session.Log("断开操作失败：" + ex.Message); } };
        buttonBox.Controls.Add(button);
        bar.Controls.Add(label);
        bar.Controls.Add(buttonBox);
        bar.Controls.Add(new Panel { Dock = DockStyle.Bottom, Height = 1, BackColor = ColorTranslator.FromHtml("#fbe3cf") });

        var failureLayout = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, Padding = new Padding(24), WrapContents = false };
        failureLayout.Controls.Add(new Label { Text = "界面加载失败。保护会话仍在运行，可重试或使用托盘菜单。", AutoSize = true, Margin = new Padding(0, 0, 0, 16) });
        var reload = new Button { Text = "重新加载", AutoSize = true };
        reload.Click += async (_, _) => { try { await InitializeAsync(); } catch { ShowFailure(); } };
        failureLayout.Controls.Add(reload);
        failure.Controls.Add(failureLayout);
        content.Controls.Add(failure);
        Controls.Add(content);
        Controls.Add(bar);
        var menu = new ContextMenuStrip();
        menu.Items.Add("打开窗口", null, (_, _) => ShowFromTray());
        menu.Items.Add("重新检查", null, (_, _) => backend.Handle(new(UiProtocol.Version, "tray-check", backend.Generation, UiCommandKind.Recheck, new Dictionary<string, string>()), Post));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("打开 Claude 网页", null, (_, _) => backend.RequestLaunch("web"));
        menu.Items.Add("启动 Claude Desktop", null, (_, _) => backend.RequestLaunch("desktop"));
        menu.Items.Add("启动 Claude Code", null, (_, _) => backend.RequestLaunch("code"));
        menu.Items.Add("打开带代理的终端", null, (_, _) => session.OpenToolsTerminal());
        trayAccountsMenu = new ToolStripMenuItem("切换账号") { Visible = false };
        menu.Items.Add(trayAccountsMenu);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("让 Claude 断网", null, async (_, _) => { try { await session.DisconnectAsync(); } catch (Exception ex) { session.Log("断开操作失败：" + ex.Message); } });
        menu.Items.Add("退出", null, async (_, _) => { try { await QuitAsync(); } catch (Exception ex) { session.Log("退出操作失败：" + ex.Message); } });
        tray = new NotifyIcon { Text = "Aegis · Clavis", Icon = TrayIcons.For(TrayIcons.StateColor(session.Snapshot.State)), Visible = true, ContextMenuStrip = menu };
        tray.DoubleClick += (_, _) => ShowFromTray();
        session.Changed += snapshot => OnUi(() =>
        {
            if (trayDisposed) return;
            statusLabel.Text = snapshot.StatusText;
            tray.Icon = TrayIcons.For(TrayIcons.StateColor(snapshot.State));
            UpdateTrayState(snapshot);
        });
        session.Notice += (text, blocked) => OnUi(() =>
        {
            statusLabel.Text = text;
            if (blocked) Balloon(text, ToolTipIcon.Warning);
        });
        session.TrafficViolation += () => OnUi(() => Balloon("发现 Claude 没走固定线路的连接，已拦下。", ToolTipIcon.Warning));
        session.ExitRequested += () => OnUi(() => _ = QuitAsync());
        void OnSessionEnding(object? _, SessionEndingEventArgs __)
        {
            reallyQuit = true;
            confirm.Cancel();
            session.BeginSystemShutdown();
        }
        SystemEvents.SessionEnding += OnSessionEnding;
        FormClosing += (_, e) =>
        {
            if (e.CloseReason is CloseReason.WindowsShutDown or CloseReason.ApplicationExitCall)
            {
                reallyQuit = true;
                confirm.Cancel();
                session.BeginSystemShutdown();
                return;
            }
            if (reallyQuit) return;
            // W54 P0-5: 最小化到托盘前取消挂起的页面内确认框，避免后端线程在不可见窗口上阻塞 10 分钟。
            confirm.Cancel();
            e.Cancel = true; Hide();
            tray.ShowBalloonTip(2000, "Aegis · Clavis", "已最小化到托盘，仍在运行。右键托盘图标可退出。", ToolTipIcon.Info);
        };
        Load += async (_, _) =>
        {
            try
            {
                session.ListenForRequests(request => OnUi(() =>
                {
                    ShowFromTray();
                    if (request != "show") backend.RequestLaunch(request);
                }));
                backend.Initialize(launchOnStart);
                await InitializeAsync();
            }
            catch { ShowFailure(); }
        };
        FormClosed += (_, _) =>
        {
            // W54 P1-11：先隐藏托盘并释放 backend/session（停止事件源），最后再释放 tray，避免退出收尾日志回调访问已释放的 NotifyIcon。
            SystemEvents.SessionEnding -= OnSessionEnding;
            pageReady = false;
            confirm.Cancel();
            try { tray.Visible = false; } catch { }
            try { backend.Dispose(); } catch { }
            trayDisposed = true;
            try { tray.Dispose(); } catch { }
        };
    }

    private void OnUi(Action action)
    {
        if (IsDisposed || Disposing || !IsHandleCreated) return;
        if (InvokeRequired) { try { BeginInvoke(action); } catch { } return; }
        try { action(); } catch { }
    }
    private void Balloon(string text, ToolTipIcon icon)
    {
        if (trayDisposed || IsDisposed || Disposing) return;
        if (DateTimeOffset.UtcNow - lastBalloon < TimeSpan.FromSeconds(60)) return;
        lastBalloon = DateTimeOffset.UtcNow;
        try { tray.ShowBalloonTip(5000, "Aegis · Clavis", text, icon); } catch { }
    }
    private void ShowFromTray() { Show(); WindowState = FormWindowState.Normal; Activate(); }
    private async Task QuitAsync()
    {
        if (quitting) return;
        if (session.AccountOperationRunning)
        {
            // W54 P0-5: 若切账号流程正卡在用户确认框等待回答，直接取消确认框，避免 QuitAsync 与确认框双向死锁。
            if (confirm.IsPending) confirm.Cancel();
            // Never cancel a switch midway (0.19.11); wait for it or its rollback, then quit.
            if (quitAfterSwitch) return;
            quitAfterSwitch = true;
            session.Log(GuardSession.QuitAfterSwitchText);
            tray.ShowBalloonTip(5000, "Aegis · Clavis", GuardSession.QuitAfterSwitchText, ToolTipIcon.Info);
            try
            {
                while (session.AccountOperationRunning && !IsDisposed)
                {
                    if (confirm.IsPending) confirm.Cancel();
                    await Task.Delay(500);
                }
            }
            finally { quitAfterSwitch = false; }
            if (IsDisposed) return;
        }
        confirm.Cancel();
        quitting = true;
        Hide(); tray.Visible = false;
        using var progress = new ExitProgressForm();
        progress.Show();
        var success = false;
        try
        {
            if (!await session.QuitBuiltinAsync()) return;
            if (session.HasBuiltinHost) session.StopBuiltinHost();
            success = true;
            reallyQuit = true; Close();
        }
        catch { session.Log("还没能完全退出，保护仍在运行。请再点一次退出。"); }
        finally { progress.Close(); if (!success) { tray.Visible = true; MessageBox.Show("退出失败，请查看日志后重试。", "退出失败", MessageBoxButtons.OK, MessageBoxIcon.Warning); } quitting = false; }
    }

    private GuardSessionDialogs Dialogs => new(this);
    public string? AskText(string title, string prompt, string okText = "确定", string? initialText = null) => Dialogs.AskText(title, prompt, okText, initialText);

    private void UpdateTrayState(SessionSnapshot snapshot)
    {
        var region = string.IsNullOrWhiteSpace(snapshot.Exit.Region) ? "" : " · " + snapshot.Exit.Region;
        var tip = $"Aegis · Clavis — {snapshot.StatusText}{region}";
        tray.Text = tip.Length > 63 ? tip[..62] + "…" : tip;

        try
        {
            var accounts = session.AccountView();
            if (accounts.Enabled && accounts.Items.Count > 1)
            {
                trayAccountsMenu.DropDownItems.Clear();
                foreach (var item in accounts.Items)
                {
                    var isActive = string.Equals(item.Id, accounts.Active, StringComparison.OrdinalIgnoreCase);
                    var busy = accounts.Recovering || accounts.RecoveryFailed || snapshot.AccountRecoveryPending || accounts.Switching is not null;
                    var mi = new ToolStripMenuItem(item.Name) { Checked = isActive, Enabled = !isActive && !busy };
                    var accountId = item.Id;
                    mi.Click += (_, _) =>
                    {
                        ShowFromTray();
                        backend.Handle(new(UiProtocol.Version, "tray-switch", backend.Generation, UiCommandKind.SwitchAccount,
                            new Dictionary<string, string> { ["id"] = accountId }), Post);
                    };
                    trayAccountsMenu.DropDownItems.Add(mi);
                }
                trayAccountsMenu.Visible = true;
            }
            else
            {
                trayAccountsMenu.Visible = false;
            }
        }
        catch { trayAccountsMenu.Visible = false; }
    }
    public string? PickProgram() => Dialogs.PickProgram();
    public Uri? AskSubscriptionUrl() => Dialogs.AskSubscriptionUrl();
    public string? PickConfigFile() => Dialogs.PickConfigFile();
    public bool Confirm(string text, GuardPrompt? prompt = null)
    {
        if (SystemShutdown.IsShuttingDown || IsDisposed || Disposing) return false;
        if (pageReady)
        {
            // W54 P0-5: 从托盘或最小化隐藏态触发确认时自动唤起主窗，避免确认框不可见卡死 10 分钟。
            OnUi(() => { if (!Visible || WindowState == FormWindowState.Minimized) ShowFromTray(); });
            return confirm.Request(text, prompt);
        }
        return Dialogs.Confirm(text, prompt);
    }
    public void ShowInfo(string text) => Dialogs.ShowInfo(text);
    public void CopyText(string text) => Dialogs.CopyText(text);
    public void ShowLoginLinkInput() => Dialogs.ShowLoginLinkInput();
    public bool ReselectLine(GuardConfig config, AuditLog audit) => Dialogs.ReselectLine(config, audit);
    public void ShowEnvironment(string configPath) => Dialogs.ShowEnvironment(configPath);
    public void ShowFirewallReport(Aeg.Core.Policy.SelfTestReport report) => Dialogs.ShowFirewallReport(report);

    private async Task InitializeAsync()
    {
        if (initializing || IsDisposed) return;
        started = false;
        pageReady = false;
        initializing = true;
        try
        {
            if (webView is not null) { content.Controls.Remove(webView); webView.Dispose(); }
            webView = new WebView2 { Dock = DockStyle.Fill, Visible = false };
            content.Controls.Add(webView);
            var userDataFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AiEgressGuard", "webview2");
            // Before the environment exists: an inherited variable must not add browser switches (remote debugging) to it.
            var ignored = WebUiPolicy.ClearWebView2Overrides();
            if (ignored.Count > 0) session.Log("启动界面时忽略了 " + ignored.Count + " 个会改变界面组件行为的环境变量。");
            var env = await CoreWebView2Environment.CreateAsync(null, userDataFolder);
            await webView.EnsureCoreWebView2Async(env);
            var core = webView.CoreWebView2;
            core.Settings.AreDevToolsEnabled = devTools;
            core.Settings.AreDefaultContextMenusEnabled = devTools;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsZoomControlEnabled = false;
            core.Settings.IsPasswordAutosaveEnabled = false;
            core.Settings.IsGeneralAutofillEnabled = false;
            core.Settings.AreHostObjectsAllowed = false;
            core.Settings.IsWebMessageEnabled = true;
            core.Settings.AreBrowserAcceleratorKeysEnabled = devTools;
            core.Settings.IsBuiltInErrorPageEnabled = false;
            core.NavigationStarting += (_, e) => { try { if (!WebUiPolicy.AllowNavigation(new Uri(e.Uri))) e.Cancel = true; } catch { e.Cancel = true; } };
            core.FrameNavigationStarting += (_, e) => e.Cancel = true;
            core.NewWindowRequested += (_, e) => e.Handled = true;
            core.DownloadStarting += (_, e) => e.Cancel = true;
            core.PermissionRequested += (_, e) => e.State = CoreWebView2PermissionState.Deny;
            core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
            core.WebResourceRequested += (_, e) =>
            {
                try { if (WebUiPolicy.AllowRequest(new Uri(e.Request.Uri))) return; } catch { }
                e.Response = core.Environment.CreateWebResourceResponse(null, 403, "Forbidden", "");
            };
            core.ProcessFailed += (_, _) => ShowFailure();
            core.WebMessageReceived += (_, e) =>
            {
                try
                {
                    var source = new Uri(e.Source).GetLeftPart(UriPartial.Authority);
                    string json;
                    try { json = e.TryGetWebMessageAsString(); } catch { return; }
                    var result = WebUiPolicy.ParseCommand(json, source, backend.Generation);
                    if (result.Ok) backend.Handle(result.Command!, Post);
                    else if (WebUiPolicy.TryBuildRejectReply(json, result) is { } rejectReply) Post(rejectReply);
                }
                catch { }
            };
            core.NavigationCompleted += async (_, e) =>
            {
                if (!e.IsSuccess) { ShowFailure(); return; }
                try { await core.ExecuteScriptAsync(Aeg.Core.WebUi.MainTimeZoneBanner.Script); }
                catch { ShowFailure(); return; }
                if (IsDisposed || Disposing) return;
                if (!started) { started = true; pageReady = true; backend.Start(Post); }
                // 网页界面就绪后隐藏 WinForms 降级应急顶栏，消除双层状态栏与重复的断网按钮。
                fallbackBar.Visible = false;
            };
            core.SetVirtualHostNameToFolderMapping(UiProtocol.Host, Path.Combine(AppContext.BaseDirectory, "webui"), CoreWebView2HostResourceAccessKind.Deny);
            failure.Visible = false;
            webView.Visible = true;
            core.Navigate(UiProtocol.Origin + "/index.html");
        }
        catch { ShowFailure(); }
        finally { initializing = false; }
    }

    private void ShowFailure()
    {
        pageReady = false;
        confirm.Cancel();
        if (IsDisposed || Disposing) return;
        if (InvokeRequired) { try { BeginInvoke((Action)ShowFailure); } catch { } return; }
        // W54 P0-8: 彻底移除并释放已崩溃的 WebView2 实例，防止后台定时 Post 继续向失效对象投递消息引爆 UI 线程。
        if (webView is not null)
        {
            var old = webView;
            webView = null;
            try { content.Controls.Remove(old); } catch { }
            try { old.Dispose(); } catch { }
        }
        fallbackBar.Visible = true;
        failure.Visible = true;
        failure.BringToFront();
    }

    private void Post(string msg)
    {
        if (!pageReady || failure.Visible || IsDisposed || Disposing) return;
        if (InvokeRequired) { try { BeginInvoke((Action)(() => Post(msg))); } catch { } return; }
        if (!pageReady || failure.Visible || IsDisposed || Disposing) return;
        try { if (webView?.CoreWebView2 is { } core) core.PostWebMessageAsString(msg); }
        catch { ShowFailure(); }
    }
}
