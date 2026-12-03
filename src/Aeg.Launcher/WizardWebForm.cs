using Aeg.Core.WebUi;
using Aeg.Core.Win;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;

namespace Aeg.Launcher;

internal sealed class WizardWebForm : Form
{
    private IWizardBackend backend;
    private readonly bool devTools;
    private readonly Panel content = new() { Dock = DockStyle.Fill };
    private readonly Panel failure = new() { Dock = DockStyle.Fill, Visible = false };
    private WebView2? webView;
    private bool started;
    private bool initializing;

    internal WizardWebForm(IWizardBackend backend, bool devTools = false, string statusText = "演示模式 · 不会改动你的电脑", Action? disconnect = null)
    {
        this.backend = backend;
        this.devTools = devTools;
        Text = "Aegis · Clavis";
        ClientSize = new Size(960, 640);
        MinimumSize = SizeFromClientSize(new Size(910, 510));
        StartPosition = FormStartPosition.CenterScreen;
        AppIcon.ApplyTo(this);

        var bar = new Panel { Dock = DockStyle.Top, Height = 36, BackColor = ColorTranslator.FromHtml("#fff7f0") };
        var label = new Label { Text = statusText, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(12, 0, 0, 0), Font = new Font("Microsoft YaHei UI", 9), ForeColor = ColorTranslator.FromHtml("#7a6656") };
        var buttonBox = new Panel { Dock = DockStyle.Right, Width = 132, Padding = new Padding(0, 4, 12, 4), Visible = disconnect is not null };
        var button = new Button { Text = "让 Claude 断网", Dock = DockStyle.Fill, FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = ColorTranslator.FromHtml("#2b1d12") };
        button.FlatAppearance.BorderColor = ColorTranslator.FromHtml("#e6d3c2");
        button.Click += (_, _) => disconnect?.Invoke();
        buttonBox.Controls.Add(button);
        bar.Controls.Add(label);
        bar.Controls.Add(buttonBox);
        bar.Controls.Add(new Panel { Dock = DockStyle.Bottom, Height = 1, BackColor = ColorTranslator.FromHtml("#fbe3cf") });

        var failureLayout = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, Padding = new Padding(24), WrapContents = false };
        failureLayout.Controls.Add(new Label { Text = "界面加载失败。你的电脑没有被改动。", AutoSize = true, Margin = new Padding(0, 0, 0, 16) });
        var reload = new Button { Text = "重新加载", AutoSize = true };
        reload.Click += async (_, _) => { try { await InitializeAsync(); } catch { ShowFailure(); } };
        failureLayout.Controls.Add(reload);
        failure.Controls.Add(failureLayout);
        content.Controls.Add(failure);
        Controls.Add(content);
        Controls.Add(bar);
        void OnSessionEnding(object? _, SessionEndingEventArgs __)
        {
            SystemShutdown.MarkShuttingDown();
            try { if (this.backend is IDisposable d) d.Dispose(); } catch { }
        }
        SystemEvents.SessionEnding += OnSessionEnding;
        FormClosing += (_, e) =>
        {
            // W54 P1-8：系统关机或应用退出时立即标记关机并取消向导后台任务，防止继续拉起 aeg.exe 触发 0xC0000142。
            if (e.CloseReason is CloseReason.WindowsShutDown or CloseReason.ApplicationExitCall)
            {
                SystemShutdown.MarkShuttingDown();
                try { if (this.backend is IDisposable d) d.Dispose(); } catch { }
            }
        };
        Load += async (_, _) => { try { await InitializeAsync(); } catch { ShowFailure(); } };
        FormClosed += (_, _) =>
        {
            SystemEvents.SessionEnding -= OnSessionEnding;
            try { if (this.backend is IDisposable d) d.Dispose(); } catch { }
        };
    }

    internal void SetBackend(IWizardBackend value) => backend = value;

    private async Task InitializeAsync()
    {
        if (initializing || IsDisposed) return;
        started = false;
        initializing = true;
        try
        {
            if (webView is not null) { content.Controls.Remove(webView); webView.Dispose(); }
            webView = new WebView2 { Dock = DockStyle.Fill, Visible = false };
            content.Controls.Add(webView);
            var userDataFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AiEgressGuard", "webview2");
            // Before the environment exists: an inherited variable must not add browser switches (remote debugging) to it.
            WebUiPolicy.ClearWebView2Overrides();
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
            core.NavigationCompleted += (_, e) =>
            {
                if (!e.IsSuccess) { ShowFailure(); return; }
                if (!started) { started = true; backend.Start(Post); }
            };
            core.SetVirtualHostNameToFolderMapping(UiProtocol.Host, Path.Combine(AppContext.BaseDirectory, "webui"), CoreWebView2HostResourceAccessKind.Deny);
            failure.Visible = false;
            webView.Visible = true;
            core.Navigate(UiProtocol.Origin + "/wizard.html");
        }
        catch { ShowFailure(); }
        finally { initializing = false; }
    }

    private void ShowFailure()
    {
        if (IsDisposed || Disposing) return;
        if (InvokeRequired) { try { BeginInvoke((Action)ShowFailure); } catch { } return; }
        if (webView is not null)
        {
            var old = webView;
            webView = null;
            try { content.Controls.Remove(old); } catch { }
            try { old.Dispose(); } catch { }
        }
        failure.Visible = true;
        failure.BringToFront();
    }

    private void Post(string msg)
    {
        if (failure.Visible || IsDisposed || Disposing) return;
        if (InvokeRequired) { try { BeginInvoke((Action)(() => Post(msg))); } catch { } return; }
        if (failure.Visible || IsDisposed || Disposing) return;
        try { if (webView?.CoreWebView2 is { } core) core.PostWebMessageAsString(msg); }
        catch { ShowFailure(); }
    }
}
