using System.Diagnostics;
using Aeg.Core;
using Aeg.Core.Install;

namespace Aeg.Launcher;

internal sealed partial class SetupWizardForm : Form
{
    private readonly Panel _body = new() { Dock = DockStyle.Fill, Padding = new Padding(16) };
    private readonly Button _back = new() { Text = "上一步", AutoSize = true };
    private readonly Button _next = new() { Text = "下一步", AutoSize = true };
    private readonly Button _refresh = new() { Text = "重新检查", AutoSize = true };
    private readonly Label _hint = new() { AutoSize = true };
    private readonly bool _readOnly;
    private readonly string? _configPath;
    private DiscoveryReport? _report;
    private DiscoveryFacts? _facts;
    private int _page;
    private SubscriptionProfile? _selected;
    private CancellationTokenSource? _importCancel;
    private bool _bootstrapDone;
    private bool _busy;
    private static string VergeDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "io.github.clash-verge-rev.clash-verge-rev");

    public SetupWizardForm(bool readOnly = false, string? configPath = null)
    {
        _configPath = configPath;
        _readOnly = readOnly; _page = readOnly ? 1 : 0;
        GuardConfig? existing = null;
        if (File.Exists(ConfigPath)) { try { existing = GuardConfig.Load(ConfigPath); } catch { } }
        _builtin = BuiltinSetup.SelectMode(existing) == "builtin";
        if (_builtin) RestoreBuiltin(existing);
        if (!readOnly && File.Exists(ConfigPath))
        {
            try { if (GuardConfig.Load(ConfigPath).SetupStage == "nodes-selected") _page = 6; } catch { }
        }
        AppIcon.ApplyTo(this);
        Text = "Aegis · Clavis"; Width = 900; Height = 680; StartPosition = FormStartPosition.CenterScreen;
        var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 66, Padding = new Padding(12), WrapContents = false };
        var exit = new Button { Text = "退出", AutoSize = true };
        footer.Controls.AddRange([_back, _next, _refresh, exit, _hint]); Controls.Add(_body); Controls.Add(footer);
        _back.Click += (_, _) => { if (_builtin) { BackBuiltin(); return; } _page = _page is 2 or 3 ? 1 : Math.Max(0, _page - 1); Render(); };
        _next.Click += (_, _) => { if (_builtin) { NextBuiltin(); return; } if (_page == 5 && !SaveNodes()) return; _page = _page == 1 ? 3 : _page + 1; Render(); if (_page == 1 && _report is null) _ = RefreshAsync(); };
        _refresh.Click += (_, _) => _ = RefreshAsync(); exit.Click += (_, _) => Close();
        FormClosing += (_, e) =>
        {
            if (e.CloseReason is CloseReason.WindowsShutDown or CloseReason.ApplicationExitCall)
            {
                Aeg.Core.Win.SystemShutdown.MarkShuttingDown();
                try { _importCancel?.Cancel(); } catch { }
                try { _nodeSelection?.Abandon(); } catch { }
                if (_wizardHost is not null) { try { _wizardHost.Dispose(); } catch { } _wizardHost = null; }
                return;
            }
            if (_busy) { e.Cancel = true; return; }
            _importCancel?.Cancel(); _nodeSelection?.Abandon();
            if (_wizardHost is not null) { try { _wizardHost.Dispose(); _wizardHost = null; } catch { e.Cancel = true; MessageBox.Show("自有内核未确认停止，请重试退出"); } }
        };
        Render(); if (readOnly) Shown += async (_, _) => await RefreshAsync();
    }

    private async Task RefreshAsync()
    {
        _refresh.Enabled = false; _next.Enabled = false; _hint.Text = "正在检查……";
        try { var mode = _builtin ? "builtin" : "verge"; _facts = await Task.Run(() => EnvironmentDiscovery.Collect(mode)); _report = EnvironmentDiscovery.Evaluate(_facts, mode); }
        catch (Exception ex) { _report = null; MessageBox.Show("环境检查失败：" + ex.Message); }
        finally { if (!IsDisposed) { _refresh.Enabled = true; Render(); } }
    }

    private void Render()
    {
        if (_builtin) { RenderBuiltin(); return; }
        _body.Controls.Clear(); _back.Visible = !_readOnly && _page != 0; _next.Visible = !_readOnly && _page != 2 && _page != 6;
        _refresh.Visible = _page is 1 or 2;
        _back.Enabled = !_busy; _next.Enabled = !_busy && (_page == 0 || (_page == 1 && _report is not null && !_report.HasBlock) || (_page == 3 && _selected is not null) || (_page == 4 && _bootstrapDone));
        _hint.Text = _page == 1 && _report?.HasBlock == true ? "请先解决阻止项。" : "";
        if (_page == 0) { _body.Controls.Add(new Label { Dock = DockStyle.Fill, Text = "欢迎使用 Aegis · Clavis\n\n本向导将检查 Clash Verge、Claude、网络环境和防火墙保护条件。", AutoSize = false }); return; }
        if (_page == 3) { RenderSubscription(); return; }
        if (_page == 4) { RenderBootstrap(); return; }
        if (_page == 5) { RenderNodes(); return; }
        if (_page == 6) { RenderCompletion(); return; }
        if (_page == 2) { RenderVerge(); return; }
        var list = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        _body.Controls.Add(list);
        if (_report is null) { list.Controls.Add(new Label { Text = "正在检查环境……", AutoSize = true }); return; }
        foreach (var item in _report.Items)
        {
            var row = new FlowLayoutPanel { Width = 800, Height = 42, WrapContents = false };
            var color = item.Level switch { DiscoveryLevel.Block => Color.Firebrick, DiscoveryLevel.Warn => Color.DarkOrange, DiscoveryLevel.Ok => Color.DarkGreen, _ => Color.DimGray };
            row.Controls.Add(new Label { Text = $"[{item.Level}] {item.Title}：{item.Detail}", ForeColor = color, Width = 630, Height = 40 });
            if (!_readOnly && item.Action != DiscoveryAction.None) { var button = new Button { Text = "处理…", AutoSize = true }; button.Click += (_, _) => Action(item.Action); row.Controls.Add(button); }
            list.Controls.Add(row);
        }
    }

    private void RenderSubscription()
    {
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        _body.Controls.Add(panel);
        panel.Controls.Add(new Label { Text = "导入订阅\n\n输入订阅链接，导入后在 Clash Verge 的订阅页选中它。", AutoSize = true });
        var input = new TextBox { Width = 700, UseSystemPasswordChar = true }; panel.Controls.Add(input);
        var status = new Label { AutoSize = true, MaximumSize = new Size(760, 0), Text = _selected is null ? "等待导入。" : "已选中订阅。" }; panel.Controls.Add(status);
        var import = new Button { Text = "导入", AutoSize = true }; panel.Controls.Add(import);
        var selected = new Button { Text = "我已在 Verge 里选中它", AutoSize = true }; panel.Controls.Add(selected);
        var cancel = new Button { Text = "取消等待", AutoSize = true }; panel.Controls.Add(cancel);
        cancel.Click += (_, _) => _importCancel?.Cancel();
        selected.Click += (_, _) =>
        {
            try
            {
                var profiles = SubscriptionImport.ParseProfiles(File.ReadAllText(Path.Combine(VergeDir, "profiles.yaml")));
                var current = profiles.Remote.FirstOrDefault(p => p.Uid == profiles.Current);
                if (current is null || string.IsNullOrWhiteSpace(current.Script) || !File.Exists(Path.Combine(VergeDir, "profiles", current.Script + ".js"))) { status.Text = "请先选中订阅并确认它有脚本绑定。"; return; }
                _selected = current; _importCancel?.Cancel(); status.Text = "已选中订阅。"; _next.Enabled = true;
            }
            catch { status.Text = "无法读取订阅，请检查 Clash Verge。"; }
        };
        import.Click += async (_, _) =>
        {
            var url = input.Text.Trim(); input.Clear();
            try
            {
                var link = SubscriptionImport.DeepLink(url, "AI Egress Guard");
                var profilesPath = Path.Combine(VergeDir, "profiles.yaml");
                var yaml = File.ReadAllText(profilesPath);
                var previous = SubscriptionImport.ParseProfiles(yaml).Remote.Select(p => p.Uid).ToHashSet();
                var existing = SubscriptionImport.FindExistingUid(yaml, url);
                if (_facts?.VergePath is null || !SubscriptionImport.IsVergeProtocol(_facts.VergePath))
                { status.Text = "clash 协议未指向 Clash Verge，请在 Verge 中手动粘贴订阅链接，再选中订阅。"; return; }
                _importCancel?.Cancel(); _importCancel = new CancellationTokenSource();
                Process.Start(new ProcessStartInfo(link) { UseShellExecute = true });
                url = ""; link = ""; status.Text = "请在 Clash Verge 的订阅页选中刚导入的订阅。";
                var found = await Task.Run(() => SubscriptionImport.WaitForImportAsync(() => File.ReadAllText(profilesPath), previous, existing, TimeSpan.FromSeconds(60), _importCancel.Token));
                if (IsDisposed) return;
                if (found is null) { status.Text = "等待超时，请在 Verge 里选中订阅后重试。"; return; }
                if (string.IsNullOrWhiteSpace(found.Script) || !File.Exists(Path.Combine(VergeDir, "profiles", found.Script + ".js"))) { status.Text = "订阅缺少脚本绑定，请在 Verge 检查后重试。"; return; }
                _selected = found; status.Text = "已选中订阅。"; _next.Enabled = true;
            }
            catch (OperationCanceledException) { if (!IsDisposed && _selected is null) status.Text = "已取消等待。"; }
            catch { if (!IsDisposed) status.Text = "导入失败，请检查订阅链接和 Clash Verge。"; }
        };
    }

    private void RenderBootstrap()
    {
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true }; _body.Controls.Add(panel);
        panel.Controls.Add(new Label { Text = "写入保护结构\n\n这一步会重启 Clash，这台电脑上的网络会断开十几秒。", AutoSize = true });
        var status = new Label { AutoSize = true, MaximumSize = new Size(760, 0), Text = _bootstrapDone ? "保护结构已完成。" : "等待确认。" }; panel.Controls.Add(status);
        var run = new Button { Text = "确认并写入", AutoSize = true, Enabled = !_bootstrapDone && !_busy }; panel.Controls.Add(run);
        run.Click += async (_, _) =>
        {
            if (_selected?.Script is null || _facts?.VergePath is null) return;
            if (MessageBox.Show("将重启 Clash，网络可能断开十几秒。继续吗？", "写入保护结构", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            _busy = true; run.Enabled = false; _back.Enabled = false; _next.Enabled = false;
            try
            {
                var data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AiEgressGuard");
                var cfg = Bootstrap.CreateDraft(_facts.VergePath, VergeDir, Path.Combine(VergeDir, "profiles", _selected.Script + ".js"), Path.Combine(data, "guard.config.json"));
                var uid = _selected.Uid;
                var result = await Task.Run(() => Bootstrap.Run(cfg, uid, data, new RealBootstrapRuntime(cfg), message => { if (!IsDisposed && IsHandleCreated) try { BeginInvoke(() => status.Text += "\n" + message); } catch { } }));
                if (IsDisposed) return;
                _bootstrapDone = result.Ok; status.Text += "\n" + result.Detail;
            }
            catch (Exception ex)
            {
                if (!IsDisposed) status.Text += "\n写入失败：" + ex.Message;
            }
            finally
            {
                _busy = false;
                if (!IsDisposed) { _back.Enabled = true; _next.Enabled = _bootstrapDone; run.Enabled = !_bootstrapDone; }
            }
        };
    }

    private void Action(DiscoveryAction action)
    {
        if (action is DiscoveryAction.InstallVerge or DiscoveryAction.UpgradeVerge) { _page = 2; Render(); return; }
        if (action is DiscoveryAction.StartVerge or DiscoveryAction.OpenVergeSettings) { StartVerge(); if (action == DiscoveryAction.OpenVergeSettings) MessageBox.Show("请在 Clash Verge 的设置中检查控制器和服务模式。"); return; }
        MessageBox.Show(action == DiscoveryAction.DisableTun ? "请在 Clash Verge 设置中关闭 TUN，然后重新检查。" : "请从托盘退出其他 Clash 客户端，然后重新检查。");
    }

    private void StartVerge()
    {
        if (_facts?.VergePath is null) { MessageBox.Show("未找到 Clash Verge，请先安装。"); return; }
        try { Process.Start(new ProcessStartInfo(_facts.VergePath) { UseShellExecute = true }); } catch (Exception ex) { MessageBox.Show("无法启动 Clash Verge：" + ex.Message); }
    }

    private void RenderVerge()
    {
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        _body.Controls.Add(panel);
        panel.Controls.Add(new Label { AutoSize = true, MaximumSize = new Size(760, 0), Text = "安装 Clash Verge\n\nAI Egress Guard 需要 Clash Verge 管理受保护的网络连接。\n请下载两个文件：Clash.Verge_<版本>_x64-setup.exe 和同名 .sig 签名文件，不要下载 fixed_webview2 版本。\n下载不了时，可以用任何方式取得这两个文件，向导会校验官方签名，不一致的文件会被拒绝。" });
        var open = new Button { Text = "打开官方下载页", AutoSize = true }; open.Click += (_, _) => Process.Start(new ProcessStartInfo(VergeRelease.Pinned.DownloadPage) { UseShellExecute = true }); panel.Controls.Add(open);
        var copy = new Button { Text = "复制下载地址", AutoSize = true }; copy.Click += (_, _) => Clipboard.SetText(VergeRelease.Pinned.DownloadPage); panel.Controls.Add(copy);
        var choose = new Button { Text = "选择已下载的安装包…", AutoSize = true };
        choose.Click += async (_, _) => {
            using var dialog = new OpenFileDialog { Filter = "安装程序 (*.exe)|*.exe" }; if (dialog.ShowDialog(this) != DialogResult.OK) return;
            choose.Enabled = false; var result = await Task.Run(() => VergeRelease.Verify(dialog.FileName)); choose.Enabled = true;
            if (result is not (VergeVerification.Match or VergeVerification.NewVersion)) { MessageBox.Show(result switch { VergeVerification.WrongKey => "这个安装包不是用已知的 Clash Verge 官方密钥签名的。可能是 Clash Verge 更换了签名密钥，请更新 AI Egress Guard。", VergeVerification.VersionTooOld => "版本过低，请下载 2.5.10 或更新的版本。", VergeVerification.BadSignature => "签名校验失败，已拒绝。", VergeVerification.MalformedSignature => "签名文件格式无效，已拒绝。", VergeVerification.Unreadable => "无法读取文件，已拒绝。", _ => "文件不匹配。请把同名的 .sig 签名文件放在安装包旁边。" }); return; }
            var note = result == VergeVerification.NewVersion ? "未经测试的新版本，后面的步骤会全面检查。\n\n" : "";
            if (MessageBox.Show(note + "校验通过。安装程序会请求管理员权限，是否继续？", "安装 Clash Verge", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            try { using var process = Process.Start(new ProcessStartInfo(dialog.FileName) { UseShellExecute = true }); if (process is not null) await process.WaitForExitAsync(); MessageBox.Show("安装完成后，请打开 Verge 一次以生成配置目录。"); await RefreshAsync(); }
            catch (Exception ex) { MessageBox.Show("安装未完成：" + ex.Message); }
        }; panel.Controls.Add(choose);
        var fetch = new Button { Text = "自动获取签名文件", AutoSize = true };
        fetch.Click += async (_, _) => {
            using var dialog = new OpenFileDialog { Filter = "安装程序 (*.exe)|*.exe" }; if (dialog.ShowDialog(this) != DialogResult.OK) return;
            var uri = VergeRelease.SignatureDownloadUri(dialog.FileName); if (uri is null) { MessageBox.Show("文件名不符合要求，请手动下载同名 .sig 文件。"); return; }
            if (File.Exists(dialog.FileName + ".sig")) { MessageBox.Show("同名签名文件已存在，请直接选择安装包进行校验。"); return; }
            fetch.Enabled = false;
            try { using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30), MaxResponseContentBufferSize = 32768 }; var data = await http.GetByteArrayAsync(uri); using var output = new FileStream(dialog.FileName + ".sig", FileMode.CreateNew); await output.WriteAsync(data); MessageBox.Show("签名文件已获取，请选择安装包进行校验。"); }
            catch (Exception) { MessageBox.Show("自动获取失败，请从官方下载页手动下载同名 .sig 文件。"); }
            finally { fetch.Enabled = true; }
        }; panel.Controls.Add(fetch);
        var start = new Button { Text = "启动 Clash Verge", AutoSize = true }; start.Click += (_, _) => StartVerge(); panel.Controls.Add(start);
    }
}
