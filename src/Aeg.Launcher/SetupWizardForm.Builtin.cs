using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;

namespace Aeg.Launcher;

internal sealed partial class SetupWizardForm
{
    private enum BuiltinStep { Welcome, Environment, Subscription, Nodes, Completion }
    private bool _builtin;
    private BuiltinStep _builtinStep;
    private bool _scopeAccepted, _subscriptionReady;
    private IDisposable? _wizardHost;
    private Label? _builtinImportStatus;
    private string DataDir => Path.GetDirectoryName(ConfigPath)!;

    private void RestoreBuiltin(GuardConfig? config)
    {
        _scopeAccepted = config?.BuiltinScopeAccepted == true;
        if (_readOnly) { _builtinStep = BuiltinStep.Environment; return; }
        if (config is null) return;
        if (config.SetupStage is "nodes-selected" or null)
        { _builtinStep = BuiltinStep.Completion; return; }
        if (config.SetupStage == "bootstrap")
        {
            try { NodeAssessment.CreateAssessmentSource(config); _subscriptionReady = true; } catch { }
            _builtinStep = !_scopeAccepted ? BuiltinStep.Welcome : _subscriptionReady ? BuiltinStep.Nodes : BuiltinStep.Subscription;
        }
    }
    private void BackBuiltin()
    {
        if (_nodeSelection?.Busy == true) return;
        _builtinStep = (BuiltinStep)Math.Max(0, (int)_builtinStep - 1); Render();
    }
    private void NextBuiltin()
    {
        try
        {
            if (_builtinStep == BuiltinStep.Welcome)
            {
                if (!_scopeAccepted) return;
                var config = File.Exists(ConfigPath) ? GuardConfig.Load(ConfigPath) : BuiltinSetup.CreateDraft(ConfigPath, DataDir);
                BuiltinSetup.AcceptScope(config, true);
            }
            if (_builtinStep == BuiltinStep.Nodes && !SaveNodes()) return;
            _builtinStep++; Render();
            if (_builtinStep == BuiltinStep.Environment && _report is null) _ = RefreshAsync();
        }
        catch { MessageBox.Show("无法保存安装草稿，请检查本地配置后重试"); }
    }
    private void RenderBuiltin()
    {
        // Keep the node control alive when navigating; disposing it cancels its test session.
        _body.Controls.Clear();
        _back.Visible = !_readOnly && _builtinStep != BuiltinStep.Welcome;
        _back.Enabled = !_busy && _nodeSelection?.Busy != true;
        _next.Visible = !_readOnly && _builtinStep != BuiltinStep.Completion;
        _refresh.Visible = _builtinStep == BuiltinStep.Environment;
        _next.Enabled = !_busy && (_builtinStep switch {
            BuiltinStep.Welcome => _scopeAccepted,
            BuiltinStep.Environment => _report is not null && !_report.HasBlock,
            BuiltinStep.Subscription => _subscriptionReady,
            BuiltinStep.Nodes => _nodeSelection?.CanConfirm == true, _ => false });
        _hint.Text = $"{(int)_builtinStep + 1} / 5";
        if (_builtinStep == BuiltinStep.Nodes) { RenderNodes(); return; }
        if (_builtinStep == BuiltinStep.Subscription) { RenderBuiltinSubscription(); return; }
        if (_builtinStep == BuiltinStep.Completion) { RenderBuiltinCompletion(); return; }
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        _body.Controls.Add(panel);
        if (_builtinStep == BuiltinStep.Welcome)
        {
            panel.Controls.Add(new Label { Text = "欢迎使用 AI Egress Guard\n\n自带内核，原代理软件保持不动。\n\n" + BuiltinSetup.Scope, AutoSize = true, MaximumSize = new Size(790, 0) });
            var accept = new CheckBox { Text = "我理解并接受上述保护范围", Checked = _scopeAccepted, AutoSize = true };
            accept.CheckedChanged += (_, _) => { _scopeAccepted = accept.Checked; _next.Enabled = accept.Checked; };
            panel.Controls.Add(accept);
            if (!File.Exists(ConfigPath))
            {
                var advanced = new Button { Text = "高级：改用已安装的 Clash Verge", AutoSize = true };
                advanced.Click += (_, _) => { _builtin = false; _page = 0; _report = null; _facts = null; Render(); };
                panel.Controls.Add(advanced);
            }
            return;
        }
        if (_report is null) panel.Controls.Add(new Label { Text = "正在检查环境……", AutoSize = true });
        else foreach (var item in _report.Items) panel.Controls.Add(new Label { Text = $"[{item.Level}] {item.Title}：{item.Detail}", AutoSize = true, MaximumSize = new Size(790, 0), ForeColor = item.Level == DiscoveryLevel.Block ? Color.Firebrick : Color.DimGray });
    }
    private void RenderBuiltinSubscription()
    {
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        _body.Controls.Add(panel);
        panel.Controls.Add(new Label { Text = "粘贴自带 proxies 的 Clash/Mihomo 订阅链接；导入后直接使用独立测试内核选节点。", AutoSize = true });
        var input = new TextBox { Width = 740, UseSystemPasswordChar = true }; panel.Controls.Add(input);
        var submit = new Button { Text = "导入 / 重试", AutoSize = true }; panel.Controls.Add(submit);
        var cancel = new Button { Text = "取消", AutoSize = true }; panel.Controls.Add(cancel);
        _builtinImportStatus = new Label { Text = _subscriptionReady ? "订阅已就绪" : "等待导入", AutoSize = true }; panel.Controls.Add(_builtinImportStatus);
        cancel.Click += (_, _) => _importCancel?.Cancel();
        submit.Click += async (_, _) => { var value = input.Text; input.Clear(); submit.Enabled = false; try { await ImportBuiltinAsync(value); } finally { if (!submit.IsDisposed) submit.Enabled = true; } };
    }
    private async Task ImportBuiltinAsync(string input)
    {
        _importCancel?.Cancel(); _importCancel = new CancellationTokenSource(TimeSpan.FromSeconds(100));
        _busy = true; _next.Enabled = false; _back.Enabled = false;
        SubscriptionDownload? download = null;
        try
        {
            var config = GuardConfig.Load(ConfigPath);
            download = await BuiltinSubscription.StageAsync(new Uri(input.Trim()), config, _importCancel.Token);
            input = "";
            var staged = download;
            await Task.Run(() =>
            {
                using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs) ?? throw new IOException();
                var current = GuardConfig.Load(ConfigPath);
                if (current.SetupStage != "bootstrap" || BuiltinTransaction.CurrentVersion(current) != staged.ExpectedVersion) throw new IOException();
                // This is draft input only: no main core, policy or last-good generation is changed.
                var files = new FinalizeFiles(); var paths = BuiltinPaths.For(DataDir);
                files.Write(paths.Subscription, File.ReadAllBytes(staged.StagedPath));
                files.Write(paths.EncryptedSubscription, File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(staged.StagedPath)!, "subscription.dat")));
            });
            _subscriptionReady = true; _nodeSelection?.Dispose(); _nodeSelection = null;
            if (_builtinImportStatus is not null) _builtinImportStatus.Text = "订阅已就绪，下一步测试并确认节点。";
        }
        catch (OperationCanceledException) { if (_builtinImportStatus is not null) _builtinImportStatus.Text = "已取消或超时，可重试。"; }
        catch { if (_builtinImportStatus is not null) _builtinImportStatus.Text = "导入失败，请检查 Clash/Mihomo 订阅格式后重试。"; }
        finally
        {
            if (download is not null) { try { File.Delete(download.StagedPath); File.Delete(Path.Combine(Path.GetDirectoryName(download.StagedPath)!, "subscription.dat")); } catch { } }
            _busy = false; _back.Enabled = true; _next.Enabled = _subscriptionReady;
        }
    }
    private void RenderBuiltinCompletion()
    {
        _back.Visible = false;
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        _body.Controls.Add(panel);
        panel.Controls.Add(new Label { Text = BuiltinSetup.Scope + "\n\n点击确认后将启动或重启自有内核，验证出口及 DNS，配置 Code，并请求一次 UAC 写入防火墙及 NRPT 规则。", AutoSize = true, MaximumSize = new Size(790, 0) });
        var accept = new CheckBox { Text = "我确认上述范围并同意完成保护", AutoSize = true }; panel.Controls.Add(accept);
        var browser = new CheckBox { Text = "安装专用浏览器（可能下载）", Checked = true, AutoSize = true }; panel.Controls.Add(browser);
        var start = new Button { Text = "确认并完成 / 重试", AutoSize = true, Enabled = false }; panel.Controls.Add(start);
        accept.CheckedChanged += (_, _) => start.Enabled = accept.Checked && !_busy;
        var status = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Width = 790, Height = 280 }; panel.Controls.Add(status);
        if (_completion is not null) foreach (var step in _completion.Steps) status.AppendText($"[{step.Status}] {step.Name}：{step.Detail}\r\n");
        var open = new Button { Text = "打开主界面（未完成时仅查看和修复）", AutoSize = true, Enabled = _completion?.CanOpenMain == true }; panel.Controls.Add(open);
        open.Click += (_, _) => { OpenMainRequested = true; Close(); };
        var nodes = new Button { Text = "返回节点选择", AutoSize = true }; panel.Controls.Add(nodes);
        nodes.Click += (_, _) => { _builtinStep = BuiltinStep.Nodes; Render(); };
        var export = new Button { Text = "导出状态", AutoSize = true }; panel.Controls.Add(export);
        export.Click += (_, _) => { using var save = new SaveFileDialog { Filter = "文本|*.txt", FileName = "aeg-setup-status.txt" }; if (save.ShowDialog(this) == DialogResult.OK) File.WriteAllText(save.FileName, status.Text); };
        start.Click += async (_, _) =>
        {
            _busy = true; start.Enabled = false; nodes.Enabled = false; open.Enabled = false; browser.Enabled = false; status.Clear();
            var installBrowser = browser.Checked;
            try
            {
                var config = GuardConfig.Load(ConfigPath);
                BuiltinSetup.AcceptScope(config, accept.Checked);
                if (!CoreHost.HasLocalOwner(config)) _wizardHost ??= BuiltinHostChannel.Serve(config);
                _completion = await Task.Run(() => Completion.Run(config, new WizardCompletionActions(config), installBrowser));
                foreach (var step in _completion.Steps) status.AppendText($"[{step.Status}] {step.Name}：{step.Detail}\r\n");
                status.AppendText(config.ProtectionIncomplete ? "保护未完成，启动入口保持禁用。" : "保护设置已完成。");
                open.Enabled = _completion.CanOpenMain;
            }
            catch { status.AppendText("保护未完成，请检查本地安装后重试。"); }
            finally { _busy = false; start.Enabled = accept.Checked; nodes.Enabled = true; browser.Enabled = true; }
        };
    }
}
