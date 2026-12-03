using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.Win;

namespace Aeg.Launcher;

internal sealed partial class SetupWizardForm
{
    private CompletionResult? _completion;
    public bool OpenMainRequested { get; private set; }
    private void RenderCompletion()
    {
        _back.Visible = false;
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        _body.Controls.Add(panel);
        panel.Controls.Add(new Label { AutoSize = true, MaximumSize = new Size(800, 0), Text = "写入正式配置\n将重启 Clash、请求一次管理员权限，并检查和修复保护设置。安装浏览器可能下载约 60MB。" });
        var browser = new CheckBox { Text = "安装专用浏览器（用于打开 Claude 网页）", Checked = true, AutoSize = true, Enabled = _completion is null };
        panel.Controls.Add(browser);
        var start = new Button { Text = "开始", AutoSize = true, Enabled = _completion is null }; panel.Controls.Add(start);
        var results = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Width = 790, Height = 320 };
        panel.Controls.Add(results);
        void ShowStep(CompletionStep step) => results.AppendText($"[{step.Status switch { CompletionStatus.Passed => "通过", CompletionStatus.Skipped => "跳过", CompletionStatus.Cancelled => "保护未完成", _ => "仍需处理" }}] {step.Name}：{step.Detail}\r\n");
        if (_completion is not null) foreach (var step in _completion.Steps) ShowStep(step);
        var summary = new Label { AutoSize = true, MaximumSize = new Size(790, 0) }; panel.Controls.Add(summary);
        var back = new Button { Text = "返回重新选择节点", AutoSize = true, Visible = _completion?.ReturnToNodes == true };
        back.Click += (_, _) => { _completion = null; _page = 5; Render(); }; panel.Controls.Add(back);
        var open = new Button { Text = "打开 AI Egress Guard 主界面", AutoSize = true, Enabled = _completion?.CanOpenMain == true };
        open.Click += (_, _) => { OpenMainRequested = true; Close(); }; panel.Controls.Add(open);
        var export = new Button { Text = "导出状态", AutoSize = true, Enabled = _completion is not null };
        export.Click += (_, _) => { using var dialog = new SaveFileDialog { Filter = "文本报告|*.txt", FileName = "aeg-setup-status.txt" }; if (dialog.ShowDialog(this) == DialogResult.OK) File.WriteAllText(dialog.FileName, results.Text); }; panel.Controls.Add(export);
        start.Click += async (_, _) =>
        {
            _busy = true; start.Enabled = false; browser.Enabled = false;
            var installBrowser = browser.Checked;
            try
            {
                _completion = await Task.Run(() =>
                {
                    var config = GuardConfig.Load(ConfigPath);
                    return Completion.Run(config, new WizardCompletionActions(config), installBrowser,
                        step => { if (!IsDisposed) BeginInvoke(() => ShowStep(step)); });
                });
                summary.Text = _completion.Steps.Any(s => s.Status is CompletionStatus.NeedsAttention or CompletionStatus.Cancelled)
                    ? "仍需处理：请按上面的下一步操作，或导出状态。" : "通过：保护设置已完成。";
                back.Visible = _completion.ReturnToNodes; open.Enabled = _completion.CanOpenMain; export.Enabled = true;
            }
            catch (Exception ex) { summary.Text = ex.Message; start.Enabled = true; }
            finally { _busy = false; }
        };
    }

    internal sealed class WizardCompletionActions(GuardConfig config) : ICompletionActions
    {
        public FinalizeResult Finalize() => config.Clash.Mode == "builtin" ? BuiltinSetup.Finalize(config) : Aeg.Core.Install.Finalize.Run(config, Path.GetDirectoryName(config.Path)!, new RealFinalizeRuntime(config));
        public RemedyResult InstallBrowser() { var r = BrowserManager.Install(config.Mihomo.ProtectedListener.Port, privateMode: config.BrowserPrivateMode, skipTermsOfUse: config.SkipFirefoxTerms); return new(r.Ok, r.Detail); }
        public RemedyResult PinCode() => CodeProxy.Pin(config.Mihomo.ProtectedListener.Port, config.CodePrivacyEnv);
        public bool? ClaudeCodeInstalled() { using var facts = WindowsFacts.Collect(); return ProtectedAppResolver.StandaloneClaudeCodeInstalled(facts.RootElement); }
        public ProtectionResult Protect()
        {
            var cli = ToolPaths.AegCli;
            if (cli is null) return new(false, false, "找不到 aeg.exe");
            var (ok, output) = ToolPaths.RunElevated(cli, $"protect --config \"{config.Path}\"" + (config.Clash.Mode == "builtin" ? " --setup-completion" : ""));
            return new(ok, !ok && output.Contains("UAC 未确认"), output);
        }
        public void SetProtectionIncomplete(bool value) => GuardConfigStore.SetCompletionFlags(config, protectionIncomplete: value);
        public PreflightOutcome Check() { using var facts = WindowsFacts.Collect(); return config.Clash.Mode == "builtin" ? PreflightRunner.RunForCompletion(config, facts.RootElement) : PreflightRunner.Run(config, facts.RootElement, includeProbe: true); }
        public bool ScriptHandEdited() => Remediation.ScriptLooksHandEdited(config);
        public RemedyResult Repair(RemedyKind kind) => Remediation.Apply(kind, config, new AuditLog(AuditLog.UserDataDir()));
    }
}
