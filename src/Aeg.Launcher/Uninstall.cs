using System.Diagnostics;
using Aeg.Core.Install;
using System.Text;
using Aeg.Core;

namespace Aeg.Launcher;

internal static class Uninstall
{
    public static void Run()
    {
        if (!InstallLayout.TryGetUninstallTarget(AppContext.BaseDirectory, out var app))
        {
            MessageBox.Show("当前程序不是从安装目录运行的，不执行删除", "卸载", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        try { RunCore(app); }
        catch (Exception ex) { MessageBox.Show(ex.Message, "卸载失败", MessageBoxButtons.OK, MessageBoxIcon.Error); }
    }

    private static void RunCore(string app)
    {
        using var mutex = new Mutex(true, @"Local\AiEgressGuard.Launcher", out var first);
        if (!first) { MessageBox.Show("请先在托盘右键 Aegis →「退出」，再重新卸载", "卸载"); return; }
        var data = AuditLog.UserDataDir();
        GuardConfig? config = null;
        var configPath = Program.ResolveConfigPath([]);
        if (configPath is not null) config = GuardConfig.Load(configPath);
        var plan = Uninstaller.Plan(Uninstaller.Capture(data, config), config?.Clash.Mode ?? "verge");
        using var form = new Form { Text = "Aegis · Clavis", Width = 820, Height = 640, StartPosition = FormStartPosition.CenterScreen };
        AppIcon.ApplyTo(form);
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        var choices = new Dictionary<string, CheckBox>();
        foreach (var step in plan.Steps) {
            var text = step.Description + (step.Administrator ? "【管理员】" : "") + (step.RestartClash ? "【需重启 Clash】" : "") + (step.SkipReason is null ? "" : "\n跳过：" + step.SkipReason);
            if (step.Optional) {
                var box = new CheckBox { Text = text, Checked = step.DefaultExecute, Enabled = step.SkipReason is null, Width = 750, Height = 45 };
                choices[step.Id] = box; panel.Controls.Add(box);
            } else panel.Controls.Add(new Label { Text = text, Width = 750, Height = 45 });
        }
        var accountsConfirmed = false;
        var uninstallButton = new Button { Text = "确认卸载", Width = 140, Height = 36 };
        uninstallButton.Click += (_, _) => {
            if (choices.TryGetValue("accounts", out var accountChoice) && accountChoice.Checked)
            {
                if (MessageBox.Show(form, "这会永久删除所有账号的专用浏览器登录资料，无法恢复。确定吗？", "卸载",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                accountsConfirmed = true;
            }
            form.DialogResult = DialogResult.OK;
        };
        panel.Controls.Add(uninstallButton); form.Controls.Add(panel);
        if (form.ShowDialog() != DialogResult.OK) return;
        var deferred = new List<string>();
        var executor = new UninstallExecutor(config, plan, data, AppContext.BaseDirectory, ToolPaths.AegCli ?? Path.Combine(AppContext.BaseDirectory, "aeg.exe"), deferred.Add, () => accountsConfirmed);
        var selected = choices.ToDictionary(p => p.Key, p => p.Value.Checked);
        UninstallResult? result = null;
        using var report = new Form { Text = "Aegis · Clavis", Size = new Size(640, 420), MinimumSize = new Size(480, 300), StartPosition = FormStartPosition.CenterScreen, BackColor = ColorTranslator.FromHtml("#fffaf5"), Font = new Font("Microsoft YaHei UI", 10F) };
        AppIcon.ApplyTo(report);
        var rows = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Padding = new Padding(20, 12, 20, 0) };
        void RenderResult(UninstallProgress? progress = null)
        {
        if (report.IsDisposed || report.Disposing) return;
        rows.Controls.Clear();
        if (progress is not null)
        {
            var current = plan.Steps.FirstOrDefault(s => s.Id == progress.CurrentStep)?.Description;
            rows.Controls.Add(new Label { Text = "正在执行…" + (current ?? "正在准备卸载，请处理可能出现的管理员提示"), AutoSize = true });
        }
        foreach (var step in progress?.Completed ?? result?.Steps ?? [])
        {
            var (symbol, color) = step.Status switch {
                UninstallStatus.Success => ("✓", "#16794a"),
                UninstallStatus.Skipped => ("–", "#777777"),
                _ => ("✕", "#b42323")
            };
            var description = plan.Steps.FirstOrDefault(s => s.Id == step.Id)?.Description ?? step.Id;
            rows.Controls.Add(new Label { Text = $"{symbol}  {description}：{step.Detail.Replace('\r', ' ').Replace('\n', ' ')}", AutoSize = true, ForeColor = ColorTranslator.FromHtml(color), Margin = new Padding(0, 4, 0, 4) });
        }
        }
        RenderResult(new(null, []));
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 64, FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(16, 10, 16, 10) };
        var done = new Button { Text = "完成", Width = 100, Height = 38, FlatStyle = FlatStyle.Flat, BackColor = ColorTranslator.FromHtml("#d97745"), ForeColor = Color.White, DialogResult = DialogResult.OK };
        done.FlatAppearance.BorderSize = 0;
        var openLog = new Button { Text = "打开日志", Width = 100, Height = 38, FlatStyle = FlatStyle.Flat };
        openLog.Click += (_, _) => { try { if (result is not null) Process.Start(new ProcessStartInfo(result.LogPath) { UseShellExecute = true }); } catch (Exception ex) { MessageBox.Show(report, "打不开日志：" + ex.Message, "卸载"); } };
        buttons.Controls.Add(done); buttons.Controls.Add(openLog);
        var retryBrowser = new Button { Text = "关闭专用浏览器并重试", Width = 210, Height = 38, FlatStyle = FlatStyle.Flat,
            Visible = false };
        void UpdateProgress(UninstallProgress progress)
        {
            if (report.IsDisposed || report.Disposing || !report.IsHandleCreated) return;
            try { report.BeginInvoke(new Action(() => RenderResult(progress))); } catch { }
        }
        UninstallResult RunPlan()
        {
            using var maintenance = Aeg.Core.Monitor.MaintenanceWindow.Begin("uninstall", 120);
            return Uninstaller.Execute(plan, executor, data, selected, progress: UpdateProgress);
        }
        async Task ExecuteAsync(bool retry)
        {
            if (report.IsDisposed || report.Disposing) return;
            retryBrowser.Enabled = done.Enabled = openLog.Enabled = false;
            report.ControlBox = false;
            RenderResult(new(null, []));
            try
            {
                result = await Task.Run(() => retry ? Uninstaller.RetryAfterClosingBrowser(result!, RunPlan) : RunPlan());
                if (report.IsDisposed || report.Disposing) return;
                RenderResult();
                retryBrowser.Visible = Uninstaller.CanRetryBrowser(result);
            }
            catch (Exception ex) { if (!report.IsDisposed) MessageBox.Show(report, ex.Message, "卸载失败"); }
            finally { if (!report.IsDisposed) { retryBrowser.Enabled = done.Enabled = openLog.Enabled = true; report.ControlBox = true; } }
        }
        retryBrowser.Click += async (_, _) =>
        {
            try { await ExecuteAsync(retry: true); } catch { }
        };
        buttons.Controls.Add(retryBrowser);
        report.Controls.Add(rows); report.Controls.Add(buttons); report.AcceptButton = done;
        report.Shown += async (_, _) => { try { await ExecuteAsync(retry: false); } catch { } };
        report.ShowDialog();
        if (result is not null && deferred.Count > 0)
            try { ScheduleCleanup(deferred.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(), app, data, result.LogPath); } catch { }
    }

    private static void ScheduleCleanup(IReadOnlyList<string> paths, string app, string data, string log)
    {
        // W43 E10: PowerShell also ends a '...' string at a curly quote, so paths are no longer pasted into
        // the script. The script text is fixed; every path reaches it through the child's environment.
        var cleanup = Aeg.Core.WebUi.CleanupScript.Build(paths, app, data, log, Environment.ProcessId);
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(cleanup.Script));
        var start = new ProcessStartInfo("powershell.exe", "-NoProfile -NonInteractive -EncodedCommand " + encoded) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetTempPath() };
        foreach (var (name, value) in cleanup.Environment) start.Environment[name] = value;
        Process.Start(start)?.Dispose();
    }
}
