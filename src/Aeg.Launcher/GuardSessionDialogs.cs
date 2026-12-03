using Aeg.Core;
using Aeg.Core.Policy;

namespace Aeg.Launcher;

// All native dialogs live here; session callbacks may arrive on a worker thread.
internal sealed class GuardSessionDialogs(Form owner) : IGuardSessionUi
{
    private T Ui<T>(Func<T> action)
    {
        if (Aeg.Core.Win.SystemShutdown.IsShuttingDown || owner.IsDisposed || owner.Disposing) return default!;
        try { return owner.InvokeRequired ? (T)owner.Invoke(action) : action(); }
        catch (ObjectDisposedException) { return default!; }
        catch (InvalidOperationException) { return default!; }
    }
    private void Ui(Action action) => Ui(() => { action(); return true; });
    public string? PickProgram() => Ui(() => { using var dialog = new OpenFileDialog { Title = "选择程序", Filter = "可执行程序 (*.exe;*.cmd;*.bat)|*.exe;*.cmd;*.bat" }; return dialog.ShowDialog(owner) == DialogResult.OK ? dialog.FileName : null; });
    // W47: the paste box reads the clipboard once when it opens; the page is never involved.
    public Uri? AskSubscriptionUrl() => Ui(() => { using var dialog = new SubscriptionInputForm(ClipboardText.TryGetLink()); return dialog.ShowDialog(owner) == DialogResult.OK ? dialog.Result : null; });
    public string? PickConfigFile() => Ui(() => { using var dialog = new OpenFileDialog { Title = "选择配置文件", Filter = "Clash 配置|*.yaml;*.yml" }; return dialog.ShowDialog(owner) == DialogResult.OK ? dialog.FileName : null; });
    public string? AskText(string title, string prompt, string okText = "确定", string? initialText = null) => Ui(() =>
    {
        using var dialog = new Form { Text = string.IsNullOrWhiteSpace(title) ? "Aegis · Clavis" : title, ClientSize = new Size(580, 148), StartPosition = FormStartPosition.CenterParent, MinimizeBox = false, MaximizeBox = false };
        AppIcon.ApplyTo(dialog);
        var label = new Label { Text = prompt, AutoSize = true, Location = new Point(16, 12) };
        var input = new TextBox { Location = new Point(16, 42), Width = 548, Text = initialText ?? "" };
        var ok = new Button { Text = string.IsNullOrWhiteSpace(okText) ? "确定" : okText, DialogResult = DialogResult.OK, Location = new Point(378, 96) };
        var cancel = new Button { Text = "取消", DialogResult = DialogResult.Cancel, Location = new Point(466, 96) };
        dialog.Controls.AddRange([label, input, ok, cancel]); dialog.AcceptButton = ok; dialog.CancelButton = cancel;
        if (!string.IsNullOrEmpty(initialText)) { input.SelectAll(); }
        return dialog.ShowDialog(owner) == DialogResult.OK ? input.Text : null;
    });
    public bool Confirm(string text, GuardPrompt? prompt = null) => Ui(() => MessageBox.Show(owner, text, "Aegis · Clavis", MessageBoxButtons.YesNo,
        prompt?.Plain == true ? MessageBoxIcon.None : prompt?.Warning == true ? MessageBoxIcon.Warning : MessageBoxIcon.Question,
        prompt?.DefaultNo == true ? MessageBoxDefaultButton.Button2 : MessageBoxDefaultButton.Button1) == DialogResult.Yes);
    public void ShowInfo(string text) => Ui(() => { MessageBox.Show(owner, text, "Aegis · Clavis"); });
    public void CopyText(string text) => Ui(() => ClipboardText.Set(text));
    public void ShowLoginLinkInput() => ShowInfo("Claude Code 要求登录时，请点首页「粘贴登录链接」（或「更多 → 在专用浏览器中打开链接」）打开终端里的登录链接。");
    public bool ReselectLine(GuardConfig config, AuditLog audit) => Ui(() => { using var dialog = new NodeReselectionForm(config, audit); return dialog.ShowDialog(owner) == DialogResult.OK; });
    public void ShowEnvironment(string configPath) => Ui(() => { using var form = new SetupWizardForm(readOnly: true, configPath: configPath); form.ShowDialog(owner); });
    public void ShowFirewallReport(SelfTestReport report) => Ui(() =>
    {
        using var dialog = new Form { Text = "防火墙自检结果 — Aegis · Clavis", Width = 720, Height = 500, StartPosition = FormStartPosition.CenterParent };
        AppIcon.ApplyTo(dialog);
        var grid = new DataGridView { Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, RowHeadersVisible = false };
        grid.Columns.Add("item", "检查项"); grid.Columns.Add("status", "结果"); grid.Columns.Add("detail", "说明");
        foreach (var (key, value) in report.Items)
        {
            var label = key switch { "ipv4" => "IPv4 直连拦截", "ipv6" => "IPv6 直连拦截", "udp" => "UDP 域名查询拦截", "proxy" => "Claude 专用通道放行", "loopback" => "隔离状态阻断本地连接", "stream-delete" => "主动关闭已有连接", "stream-quarantine" => "隔离已有连接", "stream-kill" => "结束测试探针", "cleanup" => "清理测试规则", _ => "自检错误" };
            grid.Rows.Add(label + (value.Information ? "（仅供参考）" : ""), value.Status switch { "pass" => "通过", "fail" => "失败", _ => "无法测试" }, value.Detail);
        }
        var export = new Button { Text = "导出结果…", Dock = DockStyle.Bottom, Height = 36 };
        export.Click += (_, _) => { using var save = new SaveFileDialog { Filter = "JSON 文件 (*.json)|*.json", FileName = "firewall-selftest.json" }; if (save.ShowDialog(dialog) == DialogResult.OK) File.Copy(FirewallSelfTest.ResultPath, save.FileName, true); };
        dialog.Controls.Add(grid); dialog.Controls.Add(export); dialog.ShowDialog(owner);
    });
}
