using System.Diagnostics;

namespace Aeg.Launcher;

internal sealed class NativeFallbackForm : Form
{
    private readonly Label message;

    internal NativeFallbackForm(RuntimeCheck check)
    {
        Text = "需要安装一个组件";
        Font = new Font("Microsoft YaHei UI", 10F);
        Size = new Size(520, 260);
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        message = new Label { Text = check.Reason + "\n需要联网，从微软下载约 100 MB\n安装完成后会自动继续", AutoSize = false, Location = new Point(24, 20), Size = new Size(460, 120) };
        var install = new Button { Text = "安装组件", Location = new Point(250, 160), Size = new Size(110, 36) };
        var exit = new Button { Text = "退出", Location = new Point(370, 160), Size = new Size(110, 36), DialogResult = DialogResult.Cancel };
        install.Click += Install;
        Controls.AddRange(new Control[] { message, install, exit });
        CancelButton = exit;
    }

    private async void Install(object? sender, EventArgs e)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "redist", "MicrosoftEdgeWebview2Setup.exe");
        if (!File.Exists(path))
        {
            message.Text += "\n安装包里缺少这个组件。请联网后在微软官网搜索 WebView2 Runtime 下载安装。";
            return;
        }
        if (sender is Button button) button.Enabled = false;
        try
        {
            using var process = Process.Start(new ProcessStartInfo(path, "/silent /install") { UseShellExecute = false });
            if (process is not null) await process.WaitForExitAsync();
            if (!IsDisposed && WebUiRuntime.Check().Available) { DialogResult = DialogResult.OK; Close(); }
        }
        catch (Exception ex)
        {
            if (!IsDisposed) message.Text += "\n安装未完成：" + ex.Message;
        }
        finally
        {
            if (!IsDisposed && sender is Button installButton) installButton.Enabled = true;
        }
    }
}
