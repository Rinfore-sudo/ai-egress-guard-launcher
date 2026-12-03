using System.Runtime.InteropServices;

namespace Aeg.Launcher;

internal sealed class ExitProgressForm : Form
{
    [DllImport("gdi32.dll")] private static extern IntPtr CreateRoundRectRgn(int left, int top, int right, int bottom, int width, int height);
    private readonly System.Windows.Forms.Timer _animation = new() { Interval = 15 };
    private readonly System.Diagnostics.Stopwatch _clock = new();
    private int _targetTop;
    protected override bool ShowWithoutActivation => true;
    protected override CreateParams CreateParams
    {
        get { var p = base.CreateParams; p.ExStyle |= 0x08000000 | 0x00000080; p.ClassStyle |= 0x00020000; return p; }
    }

    public ExitProgressForm()
    {
        FormBorderStyle = FormBorderStyle.None;
        ClientSize = new Size(360, 88);
        StartPosition = FormStartPosition.Manual;
        BackColor = Color.White;
        TopMost = true;
        ShowInTaskbar = false;
        Opacity = 0;
        var area = Screen.PrimaryScreen!.WorkingArea;
        _targetTop = area.Bottom - Height - 12;
        Location = new Point(area.Right - Width - 12, _targetTop + 12);
        Region = Region.FromHrgn(CreateRoundRectRgn(0, 0, Width + 1, Height + 1, 16, 16));
        Controls.Add(new Label { Text = "正在安全退出", Location = new Point(62, 20), AutoSize = true, Font = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Bold), ForeColor = ColorTranslator.FromHtml("#2B1D14") });
        Controls.Add(new Label { Text = "正在停止内核并确认 Claude 已断开…", Location = new Point(62, 48), AutoSize = true, Font = new Font("Microsoft YaHei UI", 9f), ForeColor = ColorTranslator.FromHtml("#7A6455") });
        _animation.Tick += (_, _) => { var progress = Math.Min(1, _clock.Elapsed.TotalMilliseconds / 200); Opacity = progress; Top = _targetTop + (int)Math.Round(12 * (1 - progress)); if (progress >= 1) _animation.Stop(); };
        Shown += (_, _) => { _clock.Start(); _animation.Start(); };
        FormClosed += (_, _) => _animation.Dispose();
    }
    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        var size = (int)Math.Round(32 * DeviceDpi / 96.0);
        using var icon = AppIcon.Load(size);
        e.Graphics.DrawIcon(icon, new Rectangle((int)Math.Round(18 * DeviceDpi / 96.0), (int)Math.Round(28 * DeviceDpi / 96.0), size, size));
        using var pen = new Pen(ColorTranslator.FromHtml("#F1E4D8"));
        e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
    }
}
