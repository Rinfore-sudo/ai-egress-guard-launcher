using Aeg.Core.Repair;

namespace Aeg.Launcher;

/// <summary>
/// W48 "修复浏览器上网": a plain WinForms window (works even when the page UI cannot start). Opened
/// from the main window's More menu and notice, or on its own with --fix-browsing. Changes nothing
/// until a button is clicked.
/// </summary>
internal sealed class BrowsingRepairForm : Form
{
    private static readonly object Gate = new();
    private static BrowsingRepairForm? _shared;

    /// <summary>From the main window: one window on its own UI thread, so the page stays responsive.</summary>
    public static void OpenShared()
    {
        lock (Gate)
        {
            if (_shared is { IsDisposed: false } open)
            {
                try { open.BeginInvoke(() => { if (open.WindowState == FormWindowState.Minimized) open.WindowState = FormWindowState.Normal; open.Activate(); }); } catch { }
                return;
            }
        }
        var thread = new Thread(() =>
        {
            var form = new BrowsingRepairForm();
            lock (Gate) _shared = form;
            try { Application.Run(form); }
            finally { lock (Gate) if (ReferenceEquals(_shared, form)) _shared = null; }
        }) { IsBackground = true, Name = "BrowsingRepair" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
    }

    private readonly BrowsingRepair _repair;
    private readonly Label _status = new() { AutoSize = true, Padding = new Padding(0, 4, 0, 8) };
    private readonly FlowLayoutPanel _list = new() { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Dock = DockStyle.Fill };
    private readonly Label _note = new() { AutoSize = true, ForeColor = Color.FromArgb(70, 70, 70), Padding = new Padding(0, 6, 0, 0) };
    private readonly Button _fix = new() { Text = "关闭系统代理，恢复上网", AutoSize = true, Visible = false };
    private readonly Button _turnOff = new() { Text = "仍然关闭系统代理", AutoSize = true, Visible = false };
    private readonly Button _undo = new() { Text = "撤销", AutoSize = true, Visible = false };
    private readonly Button _recheck = new() { Text = "重新检查", AutoSize = true };
    private readonly Button _close = new() { Text = "关闭", AutoSize = true };
    private bool _working;

    public BrowsingRepairForm(BrowsingRepair? repair = null)
    {
        _repair = repair ?? BrowsingRepair.CreateDefault();
        Text = "修复浏览器上网";
        Font = new Font("Microsoft YaHei UI", 10f);
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(620, 440);
        MinimumSize = new Size(480, 340);
        try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

        var title = new Label { Text = "修复浏览器上网", AutoSize = true, Font = new Font(Font.FontFamily, 14f, FontStyle.Bold) };
        var intro = new Label { Text = "别的浏览器打不开网页时用。只会改这台电脑的「系统代理」开关，不影响 Aegis 的保护。", AutoSize = true, MaximumSize = new Size(580, 0), ForeColor = Color.FromArgb(70, 70, 70) };
        var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.LeftToRight, AutoSize = true, Dock = DockStyle.Fill, WrapContents = true };
        buttons.Controls.AddRange([_fix, _turnOff, _undo, _recheck, _close]);
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, Padding = new Padding(16) };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(title, 0, 0);
        layout.Controls.Add(intro, 0, 1);
        layout.Controls.Add(_status, 0, 2);
        layout.Controls.Add(_list, 0, 3);
        layout.Controls.Add(_note, 0, 4);
        layout.Controls.Add(buttons, 0, 5);
        Controls.Add(layout);
        AcceptButton = _recheck;
        CancelButton = _close;

        _fix.Click += async (_, _) => await RunAsync("正在关闭系统代理…", () => _repair.Fix(force: false), isFix: true);
        _turnOff.Click += async (_, _) => await RunAsync("正在关闭系统代理…", () => _repair.Fix(force: true), isFix: true);
        _undo.Click += async (_, _) => await RunAsync("正在改回原来的设置…", () => _repair.Undo(), isFix: false);
        _recheck.Click += async (_, _) => await CheckAsync();
        _close.Click += (_, _) => Close();
        Shown += async (_, _) => await CheckAsync();
        _list.SizeChanged += (_, _) => FitRows();
    }

    private async Task CheckAsync()
    {
        if (_working) return;
        SetWorking("正在检查…");
        try
        {
            var report = await Task.Run(() => _repair.Diagnose());
            Render(report, null, fixedNow: false);
        }
        catch (Exception ex) { Render(null, "检查时出错了：" + ex.Message, fixedNow: false); }
    }

    private async Task RunAsync(string text, Func<BrowsingRepairResult> action, bool isFix)
    {
        if (_working) return;
        SetWorking(text);
        try
        {
            var result = await Task.Run(action);
            Render(result.Report, result.Message, fixedNow: isFix && result.Ok);
        }
        catch (Exception ex) { Render(null, "出错了：" + ex.Message, fixedNow: false); }
    }

    private void SetWorking(string text)
    {
        _working = true;
        _status.Text = text;
        foreach (var b in new[] { _fix, _turnOff, _undo, _recheck }) b.Enabled = false;
    }

    private void Render(BrowsingReport? report, string? message, bool fixedNow)
    {
        if (IsDisposed) return;
        _working = false;
        _list.SuspendLayout();
        _list.Controls.Clear();
        if (report is not null)
            foreach (var f in report.Findings.OrderBy(f => f.Level))
            {
                var (tag, color) = f.Level switch
                {
                    FindingLevel.Problem => ("问题", Color.FromArgb(176, 32, 32)),
                    FindingLevel.Hint => ("提示", Color.FromArgb(150, 96, 0)),
                    _ => ("正常", Color.FromArgb(40, 110, 60))
                };
                _list.Controls.Add(new Label { Text = $"【{tag}】{f.Text}", AutoSize = true, ForeColor = color, Padding = new Padding(0, 2, 0, 6) });
            }
        _list.ResumeLayout();
        FitRows();

        var fixable = report?.Fixable == true;
        _status.Text = report is null ? "" : fixable ? "发现会让浏览器上不了网的设置：" : "没有发现会让浏览器上不了网的设置。";
        var notes = new List<string>();
        if (message is not null) notes.Add(message);
        if (fixedNow) notes.Add(BrowsingRepair.ReenableHint);
        _note.Text = string.Join("\n", notes);
        _note.MaximumSize = new Size(Math.Max(200, ClientSize.Width - 40), 0);

        _fix.Visible = fixable;
        _turnOff.Visible = !fixable && report?.CanTurnOff == true;
        _undo.Visible = report?.CanUndo == true;
        foreach (var b in new[] { _fix, _turnOff, _undo, _recheck }) b.Enabled = true;
        AcceptButton = fixable ? _fix : _recheck;
    }

    private void FitRows()
    {
        var width = Math.Max(200, _list.ClientSize.Width - SystemInformation.VerticalScrollBarWidth - 8);
        foreach (Control c in _list.Controls) c.MaximumSize = new Size(width, 0);
    }
}
