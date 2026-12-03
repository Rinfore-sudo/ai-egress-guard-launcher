using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Install;

namespace Aeg.Launcher;

internal sealed class NodeReselectionForm : Form
{
    private readonly NodeSelectionControl _selection;
    private bool _applying;

    public NodeReselectionForm(GuardConfig config, AuditLog audit)
    {
        AppIcon.ApplyTo(this);
        Text = "重新选择节点"; Width = 920; Height = 760; StartPosition = FormStartPosition.CenterParent;
        // Assessment gets an independent snapshot; the live config changes only on confirmation.
        var snapshot = JsonSerializer.Deserialize<GuardConfig>(JsonSerializer.Serialize(config, GuardConfig.JsonOptions), GuardConfig.JsonOptions)!;
        snapshot.Path = config.Path;
        var initial = NodeSelection.FromConfig(snapshot);
        _selection = new NodeSelectionControl(snapshot, useCurrent: true);
        var notice = new Label { Text = "测试期间 Claude 不受影响；确认后会重启 Clash，Claude 断开约 20 秒", Dock = DockStyle.Top, Height = 45, Padding = new Padding(12) };
        var apply = new Button { Text = "确认新选择", Width = 145, Enabled = false };
        var close = new Button { Text = "关闭", Width = 100 };
        var status = new Label { AutoSize = true, MaximumSize = new Size(580, 0) };
        var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 80, Padding = new Padding(12) };
        footer.Controls.AddRange([apply, close, status]); Controls.Add(_selection); Controls.Add(notice); Controls.Add(footer);
        _selection.StateChanged += () => apply.Enabled = !_applying && _selection.CanConfirm;
        close.Click += (_, _) => Close();
        FormClosing += (_, e) =>
        {
            if (e.CloseReason is CloseReason.WindowsShutDown or CloseReason.ApplicationExitCall)
            {
                Aeg.Core.Win.SystemShutdown.MarkShuttingDown();
                try { _selection.Abandon(); } catch { }
                return;
            }
            if (_applying) { e.Cancel = true; return; }
            _selection.Abandon();
        };
        apply.Click += async (_, _) => {
            var selected = _selection.Selection();
            if (!selected.SameAs(initial) && MessageBox.Show("确认应用新选择并重启 Clash 吗？Claude 将断开约 20 秒。", "重新选择节点", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            _applying = true; apply.Enabled = false; close.Enabled = false; _selection.Enabled = false; status.Text = "正在应用和验证……";
            var completed = false;
            try {
                var result = await Task.Run(() => NodeReselection.Run(config, selected, AuditLog.UserDataDir(), new RealFinalizeRuntime(config),
                    audit: (count, countries) => audit.Write("node_reselection", new { candidateCount = count, countries }), expected: initial));
                status.Text = result.Detail;
                if (result.Ok && result.Changed) { MessageBox.Show(this, result.Detail, "重新选择节点"); completed = true; }
                else MessageBox.Show(this, result.Detail, "重新选择节点");
            }
            catch (Exception ex) { status.Text = "应用失败：" + ex.Message; }
            finally { _applying = false; close.Enabled = true; _selection.Enabled = true; apply.Enabled = _selection.CanConfirm; }
            if (completed) { DialogResult = DialogResult.OK; Close(); }
        };
    }
}
