namespace Aeg.Launcher;

internal sealed class SubscriptionInputForm : Form
{
    private readonly TextBox input = new() { UseSystemPasswordChar = true, Width = 440, Left = 24, Top = 42 };
    internal Uri? Result { get; private set; }

    /// <param name="copied">W47 B3: a link found on the clipboard when the box opened (read once by the caller).</param>
    internal SubscriptionInputForm(Uri? copied = null)
    {
        Text = "粘贴订阅链接"; ClientSize = new Size(520, 180); StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Microsoft YaHei UI", 10); BackColor = ColorTranslator.FromHtml("#fffaf5");
        Controls.Add(new Label { Text = "在机场后台复制“订阅地址”，粘贴到下面", AutoSize = true, Left = 24, Top = 12 });
        Controls.Add(input);
        var error = new Label { Text = "这不像订阅链接", ForeColor = Color.Red, AutoSize = true, Left = 24, Top = 73, Visible = false };
        Controls.Add(error);
        var submit = new Button { Text = "导入", Left = 300, Top = 110, Width = 80, FlatStyle = FlatStyle.Flat };
        var cancel = new Button { Text = "取消", Left = 390, Top = 110, Width = 80, FlatStyle = FlatStyle.Flat, DialogResult = DialogResult.Cancel };
        submit.FlatAppearance.BorderColor = cancel.FlatAppearance.BorderColor = ColorTranslator.FromHtml("#e6d3c2");
        submit.Click += (_, _) => { if (Uri.TryCreate(input.Text.Trim(), UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)) { Result = uri; DialogResult = DialogResult.OK; Close(); } else error.Visible = true; };
        if (copied is not null)
        {
            // One click fills the box and starts the download at once (some links only work for a few minutes).
            var useCopied = new Button { Text = "用刚复制的链接", Left = 24, Top = 110, Width = 160, FlatStyle = FlatStyle.Flat };
            useCopied.FlatAppearance.BorderColor = ColorTranslator.FromHtml("#e6d3c2");
            useCopied.Click += (_, _) => { input.Text = copied.AbsoluteUri; submit.PerformClick(); };
            input.TextChanged += (_, _) => useCopied.Visible = input.TextLength == 0;
            Controls.Add(useCopied);
        }
        Controls.Add(submit); Controls.Add(cancel); AcceptButton = submit; CancelButton = cancel;
        FormClosed += (_, _) => input.Clear();
    }
}
