using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;

namespace Aeg.Launcher;

internal sealed class NodeSelectionControl : UserControl
{
    private readonly GuardConfig _config;
    private readonly NodeSelection? _initial;
    private readonly CancellationTokenSource _abandon = new();
    private IReadOnlyList<AssessedNode> _assessed = Array.Empty<AssessedNode>();
    private readonly List<AssessedNode> _selected = new();
    private readonly ComboBox _countries = new() { Width = 240, DropDownStyle = ComboBoxStyle.DropDownList, DisplayMember = "Name" };
    private readonly DataGridView _nodes = new() { Width = 820, Height = 200, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill };
    private readonly Label _policy = new() { AutoSize = true, MaximumSize = new Size(800, 0) }, _rulePreview = new() { AutoSize = true, MaximumSize = new Size(800, 0) };
    private readonly TextBox _keywords = new() { Width = 400, PlaceholderText = "输入 1–2 个必须包含的关键字，用逗号分隔" };
    private readonly CheckBox _confirm = new() { Text = "我确认这些运营商和国家是我信任的 Claude 出口", AutoSize = true };
    private readonly RadioButton _auto = new() { Text = "自动换候选（推荐）", Checked = true, AutoSize = true }, _rule = new() { Text = "以后自动加入同类新节点", AutoSize = true };
    private readonly ProgressBar _progress = new() { Width = 750 };
    private readonly Button _test = new() { Text = "重新测试", AutoSize = true };
    private readonly Label _status = new() { AutoSize = true, MaximumSize = new Size(800, 0) };
    private CancellationTokenSource? _stop;
    private bool _started;
    private bool _populating, _keywordsEdited, _selectionEdited;
    public bool Busy { get; private set; }
    public bool CanConfirm { get; private set; }
    public event Action? StateChanged;
    private sealed record CountryChoice(string Code, string Name);

    public NodeSelectionControl(GuardConfig config, bool useCurrent)
    {
        _config = config; _initial = useCurrent ? NodeSelection.FromConfig(config) : null;
        Dock = DockStyle.Fill;
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        Controls.Add(panel);
        var recommend = new Button { Text = "按推荐重新勾选", AutoSize = true };
        var tests = new FlowLayoutPanel { Width = 800, Height = 36 }; tests.Controls.AddRange([_test, recommend]); panel.Controls.Add(tests);
        panel.Controls.Add(_progress); panel.Controls.Add(_status); panel.Controls.Add(_countries);
        _nodes.Columns.Add(new DataGridViewCheckBoxColumn { Name = "Selected", HeaderText = "勾选", FillWeight = 40 });
        foreach (var title in new[] { "节点名", "延迟中位数", "成功率", "出口国家", "运营商", "住宅类型" }) _nodes.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = title, ReadOnly = true });
        panel.Controls.Add(_nodes);
        var move = new FlowLayoutPanel { Width = 800, Height = 35 }; var up = new Button { Text = "上移" }; var down = new Button { Text = "下移" }; move.Controls.AddRange([up, down]); panel.Controls.Add(move);
        panel.Controls.Add(_policy);
        var fail = new FlowLayoutPanel { Width = 800, Height = 30 }; var fixedMode = new RadioButton { Text = "保持断网", AutoSize = true }; fail.Controls.AddRange([_auto, fixedMode]); panel.Controls.Add(fail);
        var source = new FlowLayoutPanel { Width = 800, Height = 30 }; var list = new RadioButton { Text = "只用我勾选的（推荐）", Checked = true, AutoSize = true }; source.Controls.AddRange([list, _rule]); panel.Controls.Add(source);
        panel.Controls.Add(_keywords); panel.Controls.Add(_rulePreview); panel.Controls.Add(_confirm);
        _confirm.CheckedChanged += (_, _) => UpdatePreview();
        _keywords.TextChanged += (_, _) => { if (!_populating) _keywordsEdited = true; UpdatePreview(); };
        _rule.CheckedChanged += (_, _) => UpdatePreview(); _auto.CheckedChanged += (_, _) => UpdatePreview();
        _countries.SelectedIndexChanged += (_, _) => { if (_populating) return; _selectionEdited = true; _selected.Clear(); PopulateRows(); UpdatePreview(); };
        _nodes.CurrentCellDirtyStateChanged += (_, _) => { if (_nodes.IsCurrentCellDirty) _nodes.CommitEdit(DataGridViewDataErrorContexts.Commit); };
        _nodes.CellValueChanged += (_, e) => {
            if (_populating || e.RowIndex < 0 || e.ColumnIndex != 0) return;
            var row = _nodes.Rows[e.RowIndex]; var node = (AssessedNode)row.Tag!;
            _selectionEdited = true;
            if (row.Cells[0].Value is true) { if (!_selected.Contains(node)) _selected.Add(node); } else _selected.Remove(node);
            PrefillKeywords(); UpdatePreview();
        };
        up.Click += (_, _) => MoveNode(-1); down.Click += (_, _) => MoveNode(1);
        _test.Click += async (_, _) => { if (Busy) _stop?.Cancel(); else await AssessAsync(); };
        VisibleChanged += async (_, _) => { if (Visible && !_started) { _started = true; await AssessAsync(); } };
        recommend.Click += (_, _) => {
            if (Busy || _countries.SelectedItem is not CountryChoice c) return;
            _selectionEdited = true; _selected.Clear(); _selected.AddRange(NodeAssessment.DefaultSelection(_assessed, c.Code));
            _keywordsEdited = false; PopulateRows(); PrefillKeywords(); UpdatePreview();
        };
        if (_initial is not null) {
            _auto.Checked = _initial.Failover == "auto"; fixedMode.Checked = !_auto.Checked;
            _rule.Checked = _initial.Source == "rule"; list.Checked = !_rule.Checked;
            _populating = true; _keywords.Text = string.Join(",", _initial.Rule.RequireAll); _populating = false;
            _keywordsEdited = false;
            var country = _initial.Countries.FirstOrDefault() ?? "";
            _assessed = _initial.Candidates.Select(n => new AssessedNode(n, 0, null, country, null, "当前配置，尚未测试")).ToArray();
            _selected.AddRange(_assessed); PopulateCountries(country);
        }
        UpdatePreview();
    }

    private async Task AssessAsync()
    {
        if (Busy) return;
        _started = true;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(_abandon.Token);
        _stop = stop;
        Busy = true; _test.Text = "停止，用已有结果"; _nodes.ReadOnly = true; _countries.Enabled = false;
        _nodes.Rows.Clear(); _progress.Value = 0; _status.Text = "正在启动测试内核"; UpdatePreview();
        string? fallback = null;
        void Post(Action action)
        {
            if (!_abandon.IsCancellationRequested && IsHandleCreated && !IsDisposed)
                try { BeginInvoke(() => { if (!IsDisposed && !_abandon.IsCancellationRequested) action(); }); } catch (InvalidOperationException) { }
        }
        void Progress(int done, int total) => Post(() => {
            _progress.Maximum = Math.Max(1, total); _progress.Value = Math.Min(done, _progress.Maximum);
            _status.Text = (fallback is null ? "" : fallback + "；") + $"已测 {done} / {total}";
        });
        void Completed(AssessedNode node) => Post(() => AddRow(node));
        try {
            var assessment = await Task.Run(() => {
                var elapsed = System.Diagnostics.Stopwatch.StartNew();
                using var session = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                // Reserve two seconds for Job termination and bounded credential cleanup.
                session.CancelAfter(TimeSpan.FromSeconds(118));
                TimeSpan Remaining() => TimeSpan.FromMinutes(2) - elapsed.Elapsed;
                AssessmentCore core;
                IReadOnlyList<string> names;
                try {
                    var source = NodeAssessment.CreateAssessmentSource(_config);
                    if (_config.Clash.Mode == "builtin") names = NodeAssessment.FilterNames(source.Names, _config.Mihomo.NodeExcludeKeywords);
                    else {
                        using var main = MihomoClient.FromConfig(_config);
                        names = NodeAssessment.FilterNames(main.TryListNodes() ?? throw new InvalidOperationException("主控制器未返回节点名单"), _config.Mihomo.NodeExcludeKeywords);
                    }
                    if (stop.IsCancellationRequested) return new AssessmentRunResult([], false, false, true);
                    var exe = AssessmentCore.ResolveExe(_config, session.Token);
                    core = AssessmentCore.Start(exe, source,
                        names, AuditLog.UserDataDir(), session.Token, Remaining(), _config.Dns.EncryptedNameservers);
                }
                catch (Exception ex) {
                    if (stop.IsCancellationRequested) return new AssessmentRunResult([], false, false, true);
                    if (session.IsCancellationRequested || ex is TimeoutException) return new AssessmentRunResult([], true, false);
                    if (!NodeAssessment.AllowsSerialFallback(_config)) throw new InvalidOperationException("测试内核启动失败，请重试");
                    fallback = "测试内核启动失败，已退回串行";
                    Post(() => _status.Text = fallback);
                    return NodeAssessment.SerialFallback(_config, () => {
                        using var runtime = new RealNodeAssessmentRuntime(_config, MihomoClient.FromConfig(_config));
                        return NodeAssessment.RunDetailed(runtime, _config.Mihomo.NodeExcludeKeywords, Progress,
                            limit: Remaining() - TimeSpan.FromSeconds(2), cancellationToken: stop.Token, completed: Completed);
                    });
                }
                using (core) return NodeAssessment.RunParallel(new ParallelNodeAssessmentRuntime(core, names),
                    _config.Mihomo.NodeExcludeKeywords, Progress, Completed, stop.Token, Remaining() - TimeSpan.FromSeconds(2));
            });
            if (_abandon.IsCancellationRequested || IsDisposed) return;
            if (assessment.PreviousStillRunning) { MessageBox.Show("上一次测试还在收尾，请稍后再试"); return; }
            var order = _selected.Select(n => n.Name).ToArray();
            var country = (_countries.SelectedItem as CountryChoice)?.Code;
            // Keep the installed policy selected even if a candidate did not answer this test.
            _assessed = NodeAssessment.Ordered(assessment.Nodes.Concat(_initial is null ? Array.Empty<AssessedNode>() : _selected.Where(n => !assessment.Nodes.Any(a => a.Name == n.Name))));
            _selected.Clear();
            foreach (var name in order) if (_assessed.FirstOrDefault(n => n.Name == name) is { } node) _selected.Add(node);
            PopulateCountries(country);
            if (_initial is null && !_selectionEdited && _countries.SelectedItem is CountryChoice c) { _selected.Clear(); _selected.AddRange(NodeAssessment.DefaultSelection(_assessed, c.Code)); PopulateRows(); PrefillKeywords(); }
            if (assessment.Stopped) _status.Text += "；已停止";
            else if (assessment.TimedOut) _status.Text += "；已到时间上限";
        }
        catch (Exception) { if (!_abandon.IsCancellationRequested && !IsDisposed) MessageBox.Show("节点测试失败，请重试"); }
        finally { _stop = null; Busy = false; if (!IsDisposed && !_abandon.IsCancellationRequested) { _test.Text = "重新测试"; _nodes.ReadOnly = false; _countries.Enabled = true; UpdatePreview(); } }
    }

    private void AddRow(AssessedNode n)
    {
        _populating = true;
        var i = _nodes.Rows.Add(_selected.Any(s => s.Name == n.Name), n.Name, n.MedianMs is null ? "未测试/未通过" : $"{n.MedianMs:0.#} ms",
            $"{n.Successes}/2", ClaudeRegions.Name(n.Country ?? ""), $"{n.Asn} {n.Org}", n.IneligibleReason ?? "住宅类型未知");
        _nodes.Rows[i].Tag = n;
        _populating = false;
    }

    private void PopulateCountries(string? preferred)
    {
        _populating = true; _countries.Items.Clear();
        var countries = NodeAssessment.Countries(_assessed).ToList();
        if (!string.IsNullOrWhiteSpace(preferred) && !countries.Contains(preferred)) countries.Insert(0, preferred);
        foreach (var code in countries) _countries.Items.Add(new CountryChoice(code, ClaudeRegions.Name(code)));
        _countries.SelectedIndex = Math.Max(-1, countries.Count == 0 ? -1 : Math.Max(0, countries.IndexOf(preferred ?? "")));
        _populating = false; PopulateRows();
    }
    private void PopulateRows()
    {
        _populating = true; _nodes.Rows.Clear();
        var country = (_countries.SelectedItem as CountryChoice)?.Code;
        var available = _assessed.Where(n => string.Equals(n.Country, country, StringComparison.OrdinalIgnoreCase) && (n.Eligible || _selected.Contains(n)));
        foreach (var n in available.OrderBy(n => _selected.Contains(n) ? _selected.IndexOf(n) : int.MaxValue).ThenBy(n => n.MedianMs ?? double.MaxValue)) {
            var i = _nodes.Rows.Add(_selected.Contains(n), n.Name, n.MedianMs is null ? "未测试/未通过" : $"{n.MedianMs:0.#} ms", $"{n.Successes}/2", ClaudeRegions.Name(n.Country ?? ""), $"{n.Asn} {n.Org}", "住宅类型未知");
            _nodes.Rows[i].Tag = n;
        }
        _populating = false;
    }
    private void PrefillKeywords()
    {
        if (_keywordsEdited) return;
        _populating = true; _keywords.Text = NodeAssessment.CommonKeyword(_selected.Select(n => n.Name)); _populating = false;
    }
    private void MoveNode(int offset)
    {
        if (_nodes.CurrentRow?.Tag is not AssessedNode n) return;
        var i = _selected.IndexOf(n); var j = i + offset;
        if (i < 0 || j < 0 || j >= _selected.Count) return;
        (_selected[i], _selected[j]) = (_selected[j], _selected[i]); _selectionEdited = true; PopulateRows(); UpdatePreview();
    }
    private CandidateRule Rule() => !_keywordsEdited && !_selectionEdited && _initial is not null ? _initial.Rule :
        new() { RequireAll = _keywords.Text.Split([',', '，'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToList() };

    public NodeSelection Selection()
    {
        var rule = Rule();
        if (_initial is not null && !_selectionEdited) return _initial with { Rule = rule, Source = _rule.Checked ? "rule" : "list", Failover = _auto.Checked ? "auto" : "fixed" };
        var preview = NodeAssessment.Preview(_selected, ((CountryChoice)_countries.SelectedItem!).Code);
        return new(preview.Pinned, preview.Candidates, rule, preview.Asns, [preview.Country], _rule.Checked ? "rule" : "list", _auto.Checked ? "auto" : "fixed");
    }
    private void UpdatePreview()
    {
        if (_populating) return;
        var rule = Rule(); var matches = NodeAssessment.PreviewRule(_assessed.Select(n => n.Name), rule);
        _rulePreview.Text = $"按此规则现在会匹配 {matches.Count} 个节点：{string.Join("、", matches)}";
        _policy.Text = _selected.Count == 0 ? "请选择节点" : $"固定节点：{(_initial is not null && !_selectionEdited ? _initial.Pinned : _selected[0].Name)}\n候选顺序：{string.Join(" → ", _selected.Select(n => n.Name))}\n允许的运营商：{string.Join("、", _initial is not null && !_selectionEdited ? _initial.Asns : _selected.Select(n => n.Asn))}；国家：{(_countries.SelectedItem as CountryChoice)?.Name}";
        CanConfirm = false;
        if (!Busy && _confirm.Checked) try {
            var selection = Selection();
            CanConfirm = selection.Candidates.Count > 0 && (selection.Source != "rule" ||
                (_initial is not null && !_selectionEdited && !_keywordsEdited) ||
                (rule.RequireAll.Count is >= 1 and <= 2 && _selected.All(n => NodeSync.Matches(rule, n.Name))));
        } catch (Exception) { }
        StateChanged?.Invoke();
    }
    public void Abandon() => _abandon.Cancel();
    protected override void Dispose(bool disposing) { if (disposing) Abandon(); base.Dispose(disposing); }
}
