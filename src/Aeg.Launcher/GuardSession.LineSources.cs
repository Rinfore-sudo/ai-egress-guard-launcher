using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.WebUi;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    // W47: the "更换线路来源…" list lives here; the page names an entry by its id in this list.
    private LineSourceList? _lineSources;
    private string? _lineSourcePicker;

    internal MainLineSources LineSourcesView()
    {
        var app = _config.LineSource is { } record ? LineSources.App(record.App) : null;
        lock (_sync)
        {
            var items = _lineSourcePicker != "ready" || _lineSources is null ? [] : LineSources.PageItems(_lineSources)
                .Select(i => new MainLineSourceItem(i.Id, i.Title, i.Detail, i.Badge, i.Available)).ToArray();
            return new(app is null ? null : LineSources.ReadMenuText(app), _lineSourcePicker, items);
        }
    }

    public async Task OpenLineSourcePickerAsync()
    {
        if (_config.Clash.Mode != "builtin") { _ui.ShowInfo("更换线路来源需要自带内核：可以在「更多 → 改用自带内核…」里换过去。"); return; }
        lock (_sync) _lineSourcePicker = "loading";
        Publish();
        try
        {
            var list = await Task.Run(() => LineSources.List(LineSources.Discover()));
            lock (_sync) { _lineSources = list; _lineSourcePicker = "ready"; }
        }
        catch { lock (_sync) _lineSourcePicker = "failed"; }
        Publish();
    }

    public void CloseLineSourcePicker() { lock (_sync) _lineSourcePicker = null; Publish(); }

    /// <summary>W47 B2: the page chose an entry of the list, "subscription" or "file".</summary>
    public async Task ChooseLineSourceAsync(string source)
    {
        if (_config.Clash.Mode != "builtin") throw new InvalidOperationException("更换线路来源需要自带内核");
        if (source == "subscription")
        {
            var link = _ui.AskSubscriptionUrl();
            if (link is null) return;
            CloseLineSourcePicker();
            // Downloaded at once: some providers' links only work for a few minutes.
            await ApplyLinesAsync("正在下载订阅…", ct => BuiltinSubscriptionUpdate.RunLinkAsync(_config, link, ct), null, "订阅链接");
            return;
        }
        if (source == "file")
        {
            var path = _ui.PickConfigFile();
            if (path is null) return;
            VergeSnapshot snapshot;
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (stream.Length > 16 * 1024 * 1024) throw new InvalidDataException("订阅格式无效或文件过大");
                using var reader = new StreamReader(stream, new System.Text.UTF8Encoding(false, true));
                snapshot = new VergeSnapshot(ClashSubscription.Parse(reader.ReadToEnd()), null, Path.GetFileName(path), "");
            }
            catch (Exception ex) when (ex is InvalidDataException or SubscriptionEmptyException) { _ui.ShowInfo(ex.Message); return; }
            catch { _ui.ShowInfo("读不了这个文件，请换一个。"); return; }
            CloseLineSourcePicker();
            await ApplyLinesAsync("正在更新线路…", ct => BuiltinSubscriptionUpdate.RunSnapshotAsync(_config, snapshot, ct), null, "配置文件");
            return;
        }
        LineSourceEntry? entry;
        lock (_sync) entry = LineSources.FromPageId(_lineSources, source);
        if (entry is null) throw new InvalidOperationException("列表已经更新，请重新打开「更换线路来源」");
        var read = await Task.Run(() => LineSources.Read(entry));
        if (read.Snapshot is not { } lines) { _ui.ShowInfo(UiText.Inline(read.Message)); return; }
        if (!_ui.Confirm(UiText.Inline(read.Message) + "。改用这里的线路后会重启自带内核，继续吗？")) return;
        CloseLineSourcePicker();
        await ApplyLinesAsync("正在从 " + entry.App.DisplayName + " 读取线路…", ct => BuiltinSubscriptionUpdate.RunSnapshotAsync(_config, lines, ct), entry, entry.App.DisplayName, lines.Nodes.Names.Count);
    }

    /// <summary>W47 B2: "从 X 重新读取线路" and "更新订阅" when the lines came from another program.</summary>
    public async Task RereadLineSourceAsync()
    {
        var app = LineSources.App(_config.LineSource?.App) ?? LineSources.Verge;
        var (entry, read) = await Task.Run(() => LineSources.ReadRemembered(_config.LineSource));
        if (entry is null || read.Snapshot is not { } lines) { _ui.ShowInfo(UiText.Inline(read.Message)); return; }
        // W43 E7: the message can carry names read from the other program; keep it on one line.
        if (!_ui.Confirm(UiText.Inline(read.Message) + "。应用后会重启自带内核，继续吗？")) return;
        await ApplyLinesAsync("正在从 " + app.DisplayName + " 读取线路…", ct => BuiltinSubscriptionUpdate.RunSnapshotAsync(_config, lines, ct), entry, app.DisplayName, lines.Nodes.Names.Count);
    }

    private async Task ApplyLinesAsync(string busy, Func<CancellationToken, Task<HostResult>> run, LineSourceEntry? entry, string from, int? count = null)
    {
        if (!BeginBusy(busy)) return;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_exitCancellation.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(100));
            var result = await Task.Run(() => run(deadline.Token));
            Log(result.Ok && count is { } n ? $"从 {from} 读取了 {n} 条线路。" + (result.Code == "pinned-missing" ? result.Detail : "") : result.Detail);
            if (result.Ok)
            {
                try { GuardConfigStore.SetLineSource(_config, entry is null ? null : LineSources.Record(entry)); }
                catch { Log("线路已更新，但没能记住线路来源；下次更新时请在「更换线路来源」里再选一次。"); }
            }
            await RefreshRouteAsync();
            ValidateAccountLines();
            await RefreshToolsAsync();
        }
        catch { Log("更新线路没有完成，已保留原来的线路；可以重试。"); }
        finally { EndBusy(); }
        await CheckAsync(true);
    }
}
