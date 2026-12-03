using Aeg.Core.Usage;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    private TrafficLedger? _usageLedger;
    private readonly ClaudeCodeUsage _codeUsage = new();

    /// <summary>Usage page data. Reads only local data: the byte ledger and Claude Code's own session logs.</summary>
    public object UsageView(string range)
    {
        range = range is "7d" or "30d" ? range : "today";
        var now = DateTimeOffset.Now;
        var traffic = _usageLedger?.View(range, now) ?? new TrafficView(false, "统计未启用", Array.Empty<TrafficGroupView>());
        TokenView tokens;
        try { _codeUsage.Refresh(now); tokens = _codeUsage.View(range, now); }
        catch { tokens = new TokenView(false, "暂时读不到 Claude Code 的使用记录", new(0, 0, 0, 0, 0), Array.Empty<TokenModelView>(), Array.Empty<TokenDayView>()); }
        var start = now.ToLocalTime().Date.AddDays(range switch { "30d" => -(ClaudeCodeUsage.WindowDays - 1), "7d" => -6, _ => 0 });
        static object Items(IReadOnlyList<TrafficItem> items, bool host) => host
            ? items.Select(i => new { host = i.Name, upload = i.Upload, download = i.Download }).ToArray()
            : items.Select(i => new { name = i.Name, upload = i.Upload, download = i.Download }).ToArray();
        return new
        {
            range,
            rangeStart = new DateTimeOffset(start, now.Offset),
            traffic = new
            {
                available = traffic.Available,
                note = traffic.Note,
                recordedDays = traffic.RecordedDays,
                days = (traffic.Days ?? Array.Empty<TrafficDayTotal>()).Select(d => new
                {
                    date = d.Date,
                    claudeUpload = d.ClaudeUpload,
                    claudeDownload = d.ClaudeDownload,
                    totalUpload = d.TotalUpload,
                    totalDownload = d.TotalDownload
                }).ToArray(),
                groups = traffic.Groups.Select(g => new
                {
                    id = g.Id, title = g.Title, upload = g.Upload, download = g.Download,
                    apps = Items(g.Apps, false), hosts = Items(g.Hosts, true), exits = Items(g.Exits, false)
                }).ToArray()
            },
            tokens
        };
    }
}
