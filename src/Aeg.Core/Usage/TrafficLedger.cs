using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Aeg.Core.Usage;

/// <summary>One connection as read from the core's connection list, with its running byte counters.</summary>
public sealed record LedgerConn(string Id, string Inbound, string Host, string ProcessPath, int SourcePort, long Upload, long Download, string Exit);

/// <summary>Where a connection's bytes are booked. Group is claude / tools / other.</summary>
public sealed record LedgerKey(string Group, string App);

public sealed class TrafficGroupBucket
{
    public long Upload { get; set; }
    public long Download { get; set; }
    public Dictionary<string, long[]> Apps { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, long[]> Hosts { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, long[]> Exits { get; set; } = new(StringComparer.Ordinal);
}

public sealed class TrafficDayFile
{
    public int Version { get; set; } = 1;
    public string Date { get; set; } = "";
    public Dictionary<string, TrafficGroupBucket> Groups { get; set; } = new(StringComparer.Ordinal);
}

public sealed record TrafficItem(string Name, long Upload, long Download);
public sealed record TrafficGroupView(string Id, string Title, long Upload, long Download,
    IReadOnlyList<TrafficItem> Apps, IReadOnlyList<TrafficItem> Hosts, IReadOnlyList<TrafficItem> Exits);
public sealed record TrafficDayTotal(string Date, long ClaudeUpload, long ClaudeDownload, long TotalUpload, long TotalDownload);
public sealed record TrafficView(bool Available, string? Note, IReadOnlyList<TrafficGroupView> Groups,
    IReadOnlyList<TrafficDayTotal>? Days = null, int RecordedDays = 0);

/// <summary>
/// Byte accounting for the connections Aegis already reads every round (port of the desktop
/// "流量检测器" tracker): per connection id the last upload/download counters are kept and only the
/// difference is booked. The first round after start only records a baseline, so bytes moved before
/// Aegis started are not counted; bytes moved after the last reading of a connection that then closes
/// (at most one round) are lost. Stored per local day under usage\traffic-YYYY-MM-DD.json.
/// </summary>
public sealed class TrafficLedger
{
    public const string Claude = "claude", Tools = "tools", Other = "other";
    public const int RetentionDays = 30;
    public const int MaxHosts = 200, MaxApps = 100, MaxExits = 50;
    public const string OtherHosts = "其他网址", OtherApps = "其他程序", OtherExits = "其他线路", NoHost = "（无域名）";
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = false, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private sealed class Tracked
    {
        public required LedgerKey Key;
        public required string Host;
        public required string Exit;
        public long Up, Down;
    }

    private readonly object _gate = new();
    private readonly string? _dir;
    private readonly Dictionary<string, Tracked> _conns = new(StringComparer.Ordinal);
    private readonly Dictionary<string, TrafficDayFile?> _pastCache = new(StringComparer.Ordinal);
    private TrafficDayFile _today;
    private bool _baselineDone;
    private bool _dirty;
    private DateTimeOffset _startedAt;

    public static string DefaultDir => Path.Combine(AuditLog.UserDataDir(), "usage");
    public string? LastSaveError { get; private set; }

    /// <param name="dir">null keeps everything in memory (tests).</param>
    public TrafficLedger(string? dir, DateTimeOffset now)
    {
        _dir = dir;
        _startedAt = now;
        _today = LoadDay(DayOf(now)) ?? new TrafficDayFile { Date = DayOf(now) };
        try { Prune(now); } catch { }
    }

    public static string DayOf(DateTimeOffset now) => now.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    public bool BaselineDone { get { lock (_gate) return _baselineDone; } }

    /// <summary>
    /// Book one snapshot. <paramref name="classify"/> is called once per new connection id and returns
    /// null for connections that are not counted (Aegis's own probe listener).
    /// </summary>
    public void Ingest(IReadOnlyList<LedgerConn> conns, DateTimeOffset now, Func<LedgerConn, LedgerKey?> classify)
    {
        lock (_gate)
        {
            RollDay(now);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var c in conns)
            {
                if (string.IsNullOrEmpty(c.Id) || !seen.Add(c.Id)) continue;
                var up = Math.Max(0, c.Upload); var down = Math.Max(0, c.Download);
                long du, dd;
                if (!_conns.TryGetValue(c.Id, out var t))
                {
                    LedgerKey? key;
                    try { key = classify(c); } catch { key = null; }
                    if (key is null) { _conns[c.Id] = new Tracked { Key = new("", ""), Host = "", Exit = "", Up = up, Down = down }; continue; }
                    t = new Tracked { Key = key, Host = HostKey(c.Host), Exit = string.IsNullOrWhiteSpace(c.Exit) ? "" : c.Exit.Trim() };
                    _conns[c.Id] = t;
                    (du, dd) = _baselineDone ? (up, down) : (0, 0);
                }
                else
                {
                    du = Math.Max(0, up - t.Up); dd = Math.Max(0, down - t.Down);
                }
                t.Up = up; t.Down = down;
                if (t.Key.Group.Length == 0 || (du == 0 && dd == 0)) continue;
                Book(_today, t, du, dd);
                _dirty = true;
            }
            foreach (var id in _conns.Keys.Where(id => !seen.Contains(id)).ToArray()) _conns.Remove(id);
            _baselineDone = true;
        }
    }

    private static string HostKey(string host)
    {
        var h = Aeg.Core.Monitor.TrafficHostTable.SafeHost(host);
        return h == "(ip only)" ? NoHost : h;
    }

    private static void Add(Dictionary<string, long[]> map, string key, string overflow, int max, long up, long down)
    {
        if (!map.ContainsKey(key) && map.Count >= max) key = overflow;
        if (!map.TryGetValue(key, out var v)) map[key] = v = new long[2];
        v[0] += up; v[1] += down;
    }

    private static void Book(TrafficDayFile day, Tracked t, long up, long down)
    {
        if (!day.Groups.TryGetValue(t.Key.Group, out var g)) day.Groups[t.Key.Group] = g = new TrafficGroupBucket();
        g.Upload += up; g.Download += down;
        Add(g.Apps, t.Key.App, OtherApps, MaxApps, up, down);
        // Ordinary apps' destinations are not Aegis's business: only totals per program are kept.
        if (t.Key.Group != Other) Add(g.Hosts, t.Host, OtherHosts, MaxHosts, up, down);
        if (t.Exit.Length > 0) Add(g.Exits, t.Exit, OtherExits, MaxExits, up, down);
    }

    private void RollDay(DateTimeOffset now)
    {
        var day = DayOf(now);
        if (day == _today.Date) return;
        SaveUnlocked();
        _pastCache.Clear();
        _today = LoadDay(day) ?? new TrafficDayFile { Date = day };
        try { Prune(now); } catch { }
    }

    private string? PathFor(string day) => _dir is null ? null : Path.Combine(_dir, "traffic-" + day + ".json");

    private TrafficDayFile? LoadDay(string day)
    {
        var path = PathFor(day);
        if (path is null || !File.Exists(path)) return null;
        try
        {
            var file = JsonSerializer.Deserialize<TrafficDayFile>(File.ReadAllText(path), Json);
            if (file is null || file.Date != day) return null;
            var clean = new TrafficDayFile { Date = day };
            foreach (var (name, g) in file.Groups ?? new())
            {
                if (name is not (Claude or Tools or Other) || g is null) continue;
                clean.Groups[name] = new TrafficGroupBucket
                {
                    Upload = Math.Max(0, g.Upload), Download = Math.Max(0, g.Download),
                    Apps = Clean(g.Apps, StringComparer.OrdinalIgnoreCase), Hosts = Clean(g.Hosts, StringComparer.OrdinalIgnoreCase), Exits = Clean(g.Exits, StringComparer.Ordinal)
                };
            }
            return clean;
        }
        catch { return null; }
    }

    private static Dictionary<string, long[]> Clean(Dictionary<string, long[]>? map, StringComparer comparer)
    {
        var result = new Dictionary<string, long[]>(comparer);
        if (map is null) return result;
        foreach (var (k, v) in map)
            if (!string.IsNullOrEmpty(k) && v is { Length: 2 }) result[k] = new[] { Math.Max(0, v[0]), Math.Max(0, v[1]) };
        return result;
    }

    private void Prune(DateTimeOffset now)
    {
        if (_dir is null || !Directory.Exists(_dir)) return;
        var cutoff = now.ToLocalTime().Date.AddDays(-(RetentionDays - 1));
        foreach (var file in Directory.EnumerateFiles(_dir, "traffic-*.json"))
        {
            var name = Path.GetFileNameWithoutExtension(file)["traffic-".Length..];
            if (DateTime.TryParseExact(name, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) && date < cutoff)
                try { File.Delete(file); } catch { }
        }
    }

    public void Save() { lock (_gate) SaveUnlocked(); }

    private void SaveUnlocked()
    {
        if (!_dirty || _dir is null) return;
        try
        {
            Directory.CreateDirectory(_dir);
            var path = PathFor(_today.Date)!;
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(_today, Json));
            File.Move(tmp, path, true);
            _dirty = false;
            LastSaveError = null;
        }
        catch (Exception ex) { LastSaveError = ex.GetType().Name; }
    }

    /// <summary>range: "today", "7d" (today plus 6 previous local days), or "30d" (today plus 29 previous local days).</summary>
    public TrafficView View(string range, DateTimeOffset now)
    {
        lock (_gate)
        {
            RollDay(now);
            var days = new List<TrafficDayFile> { _today };
            var dayMap = new Dictionary<string, TrafficDayFile>(StringComparer.Ordinal) { [_today.Date] = _today };
            var extraDays = range switch
            {
                "30d" => RetentionDays - 1,
                "7d" => 6,
                _ => 0
            };
            var today = now.ToLocalTime().Date;
            if (extraDays > 0)
            {
                for (var i = 1; i <= extraDays; i++)
                {
                    var day = today.AddDays(-i).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                    if (!_pastCache.TryGetValue(day, out var file)) _pastCache[day] = file = LoadDay(day);
                    if (file is not null)
                    {
                        days.Add(file);
                        dayMap[day] = file;
                    }
                }
            }
            var groups = new List<TrafficGroupView>();
            foreach (var (id, title) in new[] { (Claude, "Claude"), (Tools, "开发工具"), (Other, "其他应用") })
            {
                var merged = new TrafficGroupBucket();
                var any = false;
                foreach (var d in days)
                {
                    if (!d.Groups.TryGetValue(id, out var g)) continue;
                    any = true;
                    merged.Upload += g.Upload; merged.Download += g.Download;
                    Merge(merged.Apps, g.Apps); Merge(merged.Hosts, g.Hosts); Merge(merged.Exits, g.Exits);
                }
                if (!any) continue;
                groups.Add(new(id, title, merged.Upload, merged.Download, Top(merged.Apps, 8), Top(merged.Hosts, 10), Top(merged.Exits, 10)));
            }
            var dayTotals = new List<TrafficDayTotal>();
            if (extraDays > 0)
            {
                for (var i = extraDays; i >= 0; i--)
                {
                    var day = today.AddDays(-i).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                    if (dayMap.TryGetValue(day, out var df))
                    {
                        var cg = df.Groups.GetValueOrDefault(Claude);
                        long cu = cg?.Upload ?? 0, cd = cg?.Download ?? 0;
                        long tu = 0, td = 0;
                        foreach (var g in df.Groups.Values) { tu += g.Upload; td += g.Download; }
                        dayTotals.Add(new(day, cu, cd, tu, td));
                    }
                    else
                    {
                        dayTotals.Add(new(day, 0, 0, 0, 0));
                    }
                }
            }
            var recordedDays = days.Count(d => d.Groups.Values.Any(g => g.Upload > 0 || g.Download > 0));
            var started = !_baselineDone ? "正在开始统计…" : null;
            var note = started ?? (range == "today" && DayOf(_startedAt) == _today.Date ? "Aegis 启动前已有的连接不计入" : null);
            return new TrafficView(_baselineDone || groups.Count > 0, note, groups, dayTotals, recordedDays);
        }
    }

    private static void Merge(Dictionary<string, long[]> target, Dictionary<string, long[]> source)
    {
        foreach (var (k, v) in source)
        {
            if (!target.TryGetValue(k, out var t)) target[k] = t = new long[2];
            t[0] += v[0]; t[1] += v[1];
        }
    }

    private static IReadOnlyList<TrafficItem> Top(Dictionary<string, long[]> map, int count)
        => map.Where(kv => kv.Value[0] + kv.Value[1] > 0)
            .OrderByDescending(kv => kv.Value[0] + kv.Value[1]).ThenBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Take(count).Select(kv => new TrafficItem(kv.Key, kv.Value[0], kv.Value[1])).ToList();

    private static bool IsUnder(string path, string dir)
    {
        try { return Path.GetFullPath(path).StartsWith(Path.GetFullPath(dir).TrimEnd('\\') + '\\', StringComparison.OrdinalIgnoreCase); }
        catch { return false; }
    }

    /// <summary>Display name for a program: Claude's own apps get fixed names, others their file name.</summary>
    public static string AppName(string? path, IReadOnlyCollection<string> protectedExes)
    {
        if (string.IsNullOrWhiteSpace(path)) return "未知程序";
        var p = path.Replace('/', '\\');
        var file = Path.GetFileName(p);
        if (file.Equals("AegLauncher.exe", StringComparison.OrdinalIgnoreCase) || file.Equals("aeg.exe", StringComparison.OrdinalIgnoreCase)) return "Aegis";
        if (file.Equals("firefox.exe", StringComparison.OrdinalIgnoreCase) && IsUnder(p, Aeg.Core.Browser.BrowserManager.FirefoxDir)) return "专用浏览器";
        if (Aeg.Core.Monitor.TrafficWatch.IsClaude(p, protectedExes))
        {
            if (file.Equals("firefox.exe", StringComparison.OrdinalIgnoreCase)) return "专用浏览器";
            if (p.Contains(@"\WindowsApps\Claude_", StringComparison.OrdinalIgnoreCase) || p.Contains(@"\AnthropicClaude\", StringComparison.OrdinalIgnoreCase)) return "Claude Desktop";
            if (p.Contains(@"\claude-code\", StringComparison.OrdinalIgnoreCase) || p.Contains(@"\.local\bin\", StringComparison.OrdinalIgnoreCase)) return "Claude Code";
        }
        var name = Path.GetFileNameWithoutExtension(file);
        return name.Length == 0 ? "未知程序" : name;
    }
}
