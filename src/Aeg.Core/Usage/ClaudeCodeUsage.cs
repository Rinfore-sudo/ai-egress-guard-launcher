using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Aeg.Core.Usage;

/// <param name="Cost">USD at published API prices (see ModelPricing); covers only the priced models.</param>
/// <param name="CostComplete">False when some usage belongs to a model without a published price here.</param>
public sealed record TokenCounts(long Input, long Output, long CacheCreate, long CacheRead, long Messages, decimal Cost = 0, bool CostComplete = true);
public sealed record TokenModelView(string Model, long Input, long Output, long CacheCreate, long CacheRead, long Messages, decimal? Cost = null);
public sealed record TokenDayView(string Date, long Input, long Output, long CacheCreate, long CacheRead, decimal Cost = 0);
public sealed record TokenProjectView(string Name, TokenCounts Totals);
public sealed record TokenRollingView(DateTimeOffset From, DateTimeOffset To, TokenCounts Totals, bool Incomplete);
public sealed record TokenView(bool Available, string? Reason, TokenCounts Totals, IReadOnlyList<TokenModelView> Models, IReadOnlyList<TokenDayView> Days, string PricingAsOf = ModelPricing.AsOf)
{
    public IReadOnlyList<TokenProjectView> Projects { get; init; } = [];
    public TokenRollingView? RollingFiveHours { get; init; }
    public IReadOnlyList<TokenDayView> ActivityDays { get; init; } = [];
}

/// <summary>
/// Claude Code token usage from the session logs Claude Code itself writes on this computer
/// (&lt;config&gt;\projects\**\*.jsonl). Only assistant entries are looked at and only their usage,
/// model, id, timestamp and working directory fields are taken; message content is never kept, logged or sent anywhere.
/// Entries are de-duplicated by message id + request id (resumed sessions copy earlier entries
/// into the new file). Files are read incrementally from the last complete line.
/// </summary>
public sealed class ClaudeCodeUsage
{
    public const int WindowDays = 30;
    private const int MaxProjects = 128, MaxRollingInstants = 32_768;
    private const string UnknownProject = "未识别", OtherProjects = "其他项目";
    private static readonly TimeSpan FiveHours = TimeSpan.FromHours(5);
    private static readonly byte[] UsageMarker = Encoding.ASCII.GetBytes("\"usage\"");
    private static readonly byte[] AssistantMarker = Encoding.ASCII.GetBytes("\"assistant\"");

    private sealed class FileState { public long Offset; }
    private sealed class Acc
    {
        public long Input, Output, CacheCreate, CacheRead, Messages;
        public decimal Cost;
        public bool Priced = true;

        public void Add(long input, long output, long create, long read, decimal? cost)
        {
            Input += input; Output += output; CacheCreate += create; CacheRead += read;
            Messages++;
            if (cost is { } usd) Cost += usd;
            else Priced = false;
        }

        public void Merge(Acc other)
        {
            Input += other.Input; Output += other.Output; CacheCreate += other.CacheCreate; CacheRead += other.CacheRead;
            Messages += other.Messages; Cost += other.Cost; Priced &= other.Priced;
        }

        public TokenCounts ToCounts() => new(Input, Output, CacheCreate, CacheRead, Messages, decimal.Round(Cost, 4), Priced);
    }

    private sealed class ProjectUsage(string name)
    {
        public string Name { get; } = name;
        public Dictionary<string, Acc> Days { get; } = new(StringComparer.Ordinal);
    }

    private readonly record struct AnalyticsWindow(long FromUtc, long KeepUntilUtc, string FirstDay, string LastDay);

    private readonly object _gate = new();
    private readonly Func<IReadOnlyList<string>> _roots;
    private readonly Dictionary<string, FileState> _files = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    private readonly Dictionary<(string Day, string Model), Acc> _acc = new();
    private readonly Dictionary<string, ProjectUsage> _projects = new(StringComparer.OrdinalIgnoreCase);
    private readonly ProjectUsage _unknownProjects = new(UnknownProject);
    private readonly ProjectUsage _otherProjects = new(OtherProjects);
    // 按 UTC 瞬间索引，不要求读取顺序；同一瞬间的多条消息只占一个聚合槽。
    private readonly SortedDictionary<long, Acc> _rolling = new();
    private long _rollingFirstMissing = long.MaxValue, _rollingLastMissing = -1;
    private bool _rollingReadFailure;
    private DateTimeOffset _lastRefresh = DateTimeOffset.MinValue;
    private bool _rootFound;

    public ClaudeCodeUsage(Func<IReadOnlyList<string>>? roots = null) => _roots = roots ?? DefaultRoots;

    /// <summary>CLAUDE_CONFIG_DIR (comma separated) wins; otherwise ~\.claude and ~\.config\claude.</summary>
    public static IReadOnlyList<string> DefaultRoots()
    {
        var env = Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR");
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var bases = !string.IsNullOrWhiteSpace(env)
            ? env.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            : new[] { Path.Combine(home, ".claude"), Path.Combine(home, ".config", "claude") };
        return bases.Select(b => Path.Combine(b, "projects")).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public void Refresh(DateTimeOffset now, bool force = false)
    {
        lock (_gate)
        {
            if (!force && now - _lastRefresh < TimeSpan.FromSeconds(10)) return;
            _lastRefresh = now;
            var analytics = AnalyticsAt(now);
            PruneAnalytics(analytics);
            _rollingReadFailure = false;
            var oldest = now.ToLocalTime().Date.AddDays(-WindowDays);
            foreach (var root in _roots())
            {
                IEnumerable<string> files;
                try { if (!Directory.Exists(root)) continue; _rootFound = true; files = Directory.EnumerateFiles(root, "*.jsonl", SearchOption.AllDirectories).ToList(); }
                catch { _rollingReadFailure = true; continue; }
                foreach (var file in files)
                {
                    try
                    {
                        var info = new FileInfo(file);
                        if (info.LastWriteTime < oldest) continue;
                        ReadFile(info, analytics);
                    }
                    catch { _rollingReadFailure = true; }
                }
            }
        }
    }

    private void ReadFile(FileInfo info, AnalyticsWindow analytics)
    {
        var path = info.FullName;
        var length = info.Length;
        if (!_files.TryGetValue(path, out var state)) _files[path] = state = new FileState();
        // 文件缩短时从头续扫；现有消息 ID 去重规则不变。
        if (length < state.Offset) state.Offset = 0;
        if (length == state.Offset) return;
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
        stream.Seek(state.Offset, SeekOrigin.Begin);
        var buffer = new byte[1 << 20];
        var pending = new MemoryStream();
        var lineStart = state.Offset;
        long position = state.Offset;
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            var start = 0;
            for (var i = 0; i < read; i++)
            {
                if (buffer[i] != (byte)'\n') continue;
                ReadOnlySpan<byte> line;
                if (pending.Length > 0) { pending.Write(buffer, start, i - start); line = pending.GetBuffer().AsSpan(0, (int)pending.Length); }
                else line = buffer.AsSpan(start, i - start);
                ProcessLine(line, analytics);
                pending.SetLength(0);
                start = i + 1;
                lineStart = position + i + 1;
            }
            if (start < read) pending.Write(buffer, start, read - start);
            position += read;
        }
        // An unterminated last line may still be being written: read it again next time.
        state.Offset = lineStart;
    }

    internal void ProcessLine(ReadOnlySpan<byte> line)
        => ProcessLine(line, AnalyticsAt(_lastRefresh == DateTimeOffset.MinValue ? DateTimeOffset.UtcNow : _lastRefresh));

    private void ProcessLine(ReadOnlySpan<byte> line, AnalyticsWindow analytics)
    {
        if (line.IndexOf(UsageMarker) < 0 || line.IndexOf(AssistantMarker) < 0) return;
        try
        {
            var reader = new Utf8JsonReader(line, new JsonReaderOptions { MaxDepth = 256 });
            using var doc = JsonDocument.ParseValue(ref reader);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || Str(root, "type") != "assistant") return;
            if (!root.TryGetProperty("message", out var message) || message.ValueKind != JsonValueKind.Object) return;
            if (!message.TryGetProperty("usage", out var usage) || usage.ValueKind != JsonValueKind.Object) return;
            var model = Str(message, "model");
            if (string.IsNullOrWhiteSpace(model) || model == "<synthetic>") return;
            if (!DateTimeOffset.TryParse(Str(root, "timestamp"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)) return;
            var id = Str(message, "id"); var request = Str(root, "requestId");
            if (id.Length > 0 && request.Length > 0 && !_seen.Add(id + ":" + request)) return;
            var day = at.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            if (!_acc.TryGetValue((day, model), out var acc)) _acc[(day, model)] = acc = new Acc();
            long input = Num(usage, "input_tokens"), output = Num(usage, "output_tokens"), create = Num(usage, "cache_creation_input_tokens"), cacheRead = Num(usage, "cache_read_input_tokens");
            var cost = EstimateCost(model, usage, input, output, create, cacheRead);
            acc.Add(input, output, create, cacheRead, cost);

            if (StringComparer.Ordinal.Compare(day, analytics.FirstDay) >= 0 && StringComparer.Ordinal.Compare(day, analytics.LastDay) <= 0)
            {
                var project = ProjectFor(Str(root, "cwd"));
                if (!project.Days.TryGetValue(day, out var projectDay)) project.Days[day] = projectDay = new Acc();
                projectDay.Add(input, output, create, cacheRead, cost);
            }

            var ticks = at.UtcTicks;
            if (ticks <= analytics.FromUtc) return;
            if (ticks > analytics.KeepUntilUtc)
            {
                MarkRollingMissing(ticks);
                return;
            }
            if (!_rolling.TryGetValue(ticks, out var instant))
            {
                if (_rolling.Count == MaxRollingInstants) { MarkRollingMissing(ticks); return; }
                _rolling[ticks] = instant = new Acc();
            }
            instant.Add(input, output, create, cacheRead, cost);
        }
        catch (JsonException) { }
    }

    private static string Str(JsonElement e, string key) => e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
    private static long Num(JsonElement e, string key) => e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) && n > 0 ? n : 0;

    internal static decimal? EstimateCost(string? model, JsonElement usage)
    {
        long input = Num(usage, "input_tokens"), output = Num(usage, "output_tokens"),
            create = Num(usage, "cache_creation_input_tokens"), cacheRead = Num(usage, "cache_read_input_tokens");
        // 会话浏览不把异常的大值当成有效的费用估算。
        if (Math.Max(Math.Max(input, output), Math.Max(create, cacheRead)) > 1_000_000_000) return null;
        return EstimateCost(model, usage, input, output, create, cacheRead);
    }

    private static decimal? EstimateCost(string? model, JsonElement usage, long input, long output, long create, long cacheRead)
    {
        // 日志未给出缓存写入拆分时，按 5 分钟计算。
        long write1h = 0;
        if (usage.TryGetProperty("cache_creation", out var split) && split.ValueKind == JsonValueKind.Object)
            write1h = Math.Min(create, Num(split, "ephemeral_1h_input_tokens"));
        return ModelPricing.Cost(model, input, output, create - write1h, write1h, cacheRead, Str(usage, "speed"), Str(usage, "inference_geo"));
    }

    private static AnalyticsWindow AnalyticsAt(DateTimeOffset now)
    {
        var day = now.ToLocalTime().Date;
        return new(Math.Max(0, now.UtcTicks - FiveHours.Ticks), Math.Min(DateTime.MaxValue.Ticks, now.UtcTicks + FiveHours.Ticks),
            DayString(day.AddDays(-WindowDays)), DayString(day.AddDays(1)));
    }

    private static string DayString(DateTime day) => day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private void PruneAnalytics(AnalyticsWindow window)
    {
        while (_rolling.Count > 0)
        {
            var oldest = _rolling.First().Key;
            if (oldest > window.FromUtc) break;
            _rolling.Remove(oldest);
        }
        if (_rollingLastMissing <= window.FromUtc)
        {
            _rollingFirstMissing = long.MaxValue;
            _rollingLastMissing = -1;
        }

        void PruneDays(ProjectUsage project)
        {
            foreach (var expired in project.Days.Keys.Where(day => StringComparer.Ordinal.Compare(day, window.FirstDay) < 0
                || StringComparer.Ordinal.Compare(day, window.LastDay) > 0).ToArray())
                project.Days.Remove(expired);
        }
        foreach (var (key, project) in _projects.ToArray())
        {
            PruneDays(project);
            if (project.Days.Count == 0) _projects.Remove(key);
        }
        PruneDays(_unknownProjects);
        PruneDays(_otherProjects);
    }

    private void MarkRollingMissing(long ticks)
    {
        _rollingFirstMissing = Math.Min(_rollingFirstMissing, ticks);
        _rollingLastMissing = Math.Max(_rollingLastMissing, ticks);
    }

    private ProjectUsage ProjectFor(string cwd)
    {
        // 路径只作本地分组键，不访问目录；输出只显示短名称。
        if (cwd.Length is 0 or > 4096 || !Path.IsPathFullyQualified(cwd)) return _unknownProjects;
        try
        {
            var path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(cwd));
            if (_projects.TryGetValue(path, out var known)) return known;
            var leaf = Path.GetFileName(path);
            var shortName = new string(leaf.Take(48).Select(c => char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format ? ' ' : c).ToArray()).TrimEnd();
            if (shortName.Length > 0 && char.IsHighSurrogate(shortName[^1])) shortName = shortName[..^1];
            if (string.IsNullOrWhiteSpace(shortName)) return _unknownProjects;
            if (_projects.Count >= MaxProjects) return _otherProjects;

            var name = shortName;
            var suffix = 2;
            while (name is UnknownProject or OtherProjects || _projects.Values.Any(project => project.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
                name = shortName + "（" + (suffix++).ToString(CultureInfo.InvariantCulture) + "）";
            return _projects[path] = new ProjectUsage(name);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException) { return _unknownProjects; }
    }

    private IReadOnlyList<TokenProjectView> ProjectViews(IReadOnlySet<string> days)
    {
        var views = new List<TokenProjectView>();
        foreach (var project in _projects.Values.Append(_unknownProjects).Append(_otherProjects))
        {
            var sum = new Acc();
            foreach (var (day, usage) in project.Days)
                if (days.Contains(day)) sum.Merge(usage);
            if (sum.Messages > 0) views.Add(new(project.Name, sum.ToCounts()));
        }
        return views.OrderByDescending(p => (decimal)p.Totals.Input + p.Totals.Output + p.Totals.CacheCreate + p.Totals.CacheRead)
            .ThenBy(p => p.Name, StringComparer.Ordinal).ToArray();
    }

    private TokenRollingView RollingView(DateTimeOffset now)
    {
        var to = now.ToUniversalTime();
        var from = new DateTimeOffset(Math.Max(0, to.UtcTicks - FiveHours.Ticks), TimeSpan.Zero);
        var sum = new Acc();
        foreach (var (ticks, value) in _rolling)
        {
            if (ticks > to.UtcTicks) break;
            if (ticks > from.UtcTicks) sum.Merge(value);
        }
        return new(from, to, sum.ToCounts(),
            _rollingReadFailure || (_rollingFirstMissing <= to.UtcTicks && _rollingLastMissing > from.UtcTicks));
    }

    /// <summary>range: "today", "7d", or "30d".</summary>
    public TokenView View(string range, DateTimeOffset now)
    {
        lock (_gate)
        {
            var today = now.ToLocalTime().Date;
            var spanDays = range switch
            {
                "30d" => WindowDays,
                "7d" => 7,
                _ => 1
            };
            var activityDates = Enumerable.Range(0, WindowDays).Select(i => DayString(today.AddDays(i - (WindowDays - 1)))).ToArray();
            var days = activityDates.TakeLast(spanDays).ToHashSet(StringComparer.Ordinal);
            var cutoff = activityDates[0];
            var latest = activityDates[^1];
            var activity = new Dictionary<string, Acc>(StringComparer.Ordinal);
            var rows = new List<KeyValuePair<(string Day, string Model), Acc>>();
            foreach (var row in _acc)
            {
                var day = row.Key.Day;
                if (StringComparer.Ordinal.Compare(day, cutoff) < 0 || StringComparer.Ordinal.Compare(day, latest) > 0) continue;
                if (!activity.TryGetValue(day, out var dayAcc)) activity[day] = dayAcc = new Acc();
                dayAcc.Merge(row.Value);
                if (days.Contains(day)) rows.Add(row);
            }
            var models = rows.GroupBy(kv => kv.Key.Model)
                .Select(g => new TokenModelView(g.Key, g.Sum(x => x.Value.Input), g.Sum(x => x.Value.Output), g.Sum(x => x.Value.CacheCreate), g.Sum(x => x.Value.CacheRead), g.Sum(x => x.Value.Messages),
                    g.All(x => x.Value.Priced) ? decimal.Round(g.Sum(x => x.Value.Cost), 4) : null))
                .OrderByDescending(m => m.Input + m.Output + m.CacheCreate + m.CacheRead).ThenBy(m => m.Model, StringComparer.Ordinal).ToList();
            var totals = new TokenCounts(models.Sum(m => m.Input), models.Sum(m => m.Output), models.Sum(m => m.CacheCreate), models.Sum(m => m.CacheRead), models.Sum(m => m.Messages),
                decimal.Round(rows.Sum(kv => kv.Value.Cost), 4), rows.All(kv => kv.Value.Priced));
            // 热力图固定显示过去 30 个本地自然日，含无活动日期，与所选统计范围无关。
            var activityDays = activityDates.Select(date => activity.TryGetValue(date, out var a)
                ? new TokenDayView(date, a.Input, a.Output, a.CacheCreate, a.CacheRead, decimal.Round(a.Cost, 4)) : new(date, 0, 0, 0, 0)).ToArray();
            TokenDayView[] dayViews = spanDays > 1 ? activityDays.TakeLast(spanDays).ToArray() : [];
            var any = _rootFound;
            var reason = !any ? "这台电脑上还没有 Claude Code 的使用记录"
                : models.Count == 0 ? (range == "30d" ? "近 30 天没有使用 Claude Code" : range == "7d" ? "近 7 天没有使用 Claude Code" : "今天还没有使用 Claude Code")
                : null;
            return new TokenView(models.Count > 0, reason, totals, models, dayViews)
            {
                Projects = ProjectViews(days),
                RollingFiveHours = RollingView(now),
                ActivityDays = activityDays
            };
        }
    }
}
