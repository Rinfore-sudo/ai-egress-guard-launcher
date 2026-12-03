using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Aeg.Core.Usage;

/// <param name="Cost">USD at published API prices (see ModelPricing); covers only the priced models.</param>
/// <param name="CostComplete">False when some usage belongs to a model without a published price here.</param>
public sealed record TokenCounts(long Input, long Output, long CacheCreate, long CacheRead, long Messages, decimal Cost = 0, bool CostComplete = true);
public sealed record TokenModelView(string Model, long Input, long Output, long CacheCreate, long CacheRead, long Messages, decimal? Cost = null);
public sealed record TokenDayView(string Date, long Input, long Output, long CacheCreate, long CacheRead, decimal Cost = 0);
public sealed record TokenView(bool Available, string? Reason, TokenCounts Totals, IReadOnlyList<TokenModelView> Models, IReadOnlyList<TokenDayView> Days, string PricingAsOf = ModelPricing.AsOf);

/// <summary>
/// Claude Code token usage from the session logs Claude Code itself writes on this computer
/// (&lt;config&gt;\projects\**\*.jsonl). Only assistant entries are looked at and only their usage,
/// model, id and timestamp fields are taken; message content is never kept, logged or sent anywhere.
/// Entries are de-duplicated by message id + request id (resumed sessions copy earlier entries
/// into the new file). Files are read incrementally from the last complete line.
/// </summary>
public sealed class ClaudeCodeUsage
{
    public const int WindowDays = 30;
    private static readonly byte[] UsageMarker = Encoding.ASCII.GetBytes("\"usage\"");
    private static readonly byte[] AssistantMarker = Encoding.ASCII.GetBytes("\"assistant\"");

    private sealed class FileState { public long Offset; public long Length; }
    private sealed class Acc { public long Input, Output, CacheCreate, CacheRead, Messages; public decimal Cost; public bool Priced = true; }

    private readonly object _gate = new();
    private readonly Func<IReadOnlyList<string>> _roots;
    private readonly Dictionary<string, FileState> _files = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    private readonly Dictionary<(string Day, string Model), Acc> _acc = new();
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
            var oldest = now.ToLocalTime().Date.AddDays(-WindowDays);
            foreach (var root in _roots())
            {
                IEnumerable<string> files;
                try { if (!Directory.Exists(root)) continue; _rootFound = true; files = Directory.EnumerateFiles(root, "*.jsonl", SearchOption.AllDirectories).ToList(); }
                catch { continue; }
                foreach (var file in files)
                {
                    try
                    {
                        var info = new FileInfo(file);
                        if (info.LastWriteTime < oldest) continue;
                        ReadFile(file, info.Length);
                    }
                    catch { }
                }
            }
        }
    }

    private void ReadFile(string path, long length)
    {
        if (!_files.TryGetValue(path, out var state)) _files[path] = state = new FileState();
        if (length < state.Offset) state.Offset = 0;    // rewritten: re-read, the id set prevents double counting
        if (length == state.Offset) { state.Length = length; return; }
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
                ProcessLine(line);
                pending.SetLength(0);
                start = i + 1;
                lineStart = position + i + 1;
            }
            if (start < read) pending.Write(buffer, start, read - start);
            position += read;
        }
        // An unterminated last line may still be being written: read it again next time.
        state.Offset = lineStart;
        state.Length = length;
    }

    internal void ProcessLine(ReadOnlySpan<byte> line)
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
            acc.Input += input;
            acc.Output += output;
            acc.CacheCreate += create;
            acc.CacheRead += cacheRead;
            acc.Messages++;
            // Cache writes cost 1.25x (5 minutes) or 2x (1 hour); logs without the split are counted as 5 minutes.
            long write1h = 0;
            if (usage.TryGetProperty("cache_creation", out var split) && split.ValueKind == JsonValueKind.Object)
                write1h = Math.Min(create, Num(split, "ephemeral_1h_input_tokens"));
            if (ModelPricing.Cost(model, input, output, create - write1h, write1h, cacheRead, Str(usage, "speed"), Str(usage, "inference_geo")) is { } usd) acc.Cost += usd;
            else acc.Priced = false;
        }
        catch (JsonException) { }
    }

    private static string Str(JsonElement e, string key) => e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
    private static long Num(JsonElement e, string key) => e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) && n > 0 ? n : 0;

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
            var days = Enumerable.Range(0, spanDays).Select(i => today.AddDays(-i).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)).ToHashSet();
            var rows = _acc.Where(kv => days.Contains(kv.Key.Day)).ToList();
            var models = rows.GroupBy(kv => kv.Key.Model)
                .Select(g => new TokenModelView(g.Key, g.Sum(x => x.Value.Input), g.Sum(x => x.Value.Output), g.Sum(x => x.Value.CacheCreate), g.Sum(x => x.Value.CacheRead), g.Sum(x => x.Value.Messages),
                    g.All(x => x.Value.Priced) ? decimal.Round(g.Sum(x => x.Value.Cost), 4) : null))
                .OrderByDescending(m => m.Input + m.Output + m.CacheCreate + m.CacheRead).ThenBy(m => m.Model, StringComparer.Ordinal).ToList();
            var totals = new TokenCounts(models.Sum(m => m.Input), models.Sum(m => m.Output), models.Sum(m => m.CacheCreate), models.Sum(m => m.CacheRead), models.Sum(m => m.Messages),
                decimal.Round(rows.Sum(kv => kv.Value.Cost), 4), rows.All(kv => kv.Value.Priced));
            var dayViews = spanDays > 1
                ? days.OrderBy(d => d, StringComparer.Ordinal).Select(d =>
                {
                    var r = rows.Where(kv => kv.Key.Day == d).ToList();
                    return new TokenDayView(d, r.Sum(x => x.Value.Input), r.Sum(x => x.Value.Output), r.Sum(x => x.Value.CacheCreate), r.Sum(x => x.Value.CacheRead), decimal.Round(r.Sum(x => x.Value.Cost), 4));
                }).ToList()
                : new List<TokenDayView>();
            var any = _rootFound;
            var reason = !any ? "这台电脑上还没有 Claude Code 的使用记录"
                : models.Count == 0 ? (range == "30d" ? "近 30 天没有使用 Claude Code" : range == "7d" ? "近 7 天没有使用 Claude Code" : "今天还没有使用 Claude Code")
                : null;
            return new TokenView(models.Count > 0, reason, totals, models, dayViews);
        }
    }
}
