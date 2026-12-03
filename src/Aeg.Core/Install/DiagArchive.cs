using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Aeg.Core.Install;

/// <summary>
/// 排障日志目录定位与脱敏打包归档：
/// - 启动器可读文本日志统一落在 <c>%LOCALAPPDATA%\AiEgressGuard\logs</c>；
/// - 打包时仅纳入脱敏求助信息、最近 3 天的 <c>logs\launcher-*.log</c> 与脱敏后的根目录 <c>YYYY-MM-DD.jsonl</c>，
///   绝不写入配置文件、签名盐值或节点密钥。
/// </summary>
public static class DiagArchive
{
    private static readonly JsonSerializerOptions JsonLineOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static string LauncherLogDir() => Path.Combine(AuditLog.UserDataDir(), "logs");

    public static string Build(string dataDir, string logsDir, string helpText, DateTime now, IEnumerable<string>? sensitiveNames = null)
    {
        var names = sensitiveNames?.Where(n => !string.IsNullOrWhiteSpace(n)).ToArray();
        Directory.CreateDirectory(logsDir);
        foreach (var stale in Directory.EnumerateFiles(logsDir, "aegis-diag-*.zip"))
        {
            try
            {
                var stem = Path.GetFileNameWithoutExtension(stale);
                if (stem.Length > 11)
                {
                    var parts = stem[11..].Split('-');
                    if (parts.Length >= 2 && DateTime.TryParseExact(parts[0] + "-" + parts[1],
                        "yyyyMMdd-HHmmss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var ts)
                        && ts.Date < now.Date.AddDays(-13))
                        File.Delete(stale);
                }
            }
            catch { }
        }

        var stemName = $"aegis-diag-{now:yyyyMMdd-HHmmss}";
        // W61 #11：使用随机独占临时文件名并延后解决目标名冲突，消除 TOCTOU/预创建竞争。
        var tmpPath = Path.Combine(logsDir, $".aegis-diag-{Guid.NewGuid():N}.tmp");
        try
        {
            var cutoff = now.Date.AddDays(-2);
            var upper = now.Date.AddDays(1);
            var utf8Bom = new UTF8Encoding(true);
            var utf8NoBom = new UTF8Encoding(false);
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
            {
                var helpEntry = archive.CreateEntry("help-info.txt", CompressionLevel.Optimal);
                using (var writer = new StreamWriter(helpEntry.Open(), utf8Bom))
                    writer.Write(HelpInfo.Scrub(helpText, names));

                if (Directory.Exists(logsDir))
                {
                    foreach (var logFile in Directory.EnumerateFiles(logsDir, "launcher-*.log").OrderBy(f => f, StringComparer.Ordinal))
                    {
                        var name = Path.GetFileNameWithoutExtension(logFile);
                        if (name.Length < 17 || !DateTime.TryParseExact(name[9..], "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day))
                            continue;
                        if (day.Date < cutoff || day.Date > upper) continue;
                        string raw;
                        using (var src = new FileStream(logFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                        using (var reader = new StreamReader(src, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
                            raw = reader.ReadToEnd();
                        var entry = archive.CreateEntry("logs/" + Path.GetFileName(logFile), CompressionLevel.Optimal);
                        using var writer = new StreamWriter(entry.Open(), utf8Bom);
                        writer.Write(HelpInfo.Scrub(raw, names));
                    }
                }

                if (Directory.Exists(dataDir))
                {
                    foreach (var jsonlFile in Directory.EnumerateFiles(dataDir, "????-??-??.jsonl").OrderBy(f => f, StringComparer.Ordinal))
                    {
                        var stem = Path.GetFileNameWithoutExtension(jsonlFile);
                        if (!DateTime.TryParseExact(stem, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day))
                            continue;
                        if (day.Date < cutoff || day.Date > upper) continue;
                        var sanitized = SanitizeJsonl(jsonlFile, names);
                        var entry = archive.CreateEntry(Path.GetFileName(jsonlFile), CompressionLevel.Optimal);
                        using var writer = new StreamWriter(entry.Open(), utf8NoBom);
                        writer.Write(sanitized);
                    }
                }
            }

            for (var i = 1; ; i++)
            {
                var zipPath = i == 1
                    ? Path.Combine(logsDir, stemName + ".zip")
                    : Path.Combine(logsDir, $"{stemName}-{i}.zip");
                try
                {
                    File.Move(tmpPath, zipPath, overwrite: false);
                    return zipPath;
                }
                catch (IOException) when (File.Exists(zipPath) && i < 100)
                {
                }
            }
        }
        catch
        {
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
            throw;
        }
    }

    private static string SanitizeJsonl(string jsonlFile, IReadOnlyList<string>? sensitiveNames)
    {
        var sb = new StringBuilder();
        var skipped = 0;
        using (var src = new FileStream(jsonlFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        using (var reader = new StreamReader(src, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
        {
            while (reader.ReadLine() is { } line)
            {
                var trimmed = line.Trim();
                if (trimmed.Length == 0) continue;
                try
                {
                    var node = JsonNode.Parse(trimmed);
                    if (node is null) { skipped++; continue; }
                    var scrubbed = ScrubJsonNode(node, sensitiveNames);
                    sb.AppendLine(scrubbed.ToJsonString(JsonLineOptions));
                }
                catch (JsonException)
                {
                    skipped++;
                }
            }
        }
        if (skipped > 0)
            sb.AppendLine(JsonSerializer.Serialize(new Dictionary<string, int> { ["_truncatedLinesSkipped"] = skipped }));
        return sb.ToString();
    }

    private static JsonNode ScrubJsonNode(JsonNode node, IReadOnlyList<string>? sensitiveNames)
    {
        if (node is JsonObject obj)
        {
            foreach (var prop in obj.ToList())
            {
                if (prop.Key.Equals("host", StringComparison.OrdinalIgnoreCase)
                    || prop.Key.Equals("machine", StringComparison.OrdinalIgnoreCase))
                {
                    obj.Remove(prop.Key);
                    continue;
                }
                if (prop.Value is not null)
                    obj[prop.Key] = ScrubJsonNode(prop.Value, sensitiveNames);
            }
            return obj;
        }
        if (node is JsonArray arr)
        {
            for (var i = 0; i < arr.Count; i++)
            {
                if (arr[i] is { } item)
                    arr[i] = ScrubJsonNode(item, sensitiveNames);
            }
            return arr;
        }
        if (node is JsonValue val && val.TryGetValue<string>(out var text))
            return JsonValue.Create(HelpInfo.Scrub(text, sensitiveNames))!;
        return node;
    }
}
