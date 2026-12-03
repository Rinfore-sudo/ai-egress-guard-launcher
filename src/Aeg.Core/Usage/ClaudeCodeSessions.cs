using System.Buffers;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aeg.Core.Win;

namespace Aeg.Core.Usage;

public sealed record CodeSessionsView(IReadOnlyList<CodeProjectView> Projects, string? Reason);
public sealed record CodeProjectView(string Key, string Name, IReadOnlyList<CodeSessionView> Sessions);
public sealed record CodeSessionView(string Key, string Title, DateTimeOffset UpdatedAt, int Messages, decimal? EstimatedCost);
public sealed record CodeTranscriptView(string Key, IReadOnlyList<CodeTranscriptItem> Messages, string? Reason);
public sealed record CodeTranscriptItem(string Role, string Text);
public sealed record CodeSessionLaunch(string WorkingDirectory, Guid? SessionId);

public sealed class ClaudeCodeSessions
{
    private const int MaxRoots = 4, MaxBuckets = 128, MaxEntries = 2048, MaxSessions = 48, MaxProjects = 12, PerProject = 6;
    private const int SampleBytes = 384 * 1024, MaxTranscriptRows = 40, MaxTranscriptChars = 24 * 1024;
    private static readonly TimeSpan CatalogTime = TimeSpan.FromMilliseconds(1400);
    private static readonly TimeSpan DetailTime = TimeSpan.FromMilliseconds(650);
    private static readonly JsonDocumentOptions JsonLimits = new() { MaxDepth = 96 };
    private static readonly EnumerationOptions LocalShallow = new()
    {
        RecurseSubdirectories = false,
        IgnoreInaccessible = true,
        AttributesToSkip = FileAttributes.ReparsePoint
    };

    private sealed record Candidate(string Root, string Path, Guid Id, DateTimeOffset Modified);
    private sealed record Target(Candidate File, string Directory, bool Resume);
    private sealed record ScanResult(string Directory, string? Title, DateTimeOffset Updated, int Messages,
        decimal? Cost, IReadOnlyList<CodeTranscriptItem> Transcript, bool Partial);

    private readonly Func<IReadOnlyList<string>> _roots;
    private readonly Func<string?> _launchRoot;
    private readonly object _gate = new();
    private Dictionary<string, Target> _targets = new(StringComparer.Ordinal);

    public ClaudeCodeSessions() : this(ClaudeCodeUsage.DefaultRoots, DefaultLaunchRoot) { }

    internal ClaudeCodeSessions(Func<IReadOnlyList<string>> roots) : this(roots, () => roots().FirstOrDefault()) { }

    private ClaudeCodeSessions(Func<IReadOnlyList<string>> roots, Func<string?> launchRoot)
    {
        _roots = roots;
        _launchRoot = launchRoot;
    }

    private static string? DefaultLaunchRoot()
    {
        var configured = Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR");
        if (string.IsNullOrWhiteSpace(configured))
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude", "projects");
        // CLI 只有一个配置目录；用量扫描支持的逗号列表并不决定续聊位置。
        return configured.Contains(',') ? null : Path.Combine(configured, "projects");
    }

    public CodeSessionsView ReadRecent()
    {
        lock (_gate)
        {
            var watch = Stopwatch.StartNew();
            var now = DateTimeOffset.UtcNow;
            var candidates = FindCandidates(watch, out var partial);
            var projects = new Dictionary<string, CodeProjectView>(StringComparer.OrdinalIgnoreCase);
            var targets = new Dictionary<string, Target>(StringComparer.Ordinal);
            var sampled = 0;
            foreach (var file in candidates.OrderByDescending(file => file.Modified))
            {
                if (++sampled > MaxSessions || watch.Elapsed >= CatalogTime) { partial = true; break; }
                var info = Scan(file, null, false, watch, CatalogTime, now);
                if (info is null) continue;
                partial |= info.Partial;
                if (!projects.TryGetValue(info.Directory, out var project))
                {
                    if (projects.Count == MaxProjects) { partial = true; continue; }
                    var projectKey = NewKey("p-");
                    targets.Add(projectKey, new(file, info.Directory, false));
                    projects.Add(info.Directory, project = new(projectKey, ProjectName(info.Directory), new List<CodeSessionView>()));
                }
                var sessions = (List<CodeSessionView>)project.Sessions;
                if (sessions.Count == PerProject) { partial = true; continue; }
                var sessionKey = NewKey("s-");
                targets.Add(sessionKey, new(file, info.Directory, true));
                sessions.Add(new(sessionKey, info.Title ?? "Claude Code 会话", info.Updated, info.Messages, info.Cost));
            }
            _targets = targets;
            return new(projects.Values.Select(p => p with { Sessions = p.Sessions.OrderByDescending(s => s.UpdatedAt).ToArray() })
                .OrderByDescending(p => p.Sessions[0].UpdatedAt).ToArray(), projects.Count == 0
                ? "没有可验证的本地 Claude Code 会话"
                : partial ? "仅显示已扫描的近期记录；长会话按读取片段统计，费用不全时省略。" : null);
        }
    }

    public CodeTranscriptView ReadTranscript(string key)
    {
        if (!ValidKey(key)) return new("", [], "会话已失效，请刷新列表");
        var target = Lookup(key);
        if (target is not { Resume: true }) return new(key, [], "会话已失效，请刷新列表");
        var info = ReadAgain(target, true);
        if (info is null || !IsCurrent(key, target)) return new(key, [], "会话已变化，请刷新列表");
        return new(key, info.Transcript, info.Partial ? "仅显示最近的部分对话文本。" : null);
    }

    public CodeSessionLaunch? ResolveLaunch(string key)
    {
        var target = Lookup(key);
        if (target is null || (target.Resume && !CanResume(target.File))
            || ReadAgain(target, false) is null || !IsCurrent(key, target)) return null;
        return new(target.Directory, target.Resume ? target.File.Id : null);
    }

    private bool CanResume(Candidate file)
    {
        // 只在 CLI 实际使用的根中续聊。同一 UUID 如落在多个项目桶，不能安全决定。
        var watch = Stopwatch.StartNew();
        try
        {
            if (_launchRoot() is not { } rawRoot || !string.Equals(SafePath(rawRoot, true), file.Root, StringComparison.OrdinalIgnoreCase))
                return false;
            int checkedBuckets = 0, matches = 0;
            foreach (var bucket in Directory.EnumerateDirectories(file.Root))
            {
                if (++checkedBuckets > MaxBuckets || watch.Elapsed >= DetailTime || SafePath(bucket, true) is null) return false;
                var path = Path.Combine(bucket, Path.GetFileName(file.Path));
                try
                {
                    var attrs = File.GetAttributes(path);
                    if ((attrs & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0
                        || !string.Equals(path, file.Path, StringComparison.OrdinalIgnoreCase)) return false;
                    matches++;
                }
                catch (FileNotFoundException) { }
            }
            return matches == 1;
        }
        catch (Exception ex) when (FileError(ex)) { return false; }
    }

    private Target? Lookup(string key)
    {
        if (!ValidKey(key)) return null;
        lock (_gate) return _targets.GetValueOrDefault(key);
    }

    private bool IsCurrent(string key, Target target)
    {
        lock (_gate) return ReferenceEquals(_targets.GetValueOrDefault(key), target);
    }

    private static bool ValidKey(string? key) => key is { Length: 34 } && (key[0] is 'p' or 's') && key[1] == '-'
        && key.Skip(2).All(c => c is (>= 'a' and <= 'f') or (>= '0' and <= '9'));

    private static string NewKey(string prefix) => prefix + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    private ScanResult? ReadAgain(Target target, bool transcript)
    {
        try
        {
            if (!CurrentRoots().Contains(target.File.Root, StringComparer.OrdinalIgnoreCase)) return null;
            return Scan(target.File, target.Directory, transcript, Stopwatch.StartNew(), DetailTime, DateTimeOffset.UtcNow);
        }
        catch (Exception ex) when (FileError(ex)) { return null; }
    }

    private IEnumerable<string> CurrentRoots() => _roots().Take(MaxRoots)
        .Select(path => SafePath(path, true)).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase);

    private List<Candidate> FindCandidates(Stopwatch watch, out bool partial)
    {
        partial = false;
        var result = new List<Candidate>();
        int buckets = 0, entries = 0;
        try
        {
            foreach (var root in CurrentRoots())
            {
                foreach (var bucket in new DirectoryInfo(root).EnumerateDirectories("*", LocalShallow))
                {
                    if (++buckets > MaxBuckets || watch.Elapsed >= CatalogTime) { partial = true; return result; }
                    if (SafePath(bucket.FullName, true) is null) continue;
                    try
                    {
                        foreach (var file in bucket.EnumerateFiles("*", LocalShallow))
                        {
                            if (++entries > MaxEntries || watch.Elapsed >= CatalogTime) { partial = true; return result; }
                            if (TrySessionFile(file.FullName, out var id)) result.Add(new(root, file.FullName, id, file.LastWriteTimeUtc));
                        }
                    }
                    catch (Exception ex) when (FileError(ex)) { continue; }
                }
            }
        }
        catch (Exception ex) when (FileError(ex)) { }
        return result;
    }

    private static bool TrySessionFile(string path, out Guid id)
    {
        id = default;
        return Path.GetExtension(path).Equals(".jsonl", StringComparison.OrdinalIgnoreCase)
            && TryId(Path.GetFileNameWithoutExtension(path), out id);
    }

    private static bool TryId(string? text, out Guid id)
        => Guid.TryParseExact(text, "D", out id) && id != Guid.Empty && id.ToString("D") == text;

    private static bool FileError(Exception ex)
        => ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException;

    // 逐级检查，不先访问链接后面的文件；UNC、设备路径和映射盘都不在范围内。
    private static string? SafePath(string path, bool directory)
    {
        try
        {
            if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
                return null;
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            var root = Path.GetPathRoot(full);
            if (root is null || (OperatingSystem.IsWindows() && (root.Length != 3 || root[1] != ':' || root[2] != '\\'))
                || new DriveInfo(root).DriveType != DriveType.Fixed)
                return null;
            var current = root;
            var parts = full[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0 && !directory) return null;
            for (var i = 0; i < parts.Length; i++)
            {
                current = Path.Combine(current, parts[i]);
                var attrs = File.GetAttributes(current);
                if ((attrs & FileAttributes.ReparsePoint) != 0
                    || ((attrs & FileAttributes.Directory) != 0) != (i + 1 < parts.Length || directory)) return null;
            }
            return full;
        }
        catch (Exception ex) when (FileError(ex)) { return null; }
    }

    private static ScanResult? Scan(Candidate source, string? expected, bool transcript, Stopwatch watch, TimeSpan deadline, DateTimeOffset now)
    {
        try
        {
            var bucket = Path.GetDirectoryName(source.Path);
            if (bucket is null || !string.Equals(Path.GetDirectoryName(bucket), source.Root, StringComparison.OrdinalIgnoreCase)
                || !TrySessionFile(source.Path, out var fileId) || fileId != source.Id
                || SafePath(source.Path, false) is not { } path) return null;
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (OperatingSystem.IsWindows()
                && (!string.Equals(ReparseGuard.FinalPath(file.SafeFileHandle), path, StringComparison.OrdinalIgnoreCase)
                    || SafePath(path, false) is null)) return null;

            var length = file.Length;
            bool sampled = length > SampleBytes;
            bool outputTrimmed = false, costComplete = !sampled, conflict = false;
            string? directory = null, title = null;
            DateTimeOffset? timestamp = null;
            int messages = 0, transcriptChars = 0, pricedMessages = 0;
            decimal cost = 0;
            var seen = new HashSet<(string Id, string Request)>();
            var rows = new Queue<CodeTranscriptItem>();

            void Accept(JsonElement row)
            {
                if (row.ValueKind != JsonValueKind.Object || True(row, "isSidechain") || True(row, "isMeta") || True(row, "isCompactSummary")
                    || !TryId(Str(row, "sessionId"), out var id) || id != source.Id
                    || Str(row, "type") is not ("user" or "assistant") || !row.TryGetProperty("message", out var message)
                    || message.ValueKind != JsonValueKind.Object || Str(message, "model") == "<synthetic>") return;
                var role = Str(row, "type")!;
                if (Str(message, "role") is { } messageRole && messageRole != role) return;
                if (Str(row, "cwd") is not { } cwd || !Path.IsPathFullyQualified(cwd)) return;
                string normalized;
                try { normalized = Path.TrimEndingDirectorySeparator(Path.GetFullPath(cwd)); }
                catch (Exception ex) when (FileError(ex)) { return; }
                if (directory is null)
                {
                    if (expected is not null && !expected.Equals(normalized, StringComparison.OrdinalIgnoreCase)) { conflict = true; return; }
                    directory = SafePath(cwd, true);
                    if (directory is null) { conflict = true; return; }
                }
                else if (!directory.Equals(normalized, StringComparison.OrdinalIgnoreCase)) { conflict = true; return; }

                if (DateTimeOffset.TryParse(Str(row, "timestamp"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)
                    && at <= now.AddMinutes(5) && (timestamp is null || at > timestamp)) timestamp = at;

                var request = Str(row, "requestId") ?? "";
                var messageId = Str(message, "id") ?? Str(row, "uuid");
                if (messageId is { Length: > 0 and <= 256 } && request.Length <= 256 && !seen.Add((messageId, request))) return;
                if (role == "assistant")
                {
                    if (message.TryGetProperty("usage", out var usage) && usage.ValueKind == JsonValueKind.Object
                        && ClaudeCodeUsage.EstimateCost(Str(message, "model"), usage) is { } usd) { cost += usd; pricedMessages++; }
                    else costComplete = false;
                }

                var limit = transcript ? 1600 : role == "user" && title is null && expected is null ? 128 : 2;
                var text = DialogueText(message, limit, out var clipped);
                if (text is null) return;
                messages++;
                if (role == "user" && title is null && expected is null)
                    title = CleanDisplay(text.Replace(directory, "[项目]", StringComparison.OrdinalIgnoreCase)
                        .Replace(source.Id.ToString("D"), "[会话]", StringComparison.OrdinalIgnoreCase), 80);
                if (!transcript) return;
                outputTrimmed |= clipped;
                rows.Enqueue(new(role, text));
                transcriptChars += text.Length;
                while (rows.Count > MaxTranscriptRows || transcriptChars > MaxTranscriptChars)
                {
                    transcriptChars -= rows.Dequeue().Text.Length;
                    outputTrimmed = true;
                }
            }

            if (!sampled)
            {
                if (!ReadRows(file, 0, (int)length, false, watch, deadline, Accept)) return null;
            }
            else
            {
                const int head = SampleBytes / 4;
                if (!ReadRows(file, 0, head, false, watch, deadline, Accept)) return null;
                var tail = SampleBytes - head;
                if (!ReadRows(file, length - tail, tail, true, watch, deadline, Accept)) return null;
            }
            if (conflict || directory is null || messages == 0 || SafePath(directory, true) is null) return null;
            return new(directory, title, timestamp ?? source.Modified, messages,
                costComplete && pricedMessages > 0 ? decimal.Round(cost, 4) : null,
                transcript ? rows.ToArray() : [], sampled || outputTrimmed);
        }
        catch (Exception ex) when (FileError(ex)) { return null; }
    }

    private static bool ReadRows(FileStream file, long start, int bytes, bool discardFirstFragment,
        Stopwatch watch, TimeSpan deadline, Action<JsonElement> accept)
    {
        if (bytes == 0) return true;
        if (watch.Elapsed >= deadline) return false;
        var buffer = ArrayPool<byte>.Shared.Rent(bytes);
        try
        {
            if (discardFirstFragment)
            {
                file.Position = start - 1;
                discardFirstFragment = file.ReadByte() != '\n';
            }
            file.Position = start;
            var n = 0;
            while (n < bytes)
            {
                if (watch.Elapsed >= deadline) return false;
                var read = file.Read(buffer.AsSpan(n, Math.Min(16 * 1024, bytes - n)));
                if (read == 0) return false;
                n += read;
            }
            var skipped = discardFirstFragment;
            for (int offset = 0; offset < n;)
            {
                if (watch.Elapsed >= deadline) return false;
                var lineLength = buffer.AsSpan(offset, n - offset).IndexOf((byte)'\n');
                if (lineLength < 0) break; // 并发写入时，忽略尚未完整的最后一行。
                var line = buffer.AsMemory(offset, lineLength);
                if (start == 0 && offset == 0 && line.Span.StartsWith("\uFEFF"u8)) line = line[3..];
                offset += lineLength + 1;
                if (skipped) { skipped = false; continue; }
                if (line.IsEmpty) continue;
                try
                {
                    using var doc = JsonDocument.Parse(line, JsonLimits);
                    accept(doc.RootElement);
                }
                catch (Exception ex) when (ex is JsonException or InvalidOperationException) { }
            }
            return true;
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

    private static string? DialogueText(JsonElement message, int limit, out bool clipped)
    {
        clipped = false;
        if (!message.TryGetProperty("content", out var content)) return null;
        if (content.ValueKind == JsonValueKind.String)
            return BoundText(content.GetString(), limit, out clipped);
        if (content.ValueKind != JsonValueKind.Array) return null;
        var result = new StringBuilder();
        foreach (var item in content.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object || Str(item, "type") != "text") continue;
            var join = result.Length > 0 ? 1 : 0;
            var text = BoundText(Str(item, "text"), Math.Max(0, limit - result.Length - join), out var partClipped);
            clipped |= partClipped;
            if (string.IsNullOrEmpty(text)) continue;
            if (join > 0) result.Append('\n');
            result.Append(text);
            if (result.Length >= limit) { clipped = true; break; }
        }
        return result.Length == 0 ? null : result.ToString();
    }

    private static string? BoundText(string? text, int limit, out bool clipped)
    {
        clipped = false;
        if (string.IsNullOrWhiteSpace(text)) return null;
        var span = text.AsSpan().Trim();
        if (span.StartsWith("<local-command-", StringComparison.Ordinal) || span.StartsWith("<command-name>", StringComparison.Ordinal)
            || span.StartsWith("<system-reminder>", StringComparison.Ordinal) || span.StartsWith("<bash-stdout>", StringComparison.Ordinal)
            || span.StartsWith("<bash-stderr>", StringComparison.Ordinal)) return null;
        if (span.Length <= limit) return span.ToString();
        clipped = true;
        if (limit == 0) return "";
        if (char.IsHighSurrogate(span[limit - 1])) limit--;
        return span[..limit].ToString();
    }

    private static string ProjectName(string directory)
        => CleanDisplay(Path.GetFileName(directory), 72) ?? "本地项目";

    private static string? CleanDisplay(string value, int limit)
    {
        var text = new string(value.Take(limit).Select(c => char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format ? ' ' : c).ToArray()).Trim();
        if (text.Length > 0 && char.IsHighSurrogate(text[^1])) text = text[..^1];
        return text.Length > 0 ? text : null;
    }

    private static string? Str(JsonElement e, string name)
        => e.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool True(JsonElement e, string name)
        => e.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;
}
