using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Aeg.Core;

/// <summary>
/// JSONL audit log. Deliberately narrow: no IPs, node names, secrets, subscription URLs or user paths.
/// Values that must be compared later are stored as salted hashes; the salt never leaves the machine.
/// </summary>
public sealed class AuditLog
{
    private readonly string _dir;
    private readonly object _gate = new();
    private readonly byte[] _salt;
    private readonly bool _memoryOnly;

    public AuditLog(string? dir = null, bool memoryOnly = false)
    {
        _dir = dir ?? DefaultDir();
        _memoryOnly = memoryOnly;
        if (memoryOnly) { _salt = RandomNumberGenerator.GetBytes(32); return; }
        Directory.CreateDirectory(_dir);
        _salt = LoadOrCreateSalt(System.IO.Path.Combine(_dir, ".salt"));
    }

    /// <summary>
    /// Where a log created without a folder writes: the user's data folder, the same place every
    /// caller passes explicitly. It used to be %ProgramData%\AiEgressGuard\audit, a folder any
    /// account on the machine can create first (W43 A3).
    /// </summary>
    public static string DefaultDir() => UserDataDir();

    public static string UserDataDir()
        => System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AiEgressGuard");

    public string CurrentFile => System.IO.Path.Combine(_dir, $"{DateTime.Now:yyyy-MM-dd}.jsonl");

    public IReadOnlyList<string> RecentEvents(int limit = 20)
    {
        if (_memoryOnly) return Array.Empty<string>();
        var entries = new Queue<string>();
        try
        {
            foreach (var file in Directory.EnumerateFiles(_dir, "*.jsonl").OrderBy(f => f, StringComparer.Ordinal).TakeLast(14))
                foreach (var line in File.ReadLines(file))
                {
                    try { using var doc = JsonDocument.Parse(line); if (!doc.RootElement.TryGetProperty("event", out var e) || e.GetString() is not ("mode_change" or "traffic_close")) continue; entries.Enqueue(line); if (entries.Count > limit) entries.Dequeue(); } catch (JsonException) { }
                }
        }
        catch { }
        return entries.ToArray();
    }

    public void Write(string @event, object payload)
    {
        if (_memoryOnly) return;
        var record = new Dictionary<string, object?>
        {
            ["ts"] = DateTimeOffset.Now.ToString("o"),
            ["event"] = @event,
            ["host"] = Environment.MachineName
        };
        foreach (var prop in payload.GetType().GetProperties())
            record[prop.Name] = prop.GetValue(payload);

        var line = JsonSerializer.Serialize(record, GuardConfig.JsonOptions);
        lock (_gate)
        {
            File.AppendAllText(CurrentFile, line + Environment.NewLine, Encoding.UTF8);
        }
    }

    public void WriteRaw(string @event, IEnumerable<KeyValuePair<string, object?>> fields)
    {
        if (_memoryOnly) return;
        var record = new Dictionary<string, object?>
        {
            ["ts"] = DateTimeOffset.Now.ToString("o"),
            ["event"] = @event,
            ["host"] = Environment.MachineName
        };
        foreach (var kv in fields) record[kv.Key] = kv.Value;
        var line = JsonSerializer.Serialize(record, GuardConfig.JsonOptions);
        lock (_gate) File.AppendAllText(CurrentFile, line + Environment.NewLine, Encoding.UTF8);
    }

    /// <summary>Salted, truncated hash for a value that must be compared across events but not stored.</summary>
    public string Hash(string value)
    {
        using var h = new HMACSHA256(_salt);
        var bytes = h.ComputeHash(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(bytes)[..16].ToLowerInvariant();
    }

    private static byte[] LoadOrCreateSalt(string path)
    {
        if (File.Exists(path))
        {
            try { return Convert.FromBase64String(File.ReadAllText(path).Trim()); }
            catch { /* fall through and regenerate */ }
        }
        var salt = RandomNumberGenerator.GetBytes(32);
        File.WriteAllText(path, Convert.ToBase64String(salt));
        return salt;
    }
}

public static class Redact
{
    /// <summary>Masks an IPv4/IPv6 literal, keeping only enough to recognise a change.</summary>
    public static string Ip(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "";
        var v = value.Trim();
        if (v.Contains(':')) return v[..Math.Min(6, v.Length)] + "…";
        var parts = v.Split('.');
        if (parts.Length == 4) return $"{parts[0]}.{parts[1]}.*.*";
        return "…";
    }

    public static string Path(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "";
        var name = System.IO.Path.GetFileName(value);
        return string.IsNullOrEmpty(name) ? "…" : name;
    }
}
