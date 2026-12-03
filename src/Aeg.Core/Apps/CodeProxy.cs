using System.Text.Json;
using System.Text.Json.Nodes;

namespace Aeg.Core.Apps;

/// <summary>
/// Keeps every Claude Code on the protected listener, including the one built into Claude
/// Desktop. Desktop's --proxy-server covers Desktop only: the built-in Claude Code takes its proxy
/// from the environment, and a user-level HTTPS_PROXY pointing at Clash's general port sends it
/// where the rules refuse Claude. Everything looked fine to the checks while Claude had no network
/// (seen 2026-11-07; global mode only hid it by switching those rules off).
///
/// Claude Code's own settings file sets this for Claude Code alone, so the user's environment
/// variables, and every other program using them, stay as they are.
/// </summary>
public static class CodeProxy
{
    public static string SettingsPath()
        => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude", "settings.json");

    private static string Url(int port) => $"http://127.0.0.1:{port}";

    private static JsonObject? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return new JsonObject();
        try
        {
            return JsonNode.Parse(json, documentOptions: new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            }) as JsonObject;
        }
        catch (JsonException) { return null; }
    }

    /// <summary>Pure. Null settings text means no file yet.</summary>
    public static bool IsPinned(string? json, int port)
    {
        if (Parse(json)?["env"] is not JsonObject env) return false;
        return new[] { "https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY" }.All(k => env[k]?.ToString() == Url(port))
            && env.Any(p => p.Key.Equals("NO_PROXY", StringComparison.OrdinalIgnoreCase))
            && !env.Any(p => p.Key.Equals("NO_PROXY", StringComparison.OrdinalIgnoreCase) && (p.Value?.ToString().Contains('*') ?? false))
            && !env.Any(p => p.Key.Equals("ALL_PROXY", StringComparison.OrdinalIgnoreCase));
    }

    private static readonly string[] LegacyPrivacyKeys =
    {
        "DISABLE_TELEMETRY",
        "DISABLE_ERROR_REPORTING",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"
    };

    private static bool IsStringOne(JsonNode? node)
        => node is JsonValue v && v.TryGetValue<string>(out var text) && text == "1";

    /// <summary>判断是否恰好包含旧版 Aegis 硬编码写入的全部 3 个隐私环境变量。</summary>
    private static bool HasAllLegacyPrivacyFlags(JsonObject env)
        => LegacyPrivacyKeys.All(k => IsStringOne(env[k]));

    private static string Serialize(JsonObject root)
        => root.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        });

    /// <summary>Pure. Null when the text is not a JSON object: never overwrite what we cannot read.</summary>
    public static string? WithProxy(string? json, int port, CodePrivacyEnv? privacy = null)
    {
        var root = Parse(json);
        if (root is null) return null;
        if (root["env"] is not JsonObject env)
        {
            env = new JsonObject();
            root["env"] = env;
        }
        var hadLegacyPrivacy = HasAllLegacyPrivacyFlags(env);
        foreach (var key in env.Select(p => p.Key).Where(k => (k.Equals("ALL_PROXY", StringComparison.OrdinalIgnoreCase) || k.Equals("NO_PROXY", StringComparison.OrdinalIgnoreCase))).ToList()) env.Remove(key);
        env["https_proxy"] = Url(port);
        env["http_proxy"] = Url(port);
        env["HTTPS_PROXY"] = Url(port);
        env["HTTP_PROXY"] = Url(port);
        env["NO_PROXY"] = "localhost,127.0.0.1,::1";

        // 与 AppLauncher 保持一致：仅当配置显式开启 CodePrivacyEnv 时才写入对应变量；
        // CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 会阻断 Claude Code 的 Remote Control 初始化，不能默认强写。
        if (hadLegacyPrivacy)
        {
            if (privacy?.DISABLE_TELEMETRY != true) env.Remove("DISABLE_TELEMETRY");
            if (privacy?.DISABLE_ERROR_REPORTING != true) env.Remove("DISABLE_ERROR_REPORTING");
            if (privacy?.DisableNonessentialTraffic != true) env.Remove("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC");
        }
        if (privacy?.DISABLE_TELEMETRY == true) env["DISABLE_TELEMETRY"] = "1";
        if (privacy?.DISABLE_ERROR_REPORTING == true) env["DISABLE_ERROR_REPORTING"] = "1";
        if (privacy?.DisableNonessentialTraffic == true) env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1";
        return Serialize(root);
    }

    /// <summary>
    /// 纯函数：清理旧版 Aegis 硬编码写入 settings.json 的 3 个隐私变量，避免升级后仍阻塞 Remote Control。
    /// 仅当 settings.json 已固定到当前保护端口、且同时存在旧版写入的全部 3 个 "1" 键时才清理；
    /// 用户单独手工配置的单个键、非字符串值、或显式开启的 CodePrivacyEnv 均保持原样。无需迁移时返回 null。
    /// </summary>
    public static string? MigrateLegacyPrivacyEnv(string? json, int port, CodePrivacyEnv? privacy = null)
    {
        if (!IsPinned(json, port)) return null;
        var root = Parse(json);
        if (root?["env"] is not JsonObject env || !HasAllLegacyPrivacyFlags(env)) return null;
        var changed = false;
        if (privacy?.DISABLE_TELEMETRY != true) { env.Remove("DISABLE_TELEMETRY"); changed = true; }
        if (privacy?.DISABLE_ERROR_REPORTING != true) { env.Remove("DISABLE_ERROR_REPORTING"); changed = true; }
        if (privacy?.DisableNonessentialTraffic != true) { env.Remove("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"); changed = true; }
        return changed ? Serialize(root) : null;
    }

    /// <summary>
    /// 启动自愈迁移：发现旧版 Aegis 强写的 3 个隐私变量且当前配置未开启时，先备份再原子清理。
    /// 代理固定配置与用户的其他设置保持不变。
    /// </summary>
    public static bool MigrateLegacyPrivacyFile(int port, CodePrivacyEnv? privacy = null, string? settingsPath = null, string? backupDir = null)
    {
        var path = settingsPath ?? SettingsPath();
        if (!File.Exists(path)) return false;
        var existing = File.ReadAllText(path);
        var updated = MigrateLegacyPrivacyEnv(existing, port, privacy);
        if (updated is null) return false;

        var backups = backupDir ?? GuardConfigStore.BackupDirectoryOverride ?? Path.Combine(AuditLog.UserDataDir(), "config-backup");
        Directory.CreateDirectory(backups);
        File.WriteAllText(Path.Combine(backups, $"claude-settings-migrate-{DateTime.Now:yyyyMMdd-HHmmss-fff}.json"), existing,
            new System.Text.UTF8Encoding(false));
        var tmp = path + ".aeg-tmp";
        File.WriteAllText(tmp, updated, new System.Text.UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
        return true;
    }

    public static bool UserEnvConflict(int port)
        => EnvConflict(Environment.GetEnvironmentVariables(EnvironmentVariableTarget.User).Cast<System.Collections.DictionaryEntry>()
            .Concat(Environment.GetEnvironmentVariables(EnvironmentVariableTarget.Machine).Cast<System.Collections.DictionaryEntry>())
            .Select(e => new KeyValuePair<string, string>((string)e.Key, e.Value?.ToString() ?? "")), port);

    public static string? WithoutProxy(string json, int port)
    {
        var root = Parse(json);
        if (root is null) return null;
        if (root["env"] is not JsonObject env) return json;
        var values = new Dictionary<string, string> {
            ["https_proxy"] = Url(port), ["http_proxy"] = Url(port), ["HTTPS_PROXY"] = Url(port), ["HTTP_PROXY"] = Url(port),
            ["NO_PROXY"] = "localhost,127.0.0.1,::1", ["DISABLE_TELEMETRY"] = "1", ["DISABLE_ERROR_REPORTING"] = "1", ["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        };
        var changed = false;
        foreach (var (key, value) in values)
            if (env[key] is JsonValue node && node.TryGetValue<string>(out var text) && text == value) { env.Remove(key); changed = true; }
        return changed ? root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) : json;
    }

    public static bool EnvConflict(IEnumerable<KeyValuePair<string, string>> env, int port)
        => env.Any(p => p.Key.Equals("NO_PROXY", StringComparison.OrdinalIgnoreCase) ? p.Value.Contains('*') :
            (p.Key.Equals("HTTPS_PROXY", StringComparison.OrdinalIgnoreCase) || p.Key.Equals("HTTP_PROXY", StringComparison.OrdinalIgnoreCase) || p.Key.Equals("ALL_PROXY", StringComparison.OrdinalIgnoreCase))
            && !string.IsNullOrWhiteSpace(p.Value) && (!Uri.TryCreate(p.Value, UriKind.Absolute, out var uri) || uri.Port != port));

    public static string? ReadSettings()
    {
        var path = SettingsPath();
        return File.Exists(path) ? File.ReadAllText(path) : null;
    }

    public static Checks.RemedyResult Pin(int port, CodePrivacyEnv? privacy = null)
    {
        var path = SettingsPath();
        var existing = ReadSettings();
        var updated = WithProxy(existing, port, privacy);
        if (updated is null) return new Checks.RemedyResult(false, "Claude Code 的 settings.json 不是合法 JSON，没有改动");

        if (existing is not null)
        {
            var backupDir = GuardConfigStore.BackupDirectoryOverride ?? Path.Combine(AuditLog.UserDataDir(), "config-backup");
            Directory.CreateDirectory(backupDir);
            File.WriteAllText(Path.Combine(backupDir, $"claude-settings-{DateTime.Now:yyyyMMdd-HHmmss-fff}.json"), existing,
                new System.Text.UTF8Encoding(false));
        }
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".aeg-tmp";
        File.WriteAllText(tmp, updated, new System.Text.UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
        return new Checks.RemedyResult(true, "Claude Code 已固定走保护端口。已经打开的 Code 会话要新开一个才生效");
    }
}
