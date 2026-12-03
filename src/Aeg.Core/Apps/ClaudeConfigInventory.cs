using System.Text.Json;
using Aeg.Core.Win;

namespace Aeg.Core.Apps;

public sealed record ClaudeConfigServer(string Name, string Client, string Scope, string Transport, bool External)
{
    public string? Key { get; init; }
    public bool Enabled { get; init; } = true;
    public bool CanToggle { get; init; }
}
public sealed record ClaudeConfigSkill(string Name, string Scope)
{
    public string? Key { get; init; }
    public bool Enabled { get; init; } = true;
    public bool CanToggle { get; init; }
}
public sealed record ClaudeConfigView(IReadOnlyList<ClaudeConfigServer> Servers, IReadOnlyList<ClaudeConfigSkill> Skills, string? Reason);

/// <summary>仅按需列出标准本机定义；不运行 MCP、不判定连接状态、不读取 Skill 正文。</summary>
public static class ClaudeConfigInventory
{
    private const int MaxJsonBytes = 4 * 1024 * 1024, MaxEntries = 256, MaxRows = 64;

    public static ClaudeConfigView Read() => ReadLocal(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR")));

    internal static ClaudeConfigView ReadLocal(string home, string roaming, bool alternateCodeConfig)
    {
        var servers = new List<ClaudeConfigServer>();
        var skills = new List<ClaudeConfigSkill>();
        var notices = new List<string>();
        if (alternateCodeConfig)
            notices.Add("检测到自定义 Claude Code 配置目录，未扫描 Code 标准位置。");
        else if (string.IsNullOrWhiteSpace(home))
            notices.Add("无法定位 Claude Code 的标准本地配置。");
        else
        {
            if (!ReadServers(Path.Combine(home, ".claude.json"), "code", "user", servers))
                notices.Add("Claude Code 用户级 MCP 清单读取受限。");
            if (!ReadSkills(Path.Combine(home, ".claude", "skills"), skills))
                notices.Add("个人 Skills 清单读取受限。");
        }
        if (string.IsNullOrWhiteSpace(roaming) ||
            !ReadServers(Path.Combine(roaming, "Claude", "claude_desktop_config.json"), "desktop", "local", servers))
            notices.Add("Claude Desktop 标准本地 MCP 清单读取受限。");
        return new(servers.OrderBy(s => s.Client, StringComparer.Ordinal).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToArray(),
            skills.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToArray(),
            notices.Count == 0 ? null : string.Join(" ", notices));
    }

    private static bool ReadServers(string rawPath, string client, string scope, List<ClaudeConfigServer> rows)
    {
        try
        {
            var path = SafePath(rawPath, directory: false);
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (OperatingSystem.IsWindows() &&
                !string.Equals(path, ReparseGuard.FinalPath(stream.SafeFileHandle), StringComparison.OrdinalIgnoreCase)) return false;
            var length = stream.Length;
            if (length > MaxJsonBytes) return false;
            var bytes = new byte[(int)length];
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1) return false;
            var json = bytes.AsMemory();
            if (json.Span.StartsWith(new byte[] { 0xEF, 0xBB, 0xBF })) json = json[3..];
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
            if (!doc.RootElement.TryGetProperty("mcpServers", out var definitions)) return true;
            if (definitions.ValueKind != JsonValueKind.Object) return false;

            var definitionsRead = new Dictionary<string, ClaudeConfigServer>(StringComparer.Ordinal);
            int visited = 0;
            var complete = true;
            foreach (var entry in definitions.EnumerateObject())
            {
                if (++visited > MaxEntries || definitionsRead.Count >= MaxRows) { complete = false; break; }
                if (!SafeName(entry.Name) || entry.Value.ValueKind != JsonValueKind.Object) { complete = false; continue; }
                var type = entry.Value.TryGetProperty("type", out var kind) && kind.ValueKind == JsonValueKind.String
                    ? kind.GetString() : null;
                var transport = type switch
                {
                    "http" or "streamable-http" => "http",
                    "sse" => "sse",
                    "ws" => "ws",
                    "stdio" => "stdio",
                    null when entry.Value.TryGetProperty("command", out var cmd) && cmd.ValueKind == JsonValueKind.String => "stdio",
                    _ => "unknown"
                };
                // 未知但带 URL 的条目按可能出向提示，绝不返回地址或其他配置字段。
                definitionsRead[entry.Name] = new(entry.Name, client, scope, transport,
                    transport is "http" or "sse" or "ws" || entry.Value.TryGetProperty("url", out _));
            }
            rows.AddRange(definitionsRead.Values);
            return complete;
        }
        catch (FileNotFoundException) { return true; }
        catch (DirectoryNotFoundException) { return true; }
        catch (Exception ex) when (FileError(ex) || ex is JsonException) { return false; }
    }

    private static bool ReadSkills(string rawPath, List<ClaudeConfigSkill> rows)
    {
        try
        {
            var path = SafePath(rawPath, directory: true);
            int visited = 0;
            foreach (var entry in Directory.EnumerateFileSystemEntries(path))
            {
                if (++visited > MaxEntries || rows.Count >= MaxRows) return false;
                var name = Path.GetFileName(entry);
                if (!SafeName(name) || name.Equals("synced", StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    // 不跟随链接，不枚举辅助文件，只查固定入口是否是本机普通文件。
                    _ = SafePath(Path.Combine(entry, "SKILL.md"), directory: false);
                    rows.Add(new(name, "personal"));
                }
                catch (Exception ex) when (FileError(ex)) { }
            }
            return true;
        }
        catch (DirectoryNotFoundException) { return true; }
        catch (FileNotFoundException) { return true; }
        catch (Exception ex) when (FileError(ex)) { return false; }
    }

    internal static bool SafeName(string name) => name.Length is > 0 and <= 64 &&
        name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    // 逐级检查而不是先访问最深处：遇目录链接或非本地磁盘即停止。
    internal static string SafePath(string rawPath, bool directory)
    {
        if (rawPath.Length > 1024 || !Path.IsPathFullyQualified(rawPath) ||
            rawPath.StartsWith(@"\\", StringComparison.Ordinal) || rawPath.StartsWith("//", StringComparison.Ordinal))
            throw new IOException();
        var path = Path.GetFullPath(rawPath);
        var root = Path.GetPathRoot(path) ?? throw new IOException();
        if (OperatingSystem.IsWindows() && (root.Length != 3 || new DriveInfo(root).DriveType != DriveType.Fixed ||
            path.AsSpan(root.Length).Contains(':'))) throw new IOException();
        var parts = path[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
        var current = root;
        for (int i = 0; i < parts.Length; i++)
        {
            current = Path.Combine(current, parts[i]);
            var attrs = File.GetAttributes(current);
            if ((attrs & FileAttributes.ReparsePoint) != 0 ||
                ((attrs & FileAttributes.Directory) != 0) != (directory || i < parts.Length - 1))
                throw new IOException();
        }
        return path;
    }

    private static bool FileError(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException;
}
