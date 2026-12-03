using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Aeg.Core.Win;

namespace Aeg.Core.Apps;

public sealed record ClaudeConfigSwitchResult(bool Ok, string Message);

/// <summary>不启动客户端；仅改变可核验的传统 Desktop 本地定义、个人 Skill 可见性。</summary>
public sealed class ClaudeConfigSwitches
{
    private const int MaxConfig = 4 * 1024 * 1024, MaxJournal = 16 * 1024 * 1024, MaxPaused = 32;
    private const string Refused = "配置、权限或备份未能核验，未继续写入。请刷新清单。";
    private const string CloseClaude = "请完全退出 Claude Desktop、Claude Code 和相关启动进程后再试。";
    private static readonly JsonSerializerOptions Pretty = new() { WriteIndented = true, MaxDepth = 64 };
    private readonly object _gate = new();
    private readonly Func<(string Home, string Roaming, bool Alternate)> _location;
    private readonly string _storage;
    private readonly Func<bool> _legacyDesktop, _running;
    private readonly Func<IDisposable?> _enter;
    private readonly Func<byte[], byte[]> _protect, _unprotect;
    private readonly Dictionary<string, Target> _targets = new(StringComparer.Ordinal);

    private sealed record Target(bool Skill, string Path, string Name, string? Hash, bool Enabled);
    private sealed record Paused(string Name, string? Previous);
    private sealed record Journal(string Path, string? BeforeHash, string AfterHash, Paused[] Before, Paused[] After, byte[]? Original);
    private sealed record ViewState(string Path, byte[]? Current, string? CurrentHash, JsonObject Root, Paused[] Paused, string Shelf, byte[]? ShelfBytes);

    public ClaudeConfigSwitches() : this(
        () => (Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
              Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
              !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR"))),
        Path.Combine(AuditLog.UserDataDir(), "claude-config-switches"),
        TraditionalDesktop, ClaudeRunning, () => ChangeLock.TryEnterRaw(1500)) { }

    internal ClaudeConfigSwitches(Func<(string, string, bool)> location, string storage,
        Func<bool> legacyDesktop, Func<bool> running, Func<IDisposable?> enter,
        Func<byte[], byte[]>? protect = null, Func<byte[], byte[]>? unprotect = null)
    {
        _location = location;
        _storage = storage;
        _legacyDesktop = legacyDesktop;
        _running = running;
        _enter = enter;
        _protect = protect ?? (bytes => ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser));
        _unprotect = unprotect ?? (bytes => ProtectedData.Unprotect(bytes, null, DataProtectionScope.CurrentUser));
    }

    public ClaudeConfigView Read(GuardConfig config)
    {
        lock (_gate)
        {
            _targets.Clear();
            var location = _location();
            var view = ClaudeConfigInventory.ReadLocal(location.Home, location.Roaming, location.Alternate);
            var servers = view.Servers.ToList();
            var skills = view.Skills.ToList();
            var reason = view.Reason;
            if (!location.Alternate && skills.Count > 0)
            {
                try
                {
                    var state = Load(FilePath(true, location), true);
                    var overrides = ObjectField(state.Root, "skillOverrides");
                    for (int i = 0; i < skills.Count; i++)
                    {
                        var name = skills[i].Name;
                        var previous = Setting(overrides, name);
                        bool enabled = previous != "off", ownsPause = !enabled && OwnPause(state, name);
                        var canToggle = enabled || ownsPause;
                        skills[i] = skills[i] with { Enabled = enabled, CanToggle = canToggle,
                            Key = canToggle ? Bind(true, state, name, enabled) : null };
                    }
                }
                catch (Exception ex) when (Expected(ex)) { reason = Append(reason, "个人 Skills 当前仅可查看，无法核验设置或恢复备份。"); }
            }
            if (!string.IsNullOrWhiteSpace(location.Roaming))
            {
                try
                {
                    var path = FilePath(false, location);
                    if (ExistingFile(path) && _legacyDesktop())
                    {
                        var state = Load(path, false);
                        var definitions = ObjectField(state.Root, "mcpServers") ?? throw new IOException();
                        for (int i = 0; i < servers.Count; i++)
                        {
                            var row = servers[i];
                            if (row.Client != "desktop" || row.External || !LocalStdio(definitions[row.Name])) continue;
                            servers[i] = row with { Enabled = true, CanToggle = true, Key = Bind(false, state, row.Name, true) };
                        }
                        foreach (var paused in state.Paused)
                            if (!definitions.ContainsKey(paused.Name))
                                servers.Add(new(paused.Name, "desktop", "local", "stdio", false)
                                    { Enabled = false, CanToggle = true, Key = Bind(false, state, paused.Name, false) });
                    }
                }
                catch (Exception ex) when (Expected(ex)) { reason = Append(reason, "Desktop MCP 当前仅可查看，无法核验配置或恢复备份。"); }
            }
            return new(servers, skills, reason);
        }
    }

    public ClaudeConfigSwitchResult SetEnabled(string key, bool enabled, GuardConfig config)
    {
        lock (_gate)
        {
            if (!ValidKey(key) || !_targets.TryGetValue(key, out var target) || target.Enabled == enabled)
                return new(false, "清单已更新或操作无效，请刷新后重试。");
            try
            {
                var location = _location();
                if (target.Skill && (location.Alternate || !SkillExists(location.Home, target.Name))) return new(false, Refused);
                // 安装类型查询在共享写锁之外；拿锁后再复核配置位置、进程和内容。
                if (!target.Skill && !_legacyDesktop()) return new(false, Refused);
                using var held = _enter();
                if (held is null) return new(false, "有其他设置正在写入，请稍后再试。");
                if (_running()) return new(false, CloseClaude);
                if (location != _location() || target.Skill && !SkillExists(location.Home, target.Name)) return new(false, Refused);
                var path = FilePath(target.Skill, location);
                var state = Load(path, target.Skill);
                if (!SamePath(path, target.Path) || state.CurrentHash != target.Hash)
                    return new(false, "配置在清单生成后已变化，未覆盖。请刷新清单。");

                var previous = state.Paused.SingleOrDefault(p => p.Name == target.Name);
                var nextPaused = state.Paused.Where(p => p.Name != target.Name).ToList();
                if (target.Skill)
                {
                    var overrides = ObjectField(state.Root, "skillOverrides");
                    if (overrides is null) state.Root["skillOverrides"] = overrides = new JsonObject();
                    var current = Setting(overrides, target.Name);
                    if (enabled)
                    {
                        if (previous is null || current != "off") return new(false, Refused);
                        if (previous.Previous is null) overrides.Remove(target.Name);
                        else overrides[target.Name] = previous.Previous;
                    }
                    else
                    {
                        if (previous is not null || current == "off") return new(false, Refused);
                        nextPaused.Add(new(target.Name, current));
                        overrides[target.Name] = "off";
                    }
                    _ = ObjectField(state.Root, "env");
                }
                else
                {
                    var definitions = ObjectField(state.Root, "mcpServers") ?? throw new IOException();
                    if (enabled)
                    {
                        if (previous?.Previous is not { } old || definitions.ContainsKey(target.Name)) return new(false, Refused);
                        var original = JsonNode.Parse(old);
                        if (!LocalStdio(original)) return new(false, Refused);
                        definitions[target.Name] = original;
                    }
                    else
                    {
                        if (previous is not null || !LocalStdio(definitions[target.Name])) return new(false, Refused);
                        nextPaused.Add(new(target.Name, definitions[target.Name]!.ToJsonString()));
                        definitions.Remove(target.Name);
                    }
                }
                if (nextPaused.Count > MaxPaused) return new(false, "已达到本地可恢复条目上限。");
                var text = state.Root.ToJsonString(Pretty);
                if (target.Skill)
                {
                    var port = config.Mihomo.ProtectedListener.Port;
                    if (port is < 1 or > 65535) return new(false, Refused);
                    text = CodeProxy.WithProxy(text, port, config.CodePrivacyEnv) ?? throw new IOException();
                    if (!CodeProxy.IsPinned(text, port)) return new(false, Refused);
                }
                var next = Encoding.UTF8.GetBytes(text);
                if (next.Length > MaxConfig || _running()) return new(false, Refused);

                // 先写包含前后摘要的加密日志，再原子换文件。进程中止后只能识别完整的前态或后态。
                var journal = new Journal(path, target.Hash, Hash(next)!, state.Paused, nextPaused.ToArray(), state.Current);
                var plain = JsonSerializer.SerializeToUtf8Bytes(journal);
                try
                {
                    var cipher = _protect(plain);
                    if (cipher.Length > MaxJournal) return new(false, Refused);
                    EnsureStorage();
                    Replace(state.Shelf, state.ShelfBytes, cipher, MaxJournal);
                    // Replace 已回读比对密文；再验其可解密且内容完整，之后才允许写用户配置。
                    var check = _unprotect(cipher);
                    try { if (!Equal(check, plain)) return new(false, Refused); }
                    finally { CryptographicOperations.ZeroMemory(check); }
                }
                finally { CryptographicOperations.ZeroMemory(plain); }
                _targets.Clear();
                if (_running()) return new(false, CloseClaude);
                Replace(path, state.Current, next, MaxConfig);
                // 最后一次恢复后也保留已校验的加密记录，供审计；新事务替换这份滚动备份。
                return new(true, target.Skill ? "个人 Skill 的本机可见性设置已更新。" : "本机 Desktop MCP 定义已更新，下次启动读取。");
            }
            catch (Exception ex) when (Expected(ex)) { return new(false, Refused); }
        }
    }

    private ViewState Load(string path, bool skill)
    {
        var current = ReadBytes(path, MaxConfig);
        var root = current is not null ? ParseObject(current) : skill ? new JsonObject() : throw new IOException();
        var shelf = Path.Combine(_storage, skill ? "skills.dpapi" : "desktop.dpapi");
        var shelfBytes = ReadBytes(shelf, MaxJournal);
        var hash = Hash(current);
        if (shelfBytes is null) return new(path, current, hash, root, [], shelf, null);

        var raw = _unprotect(shelfBytes);
        Journal journal;
        try { journal = JsonSerializer.Deserialize<Journal>(raw) ?? throw new IOException(); }
        finally { CryptographicOperations.ZeroMemory(raw); }
        if (!SamePath(journal.Path, path) || !ValidPaused(journal.Before) || !ValidPaused(journal.After)) throw new IOException();
        var paused = hash == journal.AfterHash ? journal.After : hash == journal.BeforeHash ? journal.Before
            : NoOwnedPause(root, skill, journal) ? [] : throw new IOException();
        return new(path, current, hash, root, paused, shelf, shelfBytes);
    }

    private static bool NoOwnedPause(JsonObject root, bool skill, Journal journal)
    {
        // 最后一项恢复完以后，只有仍可确认旧条目未处于本工具的停用状态，才可开始新事务。
        if (journal.After.Length != 0) return false;
        var section = ObjectField(root, skill ? "skillOverrides" : "mcpServers");
        return skill ? journal.Before.All(p => Setting(section, p.Name) != "off") :
            journal.Before.All(p => section is not null && LocalStdio(section[p.Name]));
    }

    private static JsonObject ParseObject(byte[] bytes)
    {
        var json = bytes.AsMemory();
        if (json.Span.StartsWith(new byte[] { 0xEF, 0xBB, 0xBF })) json = json[3..];
        return JsonNode.Parse(json.Span, documentOptions: new JsonDocumentOptions { MaxDepth = 64 }) as JsonObject ?? throw new IOException();
    }

    private static JsonObject? ObjectField(JsonObject parent, string key) =>
        !parent.ContainsKey(key) ? null : parent[key] as JsonObject ?? throw new IOException();

    private static string? Setting(JsonObject? overrides, string name)
    {
        if (overrides is null || !overrides.ContainsKey(name)) return null;
        if (overrides[name] is JsonValue v && v.TryGetValue<string>(out var value) &&
            value is "on" or "name-only" or "user-invocable-only" or "off")
            return value;
        throw new IOException();
    }

    private static bool LocalStdio(JsonNode? node) => node is JsonObject o && !o.ContainsKey("url") && !o.ContainsKey("headers")
        && (!o.ContainsKey("type") || o["type"] is JsonValue type && type.TryGetValue<string>(out var t) && t == "stdio")
        && o["command"] is JsonValue c && c.TryGetValue<string>(out var exe) && !string.IsNullOrWhiteSpace(exe)
        && (!o.ContainsKey("args") || o["args"] is JsonArray args && args.All(x => x is JsonValue v && v.TryGetValue<string>(out _)))
        && (!o.ContainsKey("env") || o["env"] is JsonObject env && env.All(x => x.Value is JsonValue v && v.TryGetValue<string>(out _)));

    private static bool ValidPaused(Paused[]? items) => items is { Length: <= MaxPaused } &&
        items.All(p => p is not null && ClaudeConfigInventory.SafeName(p.Name) && (p.Previous?.Length ?? 0) <= MaxConfig)
        && items.Select(p => p.Name).Distinct(StringComparer.Ordinal).Count() == items.Length;

    private static bool OwnPause(ViewState state, string name) => state.Paused.Any(p => p.Name == name);

    private string Bind(bool skill, ViewState state, string name, bool enabled)
    {
        var key = (skill ? "s-" : "m-") + Guid.NewGuid().ToString("N");
        _targets.Add(key, new(skill, state.Path, name, state.CurrentHash, enabled));
        return key;
    }

    private static bool ValidKey(string? key) => key is { Length: 34 } && key[0] is 's' or 'm' && key[1] == '-'
        && key.AsSpan(2).ToString().All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static string FilePath(bool skill, (string Home, string Roaming, bool Alternate) location)
    {
        if (!Path.IsPathFullyQualified(skill ? location.Home : location.Roaming)) throw new IOException();
        return Path.GetFullPath(skill ? Path.Combine(location.Home, ".claude", "settings.json")
            : Path.Combine(location.Roaming, "Claude", "claude_desktop_config.json"));
    }

    private static bool SkillExists(string home, string name)
    {
        if (!ClaudeConfigInventory.SafeName(name) || name.Equals("synced", StringComparison.OrdinalIgnoreCase) || !Path.IsPathFullyQualified(home)) return false;
        _ = ClaudeConfigInventory.SafePath(Path.Combine(home, ".claude", "skills", name, "SKILL.md"), false);
        return true;
    }

    private void EnsureStorage()
    {
        if (!Path.IsPathFullyQualified(_storage)) throw new IOException();
        _ = ClaudeConfigInventory.SafePath(Path.GetDirectoryName(_storage)!, true);
        Directory.CreateDirectory(_storage);
        _ = ClaudeConfigInventory.SafePath(_storage, true);
    }

    private static bool ExistingFile(string path)
    {
        try { _ = ClaudeConfigInventory.SafePath(path, false); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static byte[]? ReadBytes(string path, int limit)
    {
        try
        {
            var full = ClaudeConfigInventory.SafePath(path, false);
            using var stream = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            return ReadOpen(full, stream, limit);
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
    }

    private static byte[] ReadOpen(string path, FileStream stream, int limit)
    {
        DemandHandle(path, stream);
        if (!stream.CanSeek || stream.Length > limit) throw new IOException();
        var bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1) throw new IOException();
        return bytes;
    }

    private static void DemandHandle(string path, FileStream stream)
    {
        if (OperatingSystem.IsWindows() && !SamePath(path, ReparseGuard.FinalPath(stream.SafeFileHandle))) throw new IOException();
    }

    private static void Replace(string path, byte[]? expected, byte[] next, int limit)
    {
        var dir = ClaudeConfigInventory.SafePath(Path.GetDirectoryName(path)!, true);
        var temp = Path.Combine(dir, ".aeg-switch-" + Guid.NewGuid().ToString("N") + ".tmp");
        bool created = false;
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                DemandHandle(temp, stream);
                stream.Write(next);
                stream.Flush(true);
            }
            // 拒绝并发原地写入；再比对当前路径，避免覆盖读取后已变化的文件。
            using var held = expected is null ? null : new FileStream(ClaudeConfigInventory.SafePath(path, false),
                FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            if (held is not null && !Equal(ReadOpen(path, held, limit), expected) || !Equal(ReadBytes(path, limit), expected))
                throw new IOException();
            if (expected is null) File.Move(temp, path, false);
            else
            {
                _ = ClaudeConfigInventory.SafePath(path, false);
                File.Replace(temp, path, null);
            }
            if (!Equal(ReadBytes(path, limit), next)) throw new IOException();
        }
        finally
        {
            if (created)
            {
                try { File.Delete(ClaudeConfigInventory.SafePath(temp, false)); }
                catch (Exception ex) when (Expected(ex)) { }
            }
        }
    }

    private static bool TraditionalDesktop()
    {
        if (!OperatingSystem.IsWindows()) return false;
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!Path.IsPathFullyQualified(local)) return false;
        var legacy = ClaudeConfigInventory.SafePath(Path.Combine(local, "AnthropicClaude"), true);
        // 只有旧版可执行文件的标准安装布局，且系统确认没有 Claude 的 MSIX 包，才开放本地文件写入。
        var installed = false;
        foreach (var dir in Directory.EnumerateDirectories(legacy, "app-*").Take(32))
        {
            try
            {
                _ = ClaudeConfigInventory.SafePath(Path.Combine(dir, "Claude.exe"), false);
                installed = true;
                break;
            }
            catch (Exception ex) when (Expected(ex)) { }
        }
        if (!installed) return false;
        const string script = "$ErrorActionPreference='Stop'; if (@(Get-AppxPackage -Name '*Claude*').Count -ne 0) { exit 1 }; 'legacy-only'";
        var check = ShellRunner.RunPowerShell(script, timeoutMs: 4000);
        return check.Ok && check.StdOut.Trim() == "legacy-only";
    }

    private static bool ClaudeRunning()
    {
        // 仅阻止已知 Claude 原生进程，不牵连同机运行的通用运行时和其他更新器。
        foreach (var name in new[] { "Claude", "claude-code", "claude-desktop", "ClaudeUpdate" })
        {
            var processes = Process.GetProcessesByName(name);
            foreach (var process in processes) process.Dispose();
            if (processes.Length > 0) return true;
        }
        return false;
    }

    private static bool SamePath(string? left, string? right) => string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
    private static string? Hash(byte[]? bytes) => bytes is null ? null : Convert.ToHexString(SHA256.HashData(bytes));
    private static bool Equal(byte[]? left, byte[]? right) => left is null ? right is null : right is not null && left.AsSpan().SequenceEqual(right);
    private static string Append(string? first, string text) => first is null ? text : first + " " + text;
    private static bool Expected(Exception ex) => ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException
        or JsonException or CryptographicException or InvalidOperationException or System.Security.SecurityException
        or System.ComponentModel.Win32Exception;
}
