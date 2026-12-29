using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text.Json;
using Aeg.Core.Install;
using Aeg.Core.Win;
using Microsoft.Win32;

namespace Aeg.Core.Apps;

public sealed record CodeEnvironmentItem(string Key, string Name, string Scope, string Reason, bool CanClear, bool CanRestore);
public sealed record CodeEnvironmentView(IReadOnlyList<CodeEnvironmentItem> Items, string? Reason);
public sealed record CodeEnvironmentResult(bool Ok, string Message);

/// <summary>检查固定名单内的持久环境变量；清理和恢复只影响当前 Windows 用户。</summary>
public sealed class CodeEnvironmentInspector
{
    private static readonly string[] MirrorNames =
    [
        "NPM_CONFIG_REGISTRY", "YARN_REGISTRY", "PNPM_REGISTRY", "PIP_INDEX_URL", "UV_INDEX_URL", "GOPROXY",
        "RUSTUP_DIST_SERVER", "RUSTUP_UPDATE_ROOT", "ELECTRON_MIRROR"
    ];
    private static readonly string[] Names =
    [
        "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
        "NPM_CONFIG_REGISTRY", "YARN_REGISTRY", "PNPM_REGISTRY", "PIP_INDEX_URL", "UV_INDEX_URL", "GOPROXY",
        "RUSTUP_DIST_SERVER", "RUSTUP_UPDATE_ROOT", "ELECTRON_MIRROR"
    ];
    private static readonly object Gate = new();
    private const string UserKey = "Environment", MachineKey = @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    private const string Stale = "变量或备份已发生变化，请重新扫描确认。";
    private const string Restart = "请重新打开 Claude Code 和终端；若新终端仍继承旧值，请注销后再登录。";
    private const int MaxValue = 8192, MaxBackup = 96 * 1024;
    private readonly Func<string, bool, RegistryEntry?> _read;
    private readonly Func<string, RegistryEntry?, RegistryEntry?, bool> _exchangeUser;
    private readonly string _storage;
    private readonly Dictionary<string, Intent> _intents = new(StringComparer.Ordinal);

    internal sealed record RegistryEntry(RegistryValueKind Kind, string? Value);
    private sealed record Backup(string Name, RegistryEntry Entry);
    private sealed record Intent(string Identity, bool Restore);

    public CodeEnvironmentInspector() : this(ReadRegistry, ExchangeRegistryUser,
        Path.Combine(AuditLog.UserDataDir(), "code-environment-backup")) { }

    internal CodeEnvironmentInspector(Func<string, bool, RegistryEntry?> read,
        Func<string, RegistryEntry?, RegistryEntry?, bool> exchangeUser, string storage)
    {
        _read = read;
        _exchangeUser = exchangeUser;
        _storage = storage;
    }

    public CodeEnvironmentView Read(int port)
    {
        lock (Gate)
        {
            _intents.Clear();
            var items = new List<CodeEnvironmentItem>();
            var unreadable = false;
            string? storage = null;
            try { storage = Storage(create: false); }
            catch (Exception ex) when (Expected(ex)) { unreadable = true; }
            foreach (var name in Names)
            {
                foreach (var machine in new[] { false, true })
                {
                    try
                    {
                        var entry = _read(name, machine);
                        var reason = Review(name, entry, port);
                        if (reason is not null)
                        {
                            var canClear = !machine && storage is not null && Supported(entry);
                            if (canClear) _intents[name] = new(Identity(entry!), false);
                            items.Add(new(canClear ? name : "", name, machine ? "machine" : "user", reason, canClear, false));
                        }
                        else if (!machine && storage is not null && entry is null && ReadBackup(storage, name) is { } draft)
                        {
                            _intents[name] = new(Identity(draft), true);
                            items.Add(new(name, name, "user", "当前用户级变量不存在，可以恢复本机加密备份。", false, true));
                        }
                    }
                    catch (Exception ex) when (Expected(ex)) { unreadable = true; }
                }
            }
            var note = unreadable ? "部分持久变量或本地备份无法检查。"
                : items.Count == 0 ? "未发现需要核对的用户级或系统级变量；不检查终端的临时变量。" : null;
            return new(items, note);
        }
    }

    public CodeEnvironmentResult ClearUser(string key, int port)
        => Change(key, restore: false, (storage, intent) =>
        {
            var current = _read(key, false);
            if (!Supported(current) || intent.Identity != Identity(current!) || Review(key, current, port) is null)
                return new(false, Stale);

            var plain = JsonSerializer.SerializeToUtf8Bytes(new Backup(key, current!));
            var secret = ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser);
            var pending = Path.Combine(storage, key + ".pending");
            var committed = Path.Combine(storage, key + ".backup");
            // 只有确认 DPAPI 备份可读、可恢复原始类型和值后，才允许删除这一项。
            AtomicBackup(storage, pending, secret);
            if (ReadBackupFile(pending, key) != current)
                return new(false, "加密备份校验失败，未清理变量。");
            if (!_exchangeUser(key, current, null))
            {
                TryDelete(pending);
                return new(false, Stale);
            }
            // 临时备份已加密并校验；若进程在提升文件前中断，仍可从该记录恢复。
            try
            {
                ReparseGuard.Demand(pending, "");
                ReparseGuard.Demand(committed, "");
                File.Move(pending, committed, overwrite: true);
            }
            catch (Exception ex) when (Expected(ex)) { }
            return new(true, "已加密备份并清理当前用户级变量。" + Restart);
        });

    public CodeEnvironmentResult RestoreUser(string key)
        => Change(key, restore: true, (storage, intent) =>
        {
            var backup = ReadBackup(storage, key);
            if (backup is null || intent.Identity != Identity(backup) || !_exchangeUser(key, null, backup))
                return new(false, Stale);
            return new(true, "已按原类型恢复当前用户级变量。" + Restart);
        });

    private CodeEnvironmentResult Change(string key, bool restore, Func<string, Intent, CodeEnvironmentResult> operation)
    {
        lock (Gate)
        {
            if (!Names.Contains(key, StringComparer.Ordinal) || !_intents.Remove(key, out var intent) || intent.Restore != restore)
                return new(false, Stale);
            try
            {
                if (!restore)
                {
                    var current = _read(key, false);
                    if (!Supported(current) || intent.Identity != Identity(current!)) return new(false, Stale);
                }
                var storage = Storage(create: true);
                var leasePath = Path.Combine(storage, ".backup.lock");
                ReparseGuard.Demand(leasePath, "");
                using var lease = new FileStream(leasePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                CheckHandle(leasePath, lease);
                return operation(storage, intent);
            }
            catch (Exception ex) when (Expected(ex))
            {
                return new(false, "无法完成变量操作。请检查权限和加密备份后重新扫描。");
            }
        }
    }

    private static string? Review(string name, RegistryEntry? entry, int port)
    {
        if (entry is null) return null;
        if (entry.Value is not { } value || entry.Kind is not (RegistryValueKind.String or RegistryValueKind.ExpandString))
            return "注册表类型不是文本，仅供查看。";
        if (string.IsNullOrWhiteSpace(value)) return null;
        if (value.Length > MaxValue) return "变量内容过长，仅供查看。";
        if (name == "ANTHROPIC_API_KEY") return "检测到 API Key 设置，可能改变认证方式，不代表代理或出口冲突。";
        if (MirrorNames.Contains(name, StringComparer.Ordinal))
            return "检测到自定义包管理器或运行时镜像源设置（可能暴露中国大陆开发环境特征；从 Aegis 启动的 Claude 会话已自动在该子窗口内临时忽略它，也可在此备份清理用户级变量）。";
        if (name == "NO_PROXY")
            return value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .All(part => part.Equals("localhost", StringComparison.OrdinalIgnoreCase) || part is "127.0.0.1" or "::1" or "[::1]")
                ? null : "存在非回环绕过项，请核对是否覆盖受保护域名；也可能是其他软件的配置。";
        if (name == "ANTHROPIC_BASE_URL")
            return CleanOrigin(value, "https", out var api) && api.Port == 443 && api.IdnHost == "api.anthropic.com"
                ? null : "不是默认的官方 HTTPS 接口，可能改变 Claude Code 的目标。";
        return CleanOrigin(value, "http", out var proxy) && proxy.Port == port &&
            proxy.IdnHost is "127.0.0.1" or "::1" or "localhost"
            ? null : "未指向本机受保护入口；该变量也可能供其他程序使用。";
    }

    private static bool CleanOrigin(string value, string scheme, out Uri uri)
    {
        uri = null!;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var parsed) || parsed.Scheme != scheme || parsed.AbsolutePath != "/"
            || parsed.UserInfo.Length != 0 || parsed.Query.Length != 0 || parsed.Fragment.Length != 0)
            return false;
        uri = parsed;
        return true;
    }

    private static RegistryEntry? ReadRegistry(string name, bool machine)
    {
        using var key = machine ? Registry.LocalMachine.OpenSubKey(MachineKey) : Registry.CurrentUser.OpenSubKey(UserKey);
        return ReadRegistryValue(key, name);
    }

    private static RegistryEntry? ReadRegistryValue(RegistryKey? key, string name)
    {
        if (key is null) return null;
        // 不展开 REG_EXPAND_SZ，备份并恢复其原始文本与类型。
        var missing = new object();
        var raw = key.GetValue(name, missing, RegistryValueOptions.DoNotExpandEnvironmentNames);
        RegistryValueKind kind;
        try { kind = key.GetValueKind(name); }
        catch (IOException) when (ReferenceEquals(raw, missing)) { return null; }
        return new(kind, raw as string);
    }

    private static bool ExchangeRegistryUser(string name, RegistryEntry? expected, RegistryEntry? next)
    {
        using var user = Registry.CurrentUser.OpenSubKey(UserKey, writable: true);
        // Windows 的注册表读写不是原子比较交换；使用同一个句柄紧邻写入复核。
        if (user is null || ReadRegistryValue(user, name) != expected) return false;
        if (next is null) user.DeleteValue(name, throwOnMissingValue: true);
        else user.SetValue(name, next.Value!, next.Kind);
        return true;
    }

    private string Storage(bool create)
    {
        var path = Path.GetFullPath(_storage);
        if (!Path.IsPathFullyQualified(_storage) || path.Length < 3 || !char.IsAsciiLetter(path[0])
            || path[1] != ':' || path.IndexOf(':', 2) >= 0 || new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed)
            throw new IOException();
        ReparseGuard.Demand(path, "");
        if (create && !Directory.Exists(path)) new SubscriptionFiles().SecureDirectory(path);
        if (Directory.Exists(path))
        {
            if (!string.Equals(ReparseGuard.ResolveFinalPath(path), path, StringComparison.OrdinalIgnoreCase)) throw new IOException();
        }
        else if (create || File.Exists(path)) throw new IOException();
        return path;
    }

    private static RegistryEntry? ReadBackup(string storage, string name)
        => ReadBackupFile(Path.Combine(storage, name + ".pending"), name)
            ?? ReadBackupFile(Path.Combine(storage, name + ".backup"), name);

    private static RegistryEntry? ReadBackupFile(string path, string name)
    {
        ReparseGuard.Demand(path, "");
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            CheckHandle(path, stream);
            if (stream.Length is <= 0 or > MaxBackup) throw new IOException();
            var cipher = new byte[(int)stream.Length];
            stream.ReadExactly(cipher);
            var plain = ProtectedData.Unprotect(cipher, null, DataProtectionScope.CurrentUser);
            var backup = JsonSerializer.Deserialize<Backup>(plain);
            return backup?.Name == name && Supported(backup.Entry) ? backup.Entry : throw new IOException();
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
    }

    private static void AtomicBackup(string storage, string target, byte[] bytes)
    {
        if (bytes.Length > MaxBackup) throw new IOException();
        var temp = Path.Combine(storage, ".aeg-" + Guid.NewGuid().ToString("N") + ".tmp");
        var created = false;
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                CheckHandle(temp, stream);
                stream.Write(bytes);
                stream.Flush(true);
            }
            ReparseGuard.Demand(temp, "");
            ReparseGuard.Demand(target, "");
            File.Move(temp, target, overwrite: true);
        }
        finally { if (created) TryDelete(temp); }
    }

    private static void CheckHandle(string path, FileStream stream)
    {
        if (!string.Equals(ReparseGuard.FinalPath(stream.SafeFileHandle), path, StringComparison.OrdinalIgnoreCase))
            throw new IOException();
    }

    private static void TryDelete(string path)
    {
        try { ReparseGuard.Demand(path, ""); File.Delete(path); }
        catch (Exception ex) when (Expected(ex)) { }
    }

    private static bool Supported(RegistryEntry? entry)
        => entry is { Kind: RegistryValueKind.String or RegistryValueKind.ExpandString, Value: { Length: > 0 and <= MaxValue } value }
            && !value.Contains('\0');

    private static string Identity(RegistryEntry entry)
        => Convert.ToHexString(SHA256.HashData(MemoryMarshal.AsBytes(((char)entry.Kind + entry.Value!).AsSpan())));

    private static bool Expected(Exception ex) => ex is IOException or UnauthorizedAccessException or SecurityException
        or CryptographicException or ArgumentException or NotSupportedException or JsonException;
}
