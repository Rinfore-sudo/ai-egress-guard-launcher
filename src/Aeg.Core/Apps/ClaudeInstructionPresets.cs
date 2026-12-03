using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aeg.Core.Install;
using Aeg.Core.Win;

namespace Aeg.Core.Apps;

public sealed record ClaudeInstructionPresetItem(string Id, string Name);
public sealed record ClaudeInstructionPresetsView(IReadOnlyList<ClaudeInstructionPresetItem> Items, bool CanRestore, string? Reason);
public sealed record ClaudeInstructionPresetResult(bool Ok, string Message);

/// <summary>仅切换 Claude Code 当前配置目录中的全局 CLAUDE.md，不解析或跟随导入。</summary>
public sealed class ClaudeInstructionPresets
{
    private const int MaxName = 40, MaxPresets = 16, MaxInstructions = 64 * 1024, MaxShelf = 2 * 1024 * 1024;
    private const string ShelfFile = "presets.dat";
    private const string Unavailable = "无法安全读取或写入全局 CLAUDE.md。请检查本地目录权限、文件占用和预设备份。";
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly object Gate = new();
    private readonly Func<string?> _configuration;
    private readonly string _storage;
    private readonly Func<byte[], byte[]> _protect, _unprotect;

    private sealed record Preset(string Id, string Name, byte[] Content);
    private sealed record Undo(string Target, byte[]? Original, string? AppliedHash);
    private sealed record Shelf(Preset[] Items, Undo? Backup = null, Undo? Pending = null);

    public ClaudeInstructionPresets() : this(DefaultConfiguration,
        Path.Combine(AuditLog.UserDataDir(), "claude-instruction-presets")) { }

    internal ClaudeInstructionPresets(Func<string?> configuration, string storage,
        Func<byte[], byte[]>? protect = null, Func<byte[], byte[]>? unprotect = null)
    {
        _configuration = configuration;
        _storage = storage;
        _protect = protect ?? (data => ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser));
        _unprotect = unprotect ?? (data => ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser));
    }

    private static string? DefaultConfiguration()
    {
        var configured = Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR");
        if (!string.IsNullOrWhiteSpace(configured))
            return configured.Contains(',') ? null : configured;
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return home.Length == 0 ? null : Path.Combine(home, ".claude");
    }

    public ClaudeInstructionPresetsView Read()
    {
        lock (Gate)
        {
            try
            {
                var target = Target();
                var (shelf, _) = ReadShelf(Storage(create: false));
                var current = ReadBytes(target, MaxInstructions);
                var restore = MatchingUndo(shelf, target, current);
                var reason = shelf.Backup is not null || shelf.Pending is not null
                    ? restore is null ? "当前说明文件已变化或配置目录已切换，暂不可恢复。" : null
                    : current is null ? "当前配置目录还没有全局 CLAUDE.md。" : null;
                return new(shelf.Items.Select(p => new ClaudeInstructionPresetItem(p.Id, p.Name)).ToArray(), restore is not null, reason);
            }
            catch (Exception ex) when (Expected(ex)) { return new([], false, Unavailable); }
        }
    }

    public ClaudeInstructionPresetResult SaveCurrent(string name)
    {
        name = name?.Trim() ?? "";
        if (!ValidName(name)) return new(false, $"预设名称须为 1–{MaxName} 个字符，不含控制字符。");
        return Change((target, storage, shelf, raw) =>
        {
            var current = ReadBytes(target, MaxInstructions);
            if (current is null) return new(false, "当前配置目录没有全局 CLAUDE.md，未保存预设。");
            _ = Utf8.GetCharCount(current);
            if (shelf.Items.Any(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)))
                return new(false, "已存在同名预设，请使用其他名称。");
            if (shelf.Items.Length >= MaxPresets) return new(false, $"最多保存 {MaxPresets} 个预设。");
            WriteShelf(storage, raw, shelf with { Items = [.. shelf.Items, new(Guid.NewGuid().ToString("N"), name, current)] });
            return new(true, "已在本机加密保存预设。");
        });
    }

    public ClaudeInstructionPresetResult Apply(string id)
        => !ValidId(id) ? new(false, "预设无效，请刷新列表。") :
            Change((target, storage, shelf, raw) =>
            {
                var preset = shelf.Items.FirstOrDefault(p => p.Id == id);
                if (preset is null) return new(false, "预设已不存在，请刷新列表。");
                return Switch(target, storage, shelf, raw, ReadBytes(target, MaxInstructions), preset.Content, restoring: false);
            });

    public ClaudeInstructionPresetResult Restore()
        => Change((target, storage, shelf, raw) =>
        {
            var current = ReadBytes(target, MaxInstructions);
            var backup = MatchingUndo(shelf, target, current);
            return backup is null ? new(false, "当前说明文件与上次切换不一致，未覆盖。")
                : Switch(target, storage, shelf, raw, current, backup.Original, restoring: true);
        });

    private ClaudeInstructionPresetResult Change(Func<string, string, Shelf, byte[]?, ClaudeInstructionPresetResult> operation)
    {
        lock (Gate)
        {
            try
            {
                var target = Target();
                var storage = Storage(create: true);
                var lockPath = Path.Combine(storage, ".presets.lock");
                ReparseGuard.Demand(lockPath, "");
                using var lease = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                DemandSamePath(lockPath, lease);
                var (shelf, raw) = ReadShelf(storage);
                return operation(target, storage, shelf, raw);
            }
            catch (Exception ex) when (Expected(ex)) { return new(false, Unavailable); }
        }
    }

    private ClaudeInstructionPresetResult Switch(string target, string storage, Shelf shelf, byte[]? raw,
        byte[]? current, byte[]? next, bool restoring)
    {
        if (Equal(current, next)) return new(true, "全局 CLAUDE.md 已是该版本，未改动。");
        // 先持久化并回读新备份（包括原文件不存在），不覆盖仍可用的上一份备份。
        // 若进程中断，以目标路径和写入后的摘要区分已生效的备份。
        var pending = new Undo(target, current, Hash(next));
        var staged = shelf with { Backup = MatchingUndo(shelf, target, current) ?? shelf.Backup, Pending = pending };
        var stagedRaw = WriteShelf(storage, raw, staged);
        if (!Equal(ReadBytes(Path.Combine(storage, ShelfFile), MaxShelf), stagedRaw))
            return new(false, "备份校验失败，未写入全局 CLAUDE.md。");

        if (!Replace(target, current, next, MaxInstructions))
            return new(false, "检测到说明文件被其他程序改动，未覆盖。");
        if (!Equal(ReadBytes(target, MaxInstructions), next))
            return new(false, "写入后说明文件又发生变化，已保留备份，请检查当前文件。");
        // 已有加密的待提交记录。若此时无法落盘，读取时仍可依据摘要恢复。
        try { WriteShelf(storage, stagedRaw, staged with { Backup = pending, Pending = null }); }
        catch (Exception ex) when (Expected(ex)) { }
        return new(true, restoring ? "已恢复上一版本，恢复前的版本也已备份。" : "已切换全局 CLAUDE.md，并保留上一版本备份。");
    }

    private static Undo? MatchingUndo(Shelf shelf, string target, byte[]? current)
    {
        var hash = Hash(current);
        return Matches(shelf.Pending) ? shelf.Pending : Matches(shelf.Backup) ? shelf.Backup : null;
        bool Matches(Undo? undo) => undo is not null && string.Equals(undo.Target, target, StringComparison.OrdinalIgnoreCase)
            && string.Equals(undo.AppliedHash, hash, StringComparison.Ordinal);
    }

    private (Shelf Shelf, byte[]? Raw) ReadShelf(string storage)
    {
        var raw = ReadBytes(Path.Combine(storage, ShelfFile), MaxShelf);
        if (raw is null) return (new([]), null);
        var plain = _unprotect(raw);
        var shelf = plain.Length <= MaxShelf ? JsonSerializer.Deserialize<Shelf>(plain) : null;
        if (shelf?.Items is null || shelf.Items.Length > MaxPresets ||
            shelf.Items.Any(p => p is null || !ValidId(p.Id) || !ValidName(p.Name) || p.Content is null || p.Content.Length > MaxInstructions)
            || shelf.Items.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != shelf.Items.Length
            || !ValidUndo(shelf.Backup) || !ValidUndo(shelf.Pending))
            throw new IOException();
        return (shelf, raw);
    }

    private byte[] WriteShelf(string storage, byte[]? expected, Shelf shelf)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(shelf);
        var encrypted = _protect(plain);
        if (encrypted.Length > MaxShelf || !plain.AsSpan().SequenceEqual(_unprotect(encrypted))
            || !Replace(Path.Combine(storage, ShelfFile), expected, encrypted, MaxShelf))
            throw new IOException();
        return encrypted;
    }

    private string Target() => Path.Combine(DirectoryPath(_configuration(), mustExist: true), "CLAUDE.md");

    private string Storage(bool create)
    {
        var path = DirectoryPath(_storage, mustExist: false);
        if (create && !Directory.Exists(path))
        {
            new SubscriptionFiles().SecureDirectory(path);
            return DirectoryPath(path, mustExist: true);
        }
        return path;
    }

    private static string DirectoryPath(string? raw, bool mustExist)
    {
        // 只接受常规盘符绝对路径。UNC、设备命名空间和额外冒号（NTFS 替代数据流）直接拒绝。
        if (raw is not { Length: >= 3 } || !char.IsAsciiLetter(raw[0]) || raw[1] != ':'
            || raw.IndexOf(':', 2) >= 0 || !Path.IsPathFullyQualified(raw))
            throw new IOException();
        var path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(raw));
        var root = Path.GetPathRoot(path);
        if (root is null || string.Equals(path, root, StringComparison.OrdinalIgnoreCase) || new DriveInfo(root).DriveType != DriveType.Fixed)
            throw new IOException();
        ReparseGuard.Demand(path, "");
        if (!Directory.Exists(path))
        {
            if (mustExist || File.Exists(path)) throw new IOException();
            return path;
        }
        if (!string.Equals(ReparseGuard.ResolveFinalPath(path), path, StringComparison.OrdinalIgnoreCase))
            throw new IOException();
        return path;
    }

    private static byte[]? ReadBytes(string path, int limit)
    {
        ReparseGuard.Demand(path, "");
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            return ReadOpen(path, stream, limit);
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
    }

    private static byte[] ReadOpen(string path, FileStream stream, int limit)
    {
        DemandSamePath(path, stream);
        if (!stream.CanSeek || stream.Length > limit) throw new IOException();
        var bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1) throw new IOException();
        return bytes;
    }

    private static void DemandSamePath(string path, FileStream stream)
    {
        if (!string.Equals(ReparseGuard.FinalPath(stream.SafeFileHandle), path, StringComparison.OrdinalIgnoreCase))
            throw new IOException();
    }

    private static bool Replace(string path, byte[]? expected, byte[]? next, int limit)
    {
        var directory = DirectoryPath(Path.GetDirectoryName(path), mustExist: true);
        var temporary = Path.Combine(directory, ".aeg-" + Guid.NewGuid().ToString("N") + ".tmp");
        var created = false;
        try
        {
            if (next is not null)
            {
                using var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                created = true;
                DemandSamePath(temporary, stream);
                stream.Write(next);
                stream.Flush(true);
            }

            // 持只读句柄拒绝并行的原地写入；替换需要允许删除共享。
            // 再打开当前路径比较一次，防止在生成临时文件时被改写或替换。
            ReparseGuard.Demand(path, "");
            using var held = expected is not null
                ? new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete) : null;
            if ((held is not null && !Equal(ReadOpen(path, held, limit), expected))
                || !Equal(ReadBytes(path, limit), expected))
                return false;
            ReparseGuard.Demand(path, "");
            if (next is null) File.Delete(path);
            else if (expected is null) File.Move(temporary, path, overwrite: false);
            else File.Replace(temporary, path, null);
            return true;
        }
        finally
        {
            if (created) { try { ReparseGuard.Demand(temporary, ""); File.Delete(temporary); } catch { } }
        }
    }

    private static bool ValidName(string? name)
    {
        if (name is not { Length: > 0 and <= MaxName } ||
            name.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format))
            return false;
        try { _ = Utf8.GetByteCount(name); return true; }
        catch (EncoderFallbackException) { return false; }
    }
    private static bool ValidId(string? id) => id is { Length: 32 } &&
        id.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    private static bool ValidUndo(Undo? undo) => undo is null ||
        (!string.IsNullOrEmpty(undo.Target) && (undo.Original is null || undo.Original.Length <= MaxInstructions)
        && (undo.AppliedHash is null || (undo.AppliedHash.Length == 64 && undo.AppliedHash.All(char.IsAsciiHexDigit))));
    private static string? Hash(byte[]? value) => value is null ? null : Convert.ToHexString(SHA256.HashData(value));
    private static bool Equal(byte[]? left, byte[]? right) => left is null ? right is null : right is not null && left.AsSpan().SequenceEqual(right);
    private static bool Expected(Exception ex) => ex is IOException or UnauthorizedAccessException or SecurityException
        or CryptographicException or ArgumentException or NotSupportedException or JsonException;
}
