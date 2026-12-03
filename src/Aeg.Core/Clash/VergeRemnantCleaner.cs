using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Aeg.Core.Install;
using Aeg.Core.Win;

namespace Aeg.Core.Clash;

/// <summary>扫描 Clash Verge 残留的 Aegis 脚本与规则选中记录的结果。</summary>
public sealed record VergeRemnantScan(
    bool HasRemnant,
    string VergeDir,
    IReadOnlyList<string> ManagedScripts,
    int SelectedLinesCount,
    string Summary,
    bool BlockedByLink = false,
    string? Error = null);

/// <summary>执行 Clash Verge 残留清理后的结果。</summary>
public sealed record VergeRemnantCleanResult(
    bool Ok,
    bool Changed,
    string? BackupDir,
    IReadOnlyList<string> RestoredScripts,
    int RemovedSelectionsCount,
    string Detail,
    VergeRemnantScan Remaining);

/// <summary>
/// 扫描并安全清理 Clash Verge 目录中遗留的旧版 Aegis 托管脚本（<c>// AEG-MANAGED</c>）及
/// <c>profiles.yaml</c> 中的 <c>AEG-*</c> 分组选中记录（W61）。
/// <para>
/// 仅在检测到真实 Aegis 头部时才介入，绝不误改用户自带增强脚本，也绝不主动终止或重启用户正在使用的 Clash Verge 进程。
/// </para>
/// </summary>
public static class VergeRemnantCleaner
{
    private static readonly Regex ManagedHeaderRegex = new(
        @"\A(?:\uFEFF)?// AEG-MANAGED\s+(?:v2|v3|v3-b8)(?:\r?\n|\z)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static bool IsManagedScript(string? content)
        => !string.IsNullOrEmpty(content) && ManagedHeaderRegex.IsMatch(content);

    public static VergeRemnantScan Scan(string? vergeDir = null)
    {
        var dir = ResolveVergeDir(vergeDir);
        if (!Directory.Exists(dir))
            return new(false, dir, [], 0, "未检测到 Clash Verge 配置目录");

        if (ReparseGuard.FirstLink(dir) is { } dirLink)
            return new(false, dir, [], 0, "Clash Verge 目录包含重解析点，已跳过扫描：" + Path.GetFileName(dirLink), BlockedByLink: true, Error: "重解析点拒绝扫描");

        try
        {
            var profilesDir = Path.Combine(dir, "profiles");
            if (Directory.Exists(profilesDir) && ReparseGuard.FirstLink(profilesDir) is { } profilesLink)
                return LinkBlocked(dir, profilesLink);

            var scripts = new List<string>();
            foreach (var scriptPath in EnumerateCandidateScripts(dir))
            {
                if (ReparseGuard.FirstLink(scriptPath) is { } scriptLink)
                    return LinkBlocked(dir, scriptLink);
                var text = ReadTextShared(scriptPath);
                if (IsManagedScript(text))
                    scripts.Add(scriptPath);
            }

            var selectionCount = 0;
            var profilesYaml = Path.Combine(dir, "profiles.yaml");
            if (File.Exists(profilesYaml) || ReparseGuard.IsLink(profilesYaml))
            {
                if (ReparseGuard.FirstLink(profilesYaml) is { } yamlLink)
                    return LinkBlocked(dir, yamlLink);
                var yaml = ReadTextShared(profilesYaml);
                selectionCount = CountRemovedSelectionLines(yaml);
            }

            var hasRemnant = scripts.Count > 0 || selectionCount > 0;
            var summary = hasRemnant
                ? $"发现 {scripts.Count} 个旧版 Aegis 托管脚本、{selectionCount} 行 AEG 规则选中记录"
                : "未发现旧版 Aegis 残留";
            return new(hasRemnant, dir, scripts, selectionCount, summary);
        }
        catch (Exception ex)
        {
            return new(false, dir, [], 0, "扫描 Clash Verge 目录失败：" + ex.Message, Error: ex.Message);
        }
    }

    private static VergeRemnantScan LinkBlocked(string dir, string linkPath)
        => new(false, dir, [], 0, "Clash Verge 路径包含重解析点，已拒绝处理：" + Path.GetFileName(linkPath),
            BlockedByLink: true, Error: "重解析点拒绝操作");

    public static VergeRemnantCleanResult Clean(string dataDir, string? vergeDir = null)
    {
        var dir = ResolveVergeDir(vergeDir);
        using var held = ChangeLock.TryEnterRaw(ChangeLock.GuiWaitMs);
        if (held is null)
        {
            var scan = Scan(dir);
            return new(false, false, null, [], 0, "其他配置操作正在进行，请稍后重试。", scan);
        }

        try
        {
            if (!Directory.Exists(dir))
            {
                var emptyScan = new VergeRemnantScan(false, dir, [], 0, "未检测到 Clash Verge 配置目录");
                return new(true, false, null, [], 0, "未检测到 Clash Verge 配置目录，无需清理。", emptyScan);
            }

            ReparseGuard.Demand(dir);
            var profilesDir = Path.Combine(dir, "profiles");
            if (Directory.Exists(profilesDir))
                ReparseGuard.Demand(profilesDir);

            var preScan = Scan(dir);
            if (preScan.BlockedByLink)
                return new(false, false, null, [], 0, preScan.Summary, preScan);
            if (!preScan.HasRemnant)
                return new(true, false, null, [], 0, "Clash Verge 目录已干净，未发现旧版 Aegis 残留。", preScan);

            var backupRoot = Path.Combine(dataDir, "clash-backup");
            if (Directory.Exists(backupRoot)) ReparseGuard.Demand(backupRoot);
            Directory.CreateDirectory(backupRoot);
            ReparseGuard.Demand(backupRoot);

            var backupDir = Path.Combine(backupRoot, $"verge-remnant-{DateTime.Now:yyyyMMdd-HHmmss-fff}");
            Directory.CreateDirectory(backupDir);
            ReparseGuard.Demand(backupDir);

            var (manifest, verifiedBackup) = TryLoadVerifiedBackup(dataDir);
            var restoredScripts = new List<string>();
            var changed = false;

            foreach (var scriptPath in preScan.ManagedScripts)
            {
                ReparseGuard.Demand(scriptPath);
                var rawBytes = ReadBytesShared(scriptPath);
                var rawText = Encoding.UTF8.GetString(rawBytes);
                if (!IsManagedScript(rawText))
                    continue;

                var backupFile = Path.Combine(backupDir, Path.GetFileName(scriptPath));
                ReparseGuard.WriteNewFile(backupFile, rawBytes);

                var useManifestBackup = manifest is not null
                    && verifiedBackup is not null
                    && string.Equals(Path.GetFullPath(manifest.ScriptPath), Path.GetFullPath(scriptPath), StringComparison.OrdinalIgnoreCase);

                var replacement = useManifestBackup
                    ? verifiedBackup!
                    : Encoding.UTF8.GetBytes(Uninstaller.DefaultScript + Environment.NewLine);

                ReparseGuard.WriteNewFile(scriptPath, replacement);
                restoredScripts.Add(scriptPath);
                changed = true;
            }

            var removedSelections = 0;
            var profilesYaml = Path.Combine(dir, "profiles.yaml");
            if (File.Exists(profilesYaml))
            {
                ReparseGuard.Demand(profilesYaml);
                var rawBytes = ReadBytesShared(profilesYaml);
                var yaml = ReadTextShared(profilesYaml);
                var cleaned = Uninstaller.RemoveSelections(yaml);
                removedSelections = CountRemovedSelectionLines(yaml, cleaned);
                if (!string.Equals(yaml, cleaned, StringComparison.Ordinal))
                {
                    ReparseGuard.WriteNewFile(Path.Combine(backupDir, "profiles.yaml"), rawBytes);
                    ReparseGuard.WriteNewFile(profilesYaml, new UTF8Encoding(false).GetBytes(cleaned));
                    changed = true;
                }
            }

            var postScan = Scan(dir);
            if (!changed)
            {
                try { if (Directory.Exists(backupDir) && !Directory.EnumerateFileSystemEntries(backupDir).Any()) Directory.Delete(backupDir); } catch { }
            }

            var detail = changed
                ? $"已备份并还原 {restoredScripts.Count} 个 Clash Verge 脚本、清理 {removedSelections} 行 AEG 规则记录（备份目录：{backupDir}）。请刷新 Clash Verge 订阅配置或重启一次 Clash Verge（切回「规则模式」）。"
                : "未执行文件修改。";
            return new(!postScan.HasRemnant, changed, changed ? backupDir : null, restoredScripts, removedSelections, detail, postScan);
        }
        catch (Exception ex)
        {
            var post = Scan(dir);
            return new(false, false, null, [], 0, "清理 Clash Verge 残留失败：" + ex.Message, post);
        }
    }

    private static string ResolveVergeDir(string? vergeDir)
        => string.IsNullOrWhiteSpace(vergeDir) ? VergeNodeImport.DefaultDataDir : Path.GetFullPath(vergeDir);

    private static IReadOnlyList<string> EnumerateCandidateScripts(string vergeDir)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ordered = new List<string>();
        void TryAdd(string? p)
        {
            if (string.IsNullOrWhiteSpace(p)) return;
            var full = Path.GetFullPath(p);
            if (File.Exists(full) && seen.Add(full))
                ordered.Add(full);
        }

        try { TryAdd(ClashProvisioner.ResolveScriptFile(vergeDir)); } catch { }

        var profilesDir = Path.Combine(vergeDir, "profiles");
        if (Directory.Exists(profilesDir) && ReparseGuard.FirstLink(profilesDir) is null)
        {
            foreach (var file in Directory.EnumerateFiles(profilesDir, "*.js").OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
                TryAdd(file);
        }
        return ordered;
    }

    private static (InstallManifest? Manifest, byte[]? BackupBytes) TryLoadVerifiedBackup(string dataDir)
    {
        try
        {
            var manifestPath = Path.Combine(dataDir, "install-manifest.json");
            if (!File.Exists(manifestPath)) return (null, null);
            var manifest = InstallManifestStore.Read(manifestPath);
            if (string.IsNullOrWhiteSpace(manifest.BackupFile) || !File.Exists(manifest.BackupFile))
                return (manifest, null);
            if (ReparseGuard.FirstLink(manifest.BackupFile) is not null)
                return (manifest, null);
            var bytes = ReadBytesShared(manifest.BackupFile);
            var sha = Convert.ToHexString(SHA256.HashData(bytes));
            if (!sha.Equals(manifest.BackupSha256, StringComparison.OrdinalIgnoreCase))
                return (manifest, null);
            if (IsManagedScript(Encoding.UTF8.GetString(bytes)))
                return (manifest, null);
            return (manifest, bytes);
        }
        catch
        {
            return (null, null);
        }
    }

    private static byte[] ReadBytesShared(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return memory.ToArray();
    }

    private static string ReadTextShared(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    private static int CountRemovedSelectionLines(string yaml) => CountRemovedSelectionLines(yaml, Uninstaller.RemoveSelections(yaml));

    private static int CountRemovedSelectionLines(string before, string after)
    {
        static int LineCount(string s) => s.Length == 0 ? 0 : s.Replace("\r\n", "\n").Split('\n').Length;
        return Math.Max(0, LineCount(before) - LineCount(after));
    }
}
