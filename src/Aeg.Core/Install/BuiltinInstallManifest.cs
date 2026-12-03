using System.Text.Json;

namespace Aeg.Core.Install;

public sealed record BuiltinInstallManifest(string State, string CoreVersion, IReadOnlyList<string> OwnedFiles, string ConfigDigest)
{
    public static string FilePath(string dataDir) => Path.Combine(dataDir, "core", "builtin-install-manifest.json");
    public static BuiltinInstallManifest Read(string dataDir)
    {
        if (!SafeFile(dataDir, FilePath(dataDir))) throw new IOException("自有内核清单路径无效");
        var value = JsonSerializer.Deserialize<BuiltinInstallManifest>(File.ReadAllBytes(FilePath(dataDir)))
            ?? throw new IOException("自有内核清单缺失");
        if (value.State != "committed" || string.IsNullOrWhiteSpace(value.CoreVersion)
            || value.ConfigDigest is null || value.ConfigDigest.Length != 64 || !value.ConfigDigest.All(Uri.IsHexDigit)
            || value.OwnedFiles is null || value.OwnedFiles.Count == 0
            || value.OwnedFiles.Any(p => !SafeFile(dataDir, p))) throw new IOException("自有内核清单无效");
        return value;
    }
    public static bool SafeFile(string dataDir, string path)
    {
        try
        {
            if (!Path.IsPathFullyQualified(path)) return false;
            var root = Path.GetFullPath(dataDir).TrimEnd(Path.DirectorySeparatorChar);
            var core = Path.Combine(root, "core");
            var full = Path.GetFullPath(path);
            if (!full.StartsWith(core + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
                || full.IndexOf(':', 3) >= 0 || Directory.Exists(full)) return false;
            for (var part = full; part is not null; part = Path.GetDirectoryName(part))
            {
                if ((File.Exists(part) || Directory.Exists(part)) && (File.GetAttributes(part) & FileAttributes.ReparsePoint) != 0) return false;
            }
            return true;
        }
        catch { return false; }
    }
    public static void Write(string dataDir, string version, string digest)
    {
        var paths = Clash.BuiltinPaths.For(dataDir);
        var files = new[] { paths.Exe, paths.Config, paths.Subscription, paths.EncryptedSubscription, paths.LastGood,
            paths.State, paths.Transaction, Path.Combine(dataDir, "core", "identity.json"),
            Path.Combine(dataDir, "core", "good-generation.json"), FilePath(dataDir) }
            .Concat(EnumerateCore(dataDir)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (files.Any(p => !SafeFile(dataDir, p))) throw new IOException("自有内核路径无效");
        new FinalizeFiles().Write(FilePath(dataDir), JsonSerializer.SerializeToUtf8Bytes(new BuiltinInstallManifest("committed", version, files, digest)));
    }
    private static IEnumerable<string> EnumerateCore(string dataDir)
    {
        var core = Path.Combine(dataDir, "core");
        if (!Directory.Exists(core)) yield break;
        var pending = new Stack<string>(); pending.Push(core);
        while (pending.TryPop(out var directory))
        {
            if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0) throw new IOException("核心目录含重解析点");
            foreach (var file in Directory.EnumerateFiles(directory)) yield return file;
            foreach (var child in Directory.EnumerateDirectories(directory))
            {
                if (directory.Equals(core, StringComparison.OrdinalIgnoreCase)
                    && Path.GetFileName(child) is var name
                    && (name.Equals("transactions", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("generations", StringComparison.OrdinalIgnoreCase))) continue;
                pending.Push(child);
            }
        }
    }
}
