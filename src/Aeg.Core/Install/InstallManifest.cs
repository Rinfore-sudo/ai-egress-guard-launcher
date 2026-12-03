using System.Text.Json;

namespace Aeg.Core.Install;

public sealed record InstallManifest(string State, string ProfileUid, string ScriptPath, string BackupFile, string BackupSha256, string? Mode, bool? SystemProxy, bool? Tun, Dictionary<string, string> Selected, string? Failure = null);

public static class InstallManifestStore
{
    public static InstallManifest Read(string path) => JsonSerializer.Deserialize<InstallManifest>(File.ReadAllText(path)) ?? throw new InvalidDataException("安装清单无效。");
    public static void WritePending(string path, InstallManifest manifest)
    {
        if (manifest.State != "pending") throw new InvalidOperationException("安装清单必须先处于 pending 状态。");
        WriteAtomic(path, manifest);
    }
    public static void Commit(string path)
    {
        var manifest = Read(path);
        if (manifest.State != "pending") throw new InvalidOperationException("只有 pending 清单可以提交。");
        WriteAtomic(path, manifest with { State = "committed" });
    }
    public static void Fail(string path, string reason)
    {
        var manifest = Read(path);
        WriteAtomic(path, manifest with { State = "failed", Failure = reason });
    }
    private static void WriteAtomic(string path, InstallManifest manifest)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(manifest, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(temp, path, true);
    }
}
