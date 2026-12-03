using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Aeg.Core.Install;

public record PayloadFile(string Path, string Sha256);
public record PayloadManifest(string Version, PayloadFile[] Files);
public record ShortcutSpec(string Name, string Arguments, bool Desktop = false);

public static class InstallRules
{
    public static string Root(string? root) => Path.GetFullPath(root ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AiEgressGuard"));
    public static string App(string root) => Path.Combine(root, "app");
    public static string VersionDirectory(string root, string version) => Path.Combine(App(root), version);
    public static bool CheckLauncherMutex(bool rootWasSpecified) => !rootWasSpecified;
    public static string CompletionButtonText(IEnumerable<string> configCandidates)
        => configCandidates.Any(File.Exists) ? "打开 Aegis" : "打开并开始设置";

    // Only the user's own folders: %ProgramData%\AiEgressGuard can be created by any account (W43 A3).
    public static IEnumerable<string> ConfigCandidates(string root)
    {
        var local = Root(null);
        foreach (var directory in new[] { root, local }.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            yield return Path.Combine(directory, "p0", "guard.config.json");
            yield return Path.Combine(directory, "guard.config.json");
        }
    }
    // Start menu and desktop carry only "Aegis" (user decision 2026-11-14, test 8 step 32).
    // "--launch web|desktop" still works for anyone who made their own shortcut.
    public static ShortcutSpec[] Shortcuts() => [new("Aegis", "", Desktop: true)];
    /// <summary>Shortcuts earlier versions created; removed on upgrade, launch and uninstall.</summary>
    // The English names come from the old scripts/create-shortcuts.ps1 used on the author's own machine
    // (they point at a repo build and would keep starting the old launcher after an upgrade).
    public static readonly string[] RetiredShortcutNames = ["Claude 网页（受保护）", "Claude（受保护）", "Claude (protected)", "Claude Web (protected)"];
    public static Dictionary<string, object> UninstallValues(string root, string version) => new() {
        ["DisplayName"] = "Aegis · Clavis", ["DisplayVersion"] = version, ["Publisher"] = "AI Egress Guard",
        ["InstallLocation"] = VersionDirectory(root, version), ["UninstallString"] = "\"" + Path.Combine(VersionDirectory(root, version), "AegLauncher.exe") + "\" --uninstall",
        ["NoModify"] = 1, ["NoRepair"] = 1 };
    public static bool Forbidden(string path)
    {
        var parts = path.Replace('\\', '/').Split('/');
        var name = parts[^1];
        return parts.Any(p => p.Equals("p0", StringComparison.OrdinalIgnoreCase) || p.Equals("traffic", StringComparison.OrdinalIgnoreCase) || p.Equals("reports", StringComparison.OrdinalIgnoreCase)) ||
            name.EndsWith(".log", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase) ||
            (name.EndsWith(".json", StringComparison.OrdinalIgnoreCase) && !name.Equals("manifest.json", StringComparison.OrdinalIgnoreCase) && !name.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase) && !name.EndsWith(".runtimeconfig.json", StringComparison.OrdinalIgnoreCase));
    }
    public static PayloadManifest CreateManifest(string directory, string version) => new(version, Directory.GetFiles(directory, "*", SearchOption.AllDirectories)
        .Select(p => new PayloadFile(Path.GetRelativePath(directory, p).Replace('\\', '/'), Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p)))))
        .OrderBy(f => f.Path, StringComparer.Ordinal).ToArray());
    public static void Validate(string directory, PayloadManifest manifest)
    {
        var actual = CreateManifest(directory, manifest.Version).Files.Where(f => !f.Path.Equals("manifest.json", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (manifest.Files.Any(f => Forbidden(f.Path) || Path.IsPathRooted(f.Path) || f.Path.Split('/', '\\').Any(p => p is ".." or "." or "")) ||
            actual.Length != manifest.Files.Length || actual.Any(a => !manifest.Files.Any(m => m.Path == a.Path && string.Equals(m.Sha256, a.Sha256, StringComparison.OrdinalIgnoreCase))))
            throw new InvalidDataException("安装文件清单校验失败。");
    }
    public static PayloadManifest ReadManifest(string directory) => JsonSerializer.Deserialize<PayloadManifest>(File.ReadAllText(Path.Combine(directory, "manifest.json")), new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? throw new InvalidDataException("安装清单无效。");

    // Builtin core payload (B7): the fixed Mihomo release, its GPL license and a source-code notice
    // all live in the "core" subdirectory of each installed version. The build script writes the same
    // fixed names; keep them in sync with scripts/build-release.ps1.
    public const string LicenseFileName = "mihomo-GPL-3.0.txt";
    public const string SourceDescriptionFileName = "mihomo-source.txt";

    public static string SourceDescription(CoreReleaseInfo expected) => string.Join('\n',
        "mihomo " + expected.Version + " (" + expected.Architecture + ")",
        "SHA-256: " + expected.Sha256.ToLowerInvariant(),
        "Source archive: " + expected.SourceArchive,
        "Source revision: " + expected.SourceRevision);

    public static string LicenseText()
    {
        using var stream = typeof(InstallRules).Assembly.GetManifestResourceStream("Aeg.Core.mihomo-GPL-3.0.txt")
            ?? throw new InvalidDataException("GPL 许可证资源缺失。");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    public static void ValidateCorePayload(string directory, CoreReleaseInfo expected)
    {
        if (expected.Sha256.Length != 64 || !expected.Sha256.All(Uri.IsHexDigit))
            throw new InvalidDataException("固定内核清单摘要无效。");
        if (string.IsNullOrWhiteSpace(expected.FileName) || expected.FileName != Path.GetFileName(expected.FileName)
            || expected.FileName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new InvalidDataException("固定内核清单文件名无效。");
        var corePath = Path.Combine(directory, "core", expected.FileName);
        if (!File.Exists(corePath)) throw new InvalidDataException("固定内核缺失。");
        if (!CoreRelease.Verify(corePath, expected)) throw new InvalidDataException("固定内核摘要未通过校验。");
        var licensePath = Path.Combine(directory, "core", LicenseFileName);
        if (!File.Exists(licensePath) || Normalize(File.ReadAllText(licensePath)) != Normalize(LicenseText()))
            throw new InvalidDataException("固定内核许可证缺失或与预期不符。");
        var sourcePath = Path.Combine(directory, "core", SourceDescriptionFileName);
        if (!File.Exists(sourcePath) || Normalize(File.ReadAllText(sourcePath)) != Normalize(SourceDescription(expected)))
            throw new InvalidDataException("固定内核源码说明缺失或与预期不符。");
    }

    private static string Normalize(string text) => text.TrimStart('\uFEFF').Replace("\r\n", "\n").Trim();
}
