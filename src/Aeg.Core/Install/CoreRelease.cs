using System.Security.Cryptography;
using System.Text.Json;

namespace Aeg.Core.Install;

public sealed record CoreReleaseInfo(string Version, string Architecture, string FileName, string Sha256,
    string SourceArchive, string SourceRevision);

public static class CoreRelease
{
    public static CoreReleaseInfo Expected
    {
        get
        {
            using var stream = typeof(CoreRelease).Assembly.GetManifestResourceStream("Aeg.Core.core-release.json")!;
            return JsonSerializer.Deserialize<CoreReleaseInfo>(stream, GuardConfig.JsonOptions)
                ?? throw new InvalidDataException("固定内核清单无效");
        }
    }

    public static bool Verify(string path, CoreReleaseInfo expected, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (expected.Sha256.Length != 64 || !expected.Sha256.All(Uri.IsHexDigit)) return false;
        try { return string.Equals(Hash(path, cancellationToken), expected.Sha256, StringComparison.OrdinalIgnoreCase); }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    internal static string Hash(string path, CancellationToken cancel = default)
    {
        using var stream = File.OpenRead(path);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[65536];
        int read;
        while ((read = stream.Read(buffer)) != 0) { cancel.ThrowIfCancellationRequested(); hash.AppendData(buffer, 0, read); }
        cancel.ThrowIfCancellationRequested();
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    public static string EnsureInstalled(string installDir, string dataDir, CancellationToken cancellationToken = default)
    {
        var expected = Expected;
        if (expected.Architecture != "windows-x64" || !Environment.Is64BitProcess)
            throw new InvalidDataException("固定内核架构不匹配");
        var source = Path.Combine(installDir, "core", expected.FileName);
        if (expected.Sha256.Length != 64 || !expected.Sha256.All(Uri.IsHexDigit) || !File.Exists(source) ||
            !string.Equals(Hash(source, cancellationToken), expected.Sha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("固定内核缺失或摘要未通过校验");
        return InstallCopy(source, dataDir, expected.Sha256, cancellationToken);
    }

    // Content-addressed copies never overwrite the main core. Move fails safely if a damaged copy is in use.
    internal static string InstallCopy(string source, string dataDir, string hash, CancellationToken cancel = default,
        Action<string, string>? copy = null)
    {
        cancel.ThrowIfCancellationRequested();
        var directory = Path.Combine(dataDir, "core", "versions", hash.ToUpperInvariant());
        Directory.CreateDirectory(directory);
        var target = Path.Combine(directory, Clash.BuiltinPaths.CoreExeName);
        var expected = new CoreReleaseInfo("local", "windows-x64", "", hash, "", "");
        if (Verify(target, expected, cancel)) return target;
        var staging = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            cancel.ThrowIfCancellationRequested();
            if (copy is null)
            {
                using var from = File.OpenRead(source);
                using var to = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                var buffer = new byte[65536];
                int read;
                while ((read = from.Read(buffer)) != 0) { cancel.ThrowIfCancellationRequested(); to.Write(buffer, 0, read); }
                to.Flush(true);
            }
            else copy(source, staging);
            if (!string.Equals(Hash(staging, cancel), hash, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("内核副本摘要校验失败");
            cancel.ThrowIfCancellationRequested();
            File.Move(staging, target, true);
            return target;
        }
        finally { if (File.Exists(staging)) File.Delete(staging); }
    }
}
