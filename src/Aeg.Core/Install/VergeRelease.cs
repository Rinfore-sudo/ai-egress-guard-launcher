using System.Security.Cryptography;

namespace Aeg.Core.Install;

public enum VergeVerification { Match, NewVersion, WrongFile, HashMismatch, Unreadable, MissingSignature, WrongKey, BadSignature, MalformedSignature, VersionTooOld }
public record VergeReleaseInfo(string Version, string FileName, long Size, string Sha256, string DownloadPage);

public static class VergeRelease
{
    public static readonly VergeReleaseInfo Pinned = new("2.5.10", "Clash.Verge_2.5.10_x64-setup.exe", 60045702,
        "929da9303b643b80ce309ab29f618e37a5562f515d1fa55ebf5b86c822504450", "https://github.com/clash-verge-rev/clash-verge-rev/releases/latest");
    public static VergeVerification Verify(string path, VergeReleaseInfo? expected = null, string? publicKey = null)
    {
        expected ??= Pinned;
        try
        {
            if (File.Exists(path + ".sig"))
            {
                var verified = MinisignVerifier.Verify(path, path + ".sig", publicKey ?? MinisignVerifier.OfficialPublicKey);
                if (verified.Status == MinisignStatus.WrongKey) return VergeVerification.WrongKey;
                if (verified.Status == MinisignStatus.BadSignature) return VergeVerification.BadSignature;
                if (verified.Status != MinisignStatus.Valid) return VergeVerification.MalformedSignature;
                var name = Path.GetFileName(path);
                static string Normalize(string value) => value.Replace(" ", "").Replace(".", "");
                if (!Normalize(name).Equals(Normalize(verified.FileName!), StringComparison.OrdinalIgnoreCase) || !name.Contains("x64", StringComparison.OrdinalIgnoreCase) || !name.EndsWith("-setup.exe", StringComparison.OrdinalIgnoreCase) || name.Contains("fixed_webview2", StringComparison.OrdinalIgnoreCase)) return VergeVerification.WrongFile;
                if (!Version.TryParse(verified.Version, out var version)) return VergeVerification.MalformedSignature;
                var normalized = new Version(version.Major, version.Minor, Math.Max(0, version.Build));
                var minimum = new Version(2, 5, 10);
                return normalized < minimum ? VergeVerification.VersionTooOld : normalized > minimum ? VergeVerification.NewVersion : VergeVerification.Match;
            }
            if (!Path.GetFileName(path).Equals(expected.FileName, StringComparison.OrdinalIgnoreCase)) return VergeVerification.WrongFile;
            using var stream = File.OpenRead(path);
            if (stream.Length != expected.Size) return VergeVerification.WrongFile;
            return Convert.ToHexString(SHA256.HashData(stream)).Equals(expected.Sha256, StringComparison.OrdinalIgnoreCase) ? VergeVerification.Match : VergeVerification.HashMismatch;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return VergeVerification.Unreadable; }
    }

    public static Uri? SignatureDownloadUri(string path)
    {
        var name = Path.GetFileName(path);
        var match = System.Text.RegularExpressions.Regex.Match(name, @"^Clash\.Verge_(\d+\.\d+\.\d+)_x64-setup\.exe$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        return match.Success ? new Uri($"https://github.com/clash-verge-rev/clash-verge-rev/releases/download/v{match.Groups[1].Value}/{Uri.EscapeDataString(name)}.sig") : null;
    }
}
