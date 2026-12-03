using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Aeg.Core.Install;

public record SubscriptionProfile(string Uid, string? Script);
public record SubscriptionProfiles(string? Current, IReadOnlyList<SubscriptionProfile> Remote);

public static class SubscriptionImport
{
    public static string? FindExistingUid(string yaml, string url)
    {
        string? uid = null;
        foreach (var line in yaml.Split('\n'))
        {
            var item = Regex.Match(line, @"^\s*-\s*uid\s*:\s*['\"" ]?([^\s'\""#]+)");
            if (item.Success) { uid = item.Groups[1].Value; continue; }
            var value = Regex.Match(line, @"^\s*url\s*:\s*(.*?)\s*$");
            if (uid is not null && value.Success && value.Groups[1].Value.Trim().Trim('\'', '"') == url) return uid;
        }
        return null;
    }
    public static bool IsVergeProtocol(string vergeExe)
    {
        foreach (var root in new[] { Registry.CurrentUser, Registry.ClassesRoot })
        {
            using var key = root.OpenSubKey(root == Registry.CurrentUser
                ? @"Software\Classes\clash\shell\open\command" : @"clash\shell\open\command");
            var command = key?.GetValue(null) as string;
            if (string.IsNullOrWhiteSpace(command)) continue;
            var match = Regex.Match(command, "^\\s*(?:\"([^\"]+)\"|([^\\s]+))");
            if (match.Success && string.Equals(Path.GetFullPath(match.Groups[1].Success ? match.Groups[1].Value : match.Groups[2].Value), Path.GetFullPath(vergeExe), StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    public static async Task<SubscriptionProfile?> WaitForImportAsync(Func<string> readProfiles, IReadOnlySet<string> previousUids,
        string? existingUid, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var until = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < until)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var state = ParseProfiles(readProfiles());
            var profile = state.Remote.FirstOrDefault(p => p.Uid == existingUid || !previousUids.Contains(p.Uid));
            if (profile is not null && state.Current == profile.Uid) return profile;
            await Task.Delay(TimeSpan.FromMilliseconds(500), cancellationToken);
        }
        return null;
    }
    public static string DeepLink(string url, string name)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https")) throw new ArgumentException("订阅地址必须使用 HTTP 或 HTTPS。", nameof(url));
        return "clash://install-config?url=" + Uri.EscapeDataString(url) + "&name=" + Uri.EscapeDataString(name);
    }

    public static SubscriptionProfiles ParseProfiles(string yaml)
    {
        var current = Regex.Match(yaml, @"(?m)^current\s*:\s*['\""]?([^\s'\""#]+)");
        var profiles = new List<SubscriptionProfile>();
        string? uid = null, type = null, script = null;
        void Flush() { if (uid is not null && type == "remote") profiles.Add(new(uid, script)); uid = type = script = null; }
        foreach (var line in yaml.Split('\n'))
        {
            var item = Regex.Match(line, @"^\s*-\s*uid\s*:\s*['\""]?([^\s'\""#]+)");
            if (item.Success) { Flush(); uid = item.Groups[1].Value; continue; }
            if (uid is null) continue;
            var field = Regex.Match(line, @"^\s*(type|script)\s*:\s*['\""]?([^\s'\""#]+)");
            if (field.Success) { if (field.Groups[1].Value == "type") type = field.Groups[2].Value; else script = field.Groups[2].Value; }
        }
        Flush();
        return new(current.Success ? current.Groups[1].Value : null, profiles);
    }
}
