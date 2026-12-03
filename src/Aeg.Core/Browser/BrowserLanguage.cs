using System.Text;

namespace Aeg.Core.Browser;

/// <summary>
/// The dedicated browser's language preference follows the exit's time zone, like the computer time zone
/// does (user decision 2026-11-17). The bundled Firefox is the zh-CN build, so it sent
/// "zh-CN, zh, ..." first from a Taiwan exit, and fingerprint sites tagged that as a mainland-China trait.
/// Written into the profile's user.js before each launch, not into policies.json: the exit can change while
/// the browser runs, and a policy file that no longer matches would be treated as tampering.
/// Only Accept-Language / navigator.languages change; the browser's own UI and JS Intl locale stay those of
/// the installed build.
/// </summary>
public static class BrowserLanguage
{
    /// <summary>What the zh-CN Firefox build sends by default; used when the exit is unknown or syncing is off.</summary>
    public const string BuildDefault = "zh-CN, zh, zh-TW, zh-HK, en-US, en";
    public const string BeginMarker = "// AEG-LANG-BEGIN (managed by Aegis, follows the exit region)";
    public const string EndMarker = "// AEG-LANG-END";

    public static string For(string? exitIanaTimeZone)
    {
        var zone = exitIanaTimeZone?.Trim() ?? "";
        if (zone.Length == 0) return BuildDefault;
        return zone switch
        {
            "Asia/Taipei" => "zh-TW, zh, en-US, en",
            "Asia/Hong_Kong" or "Asia/Macau" => "zh-HK, zh-TW, zh, en-US, en",
            // An exit in mainland China should never happen; leave the build's own preference.
            "Asia/Shanghai" or "Asia/Chongqing" or "Asia/Harbin" or "Asia/Urumqi" or "Asia/Kashgar" => BuildDefault,
            "Europe/London" => "en-GB, en",
            "Asia/Singapore" => "en-SG, en, zh-SG, zh",
            // Elsewhere (Japan, Korea, US, Europe ...): pure English preference without trailing zh-TW/zh,
            // avoiding unnatural mixed language headers on non-Chinese residential exits (W52).
            _ => "en-US, en"
        };
    }

    /// <summary>Replaces (or adds) the managed block in user.js, leaving anything else in the file alone.</summary>
    public static string Merge(string? existing, string acceptLanguages)
    {
        var text = existing ?? "";
        var start = text.IndexOf(BeginMarker, StringComparison.Ordinal);
        if (start >= 0)
        {
            var end = text.IndexOf(EndMarker, start, StringComparison.Ordinal);
            text = end < 0 ? text[..start] : text.Remove(start, end + EndMarker.Length - start);
        }
        text = text.TrimEnd('\r', '\n');
        var block = new StringBuilder()
            .AppendLine(BeginMarker)
            .AppendLine("user_pref(\"intl.accept_languages\", \"" + acceptLanguages.Replace("\\", "").Replace("\"", "") + "\");")
            .AppendLine(EndMarker).ToString();
        return (text.Length == 0 ? "" : text + Environment.NewLine) + block;
    }

    /// <summary>Called right before Firefox starts with this profile.</summary>
    public static void Apply(string profileDirectory, string acceptLanguages)
    {
        Directory.CreateDirectory(profileDirectory);
        var path = Path.Combine(profileDirectory, "user.js");
        var old = File.Exists(path) ? File.ReadAllText(path) : null;
        var merged = Merge(old, acceptLanguages);
        if (merged != old) File.WriteAllText(path, merged, new UTF8Encoding(false));
    }
}
