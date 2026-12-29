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

    /// <summary>根据出口 IANA 时区计算主区域标签（供 Firefox Intl 与 Desktop --lang 对齐）。</summary>
    public static string PrimaryLocaleFor(string? exitIanaTimeZone)
    {
        var zone = exitIanaTimeZone?.Trim() ?? "";
        if (zone.Length == 0) return "zh-CN";
        return zone switch
        {
            "Asia/Taipei" => "zh-TW",
            "Asia/Hong_Kong" or "Asia/Macau" => "zh-HK",
            "Asia/Shanghai" or "Asia/Chongqing" or "Asia/Harbin" or "Asia/Urumqi" or "Asia/Kashgar" => "zh-CN",
            "Europe/London" => "en-GB",
            _ => "en-US"
        };
    }

    /// <summary>从 Accept-Language 首段提取安全的主语言标签；含非法字符时回退 en-US 以防 pref 注入。</summary>
    public static string InferPrimaryLocale(string? acceptLanguages)
    {
        var first = (acceptLanguages ?? "").Split(',', 2, StringSplitOptions.TrimEntries)[0];
        if (first.Length is < 2 or > 24) return "en-US";
        foreach (var ch in first)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch != '-') return "en-US";
        }
        return first;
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
        var sanitized = acceptLanguages.Replace("\\", "").Replace("\"", "");
        var primaryLocale = InferPrimaryLocale(acceptLanguages);
        var useUsEnglish = primaryLocale.StartsWith("en-", StringComparison.OrdinalIgnoreCase);
        var block = new StringBuilder()
            .AppendLine(BeginMarker)
            .AppendLine("user_pref(\"intl.accept_languages\", \"" + sanitized + "\");")
            // 禁止读取宿主机 Windows zh-CN 区域格式，并对齐 Intl 默认语言与 JS 英文区域偏好。
            .AppendLine("user_pref(\"intl.regional_prefs.use_os_locales\", false);")
            .AppendLine("user_pref(\"intl.locale.requested\", \"" + primaryLocale + "\");")
            .AppendLine("user_pref(\"javascript.use_us_english_locale\", " + (useUsEnglish ? "true" : "false") + ");")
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
