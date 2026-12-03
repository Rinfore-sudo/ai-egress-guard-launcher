using System.Globalization;
using System.Text;

namespace Aeg.Core.Install;

/// <summary>Claude supported regions, support.claude.com/en/articles/8461763,
/// updated 2026-03-16; retrieved 2026-11-07.</summary>
public static class ClaudeRegions
{
    private static readonly HashSet<string> Codes = new(("AL DZ AD AO AG AR AM AU AT AZ BS BH BD BB BE BZ BJ BT BO BA BW BR BN BG BF BI KH CM CA CV TD CL CO KM CG CR HR CZ DK DJ DM DO TL EC EG SV GQ EE SZ FJ FI FR GA GM GE DE GH GR GD GT GN GW GY HT HN HU IS IN ID IQ IE IL IT CI JM JP JO KZ KE KI KW KG LA LV LB LS LR LI LT LU MG MW MY MV MT MP MH MR MU MX FM MD MC MN ME MA MZ NA NR NP NL NZ NE NG MK NO OM PK PW PS PA PG PY PE PH PL PT QA CY RO RW KN LC VC WS SM ST SA SN RS SC SL SG SK SI SB ZA KR ES LK SR SE CH TW TJ TZ TH TG TO TT TN TR TM TV UG UA AE GB US UY UZ VU VA VN ZM ZW").Split(' '), StringComparer.OrdinalIgnoreCase);
    public static bool Supports(string? code) => code is not null && Codes.Contains(code);
    public static string? Infer(string node)
    {
        var runes = node.EnumerateRunes().ToArray();
        for (var i = 0; i + 1 < runes.Length; i++)
            if (runes[i].Value is >= 0x1F1E6 and <= 0x1F1FF && runes[i + 1].Value is >= 0x1F1E6 and <= 0x1F1FF)
                return new string([(char)('A' + runes[i].Value - 0x1F1E6), (char)('A' + runes[i + 1].Value - 0x1F1E6)]);
        foreach (var code in Codes.Concat(["HK", "RU"]))
            if (Name(code) is { } name && !name.Equals(code, StringComparison.OrdinalIgnoreCase) && node.Contains(name, StringComparison.OrdinalIgnoreCase) ||
                System.Text.RegularExpressions.Regex.IsMatch(node, $@"(?i)(?<![a-z]){code}(?![a-z])")) return code;
        foreach (var (code, names) in new (string, string[])[] {
            ("JP", ["东京", "大阪", "Tokyo", "Osaka", "Japan"]), ("US", ["洛杉矶", "硅谷", "纽约", "Los Angeles", "United States"]),
            ("GB", ["伦敦", "London", "United Kingdom"]), ("TW", ["台北", "Taipei", "Taiwan"]),
            ("SG", ["狮城", "Singapore"]), ("HK", ["Hong Kong"]), ("KR", ["首尔", "Seoul", "Korea"]),
            ("DE", ["法兰克福", "Frankfurt", "Germany"]), ("FR", ["巴黎", "Paris", "France"]), ("CA", ["Toronto", "温哥华", "Canada"]) })
            if (names.Any(n => node.Contains(n, StringComparison.OrdinalIgnoreCase))) return code;
        return null;
    }
    public static string Name(string code)
    {
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["US"] = "美国", ["JP"] = "日本", ["TW"] = "台湾", ["HK"] = "香港", ["SG"] = "新加坡", ["KR"] = "韩国",
            ["MY"] = "马来西亚", ["ID"] = "印度尼西亚", ["VN"] = "越南", ["TH"] = "泰国", ["PH"] = "菲律宾", ["IN"] = "印度",
            ["AU"] = "澳大利亚", ["GB"] = "英国", ["DE"] = "德国", ["FR"] = "法国", ["NL"] = "荷兰", ["ES"] = "西班牙",
            ["IT"] = "意大利", ["PT"] = "葡萄牙", ["PL"] = "波兰", ["UA"] = "乌克兰", ["TR"] = "土耳其", ["CA"] = "加拿大",
            ["BR"] = "巴西", ["AR"] = "阿根廷", ["MX"] = "墨西哥", ["ZA"] = "南非", ["AE"] = "阿联酋", ["IL"] = "以色列",
            ["CH"] = "瑞士", ["SE"] = "瑞典", ["NO"] = "挪威", ["FI"] = "芬兰", ["DK"] = "丹麦", ["IE"] = "爱尔兰",
            ["AT"] = "奥地利", ["BE"] = "比利时", ["CZ"] = "捷克", ["RO"] = "罗马尼亚", ["NZ"] = "新西兰", ["RU"] = "俄罗斯"
        };
        if (names.TryGetValue(code, out var name)) return name;
        var original = CultureInfo.CurrentUICulture;
        try { CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("zh-CN"); return new RegionInfo(code).DisplayName; }
        catch (ArgumentException) { return code; }
        finally { CultureInfo.CurrentUICulture = original; }
    }
}
