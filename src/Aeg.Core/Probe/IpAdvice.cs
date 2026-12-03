namespace Aeg.Core.Probe;

public sealed record IpAdviceSignals(
    string? IpType = null,
    string? Country = null,
    string? Asn = null,
    string? Org = null,
    bool? IsHosting = null,
    bool? IsProxy = null,
    int? RiskScore = null,
    string? RiskLabel = null);

/// <summary>
/// V3-C6a 出口 IP 类型/风控参考建议模型。
/// 严格只作界面参考展示，绝不参与或改写 EgressPolicy.Judge 的放行与隔离判定。
/// </summary>
public sealed record IpAdviceReport(
    string Ip,
    string IpType,
    string RiskLevel,
    int? RiskScore,
    bool? IsHosting,
    bool? IsProxy,
    string? Country,
    string? Asn,
    string? Org,
    string Source,
    DateTimeOffset FetchedAtUtc,
    bool FromCache,
    string SummaryText,
    string? WarningText,
    string? Error = null)
{
    public bool DisplayOnly => true;
}

public static class IpAdviceEvaluator
{
    private static readonly string[] DatacenterKeywords =
    {
        "hosting", "datacenter", "data center", "cloud", "vps", "server", "colo",
        "amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean",
        "linode", "vultr", "hetzner", "ovh", "cloudflare", "oracle", "alibaba", "tencent"
    };

    private static readonly string[] ResidentialKeywords =
    {
        "residential", "isp", "broadband", "home", "cable", "fiber", "telecom", "mobile"
    };

    public static IpAdviceReport Evaluate(
        string ip,
        IpAdviceSignals signals,
        string source = "advisory",
        DateTimeOffset? now = null,
        bool fromCache = false,
        string? error = null)
    {
        var orgLower = (signals.Org ?? "").ToLowerInvariant();
        var rawTypeLower = (signals.IpType ?? "").ToLowerInvariant();

        var isHosting = signals.IsHosting
            ?? (rawTypeLower.Contains("hosting") || rawTypeLower.Contains("datacenter") || rawTypeLower.Contains("business")
                ? true
                : rawTypeLower.Contains("isp") || rawTypeLower.Contains("residential")
                    ? false
                    : DatacenterKeywords.Any(k => orgLower.Contains(k, StringComparison.Ordinal))
                        ? true
                        : ResidentialKeywords.Any(k => orgLower.Contains(k, StringComparison.Ordinal)) ? false : (bool?)null);

        var ipType = isHosting == true
            ? "机房/数据中心"
            : isHosting == false
                ? "住宅/家宽"
                : !string.IsNullOrWhiteSpace(signals.IpType) ? signals.IpType! : "未知类型";

        var riskLevel = NormalizeRiskLevel(signals.RiskLabel, signals.RiskScore, signals.IsProxy, isHosting);
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(signals.Country)) parts.Add(signals.Country!);
        if (!string.IsNullOrWhiteSpace(signals.Asn)) parts.Add(signals.Asn!);
        parts.Add(ipType);
        parts.Add("风险:" + riskLevel + (signals.RiskScore is { } sc ? $"({sc})" : ""));
        if (signals.IsProxy == true) parts.Add("代理特征");

        string? warning = null;
        if (riskLevel == "高" || isHosting == true || signals.IsProxy == true)
            warning = "仅参考：当前出口带有数据中心/较高风控特征，不影响已核验节点的正常放行；如遇风控可考虑切换家宽节点。";

        return new IpAdviceReport(
            Ip: ip,
            IpType: ipType,
            RiskLevel: riskLevel,
            RiskScore: signals.RiskScore,
            IsHosting: isHosting,
            IsProxy: signals.IsProxy,
            Country: signals.Country,
            Asn: signals.Asn,
            Org: signals.Org,
            Source: source,
            FetchedAtUtc: now ?? DateTimeOffset.UtcNow,
            FromCache: fromCache,
            SummaryText: string.Join(" · ", parts),
            WarningText: warning,
            Error: error);
    }

    private static string NormalizeRiskLevel(string? rawLabel, int? score, bool? isProxy, bool? isHosting)
    {
        var label = (rawLabel ?? "").Trim().ToLowerInvariant();
        if (label is "high" or "critical" or "高") return "高";
        if (label is "medium" or "moderate" or "中") return "中";
        if (label is "low" or "clean" or "safe" or "低") return "低";
        if (score is { } s)
            return s >= 70 ? "高" : s >= 35 ? "中" : "低";
        if (isProxy == true) return "高";
        if (isHosting == true) return "中";
        if (isHosting == false) return "低";
        return "未知";
    }
}
