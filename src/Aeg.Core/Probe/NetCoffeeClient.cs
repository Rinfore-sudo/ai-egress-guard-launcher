using System.Collections.Concurrent;
using System.Text.Json;

namespace Aeg.Core.Probe;

/// <summary>
/// V3-C6b 净咖啡/出口 IP 参考查询客户端：
/// 严格经受保护本地监听端口发起查询（不走直连），内置 TTL 缓存、请求节流与严格超时；
/// 查询失败时优雅降级为本地出口基础信息，绝不影响放行决策。
/// </summary>
public sealed class NetCoffeeClient
{
    public const string DefaultEndpointTemplate = ""; // 留空表示仅在显式配置或注入端点时查询外部参考源

    private sealed record CachedAdvice(IpAdviceReport Report, DateTimeOffset ExpiresAtUtc);

    private readonly ConcurrentDictionary<string, CachedAdvice> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _rateGate = new();
    private DateTimeOffset _lastRemoteFetchUtc = DateTimeOffset.MinValue;
    private readonly TimeSpan _cacheTtl;
    private readonly TimeSpan _minInterval;
    private readonly TimeSpan _timeout;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<string, CancellationToken, Task<string?>>? _fetcherOverride;

    public NetCoffeeClient(
        TimeSpan? cacheTtl = null,
        TimeSpan? minInterval = null,
        TimeSpan? timeout = null,
        Func<DateTimeOffset>? clock = null,
        Func<string, CancellationToken, Task<string?>>? fetcherOverride = null)
    {
        _cacheTtl = cacheTtl ?? TimeSpan.FromMinutes(15);
        _minInterval = minInterval ?? TimeSpan.FromSeconds(30);
        _timeout = timeout ?? TimeSpan.FromSeconds(5);
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _fetcherOverride = fetcherOverride;
    }

    public async Task<IpAdviceReport> QueryAsync(
        int listenerPort,
        string ip,
        string? endpointTemplate = null,
        EgressInfo? fallbackInfo = null,
        CancellationToken cancellationToken = default)
    {
        var now = _clock();
        if (string.IsNullOrWhiteSpace(ip))
        {
            return IpAdviceEvaluator.Evaluate(
                "",
                new IpAdviceSignals(Country: fallbackInfo?.Country, Asn: fallbackInfo?.Asn, Org: fallbackInfo?.Org),
                source: "local-fallback",
                now: now,
                error: "尚未探测到出口 IP");
        }

        if (_cache.TryGetValue(ip, out var hit) && now < hit.ExpiresAtUtc)
            return hit.Report with { FromCache = true };

        var template = string.IsNullOrWhiteSpace(endpointTemplate) ? DefaultEndpointTemplate : endpointTemplate.Trim();
        if (string.IsNullOrWhiteSpace(template) && _fetcherOverride is null)
        {
            var localReport = IpAdviceEvaluator.Evaluate(
                ip,
                new IpAdviceSignals(Country: fallbackInfo?.Country, Asn: fallbackInfo?.Asn, Org: fallbackInfo?.Org),
                source: "egress-labels",
                now: now);
            _cache[ip] = new CachedAdvice(localReport, now + _cacheTtl);
            return localReport;
        }

        var rateLimited = false;
        lock (_rateGate)
        {
            if (now - _lastRemoteFetchUtc < _minInterval)
                rateLimited = true;
            else
                _lastRemoteFetchUtc = now;
        }

        if (rateLimited)
        {
            if (_cache.TryGetValue(ip, out var stale))
                return stale.Report with { FromCache = true, Error = "查询过于频繁，已返回缓存结果" };
            return IpAdviceEvaluator.Evaluate(
                ip,
                new IpAdviceSignals(Country: fallbackInfo?.Country, Asn: fallbackInfo?.Asn, Org: fallbackInfo?.Org),
                source: "rate-limited",
                now: now,
                error: "请求节流中，请稍后再试");
        }

        var url = string.IsNullOrWhiteSpace(template)
            ? "https://advice.local/query?ip=" + Uri.EscapeDataString(ip)
            : (template.Contains("{ip}", StringComparison.OrdinalIgnoreCase)
                ? template.Replace("{ip}", Uri.EscapeDataString(ip), StringComparison.OrdinalIgnoreCase)
                : template);

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            return IpAdviceEvaluator.Evaluate(
                ip,
                new IpAdviceSignals(Country: fallbackInfo?.Country, Asn: fallbackInfo?.Asn, Org: fallbackInfo?.Org),
                source: "invalid-endpoint",
                now: now,
                error: "IP 参考源仅允许 HTTPS 绝对地址");
        }

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(_timeout);
            var body = _fetcherOverride is not null
                ? await _fetcherOverride(uri.ToString(), cts.Token).ConfigureAwait(false)
                : await FetchViaProtectedProxyAsync(listenerPort, uri, cts.Token).ConfigureAwait(false);

            if (ParseResponse(ip, body, fallbackInfo, now) is { } parsed)
            {
                _cache[ip] = new CachedAdvice(parsed, now + _cacheTtl);
                return parsed;
            }
            return IpAdviceEvaluator.Evaluate(
                ip,
                new IpAdviceSignals(Country: fallbackInfo?.Country, Asn: fallbackInfo?.Asn, Org: fallbackInfo?.Org),
                source: "netcoffee-fallback",
                now: now,
                error: "参考源返回格式不可解析，已显示基础标签");
        }
        catch (OperationCanceledException)
        {
            return IpAdviceEvaluator.Evaluate(
                ip,
                new IpAdviceSignals(Country: fallbackInfo?.Country, Asn: fallbackInfo?.Asn, Org: fallbackInfo?.Org),
                source: "netcoffee-timeout",
                now: now,
                error: "参考查询超时（不影响正常使用）");
        }
        catch (Exception ex)
        {
            return IpAdviceEvaluator.Evaluate(
                ip,
                new IpAdviceSignals(Country: fallbackInfo?.Country, Asn: fallbackInfo?.Asn, Org: fallbackInfo?.Org),
                source: "netcoffee-error",
                now: now,
                error: "参考查询失败：" + ex.GetType().Name);
        }
    }

    private async Task<string?> FetchViaProtectedProxyAsync(int listenerPort, Uri uri, CancellationToken token)
    {
        using var connections = new ProbeConnections(listenerPort);
        using var http = new HttpClient(connections.Handler()) { Timeout = _timeout };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("aeg-ip-advice/1.0");
        return await http.GetStringAsync(uri, token).ConfigureAwait(false);
    }

    public static IpAdviceReport? ParseResponse(string ip, string? body, EgressInfo? fallbackInfo = null, DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(body)) return null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("data", out var dataObj) && dataObj.ValueKind == JsonValueKind.Object)
                root = dataObj;
            if (root.ValueKind != JsonValueKind.Object) return null;

            string? Str(params string[] keys)
            {
                foreach (var k in keys)
                    if (root.TryGetProperty(k, out var el) && el.ValueKind == JsonValueKind.String)
                    {
                        var val = el.GetString()?.Trim();
                        if (!string.IsNullOrEmpty(val)) return val;
                    }
                return null;
            }
            bool? Bool(params string[] keys)
            {
                foreach (var k in keys)
                    if (root.TryGetProperty(k, out var el) && el.ValueKind is JsonValueKind.True or JsonValueKind.False)
                        return el.GetBoolean();
                return null;
            }
            int? Int(params string[] keys)
            {
                foreach (var k in keys)
                {
                    if (!root.TryGetProperty(k, out var el)) continue;
                    if (el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var n)) return n;
                    if (el.ValueKind == JsonValueKind.String && int.TryParse(el.GetString(), out var pn)) return pn;
                }
                return null;
            }

            var resolvedIp = Str("ip", "query") ?? ip;
            var signals = new IpAdviceSignals(
                IpType: Str("ipType", "ip_type", "type", "usageType", "usage_type"),
                Country: Str("country", "countryCode", "country_code") ?? fallbackInfo?.Country,
                Asn: Str("asn") ?? fallbackInfo?.Asn,
                Org: Str("org", "isp", "organization") ?? fallbackInfo?.Org,
                IsHosting: Bool("isHosting", "is_hosting", "hosting", "isDatacenter", "is_datacenter", "datacenter"),
                IsProxy: Bool("isProxy", "is_proxy", "proxy", "vpn", "isVpn", "is_vpn"),
                RiskScore: Int("riskScore", "risk_score", "score"),
                RiskLabel: Str("riskLevel", "risk_level", "risk"));

            return IpAdviceEvaluator.Evaluate(resolvedIp, signals, source: "netcoffee", now: now);
        }
        catch
        {
            return null;
        }
    }
}
