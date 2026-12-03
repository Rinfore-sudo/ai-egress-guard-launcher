using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Aeg.Core.Probe;

public sealed record ProbeOutcome(bool Ok, string Observed, string Detail, string? Code = null)
{
    public static ProbeOutcome Fail(string detail, string? code = null) => new(false, "", detail, code);
}

/// <summary>Egress as seen from outside: IP plus the network labels the network rule needs.</summary>
public sealed record EgressInfo(string Ip, string? Country, string? Asn, string? Org = null, string? TimeZone = null);

public enum EgressVerdict
{
    Allowed,
    /// <summary>Definitely not an allowed egress: block launch / quarantine.</summary>
    Rejected,
    /// <summary>Could not judge (labels unavailable): never treat as allowed, never quarantine.</summary>
    Unknown
}

/// <summary>
/// Decides whether an observed egress is acceptable. Pure, so both PF-11 and RT-06 share it and
/// it is unit-testable. Two modes: network rule (ASN + country) when allowedAsns is set,
/// otherwise the per-node confirmed IP sets.
/// </summary>
public static class EgressPolicy
{
    public static bool UsesNetworkRule(EgressSection egress) => egress.AllowedAsns.Count > 0;

    public static EgressVerdict Judge(EgressSection egress, string node, EgressInfo info, out string reason)
    {
        if (!UsesNetworkRule(egress))
        {
            var ok = EgressProbe.IsConfirmed(egress, node, info.Ip);
            reason = ok ? "出口在当前节点已确认的列表里" : "出口 IP 不在当前节点已确认的列表里";
            return ok ? EgressVerdict.Allowed : EgressVerdict.Rejected;
        }

        if (string.IsNullOrWhiteSpace(info.Asn) || string.IsNullOrWhiteSpace(info.Country))
        {
            reason = "查不到出口的运营商/国家，无法核验";
            return EgressVerdict.Unknown;
        }

        var asnOk = egress.AllowedAsns.Any(a => NormalizeAsn(a) == NormalizeAsn(info.Asn));
        var countryOk = egress.AllowedCountries.Count == 0
                        || egress.AllowedCountries.Any(c => c.Trim().Equals(info.Country.Trim(), StringComparison.OrdinalIgnoreCase));
        if (asnOk && countryOk)
        {
            reason = $"出口运营商 {NormalizeAsn(info.Asn)} / 国家 {info.Country} 在允许范围内";
            return EgressVerdict.Allowed;
        }
        reason = $"出口运营商 {NormalizeAsn(info.Asn)} / 国家 {info.Country} 不在允许范围" +
                 $"（允许 {string.Join(",", egress.AllowedAsns.Select(NormalizeAsn))}" +
                 (egress.AllowedCountries.Count > 0 ? " / " + string.Join(",", egress.AllowedCountries) : "") + "）";
        return EgressVerdict.Rejected;
    }

    /// <summary>"AS64500", "as64500", "64500" and "AS64500 Some Org" all become "AS64500".</summary>
    public static string NormalizeAsn(string value)
    {
        var m = Regex.Match(value ?? "", @"^\s*(?:AS)?(\d+)", RegexOptions.IgnoreCase);
        return m.Success ? "AS" + m.Groups[1].Value : (value ?? "").Trim().ToUpperInvariant();
    }
}

/// <summary>
/// Egress probe. Must go through the protected listener, i.e. the same path the protected app uses.
/// A probe through any other proxy, or direct, proves nothing about the protected path.
/// </summary>
public static class EgressProbe
{
    private static readonly Regex Ipv4 = new(@"^\d{1,3}(\.\d{1,3}){3}$", RegexOptions.Compiled);
    private static readonly Regex Ipv6 = new(@"^[0-9a-fA-F:]+$", RegexOptions.Compiled);

    public static ProbeOutcome ThroughListener(int listenerPort, IReadOnlyList<string> endpoints, int timeoutSec)
    {
        using var connections = new ProbeConnections(listenerPort);
        using var http = new HttpClient(connections.Handler()) { Timeout = TimeSpan.FromSeconds(timeoutSec) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("aeg-egress-probe/1.0");

        ProbeOutcome? lastFailure = null;
        foreach (var endpoint in endpoints)
        {
            try
            {
                var body = http.GetStringAsync(endpoint).GetAwaiter().GetResult().Trim();
                var firstLine = body.Split('\n')[0].Trim();
                if (LooksLikeIp(firstLine))
                    return new ProbeOutcome(true, firstLine, $"via listener {listenerPort}");
                lastFailure = ProbeOutcome.Fail("no endpoint returned a plain IP", "invalid-response");
            }
            catch (Exception ex)
            {
                // W52：首个探测端点异常时继续尝试后续备用端点，避免单个探测站故障导致整次探测失败。
                lastFailure = ProbeOutcome.Fail($"{Redact(ex)} (endpoint not usable)", ex is OperationCanceledException ? "timeout"
                    : ex is HttpRequestException { StatusCode: { } status } ? "http-" + (int)status : "connection-failed");
            }
        }
        return lastFailure ?? ProbeOutcome.Fail("no endpoint returned a plain IP", "invalid-response");
    }

    /// <summary>True when the observed egress is in the user-confirmed set for this node.</summary>
    public static bool IsConfirmed(EgressSection egress, string node, string observed)
        => egress.ConfirmedFor(node).Any(c => Matches(observed, c));

    private static readonly string[] LookupUrls =
    {
        "https://ipinfo.io/json",
        "https://ipwho.is/",
        "https://ipapi.co/json/"
    };

    /// <summary>
    /// IP, country and ASN of the current egress, looked up through the listener so the lookup
    /// itself leaves via the protected path. Null when the lookup fails or returns no IP.
    /// </summary>
    public static EgressInfo? LookupThroughListener(int listenerPort, int timeoutSec)
        => LookupThroughListener(listenerPort, timeoutSec, null, out _);

    public static EgressInfo? LookupThroughListener(int listenerPort, int timeoutSec, string username, string password)
        => LookupThroughListener(listenerPort, timeoutSec, new NetworkCredential(username, password), out _);

    /// <summary>Human-readable "CC · City · AS64500 Org" for the confirm dialog. Display only.</summary>
    public static string? DescribeThroughListener(int listenerPort, int timeoutSec)
    {
        LookupThroughListener(listenerPort, timeoutSec, null, out var text);
        return text;
    }

    private static EgressInfo? LookupThroughListener(int listenerPort, int timeoutSec, NetworkCredential? credentials, out string? description)
    {
        description = null;
        foreach (var url in LookupUrls)
        {
            var body = FetchUrl(url, listenerPort, timeoutSec, credentials);
            var parsed = ParseLookup(body, out var text);
            if (parsed is not null)
            {
                description = text;
                return parsed;
            }
        }
        return null;
    }

    /// <summary>
    /// Probe IP through the listener; in network-rule mode also fetch the labels. Returns null
    /// only when no IP could be observed at all (probe site down: inconclusive, not a violation).
    /// Missing labels come back as an EgressInfo with null ASN/country, which judges Unknown.
    /// </summary>
    public static EgressInfo? Observe(EgressSection egress, int listenerPort, out ProbeOutcome outcome)
    {
        outcome = ThroughListener(listenerPort, egress.ProbeEndpoints, egress.ProbeTimeoutSec);
        if (!outcome.Ok) return null;
        if (!EgressPolicy.UsesNetworkRule(egress)) return LookupThroughListener(listenerPort, egress.ProbeTimeoutSec) is { } lookup ? lookup with { Ip = outcome.Observed } : new EgressInfo(outcome.Observed, null, null);
        // Use the lookup's own IP with its labels: the exit may rotate between the two requests.
        return LookupThroughListener(listenerPort, egress.ProbeTimeoutSec)
               ?? new EgressInfo(outcome.Observed, null, null);
    }

    public static EgressInfo? ParseLookup(string? body, out string? description)
    {
        description = null;
        if (string.IsNullOrWhiteSpace(body)) return null;
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.ValueKind != System.Text.Json.JsonValueKind.Object) return null;
            if (root.TryGetProperty("success", out var successProp) && successProp.ValueKind == System.Text.Json.JsonValueKind.False)
                return null;
            if (root.TryGetProperty("error", out var errorProp) && errorProp.ValueKind == System.Text.Json.JsonValueKind.True)
                return null;

            string Field(System.Text.Json.JsonElement el, string name)
                => el.TryGetProperty(name, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.String ? v.GetString() ?? "" : "";

            var ip = Field(root, "ip");
            if (!LooksLikeIp(ip)) return null;

            var country = Field(root, "country");
            if (country.Length != 2)
            {
                var cc = Field(root, "country_code");
                if (cc.Length == 2) country = cc;
            }
            var city = Field(root, "city");
            var org = Field(root, "org");
            string? asn = null;

            // ipinfo.io 格式：org = "AS15169 Google LLC"
            if (Regex.IsMatch(org, @"^\s*AS\d+", RegexOptions.IgnoreCase))
                asn = EgressPolicy.NormalizeAsn(org);

            // ipapi.co 格式：asn = "AS15169", org = "Google LLC"
            if (asn is null)
            {
                var rawAsn = Field(root, "asn");
                if (Regex.IsMatch(rawAsn, @"^\s*AS\d+", RegexOptions.IgnoreCase))
                {
                    asn = EgressPolicy.NormalizeAsn(rawAsn);
                    if (org.Length > 0 && !org.StartsWith("AS", StringComparison.OrdinalIgnoreCase))
                        org = $"{asn} {org}";
                }
            }

            // ipwho.is 格式：connection = { asn: 15169, org: "...", isp: "..." }
            if (asn is null && root.TryGetProperty("connection", out var conn) && conn.ValueKind == System.Text.Json.JsonValueKind.Object)
            {
                if (conn.TryGetProperty("asn", out var asnNum) && asnNum.ValueKind == System.Text.Json.JsonValueKind.Number && asnNum.TryGetInt64(out var n) && n > 0)
                    asn = "AS" + n;
                var connOrg = Field(conn, "org");
                if (connOrg.Length == 0) connOrg = Field(conn, "isp");
                if (org.Length == 0 && connOrg.Length > 0)
                    org = asn is not null ? $"{asn} {connOrg}" : connOrg;
            }

            var zone = Field(root, "timezone");
            if (zone.Length == 0 && root.TryGetProperty("timezone", out var tzObj) && tzObj.ValueKind == System.Text.Json.JsonValueKind.Object)
                zone = Field(tzObj, "id");
            if (zone.Length > 128 || !Regex.IsMatch(zone, @"\A[A-Za-z]+(?:/[A-Za-z0-9_+\-]+){1,2}\z", RegexOptions.CultureInvariant)) zone = "";

            var parts = new[] { country, city, org }.Where(s => s.Length > 0).ToList();
            description = parts.Count > 0 ? string.Join(" · ", parts) : null;
            return new EgressInfo(ip, country.Length > 0 ? country : null, asn, org.Length > 0 ? org : null, zone.Length > 0 ? zone : null);
        }
        catch { return null; }
    }

    private static string? FetchUrl(string url, int listenerPort, int timeoutSec, NetworkCredential? credentials = null)
    {
        try
        {
            using var connections = new ProbeConnections(listenerPort);
            using var http = new HttpClient(connections.Handler(credentials)) { Timeout = TimeSpan.FromSeconds(timeoutSec) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("aeg-egress-probe/1.0");
            return http.GetStringAsync(url).GetAwaiter().GetResult();
        }
        catch { return null; }
    }

    public static bool LooksLikeIp(string value)
        => Ipv4.IsMatch(value) || (value.Contains(':') && Ipv6.IsMatch(value));

    public static bool Matches(string observed, string expected)
    {
        if (string.IsNullOrWhiteSpace(observed) || string.IsNullOrWhiteSpace(expected)) return false;
        if (observed.Equals(expected, StringComparison.OrdinalIgnoreCase)) return true;

        // CIDR support for the expected value
        if (expected.Contains('/'))
        {
            try
            {
                var parts = expected.Split('/');
                if (IPAddress.TryParse(parts[0], out var network) && int.TryParse(parts[1], out var bits)
                    && IPAddress.TryParse(observed, out var candidate))
                {
                    var netBytes = network.GetAddressBytes();
                    var candBytes = candidate.GetAddressBytes();
                    if (netBytes.Length != candBytes.Length) return false;
                    var fullBytes = bits / 8;
                    var remBits = bits % 8;
                    for (var i = 0; i < fullBytes; i++)
                        if (netBytes[i] != candBytes[i]) return false;
                    if (remBits > 0)
                    {
                        var mask = (byte)(0xFF << (8 - remBits));
                        if ((netBytes[fullBytes] & mask) != (candBytes[fullBytes] & mask)) return false;
                    }
                    return true;
                }
            }
            catch { return false; }
        }

        // Both literals but different -> definite mismatch, not "unknown"
        return false;
    }

    private static string Redact(Exception ex)
    {
        var msg = ex.Message;
        return msg.Length > 160 ? msg[..160] : msg;
    }
}

/// <summary>
/// Verifies that an encrypted bootstrapping resolver is reachable *without* going through the proxy.
/// If it is not, launch must fail: silently falling back to plaintext or system DNS is the leak.
/// </summary>
public static class DnsReachability
{
    public static (bool ok, string detail) CanConnectTls(string serverEntry, int timeoutMs = 5000)
    {
        var (host, port) = Endpoint(serverEntry);
        if (host is null) return (false, "not an endpoint");

        try
        {
            using var client = new TcpClient();
            var connect = client.ConnectAsync(host, port);
            if (!connect.Wait(timeoutMs)) return (false, "tcp connect timeout");

            using var ssl = new System.Net.Security.SslStream(client.GetStream(), false,
                (_, _, _, _) => true);
            var handshake = ssl.AuthenticateAsClientAsync(host);
            if (!handshake.Wait(timeoutMs)) return (false, "tls handshake timeout");
            return (true, "tls ok");
        }
        catch (Exception ex)
        {
            return (false, ex.GetType().Name);
        }
    }

    public static (string? host, int port) Endpoint(string entry)
    {
        // https://dns.example/dns-query#GROUP  |  tls://1.1.1.1:853  |  1.1.1.1
        var value = entry;
        var hash = value.IndexOf('#');
        if (hash >= 0) value = value[..hash];

        var scheme = "";
        var schemeIdx = value.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx > 0)
        {
            scheme = value[..schemeIdx].ToLowerInvariant();
            value = value[(schemeIdx + 3)..];
        }

        var slash = value.IndexOf('/');
        if (slash >= 0) value = value[..slash];

        var defaultPort = scheme switch { "https" or "h3" => 443, "tls" or "quic" => 853, _ => 53 };
        var colon = value.LastIndexOf(':');
        if (colon > 0 && !value[..colon].Contains(':'))
        {
            var portText = value[(colon + 1)..];
            if (int.TryParse(portText, out var p)) return (value[..colon], p);
        }
        if (value.Contains(':') && !value.Contains(']')) return (null, 0); // bare IPv6 without brackets
        return (value.Trim('[', ']'), defaultPort);
    }
}
