using System.Net;

namespace Aeg.Core.Install;

internal enum SubscriptionRoute { Direct, SystemProxy, BuiltinTools }

internal sealed class SubscriptionDownloadException : Exception
{
    public const string RejectedText = "订阅链接被服务器拒绝了，可能已经过期。请到机场重新复制一个新的订阅链接。";
    /// <summary>W45: at least one route got 401/403/404/410: the server refused the link itself.</summary>
    internal bool Rejected { get; }
    internal SubscriptionDownloadException(bool rejected = false) : base(rejected ? RejectedText : "订阅下载失败，请检查链接或代理后重试") { Rejected = rejected; }
}

/// <summary>
/// W45: what a downloaded body looks like when it is not a Clash profile. Messages never contain
/// the address or any of the response.
/// </summary>
internal static class SubscriptionContent
{
    public const string WebPageText = "这个链接返回的是网页，不是订阅内容。链接可能已过期，或者需要先登录。请重新复制订阅链接。";
    public const string NotClashText = "这个链接返回的不是 Clash 格式。请在机场后台选「Clash」或「Mihomo」的订阅链接。";

    internal enum Kind { Other, WebPage, NotClash }

    internal static Kind Classify(string text)
    {
        var body = text.TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
        if (body.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase) || body.StartsWith("<html", StringComparison.OrdinalIgnoreCase)) return Kind.WebPage;
        var lines = body.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length == 0) return Kind.Other;
        // One line per share link (ss://, vmess://, trojan://, ...).
        if (lines.All(l => System.Text.RegularExpressions.Regex.IsMatch(l, @"^[a-z][a-z0-9+.\-]{1,15}://\S+$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))) return Kind.NotClash;
        // One base64 blob (the usual "universal" subscription). A YAML document has ':' and spaces.
        var joined = string.Concat(lines);
        if (joined.Length >= 16 && System.Text.RegularExpressions.Regex.IsMatch(joined, @"^[A-Za-z0-9+/_\-]+={0,2}$")) return Kind.NotClash;
        return Kind.Other;
    }
}

internal sealed class SubscriptionDownloader
{
    internal static readonly string[] UserAgents = { "clash-verge/v2.5.10", "clash.meta", "mihomo/1.19.33" };
    internal const int MaxBytes = 16 * 1024 * 1024;
    private readonly Func<SubscriptionRoute, HttpMessageHandler> _handler;
    private readonly Func<bool> _trustedBuiltin;
    private readonly TimeSpan _routeTimeout;

    // The caller must verify the owned builtin process identity before enabling
    // the final route. Port availability or a controller /version is insufficient.
    internal SubscriptionDownloader(Func<bool> trustedBuiltin,
        Func<SubscriptionRoute, HttpMessageHandler>? handler = null, TimeSpan? routeTimeout = null)
    {
        _trustedBuiltin = trustedBuiltin;
        _handler = handler ?? CreateHandler;
        _routeTimeout = routeTimeout ?? TimeSpan.FromSeconds(30);
        if (_routeTimeout <= TimeSpan.Zero || _routeTimeout > TimeSpan.FromSeconds(30))
            throw new ArgumentOutOfRangeException(nameof(routeTimeout));
    }

    private static HttpMessageHandler CreateHandler(SubscriptionRoute route) => new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseDefaultCredentials = false,
        AutomaticDecompression = DecompressionMethods.All,
        UseProxy = route != SubscriptionRoute.Direct,
        Proxy = route switch
        {
            SubscriptionRoute.SystemProxy => WebRequest.GetSystemWebProxy(),
            SubscriptionRoute.BuiltinTools => new WebProxy(new UriBuilder("http", IPAddress.Loopback.ToString(), 7903).Uri),
            _ => null
        }
    };

    internal static void ValidateUri(Uri source)
    {
        if (!source.IsAbsoluteUri || source.Scheme is not ("http" or "https"))
            throw new SubscriptionDownloadException();
    }

    /// <summary>
    /// W43 C4: a redirect may not leave https for http, and may not point at this computer or a
    /// private network by literal address or "localhost". The address the user typed is not
    /// limited (a local subscription converter is a normal setup); only where a server sends us.
    /// Host names that resolve to such addresses are not checked here.
    /// </summary>
    internal static void ValidateRedirect(Uri from, Uri to)
    {
        ValidateUri(to);
        if (from.Scheme == "https" && to.Scheme != "https") throw new SubscriptionDownloadException();
        if (IsLocalOrPrivateHost(to)) throw new SubscriptionDownloadException();
    }

    internal static bool IsLocalOrPrivateHost(Uri uri)
    {
        var host = uri.IdnHost.TrimEnd('.');
        if (host.Length == 0 || host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)) return true;
        if (uri.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.IPv6)) return false;
        var text = host.Trim('[', ']');
        var zone = text.IndexOf('%');
        if (zone >= 0) text = text[..zone];
        return !IPAddress.TryParse(text, out var address) || IsLocalOrPrivate(address);
    }

    internal static bool IsLocalOrPrivate(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return true;
        var b = address.GetAddressBytes();
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            return b[0] is 0 or 10 or 127 || b[0] == 169 && b[1] == 254 || b[0] == 172 && (b[1] & 0xF0) == 16
                || b[0] == 192 && b[1] == 168 || b[0] == 100 && (b[1] & 0xC0) == 64 || b[0] >= 224;
        // ::, ::1, fc00::/7 unique local, fe80::/10 link-local, fec0::/10 site-local, ff00::/8 multicast.
        return address.Equals(IPAddress.IPv6Any) || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast
            || (b[0] & 0xFE) == 0xFC;
    }

    internal async Task<byte[]> DownloadBodyAsync(Uri source, CancellationToken token, string? userAgent = null)
    {
        token.ThrowIfCancellationRequested();
        ValidateUri(source);
        var rejected = false;
        foreach (var route in new[] { SubscriptionRoute.Direct, SubscriptionRoute.SystemProxy, SubscriptionRoute.BuiltinTools })
        {
            token.ThrowIfCancellationRequested();
            try
            {
                if (route == SubscriptionRoute.BuiltinTools && !_trustedBuiltin()) break;
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
                deadline.CancelAfter(_routeTimeout);
                using var client = new HttpClient(_handler(route)) { Timeout = Timeout.InfiniteTimeSpan };
                var current = source;
                for (var redirects = 0; ; redirects++)
                {
                    deadline.Token.ThrowIfCancellationRequested();
                    ValidateUri(current);
                    using var request = new HttpRequestMessage(HttpMethod.Get, current);
                    request.Headers.UserAgent.ParseAdd(userAgent ?? UserAgents[0]);
                    using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
                    if (response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Redirect
                        or HttpStatusCode.SeeOther or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect)
                    {
                        if (redirects >= 5 || response.Headers.Location is not { } location)
                            throw new SubscriptionDownloadException();
                        var next = location.IsAbsoluteUri ? location : new Uri(current, location);
                        ValidateRedirect(current, next);
                        current = next;
                        continue;
                    }
                    if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.Gone)
                        rejected = true; // W45: the status only, never the body
                    if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > MaxBytes)
                        throw new SubscriptionDownloadException();
                    await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
                    using var body = new MemoryStream();
                    var buffer = new byte[81920];
                    while (true)
                    {
                        // Read one byte beyond the limit, never buffer an unbounded body.
                        var count = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, MaxBytes - (int)body.Length + 1)), deadline.Token).ConfigureAwait(false);
                        if (count == 0) break;
                        if (body.Length + count > MaxBytes) throw new SubscriptionDownloadException();
                        body.Write(buffer, 0, count);
                    }
                    deadline.Token.ThrowIfCancellationRequested();
                    return body.ToArray();
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                throw new OperationCanceledException(token);
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException
                or SubscriptionDownloadException or UriFormatException or InvalidOperationException or System.Security.SecurityException)
            {
                // Discard transport exceptions: their messages can contain the URL,
                // proxy credentials, response content or certificate host names.
            }
        }
        token.ThrowIfCancellationRequested();
        throw new SubscriptionDownloadException(rejected);
    }
}
