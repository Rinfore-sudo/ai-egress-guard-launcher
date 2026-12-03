using System.Net;

namespace Aeg.Core.Probe;

public static class DnsEndpoint
{
    public static IPEndPoint Parse(string? listen)
    {
        if (string.IsNullOrWhiteSpace(listen) || !IPEndPoint.TryParse(listen, out var endpoint) || endpoint.Port != 53
            || !IPAddress.IsLoopback(endpoint.Address) || endpoint.Address.IsIPv4MappedToIPv6)
            throw new FormatException("DNS 必须使用回环地址的 53 端口");
        return endpoint;
    }
}
