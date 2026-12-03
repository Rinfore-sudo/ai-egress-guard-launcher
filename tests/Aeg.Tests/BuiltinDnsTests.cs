using System.Net;
using System.Net.Sockets;
using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Probe;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestBuiltinDns()
    {
        Check("B4 candidate order", BuiltinDns.Candidates().Count == 3
            && BuiltinDns.Candidates()[0].Equals(IPAddress.Parse("127.0.0.2"))
            && BuiltinDns.Candidates()[1].Equals(IPAddress.Loopback)
            && BuiltinDns.Candidates()[2].Equals(IPAddress.IPv6Loopback));
        foreach (var value in new[] { "127.0.0.2:53", "[::1]:53" })
            Check("B4 strict DNS accepted " + value, DnsEndpoint.Parse(value).Port == 53);
        foreach (var value in new[] { "0.0.0.0:53", "[::]:53", "127.invalid:53", "127.0.0.1:54", "localhost:53", "127.0.0.1", "[::ffff:127.0.0.1]:53" })
        {
            var rejected = false; try { DnsEndpoint.Parse(value); } catch (FormatException) { rejected = true; }
            Check("B4 strict DNS rejected " + value, rejected);
        }
        var local = new IPEndPoint(IPAddress.Loopback, 53);
        Check("B4 same port different address", !BuiltinDns.Overlaps(local, new(BuiltinDns.Candidates()[0], 53)));
        Check("B4 IPv4 wildcard", BuiltinDns.Overlaps(local, new(IPAddress.Any, 53)));
        Check("B4 IPv6 wildcard conservative dual stack", BuiltinDns.Overlaps(local, new(IPAddress.IPv6Any, 53)));
        Check("B4 v6 only loopback independent", !BuiltinDns.Overlaps(local, new(IPAddress.IPv6Loopback, 53)));
        var identity = new CoreIdentity(42, 123, "fixture.exe", "", "");
        var tcp = new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Tcp, local, 42, 123, "fixture.exe");
        var udp = tcp with { Protocol = ProtocolType.Udp };
        Check("B4 TCP cannot prove UDP", BuiltinDns.Owns(local, ProtocolType.Tcp, new[] { tcp }, identity)
            && !BuiltinDns.Owns(local, ProtocolType.Udp, new[] { tcp }, identity));
        Check("B4 both DNS protocols", BuiltinDns.Owns(local, ProtocolType.Udp, new[] { tcp, udp }, identity));
        foreach (var unknown in new[] { tcp with { ProcessPath = null }, tcp with { StartTimeUtcTicks = 0 }, tcp with { StartTimeUtcTicks = 124 }, tcp with { Pid = 43 } })
            Check("B4 identity mismatch blocked", !BuiltinDns.Owns(local, ProtocolType.Tcp, new[] { unknown }, identity));
        Check("B4 conflicting wildcard owner blocked", !BuiltinDns.Owns(local, ProtocolType.Tcp,
            new[] { tcp, tcp with { Pid = 43, Local = new(IPAddress.Any, 53) } }, identity));
        var calls = 0;
        var selected = BuiltinDns.SelectCandidate(ip => new(++calls == 2, "test", new IPEndPoint(ip, 53).ToString()));
        Check("B4 candidate fallback", selected.Ok && calls == 2 && selected.Listen == local.ToString());
        calls = 0;
        Check("B4 candidates exhausted", !BuiltinDns.SelectCandidate(ip => { calls++; return new(false, "test", ""); }).Ok && calls == 3);

        var c = Bootstrap.CreateBuiltinDraft("");
        var scratch = Path.Combine(Path.GetTempPath(), "aeg-b4-dns-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(scratch);
        try
        {
            var path = Path.Combine(scratch, "config.yaml");
            File.WriteAllText(path, BuiltinConfig.Build(c, ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]")));
            var runtimeDns = RuntimeDnsConfig.TryLoad(path);
            Check("B4 generated DNS readable by shared PF", runtimeDns is not null && runtimeDns.Listen == c.Dns.MihomoDnsListen
                && runtimeDns.ProxyServerNameserver.Count > 0 && runtimeDns.NameserverPolicyKeys.Count == c.Dns.BlockedDomains().Count);
            Check("B4 generated mixed listeners readable", RuntimeListeners.TryLoad(path).Count == 3);
        }
        finally { Directory.Delete(scratch, true); }
        DnsQuery.Answer Query(string host, int port, string name, int budget) => name == "www.baidu.com" ? new(0, 1) : new(5, 0);
        bool? System(string name) => name == "www.baidu.com";
        DnsValidationResult Evaluate(Func<string, int, string, int, DnsQuery.Answer> u, Func<string, int, string, int, DnsQuery.Answer> t, Func<string, bool?> s)
            => BuiltinDns.Evaluate(c, local.ToString(), u, t, s);
        Check("B4 positive and negative both protocols", Evaluate(Query, Query, System).Ok);
        Check("B4 refused negative cannot hide TCP positive failure", !Evaluate(Query, (h, p, n, b) => new(5, 0), System).Ok);
        Check("B4 UDP positive failure fallback", Evaluate((h, p, n, b) => new(-1, 0), Query, System).Ok);
        Check("B4 invalid TCP negative fallback", Evaluate(Query, (h, p, n, b) => n == "www.baidu.com" ? new(0, 1) : new(-2, 0), System).Ok);
        var count = 0;
        DnsQuery.Answer Blocked(string h, int p, string n, int b) { count++; return new(-1, 0); }
        DnsQuery.Answer Leak(string h, int p, string n, int b) => n == "www.baidu.com" ? new(0, 1) : new(0, 1);
        Check("dns path both ok", Evaluate(Query, Query, System).Ok);
        Check("dns path real domain bypass leaks", Evaluate(Query, Query, n => n == "www.baidu.com" || c.Dns.BlockedDomains().Contains(n)).Code == "dns-system-leak");
        foreach (var code in new[] { 0, 2 })
            Check("dns path invalid negative rcode " + code, !Evaluate(Query, (h, p, n, b) => n == "www.baidu.com" ? new(0, 1) : new(code, 0), System).Ok);
        Check("dns path NXDOMAIN allowed", Evaluate(Query, (h, p, n, b) => n == "www.baidu.com" ? new(0, 1) : new(3, 0), System).Ok);
        var fallback = Evaluate(Blocked, Query, System);
        Check("dns path UDP blocked TCP ok", fallback.Ok && fallback.Detail.Contains("改用 TCP"));
        Check("dns path UDP positive short circuit", count == 1);
        Check("dns path unknown system negative fails", !Evaluate(Blocked, Query, n => n == "www.baidu.com" ? true : null).Ok);
        Check("dns path system resolver leak is flagged", Evaluate(Query, Query, n => true).Code == "dns-system-leak"
            && Aeg.Core.Checks.Preflight.DnsPathCheckResult(false, "dns-system-leak", "x", Array.Empty<string>(), Array.Empty<string>()).Leak);
        Check("dns path system timeout is not a leak", Evaluate(Query, Query, n => n == "www.baidu.com" ? true : null).Code == "dns-system-negative"
            && !Aeg.Core.Checks.Preflight.DnsPathCheckResult(false, "dns-system-negative", "x", Array.Empty<string>(), Array.Empty<string>()).Leak);
        Check("dns path TCP leak", !Evaluate(Blocked, Leak, System).Ok);
        Check("dns path UDP leak", !Evaluate(Leak, Blocked, System).Ok);
        Check("dns path both blocked", !Evaluate(Blocked, Blocked, System).Ok);
        Check("dns path before NRPT fallback", BuiltinDns.Evaluate(c, local.ToString(), Blocked, Query, _ => throw new Exception(), false).Code == "dns-resolver-validated-tcp");
        Check("B4 TUN system bypass blocked", !Evaluate(Query, Query, n => true).Ok);
        Check("B4 system positive failure blocked", !Evaluate(Query, Query, n => false).Ok);
        Check("B4 unknown system DNS blocked", !Evaluate(Query, Query, n => null).Ok);
        Check("B4 pre-NRPT validates resolver before installing system route", BuiltinDns.Evaluate(c, local.ToString(), Query, Query,
            _ => throw new InvalidOperationException("System path belongs after NRPT"), false).Ok);
        Check("B4 invalid short DNS response", DnsQuery.ParseAnswer(new byte[] { 1, 2 }, new byte[4]).Rcode == -2);
        var notResponse = new byte[12]; notResponse[0] = 1; notResponse[1] = 2;
        Check("B4 QR required", DnsQuery.ParseAnswer(new byte[] { 1, 2 }, notResponse).Rcode == -2);
        foreach (var badId in new[] { false, true })
        {
            var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
            try
            {
                var server = Task.Run(() =>
                {
                    using var peer = listener.AcceptTcpClient(); using var stream = peer.GetStream();
                    var size = new byte[2]; stream.ReadExactly(size);
                    var query = new byte[(size[0] << 8) | size[1]]; stream.ReadExactly(query);
                    var answer = new byte[12]; answer[0] = query[0]; answer[1] = query[1]; answer[2] = 0x81; answer[3] = 5;
                    if (badId) answer[1] ^= 1;
                    // Fragment the length and body to exercise full reads.
                    stream.WriteByte(0); stream.WriteByte(12);
                    foreach (var b in answer) stream.WriteByte(b);
                });
                var result = DnsQuery.QueryTcp("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, "fixture.invalid");
                server.GetAwaiter().GetResult();
                Check("B4 TCP framing and transaction ID " + badId, result.Rcode == (badId ? -2 : 5) && result.AnswerCount == 0);
            }
            finally { listener.Stop(); }
        }
        foreach (var address in new[] { IPAddress.Any, IPAddress.IPv6Any })
        {
            using var boundTcp = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            using var boundUdp = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            if (address.AddressFamily == AddressFamily.InterNetworkV6) { boundTcp.DualMode = false; boundUdp.DualMode = false; }
            boundTcp.Bind(new IPEndPoint(address, 0)); boundTcp.Listen(1);
            boundUdp.Bind(new IPEndPoint(address, 0));
            var snapshot = TcpOwners.ReadListeners();
            using var current = global::System.Diagnostics.Process.GetCurrentProcess();
            foreach (var item in new[] { (boundTcp, ProtocolType.Tcp), (boundUdp, ProtocolType.Udp) })
                Check("B4 native wildcard owner " + address.AddressFamily + "/" + item.Item2,
                    snapshot.Any(e => e.Local.Equals(item.Item1.LocalEndPoint) && e.Family == address.AddressFamily
                        && e.Protocol == item.Item2 && e.Pid == current.Id
                        && e.StartTimeUtcTicks == current.StartTime.ToUniversalTime().Ticks
                        && string.Equals(e.ProcessPath, current.MainModule?.FileName, StringComparison.OrdinalIgnoreCase)));
        }
        Check("B4 native connection snapshot", TcpOwners.ReadConnections().All(e => e.Protocol == ProtocolType.Tcp && e.Local.AddressFamily == e.Family));
    }
}
