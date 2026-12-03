using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Aeg.Core.Monitor;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestLoopbackProxyWatch()
    {
        var now = DateTimeOffset.UtcNow;
        const string path = @"C:\fixture\protected.exe";
        var target = new IPEndPoint(IPAddress.Loopback, 31000);
        OwnedConnection C(int port = 30000) => new(AddressFamily.InterNetwork, ProtocolType.Tcp,
            new(IPAddress.Loopback, port), target, 100, 123, path, TcpState.Established);
        var paths = new[] { path };
        var entries = new[] { new ProxyEntry(@"C:\fixture\proxy.exe", target, 200) };
        var watch = new LoopbackProxyWatch();
        Check("B5 unknown ordinary service only hints", watch.Tick(now, [C()], [], paths) == new LoopbackSnapshot(0, 1, false));
        watch.Tick(now, [], entries, paths);
        Check("B5 known first degrades", !MonitorRunner.EvaluateLoopback(watch.Tick(now, [C()], entries, paths)).Ok);
        Check("B5 continuous connection counted once", watch.Tick(now.AddSeconds(1), [C()], entries, paths).KnownInLastMinute == 1);
        Check("B5 two degrade no isolation", !MonitorRunner.EvaluateLoopback(watch.Tick(now.AddSeconds(2), [C(), C(30001)], entries, paths)).IsViolation);
        Check("B5 three isolate", MonitorRunner.EvaluateLoopback(watch.Tick(now.AddSeconds(3), [C(), C(30001), C(30002)], entries, paths)).IsViolation);
        Check("B5 sixty second boundary expires", watch.Tick(now.AddSeconds(60), [C(), C(30001), C(30002)], entries, paths).KnownInLastMinute == 2);
        watch.Tick(now.AddSeconds(61), [], entries, paths);
        Check("B5 disappeared then reconnect is new", watch.Tick(now.AddSeconds(62), [C()], entries, paths).KnownInLastMinute == 2);
        var reuse = new LoopbackProxyWatch();
        reuse.Tick(now, [C()], entries, paths);
        Check("B5 PID reuse start time differentiates", reuse.Tick(now, [C() with { StartTimeUtcTicks = 124 }], entries, paths).KnownInLastMinute == 2);
        Check("B5 PID differentiates", reuse.Tick(now, [C() with { Pid = 101, StartTimeUtcTicks = 124 }], entries, paths).KnownInLastMinute == 3);
        Check("B5 process path must exactly match", new LoopbackProxyWatch().Tick(now, [C() with { ProcessPath = path + ".child" }], entries, paths).KnownInLastMinute == 0);
        Check("B5 unreadable process identity excluded", new LoopbackProxyWatch().Tick(now, [C() with { StartTimeUtcTicks = 0 }], entries, paths).KnownInLastMinute == 0);
        Check("B5 approved entry excluded", new LoopbackProxyWatch(target).Tick(now, [C()], entries, paths).KnownInLastMinute == 0);
        Check("B5 DNS exact address exclusion", new LoopbackProxyWatch(new IPEndPoint(IPAddress.Parse("127.0.0.2"), target.Port)).Tick(now, [C()], entries, paths).KnownInLastMinute == 1);
        Check("B5 mapped destination", new LoopbackProxyWatch().Tick(now, [C() with { Remote = new(IPAddress.Loopback.MapToIPv6(), target.Port) }], entries, paths).KnownInLastMinute == 1);
        Check("B5 IPv6 wildcard listener", new LoopbackProxyWatch().Tick(now,
            [C() with { Family = AddressFamily.InterNetworkV6, Remote = new(IPAddress.IPv6Loopback, target.Port) }],
            [new("proxy", new(IPAddress.IPv6Any, target.Port), 200)], paths).KnownInLastMinute == 1);
        Check("B5 v4 wildcard matches actual target", LoopbackProxyWatch.Matches(new(IPAddress.Any, target.Port), target));
        Check("B5 wrong port excluded", !LoopbackProxyWatch.Matches(new(IPAddress.Any, target.Port + 1), target));
        Check("B5 observation failure degrades", MonitorRunner.EvaluateLoopback(new(0, 0, true)) is { Ok: false, IsViolation: false });
        Check("B5 unknown does not degrade", MonitorRunner.EvaluateLoopback(new(0, 9, false)) is { Ok: true, IsViolation: false });
        Check("B5 observation failure cannot isolate", !MonitorRunner.EvaluateLoopback(new(3, 0, true)).IsViolation);
        // The standalone observer has no isolation callback; only an enabled MonitorRunner consumes its result.
        var standalone = new LoopbackProxyWatch();
        var disabledSnapshot = standalone.Tick(now, [C(), C(30001), C(30002)], entries, paths);
        Check("B5 disabled monitoring only accumulates", disabledSnapshot.KnownInLastMinute == 3 && standalone.Snapshot().KnownInLastMinute == 3);
        var listeners = new[] { new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Tcp, new(IPAddress.Any, 32000), 5, 10, @"C:\fixture\mihomo-fake.exe") };
        Check("B5 name substring never trusts", ProxyEntryDiscovery.Classify(listeners, [@"C:\fixture\mihomo.exe"], null).Count == 0);
        Check("B5 exact recognized installation trusts actual listener", ProxyEntryDiscovery.Classify(listeners, [listeners[0].ProcessPath!], null).Single().Endpoint.Port == 32000);
        Check("B5 local system proxy parsed", ProxyEntryDiscovery.Classify([], [], "http=localhost:32001;https=[::1]:32002").Count == 3);
        Check("B5 remote and PAC never resolved", ProxyEntryDiscovery.Classify([], [], "http://example.invalid/proxy.pac").Count == 0);
        // Concrete OS tuple regression: two loopback ends have distinct local/remote ports.
        var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        try {
            using var client = new TcpClient(); client.Connect((IPEndPoint)listener.LocalEndpoint);
            using var accepted = listener.AcceptTcpClient();
            var local = (IPEndPoint)client.Client.LocalEndPoint!;
            var remote = (IPEndPoint)client.Client.RemoteEndPoint!;
            bool Same(IPEndPoint a, IPEndPoint b) => a.Port == b.Port && LoopbackProxyWatch.Normalize(a.Address).Equals(LoopbackProxyWatch.Normalize(b.Address));
            var row = TcpOwners.ReadConnections().Single(c => c.Pid == Environment.ProcessId && c.State == TcpState.Established && Same(c.Local, local) && Same(c.Remote, remote));
            Check("B4/B5 real snapshot preserves endpoints and identity", row.StartTimeUtcTicks > 0 && row.ProcessPath is not null && row.Protocol == ProtocolType.Tcp);
        } finally { listener.Stop(); }
    }
}
