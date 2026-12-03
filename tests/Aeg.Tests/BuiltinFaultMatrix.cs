using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    // Opt-in only. The ordinary test run does not execute this fault matrix.
    private static int RunBuiltinFaultMatrix(string source, string scratch)
    {
        if (!Path.IsPathFullyQualified(source) || !Path.IsPathFullyQualified(scratch)) return 2;
        if (!Aeg.Core.Install.CoreRelease.Verify(source, Aeg.Core.Install.CoreRelease.Expected)) return 2;
        var parent = Path.GetFullPath(scratch);
        for (var part = parent; part is not null; part = Path.GetDirectoryName(part))
            if (Directory.Exists(part) && (File.GetAttributes(part) & FileAttributes.ReparsePoint) != 0) return 2;
        var root = Path.Combine(parent, "aeg-builtin-fault-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try {
            var exe = Path.Combine(root, "core.exe"); File.Copy(source, exe);
            if (!Aeg.Core.Install.CoreRelease.Verify(exe, Aeg.Core.Install.CoreRelease.Expected)) return 2;
            var pipe = "aeg-b5-" + Guid.NewGuid().ToString("N");
            var config = Path.Combine(root, "config.yaml");
            // No proxy nodes, DNS upstreams, fixed proxy ports, or outbound requests.
            var yaml = "mode: rule\nlog-level: silent\nexternal-controller-pipe: '\\\\.\\pipe\\" + pipe + "'\ndns: {enable: false}\nrules: [MATCH,REJECT]\n";
            File.WriteAllText(config, yaml);
            var runtime = new CoreRuntime();
            Check("B5 matrix valid configuration", runtime.Validate(exe, config, root, TimeSpan.FromSeconds(5)));
            using (var child = runtime.Start(exe, config, root)) {
                var identity = new CoreIdentity(child.Process.Id, child.Process.StartTime.ToUniversalTime().Ticks, exe,
                    Aeg.Core.Install.CoreRelease.Hash(exe), pipe);
                using var client = new MihomoClient(new PipeTransport(pipe, null, connectTimeoutMs: 200, identity: identity));
                Check("B5 matrix independent core ready", SpinWait.SpinUntil(() => client.TryGetVersion() is not null, 5000));
                using var spoofServer = new NamedPipeServerStream(pipe + "-spoof", PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                var wait = spoofServer.WaitForConnectionAsync();
                using var spoofClient = new NamedPipeClientStream(".", pipe + "-spoof", PipeDirection.InOut);
                spoofClient.Connect(2000); wait.GetAwaiter().GetResult();
                Check("B5 matrix impersonated pipe rejected", !PipeIdentity.Verify(spoofClient, identity));
                var id = child.Process.Id; child.Dispose();
                Check("B5 matrix core exit confirmed", Gone(id) && client.TryGetVersion() is null);
            }
            var invalid = Path.Combine(root, "invalid.yaml"); File.WriteAllText(invalid, "listeners: [broken");
            Check("B5 matrix invalid configuration rejected", !runtime.Validate(exe, invalid, root, TimeSpan.FromSeconds(5)));
            Check("B5 matrix original configuration preserved", File.ReadAllText(config) == yaml);
            // Exercise the real transaction rollback implementation against injected process/egress IO.
            var fixture = new TransactionFixture(); var before = fixture.Original(); fixture.Runtime.FailRead = true;
            Check("B5 matrix transaction rollback", !fixture.Transaction().Apply(fixture.Config, null, null, false).Ok && fixture.Restored(before));
            var occupied = new TcpListener(IPAddress.Loopback, 0); occupied.Start();
            try {
                var port = ((IPEndPoint)occupied.LocalEndpoint).Port;
                using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
                var collision = "aeg-b5-dns-" + Guid.NewGuid().ToString("N");
                var dnsYaml = yaml.Replace(pipe, collision).Replace("dns: {enable: false}",
                    "dns: {enable: true, listen: '127.0.0.1:" + port + "', nameserver: ['https://example.invalid/dns-query']}");
                var dnsConfig = Path.Combine(root, "dns.yaml"); File.WriteAllText(dnsConfig, dnsYaml);
                using var child = runtime.Start(exe, dnsConfig, root);
                Thread.Sleep(500);
                var listeners = TcpOwners.ReadListeners();
                Check("B5 matrix DNS conflict never owned by new core", !listeners.Any(e => e.Pid == child.Process.Id && e.Local.Port == port));
            } finally { occupied.Stop(); }
            TestLoopbackProxyWatch();
            Console.WriteLine($"Builtin matrix: {_passed} passed, {_failed} failed");
            return _failed == 0 ? 0 : 1;
        }
        catch { Console.Error.WriteLine("Builtin matrix failed; isolated state retained for inspection"); return 1; }
        finally { ProcessStarter.StopAllOwned(); }
    }
}
