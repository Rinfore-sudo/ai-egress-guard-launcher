using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Aeg.Core.Probe;

// Register the actual client socket before it can appear in Mihomo's connection list.
// A TCP ownership snapshot can be incomplete or ambiguous across address families.
internal sealed class ProbeConnections(int listenerPort) : IDisposable
{
    private static readonly ConcurrentDictionary<int, byte> protectedPorts = new();
    private readonly ConcurrentBag<Socket> sockets = new();
    private readonly ConcurrentBag<int> ports = new();
    internal static bool IsProtectedProbe(int sourcePort) => protectedPorts.ContainsKey(sourcePort);

    internal SocketsHttpHandler Handler(NetworkCredential? credentials = null) => new()
    {
        Proxy = new WebProxy($"http://127.0.0.1:{listenerPort}") { Credentials = credentials },
        UseProxy = true,
        AllowAutoRedirect = false,
        ConnectCallback = async (context, token) =>
        {
            if (context.DnsEndPoint.Host != "127.0.0.1" || context.DnsEndPoint.Port != listenerPort)
                throw new IOException("probe-proxy-endpoint");
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            sockets.Add(socket);
            Bind(socket);
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, listenerPort), token).ConfigureAwait(false);
            // The scope owns the socket: keep its port reserved until deregistration.
            return new NetworkStream(socket, ownsSocket: false);
        }
    };

    internal int Bind(Socket socket)
    {
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)socket.LocalEndPoint!).Port;
        if (listenerPort == 7901) { ports.Add(port); protectedPorts.TryAdd(port, 0); }
        return port;
    }

    public void Dispose()
    {
        foreach (var port in ports) protectedPorts.TryRemove(port, out _);
        foreach (var socket in sockets) socket.Dispose();
    }
}
