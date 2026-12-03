using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;

// Utf8JsonWriter instead of JsonSerializer: the probe ships trimmed, and reflection-based
// serialization is disabled in trimmed apps.
static void Report(params (string Key, object Value)[] fields)
{
    using var buffer = new MemoryStream();
    using (var json = new Utf8JsonWriter(buffer))
    {
        json.WriteStartObject();
        foreach (var (key, value) in fields)
        {
            switch (value)
            {
                case bool b: json.WriteBoolean(key, b); break;
                case int i: json.WriteNumber(key, i); break;
                case long l: json.WriteNumber(key, l); break;
                default: json.WriteString(key, value?.ToString()); break;
            }
        }
        json.WriteEndObject();
    }
    Console.WriteLine(System.Text.Encoding.UTF8.GetString(buffer.ToArray()));
    Console.Out.Flush();
}

try
{
    if (args.Length == 0) throw new ArgumentException("missing command");
    switch (args[0])
    {
        case "tcp" when args.Length == 3:
        {
            using var client = new TcpClient();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await client.ConnectAsync(args[1], int.Parse(args[2]), timeout.Token);
            Report(("ok", true));
            break;
        }
        case "udp-dns" when args.Length == 2:
        {
            var address = IPAddress.Parse(args[1]);
            using var udp = new UdpClient(address.AddressFamily);
            byte[] query = [0x41, 0x45, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0, 0, 1, 0, 1];
            await udp.SendAsync(query, query.Length, new IPEndPoint(address, 53));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var reply = await udp.ReceiveAsync(timeout.Token);
            Report(("ok", reply.Buffer.Length >= 12 && reply.Buffer[0] == 0x41 && reply.Buffer[1] == 0x45 && (reply.Buffer[2] & 0x80) != 0));
            break;
        }
        case "http-proxy" when args.Length == 3:
        case "stream" when args.Length == 4:
        {
            using var handler = new SocketsHttpHandler { UseProxy = true, Proxy = new WebProxy("http://127.0.0.1:" + int.Parse(args[1])) };
            if (args[0] == "stream") handler.ConnectCallback = async (context, cancellation) =>
            {
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    await socket.ConnectAsync(context.DnsEndPoint, cancellation);
                    Report(("localPort", ((IPEndPoint)socket.LocalEndPoint!).Port));
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch { socket.Dispose(); throw; }
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(args[0] == "stream" ? int.Parse(args[3]) + 10 : 15) };
            using var response = await client.GetAsync(args[2], HttpCompletionOption.ResponseHeadersRead);
            if (args[0] == "http-proxy") { Report(("ok", response.IsSuccessStatusCode), ("status", (int)response.StatusCode)); break; }
            response.EnsureSuccessStatusCode();
            using var stream = await response.Content.ReadAsStreamAsync();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(int.Parse(args[3])));
            var buffer = new byte[8192]; long bytes = 0;
            try
            {
                while (!deadline.IsCancellationRequested)
                {
                    var count = await stream.ReadAsync(buffer, deadline.Token);
                    if (count == 0) break;
                    bytes += count; Report(("ok", true), ("bytes", bytes));
                    await Task.Delay(500, deadline.Token);
                }
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested) { }
            break;
        }
        case "ipv6-check" when args.Length == 1:
        {
            var global = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up)
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                .Any(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6 && !a.Address.IsIPv6LinkLocal && !a.Address.IsIPv6SiteLocal && !a.Address.IsIPv6Multicast && !IPAddress.IsLoopback(a.Address) && (a.Address.GetAddressBytes()[0] & 0xfe) != 0xfc);
            Report(("ok", true), ("global", global));
            break;
        }
        default: throw new ArgumentException("invalid command");
    }
}
catch (Exception ex)
{
    Report(("ok", false), ("error", ex.GetType().Name));
    Environment.ExitCode = 1;
}
