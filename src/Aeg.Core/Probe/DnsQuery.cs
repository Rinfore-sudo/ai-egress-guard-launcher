using System.Net;
using System.Net.Sockets;

namespace Aeg.Core.Probe;

/// <summary>
/// Minimal DNS client for verifying the local resolver's behaviour, used by PF-17.
/// System.Dns / Resolve-DnsName cannot target a specific port and hide the rcode, so the check
/// needs a raw UDP query to see whether the answer is REFUSED, NXDOMAIN or a real address.
/// </summary>
public static class DnsQuery
{
    public sealed record Answer(int Rcode, int AnswerCount);

    public static readonly IReadOnlyDictionary<int, string> RcodeNames = new Dictionary<int, string>
    {
        [0] = "NOERROR", [1] = "FORMERR", [2] = "SERVFAIL", [3] = "NXDOMAIN",
        [4] = "NOTIMP", [5] = "REFUSED"
    };

    /// <summary>Sends one A query to the resolver and returns the rcode and answer count.</summary>
    public static Answer Query(string server, int port, string name, int timeoutMs = 4000)
    {
        var query = BuildQuery(name);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
        {
            ReceiveTimeout = timeoutMs
        };
        socket.SendTo(query, new IPEndPoint(IPAddress.Parse(server), port));

        var buffer = new byte[512];
        int received;
        try
        {
            received = socket.Receive(buffer);
        }
        catch (SocketException)
        {
            return new Answer(-1, 0); // timeout
        }

        if (received < 12) return new Answer(-2, 0); // truncated / invalid

        var rcode = buffer[3] & 0x0F;
        var anCount = (buffer[6] << 8) | buffer[7];
        return new Answer(rcode, anCount);
    }

    public static Answer QueryTcp(string server, int port, string name, int timeoutMs = 4000)
    {
        try
        {
            var query = BuildQuery(name);
            using var socket = new Socket(IPAddress.Parse(server).AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            { ReceiveTimeout = timeoutMs, SendTimeout = timeoutMs };
            using var cancel = new CancellationTokenSource(timeoutMs);
            socket.ConnectAsync(new IPEndPoint(IPAddress.Parse(server), port), cancel.Token).AsTask().GetAwaiter().GetResult();
            using var stream = new NetworkStream(socket);
            stream.WriteAsync(new byte[] { (byte)(query.Length >> 8), (byte)query.Length }, cancel.Token).AsTask().GetAwaiter().GetResult();
            stream.WriteAsync(query, cancel.Token).AsTask().GetAwaiter().GetResult();
            var length = new byte[2];
            stream.ReadExactlyAsync(length, cancel.Token).AsTask().GetAwaiter().GetResult();
            var body = new byte[(length[0] << 8) | length[1]];
            stream.ReadExactlyAsync(body, cancel.Token).AsTask().GetAwaiter().GetResult();
            return ParseAnswer(query, body);
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException)
        { return new(-1, 0); }
    }

    public static Answer QueryValidated(string server, int port, string name, int timeoutMs = 4000)
    {
        try
        {
            var query = BuildQuery(name);
            using var socket = new Socket(IPAddress.Parse(server).AddressFamily, SocketType.Dgram, ProtocolType.Udp) { ReceiveTimeout = timeoutMs };
            socket.Connect(new IPEndPoint(IPAddress.Parse(server), port));
            socket.Send(query);
            var body = new byte[4096];
            var length = socket.Receive(body);
            if (length >= 3 && (body[2] & 2) != 0) return new(-2, 0);
            return ParseAnswer(query, body.AsSpan(0, length));
        }
        catch (SocketException) { return new(-1, 0); }
    }

    internal static Answer ParseAnswer(byte[] query, ReadOnlySpan<byte> body)
        => body.Length < 12 || body[0] != query[0] || body[1] != query[1] || (body[2] & 0x80) == 0
            ? new(-2, 0) : new(body[3] & 15, (body[6] << 8) | body[7]);

    /// <summary>True when the resolver refused or did not answer (fail-closed), false when it returned addresses.</summary>
    public static bool IsRefusedOrNoAnswer(Answer answer)
        => answer.AnswerCount == 0;

    public static string Describe(Answer answer)
    {
        if (answer.Rcode < 0) return "无应答（超时）";
        var name = RcodeNames.GetValueOrDefault(answer.Rcode, "RCODE" + answer.Rcode);
        return $"{name}（{answer.AnswerCount} 条记录）";
    }

    private static byte[] BuildQuery(string name)
    {
        var id = (ushort)Random.Shared.Next(0, ushort.MaxValue);
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(id >> 8));
        ms.WriteByte((byte)id);
        // flags: standard query, recursion desired
        ms.Write(new byte[] { 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
        foreach (var label in name.Split('.'))
        {
            var bytes = System.Text.Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes, 0, bytes.Length);
        }
        ms.WriteByte(0);
        // QTYPE=A, QCLASS=IN
        ms.Write(new byte[] { 0x00, 0x01, 0x00, 0x01 });
        return ms.ToArray();
    }
}
