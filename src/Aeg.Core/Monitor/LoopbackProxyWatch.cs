using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using Aeg.Core.Win;

namespace Aeg.Core.Monitor;

public sealed record ProxyEntry(string ListenerPath, IPEndPoint Endpoint, int? Pid);
/// <param name="PersistentKnown">Connections to a known other proxy entry that have stayed up for at least
/// <see cref="LoopbackProxyWatch.PersistentAfter"/>. One long-lived connection (a streamed reply, a WebSocket)
/// carries as much Claude traffic as many short ones, yet it is "new" only once.</param>
public sealed record LoopbackSnapshot(int KnownInLastMinute, int UnknownConnections, bool ObservationFailed, int PersistentKnown = 0);

public sealed class LoopbackProxyWatch
{
    /// <summary>How long one connection to another proxy entry may live before it counts as a violation (W43 D2).</summary>
    public static readonly TimeSpan PersistentAfter = TimeSpan.FromSeconds(20);
    private readonly object _gate = new();
    private HashSet<string> _active = new(StringComparer.Ordinal);
    // Known-entry connections only: when each was first seen talking to another proxy entry.
    private Dictionary<string, DateTimeOffset> _knownSince = new(StringComparer.Ordinal);
    private readonly Queue<DateTimeOffset> _recent = new();
    private LoopbackSnapshot _snapshot = new(0, 0, false);
    private readonly Func<IReadOnlyList<IPEndPoint>> _excluded;
    public LoopbackProxyWatch(params IPEndPoint[] excluded) : this(() => excluded) { }
    internal LoopbackProxyWatch(Func<IReadOnlyList<IPEndPoint>> excludedProvider) => _excluded = excludedProvider;
    internal static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    public static bool Matches(IPEndPoint listener, IPEndPoint target)
    {
        var a = Normalize(listener.Address); var b = Normalize(target.Address);
        return listener.Port == target.Port && (a.Equals(b) || a.Equals(IPAddress.IPv6Any)
            || a.Equals(IPAddress.Any) && b.AddressFamily == AddressFamily.InterNetwork);
    }
    public LoopbackSnapshot Tick(DateTimeOffset now, IReadOnlyList<OwnedConnection> connections,
        IReadOnlyList<ProxyEntry> entries, IReadOnlyCollection<string> protectedPaths)
    {
        lock (_gate)
        {
            var excluded = _excluded();
            var active = new HashSet<string>(StringComparer.Ordinal);
            var knownSince = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
            var unknown = 0;
            var persistent = 0;
            foreach (var c in connections)
            {
                if (c.Protocol != ProtocolType.Tcp || c.State != TcpState.Established || c.StartTimeUtcTicks <= 0
                    || c.ProcessPath is null || !protectedPaths.Contains(c.ProcessPath, StringComparer.OrdinalIgnoreCase)
                    || !IPAddress.IsLoopback(Normalize(c.Remote.Address)) || excluded.Any(e => Matches(e, c.Remote))) continue;
                var key = $"{c.Family}|{c.Protocol}|{Normalize(c.Local.Address)}:{c.Local.Port}|{Normalize(c.Remote.Address)}:{c.Remote.Port}|{c.Pid}|{c.StartTimeUtcTicks}";
                if (!active.Add(key)) continue;
                if (entries.Any(e => Matches(e.Endpoint, c.Remote)))
                {
                    if (!_active.Contains(key)) _recent.Enqueue(now);
                    // Same tuple, same process instance, still there: the clock keeps running from the
                    // first sighting. A clock that stepped back restarts it instead of counting a huge age.
                    var since = _knownSince.TryGetValue(key, out var first) && first <= now ? first : now;
                    knownSince[key] = since;
                    if (now - since >= PersistentAfter) persistent++;
                }
                else unknown++;
            }
            _active = active;
            _knownSince = knownSince;
            Trim(now);
            return _snapshot = new(_recent.Count, unknown, false, persistent);
        }
    }
    public LoopbackSnapshot Failed(DateTimeOffset now)
    {
        // Nothing was observed this round: keep what was known, never judge on it (EvaluateLoopback
        // looks at ObservationFailed first).
        lock (_gate) { Trim(now); return _snapshot = new(_recent.Count, _snapshot.UnknownConnections, true, _snapshot.PersistentKnown); }
    }
    private void Trim(DateTimeOffset now)
    {
        while (_recent.TryPeek(out var t) && now - t >= TimeSpan.FromSeconds(60)) _recent.Dequeue();
    }
    public LoopbackSnapshot Snapshot()
    {
        lock (_gate) { Trim(DateTimeOffset.UtcNow); return _snapshot with { KnownInLastMinute = _recent.Count }; }
    }
}
