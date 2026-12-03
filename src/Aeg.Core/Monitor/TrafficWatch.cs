using System.Net;
using System.Text.Json;
using System.Diagnostics;
using System.Text.RegularExpressions;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;

namespace Aeg.Core.Monitor;

public enum ProtectedPortUserKind { Claude, Unknown, Other }
public enum TrafficClass { Protected, Probe, BlockedHostOnOpenPath, ClaudeProcessOnOpenPath, Ordinary }
public sealed record TrafficConn(string Id, string Host, string Inbound, string ProcessPath, int SourcePort = 0, long Upload = 0, long Download = 0, string Exit = "");
public sealed record TrafficHost(string Host, string Inbound, DateTimeOffset FirstSeen, DateTimeOffset LastSeen, int Count, string Evidence = "snapshot", string[]? Users = null, string Owner = "unknown");
public sealed record TrafficSnapshot(bool ControllerLost, int Violations, int ViolationsInLastMinute, IReadOnlyList<string> NewHosts, IReadOnlyList<TrafficHost> RecentHosts, bool LogStreamUp = false, IReadOnlyList<string>? PortUsers = null, int CloseFailures = 0);
internal readonly record struct TrafficHealth(bool ControllerLost, int ViolationsLastMinute);

public sealed class TrafficHostTable
{
    private readonly Dictionary<string, TrafficHost> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _ids = new(StringComparer.Ordinal);
    public IReadOnlyList<TrafficHost> Entries => _entries.Values.OrderByDescending(x => x.LastSeen).ToList();
    public bool ContainsHost(string host) => _entries.Values.Any(x => x.Host.Equals(host, StringComparison.OrdinalIgnoreCase) && x.Owner is "claude" or "unknown");
    public bool Add(string id, string host, string inbound, DateTimeOffset now, string evidence = "snapshot", string? user = null, string owner = "unknown")
    {
        if (!_ids.Add(id)) return false;
        host = SafeHost(host);
        var key = host + "\0" + inbound + "\0" + owner;
        if (_entries.TryGetValue(key, out var old))
        {
            var users = (old.Users ?? Array.Empty<string>()).Concat(user is null ? Array.Empty<string>() : new[] { user }).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            _entries[key] = old with { LastSeen = now, Count = old.Count + 1, Evidence = evidence, Users = users };
        }
        else
        {
            if (_entries.Count >= 5000) _entries.Remove(_entries.MinBy(x => x.Value.LastSeen).Key);
            _entries[key] = new(host, inbound, now, now, 1, evidence, user is null ? Array.Empty<string>() : new[] { user }, owner);
        }
        return true;
    }
    public void AddLog(string host, string inbound, DateTimeOffset now, string owner = "unknown")
    {
        host = SafeHost(host);
        var key = host + "\0" + inbound + "\0" + owner;
        if (_entries.TryGetValue(key, out var old)) _entries[key] = old with { LastSeen = now, Evidence = "log" };
        else
        {
            if (_entries.Count >= 5000) _entries.Remove(_entries.MinBy(x => x.Value.LastSeen).Key);
            _entries[key] = new(host, inbound, now, now, 0, "log", Array.Empty<string>(), owner);
        }
    }
    public void TrimIds(IReadOnlyCollection<string> current)
    {
        if (_ids.Count > 20000) _ids.IntersectWith(current);
    }
    public void Load(IEnumerable<TrafficHost> entries)
    {
        foreach (var item in entries.OrderByDescending(x => x.LastSeen).Take(5000))
        {
            var host = SafeHost(item.Host);
            var owner = string.IsNullOrWhiteSpace(item.Owner) ? "unknown" : item.Owner;
            _entries[host + "\0" + item.Inbound + "\0" + owner] = item with { Host = host, Owner = owner };
        }
    }
    public void LoadFile(string path)
    {
        if (File.Exists(path)) Load(JsonSerializer.Deserialize<List<TrafficHost>>(File.ReadAllText(path)) ?? new());
    }
    public void SaveFile(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(Entries, GuardConfig.JsonOptions));
        File.Move(tmp, path, true);
    }
    public static string SafeHost(string? host)
    {
        var h = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (h.Length == 0 || IPAddress.TryParse(h.Trim('[', ']'), out _) || h.Contains('/')) return "(ip only)";
        var dot = h.IndexOf('.');
        if (dot > 0 && (Guid.TryParseExact(h[..dot], "D", out _) || Regex.IsMatch(h[..dot], "^[0-9a-f]{16,}$")))
            h = "*" + h[dot..];
        return h;
    }
}

public sealed class TrafficWatch : IDisposable
{
    private readonly GuardConfig _config;
    private readonly AuditLog _audit;
    private readonly Func<IReadOnlyCollection<string>> _paths;
    private readonly Func<bool> _maintenance;
    private readonly object _gate = new();
    private readonly TrafficHostTable _hosts = new();
    private readonly NewHostsTable _newHostTable;
    private readonly string? _newHostsPath;
    private string? _lastNewHostsSaveError;
    private readonly Dictionary<int, DateTimeOffset> _verified7901Ports = new();
    private readonly HashSet<string> _seen = new();
    private HashSet<string> _pendingClose = new();
    private readonly Dictionary<string, (TrafficConn Conn, TrafficClass Kind, int Attempts, bool Ok)> _closeAudit = new();
    private readonly HashSet<string> _portUsers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _userNotified = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _newHosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _notified = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<DateTimeOffset> _recentViolations = new();
    private CancellationTokenSource? _cancel;
    private Task? _task;
    private Task? _logTask;
    private bool _logStreamUp;
    private bool _lost;
    private int _violations;
    private int _closeFailures;
    public event Action<string>? Message;
    public event Action? Violation;
    public event Action? ClaudeBlocked;
    public event Action<string>? ModeNotice;
    public event Action? ModeCleared;
    public LoopbackProxyWatch Loopback { get; }
    private Func<TrafficConn, bool>? accountConnectionAllowed;
    public Func<TrafficConn, bool>? AccountConnectionAllowed
    {
        get => Volatile.Read(ref accountConnectionAllowed);
        set => Volatile.Write(ref accountConnectionAllowed, value);
    }
    public static string RecordPath => Path.Combine(AuditLog.UserDataDir(), "traffic", "claude-hosts.json");

    public TrafficWatch(GuardConfig config, AuditLog audit, Func<IReadOnlyCollection<string>> paths, Func<bool> maintenance, string? newHostsPath = null)
    {
        _config = config; _audit = audit; _paths = paths; _maintenance = maintenance;
        _newHostsPath = newHostsPath;
        _newHostTable = new NewHostsTable(NewHostsTable.ComputeScope(config.Path));
        Loopback = new(() =>
        {
            var excluded = new List<System.Net.IPEndPoint>
            {
                new(System.Net.IPAddress.Parse(_config.Mihomo.ProtectedListener.BindHost), _config.Mihomo.ProtectedListener.Port)
            };
            try { excluded.Add(Probe.DnsEndpoint.Parse(_config.Dns.MihomoDnsListen)); }
            catch { }
            return excluded;
        });
        Load();
    }

    public LoopbackSnapshot ObserveLoopback()
    {
        var now = DateTimeOffset.UtcNow;
        try
        {
            var entries = ProxyEntryDiscovery.Collect().ToList();
            foreach (var spec in new[] { _config.Mihomo.ProbeListener, _config.Mihomo.ToolsListener })
                entries.Add(new("guard", new(System.Net.IPAddress.Parse(spec.BindHost), spec.Port), null));
            return Loopback.Tick(now, Win.TcpOwners.ReadConnections(), entries, _paths());
        }
        catch { return Loopback.Failed(now); }
    }

    public static bool IsClaude(string? path, IReadOnlyCollection<string> protectedExes)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (protectedExes.Contains(path, StringComparer.OrdinalIgnoreCase)) return true;
        var p = path.Replace('/', '\\');
        return Regex.IsMatch(p, @"\\claude-code\\[^\\]+\\[^\\]+\\claude\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
            || Regex.IsMatch(p, @"\\WindowsApps\\Claude_[^\\]+\\(?:app\\)?Claude\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
            || Regex.IsMatch(p, @"\\AnthropicClaude\\[^\\]+\\(?:Claude|Update)\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
            || Regex.IsMatch(p, @"\\AnthropicClaude\\Update\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }
    public static ProtectedPortUserKind ProtectedPortUser(string? path, IReadOnlyCollection<string> protectedExes)
        => string.IsNullOrWhiteSpace(path) ? ProtectedPortUserKind.Unknown : IsClaude(path, protectedExes) ? ProtectedPortUserKind.Claude : ProtectedPortUserKind.Other;
    public static string OwnerForPath(string? path, IReadOnlyCollection<string> protectedExes)
    {
        if (string.IsNullOrWhiteSpace(path)) return "unknown";
        var name = Path.GetFileName(path.Replace('\\', '/'));
        if (name.Equals("AegLauncher.exe", StringComparison.OrdinalIgnoreCase) || name.Equals("aeg.exe", StringComparison.OrdinalIgnoreCase)) return "guard";
        return IsClaude(path, protectedExes) ? "claude" : "other";
    }
    public static int RemainingCloseFailures(IEnumerable<string> attempted, IEnumerable<string> current)
        => attempted.Intersect(current, StringComparer.Ordinal).Count();
    public static IReadOnlyList<TrafficConn> ViolationsFirst(IEnumerable<TrafficConn> connections, GuardConfig config, IReadOnlyCollection<string> paths)
        => connections.OrderBy(c => ConnectionActions(Classify(c, config, paths), false).Close ? 0 : 1).ToList();
    public static bool MatchesDomain(string? host, IEnumerable<string> domains)
    {
        var h = (host ?? "").TrimEnd('.');
        return domains.Any(d => h.Equals(d, StringComparison.OrdinalIgnoreCase) || h.EndsWith("." + d, StringComparison.OrdinalIgnoreCase));
    }
    public static TrafficClass Classify(TrafficConn conn, GuardConfig config, IReadOnlyCollection<string> protectedExes)
    {
        if (conn.Inbound.Equals(config.Mihomo.ProtectedListener.Name, StringComparison.OrdinalIgnoreCase)) return TrafficClass.Protected;
        if (conn.Inbound.Equals(config.Mihomo.ProbeListener.Name, StringComparison.OrdinalIgnoreCase)) return TrafficClass.Probe;
        if (IsClaude(conn.ProcessPath, protectedExes)) return TrafficClass.ClaudeProcessOnOpenPath;
        if (MatchesDomain(conn.Host, config.Dns.BlockedDomains())) return TrafficClass.BlockedHostOnOpenPath;
        return TrafficClass.Ordinary;
    }
    public static (bool Close, bool Record) ConnectionActions(TrafficClass kind, bool fresh)
        => (kind is TrafficClass.BlockedHostOnOpenPath or TrafficClass.ClaudeProcessOnOpenPath, fresh);

    public static string LogInbound(string proxy, GuardConfig config)
        => proxy.Equals(config.Mihomo.ProtectedGroup, StringComparison.OrdinalIgnoreCase)
            ? config.Mihomo.ProtectedListener.Name : "log:普通入口";

    public void Start()
    {
        if (_task is not null) return;
        _cancel = new CancellationTokenSource();
        _task = Task.Run(() => Run(_cancel.Token));
        _logTask = Task.Run(() => RunLog(_cancel.Token));
    }
    private async Task RunLog(CancellationToken token)
    {
        var delay = 1;
        while (!token.IsCancellationRequested)
        {
            try
            {
                await LogStream.Read(_config, entry =>
                {
                    ObserveLogEntry(entry);
                }, up => { lock (_gate) _logStreamUp = up; if (up) delay = 1; }, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
            catch { lock (_gate) _logStreamUp = false; }
            try { await Task.Delay(TimeSpan.FromSeconds(delay), token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            delay = Math.Min(delay * 2, 30);
        }
    }
    private async Task Run(CancellationToken token)
    {
        MihomoClient? client = null;
        var globalNotified = false;
        var lastHeartbeat = DateTimeOffset.MinValue;
        (int Protected, int Open, int? Delay)? previousHeartbeat = null;
        var lastSave = DateTimeOffset.UtcNow;
        try
        {
            while (!token.IsCancellationRequested)
            {
                var timer = Stopwatch.StartNew();
                if (_config.Clash.Mode == "builtin")
                {
                    var before = Loopback.Snapshot();
                    var observed = ObserveLoopback();
                    if (observed != before && (observed.KnownInLastMinute > 0 || observed.UnknownConnections > 0 || observed.ObservationFailed))
                        Message?.Invoke(MonitorRunner.EvaluateLoopback(observed).Detail);
                }
                long readMs = 0, modeMs = 0, processMs = 0, tcpMs = 0;
                try
                {
                    client ??= MihomoClient.FromConfig(_config);
                    using var json = client.GetConnections();
                    readMs = timer.ElapsedMilliseconds;
                    var list = ParseConnections(json.RootElement);
                    lock (_gate) _lost = false;
                    var startProcess = timer.ElapsedMilliseconds;
                    tcpMs = ProcessSnapshot(client, list);
                    processMs = timer.ElapsedMilliseconds - startProcess;
                    BookUsage(list);
                    var startMode = timer.ElapsedMilliseconds;
                    var mode = client.GetMode() ?? throw new IOException("mode unavailable");
                    modeMs = timer.ElapsedMilliseconds - startMode;
                    if (mode.Equals("rule", StringComparison.OrdinalIgnoreCase)) { if (globalNotified) ModeCleared?.Invoke(); globalNotified = false; }
                    else if (!_maintenance())
                    {
                        var global = mode.Equals("global", StringComparison.OrdinalIgnoreCase) ? client.TryGetGroup("GLOBAL")?.Now : null;
                        if (ModePolicy.MustRestore(_config, mode, global))
                        {
                            using var held = ChangeLock.TryEnter(_config, 0);
                            if (held is not null && !_maintenance() && ModePolicy.Change(_config, client, _audit, "TrafficWatch")) ModeNotice?.Invoke(ModePolicy.RestoredNotice(_config, mode, global));
                        }
                        else if (!globalNotified) { globalNotified = true; ModeNotice?.Invoke("Clash 现在是「全局」模式，其他程序可能连到 Claude。请切回「规则」模式；开发工具请用「开发工具出口」。"); }
                    }
                    if (DateTimeOffset.UtcNow - lastHeartbeat >= TimeSpan.FromSeconds(60))
                    {
                        lastHeartbeat = DateTimeOffset.UtcNow;
                        var paths = _paths();
                        var owners = Win.TcpOwners.ReadOwners();
                        bool Claude(TrafficConn c) => IsClaude(c.ProcessPath, paths) || (owners.TryGetValue(c.SourcePort, out var pid) && IsClaude(Win.TcpOwners.PathForPid(pid), paths));
                        var protectedCount = list.Count(c => c.Inbound.Equals(_config.Mihomo.ProtectedListener.Name, StringComparison.OrdinalIgnoreCase) && Claude(c));
                        var openCount = list.Count(c => !c.Inbound.Equals(_config.Mihomo.ProtectedListener.Name, StringComparison.OrdinalIgnoreCase) && !c.Inbound.Equals(_config.Mihomo.ProbeListener.Name, StringComparison.OrdinalIgnoreCase) && Claude(c));
                        var delay = client.TestNodeDelay(_config.Mihomo.PinnedEgress, 3000);
                        var heartbeat = (protectedCount, openCount, delay);
                        if (previousHeartbeat != heartbeat || delay is null) { try { _audit.Write("claude_heartbeat", new { protectedCount, openCount, delayMs = delay, timeout = delay is null }); } catch { } }
                        previousHeartbeat = heartbeat;
                    }
                }
                catch { client?.Dispose(); client = null; lock (_gate) _lost = true; }
                if (DateTimeOffset.UtcNow - lastSave >= TimeSpan.FromSeconds(30)) { Save(); lastSave = DateTimeOffset.UtcNow; }
                var elapsed = timer.ElapsedMilliseconds;
                if (elapsed > 3000)
                    try { _audit.Write("traffic_watch_slow", new { elapsedMs = elapsed, readConnectionsMs = readMs, modeMs, processSnapshotMs = processMs, tcpOwnersMs = tcpMs }); } catch { }
                await Task.Delay((int)Math.Max(0, 1500 - elapsed), token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        finally { foreach (var last in _closeAudit.Values) if (last.Attempts > 1) WriteClose(last.Conn, last.Kind, last.Attempts, last.Ok); _closeAudit.Clear(); client?.Dispose(); Save(); }
    }
    public static IReadOnlyList<TrafficConn> ParseConnections(JsonElement root)
    {
        static string Get(JsonElement e, string key) => e.TryGetProperty(key, out var x) ? x.ToString() : "";
        var result = new List<TrafficConn>();
        foreach (var c in MihomoClient.ReadConnections(root))
        {
            if (!c.TryGetProperty("metadata", out var m) || m.ValueKind != JsonValueKind.Object) continue;
            int.TryParse(Get(m, "sourcePort"), out var port);
            long.TryParse(Get(c, "upload"), out var upload);
            long.TryParse(Get(c, "download"), out var download);
            var exit = c.TryGetProperty("chains", out var chains) && chains.ValueKind == JsonValueKind.Array && chains.GetArrayLength() > 0 ? chains[0].ToString() : "";
            result.Add(new(Get(c, "id"), Get(m, "host"), Get(m, "inboundName"), Get(m, "processPath"), port, upload, download, exit));
        }
        return result;
    }
    private long ProcessSnapshot(MihomoClient client, IReadOnlyList<TrafficConn> connections)
    {
        var paths = _paths();
        var accountAllowed = AccountConnectionAllowed;
        if (accountAllowed is not null)
            foreach (var conn in connections.Where(c => c.Inbound == _config.Mihomo.ProtectedListener.Name))
                if (!accountAllowed(conn)) client.CloseConnection(conn.Id);
        var ordered = ViolationsFirst(connections.Where(c => c.Id.Length > 0), _config, paths);
        var current = ordered.Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var id in _closeAudit.Keys.Where(id => !current.Contains(id)).ToArray())
        {
            var last = _closeAudit[id]; if (last.Attempts > 1) WriteClose(last.Conn, last.Kind, last.Attempts, last.Ok); _closeAudit.Remove(id);
        }
        lock (_gate) _closeFailures += RemainingCloseFailures(_pendingClose, current);
        var attempted = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in ordered)
        {
            if (!ConnectionActions(Classify(c, _config, paths), false).Close) break;
            attempted.Add(c.Id);
            var kind = Classify(c, _config, paths);
            var ok = false; try { ok = client.CloseConnection(c.Id); } catch { }
            var attempts = _closeAudit.TryGetValue(c.Id, out var prior) ? prior.Attempts + 1 : 1;
            _closeAudit[c.Id] = (c, kind, attempts, ok);
            if (attempts == 1) WriteClose(c, kind, attempts, ok);
        }
        _pendingClose = attempted;
        var tcpTimer = Stopwatch.StartNew();
        var owners = Win.TcpOwners.ReadOwners();
        _roundOwners = owners;
        var pidPaths = new Dictionary<int, string?>();
        long tcpMs = tcpTimer.ElapsedMilliseconds;
        foreach (var c in ordered)
        {
            var kind = Classify(c, _config, paths);
            bool fresh;
            lock (_gate) fresh = _seen.Add(c.Id);
            var actions = ConnectionActions(kind, fresh);
            if (!actions.Record) continue;
            string? user = null;
            string? resolvedPath = string.IsNullOrWhiteSpace(c.ProcessPath) ? null : c.ProcessPath;
            var owner = kind == TrafficClass.ClaudeProcessOnOpenPath ? "claude" : "unknown";
            if (kind is TrafficClass.Protected or TrafficClass.Probe)
            {
                tcpTimer.Restart();
                string? path = null;
                if (owners.TryGetValue(c.SourcePort, out var pid))
                {
                    if (!pidPaths.TryGetValue(pid, out path)) pidPaths[pid] = path = Win.TcpOwners.PathForPid(pid);
                }
                tcpMs += tcpTimer.ElapsedMilliseconds;
                if (!string.IsNullOrWhiteSpace(path)) resolvedPath = path;
                owner = OwnerForPath(path, paths);
                var portUser = ProtectedPortUser(path, paths);
                if (portUser == ProtectedPortUserKind.Unknown)
                {
                    user = "未知";
                }
                // Until the first check has resolved the protected apps, every program looks like "other"
                // (the dedicated browser was reported as a non-Claude program right after start-up).
                if (portUser == ProtectedPortUserKind.Other && owner != "guard" && paths.Count > 0)
                {
                    user = Path.GetFileName(path!);
                    bool notifyUser;
                    lock (_gate)
                    {
                        _portUsers.Add(user);
                        var userNow = DateTimeOffset.UtcNow;
                        notifyUser = !_userNotified.TryGetValue(user, out var last) || userNow - last >= TimeSpan.FromMinutes(10);
                        if (notifyUser) _userNotified[user] = userNow;
                    }
                    if (notifyUser) Message?.Invoke("有别的程序在用 Claude 的线路：" + user);
                }
            }
            if (kind == TrafficClass.Protected)
            {
                Record(c.Id, c.Host, c.Inbound, user: user, owner: owner);
                RecordNewHostSnapshot(c.Id, c.Host, c.Inbound, resolvedPath ?? user, owner, c.SourcePort);
            }
            else if (kind == TrafficClass.ClaudeProcessOnOpenPath) Record(c.Id, c.Host, c.Inbound, user: user, owner: owner);
            else if (kind == TrafficClass.Probe && user is not null && user != "未知") Record(c.Id, "", c.Inbound, user: user, owner: owner);
            if (!actions.Close) continue;
            if (kind == TrafficClass.ClaudeProcessOnOpenPath) ClaudeBlocked?.Invoke();
            var now = DateTimeOffset.UtcNow;
            var host = TrafficHostTable.SafeHost(c.Host);
            var notify = false;
            lock (_gate)
            {
                _violations++;
                if (kind == TrafficClass.ClaudeProcessOnOpenPath) _recentViolations.Enqueue(now);
                var key = kind + "\0" + host;
                if (!_notified.TryGetValue(key, out var last) || now - last >= TimeSpan.FromSeconds(60)) { _notified[key] = now; notify = true; }
            }
            try { _audit.Write("traffic_violation", new { category = kind.ToString(), host }); } catch { }
            if (notify)
            {
                var detail = kind == TrafficClass.ClaudeProcessOnOpenPath ? "已拦下" : "已记录";
                Message?.Invoke(kind == TrafficClass.ClaudeProcessOnOpenPath ? $"发现 Claude 没走固定线路的连接（{host}），{detail}" : $"发现其他程序访问 Claude 的网址（{host}），{detail}");
                Violation?.Invoke();
            }
        }
        lock (_gate)
        {
            if (_seen.Count > 20000) _seen.IntersectWith(current);
            _hosts.TrimIds(current);
            _newHostTable.TrimIds(current);
            var cutoff = DateTimeOffset.UtcNow.AddMinutes(-2);
            foreach (var stalePort in _verified7901Ports.Where(kv => kv.Value < cutoff).Select(kv => kv.Key).ToArray())
                _verified7901Ports.Remove(stalePort);
        }
        return tcpMs;
    }
    private IReadOnlyDictionary<int, int> _roundOwners = new Dictionary<int, int>();
    private readonly Dictionary<int, string?> _usagePidPaths = new();
    private Usage.TrafficLedger? ledger;
    /// <summary>Byte accounting for the usage page; null (CLI monitor) records nothing.</summary>
    public Usage.TrafficLedger? Ledger { get => Volatile.Read(ref ledger); set => Volatile.Write(ref ledger, value); }
    /// <summary>W46 A5: told about every new connection's listener and program (only while a ledger is attached).</summary>
    public ToolLaunchWatch? ToolLaunches { get; set; }

    public static Usage.LedgerKey? UsageKey(TrafficConn c, GuardConfig config, string? path, IReadOnlyCollection<string> protectedExes)
    {
        if (c.Inbound.Equals(config.Mihomo.ProbeListener.Name, StringComparison.OrdinalIgnoreCase)) return null;
        var group = c.Inbound.Equals(config.Mihomo.ProtectedListener.Name, StringComparison.OrdinalIgnoreCase) ? Usage.TrafficLedger.Claude
            : c.Inbound.Equals(config.Mihomo.ToolsListener.Name, StringComparison.OrdinalIgnoreCase) ? Usage.TrafficLedger.Tools
            : Usage.TrafficLedger.Other;
        return new(group, Usage.TrafficLedger.AppName(path, protectedExes));
    }

    private void BookUsage(IReadOnlyList<TrafficConn> list)
    {
        var target = Ledger;
        if (target is null) return;
        try
        {
            var paths = _paths();
            var owners = _roundOwners;
            if (_usagePidPaths.Count > 500) _usagePidPaths.Clear();
            string? Resolve(TrafficConn c)
            {
                if (!string.IsNullOrWhiteSpace(c.ProcessPath)) return c.ProcessPath;
                if (c.SourcePort <= 0 || !owners.TryGetValue(c.SourcePort, out var pid)) return null;
                if (!_usagePidPaths.TryGetValue(pid, out var p)) _usagePidPaths[pid] = p = Win.TcpOwners.PathForPid(pid);
                return p;
            }
            var byId = new Dictionary<string, TrafficConn>(StringComparer.Ordinal);
            foreach (var c in list) if (c.Id.Length > 0) byId[c.Id] = c;
            var now = DateTimeOffset.Now;
            // W47: parent chain for "the program or its child processes"; one snapshot per round, only when asked.
            Dictionary<int, int>? parents = null;
            (int Parent, string? Path)? Lookup(int pid)
            {
                parents ??= ToolLaunchWatch.ParentTable();
                if (!parents.TryGetValue(pid, out var parent)) return null;
                if (!_usagePidPaths.TryGetValue(pid, out var p)) _usagePidPaths[pid] = p = Win.TcpOwners.PathForPid(pid);
                return (parent, p);
            }
            target.Ingest(list.Select(c => new Usage.LedgerConn(c.Id, c.Inbound, c.Host, c.ProcessPath, c.SourcePort, c.Upload, c.Download, c.Exit)).ToList(),
                now, lc =>
                {
                    var conn = byId[lc.Id];
                    var path = Resolve(conn);
                    // W46 A5: once per new connection; the tools listener tells "did that program use it".
                    try
                    {
                        int? pid = conn.SourcePort > 0 && owners.TryGetValue(conn.SourcePort, out var owner) ? owner : null;
                        ToolLaunches?.Observe(conn.Inbound, _config.Mihomo.ToolsListener.Name, path, now, pid, Lookup);
                    }
                    catch { }
                    return UsageKey(conn, _config, path, paths);
                });
        }
        catch { }
    }

    private void WriteClose(TrafficConn conn, TrafficClass kind, int attempts, bool ok)
    {
        try { _audit.Write("traffic_close", new { id = conn.Id[..Math.Min(8, conn.Id.Length)], inbound = conn.Inbound, host = TrafficHostTable.SafeHost(conn.Host), process = Path.GetFileName(conn.ProcessPath.Replace('\\', '/')), @class = kind.ToString(), attempts, ok }); } catch { }
    }
    private void Record(string id, string host, string inbound, string evidence = "snapshot", string? user = null, string owner = "unknown")
    {
        host = TrafficHostTable.SafeHost(host);
        bool isNew;
        lock (_gate)
        {
            isNew = owner is "claude" or "unknown" && host != "(ip only)" && !_hosts.ContainsHost(host) && !MatchesDomain(host, _config.Dns.BlockedDomains());
            if (evidence == "log") _hosts.AddLog(host, inbound, DateTimeOffset.UtcNow, owner);
            else if (!_hosts.Add(id, host, inbound, DateTimeOffset.UtcNow, evidence, user, owner)) return;
            if (isNew) _newHosts.Add(host);
        }
        if (isNew) Message?.Invoke("发现 Claude 访问新主机：" + host);
    }
    private void RecordNewHostSnapshot(string id, string host, string inbound, string? processPath, string owner, int sourcePort)
    {
        var now = DateTimeOffset.UtcNow;
        lock (_gate)
        {
            if (sourcePort > 0) _verified7901Ports[sourcePort] = now;
            _newHostTable.RecordSnapshot(id, host, inbound, now, processPath, owner);
        }
    }

    /// <summary>记录实时日志事件：保留 claude-hosts.json 原统计，但仅可核实来自 7901 的条目进入 new-hosts.json。</summary>
    public void ObserveLogEntry(LogConnection entry, Func<int, bool>? isVerified7901Port = null)
    {
        var process = Path.GetFileNameWithoutExtension(entry.ProcessName ?? "");
        var paths = _paths();
        var owner = process.Equals("claude", StringComparison.OrdinalIgnoreCase) ? "claude" : OwnerForPath(entry.ProcessName, paths);
        if (process.Equals("claude", StringComparison.OrdinalIgnoreCase) || entry.Proxy.Equals(_config.Mihomo.ProtectedGroup, StringComparison.OrdinalIgnoreCase))
            Record("log:" + Guid.NewGuid().ToString("N"), entry.Host, LogInbound(entry.Proxy, _config), "log", owner: owner);

        if (entry.SourcePort <= 0) return;
        var verified = IsVerified7901SourcePort(entry.SourcePort, isVerified7901Port);
        if (!verified) return;

        lock (_gate)
            _newHostTable.RecordVerifiedLog(entry.Host, _config.Mihomo.ProtectedListener.Name, DateTimeOffset.UtcNow, entry.ProcessName, owner);
    }

    private bool IsVerified7901SourcePort(int sourcePort, Func<int, bool>? probe)
    {
        lock (_gate)
        {
            if (_verified7901Ports.TryGetValue(sourcePort, out var seenAt) && DateTimeOffset.UtcNow - seenAt <= TimeSpan.FromMinutes(2))
                return true;
        }
        if (probe is not null) return probe(sourcePort);
        try
        {
            var protectedPort = _config.Mihomo.ProtectedListener.Port;
            return Win.TcpOwners.ReadConnections().Any(c =>
                c.Local.Port == sourcePort
                && c.Remote.Port == protectedPort
                && IPAddress.IsLoopback(c.Local.Address)
                && IPAddress.IsLoopback(c.Remote.Address));
        }
        catch { return false; }
    }

    public NewHostsSnapshot NewHostsSnapshot()
    {
        lock (_gate)
            return new NewHostsSnapshot(_newHostTable.Scope, _newHostTable.NoDomainCount, _newHostTable.Entries, _lastNewHostsSaveError);
    }

    public TrafficSnapshot Snapshot()
    {
        lock (_gate)
        {
            var health = ReadHealth(_lost, _recentViolations, DateTimeOffset.UtcNow);
            return new(health.ControllerLost, _violations, health.ViolationsLastMinute, _newHosts.ToArray(), _hosts.Entries, _logStreamUp, _portUsers.ToArray(), _closeFailures);
        }
    }

    internal TrafficHealth HealthSnapshot()
    {
        lock (_gate)
            return ReadHealth(_lost, _recentViolations, DateTimeOffset.UtcNow);
    }

    // 两种快照都在持有 _gate 时调用，统一裁掉已满 60 秒的违规。
    internal static TrafficHealth ReadHealth(bool controllerLost, Queue<DateTimeOffset> recentViolations, DateTimeOffset now)
    {
        while (recentViolations.TryPeek(out var t) && now - t >= TimeSpan.FromMinutes(1)) recentViolations.Dequeue();
        return new(controllerLost, recentViolations.Count);
    }

    private void Load()
    {
        try { _hosts.LoadFile(RecordPath); } catch { }
        try { lock (_gate) NewHostsStore.LoadInto(_newHostTable, _newHostsPath); } catch { }
    }
    public void SaveNow() => Save();
    private void Save()
    {
        try { Ledger?.Save(); } catch { }
        try
        {
            lock (_gate) _hosts.SaveFile(RecordPath);
        }
        catch { }
        NewHostFile? export = null;
        lock (_gate) export = _newHostTable.Export();
        var table = new NewHostsTable(export.Scope);
        table.Load(export);
        var (ok, err) = NewHostsStore.TrySave(table, _newHostsPath);
        lock (_gate) _lastNewHostsSaveError = ok ? null : err;
    }
    public void Stop()
    {
        var task = _task; if (task is null) return;
        _cancel!.Cancel();
        try { Task.WhenAll(task, _logTask!).GetAwaiter().GetResult(); } catch (OperationCanceledException) { }
        _cancel.Dispose(); _cancel = null; _task = null;
    }
    public void Dispose() => Stop();
}
