using System.Text.Json;
using Aeg.Core.Policy;

namespace Aeg.Core.Monitor;

public sealed record ProtectionCounts(int? Firewall, int? Nrpt);
public sealed record ProtectionRemoval(string Source, int? Firewall, int? Nrpt);

// Independent of the optional traffic monitor. A failed read is unknown, never zero.
public sealed class ProtectionWatch : IDisposable
{
    public const string RemovedPrefix = "保护已被解除：Claude 已断网。";
    public const string RemovedText = RemovedPrefix + "点「重新检查」恢复保护";
    public static string RemovalText(bool canRepair) => canRepair
        ? "保护已被解除：Claude 已断网。点「一键修复」恢复保护" : RemovedText;
    // Logs and tray messages are written before the next check decides which button applies,
    // so they point at the page instead of naming a button that may be wrong.
    public const string RemovedNotice = "保护已被解除：Claude 已断网。按主界面的提示恢复保护";
    public static string MarkerPath => Path.Combine(AuditLog.UserDataDir(), "network-restored.json");
    public static bool ShouldSuppress(bool changing, bool maintenance, bool accountTransaction, bool exiting, bool disarmed = false)
        => changing || maintenance || accountTransaction || exiting || disarmed;
    private readonly string _path;
    private readonly Func<bool> _suppressed;
    private readonly Func<ProtectionCounts> _read;
    private readonly Action<ProtectionRemoval> _removed;
    private readonly Action _refreshTimeZone;
    private readonly object _gate = new();
    private FileSystemWatcher? _watcher;
    private Timer? _timer;
    private bool _disposed;
    private int _polling;
    private int _missingFirewall, _missingNrpt;

    public ProtectionWatch(Func<bool> suppressed, Action<ProtectionRemoval> removed, Action refreshTimeZone,
        string? path = null, Func<ProtectionCounts>? read = null)
    {
        _path = path ?? MarkerPath; _suppressed = suppressed; _removed = removed;
        _refreshTimeZone = refreshTimeZone; _read = read ?? ReadNative;
    }

    public static ProtectionCounts ReadNative()
    {
        int? firewall = null, nrpt = null;
        try { firewall = new ComFirewallBackend().Read().Count; } catch { }
        try { using var store = new WmiNrptStore(); nrpt = store.Rules().Count(r => r.Comment == NrptPolicy.CommentTag); } catch { }
        return new(firewall, nrpt);
    }

    public void Start()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        _watcher = new FileSystemWatcher(Path.GetDirectoryName(_path)!, Path.GetFileName(_path))
        { NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size };
        _watcher.Created += (_, _) => Poll(markerOnly: true);
        _watcher.Changed += (_, _) => Poll(markerOnly: true);
        _watcher.Renamed += (_, _) => Poll(markerOnly: true);
        _watcher.EnableRaisingEvents = true;
        _timer = new Timer(_ => Poll(), null, TimeSpan.Zero, TimeSpan.FromSeconds(10));
    }

    public void ResetSamples() { lock (_gate) _missingFirewall = _missingNrpt = 0; }

    // Set when a full check confirmed firewall + NRPT protection (PF-10/16/17). A marker written
    // before that moment is stale: 0.19.14 VM isolated again right after a successful recovery
    // because the recovery script's marker from an hour earlier was still on disk.
    private DateTime? _intactSinceUtc;
    public void MarkIntact(DateTime utc) { lock (_gate) _intactSinceUtc = utc; }

    // The same change mutex used by policy writers prevents sampling a rotation halfway through.
    // W54 P1-4：不在持 `_gate` 或 `ChangeLock` 期间执行 COM/WMI 读取与回调，且捕获所有非致命异常防定时器线程崩溃主进程。
    public void Poll(bool markerOnly = false)
    {
        if (Interlocked.CompareExchange(ref _polling, 1, 0) != 0) return;
        try
        {
            DateTime? intactSince;
            lock (_gate)
            {
                if (_disposed) return;
                intactSince = _intactSinceUtc;
            }

            if (_suppressed()) { ResetSamples(); return; }

            ProtectionRemoval? pendingRemoval = null;
            var refreshTz = false;

            using (var change = ChangeLock.TryEnterRaw(0))
            {
                if (change is null || _suppressed()) { ResetSamples(); return; }
                if (File.Exists(_path) && intactSince is { } intact && File.GetLastWriteTimeUtc(_path) < intact)
                {
                    File.Delete(_path);
                    return;
                }
                if (File.Exists(_path))
                {
                    // A Created event can precede WriteAllText closing the file. Leave it for the
                    // Changed event or next tick if the writer still owns it or JSON is incomplete.
                    using var json = JsonDocument.Parse(File.ReadAllText(_path));
                    var root = json.RootElement;
                    int? Count(string key) => root.TryGetProperty(key, out var v) && v.TryGetInt32(out var n) ? n : null;
                    pendingRemoval = new("marker", Count("firewall"), Count("nrpt"));
                    refreshTz = true;
                    // 解析完成后立即消费标记文件，避免回调唤醒后再次读到同一标记或并发竞态。
                    File.Delete(_path);
                    ResetSamples();
                }
                else if (!markerOnly)
                {
                    var counts = _read();
                    if (_suppressed()) { ResetSamples(); return; }
                    lock (_gate)
                    {
                        if (_disposed) return;
                        _missingFirewall = counts.Firewall == 0 ? _missingFirewall + 1 : 0;
                        _missingNrpt = counts.Nrpt == 0 ? _missingNrpt + 1 : 0;
                        if (_missingFirewall >= 2 || _missingNrpt >= 2)
                        {
                            pendingRemoval = new(_missingFirewall >= 2 ? "firewall" : "nrpt", counts.Firewall, counts.Nrpt);
                            _missingFirewall = _missingNrpt = 0;
                        }
                    }
                }
            }

            if (pendingRemoval is not null)
            {
                lock (_gate)
                {
                    if (_disposed) return;
                }
                if (refreshTz)
                {
                    try { _refreshTimeZone(); } catch { }
                }
                _removed(pendingRemoval);
            }
        }
        catch (Exception)
        {
            // 后台看护轮询遇到 COM/WMI/IO/对象已释放等瞬时异常时忽略本轮，绝不拖垮主进程。
        }
        finally
        {
            Volatile.Write(ref _polling, 0);
        }
    }

    public void Dispose()
    {
        lock (_gate) { _disposed = true; _timer?.Dispose(); _watcher?.Dispose(); }
    }
}
