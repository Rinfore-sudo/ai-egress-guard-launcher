using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Aeg.Core.Monitor;

/// <summary>
/// Cross-process maintenance marker. Clash is restarted by whichever process runs
/// ClashManager.Restart (often an elevated aeg.exe), while the monitor runs elsewhere (the
/// launcher, or a separate "aeg monitor"). An in-memory flag cannot reach across that gap, so
/// the restarter writes a small file with an expiry and every monitor reads it each tick.
///
/// Safety bounds:
///  - The window is capped at <see cref="MaxWindowSec"/>. A marker whose expiry lies further in
///    the future is treated as invalid (ignored), so a stale or tampered file cannot suspend the
///    Clash-side checks indefinitely.
///  - Only Clash-side invariants are demoted (see MaintenancePolicy). Firewall, NRPT, process
///    connections and DNS drift with real forbidden entries still quarantine, so even a forged
///    marker cannot open a leak path, only delay detection of a Clash misconfiguration.
/// </summary>
public static class MaintenanceWindow
{
    public const int MaxWindowSec = 120;
    private static readonly object _markerGate = new();
    private static int _activeHandles;
    private static string? _activeId;
    private static DateTimeOffset _maxUntil = DateTimeOffset.MinValue;
    internal static string? DirectoryOverride;

    public static string MarkerPath()
        => Path.Combine(DirectoryOverride ?? AuditLog.UserDataDir(), "maintenance.json");

    /// <summary>
    /// Opens a maintenance window. Dispose the returned handle to close it early; if the process
    /// dies, the window simply expires.
    /// </summary>
    public static IDisposable Begin(string reason, int timeoutSec, AuditLog? audit = null)
    {
        var sec = Math.Clamp(timeoutSec, 5, MaxWindowSec);
        var now = DateTimeOffset.Now;
        var requestedUntil = now.AddSeconds(sec);
        var path = MarkerPath();
        string handleId;
        lock (_markerGate)
        {
            // W54 P1-7：嵌套维护窗口记录引用计数并单调保留最晚截止时间，避免内层结束截断外层窗口。
            if (_activeHandles == 0 || string.IsNullOrEmpty(_activeId))
                _activeId = Guid.NewGuid().ToString("N");
            handleId = _activeId;
            _activeHandles++;
            var effectiveUntil = requestedUntil;
            var cap = now.AddSeconds(MaxWindowSec);
            if (_maxUntil > effectiveUntil && _maxUntil <= cap)
                effectiveUntil = _maxUntil;
            _maxUntil = effectiveUntil;
            var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                var json = JsonSerializer.Serialize(new Dictionary<string, object>
                {
                    ["id"] = handleId,
                    ["reason"] = reason,
                    ["until"] = effectiveUntil.ToString("o", CultureInfo.InvariantCulture),
                    ["pid"] = Environment.ProcessId
                });
                // Write-then-move so a reader never sees a half-written file.
                File.WriteAllText(tmp, json, new UTF8Encoding(false));
                File.Move(tmp, path, overwrite: true);
                audit?.Write("maintenance_begin", new { reason, timeoutSec = sec, crossProcess = true });
            }
            catch (Exception ex)
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                // Not fatal: the restart still proceeds, the monitor just may degrade or quarantine.
                audit?.Write("maintenance_marker_failed", new { reason = ex.GetType().Name });
            }
        }
        return new Handle(audit, handleId);
    }

    /// <summary>
    /// Seconds the window stays open after the restart reports ready. A monitor check that hit
    /// the dead controller can finish (pipe timeout) after the restarter is already done; without
    /// this tail it would re-check, find no marker and quarantine.
    /// </summary>
    public const int SettleSec = 10;

    /// <summary>
    /// Shortens the marker to a <see cref="SettleSec"/> tail; it then expires on its own. Safe to
    /// call when none exists.
    /// </summary>
    public static void End(AuditLog? audit = null)
    {
        lock (_markerGate)
        {
            var expectedId = _activeId;
            _activeHandles = 0;
            _activeId = null;
            _maxUntil = DateTimeOffset.MinValue;
            WriteSettleTailLocked(audit, expectedId);
        }
    }

    private static void ReleaseHandle(AuditLog? audit, string handleId)
    {
        lock (_markerGate)
        {
            if (_activeHandles > 0) _activeHandles--;
            if (_activeHandles > 0) return;
            var expectedId = string.IsNullOrEmpty(handleId) ? _activeId : handleId;
            _activeId = null;
            _maxUntil = DateTimeOffset.MinValue;
            WriteSettleTailLocked(audit, expectedId);
        }
    }

    private static void WriteSettleTailLocked(AuditLog? audit, string? expectedId)
    {
        var path = MarkerPath();
        string? tmp = null;
        try
        {
            if (!File.Exists(path)) return;
            string? diskId = null;
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(path));
                if (doc.RootElement.ValueKind == JsonValueKind.Object
                    && doc.RootElement.TryGetProperty("id", out var idEl)
                    && idEl.ValueKind == JsonValueKind.String)
                {
                    diskId = idEl.GetString();
                }
            }
            catch
            {
            }

            // W61：若磁盘标记已被另一个进程/窗口（不同 id）接管，旧句柄释放不得覆盖其维护尾窗。
            if (!string.IsNullOrEmpty(expectedId)
                && !string.IsNullOrEmpty(diskId)
                && !string.Equals(diskId, expectedId, StringComparison.Ordinal))
            {
                return;
            }

            var now = DateTimeOffset.Now;
            var json = JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["id"] = diskId ?? expectedId ?? Guid.NewGuid().ToString("N"),
                ["reason"] = "settling",
                ["at"] = now.ToString("o", CultureInfo.InvariantCulture),
                ["until"] = now.AddSeconds(SettleSec).ToString("o", CultureInfo.InvariantCulture),
                ["pid"] = Environment.ProcessId
            });
            tmp = $"{path}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, json, new UTF8Encoding(false));
            File.Move(tmp, path, overwrite: true);
            audit?.Write("maintenance_end", new { crossProcess = true, settleSec = SettleSec });
        }
        catch
        {
            try { if (tmp is not null && File.Exists(tmp)) File.Delete(tmp); } catch { }
            /* expiry covers this */
        }
    }

    /// <summary>
    /// True when a valid, unexpired marker exists and maintenance has not gone on for too long
    /// (see <see cref="Streak"/>).
    /// </summary>
    public static bool IsActive(out string? reason)
    {
        reason = null;
        var raw = false;
        try
        {
            var path = MarkerPath();
            raw = File.Exists(path) && Evaluate(File.ReadAllText(path), DateTimeOffset.Now, out reason);
        }
        catch { raw = false; }
        if (Streak.Accept(raw, DateTimeOffset.UtcNow)) return true;
        reason = null;
        return false;
    }

    /// <summary>Longest stretch of back-to-back maintenance that is still honoured (W43 D5).</summary>
    public static readonly TimeSpan MaxContinuous = TimeSpan.FromMinutes(5);
    /// <summary>How long the marker must stay away before a new stretch may begin.</summary>
    public static readonly TimeSpan QuietToReset = TimeSpan.FromSeconds(60);

    /// <summary>This process's view of the current stretch; shared by every caller of IsActive.</summary>
    internal static MaintenanceStreak Streak { get; } = new();

    /// <summary>True while a marker is present but no longer honoured because maintenance ran too long.</summary>
    public static bool Exhausted => Streak.Exhausted;

    public static bool IsActive() => IsActive(out _);

    /// <summary>
    /// Pure decision function (unit-tested): a marker counts only if it parses, has not expired,
    /// and does not claim a window longer than the cap.
    /// </summary>
    public static bool Evaluate(string json, DateTimeOffset now, out string? reason)
    {
        reason = null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;
            if (!root.TryGetProperty("until", out var u) || u.ValueKind != JsonValueKind.String) return false;
            if (!DateTimeOffset.TryParse(u.GetString(), CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind, out var until)) return false;

            if (until <= now) return false;                              // expired
            if (until > now.AddSeconds(MaxWindowSec + 5)) return false;  // beyond the cap: not ours

            reason = root.TryGetProperty("reason", out var r) && r.ValueKind == JsonValueKind.String
                ? r.GetString() : null;
            return true;
        }
        catch { return false; }
    }

    /// <summary>
    /// 判断跨进程维护标记是否应阻止短期免检复用。
    /// 进行中的维护始终阻止；维护刚结束的 10s settling 尾期仅阻止在维护结束前通过的旧检查，
    /// 避免修复或维护收尾后紧接着启动被旧的 settling 标记误伤。
    /// </summary>
    public static bool BlocksLaunchReuse(DateTimeOffset? lastPassedAt)
    {
        if (!IsActive(out var reason)) return false;
        if (!string.Equals(reason, "settling", StringComparison.Ordinal)) return true;
        try
        {
            var json = File.ReadAllText(MarkerPath());
            return EvaluateBlocksLaunchReuse(json, DateTimeOffset.Now, lastPassedAt);
        }
        catch
        {
            return true;
        }
    }

    public static bool EvaluateBlocksLaunchReuse(string json, DateTimeOffset now, DateTimeOffset? lastPassedAt)
    {
        if (!Evaluate(json, now, out var reason)) return false;
        if (!string.Equals(reason, "settling", StringComparison.Ordinal)) return true;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (!root.TryGetProperty("until", out var u) || u.ValueKind != JsonValueKind.String
                || !DateTimeOffset.TryParse(u.GetString(), CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind, out var until))
                return true;

            DateTimeOffset settlingAt;
            if (root.TryGetProperty("at", out var atEl) && atEl.ValueKind == JsonValueKind.String
                && DateTimeOffset.TryParse(atEl.GetString(), CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind, out var parsedAt))
            {
                settlingAt = parsedAt;
            }
            else
            {
                settlingAt = until.AddSeconds(-SettleSec);
            }

            // 仅当完整检查是在维护收尾结束之后才通过时允许复用；其余情况 fail-closed 拦截
            return !(lastPassedAt is { } passed && passed >= settlingAt);
        }
        catch
        {
            return true;
        }
    }

    /// <summary>
    /// Caps how long maintenance may last in one go (W43 D5). Each marker is capped at
    /// <see cref="MaxWindowSec"/>, but anything that can write the marker can also rewrite it
    /// before it expires, and every rewrite used to buy another two minutes in which several checks
    /// only degrade and the protection watch pauses. Short gaps (under <see cref="QuietToReset"/>)
    /// count as part of the same stretch, so re-writing with small pauses does not help either.
    /// Once a stretch exceeds <see cref="MaxContinuous"/> the marker is ignored until it has been
    /// gone for <see cref="QuietToReset"/>.
    /// </summary>
    internal sealed class MaintenanceStreak
    {
        private readonly object _gate = new();
        private DateTimeOffset? _since;
        private DateTimeOffset? _lastActive;
        private bool _exhausted;

        public bool Exhausted { get { lock (_gate) return _exhausted; } }

        /// <summary>Feeds one observation (marker valid or not); returns whether maintenance is honoured.</summary>
        public bool Accept(bool markerActive, DateTimeOffset now)
        {
            lock (_gate)
            {
                // Gone (or not looked at) for long enough: whatever came before is over.
                if (_lastActive is { } last && (now - last >= QuietToReset || now < last))
                {
                    _since = null;
                    _exhausted = false;
                }
                if (!markerActive) return false;
                _lastActive = now;
                _since ??= now;
                if (!_exhausted && now - _since.Value > MaxContinuous) _exhausted = true;
                return !_exhausted;
            }
        }

        internal void Reset()
        {
            lock (_gate) { _since = null; _lastActive = null; _exhausted = false; }
        }
    }

    private sealed class Handle : IDisposable
    {
        private readonly AuditLog? _audit;
        private readonly string _id;
        private bool _done;
        public Handle(AuditLog? audit, string id) { _audit = audit; _id = id; }
        public void Dispose()
        {
            if (_done) return;
            _done = true;
            ReleaseHandle(_audit, _id);
        }
    }
}
