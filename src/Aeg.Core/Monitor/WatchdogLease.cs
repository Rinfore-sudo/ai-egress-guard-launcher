using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Aeg.Core.Monitor;

public sealed record WatchdogLeaseState(
    [property: JsonPropertyName("leaseId")] string LeaseId,
    [property: JsonPropertyName("ownerPid")] int OwnerPid,
    [property: JsonPropertyName("ownerStartTicks")] long OwnerStartTicks,
    [property: JsonPropertyName("ownerSid")] string OwnerSid,
    [property: JsonPropertyName("watchdogPid")] int WatchdogPid,
    [property: JsonPropertyName("watchdogStartTicks")] long WatchdogStartTicks,
    [property: JsonPropertyName("protectedPaths")] List<string> ProtectedPaths,
    [property: JsonPropertyName("mode")] string Mode,
    [property: JsonPropertyName("configPath")] string ConfigPath,
    [property: JsonPropertyName("createdAtUtc")] DateTimeOffset CreatedAtUtc,
    [property: JsonPropertyName("lastHeartbeatUtc")] DateTimeOffset LastHeartbeatUtc,
    [property: JsonPropertyName("watchdogHeartbeatUtc")] DateTimeOffset WatchdogHeartbeatUtc,
    [property: JsonPropertyName("leaseTtlSec")] int LeaseTtlSec,
    [property: JsonPropertyName("gracefulExit")] bool GracefulExit,
    [property: JsonPropertyName("shutdownReason")] string? ShutdownReason,
    [property: JsonPropertyName("updatedAtUtc")] DateTimeOffset UpdatedAtUtc);

/// <param name="StartTimeUtcTicks">Start time when the candidate was listed (0 = unknown); re-checked before a kill (W43 D8).</param>
public sealed record WatchdogCandidateProcess(int Pid, string? UserSid, string? ExecutablePath, string? Name = null, long StartTimeUtcTicks = 0);

public sealed record WatchdogLeaseSummary(
    bool Active,
    bool Healthy,
    string StatusText,
    string? LeaseId,
    DateTimeOffset? LastHeartbeatUtc,
    DateTimeOffset? WatchdogHeartbeatUtc,
    string? LastShutdownReason,
    string LastShutdownDescription);

/// <summary>V3-C1/C2 双向看门狗租约判定与关闭兜底目标过滤规则（纯逻辑可测）。</summary>
public static class WatchdogLeasePolicy
{
    public const int DefaultTtlSec = 15;
    public const string ReasonGraceful = "graceful";
    public const string ReasonLauncherLostFallback = "launcher-lost-fallback";
    public const string ReasonWatchdogLostQuarantine = "watchdog-lost-quarantine";
    public const string ReasonVergeCloseFallback = "verge-close-fallback";
    public const string ReasonBuiltinStopFallback = "builtin-stop-fallback";

    private static readonly string[] NeverTouchExecutables =
    {
        "clash-verge.exe", "verge-mihomo.exe", "verge-mihomo-alpha.exe", "mihomo.exe", "mihomo-windows-amd64.exe",
        "aeglauncher.exe", "aeg.exe"
    };

    public static bool IsProcessAlive(int pid, long expectedStartTicks)
    {
        if (pid <= 0) return false;
        try
        {
            using var proc = Process.GetProcessById(pid);
            if (proc.HasExited) return false;
            if (expectedStartTicks <= 0) return true;
            try
            {
                var actualTicks = proc.StartTime.ToUniversalTime().Ticks;
                return Math.Abs(actualTicks - expectedStartTicks) < TimeSpan.FromSeconds(5).Ticks;
            }
            catch
            {
                // 若读取 StartTime 权限受限，退回基于存活判断
                return !proc.HasExited;
            }
        }
        catch
        {
            return false;
        }
    }

    /// <summary>看门狗侧检查启动器租约：超时或进程已异常消失时触发兜底隔离。</summary>
    public static (bool TriggerFallback, string Reason) EvaluateOwnerState(
        WatchdogLeaseState state,
        DateTimeOffset now,
        Func<int, long, bool>? processAlive = null)
    {
        if (state.GracefulExit) return (false, ReasonGraceful);
        var aliveCheck = processAlive ?? IsProcessAlive;
        if (!aliveCheck(state.OwnerPid, state.OwnerStartTicks))
            return (true, state.Mode == "verge" ? ReasonVergeCloseFallback : ReasonLauncherLostFallback);

        var ttl = TimeSpan.FromSeconds(Math.Max(5, state.LeaseTtlSec));
        if (now - state.LastHeartbeatUtc > ttl)
            return (true, ReasonLauncherLostFallback);

        return (false, "");
    }

    /// <summary>启动器侧检查看门狗心跳：若看门狗已注册或已超出启动宽限期且失联，触发双端失联隔离。</summary>
    public static (bool BidirectionalLoss, string Reason) EvaluateWatchdogState(
        WatchdogLeaseState state,
        DateTimeOffset now,
        Func<int, long, bool>? processAlive = null)
    {
        if (state.GracefulExit) return (false, ReasonGraceful);
        var ttl = TimeSpan.FromSeconds(Math.Max(5, state.LeaseTtlSec));
        // 新建租约后给看门狗进程最多 TTL 宽限启动注册
        if (state.WatchdogPid <= 0)
            return now - state.CreatedAtUtc > ttl ? (true, ReasonWatchdogLostQuarantine) : (false, "");

        var aliveCheck = processAlive ?? IsProcessAlive;
        if (!aliveCheck(state.WatchdogPid, state.WatchdogStartTicks))
            return (true, ReasonWatchdogLostQuarantine);

        if (now - state.WatchdogHeartbeatUtc > ttl)
            return (true, ReasonWatchdogLostQuarantine);

        return (false, "");
    }

    /// <summary>
    /// 本进程自己被挂起（睡眠 / 休眠 / 调试暂停 / 系统时间前跳）后醒来的第一轮，对方的心跳必然"过期"。
    /// 这一轮只续自己的心跳，再给对方一个 TTL 补上心跳，之后才恢复判定。否则每次合盖唤醒都会误隔离 Claude。
    /// </summary>
    public sealed class SuspendGuard
    {
        private DateTimeOffset? _lastLoop;
        private DateTimeOffset _graceUntil = DateTimeOffset.MinValue;

        public bool InGrace(DateTimeOffset now, TimeSpan ttl)
        {
            // W54 P1-2：正常循环间隔 2~5 秒，若 Modern Standby 短休眠 11~14.9 秒（小于 TTL 15 秒）
            // 且对方上次心跳在休眠前 4 秒，唤醒瞬间心跳已超 15 秒却进不了旧的 `now - last > ttl` 宽限。
            // 未处于宽限期时把触发阈值降为 TTL 的一半（最低 5 秒），已处于宽限期时保留完整 TTL 阈值以免误延展。
            var alreadyInGrace = now < _graceUntil;
            var gapThreshold = alreadyInGrace
                ? ttl
                : TimeSpan.FromTicks(Math.Max(TimeSpan.FromSeconds(5).Ticks, ttl.Ticks / 2));
            var resumed = _lastLoop is { } last && (now - last > gapThreshold || now < last);
            _lastLoop = now;
            if (resumed) _graceUntil = now + ttl;
            return now < _graceUntil;
        }
    }

    /// <summary>verge 关闭兜底过滤：只允许关闭同 UserSid 且命中 ProtectedPaths 的受控客户端，绝不误杀 Verge 或 7903 工具。</summary>
    public static IReadOnlyList<WatchdogCandidateProcess> SelectCloseFallbackTargets(
        IEnumerable<WatchdogCandidateProcess> candidates,
        string ownerSid,
        IReadOnlyCollection<string> protectedPaths)
    {
        if (string.IsNullOrWhiteSpace(ownerSid)) return Array.Empty<WatchdogCandidateProcess>();
        return candidates.Where(c => IsProtectedClientCandidate(c, ownerSid, protectedPaths)).ToList();
    }

    public static bool IsProtectedClientCandidate(WatchdogCandidateProcess candidate, string ownerSid, IReadOnlyCollection<string> protectedPaths)
    {
        if (candidate.Pid <= 0) return false;
        if (string.IsNullOrWhiteSpace(candidate.UserSid) || !candidate.UserSid.Equals(ownerSid, StringComparison.OrdinalIgnoreCase))
            return false;
        if (string.IsNullOrWhiteSpace(candidate.ExecutablePath))
            return false;

        var fileName = Path.GetFileName(candidate.ExecutablePath.Replace('\\', '/'));
        if (NeverTouchExecutables.Any(n => n.Equals(fileName, StringComparison.OrdinalIgnoreCase)))
            return false;

        var normalized = candidate.ExecutablePath.Replace('/', '\\');
        if (protectedPaths.Any(p => !string.IsNullOrWhiteSpace(p) && normalized.Equals(p.Replace('/', '\\'), StringComparison.OrdinalIgnoreCase)))
            return true;

        return Regex.IsMatch(normalized, @"\\claude-code\\[^\\]+\\[^\\]+\\claude\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
            || Regex.IsMatch(normalized, @"\\WindowsApps\\Claude_[^\\]+\\(?:app\\)?Claude\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
            || Regex.IsMatch(normalized, @"\\AnthropicClaude\\[^\\]+\\(?:Claude|Update)\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
            || Regex.IsMatch(normalized, @"\\AnthropicClaude\\Update\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    public static string FormatShutdownReason(string? code) => code switch
    {
        ReasonLauncherLostFallback => "上次 Aegis 意外退出，后台看护已让 Claude 断网",
        ReasonWatchdogLostQuarantine => "后台看护没有响应，已自动重新启动它",
        ReasonVergeCloseFallback => "上次 Aegis 意外退出，后台看护已关闭 Claude",
        ReasonBuiltinStopFallback => "上次 Aegis 意外退出，后台看护已让 Claude 断网",
        ReasonGraceful => "正常退出",
        null or "" => "无异常退出记录",
        _ => "退出原因：" + code
    };

    /// <summary>判断上次租约记录是否属于异常退出或兜底停机，应在重启日志中记录提示。</summary>
    public static bool ShouldReportPreviousShutdown(WatchdogLeaseState? lease) =>
        lease is not null
        && !string.IsNullOrWhiteSpace(lease.ShutdownReason)
        && (!lease.GracefulExit || !string.Equals(lease.ShutdownReason, ReasonGraceful, StringComparison.OrdinalIgnoreCase));
}

public static class WatchdogLeaseStore
{
    public static string DefaultPath => Path.Combine(AuditLog.UserDataDir(), "monitor", "watchdog-lease.json");

    public static string CurrentUserSid()
    {
        if (!OperatingSystem.IsWindows()) return Environment.UserName;
        try { return WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName; }
        catch { return Environment.UserName; }
    }

    public static long TryGetCurrentStartTicks()
    {
        try { return Process.GetCurrentProcess().StartTime.ToUniversalTime().Ticks; }
        catch { return 0; }
    }

    public static WatchdogLeaseState? TryRead(string? path = null)
    {
        var target = path ?? DefaultPath;
        if (!File.Exists(target)) return null;
        return WithLock(() =>
        {
            if (!File.Exists(target)) return (WatchdogLeaseState?)null;
            return JsonSerializer.Deserialize<WatchdogLeaseState>(File.ReadAllText(target), GuardConfig.JsonOptions);
        });
    }

    public static WatchdogLeaseState Write(WatchdogLeaseState state, string? path = null)
    {
        var target = path ?? DefaultPath;
        WithLock(() =>
        {
            var dir = Path.GetDirectoryName(target)!;
            Directory.CreateDirectory(dir);
            TryRestrictToCurrentUser(dir);
            var tmp = target + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(state, GuardConfig.JsonOptions), new UTF8Encoding(false));
            TryRestrictToCurrentUser(tmp);
            File.Move(tmp, target, overwrite: true);
            TryRestrictToCurrentUser(target);
            return state;
        });
        return state;
    }

    public static WatchdogLeaseState? Update(string leaseId, Func<WatchdogLeaseState, WatchdogLeaseState> transform, string? path = null)
    {
        var target = path ?? DefaultPath;
        return WithLock(() =>
        {
            if (!File.Exists(target)) return (WatchdogLeaseState?)null;
            var current = JsonSerializer.Deserialize<WatchdogLeaseState>(File.ReadAllText(target), GuardConfig.JsonOptions);
            if (current is null || !current.LeaseId.Equals(leaseId, StringComparison.OrdinalIgnoreCase))
                return null;
            var next = transform(current);
            var tmp = target + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(next, GuardConfig.JsonOptions), new UTF8Encoding(false));
            File.Move(tmp, target, overwrite: true);
            return next;
        });
    }

    public static WatchdogLeaseState AcquireNew(GuardConfig config, IReadOnlyCollection<string> protectedPaths, int ttlSec = WatchdogLeasePolicy.DefaultTtlSec, string? path = null)
    {
        var now = DateTimeOffset.UtcNow;
        var pid = Environment.ProcessId;
        var state = new WatchdogLeaseState(
            LeaseId: Guid.NewGuid().ToString("N"),
            OwnerPid: pid,
            OwnerStartTicks: TryGetCurrentStartTicks(),
            OwnerSid: CurrentUserSid(),
            WatchdogPid: 0,
            WatchdogStartTicks: 0,
            ProtectedPaths: protectedPaths.Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            Mode: config.Clash.Mode,
            ConfigPath: config.Path,
            CreatedAtUtc: now,
            LastHeartbeatUtc: now,
            WatchdogHeartbeatUtc: now,
            LeaseTtlSec: Math.Max(5, ttlSec),
            GracefulExit: false,
            ShutdownReason: null,
            UpdatedAtUtc: now);
        return Write(state, path);
    }

    private static T WithLock<T>(Func<T> action)
    {
        using var mutex = new Mutex(false, @"Local\AiEgressGuard.WatchdogLease");
        var acquired = false;
        try
        {
            try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(3)); }
            catch (AbandonedMutexException) { acquired = true; }
            // Without the lock two processes could overwrite each other's heartbeat: skip this round
            // (callers treat IOException as transient and retry on the next tick).
            if (!acquired) throw new IOException("watchdog lease lock busy");
            return action();
        }
        finally
        {
            if (acquired) try { mutex.ReleaseMutex(); } catch { }
        }
    }

    private static void TryRestrictToCurrentUser(string path)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var sid = WindowsIdentity.GetCurrent().User;
            if (sid is null) return;
            if (Directory.Exists(path))
            {
                var ds = new DirectorySecurity();
                ds.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                ds.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                new DirectoryInfo(path).SetAccessControl(ds);
            }
            else if (File.Exists(path))
            {
                var fs = new FileSecurity();
                fs.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                fs.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
                new FileInfo(path).SetAccessControl(fs);
            }
        }
        catch { }
    }
}
