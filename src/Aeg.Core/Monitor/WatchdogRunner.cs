using System.Diagnostics;
using System.Security.Principal;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.Win;

namespace Aeg.Core.Monitor;

/// <summary>
/// 独立看门狗进程执行循环（aeg watchdog --lease-id &lt;id&gt; --config &lt;path&gt;）。
/// 周期续期看门狗心跳并核验启动器心跳与进程存活；一旦启动器失联且非正常退出，立即执行隔离与安全兜底。
/// </summary>
public static class WatchdogRunner
{
    public static int Run(string leaseId, GuardConfig config, string? leasePath = null, CancellationToken token = default)
    {
        if (SystemShutdown.IsShuttingDown) return 0;

        var audit = new AuditLog(AuditLog.UserDataDir());
        var pid = Environment.ProcessId;
        var startTicks = WatchdogLeaseStore.TryGetCurrentStartTicks();

        // W54 P1-2：首次注册租约遇瞬时锁忙或共享冲突时重试，避免未捕获异常直接崩溃看门狗进程。
        WatchdogLeaseState? registered = null;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            if (SystemShutdown.IsShuttingDown || token.IsCancellationRequested) return 0;
            try
            {
                registered = WatchdogLeaseStore.Update(leaseId, s => s with
                {
                    WatchdogPid = pid,
                    WatchdogStartTicks = startTicks,
                    WatchdogHeartbeatUtc = DateTimeOffset.UtcNow,
                    UpdatedAtUtc = DateTimeOffset.UtcNow
                }, leasePath);
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                if (attempt == 4)
                {
                    audit.Write("watchdog_register_io_error", new { leaseId, error = ex.GetType().Name });
                    return 0;
                }
                try { Task.Delay(300, token).GetAwaiter().GetResult(); }
                catch (OperationCanceledException) { return 0; }
            }
        }

        if (registered is null || registered.GracefulExit)
            return 0;

        audit.Write("watchdog_started", new { leaseId, pid, mode = config.Clash.Mode });

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token);
        using var ctrlHandler = SystemShutdown.RegisterConsoleShutdownHandler(() =>
        {
            try
            {
                WatchdogLeaseStore.Update(leaseId, s => s with
                {
                    GracefulExit = true,
                    ShutdownReason = WatchdogLeasePolicy.ReasonGraceful,
                    UpdatedAtUtc = DateTimeOffset.UtcNow
                }, leasePath);
            }
            catch { }
            try { linked.Cancel(); } catch { }
        });

        var suspend = new WatchdogLeasePolicy.SuspendGuard();
        var ioErrorLogged = false;
        while (!linked.Token.IsCancellationRequested && !SystemShutdown.IsShuttingDown)
        {
            try
            {
                var now = DateTimeOffset.UtcNow;
                var current = WatchdogLeaseStore.Update(leaseId, s => s with
                {
                    WatchdogHeartbeatUtc = now,
                    UpdatedAtUtc = now
                }, leasePath);

                // null: the lease file is gone or a newer launcher took it over -> this watchdog is obsolete.
                if (current is null || current.GracefulExit)
                {
                    audit.Write("watchdog_graceful_exit", new { leaseId });
                    return 0;
                }

                var ttl = TimeSpan.FromSeconds(Math.Max(5, current.LeaseTtlSec));
                if (!suspend.InGrace(now, ttl))
                {
                    var (trigger, reason) = WatchdogLeasePolicy.EvaluateOwnerState(current, now);
                    if (trigger)
                    {
                        // 系统关机/注销时主程序可能先于看门狗退出，不能误判为主程序崩溃并写入隔离标记。
                        if (SystemShutdown.IsShuttingDown || linked.Token.IsCancellationRequested)
                        {
                            try
                            {
                                WatchdogLeaseStore.Update(leaseId, s => s with
                                {
                                    GracefulExit = true,
                                    ShutdownReason = WatchdogLeasePolicy.ReasonGraceful,
                                    UpdatedAtUtc = DateTimeOffset.UtcNow
                                }, leasePath);
                            }
                            catch { }
                            audit.Write("watchdog_system_shutdown", new { leaseId });
                            return 0;
                        }
                        var finalReason = EnforceFallback(config, current, reason, audit);
                        WatchdogLeaseStore.Update(leaseId, s => s with
                        {
                            GracefulExit = true,
                            ShutdownReason = finalReason,
                            UpdatedAtUtc = DateTimeOffset.UtcNow
                        }, leasePath);
                        return 0;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                // A transient sharing violation on the lease file must not kill the watchdog (the launcher
                // would then see it as lost). Keep looping; a persistent failure shows up as a stale heartbeat.
                if (!ioErrorLogged) { ioErrorLogged = true; audit.Write("watchdog_lease_io_error", new { leaseId, error = ex.GetType().Name }); }
            }

            try { Task.Delay(2000, linked.Token).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { break; }
        }

        if (SystemShutdown.IsShuttingDown)
        {
            try
            {
                WatchdogLeaseStore.Update(leaseId, s => s with
                {
                    GracefulExit = true,
                    ShutdownReason = WatchdogLeasePolicy.ReasonGraceful,
                    UpdatedAtUtc = DateTimeOffset.UtcNow
                }, leasePath);
            }
            catch { }
            audit.Write("watchdog_system_shutdown", new { leaseId });
        }
        return 0;
    }

    private static string EnforceFallback(GuardConfig config, WatchdogLeaseState lease, string triggerReason, AuditLog audit)
    {
        var rejected = false;
        try
        {
            // Deliberate exception to "write controller changes back to Verge and hold ChangeLock": this is the
            // crash fallback, the launcher (which owns the lock) is gone. If Verge restarts it restores its saved
            // selection, i.e. the pinned line, never DIRECT, so nothing leaks; the next Aegis check reports it.
            using var client = MihomoClient.FromConfig(config);
            rejected = client.SelectProxy(config.Mihomo.ProtectedGroup, config.Mihomo.RejectName)
                       && string.Equals(client.GetGroupNow(config.Mihomo.ProtectedGroup), config.Mihomo.RejectName, StringComparison.OrdinalIgnoreCase);

            using var connsDoc = client.GetConnections();
            foreach (var conn in TrafficWatch.ParseConnections(connsDoc.RootElement))
            {
                if (conn.Inbound.Equals(config.Mihomo.ProtectedListener.Name, StringComparison.OrdinalIgnoreCase))
                    client.CloseConnection(conn.Id);
            }
        }
        catch { }

        if (config.Clash.Mode == "builtin")
        {
            CoreHost.SetQuarantined(config, true);
            if (!rejected)
            {
                var stopped = CoreHost.ForceStopForWatchdog(config);
                audit.Write("watchdog_fallback_enforced", new { leaseId = lease.LeaseId, reason = WatchdogLeasePolicy.ReasonBuiltinStopFallback, stoppedCore = stopped });
                return WatchdogLeasePolicy.ReasonBuiltinStopFallback;
            }
            audit.Write("watchdog_fallback_enforced", new { leaseId = lease.LeaseId, reason = triggerReason, rejected = true });
            return triggerReason;
        }

        // Verge 模式：已切到 REJECT 时 Claude 已经断网，不再结束任何进程（可能正是用户正在用的 Desktop）；
        // 只有切不回 REJECT 时，才按 UserSid + ProtectedPaths 精确关闭受控客户端。
        if (rejected)
        {
            var reason = triggerReason == WatchdogLeasePolicy.ReasonVergeCloseFallback ? WatchdogLeasePolicy.ReasonLauncherLostFallback : triggerReason;
            audit.Write("watchdog_fallback_enforced", new { leaseId = lease.LeaseId, reason, rejected = true });
            return reason;
        }
        var candidates = ReadRunningProcesses(lease.OwnerSid, lease.ProtectedPaths);
        var targets = WatchdogLeasePolicy.SelectCloseFallbackTargets(candidates, lease.OwnerSid, lease.ProtectedPaths);
        var closedPids = new List<int>();
        {
            foreach (var t in targets)
            {
                try
                {
                    using var p = Process.GetProcessById(t.Pid);
                    // W43 D8: the list was read a moment ago; the process id may have been reused since.
                    // Kill only if it is still the same program, started at the same time.
                    string? livePath = null;
                    long liveStart = 0;
                    try { livePath = p.MainModule?.FileName; liveStart = p.StartTime.ToUniversalTime().Ticks; } catch { }
                    if (p.HasExited || !IsSameProcess(t, livePath, liveStart)) continue;
                    p.Kill(entireProcessTree: true);
                    closedPids.Add(t.Pid);
                }
                catch { }
            }
        }

        var finalReason = targets.Count > 0 ? WatchdogLeasePolicy.ReasonVergeCloseFallback : WatchdogLeasePolicy.ReasonLauncherLostFallback;
        audit.Write("watchdog_fallback_enforced", new
        {
            leaseId = lease.LeaseId,
            reason = finalReason,
            rejected,
            closedPids
        });
        return finalReason;
    }

    /// <summary>
    /// The process behind a pid is still the candidate that was selected: same executable path and
    /// same start time. A candidate whose start time could not be read cannot be re-identified and is
    /// left alone (pure, unit-tested).
    /// </summary>
    internal static bool IsSameProcess(WatchdogCandidateProcess candidate, string? livePath, long liveStartTicks)
        => candidate.StartTimeUtcTicks > 0 && liveStartTicks == candidate.StartTimeUtcTicks
           && !string.IsNullOrWhiteSpace(livePath) && !string.IsNullOrWhiteSpace(candidate.ExecutablePath)
           && string.Equals(Path.GetFullPath(livePath), Path.GetFullPath(candidate.ExecutablePath), StringComparison.OrdinalIgnoreCase);

    private static IReadOnlyList<WatchdogCandidateProcess> ReadRunningProcesses(string ownerSid, IReadOnlyCollection<string> protectedPaths)
    {
        var result = new List<WatchdogCandidateProcess>();
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                string? path = null;
                try { path = proc.MainModule?.FileName; } catch { }
                if (string.IsNullOrWhiteSpace(path)) continue;
                var sid = TryGetProcessSid(proc) ?? "";
                if (!sid.Equals(ownerSid, StringComparison.OrdinalIgnoreCase)) continue;
                long started = 0;
                try { started = proc.StartTime.ToUniversalTime().Ticks; } catch { }
                result.Add(new WatchdogCandidateProcess(proc.Id, sid, path, proc.ProcessName, started));
            }
            catch { }
            finally { proc.Dispose(); }
        }
        return result;
    }

    private static string? TryGetProcessSid(Process process)
    {
        if (!OperatingSystem.IsWindows()) return Environment.UserName;
        try
        {
            if (OpenProcessToken(process.Handle, TokenQuery, out var token))
            {
                using (token)
                {
                    using var id = new WindowsIdentity(token.DangerousGetHandle());
                    return id.User?.Value;
                }
            }
        }
        catch { }
        return null;
    }

    private const uint TokenQuery = 0x0008;

    [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out Microsoft.Win32.SafeHandles.SafeAccessTokenHandle tokenHandle);
}
