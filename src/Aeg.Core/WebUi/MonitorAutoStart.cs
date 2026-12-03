using Aeg.Core.Apps;
using Aeg.Core.Checks;
using Aeg.Core.Monitor;

namespace Aeg.Core.WebUi;

/// <summary>What the session knows when it decides whether to switch the continuous check on by itself.</summary>
/// <param name="CheckPassed">The most recent launch check finished and did not block.</param>
/// <param name="FailedSinceCheck">An automatic start already failed after that check; wait for the next one.</param>
/// <param name="Disarmed">The user removed the firewall / DNS protection on purpose ("撤销全部").</param>
/// <param name="TrafficUnhealthy">The traffic watch is missing, cannot reach the core, or saw Claude traffic on a wrong entry in the last minute.</param>
public sealed record MonitorAutoStartState(
    bool SessionStarted, bool Stopping, bool MonitorEnabled, bool ManuallyDisabled, bool SetupComplete, bool Busy,
    GuardState State, bool CheckPassed, bool ProtectionRemoved, bool Quarantined, bool AccountBlocked,
    bool Maintenance, bool DesktopUpdateWorking, bool FailedSinceCheck, bool Disarmed = false, bool TrafficUnhealthy = false);

/// <summary>One running process as seen by the scan: its full path and, when readable, its command line.</summary>
public sealed record RunningProcess(string? Path, string? CommandLine);

/// <summary>Result of looking at the running processes: kinds of protected apps found, and whether a Claude Desktop that Aegis did not start (or that could not be told apart) is among them.</summary>
public sealed record MonitorAutoStartScan(IReadOnlySet<string> Kinds, bool StrayDesktop);

/// <summary>
/// W43 E2. The continuous check used to start only after Aegis itself launched Claude, so a Claude Code
/// started from the user's own terminal (it still reaches Claude through the protected listener) ran
/// without it. The session now also starts it when a protected Claude program is seen running.
///
/// It must never be the reason Claude gets isolated at sign-in: with Clash Verge not up yet, or with a
/// launch check that has not passed, nothing is started here and the existing launch-check isolation
/// stays in charge. It never starts a program and never overrides the user's own "off".
/// </summary>
public static class MonitorAutoStart
{
    /// <summary>Why the continuous check must not be started automatically right now; null when it may.</summary>
    public static string? Blocker(MonitorAutoStartState s)
    {
        if (!s.SessionStarted) return "not-started";
        if (s.Stopping) return "stopping";
        if (s.MonitorEnabled) return "already-on";
        if (s.ManuallyDisabled) return "manually-off";
        if (!s.SetupComplete) return "setup-incomplete";
        if (s.Busy) return "busy";
        if (s.ProtectionRemoved) return "protection-removed";
        if (s.Disarmed) return "disarmed";
        if (s.Quarantined || s.State is GuardState.Quarantined or GuardState.Quarantining) return "quarantined";
        if (s.AccountBlocked) return "account";
        // Blocked (the check failed or could not run), Preflighting (one is running), Degraded and Unarmed
        // are all "not known to be good": leave them to the launch check.
        if (s.State is not (GuardState.Ready or GuardState.Armed or GuardState.Running or GuardState.Launching)) return "state";
        if (!s.CheckPassed) return "check-not-passed";
        if (s.Maintenance) return "maintenance";
        if (s.DesktopUpdateWorking) return "desktop-update";
        if (s.TrafficUnhealthy) return "traffic";
        if (s.FailedSinceCheck) return "failed-since-check";
        return null;
    }

    /// <summary>Both copies of the last check must agree: the one the controller keeps and the one the page shows.</summary>
    public static bool CheckPassed(PreflightOutcome? shown, PreflightOutcome? controller)
        => shown is { BlocksLaunch: false } && controller is { BlocksLaunch: false };

    /// <summary>Traffic watch state that rules out an automatic start (null snapshot: no watch, cannot tell).</summary>
    public static bool TrafficUnhealthy(TrafficSnapshot? snapshot)
        => snapshot is null || TrafficUnhealthy(snapshot.ControllerLost, snapshot.ViolationsInLastMinute);

    /// <summary>自动启动只读控制器状态和最近违规，不读取流量明细。没有观察器时仍不启动。</summary>
    public static bool TrafficWatchUnhealthy(TrafficWatch? watch)
        => watch?.HealthSnapshot() is not TrafficHealth health || TrafficUnhealthy(health.ControllerLost, health.ViolationsLastMinute);

    private static bool TrafficUnhealthy(bool controllerLost, int violationsLastMinute)
        => controllerLost || violationsLastMinute > 0;

    /// <summary>
    /// A Claude Desktop that was not started by Aegis is handled on its own (closed in builtin mode, only
    /// reported in Verge mode, where it cannot get out). Its blocked connection attempts would count as
    /// traffic violations, so while one is around nothing is switched on: that would isolate Claude at
    /// every sign-in on a computer where Desktop starts by itself.
    /// </summary>
    public static bool Triggered(MonitorAutoStartScan scan) => !scan.StrayDesktop && scan.Kinds.Count > 0;

    public static bool ShouldStart(MonitorAutoStartState state, MonitorAutoStartScan scan)
        => Blocker(state) is null && Triggered(scan);

    /// <summary>Process names (no extension) worth opening to read their full path.</summary>
    public static IReadOnlySet<string> ProcessNames(IEnumerable<ResolvedApp> apps)
        => apps.SelectMany(a => a.Executables).Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => Path.GetFileNameWithoutExtension(p)).Where(n => n.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Kinds of protected apps that have at least one of their executables among the running paths.</summary>
    public static IReadOnlySet<string> RunningKinds(IEnumerable<ResolvedApp> apps, IEnumerable<string> runningPaths)
    {
        var running = runningPaths.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return apps.Where(a => a.Executables.Any(running.Contains)).Select(a => a.Kind).ToHashSet(StringComparer.Ordinal);
    }

    /// <summary>
    /// Classifies the processes found by name. A packaged Claude Desktop whose command line cannot be read
    /// counts as "not started by Aegis": it cannot be told apart, so nothing is switched on.
    /// </summary>
    public static MonitorAutoStartScan Scan(IEnumerable<ResolvedApp> apps, IEnumerable<RunningProcess> processes, int port)
    {
        var list = processes.Where(p => !string.IsNullOrEmpty(p.Path)).ToList();
        var stray = list.Any(p => ClaudeProcessDiscovery.IsUnprotected(p.Path!, p.CommandLine ?? "", port));
        return new(RunningKinds(apps, list.Select(p => p.Path!)), stray);
    }
}
