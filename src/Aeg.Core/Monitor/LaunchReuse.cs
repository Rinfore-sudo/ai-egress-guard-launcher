namespace Aeg.Core.Monitor;

/// <summary>Everything the "skip the full check before launching" decision looks at (W44).</summary>
public sealed record LaunchReuseFacts(
    DateTimeOffset Now,
    DateTimeOffset? LastPassedAt,
    string? LastPassedFingerprint,
    string? CurrentFingerprint,
    bool LastOutcomePasses,
    GuardState State,
    bool ProtectionRemoved,
    bool Quarantined,
    bool InMaintenance,
    bool DesktopUpdateBlocks,
    bool AccountBusy,
    bool MonitorRunning,
    GuardState? MonitorState,
    DateTimeOffset? MonitorLastCleanAt,
    bool MonitorFailing);

/// <summary>
/// Every launch used to run the whole check again (twenty to thirty seconds) even seconds after one had
/// passed. A recent pass can be reused, but only when nothing that could invalidate it has happened.
/// When in doubt, do not skip.
/// </summary>
public static class LaunchReuse
{
    public static readonly TimeSpan CheckFreshFor = TimeSpan.FromMinutes(3);
    public static readonly TimeSpan MonitorRoundFreshFor = TimeSpan.FromSeconds(60);

    public static bool CanSkip(LaunchReuseFacts f)
    {
        // Gates that always force a full check.
        if (f.ProtectionRemoved || f.Quarantined || f.InMaintenance || f.DesktopUpdateBlocks || f.AccountBusy) return false;
        if (f.State is not (GuardState.Ready or GuardState.Armed or GuardState.Running)) return false;
        // A pass must exist, still be the latest result, and be about the same configuration.
        if (f.LastPassedAt is not { } passedAt || !f.LastOutcomePasses) return false;
        if (string.IsNullOrEmpty(f.CurrentFingerprint) || f.LastPassedFingerprint != f.CurrentFingerprint) return false;
        if (passedAt > f.Now) return false; // clock went backwards: cannot judge the age

        // (a) The full check passed less than three minutes ago.
        if (f.Now - passedAt <= CheckFreshFor) return true;

        // (b) The running monitor is healthy and finished a clean round within the last minute.
        return f.MonitorRunning && !f.MonitorFailing && f.MonitorState == GuardState.Running
            && f.MonitorLastCleanAt is { } clean && clean <= f.Now && f.Now - clean <= MonitorRoundFreshFor;
    }
}
