using Aeg.Core.Checks;
using Aeg.Core.Quarantine;

namespace Aeg.Core.Monitor;

public static class PreflightIsolation
{
    public static IReadOnlyList<string> LeakIds(PreflightOutcome outcome, bool maintenance = false) =>
        outcome.Results.Where(r => r.Leak && r.Status == CheckStatus.Fail
            && (!maintenance || r.Id is "PF-10" or "PF-12" or "PF-14" or "PF-16" or "PF-17" or Accounts.AccountConsistency.CheckId)).Select(r => r.Id).ToArray();

    public static bool ShouldIsolate(PreflightOutcome outcome, bool protectedProcessRunning, bool maintenance = false) =>
        (protectedProcessRunning || LeakIds(outcome, maintenance).Contains(Accounts.AccountConsistency.CheckId)) && LeakIds(outcome, maintenance).Count > 0;

    public static QuarantineReport? ExecuteIfNeeded(PreflightOutcome outcome, bool running, MonitorReport report, Func<string, QuarantineReport> execute, bool maintenance = false)
    {
        if (!ShouldIsolate(outcome, running, maintenance)) return null;
        report.LastQuarantine = execute("preflight:" + string.Join(",", LeakIds(outcome, maintenance)));
        report.State = GuardState.Quarantined;
        return report.LastQuarantine;
    }
}
