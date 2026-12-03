namespace Aeg.Core.Monitor;

/// <summary>
/// The demotion rule for maintenance mode, kept as a pure function so it can be unit-tested
/// without standing up a live controller.
/// </summary>
public static class MaintenancePolicy
{
    /// <summary>
    /// During maintenance, a Clash-side failure is a transient condition we cause ourselves
    /// (restart), not evidence the guard broke. Demote its "violation" to "inconclusive" so the
    /// tick degrades instead of quarantining. Non-violations and non-maintenance results pass
    /// through unchanged.
    /// </summary>
    public static InvariantResult Demote(bool maintenanceMode, InvariantResult result)
    {
        if (!maintenanceMode || !result.IsViolation) return result;
        return new InvariantResult(result.Id, false, "维护中: " + result.Detail, false);
    }
}
