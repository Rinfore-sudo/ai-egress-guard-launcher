using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;

namespace Aeg.Core.Accounts;

internal static class AccountPathCheck
{
    internal static string? Run(GuardConfig config, MihomoClient client, bool opening,
        Func<FinalizeRuntime> read, Func<(EgressInfo? Info, ProbeOutcome Outcome)> observe)
    {
        var stage = opening ? "open-for-browser" : "verify-path";
        try
        {
            if (opening)
            {
                var state = read();
                if (state.Protected?.Now != config.Mihomo.RejectName) return stage + ":protected-not-reject";
                var invalid = global::Aeg.Core.Install.Finalize.ValidateRuntime(config,
                    state with { Protected = state.Protected with { Now = ClashProvisioner.PinnedGroupName } });
                if (invalid is not null) return "validate-runtime:" + invalid;
                stage = "select-pinned";
                if (!client.SelectProxy(config.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName)
                    || client.GetGroupNow(config.Mihomo.ProtectedGroup) != ClashProvisioner.PinnedGroupName) return stage;
            }
            else if (!FinalizeChecks.ProtectedPath(client.TryGetGroup(config.Mihomo.ProtectedGroup) ?? new([], null),
                client.TryGetGroup(ClashProvisioner.PinnedGroupName) ?? new([], null), config.Mihomo.PinnedEgress, config.Mihomo.RejectName))
                return stage + ":protected-path";

            stage = (opening ? "open-for-browser:" : "verify-path:") + "probe-7901";
            var (info, outcome) = observe();
            if (info is null) return stage + ":" + (outcome.Ok ? "no-info" : outcome.Code ?? "unavailable");
            var verdict = EgressPolicy.Judge(config.Egress, config.Mihomo.PinnedEgress, info, out _);
            if (verdict != EgressVerdict.Allowed) return (opening ? "open-for-browser:" : "verify-path:") + "judge:" + verdict.ToString().ToLowerInvariant();
            // Catch a route being closed while either of the two HTTP requests was in flight.
            if (!FinalizeChecks.ProtectedPath(client.TryGetGroup(config.Mihomo.ProtectedGroup) ?? new([], null),
                client.TryGetGroup(ClashProvisioner.PinnedGroupName) ?? new([], null), config.Mihomo.PinnedEgress, config.Mihomo.RejectName))
                return (opening ? "open-for-browser:" : "verify-path:") + "protected-path-after-probe";
            return null;
        }
        catch { return stage + ":exception"; }
    }
}
