using System.Text.Json;
using Aeg.Core.Apps;
using Aeg.Core.Mihomo;

namespace Aeg.Core.Checks;

public sealed record PreflightOutcome(
    IReadOnlyList<CheckResult> Results,
    List<ResolvedApp> Apps,
    string? MihomoVersion,
    string? ControllerError,
    string? ProbeObserved = null,
    string? EgressSummary = null,
    string? EgressTimeZone = null,
    IReadOnlyList<string>? DesktopUpdates = null)
{
    /// <summary>PF-11 saw a real egress IP that is not confirmed for the pinned node.</summary>
    public bool NeedsEgressConfirmation =>
        ProbeObserved is not null && Results.Any(r => r.Id == "PF-11" && r.Status == CheckStatus.Fail);

    public bool BlocksLaunch => Results.Any(r => r.BlocksLaunch);
    public IEnumerable<CheckResult> Blocking => Results.Where(r => r.BlocksLaunch);
}

/// <summary>
/// Assembles everything the launch gate needs. Shared by the CLI and the launcher so both
/// report identical verdicts; a launcher that disagreed with the audit would be worse than
/// no launcher at all.
/// </summary>
public static class PreflightRunner
{
    public static PreflightOutcome Run(GuardConfig config, JsonElement facts, bool includeProbe = false)
        => RunCore(config, facts, includeProbe, true);

    public static PreflightOutcome Run(GuardConfig config, JsonElement facts, bool includeProbe, bool quarantineRelease)
        => RunCore(config, facts, includeProbe, true, quarantineRelease: quarantineRelease);

    internal static PreflightOutcome Run(GuardConfig config, JsonElement facts, bool includeProbe,
        CheckResult? reusedPf20, CheckResult? reusedPf24, bool quarantineRelease = false)
        => RunCore(config, facts, includeProbe, true, quarantineRelease: quarantineRelease, reusedPf20: reusedPf20, reusedPf24: reusedPf24);

    // 隔离放行后的全面复核：此时磁盘 core/state.json 仍保持 true 直到复核通过再清零，允许 PF-28 按放行态严格校验运行结构。
    public static PreflightOutcome RunForQuarantineRelease(GuardConfig config, JsonElement facts, bool includeProbe = true)
        => RunCore(config, facts, includeProbe, true, quarantineRelease: true);

    // The completion flow keeps its durable marker set until these underlying checks pass.
    // Ordinary launch checks always use Run and enforce the marker.
    public static PreflightOutcome RunForCompletion(GuardConfig config, JsonElement facts, bool protectionRecovery = false)
        => RunCore(config, facts, !protectionRecovery, false, protectionRecovery: protectionRecovery);

    internal static PreflightOutcome RunForAccountRecovery(GuardConfig config, JsonElement facts)
        => RunCore(config, facts, false, true, accountRecovery: true);

    public static PreflightOutcome RunForProtectionRecovery(GuardConfig config, JsonElement facts)
        => RunCore(config, facts, false, true, protectionRecovery: true);

    private static PreflightOutcome RunCore(GuardConfig config, JsonElement facts, bool includeProbe, bool completionGate,
        bool accountRecovery = false, bool protectionRecovery = false, bool quarantineRelease = false,
        CheckResult? reusedPf20 = null, CheckResult? reusedPf24 = null)
    {
        if (config.Clash.Mode == "builtin") GuardConfigStore.Refresh(config);

        MihomoClient? client = null;
        string? version = null;
        string? controllerError = null;
        try
        {
            client = MihomoClient.FromConfig(config);
            version = client.TryGetVersion();
            if (version is null) controllerError = "控制器无版本响应";
        }
        catch (Exception ex)
        {
            controllerError = ex.GetType().Name + ": " + Short(ex.Message);
            client?.Dispose();
            client = null;
        }

        var dnsConfig = RuntimeDnsConfig.TryLoad(config.Mihomo.RuntimeConfigPath);
        var listeners = RuntimeListeners.TryLoad(config.Mihomo.RuntimeConfigPath);

        try
        {
            var ctx = new PreflightContext
            {
                Config = config,
                Facts = facts,
                Mihomo = client,
                Dns = dnsConfig,
                Listeners = listeners,
                IncludeProbe = includeProbe,
                AccountRecovery = accountRecovery,
                ProtectionRecovery = protectionRecovery,
                QuarantineRelease = quarantineRelease,
                ReusedPf20 = accountRecovery ? null : reusedPf20,
                ReusedPf24 = reusedPf24
            };
            var (measured, apps) = Preflight.RunWithApps(ctx);
            var results = completionGate ? ApplyCompletionGate(config, measured) : measured;
            return new PreflightOutcome(results, apps, version, controllerError, ctx.ProbeObserved, ctx.EgressSummary, ctx.EgressTimeZone, ctx.DesktopUpdates);
        }
        finally
        {
            client?.Dispose();
        }
    }

    private static string Short(string s) => s.Length > 160 ? s[..160] : s;

    public static IReadOnlyList<CheckResult> ApplyCompletionGate(GuardConfig config, IReadOnlyList<CheckResult> results)
        => Install.BuiltinSetup.CanLaunch(config) ? results : results.Select(r => r.Id != "PF-10" ? r : new CheckResult
        {
            Id = r.Id, Title = r.Title, Status = CheckStatus.Fail, Detail = "保护未完成，请完成布防后再启动",
            Evidence = r.Evidence.Concat(new[] { r.Status + ": " + r.Detail }).ToArray()
        }).ToArray();

    /// <summary>
    /// 判定在 aeg protect（非首次安装向导）写入防火墙与 NRPT 并实测通过后，是否可以解除 protectionIncomplete 标记：
    /// 仅依据系统级保护核心项（防火墙 PF-09/10、NRPT PF-16、本地 DNS PF-17、内核结构 PF-01/02/05/06/07/08/18/21/22/26/28）
    /// 与受控闭门态外的核心路由泄露判定；不把节点断网/拒接（PF-11）、npm 版 Code（PF-19）、浏览器设置（PF-24）、
    /// Code 代理文件（PF-27）等独立客户端项混入系统布防清零门槛，避免无限弹 UAC 死锁（W54 P1-12）。
    /// </summary>
    public static bool CanClearProtectionIncomplete(PreflightOutcome outcome, out IReadOnlyList<string> blockers)
    {
        var list = new List<string>();
        foreach (var r in outcome.Blocking)
        {
            if (r.Id is "PF-11" or "PF-19" or "PF-24" or "PF-27" or "PF-29")
                continue;
            if (r.Id is "PF-03" or "PF-04" && !r.Leak
                && (r.Detail == Preflight.RejectedDetail || r.Detail == Preflight.PinnedUnavailableDetail))
                continue;
            list.Add(r.Id);
        }
        blockers = list;
        return list.Count == 0;
    }
}
