using System.Diagnostics;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;

namespace Aeg.Core.Checks;

public enum RemedyKind
{
    Recheck,
    StartClash,
    Reprovision,
    RollbackScript,
    RestoreSelection,
    SetRuleMode,
    Failover,
    /// <summary>Launcher-side: needs a confirmation dialog.</summary>
    ConfirmEgress,
    OpenFirewallSettings,
    RewriteBrowserPolicies,
    /// <summary>Downloads (direct, ordinary traffic), verifies the Mozilla signature, installs.</summary>
    InstallBrowser,
    /// <summary>Launcher-side: elevated "aeg protect" (firewall + NRPT in one UAC prompt).</summary>
    ArmPolicy,
    PinCodeProxy
}

public sealed record Remedy(RemedyKind Kind, string Label, bool NeedsAdmin, bool RestartsClash);

public sealed record RemedyResult(bool Ok, string Detail);

/// <summary>
/// Problem → fix-button mapping (PLAN-v2 4.2). Each failing check offers at most a couple of
/// actions; the launcher renders one button per distinct action across all failures and rechecks
/// after it runs. Nothing here runs automatically: the user clicks.
/// </summary>
public static class Remediation
{
    public static readonly Remedy Recheck = new(RemedyKind.Recheck, "重试检查", false, false);
    public static readonly Remedy StartClash = new(RemedyKind.StartClash, "启动 Clash", false, true);
    public static readonly Remedy Reprovision = new(RemedyKind.Reprovision, "更新 Clash 里的保护设置", false, true);
    public static readonly Remedy RollbackScript = new(RemedyKind.RollbackScript, "恢复上一版保护设置", false, true);
    public static readonly Remedy RestoreSelection = new(RemedyKind.RestoreSelection, "恢复固定线路", false, false);
    public static readonly Remedy SetRuleMode = new(RemedyKind.SetRuleMode, "切回「规则」模式", false, false);
    public static readonly Remedy Failover = new(RemedyKind.Failover, "换到可用的备用线路", false, true);
    public static readonly Remedy ConfirmEgress = new(RemedyKind.ConfirmEgress, "确认为新出口", false, false);
    public static readonly Remedy OpenFirewall = new(RemedyKind.OpenFirewallSettings, "打开防火墙设置", false, false);
    public static readonly Remedy Arm = new(RemedyKind.ArmPolicy, "开启系统保护", true, false);
    public static readonly Remedy RewritePolicies = new(RemedyKind.RewriteBrowserPolicies, "更新专用浏览器的设置", false, false);
    public static readonly Remedy InstallBrowser = new(RemedyKind.InstallBrowser, "安装专用浏览器", false, false);
    public static readonly Remedy ReinstallBrowser = new(RemedyKind.InstallBrowser, "修复专用浏览器", false, false);
    public static readonly Remedy PinCodeProxy = new(RemedyKind.PinCodeProxy, "让 Claude Code 走固定线路", false, false);

    /// <summary>Fixes offered for one result. Empty for passing checks and for checks with no safe fix.</summary>
    public static IReadOnlyList<Remedy> For(CheckResult r, GuardConfig config, PreflightOutcome? outcome = null)
    {
        if (config.Clash.Mode == "builtin")
        {
            if (r.Id is "PF-23" or "PF-25") return Array.Empty<Remedy>();
            if (r.Status is CheckStatus.Fail or CheckStatus.Unverified)
            {
                if (r.Id == "PF-01") return new[] { StartClash with { Label = "启动线路服务" } };
                if (r.Id == "PF-28")
                {
                    if (r.Detail == "内核身份或运行结构与受管配置不符")
                    {
                        if (outcome?.Results.Any(x => x.Id == "PF-01" && x.BlocksLaunch) == true)
                            return new[] { StartClash with { Label = "启动线路服务" } };
                        if (outcome?.Results.Any(x => x.Id == "PF-21" && x.BlocksLaunch) == true)
                            return new[] { Reprovision with { Label = "更新保护设置" } };
                    }
                    return new[] { (r.Detail.Contains("旧版本", StringComparison.Ordinal) ? Reprovision : RollbackScript)
                        with { Label = r.Detail.Contains("旧版本", StringComparison.Ordinal) ? "更新保护设置" : "恢复上一版保护设置" } };
                }
                if (r.Id is "PF-02" or "PF-05" or "PF-06" or "PF-07" or "PF-08" or "PF-18" or "PF-21" or "PF-26")
                    return new[] { Reprovision with { Label = "更新保护设置" } };
            }
        }
        // Not installed is informational (UNTESTED), but installing is still the obvious offer.
        if (r.Id == "PF-24" && r.Status == CheckStatus.Untested && r.Detail.StartsWith("专用浏览器未安装", StringComparison.Ordinal))
            return new[] { InstallBrowser };
        if (r.Status is not (CheckStatus.Fail or CheckStatus.Unverified)) return Array.Empty<Remedy>();
        if (r.Id == "PF-10" && r.Detail == Browser.BrowserRepair.MissingDetail) return new[] { ReinstallBrowser };
        if (r.Detail == Preflight.PinnedUnavailableDetail) return new[] { Failover };

        // The node is gone from the subscription: rewriting the script would land in the same
        // place, only moving to another node helps.
        if (r.Detail.StartsWith(Preflight.PinnedGoneDetail, StringComparison.Ordinal))
            return config.Mihomo.FailoverMode == "fixed" ? new[] { Recheck } : NodeFailover.Order(config).Count > 0 ? new[] { Failover } : Array.Empty<Remedy>();

        return r.Id switch
        {
            "PF-01" => new[] { StartClash },
            "PF-02" or "PF-03" or "PF-05" or "PF-06" or "PF-07" or "PF-08" or "PF-18" or "PF-21" => new[] { Reprovision },
            "PF-04" => new[] { RestoreSelection },
            "PF-22" => new[] { SetRuleMode },
            "PF-27" => new[] { PinCodeProxy },
            "PF-28" => r.Status != CheckStatus.Fail ? Array.Empty<Remedy>() : r.Detail.Contains("旧版本", StringComparison.Ordinal) ? new[] { Reprovision } : new[] { RollbackScript },
            "PF-26" => r.Detail.Contains("选择", StringComparison.Ordinal) ? new[] { RestoreSelection } : new[] { Reprovision },
            "PF-09" => new[] { OpenFirewall },
            "PF-10" or "PF-13" or "PF-16" or "PF-17" => new[] { Arm },
            "PF-11" => ForEgress(r, config, outcome),
            "PF-25" => ForOrdinaryPath(r),
            "PF-24" => ForBrowser(r),
            _ => Array.Empty<Remedy>()
        };
    }

    private static IReadOnlyList<Remedy> ForBrowser(CheckResult r)
    {
        var list = new List<Remedy>();
        if (r.Detail.Contains("签名", StringComparison.Ordinal)) list.Add(ReinstallBrowser);
        if (r.Detail.Contains("policies.json", StringComparison.Ordinal) || r.Detail.Contains(Preflight.BrowserPolicyOutdatedDetail, StringComparison.Ordinal)) list.Add(RewritePolicies);
        // Missing dedicated-browser entry is a config edit, not something a button should guess.
        return list;
    }

    /// <summary>Distinct fixes across all failures, in a stable order (cheapest first, admin last).</summary>
    public static IReadOnlyList<Remedy> ForOutcome(PreflightOutcome outcome, GuardConfig config)
        => ForOutcome(outcome, config, null);

    internal static IReadOnlyList<Remedy> ForOutcome(PreflightOutcome outcome, GuardConfig config, IReadOnlySet<RemedyKind>? skip)
    {
        var fixes = outcome.Results
            .SelectMany(r => For(r, config, outcome))
            .DistinctBy(x => x.Kind)
            .OrderBy(x => x.Kind)
            .ToList();
        // RollbackScript 尚未失败（未进 skip）时保持回滚优先；若本轮 RollbackScript 已失败跳过，保留 Reprovision 以便重新写入激活订阅脚本。
        if ((skip is null || !skip.Contains(RemedyKind.RollbackScript))
            && fixes.Any(f => f.Kind == RemedyKind.RollbackScript))
            fixes.RemoveAll(f => f.Kind == RemedyKind.Reprovision);
        return fixes;
    }

    private static IReadOnlyList<Remedy> ForEgress(CheckResult r, GuardConfig config, PreflightOutcome? outcome)
    {
        if (outcome?.NeedsEgressConfirmation == true) return new[] { ConfirmEgress };
        // Only the lookup site is out (W43 D4): nothing says the node is bad, so no automatic switch.
        if (r.Detail == Preflight.EgressUnconfirmedDetail) return new[] { Recheck };
        if (config.Mihomo.FailoverMode == "fixed") return new[] { Recheck };
        if (r.Detail.StartsWith("固定节点当前连不上", StringComparison.Ordinal))
            return NodeFailover.Order(config).Count > 0 ? new[] { Recheck, Failover } : new[] { Recheck };
        // Network rule rejected the exit: this node looks substituted. Moving to a candidate is
        // safe (its exit is judged first); staying on this node is not something a button can fix.
        return NodeFailover.Order(config).Count > 0 ? new[] { Failover } : Array.Empty<Remedy>();
    }

    private static IReadOnlyList<Remedy> ForOrdinaryPath(CheckResult r)
    {
        var list = new List<Remedy>();
        if (r.Detail.Contains("运行模式", StringComparison.Ordinal)) list.Add(SetRuleMode);
        if (r.Detail.Contains("拒绝规则", StringComparison.Ordinal)) list.Add(Reprovision);
        if (r.Detail.Contains("系统解析器", StringComparison.Ordinal)) list.Add(Arm);
        if (r.Detail.Contains("无法连接控制器", StringComparison.Ordinal)) list.Add(StartClash);
        return list;
    }

    /// <summary>
    /// Runs a fix that needs neither elevation nor a dialog. ConfirmEgress and ArmPolicy are the
    /// launcher's job (dialog / UAC) and are refused here.
    /// </summary>
    public static RemedyResult Apply(RemedyKind kind, GuardConfig config, AuditLog audit, bool overwriteTamperedScript = false)
        => ApplyCore(kind, config, audit, overwriteTamperedScript, accountRecovery: false);

    internal static RemedyResult ApplyForAccountRecovery(RemedyKind kind, GuardConfig config, AuditLog audit)
        => LaunchFlow.IsAutoFixable(kind) ? ApplyCore(kind, config, audit, false, accountRecovery: true)
            : new(false, "恢复只允许自动安全修复");

    private static RemedyResult ApplyCore(RemedyKind kind, GuardConfig config, AuditLog audit, bool overwriteTamperedScript, bool accountRecovery)
    {
        try
        {
            // This in-process recovery entry reuses W17a's restart exception. Ordinary host
            // commands keep their BlocksRelease checks, including commands received over IPC.
            if (accountRecovery && config.Clash.Mode == "builtin")
            {
                if (!CoreHost.HasLocalOwner(config)) return new(false, "先打开启动器");
                HostResult? recovery = kind switch
                {
                    RemedyKind.StartClash or RemedyKind.Reprovision => CoreHost.Restart(config, 30, accountRecovery: true),
                    RemedyKind.RollbackScript => new BuiltinTransaction().Rollback(config),
                    RemedyKind.RestoreSelection => FinalizeRecovery(config),
                    _ => null
                };
                if (recovery is not null)
                {
                    audit.Write("account_recovery_remedy", new { kind = kind.ToString(), ok = recovery.Ok, recovery.Code, recovery.Detail });
                    return FromHost(recovery);
                }
            }
            if (config.Clash.Mode == "builtin" && !CoreHost.HasLocalOwner(config)
                && kind is RemedyKind.StartClash or RemedyKind.Reprovision or RemedyKind.RollbackScript)
            {
                var host = ClashHost.For(config);
                if (kind == RemedyKind.Reprovision)
                {
                    var staged = host.WriteConfig(overwriteTamperedScript);
                    if (!staged.Ok) return FromHost(staged);
                }
                return FromHost(kind == RemedyKind.RollbackScript ? host.Rollback() : host.RestartAndVerify());
            }
            // Installing downloads for minutes and touches nothing the lock protects.
            using var change = kind is RemedyKind.InstallBrowser or RemedyKind.Recheck or RemedyKind.OpenFirewallSettings
                ? null
                : ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
            if (change is null && kind is not (RemedyKind.InstallBrowser or RemedyKind.Recheck or RemedyKind.OpenFirewallSettings))
                return new RemedyResult(false, "其他操作正在进行，稍后再试");

            var result = kind switch
            {
                RemedyKind.Recheck => new RemedyResult(true, "将重新检查"),
                RemedyKind.StartClash => FromHost(ClashHost.For(config).Restart()),
                RemedyKind.Reprovision => ReprovisionClash(config, overwriteTamperedScript),
                RemedyKind.RollbackScript => FromHost(ClashHost.For(config).Rollback()),
                RemedyKind.RestoreSelection => WithClient(config, c =>
                {
                    if (ClashHost.IsQuarantined(config))
                        return new RemedyResult(false, "处于隔离状态，请先重置隔离并通过完整检查");
                    if (config.Clash.Mode == "builtin") return FromHost(ClashHost.For(config).FinalizeRuntime());
                    ProbeChannel.EnsureClosed(config, c, audit);
                    return c.SelectProxy(config.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName)
                        ? new RemedyResult(true, ClashHost.For(config).PersistSelection((config.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName), (ClashProvisioner.PinnedGroupName, config.Mihomo.PinnedEgress))
                            ? "已把保护组切回固定出口（已同步到 Clash Verge 的设置）"
                            : "已把保护组切回固定出口，但没能写入 Clash Verge 的设置：请在 Verge 的\"代理\"页把 AEG-PROTECTED 选为 AEG-PINNED-EGRESS")
                        : new RemedyResult(false, "控制器拒绝切换");
                }),
                RemedyKind.SetRuleMode => WithClient(config, c =>
                    ModePolicy.Change(config, c, audit, "user-button")
                        ? new RemedyResult(true, "已切回规则模式，以确保普通入口上的 Claude 访问被拦截")
                        : new RemedyResult(false, "切换规则模式失败")),
                RemedyKind.Failover => WithClient(config, c =>
                {
                    var f = NodeFailover.TryFailover(config, c, audit);
                    return new RemedyResult(f.Ok, f.Switched ? $"已切换到 {f.NewNode}。{(f.Ok ? "" : f.Detail)}" : f.Detail);
                }),
                RemedyKind.OpenFirewallSettings => OpenFirewallSettings(),
                RemedyKind.PinCodeProxy => Apps.CodeProxy.Pin(config.Mihomo.ProtectedListener.Port, config.CodePrivacyEnv),
                // A running browser keeps the policies it started with, so a rewrite would make the
                // file look right while the browser still runs on the old ones.
                RemedyKind.RewriteBrowserPolicies => Browser.BrowserManager.IsRunning()
                    ? new RemedyResult(false, "专用浏览器正在运行：请先关闭它，再修复策略")
                    : Browser.BrowserManager.WritePolicies(config.Mihomo.ProtectedListener.Port, config.BrowserPrivateMode, config.SkipFirefoxTerms) is { } err
                        ? new RemedyResult(false, "写入策略失败: " + err)
                        : new RemedyResult(true, "已重写浏览器策略"),
                RemedyKind.InstallBrowser => InstallAndRegisterBrowser(config),
                _ => new RemedyResult(false, "这个修复需要在启动器里执行")
            };
            audit.Write("remedy", new { kind = kind.ToString(), ok = result.Ok });
            return result;
        }
        catch (Exception ex)
        {
            audit.Write("remedy", new { kind = kind.ToString(), ok = false, error = ex.GetType().Name });
            return new RemedyResult(false, ex.GetType().Name + ": " + ex.Message);
        }
    }

    private static HostResult FinalizeRecovery(GuardConfig config)
    {
        using var client = MihomoClient.FromConfig(config);
        return CoreHost.FinalizeRuntime(config, client);
    }

    /// <summary>True when "重新写入" would overwrite a script that was edited by hand.</summary>
    public static bool ScriptLooksHandEdited(GuardConfig config)
        => ClashHost.For(config).Inspect().ConfigState == ScriptState.HandEdited;

    private static RemedyResult ReprovisionClash(GuardConfig config, bool overwriteTampered)
    {
        var write = ClashHost.For(config).WriteConfig(overwriteTampered);
        if (!write.Ok) return new RemedyResult(false, "写入脚本失败: " + write.Detail);
        var result = ClashHost.For(config).RestartAndVerify();
        return new RemedyResult(result.Ok, result.Detail);
    }

    private static RemedyResult InstallAndRegisterBrowser(GuardConfig config)
    {
        var r = FromInstall(Browser.BrowserManager.Repair(
            config.Mihomo.ProtectedListener.Port, config.BrowserPrivateMode, config.SkipFirefoxTerms));
        if (r.Ok || Browser.BrowserManager.IsInstalled)
            Install.Completion.SyncDedicatedBrowserRegistration(config, installed: true);
        return r;
    }

    internal static RemedyResult FromInstall(Browser.BrowserManager.InstallResult r)
        => new(r.Ok, r.Ok ? r.Detail + (string.IsNullOrWhiteSpace(r.Version) ? "" : $"（版本 {r.Version}）")
            + "。浏览器路径如有变化，还需\"写入防火墙规则\"。" : r.Detail);

    private static RemedyResult FromRestart(ClashManager.RestartResult r)
        => new(r.Ok, r.Ok ? "Clash 已重启并就绪（" + r.Detail + "）" : "Clash 重启未就绪: " + r.Detail);

    private static RemedyResult FromHost(HostResult r) => new(r.Ok, r.Detail);

    internal static RemedyResult WithClient(GuardConfig config, Func<MihomoClient, RemedyResult> action,
        Func<GuardConfig, MihomoClient>? createClient = null)
    {
        try
        {
            using var client = (createClient ?? MihomoClient.FromConfig)(config);
            if (client.TryGetVersion() is null)
                return new RemedyResult(false, config.Clash.Mode == "builtin" ? "自带内核未运行或未通过身份校验，请先启动自带内核" : "控制器无响应（先启动 Clash）");
            return action(client);
        }
        catch (InvalidOperationException)
        {
            return new RemedyResult(false, config.Clash.Mode == "builtin" ? "自带内核未运行或未通过身份校验，请先启动自带内核" : "控制器无响应（先启动 Clash）");
        }
    }

    private static RemedyResult OpenFirewallSettings()
    {
        // Deliberately not flipping the firewall master switch ourselves (PLAN-v2 4.2).
        // Full paths (W43 D10): a bare "wf.msc" is looked up in the working directory first.
        Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "mmc.exe"),
            Arguments = "\"" + Path.Combine(Environment.SystemDirectory, "wf.msc") + "\"",
            UseShellExecute = true
        });
        return new RemedyResult(true, "已打开 Windows 防火墙设置：请确认域/专用/公用三个配置文件都已启用");
    }
}
