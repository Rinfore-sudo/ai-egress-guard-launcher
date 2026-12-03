namespace Aeg.Core.Checks;

/// <summary>Order of repair. A later stage only runs once the earlier ones have nothing left.</summary>
public enum RepairStage
{
    /// <summary>Clash itself: until it is right, most other failures are only symptoms.</summary>
    Root,
    /// <summary>Quick controller and file fixes, safe to do together.</summary>
    Quick,
    /// <summary>Moving to another candidate (tests exits, may restart Clash).</summary>
    Switch,
    /// <summary>One UAC prompt.</summary>
    Admin,
    /// <summary>Needs the user's decision: one dialog each.</summary>
    Decide,
    None
}

public sealed record RepairStep(RepairStage Stage, IReadOnlyList<Remedy> Fixes);
public sealed record RepairAttempt(IReadOnlyList<RemedyKind>? Skip = null, bool Stop = false);

/// <summary>
/// What runs behind the main buttons (PLAN-v2 4.6) and "一键修复" (4.7). One failure upstream
/// shows up as many red rows, so fixes go one stage at a time with a fresh check in between;
/// the plan is rebuilt from what is still failing. The main buttons stop before Admin and Decide;
/// "一键修复" goes on, because the user has just asked for it.
/// </summary>
public static class LaunchFlow
{
    public static string CheckSummary(PreflightOutcome outcome, bool protectionRemoved)
        => CheckSummary(outcome, protectionRemoved, isolated: false, recoveryError: null);

    public static string CheckSummary(PreflightOutcome outcome, bool protectionRemoved, bool isolated, string? recoveryError)
    {
        var blocking = outcome.Blocking.ToArray();
        string summary;
        if (blocking.Length == 0 && isolated)
        {
            var reason = string.IsNullOrWhiteSpace(recoveryError)
                ? "节点暂未通过放行核验，请稍后重试或更换线路"
                : recoveryError;
            summary = $"检查完成：保护规则正常，但仍处于隔离状态（{reason}）。";
        }
        else
        {
            summary = blocking.Length == 0 ? $"检查完成：可以启动（{outcome.Results.Count} 项）。"
                : $"检查完成：有 {blocking.Length} 项需要处理。";
        }
        return protectionRemoved ? Monitor.ProtectionWatch.RemovedNotice + " " + summary : summary;
    }
    public const int MaxRounds = 3;
    public const int MaxRepairChecks = 6;
    public static readonly TimeSpan RepairBudget = TimeSpan.FromMinutes(4);

    /// <summary>Safe to run unattended: no elevation, no dialog, nothing to judge.</summary>
    public static bool IsAutoFixable(RemedyKind kind) => kind is
        RemedyKind.StartClash or
        RemedyKind.Reprovision or
        RemedyKind.RollbackScript or
        RemedyKind.SetRuleMode or
        RemedyKind.RestoreSelection or
        // The user chose automatic switching (PLAN-v2 3.4); a candidate's exit is judged before
        // it is pinned.
        RemedyKind.Failover or
        // Only moves Claude Code onto the protected path; the old file is backed up.
        RemedyKind.PinCodeProxy or
        // Rewriting the locked policy file is strictly safer than leaving an edited one in place.
        RemedyKind.RewriteBrowserPolicies;

    private static RepairStage StageOf(Remedy r, bool scriptHandEdited) => r.Kind switch
    {
        // A hand-edited script is the user's call (it may be deliberate), so it waits for a
        // dialog instead of blocking everything behind the first stage.
        RemedyKind.Reprovision => scriptHandEdited ? RepairStage.Decide : RepairStage.Root,
        RemedyKind.RollbackScript => RepairStage.Root,
        RemedyKind.StartClash => RepairStage.Root,
        RemedyKind.SetRuleMode or RemedyKind.RestoreSelection or RemedyKind.RewriteBrowserPolicies
            or RemedyKind.PinCodeProxy => RepairStage.Quick,
        RemedyKind.Failover => RepairStage.Switch,
        RemedyKind.ArmPolicy => RepairStage.Admin,
        RemedyKind.Recheck => RepairStage.None,
        _ => RepairStage.Decide
    };

    /// <summary>
    /// The first stage with something to do. Fixes in <paramref name="skip"/> were declined or
    /// did not help this run. Reprovision restarts Clash anyway, so a separate StartClash would
    /// only restart it twice.
    /// </summary>
    public static RepairStep Next(IReadOnlyList<Remedy> offered, bool scriptHandEdited, IReadOnlySet<RemedyKind>? skip = null)
    {
        var open = offered.Where(r => skip is null || !skip.Contains(r.Kind)).ToList();
        foreach (var stage in new[] { RepairStage.Root, RepairStage.Quick, RepairStage.Switch, RepairStage.Admin, RepairStage.Decide })
        {
            // Browser paths must exist before protect discovers and covers them. Keep the
            // unattended root/quick/switch fixes ahead of optional browser installation.
            if (stage == RepairStage.Admin && open.FirstOrDefault(r => r.Kind == RemedyKind.InstallBrowser) is { } browser)
                return new(RepairStage.Decide, [browser]);
            var fixes = open.Where(r => StageOf(r, scriptHandEdited) == stage).ToList();
            if (fixes.Count == 0) continue;
            if (fixes.Any(r => r.Kind is RemedyKind.Reprovision or RemedyKind.RollbackScript && stage == RepairStage.Root))
                fixes.RemoveAll(r => r.Kind == RemedyKind.StartClash);
            return new RepairStep(stage, fixes);
        }
        return new RepairStep(RepairStage.None, Array.Empty<Remedy>());
    }

    /// <summary>生成一键修复各阶段的状态栏忙碌文案，避免全程停留在一个静态文本。</summary>
    public static string RepairProgressText(RepairStep step)
    {
        if (step.Fixes.Count == 0) return "一键修复：正在复查保护状态…";
        var primary = step.Fixes[0];
        return step.Stage switch
        {
            RepairStage.Admin => "一键修复：正在开启系统保护，请在弹出的窗口点「是」…",
            RepairStage.Decide when primary.Kind == RemedyKind.InstallBrowser => "一键修复：正在修复专用浏览器…",
            RepairStage.Decide when primary.Kind == RemedyKind.ConfirmEgress => "一键修复：等待确认新出口…",
            RepairStage.Decide => $"一键修复：正在处理「{primary.Label}」…",
            _ => $"一键修复：正在{primary.Label}…"
        };
    }

    // Shared by the launcher and fixture tests: rebuild the existing plan after every step.
    public static async Task<PreflightOutcome?> RepairAsync(GuardConfig config,
        Func<Task<PreflightOutcome?>> check, Func<Task<bool>> handEdited,
        Func<RepairStep, Task<RepairAttempt>> apply, Func<bool> cancelled, Action<string> log)
    {
        var started = DateTimeOffset.Now;
        var seen = new HashSet<string>();
        var skip = new HashSet<RemedyKind>();
        var checks = 1;
        var outcome = await check();
        while (outcome is not null && !cancelled())
        {
            var step = Next(Remediation.ForOutcome(outcome, config, skip), await handEdited(), skip);
            if (step.Stage == RepairStage.None) break;
            if (checks >= MaxRepairChecks || DateTimeOffset.Now - started > RepairBudget)
            {
                log("修复用时过长，已停下。请再点一次「一键修复」。");
                break;
            }
            if (!seen.Add(Fingerprint(outcome, step, config)))
            {
                skip.UnionWith(step.Fixes.Select(f => f.Kind));
                continue;
            }
            var attempt = await apply(step);
            if (attempt.Skip is not null) skip.UnionWith(attempt.Skip);
            // protect is a single elevation attempt per click, even if checks still fail.
            if (step.Stage == RepairStage.Admin) skip.Add(RemedyKind.ArmPolicy);
            if (attempt.Stop) break;
            outcome = await check();
            checks++;
        }
        return outcome;
    }

    /// <summary>The next unattended step, for the main buttons. Empty when only the user can go on.</summary>
    public static IReadOnlyList<Remedy> AutoFixes(IReadOnlyList<Remedy> offered, bool scriptHandEdited)
    {
        var step = Next(offered, scriptHandEdited);
        return step.Stage is RepairStage.Root or RepairStage.Quick or RepairStage.Switch ? step.Fixes : Array.Empty<Remedy>();
    }

    public static IReadOnlyList<Remedy> AutoFixes(PreflightOutcome outcome, GuardConfig config)
        => AutoFixes(Remediation.ForOutcome(outcome, config), Remediation.ScriptLooksHandEdited(config));

    /// <summary>
    /// Identifies "the same situation": same failures, same fixes, same pinned node and
    /// candidates. Seeing it twice means the fix did nothing, so the repair moves on.
    /// </summary>
    public static string Fingerprint(PreflightOutcome outcome, RepairStep step, GuardConfig config)
        => string.Join(",", outcome.Blocking.Select(b => b.Id)) + "|" +
           string.Join(",", step.Fixes.Select(f => f.Kind)) + "|" +
           config.Mihomo.PinnedEgress + "|" + config.Mihomo.CandidateEgress.Count;

    /// <summary>What to tell the user about a failure no fix could clear.</summary>
    /// <summary>
    /// What the main page's "需要处理" list shows as the item headline: the problem, not the check's
    /// name (check titles describe the expected state — "专用浏览器完好" — and read as if all is well).
    /// A few details are already plain-language and say more than a generic headline.
    /// </summary>
    public static string ProblemTitle(CheckResult r)
    {
        if (r.Detail == Preflight.RejectedDetail) return "Claude 已断网（安全）";
        if (r.Detail.StartsWith(Preflight.BrowserPolicyOutdatedDetail, StringComparison.Ordinal)) return "专用浏览器的设置需要更新（不会泄露）";
        if (r.Detail == Browser.BrowserRepair.MissingDetail) return "找不到专用浏览器";
        if (r.Detail == Preflight.PinnedUnavailableDetail) return "固定线路现在连不上";
        if (r.Detail == Preflight.AnthropicRuleMissingDetail) return "防火墙要补一条新规则（不会泄露）";
        if (r.Detail == Preflight.EgressUnconfirmedDetail) return "暂时没法确认线路的出口（不会泄露）";
        if (r.Detail == Preflight.OrdinaryAppsDnsUnconfirmedDetail) return "还没法确认其他程序连不到 Claude";
        return r.Id switch
        {
            "PF-01" => "连不上 Clash",
            "PF-02" or "PF-05" or "PF-06" or "PF-07" or "PF-08" or "PF-18" or "PF-21" or "PF-26" or "PF-28" => "Clash 里的保护设置需要更新",
            "PF-03" or "PF-04" => "Claude 的线路设置被改动",
            "PF-09" => "Windows 防火墙没有打开",
            "PF-10" => "防火墙保护不完整",
            "PF-11" => "线路不通，或出口地区与设定不符",
            "PF-12" => "防火墙没有拦住 Claude 的直接连接",
            "PF-13" => "IPv6 没有被保护",
            "PF-14" => "浏览器实时通话（WebRTC）没有被关闭",
            "PF-15" or "PF-16" or "PF-17" => "域名保护没有生效",
            "PF-19" => "Claude Code 不是原生安装",
            "PF-20" => "当前网络拦了安全的域名查询",
            "PF-22" => "Clash 不在「规则」模式",
            "PF-23" => "系统代理设置需要留意",
            "PF-24" => "专用浏览器需要修复",
            "PF-25" => "其他程序可能连到 Claude",
            "PF-27" => "Claude Code 没有走固定线路",
            "PF-29" => "电脑时区和线路所在地不一致",
            _ => r.Title
        };
    }

    public static string NextStepFor(CheckResult r, bool canRepair = false) => r.Id switch
    {
        "PF-10" when r.Detail == Browser.BrowserRepair.MissingDetail => "点「一键修复」修复专用浏览器并重新写入保护规则",
        "PF-10" or "PF-16" when canRepair => "点「一键修复」（会弹出一次 Windows 确认，请点「是」）",
        "PF-11" when r.Detail == Preflight.EgressUnconfirmedDetail => "查询出口的网站暂时不可用，过几分钟再点「重新检查」",
        "PF-11" => "所有候选都不可用时只能等网络恢复，或换一个网络后再试",
        "PF-12" => "请确认 Windows 防火墙已打开，再点「一键修复」",
        "PF-17" when r.Detail.Contains("WSL2", StringComparison.Ordinal) || r.Detail.Contains("hns", StringComparison.Ordinal) => "点「一键修复」自动切换至 [::1]:53；若本机未启用 IPv6，请在管理员终端依次执行 wsl --shutdown、net stop hns、net stop SharedAccess 后再试",
        "PF-17" when r.Detail.Contains("移动热点", StringComparison.Ordinal) || r.Detail.Contains("SharedAccess", StringComparison.Ordinal) => "先关闭 Windows「移动热点」或停止 SharedAccess 服务，再点「一键修复」",
        "PF-17" when r.Detail.Contains("自带内核未运行", StringComparison.Ordinal) => "请先查看上方自带内核启动失败原因并处理，再点「一键修复」",
        "PF-17" => "暂停或退出游戏加速器、其他代理软件后重新检查；还不行就换个网络",
        "PF-20" => "换个网络，或稍后再试",
        "PF-19" => "Claude Code 不是原生安装：按提示重新安装（不影响网页和 Desktop）",
        "PF-24" when r.Detail.Contains(Preflight.BrowserPolicyOutdatedDetail, StringComparison.Ordinal) => "先关掉专用浏览器，再点「一键修复」",
        // The main page has no "导出状态" button any more; point at what is actually there.
        _ => canRepair ? "点「一键修复」" : "点「复制求助信息」，发给帮你安装的人"
    };
}
