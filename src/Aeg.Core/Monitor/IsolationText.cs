using Aeg.Core.Checks;

namespace Aeg.Core.Monitor;

/// <summary>
/// Plain words for why Claude was isolated and how to get back (W44). The banner used to say only
/// "Claude 已被断网。处理下面的问题后，点「更多 → 重置隔离」" with nothing listed below once the recheck
/// passed; the person could not tell what had happened, and the recovery that actually works is a
/// passing recheck (GuardController.RecoverProtection), not the admin-only reset.
/// </summary>
public static class IsolationText
{
    public const string Generic = "Aegis 发现了可能让 Claude 绕过固定线路的情况";

    /// <summary>One sentence per check that can isolate at run time. No ids or jargon.</summary>
    public static string? ForRuntimeCheck(string id) => ForRuntimeCheck(id, builtin: false);

    public static string? ForRuntimeCheck(string id, bool builtin) => id switch
    {
        "RT-01" => "Claude 的线路设置被改动了",
        "RT-02" => "Claude 专用的本机入口不见了或被改动了",
        "RT-03" => "有 Claude 的连接没有走固定线路",
        "RT-04" => "Claude 有不经过固定线路、直接连外网的连接",
        "RT-05" => "防火墙里保护 Claude 的规则被删掉或关掉了",
        "RT-06" => "Claude 线路的出口变了，和确认过的不一样",
        "RT-07" => "Claude 程序的位置或文件变了",
        "RT-09" => builtin ? "自带内核停止响应了" : "代理软件（Clash）停止响应了",
        "RT-11" => "系统里拦截 Claude 网址的设置被删掉了，而且没能自动恢复",
        "RT-14" => "代理软件的域名查询设置被改成了不安全的",
        "RT-15" => "代理软件被切到了不安全的模式，而且没能自动改回",
        "RT-16" => "代理软件里拦住 Claude 直连的规则被改动了",
        "RT-17" => "专用浏览器的设置在使用中被改动了",
        "RT-18" => "Claude 程序反复没走固定线路",
        "RT-19" => "Claude 程序连到了别的代理软件，没有走固定线路",
        Accounts.AccountConsistency.CheckId => "账号记录和实际使用的线路对不上",
        "protection_removed" => "防火墙或系统里的保护规则被删掉了",
        "recovery_release_failed" => "节点未能通过放行前出口核验",
        "recovery_recheck_failed" => "放行后完整检查未通过",
        "watchdog_lost" => "Aegis 的后台检查意外停止了",
        "failover_closed" => "固定线路和备用线路当前都连不上或出口不符，已自动保持断网",
        "builtin_quarantined" => "自带内核已处于断网隔离状态",
        _ => null
    };

    /// <summary>
    /// The isolation trigger as recorded by QuarantineRunner: "RT-17", "RT-05,RT-17", "preflight:PF-12",
    /// "protection_removed", "watchdog_lost". For a check result the outcome supplies the plain title.
    /// </summary>
    public static string Reason(string? trigger, PreflightOutcome? outcome = null)
        => Reason(trigger, outcome, builtin: false);

    public static string Reason(string? trigger, PreflightOutcome? outcome, bool builtin)
    {
        if (string.IsNullOrWhiteSpace(trigger)) return Generic;
        var text = trigger.Trim();
        var fromCheck = text.StartsWith("preflight:", StringComparison.Ordinal);
        if (fromCheck) text = text["preflight:".Length..];
        var reasons = new List<string>();
        foreach (var id in text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var reason = ForRuntimeCheck(id, builtin);
            if (reason is null && outcome?.Results.FirstOrDefault(r => r.Id == id) is { } result)
            {
                // A check's own title names the expected state ("…完好") and would read as all-is-well.
                var title = LaunchFlow.ProblemTitle(result);
                if (title != result.Title) reason = title;
            }
            if (reason is not null && !reasons.Contains(reason)) reasons.Add(reason);
        }
        if (reasons.Count == 0) return fromCheck ? "检查发现 Claude 可能绕过固定线路" : Generic;
        return string.Join("；", reasons.Take(3));
    }

    /// <summary>
    /// What to do. A passing recheck lifts the isolation by itself; when problems are listed, one-click
    /// repair fixes what it can and rechecks.
    /// </summary>
    public static string Recovery(bool hasIssues, bool canRepair) =>
        !hasIssues ? "点「重新检查」，通过后会自动恢复联网"
        : canRepair ? "点「一键修复」，修好后会自动恢复联网"
        : "按下面的说明处理后点「重新检查」，通过后会自动恢复联网";

    public static string Banner(string? reason, bool hasIssues, bool canRepair) =>
        $"Claude 已被断网。原因：{reason ?? Generic}。{Recovery(hasIssues, canRepair)}。";

    /// <summary>The log line written when isolation happens.</summary>
    public static string LogLine(string reason, bool contained) => contained
        ? $"已让 Claude 断网并关闭。原因：{reason}。点「重新检查」，通过后会自动恢复联网；有问题时点「一键修复」。"
        : $"发现风险（{reason}），但没能完全断开 Claude：请手动关闭 Claude，再点「复制求助信息」。";
}
