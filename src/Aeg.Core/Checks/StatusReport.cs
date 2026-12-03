using System.Text;
using System.Text.RegularExpressions;
using Aeg.Core.Monitor;

namespace Aeg.Core.Checks;

/// <summary>
/// One-click status export: everything needed to diagnose the guard from a single paste, so the
/// user does not have to stitch screenshots together. Pure (unit-tested). Every IPv4 / IPv6 literal
/// except loopback is masked (<see cref="MaskIps"/>), so the text can be shared.
/// Node names stay: they are the user's own and needed to read the report.
/// </summary>
public static class StatusReport
{
    public sealed record Input(
        DateTimeOffset At,
        GuardConfig Config,
        GuardState State,
        string StateText,
        PreflightOutcome? Preflight,
        MonitorReport? Monitor,
        bool? SystemProxyOn,
        IReadOnlyList<string> RecentLog,
        string? OtherAppsRoute = null,
        TrafficSnapshot? Traffic = null,
        IReadOnlyList<string>? RecentAudit = null);

    /// <summary>
    /// Masks every IPv4 and IPv6 literal as "&lt;ip&gt;" except 127.0.0.1 and ::1, exactly like the help
    /// text (W43 D7). The old "a.b.*.*" form kept the provider's network prefix, which is enough to
    /// tell which line someone uses.
    /// </summary>
    public static string MaskIps(string text) => Install.HelpInfo.ScrubIps(text);

    public static string Build(Input i)
    {
        var sb = new StringBuilder();
        var cfg = i.Config;
        var p = i.Preflight;

        sb.AppendLine("AI Egress Guard 状态报告");
        sb.AppendLine($"时间：{i.At:yyyy-MM-dd HH:mm:ss zzz}");
        sb.AppendLine($"状态：{i.StateText}（{i.State}）");
        if (cfg.Clash.Mode == "builtin")
        {
            sb.AppendLine("内核：builtin；DNS：" + cfg.Dns.MihomoDnsListen);
            sb.AppendLine(cfg.ProtectionIncomplete ? "布防：保护未完成，禁止启动" : "布防：已完成");
            sb.AppendLine("保护范围：受管入口；外部代理由原软件管理");
        }
        sb.AppendLine($"固定节点：{cfg.Mihomo.PinnedEgress}" + (string.IsNullOrEmpty(p?.EgressSummary) ? "（出口未核验）" : $"  ·  {p!.EgressSummary}"));
        if (cfg.Mihomo.CandidateEgress.Count > 0)
            sb.AppendLine("候选顺序：" + string.Join(" → ", cfg.Mihomo.CandidateEgress));
        sb.AppendLine("出口判定：" + (cfg.Egress.AllowedAsns.Count > 0
            ? $"运营商 {string.Join(",", cfg.Egress.AllowedAsns)}" + (cfg.Egress.AllowedCountries.Count > 0 ? $"，国家 {string.Join(",", cfg.Egress.AllowedCountries)}" : "")
            : "每节点已确认 IP"));
        if (cfg.Clash.Mode != "builtin")
        {
            sb.AppendLine($"系统代理：{(i.SystemProxyOn is null ? "未知" : i.SystemProxyOn.Value ? "开" : "关")}");
            if (i.OtherAppsRoute is not null) sb.AppendLine($"其他应用：{i.OtherAppsRoute}");
        }
        sb.AppendLine($"控制器：{p?.MihomoVersion ?? "—"}" + (p?.ControllerError is { } ce ? $"（{ce}）" : ""));
        sb.AppendLine();

        sb.AppendLine("== 启动前检查 ==");
        if (p is null)
        {
            sb.AppendLine("（还没有检查结果）");
        }
        else
        {
            var blocking = p.Blocking.Select(b => b.Id).ToList();
            sb.AppendLine(blocking.Count == 0
                ? $"结论：可以启动（{p.Results.Count} 项）"
                : $"结论：有 {blocking.Count} 项需要处理（{string.Join(",", blocking)}）");
            foreach (var r in p.Results)
                sb.AppendLine($"{r.Status,-10} {r.Id}  {r.Title}：{r.Detail}");

            var fixes = Remediation.ForOutcome(p, cfg);
            if (fixes.Count > 0)
                sb.AppendLine("建议修复：" + string.Join("、", fixes.Select(f => f.Label + (f.NeedsAdmin ? "（需管理员）" : ""))));
        }
        sb.AppendLine();

        sb.AppendLine("== 运行时监控 ==");
        if (i.Monitor is null)
        {
            sb.AppendLine("（未开启）");
        }
        else
        {
            var m = i.Monitor;
            sb.AppendLine($"状态：{m.State}" + (m.DegradedSince is { } ds ? $"，降级自 {ds:HH:mm:ss}" : "") +
                          (m.LastCleanAt is { } lc ? $"，最后一次全部正常 {lc:HH:mm:ss}" : ""));
            foreach (var inv in m.Invariants)
                sb.AppendLine($"{(inv.Ok ? "OK" : inv.IsViolation ? "违规" : "无法确认"),-6} {inv.Id}  {inv.Detail}");
            if (m.LastFailover is { } f)
                sb.AppendLine($"最近一次自动切换：{(f.Switched ? "已切到 " + f.NewNode : "未切换")}，{f.Detail}");
            if (m.LastQuarantine is { } q)
                sb.AppendLine($"最近一次隔离：触发 {q.Trigger}，{(q.Contained ? "已切断（保护组拒绝且进程已结束）" : "未完全切断：" + q.ContainmentReason)}");
        }
        sb.AppendLine();

        sb.AppendLine("== 流量观察 ==");
        if (i.Traffic is { } traffic)
        {
            sb.AppendLine("控制器：" + (traffic.ControllerLost ? "失联" : "已连接"));
            sb.AppendLine("日志流：" + (traffic.LogStreamUp ? "已连接" : "未连接"));
            sb.AppendLine($"违规次数：{traffic.Violations}，关闭失败次数：{traffic.CloseFailures}");
            sb.AppendLine("本次新主机：" + string.Join("、", traffic.NewHosts));
            foreach (var owner in new[] { "claude", "unknown", "other", "guard" })
            {
                sb.AppendLine(owner + "：");
                foreach (var host in traffic.RecentHosts.Where(h => (h.Owner ?? "unknown") == owner).Take(30))
                    sb.AppendLine($"  {host.Host} [{host.Inbound}] {host.Count} 次");
            }
            sb.AppendLine("非 Claude 程序在用保护端口：" + string.Join("、", traffic.PortUsers ?? Array.Empty<string>()));
        }
        else sb.AppendLine("（未开启）");
        sb.AppendLine();

        sb.AppendLine("== 最近模式切换与连接拦截（最多 20 条）==");
        foreach (var entry in i.RecentAudit ?? Array.Empty<string>()) sb.AppendLine(entry);

        sb.AppendLine($"== 最近日志（{i.RecentLog.Count} 行）==");
        foreach (var line in i.RecentLog) sb.AppendLine(line);

        return MaskIps(sb.ToString());
    }
}
