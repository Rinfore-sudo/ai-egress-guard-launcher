using System.Diagnostics;
using System.Text.Json;
using Aeg.Core.Apps;
using Aeg.Core.Mihomo;
using Aeg.Core.Policy;
using Aeg.Core.Win;
using Aeg.Core.Clash;

namespace Aeg.Core.Quarantine;

public sealed record QuarantineStep(string Name, bool Ok, string Detail, long ElapsedMs);

public sealed class QuarantineReport
{
    public string Trigger { get; init; } = "";
    public DateTimeOffset StartedAt { get; init; }
    public DateTimeOffset FinishedAt { get; set; }
    public List<QuarantineStep> Steps { get; } = new();
    /// <summary>Seconds between the last clean RT pass and the block rule landing.</summary>
    public double ExposureWindowSec { get; set; } = -1;
    public bool Contained { get; set; }
    public string ContainmentReason { get; set; } = "";
}

public interface IQuarantineActions
{
    bool SelectReject();
    bool IsReject();
    bool StopProcesses();
    bool NoProcesses();
    int CloseConnections();
    bool IsElevated { get; }
    PolicyResult ApplyFirewall();
}

/// <summary>
/// Windows 防火墙不过滤回环；保护组 REJECT 阻断新连接，结束进程可靠切断已有连接（2026-11-07 实测）。
/// </summary>
public static class QuarantineRunner
{
    public static QuarantineReport Execute(
        GuardConfig config,
        List<ResolvedApp> apps,
        MihomoClient? mihomo,
        string trigger,
        AuditLog? audit = null,
        DateTimeOffset? lastCleanAt = null)
        => ExecuteWithActions(new RealActions(config, apps, mihomo), trigger, audit, lastCleanAt);

    public static QuarantineReport ExecuteWithActions(IQuarantineActions actions, string trigger, AuditLog? audit = null, DateTimeOffset? lastCleanAt = null)
    {
        var report = new QuarantineReport { Trigger = trigger, StartedAt = DateTimeOffset.Now };
        audit?.Write("quarantine_start", new { trigger });
        var sw = Stopwatch.StartNew();
        bool Safe(Func<bool> action) { try { return action(); } catch { return false; } }
        var rejected = Safe(actions.SelectReject) && Safe(actions.IsReject);
        report.Steps.Add(new("select_reject", rejected,
            rejected ? "保护组已切到 REJECT 并读回" : "保护组未能切到 REJECT 或读回失败",
            sw.ElapsedMilliseconds));
        sw.Restart();
        var stopped = Safe(actions.StopProcesses);
        report.Steps.Add(new("stop_processes", stopped, stopped ? "受保护进程已结束" : "受保护进程未能全部结束", sw.ElapsedMilliseconds));
        sw.Restart();
        int closed; try { closed = actions.CloseConnections(); } catch { closed = -1; }
        report.Steps.Add(new("close_connections", closed >= 0,
            closed >= 0 ? $"closed {closed} connections" : "connection list unavailable",
            sw.ElapsedMilliseconds));
        sw.Restart();
        if (actions.IsElevated)
        {
            PolicyResult? block = null; try { block = actions.ApplyFirewall(); } catch { }
            report.Steps.Add(new("firewall", block?.Ok == true, block?.Detail ?? "防火墙写入失败", sw.ElapsedMilliseconds));
        }
        else report.Steps.Add(new("firewall", true, "跳过（非管理员）", sw.ElapsedMilliseconds));
        sw.Restart();
        var groupReject = Safe(actions.IsReject);
        var clean = Safe(actions.NoProcesses);
        report.Contained = groupReject && clean;
        report.ContainmentReason = report.Contained ? "保护组拒绝且进程已结束" : string.Join("；", new[] { groupReject ? null : "保护组未确认拒绝", clean ? null : "受保护进程仍在运行" }.Where(x => x is not null));
        report.Steps.Add(new("verify_contained", report.Contained, report.ContainmentReason, sw.ElapsedMilliseconds));
        report.ExposureWindowSec = lastCleanAt is null ? -1 : Math.Max(0, (DateTimeOffset.Now - lastCleanAt.Value).TotalSeconds);
        report.FinishedAt = DateTimeOffset.Now;
        audit?.Write("quarantine_done", new
        {
            trigger,
            steps = report.Steps.Count,
            contained = report.Contained,
            durationMs = (report.FinishedAt - report.StartedAt).TotalMilliseconds
        });

        return report;
    }

    private sealed class RealActions(GuardConfig config, List<ResolvedApp> apps, MihomoClient? mihomo) : IQuarantineActions
    {
        public bool SelectReject()
        {
            // W54 P0-3: 紧急隔离不能在后台测速/换线占锁时苦等 60 秒 ChangeLock；使用短超时（1.5 秒）快速写隔离标记与切 REJECT，
            // 若短超时内拿不到锁仍直接下发 REJECT 切回拒绝，确保第一时间进入 StopProcesses 与 ApplyFirewall。
            if (config.Clash.Mode == "builtin") CoreHost.TrySetQuarantinedFast(config, true, 1500);
            else { try { ClashHost.SetQuarantined(config, true); } catch { } }
            if (mihomo is null) return false;
            using var held = ChangeLock.TryEnter(config, 1500);
            var selected = mihomo.SelectProxy(config.Mihomo.ProtectedGroup, config.Mihomo.RejectName);
            if (selected && held is not null)
                ClashHost.For(config).PersistSelection((config.Mihomo.ProtectedGroup, config.Mihomo.RejectName));
            return selected;
        }
        public bool IsReject() => mihomo?.GetGroupNow(config.Mihomo.ProtectedGroup) == config.Mihomo.RejectName;
        public bool StopProcesses() => StopProtectedProcesses(apps, config.Quarantine.GracefulStopTimeoutSec);
        public bool NoProcesses() => apps.SelectMany(a => a.Executables).SelectMany(FindProcessesByPath).Count() == 0;
        public int CloseConnections() => CloseProtectedConnections(config, mihomo);
        public bool IsElevated => AdminCheck.IsElevated();
        public PolicyResult ApplyFirewall() => FirewallPolicy.Apply(FirewallPolicy.BuildQuarantine(apps));
    }

    private static int CloseProtectedConnections(GuardConfig config, MihomoClient? mihomo)
    {
        if (mihomo is null) return -1;
        try
        {
            using var doc = mihomo.GetConnections();

            var closed = 0;
            foreach (var conn in MihomoClient.ReadConnections(doc.RootElement))
            {
                // A protected connection is one that entered through the protected listener, or
                // whose chain terminals at the protected group (leaf-first ordering).
                var metadata = conn.TryGetProperty("metadata", out var m) ? m : default;
                var inboundName = metadata.ValueKind == JsonValueKind.Object && metadata.TryGetProperty("inboundName", out var iname)
                    ? iname.GetString() ?? "" : "";
                var isProtected = inboundName.Equals(config.Mihomo.ProtectedListener.Name, StringComparison.OrdinalIgnoreCase);

                if (!isProtected && conn.TryGetProperty("chains", out var chains) && chains.ValueKind == JsonValueKind.Array)
                {
                    var chainList = chains.EnumerateArray().Select(c => c.GetString() ?? "").Where(s => s.Length > 0).ToList();
                    isProtected = chainList.Count > 0
                        && chainList[^1].Equals(config.Mihomo.ProtectedGroup, StringComparison.Ordinal);
                }

                if (!isProtected) continue;
                if (conn.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String)
                {
                    if (mihomo.CloseConnection(id.GetString()!)) closed++;
                }
            }
            return closed;
        }
        catch { return -1; }
    }

    public static bool StopProtectedProcesses(List<ResolvedApp> apps, int graceSeconds)
    {
        var targets = apps.SelectMany(a => a.Executables)
            .SelectMany(FindProcessesByPath)
            .DistinctBy(p => p.Id)
            .ToList();

        if (targets.Count == 0) return true;

        foreach (var p in targets)
        {
            try { p.CloseMainWindow(); } catch { }
        }

        var deadline = DateTime.UtcNow.AddSeconds(10);
        var gracefulDeadline = DateTime.UtcNow.AddSeconds(Math.Clamp(graceSeconds, 0, 7));
        while (DateTime.UtcNow < gracefulDeadline)
        {
            if (targets.All(t => t.HasExited)) return true;
            Thread.Sleep(500);
        }

        foreach (var p in targets.Where(t => !t.HasExited))
        {
            try { p.Kill(entireProcessTree: true); } catch { }
        }

        while (DateTime.UtcNow < deadline)
        {
            if (apps.SelectMany(a => a.Executables).SelectMany(FindProcessesByPath).Count() == 0) return true;
            Thread.Sleep(200);
        }
        return apps.SelectMany(a => a.Executables).SelectMany(FindProcessesByPath).Count() == 0;
    }

    public static List<Process> FindProcessesByPath(string path)
    {
        var result = new List<Process>();
        try
        {
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.MainModule?.FileName?.Equals(path, StringComparison.OrdinalIgnoreCase) == true)
                        result.Add(p);
                }
                catch { /* access denied for some processes */ }
            }
        }
        catch { }
        return result;
    }
}
