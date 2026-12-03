using System.Text;
using System.Text.Json;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;

namespace Aeg.Core.Clash;

public sealed record HostRouteApplyResult(
    bool Ok,
    bool AllEffective,
    int PendingCloseCount,
    string Code,
    string Detail,
    IReadOnlyList<HostRouteRule> ActiveRoutes);

/// <summary>
/// B8 精确主机改道提交服务：校验主机与动作 -> 暂存候选 -> 维护窗口内原子应用/读回校验 -> 失败回滚 -> 按 7901 + 精确主机关闭存量连接。
/// </summary>
public static class HostRouteService
{
    public static HostRouteApplyResult Apply(GuardConfig config, string rawHost, string action, NewHostsSnapshot? snapshot = null)
    {
        if (!HostRoutePolicy.NormalizeHost(rawHost, out var host))
            return Fail(config, "invalid-host", "该记录没有合法域名，不能改道");

        var normalizedAction = action?.Trim().ToLowerInvariant() ?? "";
        if (!HostRoutePolicy.IsValidAction(normalizedAction))
            return Fail(config, "invalid-action", normalizedAction == HostRoutePolicy.ActionTools
                ? "「走开发工具线路」已取消，只能选「走 Claude 线路」或「拒绝」"
                : "策略值无效，只能选「走 Claude 线路」或「拒绝」");

        if (normalizedAction != HostRoutePolicy.ActionClaude && !HostRoutePolicy.CanOverride(config, host, out _, out var denyReason))
            return Fail(config, "protected-host", denyReason);

        // 允许撤回为 claude；若改为 tools/reject，必须具备从 7901 取得的精确观察证据
        if (normalizedAction != HostRoutePolicy.ActionClaude)
        {
            // No live observation (traffic watch not running) means no 7901 evidence: refuse, don't skip the check.
            if (snapshot is null)
                return Fail(config, "no-7901-evidence", "这个网址还没被实际看到，暂时不能改");
            var entry = snapshot.Entries.FirstOrDefault(e => e.Host.Equals(host, StringComparison.OrdinalIgnoreCase));
            var hasVerified7901 = entry is not null
                && entry.Inbound.Equals(config.Mihomo.ProtectedListener.Name, StringComparison.OrdinalIgnoreCase)
                && (entry.SnapshotCount > 0 || entry.Evidence == "snapshot" || entry.Evidence == "log");
            if (!hasVerified7901)
                return Fail(config, "no-7901-evidence", "这个网址还没被实际看到，暂时不能改");
        }

        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null)
            return Fail(config, "lock-busy", "配置文件正被其他操作占用，请稍后重试");

        var disk = GuardConfig.Load(config.Path);
        var candidateRoutes = BuildCandidateRoutes(disk.Traffic.HostRoutes, host, normalizedAction);
        config.Traffic.HostRoutes = disk.Traffic.HostRoutes.ToList();

        using var maintenance = MaintenanceWindow.Begin("b8 host route", 90);

        if (disk.Clash.Mode == "builtin")
        {
            var txResult = new BuiltinTransaction().Apply(config, null, null, overwriteTampered: true, hostRoutes: candidateRoutes);
            if (!txResult.Ok)
            {
                if (txResult.Code == "rollback-failed")
                {
                    maintenance.Dispose();
                    held.Dispose(); // the core owner's IPC thread must be able to take ChangeLock to stop (same as GuardController)
                    ClashHost.EnforceQuarantine(config);
                    return Fail(config, "rollback-failed", "策略应用及回滚均失败，已强行隔离/停止保护内核以防止泄露");
                }
                return Fail(config, txResult.Code, "规则校验或应用失败，已恢复原策略：" + txResult.Detail);
            }
        }
        else
        {
            var vergeResult = ApplyVergeWithRollback(config, disk, candidateRoutes);
            if (!vergeResult.Ok) return vergeResult;
        }

        var (remaining, closeFailed) = CloseMatchingProtectedConnections(config, host);
        if (closeFailed || remaining > 0)
        {
            var count = Math.Max(1, remaining);
            return new HostRouteApplyResult(
                Ok: true,
                AllEffective: false,
                PendingCloseCount: count,
                Code: "pending-close",
                Detail: $"已生效；还有 {count} 条旧连接，Claude 重新连接后按新设置走",
                ActiveRoutes: config.Traffic.HostRoutes);
        }

        return new HostRouteApplyResult(
            Ok: true,
            AllEffective: true,
            PendingCloseCount: 0,
            Code: "applied",
            Detail: "已应用并全部生效",
            ActiveRoutes: config.Traffic.HostRoutes);
    }

    public static List<HostRouteRule> BuildCandidateRoutes(IEnumerable<HostRouteRule> current, string normalizedHost, string action)
    {
        var list = current
            .Where(r => !(HostRoutePolicy.NormalizeHost(r.Host, out var h) && h.Equals(normalizedHost, StringComparison.OrdinalIgnoreCase)))
            .Select(r => new HostRouteRule { Host = r.Host, Action = r.Action, UpdatedAt = r.UpdatedAt })
            .ToList();
        if (action != HostRoutePolicy.ActionClaude)
        {
            list.Add(new HostRouteRule
            {
                Host = normalizedHost,
                Action = action,
                UpdatedAt = DateTimeOffset.UtcNow
            });
        }
        return list;
    }

    private static HostRouteApplyResult ApplyVergeWithRollback(GuardConfig liveConfig, GuardConfig disk, List<HostRouteRule> candidateRoutes)
    {
        var candidate = JsonSerializer.Deserialize<GuardConfig>(JsonSerializer.Serialize(disk, GuardConfig.JsonOptions), GuardConfig.JsonOptions)!;
        candidate.Path = disk.Path;
        candidate.Traffic.HostRoutes = candidateRoutes;

        var scriptPath = ClashProvisioner.ResolveScriptPath(candidate);
        string? backupScript = scriptPath is not null && File.Exists(scriptPath) ? File.ReadAllText(scriptPath, Encoding.UTF8) : null;

        try
        {
            var write = ClashProvisioner.WriteScript(candidate, overwriteTampered: true);
            if (!write.Ok)
                return Fail(liveConfig, "write-failed", "增强脚本写入失败，已保留原策略：" + write.Detail);

            var host = ClashHost.For(candidate);
            var restart = host.Restart(30, expectProtected: true);
            if (!restart.Ok || !VerifyVergeRuntime(candidate))
            {
                return TryRollbackVerge(liveConfig, disk, scriptPath, backupScript, "策略应用或读回校验失败");
            }

            GuardConfigStore.SetTrafficHostRoutes(liveConfig, candidateRoutes);
            ScriptRecovery.SaveLastGood(liveConfig);
            return new HostRouteApplyResult(true, true, 0, "verified", "已写入并验证", liveConfig.Traffic.HostRoutes);
        }
        catch (Exception ex)
        {
            return TryRollbackVerge(liveConfig, disk, scriptPath, backupScript, "应用异常：" + ex.Message);
        }
    }

    private static bool VerifyVergeRuntime(GuardConfig candidate)
    {
        try
        {
            using var client = MihomoClient.FromConfig(candidate);
            var rules = client.GetRules();
            if (!ClaudeRejectRules.TryStripManagedPrefix(candidate, rules, out var effective, out _))
                return false;
            if (!ClaudeRejectRules.Evaluate(effective, candidate.Dns.BlockedDomains(), candidate.Mihomo.RejectName, out _))
                return false;
            if (!ClaudeRejectRules.EvaluateProcessRules(effective, BuiltinConfig.ProcessPatterns(candidate), candidate.Mihomo.RejectName, out _))
                return false;
            if (!ClaudeRejectRules.EvaluateCidrRejectRules(effective, candidate.Dns.EffectiveBlockedCidrs(), candidate.Mihomo.RejectName, out _))
                return false;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static HostRouteApplyResult TryRollbackVerge(GuardConfig liveConfig, GuardConfig oldConfig, string? scriptPath, string? backupScript, string reason)
    {
        try
        {
            if (scriptPath is not null && backupScript is not null)
                File.WriteAllText(scriptPath, backupScript, new UTF8Encoding(false));
            else
                ClashHost.For(oldConfig).Rollback();

            var restart = ClashHost.For(oldConfig).Restart(30, expectProtected: true);
            if (restart.Ok && VerifyVergeRuntime(oldConfig))
            {
                liveConfig.Traffic.HostRoutes = oldConfig.Traffic.HostRoutes.ToList();
                return Fail(liveConfig, "rolled-back", reason + "，已恢复旧策略与运行配置");
            }
        }
        catch { }

        // 回滚同样失败：将 7901 保护组切至 REJECT，避免策略失控放行。
        // 故意不写回 Verge 设置：这是兜底断网，Verge 重启后恢复的是固定线路（不是直连），不会泄露；下一次检查会报出来。
        try
        {
            using var client = MihomoClient.FromConfig(oldConfig);
            client.SelectProxy(oldConfig.Mihomo.ProtectedGroup, oldConfig.Mihomo.RejectName);
        }
        catch { }
        return Fail(liveConfig, "rollback-failed", reason + "，而且没能恢复旧设置，已让 Claude 断网（安全）。请点「一键修复」");
    }

    public static (int Remaining, bool QueryOrCloseFailed) CloseMatchingProtectedConnections(GuardConfig config, string normalizedHost)
    {
        try
        {
            using var client = MihomoClient.FromConfig(config);
            return CloseMatchingProtectedConnections(
                config,
                normalizedHost,
                () =>
                {
                    using var doc = client.GetConnections();
                    return TrafficWatch.ParseConnections(doc.RootElement);
                },
                id => client.CloseConnection(id));
        }
        catch
        {
            return (0, true);
        }
    }

    /// <summary>纯可测连接关闭逻辑：只关闭来自 7901 且主机名精确匹配的连接，再读回核对是否仍有存量连接。</summary>
    public static (int Remaining, bool CloseError) CloseMatchingProtectedConnections(
        GuardConfig config,
        string normalizedHost,
        Func<IReadOnlyList<TrafficConn>> readConnections,
        Func<string, bool> closeConnection)
    {
        if (!HostRoutePolicy.NormalizeHost(normalizedHost, out var target))
            return (0, false);

        bool Matches(TrafficConn c) =>
            c.Inbound.Equals(config.Mihomo.ProtectedListener.Name, StringComparison.OrdinalIgnoreCase)
            && HostRoutePolicy.NormalizeHost(c.Host, out var h)
            && h.Equals(target, StringComparison.OrdinalIgnoreCase);

        var targets = readConnections().Where(Matches).ToList();
        if (targets.Count == 0) return (0, false);

        var anyCloseFail = false;
        foreach (var conn in targets)
        {
            if (string.IsNullOrEmpty(conn.Id)) continue;
            if (!closeConnection(conn.Id)) anyCloseFail = true;
        }

        var after = readConnections().Count(Matches);
        return (after, anyCloseFail);
    }

    private static HostRouteApplyResult Fail(GuardConfig config, string code, string detail)
        => new(false, false, 0, code, detail, config.Traffic.HostRoutes);
}
