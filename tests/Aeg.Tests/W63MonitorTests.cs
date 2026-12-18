using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;
using Aeg.Core.Quarantine;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW63Monitor()
    {
        var t0 = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero);
        var failedAt = t0.AddSeconds(5);
        ResolvedApp[] apps = [new() { Id = "code", Kind = "claude-code", Executables = [@"C:\fixtures\claude.exe"] }];
        var desktopUpdate = new DesktopUpdateSession();
        var report = new MonitorReport { State = GuardState.Running, LastCleanAt = t0 };

        MonitorRunner.TickFindings Capture(string json, bool hasPaths = true)
        {
            using var facts = JsonDocument.Parse(json);
            report.Invariants.Clear();
            var findings = new MonitorRunner.TickFindings(report);
            findings.CheckFirewall(facts.RootElement, hasPaths ? apps : [], desktopUpdate);
            return findings;
        }

        // 规则读取失败、无明确外联：保留上次可靠检查时间，不误隔离。
        var inconclusive = Capture("""
            {"firewallReadOk":false,"aegRuleCount":0,"protectedPidCount":1,"protectedConnections":[{"loopback":true},{}]}
            """);
        Check("W63 firewall read failure degrades without refreshing LastCleanAt",
            inconclusive.TryCompleteWithoutQuarantine(failedAt)
            && report.State == GuardState.Degraded && report.DegradedSince == failedAt && report.LastCleanAt == t0
            && report.Invariants is [{ Id: "RT-04", Ok: false, IsViolation: false }, { Id: "RT-05", Ok: false, IsViolation: false }]);

        // 规则查询失败不能覆盖独立观察到的非回环连接，仍走隔离分支。
        var external = Capture("""
            {"firewallReadOk":false,"aegRuleCount":0,"protectedPidCount":1,
             "protectedConnections":[{"loopback":false,"family":"v6"}]}
            """);
        Check("W63 external connection requires quarantine despite rule read failure",
            !external.TryCompleteWithoutQuarantine(t0.AddSeconds(10))
            && external.Violations.SequenceEqual(["RT-04"]) && report.LastCleanAt == t0);

        // 真正读到零条规则仍是违规；无受保护路径时 RT-04 本身仍不报告连接违规。
        const string confirmedMissing = """{"firewallReadOk":true,"aegRuleCount":0,"protectedPidCount":0}""";
        var missing = Capture(confirmedMissing);
        var noPaths = Capture(confirmedMissing, hasPaths: false);
        Check("W63 confirmed missing rules retain violation and no-path semantics",
            missing.Violations.SequenceEqual(["RT-04", "RT-05"]) && noPaths.Violations.SequenceEqual(["RT-05"]));

        var rules = FirewallPolicy.BuildArmed(apps);
        var healthy = Capture(JsonSerializer.Serialize(new
        {
            firewallReadOk = true,
            aegRuleCount = rules.Count,
            aegRuleNames = rules.Select(r => r.Name),
            protectedPidCount = 1,
            protectedConnections = new[] { new { loopback = true, family = "v4" } }
        }));
        var recoveredAt = t0.AddSeconds(20);
        Check("W63 verified firewall observation clears degraded state and records clean time",
            healthy.TryCompleteWithoutQuarantine(recoveredAt)
            && report.State == GuardState.Running && report.DegradedSince is null && report.LastCleanAt == recoveredAt);

        // Bug 2a + 2b：内置模式切线失败回滚也必须重连控制器管道；若回滚落入受控闭门态则立即同步隔离收口，不误判 RT-01。
        var builtinCfg = Bootstrap.CreateBuiltinDraft(Path.Combine(Path.GetTempPath(), "aeg-bug2-" + Guid.NewGuid().ToString("N") + ".json"));
        builtinCfg.Mihomo.PinnedEgress = "node-a";
        builtinCfg.Mihomo.CandidateEgress = ["node-a", "node-b"];
        var audit = new AuditLog(memoryOnly: true);
        var vet = new VetResult("node-b", "", [new CandidateProbe("node-b", 42, "允许")]);

        using var rollbackRunner = new MonitorRunner(builtinCfg, [], audit);
        var rollbackReconnects = 0;
        var rollbackQuarantines = 0;
        rollbackRunner.SwitchFailoverOverride = (_, _, _, _, _) => new FailoverResult(false, false, null, "已回滚", []);
        rollbackRunner.ConnectControllerOverride = () => { rollbackReconnects++; return true; };
        rollbackRunner.IsBuiltinQuarantinedOverride = _ => false;
        rollbackRunner.QuarantineOverride = trigger => { rollbackQuarantines++; return new QuarantineReport { Trigger = trigger, Contained = true }; };
        var rollbackClosed = rollbackRunner.FinishFailover(vet, "node-a");
        Check("Bug2a failover rollback reconnects controller pipe and preserves failure report",
            !rollbackClosed && rollbackReconnects == 1 && rollbackQuarantines == 0
            && rollbackRunner.Report.FailoverAttempts == 1
            && rollbackRunner.Report.LastFailover is { Switched: false, Detail: "已回滚" });

        using var closedRunner = new MonitorRunner(builtinCfg, [], audit);
        var closedReconnects = 0;
        string? closedTrigger = null;
        closedRunner.SwitchFailoverOverride = (_, _, _, _, _) => new FailoverResult(false, false, null, "已回滚并切换受控闭门断网态", []);
        closedRunner.ConnectControllerOverride = () => { closedReconnects++; return true; };
        closedRunner.IsBuiltinQuarantinedOverride = _ => true;
        closedRunner.QuarantineOverride = trigger => { closedTrigger = trigger; return new QuarantineReport { Trigger = trigger, Contained = true }; };
        var enteredClosed = closedRunner.FinishFailover(vet, "node-a");
        var closedReason = IsolationText.Reason(closedTrigger, null, builtin: true);
        Check("Bug2b failover rollback into builtin closed state isolates with real reason instead of RT-01",
            enteredClosed && closedReconnects == 1
            && closedRunner.Report.State == GuardState.Quarantined
            && closedTrigger == MonitorRunner.FailoverClosedTrigger
            && !closedReason.Contains("被改动", StringComparison.Ordinal)
            && closedReason.Contains("断网", StringComparison.Ordinal));

        // Bug 3 控制器：隔离态禁止开监控；Preflighting/Quarantined 跳过监控轮次；运行态下内置闭门自动同步收敛至 Quarantined（非 RT-01）；
        // 同时保留正常运行时外部误改 REJECT 的 RT-01 检测；预检结束绝不用陈旧 alreadyQuarantined 将 Quarantined/Quarantining 覆写回 Blocked/Ready。
        using var controller = new GuardController(builtinCfg, audit);
        using var dummyMonitor = new MonitorRunner(builtinCfg, [], audit);
        var controlledQuarantines = 0;
        string? controlledTrigger = null;
        dummyMonitor.QuarantineOverride = trigger =>
        {
            controlledQuarantines++;
            controlledTrigger = trigger;
            return new QuarantineReport { Trigger = trigger, Contained = true };
        };
        controller.AttachMonitorForTest(dummyMonitor);
        controller.IsBuiltinQuarantinedOverride = _ => false;
        controller.SetStateForTest(GuardState.Quarantined);
        var startWhenQuarantined = controller.StartMonitoring();
        var tickWhileQuarantined = controller.Tick();
        controller.SetStateForTest(GuardState.Preflighting);
        controller.IsBuiltinQuarantinedOverride = _ => true;
        var tickWhilePreflighting = controller.Tick();
        controller.SetStateForTest(GuardState.Running);
        var startWhenClosed = controller.StartMonitoring();
        var tickWhileRunningClosed = controller.Tick();
        controller.AttachMonitorForTest(null);
        var externalTamper = MonitorRunner.EvaluateGroup(
            new GroupSnapshot([ClashProvisioner.PinnedGroupName, "REJECT"], "REJECT"),
            new GroupSnapshot(["node-a"], "node-a"),
            "node-a", "REJECT");
        var keepQuarantined = GuardController.ResolvePreflightEndState(
            GuardState.Quarantined, alreadyQuarantined: false, preflightQuarantined: false,
            protectionRemoved: false, hostQuarantined: false, blocksLaunch: true);
        var keepQuarantining = GuardController.ResolvePreflightEndState(
            GuardState.Quarantining, alreadyQuarantined: false, preflightQuarantined: false,
            protectionRemoved: false, hostQuarantined: false, blocksLaunch: false);
        var hostClosedBecomesQuarantined = GuardController.ResolvePreflightEndState(
            GuardState.Preflighting, alreadyQuarantined: false, preflightQuarantined: false,
            protectionRemoved: false, hostQuarantined: true, blocksLaunch: false);
        var normalBlocked = GuardController.ResolvePreflightEndState(
            GuardState.Preflighting, alreadyQuarantined: false, preflightQuarantined: false,
            protectionRemoved: false, hostQuarantined: false, blocksLaunch: true);
        Check("Bug3 GuardController blocks quarantined monitor start, converges closed running ticks, skips preflight, and never overwrites Quarantined",
            !startWhenQuarantined && !startWhenClosed
            && tickWhileQuarantined == GuardState.Quarantined
            && tickWhilePreflighting == GuardState.Preflighting
            && tickWhileRunningClosed == GuardState.Quarantined
            && controlledQuarantines == 1 && controlledTrigger == MonitorRunner.BuiltinQuarantinedTrigger
            && controller.IsolationReason == IsolationText.Reason(MonitorRunner.BuiltinQuarantinedTrigger, null, builtin: true)
            && !GuardController.ShouldSkipTickRound(GuardState.Running)
            && GuardController.ShouldSkipTickRound(GuardState.Preflighting)
            && externalTamper is { Id: "RT-01", IsViolation: true }
            && keepQuarantined == GuardState.Quarantined
            && keepQuarantining == GuardState.Quarantining
            && hostClosedBecomesQuarantined == GuardState.Quarantined
            && normalBlocked == GuardState.Blocked);

        // Bug 3 启动器会话：SetMonitor(true) 在隔离/闭门态禁止开启持续检查并提示恢复；MonitorTick 在 _busy 时跳过避免与预检并发。
        var sessionSrc = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "GuardSession.cs"), Encoding.UTF8);
        var setMonitorIdx = sessionSrc.IndexOf("public void SetMonitor(bool on)", StringComparison.Ordinal);
        var monitorTickIdx = sessionSrc.IndexOf("private void MonitorTick()", StringComparison.Ordinal);
        var setMonitorBody = setMonitorIdx >= 0 && monitorTickIdx > setMonitorIdx ? sessionSrc[setMonitorIdx..monitorTickIdx] : "";
        var monitorTickBody = monitorTickIdx >= 0 ? sessionSrc[monitorTickIdx..Math.Min(sessionSrc.Length, monitorTickIdx + 400)] : "";
        Check("Bug3 GuardSession blocks SetMonitor in quarantine and skips MonitorTick while busy",
            setMonitorBody.Contains("GuardState.Quarantined or GuardState.Quarantining", StringComparison.Ordinal)
            && setMonitorBody.Contains("ClashHost.IsQuarantined(_config)", StringComparison.Ordinal)
            && setMonitorBody.Contains("重新检查", StringComparison.Ordinal)
            && setMonitorBody.Contains("一键修复", StringComparison.Ordinal)
            && monitorTickBody.Contains("_monitorBusy || _busy", StringComparison.Ordinal));
    }
}
