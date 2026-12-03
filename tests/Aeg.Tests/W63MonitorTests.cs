using System.Text.Json;
using Aeg.Core.Apps;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;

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
    }
}
