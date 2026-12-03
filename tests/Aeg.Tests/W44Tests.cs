using System.Text.RegularExpressions;
using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW44()
    {
        TestW44BrowserPolicyBaseline();
        TestW44IsolationText();
        TestW44StatusText();
        TestW44LaunchReuse();
    }

    // 1.0.0 on the author's machine: the first web launch rewrote policies.json (keep login, Firefox welcome
    // dialog), started the browser, and the next monitor round isolated Claude for Aegis's own write.
    private static void TestW44BrowserPolicyBaseline()
    {
        var tampered = new BrowserPolicyBaseline("A");
        var r = tampered.Evaluate(true, "B", () => true, () => false);
        Check("W44 RT-17: a change nobody accepted, with the browser running, is still a violation", r is { Ok: false, IsViolation: true });

        var ours = new BrowserPolicyBaseline("A");
        ours.Accept("B"); // our own rewrite, accepted right after writing
        r = ours.Evaluate(true, "B", () => true, () => false);
        Check("W44 RT-17: our own rewrite accepted, then the browser starts: no violation", r is { Ok: true, IsViolation: false } && ours.Current == "B");
        r = ours.Evaluate(true, "C", () => true, () => false);
        Check("W44 RT-17: a later change by someone else after our rewrite is still a violation", r.IsViolation);

        var repaired = new BrowserPolicyBaseline("A");
        r = repaired.Evaluate(true, "B", () => false, () => true);
        Check("W44 RT-17: browser closed and the file is exactly ours (one-click repair): accepted", r.Ok && repaired.Current == "B");

        var racing = new BrowserPolicyBaseline("A");
        r = racing.Evaluate(true, "B", () => false, () => { racing.Accept("B"); return false; });
        Check("W44 RT-17: our write accepted while the round was reading the file is not a violation", r.Ok && !r.IsViolation);

        Check("W44 RT-17: a deleted policy file is a violation", new BrowserPolicyBaseline("A").Evaluate(true, null, () => false, () => false).IsViolation);
        Check("W44 RT-17: no browser installed, nothing to judge", new BrowserPolicyBaseline("A").Evaluate(false, null, () => false, () => false).Ok);
        var first = new BrowserPolicyBaseline(null);
        Check("W44 RT-17: no baseline yet records one", first.Evaluate(true, "X", () => true, () => false).Ok && first.Current == "X");

        var browser = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "GuardSession.Browser.cs"));
        var writes = Regex.Matches(browser, @"WritePolicies\(").Count;
        var accepts = Regex.Matches(browser, @"_controller\.AcceptBrowserPolicies\(\)").Count;
        Check("W44 RT-17: every policy write in the launcher session is followed by an accept", writes == 3 && accepts == writes);
    }

    private static void TestW44IsolationText()
    {
        Check("W44 isolation: browser settings change has a plain reason", IsolationText.Reason("RT-17") == "专用浏览器的设置在使用中被改动了");
        Check("W44 isolation: several checks are listed once each", IsolationText.Reason("RT-05,RT-17,RT-05") == "防火墙里保护 Claude 的规则被删掉或关掉了；专用浏览器的设置在使用中被改动了");
        Check("W44 isolation: unknown or missing trigger falls back to one general sentence",
            IsolationText.Reason("RT-99") == IsolationText.Generic && IsolationText.Reason(null) == IsolationText.Generic && IsolationText.Reason("") == IsolationText.Generic);
        var outcome = new PreflightOutcome([new CheckResult { Id = "PF-12", Status = CheckStatus.Fail, Title = "防火墙阻断", Detail = "x", Leak = true }], [], null, null);
        Check("W44 isolation: a check-triggered isolation uses the check's plain problem title",
            IsolationText.Reason("preflight:PF-12", outcome) == "防火墙没有拦住 Claude 的直接连接");
        Check("W44 isolation: a check with no plain title gets a general check sentence, not its id",
            IsolationText.Reason("preflight:PF-77", outcome) == "检查发现 Claude 可能绕过固定线路");

        // Every runtime check that can isolate has a sentence (RT-12 only reports, never isolates).
        var runner = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Core", "Monitor", "MonitorRunner.cs"))
            + File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Core", "Monitor", "BrowserPolicyBaseline.cs"));
        var ids = Regex.Matches(runner, "\"(RT-\\d+)\"").Select(m => m.Groups[1].Value).Distinct().Where(id => id != "RT-12").ToArray();
        Check("W44 isolation: every runtime check id has a plain reason", ids.Length >= 15 && ids.All(id => IsolationText.ForRuntimeCheck(id) is not null));
        var all = ids.Select(IsolationText.ForRuntimeCheck).Append(IsolationText.Reason("protection_removed")).Append(IsolationText.Reason("watchdog_lost")).Append(IsolationText.Generic).ToArray();
        Check("W44 isolation: reasons carry no check ids or internal terms",
            all.All(t => t is not null && !t.Contains("RT-") && !t.Contains("PF-") && !new[] { "NRPT", "listener", "invariant", "守护", "受管" }.Any(t!.Contains)));

        Check("W44 isolation: nothing to fix -> 重新检查 lifts it", IsolationText.Recovery(false, true) == "点「重新检查」，通过后会自动恢复联网");
        Check("W44 isolation: problems listed and fixable -> 一键修复", IsolationText.Recovery(true, true).StartsWith("点「一键修复」"));
        Check("W44 isolation: problems not fixable automatically -> follow the notes, then 重新检查", IsolationText.Recovery(true, false).Contains("重新检查"));
        Check("W44 isolation: log line names the reason and the way back",
            IsolationText.LogLine("专用浏览器的设置在使用中被改动了", true).Contains("原因：专用浏览器的设置在使用中被改动了") && IsolationText.LogLine("x", true).Contains("重新检查"));

        static CheckResult Pass(string id) => new() { Id = id, Status = CheckStatus.Pass, Title = id, Detail = id };
        var passed = new PreflightOutcome([Pass("PF-16"), Pass("PF-17")], [], null, null);
        var isolated = new SessionSnapshot(GuardState.Quarantined, passed, true, new("line"), false, null, [], [], "direct", 7903, true, true, true,
            IsolationReason: IsolationText.Reason("RT-17"));
        var view = MainViewBuilder.BuildView(isolated, "v");
        Check("W44 banner: isolated with nothing listed says why and to recheck, not to find 重置隔离",
            view.State == "isolated" && view.Detail.Contains("原因：专用浏览器的设置在使用中被改动了") && view.Detail.Contains("点「重新检查」") && !view.Detail.Contains("重置隔离"));
        var failed = new PreflightOutcome([new CheckResult { Id = "PF-10", Status = CheckStatus.Fail, Title = "t", Detail = "d" }], [], null, null);
        var fixable = MainViewBuilder.BuildView(isolated with { Outcome = failed, CanRepair = true }, "v");
        Check("W44 banner: isolated with a fixable problem points at 一键修复", fixable.Detail.Contains("点「一键修复」") && !fixable.Detail.Contains("重置隔离"));
        var unknown = MainViewBuilder.BuildView(isolated with { IsolationReason = null }, "v");
        Check("W44 banner: isolation from an earlier run still says something", unknown.Detail.Contains(IsolationText.Generic));
    }

    private static void TestW44StatusText()
    {
        static CheckResult Pass(string id) => new() { Id = id, Status = CheckStatus.Pass, Title = id, Detail = id };
        var passed = new PreflightOutcome([Pass("PF-16"), Pass("PF-17")], [], null, null);
        var s = new SessionSnapshot(GuardState.Armed, passed, true, new("line"), true, null, [], [], "direct", 7903, true, true, true);
        Check("W44 status bar: after a passed check and a Desktop launch (Armed) it agrees with the card",
            s.StatusText == "已受保护" && MainViewBuilder.BuildView(s, "v").Title == "已受保护");
        Check("W44 status bar: Ready and Running read the same", (s with { State = GuardState.Ready }).StatusText == "已受保护" && (s with { State = GuardState.Running }).StatusText == "已受保护");
        Check("W44 status bar: 尚未检查 only before any check this run", (s with { Outcome = null, HasCheckResult = false }).StatusText == "尚未检查");
        Check("W44 status bar: checking, network down and busy keep their own words",
            (s with { State = GuardState.Preflighting }).StatusText == "检查中…" && (s with { State = GuardState.Degraded }).StatusText == "网络不通"
            && (s with { Busy = "正在启动…" }).StatusText == "正在启动…");
        var failed = new PreflightOutcome([new CheckResult { Id = "PF-10", Status = CheckStatus.Fail, Title = "t", Detail = "d" }], [], null, null);
        Check("W44 status bar: a failed check says there is something to handle", (s with { State = GuardState.Blocked, Outcome = failed }).StatusText == "有问题需要处理");
        Check("W44 status bar: isolation still wins", (s with { State = GuardState.Quarantined }).StatusText == "已隔离" && (s with { Quarantined = true }).StatusText == "已隔离");
    }

    private static void TestW44LaunchReuse()
    {
        var now = new DateTimeOffset(2026, 11, 17, 20, 0, 0, TimeSpan.FromHours(8));
        var fresh = new LaunchReuseFacts(now, now.AddMinutes(-1), "fp", "fp", true, GuardState.Ready, false, false, false, false, false,
            false, null, null, false);
        Check("W44 reuse: a check that passed a minute ago is reused", LaunchReuse.CanSkip(fresh));
        Check("W44 reuse: Armed (after a Desktop launch) and Running are fine", LaunchReuse.CanSkip(fresh with { State = GuardState.Armed }) && LaunchReuse.CanSkip(fresh with { State = GuardState.Running }));
        Check("W44 reuse: exactly three minutes still counts, a second more does not without the monitor",
            LaunchReuse.CanSkip(fresh with { LastPassedAt = now.AddMinutes(-3) }) && !LaunchReuse.CanSkip(fresh with { LastPassedAt = now.AddMinutes(-3).AddSeconds(-1) }));
        var old = fresh with { LastPassedAt = now.AddMinutes(-20) };
        var monitored = old with { MonitorRunning = true, MonitorState = GuardState.Running, MonitorLastCleanAt = now.AddSeconds(-30) };
        Check("W44 reuse: an older pass is reused while a healthy monitor finished a clean round within a minute", LaunchReuse.CanSkip(monitored));
        Check("W44 reuse: monitor round older than a minute, degraded, failing or stopped -> full check",
            !LaunchReuse.CanSkip(monitored with { MonitorLastCleanAt = now.AddSeconds(-61) })
            && !LaunchReuse.CanSkip(monitored with { MonitorState = GuardState.Degraded })
            && !LaunchReuse.CanSkip(monitored with { MonitorState = GuardState.Quarantined })
            && !LaunchReuse.CanSkip(monitored with { MonitorFailing = true })
            && !LaunchReuse.CanSkip(monitored with { MonitorRunning = false }));
        Check("W44 reuse: never without a pass, or when the latest result is not that pass",
            !LaunchReuse.CanSkip(fresh with { LastPassedAt = null }) && !LaunchReuse.CanSkip(fresh with { LastOutcomePasses = false })
            && !LaunchReuse.CanSkip(monitored with { LastPassedAt = null }));
        Check("W44 reuse: a configuration change since the check (line, account, ...) -> full check",
            !LaunchReuse.CanSkip(fresh with { CurrentFingerprint = "other" }) && !LaunchReuse.CanSkip(monitored with { CurrentFingerprint = "other" })
            && !LaunchReuse.CanSkip(fresh with { CurrentFingerprint = null }) && !LaunchReuse.CanSkip(fresh with { LastPassedFingerprint = null }));
        Check("W44 reuse: protection removed, isolation, maintenance, Desktop update, account operation -> full check",
            !LaunchReuse.CanSkip(fresh with { ProtectionRemoved = true }) && !LaunchReuse.CanSkip(fresh with { Quarantined = true })
            && !LaunchReuse.CanSkip(fresh with { InMaintenance = true }) && !LaunchReuse.CanSkip(fresh with { DesktopUpdateBlocks = true })
            && !LaunchReuse.CanSkip(fresh with { AccountBusy = true }));
        Check("W44 reuse: blocked, degraded, checking or isolating state -> full check",
            new[] { GuardState.Blocked, GuardState.Degraded, GuardState.Preflighting, GuardState.Quarantining, GuardState.Quarantined, GuardState.Launching, GuardState.Unarmed }
                .All(state => !LaunchReuse.CanSkip(fresh with { State = state })));
        Check("W44 reuse: a pass stamped in the future (clock moved back) is not trusted", !LaunchReuse.CanSkip(fresh with { LastPassedAt = now.AddMinutes(1) }));

        var operations = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "GuardSession.Operations.cs"));
        Check("W44 reuse: the launcher logs the skip and still turns the monitor on afterwards",
            operations.Contains("Log(\"刚检查过，直接启动。\")") && operations.Contains("TryReuseRecentCheck") && operations.Contains("if (!_monitorManuallyDisabled) SetMonitor(true);"));
    }
}
