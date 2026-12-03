using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    // 0.19.22 leftovers: same-offset time zone flash, removal log wording, uninstall UAC count.
    private static void TestW31()
    {
        var now = DateTimeOffset.UtcNow;
        var beijing = TimeZoneInfo.FindSystemTimeZoneById("China Standard Time");
        var settings = new TimeZoneSection();
        string? tried = null;
        bool Attempted(string? target) => tried is not null && string.Equals(tried, target, StringComparison.OrdinalIgnoreCase);

        var before = MainTimeZone.Build("Asia/Taipei", beijing, now, settings, null, false, false, autoAttempted: Attempted);
        Check("w31 same-offset switch before first attempt is pending, not a question",
            before.State == "pending" && before.Prompt is null && before.AcceptLabel is null && before.DeclineLabel is null && !before.ClockChanges);
        tried = "Tokyo Standard Time";
        Check("w31 attempt for another target does not count",
            MainTimeZone.Build("Asia/Taipei", beijing, now, settings, null, false, false, autoAttempted: Attempted).State == "pending");
        tried = "Taipei Standard Time";
        var after = MainTimeZone.Build("Asia/Taipei", beijing, now, settings, null, false, false, autoAttempted: Attempted);
        Check("w31 same-offset switch that was tried and did not take falls back to asking",
            after.State == "ask" && after.Prompt is not null && after.AcceptLabel == "改为 台北");
        Check("w31 callers without the hook keep the old ask fallback",
            MainTimeZone.Build("Asia/Taipei", beijing, now, settings, null, false, false).State == "ask");
        var tokyo = MainTimeZone.Build("Asia/Tokyo", beijing, now, settings, null, false, false, autoAttempted: _ => false);
        Check("w31 different-offset question is unaffected by the hook", tokyo.State == "ask" && tokyo.ClockChanges && tokyo.Prompt is not null);
        Check("w31 windows automatic time zone still wins over pending",
            MainTimeZone.Build("Asia/Taipei", beijing, now, settings, null, true, false, autoAttempted: _ => false).State == "autoTimeZone");

        var outcome = new PreflightOutcome([new CheckResult { Id = "PF-10", Title = "PF-10", Status = CheckStatus.Fail }], [], null, null);
        var log = LaunchFlow.CheckSummary(outcome, protectionRemoved: true);
        Check("w31 removal log names no button that may be wrong",
            log.StartsWith(ProtectionWatch.RemovedNotice) && !log.Contains("重新检查") && !log.Contains("一键修复") && log.Contains("有 1 项需要处理") && !log.Contains("PF-10"));
        var removed = new SessionSnapshot(GuardState.Quarantined, outcome, true, new("fixture"), false, "正在一键修复…",
            [], [], "direct", 7903, true, true, true, CanRepair: true, Quarantined: true, ProtectionRemoved: true);
        var busyView = MainViewBuilder.BuildView(removed, "w31");
        Check("w31 removal text while busy shows progress, not a disabled button",
            removed.StatusText == ProtectionWatch.RemovedPrefix + "正在一键修复…" && busyView.Title == removed.StatusText
            && !busyView.Title.Contains("点「"));
        Check("w31 removal text when idle still names the right button",
            (removed with { Busy = null }).StatusText.Contains("一键修复")
            && (removed with { Busy = null, Outcome = outcome with { Results = [] } }).StatusText == ProtectionWatch.RemovedText);
        var passed = outcome with { Results = [] };
        var switchingSnap = new SessionSnapshot(GuardState.Armed, passed, true, new("fixture"), false, SessionSnapshot.SwitchingText,
            [], [], "direct", 7903, true, true, true, AccountRecoveryPending: true, AccountSwitching: true);
        var switchingView = MainViewBuilder.BuildView(switchingSnap, "w31");
        Check("w31 normal switch reads as switching, not isolation, and keeps launches closed",
            switchingSnap.StatusText == SessionSnapshot.SwitchingText && switchingView.State == "checking"
            && switchingView.Title == SessionSnapshot.SwitchingText && !switchingView.Title.Contains("隔离")
            && switchingView.Entries.All(e => !e.Ready && e.Reason == SessionSnapshot.SwitchingText));
        var stuck = MainViewBuilder.BuildView(switchingSnap with { AccountSwitching = false, Busy = null }, "w31");
        Check("w31 unfinished switch without a live operation is still isolation",
            stuck.State == "isolated" && stuck.Title == "已隔离：账号恢复未完成" && stuck.Entries.All(e => !e.Ready));
        Check("w31 removed protection outranks switching",
            MainViewBuilder.BuildView(switchingSnap with { ProtectionRemoved = true }, "w31").State == "isolated");
        Check("w31 page wording unchanged",ProtectionWatch.RemovalText(true).Contains("一键修复") && ProtectionWatch.RemovalText(false) == ProtectionWatch.RemovedText);
    }
}
