using Aeg.Core;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    // W50: the time zone is settled before Aegis opens Claude. Fake plans / answers only; the real zone is never touched.
    private static void TestW50()
    {
        Check("w50 decide ask", TimeZoneGate.Decide(TimeZonePlanState.Ask) == TimeZoneGateStep.Ask);
        Check("w50 decide autoswitch waits", TimeZoneGate.Decide(TimeZonePlanState.AutoSwitch) == TimeZoneGateStep.WaitForSwitch);
        Check("w50 decide others proceed", new[] { TimeZonePlanState.Matched, TimeZonePlanState.Off, TimeZonePlanState.Declined, TimeZonePlanState.Unknown }
            .All(s => TimeZoneGate.Decide(s) == TimeZoneGateStep.Proceed));

        // Real plans from the zone table (Tokyo computer): same offset -> AutoSwitch, different -> Ask / remembered choices.
        var tokyo = TimeZoneInfo.FindSystemTimeZoneById("Tokyo Standard Time");
        var now = new DateTimeOffset(2026, 11, 18, 3, 0, 0, TimeSpan.Zero);
        var on = new TimeZoneSection();
        Check("w50 plan same offset -> wait", TimeZoneGate.Decide(TimeZoneSync.Plan("Asia/Seoul", tokyo, now, on).State) == TimeZoneGateStep.WaitForSwitch);
        Check("w50 plan different offset -> ask", TimeZoneGate.Decide(TimeZoneSync.Plan("America/New_York", tokyo, now, on).State) == TimeZoneGateStep.Ask);
        Check("w50 plan chose switch -> wait", TimeZoneGate.Decide(TimeZoneSync.Plan("America/New_York", tokyo, now, on, "switch").State) == TimeZoneGateStep.WaitForSwitch);
        Check("w50 plan chose keep -> proceed", TimeZoneGate.Decide(TimeZoneSync.Plan("America/New_York", tokyo, now, on, "keep").State) == TimeZoneGateStep.Proceed);
        Check("w50 plan unknown exit -> proceed", TimeZoneGate.Decide(TimeZoneSync.Plan(null, tokyo, now, on).State) == TimeZoneGateStep.Proceed
            && TimeZoneGate.Decide(TimeZoneSync.Plan("Mars/Base", tokyo, now, on).State) == TimeZoneGateStep.Proceed);
        Check("w50 plan matched / off -> proceed", TimeZoneGate.Decide(TimeZoneSync.Plan("Asia/Tokyo", tokyo, now, on).State) == TimeZoneGateStep.Proceed
            && TimeZoneGate.Decide(TimeZoneSync.Plan("America/New_York", tokyo, now, new TimeZoneSection { Mode = "off" }).State) == TimeZoneGateStep.Proceed);

        // Wording.
        var prompt = TimeZoneGate.Prompt("Eastern Standard Time", tokyo);
        Check("w50 prompt wording", prompt.Title == "先把电脑时区对齐到出口？" && prompt.Text.Contains("出口在纽约") && prompt.Text.Contains("（东京）")
            && prompt.Text.Contains("退出 Aegis 时会改回来") && prompt.OkText == "改成纽约再打开" && prompt.CancelText == "不改");
        var keepPrompt = TimeZoneGate.KeepPrompt("Eastern Standard Time", tokyo);
        Check("w50 keep prompt wording", keepPrompt.Title == "电脑时区保持不变，直接打开 Claude？" && keepPrompt.Text.Contains("出口在纽约、电脑时区在东京")
            && keepPrompt.Text.Contains("顶栏的时钟") && keepPrompt.OkText == "保持不变，直接打开" && keepPrompt.CancelText == "先不打开");
        Check("w50 not decided wording", TimeZoneGate.NotDecided == "这次没有打开 Claude：时区还没决定");

        // Two confirms -> answer. Cancel / Esc / timeout on either step is false; only an explicit second "yes" keeps.
        var secondAsked = 0;
        Check("w50 answer: first yes -> switch, second not asked", TimeZoneGate.Answer(true, () => { secondAsked++; return true; }) == TimeZoneGateAnswer.Switch && secondAsked == 0);
        Check("w50 answer: no + yes -> keep", TimeZoneGate.Answer(false, () => { secondAsked++; return true; }) == TimeZoneGateAnswer.Keep && secondAsked == 1);
        Check("w50 answer: no + no (cancel / Esc / timeout) -> dismissed", TimeZoneGate.Answer(false, () => { secondAsked++; return false; }) == TimeZoneGateAnswer.Dismissed && secondAsked == 2);
        Check("w50 failure wording", TimeZoneGate.SwitchFailed("Eastern Standard Time").Contains("没能把电脑时区改成纽约") && TimeZoneGate.SwitchFailed(null).Contains("重试"));

        // Fake gate run: a "computer" on Tokyo, recorded events, a switch that works or fails.
        (TimeZoneGateResult Result, List<string> Events) Run(TimeZonePlanState state, TimeZoneGateAnswer answer, bool switchWorks, bool clockChanges = true)
        {
            var events = new List<string>();
            var zone = "Tokyo Standard Time";
            var choice = (string?)null;
            TimeZonePlan Plan() => zone == "Eastern Standard Time" ? new(TimeZonePlanState.Matched, zone, false)
                : choice == "decline" ? new(TimeZonePlanState.Declined, "Eastern Standard Time", true)
                : new(choice == "accept" ? TimeZonePlanState.AutoSwitch : state, "Eastern Standard Time", clockChanges);
            void Switch() { events.Add("switch"); if (switchWorks) zone = "Eastern Standard Time"; }
            var result = TimeZoneGate.Run(Plan, _ => { events.Add("ask"); return answer; },
                c => { events.Add("record:" + c); choice = c; if (c == "accept") Switch(); },
                Switch, id => zone == id);
            if (result.Launch) events.Add("launch");
            return (result, events);
        }
        var accept = Run(TimeZonePlanState.Ask, TimeZoneGateAnswer.Switch, true);
        Check("w50 ask: switch ok -> recorded, switched, then launch", accept.Result.Launch && accept.Result.Message is null
            && string.Join(",", accept.Events) == "ask,record:accept,switch,launch");
        var acceptFails = Run(TimeZonePlanState.Ask, TimeZoneGateAnswer.Switch, false);
        Check("w50 ask: switch fails -> recorded, no launch, says why", !acceptFails.Result.Launch && acceptFails.Result.Message?.Contains("没有打开 Claude") == true
            && string.Join(",", acceptFails.Events) == "ask,record:accept,switch");
        var keep = Run(TimeZonePlanState.Ask, TimeZoneGateAnswer.Keep, true);
        Check("w50 ask: keep -> recorded, launch, no switch", keep.Result.Launch && string.Join(",", keep.Events) == "ask,record:decline,launch");
        var dismissed = Run(TimeZonePlanState.Ask, TimeZoneGateAnswer.Dismissed, true);
        Check("w50 ask: dismissed -> no record, no launch", !dismissed.Result.Launch && dismissed.Result.Message is null
            && string.Join(",", dismissed.Events) == "ask");
        // Through the gate: closing both confirms records nothing and opens nothing (asked again next time).
        var closedTwice = TimeZoneGate.Run(() => new(TimeZonePlanState.Ask, "Eastern Standard Time", true),
            _ => TimeZoneGate.Answer(false, () => false),
            _ => throw new InvalidOperationException("recorded"), () => throw new InvalidOperationException("switched"), _ => false);
        Check("w50 gate: no + no -> no choose, no launch", !closedTwice.Launch && closedTwice.Message is null);
        var auto = Run(TimeZonePlanState.AutoSwitch, TimeZoneGateAnswer.Dismissed, true);
        Check("w50 autoswitch: switch before launch, no question", auto.Result.Launch && string.Join(",", auto.Events) == "switch,launch");
        var autoFails = Run(TimeZonePlanState.AutoSwitch, TimeZoneGateAnswer.Dismissed, false);
        Check("w50 autoswitch (clock changes) fails -> no launch", !autoFails.Result.Launch && autoFails.Result.Message is not null
            && string.Join(",", autoFails.Events) == "switch");
        var sameOffsetFails = Run(TimeZonePlanState.AutoSwitch, TimeZoneGateAnswer.Dismissed, false, clockChanges: false);
        Check("w50 autoswitch (same offset) fails -> still launch", sameOffsetFails.Result.Launch && string.Join(",", sameOffsetFails.Events) == "switch,launch");
        foreach (var s in new[] { TimeZonePlanState.Matched, TimeZonePlanState.Off, TimeZonePlanState.Declined, TimeZonePlanState.Unknown })
        {
            var direct = Run(s, TimeZoneGateAnswer.Dismissed, true);
            Check($"w50 {s}: launch directly", direct.Result.Launch && string.Join(",", direct.Events) == "launch");
        }
        // Asked once: after "keep" the next launch goes straight through.
        Check("w50 declined plan never asks again", TimeZoneGate.Run(() => new(TimeZonePlanState.Declined, "Eastern Standard Time", true),
            _ => throw new InvalidOperationException("asked"), _ => throw new InvalidOperationException("recorded"), () => throw new InvalidOperationException("switched"), _ => false).Launch);
    }
}
