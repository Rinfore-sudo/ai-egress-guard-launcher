namespace Aeg.Core.Install;

public enum TimeZoneGateStep { Proceed, Ask, WaitForSwitch }
public enum TimeZoneGateAnswer { Switch, Keep, Dismissed }
public sealed record TimeZoneGateResult(bool Launch, string? Message = null);
public sealed record TimeZoneGatePrompt(string Title, string Text, string OkText, string CancelText);

/// <summary>
/// W50: the time zone is settled before Aegis opens Claude. Before 1.0.8 the browser opened first and
/// the banner asked afterwards, so a first sign-in could see the exit's IP with this computer's zone.
/// </summary>
public static class TimeZoneGate
{
    public static TimeZoneGateStep Decide(TimeZonePlanState state) => state switch
    {
        TimeZonePlanState.Ask => TimeZoneGateStep.Ask,
        TimeZonePlanState.AutoSwitch => TimeZoneGateStep.WaitForSwitch,
        _ => TimeZoneGateStep.Proceed // Matched / Off / Declined / Unknown: an unknown exit never holds up a launch
    };

    public static string City(string? windowsId)
    {
        if (string.IsNullOrEmpty(windowsId)) return "出口所在地";
        try { return TimeZoneSync.CityName(TimeZoneInfo.FindSystemTimeZoneById(windowsId)); }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException) { return windowsId; }
    }

    public static TimeZoneGatePrompt Prompt(string targetId, TimeZoneInfo current)
    {
        var exit = City(targetId);
        return new("先把电脑时区对齐到出口？",
            $"Claude 这条线路的出口在{exit}，和这台电脑现在的时区（{TimeZoneSync.CityName(current)}）不一样。对齐之后 Claude 看到的时间和地区才一致。退出 Aegis 时会改回来。",
            $"改成{exit}再打开", "不改");
    }

    /// <summary>Second step after "不改": the page confirm has only two answers, and cancel / Esc / timeout must not
    /// record "keep" and open Claude. Only an explicit "keep" here does; anything else is <see cref="TimeZoneGateAnswer.Dismissed"/>.</summary>
    public static TimeZoneGatePrompt KeepPrompt(string targetId, TimeZoneInfo current) =>
        new("电脑时区保持不变，直接打开 Claude？",
            $"Claude 会看到出口在{City(targetId)}、电脑时区在{TimeZoneSync.CityName(current)}。选了以后这条线路不再问，之后想改可以点顶栏的时钟。",
            "保持不变，直接打开", "先不打开");

    /// <summary>Maps the two confirms to an answer; <paramref name="second"/> is only asked after the first was declined.</summary>
    public static TimeZoneGateAnswer Answer(bool first, Func<bool> second) =>
        first ? TimeZoneGateAnswer.Switch : second() ? TimeZoneGateAnswer.Keep : TimeZoneGateAnswer.Dismissed;

    public const string NotDecided = "这次没有打开 Claude：时区还没决定";

    public static string SwitchFailed(string? targetId) =>
        $"没能把电脑时区改成{City(targetId)}，这次没有打开 Claude。可以再点一次重试；也可以点顶栏的时钟，关掉「自动调整电脑时区」后再打开。";

    /// <param name="plan">The current plan (re-read after a choice).</param>
    /// <param name="ask">The question; only called in the Ask state.</param>
    /// <param name="choose">Records "accept" / "decline" through the existing path ("accept" also switches).</param>
    /// <param name="switchNow">Runs a pending automatic switch.</param>
    /// <param name="onTarget">True when the computer is on the given Windows zone now.</param>
    public static TimeZoneGateResult Run(Func<TimeZonePlan> plan, Func<TimeZonePlan, TimeZoneGateAnswer> ask,
        Action<string> choose, Action switchNow, Func<string, bool> onTarget)
    {
        var current = plan();
        switch (Decide(current.State))
        {
            case TimeZoneGateStep.Ask:
                var answer = ask(current);
                if (answer == TimeZoneGateAnswer.Dismissed) return new(false); // no decision recorded: asked again next time
                if (answer == TimeZoneGateAnswer.Keep) { choose("decline"); return new(true); }
                choose("accept");
                return current.TargetId is { } target && onTarget(target) ? new(true) : new(false, SwitchFailed(current.TargetId));
            case TimeZoneGateStep.WaitForSwitch:
                if (current.TargetId is not { } id) return new(true);
                if (!onTarget(id)) switchNow();
                if (onTarget(id)) return new(true);
                // Same offset: the clock reads the same either way, so a failed rename does not hold up the launch (as before).
                return current.ClockChanges ? new(false, SwitchFailed(id)) : new(true);
            default:
                return new(true);
        }
    }
}
