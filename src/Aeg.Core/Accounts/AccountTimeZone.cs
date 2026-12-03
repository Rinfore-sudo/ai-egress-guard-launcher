using Aeg.Core.Install;

namespace Aeg.Core.Accounts;

public static class AccountTimeZone
{
    public static bool SameTarget(string? first, string? second) =>
        string.Equals(TimeZoneSync.WindowsIdFor(first), TimeZoneSync.WindowsIdFor(second), StringComparison.OrdinalIgnoreCase);
    public static string? Choice(Account account, string? exit) =>
        TimeZoneSync.WindowsIdFor(exit) is { } target
        && string.Equals(target, account.TimeZoneChoiceTarget, StringComparison.OrdinalIgnoreCase)
        && account.TimeZoneChoice is "switch" or "keep" ? account.TimeZoneChoice : null;
    internal static Account WithExit(Account account, string? exit) => account with
    {
        ExitTimeZone = exit,
        TimeZoneChoice = SameTarget(account.ExitTimeZone, exit) ? account.TimeZoneChoice : null,
        TimeZoneChoiceTarget = SameTarget(account.ExitTimeZone, exit) ? account.TimeZoneChoiceTarget : null
    };
    internal static Account WithChoice(Account account, string? exit, string? choice)
    {
        var updated = WithExit(account, exit);
        var normalized = choice is "accept" or "switch" ? "switch" : choice is "decline" or "keep" ? "keep" : null;
        return normalized is null ? updated : updated with
        {
            TimeZoneChoice = normalized,
            TimeZoneChoiceTarget = TimeZoneSync.WindowsIdFor(exit) ?? throw new InvalidOperationException("Unknown exit timezone")
        };
    }
    public static string Decision(string? recorded, string? observed, string? choice, TimeZoneInfo current, DateTimeOffset now)
    {
        if (recorded is null || !SameTarget(recorded, observed)) return "later";
        if (TimeZoneSync.WindowsIdFor(observed) is not { } id) return "keep";
        try
        {
            var target = TimeZoneInfo.FindSystemTimeZoneById(id);
            if (target.GetUtcOffset(now) == current.GetUtcOffset(now)) return "auto";
            return choice == "switch" ? "switch" : "keep";
        }
        catch (TimeZoneNotFoundException) { return "keep"; }
        catch (InvalidTimeZoneException) { return "keep"; }
    }
}
