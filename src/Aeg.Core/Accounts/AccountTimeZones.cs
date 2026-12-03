using Aeg.Core.WebUi;

namespace Aeg.Core.Accounts;

public sealed record AccountSwitchPreparation(bool Ok, MainAccountTimeZone? TimeZone, string? Message);

/// <summary>One idle attempt per account/primary line per session; explicit preparation can try again.</summary>
public sealed class AccountTimeZones(AccountStore store, Func<IDisposable?> tryProbeLock,
    Func<Account, string?> probe, Action<int, bool>? backfillLog = null)
{
    public const string UnavailableMessage = "暂时测不到这条线路的时区，切换完成后再询问";
    private readonly HashSet<(string Id, string Line)> attempted = [];

    // Read-only pre-check so the idle timer does not mark the whole launcher busy every 5 seconds
    // when nothing needs measuring (0.19.15 VM: UI commands were rejected as "busy" at random).
    public bool HasPending()
    {
        try
        {
            if (!store.Enabled || store.HasJournal) return false;
            return store.Catalog().Accounts.Any(a => a.ExitTimeZone is null && a.LineValid && !attempted.Contains((a.Id, a.Line.Primary)));
        }
        catch { return false; }
    }
    public bool BackfillOne(bool busy)
    {
        if (busy || !store.Enabled || store.HasJournal) return false;
        using var accountLock = TryEnter();
        if (accountLock is null || store.HasJournal) return false;
        var accounts = store.Catalog().Accounts;
        var index = accounts.FindIndex(a => a.ExitTimeZone is null && a.LineValid && !attempted.Contains((a.Id, a.Line.Primary)));
        if (index < 0) return false;
        using var channelLock = tryProbeLock();
        if (channelLock is null) return false;
        var account = accounts[index];
        attempted.Add((account.Id, account.Line.Primary));
        var view = Measure(account);
        backfillLog?.Invoke(index + 1, view is not null);
        return true;
    }

    public AccountSwitchPreparation Prepare(string id)
    {
        var account = store.Catalog().Accounts.Single(a => a.Id == id);
        if (account.ExitTimeZone is not null) return Result(View(account.ExitTimeZone));
        using var accountLock = TryEnter();
        if (accountLock is null || store.HasJournal) return new(false, null, "其他账号操作正在进行，请稍后再试");
        account = store.Catalog().Accounts.Single(a => a.Id == id);
        if (account.ExitTimeZone is not null) return Result(View(account.ExitTimeZone));
        using var channelLock = tryProbeLock();
        if (channelLock is null) return new(false, null, "其他线路操作正在进行，请稍后再试");
        attempted.Add((account.Id, account.Line.Primary));
        return Result(Measure(account));
    }

    private MainAccountTimeZone? Measure(Account account)
    {
        try
        {
            var exit = probe(account);
            var view = View(exit);
            if (view is not null) store.RecordTimeZone(account, exit);
            return view;
        }
        catch { return null; }
    }
    private IDisposable? TryEnter()
    {
        try { return store.Enter(); }
        catch (IOException) { return null; }
    }
    private static MainAccountTimeZone? View(string? exit) => MainAccountTimeZone.Build(exit, TimeZoneInfo.Local, DateTimeOffset.UtcNow);
    private static AccountSwitchPreparation Result(MainAccountTimeZone? view) => new(true, view, view is null ? UnavailableMessage : null);
}
