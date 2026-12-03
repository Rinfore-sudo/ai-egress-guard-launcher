using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Install;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestTimeZoneW25()
    {
        foreach (var automatic in new[] { true, false })
        foreach (var accepted in new[] { true, false })
        foreach (var exit in new[] { "Asia/Singapore", "Asia/Tokyo" })
        using (var f = new AccountFixture())
        {
            var target = TimeZoneSync.WindowsIdFor(exit)!;
            var catalog = f.Store.Catalog(); catalog.Accounts[1] = catalog.Accounts[1] with { ExitTimeZone = exit };
            f.Store.Write("accounts.json", catalog);
            var zone = new FakeZone { Id = "Taipei Standard Time", AutoTimeZoneEnabled = automatic };
            var store = new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "timezone-state.json"));
            var events = new List<string>(); var elevated = 0; var recordedFirst = false; var preparedBeforeStage = false;
            var sync = new TimeZoneSync(zone, store, on => {
                elevated++; events.Add(on ? "enable" : "disable");
                recordedFirst = store.Read()?.AutoTimeZoneOriginal == true;
                if (accepted) zone.AutoTimeZoneEnabled = on;
                return accepted;
            });
            zone.OnSet = () => events.Add("set");
            var fake = f.Fake(); fake.ProbeTimeZone = exit;
            fake.PrepareTimeZoneAction = (iana, decision) => {
                preparedBeforeStage = f.Store.Read<AccountJournal>("journal.json")?.Step == "probed";
                if (decision is "auto" or "switch") sync.PrepareForChange(TimeZoneSync.WindowsIdFor(iana)!);
            };
            fake.TimeZoneModeAction = (iana, decision) => AccountRuntime.ApplyTimeZoneDecision(iana, decision,
                sync.AutoTimeZoneEnabled || sync.AutoDisableBlocked, sync.Apply);
            var result = fake.Transaction().SwitchAsync(f.To.Id, timeZone: "switch").GetAwaiter().GetResult();
            var suffix = automatic + " " + accepted + " " + exit;
            Check("w25 preparation precedes timezone stage " + suffix, preparedBeforeStage);
            Check("w25 auto off keeps existing account behavior " + suffix,
                !automatic ? result.Ok && elevated == 0 && zone.Id == target && store.Read()?.AutoTimeZoneOriginal == false : true);
            if (!automatic) continue;
            if (accepted)
            {
                Check("w25 disable then set records original before UAC " + exit, result.Ok && recordedFirst && elevated == 1
                    && events.SequenceEqual(["disable", "set"]) && zone.Id == target
                    && store.Read() is { AutoTimeZoneOriginal: true, Original: "Taipei Standard Time", AutoDisabledNotice: true });
                var view = MainTimeZone.Build(exit, TimeZoneInfo.FindSystemTimeZoneById(zone.Id), DateTimeOffset.UtcNow,
                    new(), store.Read(), false, false);
                Check("w25 success view and dismiss survive restart " + exit, view.AutoDisabledNotice && view.AutoTimeZoneOriginal);
                sync.DismissAutoTimeZoneNotice();
                var restarted = new TimeZoneSync(zone, store);
                restarted.Apply(target);
                Check("w25 dismissed notice stays dismissed " + exit, store.Read() is { AutoDisabledNotice: false, AutoTimeZoneOriginal: true });
                var sets = zone.Sets;
                Check("w25 exit restores the zone but keeps automatic off and its ownership " + exit, sync.RestoreOnExit()
                    && zone.Id == "Taipei Standard Time" && zone.Sets == sets + (target == "Taipei Standard Time" ? 0 : 1)
                    && elevated == 1 && !zone.AutoTimeZoneEnabled
                    && store.Read() is { AutoTimeZoneOriginal: true, Original: "Taipei Standard Time" });
                var again = new TimeZoneSync(zone, store);
                Check("w25 next start reapplies without UAC " + exit, again.Apply(target) && zone.Id == target && elevated == 1);
            }
            else
            {
                Check("w25 UAC refusal completes account without rollback " + exit, result.Ok && !result.Recovered
                    && f.Store.Active().Active == f.To.Id && f.Store.Active().State == "verified" && !f.Store.HasJournal
                    && zone.Id == "Taipei Standard Time" && zone.Sets == 0 && store.Read() is null && sync.AutoDisableBlocked);
                Check("w25 UAC refusal does not prompt again on recheck " + exit, !sync.PrepareForChange(target) && elevated == 1);
                var view = MainTimeZone.Build(exit, TimeZoneInfo.FindSystemTimeZoneById(zone.Id), DateTimeOffset.UtcNow,
                    new(), store.Read(), true, false) with { AutoDisableBlocked = sync.AutoDisableBlocked };
                Check("w25 UAC refusal banner and automatic pill state " + exit, view.AutoDisableBlocked && view.Automatic && view.State is "autoTimeZone" or "ask");
            }
        }
        foreach (var reason in new[] { "uninstall", "network recovery", "manual" })
        using (var f = new AccountFixture())
        {
            var zone = new FakeZone { AutoTimeZoneEnabled = true };
            var store = new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "timezone-state.json"));
            var changes = new List<bool>();
            var sync = new TimeZoneSync(zone, store, on => { changes.Add(on); zone.AutoTimeZoneEnabled = on; return true; });
            Check("w25 startup same offset disable before apply " + reason,
                sync.PrepareForChange("Taipei Standard Time") && sync.Apply("Taipei Standard Time") && !zone.AutoTimeZoneEnabled);
            Check("w25 restores original auto setting only on explicit restoration " + reason,
                sync.Restore(restoreAutomatic: true) && zone.AutoTimeZoneEnabled && zone.Id == "China Standard Time"
                && store.Read() is null && changes.SequenceEqual([false, true]));
        }
        using (var f = new AccountFixture())
        {
            var zone = new FakeZone { AutoTimeZoneEnabled = true };
            var store = new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "zone.json"));
            var sync = new TimeZoneSync(zone, store, on => { zone.AutoTimeZoneEnabled = on; return true; });
            var original = sync.Snapshot();
            sync.PrepareForChange("Tokyo Standard Time"); sync.Apply("Tokyo Standard Time");
            Check("w25 account rollback keeps automatic restoration obligation", sync.RestoreSnapshot(original)
                && sync.MatchesSnapshot(original) && store.Read()?.AutoTimeZoneOriginal == true && !zone.AutoTimeZoneEnabled);
            var failing = new TimeZoneSync(zone, store, _ => false);
            Check("w25 failed automatic restoration retains ledger", !failing.Restore(restoreAutomatic: true) && store.Read()?.AutoTimeZoneOriginal == true);
        }
        Check("w25 recovery script restores Settings DWORD and stays ASCII", Recovery.Script.Contains("$tz.autoTimeZoneOriginal")
            && Recovery.Script.Contains("config tzautoupdate start= demand") && Recovery.Script.Contains("-Name Start -Value 3 -Type DWord")
            && Recovery.Script.All(c => c < 128));
        Check("w25 settings DWORD fixtures", WindowsAutoTimeZone.RegistryPath == @"SYSTEM\CurrentControlSet\Services\tzautoupdate"
            && WindowsAutoTimeZone.EnabledStart == 3 && WindowsAutoTimeZone.DisabledStart == 4);
        Check("w25 dismiss command requires no arguments", CommandSchema.ValidateArgs(UiCommandKind.DismissAutoTimeZoneNotice, new Dictionary<string, string>(), out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.DismissAutoTimeZoneNotice, new Dictionary<string, string> { ["extra"] = "x" }, out _));
        Check("w25 startup different offset can ask while Windows automatic is on", MainTimeZone.Build("Asia/Tokyo",
            TimeZoneInfo.FindSystemTimeZoneById("China Standard Time"), DateTimeOffset.UtcNow, new(), null, true, false)
            is { State: "ask", Automatic: true, Prompt: not null });
    }
}
