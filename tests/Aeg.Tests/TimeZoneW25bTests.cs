using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Install;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class W25bZoneStore : ITimeZoneStore
    {
        public TimeZoneState? State;
        public int Writes, PendingWrites;
        public TimeZoneState? Read() => State;
        public void Write(TimeZoneState state) { State = state; Writes++; if (state.Pending is not null) PendingWrites++; }
        public void Delete() => State = null;
    }

    private static void TestTimeZoneW25b()
    {
        var now = DateTimeOffset.UtcNow;
        var taipei = TimeZoneInfo.FindSystemTimeZoneById("Taipei Standard Time");
        foreach (var choice in new string?[] { "keep", "switch", null })
        using (var f = new AccountFixture())
        {
            f.Store.RecordTimeZone(f.To, "Asia/Tokyo");
            // The first answer accepted Tokyo; the latest switch confirmation must win.
            f.Store.SetCurrentTimeZoneChoice("Asia/Tokyo", "accept");
            var zone = new FakeZone { Id = taipei.Id };
            var store = new W25bZoneStore { State = f.Zone.Ledger };
            var sync = new TimeZoneSync(zone, store);
            var fake = f.Fake();
            fake.TimeZoneModeAction = (exit, decision) => AccountRuntime.ApplyTimeZoneDecision(exit, decision, false, sync.Apply);
            var result = fake.Transaction().SwitchAsync(f.To.Id, timeZone: choice).GetAwaiter().GetResult();
            Check("w25b switch confirmation persists choice " + choice, result.Ok && f.Store.Current.TimeZoneChoice == choice
                && (choice is null || f.Store.Current.TimeZoneChoiceTarget == "Tokyo Standard Time"));

            // Reproduce a restart with Taipei still applied and no account journal.
            zone.Id = taipei.Id; zone.Sets = 0;
            store.State = f.Zone.Ledger; store.Writes = store.PendingWrites = 0;
            var before = store.Read();
            var settings = new TimeZoneSection();
            if (choice == "keep") settings.Decisions["Tokyo Standard Time"] = "accept";
            var accountStore = f.Store;
            var persisted = accountStore.SyncCurrentTimeZone("Asia/Tokyo", settings);
            var events = new List<string>();
            var restarted = new TimeZoneSync(zone, store);
            var plan = restarted.Reconcile("Asia/Tokyo", taipei, now, settings, persisted,
                (from, to, ok) => events.Add(from + " -> " + to + " " + ok));
            if (choice == "keep")
                Check("w25b restart latest keep neither restores nor switches", plan.State == TimeZonePlanState.Declined
                    && zone.Id == taipei.Id && zone.Sets == 0 && store.Writes == 0 && store.Read() == before
                    && events.Count == 0 && settings.Decisions.Count == 0 && !accountStore.HasJournal);
            else if (choice == "switch")
                Check("w25b restart switch invokes tzutil once directly", plan.State == TimeZonePlanState.AutoSwitch
                    && zone.Id == "Tokyo Standard Time" && zone.Sets == 1 && store.PendingWrites == 1
                    && store.Read() is { Original: "China Standard Time", Applied: "Tokyo Standard Time", Pending: null }
                    && events.SequenceEqual(["Taipei Standard Time -> Tokyo Standard Time True"]));
            else
                Check("w25b restart null asks on home without touching ledger", plan.State == TimeZonePlanState.Ask
                    && zone.Sets == 0 && store.Writes == 0 && store.Read() == before
                    && MainTimeZone.Build("Asia/Tokyo", taipei, now, settings, before, false, false, accountDecision: persisted)
                        is { State: "ask", Prompt: not null });
        }

        foreach (var entry in new[] { "home", "post-switch" })
        using (var f = new AccountFixture())
        {
            foreach (var (answer, expected) in new[] { ("accept", "switch"), ("decline", "keep") })
            {
                f.Store.SetCurrentTimeZoneChoice("Asia/Tokyo", answer);
                var saved = f.Store.Current;
                Check("w25b " + entry + " answer persists shared account field " + answer,
                    saved.TimeZoneChoice == expected && saved.TimeZoneChoiceTarget == "Tokyo Standard Time"
                    && AccountTimeZone.Choice(saved, "Asia/Tokyo") == expected
                    && File.ReadAllText(f.Store.FilePath("accounts.json")).Contains("\"timeZoneChoice\": \"" + expected + "\""));
            }
        }
        using (var f = new AccountFixture())
        {
            f.Store.RecordTimeZone(f.From, "Asia/Tokyo");
            var legacy = new TimeZoneSection(); legacy.Decisions["Tokyo Standard Time"] = "accept";
            legacy.Decisions["Korea Standard Time"] = "accept";
            Check("w25b legacy acceptance migrates only to current account", f.Store.SyncCurrentTimeZone("Asia/Tokyo", legacy) == "switch"
                && f.Store.Current is { TimeZoneChoice: "switch", TimeZoneChoiceTarget: "Tokyo Standard Time" }
                && f.Store.Catalog().Accounts[1].TimeZoneChoice is null && legacy.Decisions.Count == 0);
            Check("w25b changed exit invalidates choice and binding", f.Store.SyncCurrentTimeZone("Asia/Seoul", legacy) is null
                && f.Store.Current is { TimeZoneChoice: null, TimeZoneChoiceTarget: null, ExitTimeZone: "Asia/Seoul" });
            Check("w25b returning to old exit does not revive choice", f.Store.SyncCurrentTimeZone("Asia/Tokyo", legacy) is null);
            legacy.Decisions["Tokyo Standard Time"] = "decline";
            Check("w25b legacy decline migrates to keep", f.Store.SyncCurrentTimeZone("Asia/Tokyo", legacy) == "keep");
            Check("w25b account choice cannot apply to another Windows id", AccountTimeZone.Choice(f.Store.Current, "Asia/Seoul") is null);
            f.Store.SetLine(f.From.Id, new("A1", []), ["A1"], exitTimeZone: "Asia/Seoul");
            Check("w25b line region change clears choice", f.Store.Current.TimeZoneChoice is null);
            f.Store.SetCurrentTimeZoneChoice("Asia/Tokyo", "switch");
            f.Store.RecordLineObservation("A1", "1.2.3.4", "Asia/Seoul");
            Check("w25b primary observation clears obsolete choice", f.Store.Current.TimeZoneChoice is null);
            f.Store.SetCurrentTimeZoneChoice("Asia/Shanghai", "keep");
            f.Store.RecordTimeZone(f.Store.Current, "Asia/Hong_Kong");
            Check("w25b equivalent IANA exits preserve Windows choice", f.Store.Current.TimeZoneChoice == "keep");
        }
        var oldSettings = new TimeZoneSection(); oldSettings.Decisions["Tokyo Standard Time"] = "accept";
        Check("w25b plan never reads obsolete global answers", TimeZoneSync.Plan("Asia/Tokyo", taipei, now, oldSettings).State == TimeZonePlanState.Ask);
        var matchedZone = new FakeZone { Id = "Tokyo Standard Time" };
        var matchedStore = new W25bZoneStore();
        var matchedSync = new TimeZoneSync(matchedZone, matchedStore);
        matchedSync.Reconcile("Asia/Tokyo", TimeZoneInfo.FindSystemTimeZoneById(matchedZone.Id), now, new(), "switch");
        Check("w25b matched reconcile and direct apply never write Pending", matchedSync.Apply(matchedZone.Id)
            && matchedZone.Sets == 0 && matchedStore.Writes == 0 && matchedStore.State is null);
        var sameZone = new FakeZone { Id = taipei.Id }; var sameStore = new W25bZoneStore();
        new TimeZoneSync(sameZone, sameStore).Reconcile("Asia/Singapore", taipei, now, new(), "keep");
        Check("w25b same offset still switches automatically", sameZone.Sets == 1 && sameZone.Id == "Singapore Standard Time");
    }
}
