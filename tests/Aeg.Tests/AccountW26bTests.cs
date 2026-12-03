using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static JsonDocument ReadAccountAudit(AuditLog audit) => JsonDocument.Parse("["
        + File.ReadAllText(audit.CurrentFile).Trim().Replace("}\r\n{", "},{").Replace("}\n{", "},{") + "]");

    private static void TestAccountsW26b()
    {
        using (var f = new AccountFixture())
        {
            var fake = f.Fake("launch");
            var initialChecks = 0;
            fake.CheckAction = () => ++initialChecks == 1;
            fake.FailedCheckDetails = ["PF-10：" + BrowserRepair.MissingDetail];
            var ordinaryChecks = 0;
            var initial = AccountSwitchFlow.RunAsync(() => fake.Transaction().SwitchAsync(f.To.Id),
                () => { ordinaryChecks++; return Task.CompletedTask; }, () => { }).GetAwaiter().GetResult();
            var journal = f.Store.Read<AccountJournal>("journal.json")!;
            Check("w26b failed rollback retains rollback-verified without blocked ordinary check", !initial.Ok && !initial.Recovered
                && journal.Step == "rollback-verified" && initialChecks == 2 && ordinaryChecks == 0 && fake.Quarantined);
            Check("w26b failed transaction clears progress even with journal", MainAccountSwitch.WhileRunning(journal, false, true) is null
                && MainAccountSwitch.WhileRunning(journal, true, true) is null);

            var diagnostics = new List<(string Kind, string Message)>();
            var retryChecks = 0;
            var retryFake = f.Fake();
            retryFake.CheckAction = () => { retryChecks++; return false; };
            retryFake.FailedCheckDetails = ["PF-10：" + BrowserRepair.MissingDetail];
            var transaction = new AccountTransaction(f.Store, retryFake, retryFake, retryFake,
                diagnostic: (kind, ex) => diagnostics.Add((kind, ex.Message)));
            var recovery = new AccountRecovery(transaction);
            Check("w26b retry starts fresh progress from retained journal", MainAccountSwitch.WhileRunning(journal, true, false)?.Step == "rollback-node");
            var failed = recovery.RecoverAsync().GetAwaiter().GetResult();
            Check("w26b failed retry reruns full check and records recovery event with reason", retryChecks == 1
                && !failed.Ok && !failed.Recovered && failed.Code == "browser-missing"
                && failed.Message.Contains("PF-10：" + BrowserRepair.MissingDetail)
                && diagnostics.Count(d => d.Kind == "account_recovery_error" && d.Message.Contains("PF-10：" + BrowserRepair.MissingDetail)) == 1
                && f.Store.HasJournal && retryFake.Quarantined && !retryFake.Calls.Contains("release"));

            var config = Config();
            using var controller = new GuardController(config, new AuditLog(Path.Combine(f.DirectoryPath, "audit"), memoryOnly: true));
            var runtime = new AccountRuntime(config, new TimeZoneSync(new FakeZone(), new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "zone.json"))), controller, new AccountBrowser());
            var sequence = new List<string>();
            var repaired = false;
            retryFake.CheckAction = () =>
            {
                var ok = runtime.FullCheck(() =>
                {
                    sequence.Add("check");
                    return new PreflightOutcome(repaired ? [] : [new CheckResult
                        { Id = "PF-28", Title = "managed config", Status = CheckStatus.Fail, Detail = "受管配置是旧版本，需要更新" }], [], null, null);
                }, outcome => AccountRuntime.AutoFixes(outcome, config, false), _ =>
                {
                    sequence.Add("repair"); repaired = true;
                    return new(true, "repaired");
                }, () => { sequence.Add("healthy"); return true; }, () => { });
                retryFake.FailedCheckDetails = runtime.FailedCheckDetails;
                return ok;
            };
            retryFake.OnRelease = () =>
            {
                sequence.Add("release");
                Check("w26b release follows successful recheck and precedes journal deletion", f.Store.HasJournal && repaired && runtime.FailedCheckIds.Count == 0);
            };
            retryFake.OnCompleted = () => sequence.Add(f.Store.HasJournal ? "journal-present" : "deleted");
            var recovered = recovery.RecoverAsync().GetAwaiter().GetResult();
            Check("w26b repair environment then retry succeeds through safe repair and recheck", recovered.Recovered
                && recovered.Code is null && f.CompleteFrom && !retryFake.Quarantined && !f.Store.HasJournal
                && sequence.SequenceEqual(["check", "repair", "healthy", "check", "release", "deleted"]));
            Check("w26b successful recovery clears progress", MainAccountSwitch.WhileRunning(f.Store.Read<AccountJournal>("journal.json"), true, false) is null
                && MainAccountSwitch.WhileRunning(journal, false, false) is null);
        }

        var passed = new PreflightOutcome([], [], null, null);
        var snapshot = new SessionSnapshot(GuardState.Ready, passed, true, new("A1"), false, null, [], [], "direct", 7903, true, true, true);
        foreach (var pending in new[] { "journal", "quarantined", "recovery-failed" })
        {
            var isolated = snapshot with { AccountRecoveryPending = pending != "quarantined", Quarantined = pending == "quarantined" };
            var view = MainViewBuilder.BuildView(isolated, "w26b");
            // W29: plain quarantine (no account transaction) must not claim an unfinished account recovery.
            var expected = pending == "quarantined" ? "已隔离" : "已隔离：账号恢复未完成";
            Check("w26b isolation overrides stale ready status and disables launch " + pending,
                isolated.StatusText == expected && view.State == "isolated" && view.Title == isolated.StatusText
                && view.Entries.All(e => !e.Ready && (pending == "quarantined" ? !string.IsNullOrEmpty(e.Reason) : e.Reason == isolated.StatusText)));
        }
        // W44: the status bar reads like the main card ("已受保护"), no longer the bare state word "可以启动".
        Check("w26b completed recovery restores launch availability", snapshot.StatusText == "已受保护"
            && MainViewBuilder.BuildView(snapshot, "w26b").Entries.All(e => e.Ready));

        using (var f = new AccountFixture())
        {
            var zone = new FakeZone { Id = "Taipei Standard Time" };
            var audit = new AuditLog(Path.Combine(f.DirectoryPath, "audit"));
            using var controller = new GuardController(Config(), audit);
            var runtime = new AccountRuntime(Config(), new TimeZoneSync(zone, new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "zone.json"))), controller, new AccountBrowser());
            var fake = f.Fake();
            var original = fake.Snapshot(true) with { TimeZone = new("Tokyo Standard Time", null) };
            f.Store.Write("journal.json", new AccountJournal(Guid.NewGuid().ToString(), f.From.Id, f.To.Id, original, "rollback-verified"));
            fake.RestoreAction = s => runtime.RestoreTimeZone(s.TimeZone);
            var recovered = new AccountRecovery(fake.Transaction()).RecoverAsync().GetAwaiter().GetResult();
            using var entries = ReadAccountAudit(audit);
            var entry = entries.RootElement.EnumerateArray().Single(e => e.GetProperty("event").GetString() == "timezone_restore");
            Check("w26b recovery restores Tokyo and records timezone_restore", recovered.Recovered && zone.Id == "Tokyo Standard Time"
                && entry.GetProperty("from").GetString() == "Taipei Standard Time"
                && entry.GetProperty("to").GetString() == "Tokyo Standard Time"
                && entry.GetProperty("result").GetBoolean());
        }
    }
}
