using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestAccountsW28()
    {
        foreach (var scenario in new[] { "retry", "startup", "denied", "decision", "unchanged", "route-failed" })
        {
            using var f = new AccountFixture();
            var fake = f.Fake();
            var snapshot = fake.Snapshot(true);
            f.Store.Write("journal.json", new AccountJournal(Guid.NewGuid().ToString(), f.From.Id, f.To.Id, snapshot, "rollback-verified"));
            var config = Config(); config.Clash.Mode = "builtin";
            var audit = new AuditLog(Path.Combine(f.DirectoryPath, "audit"));
            using var controller = new GuardController(config, audit);
            controller.ProtectionIsolationOverride = _ => { };
            controller.OnProtectionRemoved(new("firewall", 0, 0));
            var adminCalls = 0;
            var safeCalls = 0;
            var checks = 0;
            var rulesWritten = false;
            var safeFixed = false;
            var needsAdmin = false;
            var sequence = new List<string>();
            RemedyResult AdminRepair(Remedy remedy)
            {
                adminCalls++; sequence.Add("admin");
                Check("w28 reuses one ArmPolicy remedy " + scenario, remedy == Remediation.Arm && f.Store.HasJournal && f.Machine.Gated);
                if (scenario == "denied") return new(false, "提权被取消（UAC 未确认）");
                rulesWritten = scenario != "unchanged";
                return new(true, "written");
            }
            var runtime = new AccountRuntime(config,
                new TimeZoneSync(new FakeZone(), new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "zone.json"))), controller, new AccountBrowser())
            {
                UserRecoveryRepair = scenario == "startup" ? null : AdminRepair,
                RecoveryNeedsAdminChanged = value => needsAdmin = value
            };
            PreflightOutcome Outcome()
            {
                var results = new List<CheckResult>();
                if (!rulesWritten) results.AddRange(new[] { "PF-10", "PF-16", "PF-17" }.Select(id => new CheckResult
                    { Id = id, Title = id, Status = CheckStatus.Fail, Detail = "rules missing" }));
                if (!safeFixed) results.Add(new() { Id = "PF-22", Title = "mode", Status = CheckStatus.Fail });
                if (scenario == "decision") results.Add(new() { Id = "PF-09", Title = "firewall disabled", Status = CheckStatus.Fail, Detail = "请启用防火墙" });
                return new(results, [], null, null);
            }
            fake.CheckAction = () =>
            {
                var passed = runtime.FullCheck(() => { checks++; sequence.Add("check"); return Outcome(); },
                    outcome => AccountRuntime.AutoFixes(outcome, config, false, runtime.UserRecoveryRepair is not null),
                    remedy => { safeCalls++; safeFixed = true; return new(true, "fixed"); },
                    () => true, () => { }, runtime.UserRecoveryRepair);
                fake.FailedCheckIds = runtime.FailedCheckIds;
                fake.FailedCheckDetails = runtime.FailedCheckDetails;
                fake.FailureReason = runtime.FailureReason;
                return passed;
            };
            fake.ReleaseCheckAction = s => runtime.ReleaseAfterCheck(s, () =>
            {
                sequence.Add("release");
                Check("w28 release follows successful repair recheck " + scenario, rulesWritten && checks >= 2 && f.Store.HasJournal);
                return fake.ReleaseUnchecked(s);
            }, () => scenario == "route-failed"
                ? new([new() { Id = "PF-08", Title = "route", Status = CheckStatus.Fail }], [], null, null) : Outcome());
            fake.OnCompleted = () => controller.AccountReleased();
            var result = new AccountRecovery(new AccountTransaction(f.Store, fake, fake, fake, diagnostic: controller.AccountError))
                .RecoverAsync().GetAwaiter().GetResult();
            if (scenario == "retry")
            {
                Check("w28 explicit retry repairs once rechecks deletes journal releases and clears ProtectionRemoved",
                    result.Recovered && adminCalls == 1 && safeCalls == 1 && checks == 2 && !f.Store.HasJournal
                    && !fake.Quarantined && f.CompleteFrom && !controller.ProtectionRemoved && !needsAdmin
                    && sequence.SequenceEqual(["check", "admin", "check", "release"]));
            }
            else
            {
                Check("w28 failure preserves isolation journal and ProtectionRemoved " + scenario,
                    !result.Ok && !result.Recovered && f.Store.HasJournal && fake.Quarantined && controller.ProtectionRemoved);
                Check("w28 elevation budget and decision handling " + scenario,
                    adminCalls == (scenario is "startup" or "decision" ? 0 : 1));
                if (scenario is "startup" or "decision")
                    Check("w28 unattended and decision blockers make no repairs " + scenario, safeCalls == 0 && checks == 1
                        && runtime.FailedCheckIds.Contains("PF-10") && (scenario != "decision" || result.Message.Contains("PF-09：请启用防火墙")));
                if (scenario == "denied")
                {
                    using var entries = ReadAccountAudit(audit);
                    var recoveryError = entries.RootElement.EnumerateArray().Single(e => e.GetProperty("event").GetString() == "account_recovery_error");
                    Check("w28 UAC denial reports exact banner and failure IDs once without rechecking",
                        checks == 1 && result.Message.Contains(AccountRuntime.RecoveryAdminRequired)
                        && recoveryError.GetProperty("message").GetString()!.Contains(AccountRuntime.RecoveryAdminRequired)
                        && new[] { "PF-10", "PF-16", "PF-17" }.All(id => recoveryError.GetProperty("message").GetString()!.Contains(id)));
                }
            }
            var view = new MainAccounts(true, null, true, f.From.Id, null, null, f.Store.HasJournal, [], [],
                RecoveryFailed: !result.Recovered, RecoveryNeedsAdmin: needsAdmin);
            using var json = JsonDocument.Parse(JsonSerializer.Serialize(view, UiJson.Options));
            Check("w28 account view recoveryNeedsAdmin reflects repairable failed checks " + scenario,
                json.RootElement.GetProperty("recoveryNeedsAdmin").GetBoolean() == (scenario is not ("retry" or "route-failed")));
        }
        var cfg = Config(); cfg.Clash.Mode = "builtin";
        foreach (var check in new[] {
            new CheckResult { Id = "PF-09", Title = "firewall", Status = CheckStatus.Fail },
            new CheckResult { Id = "PF-10", Title = "firewall", Status = CheckStatus.Pass },
            new CheckResult { Id = "PF-10", Title = "browser", Status = CheckStatus.Fail, Detail = Aeg.Core.Browser.BrowserRepair.MissingDetail } })
            Check("w28 nonadmin or passing checks do not request admin " + check.Id + check.Status + check.Detail,
                !AccountRuntime.RecoveryNeedsAdmin(new([check], [], null, null), cfg));
    }
}
