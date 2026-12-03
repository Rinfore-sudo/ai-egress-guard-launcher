using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestAccountsW19a()
    {
        foreach (var scenario in new[] { "repaired", "unfixable", "mixed", "limit", "failed-reprovision", "unhealthy" })
        {
            using var f = new AccountFixture();
            var cfg = Config(); cfg.Clash.Mode = "builtin";
            cfg.Mihomo.PinnedEgress = "A1"; cfg.Mihomo.AllowIndirectPinnedGroup = true;
            using var host = new QuarantineAccountHost(f.DirectoryPath, cfg);
            using var client = new MihomoClient(host);
            var audit = new AuditLog(Path.Combine(f.DirectoryPath, "audit"));
            using var controller = new GuardController(cfg, audit);
            var messages = new List<string>(); controller.Message += messages.Add;
            var runtime = new AccountRuntime(cfg, new TimeZoneSync(new FakeZone(), new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "zone.json"))), controller, new AccountBrowser());
            var fake = f.Fake();
            f.Store.Write("journal.json", new AccountJournal(Guid.NewGuid().ToString(), f.From.Id, f.To.Id, fake.Snapshot(true), "rolled-back"));
            fake.QuarantineAction = host.SetQuarantined;
            fake.GateAction = () => AccountRuntime.CloseGate(cfg, client);
            fake.OnRelease = () => client.SelectProxy(cfg.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName);
            var checks = 0; var repairs = 0; var waits = 0;
            fake.CheckAction = () =>
            {
                var passed = runtime.FullCheck(() =>
                {
                    checks++;
                    Check("accounts recovery clears stale quarantine before every check " + scenario + checks, !host.IsQuarantined());
                    var results = AccountProtectionChecks(cfg, client, accountRecovery: true).Results.ToList();
                    if (scenario is "unfixable" or "mixed") results.Add(new()
                        { Id = "PF-12", Title = "direct control", Status = CheckStatus.Fail, Detail = "直连负控制未通过" });
                    if (checks == 1 || scenario is "limit" or "failed-reprovision" or "mixed") results.Add(new()
                        { Id = "PF-28", Title = "managed config", Status = CheckStatus.Fail, Detail = "受管配置是旧版本，需要更新" });
                    return new(results, [], null, null);
                }, outcome => AccountRuntime.AutoFixes(outcome, cfg, false), fix =>
                {
                    repairs++;
                    Check("accounts recovery selects Reprovision for old PF28 " + scenario + repairs, fix.Kind == RemedyKind.Reprovision);
                    // Simulate FinalizeRuntime after a core restart; the account journal keeps it closed.
                    client.SelectProxy(cfg.Mihomo.ProtectedGroup, cfg.Mihomo.RejectName);
                    host.Calls.Add("reprovision:" + host.Selected);
                    Check("accounts recovery Reprovision keeps protected group REJECT " + scenario + repairs,
                        host.Selected == "REJECT" && f.Store.HasJournal && !fake.Calls.Contains("release"));
                    // A restarted owner may have restored an older state.json. Clear it again before checking.
                    host.SetQuarantined(true);
                    return new(scenario != "failed-reprovision", "fixture repair");
                }, () =>
                {
                    waits++;
                    host.Calls.Add("healthy:" + host.Selected);
                    return scenario != "unhealthy";
                }, () => host.SetQuarantined(false));
                fake.FailedCheckIds = runtime.FailedCheckIds;
                fake.FailedCheckDetails = runtime.FailedCheckDetails;
                return passed;
            };
            var tx = new AccountTransaction(f.Store, fake, fake, fake, diagnostic: controller.AccountError);
            var result = new AccountRecovery(tx).RecoverAsync().GetAwaiter().GetResult();
            if (scenario == "repaired")
            {
                Check("accounts recovery old PF28 repairs then succeeds and removes journal", result.Recovered && !f.Store.HasJournal
                    && !host.IsQuarantined() && !fake.Quarantined && f.CompleteFrom && checks == 2 && repairs == 1 && waits == 1);
                Check("accounts recovery opens only after passing check", fake.Calls.IndexOf("check") < fake.Calls.IndexOf("release")
                    && host.Calls.IndexOf("reprovision:REJECT") < host.Calls.IndexOf("select:" + ClashProvisioner.PinnedGroupName));
            }
            else
            {
                Check("accounts recovery failure retains journal and isolation " + scenario, !result.Recovered && f.Store.HasJournal
                    && host.IsQuarantined() && fake.Quarantined && host.Selected == "REJECT" && !fake.Calls.Contains("release"));
                using var entries = ReadAccountAudit(audit);
                var entry = entries.RootElement.EnumerateArray().Last();
                var blocker = scenario is "unfixable" or "mixed" ? "PF-12：直连负控制未通过"
                    : scenario == "unhealthy" ? "PF-01：恢复修复后等待内核健康超时" : "PF-28：受管配置是旧版本，需要更新";
                Check("accounts recovery blocker ID and Detail reach result log and audit " + scenario,
                    result.Message.Contains(blocker) && messages.Any(m => m.Contains(blocker))
                    && entry.GetProperty("message").GetString()!.Contains(blocker));
                if (scenario is "unfixable" or "mixed") Check("accounts recovery stops when any blocker has no auto fix " + scenario, repairs == 0 && checks == 1);
                if (scenario == "limit") Check("accounts recovery repair loop bounded by MaxRounds", repairs == LaunchFlow.MaxRounds && checks == LaunchFlow.MaxRounds + 1 && waits == repairs);
                if (scenario == "failed-reprovision") Check("accounts recovery failed Reprovision is not repeated", repairs == 1 && checks == 2);
            }
        }
        using (var f = new AccountFixture())
        {
            var cfg = Config(); cfg.Clash.Mode = "builtin";
            var old = new PreflightOutcome([new() { Id = "PF-28", Title = "config", Status = CheckStatus.Fail, Detail = "受管配置是旧版本，需要更新" }], [], null, null);
            Check("accounts recovery hand edited script still needs user decision", AccountRuntime.AutoFixes(old, cfg, true).Count == 0);
            var mixed = old with { Results = old.Results.Append(new CheckResult
                { Id = "PF-22", Title = "mode", Status = CheckStatus.Fail, Detail = "需要规则模式" }).ToArray() };
            Check("accounts recovery hand edited script blocks partial automatic repairs", AccountRuntime.AutoFixes(mixed, cfg, true).Count == 0);
        }
    }
}
