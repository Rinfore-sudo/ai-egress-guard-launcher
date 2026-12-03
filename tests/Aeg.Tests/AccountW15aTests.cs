using System.Diagnostics;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Quarantine;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestAccountsW15a()
    {
        using (var f = new AccountFixture())
        {
            File.WriteAllText(f.Store.FilePath("accounts.json"), "{");
            var view = MainAccounts.ReadSafely(() => { _ = f.Store.Current; throw new Exception(); });
            Check("accounts corrupt catalog view survives with recoveryFailed", view.RecoveryFailed && view.Reason!.Contains("恢复"));
            var failed = false;
            var request = KycRequest.ReadSafely(() => new(f.Store.Current.BrowserProfile, "unused", f.Store.Current.Id), () => failed = true);
            Check("accounts corrupt catalog KYC request survives without fallback profile", failed && request.AccountId == "recovery-failed" && request.Profile == "");
        }
        using (var f = new AccountFixture())
        {
            using var locked = new FileStream(f.Store.FilePath("accounts.json"), FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            Check("accounts locked catalog view survives", MainAccounts.ReadSafely(() => { _ = f.Store.Current; return null!; }).RecoveryFailed);
        }
        using (var f = new AccountFixture())
        {
            var external = Path.Combine(f.DirectoryPath, "external"); Directory.CreateDirectory(external);
            var parent = Path.Combine(f.DirectoryPath, "relocated-user");
            using (var p = Process.Start(new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + parent + "\" \"" + external + "\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })) { p!.WaitForExit(); }
            try
            {
                var root = Path.Combine(parent, "accounts");
                var store = new AccountStore(root, f.Claimed); store.Enable("linked-parent", new("A", []), new());
                Check("accounts linked ancestor above account root is allowed", store.Current.Name == "linked-parent");
                var child = Path.Combine(root, "profiles");
                using (var p = Process.Start(new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + child + "\" \"" + f.Claimed + "\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })) { p!.WaitForExit(); }
                try { Check("accounts link inside account root rejected", AccountThrows(() => store.ProfilePath(Guid.NewGuid().ToString()))); }
                finally { if (Directory.Exists(child)) Directory.Delete(child); }
                Check("accounts linked account root rejected", AccountThrows(() => new AccountStore(parent, f.Claimed)));
            }
            finally { if (Directory.Exists(parent)) Directory.Delete(parent); }
            var unused = new AccountStore(Path.Combine(f.DirectoryPath, "unused"), Path.Combine(f.DirectoryPath, "unreadable-profile"));
            Check("accounts unused store does not block release", !AccountTransaction.BlocksRelease(unused, out _));
        }
        foreach (var scenario in new[] { "ask", "unknown", "automatic" })
        {
            using var f = new AccountFixture(); var fake = f.Fake();
            var applied = 0;
            var plan = new TimeZonePlan(scenario == "ask" ? TimeZonePlanState.Ask : scenario == "unknown" ? TimeZonePlanState.Unknown : TimeZonePlanState.AutoSwitch, "Tokyo Standard Time", true);
            fake.TimeZoneAction = _ => AccountRuntime.ApplyTimeZonePlan(plan, scenario == "automatic", _ => { applied++; return false; });
            var result = fake.Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("accounts timezone continues switch " + scenario, result.Ok && applied == 0 && f.Store.Active().Active == f.To.Id && f.Machine.Zone == f.Zone);
        }
        using (var f = new AccountFixture())
        {
            var profile = f.To.BrowserProfile;
            var table = new List<AccountBrowser.BrowserProcess> { new(202, 101, "firefox.exe --profile \"" + profile + "\""), new(303, 202, "firefox.exe -contentproc"), new(404, 303, "firefox.exe -contentproc") };
            var main = AccountBrowser.MainProcess(table, profile);
            Check("accounts Firefox launcher exited main found by profile", main?.ProcessId == 202 && AccountBrowser.ProcessTree(table, main.ProcessId).SetEquals([202, 303, 404]));
            Check("accounts Firefox children without profile do not block main", table.Count(AccountBrowser.Dedicated) == 1);
            var kyc = new AccountBrowser.BrowserProcess(500, 1, "firefox.exe -profile \"" + Path.Combine(f.DirectoryPath, "kyc-tmp", "test") + "\"");
            Check("accounts Firefox excludes KYC double profile flag", !AccountBrowser.Dedicated(kyc) && AccountBrowser.Profile(table[0].CommandLine) == profile);
        }
        using (var f = new AccountFixture())
        {
            var config = Config(); config.Clash.Mode = "builtin"; config.Mihomo.PinnedEgress = "A1"; config.Egress = AccountStore.Clone(f.From.EgressRules);
            var runtime = AccountTestRuntime(config);
            Check("accounts consistency accepts owner primary", AccountConsistency.Check(config, f.Store, runtime, []).Ok);
            config.Mihomo.PinnedEgress = "A2"; runtime = AccountTestRuntime(config);
            Check("accounts consistency accepts owner backup", AccountConsistency.Check(config, f.Store, runtime, []).Ok);
            config.Mihomo.PinnedEgress = "B1";
            Check("accounts consistency detects wrong fixed node", !AccountConsistency.Check(config, f.Store, AccountTestRuntime(config), []).Ok);
            config.Mihomo.PinnedEgress = "A1"; config.Egress.AllowedAsns = ["AS9"];
            Check("accounts consistency detects wrong egress rules", !AccountConsistency.Check(config, f.Store, AccountTestRuntime(config), []).Ok);
            config.Egress = AccountStore.Clone(f.From.EgressRules); config.Mihomo.OwnerRejectPaths = ["owner.exe"];
            Check("accounts consistency detects wrong owner rejection", !AccountConsistency.Check(config, f.Store, AccountTestRuntime(config), ["owner.exe"]).Ok);
            config.Mihomo.OwnerRejectPaths = null;
            var mismatch = AccountConsistency.Check(config, f.Store, AccountTestRuntime(config) with { Pinned = new(["B1"], "B1") }, []);
            Check("accounts consistency detects actual runtime node drift", !mismatch.Ok);
            var outcome = new PreflightOutcome([mismatch.Result], [], null, null);
            var actions = new FakeQuarantine();
            var report = new MonitorReport();
            var isolated = PreflightIsolation.ExecuteIfNeeded(outcome, false, report, trigger => QuarantineRunner.ExecuteWithActions(actions, trigger), true);
            Check("accounts mismatch uses PF leak isolation even without processes or during maintenance", isolated?.Trigger == "preflight:AC-01" && actions.Calls.Contains("stop") && report.State == GuardState.Quarantined);
            f.Store.Write("active.json", new ActiveAccount(f.To.Id, f.From.Id, "verified", DateTimeOffset.UtcNow));
            config.Mihomo.PinnedEgress = "B1"; config.Egress = AccountStore.Clone(f.To.EgressRules);
            Check("accounts consistency nonowner requires owner paths", !AccountConsistency.Check(config, f.Store, AccountTestRuntime(config), ["owner.exe"]).Ok);
            config.Mihomo.OwnerRejectPaths = ["owner.exe"];
            Check("accounts consistency accepts nonowner runtime rules", AccountConsistency.Check(config, f.Store, AccountTestRuntime(config), ["owner.exe"]).Ok);
            Check("accounts consistency detects missing actual runtime owner rule", !AccountConsistency.Check(config, f.Store, AccountTestRuntime(config) with { Rules = [] }, ["owner.exe"]).Ok);
        }
        Check("accounts recovery script preserves account authority and journal ASCII", Recovery.Script.All(c => c < 128) && !Recovery.Script.Contains("active.json") &&
            Recovery.Script.Contains("journal.json") && !Recovery.Script.Contains("Remove-Item $journalPath") &&
            Recovery.Script.Contains("Desktop-Save") && Recovery.Script.Contains("Remove-NetFirewallRule") && Recovery.Script.Contains("tzutil.exe"));
        // VM test 8 step 37: the Desktop block ran first and its "return" skipped the network restore.
        Check("recovery script restores network before Desktop and never returns early",
            Recovery.Script.IndexOf("Remove-NetFirewallRule", StringComparison.Ordinal) < Recovery.Script.IndexOf("transaction.lock", StringComparison.Ordinal)
            && Recovery.Script.IndexOf("Clear-DnsClientCache", StringComparison.Ordinal) < Recovery.Script.IndexOf("Add-Type -TypeDefinition", StringComparison.Ordinal)
            && !Recovery.Script.Contains("Out-Null\n                return") && !Recovery.Script.Contains("Out-Null\r\n                return")
            && !Recovery.Script.Contains("Desktop recovery stopped") && !Recovery.Script.Contains("Network restored"));
        foreach (var fail in new[] { false, true })
        {
            using var f = new AccountFixture(); var fake = f.Fake(fail ? "verify" : null); var checks = 0; var pushes = 0;
            var result = AccountSwitchFlow.RunAsync(() => fake.Transaction().SwitchAsync(f.To.Id), () => { checks++; return Task.CompletedTask; }, () => pushes++).GetAwaiter().GetResult();
            Check("accounts switch completion full check and push " + (fail ? "rollback" : "success"), result.Ok != fail && checks == 1 && pushes == 1 && !f.Store.HasJournal);
        }
        using (var f = new AccountFixture())
        {
            f.Store.Write("journal.json", new AccountJournal(Guid.NewGuid().ToString(), f.From.Id, f.To.Id, f.Fake().Snapshot(true), "prepared"));
            var result = new AccountRecovery(f.Fake(kill: "gate").Transaction()).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts prepared recovery removes journal without rollback or gate", result.Ok && !f.Store.HasJournal && f.CompleteFrom);
            Check("accounts backup overlap counts as shared", AccountThrows(() => f.Store.SetLine(f.To.Id, new("B1", ["A2"]), ["A1", "A2", "B1"])));
            var preserved = new UninstallExecutor(null, new([], new(null, ScriptState.Missing, null, [])), f.DirectoryPath, f.DirectoryPath, "unused", _ => throw new Exception(), accounts: f.Store).Execute(new("data", "fixture"));
            Check("accounts uninstall retained data reports success", preserved.Status == UninstallStatus.Success && preserved.Detail.Contains("已保留账号资料") && Directory.Exists(f.Claimed));
        }
        foreach (var mode in new[] { "builtin", "verge" })
        {
            var order = Uninstaller.Plan(new(null, ScriptState.Missing, null, []), mode).Steps.Select(s => s.Id).ToList();
            Check("accounts uninstall accounts precede data " + mode, order.IndexOf("accounts") < order.IndexOf("data"));
        }
        foreach (var failure in new[] { "node", "probe", "timezone", "rules", "launch", "verify" })
        {
            using var f = new AccountFixture(); var result = f.Fake(failure).Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("accounts lastError concrete step " + failure, result.ErrorStep is not null && result.Message.Contains("，已回到原账号") && !result.Message.StartsWith("切换失败"));
        }
        Check("accounts contract progress launch and rollback", MainAccounts.Progress("committed-unverified") == "launch" && MainAccounts.Progress("launched") == "verify" && MainAccounts.Progress("rollback-rules") == "rollback-rules");
        foreach (var kind in new[] { UiCommandKind.RetryAccountRecovery, UiCommandKind.ResyncAccount })
            Check("accounts command no args " + kind, CommandSchema.ValidateArgs(kind, new Dictionary<string, string>(), out _) && !CommandSchema.ValidateArgs(kind, new Dictionary<string, string> { ["id"] = "bad" }, out _));
    }
    private static FinalizeRuntime AccountTestRuntime(GuardConfig config) => new(
        [new RuntimeListener { Name = config.Mihomo.ProtectedListener.Name, Proxy = BuiltinConfig.OwnerRejectRules(config).Length == 0 ? config.Mihomo.ProtectedGroup : "",
            Rule = BuiltinConfig.OwnerRejectRules(config).Length == 0 ? "" : "aeg-owner-" + config.Mihomo.ProtectedListener.Name,
            Rules = BuiltinConfig.OwnerRejectRules(config).Append("MATCH," + config.Mihomo.ProtectedGroup).ToArray() }],
        null, new([config.Mihomo.PinnedEgress], config.Mihomo.PinnedEgress), null, false,
        BuiltinConfig.OwnerPatterns(config).Select(p => new RuntimeRule("ProcessPathRegex", p, "REJECT")).ToArray(), "always", ScriptState.Current);

    private static int RunAccountFirefoxSmoke()
    {
        var profile = Path.Combine(Path.GetTempPath(), "aeg-w15a-firefox-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(profile);
        var browser = new AccountBrowser();
        try
        {
            var result = browser.Launch(profile, "about:blank", false);
            var verified = browser.VerifyLaunched(result, profile, TimeSpan.FromSeconds(30));
            var main = AccountBrowser.MainProcess(AccountBrowser.Processes(), profile);
            Console.WriteLine("accounts Firefox smoke launch=" + result + " main=" + main?.ProcessId + " verified=" + verified);
            Check("accounts temporary empty profile real Firefox about blank", verified);
        }
        finally
        {
            // End only this temporary profile's main process and its children.
            var main = AccountBrowser.MainProcess(AccountBrowser.Processes(), profile);
            if (main is not null) try { using var p = Process.GetProcessById(main.ProcessId); p.Kill(true); p.WaitForExit(5000); } catch (ArgumentException) { }
            for (var i = 0; i < 20; i++)
            {
                try { Directory.Delete(profile, true); break; }
                catch (IOException) { Thread.Sleep(250); }
                catch (UnauthorizedAccessException) { Thread.Sleep(250); }
            }
        }
        Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
    }
}
