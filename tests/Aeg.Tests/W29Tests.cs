using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class W29Browser : IAccountBrowser
    {
        public bool Running = true, CloseOk = true;
        public int Closes;
        public bool AnyRunning(out string? profile) { profile = null; return Running; }
        public bool Close(TimeSpan grace) { Closes++; if (CloseOk) Running = false; return CloseOk; }
        public Aeg.Core.Apps.LaunchResult Launch(string profile) => throw new InvalidOperationException();
        public bool VerifyLaunched(Aeg.Core.Apps.LaunchResult result, string profile, TimeSpan timeout) => false;
    }

    private static void TestW29()
    {
        var f = new TransactionFixture();
        Directory.CreateDirectory(f.Data);
        try
        {
            File.WriteAllBytes(f.Config.Path, f.Files.Read(f.Config.Path));
            var paths = BuiltinPaths.For(f.Data);
            new FinalizeFiles().Write(paths.Subscription, f.Files.Read(paths.Subscription));
            BuiltinSetup.PreserveSubscription(f.Data);
            File.Delete(paths.Subscription);
            f.Files.Delete(f.Paths.Exe); f.Files.Delete(f.Paths.Config);
            f.Files.Write(f.Paths.State, JsonSerializer.SerializeToUtf8Bytes(new CoreHost.CoreState(true)));
            f.Runtime.Closed = true;
            Check("w29 existing config missing core requires startup reinstall", File.Exists(f.Config.Path)
                && BuiltinSetup.NeedsCoreReinstall(f.Config, f.Data));
            var restored = BuiltinSetup.RestoreCore(f.Config, f.Data, f.Transaction());
            Check("w29 reinstall uses generation transaction and restores saved subscription with closed gate", restored.Ok
                && f.Starts == 1 && f.Files.Read(f.Paths.Exe).SequenceEqual(f.Files.Read(f.Source))
                && f.Files.Exists(f.Paths.Config) && File.Exists(paths.Subscription) && CoreHost.ReadQuarantined(f.Data));
            var config = Config();
            var failed = new PreflightOutcome(new[] { "PF-10", "PF-16", "PF-17" }.Select(id => new CheckResult
                { Id = id, Title = id, Status = CheckStatus.Fail }).ToArray(), [], null, null);
            var passed = failed with { Results = failed.Results.Select(r => new CheckResult
                { Id = r.Id, Title = r.Title, Status = CheckStatus.Pass }).ToArray() };
            using var controller = new GuardController(config, new AuditLog(Path.Combine(f.Data, "audit")));
            controller.ProtectionIsolationOverride = _ => { };
            controller.OnProtectionRemoved(new("firewall", 0, 0));
            var remedies = Remediation.ForOutcome(failed, f.Config);
            Check("w29 restored core offers existing UAC repair", remedies.Any(r => r.Kind == RemedyKind.ArmPolicy));
            foreach (var removed in new[] { false, true })
            {
                var snapshot = new SessionSnapshot(GuardState.Quarantined, failed, true, new("fixture"), false, null,
                    [], [], "direct", 7903, true, true, true, CanRepair: remedies.Count > 0, Quarantined: true, ProtectionRemoved: removed);
                var view = MainViewBuilder.BuildView(snapshot, "w29");
                Check("w29 isolation retains repair and blocking IDs removed=" + removed, view.State == "isolated"
                    && view.CanRepair && view.Issues.Select(i => i.Id).SequenceEqual(new[] { "PF-10", "PF-16" }) /* PF-16/17 share one headline since 1.0.0 */
                    && view.Entries.All(e => !e.Ready) && !view.Title.Contains("账号恢复"));
                var log = LaunchFlow.CheckSummary(failed, removed);
                Check("w29 recheck log counts problems without internal IDs removed=" + removed, failed.Blocking.All(r => !log.Contains(r.Id)) && log.Contains($"有 {failed.Blocking.Count()} 项需要处理"));
            }
            Check("w29 failed repair keeps gate closed", !controller.RecoverProtection(failed, () => true, () => passed)
                && controller.ProtectionRemoved);
            Check("w29 repair and open-route recheck clear removal and quarantine", controller.RecoverProtection(passed,
                () => true, () => passed) && !controller.ProtectionRemoved && controller.State == GuardState.Ready
                && MainViewBuilder.BuildView(new(GuardState.Ready, passed, true, new("fixture"), false, null,
                    [], [], "direct", 7903, true, true, true), "w29").State == "protected");
            using var account = new AccountFixture();
            Check("w29 no journal and verified active never blocks account release", !account.Store.HasJournal
                && !AccountTransaction.BlocksRelease(account.Store, out _));
            var noFailure = MainAccounts.ReadSafely(() => throw new IOException("core unavailable"), recoveryPending: false);
            var realFailure = MainAccounts.ReadSafely(() => throw new IOException("transaction failed"), recoveryPending: true);
            Check("w29 display read failure without transaction does not claim recovery failed", !noFailure.RecoveryFailed);
            Check("w29 real account recovery failure remains visible", realFailure.RecoveryFailed);

            var plan = Uninstaller.Plan(new(null, ScriptState.Missing, null, ["firefox"]));
            var executor = new FakeUninstall { Fail = "preflight" };
            var initial = Uninstaller.Execute(plan, executor, f.Data);
            initial = initial with { Steps = initial.Steps.Select(s => s.Id == "preflight" ? s with { Detail = "请先关闭：firefox" } : s).ToArray() };
            var browser = new W29Browser();
            var reruns = 0;
            var retry = Uninstaller.RetryAfterClosingBrowser(initial, () =>
            {
                reruns++; executor.Fail = null; return Uninstaller.Execute(plan, executor, f.Data);
            }, browser, () => false);
            Check("w29 uninstall browser failure closes dedicated browser and reruns complete plan", browser.Closes == 1
                && reruns == 1 && executor.Calls.Count(s => s == "preflight") == 2
                && retry.Steps.All(s => s.Status != UninstallStatus.Failed));
            // VM 0.19.18: child firefox processes outlive the main one; rerun only after they are gone.
            var lingering = 3; var rerunAt = -1;
            Uninstaller.RetryAfterClosingBrowser(initial, () => { rerunAt = lingering; return retry; }, new W29Browser(),
                () => lingering-- > 0, TimeSpan.FromSeconds(5));
            Check("w29 uninstall retry waits for lingering dedicated firefox processes before rerun", rerunAt <= 0);
            var stuckRuns = 0;
            var stuck = Uninstaller.RetryAfterClosingBrowser(initial, () => { stuckRuns++; return initial; }, new W29Browser(),
                () => true, TimeSpan.FromMilliseconds(300));
            Check("w29 uninstall retry still reruns after settle timeout and keeps retry available", stuckRuns == 1 && Uninstaller.CanRetryBrowser(stuck));
            browser = new W29Browser { CloseOk = false };
            Check("w29 failed browser close does not rerun uninstall", ReferenceEquals(initial,
                Uninstaller.RetryAfterClosingBrowser(initial, () => { reruns++; return retry; }, browser)) && reruns == 1);
            var table = new List<AccountBrowser.BrowserProcess> {
                new(10, 1, "firefox.exe -profile \"" + Path.Combine(f.Data, "browser", "profile") + "\""),
                new(11, 10, "firefox.exe -contentproc"), new(20, 1, "firefox.exe -no-remote") };
            Check("w29 browser close selects dedicated profile tree and leaves unrelated browser alone",
                AccountBrowser.CloseTargets(table).SetEquals([10, 11]));
        }
        finally { Directory.Delete(f.Data, true); }
    }
}
