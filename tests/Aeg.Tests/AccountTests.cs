using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Apps;
using Aeg.Core.Clash;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    // The simulated machine is disk-backed too: recovery never receives the old executor/browser state.
    private sealed record AccountMachine(string Node, TimeZoneSnapshot Zone, bool Owner, bool Gated, string? Browser = null);
    private sealed class AccountFixture : IDisposable
    {
        public string DirectoryPath { get; } = Path.Combine(Path.GetTempPath(), "aeg-accounts-" + Guid.NewGuid().ToString("N"));
        public string Claimed => Path.Combine(DirectoryPath, "original-profile");
        public AccountStore Store => new(Path.Combine(DirectoryPath, "accounts"), Claimed);
        public Account From { get; }
        public Account To { get; }
        public TimeZoneSnapshot Zone { get; } = new("Taipei Standard Time", new("China Standard Time", "Taipei Standard Time", DateTimeOffset.UnixEpoch));
        public string MachinePath => Path.Combine(DirectoryPath, "machine.json");
        public AccountMachine Machine
        {
            get => JsonSerializer.Deserialize<AccountMachine>(File.ReadAllText(MachinePath))!;
            set => File.WriteAllText(MachinePath, JsonSerializer.Serialize(value));
        }
        public AccountFixture()
        {
            Directory.CreateDirectory(Claimed); File.WriteAllText(Path.Combine(Claimed, "login-marker"), "keep");
            From = Store.Enable("A", new("A1", ["A2"]), new() { AllowedAsns = ["AS1"] });
            To = Store.Add("B", new("B1", ["B2"]), new() { AllowedAsns = ["AS1"] }, ["A1", "A2", "B1", "B2"]);
            File.WriteAllText(Path.Combine(To.BrowserProfile, "login-marker"), "target");
            Machine = new("A1", Zone, true, false);
        }
        public AccountFake Fake(string? fail = null, string? kill = null) => new(this, fail, kill);
        public bool CompleteFrom => Store.Active().Active == From.Id && Store.Active().State == "verified" && Machine.Node == "A1" && Machine.Zone == Zone && Machine.Owner && !Machine.Gated;
        public bool CompleteTo => Store.Active().Active == To.Id && Store.Active().State == "verified" && Machine.Node == "B1" && Machine.Zone.Current == "Tokyo Standard Time" && !Machine.Owner && !Machine.Gated;
        public void Dispose() { if (Directory.Exists(DirectoryPath)) Directory.Delete(DirectoryPath, true); }
    }
    private sealed class AccountFake(AccountFixture f, string? failure = null, string? kill = null) : IAccountSteps, IAccountBrowser, IOwnerRules
    {
        public Func<bool>? ExecutableCheck;
        public bool VerifyExecutable() => ExecutableCheck?.Invoke() ?? true;
        private bool failed;
        public bool RestoreFails;
        public bool VerifyFails;
        public bool ReleaseBeforeRestore;
        public AccountProbeVerdict Verdict = AccountProbeVerdict.Pass;
        public Func<string?, bool>? TimeZoneAction;
        public Func<string?, string, bool>? TimeZoneModeAction;
        public Action<string?, string>? PrepareTimeZoneAction;
        public Func<AccountSnapshot, bool>? RestoreAction;
        public string? ProbeTimeZone = "Asia/Tokyo";
        public string? VerificationFailureCode { get; set; }
        public Action<string?, string>? OnTimeZoneDecisionReady;
        public Func<bool>? GateAction;
        public bool CoreRunning = true;
        public bool Quarantined;
        public Action<bool>? QuarantineAction;
        public int RecoveryStarts;
        public readonly List<string> Calls = [];
        public Action? OnRelease;
        public Func<bool>? VerifyRestoreAction;
        private bool Action(string action, Action? effect = null)
        {
            Calls.Add(action);
            effect?.Invoke();
            if (kill == action) throw new OperationCanceledException("simulated process death");
            if (!failed && failure == action) { failed = true; return false; }
            return true;
        }
        public AccountTransaction Transaction(Action<string>? checkpoint = null) => new(f.Store, this, this, this, checkpoint);
        public AccountSnapshot Snapshot(bool owner) => new(f.Machine.Node, f.Machine.Zone, owner, f.From.EgressRules, Quarantined);
        public bool Gate()
        {
            Quarantined = true;
            QuarantineAction?.Invoke(true);
            if (!CoreRunning || GateAction?.Invoke() == false) return false;
            return Action("gate", () => f.Machine = f.Machine with { Gated = true });
        }
        public bool EnsureRecovery()
        {
            Calls.Add("ensure-recovery");
            if (!CoreRunning) { RecoveryStarts++; CoreRunning = true; f.Machine = f.Machine with { Gated = true }; }
            return true;
        }
        public bool SwitchNode(Account target) => Action("node", () => f.Machine = f.Machine with { Node = target.Line.Primary });
        public AccountProbe Probe(Account target) => new(Action("probe") ? Verdict : AccountProbeVerdict.Fail, ProbeTimeZone);
        public bool ApplyTimeZone(string? exit) => TimeZoneAction?.Invoke(exit) ?? Action("timezone", () => f.Machine = f.Machine with { Zone = new("Tokyo Standard Time", new("China Standard Time", "Tokyo Standard Time", DateTimeOffset.UnixEpoch)) });
        public bool ApplyTimeZone(string? exit, string decision) => TimeZoneModeAction?.Invoke(exit, decision) ?? ApplyTimeZone(exit);
        public void PrepareTimeZone(string? exit, string decision) => PrepareTimeZoneAction?.Invoke(exit, decision);
        public bool Apply(bool owner) => Action("rules", () => f.Machine = f.Machine with { Owner = owner });
        public bool Restore(AccountSnapshot snapshot) => !RestoreFails && (RestoreAction?.Invoke(snapshot) ?? true) && Action("restore", () => f.Machine = f.Machine with { Node = snapshot.Node, Zone = snapshot.TimeZone });
        public bool VerifyRestored(AccountSnapshot snapshot)
        {
            if (!f.Machine.Gated) ReleaseBeforeRestore = true;
            return (VerifyRestoreAction?.Invoke() ?? true) && !RestoreFails && f.Machine.Node == snapshot.Node && f.Machine.Zone == snapshot.TimeZone && f.Machine.Owner == snapshot.IsOwner;
        }
        public bool OpenForBrowser(string profile) => Action("open", () => f.Machine = f.Machine with { Gated = false });
        public bool VerifyBrowserPath() => Action("browser-path");
        public Func<AccountSnapshot, bool>? ReleaseCheckAction;
        public bool Release(AccountSnapshot snapshot) => ReleaseCheckAction?.Invoke(snapshot) ?? ReleaseUnchecked(snapshot);
        public bool ReleaseUnchecked(AccountSnapshot snapshot) => AccountRuntime.ReleaseGate(snapshot, value => { Quarantined = value; QuarantineAction?.Invoke(value); },
            () => Action("release", () => { f.Machine = f.Machine with { Gated = false }; OnRelease?.Invoke(); }));
        public Func<bool>? CheckAction;
        public IReadOnlyList<string> FailedCheckIds { get; set; } = [];
        public IReadOnlyList<string> FailedCheckDetails { get; set; } = [];
        public Action? OnCompleted;
        public Action<string?>? OnTimeZoneReady;
        public string? FailureReason { get; set; }
        public void Completed() { Calls.Add("completed"); OnCompleted?.Invoke(); }
        public void Completed(string? exitTimeZone) { Completed(); OnTimeZoneReady?.Invoke(exitTimeZone); }
        public void Completed(string? exitTimeZone, string decision) { Completed(exitTimeZone); OnTimeZoneDecisionReady?.Invoke(exitTimeZone, decision); }
        public bool FullCheck() => Action("check") && (CheckAction?.Invoke() ?? true);
        public bool FullCheck(AccountSnapshot snapshot, bool accountRecovery)
        {
            if (accountRecovery && !snapshot.QuarantinedBeforeGate) { Quarantined = false; QuarantineAction?.Invoke(false); }
            return FullCheck();
        }
        public bool AnyRunning(out string? profile) { profile = f.Machine.Browser; return profile is not null; }
        public bool Close(TimeSpan grace) => Action("close", () => f.Machine = f.Machine with { Browser = null });
        public LaunchResult Launch(string profile) => Action("launch", () => f.Machine = f.Machine with { Browser = profile }) ? LaunchResult.Started : LaunchResult.Failed;
        public bool VerifyLaunched(LaunchResult result, string profile, TimeSpan timeout) => !VerifyFails && Action("verify") && result == LaunchResult.Started && f.Machine.Browser == profile;
    }
    private static bool AccountThrows(Action action)
    { try { action(); return false; } catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException or ArgumentException or IOException or UnauthorizedAccessException) { return true; } }
    private static void TestAccounts()
    {
        TestDesktopSwap();
        TestAccountsW17a();
        TestAccountsW18a();
        TestAccountsW19a();
        TestAccountsW20a();
        TestAccountsW21c();
        using (var f = new AccountFixture())
        {
            Check("accounts claim zero move", f.Store.Catalog().Accounts[0].BrowserProfile == f.Claimed && File.ReadAllText(Path.Combine(f.Claimed, "login-marker")) == "keep" && !Directory.Exists(f.Store.ProfilePath(f.From.Id)));
            var original = File.ReadAllText(f.Store.FilePath("accounts.json"));
            bool refused;
            using (var held = new FileStream(f.Store.FilePath("accounts.json"), FileMode.Open, FileAccess.Read, FileShare.Read))
                refused = AccountThrows(() => f.Store.Rename(f.To.Id, "new"));
            Check("accounts atomic write keeps previous on replacement failure", refused && File.ReadAllText(f.Store.FilePath("accounts.json")) == original && Directory.GetFiles(f.Store.Root, "*.tmp").Length == 0);
            f.Store.Rename(f.To.Id, "renamed");
            Check("accounts atomic replacement readable", f.Store.Catalog().Accounts.Single(a => a.Id == f.To.Id).Name == "renamed");
            Check("accounts path traversal rejected", AccountThrows(() => f.Store.ProfilePath("../outside")) && AccountThrows(() => new AccountStore(Path.Combine(f.DirectoryPath, "accounts", "..", "outside"))) && AccountThrows(() => f.Store.FilePath("../active.json")));
            var catalog = f.Store.Catalog();
            catalog.Accounts[1] = f.To with { BrowserProfile = f.Claimed }; f.Store.Write("accounts.json", catalog);
            Check("accounts foreign profile rejected", AccountThrows(() => f.Store.Catalog()));
            catalog.Accounts[1] = f.To; f.Store.Write("accounts.json", catalog);
            Check("accounts owner and current cannot remove", AccountThrows(() => f.Store.Remove(f.From.Id)));
            f.Store.Write("active.json", new ActiveAccount(f.To.Id, f.From.Id, "verified", DateTimeOffset.UtcNow));
            Check("accounts owner cannot remove when inactive", AccountThrows(() => f.Store.Remove(f.From.Id)) && AccountThrows(() => f.Store.Remove(f.To.Id)));
            f.Store.Write("active.json", new ActiveAccount(f.From.Id, f.To.Id, "verified", DateTimeOffset.UtcNow));
            f.Store.Remove(f.To.Id);
            Check("accounts removed profile retained", f.Store.Catalog().Accounts.Count == 1 && f.Store.Active().Previous is null && !Directory.Exists(f.To.BrowserProfile) && Directory.GetFiles(Path.Combine(f.Store.Root, "removed"), "login-marker", SearchOption.AllDirectories).Length == 1);
        }
        using (var f = new AccountFixture())
        {
            // Junction creation needs no symlink privilege. Only the temporary fixture is touched.
            var link = Path.Combine(f.Store.Root, "profiles", Guid.NewGuid().ToString());
            var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            psi.ArgumentList.Add("/c"); psi.ArgumentList.Add("mklink"); psi.ArgumentList.Add("/J"); psi.ArgumentList.Add(link); psi.ArgumentList.Add(f.Claimed);
            using var p = System.Diagnostics.Process.Start(psi)!; p.WaitForExit();
            var rejected = p.ExitCode == 0 && AccountThrows(() => AccountStore.RejectLinks(link));
            if (Directory.Exists(link)) Directory.Delete(link);
            Check("accounts junction rejected", rejected);
        }
        using (var f = new AccountFixture())
        {
            Check("accounts same node needs acknowledgement", AccountThrows(() => f.Store.SetLine(f.To.Id, new("A2", []), ["A1", "A2", "B1"])));
            f.Store.SetLine(f.To.Id, new("A2", []), ["A1", "A2", "B1"], true);
            Check("accounts same node acknowledgement recorded", f.Store.Catalog().Accounts[1].SharedExitAck.Contains(f.From.Id));
        }
        using (var f = new AccountFixture())
        {
            var c = f.Store.Catalog(); c.Accounts[0] = c.Accounts[0] with { ObservedIps = new() { ["A1"] = "1.2.3.4" } }; f.Store.Write("accounts.json", c);
            Check("accounts same IP needs acknowledgement", AccountThrows(() => f.Store.SetLine(f.To.Id, new("B1", []), ["B1"], false, new() { ["B1"] = "1.2.3.4" })));
            f.Store.SetLine(f.To.Id, new("B1", []), ["B1"], true, new() { ["B1"] = "1.2.3.4" });
            Check("accounts same IP acknowledgement recorded", f.Store.Catalog().Accounts[1].SharedExitAck.Contains(f.From.Id));
        }
        using (var f = new AccountFixture())
        {
            Check("accounts same ASN is not shared exit", f.Store.SharedWith(f.To).Count == 0);
            var config = Config(); config.Clash.Mode = "builtin"; config.Mihomo.CandidateEgress = ["A1", "A2", "B1", "B2"];
            Check("accounts failover pool only active account", NodeFailover.CandidatePool(config, f.Store).SequenceEqual(new[] { "A1", "A2" }));
            var probes = new List<CandidateProbe>();
            Check("accounts no available line returns null", NodeFailover.PickFirstReachable(NodeFailover.Order(config, f.Store), _ => null, probes) is null && probes.All(p => p.Node is "A1" or "A2"));
            f.Store.ValidateLines(["A1", "B1", "B2"]);
            Check("accounts missing backup keeps primary valid without rebind", f.Store.Catalog().Accounts[0].LineValid && f.Store.Current.PartialBackupsInvalid && f.Store.Current.Line.Primary == "A1" && f.Store.Catalog().Accounts[1].LineValid);
            f.Store.ValidateLines(["A1", "A2", "B1", "B2"]);
            Check("accounts returned line becomes valid", f.Store.Current.LineValid);
            f.Store.ValidateLines(["A1", "A2"]);
            Check("accounts invalid target cannot switch", !f.Fake().Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult().Ok && f.CompleteFrom && !f.Store.HasJournal);
        }
        foreach (var failure in new[] { "gate", "node", "probe", "timezone", "rules", "open", "launch", "verify", "check", "release" })
        {
            using var f = new AccountFixture(); var fake = f.Fake(failure);
            var result = fake.Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("accounts failure rolls back complete from " + failure, !result.Ok && result.Recovered && f.CompleteFrom && (failure == "gate" || !fake.ReleaseBeforeRestore) && !f.Store.HasJournal && File.Exists(Path.Combine(f.To.BrowserProfile, "login-marker")));
        }
        foreach (var verdict in new[] { AccountProbeVerdict.Unknown, AccountProbeVerdict.Fail })
        {
            using var f = new AccountFixture(); var fake = f.Fake(); fake.Verdict = verdict;
            Check("accounts probe requires Pass " + verdict, !fake.Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult().Ok && f.CompleteFrom);
        }
        using (var f = new AccountFixture())
        {
            var fake = f.Fake("verify"); fake.RestoreFails = true;
            var result = fake.Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("accounts failed rollback keeps persistent gate", !result.Recovered && f.Machine.Gated && AccountTransaction.BlocksRelease(f.Store, out var reason) && reason!.Contains("账号切换未完成"));
            var head = result.Message.Split('，')[0];
            Check("accounts failed rollback message does not repeat itself", head.Length > 0
                && result.Message.IndexOf(head, StringComparison.Ordinal) == result.Message.LastIndexOf(head, StringComparison.Ordinal));
            var recovered = new AccountRecovery(f.Fake().Transaction()).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts restart retries failed rollback", recovered.Recovered && f.CompleteFrom && !AccountTransaction.BlocksRelease(f.Store, out _));
        }
        // Crash after every durable step and in each action->journal gap, discarding all in-memory state.
        var checkpoints = new[] { "prepared", "gated", "node-switched", "probed", "timezone", "rules", "checked", "active-committed", "committed-unverified", "launch", "launched", "verified", "active-verified", "released" };
        foreach (var point in checkpoints)
        {
            using var f = new AccountFixture();
            try { f.Fake().Transaction(step => { if (step == point) throw new OperationCanceledException(); }).SwitchAsync(f.To.Id).GetAwaiter().GetResult(); } catch (OperationCanceledException) { }
            var blocked = AccountTransaction.BlocksRelease(f.Store, out _);
            var recovery = new AccountRecovery(f.Fake().Transaction()).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts crash durable step " + point, blocked && (f.CompleteFrom || f.CompleteTo) && !f.Store.HasJournal && !AccountTransaction.BlocksRelease(f.Store, out _));
            Check("accounts clean recovery never reports gate failure " + point, !recovery.Message.Contains("闸门关闭失败"));
        }
        using (var f = new AccountFixture())
        {
            // 0.19.11 VM crash: the UI timer read active.json while File.Replace held it.
            var path = f.Store.FilePath("active.json");
            var holder = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            var release = Task.Run(async () => { await Task.Delay(150); holder.Dispose(); });
            ActiveAccount? read = null; Exception? error = null;
            try { read = f.Store.Read<ActiveAccount>("active.json"); } catch (Exception ex) { error = ex; }
            release.GetAwaiter().GetResult();
            Check("accounts read waits out a brief exclusive lock instead of throwing", error is null && read?.Active == f.From.Id);
        }
        foreach (var point in new[] { "gate", "node", "probe", "timezone", "rules", "open", "launch", "verify", "check", "release" })
        {
            using var f = new AccountFixture();
            try { f.Fake(kill: point).Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult(); } catch (OperationCanceledException) { }
            var blocked = AccountTransaction.BlocksRelease(f.Store, out _);
            new AccountRecovery(f.Fake().Transaction()).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts crash before step record " + point, blocked && (f.CompleteFrom || f.CompleteTo) && !f.Store.HasJournal);
        }
        foreach (var point in new[] { "rollback", "rollback-rules", "rollback-restored", "rollback-verified", "rollback-active", "rolled-back" })
        {
            using var f = new AccountFixture();
            try { f.Fake("verify").Transaction(step => { if (step == point) throw new OperationCanceledException(); }).SwitchAsync(f.To.Id).GetAwaiter().GetResult(); } catch (OperationCanceledException) { }
            new AccountRecovery(f.Fake().Transaction()).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts crash during rollback " + point, f.CompleteFrom && !f.Store.HasJournal);
        }
        using (var f = new AccountFixture())
        {
            try { f.Fake().Transaction(step => { if (step == "committed-unverified") throw new OperationCanceledException(); }).SwitchAsync(f.To.Id).GetAwaiter().GetResult(); } catch (OperationCanceledException) { }
            var fake = f.Fake(); fake.VerifyFails = true;
            new AccountRecovery(fake.Transaction()).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts committed recovery verification fails to from retains target", f.CompleteFrom && File.Exists(Path.Combine(f.To.BrowserProfile, "login-marker")));
        }
        using (var f = new AccountFixture())
        {
            File.Delete(f.Store.FilePath("active.json"));
            var c = f.Store.Catalog(); c.Accounts.RemoveAt(1); f.Store.Write("accounts.json", c);
            new AccountRecovery(f.Fake().Transaction()).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts interrupted claim completed without move", f.Store.Active().Active == f.From.Id && Directory.Exists(f.Claimed));
        }
        using (var f = new AccountFixture())
        {
            File.WriteAllText(f.Store.FilePath("journal.json"), "{");
            var fake = f.Fake(); var recovery = new AccountRecovery(fake.Transaction()).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts corrupt journal stays gated", !recovery.Ok && f.Machine.Gated && AccountTransaction.BlocksRelease(f.Store, out _));
        }
        using (var f = new AccountFixture())
        {
            var zone = new FakeZone { Id = "Taipei Standard Time" };
            var ledger = new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "tz.json")); ledger.Write(f.Zone.Ledger!);
            var sync = new TimeZoneSync(zone, ledger); var snapshot = sync.Snapshot(); sync.Apply("Tokyo Standard Time");
            Check("accounts timezone restores immediate snapshot not original", sync.RestoreSnapshot(snapshot) && zone.Id == "Taipei Standard Time" && ledger.Read() == f.Zone.Ledger);
        }
    }
}
