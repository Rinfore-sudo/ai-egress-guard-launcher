using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Apps;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class DesktopFixture : IDisposable
    {
        public AccountFixture Account { get; } = new();
        public string Default => Path.Combine(Account.DirectoryPath, "Claude-Data", "test_family");
        public string Roaming => Path.Combine(Account.DirectoryPath, "roaming", "Claude");
        public DesktopSwapSettings Options { get; } = new() { DesktopSwap = true, DesktopSwapExperimentsPassed = true };
        public DesktopFixture(bool existingTarget = false)
        {
            Directory.CreateDirectory(Default);
            File.WriteAllText(Path.Combine(Default, "payload"), "A");
            Workspace().Claim(Default, Roaming, "test_family");
            if (existingTarget)
            {
                var path = Workspace().DataPath(Account.To.Id); Directory.CreateDirectory(path);
                File.WriteAllText(Path.Combine(path, "payload"), "B");
                var c = Workspace().Catalog!; c.Workspaces[Account.To.Id] = new NtfsDirectoryIdentity().Read(path);
                Account.Store.Write("desktop.json", c);
            }
        }
        public DesktopWorkspace Workspace(FakeDesktopProcess? process = null, FakeDesktopRename? rename = null, IDirectoryIdentity? ids = null)
            => new(Account.Store, ids ?? new NtfsDirectoryIdentity(), rename ?? new(), process ?? new(this), Options, _ => { });
        public AccountTransaction Transaction(FakeDesktopProcess? process = null, FakeDesktopRename? rename = null,
            Action<string>? checkpoint = null, string? accountFail = null, IDirectoryIdentity? ids = null)
        {
            var fake = Account.Fake(accountFail);
            return new(Account.Store, fake, fake, fake, checkpoint, desktop: Workspace(process, rename, ids));
        }
        public bool Restored => Account.CompleteFrom && File.ReadAllText(Path.Combine(Default, "payload")) == "A";
        public int PayloadCount => Directory.GetFiles(Account.DirectoryPath, "payload", SearchOption.AllDirectories).Length;
        public void Dispose() => Account.Dispose();
    }
    private sealed class FakeDesktopRename : IDesktopRename
    {
        public int Failures, Calls;
        public Action<string, string, bool>? Hook;
        public void Move(string source, string destination)
        {
            Calls++; Hook?.Invoke(source, destination, false);
            if (Failures > 0) { Failures--; throw new IOException("occupied"); }
            Directory.Move(source, destination);
            Hook?.Invoke(source, destination, true);
        }
    }
    // Process liveness lives on disk, so a restart cannot reuse the old adapter's memory.
    private sealed class FakeDesktopProcess(DesktopFixture f) : IDesktopProcess
    {
        private string State => Path.Combine(f.Account.DirectoryPath, "desktop-process.json");
        public bool Running { get => File.Exists(State) && File.ReadAllText(State) == "running"; set => File.WriteAllText(State, value ? "running" : "stopped"); }
        public bool CanClose = true, VerifyFail, RoamingWrite, LaunchFail;
        public int Launches;
        public bool AnyRunning() => Running;
        public bool Close(TimeSpan grace) { if (grace != TimeSpan.FromSeconds(10)) throw new Exception("wrong grace"); if (CanClose) Running = false; return CanClose; }
        public bool Launch()
        {
            Launches++; if (LaunchFail) return false;
            var created = !Directory.Exists(f.Default);
            Directory.CreateDirectory(f.Default);
            if (created) { File.WriteAllText(Path.Combine(f.Default, "payload"), "B"); Directory.SetCreationTimeUtc(f.Default, DateTime.UtcNow.AddSeconds(1)); }
            File.WriteAllText(Path.Combine(f.Default, "Local State"), "user data"); File.SetLastWriteTimeUtc(Path.Combine(f.Default, "Local State"), DateTime.UtcNow.AddSeconds(1));
            if (RoamingWrite) { Directory.CreateDirectory(f.Roaming); File.WriteAllText(Path.Combine(f.Roaming, "other"), "metadata only"); }
            Running = !VerifyFail; return true;
        }
        public bool AliveFor(TimeSpan duration) => duration == TimeSpan.FromSeconds(20) && Running;
    }
    private sealed class CrossVolumeIdentity(string root) : IDirectoryIdentity
    {
        public DirectoryIdentity Read(string path) => new NtfsDirectoryIdentity().Read(path);
        public uint Volume(string path) => path.StartsWith(root, StringComparison.OrdinalIgnoreCase) ? 1u : 2u;
    }
    private static bool DesktopRun(DesktopFixture f, FakeDesktopProcess? p = null, FakeDesktopRename? r = null,
        Action<string>? checkpoint = null, string? accountFail = null, bool openDesktop = true)
        => f.Transaction(p, r, checkpoint, accountFail).SwitchAsync(f.Account.To.Id, openDesktop: openDesktop).GetAwaiter().GetResult().Ok;
    private static void DesktopRecover(DesktopFixture f)
        => new AccountRecovery(f.Transaction()).RecoverAsync().GetAwaiter().GetResult();
    private static void TestDesktopSwapDisabled()
    {
        using (var f = new AccountFixture())
        {
            var config = Config();
            var configBefore = JsonSerializer.SerializeToUtf8Bytes(config, GuardConfig.JsonOptions);
            config.Accounts = null;
            var calls = new List<string>(); var fake = f.Fake();
            var result = fake.Transaction(calls.Add).SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            var expected = new[] { "prepared", "gating", "gated", "node-switched", "probed", "timezone", "rules", "checked", "active-committed", "committed-unverified", "launch", "launched", "verified", "active-verified", "released" };
            var j = new AccountJournal("i", "f", "t", fake.Snapshot(true), "prepared");
            var legacy = new { j.Id, j.From, j.To, j.Snapshot, j.Step, j.GateRequired };
            Check("desktop swap disabled phase-one byte snapshots", result.Ok && calls.SequenceEqual(expected) &&
                configBefore.SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(config, GuardConfig.JsonOptions)) &&
                JsonSerializer.SerializeToUtf8Bytes(j, AccountStore.Json).SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(legacy, AccountStore.Json)) &&
                !File.Exists(f.Store.FilePath("desktop.json")));
            config = Bootstrap.CreateBuiltinDraft(""); config.Mihomo.PinnedEgress = "fixture";
            var nodes = ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]");
            var yaml = BuiltinConfig.Build(config, nodes);
            config.Accounts = new();
            Check("desktop swap disabled core configuration unchanged", BuiltinConfig.Build(config, nodes) == yaml);
        }
    }
    private static void TestDesktopSwap()
    {
        TestDesktopDeferredLaunch();
        TestDesktopSwapDisabled();
        using (var f = new DesktopFixture())
        {
            var original = Directory.GetFiles(f.Default);
            Check("desktop swap claim zero moves and no markers", original.Length == 1 && Path.GetFileName(original[0]) == "payload" &&
                f.Workspace().Catalog!.Workspaces[f.Account.From.Id] == new NtfsDirectoryIdentity().Read(f.Default));
            var before = Directory.GetFiles(f.Account.Store.Root, "*", SearchOption.AllDirectories).ToDictionary(p => p, File.ReadAllBytes);
            var p = new FakeDesktopProcess(f) { Running = true, CanClose = false }; var r = new FakeDesktopRename();
            var result = f.Transaction(p, r).SwitchAsync(f.Account.To.Id).GetAwaiter().GetResult();
            Check("desktop swap quiesce failure changes nothing", !result.Ok && result.ErrorStep == "desktop-quiesce" && r.Calls == 0 && p.Launches == 0 && f.Restored && !f.Account.Store.HasJournal &&
                before.All(pair => File.ReadAllBytes(pair.Key).SequenceEqual(pair.Value)));
        }
        using (var f = new DesktopFixture())
        {
            var r = new FakeDesktopRename { Failures = 4 };
            Check("desktop swap occupied rename three retries then rollback", !DesktopRun(f, r: r) && r.Calls == 4 && f.Restored && !f.Account.Store.HasJournal && f.PayloadCount == 1);
        }
        foreach (var placeholder in new[] { false, true })
        using (var f = new DesktopFixture())
        {
            f.Options.DesktopSwapPlaceholder = placeholder;
            var firstId = new NtfsDirectoryIdentity().Read(f.Default);
            var moved = DesktopRun(f);
            var b = File.ReadAllText(Path.Combine(f.Default, "payload")) == "B";
            new FakeDesktopProcess(f).Close(TimeSpan.FromSeconds(10));
            var back = f.Transaction().SwitchAsync(f.Account.From.Id, closeBrowser: true).GetAwaiter().GetResult();
            Check("desktop swap A new A full roundtrip placeholder " + placeholder, moved && b && back.Ok &&
                f.Account.Store.Active().Active == f.Account.From.Id && f.Account.Machine.Node == "A1" && f.Account.Machine.Owner && !f.Account.Machine.Gated &&
                File.ReadAllText(Path.Combine(f.Default, "payload")) == "A" && f.PayloadCount == 2 &&
                new NtfsDirectoryIdentity().Read(f.Default) == firstId && !File.Exists(f.Default));
        }
        using (var f = new DesktopFixture())
        {
            var p = new FakeDesktopProcess(f) { VerifyFail = true };
            Check("desktop swap launch verification failure retains both workspaces", !DesktopRun(f, p) && f.Restored && f.PayloadCount == 2 &&
                File.ReadAllText(Path.Combine(f.Workspace().DataPath(f.Account.To.Id), "payload")) == "B");
        }
        using (var f = new DesktopFixture())
        {
            var p = new FakeDesktopProcess(f) { RoamingWrite = true };
            Check("desktop swap roaming metadata change rolls back", !DesktopRun(f, p) && f.Restored && f.PayloadCount == 2 && File.Exists(Path.Combine(f.Roaming, "other")));
        }
        using (var f = new DesktopFixture())
        {
            var p = new FakeDesktopProcess(f) { LaunchFail = true };
            Check("desktop swap launch failure restores original", !DesktopRun(f, p) && f.Restored && f.PayloadCount == 1);
        }
        using (var f = new DesktopFixture(true))
        {
            var created = false;
            var r = new FakeDesktopRename { Hook = (src, _, after) => {
                if (src == f.Default && after && !created) { created = true; Directory.CreateDirectory(f.Default); File.WriteAllText(Path.Combine(f.Default, "stranger"), "keep"); }
            } };
            Check("desktop swap unknown default directory archived without merge", DesktopRun(f, r: r) && f.PayloadCount == 2 &&
                !File.Exists(Path.Combine(f.Default, "stranger")) && Directory.GetFiles(Path.Combine(f.Account.Store.Root, "desktop", "unclaimed"), "stranger", SearchOption.AllDirectories).Length == 1);
        }
        // Enumerate actual durable points once, then kill each run at precisely that ordinal.
        // Each recovery creates new store, process, ID, rename and transaction objects.
        foreach (var existing in new[] { false, true })
        foreach (var rollback in new[] { false, true })
        foreach (var placeholder in new[] { false, true })
        {
            var points = new List<string>();
            using (var f = new DesktopFixture(existing))
            { f.Options.DesktopSwapPlaceholder = placeholder; DesktopRun(f, new FakeDesktopProcess(f) { VerifyFail = rollback }, checkpoint: points.Add); }
            for (var n = 0; n < points.Count; n++)
            {
                using var f = new DesktopFixture(existing); f.Options.DesktopSwapPlaceholder = placeholder;
                var ordinal = 0;
                try { DesktopRun(f, new FakeDesktopProcess(f) { VerifyFail = rollback }, checkpoint: _ => { if (ordinal++ == n) throw new OperationCanceledException("killed"); }); }
                catch (OperationCanceledException) { }
                DesktopRecover(f);
                Check($"desktop swap crash checkpoint {existing}/{rollback}/{placeholder}/{n} {points[n]}", f.Restored && !f.Account.Store.HasJournal && f.PayloadCount >= (existing ? 2 : 1));
            }
        }
        // Kill in the atomic rename adapter itself, including the action -> journal gap.
        foreach (var rollback in new[] { false, true })
        foreach (var after in new[] { false, true })
        foreach (var nth in new[] { 1, 2, 3, 4 })
        {
            using var f = new DesktopFixture(true); var count = 0; var killed = false;
            var r = new FakeDesktopRename { Hook = (_, _, didMove) => { if (didMove == after && ++count == nth) { killed = true; throw new OperationCanceledException(); } } };
            try { DesktopRun(f, r: r, accountFail: rollback ? "browser-path" : null); } catch (OperationCanceledException) { }
            if (!killed) continue;
            DesktopRecover(f);
            Check($"desktop swap crash rename {rollback}/{after}/{nth}", f.Restored && !f.Account.Store.HasJournal && f.PayloadCount == 2);
        }
        using (var f = new DesktopFixture())
        {
            var r = new FakeDesktopRename { Hook = (source, _, _) => {
                var j = f.Account.Store.Read<AccountJournal>("journal.json");
                if (j?.Step == "rollback-desktop" && source == f.Default) throw new IOException("occupied rollback");
            } };
            var failed = DesktopRun(f, new FakeDesktopProcess(f) { VerifyFail = true }, r);
            Check("desktop swap rollback occupied keeps gate and both directories", !failed && f.Account.Machine.Gated && f.Account.Store.HasJournal && f.PayloadCount == 2);
            DesktopRecover(f);
            Check("desktop swap rollback retry restores complete from", f.Restored && f.PayloadCount == 2 && !f.Account.Store.HasJournal);
        }
        using (var f = new DesktopFixture())
        {
            try { DesktopRun(f, checkpoint: s => { if (s == "desktop:launch-started") throw new OperationCanceledException(); }); } catch (OperationCanceledException) { }
            DesktopRecover(f);
            Check("desktop swap crash new workspace before file ID record", f.Restored && f.PayloadCount == 2 && !f.Account.Store.HasJournal);
        }
        using (var f = new DesktopFixture())
        {
            try { DesktopRun(f, checkpoint: s => { if (s == "desktop:swapped") throw new OperationCanceledException(); }); } catch (OperationCanceledException) { }
            Directory.CreateDirectory(f.Default); File.WriteAllText(Path.Combine(f.Default, "unknown"), "preserve");
            DesktopRecover(f);
            Check("desktop swap unknown recovery keeps gate and lists paths", f.Account.Machine.Gated && f.Account.Store.HasJournal &&
                File.Exists(Path.Combine(f.Default, "unknown")) && Directory.Exists(f.Workspace().DataPath(f.Account.From.Id)) && f.Workspace().Locations.Contains(f.Default));
        }
        using (var f = new DesktopFixture())
        {
            var ids = new CrossVolumeIdentity(f.Account.Store.Root);
            var workspace = f.Workspace(ids: ids);
            var result = f.Transaction(ids: ids).SwitchAsync(f.Account.To.Id).GetAwaiter().GetResult();
            Check("desktop swap cross volume unavailable", !workspace.Available(out var reason) && reason!.Contains("同一卷") && !result.Ok && f.Restored && !f.Account.Store.HasJournal);
        }
        using (var f = new DesktopFixture())
        {
            var p = new FakeDesktopProcess(f);
            Check("desktop swap openDesktop false skips launch", DesktopRun(f, p, openDesktop: false) && p.Launches == 0 && !Directory.Exists(f.Default) &&
                Directory.Exists(f.Workspace().DataPath(f.Account.From.Id)));
        }
        Check("desktop swap emergency script ASCII journal identities pure renames", Recovery.Script.All(c => c <= 127) &&
            Recovery.Script.Contains("GetFileInformationByHandle") && Recovery.Script.Contains("[IO.Directory]::Move($src,$dst)") &&
            Recovery.Script.Contains("Desktop-Save ($phase + '-intent')") && Recovery.Script.Contains("Desktop-Save ($phase + '-done')") &&
            !DesktopRecoveryScript.Script.Contains("Directory]::Delete") && !DesktopRecoveryScript.Script.Contains("Copy-Item") &&
            !DesktopRecoveryScript.Script.Contains("Remove-Item") && !DesktopRecoveryScript.Script.Contains("active.json"));
        using (var f = new DesktopFixture(true))
        {
            var dir = Path.Combine(f.Account.DirectoryPath, "recovery-script"); Recovery.Write(dir);
            Check("desktop swap generated recovery script ASCII", File.ReadAllBytes(Path.Combine(dir, "recover-network.ps1")).All(b => b < 128) &&
                File.ReadAllText(Path.Combine(dir, "recover-network.ps1"), Encoding.ASCII) == Recovery.Script);
            var plan = Uninstaller.Plan(new(null, ScriptState.Missing, null, []));
            var executor = new UninstallExecutor(null, plan, f.Account.DirectoryPath, f.Account.DirectoryPath, "none", _ => { }, () => false, f.Account.Store);
            var result = executor.Execute(plan.Steps.Single(s => s.Id == "accounts"));
            Check("desktop swap uninstall preserves all workspaces without confirmation", result.Status == UninstallStatus.Skipped && f.PayloadCount == 2 && Directory.Exists(f.Default));
        }
        var commandArgs = new Dictionary<string, string> { ["id"] = Guid.NewGuid().ToString(), ["openDesktop"] = "false" };
        Check("desktop swap command schema exact booleans", CommandSchema.ValidateArgs(UiCommandKind.SwitchAccount, commandArgs, out _) &&
            CommandSchema.ValidateArgs(UiCommandKind.SetDesktopSwap, new Dictionary<string, string> { ["on"] = "true" }, out _) &&
            !CommandSchema.ValidateArgs(UiCommandKind.SetDesktopSwap, new Dictionary<string, string> { ["on"] = "true\n" }, out _));
        var view = new MainAccounts(true, null, false, null, null, null, false, [], []);
        using (var json = JsonDocument.Parse(UiJson.Serialize(view)))
            Check("desktop swap default view contract", !json.RootElement.GetProperty("desktopSwap").GetProperty("enabled").GetBoolean() &&
                !json.RootElement.GetProperty("desktopSwap").GetProperty("experimentsPassed").GetBoolean() &&
                !json.RootElement.GetProperty("desktopSwap").GetProperty("placeholder").GetBoolean());
        var paths = new[] { new DesktopProcessInfo(1, 0, @"C:\WindowsApps\test\app\Claude.exe", DateTime.UtcNow),
            new DesktopProcessInfo(2, 1, @"C:\tools\helper.exe", DateTime.UtcNow), new DesktopProcessInfo(3, 0, @"C:\Claude-Data\test\claude-code\claude.exe", DateTime.UtcNow),
            new DesktopProcessInfo(4, 0, @"C:\WindowsApps\test\update.exe", DateTime.UtcNow), new DesktopProcessInfo(5, 0, @"C:\tools\claude.exe", DateTime.UtcNow) };
        Check("desktop swap process family paths descendants embedded code updater", WindowsDesktopProcess.Select(paths, @"C:\WindowsApps\test", @"C:\Claude-Data\test").SetEquals([1, 2, 3, 4]));
        var policy = Config(); policy.Accounts = new() { DesktopSwap = true, DesktopSwapExperimentsPassed = true };
        Check("desktop swap experiments required before enabling", AccountThrows(() => new DesktopSwapSettings().RequireEnable(true)));
        Check("desktop swap standalone code remains owner only", OwnerRules.Paths(policy,
            [new ResolvedApp { Id = "desktop", Kind = "claude-desktop", Executables = [paths[0].Path] },
             new ResolvedApp { Id = "code", Kind = "claude-code", Executables = [paths[2].Path, paths[4].Path] }]).SequenceEqual([paths[4].Path]));
    }
    private static void TestDesktopDeferredLaunch()
    {
        using (var f = new DesktopFixture())
        {
            var crossVolume = f.Workspace(ids: new CrossVolumeIdentity(f.Account.Store.Root));
            Check("desktop swap reenable validates existing workspace volume", AccountThrows(() => crossVolume.Claim(f.Default, f.Roaming, "test_family")));
            f.Account.Store.Write("active.json", new ActiveAccount(f.Account.To.Id, f.Account.From.Id, "verified", DateTimeOffset.UtcNow));
            Check("desktop swap reenable requires owner before zero move claim", AccountThrows(() => f.Workspace().Claim(f.Default, f.Roaming, "test_family")));
        }
        using (var f = new DesktopFixture())
        {
            var switched = DesktopRun(f, openDesktop: false);
            var initialized = f.Transaction().SwitchAsync(f.Account.To.Id, closeBrowser: true, resync: true).GetAwaiter().GetResult();
            var registered = f.Workspace().Catalog!.Workspaces.GetValueOrDefault(f.Account.To.Id);
            new FakeDesktopProcess(f).Close(TimeSpan.FromSeconds(10));
            var back = f.Transaction().SwitchAsync(f.Account.From.Id, closeBrowser: true).GetAwaiter().GetResult();
            Check("desktop swap deferred first launch records directory identity", switched && initialized.Ok && registered is not null && back.Ok &&
                File.ReadAllText(Path.Combine(f.Default, "payload")) == "A" && f.PayloadCount == 2);
        }
        using (var f = new DesktopFixture())
        {
            DesktopRun(f, openDesktop: false);
            try
            {
                f.Transaction(checkpoint: s => { if (s == "desktop:launch-started") throw new OperationCanceledException(); })
                    .SwitchAsync(f.Account.To.Id, closeBrowser: true, resync: true).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) { }
            DesktopRecover(f);
            Check("desktop swap deferred first launch crash keeps data with same account", f.Account.Store.Active().Active == f.Account.To.Id &&
                !f.Account.Store.HasJournal && !f.Account.Machine.Gated && File.ReadAllText(Path.Combine(f.Default, "payload")) == "B" && f.PayloadCount == 2 &&
                f.Workspace().Catalog!.Workspaces.GetValueOrDefault(f.Account.To.Id) is not null);
        }
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(DesktopRecoveryScript.Script));
        var parsed = Aeg.Core.Win.ShellRunner.RunPowerShell("$ErrorActionPreference='Stop'; [scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encoded + "'))) | Out-Null", null, 15000);
        Check("desktop swap recovery script parses without executing", parsed.Ok);
    }
}
