using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Install;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestAccountsW22()
    {
        using var configFixture = new AccountFixture();
        var config = Bootstrap.CreateBuiltinDraft("");
        config.Path = Path.Combine(configFixture.DirectoryPath, "config.json");
        byte[] Duplicates()
        {
            var root = JsonSerializer.SerializeToNode(config, GuardConfig.JsonOptions)!.AsObject();
            root.Remove("timeZone"); root.Remove("TimeZone");
            root["TimeZone"] = new JsonObject { ["mode"] = "off" };
            root["timeZone"] = new JsonObject { ["mode"] = "auto" };
            return Encoding.UTF8.GetBytes(root.ToJsonString());
        }
        bool OneKey(byte[] bytes)
        {
            var root = JsonNode.Parse(bytes)!.AsObject();
            return root.Count(p => p.Key.Equals("timeZone", StringComparison.OrdinalIgnoreCase)) == 1;
        }
        File.WriteAllBytes(config.Path, Duplicates());
        AccountRuntime.PersistNodePolicy(config, new() { AllowedAsns = ["AS22"] });
        Check("w22 SetNode duplicate timezone keys", OneKey(File.ReadAllBytes(config.Path))
            && JsonSerializer.Deserialize<GuardConfig>(File.ReadAllBytes(config.Path), GuardConfig.JsonOptions)!.Egress.AllowedAsns.SequenceEqual(["AS22"]));
        File.WriteAllBytes(config.Path, Duplicates());
        GuardConfigStore.SetTimeZone(config, new() { Mode = "off" }, Path.Combine(configFixture.DirectoryPath, "backup"));
        Check("w22 SetTimeZone duplicate timezone keys", OneKey(File.ReadAllBytes(config.Path))
            && JsonSerializer.Deserialize<GuardConfig>(File.ReadAllBytes(config.Path), GuardConfig.JsonOptions)!.TimeZone.Mode == "off");
        var selection = NodeSelection.FromConfig(config) with { Pinned = "new-node", Asns = ["AS23"] };
        var updated = selection.UpdateJson(Duplicates());
        var loaded = JsonSerializer.Deserialize<GuardConfig>(updated, GuardConfig.JsonOptions)!;
        Check("w22 NodeReselection duplicate timezone keys", OneKey(updated) && loaded.Mihomo.PinnedEgress == "new-node"
            && loaded.TimeZone.Mode == "auto" && loaded.Egress.AllowedAsns.SequenceEqual(["AS23"]));

        var now = DateTimeOffset.UtcNow;
        var oldJournal = new AccountJournal("i", "f", "t", configFixture.Fake().Snapshot(true), "prepared");
        var legacyJournal = new { oldJournal.Id, oldJournal.From, oldJournal.To, oldJournal.Snapshot, oldJournal.Step, oldJournal.GateRequired };
        Check("w22 legacy journal byte shape retained", JsonSerializer.Serialize(oldJournal, AccountStore.Json)
            == JsonSerializer.Serialize(legacyJournal, AccountStore.Json) && MainAccountSwitch.FromJournal(oldJournal).TimeZone == "later");
        var current = TimeZoneInfo.FindSystemTimeZoneById("Taipei Standard Time");
        foreach (var test in new (string Name, string? Choice, string? Recorded, string Observed, string Mode, string Target)[] {
            ("different offset switch", "switch", "Asia/Tokyo", "Asia/Tokyo", "switch", "Tokyo Standard Time"),
            ("different offset keep", "keep", "Asia/Tokyo", "Asia/Tokyo", "keep", current.Id),
            ("different offset default", null, "Asia/Tokyo", "Asia/Tokyo", "keep", current.Id),
            ("changed exit timezone", "switch", "Asia/Taipei", "Asia/Tokyo", "later", current.Id),
            ("same offset auto", null, "Asia/Singapore", "Asia/Singapore", "auto", "Singapore Standard Time"),
            ("old account learned timezone", null, (string?)null, "Asia/Tokyo", "later", current.Id) })
        {
            using var f = new AccountFixture();
            var catalog = f.Store.Catalog();
            catalog.Accounts[1] = catalog.Accounts[1] with { ExitTimeZone = test.Recorded };
            f.Store.Write("accounts.json", catalog);
            var zone = new FakeZone { Id = current.Id };
            var ledger = new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "zone.json")); ledger.Write(f.Zone.Ledger!);
            var sync = new TimeZoneSync(zone, ledger);
            var fake = f.Fake(); fake.ProbeTimeZone = test.Observed;
            string? decision = null, published = null; MainAccountSwitch? progress = null;
            fake.TimeZoneModeAction = (exit, mode) => {
                progress = MainAccountSwitch.FromJournal(f.Store.Read<AccountJournal>("journal.json")!);
                var ok = AccountRuntime.ApplyTimeZoneDecision(exit, mode, false, sync.Apply);
                f.Machine = f.Machine with { Zone = sync.Snapshot() }; return ok;
            };
            fake.OnTimeZoneDecisionReady = (exit, mode) => { published = exit; decision = mode; };
            var result = fake.Transaction().SwitchAsync(f.To.Id, timeZone: test.Choice).GetAwaiter().GetResult();
            Check("w22 " + test.Name, result.Ok && zone.Id == test.Target && decision == test.Mode
                && published == test.Observed && progress is { Step: "timezone" } && progress.TimeZone == test.Mode
                && f.Store.Current.ExitTimeZone == test.Observed);
            var settings = new TimeZoneSection(); settings.Decisions["Tokyo Standard Time"] = "accept";
            var view = MainTimeZone.Build(test.Observed, TimeZoneInfo.FindSystemTimeZoneById(zone.Id), now,
                settings, ledger.Read(), false, false, accountDecision: decision);
            Check("w22 post-switch question " + test.Name, test.Mode == "later" ? view.State == "ask" && view.Prompt is not null : view.Prompt is null);
            if (test.Mode == "switch")
                Check("w22 switched timezone ledger restores on exit", ledger.Read()?.Original == "China Standard Time"
                    && sync.Restore() && zone.Id == "China Standard Time" && ledger.Read() is null);
        }

        using (var f = new AccountFixture())
        {
            var catalog = f.Store.Catalog(); catalog.Accounts[1] = catalog.Accounts[1] with { ExitTimeZone = "Asia/Tokyo" }; f.Store.Write("accounts.json", catalog);
            var zone = new FakeZone { Id = current.Id };
            var ledger = new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "rollback-zone.json")); ledger.Write(f.Zone.Ledger!);
            var sync = new TimeZoneSync(zone, ledger); var before = sync.Snapshot(); var fake = f.Fake("rules");
            fake.TimeZoneModeAction = (exit, mode) => { var ok = AccountRuntime.ApplyTimeZoneDecision(exit, mode, false, sync.Apply); f.Machine = f.Machine with { Zone = sync.Snapshot() }; return ok; };
            fake.RestoreAction = snapshot => sync.RestoreSnapshot(snapshot.TimeZone);
            var result = fake.Transaction().SwitchAsync(f.To.Id, timeZone: "switch").GetAwaiter().GetResult();
            Check("w22 rollback restores timezone and ledger", result.Recovered && sync.Snapshot() == before && f.CompleteFrom && zone.Sets == 2);
        }

        var tick = TimeSpan.Zero;
        var code = AccountBrowser.VerifyLaunch(TimeSpan.FromSeconds(30), () => tick == TimeSpan.Zero ? 42 : null,
            _ => tick == TimeSpan.Zero, () => true, () => tick, () => tick += TimeSpan.FromSeconds(1));
        Check("w22 browser early exit detection", code == "browser-closed" && tick == TimeSpan.FromSeconds(1));
        Check("w22 browser closes before first process snapshot", AccountBrowser.VerifyLaunch(TimeSpan.FromSeconds(30), () => null,
            _ => false, () => false, () => TimeSpan.FromSeconds(2), () => { }, () => false) == "browser-closed");
        tick = TimeSpan.Zero;
        Check("w22 browser profile failure retains separate code", AccountBrowser.VerifyLaunch(TimeSpan.FromSeconds(30), () => 42,
            _ => true, () => false, () => tick, () => tick += TimeSpan.FromSeconds(1)) == "browser-verification");
        tick = TimeSpan.Zero;
        Check("w22 browser sustained process and profile succeeds", AccountBrowser.VerifyLaunch(TimeSpan.FromSeconds(30), () => 42,
            _ => true, () => true, () => tick, () => tick += TimeSpan.FromSeconds(1)) is null);
        using (var f = new AccountFixture())
        {
            var fake = f.Fake("verify"); fake.VerificationFailureCode = code;
            MainAccountSwitch? progress = null;
            var result = fake.Transaction(step => { if (step == "launched") progress = MainAccountSwitch.FromJournal(f.Store.Read<AccountJournal>("journal.json")!); })
                .SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("w22 browser closed rollback message and code", result.Code == "browser-closed" && result.Recovered && f.CompleteFrom
                && result.Message == "专用浏览器在核验完成前被关闭了，已回到原账号。请重新切换，核验期间（约 30 秒）先不要关闭浏览器");
            Check("w22 browser verification hint", progress is { Step: "verify", Hint: "正在核验专用浏览器，约 30 秒，请先不要关闭它" });
        }

        using (var f = new AccountFixture())
        using (var transport = new AccountLinesTransport())
        {
            var runtime = new AccountLinesRuntime(transport); runtime.Info = runtime.Info with { TimeZone = "Asia/Tokyo" };
            var tests = new AccountLineTests(); tests.Run("B1", runtime);
            var saved = tests.Save(f.Store, ["B1"], "C", "B1", [], true, true);
            Check("w22 add saves measured IANA timezone", saved.Ok && f.Store.Catalog().Accounts.Single(a => a.Name == "C").ExitTimeZone == "Asia/Tokyo");
            runtime.Info = runtime.Info with { TimeZone = "Asia/Seoul" }; tests.Run("B1", runtime);
            saved = tests.Save(f.Store, ["B1"], f.To.Id, "B1", [], true, false);
            Check("w22 line change saves measured IANA timezone", saved.Ok && f.Store.Catalog().Accounts.Single(a => a.Id == f.To.Id).ExitTimeZone == "Asia/Seoul");
            Check("w22 old account timezone defaults null", f.Store.Catalog().Accounts[0].ExitTimeZone is null);
        }
        var zoneView = MainAccountTimeZone.Build("Asia/Tokyo", current, now);
        Check("w22 account timezone view", zoneView is { Target: "Tokyo Standard Time", Display: "(UTC+09:00) 大阪，札幌，东京", SameOffset: false }
            && MainAccountTimeZone.Build("Asia/Singapore", current, now)?.SameOffset == true && MainAccountTimeZone.Build(null, current, now) is null
            && MainAccountTimeZone.Build("Unknown/Zone", current, now) is null);
        foreach (var choice in new[] { "switch", "keep", "SWITCH", "switch\n", "later", "" })
            Check("w22 command timezone schema " + choice, CommandSchema.ValidateArgs(UiCommandKind.SwitchAccount,
                new Dictionary<string, string> { ["id"] = Guid.NewGuid().ToString(), ["timeZone"] = choice }, out _) == (choice is "switch" or "keep"));
        Check("w22 command timezone optional", CommandSchema.ValidateArgs(UiCommandKind.SwitchAccount,
            new Dictionary<string, string> { ["id"] = Guid.NewGuid().ToString() }, out _));
    }
}
