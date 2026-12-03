using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Probe;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class EmptyAccountTransport : IMihomoTransport
    {
        public string Description => "Mihomo empty connections fixture";
        public string Connections = "{\"downloadTotal\":0,\"uploadTotal\":0,\"connections\":null,\"memory\":12845056}";
        public string Selected = ClashProvisioner.PinnedGroupName;
        public bool FailGate;
        public readonly List<string> Calls = [];
        public MihomoResponse Send(string method, string path, string? body = null)
        {
            Calls.Add(method + " " + path);
            if (path == "/connections") return new(200, Connections, new Dictionary<string, string>());
            if (method == "PUT")
            {
                using var doc = JsonDocument.Parse(body!);
                var name = doc.RootElement.GetProperty("name").GetString()!;
                if (FailGate && name == "REJECT") return new(500, "{}", new Dictionary<string, string>());
                Selected = name;
            }
            return new(200, JsonSerializer.Serialize(new { now = Selected, all = new[] { "REJECT", ClashProvisioner.PinnedGroupName } }), new Dictionary<string, string>());
        }
        public void Dispose() { }
    }

    private static void TestAccountsW17a()
    {
        var cfg = Config();
        foreach (var json in new[] { "{\"downloadTotal\":0,\"uploadTotal\":0,\"connections\":null,\"memory\":12845056}", "{}", "{\"connections\":[]}" })
        {
            using var transport = new EmptyAccountTransport { Connections = json };
            using var client = new MihomoClient(transport);
            Check("accounts empty Mihomo connections gate succeeds " + json, AccountRuntime.CloseGate(cfg, client) && transport.Selected == "REJECT"
                && client.ConnectionsThrough(cfg.Mihomo.ProtectedGroup).Count == 0);
            using var parsed = JsonDocument.Parse(json);
            Check("accounts empty connections shared traffic reader " + json, TrafficWatch.ParseConnections(parsed.RootElement).Count == 0);
        }
        using (var f = new AccountFixture())
        using (var transport = new EmptyAccountTransport { FailGate = true })
        using (var client = new MihomoClient(transport))
        {
            var fake = f.Fake(); fake.GateAction = () => AccountRuntime.CloseGate(cfg, client);
            fake.OnRelease = () => { client.SelectProxy(cfg.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName); };
            fake.VerifyRestoreAction = () => !fake.Quarantined && transport.Selected == ClashProvisioner.PinnedGroupName;
            var diagnostics = new List<string>();
            var tx = new AccountTransaction(f.Store, fake, fake, fake, diagnostic: (kind, ex) => diagnostics.Add(kind + ":" + ex.GetType().Name + ":" + ex.Message));
            var result = tx.SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("accounts gate failure leaves core running without rollback and removes journal", !result.Ok && result.Recovered && fake.CoreRunning
                && !fake.Calls.Contains("restore") && !fake.Calls.Contains("node") && !fake.Calls.Contains("ensure-recovery")
                && !f.Store.HasJournal && f.CompleteFrom && transport.Selected == ClashProvisioner.PinnedGroupName && !fake.Quarantined);
            Check("accounts gate failure explains reason and audits exception", result.Message.StartsWith("切换没有开始：") && result.Message.Contains("保护组未确认拒绝")
                && diagnostics.Single().Contains("account_gate_error:IOException:保护组未确认拒绝"));
        }
        using (var f = new AccountFixture())
        {
            try { f.Fake("probe").Transaction(s => { if (s == "rollback") throw new OperationCanceledException(); }).SwitchAsync(f.To.Id).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { }
            var fake = f.Fake(); fake.CoreRunning = false; fake.Quarantined = true;
            var restored = new AccountRecovery(fake.Transaction()).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts stopped host with journal starts fail closed and rolls back", restored.Recovered && fake.RecoveryStarts == 1 && fake.CoreRunning
                && fake.Calls.IndexOf("ensure-recovery") < fake.Calls.IndexOf("gate") && f.CompleteFrom && !f.Store.HasJournal && !fake.Quarantined
                && fake.Calls.Contains("check"));
        }
        using (var f = new AccountFixture())
        using (var transport = new EmptyAccountTransport())
        using (var client = new MihomoClient(transport))
        {
            var fake = f.Fake("probe"); fake.GateAction = () => AccountRuntime.CloseGate(cfg, client);
            fake.OnRelease = () => client.SelectProxy(cfg.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName);
            var result = fake.Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("accounts reproduction null connections failed switch restores original account without isolation", !result.Ok && result.Recovered
                && f.CompleteFrom && !f.Store.HasJournal && !fake.Quarantined && fake.CoreRunning && transport.Selected == ClashProvisioner.PinnedGroupName
                && fake.Calls.Contains("restore") && fake.Calls.Contains("check"));
        }
        using (var f = new AccountFixture())
        {
            f.Store.Write("journal.json", new AccountJournal(Guid.NewGuid().ToString(), f.From.Id, f.To.Id, f.Fake().Snapshot(true), "rollback"));
            Check("accounts AC01 skips in progress rollback", AccountConsistency.Check(cfg, f.Store, null!, []).Ok);
        }
        cfg.Clash.Mode = "verge";
        using (var controller = new GuardController(cfg, new AuditLog(memoryOnly: true)))
        {
            typeof(GuardController).GetProperty(nameof(GuardController.State))!.SetValue(controller, GuardState.Quarantined);
            controller.AccountReleased();
            Check("accounts verified release clears controller isolation", controller.State == GuardState.Armed && controller.MonitorReport is null && controller.LastError is null);
        }
        Check("accounts diagnostic redacts IP URL and single lines", AccountDiagnostics.Message(new IOException("GET https://secret.invalid/token 203.0.113.8\nfailed")) == "GET [redacted] [redacted] failed");
        var infos = new[] { "剩余流量：12GB", "距离下次重置：3天", "套餐到期：明天", "过期时间：2027", "官网 https://example.com", "流量：10GB" };
        var filtered = MainViewBuilder.AccountLines(infos.Concat(["日本 01", "流量优化 日本 02"]), []);
        Check("accounts information entries filtered with installer logic", filtered.Select(l => l.Name).ToHashSet().SetEquals(["日本 01", "流量优化 日本 02"]));
        TestAccountsMultipleLines();
    }

    private static void TestAccountsMultipleLines()
    {
        using var f = new AccountFixture();
        using var transport = new AccountLinesTransport();
        var runtime = new AccountLinesRuntime(transport);
        var now = DateTimeOffset.UtcNow;
        var tests = new AccountLineTests(() => now);
        string[] nodes = ["A1", "A2", "B1", "B2", "日本 01", "日本 02", "unknown"];
        var missing = tests.Save(f.Store, nodes, "multi", "日本 02", ["日本 01", "unknown"], false, true);
        Check("accounts multi lists every untested line in order", missing.Code == "needLineTest" && missing.Untested!.SequenceEqual(["日本 02", "日本 01", "unknown"]));
        var pushed = new List<string>();
        var batch = tests.RunMany(["日本 02", "日本 01", "unknown"], line => {
            runtime.Info = line switch {
                "日本 02" => new("203.0.113.2", "JP", "AS2516", "KDDI"),
                "日本 01" => new("203.0.113.3", "JP", "AS2914", "NTT"),
                _ => new("203.0.113.4", "US", "AS123", "Other") };
            return runtime;
        }, item => { pushed.Add(item.Name); Check("accounts batch publishes line test " + item.Name, tests.Snapshot()[item.Name] == item.Test); });
        Check("accounts batch tests sequentially and summarizes", batch.Ok && pushed.SequenceEqual(["日本 02", "日本 01", "unknown"]) && batch.Lines.Count == 3);
        var saved = tests.Save(f.Store, nodes, "multi", "日本 02", ["日本 01", "unknown"], false, true);
        var account = f.Store.Catalog().Accounts.Single(a => a.Name == "multi");
        Check("accounts multi saves priority and country ASN union", saved.Ok && account.Line.Nodes.SequenceEqual(pushed)
            && account.EgressRules.AllowedCountries.SequenceEqual(["JP", "US"]) && account.EgressRules.AllowedAsns.SequenceEqual(["AS2516", "AS2914", "AS123"])
            && account.ExitSummary == saved.ExitSummary && saved.ExitSummary == "日本 · KDDI / 日本 · NTT / 美国 · Other");
        Check("accounts multi policy accepts every selected line exit", batch.Lines.All(item => {
            var info = new EgressInfo("203.0.113.10", item.Test.Country!, item.Test.Asn!, item.Test.Org!);
            return EgressPolicy.Judge(account.EgressRules, item.Name, info, out _) == EgressVerdict.Allowed;
        }));
        f.Store.RecordLineObservation("A2", "203.0.113.4");
        var shared = tests.Save(f.Store, nodes, "sharedBackup", "日本 02", ["unknown"], false, true);
        Check("accounts shared exit covers backup observations", shared.Code == "sharedExitConfirm" && shared.SharedWith!.Contains("A"));
        runtime.Failure = "delay"; tests.Run("unknown", runtime);
        Check("accounts failed backup invalidates save", tests.Save(f.Store, nodes, account.Id, "日本 02", ["unknown"], true, false).Untested!.SequenceEqual(["unknown"]));
        now += TimeSpan.FromMinutes(11);
        Check("accounts expired primary and backups all listed", tests.Save(f.Store, nodes, account.Id, "日本 02", ["日本 01"], true, false).Untested!.SequenceEqual(["日本 02", "日本 01"]));
        foreach (var kind in new[] { UiCommandKind.AddAccount, UiCommandKind.SetAccountLine, UiCommandKind.TestAccountLines })
        {
            var args = new Dictionary<string, string> { ["lines"] = "日本 02,日本 01,unknown" };
            if (kind == UiCommandKind.AddAccount) args["name"] = "new";
            if (kind == UiCommandKind.SetAccountLine) args["id"] = account.Id;
            if (kind != UiCommandKind.TestAccountLines) args["ackShared"] = "false";
            Check("accounts multi command accepts ordered lines " + kind, CommandSchema.ValidateArgs(kind, args, out _));
            args["lines"] = "1,2,3,4,5,6";
            Check("accounts multi command rejects six lines " + kind, !CommandSchema.ValidateArgs(kind, args, out _));
            args["lines"] = "1,1";
            Check("accounts multi command rejects duplicates " + kind, !CommandSchema.ValidateArgs(kind, args, out _));
            args.Remove("lines");
            Check("accounts multi command requires selection " + kind, !CommandSchema.ValidateArgs(kind, args, out _));
            if (kind != UiCommandKind.TestAccountLines) { args["line"] = "日本 02"; Check("accounts legacy single line accepted " + kind, CommandSchema.ValidateArgs(kind, args, out _)); }
        }
        using var wire = JsonDocument.Parse(WizardMessages.Reply(new("batch", batch.Ok, null, null), batch));
        Check("accounts batch reply has ordered results", wire.RootElement.GetProperty("reply").GetProperty("lines")[0].GetProperty("name").GetString() == "日本 02");
        using var reply = JsonDocument.Parse(WizardMessages.Reply(new("save", false, null, null, "needLineTest", Untested: missing.Untested, ExitSummary: saved.ExitSummary)));
        Check("accounts save reply exposes untested and exitSummary", reply.RootElement.GetProperty("reply").GetProperty("untested").GetArrayLength() == 3
            && reply.RootElement.GetProperty("reply").GetProperty("exitSummary").GetString() == saved.ExitSummary);
    }
}
