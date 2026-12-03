using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class AccountLinesTransport : IMihomoTransport
    {
        public string Description => "account lines fixture";
        public readonly List<string> Calls = [];
        public string Now = "REJECT";
        public string Protected = ClashProvisioner.PinnedGroupName;
        public MihomoResponse Send(string method, string path, string? body = null)
        {
            Calls.Add(method + " " + path);
            string response;
            if (path == "/proxies") response = JsonSerializer.Serialize(new { proxies = new Dictionary<string, object> {
                ["DIRECT"] = new { type = "Direct" }, ["REJECT"] = new { type = "Reject" },
                ["AEG-PROTECTED"] = new { type = "Selector" }, ["AEG-hidden"] = new { type = "Shadowsocks" },
                ["订阅组"] = new { type = "Selector" }, ["日本 02"] = new { type = "Shadowsocks" },
                ["日本 01"] = new { type = "Vmess" }, ["🇺🇸 01"] = new { type = "Trojan" },
                ["unknown"] = new { type = "Socks5" }, ["A1"] = new { type = "Shadowsocks" },
                ["A2"] = new { type = "Shadowsocks" }, ["B1"] = new { type = "Shadowsocks" } } });
            else if (path.StartsWith("/proxies/"))
            {
                if (method == "PUT") Now = JsonDocument.Parse(body!).RootElement.GetProperty("name").GetString()!;
                response = JsonSerializer.Serialize(new { now = Now, all = new[] { "REJECT", "日本 01" } });
            }
            else if (path == "/connections") response = JsonSerializer.Serialize(new { connections = new[] {
                new { id = "probe", chains = new[] { ClashProvisioner.ProbeGroupName } },
                new { id = "protected", chains = new[] { ClashProvisioner.ProtectedGroupName } } } });
            else response = "{}";
            return new(200, response, new Dictionary<string, string>());
        }
        public void Dispose() { }
    }
    private sealed class AccountLinesRuntime(AccountLinesTransport transport) : INodeAssessmentRuntime
    {
        private readonly MihomoClient client = new(transport);
        public string? Failure;
        public EgressInfo Info = new("203.0.113.8", "JP", "AS2516", "KDDI");
        public Action? During;
        public bool Locked;
        public IReadOnlyList<string>? ListNodes() => client.TryListNodes();
        private sealed class Held(Action dispose) : IDisposable { public void Dispose() => dispose(); }
        public IDisposable? Lock() { Locked = true; transport.Calls.Add("lock"); return new Held(() => { Locked = false; transport.Calls.Add("unlock"); }); }
        public bool Select(string node)
        {
            if (!Locked) throw new Exception("missing lock");
            return client.SelectProxy(ClashProvisioner.ProbeGroupName, node);
        }
        public string? ReadSelected() => client.GetGroupNow(ClashProvisioner.ProbeGroupName);
        public int? Delay(string node) { transport.Calls.Add("delay7902"); During?.Invoke(); if (Failure == "delay") throw new IOException("delay failed"); return 182; }
        public EgressInfo? Lookup(int timeoutSeconds) { transport.Calls.Add("lookup7902"); if (Failure == "lookup") throw new IOException("lookup failed"); return Info; }
        public void CloseConnections() { foreach (var id in client.ConnectionsThrough(ClashProvisioner.ProbeGroupName)) client.CloseConnection(id); }
    }

    private static void TestAccountLines()
    {
        using var f = new AccountFixture();
        using var transport = new AccountLinesTransport();
        using var client = new MihomoClient(transport);
        var runtime = new AccountLinesRuntime(transport);
        var now = DateTimeOffset.UtcNow;
        var tests = new AccountLineTests(() => now);
        var nodes = client.TryListNodes()!;
        var lines = MainViewBuilder.AccountLines(nodes, f.Store.Catalog().Accounts);
        Check("accounts lines all subscription nodes filters builtins and own groups", lines.Length == 7 && lines.Any(l => l.Name == "日本 02")
            && lines.All(l => !l.Name.StartsWith("AEG-") && l.Name is not ("DIRECT" or "REJECT" or "订阅组")));
        Check("accounts lines regions grouped sorted unknown last", lines.Select(l => l.Name).SequenceEqual(["日本 01", "日本 02", "🇺🇸 01", "A1", "A2", "B1", "unknown"])
            && lines[0].Region == "日本" && lines[2].RegionCode == "US" && lines[^1].Region is null);
        Check("accounts lines usedBy primary backup unused", lines.Single(l => l.Name == "A1").UsedBy.SequenceEqual(["A"])
            && lines.Single(l => l.Name == "A2").UsedBy.SequenceEqual(["A"]) && lines[0].UsedBy.Count == 0);
        var missing = tests.Save(f.Store, nodes, "C", "日本 01", [], false, true);
        Check("accounts lines add without test needLineTest", !missing.Ok && missing.Code == "needLineTest" && missing.Message == "请先测试这条线路");
        runtime.During = () => Check("accounts lines testing does not block release", !AccountTransaction.BlocksRelease(f.Store, out _) && transport.Protected == ClashProvisioner.PinnedGroupName);
        transport.Calls.Clear();
        var tested = tests.Run("日本 01", runtime);
        runtime.During = null;
        var groupPath = "/proxies/" + Uri.EscapeDataString(ClashProvisioner.ProbeGroupName);
        Check("accounts lines successful probe closed in order under lock", tested.Ok && tested.LatencyMs == 182 && transport.Now == "REJECT" && !runtime.Locked
            && transport.Calls.SequenceEqual(["lock", "PUT " + groupPath, "GET " + groupPath, "delay7902", "lookup7902", "PUT " + groupPath, "GET " + groupPath,
                "GET /connections", "DELETE /connections/probe", "unlock"]));
        Check("accounts lines probe never touches protected group or connections", transport.Calls.All(c => !c.Contains("PROTECTED") && !c.Contains("connections/protected")));
        var added = tests.Save(f.Store, nodes, "C", "日本 01", [], false, true);
        var c = f.Store.Catalog().Accounts.Single(a => a.Name == "C");
        Check("accounts lines add uses tested country ASN and observation", added.Ok && c.EgressRules.AllowedCountries.SequenceEqual(["JP"])
            && c.EgressRules.AllowedAsns.SequenceEqual(["AS2516"]) && c.ObservedIps!["日本 01"] == tested.Ip && c.EgressRules.ProbeEndpoints.Count > 0);
        lines = MainViewBuilder.AccountLines(nodes, f.Store.Catalog().Accounts, tests.Snapshot());
        Check("accounts lines test snapshot fields", lines.Single(l => l.Name == "日本 01").Test == tested && tested.CountryName == "日本" && tested.Org == "KDDI");
        using var testReply = JsonDocument.Parse(WizardMessages.Reply(new("test", tested.Ok, null, null), tested));
        var testWire = testReply.RootElement.GetProperty("reply");
        Check("accounts lines test reply includes every result field", new[] { "ok", "latencyMs", "country", "countryName", "asn", "org", "error" }.All(field => testWire.TryGetProperty(field, out _))
            && testWire.GetProperty("error").ValueKind == JsonValueKind.Null && testWire.GetProperty("latencyMs").GetInt32() == 182);
        now += TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(1);
        Check("accounts lines expired test needLineTest", tests.Save(f.Store, nodes, "expired", "日本 01", [], true, true).Code == "needLineTest");
        foreach (var failure in new[] { "delay", "lookup" })
        {
            runtime.Failure = failure; transport.Calls.Clear();
            var failed = tests.Run("日本 01", runtime);
            Check("accounts lines failed " + failure + " closes probe", !failed.Ok && transport.Now == "REJECT" && transport.Calls.Contains("DELETE /connections/probe") && transport.Calls[^1] == "unlock");
            Check("accounts lines failed " + failure + " invalidates prior success", tests.Save(f.Store, nodes, "failed", "日本 01", [], true, true).Code == "needLineTest");
        }
        runtime.Failure = null;
        tests.Run("A2", runtime);
        var shared = tests.Save(f.Store, nodes, "shared", "A2", [], false, true);
        Check("accounts lines shared node structured confirmation", !shared.Ok && shared.Code == "sharedExitConfirm" && shared.SharedWith!.SequenceEqual(["A", "C"]));
        Check("accounts lines ackShared resend succeeds", tests.Save(f.Store, nodes, "shared", "A2", [], true, true).Ok);
        runtime.Info = new("203.0.113.9", "US", "AS123", "Other");
        tests.Run("日本 02", runtime);
        f.Store.RecordLineObservation("A1", runtime.Info.Ip);
        var sameIp = tests.Save(f.Store, nodes, "sameIp", "日本 02", [], false, true);
        Check("accounts lines different nodes same IP shared", sameIp.Code == "sharedExitConfirm" && sameIp.SharedWith!.SequenceEqual(["A"]));
        Check("accounts lines same IP ack succeeds", tests.Save(f.Store, nodes, "sameIp", "日本 02", [], true, true).Ok);
        Check("accounts lines set requires tested primary", tests.Save(f.Store, nodes, f.To.Id, "B1", [], true, false).Code == "needLineTest");
        var changed = tests.Save(f.Store, nodes, f.To.Id, "日本 02", ["B1"], true, false);
        Check("accounts lines set requires tested backup", changed.Code == "needLineTest" && changed.Untested!.SequenceEqual(["B1"]));
        tests.Run("B1", runtime);
        changed = tests.Save(f.Store, nodes, f.To.Id, "日本 02", ["B1"], true, false);
        var b = f.Store.Catalog().Accounts.Single(a => a.Id == f.To.Id);
        Check("accounts lines set updates tested policy and backups", changed.Ok && b.EgressRules.AllowedCountries.SequenceEqual(["US"]) && b.EgressRules.AllowedAsns.SequenceEqual(["AS123"]) && b.Line.Backups.SequenceEqual(["B1"]));
        lines = MainViewBuilder.AccountLines(nodes, f.Store.Catalog().Accounts, tests.Snapshot());
        Check("accounts lines measured region overrides node name", lines.Single(l => l.Name == "日本 02").RegionCode == "US");
        using var reply = JsonDocument.Parse(WizardMessages.Reply(new("request", false, null, sameIp.Message, sameIp.Code, sameIp.SharedWith)));
        Check("accounts lines wire confirmation code and names", reply.RootElement.GetProperty("reply").GetProperty("code").GetString() == "sharedExitConfirm"
            && reply.RootElement.GetProperty("reply").GetProperty("sharedWith")[0].GetString() == "A");
        var command = WebUiPolicy.ParseCommand("{\"protocol\":1,\"requestId\":\"r1\",\"generation\":1,\"kind\":\"testAccountLine\",\"args\":{\"line\":\"A1\"}}", UiProtocol.Origin, 1);
        Check("accounts lines command schema line validation", command.Ok && command.Command!.Kind == UiCommandKind.TestAccountLine
            && !CommandSchema.ValidateArgs(UiCommandKind.TestAccountLine, new Dictionary<string, string>(), out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.TestAccountLine, new Dictionary<string, string> { ["line"] = "bad\n" }, out _));
    }
}
