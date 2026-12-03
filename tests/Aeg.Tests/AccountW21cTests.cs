using System.Net.Sockets;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Probe;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class AccountPathTransport(GuardConfig config) : IMihomoTransport
    {
        public string Description => "account path fixture";
        public string Selected = "REJECT";
        public bool SelectOk = true, ReadBackOk = true;
        public MihomoResponse Send(string method, string path, string? body = null)
        {
            if (method == "PUT")
            {
                if (!SelectOk) return new(500, "", new Dictionary<string, string>());
                if (ReadBackOk) Selected = JsonDocument.Parse(body!).RootElement.GetProperty("name").GetString()!;
            }
            return new(200, JsonSerializer.Serialize(path.EndsWith(ClashProvisioner.PinnedGroupName)
                ? new { now = config.Mihomo.PinnedEgress, all = new[] { config.Mihomo.PinnedEgress } }
                : new { now = Selected, all = new[] { "REJECT", ClashProvisioner.PinnedGroupName } }), new Dictionary<string, string>());
        }
        public void Dispose() { }
    }

    private static void TestAccountsW21c()
    {
        using var fixture = new AccountFixture();
        var config = Bootstrap.CreateBuiltinDraft(""); config.Mihomo.PinnedEgress = "fixture";
        config.Egress.AllowedAsns = ["AS38136"]; config.Egress.AllowedCountries = ["JP"];
        config.SetupStage = null;
        var yaml = BuiltinConfig.Build(config, ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]"));
        var path = Path.Combine(fixture.DirectoryPath, "w21c.yaml"); File.WriteAllText(path, yaml);
        var state = new FinalizeRuntime(RuntimeListeners.TryLoad(path), new(["REJECT", ClashProvisioner.PinnedGroupName], "REJECT"),
            new(["fixture"], "fixture"), new(["REJECT", "fixture"], "REJECT"), false, BuiltinConfig.ExpectedRules(config), "always", ScriptState.Current);
        using var transport = new AccountPathTransport(config); using var client = new MihomoClient(transport);
        var info = new EgressInfo("203.0.113.7", "JP", "AS38136", TimeZone: "Asia/Tokyo");
        var observed = 0;
        (EgressInfo?, ProbeOutcome) Observe() { observed++; return (info, new(true, info.Ip, "fixture")); }
        string? Open(FinalizeRuntime runtime) => AccountPathCheck.Run(config, client, true, () => runtime, Observe);
        Check("W21c rejects unclosed gate before any probe", Open(state with { Protected = state.Protected! with { Now = ClashProvisioner.PinnedGroupName } }) == "open-for-browser:protected-not-reject" && observed == 0);
        Check("W21c runtime failure identifies exact check", Open(state with { FindProcessMode = "off" }) == "validate-runtime:find-process-mode" && observed == 0);
        transport.SelectOk = false;
        Check("W21c select failure", Open(state) == "select-pinned");
        transport.SelectOk = true; transport.ReadBackOk = false;
        Check("W21c select readback failure", Open(state) == "select-pinned");
        transport.ReadBackOk = true;
        Check("W21c opens and verifies Japanese account policy", Open(state) is null && observed == 1);
        Check("W21c browser path succeeds", AccountPathCheck.Run(config, client, false, () => throw new Exception(), Observe) is null);
        transport.Selected = "REJECT";
        Check("W21c path detects competing gate", AccountPathCheck.Run(config, client, false, () => state, Observe) == "verify-path:protected-path");
        Check("W21c probe outcome code", AccountPathCheck.Run(config, client, true, () => state,
            () => (null, ProbeOutcome.Fail("sensitive endpoint", "timeout"))) == "open-for-browser:probe-7901:timeout");
        Check("W21c policy verdict code", AccountPathCheck.Run(config, client, true, () => state,
            () => (info with { Country = "TW" }, new(true, info.Ip, "fixture"))) == "open-for-browser:judge:rejected");
        Check("W21c route changed during probe", AccountPathCheck.Run(config, client, true, () => state,
            () => { transport.Selected = "REJECT"; return (info, new(true, info.Ip, "fixture")); }) == "open-for-browser:protected-path-after-probe");

        // Mihomo reports sourcePort as text. Reproduce an unavailable ownership snapshot:
        // the old PID predicate closes the probe; the actual registered socket stays allowed.
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var scope = new ProbeConnections(7901); var port = scope.Bind(socket);
        using var document = JsonDocument.Parse(JsonSerializer.Serialize(new { connections = new[] {
            new { id = "probe", metadata = new { sourcePort = port.ToString(), destinationPort = "443", host = "ipinfo.io", inboundName = config.Mihomo.ProtectedListener.Name } },
            new { id = "foreign", metadata = new { sourcePort = "0", destinationPort = port.ToString(), host = "ipinfo.io", inboundName = config.Mihomo.ProtectedListener.Name } }
        } }));
        var connections = TrafficWatch.ParseConnections(document.RootElement);
        var owners = new Dictionary<int, int>();
        Func<TrafficConn, bool> oldFilter = c => owners.TryGetValue(c.SourcePort, out var pid) && pid == Environment.ProcessId;
        Func<TrafficConn, bool> filter = c => ProbeConnections.IsProtectedProbe(c.SourcePort);
        Check("W21c fake watch reproduces probe self-disconnection", !oldFilter(connections[0]) && connections[0].SourcePort == port);
        Check("W21c registered probe survives watch and foreign connection closes", filter(connections[0]) && !filter(connections[1]));
        scope.Dispose();
        Check("W21c probe exemption ends on disposal", !filter(connections[0]));

        foreach (var fail in new string?[] { null, "open", "browser-path" })
        {
            using var f = new AccountFixture(); var fake = f.Fake(fail); string? published = null;
            fake.OnTimeZoneReady = exit => published = exit;
            fake.FailureReason = fail == "open" ? "open-for-browser:probe-7901:timeout" : "verify-path:protected-path";
            var diagnostics = new List<string>();
            var tx = new AccountTransaction(f.Store, fake, fake, fake, diagnostic: (_, ex) => diagnostics.Add(ex.Message));
            var result = tx.SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("W21c timezone only published after successful commit " + fail, fail is null ? result.Ok && published == "Asia/Tokyo" : result.Recovered && published is null);
            if (fail is not null) Check("W21c UI and audit preserve failure code " + fail,
                result.Message.Contains("目标账号受保护出口核验失败（代码：" + fake.FailureReason + "）") && diagnostics.Single().Contains(fake.FailureReason));
        }

        var now = DateTimeOffset.UtcNow; var taipei = TimeZoneInfo.FindSystemTimeZoneById("Taipei Standard Time");
        var settings = new TimeZoneSection(); var ledger = new TimeZoneState("China Standard Time", taipei.Id, now);
        var view = MainTimeZone.Build("Asia/Tokyo", taipei, now, settings, ledger, false, false, region: "日本");
        Check("W21c previous Taiwan ledger cannot mask Japan Ask", view.State == "ask" && view.ClockChanges && view.Target == "东京"
            && view.Prompt == "这个账号的出口在 日本（UTC+9），要把电脑时区改为 东京 吗？" && view.AcceptLabel == "改为 东京" && view.DeclineLabel == "保持现在");
        Check("W21c no question while switching or rolling back", MainTimeZone.Build("Asia/Tokyo", taipei, now, settings, ledger, false, false, switching: true).Prompt is null);
        var zone = new FakeZone { Id = taipei.Id }; var store = new TimeZoneFileStore(Path.Combine(fixture.DirectoryPath, "tz.json")); store.Write(ledger);
        var sync = new TimeZoneSync(zone, store);
        Check("W21c Ask keeps current time and ledger", AccountRuntime.ApplyTimeZonePlan(TimeZoneSync.AccountPlan("Asia/Tokyo", taipei, now, settings, ledger), false, sync.Apply)
            && zone.Sets == 0 && sync.ReadState() == ledger);
        Check("W21c keep current decision", MainTimeZone.Build("Asia/Tokyo", taipei, now, settings, ledger, false, false, accountDecision: "keep").State == "declined");
        Check("W21c accept applies and preserves original ledger", AccountRuntime.ApplyTimeZonePlan(TimeZoneSync.AccountPlan("Asia/Tokyo", taipei, now, settings, ledger, "switch"), false, sync.Apply)
            && zone.Id == "Tokyo Standard Time" && sync.ReadState()?.Original == "China Standard Time");
        var tokyo = TimeZoneInfo.FindSystemTimeZoneById(zone.Id);
        Check("W21c switch back uses recorded account choice", AccountRuntime.ApplyTimeZonePlan(TimeZoneSync.AccountPlan("Asia/Taipei", tokyo, now, settings, sync.ReadState(), "switch"), false, sync.Apply)
            && zone.Id == taipei.Id);
        Check("W21c exit restore uses original ledger", sync.Restore() && zone.Id == "China Standard Time" && sync.ReadState() is null);
    }
}
