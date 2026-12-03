using System.Text.Json;
using Aeg.Core.Accounts;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class W24Lease : IDisposable { public void Dispose() { } }

    private static void TestAccountsW24()
    {
        using (var f = new AccountFixture())
        using (var transport = new AccountLinesTransport())
        using (var client = new MihomoClient(transport))
        {
            var config = Bootstrap.CreateBuiltinDraft("");
            var catalog = f.Store.Catalog();
            catalog.Accounts[0].EgressRules.ProbeTimeoutSec = 13;
            catalog.Accounts[1].EgressRules.ProbeTimeoutSec = 17;
            f.Store.Write("accounts.json", catalog);
            var probed = new List<(string Line, int Port, int Timeout)>();
            var logged = new List<(int Account, bool Ok)>();
            var before = f.Machine;
            var active = File.ReadAllBytes(f.Store.FilePath("active.json"));
            var zones = new AccountTimeZones(f.Store, () => new W24Lease(), a =>
                ProbeChannel.Lookup(config, client, a.Line.Primary, a.EgressRules.ProbeTimeoutSec, (port, timeout) => {
                    probed.Add((a.Line.Primary, port, timeout));
                    return new EgressInfo("203.0.113.8", "JP", "AS2516", TimeZone: "Asia/Tokyo");
                })?.TimeZone, (account, ok) => logged.Add((account, ok)));
            Check("w24 backfill success one primary at a time", zones.BackfillOne(false) && probed.SequenceEqual([("A1", 7902, 13)])
                && f.Store.Catalog().Accounts[0].ExitTimeZone == "Asia/Tokyo" && f.Store.Catalog().Accounts[1].ExitTimeZone is null);
            Check("w24 backfill next account and stops", zones.BackfillOne(false) && !zones.BackfillOne(false)
                && probed.SequenceEqual([("A1", 7902, 13), ("B1", 7902, 17)]) && logged.SequenceEqual([(1, true), (2, true)]));
            Check("w24 backfill leaves 7901 and machine unchanged", transport.Now == "REJECT" && f.Machine == before
                && active.SequenceEqual(File.ReadAllBytes(f.Store.FilePath("active.json"))) && !f.Store.HasJournal
                && config.Mihomo.PinnedEgress != "B1"
                && transport.Calls.All(c => !c.Contains("PROTECTED") && !c.Contains("connections/protected"))
                && transport.Calls.Count(c => c == "DELETE /connections/probe") == 2);
            var items = f.Store.Catalog().Accounts.Select(a => new MainAccountItem(a.Id, a.Name, a.Color, a.Id == f.From.Id,
                a.Line.Primary, null, a.LineValid, [], TimeZone: MainAccountTimeZone.Build(a.ExitTimeZone, TimeZoneInfo.Local, DateTimeOffset.UtcNow))).ToArray();
            using var json = JsonDocument.Parse(UiJson.Serialize(new { accounts = new { items } }));
            Check("w24 backfilled accounts items timezone has value", json.RootElement.GetProperty("accounts").GetProperty("items")
                .EnumerateArray().All(a => a.GetProperty("timeZone").GetProperty("target").GetString() == "Tokyo Standard Time"));
        }

        foreach (var throws in new[] { false, true })
        using (var f = new AccountFixture())
        {
            var calls = 0; var logs = new List<(int, bool)>();
            var zones = new AccountTimeZones(f.Store, () => new W24Lease(), _ => { calls++; if (throws) throw new IOException(); return null; },
                (index, ok) => logs.Add((index, ok)));
            Check("w24 backfill failure retains null without retry " + throws, zones.BackfillOne(false) && zones.BackfillOne(false)
                && !zones.BackfillOne(false) && calls == 2 && logs.SequenceEqual([(1, false), (2, false)])
                && f.Store.Catalog().Accounts.All(a => a.ExitTimeZone is null));
        }

        using (var f = new AccountFixture())
        {
            var calls = 0; var lineBusy = true;
            var zones = new AccountTimeZones(f.Store, () => lineBusy ? null : new W24Lease(), _ => { calls++; return "Asia/Tokyo"; });
            Check("w24 backfill busy operation or KYC skips", !zones.BackfillOne(true) && calls == 0);
            Check("w24 backfill busy line skips", !zones.BackfillOne(false) && calls == 0);
            lineBusy = false;
            using (f.Store.Enter())
                Check("w24 backfill account transaction lock skips", !zones.BackfillOne(false) && calls == 0);
            var journal = new AccountJournal("w24", f.From.Id, f.To.Id, f.Fake().Snapshot(true), "prepared");
            f.Store.Write("journal.json", journal);
            Check("w24 backfill unfinished transaction skips", !zones.BackfillOne(false) && calls == 0);
            File.Delete(f.Store.FilePath("journal.json"));
            var catalog = f.Store.Catalog(); catalog.Accounts[0] = catalog.Accounts[0] with { LineValid = false };
            f.Store.Write("accounts.json", catalog);
            Check("w24 backfill retries after idle and skips invalid primary", zones.BackfillOne(false) && calls == 1
                && f.Store.Catalog().Accounts[0].ExitTimeZone is null && f.Store.Catalog().Accounts[1].ExitTimeZone == "Asia/Tokyo");
        }

        using (var f = new AccountFixture())
        {
            var catalog = f.Store.Catalog(); catalog.Accounts[1] = catalog.Accounts[1] with { ExitTimeZone = "Asia/Tokyo" };
            f.Store.Write("accounts.json", catalog);
            var zones = new AccountTimeZones(f.Store, () => throw new Exception("must not lock"), _ => throw new Exception("must not probe"));
            var result = zones.Prepare(f.To.Id);
            Check("w24 prepareSwitch known returns without probe", result is { Ok: true, TimeZone.Target: "Tokyo Standard Time", Message: null });
        }

        foreach (var success in new[] { true, false })
        using (var f = new AccountFixture())
        using (var transport = new AccountLinesTransport())
        using (var client = new MihomoClient(transport))
        {
            var config = Bootstrap.CreateBuiltinDraft("");
            var calls = 0; var before = f.Machine; var pinned = config.Mihomo.PinnedEgress;
            var zones = new AccountTimeZones(f.Store, () => new W24Lease(), a =>
                ProbeChannel.Lookup(config, client, a.Line.Primary, a.EgressRules.ProbeTimeoutSec, (port, timeout) => {
                    calls++;
                    if (!success) throw new IOException("fixture failure");
                    return new EgressInfo("203.0.113.8", "JP", "AS2516", TimeZone: "Asia/Tokyo");
                })?.TimeZone);
            var result = zones.Prepare(f.To.Id);
            Check("w24 prepareSwitch unknown " + (success ? "success" : "failure"), result.Ok && calls == 1
                && (success ? result.TimeZone?.Target == "Tokyo Standard Time" && result.Message is null
                    && f.Store.Catalog().Accounts[1].ExitTimeZone == "Asia/Tokyo"
                    : result.TimeZone is null && result.Message == AccountTimeZones.UnavailableMessage && f.Store.Catalog().Accounts[1].ExitTimeZone is null));
            Check("w24 prepareSwitch closes probe without gate pin timezone changes " + success, transport.Now == "REJECT" && f.Machine == before
                && config.Mihomo.PinnedEgress == pinned && !f.Store.HasJournal
                && transport.Calls.Contains("DELETE /connections/probe") && transport.Calls.All(c => !c.Contains("PROTECTED") && !c.Contains("connections/protected")));
            using var reply = JsonDocument.Parse(WizardMessages.Reply(new("w24", result.Ok, null, result.Message), result));
            var wire = reply.RootElement.GetProperty("reply");
            Check("w24 prepareSwitch reply contract " + success, wire.GetProperty("ok").GetBoolean()
                && wire.TryGetProperty("message", out _) && wire.GetProperty("timeZone").ValueKind == (success ? JsonValueKind.Object : JsonValueKind.Null));
        }

        const string id = "abcdef01-2345-6789-abcd-0123456789ab";
        foreach (var value in new[] { id, id.ToUpperInvariant(), id + "\n", "", new string('-', 36) })
            Check("w24 prepareSwitch id schema " + value.Length + " " + value.GetHashCode(), CommandSchema.ValidateArgs(UiCommandKind.PrepareSwitch,
                new Dictionary<string, string> { ["id"] = value }, out _) == (value == id || value == new string('-', 36)));
        Check("w24 prepareSwitch rejects missing and extra args", !CommandSchema.ValidateArgs(UiCommandKind.PrepareSwitch, new Dictionary<string, string>(), out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.PrepareSwitch, new Dictionary<string, string> { ["id"] = id, ["timeZone"] = "switch" }, out _));
    }
}
