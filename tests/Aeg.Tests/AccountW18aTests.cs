using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Quarantine;

namespace Aeg.Tests;

internal static partial class Program
{
    // A separate host continually enforces the durable marker, including between PUT and GET.
    // Its state file is confined to the fixture; no real controller or firewall is used.
    private sealed class QuarantineAccountHost(string dataDir, GuardConfig config) : IMihomoTransport
    {
        public string Description => "Account quarantine host fixture";
        public string Selected = "REJECT";
        public readonly List<string> Calls = [];
        public bool IsQuarantined() => CoreHost.ReadQuarantined(dataDir);
        public void SetQuarantined(bool value)
        {
            Calls.Add("marker:" + value);
            Directory.CreateDirectory(Path.Combine(dataDir, "core"));
            CoreHost.WriteQuarantined(dataDir, value);
        }
        public MihomoResponse Send(string method, string path, string? body = null)
        {
            if (path == "/connections") return Reply(new { connections = Array.Empty<object>() });
            if (method == "PUT")
            {
                using var doc = JsonDocument.Parse(body!);
                Selected = doc.RootElement.GetProperty("name").GetString()!;
                Calls.Add("select:" + Selected);
            }
            if (IsQuarantined()) Selected = "REJECT";
            if (path == "/proxies/" + ClashProvisioner.PinnedGroupName)
                return Reply(new { now = config.Mihomo.PinnedEgress, all = new[] { config.Mihomo.PinnedEgress } });
            Calls.Add("read:" + Selected);
            return Reply(new { now = Selected, all = new[] { ClashProvisioner.PinnedGroupName, "REJECT" } });
        }
        private static MihomoResponse Reply(object value) => new(200, JsonSerializer.Serialize(value), new Dictionary<string, string>());
        public void Dispose() { }
    }

    private static PreflightOutcome AccountProtectionChecks(GuardConfig config, MihomoClient client, bool accountRecovery = false)
    {
        var ctx = new PreflightContext { Config = config, Mihomo = client, Facts = default, AccountRecovery = accountRecovery };
        CheckResult Run(string method) => (CheckResult)typeof(Preflight).GetMethod(method, BindingFlags.Static | BindingFlags.NonPublic)!.Invoke(null, [ctx])!;
        return new([Run("CheckGroupMembers"), Run("CheckGroupNow")], [], null, null);
    }

    private static void TestAccountsW18a()
    {
        foreach (var originallyQuarantined in new[] { false, true })
        {
            using var f = new AccountFixture();
            var cfg = Config(); cfg.Clash.Mode = "builtin";
            cfg.Mihomo.PinnedEgress = "A1"; cfg.Mihomo.AllowIndirectPinnedGroup = true;
            using var host = new QuarantineAccountHost(f.DirectoryPath, cfg);
            using var client = new MihomoClient(host);
            var fake = f.Fake();
            var snapshot = fake.Snapshot(true) with { QuarantinedBeforeGate = originallyQuarantined };
            var journal = JsonSerializer.SerializeToNode(new AccountJournal(Guid.NewGuid().ToString(), f.From.Id, f.To.Id, snapshot, "rolled-back"), AccountStore.Json)!;
            if (!originallyQuarantined) journal["snapshot"]!.AsObject().Remove("quarantinedBeforeGate");
            f.Store.Write("journal.json", journal);
            Check("accounts W18a journal reads legacy default or original isolation " + originallyQuarantined,
                f.Store.Read<AccountJournal>("journal.json")!.Snapshot.QuarantinedBeforeGate == originallyQuarantined);

            fake.Quarantined = true; host.SetQuarantined(true);
            f.Machine = f.Machine with { Gated = true };
            client.SelectProxy(cfg.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName);
            Check("accounts W18a host forces REJECT while marker set " + originallyQuarantined,
                client.GetGroupNow(cfg.Mihomo.ProtectedGroup) == "REJECT"
                && AccountProtectionChecks(cfg, client).Blocking.Select(c => c.Id).SequenceEqual(["PF-03", "PF-04"]));
            host.Calls.Clear();

            var audit = new AuditLog(Path.Combine(f.DirectoryPath, "audit"));
            using var controller = new GuardController(cfg, audit);
            var offline = (MonitorReport)typeof(GuardController).GetField("_offlineReport", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(controller)!;
            offline.LastQuarantine = new QuarantineReport { Trigger = "preflight:AC-01" };
            offline.State = GuardState.Quarantined;
            typeof(GuardController).GetProperty(nameof(GuardController.State))!.SetValue(controller, GuardState.Quarantined);
            var runtime = new AccountRuntime(cfg, new TimeZoneSync(new FakeZone(), new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "zone.json"))), controller, new AccountBrowser());
            fake.QuarantineAction = host.SetQuarantined;
            fake.GateAction = () => AccountRuntime.CloseGate(cfg, client);
            fake.OnRelease = () => {
                if (!client.SelectProxy(cfg.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName)
                    || client.GetGroupNow(cfg.Mihomo.ProtectedGroup) != ClashProvisioner.PinnedGroupName) throw new IOException("Pinned readback failed");
            };
            fake.CheckAction = () => runtime.RecordFullCheck(AccountProtectionChecks(cfg, client, accountRecovery: true));
            fake.OnCompleted = () => {
                Check("accounts W18a completion follows full check and journal deletion", !host.IsQuarantined()
                    && fake.Calls.Contains("check") && !f.Store.HasJournal);
                runtime.Completed();
            };
            var diagnostics = new List<string>();
            var tx = new AccountTransaction(f.Store, fake, fake, fake, diagnostic: (kind, ex) => diagnostics.Add(kind + ":" + ex.Message));
            var result = new AccountRecovery(tx).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts W18a recovery completes and deletes journal " + originallyQuarantined,
                result.Recovered && !f.Store.HasJournal && f.Store.Active().Active == f.From.Id && f.Store.Active().State == "verified"
                && f.Machine.Node == "A1" && diagnostics.Count == 0);
            if (originallyQuarantined)
            {
                Check("accounts W18a original isolation preserved without opening or recovery failure", host.IsQuarantined() && fake.Quarantined
                    && host.Selected == "REJECT" && f.Machine.Gated && !fake.Calls.Contains("check") && !fake.Calls.Contains("completed")
                    && !host.Calls.Contains("marker:False") && !host.Calls.Contains("select:" + ClashProvisioner.PinnedGroupName)
                    && result.Message == "已回到原账号，但原本就处于隔离状态" && result.ErrorStep is null
                    && controller.State == GuardState.Quarantined && controller.MonitorReport?.LastQuarantine is not null);
            }
            else
            {
                Check("accounts W18a legacy recovery clears marker before pinned readback and passes full check", !host.IsQuarantined()
                    && !fake.Quarantined && f.CompleteFrom && host.Selected == ClashProvisioner.PinnedGroupName && runtime.FailedCheckIds.Count == 0
                    && host.Calls.IndexOf("marker:False") < host.Calls.IndexOf("select:" + ClashProvisioner.PinnedGroupName));
                Check("accounts W18a completion clears controller and AC01 isolation after marker already cleared",
                    controller.State == GuardState.Armed && controller.LastError is null && controller.AccountConsistency.Ok
                    && controller.MonitorReport is null && offline.LastQuarantine is null);
            }
        }

        using (var f = new AccountFixture())
        {
            var cfg = Config(); cfg.Clash.Mode = "verge";
            var audit = new AuditLog(Path.Combine(f.DirectoryPath, "audit"));
            using var controller = new GuardController(cfg, audit);
            var runtime = new AccountRuntime(cfg, new TimeZoneSync(new FakeZone(), new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "zone.json"))), controller, new AccountBrowser());
            var fake = f.Fake();
            f.Store.Write("journal.json", new AccountJournal(Guid.NewGuid().ToString(), f.From.Id, f.To.Id, fake.Snapshot(true), "rolled-back"));
            fake.CheckAction = () => {
                var ok = runtime.RecordFullCheck(new([
                    new() { Id = "PF-03", Title = "members", Status = CheckStatus.Fail },
                    new() { Id = "PF-04", Title = "selection", Status = CheckStatus.Fail },
                    new() { Id = "PF-01", Title = "controller", Status = CheckStatus.Pass }], [], null, null));
                fake.FailedCheckIds = runtime.FailedCheckIds;
                fake.FailedCheckDetails = runtime.FailedCheckDetails;
                return ok;
            };
            var messages = new List<string>(); controller.Message += messages.Add;
            var tx = new AccountTransaction(f.Store, fake, fake, fake, diagnostic: controller.AccountError);
            var result = new AccountRecovery(tx).RecoverAsync().GetAwaiter().GetResult();
            using var entries = ReadAccountAudit(audit);
            var entry = entries.RootElement.EnumerateArray().Last();
            const string detail = "恢复后的保护检查未通过：PF-03、PF-04";
            Check("accounts W18a failed check IDs reach message log and audit", !result.Recovered && f.Store.HasJournal && fake.Quarantined
                && result.Message.Contains(detail) && messages.Any(m => m.Contains(detail))
                && entry.GetProperty("event").GetString() == "account_recovery_error"
                && entry.GetProperty("message").GetString()!.Contains(detail) && !fake.Calls.Contains("completed"));
        }

        foreach (var original in new[] { false, true })
        {
            using var f = new AccountFixture();
            var fake = f.Fake(); fake.Quarantined = original;
            try { fake.Transaction(step => { if (step == "gated") throw new OperationCanceledException(); }).SwitchAsync(f.To.Id).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { }
            using var journal = JsonDocument.Parse(File.ReadAllBytes(f.Store.FilePath("journal.json")));
            Check("accounts W18a snapshot persists isolation before gate " + original,
                journal.RootElement.GetProperty("snapshot").GetProperty("quarantinedBeforeGate").GetBoolean() == original && fake.Quarantined);
        }
    }
}
