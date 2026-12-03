using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestProtectionW27()
    {
        var dir = Path.Combine(Path.GetTempPath(), "aeg-w27-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "network-restored.json");
            var audit = new AuditLog(Path.Combine(dir, "audit"));
            var config = Config();
            var isolated = 0;
            using var controller = new GuardController(config, audit);
            controller.ProtectionIsolationOverride = trigger =>
            {
                Check("w27 backend gate closes before containment", controller.ProtectionRemoved && controller.State == GuardState.Quarantining
                    && trigger == "protection_removed");
                isolated++;
            };
            var refreshed = 0;
            using var detected = new ManualResetEventSlim();
            using (var watch = new ProtectionWatch(() => false, removal =>
                { controller.OnProtectionRemoved(removal); detected.Set(); }, () => refreshed++, path, () => new(10, 7)))
            {
                watch.Start();
                File.WriteAllText(path, "{\"utc\":\"2026-11-14T00:00:00Z\",\"firewall\":10,\"nrpt\":7}");
                Check("w27 filesystem marker isolates with monitor off", detected.Wait(TimeSpan.FromSeconds(5))
                    && controller.ProtectionRemoved && controller.State == GuardState.Quarantined && isolated == 1);
                watch.Poll(markerOnly: true); // Wait for the handler's marker deletion under its gate.
                Check("w27 marker refreshes timezone and is consumed", refreshed == 1 && !File.Exists(path));
            }
            using (var events = ReadAccountAudit(audit))
            {
                var entry = events.RootElement.EnumerateArray().Single(e => e.GetProperty("event").GetString() == "protection_removed");
                Check("w27 audit records marker and removed counts", entry.GetProperty("source").GetString() == "marker"
                    && entry.GetProperty("firewall").GetInt32() == 10 && entry.GetProperty("nrpt").GetInt32() == 7);
            }
            var passed = new PreflightOutcome([
                new() { Id = "PF-16", Title = "NRPT", Status = CheckStatus.Pass }, new() { Id = "PF-17", Title = "DNS", Status = CheckStatus.Pass }], [], null, null);
            var snapshot = new SessionSnapshot(GuardState.Ready, passed, true, new("A1"), false, null, [], [], "direct", 7903,
                true, true, true, ProtectionRemoved: controller.ProtectionRemoved);
            var view = MainViewBuilder.BuildView(snapshot, "w27");
            Check("w27 removed status overrides stale ready and DNS and blocks all webpage entries",
                snapshot.StatusText == ProtectionWatch.RemovedText && view.Title == ProtectionWatch.RemovedText && view.State == "isolated"
                && view.Entries.All(e => !e.Ready) && view.Pills.Any(p => p.Text == "域名保护未开"));
            controller.MarkArmed();
            Check("w27 mark armed cannot reopen backend gate", controller.ProtectionRemoved && controller.State == GuardState.Quarantined);
            var releases = 0;
            var failed = passed with { Results = [new() { Id = "PF-10", Title = "Firewall", Status = CheckStatus.Fail }] };
            Check("w27 failed recheck does not release protection", !controller.RecoverProtection(failed, () => { releases++; return true; }, () => passed)
                && releases == 0 && controller.ProtectionRemoved);
            Check("w27 successful rearm and full recheck clears only this isolation", controller.RecoverProtection(passed,
                () => { releases++; return true; }, () => passed) && releases == 1 && !controller.ProtectionRemoved && controller.State == GuardState.Ready);
            controller.OnProtectionRemoved(new("nrpt", 10, 0));
            controller.ProtectionIsolationOverride = _ => isolated++;
            Check("w27 failed final route recheck reinstates isolation", !controller.RecoverProtection(passed, () => true, () => failed)
                && controller.ProtectionRemoved && controller.State == GuardState.Quarantined && isolated == 3);

            foreach (var source in new[] { "firewall", "nrpt" })
            {
                var hits = new List<ProtectionRemoval>();
                ProtectionCounts counts = source == "firewall" ? new(0, 7) : new(10, 0);
                using var watch = new ProtectionWatch(() => false, hits.Add, () => { }, path, () => counts);
                watch.Poll();
                Check("w27 one missing sample does not isolate " + source, hits.Count == 0);
                counts = new(10, 7); watch.Poll();
                counts = source == "firewall" ? new(0, 7) : new(10, 0); watch.Poll();
                Check("w27 healthy sample breaks consecutive misses " + source, hits.Count == 0);
                watch.Poll();
                Check("w27 two consecutive missing samples isolate " + source, hits.Count == 1 && hits[0].Source == source
                    && hits[0].Firewall == counts.Firewall && hits[0].Nrpt == counts.Nrpt);
            }
            foreach (var operation in new[] { "arm", "rotation", "disarm", "maintenance", "account", "exit", "uninstall" })
            {
                var suppressed = false;
                var hits = 0;
                using var watch = new ProtectionWatch(() => suppressed, _ => hits++, () => { }, path, () => new(0, 0));
                watch.Poll();
                suppressed = ProtectionWatch.ShouldSuppress(operation is "arm" or "rotation", operation is "maintenance" or "uninstall",
                    operation == "account", operation == "exit", operation == "disarm");
                watch.Poll(); watch.Poll();
                Check("w27 zero counts ignored during " + operation, hits == 0);
                suppressed = false; watch.Poll();
                Check("w27 suppressed period clears previous missing sample " + operation, hits == 0);
            }
            var unknownHits = 0;
            using (var unknown = new ProtectionWatch(() => false, _ => unknownHits++, () => { }, path, () => new(null, null)))
            { unknown.Poll(); unknown.Poll(); Check("w27 native read failure is not missing protection", unknownHits == 0); }

            using var heldReady = new ManualResetEventSlim();
            using var releaseHeld = new ManualResetEventSlim();
            var writer = Task.Run(() => { using var held = ChangeLock.TryEnterRaw(0); heldReady.Set(); releaseHeld.Wait(); });
            heldReady.Wait();
            var reads = 0;
            using (var rotation = new ProtectionWatch(() => false, _ => { }, () => { }, path, () => { reads++; return new(0, 0); }))
            { rotation.Poll(); rotation.Poll(); }
            releaseHeld.Set(); writer.GetAwaiter().GetResult();
            Check("w27 cross process change lock skips rotation reads", reads == 0);

            File.WriteAllText(path, "{\"firewall\":10,\"nrpt\":7}");
            var startup = 0;
            using (var watch = new ProtectionWatch(() => false, _ => startup++, () => { }, path, () => new(10, 7))) watch.Poll();
            Check("w27 startup consumes preexisting recovery marker", startup == 1 && !File.Exists(path));
            File.WriteAllText(path, "{\"firewall\":");
            using (var watch = new ProtectionWatch(() => false, _ => startup++, () => { }, path, () => new(10, 7)))
            {
                watch.Poll(); Check("w27 incomplete marker is retried", File.Exists(path) && startup == 1);
                File.WriteAllText(path, "{\"firewall\":10,\"nrpt\":7}"); watch.Poll();
                Check("w27 completed marker handled after retry", startup == 2 && !File.Exists(path));
            }
            // 0.19.14 VM: a marker older than the last confirmed-intact check is stale.
            File.WriteAllText(path, "{\"firewall\":10,\"nrpt\":7}");
            File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddHours(-1));
            using (var watch = new ProtectionWatch(() => false, _ => startup++, () => { }, path, () => new(10, 7)))
            {
                watch.MarkIntact(DateTime.UtcNow.AddMinutes(-2)); watch.Poll();
                Check("w27 stale marker older than confirmed protection is dropped without isolating", startup == 2 && !File.Exists(path));
                File.WriteAllText(path, "{\"firewall\":10,\"nrpt\":7}"); watch.Poll();
                Check("w27 fresh marker after confirmed protection still isolates", startup == 3 && !File.Exists(path));
            }
            var script = Recovery.Script;
            var marker = script.IndexOf("network-restored.json", StringComparison.Ordinal);
            Check("w27 recovery script ASCII marker after removals and before Desktop without early return", script.All(c => c < 128)
                && marker > script.IndexOf("Remove-DnsClientNrptRule", StringComparison.Ordinal)
                && marker > script.IndexOf("Remove-NetFirewallRule", StringComparison.Ordinal)
                && marker < script.IndexOf("transaction.lock", StringComparison.Ordinal)
                && script.Contains("[DateTime]::UtcNow") && script.Contains("$fw.Count - $leftFw") && script.Contains("$nr.Count - $leftNr")
                && script.Contains("} catch { }") && !script[..script.IndexOf("# Desktop workspace recovery", StringComparison.Ordinal)].Contains("return"));
        }
        finally { Directory.Delete(dir, true); }
    }
}
