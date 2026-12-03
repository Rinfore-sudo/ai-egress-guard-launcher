using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Checks;
using Aeg.Core.Mihomo;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestBuiltinSetup()
    {
        Check("B6 new defaults builtin", BuiltinSetup.SelectMode(null) == "builtin");
        Check("B6 old defaults verge", BuiltinSetup.SelectMode(JsonSerializer.Deserialize<GuardConfig>("{}")) == "verge");
        Check("B6 advanced verge", BuiltinSetup.SelectMode(null, true) == "verge");
        var data = Path.Combine(Path.GetTempPath(), "aeg-b6-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(data, "guard.config.json");
        try
        {
            var config = BuiltinSetup.CreateDraft(path, data);
            Check("B6 persisted bootstrap", GuardConfig.Load(path).SetupStage == "bootstrap" && config.Mihomo.RuntimeConfigPath == BuiltinPaths.For(data).Config);
            Check("B6 no implicit range consent", !config.BuiltinScopeAccepted && config.ProtectionIncomplete && !BuiltinSetup.CanLaunch(config));
            Check("B6 resume bootstrap", BuiltinSetup.Resume(data)?.SetupStage == "bootstrap");
            try { BuiltinSetup.CreateDraft(path, data); Check("B6 cannot replace existing draft", false); }
            catch (IOException) { Check("B6 cannot replace existing draft", GuardConfig.Load(path).SetupStage == "bootstrap"); }
            config.SetupStage = "nodes-selected"; config.Mihomo.PinnedEgress = "fixture";
            config.Egress.AllowedAsns = new() { "AS64500" }; config.Egress.AllowedCountries = new() { "US" };
            BuiltinSetup.Save(config);
            Check("B6 resume nodes selected", BuiltinSetup.Resume(data)?.SetupStage == "nodes-selected");
            BuiltinSetup.AcceptScope(config, true);
            Check("B6 consent stored locally", GuardConfig.Load(path).BuiltinScopeAccepted);
            config.SetupStage = null; config.ProtectionIncomplete = false; BuiltinSetup.Save(config);
            Check("B6 completed not a draft", BuiltinSetup.Resume(data) is null && BuiltinSetup.CanLaunch(config));
            config.ProtectionIncomplete = true; BuiltinSetup.Save(config);
            Check("B6 interrupted protection stays gated", !BuiltinSetup.CanLaunch(GuardConfig.Load(path)));
            File.WriteAllText(path, "{broken");
            Check("B6 bad draft ignored", BuiltinSetup.Resume(data) is null);
            Directory.CreateDirectory(Path.Combine(data, "core"));
            File.WriteAllText(BuiltinPaths.For(data).Subscription, "proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]");
            Check("B6 nodes without main core", NodeAssessment.CreateAssessmentSource(config, data).Names.SequenceEqual(new[] { "fixture" }) && !File.Exists(BuiltinPaths.For(data).Config));
            Check("B6 builtin test never serial fallback", !NodeAssessment.AllowsSerialFallback(config));
        }
        finally { if (Directory.Exists(data)) Directory.Delete(data, true); }

        var facts = new DiscoveryFacts { X64 = true, CoreVerified = true, EndpointSnapshotValid = true, DnsCandidateAvailable = true,
            OtherClashRunning = true, TunEnabled = true };
        Check("B6 other proxy TUN not blocking", !EnvironmentDiscovery.Evaluate(facts, "builtin").HasBlock);
        Check("B6 missing verge still blocks legacy", EnvironmentDiscovery.Evaluate(facts, "verge").HasBlock);
        facts.PortConflicts.Add("fixture-owner");
        Check("B6 actual port conflict blocks", EnvironmentDiscovery.Evaluate(facts, "builtin").HasBlock);
        facts.PortConflicts.Clear(); facts.DnsCandidateAvailable = false;
        Check("B6 DNS candidates exhausted blocks", EnvironmentDiscovery.Evaluate(facts, "builtin").HasBlock);
        facts.DnsCandidateAvailable = true; facts.CoreVerified = false;
        Check("B6 bad core blocks", EnvironmentDiscovery.Evaluate(facts, "builtin").HasBlock);
        facts.CoreVerified = true; facts.EndpointSnapshotValid = false;
        Check("B6 failed endpoint observation blocks", EnvironmentDiscovery.Evaluate(facts, "builtin").HasBlock);
        var builtin = Bootstrap.CreateBuiltinDraft(""); var legacy = new GuardConfig();
        Check("B6 builtin hides external menus", !BuiltinSetup.ShowExternalControls(builtin));
        Check("B6 legacy menus retained", BuiltinSetup.ShowExternalControls(legacy));
        Check("B6 tool delay group", BuiltinSetup.DelayGroup(builtin) == ClashProvisioner.ToolsGroupName && BuiltinSetup.DelayGroup(legacy) == ClashProvisioner.GeneralGroupName);
        Check("B6 host facade routing", ClashHost.For(builtin) is BuiltinClashHost && ClashHost.For(legacy) is VergeClashHost);
        TestBuiltinUpdates();
    }
    private static void TestBuiltinUpdates()
    {
        SubscriptionDownload Download(TransactionFixture f, string yaml)
        {
            var nodes = ClashSubscription.Parse(yaml);
            var bytes = Encoding.UTF8.GetBytes(nodes.ToYaml());
            var path = Path.Combine(f.Data, "staged", "subscription.yaml"); f.Files.Write(path, bytes);
            return new(path, Convert.ToHexString(SHA256.HashData(bytes)), nodes) { ExpectedVersion = f.Transaction().Version(f.Config) };
        }
        var f = new TransactionFixture(); var before = NodeSelection.FromConfig(f.Config);
        var download = Download(f, "proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}, {name: new-fixture, type: socks5, server: 192.0.2.1, port: 1080}]");
        var result = BuiltinSubscriptionUpdate.RunAsync(f.Config, _ => Task.FromResult(download), d => f.Transaction().Apply(f.Config, d, null, false), default).GetAwaiter().GetResult();
        Check("B6 update success commits subscription", result.Ok && f.Files.Read(f.Paths.Subscription).SequenceEqual(f.Files.Read(download.StagedPath)));
        Check("B6 update does not expand whitelist", before.SameAs(NodeSelection.FromConfig(f.Config)) && f.Config.Egress.AllowedAsns.SequenceEqual(new[] { "AS64500" }));
        f = new(); var old = f.Original(); var calls = 0;
        result = BuiltinSubscriptionUpdate.RunAsync(f.Config, _ => Task.FromException<SubscriptionDownload>(new OperationCanceledException()), _ => { calls++; return HostResult.Success(); }, default).GetAwaiter().GetResult();
        Check("B6 update timeout preserves generation", result.Code == "cancelled-or-timeout" && calls == 0 && f.Restored(old));
        result = BuiltinSubscriptionUpdate.RunAsync(f.Config, _ => Task.FromException<SubscriptionDownload>(new IOException("private fixture")), _ => { calls++; return HostResult.Success(); }, default).GetAwaiter().GetResult();
        Check("B6 update failure redacts exception", !result.Ok && !result.Detail.Contains("private fixture") && f.Restored(old));
        download = Download(f, "proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]");
        f.Files.Write(f.Paths.EncryptedSubscription, new byte[] { 4 }); var concurrent = f.Original();
        result = BuiltinSubscriptionUpdate.RunAsync(f.Config, _ => Task.FromResult(download), d => f.Transaction().Apply(f.Config, d, null, false), default).GetAwaiter().GetResult();
        Check("B6 concurrent update rejected", result.Code == "version-changed" && f.Stops == 0 && f.Restored(concurrent));
        f = new(); before = NodeSelection.FromConfig(f.Config);
        download = Download(f, "proxies: [{name: alternate, type: socks5, server: 192.0.2.1, port: 1080}]");
        f.Runtime.MissingPinned = true;
        result = BuiltinSubscriptionUpdate.RunAsync(f.Config, _ => Task.FromResult(download), d => f.Transaction().Apply(f.Config, d, null, false), default).GetAwaiter().GetResult();
        Check("B6 missing fixed commits reject", result.Ok && result.Code == "pinned-missing" && f.Runtime.Probes == 0
            && Encoding.UTF8.GetString(f.Files.Read(f.Paths.Config)).Contains("REJECT") && f.Files.Exists(f.Paths.LastGood));
        Check("B6 missing fixed retains approved policy", before.SameAs(NodeSelection.FromConfig(f.Config)));
        Check("B6 missing fixed still blocks PF", Aeg.Core.Install.Finalize.ValidateRuntime(f.Config, f.Runtime.Read(f.Config)) == "protected-path");
        f = new(); old = f.Original(); before = NodeSelection.FromConfig(f.Config);
        var chosen = before with { Pinned = "alternate", Asns = new[] { "AS64501" } };
        var draftWrites = 0;
        var reselected = BuiltinSetup.SaveSelection(f.Config, before, () => draftWrites++, () => {
            var applied = f.Transaction().Apply(f.Config, null, chosen, false, before);
            return new(applied.Ok, applied.Ok, !applied.Ok, applied.Detail);
        });
        Check("B6 wizard committed reselection failure restores policy files", !reselected.Ok && draftWrites == 0 && f.Restored(old) && NodeSelection.FromConfig(f.Config).SameAs(before));
        f.Config.SetupStage = "nodes-selected";
        reselected = BuiltinSetup.SaveSelection(f.Config, before, () => draftWrites++, () => throw new Exception("Draft must not restart core"));
        Check("B6 wizard initial selection only saves draft", reselected.Ok && draftWrites == 1);
        reselected = BuiltinSetup.SaveSelection(f.Config, chosen, () => draftWrites++, () => throw new Exception("Stale draft must not restart core"));
        Check("B6 wizard stale selection does not overwrite", !reselected.Ok && draftWrites == 1);
    }
}
