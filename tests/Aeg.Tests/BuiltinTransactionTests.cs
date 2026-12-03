using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class TransactionRuntime : ICoreRuntime
    {
        public bool Valid = true, FailRead;
        public EgressInfo? Observation = new("192.0.2.1", "US", "AS64500");
        public int Validations, Reads, Probes;
        public int ReadFailures;
        public bool Validate(string exe, string path, string data, TimeSpan budget)
        { Validations++; return Valid && budget == TimeSpan.FromSeconds(10); }
        public ProcessStarter.OwnedProcess Start(string exe, string path, string data) => throw new Exception("Test must not start a process");
        public bool Stop(CoreIdentity identity) => throw new Exception("Test must not stop a process");
        public FinalizeRuntime Read(GuardConfig c)
        {
            Reads++; if (FailRead || ReadFailures-- > 0) throw new IOException();
            var rules = BuiltinConfig.ProcessPatterns(c).Select(p => new RuntimeRule("ProcessPathRegex", p, "REJECT"))
                .Concat(c.Dns.BlockedDomains().Select(d => new RuntimeRule("DomainSuffix", d, "REJECT")))
                .Concat(c.Dns.EffectiveBlockedCidrs().Select(cidr => new RuntimeRule(DnsSection.CidrRuleType(cidr), cidr, "REJECT")))
                .Concat([new RuntimeRule("IN-NAME", c.Mihomo.ToolsListener.Name, ClashProvisioner.ToolsGroupName), new RuntimeRule("Match", "", "REJECT")]).ToArray();
            RuntimeListener Listener(ListenerSpec spec, string proxy) => new() {
                Name = spec.Name, Type = "mixed", Listen = "127.0.0.1", Port = spec.Port,
                Proxy = BuiltinConfig.OwnerRejectRules(c).Length == 0 ? proxy : "",
                Rule = BuiltinConfig.OwnerRejectRules(c).Length == 0 ? "" : "aeg-owner-" + spec.Name,
                Rules = BuiltinConfig.OwnerRejectRules(c).Append("MATCH," + proxy).ToArray() };
            return new(new[] {
                Listener(c.Mihomo.ProtectedListener, ClashProvisioner.ProtectedGroupName),
                Listener(c.Mihomo.ProbeListener, ClashProvisioner.ProbeGroupName),
                new RuntimeListener { Name = c.Mihomo.ToolsListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7903 } },
                new(new[] { ClashProvisioner.PinnedGroupName, "REJECT" }, Closed ? "REJECT" : ClashProvisioner.PinnedGroupName),
                new(new[] { MissingPinned ? "REJECT" : c.Mihomo.PinnedEgress }, MissingPinned ? "REJECT" : c.Mihomo.PinnedEgress), new(new[] { "REJECT" }, "REJECT"), false, rules, "always", ScriptState.Current);
        }
        public bool Closed, MissingPinned;
        public EgressInfo? Observe(GuardConfig c, int port) { Probes++; if (port != 7901) throw new IOException(); return Observation; }
    }
    private sealed class TransactionFixture
    {
        internal readonly string Data = Path.Combine(Path.GetTempPath(), "aeg-b3-" + Guid.NewGuid().ToString("N"));
        internal readonly GuardConfig Config;
        internal readonly FakeFinalizeFiles Files = new();
        internal readonly TransactionRuntime Runtime = new();
        internal BuiltinPaths Paths => BuiltinPaths.For(Data);
        internal int Starts, Stops;
        internal bool StartOk = true, StopOk = true;
        internal int StartFailures;
        internal string Source => Path.Combine(Data, "trusted.exe");
        internal TransactionFixture(bool first = false)
        {
            Config = Bootstrap.CreateBuiltinDraft(Path.Combine(Data, "guard.config.json"));
            Config.SetupStage = first ? "bootstrap" : null;
            Config.Mihomo.PinnedEgress = "fixture";
            Config.Mihomo.CandidateEgress = new() { "fixture", "alternate" };
            Config.Egress.AllowedAsns = new() { "AS64500" }; Config.Egress.AllowedCountries = new() { "US" };
            Config.Mihomo.RuntimeConfigPath = Paths.Config;
            Files.Write(Config.Path, JsonSerializer.SerializeToUtf8Bytes(Config, GuardConfig.JsonOptions));
            Files.Write(Paths.Subscription, Encoding.UTF8.GetBytes("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}, {name: alternate, type: socks5, server: 192.0.2.1, port: 1080}]"));
            Files.Write(Source, new byte[] { 1, 2, 3 });
            if (!first)
            {
                Files.Write(Paths.Config, Encoding.UTF8.GetBytes(BuiltinConfig.Build(Config, ClashSubscription.Parse(Encoding.UTF8.GetString(Files.Read(Paths.Subscription))))));
                Files.Write(Paths.Exe, new byte[] { 7, 8, 9 });
                Files.Write(Paths.LastGood, Files.Read(Paths.Config));
                Files.Write(Paths.EncryptedSubscription, new byte[] { 9, 8, 7 });
            }
            Runtime.Closed = first;
        }
        internal BuiltinTransaction Transaction(Action<string>? checkpoint = null) => new(Files, Runtime, Data,
            _ => { Starts++; return StartOk && StartFailures-- <= 0 ? HostResult.Success() : HostResult.Failure("start"); },
            _ => { Stops++; return StopOk ? HostResult.Success() : HostResult.Failure("stop"); },
            () => Source, () => new FinalizeScope(), () => new FinalizeScope(), checkpoint);
        internal Dictionary<string, byte[]> Original() => Files.Data.ToDictionary(p => p.Key, p => p.Value.ToArray());
        internal bool Restored(Dictionary<string, byte[]> before) => before.All(p => Files.Exists(p.Key) && Files.Read(p.Key).SequenceEqual(p.Value));
    }

    private static void TestBuiltinTransaction()
    {
        var f = new TransactionFixture(); var tx = f.Transaction();
        var result = tx.Apply(f.Config, null, null, false);
        Check("B3 transaction committed", result.Ok && f.Starts == 1 && f.Stops == 1 && f.Runtime.Probes == 1 && !f.Files.Exists(f.Paths.Transaction));
        Check("B3 executable committed with generation", f.Files.Read(f.Paths.Exe).SequenceEqual(f.Files.Read(f.Source)) && f.Files.Exists(Path.Combine(f.Data, "core", "good-generation.json")));
        Check("B3 last good matches verified runtime", f.Files.Read(f.Paths.LastGood).SequenceEqual(f.Files.Read(f.Paths.Config)));

        f = new();
        var latest = JsonSerializer.Deserialize<GuardConfig>(f.Files.Read(f.Config.Path), GuardConfig.JsonOptions)!;
        latest.Dns.AdditionalBlockedDomains.Add("latest.invalid");
        latest.LauncherHintShown = true;
        f.Files.Write(f.Config.Path, JsonSerializer.SerializeToUtf8Bytes(latest, GuardConfig.JsonOptions));
        result = f.Transaction().Apply(f.Config, null, null, false);
        var committed = JsonSerializer.Deserialize<GuardConfig>(f.Files.Read(f.Config.Path), GuardConfig.JsonOptions)!;
        Check("B3 transaction preserves concurrent non-selection settings", result.Ok && committed.LauncherHintShown
            && committed.Dns.AdditionalBlockedDomains.Contains("latest.invalid")
            && Encoding.UTF8.GetString(f.Files.Read(f.Paths.Config)).Contains("DOMAIN-SUFFIX,latest.invalid,REJECT"));

        foreach (var phase in new[] { "Prepared", "Applied", "Verified", "Committed" })
        foreach (var side in new[] { "before-", "after-" })
        {
            f = new(); var old = f.Original(); var fired = false;
            result = f.Transaction(point => { if (!fired && point == side + phase) { fired = true; throw new IOException(); } }).Apply(f.Config, null, null, false);
            Check("B3 failure " + side + phase, fired && (phase == "Committed" && side == "after-" ? result.Ok : !result.Ok && f.Restored(old)));
        }
        // Capture durable state at each crash boundary, then recover in a fresh transaction.
        foreach (var phase in new[] { "Prepared", "Applied", "Verified", "Committed" })
        foreach (var side in new[] { "before-", "after-" })
        {
            f = new(); var old = f.Original(); Dictionary<string, byte[]>? crash = null;
            f.Transaction(point => { if (point == side + phase) crash = f.Original(); }).Apply(f.Config, null, null, false);
            f.Files.Data = crash!;
            result = f.Transaction().Recover(f.Config);
            Check("B3 crash recovery " + side + phase, result.Ok && !f.Files.Exists(f.Paths.Transaction)
                && (phase == "Committed" && side == "after-" || f.Restored(old)));
        }
        foreach (var failure in new[] { "validate", "write", "start", "read", "unknown", "rejected", "stop" })
        {
            f = new(); var old = f.Original();
            if (failure == "validate") f.Runtime.Valid = false;
            if (failure == "write") f.Files.FailWrite = f.Paths.Config;
            if (failure == "start") f.StartOk = false;
            if (failure == "read") f.Runtime.FailRead = true;
            if (failure == "unknown") f.Runtime.Observation = null;
            if (failure == "rejected") f.Runtime.Observation = new("192.0.2.1", "CN", "AS64501");
            if (failure == "stop") f.StopOk = false;
            result = f.Transaction().Apply(f.Config, null, null, false);
            Check("B3 fault " + failure, !result.Ok && (f.Restored(old) || result.Code == "rollback-failed" && f.Config.ProtectionIncomplete && f.Stops >= 2));
            Check("B3 bad candidate preserves last good " + failure, f.Files.Read(f.Paths.LastGood).SequenceEqual(old[f.Paths.LastGood]));
        }
        f = new(); tx = f.Transaction(); var before = f.Original();
        Check("B3 stage only validates", tx.Stage(f.Config, false).Ok && f.Starts == 0 && f.Stops == 0 && f.Restored(before));
        f.Files.Write(f.Paths.State, JsonSerializer.SerializeToUtf8Bytes(new CoreHost.CoreState(true)));
        result = tx.Apply(f.Config, null, null, false);
        Check("B3 staged version conflict", result.Code == "version-changed" && f.Stops == 0);
        f = new(); f.Files.Write(f.Paths.Config, Encoding.UTF8.GetBytes("foreign"));
        Check("B3 tampered requires confirmation", f.Transaction().Apply(f.Config, null, null, false).Code == "confirm-overwrite" && f.Starts == 0);
        Check("B3 explicit overwrite", f.Transaction().Apply(f.Config, null, null, true).Ok);
        f = new(); var expected = NodeSelection.FromConfig(f.Config) with { Pinned = "outdated" };
        Check("B3 reselection expected mismatch", f.Transaction().Apply(f.Config, null, NodeSelection.FromConfig(f.Config), false, expected).Code == "selection-changed" && f.Starts == 0);
        f = new(true); f.StartOk = false;
        Check("B3 first install failure leaves no runtime", !f.Transaction().Apply(f.Config, null, null, false).Ok && !f.Files.Exists(f.Paths.Config) && !f.Files.Exists(f.Paths.LastGood));
        f = new(true);
        Check("B3 closed draft skips egress whitelist", f.Transaction().Apply(f.Config, null, null, false).Ok && f.Runtime.Probes == 0);
        f = new(); f.Runtime.Closed = true; f.Files.Write(f.Paths.State, JsonSerializer.SerializeToUtf8Bytes(new CoreHost.CoreState(true)));
        Check("B3 quarantine restart remains rejected", f.Transaction().Apply(f.Config, null, null, false).Ok && f.Runtime.Probes == 0 && JsonSerializer.Deserialize<CoreHost.CoreState>(f.Files.Read(f.Paths.State))!.Quarantined);
        f = new(); tx = f.Transaction(); tx.Apply(f.Config, null, null, false); var good = f.Original();
        f.Files.Write(f.Config.Path, JsonSerializer.SerializeToUtf8Bytes(new GuardConfig { ProtectionIncomplete = true }, GuardConfig.JsonOptions));
        Check("B3 rollback restores guard and binary generation", tx.Rollback(f.Config).Ok && f.Files.Read(f.Config.Path).SequenceEqual(good[f.Config.Path]) && f.Files.Read(f.Paths.Exe).SequenceEqual(good[f.Paths.Exe]));
        f.StartOk = false;
        Check("B3 rollback failure stops owned core", !tx.Rollback(f.Config).Ok && f.Config.ProtectionIncomplete && f.Stops >= 3);
        f = new(); tx = f.Transaction(); tx.Apply(f.Config, null, null, false);
        f.Files.Write(f.Paths.State, JsonSerializer.SerializeToUtf8Bytes(new CoreHost.CoreState(true))); f.Runtime.Closed = true;
        Check("B3 rollback cannot clear later quarantine", tx.Rollback(f.Config).Ok && JsonSerializer.Deserialize<CoreHost.CoreState>(f.Files.Read(f.Paths.State))!.Quarantined);
        f = new(); f.Files.Write(f.Paths.Transaction, Encoding.UTF8.GetBytes("{invalid"));
        Check("B3 corrupt journal stops core and blocks launch", !f.Transaction().Recover(f.Config).Ok && f.Config.ProtectionIncomplete && f.Stops > 0);
        f = new(); var stagedPath = Path.Combine(f.Data, "download.yaml");
        var nodes = ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]");
        var bytes = Encoding.UTF8.GetBytes(nodes.ToYaml()); f.Files.Write(stagedPath, bytes);
        var download = new SubscriptionDownload(stagedPath, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)), nodes) { ExpectedVersion = "outdated" };
        Check("B3 stale downloaded subscription refuses commit", f.Transaction().Apply(f.Config, download, null, false).Code == "version-changed" && f.Stops == 0);
        download.ExpectedVersion = f.Transaction().Version(f.Config);
        f.Files.Write(stagedPath, Encoding.UTF8.GetBytes("changed"));
        Check("B3 staged content digest checked", f.Transaction().Apply(f.Config, download, null, false).Code == "subscription-changed" && f.Stops == 0);
        f = new(); f.Config.Mihomo.ToolsNode = "missing";
        f.Files.Write(f.Config.Path, JsonSerializer.SerializeToUtf8Bytes(f.Config, GuardConfig.JsonOptions));
        Check("B3 absent tools selection persisted as direct", f.Transaction().Apply(f.Config, null, null, false).Ok && f.Config.Mihomo.ToolsNode is null
            && JsonSerializer.Deserialize<GuardConfig>(f.Files.Read(f.Config.Path), GuardConfig.JsonOptions)!.Mihomo.ToolsNode is null);

        // 跨版本升级回滚时旧版已签名 config.yaml 处于 Stale，Recover 应验证语法并完成回滚而不是死循环重启失败
        f = new();
        var oldCfg = Bootstrap.CreateBuiltinDraft(f.Config.Path);
        oldCfg.Mihomo.PinnedEgress = "fixture";
        oldCfg.Dns.AdditionalBlockedDomains.Add("stale-upgrade.invalid");
        var staleYaml = BuiltinConfig.Build(oldCfg, nodes);
        var txStale = f.Transaction();
        f.Transaction(_ => { }).Recover(f.Config);
        f.Files.Write(f.Paths.Config, Encoding.UTF8.GetBytes(staleYaml));
        var staleId = Guid.NewGuid().ToString("N");
        var targets = new[] { f.Config.Path, f.Paths.Subscription, f.Paths.EncryptedSubscription, f.Paths.Config, f.Paths.LastGood, f.Paths.Exe, f.Paths.State, Path.Combine(f.Data, "core", "good-generation.json") };
        for (var i = 0; i < targets.Length; i++)
            if (f.Files.Exists(targets[i]))
                f.Files.Write(Path.Combine(f.Data, "core", "transactions", staleId, i + ".snapshot"), f.Files.Read(targets[i]));
        f.Files.Write(f.Paths.Transaction, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { Id = staleId, Phase = "Applied", Present = targets.Select(f.Files.Exists).ToArray() })));
        f.Starts = 0; f.Config.ProtectionIncomplete = false;
        Check("B3 stale snapshot recovery cleans transaction without restart loop",
            txStale.Recover(f.Config).Ok && !f.Files.Exists(f.Paths.Transaction) && f.Starts == 0 && !f.Config.ProtectionIncomplete);
    }
}
