using System.Net;
using System.Net.Sockets;
using System.Reflection;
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
                new(new[] { MissingPinned ? "REJECT" : c.Mihomo.PinnedEgress }, MissingPinned ? "REJECT" : c.Mihomo.PinnedEgress),
                ProbeNow is null ? new(new[] { "REJECT" }, "REJECT") : new(new[] { "REJECT", ProbeNow }, ProbeNow), false, rules, "always", ScriptState.Current);
        }
        public bool Closed, MissingPinned;
        public string? ProbeNow;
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

        // Bug 2b：新节点与回滚旧节点均 ExitUnknown 时，RecoverLocked 写 CoreState(true) 闭门拉起并返回 recovered-closed，
        // Apply 仍保持 apply-rolled-back 并在 Detail 中显式传达已进入受控闭门断网态。
        f = new();
        var closedStarts = 0;
        var txClosed = new BuiltinTransaction(f.Files, f.Runtime, f.Data,
            _ =>
            {
                closedStarts++;
                var quarantined = f.Files.Exists(f.Paths.State)
                    && JsonSerializer.Deserialize<CoreHost.CoreState>(f.Files.Read(f.Paths.State))?.Quarantined == true;
                if (!quarantined) return HostResult.Failure(CoreHost.ExitUnknown);
                f.Runtime.Closed = true;
                return HostResult.Success();
            },
            _ => HostResult.Success(),
            () => f.Source, () => new FinalizeScope(), () => new FinalizeScope());
        var appliedClosed = txClosed.Apply(f.Config, null, NodeSelection.FromConfig(f.Config) with { Pinned = "alternate" }, false);
        var closedState = f.Files.Exists(f.Paths.State)
            ? JsonSerializer.Deserialize<CoreHost.CoreState>(f.Files.Read(f.Paths.State))
            : null;
        Check("B3 apply rollback into closed state persists quarantine and signals closed fallback",
            !appliedClosed.Ok && appliedClosed.Code == "apply-rolled-back"
            && appliedClosed.Detail.Contains("受控闭门断网态", StringComparison.Ordinal)
            && closedStarts == 3 && !f.Files.Exists(f.Paths.Transaction)
            && closedState?.Quarantined == true && f.Config.Mihomo.PinnedEgress == "fixture");

        // W69：自带内核解除隔离 PF-28（quarantineRelease）与纯净版本号检查。
        var w69Dir = Path.Combine(Path.GetTempPath(), "aeg-w69-health-" + Guid.NewGuid().ToString("N"));
        try
        {
            var w69Paths = BuiltinPaths.For(w69Dir);
            var w69Cfg = Bootstrap.CreateBuiltinDraft(Path.Combine(w69Dir, "guard.config.json"));
            w69Cfg.SetupStage = null;
            w69Cfg.Mihomo.PinnedEgress = "fixture";
            w69Cfg.Mihomo.CandidateEgress = new() { "fixture" };
            w69Cfg.Egress.AllowedAsns = new() { "AS64500" };
            w69Cfg.Egress.AllowedCountries = new() { "US" };
            w69Cfg.Mihomo.RuntimeConfigPath = w69Paths.Config;
            const string w69SubYaml = "proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]";
            var w69Nodes = ClashSubscription.Parse(w69SubYaml);
            Directory.CreateDirectory(Path.GetDirectoryName(w69Paths.Config)!);
            File.WriteAllText(w69Paths.Subscription, w69SubYaml, new UTF8Encoding(false));
            File.WriteAllText(w69Paths.Config, BuiltinConfig.Build(w69Cfg, w69Nodes), new UTF8Encoding(false));
            CoreHost.WriteQuarantined(w69Dir, true);

            var dnsEp = DnsEndpoint.Parse(w69Cfg.Dns.MihomoDnsListen);
            var w69Id = new CoreIdentity(4242, 638000000000000000L, w69Paths.Exe, new string('0', 64), w69Cfg.Mihomo.ControllerPipe!);
            var w69Listeners = new OwnedEndpoint[]
            {
                new(dnsEp.AddressFamily, ProtocolType.Tcp, dnsEp, w69Id.Pid, w69Id.StartTimeUtcTicks, w69Id.ExePath),
                new(dnsEp.AddressFamily, ProtocolType.Udp, dnsEp, w69Id.Pid, w69Id.StartTimeUtcTicks, w69Id.ExePath),
                new(AddressFamily.InterNetwork, ProtocolType.Tcp, new(IPAddress.Parse(w69Cfg.Mihomo.ProtectedListener.BindHost), w69Cfg.Mihomo.ProtectedListener.Port), w69Id.Pid, w69Id.StartTimeUtcTicks, w69Id.ExePath),
                new(AddressFamily.InterNetwork, ProtocolType.Tcp, new(IPAddress.Parse(w69Cfg.Mihomo.ProbeListener.BindHost), w69Cfg.Mihomo.ProbeListener.Port), w69Id.Pid, w69Id.StartTimeUtcTicks, w69Id.ExePath),
                new(AddressFamily.InterNetwork, ProtocolType.Tcp, new(IPAddress.Parse(w69Cfg.Mihomo.ToolsListener.BindHost), w69Cfg.Mihomo.ToolsListener.Port), w69Id.Pid, w69Id.StartTimeUtcTicks, w69Id.ExePath)
            };
            var w69Rt = new TransactionRuntime { Closed = false };
            string? RunDiagnose(bool quarantineRelease, bool accountBlocks = false) => CoreHost.DiagnoseHealthCore(
                w69Cfg, w69Rt, accountRelease: false, quarantineRelease: quarantineRelease, dataDir: w69Dir,
                _ => w69Id, () => w69Listeners, _ => "rule", () => accountBlocks);

            // 1) quarantineRelease=false 时，core/state.json=true 且保护组非 REJECT 仍必返 quarantine-group-not-reject（fail-closed 未退化）。
            var strictWhileOpen = RunDiagnose(quarantineRelease: false);
            w69Rt.Closed = true;
            var strictWhileClosed = RunDiagnose(quarantineRelease: false);
            Check("W69 DiagnoseHealth fails closed with quarantine-group-not-reject when quarantineRelease=false",
                strictWhileOpen == "quarantine-group-not-reject" && strictWhileClosed is null);

            // 2) quarantineRelease=true 时，AEG-PROTECTED=AEG-PINNED-EGRESS 且 AEG-PROBE=REJECT 返回 null；
            //    一旦 AEG-PROBE!=REJECT、AEG-PROTECTED!=AEG-PINNED-EGRESS 或账号事务阻断，仍严格失败。
            w69Rt.Closed = false;
            var releaseHealthy = RunDiagnose(quarantineRelease: true);
            w69Rt.ProbeNow = "fixture";
            var releaseProbeOpen = RunDiagnose(quarantineRelease: true);
            w69Rt.ProbeNow = null;
            w69Rt.Closed = true;
            var releaseStillRejected = RunDiagnose(quarantineRelease: true);
            w69Rt.Closed = false;
            var releaseAccountBlocked = RunDiagnose(quarantineRelease: true, accountBlocks: true);
            Check("W69 DiagnoseHealth validates open runtime strictly when quarantineRelease=true",
                releaseHealthy is null
                && releaseProbeOpen == "validate-runtime:PF-05"
                && releaseStillRejected == "validate-runtime:protected-path"
                && releaseAccountBlocked == "quarantine-group-not-reject");

            // 3) AssemblyInformationalVersion 不含 +commitsha 后缀，版本干净展示。
            var infoVersion = typeof(CoreHost).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            Check("W69 AssemblyInformationalVersion omits source revision suffix",
                !string.IsNullOrWhiteSpace(infoVersion) && !infoVersion.Contains('+', StringComparison.Ordinal));
        }
        finally { try { if (Directory.Exists(w69Dir)) Directory.Delete(w69Dir, true); } catch { } }

        // W72：模拟旧版 guard.config.json（仅含 160.79.104.0/23 与旧附加域名）经过 BuiltinTransaction.Apply 后，
        // 内存 config、落盘 core/config.yaml 与 guard.config.json 均须同步补齐 clau.de 与 160.79.104.0/21。
        var w72 = new TransactionFixture();
        var w72Disk = JsonSerializer.Deserialize<GuardConfig>(w72.Files.Read(w72.Config.Path), GuardConfig.JsonOptions)!;
        w72Disk.Dns.BlockedCidrs = ["160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48"];
        w72Disk.Dns.AdditionalBlockedDomains = ["claudemcpcontent.com"];
        w72.Files.Write(w72.Config.Path, JsonSerializer.SerializeToUtf8Bytes(w72Disk, GuardConfig.JsonOptions));
        var w72Result = w72.Transaction().Apply(w72.Config, null, null, false);
        var w72Yaml = Encoding.UTF8.GetString(w72.Files.Read(w72.Paths.Config));
        var w72Saved = JsonSerializer.Deserialize<GuardConfig>(w72.Files.Read(w72.Config.Path), GuardConfig.JsonOptions)!;
        Check("W72 BuiltinTransaction migrates legacy disk defaults into config, yaml and memory",
            w72Result.Ok
            && w72.Config.Dns.AdditionalBlockedDomains.Contains("clau.de")
            && w72.Config.Dns.BlockedCidrs.Contains("160.79.104.0/21")
            && !w72.Config.Dns.BlockedCidrs.Contains("160.79.104.0/23")
            && w72Yaml.Contains("clau.de", StringComparison.Ordinal)
            && w72Yaml.Contains("160.79.104.0/21", StringComparison.Ordinal)
            && w72Saved.Dns.AdditionalBlockedDomains.Contains("clau.de")
            && w72Saved.Dns.BlockedCidrs.Contains("160.79.104.0/21"));
    }
}
