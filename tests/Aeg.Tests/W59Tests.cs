using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;
using Aeg.Core.Probe;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class DynamicNrptStore : INrptStore
    {
        public readonly Dictionary<string, (string Ns, string Host)> Stored = new();
        private int _next;

        public DynamicNrptStore(IEnumerable<string> namespaces, string initialHost)
        {
            var i = 0;
            foreach (var ns in namespaces) Stored["old" + (++i)] = (ns, initialHost);
        }

        public IReadOnlyList<NrptStoredRule> Rules()
            => Stored.Select(p => new NrptStoredRule(p.Key, NrptPolicy.CommentTag, [p.Value.Ns])).ToArray();

        public string Add(string ns, string host)
        {
            var id = "new" + (++_next);
            Stored[id] = (ns, host);
            return id;
        }

        public void Delete(string id) => Stored.Remove(id);
        public void Flush() { }
        public IReadOnlyList<NrptEffectiveRule> Effective()
            => Stored.Values.Select(v => new NrptEffectiveRule(v.Ns, [v.Host])).ToArray();
    }

    // W59：WSL2/HNS 占用 0.0.0.0:53 时通过 [::1]:53 实现 DNS 与 NRPT 自动迁移共存。
    private static void TestW59()
    {
        // 1. Candidates() 与 CandidatesFor(config) 的粘性排序，防止反复来回切换。
        {
            var cV6 = Bootstrap.CreateBuiltinDraft("");
            cV6.Dns.MihomoDnsListen = "[::1]:53";
            var orderV6 = BuiltinDns.CandidatesFor(cV6);

            var cV4 = Bootstrap.CreateBuiltinDraft("");
            cV4.Dns.MihomoDnsListen = "127.0.0.1:53";
            var orderV4 = BuiltinDns.CandidatesFor(cV4);

            var cBad = Bootstrap.CreateBuiltinDraft("");
            cBad.Dns.MihomoDnsListen = "not-an-endpoint";
            var orderBad = BuiltinDns.CandidatesFor(cBad);

            Check("W59 BuiltinDns.CandidatesFor keeps active address first to prevent ping-pong",
                orderV6.SequenceEqual(new[] { IPAddress.IPv6Loopback, IPAddress.Parse("127.0.0.2"), IPAddress.Loopback })
                && orderV4.SequenceEqual(new[] { IPAddress.Loopback, IPAddress.Parse("127.0.0.2"), IPAddress.IPv6Loopback })
                && orderBad.SequenceEqual(BuiltinDns.Candidates()));
        }

        // 2. 真实 Windows IPv6 回环套接字（[::1]）+ iphlpapi 归属校验：不与 IPv4 0.0.0.0 冲突，受 IPv6 [::] 阻断。
        if (Socket.OSSupportsIPv6)
        {
            Socket? v6Tcp = null;
            Socket? v6Udp = null;
            var boundPort = 0;
            for (var attempt = 0; attempt < 5; attempt++)
            {
                var tcp = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = false, ExclusiveAddressUse = true };
                var udp = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp) { DualMode = false, ExclusiveAddressUse = true };
                try
                {
                    tcp.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
                    tcp.Listen(1);
                    var p = ((IPEndPoint)tcp.LocalEndPoint!).Port;
                    udp.Bind(new IPEndPoint(IPAddress.IPv6Loopback, p));
                    v6Tcp = tcp;
                    v6Udp = udp;
                    boundPort = p;
                    break;
                }
                catch
                {
                    tcp.Dispose();
                    udp.Dispose();
                }
            }

            try
            {
                Check("W59 bound real dual-protocol [::1] sockets for iphlpapi test", v6Tcp is not null && v6Udp is not null && boundPort > 0);
                if (v6Tcp is not null && v6Udp is not null)
                {
                    var snapshot = TcpOwners.ReadListeners();
                    using var me = Process.GetCurrentProcess();
                    var exePath = me.MainModule!.FileName!;
                    var identity = new CoreIdentity(me.Id, me.StartTime.ToUniversalTime().Ticks, exePath, "", "");
                    var expected = new IPEndPoint(IPAddress.IPv6Loopback, boundPort);

                    var tcpRows = snapshot.Where(e => e.Protocol == ProtocolType.Tcp && e.Family == AddressFamily.InterNetworkV6 && e.Local.Port == boundPort && e.Pid == me.Id).ToArray();
                    var udpRows = snapshot.Where(e => e.Protocol == ProtocolType.Udp && e.Family == AddressFamily.InterNetworkV6 && e.Local.Port == boundPort && e.Pid == me.Id).ToArray();

                    var withV4Wildcard = snapshot.Append(new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Udp, new IPEndPoint(IPAddress.Any, boundPort), 99999, 1, null)).ToArray();
                    var withV6Wildcard = snapshot.Append(new OwnedEndpoint(AddressFamily.InterNetworkV6, ProtocolType.Udp, new IPEndPoint(IPAddress.IPv6Any, boundPort), 99999, 1, null)).ToArray();

                    Check("W59 BuiltinDns.Owns recognizes real [::1] ScopeId=0 independent of IPv4 wildcard yet blocked by IPv6 wildcard",
                        tcpRows.Length == 1 && udpRows.Length == 1
                        && tcpRows[0].Local.Address.ScopeId == 0 && udpRows[0].Local.Address.ScopeId == 0
                        && BuiltinDns.Owns(expected, ProtocolType.Tcp, snapshot, identity)
                        && BuiltinDns.Owns(expected, ProtocolType.Udp, snapshot, identity)
                        && BuiltinDns.Owns(expected, ProtocolType.Udp, withV4Wildcard, identity)
                        && !BuiltinDns.Owns(expected, ProtocolType.Udp, withV6Wildcard, identity));
                }
            }
            finally
            {
                v6Tcp?.Dispose();
                v6Udp?.Dispose();
            }
        }

        // 3. HasExternalPort53Conflict 与 HasAlternateCandidate 正反判定。
        {
            var cfg127 = Bootstrap.CreateBuiltinDraft("");
            cfg127.Dns.MihomoDnsListen = "127.0.0.2:53";
            var cfgV6 = Bootstrap.CreateBuiltinDraft("");
            cfgV6.Dns.MihomoDnsListen = "[::1]:53";

            var v4Wildcard = new[] { new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Udp, new IPEndPoint(IPAddress.Any, 53), 4640, 0, null) };
            var v6Wildcard = new[] { new OwnedEndpoint(AddressFamily.InterNetworkV6, ProtocolType.Udp, new IPEndPoint(IPAddress.IPv6Any, 53), 4640, 0, null) };

            Check("W59 HasExternalPort53Conflict and HasAlternateCandidate distinguish IPv4 wildcard from IPv6 wildcard",
                BuiltinDns.HasExternalPort53Conflict(cfg127, endpoints: v4Wildcard)
                && !BuiltinDns.HasExternalPort53Conflict(cfgV6, endpoints: v4Wildcard)
                && BuiltinDns.HasExternalPort53Conflict(cfgV6, endpoints: v6Wildcard)
                && BuiltinDns.HasAlternateCandidate(cfg127, v4Wildcard, _ => true)
                && !BuiltinDns.HasAlternateCandidate(cfg127, v4Wildcard, _ => false)
                && !BuiltinDns.HasAlternateCandidate(cfgV6, v6Wildcard, _ => true));
        }

        // 4. ServiceLookup 与 DescribePort53ConflictOrNull 区分 WSL2/HNS 服务链与移动热点。
        {
            var running = new Dictionary<int, IReadOnlyList<string>>
            {
                [100] = ["WSLService"],
                [200] = ["hns"],
                [4640] = ["SharedAccess"]
            };
            var endpoints = new[] { new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Udp, new IPEndPoint(IPAddress.Any, 53), 4640, 0, null) };

            var wslMsg = BuiltinDns.DescribePort53ConflictOrNull(
                null,
                endpoints,
                null,
                pid => pid == 4640 ? ["SharedAccess"] : Array.Empty<string>(),
                pid => pid == 4640 ? "svchost.exe" : null,
                () => true);
            var hotspotMsg = BuiltinDns.DescribePort53ConflictOrNull(
                null,
                endpoints,
                null,
                pid => pid == 4640 ? ["SharedAccess"] : Array.Empty<string>(),
                pid => pid == 4640 ? "svchost.exe" : null,
                () => false);

            Check("W59 ServiceLookup and DescribePort53ConflictOrNull differentiate WSL2/HNS chain from Mobile Hotspot",
                ServiceLookup.IsVirtualNetworkService("hns")
                && ServiceLookup.IsVirtualNetworkService("WSLService")
                && ServiceLookup.IsVirtualNetworkService("vmcompute")
                && !ServiceLookup.IsVirtualNetworkService("SharedAccess")
                && ServiceLookup.HasRunningVirtualNetworkService(running)
                && wslMsg is not null
                && wslMsg.Contains("WSL2", StringComparison.Ordinal)
                && wslMsg.Contains("hns → svchost.exe (SharedAccess)", StringComparison.Ordinal)
                && wslMsg.Contains("[::1]:53", StringComparison.Ordinal)
                && wslMsg.Contains("[dns-candidates-exhausted]", StringComparison.Ordinal)
                && hotspotMsg is not null
                && hotspotMsg.Contains("移动热点", StringComparison.Ordinal)
                && !hotspotMsg.Contains("WSL2", StringComparison.Ordinal));
        }

        // 5. BuiltinTransaction.RecoverLocked 遇 dns-candidates-exhausted 且有替代候选时脱困并保留 ProtectionIncomplete 门禁。
        {
            static TransactionFixture PrepTxFixture()
            {
                var f = new TransactionFixture();
                var txId = Guid.NewGuid().ToString("N");
                var targets = new[] { f.Config.Path, f.Paths.Subscription, f.Paths.EncryptedSubscription, f.Paths.Config, f.Paths.LastGood, f.Paths.Exe, f.Paths.State, Path.Combine(f.Data, "core", "good-generation.json") };
                f.Config.ProtectionIncomplete = false;
                f.Files.Write(f.Config.Path, JsonSerializer.SerializeToUtf8Bytes(f.Config, GuardConfig.JsonOptions));
                for (var i = 0; i < targets.Length; i++)
                    if (f.Files.Exists(targets[i]))
                        f.Files.Write(Path.Combine(f.Data, "core", "transactions", txId, i + ".snapshot"), f.Files.Read(targets[i]));
                f.Files.Write(f.Paths.Transaction, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { Id = txId, Phase = "Applied", Present = targets.Select(f.Files.Exists).ToArray() })));
                return f;
            }

            var fRebind = PrepTxFixture();
            var txRebind = new BuiltinTransaction(fRebind.Files, fRebind.Runtime, fRebind.Data,
                _ => HostResult.Failure("dns-candidates-exhausted", "0.0.0.0:53 conflict"),
                _ => { fRebind.Stops++; return HostResult.Success(); },
                () => fRebind.Source, () => new FinalizeScope(), () => new FinalizeScope(),
                hasAlternateDns: _ => true);
            var resRebind = txRebind.Recover(fRebind.Config);
            var diskCfg = JsonSerializer.Deserialize<GuardConfig>(fRebind.Files.Read(fRebind.Config.Path), GuardConfig.JsonOptions)!;

            var fFail = PrepTxFixture();
            const string noAltMsg = "WSL2 占 53 [dns-candidates-exhausted]";
            var txFail = new BuiltinTransaction(fFail.Files, fFail.Runtime, fFail.Data,
                _ => HostResult.Failure("dns-candidates-exhausted", noAltMsg),
                _ => { fFail.Stops++; return HostResult.Success(); },
                () => fFail.Source, () => new FinalizeScope(), () => new FinalizeScope(),
                hasAlternateDns: _ => false);
            var resFail = txFail.Recover(fFail.Config);

            Check("W59 BuiltinTransaction.Recover returns recovered-dns-rebind with ProtectionIncomplete when alternate exists, else fails closed",
                resRebind.Ok && resRebind.Code == "recovered-dns-rebind"
                && !fRebind.Files.Exists(fRebind.Paths.Transaction)
                && fRebind.Config.ProtectionIncomplete && diskCfg.ProtectionIncomplete
                && fRebind.Stops >= 2
                && !resFail.Ok && resFail.Code == "dns-candidates-exhausted" && resFail.Detail == noAltMsg
                && fFail.Files.Exists(fFail.Paths.Transaction) && fFail.Config.ProtectionIncomplete);
        }

        // 6. Remediation.For：PF-01 通过且 PF-21 失败时，PF-28 运行结构不符映射为 Reprovision 而非 RollbackScript。
        {
            var cfg = Bootstrap.CreateBuiltinDraft("");
            var pf01Pass = new CheckResult { Id = "PF-01", Title = "控制器", Status = CheckStatus.Pass, Detail = "ok" };
            var pf21Fail = new CheckResult { Id = "PF-21", Title = "Mihomo DNS 只监听回环", Status = CheckStatus.Fail, Detail = "DNS 运行地址或监听归属不符" };
            var pf28 = new CheckResult { Id = "PF-28", Title = "受管配置", Status = CheckStatus.Fail, Detail = "内核身份或运行结构与受管配置不符" };
            var outcome = new PreflightOutcome([pf01Pass, pf21Fail, pf28], [], "1.19", null);
            var fixes = Remediation.For(pf28, cfg, outcome);
            Check("W59 PF-28 with PF-21 failure and healthy controller maps to Reprovision",
                fixes.Single().Kind == RemedyKind.Reprovision && fixes.Single().Label == "更新保护设置");
        }

        // 7. NrptRotation.Apply 从 127.0.0.2 迁往 ::1 后通过 Preflight.EvaluateBuiltinNrpt。
        {
            var cfg = Bootstrap.CreateBuiltinDraft("");
            cfg.Dns.MihomoDnsListen = "[::1]:53";
            var store = new DynamicNrptStore(cfg.Dns.NrptNamespaces(), "127.0.0.2");
            var nrptRes = NrptRotation.Apply(store, cfg.Dns.NrptNamespaces().ToArray(), "::1");
            using var facts = JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                nrptEffective = store.Effective().Select(e => new { @namespace = e.Namespace, servers = e.Servers })
            }));
            var pf16 = Preflight.EvaluateBuiltinNrpt(cfg, facts.RootElement);
            Check("W59 NrptRotation migrates rules from 127.0.0.2 to ::1 and passes EvaluateBuiltinNrpt",
                nrptRes.Ok
                && store.Stored.Count == cfg.Dns.NrptNamespaces().Count()
                && store.Stored.Values.All(v => v.Host == "::1")
                && pf16.Status == CheckStatus.Pass);
        }

        // 8. LoopbackProxyWatch 动态排除端点随 DNS 配置切换至 [::1]:53 即时生效。
        {
            var cfg = Bootstrap.CreateBuiltinDraft("");
            cfg.Dns.MihomoDnsListen = "127.0.0.2:53";
            var watch = new LoopbackProxyWatch(() =>
            [
                new IPEndPoint(IPAddress.Parse(cfg.Mihomo.ProtectedListener.BindHost), cfg.Mihomo.ProtectedListener.Port),
                DnsEndpoint.Parse(cfg.Dns.MihomoDnsListen)
            ]);
            cfg.Dns.MihomoDnsListen = "[::1]:53";
            const string claudeExe = @"C:\Apps\Claude\claude.exe";
            var now = DateTimeOffset.UtcNow;
            var toDnsV6 = new OwnedConnection(AddressFamily.InterNetworkV6, ProtocolType.Tcp,
                new IPEndPoint(IPAddress.IPv6Loopback, 50001), new IPEndPoint(IPAddress.IPv6Loopback, 53),
                1234, 999, claudeExe, TcpState.Established);
            var snapClean = watch.Tick(now, [toDnsV6], [], [claudeExe]);

            var toRogueV6 = new OwnedConnection(AddressFamily.InterNetworkV6, ProtocolType.Tcp,
                new IPEndPoint(IPAddress.IPv6Loopback, 50002), new IPEndPoint(IPAddress.IPv6Loopback, 10808),
                1234, 999, claudeExe, TcpState.Established);
            var snapRogue = watch.Tick(now.AddSeconds(1), [toDnsV6, toRogueV6], [], [claudeExe]);

            Check("W59 LoopbackProxyWatch dynamic exclusions follow migrated [::1]:53 DNS endpoint",
                snapClean.UnknownConnections == 0 && snapClean.KnownInLastMinute == 0
                && snapRogue.UnknownConnections == 1);
        }

        // 9. LaunchFlow WSL2 下一步提示与关键代码结构回归检查。
        {
            var pf17Wsl = new CheckResult
            {
                Id = "PF-17",
                Title = "受保护域名实际解析路径",
                Status = CheckStatus.Fail,
                Detail = "本机 DNS 端口 53 被 WSL2 / Hyper-V 主机网络服务链（hns → svchost.exe (SharedAccess)）占用 [dns-candidates-exhausted]"
            };
            var stepWsl = LaunchFlow.NextStepFor(pf17Wsl, true);

            var repo = RepoRoot();
            var txSrc = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Core", "Clash", "BuiltinTransaction.cs"), Encoding.UTF8);
            var coreHostSrc = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Core", "Clash", "CoreHost.cs"), Encoding.UTF8);
            var opsSrc = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "GuardSession.Operations.cs"), Encoding.UTF8);

            Check("W59 LaunchFlow PF-17 WSL2 guidance and transaction/host auto-migration hooks present",
                stepWsl.Contains("[::1]:53", StringComparison.Ordinal)
                && stepWsl.Contains("wsl --shutdown", StringComparison.Ordinal)
                && txSrc.Contains("SelectCandidateFor", StringComparison.Ordinal)
                && txSrc.Contains("candidate.ProtectionIncomplete = true;", StringComparison.Ordinal)
                && coreHostSrc.Contains("var started = new BuiltinTransaction().Apply(config, null, null, false);", StringComparison.Ordinal)
                && opsSrc.Contains("BuiltinDns.HasExternalPort53Conflict(_config, liveId)", StringComparison.Ordinal));
        }
    }
}
