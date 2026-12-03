using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;
using Aeg.Core.Probe;
using Aeg.Core.WebUi;
using Aeg.Core.Win;
using CoverageRule = Aeg.Core.Policy.FirewallPolicy.CoverageRule;

namespace Aeg.Tests;

internal static partial class Program
{
    // W61 (1.1.9)：ProbeLock、先闭门后开门恢复门禁、Clash Verge 旧脚本/选线残留清理、DNS/NRPT 泄漏防护与日志脱敏加固。
    private static void TestW61()
    {
        TestW61ProbeLockAndLockOrder();
        TestW61RecoveryGateAndMainView();
        TestW61VergeRemnantCleaner();
        TestW61DnsVerdictAndPreflight();
        TestW61MonitorAndDesktopUpdate();
        TestW61MaintenanceWindowOwnership();
        TestW61NrptCoversSubdomain();
        TestW61HelpInfoAndDiagArchiveSanitization();
    }

    private static void TestW61ProbeLockAndLockOrder()
    {
        using var outerLock = ProbeLock.TryEnter(1000);
        Check("W61 ProbeLock initial acquire succeeds", outerLock is not null);

        var secondAttemptAcquired = Task.Run(() =>
        {
            using var second = ProbeLock.TryEnter(150);
            return second is not null;
        }).GetAwaiter().GetResult();
        Check("W61 ProbeLock blocks concurrent thread while held", !secondAttemptAcquired);

        outerLock!.Dispose();

        var afterRelease = Task.Run(() =>
        {
            using var l = ProbeLock.TryEnter(1000);
            return l is not null;
        }).GetAwaiter().GetResult();
        Check("W61 ProbeLock can be reacquired after release", afterRelease);

        // 全局固定锁序：ChangeLock -> ProbeLock 不应互锁阻塞。
        using var changeLock = ChangeLock.TryEnterRaw(1000);
        using var probeInsideChange = ProbeLock.TryEnter(1000);
        Check("W61 global lock order ChangeLock -> ProbeLock succeeds",
            changeLock is not null && probeInsideChange is not null);
    }

    private sealed class NoopMihomoTransport : IMihomoTransport
    {
        public string Description => "noop";
        public MihomoResponse Send(string method, string path, string? jsonBody = null)
            => new(200, "{}", new Dictionary<string, string>());
        public void Dispose() { }
    }

    private static void TestW61RecoveryGateAndMainView()
    {
        var incompleteCfg = new GuardConfig();
        incompleteCfg.ProtectionIncomplete = true;
        using var dummyClient = new MihomoClient(new NoopMihomoTransport());
        var res = CoreHost.ReleaseForRecovery(incompleteCfg, dummyClient);
        Check("W61 ReleaseForRecovery fails closed when ProtectionIncomplete=true",
            !res.Ok && res.Code == "protection-incomplete"
            && HostResult.DescribeFailure("protection-incomplete").Contains("尚未完成"));

        var bootstrapCfg = new GuardConfig();
        bootstrapCfg.SetupStage = "bootstrap";
        var resBoot = CoreHost.ReleaseForRecovery(bootstrapCfg, dummyClient);
        Check("W61 ReleaseForRecovery fails closed when SetupStage=bootstrap",
            !resBoot.Ok && resBoot.Code == "protection-incomplete");

        var cfg = new GuardConfig();
        cfg.Clash.Mode = "test";
        using var controller = new GuardController(cfg, new AuditLog(memoryOnly: true));
        controller.ProtectionIsolationOverride = _ => { };
        controller.OnProtectionRemoved(new ProtectionRemoval("test", Firewall: 0, Nrpt: null));

        static CheckResult Pass(string id) => new() { Id = id, Title = id, Status = CheckStatus.Pass, Detail = "ok" };
        static CheckResult Fail(string id, string detail) => new() { Id = id, Title = id, Status = CheckStatus.Fail, Detail = detail, Leak = true };

        var closedFailed = new PreflightOutcome([Fail("PF-10", "防火墙缺规则")], [], "1.19", null);
        var closedPassed = new PreflightOutcome([Pass("PF-01"), Pass("PF-10"), Pass("PF-16")], [], "1.19", null);
        var openFailed = new PreflightOutcome([Pass("PF-01"), Pass("PF-10"), Fail("PF-11", "节点不可达"), Pass("PF-16")], [], "1.19", null);
        var openPassed = new PreflightOutcome([Pass("PF-01"), Pass("PF-10"), Pass("PF-11"), Pass("PF-16")], [], "1.19", null);

        var rClosedFail = controller.RecoverProtectionDetailed(closedFailed, () => true, () => openPassed);
        Check("W61 RecoverProtectionDetailed keeps quarantine when closed check fails",
            !rClosedFail.Ok && rClosedFail.Phase == "closed-check" && controller.NeedsProtectionRecovery
            && !string.IsNullOrWhiteSpace(rClosedFail.Detail));

        var rOpenFail = controller.RecoverProtectionDetailed(closedPassed, () => true, () => openFailed);
        Check("W61 RecoverProtectionDetailed re-quarantines when open check fails",
            !rOpenFail.Ok && rOpenFail.Phase == "recheck" && controller.State == GuardState.Quarantined
            && !string.IsNullOrWhiteSpace(controller.LastRecoveryError));

        var summaryBlocked = LaunchFlow.CheckSummary(openPassed, protectionRemoved: false, isolated: true, recoveryError: "恢复失败-端口被占");
        Check("W61 CheckSummary forbids printing 可以启动 while isolated",
            !summaryBlocked.Contains("可以启动", StringComparison.Ordinal)
            && summaryBlocked.Contains("恢复失败-端口被占", StringComparison.Ordinal));

        var rSuccess = controller.RecoverProtectionDetailed(closedPassed, () => true, () => openPassed);
        Check("W61 RecoverProtectionDetailed transitions to Ready and clears LastRecoveryError on full pass",
            rSuccess.Ok && controller.State == GuardState.Ready && controller.LastRecoveryError is null);

        var snap = new SessionSnapshot(GuardState.Quarantined, openFailed, true, new("线路 A", "日本", "AS1"), false, null,
            [], [new("direct", "直连")], "direct", 7903, true, true, true,
            Quarantined: true, RecoveryError: "解除隔离失败示例", VergeRemnantWarning: "检测到旧版残留示例");
        var view = MainViewBuilder.BuildView(snap, "1.1.9");
        Check("W61 MainView surfaces recovery-failed and verge-remnant issues",
            view.Issues.Any(i => i.Id == "recovery-failed" && i.Detail == "解除隔离失败示例")
            && view.Issues.Any(i => i.Id == "verge-remnant" && i.Detail == "检测到旧版残留示例")
            && view.VergeRemnantWarning == "检测到旧版残留示例");

        var opsSrc = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "GuardSession.Operations.cs"), Encoding.UTF8);
        Check("W61 GuardSession.Operations checks MarkLaunching and uses RecoverProtectionDetailed",
            opsSrc.Contains("if (!_controller.MarkLaunching())", StringComparison.Ordinal)
            && opsSrc.Contains("RecoverProtectionDetailed", StringComparison.Ordinal));
    }

    private static void TestW61VergeRemnantCleaner()
    {
        var temp = Path.Combine(Path.GetTempPath(), "aeg-w61-verge-" + Guid.NewGuid().ToString("N"));
        try
        {
            var dataDir = Path.Combine(temp, "data");
            var vergeDir = Path.Combine(temp, "verge");
            var profilesDir = Path.Combine(vergeDir, "profiles");
            Directory.CreateDirectory(dataDir);
            Directory.CreateDirectory(profilesDir);

            var activeScript = Path.Combine(profilesDir, "subMain.js");
            var staleV2Script = Path.Combine(profilesDir, "subOld.js");
            var customScript = Path.Combine(profilesDir, "userCustom.js");

            var originalScriptBytes = Encoding.UTF8.GetBytes("function main(config) { config._kept = true; return config; }\n");
            var backupPath = Path.Combine(dataDir, "script-backup.js");
            File.WriteAllBytes(backupPath, originalScriptBytes);
            var backupSha = Convert.ToHexString(SHA256.HashData(originalScriptBytes));
            File.WriteAllText(Path.Combine(dataDir, "install-manifest.json"), JsonSerializer.Serialize(new InstallManifest(
                "committed", "u1", activeScript, backupPath, backupSha, "rule", false, false, new())));

            File.WriteAllText(activeScript, "// AEG-MANAGED v3-b8\n// AEG-HASH deadbeef\nfunction main(config) { return config; }\n");
            File.WriteAllText(staleV2Script, "// AEG-MANAGED v2\nfunction main(config) { return config; }\n");
            const string customContent = "// User custom Verge script (mentions // AEG-MANAGED in body)\nfunction main(config) { return config; }\n";
            File.WriteAllText(customScript, customContent);

            var profilesYamlPath = Path.Combine(vergeDir, "profiles.yaml");
            File.WriteAllText(profilesYamlPath, """
                current: u1
                items:
                  - uid: u1
                    option:
                      script: subMain
                    selected:
                      - name: AEG-PROTECTED
                        now: REJECT
                      - name: AEG-PINNED-EGRESS
                        now: NodeA
                      - name: UserGroup
                        now: MyProxy
                """.ReplaceLineEndings("\n"));

            var scan1 = VergeRemnantCleaner.Scan(vergeDir);
            Check("W61 VergeRemnantCleaner.Scan detects v3-b8, v2 and AEG selections while ignoring user script",
                scan1.HasRemnant && scan1.ManagedScripts.Count == 2
                && scan1.ManagedScripts.Any(p => p.EndsWith("subMain.js", StringComparison.OrdinalIgnoreCase))
                && scan1.ManagedScripts.Any(p => p.EndsWith("subOld.js", StringComparison.OrdinalIgnoreCase))
                && !scan1.ManagedScripts.Any(p => p.EndsWith("userCustom.js", StringComparison.OrdinalIgnoreCase))
                && scan1.SelectedLinesCount >= 4);

            var cleaned = VergeRemnantCleaner.Clean(dataDir, vergeDir);
            var activeAfter = File.ReadAllBytes(activeScript);
            var staleAfter = File.ReadAllText(staleV2Script, Encoding.UTF8);
            var customAfter = File.ReadAllText(customScript, Encoding.UTF8);
            var yamlAfter = File.ReadAllText(profilesYamlPath, Encoding.UTF8);
            Check("W61 VergeRemnantCleaner.Clean restores verified backup + default script, preserves user files & selections, creates backup",
                cleaned.Ok && cleaned.Changed
                && cleaned.BackupDir is not null && Directory.Exists(cleaned.BackupDir)
                && activeAfter.SequenceEqual(originalScriptBytes)
                && staleAfter.Trim() == Uninstaller.DefaultScript
                && customAfter == customContent
                && !yamlAfter.Contains("AEG-PROTECTED") && !yamlAfter.Contains("AEG-PINNED-EGRESS")
                && yamlAfter.Contains("UserGroup") && yamlAfter.Contains("MyProxy")
                && !cleaned.Remaining.HasRemnant);

            // 重解析点测试：一旦 Verge 目录下存在目录联接点，Scan 与 Clean 必须显式拒绝。
            var targetDir = Path.Combine(temp, "external-target");
            Directory.CreateDirectory(targetDir);
            var junctionVerge = Path.Combine(temp, "verge-junction");
            Directory.CreateDirectory(junctionVerge);
            var linkProfiles = Path.Combine(junctionVerge, "profiles");
            var mk = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{linkProfiles}\" \"{targetDir}\"")
            { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true });
            mk!.WaitForExit(10000);
            if (Directory.Exists(linkProfiles))
            {
                var linkScan = VergeRemnantCleaner.Scan(junctionVerge);
                var linkClean = VergeRemnantCleaner.Clean(dataDir, junctionVerge);
                Check("W61 VergeRemnantCleaner rejects reparse point Explicitly",
                    linkScan.BlockedByLink && !linkClean.Ok && !linkClean.Changed);
                Directory.Delete(linkProfiles);
            }
            else Check("W61 VergeRemnantCleaner junction test setup failed", false);
        }
        finally { try { if (Directory.Exists(temp)) Directory.Delete(temp, true); } catch { } }
    }

    private static void TestW61DnsVerdictAndPreflight()
    {
        DnsQuery.Answer Timeout() => new(-1, 0);
        DnsQuery.Answer NxDomain() => new(3, 0);
        DnsQuery.Answer Resolved() => new(0, 1);

        var domains = new[] { "claude.ai", "anthropic.com" };
        var verdictLocalLeak = DnsPathVerdict.Evaluate("127.0.0.1", 53, domains,
            (_, _, name, _) => name == "www.baidu.com" ? Resolved() : name.EndsWith(".claude.ai") ? Timeout() : Resolved(),
            (_, _, name, _) => name == "www.baidu.com" ? Resolved() : NxDomain(),
            _ => false, checkSystem: false);
        Check("W61 DnsPathVerdict does not allow earlier timeout to hide subsequent DNS leak",
            !verdictLocalLeak.Ok && verdictLocalLeak.Code == "dns-leak");

        var verdictSysLeak = DnsPathVerdict.Evaluate("127.0.0.1", 53, domains,
            (_, _, name, _) => name == "www.baidu.com" ? Resolved() : NxDomain(),
            (_, _, name, _) => name == "www.baidu.com" ? Resolved() : NxDomain(),
            name => name == "www.baidu.com" ? true : name.EndsWith("claude.ai") ? null : true,
            checkSystem: true);
        Check("W61 DnsPathVerdict does not allow earlier system null to hide subsequent system leak",
            !verdictSysLeak.Ok && verdictSysLeak.Code == "dns-system-leak");

        // 启动本地回环模拟 DNS 服务验证 CheckDnsPath 在 systemDnsProtected:false 时不触发系统解析器。
        static int FreeLoopbackPort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            try { l.Start(); return ((IPEndPoint)l.LocalEndpoint).Port; }
            finally { l.Stop(); }
        }
        var port = FreeLoopbackPort();
        using var cts = new CancellationTokenSource();
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
        var tcpListener = new TcpListener(IPAddress.Loopback, port);
        tcpListener.Start();

        static byte[] BuildDnsReply(byte[] query)
        {
            var isBaidu = Encoding.ASCII.GetString(query).Contains("baidu", StringComparison.OrdinalIgnoreCase);
            var list = new List<byte>
            {
                query[0], query[1],
                0x81, (byte)(isBaidu ? 0x80 : 0x83), // QR=1, RCODE=0(baidu) 或 3(NXDOMAIN)
                query[4], query[5],
                0x00, (byte)(isBaidu ? 0x01 : 0x00),
                0x00, 0x00, 0x00, 0x00
            };
            var qEnd = 12;
            while (qEnd < query.Length && query[qEnd] != 0) qEnd += 1 + query[qEnd];
            qEnd += 5; // 0 + QTYPE(2) + QCLASS(2)
            qEnd = Math.Min(qEnd, query.Length);
            for (var i = 12; i < qEnd; i++) list.Add(query[i]);
            if (isBaidu)
            {
                list.AddRange(new byte[] { 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4 });
            }
            return list.ToArray();
        }

        var udpTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var req = await udp.ReceiveAsync(cts.Token);
                    var resp = BuildDnsReply(req.Buffer);
                    await udp.SendAsync(resp, resp.Length, req.RemoteEndPoint);
                }
                catch { break; }
            }
        });
        var tcpTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    using var client = await tcpListener.AcceptTcpClientAsync(cts.Token);
                    var stream = client.GetStream();
                    var lenBuf = new byte[2];
                    if (await stream.ReadAsync(lenBuf, 0, 2, cts.Token) < 2) continue;
                    var len = (lenBuf[0] << 8) | lenBuf[1];
                    var qBuf = new byte[len];
                    var read = 0;
                    while (read < len)
                    {
                        var n = await stream.ReadAsync(qBuf, read, len - read, cts.Token);
                        if (n <= 0) break;
                        read += n;
                    }
                    var resp = BuildDnsReply(qBuf);
                    var framed = new byte[resp.Length + 2];
                    framed[0] = (byte)(resp.Length >> 8);
                    framed[1] = (byte)(resp.Length & 0xFF);
                    resp.CopyTo(framed, 2);
                    await stream.WriteAsync(framed, 0, framed.Length, cts.Token);
                }
                catch { break; }
            }
        });

        try
        {
            var cfg = new GuardConfig();
            cfg.Clash.Mode = "verge";
            cfg.Dns.MihomoDnsListen = $"127.0.0.1:{port}";
            cfg.Dns.ClaudeDomains = ["claude.ai"];
            using var doc = JsonDocument.Parse("{}");
            var sysCalls = 0;
            var pf17 = Preflight.CheckDnsPath(new PreflightContext { Config = cfg, Facts = doc.RootElement }, doc.RootElement,
                systemDnsProtected: false, systemResolve: _ => { Interlocked.Increment(ref sysCalls); return false; });
            Check("W61 CheckDnsPath skips systemResolve and returns Unverified when systemDnsProtected=false",
                pf17.Status == CheckStatus.Unverified && Volatile.Read(ref sysCalls) == 0);
        }
        finally
        {
            cts.Cancel();
            try { tcpListener.Stop(); } catch { }
            try { udp.Dispose(); } catch { }
            try { Task.WhenAll(udpTask, tcpTask).Wait(1000); } catch { }
        }
    }

    private static void TestW61MonitorAndDesktopUpdate()
    {
        var uncoveredEmbedded = @"C:\Users\alice\AppData\Local\Claude\claude-code\2.0.5\win32-x64\claude.exe";
        var baseline = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { uncoveredEmbedded };
        var emptyRules = Array.Empty<CoverageRule>();
        var session = new DesktopUpdateSession();

        var res = MonitorRunner.EvaluateEmbeddedCodePaths(
            baseline,
            [uncoveredEmbedded],
            emptyRules,
            session,
            _ => new DesktopSignature(false, ""),
            _ => true);
        Check("W61 MonitorRunner.EvaluateEmbeddedCodePaths refuses uncovered path even if present in baseline",
            !res.Ok && res.IsViolation);

        var overflowCandidate = @"C:\Program Files\WindowsApps\Claude_99999999999999999999.0.0.0_x64__p\app\Claude.exe";
        var coveredOld = @"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__p\app\Claude.exe";
        var oldRules = new[] { new CoverageRule("r1", coveredOld, "outbound", "block", true, ["any"]) };
        var threw = false;
        var updated = false;
        try
        {
            updated = DesktopUpdateClassifier.IsUpdate(overflowCandidate, oldRules, _ => new DesktopSignature(true, "Anthropic"));
        }
        catch { threw = true; }
        Check("W61 DesktopUpdateClassifier.IsUpdate uses TryParse and avoids OverflowException",
            !threw && !updated);
    }

    private static void TestW61MaintenanceWindowOwnership()
    {
        var temp = Path.Combine(Path.GetTempPath(), "aeg-w61-maint-" + Guid.NewGuid().ToString("N"));
        var prevDir = MaintenanceWindow.DirectoryOverride;
        try
        {
            Directory.CreateDirectory(temp);
            MaintenanceWindow.DirectoryOverride = temp;

            var handle = MaintenanceWindow.Begin("op-old", 30);
            var markerPath = MaintenanceWindow.MarkerPath();
            var foreignJson = JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["id"] = "foreign-owner-id",
                ["reason"] = "op-new",
                ["until"] = DateTimeOffset.Now.AddSeconds(45).ToString("o"),
                ["pid"] = 99999
            });
            File.WriteAllText(markerPath, foreignJson, new UTF8Encoding(false));

            handle.Dispose();
            var afterForeignDispose = File.ReadAllText(markerPath, Encoding.UTF8);
            Check("W61 MaintenanceWindow older handle dispose does not overwrite newer foreign marker",
                afterForeignDispose.Contains("op-new", StringComparison.Ordinal)
                && afterForeignDispose.Contains("foreign-owner-id", StringComparison.Ordinal));

            using (MaintenanceWindow.Begin("op-self", 30)) { }
            var afterOwnDispose = File.ReadAllText(markerPath, Encoding.UTF8);
            Check("W61 MaintenanceWindow matching handle dispose writes settling tail",
                afterOwnDispose.Contains("\"reason\":\"settling\"", StringComparison.Ordinal));
        }
        finally
        {
            MaintenanceWindow.DirectoryOverride = prevDir;
            try { if (Directory.Exists(temp)) Directory.Delete(temp, true); } catch { }
        }
    }

    private static void TestW61NrptCoversSubdomain()
    {
        var shadowed = new[]
        {
            new NrptEffectiveRule(".claude.ai", ["127.0.0.2"]),
            new NrptEffectiveRule("api.claude.ai", ["8.8.8.8"])
        };
        Check("W61 NrptRotation.Covers rejects shadowed subdomain pointing to external DNS",
            !NrptRotation.Covers(shadowed, ".claude.ai", "127.0.0.2"));

        var emptySub = new[]
        {
            new NrptEffectiveRule(".claude.ai", ["127.0.0.2"]),
            new NrptEffectiveRule("api.claude.ai", [])
        };
        Check("W61 NrptRotation.Covers rejects subdomain with empty servers",
            !NrptRotation.Covers(emptySub, ".claude.ai", "127.0.0.2"));

        var matching = new[]
        {
            new NrptEffectiveRule(".claude.ai", ["127.0.0.2"]),
            new NrptEffectiveRule("api.claude.ai", ["127.0.0.2"])
        };
        Check("W61 NrptRotation.Covers accepts consistent parent and subdomain rules",
            NrptRotation.Covers(matching, ".claude.ai", "127.0.0.2"));
    }

    private static void TestW61HelpInfoAndDiagArchiveSanitization()
    {
        var scrubbed = HelpInfo.Scrub("status PF-01 used us and US-West-01 via 香港专线", ["us", "US-West-01", "香港专线"]);
        Check("W61 HelpInfo.Scrub masks node names without mangling status/PF-01",
            scrubbed.Contains("status PF-01 used <node> and <node> via <node>", StringComparison.Ordinal)
            && !scrubbed.Contains("US-West-01") && !scrubbed.Contains("香港专线"));

        var staticHelp = HelpInfo.Build(null, null, null, snapshot: null, allowLiveFacts: false, sensitiveNames: ["SecretNode"]);
        Check("W61 HelpInfo.Build allowLiveFacts:false avoids live port/53/verge probes when snapshot missing",
            staticHelp.Contains("端口 7901 监听: 尚未检查", StringComparison.Ordinal)
            && staticHelp.Contains("端口 53 冲突: 尚未检查", StringComparison.Ordinal)
            && staticHelp.Contains("Clash Verge: 尚未检查", StringComparison.Ordinal));

        var temp = Path.Combine(Path.GetTempPath(), "aeg-w61-diag-" + Guid.NewGuid().ToString("N"));
        try
        {
            var dataDir = Path.Combine(temp, "data");
            var logsDir = Path.Combine(dataDir, "logs");
            Directory.CreateDirectory(logsDir);

            var now = new DateTime(2026, 12, 2, 12, 0, 0);
            File.WriteAllText(Path.Combine(logsDir, "launcher-20261202.log"),
                "[12:00:00] switched to 香港-Secret-01 at 198.51.100.77\n");
            File.WriteAllText(Path.Combine(dataDir, "2026-12-02.jsonl"),
                "{\"ts\":\"2026-12-02T12:00:00Z\",\"event\":\"failover\",\"host\":\"REAL-PC-NAME\",\"machine\":\"REAL-MACHINE\",\"node\":\"香港-Secret-01\",\"ip\":\"198.51.100.77\"}\n"
                + "{\"ts\":\"2026-12-02T12:01:00Z\",\"event\":\"truncated\n");

            var zipPath = DiagArchive.Build(dataDir, logsDir, "程序版本: 1.1.9\n香港-Secret-01", now, ["香港-Secret-01"]);
            using var archive = ZipFile.OpenRead(zipPath);
            using var jr = new StreamReader(archive.GetEntry("2026-12-02.jsonl")!.Open(), Encoding.UTF8);
            var jsonlText = jr.ReadToEnd();
            using var lr = new StreamReader(archive.GetEntry("logs/launcher-20261202.log")!.Open(), Encoding.UTF8);
            var logText = lr.ReadToEnd();

            Check("W61 DiagArchive strips host/machine, masks nodes/IPs without \\u003C escaping, and handles truncated lines",
                !jsonlText.Contains("REAL-PC-NAME") && !jsonlText.Contains("REAL-MACHINE")
                && !jsonlText.Contains("\"host\"") && !jsonlText.Contains("\"machine\"")
                && !jsonlText.Contains("香港-Secret-01") && !jsonlText.Contains("198.51.100.77")
                && jsonlText.Contains("<node>") && jsonlText.Contains("<ip>")
                && !jsonlText.Contains("\\u003C", StringComparison.OrdinalIgnoreCase)
                && jsonlText.Contains("\"_truncatedLinesSkipped\":1", StringComparison.Ordinal)
                && !logText.Contains("香港-Secret-01") && logText.Contains("<node>") && logText.Contains("<ip>"));
        }
        finally { try { if (Directory.Exists(temp)) Directory.Delete(temp, true); } catch { } }
    }
}
