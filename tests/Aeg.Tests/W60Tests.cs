using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;
using Aeg.Core.Probe;
using Aeg.Core.Win;
using CoverageRule = Aeg.Core.Policy.FirewallPolicy.CoverageRule;

namespace Aeg.Tests;

internal static partial class Program
{
    // W60 (1.1.8)：内置 Claude Code 更新平滑处理、检测/NRPT/Authenticode 提速、恢复后缓存复用、瞬时快照求助信息与 logs 目录/脱敏导出包。
    private static void TestW60()
    {
        TestW60EmbeddedCodeUpdate();
        TestW60NrptAndWindowsFacts();
        TestW60Authenticode();
        TestW60ParallelChecks();
        TestW60RecoverProtectionReuse();
        TestW60HelpInfoSnapshot();
        TestW60DiagArchiveAndLogDir();
    }

    private static void TestW60EmbeddedCodeUpdate()
    {
        var temp = Path.Combine(Path.GetTempPath(), "aeg-w60-code-" + Guid.NewGuid().ToString("N"));
        try
        {
            var localApp = Path.Combine(temp, "LocalAppData");
            var desktopExe = Path.Combine(temp, "WindowsApps", "Claude_1.0.0.0_x64__publisher", "app", "Claude.exe");
            var oldCode = Path.Combine(localApp, "Claude-Data", "user-hash", "claude-code", "1.0.0", "win32-x64", "claude.exe");
            var newCode = Path.Combine(localApp, "Claude-Data", "user-hash", "claude-code", "1.0.1", "win32-x64", "claude.exe");
            foreach (var p in new[] { desktopExe, oldCode, newCode })
            {
                Directory.CreateDirectory(Path.GetDirectoryName(p)!);
                File.WriteAllBytes(p, []);
            }

            var rules = FirewallPolicy.BuildArmed([
                new ResolvedApp { Id = "desktop", Kind = "claude-desktop", Executables = [desktopExe] },
                new ResolvedApp { Id = "code", Kind = "claude-code", Executables = [oldCode] }
            ]).Select(s => new CoverageRule(s.Name, s.Program, s.Direction, s.Action, true, s.Remote)).ToArray();

            DesktopSignature AnthropicSig(string _) => new(true, "CN=Anthropic, O=Anthropic");

            Check("W60 embedded code SameFamily & IsEmbeddedCodePath",
                DesktopUpdateClassifier.IsEmbeddedCodePath(oldCode)
                && DesktopUpdateClassifier.SameFamily(oldCode, newCode)
                && !DesktopUpdateClassifier.IsEmbeddedCodePath(@"C:\Users\x\.local\bin\claude.exe"));

            Check("W60 embedded code valid update with existing old file",
                DesktopUpdateClassifier.IsEmbeddedCodeUpdate(newCode, rules, AnthropicSig)
                && DesktopUpdateClassifier.IsUpdate(newCode, rules, AnthropicSig));

            using var facts = JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                aegRuleCount = rules.Length,
                aegRules = rules.Select(r => new { displayName = r.Name, program = r.Program, direction = r.Direction, action = r.Action, enabled = "True", remote = r.Remote }),
                claudeDesktop = new { appx = new[] { new { location = Path.GetDirectoryName(Path.GetDirectoryName(desktopExe)) } }, squirrel = Array.Empty<string>() },
                claudeCode = new { nativeBin = "", nativeExists = false }
            }));

            var discovered = DesktopUpdateClassifier.Discover([new ResolvedApp { Id = "code", Kind = "claude-code", Executables = [oldCode] }],
                facts.RootElement, AnthropicSig, localApp);
            Check("W60 Discover detects embedded code update", discovered.SequenceEqual([newCode]));

            var ctx = new PreflightContext { Config = new GuardConfig(), Facts = facts.RootElement };
            var cov = Preflight.CheckCoverage(ctx, [
                new ResolvedApp { Id = "desktop", Kind = "claude-desktop", Executables = [desktopExe] },
                new ResolvedApp { Id = "code", Kind = "claude-code", Executables = [oldCode, newCode] }
            ], facts.RootElement, AnthropicSig);
            Check("W60 PF-10 classifies valid embedded code update without leak", !cov.Leak && !cov.BlocksLaunch && ctx.DesktopUpdates.Contains(newCode));

            // 旧文件存在但签名无效或发布者不同时，严禁绕过并回退到 Desktop 锚点。
            Check("W60 existing old code with bad signature must NOT fallback to Desktop",
                !DesktopUpdateClassifier.IsEmbeddedCodeUpdate(newCode, rules, p => p.Equals(oldCode, StringComparison.OrdinalIgnoreCase) ? new(false, "") : AnthropicSig(p))
                && !DesktopUpdateClassifier.IsEmbeddedCodeUpdate(newCode, rules, p => p.Equals(oldCode, StringComparison.OrdinalIgnoreCase) ? new(true, "CN=Other") : AnthropicSig(p)));

            // 仅当旧文件已被更新器删除时，才允许使用已完整覆盖的 Desktop 主程序校验同发布者。
            File.Delete(oldCode);
            Check("W60 embedded code falls back to covered Desktop publisher only when old files deleted",
                DesktopUpdateClassifier.IsEmbeddedCodeUpdate(newCode, rules, AnthropicSig));

            // 拒绝非法场景：新版本无签名/发布者不一致/无旧根规则/独立路径。
            Check("W60 embedded code rejects invalid sig, mismatched signer, missing root, standalone",
                !DesktopUpdateClassifier.IsUpdate(newCode, rules, p => p.Equals(newCode, StringComparison.OrdinalIgnoreCase) ? new(false, "") : AnthropicSig(p))
                && !DesktopUpdateClassifier.IsUpdate(newCode, rules, p => p.Equals(newCode, StringComparison.OrdinalIgnoreCase) ? new(true, "CN=Evil") : AnthropicSig(p))
                && !DesktopUpdateClassifier.IsUpdate(newCode, rules.Where(r => !DesktopUpdateClassifier.IsEmbeddedCodePath(r.Program)), AnthropicSig)
                && !DesktopUpdateClassifier.IsUpdate(@"C:\Users\x\.local\bin\claude.exe", rules, AnthropicSig));

            // EvaluateEmbeddedCodePaths 运行时检查行为（合法不隔离、停进程失败或非法则 RT-07 fail-closed）。
            var session = new DesktopUpdateSession();
            var baseline = new HashSet<string>([desktopExe, oldCode], StringComparer.OrdinalIgnoreCase);
            var stopped = new List<string>();
            var okRes = MonitorRunner.EvaluateEmbeddedCodePaths(baseline, [newCode], rules, session, AnthropicSig, ps => { stopped.AddRange(ps); return true; });
            Check("W60 EvaluateEmbeddedCodePaths stops new code and observes update without isolation",
                okRes.Ok && !okRes.IsViolation && session.View?.State == "needed" && stopped.SequenceEqual([newCode]));

            var failStopRes = MonitorRunner.EvaluateEmbeddedCodePaths(baseline, [newCode], rules, session, AnthropicSig, _ => false);
            Check("W60 EvaluateEmbeddedCodePaths fail-closed when stop fails", !failStopRes.Ok && failStopRes.IsViolation && failStopRes.Id == "RT-07");

            var badSigRes = MonitorRunner.EvaluateEmbeddedCodePaths(baseline, [newCode], rules, new DesktopUpdateSession(), _ => new(false, ""), _ => true);
            Check("W60 EvaluateEmbeddedCodePaths isolates on invalid signature", !badSigRes.Ok && badSigRes.IsViolation && badSigRes.Id == "RT-07");
        }
        finally { try { if (Directory.Exists(temp)) Directory.Delete(temp, true); } catch { } }
    }

    private static void TestW60NrptAndWindowsFacts()
    {
        Check("W60 WmiNrptStore missing class HResult covers both 0x80041002 and 0x80041010",
            WmiNrptStore.IsMissingWmiClassHResult(unchecked((int)0x80041002))
            && WmiNrptStore.IsMissingWmiClassHResult(unchecked((int)0x80041010))
            && !WmiNrptStore.IsMissingWmiClassHResult(unchecked((int)0x80070005))
            && !WmiNrptStore.IsMissingWmiClassHResult(0));

        var nrptBackend = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Core", "Policy", "NrptBackend.cs"), Encoding.UTF8);
        Check("W60 NrptBackend prefers PS_DnsClientNrptRule/Policy",
            nrptBackend.Contains("ResolveClass(\"PS_DnsClientNrptRule\", \"MSFT_DnsClientNrptRule\")", StringComparison.Ordinal)
            && nrptBackend.Contains("ResolveClass(\"PS_DnsClientNrptPolicy\", \"MSFT_DnsClientNrptPolicy\")", StringComparison.Ordinal));

        var factsSrc = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Core", "Win", "WindowsFacts.cs"), Encoding.UTF8);
        Check("W60 WindowsFacts removes dead allowRulesForAnyProgram and preserves LightScript contracts",
            !factsSrc.Contains("allowRulesForAnyProgram", StringComparison.Ordinal)
            && factsSrc.Contains("$facts.firewallReadOk", StringComparison.Ordinal)
            && factsSrc.Contains("$facts.nrptReadOk", StringComparison.Ordinal)
            && factsSrc.Contains("$facts.claudeCode", StringComparison.Ordinal)
            && factsSrc.Contains("squirrel", StringComparison.Ordinal)
            && factsSrc.Contains("HNetCfg.FwPolicy2 -ErrorAction Stop", StringComparison.Ordinal));
    }

    private static void TestW60Authenticode()
    {
        var temp = Path.Combine(Path.GetTempPath(), "aeg-w60-auth-" + Guid.NewGuid().ToString("N") + ".exe");
        try
        {
            File.WriteAllText(temp, "unsigned payload");
            using var unsigned = Authenticode.VerifyEmbedded(temp);
            Check("W60 Authenticode rejects unsigned file directly as Invalid",
                unsigned.Kind == Authenticode.OutcomeKind.Invalid && !BrowserManager.VerifySignature(temp).ok);
        }
        finally { try { File.Delete(temp); } catch { } }

        var dotnet = @"C:\Program Files\dotnet\dotnet.exe";
        if (File.Exists(dotnet))
        {
            using var signed = Authenticode.VerifyEmbedded(dotnet);
            Check("W60 Authenticode verifies real embedded-signed binary",
                signed.Kind == Authenticode.OutcomeKind.Valid && signed.Certificate is not null && signed.Certificate.Subject.Contains("Microsoft", StringComparison.Ordinal));
        }

        var cmd = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe");
        if (File.Exists(cmd))
        {
            using var cat = Authenticode.VerifyEmbedded(cmd);
            Check("W60 Authenticode treats catalog-signed binary as FallbackNeeded or Valid",
                cat.Kind is Authenticode.OutcomeKind.FallbackNeeded or Authenticode.OutcomeKind.Valid);
        }
    }

    private static void TestW60ParallelChecks()
    {
        DnsQuery.Answer OkQuery(string h, int p, string n, int t) => n == "www.baidu.com" ? new(0, 1) : new(5, 0);
        DnsQuery.Answer BlockedQuery(string h, int p, string n, int t) => new(-1, 0);
        DnsQuery.Answer LeakQuery(string h, int p, string n, int t) => new(0, 1);

        var ok = DnsPathVerdict.Evaluate("127.0.0.1", 53, ["claude.ai", "anthropic.com"], OkQuery, OkQuery, n => n == "www.baidu.com");
        var tcpFallback = DnsPathVerdict.Evaluate("127.0.0.1", 53, ["claude.ai", "anthropic.com"], BlockedQuery, OkQuery, n => n == "www.baidu.com");
        var udpLeak = DnsPathVerdict.Evaluate("127.0.0.1", 53, ["claude.ai", "anthropic.com"], LeakQuery, OkQuery, n => n == "www.baidu.com");
        var sysLeak = DnsPathVerdict.Evaluate("127.0.0.1", 53, ["claude.ai", "anthropic.com"], OkQuery, OkQuery, _ => true);

        Check("W60 parallel DnsPathVerdict preserves verdicts",
            ok.Ok && ok.Code == "dns-validated"
            && tcpFallback.Ok && tcpFallback.Code == "dns-validated-tcp"
            && !udpLeak.Ok && udpLeak.Code == "dns-leak"
            && !sysLeak.Ok && sysLeak.Code == "dns-system-leak");

        // PF-20 并发探测多个不可达加密 DNS 端口应快速返回失败且计数准确。
        static int FreeLoopbackPort()
        {
            var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            try { l.Start(); return ((System.Net.IPEndPoint)l.LocalEndpoint).Port; }
            finally { l.Stop(); }
        }
        var cfg = new GuardConfig();
        var ctx = new PreflightContext
        {
            Config = cfg,
            Facts = default,
            Dns = new RuntimeDnsConfig
            {
                Listen = "127.0.0.1:53",
                ProxyServerNameserver = [$"https://127.0.0.1:{FreeLoopbackPort()}/dns-query", $"tls://127.0.0.1:{FreeLoopbackPort()}"]
            }
        };
        var pf20 = Preflight.Run(ctx).First(r => r.Id == "PF-20");
        Check("W60 PF-20 parallel reachability reports unreachable bootstrap cleanly",
            pf20.Status == CheckStatus.Fail && pf20.Evidence.Contains("bootstrap=2") && pf20.Evidence.Contains("reachable=0"));
    }

    private static void TestW60RecoverProtectionReuse()
    {
        var cfg = new GuardConfig();
        cfg.Clash.Mode = "test"; // 不读取宿主机 builtin/verge 持久化隔离标志
        using var controller = new GuardController(cfg, new AuditLog(memoryOnly: true));
        controller.ProtectionIsolationOverride = _ => { };
        controller.OnProtectionRemoved(new ProtectionRemoval("test", Firewall: 0, Nrpt: null));

        static CheckResult Pass(string id) => new() { Id = id, Title = id, Status = CheckStatus.Pass, Detail = "ok" };
        var closedPassed = new PreflightOutcome([Pass("PF-01"), Pass("PF-10"), Pass("PF-16")], [], "1.19", null);
        var openPassed = new PreflightOutcome([Pass("PF-01"), Pass("PF-10"), Pass("PF-11"), Pass("PF-16")], [], "1.19", null);

        var recovered = controller.RecoverProtection(closedPassed, () => true, () => openPassed);
        var reusedHit = controller.TryReuseRecentCheck(out var reusedOutcome);
        Check("W60 RecoverProtection populates LaunchReuse cache immediately",
            recovered && controller.State == GuardState.Ready && reusedHit && ReferenceEquals(reusedOutcome, openPassed));

        // 指纹变化后复用立即失效
        cfg.Mihomo.PinnedEgress = "changed-node";
        Check("W60 LaunchReuse invalidates when config fingerprint changes after recovery",
            !controller.TryReuseRecentCheck(out _));

        // 跨进程维护窗口与 settling 尾期对短期复用的精确判定
        var t0 = new DateTimeOffset(2026, 12, 2, 10, 0, 0, TimeSpan.Zero);
        var activeJson = $"{{\"reason\":\"repair\",\"until\":\"{t0.AddSeconds(30):o}\",\"pid\":1234}}";
        Check("W60 MaintenanceWindow active marker blocks launch reuse",
            MaintenanceWindow.EvaluateBlocksLaunchReuse(activeJson, t0, t0.AddSeconds(-1)));

        var settlingJson = $"{{\"reason\":\"settling\",\"at\":\"{t0:o}\",\"until\":\"{t0.AddSeconds(10):o}\",\"pid\":1234}}";
        Check("W60 MaintenanceWindow settling blocks check that passed before settling started",
            MaintenanceWindow.EvaluateBlocksLaunchReuse(settlingJson, t0.AddSeconds(2), t0.AddSeconds(-1)));
        Check("W60 MaintenanceWindow settling allows check that passed after settling started",
            !MaintenanceWindow.EvaluateBlocksLaunchReuse(settlingJson, t0.AddSeconds(2), t0.AddMilliseconds(10)));
        Check("W60 MaintenanceWindow settling without timestamp falls back to until - SettleSec",
            !MaintenanceWindow.EvaluateBlocksLaunchReuse(
                $"{{\"reason\":\"settling\",\"until\":\"{t0.AddSeconds(MaintenanceWindow.SettleSec):o}\",\"pid\":1234}}",
                t0.AddSeconds(2), t0));
    }

    private static void TestW60HelpInfoSnapshot()
    {
        var repo = RepoRoot();
        var helpSrc = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Core", "Install", "HelpInfo.cs"), Encoding.UTF8);
        var webSrc = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "MainWebBackend.cs"), Encoding.UTF8);
        var wizSrc = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "RealWizardBackend.cs"), Encoding.UTF8);

        Check("W60 HelpInfo removes EnvironmentDiscovery.Collect and unlocks CopyHelpInfo",
            !helpSrc.Contains("EnvironmentDiscovery.Collect(", StringComparison.Ordinal)
            && webSrc.IndexOf("if (command.Kind == UiCommandKind.CopyHelpInfo)", StringComparison.Ordinal)
               < webSrc.IndexOf("if (operating || session.Snapshot.Busy is not null)", StringComparison.Ordinal)
            && wizSrc.IndexOf("if (command.Kind == UiCommandKind.CopyHelpInfo)", StringComparison.Ordinal)
               < wizSrc.IndexOf("if (busy)", StringComparison.Ordinal));

        var sw = Stopwatch.StartNew();
        var noSnapshot = HelpInfo.Build(null, null, null, snapshot: null, allowLiveFacts: false);
        sw.Stop();
        Check("W60 HelpInfo.Build with allowLiveFacts:false skips PowerShell and prints 尚未检查",
            noSnapshot.Contains("防火墙规则条数: 尚未检查", StringComparison.Ordinal)
            && noSnapshot.Contains("AEG NRPT 规则条数: 尚未检查", StringComparison.Ordinal)
            && sw.ElapsedMilliseconds < 2000);

        var collected = false;
        var snap = new HelpFactsSnapshot("15", "7", new DateTime(2026, 12, 2, 9, 30, 0),
            new Dictionary<int, bool> { [7901] = true, [7902] = false, [7903] = true },
            "无",
            "未安装");
        var withSnapshot = HelpInfo.Build(null, null, null, "158.0.0.0", snapshot: snap, collectFacts: () => { collected = true; throw new Exception(); }, allowLiveFacts: false);
        Check("W60 HelpInfo uses complete HelpFactsSnapshot without live probes",
            !collected
            && withSnapshot.Contains("防火墙规则条数: 15")
            && withSnapshot.Contains("AEG NRPT 规则条数: 7")
            && withSnapshot.Contains("端口 7901 监听: 是")
            && withSnapshot.Contains("端口 7902 监听: 否")
            && withSnapshot.Contains("端口 53 冲突: 无")
            && withSnapshot.Contains("Clash Verge: 未安装"));
    }

    private static void TestW60DiagArchiveAndLogDir()
    {
        var opsSrc = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "GuardSession.Operations.cs"), Encoding.UTF8);
        Check("W60 OpenLogDir opens LauncherLogDir (logs subfolder)",
            DiagArchive.LauncherLogDir().EndsWith(Path.DirectorySeparatorChar + "logs", StringComparison.OrdinalIgnoreCase)
            && Path.GetDirectoryName(DiagArchive.LauncherLogDir()) == AuditLog.UserDataDir()
            && opsSrc.Contains("LauncherLogDir()", StringComparison.Ordinal));

        var temp = Path.Combine(Path.GetTempPath(), "aeg-w60-diag-" + Guid.NewGuid().ToString("N"));
        try
        {
            var dataDir = Path.Combine(temp, "data");
            var logsDir = Path.Combine(dataDir, "logs");
            Directory.CreateDirectory(logsDir);

            var now = new DateTime(2026, 12, 2, 10, 0, 0);
            File.WriteAllText(Path.Combine(logsDir, "launcher-20261202.log"),
                $"[10:00:00] test {Environment.GetEnvironmentVariable("USERPROFILE")} 198.51.100.42 https://secret.example/sub\n");
            File.WriteAllText(Path.Combine(logsDir, "launcher-20261125.log"), "[09:00:00] too old\n");
            File.WriteAllText(Path.Combine(dataDir, "2026-12-02.jsonl"), "{\"event\":\"test\"}\n");
            File.WriteAllText(Path.Combine(dataDir, "2026-11-25.jsonl"), "{\"event\":\"old\"}\n");
            File.WriteAllText(Path.Combine(dataDir, "guard.config.json"), "{\"secret\":true}");
            File.WriteAllText(Path.Combine(dataDir, ".salt"), "supersecret");
            var staleZip = Path.Combine(logsDir, "aegis-diag-20261110-080000.zip");
            File.WriteAllText(staleZip, "old");

            var zipPath = DiagArchive.Build(dataDir, logsDir, "程序版本: 1.1.8\nhttps://leak.example/x 198.51.100.99", now);
            Check("W60 DiagArchive cleans stale zip (>14d) and writes archive",
                File.Exists(zipPath) && !File.Exists(staleZip));

            using var archive = ZipFile.OpenRead(zipPath);
            var entryNames = archive.Entries.Select(e => e.FullName).ToHashSet(StringComparer.Ordinal);
            Check("W60 DiagArchive includes only scrubbed help + recent 3d logs & jsonl and excludes secrets",
                entryNames.SetEquals(["help-info.txt", "logs/launcher-20261202.log", "2026-12-02.jsonl"]));

            static string ReadEntry(ZipArchive a, string name)
            {
                using var r = new StreamReader(a.GetEntry(name)!.Open(), Encoding.UTF8);
                return r.ReadToEnd();
            }

            var helpText = ReadEntry(archive, "help-info.txt");
            var logText = ReadEntry(archive, "logs/launcher-20261202.log");
            Check("W60 DiagArchive scrubs IPs, URLs and user paths inside zip",
                !helpText.Contains("198.51.100.99") && !helpText.Contains("https://leak.example") && helpText.Contains("<ip>") && helpText.Contains("<url>")
                && !logText.Contains("198.51.100.42") && !logText.Contains("https://secret.example") && logText.Contains("<profile>") && logText.Contains("<ip>"));
        }
        finally { try { if (Directory.Exists(temp)) Directory.Delete(temp, true); } catch { } }
    }
}
