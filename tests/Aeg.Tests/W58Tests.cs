using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    // W58：识别 svchost/SharedAccess 占 53 端口、透传 RecoverLocked 底层失败、修正 PF-28/PF-17/RT-09 与一键修复熔断。
    private static void TestW58()
    {
        // 1. ServiceLookup.DescribeProcess 与 BuiltinDns.DescribePort53ConflictOrNull 识别 svchost (SharedAccess / icssvc)、普通进程与未知服务。
        {
            var running = ServiceLookup.RunningServicesByPid();
            var (svchostLabel, svchostHotspot) = ServiceLookup.DescribeProcess(
                4640,
                null,
                _ => "svchost.exe",
                _ => ["SharedAccess"]);
            var (icssvcLabel, icssvcHotspot) = ServiceLookup.DescribeProcess(
                4641,
                @"C:\Windows\System32\svchost.exe",
                _ => null,
                _ => ["icssvc"]);
            var (meslLabel, meslHotspot) = ServiceLookup.DescribeProcess(
                888,
                @"C:\Program Files\Mesl\mesl_lite.exe");
            var (unknownLabel, unknownHotspot) = ServiceLookup.DescribeProcess(
                9999,
                null,
                _ => null,
                _ => Array.Empty<string>());

            var endpoints = new[]
            {
                new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Udp, new IPEndPoint(IPAddress.Any, 53), 4640, 0, null)
            };
            var hotspotMsg = BuiltinDns.DescribePort53ConflictOrNull(
                null,
                endpoints,
                null,
                pid => pid == 4640 ? ["SharedAccess"] : Array.Empty<string>(),
                pid => pid == 4640 ? "svchost.exe" : null);

            Check("W58 ServiceLookup identifies svchost SharedAccess/icssvc, normal process and unknown PID",
                running is not null
                && svchostLabel == "svchost.exe (SharedAccess)" && svchostHotspot
                && icssvcLabel == "svchost.exe (icssvc)" && icssvcHotspot
                && meslLabel == "mesl_lite.exe" && !meslHotspot
                && unknownLabel == "PID 9999" && !unknownHotspot
                && hotspotMsg is not null
                && hotspotMsg.Contains("移动热点", StringComparison.Ordinal)
                && hotspotMsg.Contains("svchost.exe (SharedAccess)", StringComparison.Ordinal)
                && hotspotMsg.Contains("[dns-candidates-exhausted]", StringComparison.Ordinal));
        }

        // 2. BuiltinDns.DescribePort53SummaryForHelp 在有/无冲突时返回纯净摘要且不含任何 IPv4 字面量。
        {
            var emptySummary = BuiltinDns.DescribePort53SummaryForHelp(Array.Empty<OwnedEndpoint>());
            var conflictEndpoints = new[]
            {
                new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Udp, new IPEndPoint(IPAddress.Any, 53), 4640, 0, null),
                new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Tcp, new IPEndPoint(IPAddress.Any, 53), 4640, 0, null)
            };
            var summary = BuiltinDns.DescribePort53SummaryForHelp(
                conflictEndpoints,
                pid => pid == 4640 ? ["SharedAccess"] : Array.Empty<string>(),
                pid => pid == 4640 ? "svchost.exe" : null);
            Check("W58 DescribePort53SummaryForHelp formats clean conflict summary without IPs",
                emptySummary == "无"
                && summary == "svchost.exe (SharedAccess)"
                && !Regex.IsMatch(summary, @"(?:\d{1,3}\.){3}\d{1,3}"));
        }

        // 3. BuiltinTransaction.RecoverLocked 直接透传 dns-candidates-exhausted，并在其他启动失败时附带底层原因，同时保留安全门禁。
        {
            var f = new TransactionFixture();
            var txId = Guid.NewGuid().ToString("N");
            var targets = new[] { f.Config.Path, f.Paths.Subscription, f.Paths.EncryptedSubscription, f.Paths.Config, f.Paths.LastGood, f.Paths.Exe, f.Paths.State, Path.Combine(f.Data, "core", "good-generation.json") };
            for (var i = 0; i < targets.Length; i++)
                if (f.Files.Exists(targets[i]))
                    f.Files.Write(Path.Combine(f.Data, "core", "transactions", txId, i + ".snapshot"), f.Files.Read(targets[i]));
            f.Files.Write(f.Paths.Transaction, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { Id = txId, Phase = "Applied", Present = targets.Select(f.Files.Exists).ToArray() })));
            f.Config.ProtectionIncomplete = false;

            const string port53Msg = "本机 DNS 端口 53 被 Windows 移动热点 / 网络共享服务（svchost.exe (SharedAccess)）占用 [dns-candidates-exhausted]";
            var tx53 = new BuiltinTransaction(f.Files, f.Runtime, f.Data,
                _ => HostResult.Failure("dns-candidates-exhausted", port53Msg),
                _ => HostResult.Success(),
                () => f.Source, () => new FinalizeScope(), () => new FinalizeScope());
            var res53 = tx53.Recover(f.Config);

            var f2 = new TransactionFixture();
            for (var i = 0; i < targets.Length; i++)
            {
                var altTargets = new[] { f2.Config.Path, f2.Paths.Subscription, f2.Paths.EncryptedSubscription, f2.Paths.Config, f2.Paths.LastGood, f2.Paths.Exe, f2.Paths.State, Path.Combine(f2.Data, "core", "good-generation.json") };
                if (f2.Files.Exists(altTargets[i]))
                    f2.Files.Write(Path.Combine(f2.Data, "core", "transactions", txId, i + ".snapshot"), f2.Files.Read(altTargets[i]));
            }
            f2.Files.Write(f2.Paths.Transaction, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { Id = txId, Phase = "Applied", Present = targets.Select(t => f2.Files.Exists(t.Replace(f.Data, f2.Data, StringComparison.OrdinalIgnoreCase))).ToArray() })));
            f2.Config.ProtectionIncomplete = false;
            const string readyReason = "自带内核在等待期内未就绪（卡在：listener-port）[ready]";
            var txReady = new BuiltinTransaction(f2.Files, f2.Runtime, f2.Data,
                _ => HostResult.Failure("ready", readyReason),
                _ => HostResult.Success(),
                () => f2.Source, () => new FinalizeScope(), () => new FinalizeScope());
            var resReady = txReady.Recover(f2.Config);

            Check("W58 BuiltinTransaction.Recover propagates dns-candidates-exhausted and inner ready failure details",
                !res53.Ok && res53.Code == "dns-candidates-exhausted" && res53.Detail == port53Msg && f.Config.ProtectionIncomplete
                && !resReady.Ok && resReady.Code == "recovery" && resReady.Detail.Contains(readyReason, StringComparison.Ordinal) && f2.Config.ProtectionIncomplete);
        }

        // 4. Remediation.For 在 builtin 模式下当 PF-01 阻断且 PF-28 为运行结构不符时返回 StartClash，Verge 模式与手改仍返回 RollbackScript。
        {
            var builtinCfg = Bootstrap.CreateBuiltinDraft("");
            var pf01Fail = new CheckResult { Id = "PF-01", Title = "控制器", Status = CheckStatus.Fail, Detail = "无法连接控制器" };
            var pf01Pass = new CheckResult { Id = "PF-01", Title = "控制器", Status = CheckStatus.Pass, Detail = "ok" };
            var pf28RuntimeMismatch = new CheckResult { Id = "PF-28", Title = "受管配置", Status = CheckStatus.Fail, Detail = "内核身份或运行结构与受管配置不符" };
            var pf28Tampered = new CheckResult { Id = "PF-28", Title = "受管配置", Status = CheckStatus.Fail, Detail = "受管配置缺失、手改或来源不明" };

            var withCoreDown = new PreflightOutcome([pf01Fail, pf28RuntimeMismatch], [], null, null);
            var withCoreUp = new PreflightOutcome([pf01Pass, pf28RuntimeMismatch], [], "1.19", null);
            var fixesDown = Remediation.For(pf28RuntimeMismatch, builtinCfg, withCoreDown);
            var fixesUp = Remediation.For(pf28RuntimeMismatch, builtinCfg, withCoreUp);
            var fixesTampered = Remediation.For(pf28Tampered, builtinCfg, withCoreDown);

            var vergeCfg = Config();
            vergeCfg.Clash.Mode = "verge";
            var vergePf28 = Preflight.EvaluateScript(ScriptState.Current, true, true, true);
            var vergeFixes = Remediation.For(vergePf28, vergeCfg, new PreflightOutcome([pf01Fail, vergePf28], [], null, null));

            Check("W58 PF-28 maps to StartClash when builtin core is down and preserves RollbackScript otherwise",
                fixesDown.Single().Kind == RemedyKind.StartClash
                && fixesUp.Single().Kind == RemedyKind.RollbackScript
                && fixesTampered.Single().Kind == RemedyKind.RollbackScript
                && vergeFixes.Single().Kind == RemedyKind.RollbackScript);
        }

        // 5. Remediation.WithClient 捕获 InvalidOperationException 返回友好中文提示而非暴露异常名。
        {
            var builtinCfg = Bootstrap.CreateBuiltinDraft("");
            var builtinErr = Remediation.WithClient(builtinCfg, _ => new RemedyResult(true, "unexpected"),
                _ => throw new InvalidOperationException("内核身份未通过校验"));
            var vergeCfg = Config();
            vergeCfg.Clash.Mode = "verge";
            var vergeErr = Remediation.WithClient(vergeCfg, _ => new RemedyResult(true, "unexpected"),
                _ => throw new InvalidOperationException("控制器不可用"));
            Check("W58 Remediation.WithClient translates InvalidOperationException to plain guidance",
                !builtinErr.Ok && builtinErr.Detail.Contains("自带内核未运行", StringComparison.Ordinal)
                && !builtinErr.Detail.Contains("InvalidOperationException", StringComparison.Ordinal)
                && !vergeErr.Ok && vergeErr.Detail.Contains("控制器无响应", StringComparison.Ordinal));
        }

        // 6. BuiltinDns.Validate 无身份时返回非空 Detail，且 LaunchFlow.NextStepFor 对 SharedAccess 与自带内核未运行提供精准提示。
        {
            var builtinCfg = Bootstrap.CreateBuiltinDraft("");
            var dnsNoId = BuiltinDns.Validate(builtinCfg, IPAddress.Loopback, false, _ => null);
            var pf17Hotspot = new CheckResult
            {
                Id = "PF-17",
                Title = "受保护域名实际解析路径",
                Status = CheckStatus.Fail,
                Detail = "本机 DNS 端口 53 被 Windows 移动热点 / 网络共享服务（svchost.exe (SharedAccess)）占用"
            };
            var pf17NoCore = new CheckResult
            {
                Id = "PF-17",
                Title = "受保护域名实际解析路径",
                Status = CheckStatus.Fail,
                Detail = dnsNoId.Detail
            };
            var stepHotspot = LaunchFlow.NextStepFor(pf17Hotspot, true);
            var stepNoCore = LaunchFlow.NextStepFor(pf17NoCore, true);
            Check("W58 BuiltinDns.Validate populates Detail and LaunchFlow gives targeted PF-17 next steps",
                !dnsNoId.Ok && dnsNoId.Code == "dns-identity" && !string.IsNullOrWhiteSpace(dnsNoId.Detail)
                && stepHotspot.Contains("移动热点", StringComparison.Ordinal) && stepHotspot.Contains("SharedAccess", StringComparison.Ordinal)
                && stepNoCore.Contains("自带内核启动失败原因", StringComparison.Ordinal));
        }

        // 7. Preflight builtin 模式标题与 IsolationText RT-09 builtin 分支。
        {
            var emptyFacts = JsonDocument.Parse("{}").RootElement;
            var builtinCfg = Bootstrap.CreateBuiltinDraft("");
            builtinCfg.ProtectedApps.Clear();
            builtinCfg.Mihomo.RuntimeConfigPath = null;
            builtinCfg.Dns.MihomoDnsListen = "invalid";
            builtinCfg.Dns.ClaudeDomains.Clear();
            builtinCfg.Dns.AdditionalBlockedDomains.Clear();
            builtinCfg.Dns.BlockedCidrs.Clear();
            builtinCfg.Dns.AdditionalBlockedCidrs.Clear();
            var results = Preflight.Run(new PreflightContext { Config = builtinCfg, Facts = emptyFacts });
            var pf22 = results.Single(r => r.Id == "PF-22");
            var pf26 = results.Single(r => r.Id == "PF-26");

            var rt09Builtin = IsolationText.Reason("RT-09", null, builtin: true);
            var rt09Verge = IsolationText.Reason("RT-09");
            Check("W58 Preflight PF-22/PF-26 and IsolationText RT-09 distinguish builtin mode cleanly",
                pf22.Title == "自带内核处于规则模式"
                && pf26.Title == "探测通道关闭、工具入口就绪"
                && rt09Builtin == "自带内核停止响应了"
                && rt09Verge == "代理软件（Clash）停止响应了");
        }

        // 8. MainViewBuilder.BuildView 置顶展示 BuiltinStartError 并保留 100 行日志上限。
        {
            var pf01 = new CheckResult { Id = "PF-01", Title = "控制器", Status = CheckStatus.Fail, Detail = "无法连接控制器" };
            var outcome = new PreflightOutcome([pf01], [], null, null);
            var snap = new SessionSnapshot(
                GuardState.Quarantined,
                outcome,
                false,
                new("line"),
                false,
                null,
                Enumerable.Range(1, 120).Select(i => "line-" + i).ToArray(),
                [],
                "direct",
                7903,
                true,
                false,
                false,
                CanRepair: true,
                BuiltinStartError: "本机 DNS 端口 53 被 Windows 移动热点占用 [dns-candidates-exhausted]");
            var view = MainViewBuilder.BuildView(snap, "1.1.6");
            Check("W58 MainViewBuilder prepends BuiltinStartError issue and keeps 100 log lines",
                view.Issues.Count == 2
                && view.Issues[0].Id == "builtin-core"
                && view.Issues[0].Title == "自带内核未能启动"
                && view.Issues[0].Detail.Contains("移动热点", StringComparison.Ordinal)
                && view.Log.Count == 100 && view.Log[0] == "line-21" && view.Log[^1] == "line-120");
        }

        // 9. HelpInfo.Build 在 builtin 模式下包含诊断字段且不含非 127.0.0.1 的 IPv4 字面量。
        {
            var prev = CoreHost.LastStartFailure;
            try
            {
                CoreHost.LastStartFailure = HostResult.Failure(
                    "dns-candidates-exhausted",
                    "本机 DNS 端口 53 被 Windows 移动热点（svchost.exe (SharedAccess) 198.51.100.7）占用 [dns-candidates-exhausted]");
                var builtinCfg = Bootstrap.CreateBuiltinDraft("");
                var help = HelpInfo.Build(builtinCfg, null, null, snapshot: new("15", "7", new DateTime(2026, 12, 1, 13, 30, 0)));
                Check("W58 HelpInfo includes port 53, transaction and last failure diagnostics without leaking IPs",
                    help.Contains("端口 53 冲突:", StringComparison.Ordinal)
                    && help.Contains("待恢复事务:", StringComparison.Ordinal)
                    && help.Contains("最近内核启动失败:", StringComparison.Ordinal)
                    && help.Contains("dns-candidates-exhausted", StringComparison.Ordinal)
                    && !Regex.IsMatch(help, @"(?<![\d.])(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"));
            }
            finally
            {
                CoreHost.LastStartFailure = prev;
            }
        }

        // 10. 源码结构回归检查：一键修复熔断、FailoverIfPinnedDown 无核跳过、前端日志上限 100。
        {
            var repo = RepoRoot();
            var ops = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "GuardSession.Operations.cs"), Encoding.UTF8);
            var session = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "GuardSession.cs"), Encoding.UTF8);
            var controller = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Core", "Monitor", "GuardController.cs"), Encoding.UTF8);
            var mainJs = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "webui", "assets", "js", "main.js"), Encoding.UTF8);
            Check("W58 GuardSession.Operations aborts on builtin start failure, FailoverIfPinnedDown skips missing identity, main.js MAX_LOG_LINES is 100",
                ops.Contains("一键修复已中止：自带内核未能启动", StringComparison.Ordinal)
                && ops.Contains("step.Stage is RepairStage.Quick or RepairStage.Switch or RepairStage.Admin", StringComparison.Ordinal)
                && ops.Contains("RemedyKind.RollbackScript", StringComparison.Ordinal)
                && session.Contains("_logs.TakeLast(100)", StringComparison.Ordinal)
                && session.Contains("BuiltinStartError:", StringComparison.Ordinal)
                && controller.Contains("_config.Clash.Mode == \"builtin\" && Clash.CoreHost.ReadIdentity(_config) is null", StringComparison.Ordinal)
                && mainJs.Contains("var MAX_LOG_LINES = 100;", StringComparison.Ordinal));
        }
    }
}
