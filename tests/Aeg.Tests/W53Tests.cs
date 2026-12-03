using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    // W53：修复重启电脑时 aeg.exe 0xC0000142 弹窗，以及自带内核模式下 6 项红字永久修复不好的死锁问题。
    private static void TestW53()
    {
        // 1. 系统关机标记检测与看门狗在关机态下安全退出（不触发崩溃隔离）。
        var leaseFile = Path.Combine(Path.GetTempPath(), "aeg-w53-lease-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var cfg = Bootstrap.CreateBuiltinDraft(Path.Combine(Path.GetTempPath(), "aeg-w53-cfg-" + Guid.NewGuid().ToString("N") + ".json"));
            var lease = WatchdogLeaseStore.AcquireNew(cfg, Array.Empty<string>(), path: leaseFile);
            SystemShutdown.OverrideCheck = () => true;
            var rc = WatchdogRunner.Run(lease.LeaseId, cfg, leaseFile);
            var after = WatchdogLeaseStore.TryRead(leaseFile);
            Check("w53 watchdog exits cleanly without fallback when system is shutting down",
                rc == 0 && after is not null && after.ShutdownReason != WatchdogLeasePolicy.ReasonLauncherLostFallback
                && after.ShutdownReason != WatchdogLeasePolicy.ReasonBuiltinStopFallback);

            // 模拟看门狗循环中系统开始关机且主程序已消失：也不得写入崩溃兜底，而是按正常关机退出。
            var deadOwner = lease with
            {
                OwnerPid = 999999,
                OwnerStartTicks = 1,
                LastHeartbeatUtc = DateTimeOffset.UtcNow.AddMinutes(-5),
                GracefulExit = false,
                ShutdownReason = null
            };
            File.WriteAllText(leaseFile, JsonSerializer.Serialize(deadOwner));
            var ticks = 0;
            SystemShutdown.OverrideCheck = () => ++ticks >= 3;
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var rc2 = WatchdogRunner.Run(deadOwner.LeaseId, cfg, leaseFile, cts.Token);
            var after2 = WatchdogLeaseStore.TryRead(leaseFile);
            Check("w53 watchdog turns dead-owner into graceful shutdown when system shuts down mid-loop",
                rc2 == 0 && after2 is { GracefulExit: true, ShutdownReason: WatchdogLeasePolicy.ReasonGraceful });
        }
        finally
        {
            SystemShutdown.ResetForTests();
            try { if (File.Exists(leaseFile)) File.Delete(leaseFile); } catch { }
        }

        // 2. MainWebForm 与 MainForm 必须处理系统关机事件，不得拦截 WindowsShutDown 或在关机时继续重启 aeg.exe。
        var repo = RepoRoot();
        var mainWebForm = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "MainWebForm.cs"), Encoding.UTF8);
        var mainForm = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "MainForm.cs"), Encoding.UTF8);
        var guardSession = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "GuardSession.cs"), Encoding.UTF8);
        Check("w53 launcher forms allow WindowsShutDown and handle SessionEnding without spawning aeg.exe",
            mainWebForm.Contains("CloseReason.WindowsShutDown", StringComparison.Ordinal)
            && mainWebForm.Contains("SystemEvents.SessionEnding", StringComparison.Ordinal)
            && mainWebForm.Contains("BeginSystemShutdown()", StringComparison.Ordinal)
            && mainForm.Contains("CloseReason.WindowsShutDown", StringComparison.Ordinal)
            && mainForm.Contains("BeginSystemShutdown()", StringComparison.Ordinal)
            && guardSession.Contains("SystemShutdown.IsShuttingDown", StringComparison.Ordinal));

        // 3. HostResult.Failure 给出可读中文原因与步骤码，且 53 端口冲突能识别占用程序名（如 Mesl）。
        var dnsFail = HostResult.Failure("dns-candidates-exhausted");
        var egressFail = HostResult.Failure(CoreHost.ExitUnknown);
        var conflictEndpoints = new[]
        {
            new OwnedEndpoint(AddressFamily.InterNetwork, ProtocolType.Udp, new IPEndPoint(IPAddress.Any, 53), 888, 100, @"C:\Program Files\Mesl\mesl_lite.exe")
        };
        var conflictMsg = BuiltinDns.DescribePort53Conflicts(conflictEndpoints);
        Check("w53 host failure messages are human-readable and name port 53 conflicts",
            dnsFail.Detail.Contains("53") && dnsFail.Detail.Contains("[dns-candidates-exhausted]")
            && egressFail.Detail.Contains("固定线路") && egressFail.Detail.Contains("[egress-unknown]")
            && conflictMsg.Contains("mesl_lite.exe", StringComparison.OrdinalIgnoreCase)
            && conflictMsg.Contains("[dns-candidates-exhausted]"));

        // 4. BuiltinTransaction.Recover 在旧配置合法但固定节点断网（ExitUnknown / ExitDenied）时，
        // 切换受控闭门态完成恢复并清除 transaction.json，绝不锁死 ProtectionIncomplete=true。
        foreach (var egressCode in new[] { CoreHost.ExitUnknown, CoreHost.ExitDenied })
        {
            var f = new TransactionFixture();
            var txId = Guid.NewGuid().ToString("N");
            var targets = new[] { f.Config.Path, f.Paths.Subscription, f.Paths.EncryptedSubscription, f.Paths.Config, f.Paths.LastGood, f.Paths.Exe, f.Paths.State, Path.Combine(f.Data, "core", "good-generation.json") };
            for (var i = 0; i < targets.Length; i++)
                if (f.Files.Exists(targets[i]))
                    f.Files.Write(Path.Combine(f.Data, "core", "transactions", txId, i + ".snapshot"), f.Files.Read(targets[i]));
            f.Files.Write(f.Paths.Transaction, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { Id = txId, Phase = "Applied", Present = targets.Select(f.Files.Exists).ToArray() })));
            f.Config.ProtectionIncomplete = false;
            var startCalls = 0;
            var tx = new BuiltinTransaction(f.Files, f.Runtime, f.Data,
                _ =>
                {
                    startCalls++;
                    // 第 1 次启动在非隔离状态下因固定节点出口不可达失败；切到闭门态后第 2 次成功。
                    var quarantined = f.Files.Exists(f.Paths.State)
                        && JsonSerializer.Deserialize<CoreHost.CoreState>(f.Files.Read(f.Paths.State))?.Quarantined == true;
                    if (!quarantined) return HostResult.Failure(egressCode);
                    f.Runtime.Closed = true;
                    return HostResult.Success();
                },
                _ => HostResult.Success(),
                () => f.Source, () => new FinalizeScope(), () => new FinalizeScope());
            var recovered = tx.Recover(f.Config);
            var savedState = JsonSerializer.Deserialize<CoreHost.CoreState>(f.Files.Read(f.Paths.State));
            Check("w53 transaction recovery falls back to closed state on " + egressCode,
                recovered.Ok && startCalls == 2 && !f.Files.Exists(f.Paths.Transaction)
                && !f.Config.ProtectionIncomplete && savedState?.Quarantined == true);
        }

        // 5. PreflightRunner.CanClearProtectionIncomplete：仅节点断网/闭门态/辅助项时不阻断清零 ProtectionIncomplete，
        // 但防火墙/NRPT/DNS/内核结构或任意泄露项失败时严格拒绝清零。
        static CheckResult R(string id, CheckStatus status, string detail = "", bool leak = false)
            => new() { Id = id, Title = id, Status = status, Detail = detail, Leak = leak };

        var nodeDownOnly = new PreflightOutcome(new[]
        {
            R("PF-01", CheckStatus.Pass),
            R("PF-02", CheckStatus.Pass),
            R("PF-04", CheckStatus.Fail, Preflight.RejectedDetail),
            R("PF-10", CheckStatus.Pass),
            R("PF-11", CheckStatus.Fail, "固定节点当前连不上"),
            R("PF-16", CheckStatus.Pass),
            R("PF-17", CheckStatus.Pass),
            R("PF-27", CheckStatus.Fail, "未写入代理"),
            R("PF-28", CheckStatus.Pass)
        }, new(), "1.19", null);
        Check("w53 protectionIncomplete can clear when system protection holds despite node outage",
            PreflightRunner.CanClearProtectionIncomplete(nodeDownOnly, out var noBlockers) && noBlockers.Count == 0);

        var brokenFirewall = new PreflightOutcome(new[]
        {
            R("PF-01", CheckStatus.Pass),
            R("PF-10", CheckStatus.Fail, "防火墙覆盖缺失", leak: true),
            R("PF-16", CheckStatus.Pass),
            R("PF-17", CheckStatus.Pass)
        }, new(), "1.19", null);
        Check("w53 protectionIncomplete stays blocked when firewall or leak fails",
            !PreflightRunner.CanClearProtectionIncomplete(brokenFirewall, out var fwBlockers) && fwBlockers.Contains("PF-10"));

        var coreDown = new PreflightOutcome(new[]
        {
            R("PF-01", CheckStatus.Fail, "无法连接控制器"),
            R("PF-10", CheckStatus.Pass),
            R("PF-16", CheckStatus.Pass),
            R("PF-17", CheckStatus.Fail, "dns-identity")
        }, new(), null, "no version");
        Check("w53 protectionIncomplete stays blocked when core or dns path fails",
            !PreflightRunner.CanClearProtectionIncomplete(coreDown, out var coreBlockers)
            && coreBlockers.Contains("PF-01") && coreBlockers.Contains("PF-17"));

        var leakedRoute = new PreflightOutcome(new[]
        {
            R("PF-01", CheckStatus.Pass),
            R("PF-04", CheckStatus.Fail, "保护组含未批准的成员或选择", leak: true),
            R("PF-10", CheckStatus.Pass)
        }, new(), "1.19", null);
        Check("w53 protectionIncomplete stays blocked when PF-04 reports a real leak",
            !PreflightRunner.CanClearProtectionIncomplete(leakedRoute, out var leakBlockers) && leakBlockers.Contains("PF-04"));
    }
}
