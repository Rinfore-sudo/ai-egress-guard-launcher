using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class TimeoutCaptureTransport : IMihomoTransport
    {
        public string Description => "capture";
        public TimeSpan? LastTimeout { get; private set; }
        public MihomoResponse Send(string method, string path, string? jsonBody = null) => Send(method, path, jsonBody, null);
        public MihomoResponse Send(string method, string path, string? jsonBody, TimeSpan? readTimeoutOverride)
        {
            LastTimeout = readTimeoutOverride;
            var body = path.Contains("/group/", StringComparison.Ordinal) ? "{\"n1\":123}" : "{\"delay\":88}";
            return new MihomoResponse(200, body, new Dictionary<string, string>());
        }
        public void Dispose() { }
    }

    // W54 批次 1：12 条 P0 + 4 条关键 P1 专项回归测试。
    private static void TestW54()
    {
        // 1. P0-4：ConfirmReply 豁免 stale_generation，普通命令仍严格校验 generation。
        var confirmJson = UiJson.Serialize(new UiCommand(UiProtocol.Version, "req-c1", 1, UiCommandKind.ConfirmReply,
            new Dictionary<string, string> { ["id"] = "c-abcdef012345", ["ok"] = "true" }));
        var recheckJson = UiJson.Serialize(new UiCommand(UiProtocol.Version, "req-r1", 1, UiCommandKind.Recheck, new Dictionary<string, string>()));
        var cRes = WebUiPolicy.ParseCommand(confirmJson, UiProtocol.Origin, currentGeneration: 99);
        var rRes = WebUiPolicy.ParseCommand(recheckJson, UiProtocol.Origin, currentGeneration: 99);
        Check("w54 ConfirmReply bypasses stale_generation while other commands stay guarded",
            cRes.Ok && cRes.Command?.Kind == UiCommandKind.ConfirmReply
            && !rRes.Ok && rRes.ReasonCode == "stale_generation");

        // 2. P0-5 / P0-6 / P0-8：UI 生命周期、关机放行与 WebView2 崩溃销毁回归检查。
        var repo = RepoRoot();
        var mainWebForm = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "MainWebForm.cs"), Encoding.UTF8);
        var setupWizard = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "SetupWizardForm.cs"), Encoding.UTF8);
        var nodeResel = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "NodeReselectionForm.cs"), Encoding.UTF8);
        var wizardWeb = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Launcher", "WizardWebForm.cs"), Encoding.UTF8);
        Check("w54 forms allow WindowsShutDown, wake hidden confirm and dispose crashed WebView2",
            mainWebForm.Contains("confirm.Cancel();", StringComparison.Ordinal)
            && mainWebForm.Contains("ShowFromTray()", StringComparison.Ordinal)
            && mainWebForm.Contains("webView = null;", StringComparison.Ordinal)
            && setupWizard.Contains("CloseReason.WindowsShutDown", StringComparison.Ordinal)
            && nodeResel.Contains("CloseReason.WindowsShutDown", StringComparison.Ordinal)
            && wizardWeb.Contains("webView = null;", StringComparison.Ordinal));

        // 3. P0-9：PowerShell 防火墙回退脚本的 Normalize-Remote 能把 CIDR 与子网掩码归一化为一致格式。
        var fwBackend = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Core", "Policy", "FirewallBackend.cs"), Encoding.UTF8);
        var normStart = fwBackend.IndexOf("function Normalize-Remote", StringComparison.Ordinal);
        var normEnd = fwBackend.IndexOf("$gen = $spec.gen", normStart, StringComparison.Ordinal);
        var normFn = normStart >= 0 && normEnd > normStart ? fwBackend[normStart..normEnd] : "";
        var psCheck = Aeg.Core.Win.ShellRunner.RunPowerShell(normFn + "\n" +
            "$a = Normalize-Remote '160.79.104.0/23'\n" +
            "$b = Normalize-Remote '160.79.104.0/255.255.254.0'\n" +
            "$c = Normalize-Remote '153.61.224.0/22'\n" +
            "$d = Normalize-Remote '153.61.224.0/255.255.252.0'\n" +
            "if ($a -eq $b -and $c -eq $d -and $a -eq '160.79.104.0/255.255.254.0') { 'MATCH' } else { \"$a|$b|$c|$d\" }", null, 15000);
        Check("w54 PowerShell firewall Normalize-Remote aligns IPv4 CIDR and subnet mask",
            psCheck.ExitCode == 0 && psCheck.StdOut.Trim() == "MATCH");

        // 4. P0-10：卸载快捷方式删除清单必须保留「Aegis 恢复网络.lnk」。
        var delPaths = ShortcutManager.PathsForUninstallDelete(@"C:\d", @"C:\p");
        Check("w54 uninstall shortcut deletion preserves Aegis recovery shortcut",
            !delPaths.Any(p => p.EndsWith(Recovery.ShortcutName, StringComparison.OrdinalIgnoreCase))
            && ShortcutManager.ManagedPaths(@"C:\d", @"C:\p").Any(p => p.EndsWith(Recovery.ShortcutName, StringComparison.OrdinalIgnoreCase)));

        // 5. P0-11：恢复网络脚本纯 ASCII、具 COM 与注册表回退、不静默谎报、且透传原用户目录参数。
        Check("w54 recovery script stays ASCII with COM/registry fallback and user dir passthrough",
            Recovery.Script.All(ch => ch < 128)
            && Recovery.Script.Contains("HNetCfg.FwPolicy2", StringComparison.Ordinal)
            && Recovery.Script.Contains("DnsPolicyConfig", StringComparison.Ordinal)
            && Recovery.Script.Contains("param([string]$UserLocalAppData", StringComparison.Ordinal)
            && Recovery.Script.Contains("$fwQueryOk", StringComparison.Ordinal)
            && Recovery.Command.Contains("AEG_USER_LOCALAPPDATA", StringComparison.Ordinal)
            && Recovery.Command.Contains("AEG_USER_PROFILE", StringComparison.Ordinal));

        // 6. P0-12：SubscriptionFiles.SecureDataRoot 保留 Administrators 与 SYSTEM 权限，而 SecureDirectory 仅留当前用户。
        var aclDir = Path.Combine(Path.GetTempPath(), "aeg-w54-acl-" + Guid.NewGuid().ToString("N"));
        try
        {
            new SubscriptionFiles().SecureDataRoot(aclDir);
            var rules = new DirectoryInfo(aclDir).GetAccessControl().GetAccessRules(true, false, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>().ToList();
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var sysSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var meSid = WindowsIdentity.GetCurrent().User!;
            Check("w54 SecureDataRoot keeps current user, Administrators and SYSTEM access",
                rules.Any(r => r.IdentityReference.Equals(meSid))
                && rules.Any(r => r.IdentityReference.Equals(adminSid))
                && rules.Any(r => r.IdentityReference.Equals(sysSid)));
        }
        finally { try { if (Directory.Exists(aclDir)) Directory.Delete(aclDir, true); } catch { } }

        // 7. P1-1：MihomoClient 测速请求覆写长读超时，避免被 builtin 2 秒管道超时截断。
        var cap = new TimeoutCaptureTransport();
        using (var client = new MihomoClient(cap))
        {
            var d1 = client.TestNodeDelay("n1", 4000);
            var t1 = cap.LastTimeout;
            var d2 = client.TestGroupDelay("g1", 5000);
            var t2 = cap.LastTimeout;
            Check("w54 MihomoClient delay probes pass readTimeoutOverride > 2s",
                d1 == 88 && t1 >= TimeSpan.FromSeconds(7)
                && d2.GetValueOrDefault("n1") == 123 && t2 >= TimeSpan.FromSeconds(8));
        }

        // 8. P1-3：LightScript 输出 firewallReadOk/nrptReadOk，MonitorRunner 对查询失败降级不误隔离。
        var monitorCode = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Core", "Monitor", "MonitorRunner.cs"), Encoding.UTF8);
        var factsCode = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Core", "Win", "WindowsFacts.cs"), Encoding.UTF8);
        Check("w54 LightScript reports firewallReadOk/nrptReadOk and MonitorRunner avoids false isolation",
            factsCode.Contains("$facts.firewallReadOk", StringComparison.Ordinal)
            && factsCode.Contains("$facts.nrptReadOk", StringComparison.Ordinal)
            && factsCode.Contains("using var result = ShellRunner.RunPowerShellJson", StringComparison.Ordinal)
            && monitorCode.Contains("\"firewallReadOk\"", StringComparison.Ordinal)
            && monitorCode.Contains("\"nrptReadOk\"", StringComparison.Ordinal));

        // 9. P1-12：CanClearProtectionIncomplete 正确豁免带 leak:true 的 PF-27/PF-11 与 PF-19，但严守系统保护核心项。
        static CheckResult Mk(string id, CheckStatus status, string detail = "", bool leak = false)
            => new() { Id = id, Title = id, Status = status, Detail = detail, Leak = leak };
        var clientOnlyIssues = new PreflightOutcome(new[]
        {
            Mk("PF-01", CheckStatus.Pass),
            Mk("PF-02", CheckStatus.Pass),
            Mk("PF-10", CheckStatus.Pass),
            Mk("PF-11", CheckStatus.Fail, "出口地区不符", leak: true),
            Mk("PF-16", CheckStatus.Pass),
            Mk("PF-17", CheckStatus.Pass),
            Mk("PF-19", CheckStatus.Fail, "npm 版 Claude Code"),
            Mk("PF-27", CheckStatus.Fail, "settings.json 损坏", leak: true)
        }, new(), "1.19", null);
        Check("w54 CanClearProtectionIncomplete allows clearing despite PF-11/PF-19/PF-27 failures",
            PreflightRunner.CanClearProtectionIncomplete(clientOnlyIssues, out var b0) && b0.Count == 0);

        // 10. P0-2 / P0-3：GuardController.Reset 先停监控再取锁、带 protectionRecovery:false 并清除 Verge 隔离标记。
        var controllerCode = File.ReadAllText(Path.Combine(repo, "src", "Aeg.Core", "Monitor", "GuardController.cs"), Encoding.UTF8);
        var resetIdx = controllerCode.IndexOf("public bool Reset()", StringComparison.Ordinal);
        var resetBody = resetIdx >= 0 ? controllerCode[resetIdx..Math.Min(controllerCode.Length, resetIdx + 2400)] : "";
        Check("w54 GuardController.Reset stops monitoring before ChangeLock and clears Verge quarantine",
            resetBody.IndexOf("StopMonitoring();", StringComparison.Ordinal) > 0
            && resetBody.IndexOf("StopMonitoring();", StringComparison.Ordinal) < resetBody.IndexOf("ChangeLock.TryEnter", StringComparison.Ordinal)
            && resetBody.Contains("protectionRecovery: false", StringComparison.Ordinal)
            && resetBody.LastIndexOf("SetQuarantined(_config, !passed)", StringComparison.Ordinal) > resetBody.IndexOf("return passed;", StringComparison.Ordinal));
    }
}
