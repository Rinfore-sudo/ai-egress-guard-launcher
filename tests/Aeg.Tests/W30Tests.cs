using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Aeg.Core;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    private static CheckResult W30Result(string id, bool pass, string detail = "fixture")
        => new() { Id = id, Title = id, Status = pass ? CheckStatus.Pass : CheckStatus.Fail, Detail = detail };

    private static void TestW30()
    {
        foreach (var repairOk in new[] { true, false })
        {
            using var f = new AccountFixture();
            var config = Config(); config.Clash.Mode = "builtin";
            using var controller = new GuardController(config, new AuditLog(Path.Combine(f.DirectoryPath, "audit")));
            controller.ProtectionIsolationOverride = _ => { };
            controller.OnProtectionRemoved(new("fixture", 0, 0));
            var installer = Path.Combine(f.DirectoryPath, "installer.exe");
            File.WriteAllText(installer, "fixture");
            var browserDir = Path.Combine(f.DirectoryPath, "firefox");
            var installed = false;
            var armed = false;
            var uac = 0;
            var calls = new List<string>();
            var messages = new List<string>();
            PreflightOutcome Current()
            {
                calls.Add("check");
                return new([W30Result("PF-10", installed && armed, installed ? "coverage" : BrowserRepair.MissingDetail),
                    W30Result("PF-16", armed), W30Result("PF-17", armed)], [], null, null);
            }
            var outcome = LaunchFlow.RepairAsync(config, () => Task.FromResult<PreflightOutcome?>(Current()),
                () => Task.FromResult(false), step =>
                {
                    var kind = step.Fixes.Single().Kind;
                    calls.Add(kind.ToString());
                    if (kind == RemedyKind.InstallBrowser)
                    {
                        var result = BrowserRepair.Run(repairOk ? installer : installer + ".missing", browserDir, 7901, false,
                            _ => (true, "fixture"), _ =>
                            {
                                Directory.CreateDirectory(browserDir);
                                File.Copy(typeof(GuardConfig).Assembly.Location, Path.Combine(browserDir, "firefox.exe"));
                            });
                        messages.Add(Remediation.FromInstall(result).Detail);
                        installed = result.Ok;
                        if (result.Ok)
                            Check("w30 repaired browser reports actual file version", result.Version == FileVersionInfo.GetVersionInfo(Path.Combine(browserDir, "firefox.exe")).ProductVersion
                                && !string.IsNullOrWhiteSpace(result.Version) && messages.Last().Contains("版本 " + result.Version));
                        return Task.FromResult(new RepairAttempt([kind], Stop: !result.Ok));
                    }
                    if (kind != RemedyKind.ArmPolicy || !installed) throw new InvalidOperationException("Browser must precede protect");
                    uac++; armed = true;
                    return Task.FromResult(new RepairAttempt());
                }, () => false, messages.Add).GetAwaiter().GetResult();
            if (repairOk)
            {
                var recovered = controller.RecoverProtection(outcome, () => { calls.Add("release"); return true; }, Current);
                Check("w30 one click repairs browser then protects with one UAC rechecks and releases isolation", recovered
                    && uac == 1 && outcome is { BlocksLaunch: false } && !controller.ProtectionRemoved && controller.State == GuardState.Ready
                    && calls.SequenceEqual(["check", "InstallBrowser", "check", "ArmPolicy", "check", "release", "check"]));
            }
            else
                Check("w30 browser repair failure stops before UAC retains isolation and reports", uac == 0
                    && !installed && controller.ProtectionRemoved && controller.State == GuardState.Quarantined
                    && outcome is { BlocksLaunch: true } && calls.SequenceEqual(["check", "InstallBrowser"])
                    && messages.Single().Contains("离线安装器缺失"));
        }
        Check("w30 unreadable browser version omits parentheses and question mark",
            !Remediation.FromInstall(new(true, "专用浏览器已修复")).Detail.Contains('（')
            && !Remediation.FromInstall(new(true, "专用浏览器已修复", " ")).Detail.Contains('?'));

        var failed = new PreflightOutcome([W30Result("PF-10", false), W30Result("PF-16", false)], [], null, null);
        var prompts = 0;
        LaunchFlow.RepairAsync(Config(), () => Task.FromResult<PreflightOutcome?>(failed), () => Task.FromResult(false),
            _ => { prompts++; return Task.FromResult(new RepairAttempt()); }, () => false, _ => { }).GetAwaiter().GetResult();
        Check("w30 persistently missing policy never repeats UAC within a click", prompts == 1);
        Check("w30 browser prerequisite keeps unattended root repairs first",
            LaunchFlow.Next([Remediation.StartClash, Remediation.InstallBrowser, Remediation.Arm], false).Stage == RepairStage.Root);
        foreach (var repairable in new[] { true, false })
        {
            var snapshot = new SessionSnapshot(GuardState.Quarantined, failed, true, new("line"), false, null, [], [], "direct", 7903,
                true, true, true, CanRepair: repairable, ProtectionRemoved: true, DesktopUpdate: new("fixture", "fixture", "fixture"));
            var view = MainViewBuilder.BuildView(snapshot, "w30");
            var expected = ProtectionWatch.RemovalText(repairable);
            Check("w30 removed guidance covers card status and all entries " + repairable,
                snapshot.StatusText == expected && view.Title == expected && view.Detail == expected
                && view.Entries.All(e => e.Reason == expected && !e.Ready)
                && (repairable ? expected.Contains("一键修复") : expected == ProtectionWatch.RemovedText));
            Check("w30 PF-10 PF-16 help-info guidance only when not repairable " + repairable,
                view.Issues.All(i => repairable ? i.Detail == "点「一键修复」（会弹出一次 Windows 确认，请点「是」）" && !i.Detail.Contains("复制求助信息") : i.Detail.Contains("复制求助信息")));
        }

        foreach (var mode in new[] { "builtin", "verge" })
        {
            var plan = Uninstaller.Plan(new(null, ScriptState.Missing, null, []), mode);
            var ids = plan.Steps.Select(s => s.Id).ToList();
            Check("w31 uninstall disarm runs before timezone so one elevation covers both and wording does not promise one prompt " + mode,
                ids.IndexOf("disarm") >= 0 && ids.IndexOf("disarm") + 1 == ids.IndexOf("timezone")
                && !plan.Steps.Single(s => s.Id == "disarm").Description.Contains("一次")
                && plan.Steps.Single(s => s.Id == "disarm").Administrator);
        }

        foreach (var scenario in new[] { "stopped", "process", "port", "pipe" })
        {
            using var f = new AccountFixture();
            var data = Path.Combine(f.DirectoryPath, "data");
            Directory.CreateDirectory(Path.Combine(data, "core"));
            var exe = BuiltinPaths.For(data).Exe;
            File.WriteAllText(exe, "owned core");
            BuiltinInstallManifest.Write(data, "fixture", new string('a', 64));
            var plan = Uninstaller.Plan(new(null, ScriptState.Missing, null, [], BuiltinManifest: BuiltinInstallManifest.Read(data)), "builtin");
            var config = Config(); config.Clash.Mode = "builtin";
            var checks = 0;
            var executor = new UninstallExecutor(config, plan, data, f.DirectoryPath, "unused", _ => throw new Exception("No deferred deletion"))
            {
                ConfirmCoreStoppedOverride = () =>
                {
                    checks++;
                    return CoreHost.NoUninstallCore(config, data, scenario == "process" ? [exe] : [],
                        scenario == "port" ? [new(AddressFamily.InterNetwork, ProtocolType.Tcp, new(IPAddress.Loopback, config.Mihomo.ProtectedListener.Port), 1, 0, null)] : [], scenario == "pipe");
                }
            };
            var timer = Stopwatch.StartNew();
            var result = executor.Execute(plan.Steps.Single(s => s.Id == "core-files"));
            timer.Stop();
            Check("w30 core-files snapshot check has no long wait and retains running core " + scenario,
                timer.Elapsed < TimeSpan.FromSeconds(5) && checks == 1
                && (scenario == "stopped" ? result.Status == UninstallStatus.Success && !File.Exists(exe)
                    : result.Status == UninstallStatus.Failed && File.Exists(exe) && Directory.Exists(f.Store.Root)));
        }
        using (var tcp = new TcpListener(IPAddress.Loopback, 0))
        using (var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
        {
            tcp.Start();
            var listeners = TcpOwners.ReadListeners(resolveIdentity: false);
            Check("w30 uninstall listener snapshot keeps TCP UDP ports without per-connection module queries",
                listeners.Any(l => l.Protocol == ProtocolType.Tcp && l.Local.Port == ((IPEndPoint)tcp.LocalEndpoint).Port)
                && listeners.Any(l => l.Protocol == ProtocolType.Udp && l.Local.Port == ((IPEndPoint)udp.Client.LocalEndPoint!).Port)
                && listeners.All(l => l.ProcessPath is null && l.StartTimeUtcTicks == 0));
            using var process = Process.GetCurrentProcess();
            Check("w30 uninstall process image query preserves path detection", string.Equals(TcpOwners.ImagePath(process), Environment.ProcessPath, StringComparison.OrdinalIgnoreCase));
        }
        using (var f = new AccountFixture())
        {
            var plan = Uninstaller.Plan(new(null, ScriptState.Missing, null, []), "builtin");
            for (var run = 0; run < 2; run++)
            {
                var updates = new List<UninstallProgress>();
                var result = Uninstaller.Execute(plan, new FakeUninstall(), f.DirectoryPath, progress: updates.Add);
                Check("w30 uninstall first run and rerun emit fresh running and completed snapshots " + run,
                    updates.First() is { CurrentStep: "preflight", Completed.Count: 0 }
                    && updates.Where(p => p.CurrentStep is not null).Select(p => p.CurrentStep).SequenceEqual(plan.Steps.Select(s => s.Id))
                    && updates.Any(p => p.CurrentStep == "core-files" && p.Completed.Any(s => s.Id == "shortcuts"))
                    && updates.Last().Completed.SequenceEqual(result.Steps));
            }
            var config = Path.Combine(f.DirectoryPath, "guard.config.json");
            Check("w30 fresh setup completion button", InstallRules.CompletionButtonText([config]) == "打开并开始设置");
            File.WriteAllText(config, "fixture");
            Check("w30 retained config setup completion button", InstallRules.CompletionButtonText([config]) == "打开 Aegis"
                && InstallRules.ConfigCandidates(f.DirectoryPath).Contains(config));
        }
    }
}
