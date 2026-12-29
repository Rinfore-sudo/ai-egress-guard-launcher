using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;
using Aeg.Core.Probe;
using Aeg.Core.Install;
using Aeg.Core.Quarantine;

namespace Aeg.Tests;

/// <summary>
/// Minimal assertion runner. No test framework packages: the suite must build on a machine that
/// has no NuGet access, and it tests pure logic only (no live system state).
/// </summary>
internal static partial class Program
{
    private static int _passed;
    private static int _failed;

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern uint SetErrorMode(uint mode);

    /// <summary>
    /// A crash in one test must not pop a Windows "application error" dialog on the user's desktop
    /// (the suite often runs from detached background scripts). Suppress the WER/GPF dialogs and
    /// report an escaped exception as a failure with a non-zero exit code instead.
    /// </summary>
    private static int Main(string[] args)
    {
        // Owned-process fixtures must start fast: answering them here avoids JIT-compiling the
        // very large MainCore (~3 s), which otherwise exceeded the 3 s validation budget.
        if (args.Length == 1 && args[0] == "--owned-exit") return 0;
        if (args.Length == 1 && args[0] == "--owned-child") { Thread.Sleep(30000); return 0; }
        // W49: configuration backups made by tests go to a temp folder, never to the real config-backup.
        GuardConfigStore.BackupDirectoryOverride = Path.Combine(Path.GetTempPath(), "aeg-test-config-backup");
        // W60: keep cross-process maintenance markers in tests isolated from %LOCALAPPDATA%\AiEgressGuard\maintenance.json.
        MaintenanceWindow.DirectoryOverride = Path.Combine(Path.GetTempPath(), "aeg-test-maintenance");
        // W62: keep Verge quarantine markers and script backups in tests isolated from %LOCALAPPDATA%\AiEgressGuard.
        ClashProvisioner.BackupDirOverride = Path.Combine(Path.GetTempPath(), "aeg-test-clash-backup");
        var testVergeQuarantineDir = Path.Combine(Path.GetTempPath(), "aeg-test-verge-quarantine-" + Environment.ProcessId);
        ClashManager.VergeQuarantineDirectoryOverride = testVergeQuarantineDir;
        if (args.Length == 2 && args[0] == "--emit-script") { File.WriteAllText(args[1], ClashProvisioner.BuildScript(Config(pipe: "pipe", port: 7901))); return 0; }
        if (args.Length == 2 && args[0] == "--emit-b8-script")
        {
            HostRoutePolicy.ToolsRoutingEnabled = true; // exercise the full B8 structure (tools is held back in production)
            var b8 = Config(pipe: "pipe", port: 7901);
            b8.Traffic.HostRoutes =
            [
                new() { Host = "cdn-tools.example", Action = "tools" },
                new() { Host = "telemetry-drop.example", Action = "reject" }
            ];
            File.WriteAllText(args[1], ClashProvisioner.BuildScript(b8));
            return 0;
        }
        if (args.Length == 2 && args[0] == "--b5-job-owner")
        {
            var owned = StartOwnedFixture(Path.GetDirectoryName(args[1])!);
            File.WriteAllText(args[1], owned.Process.Id.ToString());
            Environment.Exit(0); // Deliberately omit Dispose: kernel Job handle closes on exit.
        }
        const uint SemFailCriticalErrors = 0x0001, SemNoGpFaultErrorBox = 0x0002, SemNoOpenFileErrorBox = 0x8000;
        try { SetErrorMode(SemFailCriticalErrors | SemNoGpFaultErrorBox | SemNoOpenFileErrorBox); } catch { }
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            Console.WriteLine("  FAIL  unhandled exception on a background thread: " + e.ExceptionObject);
            Console.Out.Flush();
            Environment.Exit(3);
        };
        try { return MainCore(args); }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine("  FAIL  test run aborted by unhandled exception: " + ex);
            Console.WriteLine($"通过 {_passed}，失败 {_failed}");
            return 2;
        }
        finally
        {
            try { if (Directory.Exists(testVergeQuarantineDir)) Directory.Delete(testVergeQuarantineDir, true); } catch { }
        }
    }

    private static int MainCore(string[] args)
    {
        if (args.Length == 1 && args[0] == "--emit-code-usage")
        {
            var usage = new Aeg.Core.Usage.ClaudeCodeUsage();
            usage.Refresh(DateTimeOffset.Now, true);
            Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(usage.View("7d", DateTimeOffset.Now)));
            return 0;
        }
        if (args.Length == 1 && args[0] is "--w43a" or "--w43b" or "--w43c" or "--w43d" or "--w43e" or "--w43")
        {
            if (args[0] is "--w43a" or "--w43") TestW43A();
            if (args[0] is "--w43b" or "--w43") TestW43B();
            if (args[0] is "--w43c" or "--w43") TestW43C();
            if (args[0] is "--w43d" or "--w43") TestW43D();
            if (args[0] is "--w43e" or "--w43") TestW43E();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W47: line sources (--w47-host = read-only count check against this computer's real files).
        if (args.Length == 1 && args[0] is "--w47" or "--w47fix" or "--w47-host")
        {
            if (args[0] == "--w47") TestW47();
            if (args[0] is "--w47" or "--w47fix") TestW47Fixes();
            if (args[0] == "--w47-host") return W47HostCheck();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W48: browsing repair (--w48-host = read-only Diagnose() on this computer).
        if (args.Length == 1 && args[0] is "--w48" or "--w48-host")
        {
            if (args[0] == "--w48-host") return W48HostCheck();
            TestW48();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W49: the setup wizard's line step (old setups, core start, folded cards, wording).
        if (args.Length == 1 && args[0] == "--w49")
        {
            TestW49();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W50: the time zone gate before launching Claude.
        if (args.Length == 1 && args[0] == "--w50")
        {
            TestW50();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W51: CodeProxy Remote Control compatibility & 30-day usage/traffic stats.
        if (args.Length == 1 && args[0] == "--w51")
        {
            TestW51();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W52: Security hardening, anti-detection consistency, UI polish & settings/usage 2.0.
        if (args.Length == 1 && args[0] == "--w52")
        {
            TestW52();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W53: Graceful Windows shutdown (fix aeg.exe 0xC0000142) & builtin core deadlock/closed-start recovery.
        if (args.Length == 1 && args[0] == "--w53")
        {
            TestW53();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W54: Batch-1 P0/P1 audit fixes (deadlocks, WebConfirm, recovery fallback, ACL, pipe timeout, WMI guard).
        if (args.Length == 1 && args[0] == "--w54")
        {
            TestW54();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W55: Batch-2 P1/P2 audit fixes (watchdog short-sleep, ProtectionWatch, B8 ScriptRecovery, nested maintenance, WizardBack, comma nodes, offline rollback, Setup rollback).
        if (args.Length == 1 && args[0] == "--w55")
        {
            TestW55();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W58: builtin port-53 svchost/SharedAccess conflict lookup, recovery reason passthrough, repair circuit-breaker & HelpInfo diagnostics.
        if (args.Length == 1 && args[0] == "--w58")
        {
            TestW58();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W59: WSL2/HNS SharedAccess coexistence via [::1]:53 loopback DNS candidate & auto-migration.
        if (args.Length == 1 && args[0] == "--w59")
        {
            TestW59();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W60: 1.1.8 fixes (embedded code update, fast facts/NRPT/authenticode/parallel checks, recovery reuse, snapshot help info, log dir & archive).
        if (args.Length == 1 && args[0] == "--w60")
        {
            TestW60();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W61: 1.1.9 fixes (ProbeLock, closed-first recovery gate, Verge remnant cleanup, DNS leak/NRPT hardening, RT-07 & MaintenanceWindow & DiagArchive sanitization).
        if (args.Length == 1 && args[0] == "--w61")
        {
            TestW61();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W62: 1.1.10 fixes (YAML ResolveScriptFile, active subscription priority in ResolveScriptPath & config sync, RollbackScript->Reprovision fallback).
        if (args.Length == 1 && args[0] == "--w62")
        {
            TestW62();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W63：仅运行本地合成夹具，不接触生产代理、防火墙或用户流量记录。
        if (args.Length == 1 && args[0] == "--w63")
        {
            TestW63Monitor();
            TestW63Traffic();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W64：只运行合成会话和前端命令契约，不启动 Claude。
        if (args.Length == 1 && args[0] == "--w64")
        {
            TestW64Sessions();
            TestW64SessionCommands();
            TestW64Launch();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W65：配置清单和预设操作仅访问显式的临时测试目录。
        if (args.Length == 1 && args[0] == "--w65")
        {
            TestW65Inventory();
            TestW65Presets();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W66：使用合成用量和环境变量夹具，不访问真实注册表。
        if (args.Length == 1 && args[0] == "--w66")
        {
            TestW66Usage();
            TestW66Environment();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        // W67：验证对比后采纳的配置和启动加固，只用合成输入，不启动本机程序。
        if (args.Length == 1 && args[0] == "--w67")
        {
            TestW67Fallback();
            TestW67Resume();
            TestW67Config();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--usage")
        {
            TestUsage();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w32")
        {
            TestW32();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--builtin")
        {
            TestBuiltinConfig(); TestBuiltinPreflight(); TestBuiltinTransaction(); TestFinalizeChecks(); TestNodeReselection(); TestBuiltinDns(); TestW32();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w30b")
        {
            TestW30b();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w29b")
        {
            TestW29b(); TestW29(); TestBuiltinUninstall(); TestUninstaller();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w29")
        {
            TestW29(); TestProtectionW27(); TestAccountsW28(); TestMainView(); TestBuiltinTransaction(); TestBuiltinUninstall(); TestUninstaller();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w28")
        {
            TestAccountsW28(); TestProtectionW27(); TestAccountsW26b(); TestAccountsW18a(); TestAccountsW19a(); TestUiContracts(); TestMainView();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w27")
        {
            TestProtectionW27(); TestAccountsW15a(); TestPreflightIsolation(); TestMainView(); TestTimeZone(); TestFirewallNative(); TestNrptNative();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w26b")
        {
            TestAccountsW26b(); TestBrowserW26(); TestAccountsW18a(); TestAccountsW19a(); TestTimeZoneW25b(); TestTimeZoneW25(); TestAccountsW24(); TestAccountsW22(); TestAccountsW21c(); TestTimeZone(); TestUiContracts(); TestMainView();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w26")
        {
            TestBrowserW26(); TestTimeZoneW25b(); TestTimeZoneW25(); TestAccountsW24(); TestAccountsW22(); TestAccountsW21c(); TestTimeZone(); TestUiContracts(); TestMainView();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w25b")
        {
            TestTimeZoneW25b(); TestTimeZoneW25(); TestAccountsW24(); TestAccountsW22(); TestAccountsW21c(); TestTimeZone(); TestUiContracts(); TestMainView();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w25")
        {
            TestTimeZoneW25(); TestAccountsW24(); TestAccountsW22(); TestTimeZone(); TestUiContracts(); TestMainView(); TestUninstaller(); TestBuiltinUninstall();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w24")
        {
            TestAccountsW24(); TestAccountsW22(); TestUiContracts();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--identity")
        {
            TestIdentity(); TestKyc(); TestAccountsW22(); TestUiContracts(); TestHelpInfo(); TestUninstaller();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w22")
        {
            TestAccountsW22(); TestDesktopSwapDisabled(); TestTimeZone(); TestNodeReselection(); TestUiContracts();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--desktop-deferred")
        {
            TestDesktopDeferredLaunch(); Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        TestAccountsW28();
        TestW29();
        TestW29b();
        TestW30();
        TestW30b();
        TestW31();
        TestW32();
        TestUsage();
        TestW43A(); TestW43B(); TestW43C(); TestW43D(); TestW43E();
        TestW63Monitor(); TestW63Traffic();
        TestW64Sessions(); TestW64SessionCommands(); TestW64Launch();
        TestW65Inventory(); TestW65Presets();
        TestW66Usage(); TestW66Environment();
        TestW67Fallback(); TestW67Resume(); TestW67Config();
        TestProtectionW27();
        TestAccountsW26b();
        TestBrowserW26();
        TestLogin();
        // Manual smoke only (never part of a normal run): launch the dedicated Firefox on an empty
        // temporary profile at about:blank, verify it the way an account switch does, then close it.
        if (args.Length == 1 && args[0] == "--browser-smoke")
        {
            var dir = Path.Combine(Path.GetTempPath(), "aeg-browser-smoke-" + Guid.NewGuid().ToString("N"));
            var browser = new Aeg.Core.Accounts.AccountBrowser();
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var launched = browser.Launch(dir, "about:blank", false);
            Console.WriteLine($"launch={launched} t={sw.Elapsed.TotalSeconds:F1}s");
            var verified = browser.VerifyLaunched(launched, dir, TimeSpan.FromSeconds(45));
            Console.WriteLine($"verified={verified} t={sw.Elapsed.TotalSeconds:F1}s");
            var main = Aeg.Core.Accounts.AccountBrowser.Processes().Where(p => Aeg.Core.Accounts.AccountBrowser.Profile(p.CommandLine) == Path.GetFullPath(dir)).Select(p => p.ProcessId).ToArray();
            Console.WriteLine("main-processes=" + string.Join(",", main));
            var closed = browser.Close(TimeSpan.FromSeconds(8));
            Console.WriteLine($"closed={closed} t={sw.Elapsed.TotalSeconds:F1}s");
            for (var i = 0; i < 20; i++) { try { if (Directory.Exists(dir)) Directory.Delete(dir, true); break; } catch { Thread.Sleep(250); } }
            return verified && closed ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w15c")
        {
            TestDesktopUpdate(); TestNrptNative(); TestAccountsW15a(); TestKyc(); TestTimeZone(); TestPreflightIsolation(); TestMainView(); TestUiContracts(); TestHelpInfo(); TestUninstaller(); TestBuiltinUninstall();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--accounts-firefox-smoke") return RunAccountFirefoxSmoke();
        if (args.Length == 1 && args[0] == "--kyc")
        {
            TestKyc(); TestUiContracts(); TestMainView(); TestHelpInfo();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--accounts")
        {
            TestAccounts(); TestAccountsMA2b(); TestAccountsW15a(); TestAccountLines(); Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--ma2b")
        {
            TestAccounts(); TestAccountsMA2b(); TestAccountsW15a(); TestUninstaller(); TestBuiltinUninstall(); TestBuiltinTransaction(); TestPreflightIsolation(); TestBuiltinPreflight(); TestMainView(); TestTimeZone(); TestUiContracts();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}"); return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--w14a")
        {
            TestPreflightIsolation();
            TestBuiltinDns();
            TestTimeZone();
            TestWebConfirm();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}");
            return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 1 && args[0] == "--firewall-native")
        {
            TestFirewallNative();
            Console.WriteLine($"通过 {_passed}，失败 {_failed}");
            return _failed == 0 ? 0 : 1;
        }
        if (args.Length == 3 && args[0] == "--builtin-fault-matrix") return RunBuiltinFaultMatrix(args[1], args[2]);
        if (args.Length == 1 && args[0] == "--owned-child") { Thread.Sleep(30000); return 0; }
        if (args.Length == 1 && args[0] == "--owned-exit") return 0;
        if (args.Length == 2 && args[0] == "--emit-script") { File.WriteAllText(args[1], ClashProvisioner.BuildScript(Config(pipe: "pipe", port: 7901))); return 0; }
        if (args.Length == 2 && args[0] == "--emit-b8-script")
        {
            HostRoutePolicy.ToolsRoutingEnabled = true; // exercise the full B8 structure (tools is held back in production)
            var b8 = Config(pipe: "pipe", port: 7901);
            b8.Traffic.HostRoutes =
            [
                new() { Host = "cdn-tools.example", Action = "tools" },
                new() { Host = "telemetry-drop.example", Action = "reject" }
            ];
            File.WriteAllText(args[1], ClashProvisioner.BuildScript(b8));
            return 0;
        }
        TestIdentity();
        TestKyc();
        TestDesktopUpdate();
        TestNrptNative();
        TestFirewallNative();
        TestAccountsMA2b();
        TestAppIcon();
        TestFirewallSelfTest();
        TestQuarantine();
        TestPreflightIsolation();
        TestBootstrap();
        TestFinalizeChecks();
        TestCompletion();
        TestUninstaller();
        TestNodeAssessment();
        TestParallelAssessment();
        TestBuiltinConfig();
        TestToolPrograms();
        TestCoreRelease();
        TestBuiltinSubscription();
        TestClashSubscription();
        TestSubscriptionStorage();
        TestAssessmentLifecycle();
        TestNodeReselection();
        TestClashHost();
        TestBuiltinTransaction();
        TestCoreIdentity();
        TestBuiltinDns();
        TestBuiltinPreflight();
        TestLoopbackProxyWatch();
        TestBuiltinUninstall();
        TestBuiltinLifecycle();
        TestBuiltinSetup();
        TestBuiltinCompletion();
        TestCorePayload();
        TestBuiltinUpgrade();
        TestUiContracts();
        TestTimeZone();
        TestTimeZoneW25b();
        TestWebConfirm();
        TestAccounts();
        TestAccountsW22();
        TestAccountsW24();
        TestTimeZoneW25();
        TestAccountsW15a();
        TestAccountLines();
        TestMainView();
        TestWebUiPolicy();
        TestVergeNodeImport();
        TestWizardBackend();
        TestLineTestSession();
        TestHelpInfo();
        var outerGroup = new GroupSnapshot(new[] { ClashProvisioner.PinnedGroupName, "REJECT" }, ClashProvisioner.PinnedGroupName);
        var groupCases = new[] {
            ("static", new[] { "node" }, "node", true, false),
            ("provider", new[] { "REJECT", "node" }, "node", true, false),
            ("provider reversed", new[] { "node", "REJECT" }, "node", true, false),
            ("provider missing", new[] { "REJECT" }, "REJECT", false, false),
            ("provider rejecting", new[] { "REJECT", "node" }, "REJECT", false, false),
            ("compatible", new[] { "REJECT", "COMPATIBLE" }, "COMPATIBLE", false, true),
            ("direct", new[] { "node", "DIRECT" }, "node", false, true),
            ("pass", new[] { "node", "PASS" }, "node", false, true),
            ("other", new[] { "node", "other" }, "node", false, true),
            ("invalid now", new[] { "REJECT" }, "COMPATIBLE", false, true)
        };
        foreach (var (name, members, groupNow, ok, isViolation) in groupCases)
        {
            var inner = new GroupSnapshot(members, groupNow);
            var rt = MonitorRunner.EvaluateGroup(outerGroup, inner, "node", "REJECT");
            var pf = Preflight.EvaluateProtectedPath(outerGroup, inner, ClashProvisioner.PinnedGroupName, "node", "REJECT");
            Check("RT01 " + name, rt.Ok == ok && rt.IsViolation == isViolation);
            Check("PF03/PF04 " + name, (pf.Status == CheckStatus.Pass) == ok && (groupNow != "REJECT" || isViolation || pf.Detail == Preflight.PinnedUnavailableDetail));
        }
        foreach (var unsafeName in new[] { "COMPATIBLE", "DIRECT", "PASS", "other" })
        {
            var unsafeOuter = new GroupSnapshot(new[] { ClashProvisioner.PinnedGroupName, unsafeName }, ClashProvisioner.PinnedGroupName);
            var unsafeNow = new GroupSnapshot(new[] { ClashProvisioner.PinnedGroupName, "REJECT" }, unsafeName);
            var safeInner = new GroupSnapshot(new[] { "node" }, "node");
            Check("RT01 outer " + unsafeName, MonitorRunner.EvaluateGroup(unsafeOuter, safeInner, "node", "REJECT").IsViolation && MonitorRunner.EvaluateGroup(unsafeNow, safeInner, "node", "REJECT").IsViolation);
            Check("PF03/PF04 outer " + unsafeName, Preflight.EvaluateProtectedPath(unsafeOuter, safeInner, ClashProvisioner.PinnedGroupName, "node", "REJECT").Status == CheckStatus.Fail && Preflight.EvaluateProtectedPath(unsafeNow, safeInner, ClashProvisioner.PinnedGroupName, "node", "REJECT").Status == CheckStatus.Fail);
        }
        Check("selection provider", ClashManager.ChoosePinnedSelection(new[] { "REJECT", "node" }, "REJECT", "node") == (true, "node"));
        Check("selection already pinned", ClashManager.ChoosePinnedSelection(new[] { "node" }, "node", "node") == (false, "node"));
        Check("selection missing", ClashManager.ChoosePinnedSelection(new[] { "REJECT" }, "REJECT", "node") == (false, "REJECT"));
        Check("selection missing drift", ClashManager.ChoosePinnedSelection(new[] { "REJECT" }, "COMPATIBLE", "node") == (true, "REJECT"));
        var link = SubscriptionImport.DeepLink("https://example.invalid/sub?a=1&b=2#frag", "中文");
        Check("subscription link encoded", link.Contains("%26") && link.Contains("%23") && link.Contains("%E4%B8%AD"));
        var profilesFixture = SubscriptionImport.ParseProfiles("current: test\nitems:\n- uid: test\n  type: remote\n  option:\n    script: script1\n- uid: local\n  type: local\n");
        Check("subscription profile parsing", profilesFixture.Current == "test" && profilesFixture.Remote.Count == 1 && profilesFixture.Remote[0].Script == "script1");
        var manifestTest = Path.Combine(Path.GetTempPath(), "aeg-manifest-" + Guid.NewGuid() + ".json");
        try { InstallManifestStore.WritePending(manifestTest, new InstallManifest("pending", "test", "script", "backup", "hash", "rule", false, false, new())); InstallManifestStore.Commit(manifestTest); Check("install manifest commit", InstallManifestStore.Read(manifestTest).State == "committed"); }
        finally { if (File.Exists(manifestTest)) File.Delete(manifestTest); }
        var df = new DiscoveryFacts { X64 = true, VergePath = "verge.exe", VergeVersion = "2.5.10", ClaudeCode = true, VergeRunning = true, ControllerConnected = true, TunEnabled = false, SubscriptionCount = 1 };
        DiscoveryItem Item(string id) => EnvironmentDiscovery.Evaluate(df).Items.Single(i => i.Id == id);
        Check("doctor pinned version", Item("verge").Level == DiscoveryLevel.Ok);
        df.VergeVersion = "2.5.9"; Check("doctor old version", Item("verge").Action == DiscoveryAction.UpgradeVerge);
        df.VergeVersion = "2.5.11"; Check("doctor new version", Item("verge").Level == DiscoveryLevel.Info);
        df.VergeVersion = "2.10.0"; Check("doctor numeric version", Item("verge").Level == DiscoveryLevel.Info);
        df.VergeVersion = "2.5.10.0"; Check("doctor four part version", Item("verge").Level == DiscoveryLevel.Ok);
        df.VergePath = null; Check("doctor missing Verge", Item("verge").Action == DiscoveryAction.InstallVerge);
        df.X64 = false; Check("doctor architecture", Item("windows").Level == DiscoveryLevel.Block);
        df.ClaudeCode = false; Check("doctor no Claude", Item("claude").Level == DiscoveryLevel.Warn);
        df.TunEnabled = true; Check("doctor TUN blocks", Item("tun").Action == DiscoveryAction.DisableTun && Item("tun").Level == DiscoveryLevel.Block);
        df.OtherClashRunning = true; Check("doctor other Clash blocks", Item("other").Action == DiscoveryAction.CloseOtherClash && Item("other").Level == DiscoveryLevel.Block);
        df.PortConflicts.Add("7901（test.exe）"); Check("doctor ports block", Item("ports").Level == DiscoveryLevel.Block);
        df.VergeRunning = false; Check("doctor start Verge", Item("running").Action == DiscoveryAction.StartVerge);
        df.ControllerConnected = false; Check("doctor controller", Item("controller").Level == DiscoveryLevel.Warn);
        var layoutRoot = Path.Combine(Path.GetTempPath(), "aeg-layout-" + Guid.NewGuid());
        var appDir = Path.Combine(layoutRoot, "app"); var versionDir = Path.Combine(appDir, "0.9.0"); Directory.CreateDirectory(versionDir);
        try
        {
            Check("uninstall missing current", !InstallLayout.TryGetUninstallTarget(versionDir, out _));
            File.WriteAllText(Path.Combine(appDir, "current.txt"), "0.9.0");
            Check("uninstall installed directory", InstallLayout.TryGetUninstallTarget(versionDir, out var foundApp) && foundApp == appDir);
            Check("uninstall development directory", !InstallLayout.TryGetUninstallTarget(Path.Combine(layoutRoot, "bin", "Debug", "net8.0-windows"), out _));
            Check("uninstall filesystem root", !InstallLayout.TryGetUninstallTarget(Path.GetPathRoot(layoutRoot)!, out _));
            Check("uninstall UNC missing marker", !InstallLayout.TryGetUninstallTarget(@"\\127.0.0.1\aeg-absent\app\0.9.0", out _));
            var testFile = Path.Combine(layoutRoot, "test.exe"); File.WriteAllText(testFile, "abc");
            var expected = new VergeReleaseInfo("test", "test.exe", 3, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(testFile))), "");
            Check("Verge verify match", VergeRelease.Verify(testFile, expected) == VergeVerification.Match);
            Check("Verge verify size", VergeRelease.Verify(testFile, expected with { Size = 4 }) == VergeVerification.WrongFile);
            Check("Verge verify hash", VergeRelease.Verify(testFile, expected with { Sha256 = new string('0', 64) }) == VergeVerification.HashMismatch);
            Check("Verge verify filename", VergeRelease.Verify(testFile, expected with { FileName = "other.exe" }) == VergeVerification.WrongFile);
            Check("Verge verify unreadable", VergeRelease.Verify(Path.Combine(layoutRoot, "missing.exe"), expected with { FileName = "missing.exe" }) == VergeVerification.Unreadable);
        }
        finally { Directory.Delete(layoutRoot, true); }
        var signRoot = Path.Combine(Path.GetTempPath(), "aeg-sign-" + Guid.NewGuid()); Directory.CreateDirectory(signRoot);
        try
        {
            var path = Path.Combine(signRoot, "Clash.Verge_2.5.10_x64-setup.exe"); File.WriteAllBytes(path, [1, 2, 3, 4]);
            var privateKey = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
            byte[] id = [1, 2, 3, 4, 5, 6, 7, 8];
            var keyBytes = new byte[42]; keyBytes[0] = (byte)'E'; keyBytes[1] = (byte)'d'; id.CopyTo(keyBytes, 2); privateKey.GeneratePublicKey().GetEncoded().CopyTo(keyBytes, 10);
            var publicKey = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("untrusted comment: test\n" + Convert.ToBase64String(keyBytes) + "\n"));
            byte[] Sign(byte[] bytes) { var signer = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer(); signer.Init(true, privateKey); signer.BlockUpdate(bytes, 0, bytes.Length); return signer.GenerateSignature(); }
            void MakeSignature(bool prehash, string filename, string version, byte[]? sigId = null)
            {
                var data = File.ReadAllBytes(path); byte[] message = data;
                if (prehash) { var digest = new Org.BouncyCastle.Crypto.Digests.Blake2bDigest(512); digest.BlockUpdate(data, 0, data.Length); message = new byte[64]; digest.DoFinal(message, 0); }
                var signed = Sign(message); var packet = new byte[74]; packet[0] = (byte)'E'; packet[1] = (byte)(prehash ? 'D' : 'd'); (sigId ?? id).CopyTo(packet, 2); signed.CopyTo(packet, 10);
                var comment = "timestamp:1 file:" + filename + " version:" + version;
                var globalMessage = signed.Concat(System.Text.Encoding.UTF8.GetBytes(comment)).ToArray();
                var sig = "untrusted comment: test\n" + Convert.ToBase64String(packet) + "\ntrusted comment: " + comment + "\n" + Convert.ToBase64String(Sign(globalMessage)) + "\n";
                File.WriteAllText(path + ".sig", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(sig)));
            }
            var name = Path.GetFileName(path);
            MakeSignature(true, name.Replace('.', ' '), "2.5.10"); Check("minisign ED valid", VergeRelease.Verify(path, publicKey: publicKey) == VergeVerification.Match);
            MakeSignature(false, name, "2.5.10"); Check("minisign Ed valid", VergeRelease.Verify(path, publicKey: publicKey) == VergeVerification.Match);
            File.WriteAllBytes(path, [1, 2, 3, 5]); Check("minisign changed file", VergeRelease.Verify(path, publicKey: publicKey) == VergeVerification.BadSignature); File.WriteAllBytes(path, [1, 2, 3, 4]);
            MakeSignature(true, name, "2.5.10", [8, 7, 6, 5, 4, 3, 2, 1]); Check("minisign wrong key id", VergeRelease.Verify(path, publicKey: publicKey) == VergeVerification.WrongKey);
            MakeSignature(true, name, "2.5.10"); var other = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom()); var otherBytes = (byte[])keyBytes.Clone(); other.GeneratePublicKey().GetEncoded().CopyTo(otherBytes, 10); var otherKey = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("untrusted comment: test\n" + Convert.ToBase64String(otherBytes) + "\n"));
            Check("minisign same id wrong key", VergeRelease.Verify(path, publicKey: otherKey) == VergeVerification.BadSignature);
            var decoded = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(File.ReadAllText(path + ".sig"))); File.WriteAllText(path + ".sig", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(decoded.Replace("version:2.5.10", "version:2.5.11"))));
            Check("minisign altered trusted comment", VergeRelease.Verify(path, publicKey: publicKey) == VergeVerification.BadSignature);
            File.WriteAllText(path + ".sig", "invalid"); Check("minisign malformed", VergeRelease.Verify(path, publicKey: publicKey) == VergeVerification.MalformedSignature);
            MakeSignature(true, "other_x64-setup.exe", "2.5.10"); Check("minisign filename mismatch", VergeRelease.Verify(path, publicKey: publicKey) == VergeVerification.WrongFile);
            MakeSignature(true, name, "2.5.9"); Check("minisign old version", VergeRelease.Verify(path, publicKey: publicKey) == VergeVerification.VersionTooOld);
            MakeSignature(true, name, "2.5.11"); Check("minisign new version", VergeRelease.Verify(path, publicKey: publicKey) == VergeVerification.NewVersion);
        }
        finally { Directory.Delete(signRoot, true); }
        var realSample = Path.Combine(Path.GetTempPath(), "aeg-verge-dl", "Clash.Verge_2.5.10_x64-setup.exe");
        if (File.Exists(realSample) && File.Exists(realSample + ".sig")) Check("minisign real sample", VergeRelease.Verify(realSample) == VergeVerification.Match);
        var installRoot = Path.Combine(Path.GetTempPath(), "用户", "aeg-test");
        Check("install root override and unicode", InstallRules.VersionDirectory(InstallRules.Root(installRoot), "0.9.0") == Path.Combine(installRoot, "app", "0.9.0"));
        Check("launcher mutex only for default root", InstallRules.CheckLauncherMutex(false) && !InstallRules.CheckLauncherMutex(true));
        Check("shortcut arguments", InstallRules.Shortcuts().Length == 1 && InstallRules.Shortcuts().All(s => !s.Arguments.Contains("--config")) && InstallRules.RetiredShortcutNames.Length == 4
            && InstallRules.RetiredShortcutNames.Contains("Claude (protected)") && InstallRules.RetiredShortcutNames.Contains("Claude Web (protected)"));
        Check("naming shortcut and display", InstallRules.Shortcuts()[0].Name == "Aegis" && (string)InstallRules.UninstallValues(installRoot, "0.9.0")["DisplayName"] == "Aegis · Clavis");
        var namingRoot = Path.Combine(Path.GetTempPath(), "aeg-naming-" + Guid.NewGuid());
        var namingDesktop = Path.Combine(namingRoot, "desktop"); var namingPrograms = Path.Combine(namingRoot, "programs"); var oldFolder = Path.Combine(namingPrograms, "AI Egress Guard");
        Directory.CreateDirectory(namingDesktop); Directory.CreateDirectory(oldFolder);
        try {
            var oldDesktop = Path.Combine(namingDesktop, "AI Egress Guard.lnk"); var oldMenu = Path.Combine(oldFolder, "AI Egress Guard.lnk");
            File.WriteAllText(oldDesktop, "old"); File.WriteAllText(oldMenu, "old");
            Check("naming old shortcuts recognized", ShortcutManager.ManagedPaths(namingDesktop, namingPrograms).Contains(oldDesktop) && ShortcutManager.ManagedPaths(namingDesktop, namingPrograms).Contains(oldMenu));
            ShortcutManager.DeleteLegacy(namingDesktop, namingPrograms);
            Check("naming upgrade removes old shortcuts", !File.Exists(oldDesktop) && !Directory.Exists(oldFolder));
            // Desktop keeps only "Aegis" (user decision 2026-11-13).
            foreach (var n in new[] { "Aegis.lnk", "Claude 网页（受保护）.lnk", "Claude（受保护）.lnk", Aeg.Core.Browser.BrowserManager.ShortcutName, "Other app.lnk" })
                File.WriteAllText(Path.Combine(namingDesktop, n), "x");
            ShortcutManager.DeleteExtraDesktop(namingDesktop);
            var left = Directory.GetFiles(namingDesktop).Select(Path.GetFileName).OrderBy(n => n).ToArray();
            Check("desktop keeps only Aegis", InstallRules.Shortcuts().Count(s => s.Desktop) == 1 && InstallRules.Shortcuts().Single(s => s.Desktop).Name == "Aegis"
                && left.SequenceEqual(new[] { "Aegis.lnk", "Other app.lnk" }));
            // Start menu folder keeps Aegis only; "Aegis 恢复网络" sits next to the folder (2026-11-16).
            var menu = Path.Combine(namingPrograms, "Aegis"); Directory.CreateDirectory(menu);
            foreach (var n in new[] { "Aegis.lnk", "Claude 网页（受保护）.lnk", "Claude（受保护）.lnk", Recovery.RetiredShortcutName })
                File.WriteAllText(Path.Combine(menu, n), "x");
            ShortcutManager.DeleteRetiredStartMenu(namingPrograms);
            var menuLeft = Directory.GetFiles(menu).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal).ToArray();
            Check("start menu folder keeps only Aegis; recovery is top level", menuLeft.SequenceEqual(new[] { "Aegis.lnk" })
                && ShortcutManager.ManagedPaths(namingDesktop, namingPrograms).Contains(Path.Combine(namingPrograms, "Aegis 恢复网络.lnk"))
                && ShortcutManager.ManagedPaths(namingDesktop, namingPrograms).Contains(Path.Combine(menu, "Claude（受保护）.lnk")));
        } finally { Directory.Delete(namingRoot, true); }
        var uninstall = InstallRules.UninstallValues(installRoot, "0.9.0");
        Check("uninstall values", (string)uninstall["DisplayVersion"] == "0.9.0" && ((string)uninstall["UninstallString"]).EndsWith(" --uninstall") && (int)uninstall["NoModify"] == 1 && (int)uninstall["NoRepair"] == 1);
        Check("release blacklist", InstallRules.Forbidden("p0/a") && InstallRules.Forbidden("traffic/a") && InstallRules.Forbidden("reports/a") && InstallRules.Forbidden("x.log") && InstallRules.Forbidden("x.jsonl") && InstallRules.Forbidden("x.PDB") && InstallRules.Forbidden("config.json") && !InstallRules.Forbidden("x.deps.json") && !InstallRules.Forbidden("manifest.json"));
        var manifestDir = Path.Combine(Path.GetTempPath(), "aeg-manifest-" + Guid.NewGuid()); Directory.CreateDirectory(manifestDir);
        try
        {
            var payloadFile = Path.Combine(manifestDir, "file.txt"); File.WriteAllText(payloadFile, "test");
            var manifest = InstallRules.CreateManifest(manifestDir, "0.9.0");
            bool Valid() { try { InstallRules.Validate(manifestDir, manifest); return true; } catch (InvalidDataException) { return false; } }
            Check("manifest valid", Valid()); File.WriteAllText(payloadFile, "changed"); Check("manifest hash mismatch", !Valid());
            File.Delete(payloadFile); Check("manifest missing file", !Valid()); File.WriteAllText(payloadFile, "test"); File.WriteAllText(Path.Combine(manifestDir, "extra"), "x"); Check("manifest extra file", !Valid());
        }
        finally { Directory.Delete(manifestDir, true); }
        var switchRoot = Path.Combine(Path.GetTempPath(), "aeg-switch-" + Guid.NewGuid());
        var switchApp = InstallRules.App(switchRoot); Directory.CreateDirectory(switchApp);
        try
        {
            var target = InstallRules.VersionDirectory(switchRoot, "0.9.0");
            var staged = target + ".tmp";
            void Stage(string contents) { Directory.CreateDirectory(staged); File.WriteAllText(Path.Combine(staged, "data"), contents); }
            Stage("new"); VersionSwitch.Commit(switchRoot, "0.9.0", staged, () => { });
            Check("version switch new install", File.ReadAllText(Path.Combine(target, "data")) == "new" && File.ReadAllText(Path.Combine(switchApp, "current.txt")) == "0.9.0");
            Stage("reinstall"); VersionSwitch.Commit(switchRoot, "0.9.0", staged, () => { });
            Check("version switch reinstall", File.ReadAllText(Path.Combine(target, "data")) == "reinstall" && Directory.GetDirectories(switchApp, "*.old-*").Length == 0);
            Stage("failed"); try { VersionSwitch.Commit(switchRoot, "0.9.0", staged, () => throw new IOException("test")); } catch (IOException) { }
            Check("version switch rollback", File.ReadAllText(Path.Combine(target, "data")) == "reinstall" && File.ReadAllText(Path.Combine(switchApp, "current.txt")) == "0.9.0" && !Directory.Exists(staged));
        }
        finally { Directory.Delete(switchRoot, true); }
        var tc = Config(pipe: "pipe", port: 7901);
        Check("tools listener default", tc.Mihomo.ToolsListener.Name == "aeg-tools-in" && tc.Mihomo.ToolsListener.Port == 7903);
        var toolsListener = new RuntimeListener { Name = "aeg-tools-in", Type = "mixed", Port = 7903, Listen = "127.0.0.1" };
        var toolsRules = new[] { new RuntimeRule("ProcessPathRegex", "fictional", "REJECT"), new RuntimeRule("InboundName", "aeg-tools-in", "AEG-TOOLS") };
        // Mihomo 1.19 reports IN-NAME rules as "InName" in GET /rules (read back from the user's core).
        Check("tools rule: type name as the real core reports it",
            Preflight.ToolsRuleValid(new[] { new RuntimeRule("ProcessPathRegex", "fictional", "REJECT"), new RuntimeRule("InName", "aeg-tools-in", "AEG-TOOLS") }, 1, "aeg-tools-in"));
        Check("tools listener and safety order", Preflight.ToolsListenerValid(toolsListener, tc.Mihomo.ToolsListener) && Preflight.ToolsRuleValid(toolsRules, 1, "aeg-tools-in") && !Preflight.ToolsRuleValid(toolsRules, 0, "aeg-tools-in") && !Preflight.ToolsListenerValid(new RuntimeListener { Name = "aeg-tools-in", Type = "mixed", Port = 7903, Listen = "127.0.0.1", Proxy = "AEG-TOOLS" }, tc.Mihomo.ToolsListener));
        tc.Mihomo.ToolsListener.Port = 7901; Check("tools listener conflicts rejected", Validate(tc, false)); tc.Mihomo.ToolsListener.Port = 7902; Check("tools and probe conflict rejected", Validate(tc, false)); tc.Mihomo.ToolsListener.Port = 7903;
        Check("only direct global mode forces recovery", ModePolicy.MustRestore("direct", null) && ModePolicy.MustRestore("global", "DIRECT") && !ModePolicy.MustRestore("global", "node") && !ModePolicy.MustRestore("global", null));
        var desktopPath = @"C:\Program Files\WindowsApps\Claude_test\app\Claude.exe";
        Check("unprotected Desktop detection", Aeg.Core.Apps.ClaudeProcessDiscovery.IsUnprotected(desktopPath, "Claude.exe", 7901) && !Aeg.Core.Apps.ClaudeProcessDiscovery.IsUnprotected(desktopPath, "Claude.exe --type=renderer", 7901) && !Aeg.Core.Apps.ClaudeProcessDiscovery.IsUnprotected(desktopPath, "Claude.exe --proxy-server=http://127.0.0.1:7901", 7901) && Aeg.Core.Apps.ClaudeProcessDiscovery.IsUnprotected(desktopPath, "Claude.exe --proxy-server=http://127.0.0.1:79010", 7901));
        var staleScript = Preflight.EvaluateScript(ScriptState.Stale, false, true, true);
        var safeScript = Preflight.EvaluateScript(ScriptState.Current, true, true, true);
        var failedScript = Preflight.EvaluateScript(ScriptState.Current, false, false, false);
        Check("PF28 stale requests update", staleScript.Status == CheckStatus.Fail && Remediation.For(staleScript, tc).Single().Kind == RemedyKind.Reprovision);
        Check("PF28 safe mode requests rollback", safeScript.Status == CheckStatus.Fail && Remediation.For(safeScript, tc).Single().Kind == RemedyKind.RollbackScript);
        Check("PF28 failed script requests rollback", failedScript.Status == CheckStatus.Fail && Remediation.For(failedScript, tc).Single().Kind == RemedyKind.RollbackScript);
        Check("PF28 healthy runtime", Preflight.EvaluateScript(ScriptState.Current, false, true, true).Status == CheckStatus.Pass && ScriptRecovery.Healthy(true, true, false) && !ScriptRecovery.Healthy(true, true, true));
        var safeOutcome = new PreflightOutcome(new[] { safeScript, new CheckResult { Id = "PF-02", Title = "test", Status = CheckStatus.Fail } }, new List<Aeg.Core.Apps.ResolvedApp>(), null, null);
        Check("rollback takes priority over reprovision", Remediation.ForOutcome(safeOutcome, tc).Any(r => r.Kind == RemedyKind.RollbackScript) && !Remediation.ForOutcome(safeOutcome, tc).Any(r => r.Kind == RemedyKind.Reprovision));
        var migration = new GuardConfig(); migration.MigrateGeneralMode("{\"mihomo\":{}}");
        Check("general route legacy direct", migration.Mihomo.GeneralMode == "direct");
        migration.Mihomo.GeneralNode = "fictional-node"; migration.MigrateGeneralMode("{\"mihomo\":{\"generalNode\":\"fictional-node\"}}");
        Check("general route legacy node", migration.Mihomo.GeneralMode == "node" && new GuardConfig().Mihomo.GeneralMode == "subscription");
        var states = new Dictionary<string, string> { ["AEG-GENERAL"] = "DIRECT", ["AEG-W-a"] = "SELECT", ["AEG-W-b"] = "DIRECT" };
        var routeGroups = new Dictionary<string, GroupSnapshot> { ["AEG-GENERAL"] = new(new[] { "DIRECT", "node" }, "DIRECT"), ["AEG-W-a"] = new(new[] { "SELECT", "AEG-GENERAL" }, "SELECT"), ["AEG-W-b"] = new(new[] { "DIRECT", "AEG-GENERAL" }, "DIRECT") };
        bool SetRoute(string name, string value) { if (name == "AEG-W-b" && value == "AEG-GENERAL") return false; states[name] = value; return true; }
        Check("route failure rolls back", !GeneralRoute.SelectAll(routeGroups, "node", "node", SetRoute, name => states[name]) && states["AEG-GENERAL"] == "DIRECT" && states["AEG-W-a"] == "SELECT");
        Check("unwrapped runtime rules", GeneralRoute.CountUnwrapped(new[] { new RuntimeRule("DOMAIN", "x", "REJECT"), new RuntimeRule("DOMAIN", "x", "AEG-W-a"), new RuntimeRule("DOMAIN", "x", "SELECT"), new RuntimeRule("DOMAIN", "x", "PASS") }, 1) == 1);
        Check("provider pinned runtime membership", NodeFailover.PinnedMemberMatches(new GroupSnapshot(new[] { "chosen" }, "chosen"), "chosen") && !NodeFailover.PinnedMemberMatches(new GroupSnapshot(new[] { "chosen", "other" }, "chosen"), "chosen") && !NodeFailover.PinnedMemberMatches(new GroupSnapshot(new[] { "chosen" }, "other"), "chosen"));
        Check("node policy defaults", tc.Mihomo.FailoverMode == "auto" && tc.Mihomo.CandidateSource == "rule");
        Check("manual candidate list preserved", NodeSync.EvaluateListMode("list", new[] { "pinned" }, "pinned") is { State: NodeSyncState.NoRule, PinnedMissing: false, Added: 0, Removed: 0 } && NodeSync.EvaluateListMode("list", Array.Empty<string>(), "pinned") is { PinnedMissing: true } && NodeSync.EvaluateListMode("rule", Array.Empty<string>(), "pinned") is null);
        tc.Mihomo.CandidateEgress = new List<string> { "candidate" };
        var failedPin = new CheckResult { Id = "PF-11", Title = "test", Status = CheckStatus.Fail, Detail = "固定节点当前连不上" };
        Check("automatic mode offers failover", Remediation.For(failedPin, tc).Any(r => r.Kind == RemedyKind.Failover));
        tc.Mihomo.FailoverMode = "fixed";
        Check("fixed mode only rechecks", Remediation.For(failedPin, tc).Select(r => r.Kind).SequenceEqual(new[] { RemedyKind.Recheck }));
        Check("fixed mode has no automatic failover", !LaunchFlow.AutoFixes(Remediation.For(failedPin, tc), false).Any(r => r.Kind == RemedyKind.Failover));
        tc.Mihomo.FailoverMode = "auto"; tc.Mihomo.CandidateEgress.Clear();
        var pp = new[] { @"C:\Apps\claude.exe" };
        var vergeEnv = ClashManager.BuildVergeEnvironment(
            new Dictionary<string, string> { ["https_proxy"] = "inherited", ["ALL_PROXY"] = "inherited", ["KEEP"] = "yes" },
            new Dictionary<string, string> { ["HTTPS_PROXY"] = "machine", ["NO_PROXY"] = "local" },
            new Dictionary<string, string> { ["https_proxy"] = "user", ["http_proxy"] = "user-http" });
        Check("Verge environment restores user and machine proxy values", vergeEnv["HTTPS_PROXY"] == "user" && vergeEnv["HTTP_PROXY"] == "user-http" && vergeEnv["NO_PROXY"] == "local" && !vergeEnv.ContainsKey("ALL_PROXY") && vergeEnv["KEEP"] == "yes");
        Check("traffic owners identified", TrafficWatch.OwnerForPath(@"C:\a\AegLauncher.exe", pp) == "guard" && TrafficWatch.OwnerForPath(@"C:\a\aeg.exe", pp) == "guard" && TrafficWatch.OwnerForPath(pp[0], pp) == "claude" && TrafficWatch.OwnerForPath(@"C:\a\curl.exe", pp) == "other" && TrafficWatch.OwnerForPath(null, pp) == "unknown");
        Check("host random labels normalized", TrafficHostTable.SafeHost("550e8400-e29b-41d4-a716-446655440000.frame.claudeusercontent.com") == "*.frame.claudeusercontent.com" && TrafficHostTable.SafeHost("abcdef0123456789.example.com") == "*.example.com" && TrafficHostTable.SafeHost("abcd.example.com") == "abcd.example.com");
        var ownerTable = new TrafficHostTable();
        ownerTable.Add("owner1", "same.example", "in", DateTimeOffset.UtcNow, owner: "claude");
        ownerTable.Add("owner2", "same.example", "in", DateTimeOffset.UtcNow, owner: "guard");
        Check("host table separates owners", ownerTable.Entries.Count == 2);
        var oldHost = System.Text.Json.JsonSerializer.Deserialize<TrafficHost>("{\"Host\":\"old.example\",\"Inbound\":\"in\",\"FirstSeen\":\"2025-01-01T00:00:00Z\",\"LastSeen\":\"2025-01-01T00:00:00Z\",\"Count\":1}");
        Check("old host records default to unknown", oldHost?.Owner == "unknown");
        var order = TrafficWatch.ViolationsFirst(new[] { new TrafficConn("a", "else.example", "protected-in", ""), new TrafficConn("b", "claude.ai", "open", "") }, tc, pp);
        Check("violations processed before protected connections", order[0].Id == "b");
        Check("close failures count only still present ids", TrafficWatch.RemainingCloseFailures(new[] { "a", "b" }, new[] { "b", "c" }) == 1);
        var reportSnapshot = new TrafficSnapshot(false, 2, 1, new[] { "new.example" }, ownerTable.Entries, true, new[] { "curl.exe" }, 3);
        var trafficReport = StatusReport.Build(new StatusReport.Input(DateTimeOffset.UtcNow, tc, GuardState.Armed, "armed", null, null, false, Array.Empty<string>(), Traffic: reportSnapshot));
        Check("status report includes traffic details and owner groups", trafficReport.Contains("== 流量观察 ==") && trafficReport.Contains("关闭失败次数：3") && trafficReport.Contains("new.example") && trafficReport.Contains("curl.exe") && trafficReport.IndexOf("claude：", StringComparison.Ordinal) < trafficReport.IndexOf("guard：", StringComparison.Ordinal));
        Check("traffic protected takes precedence", TrafficWatch.Classify(new("1", "claude.ai", "protected-in", ""), tc, pp) == TrafficClass.Protected);
        Check("traffic probe takes precedence", TrafficWatch.Classify(new("2", "claude.ai", tc.Mihomo.ProbeListener.Name, pp[0]), tc, pp) == TrafficClass.Probe);
        Check("traffic blocked suffix", TrafficWatch.Classify(new("3", "api.claude.ai", "ordinary", ""), tc, pp) == TrafficClass.BlockedHostOnOpenPath);
        Check("traffic claude process takes precedence", TrafficWatch.Classify(new("4", "claude.ai", "ordinary", pp[0]), tc, pp) == TrafficClass.ClaudeProcessOnOpenPath);
        Check("traffic embedded code path", TrafficWatch.Classify(new("5", "other.example", "ordinary", @"C:\x\claude-code\v1\hash\claude.exe"), tc, pp) == TrafficClass.ClaudeProcessOnOpenPath);
        Check("traffic ordinary suffix boundary", TrafficWatch.Classify(new("6", "notclaude.ai", "ordinary", ""), tc, pp) == TrafficClass.Ordinary);
        Check("traffic windowsapps path", TrafficWatch.IsClaude(@"C:\Program Files\WindowsApps\Claude_x\app\Claude.exe", pp));
        var table = new TrafficHostTable();
        var timestamp = DateTimeOffset.UtcNow;
        table.Add("a", "new.example", "protected-in", timestamp);
        table.Add("a", "new.example", "protected-in", timestamp);
        table.AddLog("new.example", "protected-in", timestamp);
        Check("host table deduplicates ids and log evidence does not invent ids", table.Entries.Single().Count == 1 && table.Entries.Single().Evidence == "log");
        for (var n = 0; n < 5001; n++) table.Add("id" + n, "host" + n + ".example", "in", timestamp.AddSeconds(n));
        Check("host table capped", table.Entries.Count == 5000);
        var snap = new TrafficSnapshot(false, 0, 0, Array.Empty<string>(), Array.Empty<TrafficHost>());
        Check("RT18 normal", MonitorRunner.EvaluateTraffic(snap).Ok);
        Check("RT18 lost degraded", !MonitorRunner.EvaluateTraffic(snap with { ControllerLost = true }).IsViolation && !MonitorRunner.EvaluateTraffic(snap with { ControllerLost = true }).Ok);
        Check("RT18 one degraded", !MonitorRunner.EvaluateTraffic(snap with { ViolationsInLastMinute = 1 }).IsViolation && !MonitorRunner.EvaluateTraffic(snap with { ViolationsInLastMinute = 1 }).Ok);
        Check("RT18 three violations", MonitorRunner.EvaluateTraffic(snap with { ViolationsInLastMinute = 3 }).IsViolation);
        var fwExe = @"C:\test\claude.exe";
        var fwTag = FirewallPolicy.StableTag(fwExe);
        var v4 = new FirewallPolicy.CoverageRule("AEG-B4-" + fwTag, fwExe, "Outbound", "Block", true, FirewallPolicy.BlockedV4);
        var v6 = new FirewallPolicy.CoverageRule("AEG-B6-" + fwTag, fwExe, "Outbound", "Block", true, FirewallPolicy.BlockedV6);
        var actualV4 = new[] { "0.0.0.0-126.255.255.255", "128.0.0.0-255.255.255.255" };
        var actualV6 = new[] { "::", "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" };
        Check("remote normalization collapses single-address ranges",
            FirewallPolicy.NormalizeRemote("::-::") == "::"
            && FirewallPolicy.NormalizeRemote("1.2.3.4-1.2.3.4") == "1.2.3.4"
            && actualV4.Concat(actualV6).All(a => FirewallPolicy.NormalizeRemote(a) == a));
        Check("coverage accepts real ActiveStore addresses",
            FirewallPolicy.CoverageProblems(fwExe, new[] { v4 with { Remote = actualV4 }, v6 with { Remote = actualV6 } }).Count == 0
            && FirewallPolicy.CoverageProblems(fwExe, new[] { v4 with { Remote = actualV4 }, v6 with { Remote = new[] { "::-::", actualV6[1] } } }).Count == 0);
        Check("violating connection retried without recounting",
            TrafficWatch.ConnectionActions(TrafficClass.ClaudeProcessOnOpenPath, true) == (true, true)
            && TrafficWatch.ConnectionActions(TrafficClass.ClaudeProcessOnOpenPath, false) == (true, false)
            && TrafficWatch.ConnectionActions(TrafficClass.BlockedHostOnOpenPath, false) == (true, false)
            && TrafficWatch.ConnectionActions(TrafficClass.Protected, false) == (false, false));
        Check("log inbound follows proxy group",
            TrafficWatch.LogInbound(tc.Mihomo.ProtectedGroup, tc) == tc.Mihomo.ProtectedListener.Name
            && TrafficWatch.LogInbound("AEG-GENERAL", tc) == "log:普通入口");
        Check("coverage requires v4 and v6", FirewallPolicy.CoverageProblems(fwExe, new[] { v4, v6 }).Count == 0 && FirewallPolicy.CoverageProblems(fwExe, new[] { v4 }).Count == 1);
        Check("coverage requires addresses and enabled", FirewallPolicy.CoverageProblems(fwExe, new[] { v4, v6 with { Remote = new[] { "Any" } } }).Count == 1 && FirewallPolicy.CoverageProblems(fwExe, new[] { v4, v6 with { Enabled = false } }).Count == 1);
        var tempRoot = Path.Combine(Environment.CurrentDirectory, ".tmp-aeg-tests-" + Guid.NewGuid().ToString("N"));
        try
        {
            var embedded = Path.Combine(tempRoot, "Claude-Data", "profile", "claude-code", "version", "hash");
            Directory.CreateDirectory(embedded);
            File.WriteAllText(Path.Combine(embedded, "claude.exe"), "");
            Check("embedded code discovery", Aeg.Core.Apps.ProtectedAppResolver.EmbeddedCodePaths(tempRoot).Count == 1);
            var hostPath = Path.Combine(tempRoot, "traffic", "hosts.json");
            var hostTable = new TrafficHostTable();
            hostTable.Add("unique", "example.com", "protected", timestamp);
            hostTable.SaveFile(hostPath);
            var restoredHosts = new TrafficHostTable();
            restoredHosts.LoadFile(hostPath);
            Check("host table round trip", restoredHosts.Entries.Single().Host == "example.com" && restoredHosts.Entries.Single().Count == 1);
        }
        finally { Directory.Delete(tempRoot, true); }
        var envVariants = Aeg.Core.Apps.AppLauncher.BuildClaudeEnvironment(new Dictionary<string, string> { ["HTTPS_PROXY"] = "x", ["https_proxy"] = "y", ["aLl_PrOxY"] = "z" }, 7901, new CodePrivacyEnv());
        Check("environment deduplicates case and respects privacy off", envVariants.Keys.Count(k => k.Equals("HTTPS_PROXY", StringComparison.OrdinalIgnoreCase)) == 1 && !envVariants.ContainsKey("ALL_PROXY") && !envVariants.ContainsKey("DISABLE_TELEMETRY"));
        var proxyJson = Aeg.Core.Apps.CodeProxy.WithProxy(null, 7901)!;
        Check("code proxy rejects wildcard", !Aeg.Core.Apps.CodeProxy.IsPinned(proxyJson.Replace("localhost,127.0.0.1,::1", "*"), 7901));
        Check("code proxy rejects lowercase mismatch", !Aeg.Core.Apps.CodeProxy.IsPinned(proxyJson.Replace("\"https_proxy\": \"http://127.0.0.1:7901\"", "\"https_proxy\": \"http://127.0.0.1:7897\""), 7901));
        Check("code proxy rejects all proxy", !Aeg.Core.Apps.CodeProxy.IsPinned(proxyJson.Replace("\"env\": {", "\"env\": {\"all_proxy\":\"x\","), 7901));
        Check("system proxy conflict", Aeg.Core.Apps.CodeProxy.EnvConflict(new[] { KeyValuePair.Create("HTTPS_PROXY", "http://localhost:7897") }, 7901) && Aeg.Core.Apps.CodeProxy.EnvConflict(new[] { KeyValuePair.Create("no_proxy", "*") }, 7901) && !Aeg.Core.Apps.CodeProxy.EnvConflict(new[] { KeyValuePair.Create("HTTPS_PROXY", "http://localhost:7901") }, 7901));
        string Line(string payload) => System.Text.Json.JsonSerializer.Serialize(new { payload });
        var log1 = LogStream.ParseLogLine(Line("[TCP] 127.0.0.1:51234(claude.exe) --> api.example.com:443 match Match using AEG-GENERAL"));
        var log2 = LogStream.ParseLogLine(Line("[TCP] 127.0.0.1:51234 --> api.example.com:443 using AEG-PROTECTED"));
        var log3 = LogStream.ParseLogLine(Line("[UDP] 127.0.0.1:1234 --> [2001:db8::1]:53 using AEG-PROTECTED"));
        Check("log parses process and match", log1 is { SourcePort: 51234, ProcessName: "claude.exe", Host: "api.example.com", Port: 443, Proxy: "AEG-GENERAL" });
        Check("log parses without process", log2 is { ProcessName: null, Proxy: "AEG-PROTECTED" });
        Check("log parses UDP IPv6", log3 is { Host: "2001:db8::1", Port: 53 });
        Check("log rejects garbage", LogStream.ParseLogLine("junk") is null && LogStream.ParseLogLine(Line("junk")) is null);
        Check("protected port user classification", TrafficWatch.ProtectedPortUser(null, pp) == ProtectedPortUserKind.Unknown && TrafficWatch.ProtectedPortUser(pp[0], pp) == ProtectedPortUserKind.Claude && TrafficWatch.ProtectedPortUser(@"C:\x\tool.exe", pp) == ProtectedPortUserKind.Other);

        // --- egress comparison -------------------------------------------------
        Check("exact IPv4 match", EgressProbe.Matches("203.0.113.7", "203.0.113.7"));
        Check("IPv4 mismatch is false", !EgressProbe.Matches("203.0.113.7", "203.0.113.8"));
        Check("CIDR /24 inside", EgressProbe.Matches("203.0.113.7", "203.0.113.0/24"));
        Check("CIDR /24 outside", !EgressProbe.Matches("203.0.114.7", "203.0.113.0/24"));
        Check("CIDR /33 is invalid", !EgressProbe.Matches("203.0.113.7", "203.0.113.0/33"));
        Check("empty observed never matches", !EgressProbe.Matches("", "203.0.113.7"));
        Check("IPv6 exact", EgressProbe.Matches("2001:db8::1", "2001:db8::1"));

        // --- IP detection ------------------------------------------------------
        Check("detects IPv4", EgressProbe.LooksLikeIp("203.0.113.7"));
        Check("detects IPv6", EgressProbe.LooksLikeIp("2001:db8::1"));
        Check("rejects HTML (captive portal)", !EgressProbe.LooksLikeIp("<html>login"));
        Check("rejects empty", !EgressProbe.LooksLikeIp(""));

        // --- DNS endpoint parsing ---------------------------------------------
        var (h1, p1) = DnsReachability.Endpoint("https://dns.example.com/dns-query#GROUP");
        Check("https name + default 443", h1 == "dns.example.com" && p1 == 443);

        var (h2, p2) = DnsReachability.Endpoint("tls://198.51.100.1:853");
        Check("tls ip + explicit 853", h2 == "198.51.100.1" && p2 == 853);

        var (h3, p3) = DnsReachability.Endpoint("198.51.100.2");
        Check("bare ip defaults to 53", h3 == "198.51.100.2" && p3 == 53);

        // --- DNS classification ----------------------------------------------
        var forbidden = new[] { "dhcp://", "system" };
        Check("system resolver is forbidden",
            RuntimeDnsConfig.IsForbiddenScheme("system", forbidden));
        Check("dhcp scheme is forbidden",
            RuntimeDnsConfig.IsForbiddenScheme("dhcp://192.168.1.1", forbidden));
        Check("DoH is not forbidden",
            !RuntimeDnsConfig.IsForbiddenScheme("https://dns.example/dns-query", forbidden));
        Check("plain UDP is detected",
            RuntimeDnsConfig.IsPlainUdp("198.51.100.3"));
        Check("DoH is not plain UDP",
            !RuntimeDnsConfig.IsPlainUdp("https://dns.example/dns-query"));
        Check("DoT is encrypted",
            RuntimeDnsConfig.IsEncrypted("tls://198.51.100.1:853"));

        // --- runtime YAML readers --------------------------------------------
        const string yaml = """
mixed-port: 7897
dns:
  enable: true
  listen: :53
  respect-rules: false
  default-nameserver:
    - system
    - 198.51.100.4
  nameserver:
    - 198.51.100.5
    - https://doh.example/dns-query
  proxy-server-nameserver:
    - https://doh.example/dns-query
  nameserver-policy:
    "+.example.com":
      - https://securedns.example/dns-query
listeners:
  - name: protected-in
    type: mixed
    listen: 127.0.0.1
    port: 7901
    proxy: PROTECTED-GROUP
rules:
  - DOMAIN-SUFFIX,example.com,PROTECTED-GROUP
""";
        var tmpYaml = Path.Combine(Path.GetTempPath(), $"aeg-test-{Guid.NewGuid():N}.yaml");
        File.WriteAllText(tmpYaml, yaml);

        var dns = RuntimeDnsConfig.TryLoad(tmpYaml);
        Check("yaml: dns block parsed", dns is not null);
        Check("yaml: listen read", dns!.Listen == ":53");
        Check("yaml: nameserver list", dns.Nameserver.Count == 2);
        Check("yaml: default-nameserver list", dns.DefaultNameserver.Count == 2);
        Check("yaml: proxy-server-nameserver", dns.ProxyServerNameserver.Count == 1);
        Check("yaml: nameserver-policy key found",
            dns.NameserverPolicyKeys.Any(k => k.Contains("example.com")));

        var listeners = RuntimeListeners.TryLoad(tmpYaml);
        Check("yaml: one listener", listeners.Count == 1);
        Check("yaml: listener port", listeners[0].Port == 7901);
        Check("yaml: listener proxy", listeners[0].Proxy == "PROTECTED-GROUP");
        Check("yaml: listener bind", listeners[0].Listen == "127.0.0.1");

        File.Delete(tmpYaml);

        // --- rule naming ------------------------------------------------------
        var tagA = FirewallPolicy.StableTag(@"C:\Program Files\Foo\claude.exe");
        var tagB = FirewallPolicy.StableTag(@"C:\Program Files\Foo\claude.exe");
        var tagC = FirewallPolicy.StableTag(@"C:\Program Files\Bar\claude.exe");
        Check("stable tag is deterministic", tagA == tagB);
        Check("different paths differ", tagA != tagC);
        Check("tag has fixed length", tagA.Length == 8);
        Check("tag has no path characters",
            !tagA.Contains('\\') && !tagA.Contains(':') && !tagA.Contains('/'));

        // --- NRPT normalisation ----------------------------------------------
        Check("NRPT normalise strips dots",
            NrptPolicy.Normalize(".Example.COM.") == "example.com");
        Check("NRPT normalise is comparable",
            NrptPolicy.Normalize(".claude.ai") == NrptPolicy.Normalize("claude.ai"));

        // --- DnsQuery result classification ------------------------------------
        Check("refused answer counts as fail-closed",
            DnsQuery.IsRefusedOrNoAnswer(new DnsQuery.Answer(5, 0)));
        Check("nxdomain answer counts as fail-closed",
            DnsQuery.IsRefusedOrNoAnswer(new DnsQuery.Answer(3, 0)));
        Check("timeout answer counts as fail-closed",
            DnsQuery.IsRefusedOrNoAnswer(new DnsQuery.Answer(-1, 0)));
        Check("answer with records is NOT fail-closed",
            !DnsQuery.IsRefusedOrNoAnswer(new DnsQuery.Answer(0, 3)));
        Check("describe refuses", DnsQuery.Describe(new DnsQuery.Answer(5, 0)) == "REFUSED（0 条记录）");
        Check("describe timeout", DnsQuery.Describe(new DnsQuery.Answer(-1, 0)) == "无应答（超时）");

        // --- config validation ------------------------------------------------
        Check("loopback config accepted", Validate(Config(pipe: "mihomo"), ok: true));
        Check("remote controller rejected",
            Validate(Config(url: "http://192.0.2.10:9090"), ok: false));
        Check("no transport rejected", Validate(Config(), ok: false));
        Check("bad port rejected", Validate(Config(pipe: "mihomo", port: 0), ok: false));

        // --- maintenance mode demotion ----------------------------------------
        var violation = new InvariantResult("RT-01", false, "group missing", true);
        var inconclusive = new InvariantResult("RT-01", false, "controller unavailable", false);
        var healthy = new InvariantResult("RT-01", true, "all good", false);

        Check("maintenance: violation demoted to inconclusive",
            !MaintenancePolicy.Demote(true, violation).IsViolation
            && MaintenancePolicy.Demote(true, violation).Detail.StartsWith("维护中", StringComparison.Ordinal));
        Check("maintenance: inconclusive stays inconclusive",
            !MaintenancePolicy.Demote(true, inconclusive).IsViolation
            && MaintenancePolicy.Demote(true, inconclusive).Detail == "controller unavailable");
        Check("maintenance: healthy stays healthy",
            MaintenancePolicy.Demote(true, healthy).Ok);
        Check("non-maintenance: violation stays violation",
            MaintenancePolicy.Demote(false, violation).IsViolation);
        Check("non-maintenance: healthy stays healthy",
            MaintenancePolicy.Demote(false, healthy).Ok);

        // --- per-node confirmed egress (PLAN-v2 3.4) ------------------------
        var egress = new EgressSection { Expected = "203.0.113.7" };
        egress.MigrateLegacyExpected("node-a");
        Check("legacy expected migrates to the pinned node",
            egress.ConfirmedFor("node-a").SequenceEqual(new[] { "203.0.113.7" }));
        Check("legacy expected does not leak to other nodes",
            !EgressProbe.IsConfirmed(egress, "node-b", "203.0.113.7"));
        egress.MigrateLegacyExpected("node-b");
        Check("migration runs once (existing confirmed set wins)",
            egress.ConfirmedFor("node-b").Count == 0);
        egress.Confirmed["node-b"] = new List<string> { "198.51.100.0/24", "192.0.2.9" };
        Check("confirmed: CIDR entry matches", EgressProbe.IsConfirmed(egress, "node-b", "198.51.100.42"));
        Check("confirmed: second exact entry matches", EgressProbe.IsConfirmed(egress, "node-b", "192.0.2.9"));
        Check("confirmed: unseen IP is not confirmed", !EgressProbe.IsConfirmed(egress, "node-b", "192.0.2.10"));
        Check("confirmed: unknown node has nothing confirmed", !EgressProbe.IsConfirmed(egress, "node-z", "192.0.2.9"));

        // --- network rule: ASN + country --------------------------------------
        var net = new EgressSection
        {
            AllowedAsns = new List<string> { "AS64500" },
            AllowedCountries = new List<string> { "TW" }
        };
        EgressVerdict J(EgressInfo i) => EgressPolicy.Judge(net, "any-node", i, out _);
        Check("network rule: allowed ASN + country passes regardless of IP",
            J(new EgressInfo("192.0.2.1", "TW", "AS64500")) == EgressVerdict.Allowed
            && J(new EgressInfo("198.51.100.77", "tw", "as64500")) == EgressVerdict.Allowed);
        Check("network rule: other ASN is rejected", J(new EgressInfo("192.0.2.1", "TW", "AS64501")) == EgressVerdict.Rejected);
        Check("network rule: other country is rejected", J(new EgressInfo("192.0.2.1", "JP", "AS64500")) == EgressVerdict.Rejected);
        Check("network rule: missing labels are unknown, never allowed",
            J(new EgressInfo("192.0.2.1", null, "AS64500")) == EgressVerdict.Unknown
            && J(new EgressInfo("192.0.2.1", "TW", null)) == EgressVerdict.Unknown);
        Check("network rule off -> confirmed-IP mode",
            EgressPolicy.Judge(egress, "node-b", new EgressInfo("192.0.2.9", null, null), out _) == EgressVerdict.Allowed
            && EgressPolicy.Judge(egress, "node-b", new EgressInfo("192.0.2.10", "TW", "AS64500"), out _) == EgressVerdict.Rejected);
        Check("ASN normalization", EgressPolicy.NormalizeAsn("as64500 Example Org") == "AS64500"
                                   && EgressPolicy.NormalizeAsn("64500") == "AS64500");
        var parsed = EgressProbe.ParseLookup(
            "{\"ip\":\"192.0.2.1\",\"city\":\"X\",\"country\":\"TW\",\"org\":\"AS64500 Example Org\"}", out var desc);
        Check("lookup parse: ip, country, ASN from org",
            parsed is { Ip: "192.0.2.1", Country: "TW", Asn: "AS64500" } && desc == "TW · X · AS64500 Example Org");
        Check("lookup parse: captive HTML is null", EgressProbe.ParseLookup("<html>login</html>", out _) is null);
        Check("lookup parse: org without ASN leaves ASN null (judged unknown)",
            EgressProbe.ParseLookup("{\"ip\":\"192.0.2.1\",\"country\":\"TW\",\"org\":\"Example\"}", out _) is { Asn: null });

        // --- Claude REJECT rules on the ordinary path (PF-25 / RT-16) -------------
        var domains = new List<string> { "anthropic.com", "claude.ai" };
        RuntimeRule R(string type, string payload, string proxy) => new(type, payload, proxy);
        var good = new List<RuntimeRule>
        {
            R("DomainSuffix", "anthropic.com", "REJECT"), R("DomainSuffix", "claude.ai", "REJECT"), R("Match", "", "DIRECT")
        };
        var patterns = tc.Mihomo.ProtectedProcessPatterns;
        var processRules = patterns.Select(p => R("processpathregex", p, "REJECT")).ToList();
        var completeRules = processRules.Concat(good).ToList();
        Check("process reject rules pass before first non-reject", ClaudeRejectRules.EvaluateProcessRules(completeRules, patterns, "REJECT", out _) && ClaudeRejectRules.Evaluate(completeRules, domains, "REJECT", out _));
        Check("missing process reject rule fails", !ClaudeRejectRules.EvaluateProcessRules(completeRules.Skip(1).ToList(), patterns, "REJECT", out _));
        var lateRules = processRules.Skip(1).Concat(good).Append(processRules[0]).ToList();
        Check("late process reject rule fails", !ClaudeRejectRules.EvaluateProcessRules(lateRules, patterns, "REJECT", out _));
        bool MatchesProcess(string path) => patterns.Any(pattern => System.Text.RegularExpressions.Regex.IsMatch(path, pattern));
        Check("process patterns match protected executables", MatchesProcess(@"C:\Users\u\Claude-Data\p\claude-code\1.2\abc\claude.exe")
            && MatchesProcess(@"C:\Program Files\WindowsApps\Claude_123\app\Claude.exe")
            && MatchesProcess(@"C:\Users\u\.local\bin\claude.exe")
            && MatchesProcess(@"C:\Users\u\AiEgressGuard\browser\firefox\firefox.exe")
            && MatchesProcess(@"C:\Users\u\AiEgressGuard\browser\firefox\crashreporter.exe"));
        Check("process patterns exclude unrelated executables", !MatchesProcess(@"C:\Windows\System32\curl.exe") && !MatchesProcess(@"C:\x\claude-code-helper\x.exe"));
        Check("reject rules: our generated head passes", ClaudeRejectRules.Evaluate(good, domains, "REJECT", out _));
        Check("reject rules: subscription rules replaced ours -> fail",
            !ClaudeRejectRules.Evaluate(new List<RuntimeRule> { R("DomainSuffix", "example.com", "Proxy"), R("Match", "", "DIRECT") },
                domains, "REJECT", out var why1) && why1.Contains("缺少"));
        Check("reject rules: an earlier DIRECT rule shadows the reject -> fail",
            !ClaudeRejectRules.Evaluate(new List<RuntimeRule>
            {
                R("DomainSuffix", "anthropic.com", "REJECT"), R("DomainKeyword", "claude", "DIRECT"),
                R("DomainSuffix", "claude.ai", "REJECT"), R("Match", "", "DIRECT")
            }, domains, "REJECT", out var why2) && why2.Contains("不在最前面"));
        Check("reject rules: one domain missing -> fail",
            !ClaudeRejectRules.Evaluate(new List<RuntimeRule> { R("DomainSuffix", "claude.ai", "REJECT"), R("Match", "", "DIRECT") },
                domains, "REJECT", out _));
        Check("reject rules: empty rule list -> fail", !ClaudeRejectRules.Evaluate(new List<RuntimeRule>(), domains, "REJECT", out _));
        Check("reject rules: case and leading dot tolerated",
            ClaudeRejectRules.Evaluate(new List<RuntimeRule>
            {
                R("domainsuffix", ".Anthropic.com", "reject"), R("DOMAIN", "claude.ai", "REJECT"), R("Match", "", "DIRECT")
            }, domains, "REJECT", out _));

        // --- remediation mapping (PLAN-v2 4.2) -----------------------------------
        var rcfg = new GuardConfig();
        rcfg.Mihomo.PinnedEgress = "x";
        CheckResult F(string id, string detail = "") => new() { Id = id, Title = id, Status = CheckStatus.Fail, Detail = detail };
        IEnumerable<RemedyKind> K(CheckResult r) => Remediation.For(r, rcfg).Select(x => x.Kind);
        Check("remedy: passing check offers nothing",
            !Remediation.For(new CheckResult { Id = "PF-01", Title = "t", Status = CheckStatus.Pass }, rcfg).Any());
        Check("remedy: controller down -> start Clash", K(F("PF-01")).SequenceEqual(new[] { RemedyKind.StartClash }));
        Check("remedy: group/listener drift -> reprovision", K(F("PF-03")).SequenceEqual(new[] { RemedyKind.Reprovision }));
        Check("remedy: wrong mode -> rule mode", K(F("PF-22")).SequenceEqual(new[] { RemedyKind.SetRuleMode }));
        Check("remedy: firewall coverage -> elevated arm",
            Remediation.For(F("PF-10"), rcfg).Single() is { Kind: RemedyKind.ArmPolicy, NeedsAdmin: true });
        Check("remedy: node down without candidates -> retry only",
            K(F("PF-11", "固定节点当前连不上（延迟测试超时）")).SequenceEqual(new[] { RemedyKind.Recheck }));
        rcfg.Mihomo.CandidateEgress = new List<string> { "x", "y" };
        Check("remedy: node down with candidates -> retry + failover",
            K(F("PF-11", "固定节点当前连不上（延迟测试超时）")).SequenceEqual(new[] { RemedyKind.Recheck, RemedyKind.Failover }));
        Check("remedy: exit rejected by network rule -> move to a vetted candidate",
            K(F("PF-11", "出口运营商 AS64501 / 国家 JP 不在允许范围")).SequenceEqual(new[] { RemedyKind.Failover }));
        Check("remedy: pinned node gone -> failover, never a rewrite that lands in the same place",
            K(F("PF-03", Preflight.PinnedGoneDetail + "（可能改名了）")).SequenceEqual(new[] { RemedyKind.Failover })
            && K(F("PF-04", Preflight.PinnedGoneDetail)).SequenceEqual(new[] { RemedyKind.Failover }));
        Check("remedy: old Clash config -> reprovision; probe left open -> restore",
            K(F("PF-26", "Clash 配置是旧版")).SequenceEqual(new[] { RemedyKind.Reprovision })
            && K(F("PF-26", "探测通道当前选择不是拒绝")).SequenceEqual(new[] { RemedyKind.RestoreSelection }));
        Check("remedy: PF-25 maps each cause to its fix",
            K(F("PF-25", "Clash 运行模式是 global；缺少以下 Claude 域名的拒绝规则：claude.ai；系统解析器能解析 claude.ai"))
                .SequenceEqual(new[] { RemedyKind.SetRuleMode, RemedyKind.Reprovision, RemedyKind.ArmPolicy }));

        // --- dedicated browser policies (PF-24 / RT-17) ---------------------------
        var bundledInstaller = Aeg.Core.Browser.BrowserManager.BundledInstaller;
        Check("browser bundled installer path", bundledInstaller == Path.Combine(AppContext.BaseDirectory, "redist", "firefox-esr-setup.exe"));
        var browserRepo = new DirectoryInfo(AppContext.BaseDirectory);
        while (browserRepo is not null && !Directory.Exists(Path.Combine(browserRepo.FullName, "assets"))) browserRepo = browserRepo.Parent;
        var browserManifestPath = browserRepo is null ? null : Path.Combine(browserRepo.FullName, "assets", "browser-release.json");
        using var browserManifest = browserManifestPath is not null && File.Exists(browserManifestPath)
            ? System.Text.Json.JsonDocument.Parse(File.ReadAllText(browserManifestPath)) : null;
        var browserRelease = browserManifest?.RootElement;
        Check("browser bundled release manifest", browserRelease is not null
            && browserRelease.Value.GetProperty("version").GetString()!.EndsWith("esr", StringComparison.OrdinalIgnoreCase)
            && System.Text.RegularExpressions.Regex.IsMatch(browserRelease.Value.GetProperty("sha256").GetString()!, "\\A[0-9a-fA-F]{64}\\z")
            && browserRelease.Value.GetProperty("fileName").GetString()!.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
        var pol = Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901);
        var newBrowserConfig = Bootstrap.CreateBuiltinDraft("");
        var oldBrowserConfig = System.Text.Json.JsonSerializer.Deserialize<GuardConfig>("{}", GuardConfig.JsonOptions)!;
        Check("browser new configuration saves login", newBrowserConfig.BrowserPrivateMode == false);
        Check("browser old configuration stays private", oldBrowserConfig.BrowserPrivateMode is null && Aeg.Core.Browser.BrowserManager.LaunchArguments(privateMode: oldBrowserConfig.BrowserPrivateMode).Contains("-private"));
        var privatePolicy = Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, true);
        var normalPolicy = Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, false);
        Check("browser launch mode arguments", Aeg.Core.Browser.BrowserManager.LaunchArguments(privateMode: true).Contains("-private") && !Aeg.Core.Browser.BrowserManager.LaunchArguments(privateMode: false).Contains("-private"));
        Check("browser private policy mode", privatePolicy.Contains("browser.privatebrowsing.autostart") && !normalPolicy.Contains("browser.privatebrowsing.autostart"));
        var privateNode = System.Text.Json.Nodes.JsonNode.Parse(privatePolicy)!;
        var normalNode = System.Text.Json.Nodes.JsonNode.Parse(normalPolicy)!;
        privateNode["policies"]!["Preferences"]!.AsObject().Remove("browser.privatebrowsing.autostart");
        Check("browser other policies unchanged", System.Text.Json.Nodes.JsonNode.DeepEquals(privateNode, normalNode));
        Check("browser policies: proxy pinned to the listener port", pol.Contains("\"127.0.0.1:7901\""));
        Check("browser policies: proxy and DNS-over-proxy locked",
            pol.Contains("\"UseProxyForDNS\": true") && pol.Contains("\"Locked\": true"));
        Check("browser policies: WebRTC disabled and locked",
            System.Text.RegularExpressions.Regex.IsMatch(pol, "\"media.peerconnection.enabled\":\\s*\\{\\s*\"Value\": false,\\s*\"Status\": \"locked\""));
        Check("browser policies: extensions blocked", pol.Contains("\"installation_mode\": \"blocked\""));
        Check("browser policies: port change changes the file (tamper detection basis)",
            pol != Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7902));
        Check("remedy: browser not installed -> install offered",
            Remediation.For(new CheckResult { Id = "PF-24", Title = "t", Status = CheckStatus.Untested, Detail = "专用浏览器未安装（只影响）" }, rcfg)
                .Single().Kind == RemedyKind.InstallBrowser);
        Check("remedy: tampered policies -> rewrite; bad signature -> reinstall",
            K(F("PF-24", "firefox.exe 签名无效；策略文件 policies.json 与启动器生成的不一致"))
                .SequenceEqual(new[] { RemedyKind.InstallBrowser, RemedyKind.RewriteBrowserPolicies }));

        // --- the shipped example config must load with this build -----------------
        var repoRoot = new DirectoryInfo(AppContext.BaseDirectory);
        while (repoRoot is not null && !File.Exists(Path.Combine(repoRoot.FullName, "AiEgressGuard.sln"))) repoRoot = repoRoot.Parent;
        var example = repoRoot is null ? null : Path.Combine(repoRoot.FullName, "examples", "guard.config.example.jsonc");
        GuardConfig? exCfg = null;
        try { if (example is not null) exCfg = GuardConfig.Load(example); } catch { }
        Check("example config loads and validates", exCfg is not null);
        Check("example config uses the network rule, 4 Claude domains, dedicated browser",
            exCfg is not null && EgressPolicy.UsesNetworkRule(exCfg.Egress)
            && exCfg.Dns.ClaudeDomains.Count == 4 && exCfg.Dns.ClaudeDomains.Contains("claudeusercontent.com")
            && exCfg.ProtectedApps.Any(a => a.Kind == "dedicated-browser")
            && !exCfg.Egress.ProbeEndpoints.Any(e => e.Contains("ping0", StringComparison.OrdinalIgnoreCase)));

        Check("NRPT namespaces come from the Claude domains (RT-11 and aeg protect agree)",
            new DnsSection().NrptNamespaces().SequenceEqual(new DnsSection().BlockedDomains().Select(d => "." + d))
            && new DnsSection().NrptNamespaces().Contains(".clau.de")
            && new DnsSection().NrptNamespaces().Contains(".claudemcpcontent.com")
            && !new DnsSection().NrptNamespaces().Contains(".withpersona.com"));

        // --- status export: shareable text ------------------------------------------
        // W43 D7: every address except loopback is masked whole, like the help text.
        Check("report: exit IPs masked, loopback kept",
            StatusReport.MaskIps("exit 198.51.100.77 via 127.0.0.1:7901, dns tls://1.1.1.1:853 and 223.5.5.5")
            == "exit <ip> via 127.0.0.1:7901, dns tls://<ip>:853 and <ip>");
        var rcfg2 = new GuardConfig();
        rcfg2.Mihomo.PinnedEgress = "node-x";
        rcfg2.Egress.AllowedAsns = new List<string> { "AS64500" };
        var rOutcome = new PreflightOutcome(
            new List<CheckResult>
            {
                new() { Id = "PF-01", Title = "ctl", Status = CheckStatus.Pass, Detail = "ok" },
                new() { Id = "PF-22", Title = "mode", Status = CheckStatus.Fail, Detail = "global" }
            },
            new List<Aeg.Core.Apps.ResolvedApp>(), "v1", null, "203.0.113.9", "CC · AS64500");
        var rText = StatusReport.Build(new StatusReport.Input(DateTimeOffset.Now, rcfg2, GuardState.Blocked, "有问题需要处理",
            rOutcome, null, false, new[] { "[22:00:00] observed 203.0.113.9" }));
        Check("report: verdict, every check, fixes, log, and no raw IP",
            rText.Contains("有 1 项需要处理（PF-22）") && rText.Contains("PF-01") && rText.Contains("切回「规则」模式")
            && rText.Contains("node-x") && rText.Contains("observed <ip>") && !rText.Contains("203.0.")
            && rText.Contains("运行时监控") && rText.Contains("（未开启）"));

        // --- one-click flow: what may be fixed unattended (PLAN-v2 4.6) ----------
        Check("auto-fix: admin / decision / download never automatic",
            !LaunchFlow.IsAutoFixable(RemedyKind.ArmPolicy) && !LaunchFlow.IsAutoFixable(RemedyKind.ConfirmEgress)
            && !LaunchFlow.IsAutoFixable(RemedyKind.InstallBrowser)
            && !LaunchFlow.IsAutoFixable(RemedyKind.OpenFirewallSettings));
        Check("auto-fix: mode, selection, Clash start, policies, candidate failover are automatic",
            LaunchFlow.IsAutoFixable(RemedyKind.SetRuleMode) && LaunchFlow.IsAutoFixable(RemedyKind.RestoreSelection)
            && LaunchFlow.IsAutoFixable(RemedyKind.StartClash) && LaunchFlow.IsAutoFixable(RemedyKind.RewriteBrowserPolicies)
            && LaunchFlow.IsAutoFixable(RemedyKind.Failover));
        Check("auto-fix: reprovision supersedes a separate Clash start (one restart, not two)",
            LaunchFlow.AutoFixes(new[] { Remediation.StartClash, Remediation.Reprovision, Remediation.SetRuleMode }, false)
                .Select(r => r.Kind).SequenceEqual(new[] { RemedyKind.Reprovision }));
        Check("auto-fix: hand-edited script is left to the user",
            LaunchFlow.AutoFixes(new[] { Remediation.StartClash, Remediation.Reprovision, Remediation.Arm }, true)
                .Select(r => r.Kind).SequenceEqual(new[] { RemedyKind.StartClash }));
        Check("auto-fix: main buttons stop before admin and decisions",
            LaunchFlow.AutoFixes(new[] { Remediation.Arm, Remediation.ConfirmEgress }, false).Count == 0);

        // --- one-click repair: stage order (PLAN-v2 4.7) --------------------------
        var allFixes = new[]
        {
            Remediation.Recheck, Remediation.InstallBrowser, Remediation.Arm, Remediation.Failover,
            Remediation.SetRuleMode, Remediation.RewritePolicies, Remediation.Reprovision, Remediation.StartClash
        };
        var skipped = new HashSet<RemedyKind>();
        var stages = new List<RepairStage>();
        for (var i = 0; i < 10; i++)
        {
            var st = LaunchFlow.Next(allFixes, false, skipped);
            if (st.Stage == RepairStage.None) break;
            stages.Add(st.Stage);
            skipped.UnionWith(st.Fixes.Select(f => f.Kind));
        }
        Check("repair: root cause, quick fixes, switch, browser prerequisite, admin, in that order",
            stages.SequenceEqual(new[] { RepairStage.Root, RepairStage.Root, RepairStage.Quick, RepairStage.Switch, RepairStage.Decide, RepairStage.Admin }));
        Check("repair: quick fixes run together",
            LaunchFlow.Next(new[] { Remediation.SetRuleMode, Remediation.RewritePolicies }, false).Fixes.Count == 2);
        Check("repair: a hand-edited script does not hold up the stages behind it",
            LaunchFlow.Next(new[] { Remediation.Reprovision, Remediation.SetRuleMode }, true).Stage == RepairStage.Quick
            && LaunchFlow.Next(new[] { Remediation.Reprovision }, true).Stage == RepairStage.Decide);
        Check("repair: retry alone is not a repair step",
            LaunchFlow.Next(new[] { Remediation.Recheck }, false).Stage == RepairStage.None);
        var fpCfg = new GuardConfig();
        fpCfg.Mihomo.PinnedEgress = "a";
        var fpOutcome = new PreflightOutcome(new List<CheckResult> { new() { Id = "PF-11", Title = "t", Status = CheckStatus.Fail } },
            new List<Aeg.Core.Apps.ResolvedApp>(), null, null);
        var fpStep = new RepairStep(RepairStage.Switch, new[] { Remediation.Failover });
        var fp1 = LaunchFlow.Fingerprint(fpOutcome, fpStep, fpCfg);
        fpCfg.Mihomo.PinnedEgress = "b";
        Check("repair: same failure on a new node is progress, not a loop", fp1 != LaunchFlow.Fingerprint(fpOutcome, fpStep, fpCfg));

        // --- candidates follow the subscription (PLAN-v2 3.5) ----------------------
        var nodeRule = new CandidateRule { Include = new List<string> { "native" }, Exclude = new List<string> { "bad" } };
        Check("nodes: rule needs an include and no exclude",
            NodeSync.Matches(nodeRule, "tw native a1") && !NodeSync.Matches(nodeRule, "tw plain")
            && !NodeSync.Matches(nodeRule, "native bad"));
        Check("nodes: survivors keep the user's order, new ones follow, a renamed one drops out",
            NodeSync.Merge(new[] { "native a1", "native old", "native a3", "native a2" },
                    new[] { "native a2", "native a3", "native a1", "native", "other" }, nodeRule)
                .SequenceEqual(new[] { "native a1", "native a3", "native a2", "native" }));
        Check("nodes: a node that stopped matching the rule drops out",
            !NodeSync.Merge(new[] { "manual" }, new[] { "manual", "native" }, nodeRule).Contains("manual"));

        // --- failover vets the exit before pinning (PLAN-v2 3.5) -------------------
        var vetProbes = new List<CandidateProbe>();
        var judged = new List<string>();
        var vetted = NodeFailover.PickFirstAllowed(new[] { "down", "wrong", "unknown", "good", "later" },
            n => n == "down" ? null : 50,
            n => { judged.Add(n); return n switch { "wrong" => (EgressVerdict.Rejected, "r"), "unknown" => (EgressVerdict.Unknown, "u"), _ => (EgressVerdict.Allowed, "a") }; },
            () => false, vetProbes);
        Check("vet: skips unreachable, rejected and unknown exits", vetted == "good");
        Check("vet: an unreachable node is never judged, and it stops at the first pass",
            judged.SequenceEqual(new[] { "wrong", "unknown", "good" }) && vetProbes.Count == 4);
        Check("vet: out of time ends the walk with no pick",
            NodeFailover.PickFirstAllowed(new[] { "a" }, _ => 1, _ => (EgressVerdict.Allowed, ""), () => true, new List<CandidateProbe>()) is null);

        // --- Claude Code stays on the protected port -------------------------------
        Check("code proxy: no file, no env block, or another port is not pinned",
            !Aeg.Core.Apps.CodeProxy.IsPinned(null, 7901) && !Aeg.Core.Apps.CodeProxy.IsPinned("{\"model\":\"x\"}", 7901)
            && !Aeg.Core.Apps.CodeProxy.IsPinned("{\"env\":{\"HTTPS_PROXY\":\"http://127.0.0.1:7897\",\"HTTP_PROXY\":\"http://127.0.0.1:7901\"}}", 7901));
        var pinnedJson = Aeg.Core.Apps.CodeProxy.WithProxy("{\"model\":\"x\",\"env\":{\"KEEP\":\"1\",\"HTTPS_PROXY\":\"http://127.0.0.1:7897\"},\"hooks\":{\"a\":[1]}}", 7901);
        Check("code proxy: pins both variables and keeps everything else",
            pinnedJson is not null && Aeg.Core.Apps.CodeProxy.IsPinned(pinnedJson, 7901)
            && pinnedJson.Contains("\"KEEP\"") && pinnedJson.Contains("\"model\"") && pinnedJson.Contains("\"hooks\"") && !pinnedJson.Contains("7897"));
        Check("code proxy: creates settings when there are none",
            Aeg.Core.Apps.CodeProxy.IsPinned(Aeg.Core.Apps.CodeProxy.WithProxy(null, 7901), 7901));
        Check("code proxy: unreadable settings are left alone",
            Aeg.Core.Apps.CodeProxy.WithProxy("not json", 7901) is null && Aeg.Core.Apps.CodeProxy.WithProxy("[1]", 7901) is null);
        Check("remedy: Claude Code off the port -> pin it, unattended, with the quick fixes",
            K(F("PF-27")).SequenceEqual(new[] { RemedyKind.PinCodeProxy }) && LaunchFlow.IsAutoFixable(RemedyKind.PinCodeProxy)
            && LaunchFlow.Next(new[] { Remediation.PinCodeProxy }, false).Stage == RepairStage.Quick);

        // --- other-apps route ------------------------------------------------------
        Check("route: status text separates a chosen node from a working one",
            new GeneralRouteStatus("n", true).Describe() == "走代理节点"
            && new GeneralRouteStatus("n", false).Describe().Contains("没开")
            && new GeneralRouteStatus(null, false).Describe() == "直连");
        Check("proxy guard read from verge.yaml",
            SystemProxy.GuardEnabled("a: 1\r\nenable_proxy_guard: true\r\nb: 2\r\n")
            && !SystemProxy.GuardEnabled("enable_proxy_guard: false\n") && !SystemProxy.GuardEnabled("x: 1\n"));

        // --- protected-browser link filter (PLAN-v2 2.5) ---------------------------
        var cd = new List<string> { "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com" };
        bool U(string s) => Aeg.Core.Browser.BrowserManager.IsAllowedUrl(s, cd, out _);
        Check("link: Claude login URL accepted", U("https://claude.ai/oauth/authorize?code=true&client_id=x&redirect_uri=y"));
        Check("link: subdomain accepted", U("https://console.anthropic.com/oauth/code/callback?code=x"));
        Check("link: surrounding whitespace tolerated", U("  https://claude.com/x \r\n"));
        Check("link: http rejected", !U("http://claude.ai/login"));
        Check("link: lookalike suffix rejected", !U("https://evilclaude.ai/") && !U("https://claude.ai.evil.example/"));
        Check("link: userinfo trick rejected", !U("https://claude.ai@evil.example/"));
        Check("link: non-default port rejected", !U("https://claude.ai:8443/"));
        Check("link: other schemes and junk rejected", !U("file:///C:/x") && !U("javascript:alert(1)") && !U("") && !U("claude.ai"));

        // --- restart readiness: a surviving old core must not count as ready ------
        var t0 = new DateTime(2026, 11, 2, 12, 0, 0, DateTimeKind.Utc);
        var old = new HashSet<int> { 100 };
        Check("restart: new core + rewritten runtime config -> fresh",
            ClashManager.IsFresh(old, new[] { 100, 200 }, t0, t0.AddSeconds(3)));
        Check("restart: only the old core still running -> not fresh",
            !ClashManager.IsFresh(old, new[] { 100 }, t0, t0.AddSeconds(3)));
        Check("restart: new core but runtime config not rewritten yet -> not fresh",
            !ClashManager.IsFresh(old, new[] { 200 }, t0, t0));
        Check("restart: no runtime config before, written now -> fresh",
            ClashManager.IsFresh(new HashSet<int>(), new[] { 300 }, null, t0));

        // --- persisted Verge selection (profiles.yaml) -----------------------------
        var prof = string.Join("\n", new[]
        {
            "current: u2", "items:",
            "- uid: u1", "  name: other", "  selected:", "  - name: AEG-PROTECTED", "    now: REJECT",
            "- uid: u2", "  name: mine", "  selected:", "  - name: GLOBAL", "    now: n-x",
            "  - name: AEG-PROTECTED", "    now: REJECT", "  extra:", "    total: 1",
            "- uid: u3", "  name: last", ""
        });
        var sel1 = ClashManager.WithSelection(prof, "u2", "AEG-PROTECTED", "AEG-PINNED-EGRESS");
        Check("verge selection: current item's entry rewritten",
            sel1.Contains("- uid: u2\n  name: mine\n  selected:\n  - name: GLOBAL\n    now: n-x\n  - name: AEG-PROTECTED\n    now: AEG-PINNED-EGRESS\n  extra:"));
        Check("verge selection: other profiles untouched",
            sel1.Contains("- uid: u1\n  name: other\n  selected:\n  - name: AEG-PROTECTED\n    now: REJECT\n"));
        var sel2 = ClashManager.WithSelection(sel1, "u2", "AEG-PINNED-EGRESS", "node A1|opt");
        Check("verge selection: missing entry appended inside the list",
            sel2.Contains("    now: AEG-PINNED-EGRESS\n  - name: AEG-PINNED-EGRESS\n    now: node A1|opt\n  extra:"));
        var sel3 = ClashManager.WithSelection(prof, "u3", "AEG-PROTECTED", "AEG-PINNED-EGRESS");
        Check("verge selection: item without a selected list gets one",
            sel3.EndsWith("- uid: u3\n  name: last\n  selected:\n  - name: AEG-PROTECTED\n    now: AEG-PINNED-EGRESS\n"));
        Check("verge selection: unknown profile leaves the file alone",
            ClashManager.WithSelection(prof, "nope", "AEG-PROTECTED", "x") == prof);
        Check("verge selection: value needing quotes is quoted",
            ClashManager.WithSelection(prof, "u2", "AEG-PROTECTED", "a: b").Contains("    now: 'a: b'"));
        Check("verge selection: CRLF preserved",
            ClashManager.WithSelection(prof.Replace("\n", "\r\n"), "u2", "GLOBAL", "n-y").Contains("  - name: GLOBAL\r\n    now: n-y\r\n"));

        // --- persisted Verge mode -------------------------------------------------
        Check("verge mode: global -> rule, other keys untouched",
            ClashManager.WithMode("mixed-port: 7897\nmode: global\nlog-level: info\n", "rule") == "mixed-port: 7897\nmode: rule\nlog-level: info\n");
        Check("verge mode: CRLF preserved",
            ClashManager.WithMode("mode: direct\r\nipv6: false\r\n", "rule") == "mode: rule\r\nipv6: false\r\n");
        Check("verge mode: nested 'mode:' keys are not top-level and stay",
            ClashManager.WithMode("tun:\n  mode: system\nmode: global\n", "rule") == "tun:\n  mode: system\nmode: rule\n");
        Check("verge mode: missing key appended", ClashManager.WithMode("ipv6: false\n", "rule").TrimEnd().EndsWith("mode: rule"));

        // --- system proxy setting edit (PLAN-v2 4.4) -----------------------------
        var vy = "enable_tun_mode: null\nenable_system_proxy: true\nverge_mixed_port: 7897\n";
        Check("system proxy: flips only that key",
            SystemProxy.WithSetting(vy, false) == "enable_tun_mode: null\nenable_system_proxy: false\nverge_mixed_port: 7897\n");
        Check("system proxy: null value is replaced", SystemProxy.WithSetting("enable_system_proxy: null\n", true).Contains("enable_system_proxy: true"));
        Check("system proxy: missing key is appended",
            SystemProxy.WithSetting("verge_mixed_port: 7897\n", true).TrimEnd().EndsWith("enable_system_proxy: true"));
        Check("system proxy: similar key name untouched",
            SystemProxy.WithSetting("enable_system_proxy_guard: true\nenable_system_proxy: true\n", false)
                .StartsWith("enable_system_proxy_guard: true\nenable_system_proxy: false"));

        // --- candidate failover selection --------------------------------------
        var fcfg = new GuardConfig();
        fcfg.Mihomo.PinnedEgress = "x";
        fcfg.Mihomo.CandidateEgress = new List<string> { "x", "a1", "a2", "a1", " ", "a3" };
        Check("failover order skips current node, blanks and duplicates",
            NodeFailover.Order(fcfg).SequenceEqual(new[] { "a1", "a2", "a3" }));
        var tried = new List<CandidateProbe>();
        var delays = new Dictionary<string, int?> { ["a1"] = null, ["a2"] = 120, ["a3"] = 80 };
        Check("failover picks the first reachable in order, not the fastest",
            NodeFailover.PickFirstReachable(NodeFailover.Order(fcfg), n => delays[n], tried) == "a2");
        Check("failover stops testing after the first reachable",
            tried.Select(p => p.Node).SequenceEqual(new[] { "a1", "a2" }));
        var none = new List<CandidateProbe>();
        Check("failover returns null when every candidate is down (fail-closed)",
            NodeFailover.PickFirstReachable(new[] { "a1", "a2" }, _ => null, none) is null && none.Count == 2);
        fcfg.Mihomo.CandidateEgress = new List<string>();
        Check("no candidates -> failover disabled", NodeFailover.Order(fcfg).Count == 0);

        // --- cross-process maintenance marker ---------------------------------
        var now = new DateTimeOffset(2026, 11, 2, 12, 0, 0, TimeSpan.FromHours(8));
        string Marker(DateTimeOffset until) =>
            "{\"reason\":\"restart\",\"until\":\"" + until.ToString("o") + "\",\"pid\":1}";

        Check("marker: unexpired window is active",
            MaintenanceWindow.Evaluate(Marker(now.AddSeconds(30)), now, out var why) && why == "restart");
        Check("marker: expired window is inactive",
            !MaintenanceWindow.Evaluate(Marker(now.AddSeconds(-1)), now, out _));
        Check("marker: window beyond the cap is ignored (no indefinite suspension)",
            !MaintenanceWindow.Evaluate(Marker(now.AddSeconds(MaintenanceWindow.MaxWindowSec + 60)), now, out _));
        Check("marker: window exactly at the cap is active",
            MaintenanceWindow.Evaluate(Marker(now.AddSeconds(MaintenanceWindow.MaxWindowSec)), now, out _));
        Check("marker: different UTC offset compares by instant",
            MaintenanceWindow.Evaluate(Marker(now.ToUniversalTime().AddSeconds(30)), now, out _));
        Check("marker: missing until is inactive",
            !MaintenanceWindow.Evaluate("{\"reason\":\"x\"}", now, out _));
        Check("marker: garbage is inactive",
            !MaintenanceWindow.Evaluate("not json", now, out _));
        Check("marker: non-object JSON is inactive",
            !MaintenanceWindow.Evaluate("[1,2]", now, out _));

        // --- ClashProvisioner script generation -------------------------------
        var cfg2 = Config(pipe: "mihomo", port: 7901);
        var script = ClashProvisioner.BuildScript(cfg2);
        var processLines = script.Split('\n').Select(line => line.Trim()).Where(line => line.StartsWith("\"PROCESS-PATH-REGEX,", StringComparison.Ordinal)).ToList();
        var processTexts = processLines.Select(line => System.Text.Json.JsonSerializer.Deserialize<string>(line.TrimEnd(','))!).ToList();
        Check("v3 script process rules are escaped correctly and ordered first",
            processTexts.SequenceEqual(cfg2.Mihomo.ProtectedProcessPatterns.Select(p => "PROCESS-PATH-REGEX," + p + ",REJECT"))
            && processLines.Count == 6
            && script.IndexOf("PROCESS-PATH-REGEX,", StringComparison.Ordinal) < script.IndexOf("DOMAIN-SUFFIX,", StringComparison.Ordinal)
            && script.IndexOf("DOMAIN-SUFFIX,", StringComparison.Ordinal) < script.IndexOf("MATCH,", StringComparison.Ordinal)
            && !ClashProvisioner.BuildLegacyV2ForTests(cfg2).Contains("PROCESS-PATH-REGEX", StringComparison.Ordinal));
        Check("script: v3 adds blocked domains and process lookup, v2 remains legacy",
            script.Contains("claudemcpcontent.com") && script.Contains("find-process-mode")
            && !ClashProvisioner.BuildLegacyV2ForTests(cfg2).Contains("claudemcpcontent.com")
            && !ClashProvisioner.BuildLegacyV2ForTests(cfg2).Contains("find-process-mode"));
        var dnsExtra = new DnsSection { ClaudeDomains = new() { "CLAUDE.AI.", "claude.ai" }, AdditionalBlockedDomains = new() { "Claude.Ai.", "EXAMPLE.COM." } };
        Check("blocked domains normalized and deduplicated", dnsExtra.BlockedDomains().SequenceEqual(new[] { "claude.ai", "example.com" }));
        var childEnv = Aeg.Core.Apps.AppLauncher.BuildClaudeEnvironment(new Dictionary<string, string> { ["https_proxy"] = "old", ["ALL_proxy"] = "bad" }, 7901, new CodePrivacyEnv { DISABLE_TELEMETRY = true });
        Check("child environment overrides proxy and removes all proxy", childEnv.Count == 4 && childEnv["HTTPS_PROXY"].EndsWith(":7901") && !childEnv.ContainsKey("all_proxy") && childEnv["DISABLE_TELEMETRY"] == "1");
        Check("environment block sorted and double terminated", Aeg.Core.Win.ProcessStarter.SerializeEnvironment(new Dictionary<string, string> { ["z"] = "2", ["A"] = "1" }) == "A=1\0z=2\0\0");
        Check("script: has managed marker",
            script.Contains(ClashProvisioner.ManagedMarker, StringComparison.Ordinal));
        Check("script: has listener", script.Contains("\"protected-in\"", StringComparison.Ordinal));
        Check("script: has protected group", script.Contains("\"AEG-PROTECTED\"", StringComparison.Ordinal));
        Check("script: rejects claude domain", script.Contains("DOMAIN-SUFFIX,claude.ai,REJECT", StringComparison.Ordinal));
        Check("script: wraps the subscription rules after the safety prefix", script.Contains(".concat(rejectRules, [aegToolsRule], outputRules)") && script.Contains("wrap('DIRECT')"));
        Check("script: other-apps group starts on DIRECT, probe group on REJECT",
            script.Contains("proxies: [\"DIRECT\"].concat(allNames)", StringComparison.Ordinal)
            && script.Contains("proxies: [reject].concat(nodeNames)", StringComparison.Ordinal)); // W43 B2: only real proxies
        Check("script: probe listener bound to the probe group",
            script.Contains("\"aeg-probe-in\"", StringComparison.Ordinal) && script.Contains("port: 7902", StringComparison.Ordinal)
            && script.Contains("proxy: \"AEG-PROBE\"", StringComparison.Ordinal));
        Check("script: uses rcode refused", script.Contains("rcode://refused", StringComparison.Ordinal));
        Check("script: pins listener port", script.Contains("port: 7901", StringComparison.Ordinal));
        Check("script: is JavaScript (no bare values)", !script.Contains("type: mixed", StringComparison.Ordinal));
        Check("script: a missing pinned node rejects, it does not abort the script",
            script.Contains("nodeNames.indexOf(pinned) >= 0 ? pinned : reject", StringComparison.Ordinal)); // W43 B2: type-gated names

        // --- telling an upgrade from a hand edit ----------------------------------
        Check("script state: fresh build is current", ClashProvisioner.Classify(script, cfg2) == ScriptState.Current);
        Check("script state: not ours", ClashProvisioner.Classify("function main(c){return c;}", cfg2) == ScriptState.Foreign);
        Check("script state: edited after generation",
            ClashProvisioner.Classify(script.Replace("claude.ai,REJECT", "claude.ai,DIRECT"), cfg2) == ScriptState.HandEdited);
        var cfgOther = Config(pipe: "mihomo", port: 7901);
        cfgOther.Mihomo.PinnedEgress = "another-node";
        Check("script state: written for another node is stale, not edited",
            ClashProvisioner.Classify(ClashProvisioner.BuildScript(cfgOther), cfg2) == ScriptState.Stale);
        var legacy = script.Contains("// AEG-HASH") ? ClashProvisioner.BuildLegacyV2ForTests(cfg2) : "";
        Check("script state: untouched v2 script upgrades without asking", ClashProvisioner.Classify(legacy, cfg2) == ScriptState.Stale);
        Check("script state: edited v2 script still asks",
            ClashProvisioner.Classify(legacy.Replace("MATCH,DIRECT", "MATCH,PROXY"), cfg2) == ScriptState.HandEdited);

        // The dns object uses hyphenated keys which are NOT valid bare JS identifiers; they must
        // be quoted (JSON-serialised), never emitted as `enhanced-mode: ...`. This bit us in W2.
        Check("script: hyphenated dns keys are quoted",
            !script.Contains("enhanced-mode:", StringComparison.Ordinal)
            && script.Contains("\"enhanced-mode\":", StringComparison.Ordinal));
        Check("script: nameserver-policy quoted",
            script.Contains("\"nameserver-policy\":", StringComparison.Ordinal)
            && !script.Contains("nameserver-policy:", StringComparison.Ordinal));
        Check("script: default-nameserver quoted",
            script.Contains("\"default-nameserver\":", StringComparison.Ordinal));
        // nameserver-policy keys must be "+.domain" (plus THEN dot): Mihomo rejects "+domain"
        // with "wildcard must occupy the entire label". This exact form bit us in W2.
        Check("script: nameserver-policy key is +.domain",
            script.Contains("\"+.anthropic.com\":", StringComparison.Ordinal)
            && !script.Contains("\"+anthropic.com\":", StringComparison.Ordinal));

        // Verify the generated script is valid JS by checking it has no BOM and balanced braces.
        var noBom = !script.StartsWith('\uFEFF');
        var braceBalance = script.Count(c => c == '{') == script.Count(c => c == '}');
        Check("script: no BOM", noBom);
        Check("script: no Annex B APIs or HTML comments", !System.Text.RegularExpressions.Regex.IsMatch(script, @"\b(?:escape|unescape|substr|__proto__|__defineGetter__|__defineSetter__|__lookupGetter__|__lookupSetter__|compile|getYear|setYear|toGMTString)\b|\.\s*(?:anchor|big|blink|bold|fixed|fontcolor|fontsize|italics|link|small|strike|sub|sup)\b|\[\s*['""'](?:anchor|big|blink|bold|fixed|fontcolor|fontsize|italics|link|small|strike|sub|sup)['""']\s*\]|<!--|-->"));
        Check("script: balanced braces", braceBalance);

        var node = @"C:\nodejs\node.exe";
        if (File.Exists(node))
        {
            var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(node, "tests/script/run.js") { UseShellExecute = false });
            proc!.WaitForExit(); Check("subscription script Node and Mihomo tests", proc.ExitCode == 0); proc.Dispose();
        }
        else Console.WriteLine("skipped: node not found");
        Console.WriteLine();
        Console.WriteLine($"通过 {_passed}，失败 {_failed}");
        return _failed == 0 ? 0 : 1;
    }

    private static GuardConfig Config(string? pipe = null, string? url = null, int port = 7901)
    {
        var cfg = new GuardConfig
        {
            Mihomo = new MihomoSection
            {
                ControllerPipe = pipe,
                ControllerUrl = url,
                ProtectedGroup = "PROTECTED-GROUP",
                PinnedEgress = "PINNED_EGRESS",
                ProtectedListener = new ListenerSpec { Name = "protected-in", Port = port }
            },
            Egress = new EgressSection
            {
                Expected = "203.0.113.7",
                ProbeEndpoints = new List<string> { "https://probe.example/ip" }
            },
            ProtectedApps = new List<ProtectedApp>
            {
                new() { Id = "claude-code", Kind = "claude-code" }
            }
        };
        return cfg;
    }

    private static void TestBootstrap()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-bootstrap-" + Guid.NewGuid().ToString("N"));
        var verge = Path.Combine(root, "verge"); var data = Path.Combine(root, "data");
        Directory.CreateDirectory(Path.Combine(verge, "profiles"));
        var script = Path.Combine(verge, "profiles", "s1.js"); var configPath = Path.Combine(data, "guard.config.json");
        const string url = "https://private-subscription.invalid/token?secret=sample";
        var yaml = "current: u1\nitems:\n- uid: u1\n  type: remote\n  url: '" + url + "'\n  option:\n    script: s1\n  selected:\n  - name: SELECT\n    now: choice\n";
        File.WriteAllText(Path.Combine(verge, "profiles.yaml"), yaml);
        File.WriteAllText(Path.Combine(verge, "config.yaml"), "mode: rule\n");
        File.WriteAllText(Path.Combine(verge, "verge.yaml"), "enable_system_proxy: false\nenable_tun_mode: false\n");
        try
        {
            var state = SubscriptionImport.ParseProfiles(yaml);
            Check("bootstrap duplicate import", SubscriptionImport.FindExistingUid(yaml, url) == "u1" && state.Current == "u1");
            var imported = SubscriptionImport.WaitForImportAsync(() => yaml, new HashSet<string> { "u1" }, "u1", TimeSpan.FromSeconds(1), CancellationToken.None).GetAwaiter().GetResult();
            Check("bootstrap imported active", imported?.Script == "s1");
            var cfg = Bootstrap.CreateDraft(Path.Combine(verge, "clash-verge.exe"), verge, script, configPath);
            Check("bootstrap draft validation", Validate(cfg, true));
            cfg.SetupStage = null; Check("normal config needs egress", Validate(cfg, false)); cfg.SetupStage = "bootstrap";
            var progress = new List<string>();
            File.WriteAllText(script, "original script");
            var runtime = new FakeBootstrap();
            var success = Bootstrap.Run(cfg, "u1", data, runtime, progress.Add);
            var manifest = InstallManifestStore.Read(Path.Combine(data, "install-manifest.json"));
            Check("bootstrap success", success.Ok && manifest.State == "committed" && manifest.Selected.GetValueOrDefault("SELECT") == "choice" && File.Exists(Path.Combine(data, "clash-backup", "bootstrap-good.js")) && GuardConfig.Load(configPath).SetupStage == "bootstrap");
            var auditDir = Path.Combine(data, "audit"); var audit = new AuditLog(auditDir); audit.Write("bootstrap_test", new { result = success.Ok });
            File.WriteAllLines(Path.Combine(data, "test.log"), progress);
            var contents = string.Join("\n", Directory.EnumerateFiles(data, "*", SearchOption.AllDirectories).Where(p => !p.EndsWith(".salt")).Select(File.ReadAllText));
            Check("bootstrap subscription privacy", !contents.Contains(url) && !contents.Contains("private-subscription.invalid"));
            var good = runtime.Snapshot;
            var failures = new[] {
                good with { Listeners = good.Listeners.Where(x => x.Port != 7901).ToList() },
                good with { Listeners = good.Listeners.Where(x => x.Port != 7902).ToList() },
                good with { Listeners = good.Listeners.Where(x => x.Port != 7903).ToList() },
                good with { Protected = false }, good with { SafeMode = true },
                good with { Pinned = new GroupSnapshot(new[] { "COMPATIBLE" }, "COMPATIBLE") },
                good with { ProbeNow = "DIRECT" }
            };
            foreach (var bad in failures)
            {
                File.WriteAllText(script, "original script"); runtime = new FakeBootstrap { Snapshot = bad };
                var result = Bootstrap.Run(cfg, "u1", data, runtime);
                Check("bootstrap verification rollback", !result.Ok && File.ReadAllText(script) == "original script" && runtime.Restarts == 2 && InstallManifestStore.Read(Path.Combine(data, "install-manifest.json")).State == "failed");
            }
            foreach (var fake in new[] { new FakeBootstrap { Reachable = true }, new FakeBootstrap { InitialRestartOk = false }, new FakeBootstrap { InitialRestartOk = false, RestoreRestartOk = false } })
            {
                File.WriteAllText(script, "original script"); var result = Bootstrap.Run(cfg, "u1", data, fake);
                Check("bootstrap restart or probe failure", !result.Ok && File.ReadAllText(script) == "original script" && (fake.RestoreRestartOk || result.Detail.Contains("恢复后重启失败")));
            }
            File.WriteAllText(script, "original script");
            var restoreFailure = new FakeBootstrap { InitialRestartOk = false, OnRestart = () => { foreach (var file in Directory.GetFiles(Path.Combine(data, "clash-backup"), "bootstrap-original-*.js")) File.Delete(file); } };
            var failedRestore = Bootstrap.Run(cfg, "u1", data, restoreFailure);
            Check("bootstrap restore file failure", !failedRestore.Ok && failedRestore.Detail.Contains("恢复原脚本失败") && InstallManifestStore.Read(Path.Combine(data, "install-manifest.json")).State == "failed");
        }
        finally { Directory.Delete(root, true); }
    }

    private static void TestFirewallSelfTest()
    {
        foreach (var kind in new[] { "delete", "quarantine", "kill" })
        {
            Check("selftest stream stopped " + kind, FirewallSelfTest.EvaluateStream(kind, 100, 100).Status == "pass");
            Check("selftest stream growing " + kind, FirewallSelfTest.EvaluateStream(kind, 100, 101).Status == "fail");
        }
        Check("selftest stream quarantine information", FirewallSelfTest.EvaluateStream("quarantine", 1, 2).Information && FirewallSelfTest.EvaluateStream("quarantine", 1, 2).Detail == "隔离防火墙规则不能切断已建立连接");
        Check("selftest port parsing", FirewallSelfTest.ParseLocalPort("{\"localPort\":42123}") == 42123 && FirewallSelfTest.ParseLocalPort("{\"bytes\":123}") is null);
        using (var connectionDoc = System.Text.Json.JsonDocument.Parse("{\"connections\":[{\"id\":\"probe\",\"metadata\":{\"sourcePort\":\"42123\",\"inboundName\":\"aeg-protected-in\"}},{\"id\":\"other\",\"metadata\":{\"sourcePort\":\"42124\",\"inboundName\":\"aeg-protected-in\"}}]}"))
            Check("selftest identifies probe by port", FirewallSelfTest.FindProbeConnection(connectionDoc.RootElement, 42123, "aeg-protected-in") == "probe" && FirewallSelfTest.FindProbeConnection(connectionDoc.RootElement, 42123, "other") is null);
        Check("selftest baseline unavailable", FirewallSelfTest.Compare(false, true).Status == "not-testable");
        Check("selftest firewall fails", FirewallSelfTest.Compare(true, false).Status == "fail");
        Check("selftest firewall blocks", FirewallSelfTest.Compare(true, true).Status == "pass");
        Check("selftest baseline skips hosts the network itself blocks",
            FirewallSelfTest.FirstReachable(new[] { "blocked", "ok", "later" }, h => h != "blocked") == "ok"
            && FirewallSelfTest.FirstReachable(new[] { "a", "b" }, _ => false) is null);
        Check("selftest byte observation", FirewallSelfTest.BytesStopped(100, 100) && !FirewallSelfTest.BytesStopped(100, 101));
        var now = DateTimeOffset.Now;
        var items = new Dictionary<string, SelfTestItem> { ["ipv4"] = new("pass", "ok"), ["ipv6"] = new("not-testable", "无全局 IPv6"), ["udp"] = new("fail", "failed"), ["proxy"] = new("pass", "ok"), ["cleanup"] = new("pass", "ok") };
        var report = new SelfTestReport(now, "test", items);
        var informational = new SelfTestReport(now, "test", new() { ["loopback"] = new("fail", "info", true), ["stream-quarantine"] = new("fail", "info", true), ["stream-delete"] = new("fail", "info") });
        Check("selftest informational failures do not affect exit", FirewallSelfTest.ExitCode(informational) == 0);
        informational.Items["stream-kill"] = new("fail", "failure");
        Check("selftest kill failure affects exit", FirewallSelfTest.ExitCode(informational) == 1);
        Check("PF12 selftest pass", Preflight.EvaluateFirewallSelfTest("PF-12", "test", "ipv4", report, now).Status == CheckStatus.Pass);
        Check("PF13 no ipv6", Preflight.EvaluateFirewallSelfTest("PF-13", "test", "ipv6", report, now).Status == CheckStatus.Gap);
        Check("PF14 selftest fail", Preflight.EvaluateFirewallSelfTest("PF-14", "test", "udp", report, now).Status == CheckStatus.Fail);
        Check("selftest expired", FirewallSelfTest.Evaluate(report with { Time = now.AddDays(-8) }, "ipv4", now) == CheckStatus.Untested);
        Check("selftest missing", FirewallSelfTest.Evaluate(null, "ipv4", now) == CheckStatus.Untested);
        var root = Path.Combine(Path.GetTempPath(), "aeg-selftest-test-" + Guid.NewGuid().ToString("N"));
        var id = Guid.NewGuid().ToString("N"); var dir = Path.Combine(root, id); Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, "aeg-probe.exe"); File.WriteAllText(file, "fake");
        var names = new[] { "AEG-ST-" + id + "-B4", "AEG-ST-" + id + "-B6", "AEG-ST-" + id + "-Q" };
        var manifest = new SelfTestManifest(dir, names, new[] { file }); var manifestPath = Path.Combine(root, "run-" + id + ".json");
        File.WriteAllText(manifestPath, System.Text.Json.JsonSerializer.Serialize(manifest));
        var stale = System.Text.Json.JsonSerializer.Deserialize<SelfTestManifest>(File.ReadAllText(manifestPath))!;
        string[]? removed = null;
        Check("selftest crash cleanup", FirewallSelfTest.Cleanup(root, stale, rules => { removed = rules; return true; }) && removed!.SequenceEqual(names) && !Directory.Exists(dir));
        Check("selftest reject unsafe manifest", !FirewallSelfTest.ValidManifest(root, manifest with { Rules = new[] { "other" } }));
        Check("selftest cleanup failure retained", !FirewallSelfTest.Cleanup(root, stale, _ => false));
        Directory.Delete(root, true);
    }

    private static void TestQuarantine()
    {
        var actions = new FakeQuarantine();
        var report = QuarantineRunner.ExecuteWithActions(actions, "test");
        Check("quarantine order", actions.Calls.SequenceEqual(new[] { "select", "read", "stop", "close", "firewall", "read", "processes" }));
        Check("quarantine contained", report.Contained && report.ContainmentReason.Contains("进程已结束"));
        actions = new FakeQuarantine { Elevated = false }; report = QuarantineRunner.ExecuteWithActions(actions, "test");
        Check("quarantine unelevated skipped", report.Contained && !actions.Calls.Contains("firewall") && report.Steps.Single(s => s.Name == "firewall").Detail == "跳过（非管理员）");
        actions = new FakeQuarantine { Clean = false }; report = QuarantineRunner.ExecuteWithActions(actions, "test");
        Check("quarantine processes refuse exit", !report.Contained && report.ContainmentReason.Contains("进程"));
        actions = new FakeQuarantine { Rejected = false }; report = QuarantineRunner.ExecuteWithActions(actions, "test");
        Check("quarantine reject readback required", !report.Contained && report.ContainmentReason.Contains("保护组"));
    }

    private static bool Validate(GuardConfig cfg, bool ok)
    {
        try
        {
            cfg.Validate();
            return ok;
        }
        catch (InvalidDataException)
        {
            return !ok;
        }
    }

    private static void Check(string name, bool condition)
    {
        if (condition)
        {
            _passed++;
            Console.WriteLine($"  ok    {name}");
        }
        else
        {
            _failed++;
            Console.WriteLine($"  FAIL  {name}");
        }
    }
}

internal sealed class FakeBootstrap : IBootstrapRuntime
{
    public BootstrapRuntime Snapshot { get; set; } = new(new[] {
        new RuntimeListener { Name = "aeg-protected-in", Port = 7901, Listen = "127.0.0.1", Proxy = "AEG-PROTECTED" },
        new RuntimeListener { Name = "aeg-probe-in", Port = 7902, Listen = "127.0.0.1", Proxy = "AEG-PROBE" },
        new RuntimeListener { Name = "aeg-tools-in", Port = 7903, Listen = "127.0.0.1" }
    }, true, false, new GroupSnapshot(new[] { "REJECT" }, "REJECT"), "REJECT");
    public bool InitialRestartOk { get; set; } = true;
    public bool RestoreRestartOk { get; set; } = true;
    public bool Reachable { get; set; }
    public int Restarts { get; private set; }
    public Action? OnRestart { get; set; }
    public bool Restart(bool protectedConfig) { Restarts++; OnRestart?.Invoke(); return protectedConfig ? InitialRestartOk : RestoreRestartOk; }
    public BootstrapRuntime Read() => Snapshot;
    public bool CanReachExternal() => Reachable;
    public IDisposable Maintenance() => new Empty();
    private sealed class Empty : IDisposable { public void Dispose() { } }
}

internal sealed class FakeQuarantine : IQuarantineActions
{
    public List<string> Calls { get; } = new();
    public bool Elevated { get; set; } = true;
    public bool Rejected { get; set; } = true;
    public bool Clean { get; set; } = true;
    public bool SelectReject() { Calls.Add("select"); return true; }
    public bool IsReject() { Calls.Add("read"); return Rejected; }
    public bool StopProcesses() { Calls.Add("stop"); return Clean; }
    public bool NoProcesses() { Calls.Add("processes"); return Clean; }
    public int CloseConnections() { Calls.Add("close"); return 0; }
    public bool IsElevated => Elevated;
    public PolicyResult ApplyFirewall() { Calls.Add("firewall"); return new(true, "ok", Array.Empty<string>()); }
}

