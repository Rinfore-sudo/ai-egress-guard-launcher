using System.Text.Json;
using Aeg.Core;

namespace Aeg.Launcher;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        // W48: the small "修复浏览器上网" window on its own. Before the single-instance mutex and
        // before any config lookup: never signals a running Aegis, never loads or writes its
        // configuration, starts no watchdog, monitor or core. Closing the window ends the process.
        if (Aeg.Core.Repair.BrowsingRepair.IsStandalone(args)) { Application.Run(new BrowsingRepairForm()); return; }
        AppDomain.CurrentDomain.ProcessExit += (_, _) => Aeg.Core.Win.ProcessStarter.StopAllOwned();
        AppDomain.CurrentDomain.UnhandledException += (_, _) => Aeg.Core.Win.ProcessStarter.StopAllOwned();

        if (args.Contains("--uninstall")) { Uninstall.Run(); return; }

        // Headless self-test: exercises config load + a real preflight, then exits with a code.
        // Lets CI (and this agent) verify the wiring without needing to click a window.
        if (args.Contains("--self-test"))
        {
            var code = SelfTest(args);
            Environment.Exit(code);
        }

        if (args.Contains("--layout-check"))
        {
            // Builds the window without showing it (no Load event, so no checks run).
            var path = ResolveConfigPath(args);
            if (path is null) { Console.Error.WriteLine("no config"); Environment.Exit(3); }
            using var form = new MainForm(path!, layoutOnly: true);
            foreach (var (size, fixes) in new[]
                     {
                         (new Size(1000, 680), false), (new Size(1000, 680), true),
                         (new Size(784, 641), true), (new Size(1900, 1000), false)
                     })
                Console.WriteLine(form.DescribeLayout(size, fixes));
            Environment.Exit(0);
        }

        if (args.Contains("--web-wizard-demo"))
        {
            var check = WebUiRuntime.Check();
            if (!check.Available)
            {
                using var fallback = new NativeFallbackForm(check);
                if (fallback.ShowDialog() != DialogResult.OK) return;
            }
            var hash = args.SkipWhile(a => a != "--web-wizard-demo").Skip(1).FirstOrDefault(a => !a.StartsWith("--")) ?? "check";
            Application.Run(new WizardWebForm(new Aeg.Core.WebUi.DemoWizardBackend(hash), devTools: DevToolsRequested(args)));
            return;
        }

        // "--launch web|desktop|code" (desktop shortcuts) = the matching main button.
        var launch = LaunchArg(args);
        if (launch is not null && Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _)) launch = null;

        // One launcher per user session: two would run two monitors and two tray icons. A second
        // start hands its request to the running one and exits.
        using var single = new Mutex(initiallyOwned: true, SingleInstanceName, out var first);
        if (!first)
        {
            Signal(launch ?? "show");
            return;
        }

        Aeg.Core.Install.AssessmentCore.CleanupStale(AuditLog.UserDataDir());
        new Aeg.Core.Accounts.KycChecker().CleanupStaleAsync().GetAwaiter().GetResult();

        var configPath = ResolveConfigPath(args);
        var dataDir = AuditLog.UserDataDir();
        var wizardPath = configPath ?? Path.Combine(dataDir, "guard.config.json");
        var classic = args.Contains("--classic-wizard");
        // Sign-in start: only when Aegis is set up; never pop the setup wizard at boot.
        var background = args.Contains(Aeg.Core.Install.AutoStart.BackgroundArg);
        if (background && configPath is null) return;
        if (configPath is null)
        {
            if (!classic && RunWebWizard(wizardPath, dataDir)) { OpenMainAfterWizard(wizardPath, args); return; }
            using var wizard = new SetupWizardForm();
            using (ListenForWindowShow(wizard)) Application.Run(wizard);
            if (wizard.OpenMainRequested && ResolveConfigPath(args) is { } completedPath) Application.Run(CreateMain(completedPath, args));
            return;
        }

        var bootstrap = false;
        try { bootstrap = GuardConfig.Load(configPath).SetupStage is "bootstrap" or "nodes-selected"; } catch { }
        if (bootstrap && background) return;
        if (bootstrap)
        {
            if (!classic && RunWebWizard(configPath, dataDir)) { OpenMainAfterWizard(configPath, args); return; }
            using var wizard = new SetupWizardForm(configPath: configPath);
            using (ListenForWindowShow(wizard)) Application.Run(wizard);
            if (wizard.OpenMainRequested) Application.Run(CreateMain(configPath, args));
        }
        else Application.Run(CreateMain(configPath, args, launch, background));
        // W46 B: the main window closed to switch a Verge-mode install to the bundled core: the new
        // configuration is a setup draft, so carry on in the setup wizard in this same process.
        if (RestartIntoWizard is { } next)
        {
            RestartIntoWizard = null;
            if (RunWebWizard(next, dataDir)) OpenMainAfterWizard(next, args);
        }
    }

    /// <summary>W46 B: set by the switch to the bundled core just before the main window quits.</summary>
    internal static string? RestartIntoWizard;

    /// <summary>W49: the wizard's last button: the main window opens Claude's page (same path as "--launch web").</summary>
    internal static bool WizardRequestedWeb;

    private static Form CreateMain(string configPath, string[] args, string? launch = null, bool startHidden = false)
        => !args.Contains("--classic-main") && WebUiRuntime.Check().Available
            ? new MainWebForm(configPath, launch, DevToolsRequested(args), startHidden)
            : new MainForm(configPath, launch);

    // The page's developer tools can drive every backend command; release builds never open them (W43 A4).
    private static bool DevToolsRequested(string[] args)
    {
#if DEBUG
        return args.Contains("--devtools");
#else
        return false;
#endif
    }

    private static bool RunWebWizard(string configPath, string dataDir)
    {
        var check = WebUiRuntime.Check();
        if (!check.Available) { using var fallback = new NativeFallbackForm(check); if (fallback.ShowDialog() != DialogResult.OK || !WebUiRuntime.Check().Available) return false; }
        using var form = new WizardWebForm(null!, statusText: "首次设置 · 授权前不会改动你的电脑");
        form.SetBackend(new RealWizardBackend(form, configPath, dataDir));
        using (ListenForWindowShow(form)) Application.Run(form);
        return true;
    }

    /// <summary>
    /// W54 P2-1：向导运行期间仍监听单实例唤醒事件，用户再次点击桌面图标时把向导窗口带到前台，而不是静默吞掉请求。
    /// </summary>
    private static IDisposable ListenForWindowShow(Form form)
    {
        var list = new List<(RegisteredWaitHandle Wait, EventWaitHandle Handle)>();
        foreach (var request in Requests)
        {
            try
            {
                var handle = new EventWaitHandle(false, EventResetMode.AutoReset, EventName(request));
                var wait = ThreadPool.RegisterWaitForSingleObject(handle, (_, _) =>
                {
                    if (form.IsDisposed || form.Disposing || !form.IsHandleCreated) return;
                    try
                    {
                        form.BeginInvoke((Action)(() =>
                        {
                            if (form.IsDisposed || form.Disposing) return;
                            if (!form.Visible) form.Show();
                            if (form.WindowState == FormWindowState.Minimized) form.WindowState = FormWindowState.Normal;
                            form.Activate();
                        }));
                    }
                    catch { }
                }, null, Timeout.Infinite, false);
                list.Add((wait, handle));
            }
            catch { }
        }
        return new CallbackDispose(() =>
        {
            foreach (var (wait, handle) in list)
            {
                try { wait.Unregister(null); } catch { }
                try { handle.Dispose(); } catch { }
            }
        });
    }

    private sealed class CallbackDispose(Action dispose) : IDisposable
    {
        private bool _done;
        public void Dispose() { if (_done) return; _done = true; dispose(); }
    }

    private static void OpenMainAfterWizard(string configPath, string[] args)
    {
        try
        {
            if (!File.Exists(configPath)) return;
            var config = GuardConfig.Load(configPath);
            if (config.SetupStage is not ("bootstrap" or "nodes-selected") && !config.ProtectionIncomplete)
                Application.Run(CreateMain(configPath, args, WizardRequestedWeb ? "web" : null));
        }
        catch { }
    }

    private const string SingleInstanceName = @"Local\AiEgressGuard.Launcher";

    /// <summary>Requests a running instance can receive: one named event per request.</summary>
    public static readonly string[] Requests = { "show", "web", "desktop", "code" };

    public static string EventName(string request) => SingleInstanceName + "." + request;

    private static string? LaunchArg(string[] args)
    {
        for (var i = 0; i < args.Length - 1; i++)
            if (args[i] == "--launch" && Requests.Contains(args[i + 1]) && args[i + 1] != "show")
                return args[i + 1];
        return null;
    }

    private static void Signal(string request)
    {
        try
        {
            using var ev = EventWaitHandle.OpenExisting(EventName(request));
            ev.Set();
        }
        catch
        {
            // The first instance has not created its events yet (still starting up); it will
            // show itself anyway.
        }
    }

    private static int SelfTest(string[] args)
    {
        var path = ResolveConfigPath(args);
        if (path is null)
        {
            Console.Error.WriteLine("SELFTEST-FAIL: no config found");
            return 3;
        }

        GuardConfig config;
        try
        {
            config = LoadConfig(path);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("SELFTEST-FAIL: " + DescribeConfigError(ex));
            return 4;
        }

        var aeg = ToolPaths.AegCli;
        Console.WriteLine($"config: {path}");
        Console.WriteLine($"aeg cli: {aeg ?? "(not found)"}");
        Console.WriteLine($"listener port: {config.Mihomo.ProtectedListener.Port}");
        Console.WriteLine($"protected group: {config.Mihomo.ProtectedGroup}");

        if (aeg is null)
        {
            Console.Error.WriteLine("SELFTEST-FAIL: aeg.exe not locatable");
            return 5;
        }

        return 0;
    }

    /// <summary>
    /// Config locations, tried in order. Only the user's own data folder: %ProgramData%\AiEgressGuard
    /// can be created by any account on the machine, so a config found there is not ours (W43 A3).
    /// An explicit --config still wins.
    /// </summary>
    public static string? ResolveConfigPath(string[] args)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (args[i] is "--config" or "-c") return args[i + 1];
        }

        foreach (var candidate in Candidates())
        {
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    private static IEnumerable<string> Candidates()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        yield return Path.Combine(local, "AiEgressGuard", "p0", "guard.config.json");
        yield return Path.Combine(local, "AiEgressGuard", "guard.config.json");
    }

    public static string DefaultLocationsHint()
        => string.Join("\n", Candidates().Select(c => "  " + c));

    public static GuardConfig LoadConfig(string path)
        => GuardConfig.Load(path);

    internal static string DescribeConfigError(Exception ex)
    {
        if (ex is JsonException jex) return $"配置文件不是合法 JSON（第 {jex.LineNumber} 行）";
        if (ex is InvalidDataException) return ex.Message;
        return ex.GetType().Name + ": " + ex.Message;
    }
}
