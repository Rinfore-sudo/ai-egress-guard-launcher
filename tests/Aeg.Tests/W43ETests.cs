using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

// W43 security fixes, group E. See artifacts/plan-v3/pkg/security-w43-spec.md.
internal static partial class Program
{
    private static void TestW43E()
    {
        TestW43EMenu();
        TestW43EMonitorAutoStart();
        TestW43EStrayDesktop();
        TestW43EFolderOpener();
        TestW43EPage();
        TestW43EWebView2();
        TestW43EInlineText();
        TestW43EBatchReply();
        TestW43EWizardLink();
        TestW43ECleanupScript();
    }

    private static string W43EFile(params string[] parts) => File.ReadAllText(Path.Combine([RepoRoot(), .. parts]), Encoding.UTF8);

    // ---- E1 ----
    private static void TestW43EMenu()
    {
        var js = W43EFile("src", "Aeg.Launcher", "webui", "assets", "js", "main.js");
        var start = js.IndexOf("var MORE_GROUPS", StringComparison.Ordinal);
        var end = start < 0 ? -1 : js.IndexOf("];", start, StringComparison.Ordinal);
        var section = start >= 0 && end > start ? js[start..end] : "";
        var pageActions = Regex.Matches(section, @"action:\s*'([A-Za-z]+)'").Select(m => m.Groups[1].Value)
            .Concat(Regex.Matches(js, @"send\('menu',\s*\{\s*action:\s*'([A-Za-z]+)'").Select(m => m.Groups[1].Value))
            .Distinct().ToList();
        Check("W43 E1 page menu actions found", pageActions.Count >= 18);
        var missing = pageActions.Where(a => !SessionSnapshot.MenuActions.Contains(a, StringComparer.Ordinal)).ToList();
        Check("W43 E1 every action the page can send is in the whitelist" + (missing.Count > 0 ? " (missing: " + string.Join(",", missing) + ")" : ""), missing.Count == 0);
        Check("W43 E1 firefoxTerms and autoStart whitelisted", SessionSnapshot.MenuActions.Contains("firefoxTerms") && SessionSnapshot.MenuActions.Contains("autoStart"));
        var session = W43EFile("src", "Aeg.Launcher", "GuardSession.Menu.cs");
        var handled = SessionSnapshot.MenuActions.Where(a => !session.Contains("case \"" + a + "\":", StringComparison.Ordinal)).ToList();
        Check("W43 E1 every whitelisted action has a handler", handled.Count == 0);
    }

    // ---- E2 ----
    private static MonitorAutoStartState W43EGoodState() => new(
        SessionStarted: true, Stopping: false, MonitorEnabled: false, ManuallyDisabled: false, SetupComplete: true, Busy: false,
        State: GuardState.Ready, CheckPassed: true, ProtectionRemoved: false, Quarantined: false, AccountBlocked: false,
        Maintenance: false, DesktopUpdateWorking: false, FailedSinceCheck: false, Disarmed: false, TrafficUnhealthy: false);

    private static void TestW43EMonitorAutoStart()
    {
        var good = W43EGoodState();
        Check("W43 E2 all clear: may start", MonitorAutoStart.Blocker(good) is null);
        var blocked = new (string Name, MonitorAutoStartState State)[]
        {
            ("session not started", good with { SessionStarted = false }),
            ("exiting", good with { Stopping = true }),
            ("already on", good with { MonitorEnabled = true }),
            ("user turned it off", good with { ManuallyDisabled = true }),
            ("setup not finished", good with { SetupComplete = false }),
            ("another operation", good with { Busy = true }),
            ("protection removed", good with { ProtectionRemoved = true }),
            ("protection disarmed", good with { Disarmed = true }),
            ("core quarantined", good with { Quarantined = true }),
            ("account blocked", good with { AccountBlocked = true }),
            ("check failed (Verge not up at sign-in)", good with { State = GuardState.Blocked, CheckPassed = false }),
            ("blocked state alone", good with { State = GuardState.Blocked }),
            ("check running", good with { State = GuardState.Preflighting }),
            ("degraded", good with { State = GuardState.Degraded }),
            ("quarantining", good with { State = GuardState.Quarantining }),
            ("quarantined state", good with { State = GuardState.Quarantined }),
            ("no passing check yet (fresh start, Armed)", good with { State = GuardState.Armed, CheckPassed = false }),
            ("maintenance", good with { Maintenance = true }),
            ("desktop update working", good with { DesktopUpdateWorking = true }),
            ("traffic watch unhealthy", good with { TrafficUnhealthy = true }),
            ("already failed after this check", good with { FailedSinceCheck = true }),
        };
        foreach (var (name, state) in blocked)
            Check("W43 E2 no automatic start: " + name, MonitorAutoStart.Blocker(state) is not null);
        foreach (var state in new[] { GuardState.Ready, GuardState.Armed, GuardState.Launching, GuardState.Running })
            Check("W43 E2 may start in " + state, MonitorAutoStart.Blocker(good with { State = state }) is null);

        CheckResult Result(CheckStatus status) => new() { Id = "PF-01", Title = "示例", Status = status };
        var pass = new PreflightOutcome([Result(CheckStatus.Pass)], [], null, null);
        var fail = new PreflightOutcome([Result(CheckStatus.Fail)], [], null, null);
        var unverified = new PreflightOutcome([Result(CheckStatus.Unverified)], [], null, null);
        Check("W43 E2 check passed needs both copies", MonitorAutoStart.CheckPassed(pass, pass)
            && !MonitorAutoStart.CheckPassed(null, pass) && !MonitorAutoStart.CheckPassed(pass, null)
            && !MonitorAutoStart.CheckPassed(fail, pass) && !MonitorAutoStart.CheckPassed(pass, unverified) && !MonitorAutoStart.CheckPassed(null, null));

        TrafficSnapshot Traffic(bool lost, int recent) => new(lost, recent, recent, [], []);
        Check("W43 E2 traffic: no watch = cannot tell", MonitorAutoStart.TrafficUnhealthy(null));
        Check("W43 E2 traffic: controller lost", MonitorAutoStart.TrafficUnhealthy(Traffic(true, 0)));
        Check("W43 E2 traffic: wrong-entry Claude traffic in the last minute", MonitorAutoStart.TrafficUnhealthy(Traffic(false, 1)));
        Check("W43 E2 traffic: healthy", !MonitorAutoStart.TrafficUnhealthy(Traffic(false, 0)));

        const int port = 7901;
        var desktopExe = @"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__abc\app\Claude.exe";
        var codeExe = @"C:\Users\示例\.local\bin\claude.exe";
        var browserExe = @"C:\Users\示例\AppData\Local\AiEgressGuard\browser\firefox\firefox.exe";
        var apps = new List<ResolvedApp>
        {
            new() { Id = "desktop", Kind = "claude-desktop", Executables = [desktopExe] },
            new() { Id = "code", Kind = "claude-code", Executables = [codeExe] },
            new() { Id = "browser", Kind = "dedicated-browser", Executables = [browserExe, Path.Combine(Path.GetDirectoryName(browserExe)!, "pingsender.exe")] },
        };
        var names = MonitorAutoStart.ProcessNames(apps);
        Check("W43 E2 process names to look up", names.SetEquals(new[] { "Claude", "firefox", "pingsender" }) && names.Contains("claude"));

        var none = MonitorAutoStart.Scan(apps, [], port);
        Check("W43 E2 nothing running: no trigger", none.Kinds.Count == 0 && !none.StrayDesktop && !MonitorAutoStart.Triggered(none));
        var ownFirefox = MonitorAutoStart.Scan(apps, [new(@"C:\Program Files\Mozilla Firefox\firefox.exe", "\"firefox.exe\"")], port);
        Check("W43 E2 the user's own Firefox is not a trigger", !MonitorAutoStart.Triggered(ownFirefox));
        var terminalCode = MonitorAutoStart.Scan(apps, [new(codeExe.ToUpperInvariant(), null)], port);
        Check("W43 E2 Claude Code from a terminal triggers", MonitorAutoStart.Triggered(terminalCode) && terminalCode.Kinds.Contains("claude-code"));
        var browser = MonitorAutoStart.Scan(apps, [new(browserExe, "firefox.exe -profile x")], port);
        Check("W43 E2 dedicated browser triggers", MonitorAutoStart.Triggered(browser) && browser.Kinds.SetEquals(new[] { "dedicated-browser" }));
        var pinnedDesktop = MonitorAutoStart.Scan(apps, [
            new(desktopExe, "\"" + desktopExe + "\" --proxy-server=http://127.0.0.1:7901"),
            new(desktopExe, "\"" + desktopExe + "\" --type=renderer")], port);
        Check("W43 E2 Desktop started by Aegis triggers", MonitorAutoStart.Triggered(pinnedDesktop) && !pinnedDesktop.StrayDesktop);
        var strayDesktop = MonitorAutoStart.Scan(apps, [new(desktopExe, "\"" + desktopExe + "\""), new(codeExe, null)], port);
        Check("W43 E2 Desktop not started by Aegis blocks the automatic start (even with Claude Code running)",
            strayDesktop.StrayDesktop && !MonitorAutoStart.Triggered(strayDesktop));
        var wrongPort = MonitorAutoStart.Scan(apps, [new(desktopExe, "\"" + desktopExe + "\" --proxy-server=http://127.0.0.1:7897")], port);
        Check("W43 E2 Desktop pinned to another port counts as not started by Aegis", wrongPort.StrayDesktop && !MonitorAutoStart.Triggered(wrongPort));
        var unreadable = MonitorAutoStart.Scan(apps, [new(desktopExe, null), new(browserExe, null)], port);
        Check("W43 E2 Desktop whose command line cannot be read counts as not started by Aegis", unreadable.StrayDesktop && !MonitorAutoStart.Triggered(unreadable));
        var noPath = MonitorAutoStart.Scan(apps, [new(null, null)], port);
        Check("W43 E2 a process that cannot be read is ignored", !noPath.StrayDesktop && noPath.Kinds.Count == 0);
        Check("W43 E2 ShouldStart combines state and scan", MonitorAutoStart.ShouldStart(good, terminalCode)
            && !MonitorAutoStart.ShouldStart(good with { ManuallyDisabled = true }, terminalCode)
            && !MonitorAutoStart.ShouldStart(good with { State = GuardState.Blocked, CheckPassed = false }, terminalCode)
            && !MonitorAutoStart.ShouldStart(good, strayDesktop));

        var self = ProcessProbe.Read(Environment.ProcessId);
        Check("W43 E2 process probe reads own path and command line", self.Path is not null
            && string.Equals(self.Path, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(self.CommandLine));
        var gone = ProcessProbe.Read(-1);
        Check("W43 E2 process probe on a missing process", gone.Path is null && gone.CommandLine is null);

        var startup = W43EFile("src", "Aeg.Launcher", "GuardSession.Startup.cs");
        Check("W43 E2 session uses the 15-second timer and the shared state", startup.Contains("StrayDesktopTick()") && startup.Contains("MonitorAutoStart.Blocker(ReadAutoStartState())")
            && !Regex.IsMatch(startup, @"MaybeAutoStartMonitor[\s\S]*?SetMonitor\(true\)"));
    }

    // ---- E3 ----
    private static void TestW43EStrayDesktop()
    {
        var exe = @"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__abc\app\Claude.exe";
        Check("W43 E3 still stray: same Desktop, no proxy", StrayDesktopCheck.StillStray(exe, "\"" + exe + "\"", 7901));
        Check("W43 E3 not stray: number now belongs to another program", !StrayDesktopCheck.StillStray(@"C:\Windows\notepad.exe", "notepad.exe", 7901));
        Check("W43 E3 not stray: now started by Aegis", !StrayDesktopCheck.StillStray(exe, "\"" + exe + "\" --proxy-server=http://127.0.0.1:7901", 7901));
        Check("W43 E3 not stray: unreadable path or command line", !StrayDesktopCheck.StillStray(null, "x", 7901) && !StrayDesktopCheck.StillStray(exe, null, 7901));
        using var self = Process.GetCurrentProcess();
        Check("W43 E3 live check on a non-Desktop process says no", !StrayDesktopCheck.StillStray(self, 7901));
        var startup = W43EFile("src", "Aeg.Launcher", "GuardSession.Startup.cs");
        Check("W43 E3 re-check sits right before the kill", Regex.IsMatch(startup, @"StillStray\(process,[^\n]*\n\s*process\.Kill\(entireProcessTree: true\)"));
    }

    // ---- E4 ----
    private static void TestW43EFolderOpener()
    {
        var windows = @"C:\Windows";
        var open = FolderOpener.Command(@"C:\Users\示例\AppData\Local\AiEgressGuard", windows);
        Check("W43 E4 explorer by full path with quoted folder", open is { } o && o.FileName == @"C:\Windows\explorer.exe" && o.Arguments == "\"C:\\Users\\示例\\AppData\\Local\\AiEgressGuard\"");
        Check("W43 E4 trailing backslash dropped", FolderOpener.Command(@"C:\Data\logs\", windows)?.Arguments == "\"C:\\Data\\logs\"");
        Check("W43 E4 refuses relative, empty, quoted, drive root", FolderOpener.Command("logs", windows) is null && FolderOpener.Command("", windows) is null
            && FolderOpener.Command("C:\\a\"b", windows) is null && FolderOpener.Command(@"C:\", windows) is null && FolderOpener.Command("C:\\a\nb", windows) is null);
        var sources = string.Join("\n", new[] { "GuardSession.cs", "GuardSession.Menu.cs", "GuardSession.Operations.cs" }.Select(f => W43EFile("src", "Aeg.Launcher", f)));
        Check("W43 E4 no folder handed to the shell", !Regex.IsMatch(sources, @"FileName\s*=\s*(directory|dir|AuditLog\.UserDataDir\(\))\s*,\s*UseShellExecute\s*=\s*true")
            && !sources.Contains("new ProcessStartInfo(\"explorer.exe\"", StringComparison.Ordinal) && Regex.Matches(sources, @"OpenFolder\(").Count >= 4);
    }

    // ---- E5 / E8 (page) ----
    private static void TestW43EPage()
    {
        var main = W43EFile("src", "Aeg.Launcher", "webui", "assets", "js", "main.js");
        var wizard = W43EFile("src", "Aeg.Launcher", "webui", "assets", "js", "wizard.js");
        var mock = W43EFile("src", "Aeg.Launcher", "webui", "assets", "js", "main-mock.js");
        Check("W43 E5 line-name maps have no prototype", !Regex.IsMatch(main, @"(seen|groupsMap)\s*=\s*\{\}") && !Regex.IsMatch(main, @"(rowsByName|lineTestReplyOverrides|hostDrafts|backendConfirmDone)\s*[:=]\s*\{\}")
            && Regex.Matches(main, @"rowsByName\s*[:=]\s*Object\.create\(null\)").Count == 2
            && !Regex.IsMatch(wizard, @"rows\s*[:=]\s*\{\}") && Regex.Matches(wizard, @"rows\s*[:=]\s*Object\.create\(null\)").Count == 3);
        Check("W43 E8 page reads the batch test reply as lines", main.Contains("Array.isArray(reply.lines)") && !main.Contains("reply.results")
            && main.Contains("normalizeLineTest(item.test)"));
        Check("W43 E8 mock sends the same shape", mock.Contains("lines: testResults") && !Regex.IsMatch(mock, @"\bresults:\s*testResults"));
        foreach (var (name, text) in new[] { ("main.js", main), ("wizard.js", wizard), ("main-mock.js", mock) })
            Check("W43 E page " + name + " has no HTML-string or eval sinks", !Regex.IsMatch(text, @"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function\("));
    }

    // ---- E6 ----
    private static void TestW43EWebView2()
    {
        Check("W43 E6 override names", WebUiPolicy.IsWebView2Override("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS") && WebUiPolicy.IsWebView2Override("webview2_browser_executable_folder")
            && WebUiPolicy.IsWebView2Override("WEBVIEW2_USER_DATA_FOLDER") && WebUiPolicy.IsWebView2Override("COREWEBVIEW2_X")
            && !WebUiPolicy.IsWebView2Override("PATH") && !WebUiPolicy.IsWebView2Override(null) && !WebUiPolicy.IsWebView2Override("MY_WEBVIEW2_X"));
        Environment.SetEnvironmentVariable("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "--remote-debugging-port=9222");
        Environment.SetEnvironmentVariable("WEBVIEW2_RELEASE_CHANNEL_PREFERENCE", "1");
        Environment.SetEnvironmentVariable("AEG_W43E_KEEP", "1");
        var cleared = WebUiPolicy.ClearWebView2Overrides();
        Check("W43 E6 overrides removed from this process", Environment.GetEnvironmentVariable("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS") is null
            && Environment.GetEnvironmentVariable("WEBVIEW2_RELEASE_CHANNEL_PREFERENCE") is null
            && cleared.Contains("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", StringComparer.OrdinalIgnoreCase));
        Check("W43 E6 other variables kept", Environment.GetEnvironmentVariable("AEG_W43E_KEEP") == "1");
        Environment.SetEnvironmentVariable("AEG_W43E_KEEP", null);
        foreach (var form in new[] { "MainWebForm.cs", "WizardWebForm.cs" })
        {
            var text = W43EFile("src", "Aeg.Launcher", form);
            var clear = text.IndexOf("ClearWebView2Overrides()", StringComparison.Ordinal);
            var create = text.IndexOf("CoreWebView2Environment.CreateAsync", StringComparison.Ordinal);
            Check("W43 E6 " + form + " clears before creating the environment", clear > 0 && create > clear);
        }
    }

    // ---- E7 ----
    private static void TestW43EInlineText()
    {
        Check("W43 E7 line breaks become spaces", UiText.Inline("示例线路 A\n归属：假的") == "示例线路 A 归属：假的");
        Check("W43 E7 other controls and separators", UiText.Inline("a\r\tb\u2028c\u2029d\u0085e\u202Ef\u2066g\u200Fh") == "a  b c d e f g h");
        Check("W43 E7 null and plain text", UiText.Inline(null) == "" && UiText.Inline("示例线路 A · 东京") == "示例线路 A · 东京");
        var ops = W43EFile("src", "Aeg.Launcher", "GuardSession.Operations.cs");
        var menu = W43EFile("src", "Aeg.Launcher", "GuardSession.Menu.cs");
        Check("W43 E7 egress confirmation inlines name, IP and lookup", ops.Contains("UiText.Inline(_config.Mihomo.PinnedEgress)") && ops.Contains("UiText.Inline(ip)") && ops.Contains("UiText.Inline(where)"));
        // W47: the re-read moved to GuardSession.LineSources.cs (all programs, Verge included).
        var sourcesFile = W43EFile("src", "Aeg.Launcher", "GuardSession.LineSources.cs");
        Check("W43 E7 Verge re-read confirmation inlines the message", menu.Contains("RereadVergeAsync() => RereadLineSourceAsync()")
            && sourcesFile.Split("_ui.Confirm(").Skip(1).All(part => part.StartsWith("UiText.Inline(read.Message)", StringComparison.Ordinal)) && sourcesFile.Contains("_ui.Confirm(UiText.Inline(read.Message)"));
    }

    // ---- E8 (backend) ----
    private static void TestW43EBatchReply()
    {
        var test = new AccountLineTest(true, 120, "JP", "日本", "AS0", "示例运营商", "12:00", null, DateTimeOffset.UtcNow, null);
        var json = WizardMessages.Reply(new UiReply("r1", true, null, null), new AccountLinesTestResult(true, [new AccountLineTestItem("示例线路 A", test)]));
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        var reply = doc.RootElement.GetProperty("reply");
        Check("W43 E8 backend sends lines[{name, test}]", reply.TryGetProperty("lines", out var lines) && !reply.TryGetProperty("results", out _)
            && lines[0].GetProperty("name").GetString() == "示例线路 A" && lines[0].GetProperty("test").GetProperty("ok").GetBoolean()
            && lines[0].GetProperty("test").GetProperty("latencyMs").GetInt32() == 120);
    }

    // ---- E9 ----
    private static void TestW43EWizardLink()
    {
        var domains = new GuardConfig().Dns.ClaudeDomains;
        Check("W43 E9 allowed: claude.ai link", BrowserManager.IsAllowedUrl("https://claude.ai/oauth/authorize?x=1", domains, out _));
        Check("W43 E9 refused: look-alike host, http, user info, port", !BrowserManager.IsAllowedUrl("https://claude.ai.example.com/", domains, out _)
            && !BrowserManager.IsAllowedUrl("http://claude.ai/", domains, out _) && !BrowserManager.IsAllowedUrl("https://x@claude.ai/", domains, out _)
            && !BrowserManager.IsAllowedUrl("https://claude.ai:8443/", domains, out _));
        var wizard = W43EFile("src", "Aeg.Launcher", "RealWizardBackend.cs");
        Check("W43 E9 wizard uses the shared link check", !wizard.Contains("StartsWith(\"https://claude.ai/\"", StringComparison.Ordinal)
            && Regex.Matches(wizard, @"BrowserManager\.IsAllowedUrl\(").Count >= 2);
    }

    // ---- E10 ----
    private static void TestW43ECleanupScript()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-w43e-" + Guid.NewGuid().ToString("N"));
        var app = Path.Combine(root, "app\u2019x'; Remove-Item nothing; '");
        var data = Path.Combine(root, "data\u2018y");
        var log = Path.Combine(root, "cleanup\u201B.log");
        try
        {
            Directory.CreateDirectory(Path.Combine(app, "sub"));
            Directory.CreateDirectory(data);
            File.WriteAllText(Path.Combine(app, "sub", "a.txt"), "x");
            File.WriteAllText(Path.Combine(data, "b.txt"), "y");
            var command = CleanupScript.Build([app, data], app, data, log, 0);
            Check("W43 E10 script text carries no path", !command.Script.Contains(root, StringComparison.OrdinalIgnoreCase) && !command.Script.Contains('\u2019') && command.Script.All(c => c < 128));
            Check("W43 E10 paths travel in the environment", command.Environment[CleanupScript.TargetPrefix + "0"] == app && command.Environment[CleanupScript.TargetPrefix + "1"] == data
                && command.Environment[CleanupScript.LogVariable] == log);
            var refused = false;
            try { CleanupScript.Build([Path.Combine(root, "other")], app, data, log, 0); } catch (IOException) { refused = true; }
            Check("W43 E10 paths outside app / data refused", refused);

            // Run it for real against the temp folders; wait on a process that has already exited.
            using (var done = Process.Start(new ProcessStartInfo("cmd.exe", "/c exit 0") { UseShellExecute = false, CreateNoWindow = true })!)
            {
                done.WaitForExit();
                command = CleanupScript.Build([app, data], app, data, log, done.Id);
            }
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
                "-NoProfile -NonInteractive -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes(command.Script)))
            { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetTempPath() };
            foreach (var (name, value) in command.Environment) start.Environment[name] = value;
            using (var run = Process.Start(start)!)
            {
                var finished = run.WaitForExit(60000);
                if (!finished) { try { run.Kill(); } catch { } }
                Check("W43 E10 cleanup with curly quotes in paths finishes", finished);
            }
            Check("W43 E10 both folders deleted, nothing else", !Directory.Exists(app) && !Directory.Exists(data) && Directory.Exists(root));
            var logText = File.Exists(log) ? File.ReadAllText(log) : "";
            Check("W43 E10 log written", Regex.Matches(logText, "Success deleted").Count == 2 && !logText.Contains("Failed"));
        }
        finally { try { Directory.Delete(root, true); } catch { } }
        var uninstall = W43EFile("src", "Aeg.Launcher", "Uninstall.cs");
        Check("W43 E10 uninstaller uses the fixed script", uninstall.Contains("CleanupScript.Build(") && !uninstall.Contains("static string Q("));
    }
}
