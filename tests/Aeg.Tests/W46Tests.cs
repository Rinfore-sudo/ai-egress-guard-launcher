using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class FakeToolFs : IToolFileSystem
    {
        public readonly HashSet<string> FilesSet = new(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, List<string>> Links = new(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, string> Env = new(StringComparer.OrdinalIgnoreCase)
        {
            ["LOCALAPPDATA"] = @"C:\Users\me\AppData\Local", ["ProgramFiles"] = @"C:\Program Files", ["SystemRoot"] = @"C:\Windows",
            ["APPDATA"] = @"C:\Users\me\AppData\Roaming", ["ProgramData"] = @"C:\ProgramData"
        };
        public bool FileExists(string path) => FilesSet.Contains(path);
        public IEnumerable<string> Directories(string parent)
        {
            var prefix = parent.TrimEnd('\\') + "\\";
            return FilesSet.Where(f => f.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .Select(f => f[prefix.Length..]).Where(rest => rest.Contains('\\'))
                .Select(rest => prefix + rest[..rest.IndexOf('\\')]).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        }
        public IEnumerable<string> Files(string root, string pattern) => Links.TryGetValue(root, out var list) ? list : [];
        public string Expand(string text) => System.Text.RegularExpressions.Regex.Replace(text, "%([^%]+)%", m => Env.TryGetValue(m.Groups[1].Value, out var v) ? v : m.Value);
    }

    private sealed class MovingNrptStore : Aeg.Core.Policy.INrptStore
    {
        public readonly Dictionary<string, (string Ns, string Host)> Stored = new() { ["old1"] = (".claude.ai", "127.0.0.1"), ["old2"] = (".anthropic.com", "127.0.0.1") };
        private int next;
        public IReadOnlyList<Aeg.Core.Policy.NrptStoredRule> Rules() => Stored.Select(p => new Aeg.Core.Policy.NrptStoredRule(p.Key, p.Key.StartsWith("foreign") ? "OTHER" : "AEG", [p.Value.Ns])).ToArray();
        public string Add(string ns, string host) { var id = "new" + (++next); Stored[id] = (ns, host); return id; }
        public void Delete(string id) => Stored.Remove(id);
        public void Flush() { }
        public IReadOnlyList<Aeg.Core.Policy.NrptEffectiveRule> Effective() => Stored.Values.Select(v => new Aeg.Core.Policy.NrptEffectiveRule(v.Ns, [v.Host])).ToArray();
    }

    private static void TestW46Nrpt()
    {
        var store = new MovingNrptStore();
        var result = Aeg.Core.Policy.NrptRotation.Apply(store, [".claude.ai", ".anthropic.com"], "127.0.0.2");
        Check("W46 name rules: moving them to another local resolver (Verge mode -> bundled core) replaces the old ones",
            result.Ok && store.Stored.Count == 2 && store.Stored.Values.All(v => v.Host == "127.0.0.2"));
        var fresh = new MovingNrptStore(); fresh.Stored.Clear(); fresh.Stored["foreign"] = (".claude.ai", "10.0.0.1");
        var foreign = Aeg.Core.Policy.NrptRotation.Apply(fresh, [".claude.ai"], "127.0.0.2");
        Check("W46 name rules: someone else's rule for the same name still fails the check", !foreign.Ok && fresh.Stored.Count == 1 && fresh.Stored.ContainsKey("foreign"));
    }

    private static void TestW46()
    {
        TestW46Nrpt();
        TestW46Candidates();
        TestW46Launching();
        TestW46LaunchWatch();
        TestW46Conversion();
        TestW46Accounts();
        TestW46SubscriptionUpdate();
    }

    private static void TestW46Candidates()
    {
        var fs = new FakeToolFs();
        fs.FilesSet.Add(@"C:\Users\me\AppData\Local\Programs\Microsoft VS Code\Code.exe");
        fs.FilesSet.Add(@"C:\Program Files\JetBrains\PyCharm 2024.1\bin\pycharm64.exe");
        fs.FilesSet.Add(@"C:\Program Files\JetBrains\PyCharm 2025.2\bin\pycharm64.exe");
        fs.FilesSet.Add(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        fs.FilesSet.Add(@"C:\Windows\System32\notepad.exe");
        fs.FilesSet.Add(@"C:\Windows\System32\mmc.exe");
        fs.FilesSet.Add(@"C:\Tools\DBeaver\dbeaver.exe");
        fs.FilesSet.Add(@"C:\Tools\DBeaver\unins000.exe");
        fs.FilesSet.Add(@"C:\Tools\build.cmd");
        fs.FilesSet.Add(@"C:\Users\me\AppData\Local\AnthropicClaude\claude.exe");
        Check("W46 lookup: a wildcard version folder picks the newest", ToolCandidates.Locate(@"%ProgramFiles%\JetBrains\PyCharm*\bin\pycharm64.exe", fs) == @"C:\Program Files\JetBrains\PyCharm 2025.2\bin\pycharm64.exe");
        Check("W46 lookup: not installed -> nothing, unknown variable -> nothing",
            ToolCandidates.Locate(@"%LOCALAPPDATA%\Programs\cursor\Cursor.exe", fs) is null && ToolCandidates.Locate(@"%NOPE%\x.exe", fs) is null);

        var start = @"C:\Users\me\AppData\Roaming\Microsoft\Windows\Start Menu\Programs";
        var common = @"C:\ProgramData\Microsoft\Windows\Start Menu\Programs";
        fs.Links[start] = [start + @"\DBeaver.lnk", start + @"\Uninstall DBeaver.lnk", start + @"\Website.lnk", start + @"\Broken.lnk", start + @"\Build.lnk", start + @"\Claude.lnk", start + @"\VS Code.lnk"];
        fs.Links[common] = [common + @"\Windows PowerShell.lnk", common + @"\Notepad.lnk", common + @"\Computer Management.lnk", common + @"\DBeaver (copy).lnk", common + @"\Gone.lnk"];
        var targets = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            [start + @"\DBeaver.lnk"] = @"C:\Tools\DBeaver\dbeaver.exe", [start + @"\Uninstall DBeaver.lnk"] = @"C:\Tools\DBeaver\unins000.exe",
            [start + @"\Website.lnk"] = null, [start + @"\Build.lnk"] = @"C:\Tools\build.cmd",
            [start + @"\Claude.lnk"] = @"C:\Users\me\AppData\Local\AnthropicClaude\claude.exe",
            [start + @"\VS Code.lnk"] = @"C:\Users\me\AppData\Local\Programs\Microsoft VS Code\Code.exe",
            [common + @"\Windows PowerShell.lnk"] = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            [common + @"\Notepad.lnk"] = @"C:\Windows\System32\notepad.exe", [common + @"\Computer Management.lnk"] = @"C:\Windows\System32\mmc.exe",
            [common + @"\DBeaver (copy).lnk"] = @"C:\Tools\DBeaver\dbeaver.exe", [common + @"\Gone.lnk"] = @"C:\Tools\gone.exe"
        };
        var config = Bootstrap.CreateBuiltinDraft("");
        config.Mihomo.ProtectedProcessPatterns = [@"(?i)\\AnthropicClaude\\"];
        var list = ToolCandidates.Build(config, fs, link => link.EndsWith("Broken.lnk") ? throw new InvalidOperationException() : targets.GetValueOrDefault(link), "0123456789ab");
        var names = list.Items.Select(i => i.Name).ToArray();
        Check("W46 list: known tools first (with their kind), then other programs by name",
            list.Items.Take(3).Select(i => i.Name).SequenceEqual(["VS Code", "PyCharm", "Windows PowerShell"]) && list.Items[0].Kind == "electron" && list.Items[0].Group == "known"
            && list.Items.Skip(3).All(i => i.Group == "start"));
        Check("W46 list: uninstallers, web links, missing targets, unreadable shortcuts, Windows programs and Claude are left out",
            !names.Any(n => n.Contains("Uninstall") || n is "Website" or "Broken" or "Gone" or "Computer Management" or "Claude"));
        Check("W46 list: PowerShell and Notepad stay (allowed Windows programs), scripts are offered, each program once",
            names.Contains("Notepad") && names.Contains("Build") && list.Items.Count(i => i.Path.EndsWith("dbeaver.exe")) == 1
            && list.Items.Count(i => i.Path.EndsWith("powershell.exe")) == 1 && list.Items.Count(i => i.Path.EndsWith("Code.exe")) == 1);
        Check("W46 list: the page's (id, index) finds an entry; anything else does not",
            list.Find("0123456789ab", 0)?.Name == "VS Code" && list.Find("ffffffffffff", 0) is null && list.Find("0123456789ab", list.Items.Count) is null && list.Find("0123456789ab", -1) is null);

        bool Valid(Dictionary<string, string> args) => CommandSchema.ValidateArgs(UiCommandKind.AddToolCandidate, args, out _);
        Check("W46 command: only a list id and an index are accepted, never a path",
            Valid(new() { ["list"] = "0123456789ab", ["index"] = "12" }) && !Valid(new() { ["list"] = "0123456789ab", ["index"] = "12", ["path"] = @"C:\x.exe" })
            && !Valid(new() { ["list"] = "0123456789ab", ["index"] = "-1" }) && !Valid(new() { ["list"] = "0123456789AB", ["index"] = "1" })
            && !Valid(new() { ["list"] = "0123456789ab", ["index"] = "1000" }) && !Valid(new() { ["index"] = "1" }));
        Check("W46 commands: terminal, copy and list take no arguments", new[] { UiCommandKind.OpenToolsTerminal, UiCommandKind.CopyToolsProxy, UiCommandKind.ListToolCandidates }
            .All(k => CommandSchema.ValidateArgs(k, new Dictionary<string, string>(), out _) && !CommandSchema.ValidateArgs(k, new Dictionary<string, string> { ["path"] = "x" }, out _)));
    }

    private static void TestW46Launching()
    {
        var verge = new GuardConfig(); verge.Clash.Mode = "verge";
        Check("W46 both modes: scripts can be added; exe still checked", ToolPrograms.Validate(@"C:\Tools\build.cmd", verge, out _) && ToolPrograms.Validate(@"C:\Tools\run.bat", verge, out _)
            && !ToolPrograms.Validate(@"C:\Tools\readme.txt", verge, out _) && ToolPrograms.Validate(@"C:\Tools\a.exe", verge, out _));
        verge.Mihomo.ToolsPrograms = [new(@"C:\Tools\a.exe", "a")]; verge.Mihomo.ToolsRestrict = true;
        Check("W46 Verge mode: 'only listed programs' never takes effect", !ToolPrograms.EffectiveRestrict(verge));
        var snapshot = new SessionSnapshot(GuardState.Ready, null, true, new("x"), false, null, [], [], "direct", 7903, true, false, false, ToolsPrograms: verge.Mihomo.ToolsPrograms, ToolsRestrictSupported: false);
        var tools = MainViewBuilder.BuildView(snapshot, "v").Tools;
        Check("W46 Verge mode: the switch is shown as needing the bundled core, the port is known", tools.RestrictNeedsBuiltin && !tools.RestrictAvailable && tools.Port == 7903);
        Check("W46 bundled core: the switch is available with a program", !MainViewBuilder.BuildView(snapshot with { ToolsRestrictSupported = true }, "v").Tools.RestrictNeedsBuiltin);

        var sys = @"C:\Windows\System32";
        Check("W46 start: a script runs through the full-path cmd.exe /c", ToolPrograms.StartCommand(new(@"C:\Tools\build.cmd", "b"), 7903, sys) is var s
            && s.FileName == @"C:\Windows\System32\cmd.exe" && s.Arguments.SequenceEqual(["/c", @"C:\Tools\build.cmd"]));
        Check("W46 start: Electron editors also get --proxy-server; others get no extra arguments",
            ToolPrograms.StartCommand(new(@"C:\Code.exe", "Code", "electron"), 7903, sys).Arguments.SequenceEqual(["--proxy-server=http://127.0.0.1:7903"])
            && ToolPrograms.StartCommand(new(@"C:\idea64.exe", "IDEA"), 7903, sys).Arguments.Count == 0);
        Check("W46 start: already running is judged by full path", ToolPrograms.IsRunning(@"C:\Code.exe", [@"c:\code.exe"]) && !ToolPrograms.IsRunning(@"C:\Code.exe", [@"D:\Code.exe", null]));
        var env = ToolPrograms.BuildLaunchEnvironment(new Dictionary<string, string?> { ["PATH"] = "p", ["https_proxy"] = "old" }, 7903);
        Check("W46 environment: proxy variables point at the tools port, the rest is kept", env["HTTPS_PROXY"] == "http://127.0.0.1:7903" && env["ALL_PROXY"] == "http://127.0.0.1:7903"
            && env["NO_PROXY"].Contains("127.0.0.1") && env["PATH"] == "p" && env.Keys.Count(k => k.Equals("HTTPS_PROXY", StringComparison.OrdinalIgnoreCase)) == 1);
        var seven = ToolPrograms.TerminalCommand(7903, p => p.EndsWith("pwsh.exe"), @"C:\Program Files", sys);
        var five = ToolPrograms.TerminalCommand(7903, _ => false, @"C:\Program Files", sys);
        Check("W46 terminal: PowerShell 7 when installed, else Windows PowerShell; full paths; says which line",
            seven.FileName == @"C:\Program Files\PowerShell\7\pwsh.exe" && five.FileName == @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            && five.Arguments.Contains("-NoExit") && five.Arguments.Last().Contains("这个窗口里运行的命令都走开发工具线路") && five.Arguments.Last().Contains("7903"));
    }

    private static void TestW46LaunchWatch()
    {
        var t0 = new DateTimeOffset(2026, 11, 17, 20, 0, 0, TimeSpan.Zero);
        var watch = new ToolLaunchWatch();
        watch.Started(@"C:\VS\Code.exe", "VS Code", t0);
        watch.Observe("aeg-protected-in", "aeg-tools-in", @"C:\VS\Code.exe", t0.AddSeconds(5));
        Check("W46 feedback: traffic on another listener does not count", watch.Poll(t0.AddSeconds(10), 7903).Count == 0 && watch.HasPending);
        watch.Observe("aeg-tools-in", "aeg-tools-in", @"C:\VS\resources\app\node.exe", t0.AddSeconds(12));
        Check("W46 feedback: a helper from the program's folder on the tools listener counts", watch.Poll(t0.AddSeconds(15), 7903).SequenceEqual(["已经看到 VS Code 在走开发工具线路。"]) && !watch.HasPending
            && watch.Status(@"C:\VS\Code.exe", t0.AddMinutes(1)) == "recent");
        watch.Started(@"C:\Tools\a.exe", "Tool A", t0);
        Check("W46 feedback: nothing within a minute -> how to set the proxy by hand", watch.Poll(t0.AddSeconds(59), 7903).Count == 0
            && watch.Poll(t0.AddSeconds(60), 7903).Single() == "还没看到 Tool A 的流量。它可能不读取代理设置，可以在它自己的设置里把代理填成 http://127.0.0.1:7903。");
        watch.Track([@"C:\Other\b.exe"]);
        Check("W46 list status: none seen yet / unknown", watch.Status(@"C:\Other\b.exe", t0) == "none" && watch.Status(@"C:\Never\c.exe", t0) is null
            && watch.Status(@"C:\VS\Code.exe", t0.AddMinutes(30)) == "none");
        Check("W46 feedback: unrelated folders do not match", !ToolLaunchWatch.BelongsTo(@"C:\VS\Code.exe", @"C:\VSX\Code.exe") && !ToolLaunchWatch.BelongsTo(@"C:\VS\Code.exe", null));
    }

    private static void TestW46Conversion()
    {
        Check("W46 switch: a failure before Verge is touched changes nothing; while restoring Verge, Aegis goes back into Verge; after that, the wizard continues",
            BuiltinConversion.OnFailure(ConversionStage.Checking) == ConversionRecovery.NothingChanged
            && BuiltinConversion.OnFailure(ConversionStage.RestoringVerge) == ConversionRecovery.PutAegisBackIntoVerge
            && BuiltinConversion.OnFailure(ConversionStage.SettingUpBuiltin) == ConversionRecovery.ContinueInWizard);
        var plan = Uninstaller.Plan(new UninstallSnapshot(null, ScriptState.Missing, null, []));
        Check("W46 switch: only the Verge half of uninstalling is reused (no firewall removal, browser or data steps)",
            BuiltinConversion.VergeSteps.All(id => plan.Steps.Any(s => s.Id == id)) && !BuiltinConversion.VergeSteps.Contains("disarm") && !BuiltinConversion.VergeSteps.Contains("browser"));
        Check("W46 switch: the old configuration is kept as a dated backup next to it",
            BuiltinConversion.BackupName(@"C:\d\p0\guard.config.json", new DateTime(2026, 11, 17, 21, 5, 9)) == @"C:\d\p0\guard.config.verge-backup-20261117-210509.json");
        Check("W46 switch: the confirmation says what happens in plain words", BuiltinConversion.ConfirmText.Contains("Clash Verge 会重启一次") && BuiltinConversion.ConfirmText.Contains("Windows 确认")
            && BuiltinConversion.ConfirmText.Contains("专用浏览器和里面的登录都会保留") && !BuiltinConversion.ConfirmText.Contains("NRPT"));

        var verge = new GuardConfig { BrowserPrivateMode = false, BrowserSkipTermsOfUse = true };
        verge.Clash.Mode = "verge"; verge.Mihomo.PinnedEgress = "A"; verge.Mihomo.CandidateEgress = ["A", "B", "C"]; verge.Mihomo.ToolsNode = "C";
        verge.Mihomo.ToolsPrograms = [new(@"C:\Tools\a.exe", "a", "electron")]; verge.Mihomo.FailoverMode = "fixed"; verge.TimeZone.Mode = "off";
        var carry = ConversionCarry.From(verge);
        var draft = Bootstrap.CreateBuiltinDraft("");
        carry.ApplyTo(draft);
        Check("W46 switch: tools list and exit, browser choices, time zone and failover carry over",
            draft.Mihomo.ToolsNode == "C" && draft.Mihomo.ToolsPrograms.Single().Kind == "electron" && draft.BrowserPrivateMode == false && draft.BrowserSkipTermsOfUse == true
            && draft.TimeZone.Mode == "off" && draft.Mihomo.FailoverMode == "fixed" && draft.Clash.Mode == "builtin");
        AssessedNode Node(string n, string country, int ok = 2) => new(n, ok, 100, country, "AS1", "x");
        var kept = carry.Preselect([Node("B", "US"), Node("A", "US"), Node("C", "JP"), Node("D", "US")]);
        Check("W46 switch: the old line is preselected when still usable (same region only, old order)", kept is { Region: "US" } && kept.Chosen.Select(n => n.Name).SequenceEqual(["A", "B"]));
        Check("W46 switch: no preselection when the old line no longer works", carry.Preselect([Node("A", "US", ok: 0), Node("B", "US")]) is null);

        var dir = Path.Combine(Path.GetTempPath(), "aeg-w46-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            (carry with { VergeRestored = true, BackupPath = @"C:\b.json" }).Write(dir);
            var read = ConversionCarry.Read(dir);
            Check("W46 switch: the record survives a closed window", read is { VergeRestored: true, Pinned: "A", BackupPath: @"C:\b.json" } && read.ToolsPrograms.Single().Path == @"C:\Tools\a.exe");
            ConversionCarry.Delete(dir);
            Check("W46 switch: and is removed once protection is set up", ConversionCarry.Read(dir) is null);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    private static void TestW46Accounts()
    {
        using var f = new AccountFixture();
        var store = f.Store;
        store.Write("active.json", new ActiveAccount(f.To.Id, f.From.Id, "verified", DateTimeOffset.UtcNow));
        Check("W46 accounts: turning off needs the first account active", AccountThrows(store.Disable) && store.Enabled);
        store.Write("active.json", new ActiveAccount(f.From.Id, null, "verified", DateTimeOffset.UtcNow));
        store.Disable();
        Check("W46 accounts: off -> a single account, data kept", !store.Enabled && store.HasDisabled && !AccountStore.HasState(store.Root)
            && Directory.Exists(f.To.BrowserProfile) && File.Exists(Path.Combine(f.To.BrowserProfile, "login-marker")));
        var owner = store.Reenable(new("N1", ["N2"]), new() { AllowedAsns = ["AS9"] });
        Check("W46 accounts: on again brings every account back, the first one active with today's line",
            owner?.Id == f.From.Id && store.Enabled && !store.HasDisabled && store.Catalog().Accounts.Count == 2
            && store.Active().Active == f.From.Id && store.Current.Line.Primary == "N1" && store.Current.EgressRules.AllowedAsns.SequenceEqual(["AS9"]));
        Check("W46 accounts: nothing to bring back -> a normal first-time enable", store.Reenable(new("X", []), new()) is null);
    }

    private static void TestW46SubscriptionUpdate()
    {
        var config = new GuardConfig(); config.Clash.Mode = "builtin";
        HostResult Run(Exception problem) => BuiltinSubscriptionUpdate.RunAsync(config, _ => Task.FromException<SubscriptionDownload>(problem), _ => HostResult.Success(), default).GetAwaiter().GetResult();
        Check("W46 update: a refused link says it may have expired", Run(new SubscriptionDownloadException(rejected: true)).Detail == SubscriptionDownloadException.RejectedText);
        Check("W46 update: a web page / not Clash say so", Run(new InvalidDataException(SubscriptionContent.WebPageText)).Detail == SubscriptionContent.WebPageText
            && Run(new InvalidDataException(SubscriptionContent.NotClashText)).Detail == SubscriptionContent.NotClashText);
        Check("W46 update: an empty profile explains itself", Run(new SubscriptionEmptyException()).Detail.Contains("0 个节点"));
        Check("W46 update: other failures keep the general message", Run(new SubscriptionDownloadException()).Code == "subscription-update" && Run(new IOException("x")).Code == "subscription-update");
    }
}
