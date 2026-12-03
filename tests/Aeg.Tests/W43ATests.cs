using System.Diagnostics;
using System.Text;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Apps;
using Aeg.Core.Install;
using Aeg.Core.Policy;
using Aeg.Core.Win;

namespace Aeg.Tests;

// W43 security fixes, group A. See artifacts/plan-v3/pkg/security-w43-spec.md.
internal static partial class Program
{
    private static void TestW43A()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-w43a-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            W43AElevatedLog(Path.Combine(root, "a1"));
            W43AShellRunner(Path.Combine(root, "a2"));
            W43AConfigLocations();
            W43ADebugOnly();
            W43ASanity(Path.Combine(root, "a5"));
            W43AReparse(Path.Combine(root, "a6"));
            W43ARecoveryCommand(Path.Combine(root, "a7"));
            W43ASignature(Path.Combine(root, "a8"));
        }
        finally
        {
            // Junctions are removed as links first, so the cleanup never walks into their targets.
            try { ReparseGuard.DeleteTree(root); } catch { }
            try { if (Directory.Exists(root)) Directory.Delete(root, true); } catch { }
        }
    }

    private static bool W43AJunction(string link, string target) => W43ACmd("mklink /J \"" + link + "\" \"" + target + "\"") && Directory.Exists(link);
    private static bool W43AHardLink(string link, string target) => W43ACmd("mklink /H \"" + link + "\" \"" + target + "\"") && File.Exists(link);
    private static bool W43ACmd(string command)
    {
        using var p = Process.Start(new ProcessStartInfo("cmd.exe", "/c " + command) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })!;
        p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit(15000);
        return p.ExitCode == 0;
    }
    private static string W43ASource(params string[] parts) => File.ReadAllText(Path.Combine(new[] { RepoRoot() }.Concat(parts).ToArray()), Encoding.UTF8);

    // ------------------------------------------------------------------ A1
    private static void W43AElevatedLog(string data)
    {
        Directory.CreateDirectory(data);
        var id = ElevatedLog.NewId();
        Check("w43a A1 new id is 32 lowercase hex and random", ElevatedLog.IsValidId(id) && id != ElevatedLog.NewId());
        Check("w43a A1 id format rejects everything else", new[] { "", id[..31], id + "0", id.ToUpperInvariant(), @"..\" + id[..29], id[..31] + "g", id[..30] + "\r\n" }
            .All(bad => !ElevatedLog.IsValidId(bad)) && !ElevatedLog.IsValidId(null));
        var invalidThrows = false;
        try { ElevatedLog.PathFor(@"..\..\x"); } catch (ArgumentException) { invalidThrows = true; }
        Check("w43a A1 log path only from a valid id", invalidThrows && ElevatedLog.PathFor(id, data) == Path.Combine(data, "elev", id + ".log"));

        var stripped = ElevatedLog.Strip(["protect", "--config", @"C:\x y\guard.config.json", "--elevated-log", id, "--setup-completion"], out var got);
        Check("w43a A1 option and value removed before the command sees them", got == id
            && stripped.SequenceEqual(new[] { "protect", "--config", @"C:\x y\guard.config.json", "--setup-completion" }));
        var plain = new[] { "audit", "--json" };
        Check("w43a A1 no option leaves arguments alone", ReferenceEquals(ElevatedLog.Strip(plain, out var none), plain) && none is null);
        ElevatedLog.Strip(["protect", "--elevated-log"], out var empty);
        Check("w43a A1 option without value is empty (rejected by IsValidId)", empty == "" && !ElevatedLog.IsValidId(empty));
        Check("w43a A1 launcher appends the option after the original arguments",
            ElevatedLog.AppendTo("protect --config \"C:\\a b\\c.json\" ", id) == "protect --config \"C:\\a b\\c.json\" --elevated-log " + id);

        // Capture: both streams go to the log, Unicode intact, consoles restored afterwards.
        var originalOut = Console.Out; var originalError = Console.Error;
        bool active;
        using (var capture = ElevatedLog.Begin(id, data))
        {
            active = capture.Active;
            Console.WriteLine("第一行 stdout");
            Console.Error.WriteLine("第二行 stderr");
        }
        var restored = ReferenceEquals(Console.Out, originalOut) && ReferenceEquals(Console.Error, originalError);
        var text = ElevatedLog.Read(id, data);
        Check("w43a A1 stdout and stderr captured in order, UTF-8 without BOM", active && text == "第一行 stdout" + Environment.NewLine + "第二行 stderr" + Environment.NewLine
            && File.ReadAllBytes(ElevatedLog.PathFor(id, data))[0] != 0xEF);
        Check("w43a A1 console restored after capture", restored);

        // CreateNew: an existing file under that name is never written to.
        using (var again = ElevatedLog.Begin(id, data))
            Check("w43a A1 existing log is not reused", !again.Active && again.Refusal is not null);
        Check("w43a A1 existing log content untouched", ElevatedLog.Read(id, data) == text);
        ElevatedLog.Delete(id, data);
        Check("w43a A1 launcher deletes the log after reading", !File.Exists(ElevatedLog.PathFor(id, data)) && ElevatedLog.Read(id, data) == "");

        // elev folder itself a junction: nothing captured, nothing written in the target.
        var linkedData = Path.Combine(data, "linked"); var outside = Path.Combine(data, "outside");
        Directory.CreateDirectory(linkedData); Directory.CreateDirectory(outside);
        if (W43AJunction(Path.Combine(linkedData, "elev"), outside))
        {
            var lid = ElevatedLog.NewId();
            using (var c = ElevatedLog.Begin(lid, linkedData)) Check("w43a A1 linked elev folder refused", !c.Active && c.Refusal == "link");
            Check("w43a A1 nothing written through linked elev folder", !Directory.EnumerateFileSystemEntries(outside).Any());
        }
        else Check("w43a A1 junction fixture (elev)", false);

        // A folder above elev is a junction.
        var upper = Path.Combine(data, "upper-target"); Directory.CreateDirectory(upper);
        var upperLink = Path.Combine(data, "upper-link");
        if (W43AJunction(upperLink, upper))
        {
            var uid = ElevatedLog.NewId();
            using (var c = ElevatedLog.Begin(uid, upperLink)) Check("w43a A1 link above elev folder refused", !c.Active);
            Check("w43a A1 nothing created through link above elev", !Directory.EnumerateFileSystemEntries(upper).Any());
        }
        else Check("w43a A1 junction fixture (upper)", false);

        // Stale logs from a closed launcher are purged; other names are left alone.
        var stale = ElevatedLog.NewId(); var fresh = ElevatedLog.NewId();
        Directory.CreateDirectory(ElevatedLog.DirectoryPath(data));
        File.WriteAllText(ElevatedLog.PathFor(stale, data), "old"); File.SetLastWriteTimeUtc(ElevatedLog.PathFor(stale, data), DateTime.UtcNow.AddHours(-3));
        File.WriteAllText(ElevatedLog.PathFor(fresh, data), "new");
        var foreign = Path.Combine(ElevatedLog.DirectoryPath(data), "notes.log"); File.WriteAllText(foreign, "x"); File.SetLastWriteTimeUtc(foreign, DateTime.UtcNow.AddHours(-3));
        ElevatedLog.PurgeStale(TimeSpan.FromHours(1), data);
        Check("w43a A1 stale logs purged, fresh and foreign kept", !File.Exists(ElevatedLog.PathFor(stale, data)) && File.Exists(ElevatedLog.PathFor(fresh, data)) && File.Exists(foreign));

        var tool = W43ASource("src", "Aeg.Launcher", "ToolPaths.cs");
        Check("w43a A1 launcher elevates aeg.exe directly (no wrapper script)", !tool.Contains(".cmd\"", StringComparison.OrdinalIgnoreCase)
            && !tool.Contains("GetTempPath") && !tool.Contains("File.WriteAllText") && tool.Contains("Verb = \"runas\"") && tool.Contains("FileName = exe,")
            && tool.Contains("ElevatedLog.AppendTo(arguments, id)") && tool.Contains("ElevatedLog.Delete(id)"));
        var cli = W43ASource("src", "Aeg.Cli", "Program.cs");
        Check("w43a A1 aeg strips the option before dispatch and captures every command", cli.Contains("args = ElevatedLog.Strip(args, out var logId);")
            && cli.IndexOf("ElevatedLog.Begin(logId)", StringComparison.Ordinal) < cli.IndexOf("private static int Run(string[] args)", StringComparison.Ordinal));
        // Every elevated call site passes the side-by-side aeg.exe.
        var launcherDir = Path.Combine(RepoRoot(), "src", "Aeg.Launcher");
        var calls = Directory.GetFiles(launcherDir, "*.cs").SelectMany(f => File.ReadAllLines(f, Encoding.UTF8).Select(l => (File: f, Line: l)))
            .Where(x => x.Line.Contains("ToolPaths.RunElevated(")).ToList();
        Check("w43a A1 all RunElevated callers pass ToolPaths.AegCli", calls.Count >= 6 && calls.All(x =>
        {
            var source = File.ReadAllText(x.File, Encoding.UTF8);
            var arg = x.Line[(x.Line.IndexOf("ToolPaths.RunElevated(", StringComparison.Ordinal) + "ToolPaths.RunElevated(".Length)..].Split(',')[0].Trim();
            return source.Contains($"{arg} = ToolPaths.AegCli") || source.Contains($"AegCli is {{ }} {arg}") || source.Contains($"AegCli is not {{ }} {arg}");
        }));
    }

    // ------------------------------------------------------------------ A2
    private static void W43AShellRunner(string dir)
    {
        Directory.CreateDirectory(dir);
        Check("w43a A2 PowerShell by full path in the system folder", Path.IsPathFullyQualified(ShellRunner.PowerShellExe)
            && ShellRunner.PowerShellExe.StartsWith(Environment.SystemDirectory, StringComparison.OrdinalIgnoreCase) && File.Exists(ShellRunner.PowerShellExe));

        // Held file: same bytes, no writer, no delete, gone after Dispose.
        string held;
        using (var file = LockedTempFile.CreateText("aeg-w43a-", ".txt", "内容 abc", null, dir))
        {
            held = file.Path;
            var writeRefused = false; var deleteRefused = false;
            try { using var w = new FileStream(held, FileMode.Open, FileAccess.Write, FileShare.ReadWrite); } catch (IOException) { writeRefused = true; }
            try { File.Delete(held); deleteRefused = File.Exists(held); } catch (IOException) { deleteRefused = true; } catch (UnauthorizedAccessException) { deleteRefused = true; }
            string read; using (var r = new FileStream(held, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) using (var sr = new StreamReader(r)) read = sr.ReadToEnd();
            Check("w43a A2 locked temp file readable, content exact", read == "内容 abc");
            Check("w43a A2 locked temp file cannot be written or deleted", writeRefused && deleteRefused);
        }
        Check("w43a A2 locked temp file deleted on dispose", !File.Exists(held));

        // Real runs (read-only snippets).
        var basic = ShellRunner.RunPowerShell("Write-Output ('ok-' + (1 + 1))", null, 60000);
        Check("w43a A2 real PowerShell run still executes the script", basic.Ok && basic.StdOut.Trim() == "ok-2");

        // The script checks whether its own file could be opened for writing (it cannot: we hold it).
        var self = ShellRunner.RunPowerShell("""
            $p = $PSCommandPath
            try { $w = [IO.File]::Open($p, 'Open', 'Write', 'ReadWrite'); $w.Dispose(); $state = 'writable' } catch { $state = 'locked' }
            Write-Output ($state + '|' + $p)
            """, null, 60000);
        var parts = self.StdOut.Trim().Split('|');
        Check("w43a A2 script file locked against writers while PowerShell runs", self.Ok && parts.Length == 2 && parts[0] == "locked");
        Check("w43a A2 script file removed after PowerShell exits", parts.Length == 2 && parts[1].EndsWith(".ps1", StringComparison.OrdinalIgnoreCase) && !File.Exists(parts[1]));

        using (var spec = LockedTempFile.CreateJson("aeg-w43a-spec-", new { name = "示例线路 A", quote = "O'Brien \"x\"" }))
        {
            var r = ShellRunner.RunPowerShell("""
                param([string]$SpecPath)
                $s = Get-Content $SpecPath -Raw -Encoding UTF8 | ConvertFrom-Json
                Write-Output ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s.name + '|' + $s.quote)))
                """, spec.Path, 60000);
            var decoded = r.Ok ? Encoding.UTF8.GetString(Convert.FromBase64String(r.StdOut.Trim())) : "";
            Check("w43a A2 PowerShell reads a held JSON spec (Get-Content alongside our handle)", decoded == "示例线路 A|O'Brien \"x\"");
        }
        var env = ShellRunner.RunPowerShell("Write-Output $env:AEG_W43A_VALUE", null, 60000, new Dictionary<string, string> { ["AEG_W43A_VALUE"] = "a'; Write-Output 'injected" });
        Check("w43a A2 environment values are data, not script", env.Ok && env.StdOut.Trim() == "a'; Write-Output 'injected");

        foreach (var (file, marker) in new[] { (new[] { "src", "Aeg.Core", "Policy", "FirewallBackend.cs" }, "LockedTempFile.CreateJson(\"aeg-fw-\""),
                     (new[] { "src", "Aeg.Core", "Policy", "NrptPolicy.cs" }, "LockedTempFile.CreateJson(\"aeg-nrpt-\""),
                     (new[] { "src", "Aeg.Core", "Policy", "FirewallSelfTest.cs" }, "LockedTempFile.CreateJson(\"aeg-selftest-\""),
                     (new[] { "src", "Aeg.Core", "Win", "WindowsFacts.cs" }, "LockedTempFile.CreateJson(\"aeg-facts-\"") })
        {
            var source = W43ASource(file);
            Check("w43a A2 spec JSON via LockedTempFile in " + file[^1], source.Contains(marker) && !source.Contains("GetTempPath()"));
        }
    }

    // ------------------------------------------------------------------ A3
    private static void W43AConfigLocations()
    {
        var common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Check("w43a A3 install candidates only in user folders", InstallRules.ConfigCandidates(Path.Combine(Path.GetTempPath(), "aeg-root")).All(p => !p.StartsWith(common, StringComparison.OrdinalIgnoreCase)));
        Check("w43a A3 audit default folder is the user data folder", AuditLog.DefaultDir() == AuditLog.UserDataDir() && !AuditLog.DefaultDir().StartsWith(common, StringComparison.OrdinalIgnoreCase));
        foreach (var file in new[] { new[] { "src", "Aeg.Launcher", "Program.cs" }, new[] { "src", "Aeg.Cli", "Program.cs" }, new[] { "src", "Aeg.Core", "Install", "Bootstrap.cs" },
                     new[] { "src", "Aeg.Core", "Install", "InstallRules.cs" }, new[] { "src", "Aeg.Core", "AuditLog.cs" } })
            Check("w43a A3 no ProgramData config in " + string.Join("/", file), !W43ASource(file).Contains("CommonApplicationData"));
        var cli = W43ASource("src", "Aeg.Cli", "Program.cs");
        var defaults = cli[cli.IndexOf("public static string[] DefaultConfigPaths()", StringComparison.Ordinal)..];
        defaults = defaults[..defaults.IndexOf('}')];
        Check("w43a A3 CLI default: data folder first, then p0", defaults.IndexOf("\"guard.config.json\")", StringComparison.Ordinal) < defaults.IndexOf("\"p0\"", StringComparison.Ordinal)
            && cli.Contains(@"(default: %LOCALAPPDATA%\AiEgressGuard\guard.config.json,") && cli.Contains(@"then %LOCALAPPDATA%\AiEgressGuard\p0\guard.config.json)")
            && cli.Contains("foreach (var path in Commands.DefaultConfigPaths())"));
    }

    // ------------------------------------------------------------------ A4
    private static bool W43AInsideDebug(string source, string marker)
    {
        var at = source.IndexOf(marker, StringComparison.Ordinal);
        if (at < 0) return false;
        var open = source.LastIndexOf("#if DEBUG", at, StringComparison.Ordinal);
        var close = source.LastIndexOf("#endif", at, StringComparison.Ordinal);
        var otherwise = source.LastIndexOf("#else", at, StringComparison.Ordinal);
        return open >= 0 && close < open && otherwise < open && source.IndexOf("#endif", at, StringComparison.Ordinal) > at;
    }

    private static void W43ADebugOnly()
    {
        var tool = W43ASource("src", "Aeg.Launcher", "ToolPaths.cs");
        Check("w43a A4 aeg.exe walk-up search only in debug builds", W43AInsideDebug(tool, "dir = dir.Parent") && W43AInsideDebug(tool, "\"Aeg.Cli\", \"bin\""));
        var cli = W43ASource("src", "Aeg.Cli", "Program.cs");
        Check("w43a A4 aeg-probe walk-up search only in debug builds", W43AInsideDebug(cli, "dir = dir.Parent") && W43AInsideDebug(cli, "\"Aeg.Probe\", \"bin\""));
        var launcher = W43ASource("src", "Aeg.Launcher", "Program.cs");
        Check("w43a A4 --devtools only in debug builds", W43AInsideDebug(launcher, "args.Contains(\"--devtools\")")
            && launcher.Split("--devtools").Length == 2 && launcher.Contains("return false;"));
    }

    // ------------------------------------------------------------------ A5
    private static void W43ASanity(string dir)
    {
        Directory.CreateDirectory(dir);
        var good = new[] { ".claude.ai", "claude.ai", "a-b.example.com", ".x1.y2", "anthropic.com" };
        var bad = new[] { "", ".", "..", "com", ".com", "Claude.ai", "claude..ai", "claude.ai;x", "*.claude.ai", "claude.ai.", " claude.ai", "claude ai.com", "claude.ai/x",
            new string('a', 64) + ".com" };
        Check("w43a A5 good namespaces accepted", good.All(n => NrptPolicy.NamespaceProblem(n) is null));
        Check("w43a A5 bad namespaces rejected", bad.All(n => NrptPolicy.NamespaceProblem(n) is not null) && NrptPolicy.NamespaceProblem(null) is not null);
        var longest = string.Join(".", Enumerable.Repeat(new string('a', 63), 3)) + "." + new string('b', 61);
        Check("w43a A5 253 characters is the limit", longest.Length == 253 && NrptPolicy.NamespaceProblem(longest) is null && NrptPolicy.NamespaceProblem(longest + "b") is not null);
        Check("w43a A5 every default Claude domain passes (no false refusal)", new GuardConfig().Dns.NrptNamespaces() is { Count: > 0 } ns && ns.All(n => NrptPolicy.NamespaceProblem(n) is null));
        Check("w43a A5 local DNS must be loopback", NrptPolicy.HostProblem("127.0.0.1") is null && NrptPolicy.HostProblem("::1") is null
            && NrptPolicy.HostProblem("10.0.0.1") is not null && NrptPolicy.HostProblem("localhost") is not null);
        var refusal = NrptPolicy.Apply([".claude.ai", "com"]);
        Check("w43a A5 NRPT refuses before anything and names the item", !refusal.Ok && refusal.Detail.Contains("com（") && refusal.Evidence.Count == 0);
        var badHost = NrptPolicy.Apply([".claude.ai"], "192.0.2.1");
        Check("w43a A5 NRPT refuses a non-loopback DNS", !badHost.Ok && badHost.Detail.Contains("192.0.2.1"));

        var fakeRoot = Path.Combine(dir, "Windows"); Directory.CreateDirectory(fakeRoot);
        var systemExe = Path.Combine(fakeRoot, "svc.exe"); File.WriteAllText(systemExe, "x");
        var userExe = Path.Combine(dir, "Claude.exe"); File.WriteAllText(userExe, "x");
        var text = Path.Combine(dir, "notes.txt"); File.WriteAllText(text, "x");
        Check("w43a A5 existing user exe accepted", FirewallPolicy.ProgramProblem(userExe, fakeRoot) is null);
        Check("w43a A5 relative path rejected", FirewallPolicy.ProgramProblem(@"Claude\Claude.exe", fakeRoot) is not null && FirewallPolicy.ProgramProblem(@"\Claude.exe", fakeRoot) is not null);
        Check("w43a A5 non-exe rejected", FirewallPolicy.ProgramProblem(text, fakeRoot) is not null);
        Check("w43a A5 missing exe rejected", FirewallPolicy.ProgramProblem(Path.Combine(dir, "missing.exe"), fakeRoot) is not null);
        Check("w43a A5 exe under the Windows folder rejected", FirewallPolicy.ProgramProblem(systemExe, fakeRoot) is not null
            && FirewallPolicy.ProgramProblem(Path.Combine(dir, "Windows", "..", "Windows", "svc.exe"), fakeRoot) is not null);
        Check("w43a A5 real Windows program rejected", FirewallPolicy.ProgramProblem(ShellRunner.PowerShellExe) is not null);
        Check("w43a A5 'every program' rule is not a path", FirewallPolicy.ProgramProblem(FirewallPolicy.AnyProgram) is null);
        var linked = Path.Combine(dir, "via-link");
        if (W43AJunction(linked, fakeRoot))
            Check("w43a A5 link into the Windows folder rejected", FirewallPolicy.ProgramProblem(Path.Combine(linked, "svc.exe"), fakeRoot) is not null);
        else Check("w43a A5 junction fixture", false);

        var apps = new[] { new ResolvedApp { Id = "code", Kind = "claude-code", Executables = [userExe] } };
        Check("w43a A5 armed and quarantine sets for a real exe pass", FirewallPolicy.ProgramProblems(FirewallPolicy.BuildQuarantine(apps), fakeRoot).Count == 0);
        // Only without admin rights: should the check ever let this through, the write must still be refused.
        if (!AdminCheck.IsElevated())
        {
            var badRules = FirewallPolicy.BuildArmed(new[] { new ResolvedApp { Id = "x", Kind = "custom", Executables = [userExe, ShellRunner.PowerShellExe] } });
            var applied = FirewallPolicy.Apply(badRules);
            Check("w43a A5 firewall refuses the whole set and names the program", !applied.Ok && applied.Detail.Contains(ShellRunner.PowerShellExe) && applied.Evidence.Count == 0);
        }
        var cli = W43ASource("src", "Aeg.Cli", "Program.cs");
        var pre = cli.IndexOf("FirewallPolicy.ProgramProblems(rules).Concat(NrptPolicy.Problems(", StringComparison.Ordinal);
        Check("w43a A5 protect checks programs and domains before writing", pre > 0 && pre < cli.IndexOf("var result = FirewallPolicy.Apply(rules);", StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ A6
    private static void W43AReparse(string dir)
    {
        Directory.CreateDirectory(dir);
        var outside = Path.Combine(dir, "outside"); Directory.CreateDirectory(outside);
        var precious = Path.Combine(outside, "precious.txt"); File.WriteAllText(precious, "keep");
        var link = Path.Combine(dir, "link");
        if (!W43AJunction(link, outside)) { Check("w43a A6 junction fixture", false); return; }
        Check("w43a A6 link found walking up", ReparseGuard.FirstLink(Path.Combine(link, "a", "b.txt")) == link && ReparseGuard.FirstLink(outside) is null);

        // DeleteTree: a link inside is removed as a link; a linked root is refused.
        var tree = Path.Combine(dir, "tree"); Directory.CreateDirectory(Path.Combine(tree, "sub"));
        File.WriteAllText(Path.Combine(tree, "sub", "f.txt"), "x");
        var innerOk = W43AJunction(Path.Combine(tree, "sub", "inner"), outside);
        Check("w43a A6 tree with a link inside deleted, target untouched", innerOk && ReparseGuard.DeleteTree(tree) && !Directory.Exists(tree) && File.Exists(precious));
        Check("w43a A6 linked folder itself not deleted", !ReparseGuard.DeleteTree(link) && Directory.Exists(link) && File.Exists(precious));

        // WriteNewFile: a hard link under the name is replaced; its target keeps its content.
        var hard = Path.Combine(dir, "result.json");
        if (W43AHardLink(hard, precious))
        {
            ReparseGuard.WriteNewFile(hard, Encoding.UTF8.GetBytes("new"));
            Check("w43a A6 write replaces a hard link instead of writing through it", File.ReadAllText(precious) == "keep" && File.ReadAllText(hard) == "new");
        }
        else Check("w43a A6 hard link fixture", false);
        var refused = false;
        try { ReparseGuard.WriteNewFile(Path.Combine(link, "x.json"), [1]); } catch (IOException) { refused = true; }
        Check("w43a A6 write into a linked folder refused", refused && !File.Exists(Path.Combine(outside, "x.json")));

        // Elevated config backup: never reuses a name, never writes into a linked folder.
        var backups = Path.Combine(dir, "backup"); Directory.CreateDirectory(backups);
        var name = Path.Combine(backups, "guard.config-1.json"); File.WriteAllText(name, "old");
        GuardConfigStore.WriteElevated(name, Encoding.UTF8.GetBytes("new"));
        Check("w43a A6 elevated backup never overwrites an existing name", File.ReadAllText(name) == "old"
            && Directory.GetFiles(backups, "guard.config-1-*.json").Select(f => File.ReadAllText(f)).SingleOrDefault() == "new");
        var backupRefused = false;
        try { GuardConfigStore.WriteElevated(Path.Combine(link, "b.json"), [1]); } catch (IOException) { backupRefused = true; }
        Check("w43a A6 elevated backup into a linked folder refused", backupRefused && !File.Exists(Path.Combine(outside, "b.json")));
        var config = W43ASource("src", "Aeg.Core", "GuardConfig.cs");
        Check("w43a A6 config update checks links when elevated (backup folder and .tmp)", config.Contains("if (elevated) Aeg.Core.Win.ReparseGuard.Demand(backupDir);")
            && config.Contains("if (elevated) Aeg.Core.Win.ReparseGuard.WriteNewFile(tmp,"));

        // Self-test cleanup: a run folder that is a junction is never emptied.
        var selfRoot = Path.Combine(dir, "selftest"); Directory.CreateDirectory(selfRoot);
        var id = Guid.NewGuid().ToString("N");
        var victim = Path.Combine(dir, "victim"); Directory.CreateDirectory(victim);
        var victimFile = Path.Combine(victim, "aeg-probe.exe"); File.WriteAllText(victimFile, "keep");
        var runDir = Path.Combine(selfRoot, id);
        if (W43AJunction(runDir, victim))
        {
            var manifest = new SelfTestManifest(runDir, ["AEG-ST-" + id + "-B4", "AEG-ST-" + id + "-B6", "AEG-ST-" + id + "-Q"], [Path.Combine(runDir, "aeg-probe.exe")]);
            Check("w43a A6 self-test manifest through a link: valid by name, not link-free", FirewallSelfTest.ValidManifest(selfRoot, manifest) && !FirewallSelfTest.LinkFree(manifest));
            Check("w43a A6 self-test cleanup refuses a linked run folder", !FirewallSelfTest.Cleanup(selfRoot, manifest, _ => true) && File.Exists(victimFile) && Directory.Exists(runDir));
        }
        else Check("w43a A6 junction fixture (self-test)", false);
        var plainId = Guid.NewGuid().ToString("N"); var plainDir = Path.Combine(selfRoot, plainId); Directory.CreateDirectory(plainDir);
        var plainFile = Path.Combine(plainDir, "aeg-probe.exe"); File.WriteAllText(plainFile, "x");
        var plain = new SelfTestManifest(plainDir, ["AEG-ST-" + plainId + "-B4", "AEG-ST-" + plainId + "-B6", "AEG-ST-" + plainId + "-Q"], [plainFile]);
        Check("w43a A6 self-test cleanup still removes a normal run folder", FirewallSelfTest.Cleanup(selfRoot, plain, _ => true) && !Directory.Exists(plainDir));
        var selftest = W43ASource("src", "Aeg.Core", "Policy", "FirewallSelfTest.cs");
        Check("w43a A6 self-test copies without overwrite and writes its result as a new file", selftest.Contains("Path.GetFileName(f)), false)")
            && selftest.Contains("ReparseGuard.WriteNewFile(ResultPath"));

        // Recovery script helpers, run for real against a temp tree.
        var script = Recovery.Script;
        var start = script.IndexOf("function Aeg-IsLink", StringComparison.Ordinal);
        var end = script.IndexOf("# Account authority", StringComparison.Ordinal);
        var kyc = Path.Combine(dir, "kyc-tmp"); Directory.CreateDirectory(Path.Combine(kyc, "nested"));
        File.WriteAllText(Path.Combine(kyc, "nested", "a.txt"), "x");
        File.WriteAllText(Path.Combine(kyc, "ro.txt"), "x"); File.SetAttributes(Path.Combine(kyc, "ro.txt"), FileAttributes.ReadOnly);
        var kycLinkOk = W43AJunction(Path.Combine(kyc, "nested", "escape"), outside);
        if (start > 0 && end > start && kycLinkOk)
        {
            var helpers = script[start..end];
            var run = ShellRunner.RunPowerShell(helpers + """

                $results = @()
                $results += [string](Aeg-LinkFree $env:AEG_W43A_LINK)
                $results += [string](Aeg-LinkFree (Join-Path $env:AEG_W43A_LINK 'deeper\x'))
                $results += [string](Aeg-LinkFree $env:AEG_W43A_KYC)
                $results += [string](Aeg-IsLink (Join-Path $env:AEG_W43A_KYC 'missing'))
                if ((Aeg-LinkFree $env:AEG_W43A_KYC) -and [IO.Directory]::Exists($env:AEG_W43A_KYC)) { Aeg-ClearTree $env:AEG_W43A_KYC; [IO.Directory]::Delete($env:AEG_W43A_KYC, $false) }
                $results += [string]([IO.Directory]::Exists($env:AEG_W43A_KYC))
                Write-Output ($results -join ',')
                """, null, 60000, new Dictionary<string, string> { ["AEG_W43A_LINK"] = link, ["AEG_W43A_KYC"] = kyc });
            Check("w43a A6 recovery link checks (real PowerShell)", run.Ok && run.StdOut.Trim() == "False,False,True,False,False");
            Check("w43a A6 recovery kyc cleanup removes links as links, target untouched", File.Exists(precious) && File.ReadAllText(precious) == "keep" && !Directory.Exists(kyc));
            var linkedKyc = ShellRunner.RunPowerShell(helpers + """

                if ((Aeg-LinkFree $env:AEG_W43A_KYC) -and [IO.Directory]::Exists($env:AEG_W43A_KYC)) { Aeg-ClearTree $env:AEG_W43A_KYC; Write-Output 'cleared' } else { Write-Output 'skipped' }
                """, null, 60000, new Dictionary<string, string> { ["AEG_W43A_KYC"] = link });
            Check("w43a A6 recovery skips a kyc-tmp that is itself a link", linkedKyc.StdOut.Trim() == "skipped" && File.Exists(precious));
        }
        else Check("w43a A6 recovery helper fixture", false);
        var head = script[..script.IndexOf("# Desktop workspace recovery", StringComparison.Ordinal)];
        Check("w43a A6 recovery marker written as a new file after link checks", head.Contains("[IO.File]::Open($marker, 'CreateNew', 'Write', 'None')")
            && head.IndexOf("(Aeg-LinkFree $markerDir) -and -not (Aeg-IsLink $marker)", StringComparison.Ordinal) < head.IndexOf("'CreateNew'", StringComparison.Ordinal)
            && !head.Contains("-Recurse -Force") && !head.Contains("WriteAllText($marker"));

        var desktop = DesktopRecoveryScript.Script;
        // The embedded helper type still compiles, and Unlinked spots a link above a path (real PowerShell, temp folder only).
        var typeStart = desktop.IndexOf("Add-Type -TypeDefinition @'", StringComparison.Ordinal);
        var typeEnd = desktop.IndexOf("'@ -ErrorAction Stop", StringComparison.Ordinal);
        if (typeStart > 0 && typeEnd > typeStart)
        {
            var compiled = ShellRunner.RunPowerShell(desktop[typeStart..typeEnd] + "'@ -ErrorAction Stop\n" + """
                $r = @()
                try { [AegDesktopId]::Unlinked((Join-Path $env:AEG_W43A_LINK 'x\y')); $r += 'free' } catch { $r += 'linked' }
                try { [AegDesktopId]::Unlinked((Join-Path $env:AEG_W43A_PLAIN 'x\y')); $r += 'free' } catch { $r += 'linked' }
                Write-Output ($r -join ',')
                """, null, 120000, new Dictionary<string, string> { ["AEG_W43A_LINK"] = link, ["AEG_W43A_PLAIN"] = outside });
            Check("w43a A6 Desktop helper compiles and refuses a linked destination", compiled.Ok && compiled.StdOut.Trim() == "linked,free");
        }
        else Check("w43a A6 Desktop helper fixture", false);
        var move =desktop.IndexOf("[IO.Directory]::Move($src,$dst)", StringComparison.Ordinal);
        var create = desktop.IndexOf("[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dst))", StringComparison.Ordinal);
        var recheck = desktop.LastIndexOf("if ([AegDesktopId]::Read($src) -ne (Desktop-Id $id)", move, StringComparison.Ordinal);
        Check("w43a A6 Desktop move re-checks identity and links right before renaming", create > 0 && recheck > create && recheck < move
            && desktop.IndexOf("[AegDesktopId]::Unlinked([IO.Path]::GetDirectoryName($dst))", StringComparison.Ordinal) is var parent && parent > 0 && parent < create
            && desktop.LastIndexOf("[AegDesktopId]::Unlinked($dst)", move, StringComparison.Ordinal) > create && Recovery.Script.All(c => c < 128));
    }

    // ------------------------------------------------------------------ A7
    private static void W43ARecoveryCommand(string dir)
    {
        var command = Recovery.Command;
        Check("w43a A7 recovery command ASCII, full PowerShell path, path through environment",
            command.All(c => c < 128) && command.Contains(@"""%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe""")
            && command.Contains("Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\\v1.0\\powershell.exe'")
            && command.Contains("set \"AEG_RECOVERY_SCRIPT=%~dp0recover-network.ps1\"") && command.Contains("$env:AEG_RECOVERY_SCRIPT")
            && command.Contains("-Verb RunAs") && !command.Contains("'%~dp0") && !command.Contains("Start-Process powershell"));

        var written = Path.Combine(dir, "written");
        Recovery.Write(written);
        Check("w43a A7 written command matches", File.ReadAllText(Path.Combine(written, "恢复网络.cmd"), Encoding.ASCII) == command);

        // Real run of the same command line with elevation swapped for -Wait, from a folder whose
        // name has a quote, an ampersand and parentheses. Only a harmless stand-in script is there
        // (the real recovery script is never next to this probe); it writes a file beside itself.
        var folder = Path.Combine(dir, "O'Brien & co (x)");
        Directory.CreateDirectory(folder);
        File.WriteAllText(Path.Combine(folder, "recover-network.ps1"), "Set-Content -LiteralPath (Join-Path $PSScriptRoot 'ran.txt') -Value $PSCommandPath -Encoding ASCII", Encoding.ASCII);
        var probe = Path.Combine(folder, "probe.cmd");
        var swapped = command.Replace("-Verb RunAs", "-Wait -WindowStyle Hidden");
        File.WriteAllText(probe, swapped, Encoding.ASCII);
        if (swapped.Contains("RunAs")) { Check("w43a A7 probe without elevation", false); return; }
        var psi = new ProcessStartInfo("cmd.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in new[] { "/d", "/c", "call", probe }) psi.ArgumentList.Add(a);
        using (var p = Process.Start(psi)!)
        {
            p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit(60000);
        }
        var ran = Path.Combine(folder, "ran.txt");
        Check("w43a A7 command runs the script from a folder with a quote in its name", File.Exists(ran)
            && File.ReadAllText(ran).Trim().Equals(Path.Combine(folder, "recover-network.ps1"), StringComparison.OrdinalIgnoreCase));
    }

    // ------------------------------------------------------------------ A8
    private static void W43ASignature(string dir)
    {
        Directory.CreateDirectory(dir);
        Check("w43a A8 signature script has no path in its text", DesktopUpdateClassifier.SignatureScript.Contains("-LiteralPath $env:AEG_SIGNATURE_PATH")
            && !W43ASource("src", "Aeg.Core", "Apps", "DesktopUpdate.cs").Contains("path.Replace(\"'\", \"''\")"));
        var signed = DesktopUpdateClassifier.ReadSignature(ShellRunner.PowerShellExe);
        Check("w43a A8 signature still read for a real signed program", signed.Valid && signed.Publisher.Contains("Microsoft"));
        var odd = Path.Combine(dir, "x'; Write-Output 'injected.exe");
        File.WriteAllText(odd, "not a program");
        var raw = ShellRunner.RunPowerShell(DesktopUpdateClassifier.SignatureScript, null, 15000, new Dictionary<string, string> { [DesktopUpdateClassifier.SignaturePathVariable] = odd });
        Check("w43a A8 quote in the path is not code", !raw.StdOut.Split('\n').Any(l => l.Trim() == "injected") && !DesktopUpdateClassifier.ReadSignature(odd).Valid);
    }
}
