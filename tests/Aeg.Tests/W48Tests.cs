using System.Net;
using Aeg.Core.Install;
using Aeg.Core.Repair;
using Aeg.Core.WebUi;
using Microsoft.Win32;

namespace Aeg.Tests;

internal static partial class Program
{
    // W48: fakes only. Never reads or writes the real Internet Settings and sends no request.
    private sealed class FakeBrowsingSystem : IBrowsingSystem
    {
        public readonly Dictionary<string, RegItem> User = new(StringComparer.Ordinal);
        public readonly Dictionary<string, object> Policy = new();
        public readonly Dictionary<(int, bool), string> Listeners = new();
        public byte[]? WinHttp;
        public List<IPAddress> Dns = [IPAddress.Parse("192.168.1.1")];
        public bool? Probe = true;
        public int Notified, Writes;
        public RegItem? ReadUser(string name) => User.TryGetValue(name, out var v) ? v : null;
        public void WriteUser(string name, RegItem? item) { Writes++; if (item is null) User.Remove(name); else User[name] = item; }
        public IReadOnlyDictionary<string, object> ReadPolicy() => Policy;
        public byte[]? ReadWinHttp() => WinHttp;
        public IReadOnlyList<IPAddress> ActiveDns() => Dns;
        public bool Listening(int port, bool udp, out string? owner) => Listeners.TryGetValue((port, udp), out owner);
        public bool? DirectProbe() => Probe;
        public void Notify() => Notified++;
    }

    private sealed class FakeBackupStore : IBrowsingBackupStore
    {
        public BrowsingBackup? Saved; public bool FailSave;
        public void Save(BrowsingBackup backup) { if (FailSave) throw new IOException("disk full"); Saved = backup; }
        public BrowsingBackup? Load() => Saved;
        public void Delete() => Saved = null;
    }

    private static FakeBrowsingSystem W48Sys(int enable, string? server, string? pac = null, string? overrideList = "<local>")
    {
        var s = new FakeBrowsingSystem();
        s.User["ProxyEnable"] = new RegItem(enable, RegistryValueKind.DWord);
        if (server is not null) s.User["ProxyServer"] = new RegItem(server, RegistryValueKind.String);
        if (pac is not null) s.User["AutoConfigURL"] = new RegItem(pac, RegistryValueKind.String);
        if (overrideList is not null) s.User["ProxyOverride"] = new RegItem(overrideList, RegistryValueKind.String);
        return s;
    }

    private static void TestW48()
    {
        // ---- parsing ----
        var one = BrowsingRepair.ParseProxyServer("127.0.0.1:7897");
        Check("W48 parse host:port", one.Count == 1 && one[0].Host == "127.0.0.1" && one[0].Port == 7897 && one[0].Scheme is null);
        var many = BrowsingRepair.ParseProxyServer("http=127.0.0.1:7890;https=127.0.0.1:7891;socks=localhost:7892");
        Check("W48 parse per-scheme list", many.Count == 3 && many[0].Scheme == "http" && many[1].Port == 7891 && many[2].Scheme == "socks" && many[2].Host == "localhost");
        var v6 = BrowsingRepair.ParseProxyServer("[::1]:8080");
        Check("W48 parse [::1]:port", v6.Count == 1 && v6[0].Host == "[::1]" && v6[0].Port == 8080);
        Check("W48 parse scheme prefix and missing port", BrowsingRepair.ParseProxyServer("http://proxy.example:3128")[0].Port == 3128
            && BrowsingRepair.ParseProxyServer("proxy.example")[0].Port == 80 && BrowsingRepair.ParseProxyServer("socks=127.0.0.1")[0].Port == 1080);
        Check("W48 parse empty / junk", BrowsingRepair.ParseProxyServer(null).Count == 0 && BrowsingRepair.ParseProxyServer("  ").Count == 0 && BrowsingRepair.ParseProxyServer("a:notaport").Count == 0);

        // ---- local or not ----
        Check("W48 local hosts", new[] { "127.0.0.1", "localhost", "LOCALHOST", "::1", "[::1]", "127.0.0.2" }.All(BrowsingRepair.IsLocalHost));
        Check("W48 non-local hosts", !new[] { "192.168.1.2", "10.0.0.1", "proxy.example", "0.0.0.0", "198.18.0.1" }.Any(BrowsingRepair.IsLocalHost));
        Check("W48 script address", BrowsingRepair.LocalPacPort("http://127.0.0.1:33331/pac") == 33331 && BrowsingRepair.LocalPacPort("http://localhost/pac") == 80
            && BrowsingRepair.LocalPacPort("http://wpad.example/wpad.dat") is null && BrowsingRepair.LocalPacPort("file:///C:/p.pac") is null);
        Check("W48 background-program proxy: missing / direct / proxy", BrowsingRepair.WinHttpIsDirect(null)
            && BrowsingRepair.WinHttpIsDirect([0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])
            && !BrowsingRepair.WinHttpIsDirect([0x28, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0]));

        // ---- findings ----
        var deadSys = W48Sys(1, "127.0.0.1:9");
        var dead = new BrowsingRepair(deadSys, new FakeBackupStore()).Diagnose();
        Check("W48 dead local port -> fixable problem", dead.Fixable && dead.HasProblem && dead.Findings.Any(f => f.Id == "proxy-dead" && f.Fixable && f.Text.Contains("端口 9")));
        var liveSys = W48Sys(1, "127.0.0.1:7897"); liveSys.Listeners[(7897, false)] = "verge-mihomo.exe";
        var live = new BrowsingRepair(liveSys, new FakeBackupStore()).Diagnose();
        Check("W48 live local port -> ok, names the program, can still turn off", !live.Fixable && !live.HasProblem && live.CanTurnOff
            && live.Findings.Any(f => f.Id == "proxy-live" && f.Level == FindingLevel.Ok && f.Text.Contains("verge-mihomo.exe")));
        var mixedSys = W48Sys(1, "http=127.0.0.1:7890;https=127.0.0.1:7891"); mixedSys.Listeners[(7890, false)] = "a.exe";
        var mixed = new BrowsingRepair(mixedSys, new FakeBackupStore()).Diagnose();
        Check("W48 one of two local ports dead -> problem for that port only", mixed.Fixable && mixed.Findings.Count(f => f.Id == "proxy-dead") == 1
            && mixed.Findings.Single(f => f.Id == "proxy-dead").Text.Contains("7891") && mixed.Findings.Any(f => f.Id == "proxy-live"));
        var remote = new BrowsingRepair(W48Sys(1, "proxy.example:3128"), new FakeBackupStore()).Diagnose();
        Check("W48 remote proxy -> hint only, address not shown", !remote.Fixable && remote.CanTurnOff
            && remote.Findings.Any(f => f.Id == "proxy-remote" && f.Level == FindingLevel.Hint) && remote.Findings.All(f => !f.Text.Contains("proxy.example")));
        var off = new BrowsingRepair(W48Sys(0, "127.0.0.1:9"), new FakeBackupStore()).Diagnose();
        Check("W48 proxy off (old address left) -> direct, nothing to fix", !off.Fixable && !off.CanTurnOff && off.Findings.Any(f => f.Id == "direct"));
        var deadPac = new BrowsingRepair(W48Sys(0, null, "http://127.0.0.1:33331/pac"), new FakeBackupStore()).Diagnose();
        Check("W48 dead local script -> fixable problem", deadPac.Fixable && deadPac.Findings.Any(f => f.Id == "pac-dead"));
        var remotePac = new BrowsingRepair(W48Sys(0, null, "http://wpad.example/wpad.dat"), new FakeBackupStore()).Diagnose();
        Check("W48 remote script -> hint", !remotePac.Fixable && remotePac.Findings.Any(f => f.Id == "pac-remote" && f.Level == FindingLevel.Hint));
        var dnsSys = W48Sys(0, null); dnsSys.Dns = [IPAddress.Parse("127.0.0.1"), IPAddress.Parse("198.19.0.2"), IPAddress.Parse("fec0:0:0:ffff::1")];
        dnsSys.WinHttp = [0x28, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0]; dnsSys.Probe = false;
        var dns = new BrowsingRepair(dnsSys, new FakeBackupStore()).Diagnose();
        Check("W48 local-only name servers with nobody on 53 -> hint with the manual way back", dns.Findings.Any(f => f.Id == "dns" && f.Level == FindingLevel.Hint && f.Text.Contains("自动(DHCP)")));
        Check("W48 background-program proxy set -> hint; probe failed -> hint", dns.Findings.Any(f => f.Id == "winhttp") && dns.Findings.Any(f => f.Id == "probe" && f.Level == FindingLevel.Hint));
        dnsSys.Listeners[(53, true)] = "dns.exe";
        Check("W48 something listens on 53 -> no name-server hint", new BrowsingRepair(dnsSys, new FakeBackupStore()).Diagnose().Findings.All(f => f.Id != "dns"));
        Check("W48 no probe when asked (light check)", new BrowsingRepair(dnsSys, new FakeBackupStore()).Diagnose(probe: false).Findings.All(f => f.Id != "probe"));
        Check("W48 wording: no technical terms", new[] { dead, live, remote, off, deadPac, remotePac, dns }.SelectMany(r => r.Findings)
            .All(f => !f.Text.Contains("注册表") && !f.Text.Contains("PAC") && !f.Text.Contains("WinHTTP", StringComparison.OrdinalIgnoreCase)));

        // ---- policy ----
        var policySys = W48Sys(1, "127.0.0.1:9"); policySys.Policy["HKLM:ProxySettingsPerUser"] = 0;
        var policyRepair = new BrowsingRepair(policySys, new FakeBackupStore());
        var policy = policyRepair.Diagnose();
        Check("W48 policy-forced -> hint, nothing fixable, no turn-off", policy.PolicyForced && !policy.Fixable && !policy.CanTurnOff && policy.Findings.Any(f => f.Id == "policy"));
        var policyFix = policyRepair.Fix(force: true);
        Check("W48 policy-forced -> Fix refuses and writes nothing", !policyFix.Ok && policySys.Writes == 0 && !policyRepair.HasDeadLocalProxy());

        // ---- fix ----
        var store = new FakeBackupStore();
        var fixSys = W48Sys(1, "127.0.0.1:9", overrideList: "localhost;<local>");
        var logs = new List<string>();
        var repair = new BrowsingRepair(fixSys, store, logs.Add, () => new DateTimeOffset(2026, 11, 18, 9, 0, 0, TimeSpan.FromHours(8)));
        var fixedResult = repair.Fix();
        Check("W48 fix: backup first, proxy off, address and bypass list kept", fixedResult.Ok && store.Saved is not null && store.Saved.Values.Count == 4
            && fixSys.User["ProxyEnable"].Value is 0 && (string)fixSys.User["ProxyServer"].Value == "127.0.0.1:9" && (string)fixSys.User["ProxyOverride"].Value == "localhost;<local>");
        Check("W48 fix: backup records an absent value as absent", store.Saved!.Values.Single(v => v.Name == "AutoConfigURL").Present == false
            && store.Saved.Values.Single(v => v.Name == "ProxyEnable") is { Present: true, Kind: "DWord", Number: 1 });
        Check("W48 fix: browsers told, re-checked, undo offered", fixSys.Notified == 1 && !fixedResult.Report.Fixable && fixedResult.Report.CanUndo && fixedResult.Report.Findings.Any(f => f.Id == "direct"));
        Check("W48 fix: log lines only (port, off)", logs.SequenceEqual(new[] { "系统代理指向本机端口 9，没人监听", "已关闭系统代理" }));

        // ---- undo ----
        var undo = repair.Undo();
        Check("W48 undo: exact old values back, absent stays absent, backup removed", undo.Ok && fixSys.User["ProxyEnable"].Value is 1 && fixSys.User["ProxyEnable"].Kind == RegistryValueKind.DWord
            && (string)fixSys.User["ProxyServer"].Value == "127.0.0.1:9" && !fixSys.User.ContainsKey("AutoConfigURL") && store.Saved is null && fixSys.Notified == 2 && logs[^1] == "已撤销");
        Check("W48 undo without backup -> not available, no write", !repair.Undo().Ok && !repair.Diagnose().CanUndo);
        var absentSys = new FakeBrowsingSystem(); absentSys.User["ProxyEnable"] = new RegItem(1, RegistryValueKind.DWord); absentSys.User["ProxyServer"] = new RegItem("localhost:9", RegistryValueKind.String);
        var absentStore = new FakeBackupStore(); var absentRepair = new BrowsingRepair(absentSys, absentStore);
        absentRepair.Fix(); absentSys.User["ProxyOverride"] = new RegItem("written later", RegistryValueKind.String); absentRepair.Undo();
        Check("W48 undo: a value that did not exist before is removed again", !absentSys.User.ContainsKey("ProxyOverride") && absentSys.User["ProxyEnable"].Value is 1);
        var expand = BrowsingRepair.Restore(BrowsingRepair.Store("AutoConfigURL", new RegItem("%TEMP%\\x", RegistryValueKind.ExpandString)));
        Check("W48 backup keeps the value kind", expand is { Kind: RegistryValueKind.ExpandString } && (string)expand.Value == "%TEMP%\\x");

        // ---- save failure, script removal rules ----
        var failSys = W48Sys(1, "127.0.0.1:9"); var failStore = new FakeBackupStore { FailSave = true };
        var failed = new BrowsingRepair(failSys, failStore).Fix();
        Check("W48 backup fails -> nothing changed", !failed.Ok && failSys.Writes == 0 && failSys.User["ProxyEnable"].Value is 1 && failed.Message.Contains("什么都没有改"));
        var pacSys = W48Sys(1, "127.0.0.1:9", "http://127.0.0.1:33331/pac");
        new BrowsingRepair(pacSys, new FakeBackupStore()).Fix();
        Check("W48 dead local script removed with the fix", !pacSys.User.ContainsKey("AutoConfigURL") && pacSys.User["ProxyEnable"].Value is 0);
        var keepPacSys = W48Sys(1, "127.0.0.1:9", "http://wpad.example/wpad.dat");
        new BrowsingRepair(keepPacSys, new FakeBackupStore()).Fix();
        Check("W48 other script kept", keepPacSys.User.ContainsKey("AutoConfigURL") && keepPacSys.User["ProxyEnable"].Value is 0);
        var livePacSys = W48Sys(1, "127.0.0.1:9", "http://127.0.0.1:33331/pac"); livePacSys.Listeners[(33331, false)] = "x.exe";
        new BrowsingRepair(livePacSys, new FakeBackupStore()).Fix();
        Check("W48 working local script kept", livePacSys.User.ContainsKey("AutoConfigURL"));
        var nothingSys = W48Sys(1, "127.0.0.1:7897"); nothingSys.Listeners[(7897, false)] = "verge-mihomo.exe";
        var nothingStore = new FakeBackupStore();
        var nothing = new BrowsingRepair(nothingSys, nothingStore).Fix();
        Check("W48 nothing broken -> plain fix does nothing", !nothing.Ok && nothingSys.Writes == 0 && nothingStore.Saved is null);
        var forced = new BrowsingRepair(nothingSys, nothingStore).Fix(force: true);
        Check("W48 '仍然关闭系统代理' -> same steps (backup, off, keep address)", forced.Ok && nothingStore.Saved is not null && nothingSys.User["ProxyEnable"].Value is 0
            && (string)nothingSys.User["ProxyServer"].Value == "127.0.0.1:7897" && nothingSys.Notified == 1);
        var offSys = W48Sys(0, null); var offStore = new FakeBackupStore();
        Check("W48 proxy already off -> '仍然关闭' not offered and does nothing", !new BrowsingRepair(offSys, offStore).Fix(force: true).Ok && offSys.Writes == 0 && offStore.Saved is null);

        // ---- notice: two checks at least 20 s apart, suppression, dismissal ----
        var t0 = new DateTimeOffset(2026, 11, 18, 10, 0, 0, TimeSpan.Zero);
        var tracker = new BrowsingHintTracker(); var bad = true; var calls = 0;
        bool Probe() { calls++; return bad; }
        Check("W48 notice: first bad check alone -> nothing", tracker.Observe(t0, false, Probe) is null);
        Check("W48 notice: within 10 s no new check", tracker.Observe(t0.AddSeconds(3), false, Probe) is null && calls == 1);
        Check("W48 notice: second bad check 10 s later (< 20 s) -> nothing", tracker.Observe(t0.AddSeconds(10), false, Probe) is null && calls == 2);
        Check("W48 notice: bad again at 20 s -> shown", tracker.Observe(t0.AddSeconds(20), false, Probe) == BrowsingHintTracker.Text);
        bad = false;
        Check("W48 notice: a good check hides it", tracker.Observe(t0.AddSeconds(30), false, Probe) is null);
        bad = true; tracker.Observe(t0.AddSeconds(40), false, Probe);
        Check("W48 notice: a good check in between restarts the count", tracker.Observe(t0.AddSeconds(50), false, Probe) is null && tracker.Observe(t0.AddSeconds(60), false, Probe) is not null);
        var callsBefore = calls;
        Check("W48 notice: suppressed (Aegis busy / maintenance) -> hidden, no check", tracker.Observe(t0.AddSeconds(70), true, Probe) is null && calls == callsBefore);
        Check("W48 notice: after suppression it needs two fresh checks", tracker.Observe(t0.AddSeconds(71), false, Probe) is null && tracker.Observe(t0.AddSeconds(81), false, Probe) is null
            && tracker.Observe(t0.AddSeconds(91), false, Probe) is not null);
        tracker.Dismiss();
        Check("W48 notice: '不再提示' -> hidden for this run, no more checks", tracker.Observe(t0.AddSeconds(120), false, Probe) is null && tracker.Dismissed && calls == callsBefore + 3);
        Check("W48 notice: an exception in the check counts as fine", new BrowsingHintTracker().Observe(t0, false, () => throw new InvalidOperationException()) is null);

        // ---- entry points ----
        Check("W48 --fix-browsing recognised", BrowsingRepair.IsStandalone(["--fix-browsing"]) && BrowsingRepair.IsStandalone(["--launch", "web", "--fix-browsing"]) && !BrowsingRepair.IsStandalone(["--launch", "web"]) && !BrowsingRepair.IsStandalone([]));
        var program = W43EFile("src", "Aeg.Launcher", "Program.cs");
        var branch = program.IndexOf("BrowsingRepair.IsStandalone(args)", StringComparison.Ordinal);
        Check("W48 --fix-browsing branches before the single-instance mutex, config lookup and every other start path",
            branch > 0 && branch < program.IndexOf("new Mutex(", StringComparison.Ordinal) && branch < program.IndexOf("ResolveConfigPath(args)", StringComparison.Ordinal)
            && branch < program.IndexOf("--uninstall", StringComparison.Ordinal) && branch < program.IndexOf("CleanupStale", StringComparison.Ordinal)
            && program[branch..program.IndexOf('\n', branch)].Contains("Application.Run(new BrowsingRepairForm()); return;"));
        Check("W48 menu whitelist", SessionSnapshot.MenuActions.Contains("fixBrowsing") && SessionSnapshot.MenuActions.Contains("dismissBrowsingHint")
            && new[] { "fixBrowsing", "dismissBrowsingHint" }.All(a => CommandSchema.ValidateArgs(UiCommandKind.Menu, new Dictionary<string, string>(StringComparer.Ordinal) { ["action"] = a }, out var reason) && reason.Length == 0));
        var mainJs = W43EFile("src", "Aeg.Launcher", "webui", "assets", "js", "main.js");
        Check("W48 menu item and notice in the page", mainJs.Contains("action: 'fixBrowsing', text: '修复浏览器上网…'") && mainJs.Contains("'不再提示'") && mainJs.Contains("view.browsingHint"));
        var paths = ShortcutManager.ManagedPaths(@"C:\d", @"C:\p");
        Check("W48 Start-menu shortcut next to 'Aegis 恢复网络', removed on uninstall", paths.Contains(@"C:\p\Aegis 修复浏览器上网.lnk") && paths.Contains(@"C:\p\Aegis 恢复网络.lnk"));
        var shortcutSource = W43EFile("src", "Aeg.Core", "Install", "ShortcutManager.cs");
        Check("W48 shortcut opens AegLauncher.exe --fix-browsing", shortcutSource.Contains("repair.Arguments = Repair.BrowsingRepair.StandaloneArg") && BrowsingRepair.StandaloneArg == "--fix-browsing");
        var core = W43EFile("src", "Aeg.Core", "Repair", "BrowsingRepair.cs");
        Check("W48 module stays out of Clash / firewall / name rules / config", !core.Contains("ChangeLock") && !core.Contains("GuardConfig") && !core.Contains("Firewall") && !core.Contains("Nrpt") && !core.Contains("ClashManager"));
    }

    /// <summary>W48 read-only host check: Diagnose() only, prints the findings.</summary>
    private static int W48HostCheck()
    {
        var repair = new BrowsingRepair(new WindowsBrowsingSystem(), new FileBrowsingBackupStore(), _ => { });
        var report = repair.Diagnose();
        foreach (var f in report.Findings) Console.WriteLine($"[{f.Level}] {f.Id}: {f.Text}");
        Console.WriteLine($"可修={report.Fixable} 可仍然关闭={report.CanTurnOff} 策略强制={report.PolicyForced} 可撤销={report.CanUndo}");
        return 0;
    }
}
