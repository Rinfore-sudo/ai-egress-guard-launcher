using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Aeg.Core.Apps;
using Aeg.Core.Mihomo;
using Aeg.Core.Win;
using Microsoft.Win32;

namespace Aeg.Core.Install;

public enum DiscoveryLevel { Ok, Info, Warn, Block }
public enum DiscoveryAction { None, InstallVerge, UpgradeVerge, StartVerge, OpenVergeSettings, DisableTun, CloseOtherClash }
public record DiscoveryItem(string Id, string Title, DiscoveryLevel Level, string Detail, DiscoveryAction Action = DiscoveryAction.None);
public record DiscoveryReport(IReadOnlyList<DiscoveryItem> Items) { public bool HasBlock => Items.Any(i => i.Level == DiscoveryLevel.Block); }
public sealed class DiscoveryFacts
{
    public bool X64 { get; set; }
    public string WindowsVersion { get; set; } = "";
    public bool ClaudeDesktop { get; set; }
    public bool ClaudeCode { get; set; }
    public string? VergePath { get; set; }
    public string? VergeVersion { get; set; }
    public bool VergeRunning { get; set; }
    public bool ControllerConnected { get; set; }
    public string? MihomoVersion { get; set; }
    public string? ServiceState { get; set; }
    public bool? TunEnabled { get; set; }
    public bool SystemProxy { get; set; }
    public int? SubscriptionCount { get; set; }
    public bool SubscriptionActive { get; set; }
    public bool OtherClashInstalled { get; set; }
    public bool OtherClashRunning { get; set; }
    public List<string> PortConflicts { get; set; } = [];
    public bool ProxyEnvironment { get; set; }
    public bool AegConfigured { get; set; }
    public bool CoreVerified { get; set; }
    public bool EndpointSnapshotValid { get; set; }
    public bool DnsCandidateAvailable { get; set; }
    public IReadOnlyList<OwnedEndpoint> Endpoints { get; set; } = [];
    /// <summary>W49: the line test program really starts (null = not tried, e.g. the file is missing).</summary>
    public bool? CoreRuns { get; set; }
    /// <summary>W49: Aegis firewall / NRPT rules on this computer (-1 = could not be read).</summary>
    public int AegFirewallRules { get; set; } = -1;
    public int AegNrptRules { get; set; } = -1;
    /// <summary>W49: an old setup (not the bundled core) left on this computer; set by the wizard.</summary>
    public LegacySetupKind Legacy { get; set; }
}

public enum LegacySetupKind { None, Draft, Applied }

/// <summary>
/// W49: a setup left by an older version that does not use the bundled core (the web wizard only
/// installs the bundled core). On a computer where an old version's wizard was left half way, the new
/// wizard carried on with that file and every line test answered "只支持自带内核模式".
/// </summary>
public static class LegacySetup
{
    public const string DraftTitle = "这台电脑上有一份以前没装完的旧设置";
    public const string DraftDetail = "它是借 Clash Verge 运行的旧方式，而且还没有改动过你的电脑。点「继续」会改用 Aegis 自带的线路程序，旧设置会留一份备份。";
    public const string AppliedTitle = "这台电脑上有一份以前留下的旧设置，它已经改动过电脑";
    public const string AppliedDetail = "它是借 Clash Verge 运行的旧方式，已经改过 Clash Verge 的设置或系统规则，不能直接换掉。请先卸载 Aegis（Windows 设置 → 应用 → Aegis → 卸载，选「全部删除」），卸载会把这些改动恢复原样；然后重新运行 Aegis 安装包。";

    /// <summary>
    /// None: no file, or a bundled-core setup. Draft: an old wizard draft that never changed anything
    /// (no Aegis rules, no Aegis script in Clash Verge). Applied: anything else, or anything unreadable.
    /// </summary>
    public static LegacySetupKind Inspect(GuardConfig? config, int firewallRules, int nrptRules, Func<string, string?> readText)
    {
        if (config is null || config.Clash.Mode == "builtin") return LegacySetupKind.None;
        if (config.SetupStage is not ("bootstrap" or "nodes-selected")) return LegacySetupKind.Applied;
        if (firewallRules != 0 || nrptRules != 0) return LegacySetupKind.Applied;
        try
        {
            var script = config.Clash.ScriptFile;
            if (!string.IsNullOrWhiteSpace(script) && readText(script) is { } text && text.Contains(Clash.ClashProvisioner.ManagedMarker, StringComparison.Ordinal))
                return LegacySetupKind.Applied;
        }
        catch { return LegacySetupKind.Applied; }
        return LegacySetupKind.Draft;
    }

    /// <summary>Renames the old file next to itself ("guard.config.legacy-yyyyMMdd-HHmmss.json") and returns the new name.</summary>
    public static string Backup(string configPath, DateTime? now = null)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(configPath))!;
        var target = Path.Combine(dir, Path.GetFileNameWithoutExtension(configPath) + ".legacy-" + (now ?? DateTime.Now).ToString("yyyyMMdd-HHmmss") + ".json");
        for (var i = 2; File.Exists(target); i++) target = Path.Combine(dir, Path.GetFileNameWithoutExtension(configPath) + ".legacy-" + (now ?? DateTime.Now).ToString("yyyyMMdd-HHmmss") + "-" + i + ".json");
        File.Move(configPath, target);
        return target;
    }

    public static string? ReadOrNull(string path) => File.Exists(path) ? File.ReadAllText(path) : null;
}

/// <summary>W49: whether the bundled core can be started at all (a security program may block or remove it).</summary>
public static class CoreStartProbe
{
    public static bool? Run(string dataDir, TimeSpan timeout)
    {
        string exe;
        try { exe = CoreRelease.EnsureInstalled(AppContext.BaseDirectory, dataDir); }
        catch { return false; }
        try
        {
            using var process = Process.Start(new ProcessStartInfo(exe, "-v") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true });
            if (process is null) return false;
            var output = process.StandardOutput.ReadToEndAsync();
            if (!process.WaitForExit((int)timeout.TotalMilliseconds)) { try { process.Kill(true); } catch { } return false; }
            return process.ExitCode == 0 && output.Wait(1000) && output.Result.Contains("Mihomo", StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }
}

public static class EnvironmentDiscovery
{
    public static DiscoveryReport Evaluate(DiscoveryFacts facts, string mode)
    {
        if (mode == "verge") return Evaluate(facts);
        if (mode != "builtin") throw new ArgumentException("不支持的模式");
        // Wording is for the person at the keyboard (2026-11-17): what is wrong and what to do, no
        // internal terms. Block = cannot continue until it is dealt with; Warn = a hint, never in the way.
        var snapshotFailed = !facts.EndpointSnapshotValid;
        var items = new List<DiscoveryItem>();
        // W49: an old Verge-mode setup is dealt with before anything else; the line test program must start.
        if (facts.Legacy == LegacySetupKind.Applied) items.Add(new("legacy", LegacySetup.AppliedTitle, DiscoveryLevel.Block, LegacySetup.AppliedDetail));
        else if (facts.Legacy == LegacySetupKind.Draft) items.Add(new("legacy", LegacySetup.DraftTitle, DiscoveryLevel.Warn, LegacySetup.DraftDetail));
        if (facts.CoreVerified && facts.CoreRuns == false)
            items.Add(new("core-run", "线路测试程序没能启动", DiscoveryLevel.Block, LineTestSession.CoreBlocked(AuditLog.UserDataDir(), recheck: true)));
        return new(items.Concat(new DiscoveryItem[] {
            new("windows", facts.X64 ? "Windows 版本" : "这台电脑用不了 Aegis", facts.X64 ? DiscoveryLevel.Ok : DiscoveryLevel.Block,
                facts.X64 ? facts.WindowsVersion : "需要 64 位（x64）的 Windows。"),
            new("core", facts.CoreVerified ? "安装文件" : "安装文件不完整", facts.CoreVerified ? DiscoveryLevel.Ok : DiscoveryLevel.Block,
                facts.CoreVerified ? "完整" : "请重新运行一次 Aegis 安装包，再回到这里点「重新检查」。"),
            new("ports", snapshotFailed ? "没能查看端口占用情况" : facts.PortConflicts.Count == 0 ? "需要的端口" : "需要的端口被别的程序占用",
                snapshotFailed || facts.PortConflicts.Count > 0 ? DiscoveryLevel.Block : DiscoveryLevel.Ok,
                snapshotFailed ? "请稍等一会儿点「重新检查」。一直这样的话，重启电脑后再试。"
                : facts.PortConflicts.Count == 0 ? "没有被占用"
                : string.Join("；", facts.PortConflicts) + "。请先退出这个程序（或在它的设置里换一个端口），再点「重新检查」。"),
            new("dns", facts.DnsCandidateAvailable || snapshotFailed ? "域名保护要用的端口" : "域名保护要用的端口被占用",
                snapshotFailed ? DiscoveryLevel.Info : facts.DnsCandidateAvailable ? DiscoveryLevel.Info : DiscoveryLevel.Block,
                facts.DnsCandidateAvailable || snapshotFailed ? "可用"
                : Clash.BuiltinDns.DescribePort53ConflictOrNull(null, facts.Endpoints)
                    ?? "这台电脑的 53 端口（127.0.0.1、127.0.0.2 和 [::1]）已被别的程序占用，常见于其他代理软件的「DNS」或「虚拟网卡 / TUN」功能。请先关掉那个功能或退出那个软件，再点「重新检查」。"),
            new("claude", facts.ClaudeDesktop || facts.ClaudeCode ? "Claude 应用" : "还没装 Claude Desktop 或 Claude Code",
                facts.ClaudeDesktop || facts.ClaudeCode ? DiscoveryLevel.Ok : DiscoveryLevel.Warn,
                facts.ClaudeDesktop || facts.ClaudeCode ? "已找到" : "不影响继续。Claude 网页可以直接用 Aegis 的专用浏览器打开；以后装了 Claude 应用，Aegis 会自动认出来。"),
            // Always true and nothing to do about it: information, not a warning (it used to be listed as
            // something to "handle" on every computer).
            new("external", "电脑上原有的代理软件", DiscoveryLevel.Info, "保持原样，Aegis 不会改动它") }).ToArray());
    }
    public static DiscoveryFacts Collect(string mode)
    {
        if (mode == "verge") return Collect();
        if (mode != "builtin") throw new ArgumentException("不支持的模式");
        var f = new DiscoveryFacts { X64 = OperatingSystem.IsWindows() && RuntimeInformation.OSArchitecture == Architecture.X64,
            WindowsVersion = Environment.OSVersion.VersionString };
        var data = AuditLog.UserDataDir();
        var path = Path.Combine(data, "guard.config.json");
        var config = File.Exists(path) ? GuardConfig.Load(path) : Bootstrap.CreateBuiltinDraft(path);
        f.CoreVerified = CoreRelease.Verify(Path.Combine(AppContext.BaseDirectory, "core", CoreRelease.Expected.FileName), CoreRelease.Expected)
            || CoreRelease.Verify(Clash.BuiltinPaths.For(data).Exe, CoreRelease.Expected);
        if (f.CoreVerified && File.Exists(Path.Combine(AppContext.BaseDirectory, "core", CoreRelease.Expected.FileName)))
            f.CoreRuns = CoreStartProbe.Run(data, TimeSpan.FromSeconds(8));
        try
        {
            f.Endpoints = TcpOwners.ReadListeners(); f.EndpointSnapshotValid = true;
            var identity = Clash.CoreHost.ReadIdentity(config);
            var external = f.Endpoints.Where(e => identity is null || !Clash.BuiltinDns.Trusted(e, identity)).ToArray();
            f.PortConflicts = Clash.BuiltinDns.Conflicts(config, external).Where(e => e.Local.Port != 53)
                .Select(e => $"端口 {e.Local.Port} 正被 {Path.GetFileName(e.ProcessPath) ?? "一个查不到名字的程序"} 占用").Distinct().ToList();
            f.DnsCandidateAvailable = Clash.BuiltinDns.Candidates().Any(address =>
                !(address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && !System.Net.Sockets.Socket.OSSupportsIPv6)
                && !external.Any(e => Clash.BuiltinDns.Overlaps(e.Local, new System.Net.IPEndPoint(address, 53))));
        }
        catch { f.EndpointSnapshotValid = false; }
        try
        {
            using var facts = WindowsFacts.Collect();
            var apps = ProtectedAppResolver.Resolve(config, facts.RootElement);
            f.ClaudeDesktop = apps.Any(a => a.Found && a.Id == "desktop");
            f.ClaudeCode = apps.Any(a => a.Found && a.Id == "code");
            var root = facts.RootElement;
            f.AegFirewallRules = root.TryGetProperty("aegRuleCount", out var count) && count.TryGetInt32(out var n) ? n : -1;
            f.AegNrptRules = root.TryGetProperty("nrptRules", out var rules) && rules.ValueKind == System.Text.Json.JsonValueKind.Array
                ? rules.EnumerateArray().Count(r => WindowsFacts.Str(r, "comment").Contains("AEG", StringComparison.OrdinalIgnoreCase)) : -1;
        }
        catch { }
        return f;
    }
    public static DiscoveryReport InspectBuiltinPorts(GuardConfig config)
    {
        try
        {
            var endpoints = Win.TcpOwners.ReadListeners();
            var conflicts = Clash.BuiltinDns.Conflicts(config, endpoints);
            return new(new[] { new DiscoveryItem("builtin-ports", "受管入口与 DNS 监听", conflicts.Count == 0 ? DiscoveryLevel.Ok : DiscoveryLevel.Block,
                conflicts.Count == 0 ? "未发现监听冲突，仍需实际绑定与 DNS 验证" : string.Join("；", conflicts.Select(e =>
                    $"{e.Family}/{e.Protocol} 端口 {e.Local.Port}：{(e.ProcessPath is null ? "身份未知" : Path.GetFileName(e.ProcessPath))}（PID {e.Pid}）"))) });
        }
        catch { return new(new[] { new DiscoveryItem("builtin-ports", "受管入口与 DNS 监听", DiscoveryLevel.Block, "监听快照读取失败") }); }
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus status);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr handle);
    [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus { public uint Type, State, Controls, ExitCode, ServiceExitCode, Checkpoint, WaitHint; }
    private static string ServiceState()
    {
        var manager = OpenSCManager(null, null, 1); if (manager == IntPtr.Zero) return "无法查询";
        try { var service = OpenService(manager, "clash_verge_service", 4); if (service == IntPtr.Zero) return "无法查询";
            try { return QueryServiceStatus(service, out var status) ? status.State switch { 1 => "已停止", 4 => "运行中", _ => "正在切换" } : "无法查询"; }
            finally { CloseServiceHandle(service); }
        } finally { CloseServiceHandle(manager); }
    }
    public static DiscoveryReport Evaluate(DiscoveryFacts f)
    {
        var items = new List<DiscoveryItem>();
        void Add(string id, string title, DiscoveryLevel level, string detail, DiscoveryAction action = DiscoveryAction.None) => items.Add(new(id, title, level, detail, action));
        Add("windows", "Windows 与架构", f.X64 ? DiscoveryLevel.Ok : DiscoveryLevel.Block, f.WindowsVersion + (f.X64 ? "，x64" : "，需要 x64"));
        Add("claude", "Claude 应用", f.ClaudeDesktop || f.ClaudeCode ? DiscoveryLevel.Ok : DiscoveryLevel.Warn, f.ClaudeDesktop || f.ClaudeCode ? $"Desktop：{(f.ClaudeDesktop ? "已安装" : "未发现")}；Code：{(f.ClaudeCode ? "已安装" : "未发现")}" : "可以先装好 Claude 再用");
        if (f.VergePath is null) Add("verge", "Clash Verge", DiscoveryLevel.Block, "未安装 Clash Verge。", DiscoveryAction.InstallVerge);
        else if (!Version.TryParse(f.VergeVersion, out var version)) Add("verge", "Clash Verge", DiscoveryLevel.Warn, "无法读取程序版本。", DiscoveryAction.UpgradeVerge);
        else if (new Version(version.Major, version.Minor, Math.Max(0, version.Build)) < new Version(2, 5, 10)) Add("verge", "Clash Verge", DiscoveryLevel.Warn, $"版本 {version}，建议升级至 2.5.10。", DiscoveryAction.UpgradeVerge);
        else if (new Version(version.Major, version.Minor, Math.Max(0, version.Build)) > new Version(2, 5, 10)) Add("verge", "Clash Verge", DiscoveryLevel.Info, $"版本 {version}，未经测试的新版本。");
        else Add("verge", "Clash Verge", DiscoveryLevel.Ok, "版本 2.5.10。");
        Add("running", "Verge 运行状态", f.VergeRunning ? DiscoveryLevel.Ok : DiscoveryLevel.Warn, f.VergeRunning ? "正在运行。" : "尚未运行。", f.VergeRunning ? DiscoveryAction.None : DiscoveryAction.StartVerge);
        Add("controller", "控制器与 Mihomo", f.ControllerConnected ? DiscoveryLevel.Ok : DiscoveryLevel.Warn, f.ControllerConnected ? "控制器可连接；Mihomo " + (f.MihomoVersion ?? "版本未知") : "控制器未连接。", f.ControllerConnected ? DiscoveryAction.None : DiscoveryAction.OpenVergeSettings);
        Add("service", "服务模式", f.ServiceState is null ? DiscoveryLevel.Info : DiscoveryLevel.Ok, f.ServiceState is null ? "服务未安装，后续步骤会请求管理员权限安装。" : "服务状态：" + f.ServiceState);
        Add("tun", "TUN 模式", f.TunEnabled is null ? DiscoveryLevel.Warn : f.TunEnabled == true ? DiscoveryLevel.Block : DiscoveryLevel.Ok, f.TunEnabled is null ? "无法读取 TUN 设置。" : f.TunEnabled == true ? "请在 Verge 设置中关闭 TUN。" : "TUN 已关闭。", f.TunEnabled == true ? DiscoveryAction.DisableTun : DiscoveryAction.None);
        Add("proxy", "系统代理", DiscoveryLevel.Info, f.SystemProxy ? "系统代理已开启。" : "系统代理未开启。");
        Add("subscriptions", "订阅", DiscoveryLevel.Info, f.SubscriptionCount is null ? "无法读取订阅配置。" : f.SubscriptionCount == 0 ? "下一步导入订阅。" : $"已发现 {f.SubscriptionCount} 个订阅；{(f.SubscriptionActive ? "已选择当前订阅" : "未选择当前订阅")}。");
        Add("other", "其他 Clash 客户端", f.OtherClashRunning ? DiscoveryLevel.Block : DiscoveryLevel.Info, f.OtherClashRunning ? "其他 Clash 客户端正在运行，请先退出。" : f.OtherClashInstalled ? "已安装其他 Clash 客户端，未发现运行。" : "未发现其他 Clash 客户端。", f.OtherClashRunning ? DiscoveryAction.CloseOtherClash : DiscoveryAction.None);
        Add("ports", "所需端口", f.PortConflicts.Count > 0 ? DiscoveryLevel.Block : DiscoveryLevel.Ok, f.PortConflicts.Count > 0 ? "端口被占用：" + string.Join("，", f.PortConflicts) : "未发现端口冲突。");
        Add("env", "代理环境变量", DiscoveryLevel.Info, f.ProxyEnvironment ? "检测到用户级或机器级代理变量；Claude 必须从 AI Egress Guard 打开。" : "未发现用户级或机器级代理变量。");
        Add("config", "AEG 配置", DiscoveryLevel.Info, f.AegConfigured ? "已配置过。" : "尚未发现配置。");
        return new(items);
    }

    /// <summary>轻量检测 Clash Verge 安装路径与版本，不触发进程或 PowerShell 扫描。</summary>
    public static (string? Path, string? Version) DetectVergeInstall()
    {
        string? path = null;
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        foreach (var keyPath in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" })
        {
            using var keys = hive.OpenSubKey(keyPath); if (keys is null) continue;
            foreach (var name in keys.GetSubKeyNames())
            {
                using var key = keys.OpenSubKey(name);
                var display = key?.GetValue("DisplayName") as string ?? "";
                if (!display.Equals("Clash Verge", StringComparison.OrdinalIgnoreCase)) continue;
                var location = key?.GetValue("InstallLocation") as string;
                if (!string.IsNullOrWhiteSpace(location))
                {
                    var exe = Path.Combine(location.Trim('"'), "clash-verge.exe");
                    if (File.Exists(exe)) { path = exe; break; }
                }
            }
            if (path is not null) break;
        }
        var defaultVerge = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Clash Verge", "clash-verge.exe");
        if (path is null && File.Exists(defaultVerge)) path = defaultVerge;
        var version = path is not null ? FileVersionInfo.GetVersionInfo(path).FileVersion?.Split(' ', '+')[0] : null;
        return (path, version);
    }

    public static DiscoveryFacts Collect()
    {
        var f = new DiscoveryFacts { X64 = RuntimeInformation.OSArchitecture == Architecture.X64, WindowsVersion = Environment.OSVersion.VersionString };
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var vergeDir = Path.Combine(roaming, "io.github.clash-verge-rev.clash-verge-rev");
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine }) foreach (var keyPath in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" })
        {
            using var keys = hive.OpenSubKey(keyPath); if (keys is null) continue;
            foreach (var name in keys.GetSubKeyNames())
            {
                using var key = keys.OpenSubKey(name); var display = key?.GetValue("DisplayName") as string ?? "";
                if (display.Contains("Clash for Windows", StringComparison.OrdinalIgnoreCase)) f.OtherClashInstalled = true;
            }
        }
        (f.VergePath, f.VergeVersion) = DetectVergeInstall();
        foreach (var p in Process.GetProcesses()) using (p) { try { var name = p.ProcessName; if (name.Equals("clash-verge", StringComparison.OrdinalIgnoreCase)) f.VergeRunning = true; if (new[] { "Clash for Windows", "clash-win64", "mihomo", "clash" }.Contains(name, StringComparer.OrdinalIgnoreCase)) f.OtherClashRunning = true; } catch { } }
        if (f.VergeRunning) try { using var client = new MihomoClient(new PipeTransport(PipeDiscovery.Resolve("verge-mihomo"), null)); f.MihomoVersion = client.TryGetVersion(); f.ControllerConnected = f.MihomoVersion is not null; } catch { }
        using (var service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\clash_verge_service")) if (service is not null) f.ServiceState = ServiceState();
        var yaml = Path.Combine(vergeDir, "verge.yaml"); try { if (File.Exists(yaml)) { var text = File.ReadAllText(yaml); f.TunEnabled = Regex.IsMatch(text, @"(?im)^\s*enable_tun_mode\s*:\s*true\s*(?:#.*)?$"); } } catch (IOException) { } catch (UnauthorizedAccessException) { }
        using (var proxy = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings")) f.SystemProxy = Convert.ToInt32(proxy?.GetValue("ProxyEnable") ?? 0) != 0;
        var profiles = Path.Combine(vergeDir, "profiles.yaml"); try { if (File.Exists(profiles)) { var text = File.ReadAllText(profiles); f.SubscriptionCount = Regex.Matches(text, @"(?im)^\s*(?:-\s*)?type\s*:\s*remote\s*(?:#.*)?$").Count; f.SubscriptionActive = Regex.IsMatch(text, @"(?im)^current\s*:\s*[^\s#]+") && f.SubscriptionCount > 0; } else if (f.VergePath is null) f.SubscriptionCount = 0; } catch (IOException) { } catch (UnauthorizedAccessException) { }
        foreach (var (port, pid) in TcpOwners.ReadLoopbackListeners()) if (port is 53 or 7901 or 7902) { var path = TcpOwners.PathForPid(pid); var name = path is null ? "未知程序" : Path.GetFileName(path); if (!name.Equals("verge-mihomo.exe", StringComparison.OrdinalIgnoreCase)) f.PortConflicts.Add($"{port}（{name}）"); }
        f.ProxyEnvironment = new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY" }.Any(name => new[] { EnvironmentVariableTarget.User, EnvironmentVariableTarget.Machine }.Any(t => !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(name, t))));
        f.AegConfigured = File.Exists(Path.Combine(local, "AiEgressGuard", "guard.config.json")) || File.Exists(Path.Combine(local, "AiEgressGuard", "p0", "guard.config.json"));
        try { using var facts = WindowsFacts.Collect(); var cfg = new GuardConfig { ProtectedApps = [new() { Id = "desktop", Kind = "claude-desktop" }, new() { Id = "code", Kind = "claude-code" }] }; var apps = ProtectedAppResolver.Resolve(cfg, facts.RootElement); f.ClaudeDesktop = apps[0].Found; f.ClaudeCode = apps[1].Found; } catch { }
        return f;
    }
}
