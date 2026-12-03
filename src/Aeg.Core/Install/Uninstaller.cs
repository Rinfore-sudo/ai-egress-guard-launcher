using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
using Aeg.Core.Apps;
using Aeg.Core.Clash;

namespace Aeg.Core.Install;

public enum UninstallStatus { Success, Skipped, Failed, Cancelled }
public sealed record UninstallStep(string Id, string Description, bool RestartClash = false, bool Administrator = false,
    bool Optional = false, bool DefaultExecute = true, string? SkipReason = null);
public sealed record UninstallSnapshot(InstallManifest? Manifest, ScriptState Script, byte[]? Backup,
    IReadOnlyList<string> Processes, string? ManifestError = null, BuiltinInstallManifest? BuiltinManifest = null);
public sealed record UninstallPlan(IReadOnlyList<UninstallStep> Steps, UninstallSnapshot Snapshot);
public sealed record UninstallStepResult(string Id, UninstallStatus Status, string Detail, bool Changed = false);
public sealed record UninstallProgress(string? CurrentStep, IReadOnlyList<UninstallStepResult> Completed);
public sealed record UninstallResult(IReadOnlyList<UninstallStepResult> Steps, string LogPath)
{
    public string Summary => string.Join(Environment.NewLine, Steps.Select(s => $"{s.Status} {s.Id}: {s.Detail}")) + Environment.NewLine + "账号资料位置：" + Accounts.AccountStore.DefaultRoot + Environment.NewLine + "日志：" + LogPath;
}
public interface IUninstallExecutor
{
    UninstallStepResult Execute(UninstallStep step);
    void Log(string path, string message);
    void DeleteRecovery() { }
}

public static class Uninstaller
{
    public static bool CanRetryBrowser(UninstallResult result) => result.Steps.Any(s => s.Id == "preflight"
        && s.Status == UninstallStatus.Failed && s.Detail.Contains("firefox", StringComparison.OrdinalIgnoreCase));

    public static UninstallResult RetryAfterClosingBrowser(UninstallResult result, Func<UninstallResult> run,
        Accounts.IAccountBrowser? browser = null, Func<bool>? dedicatedFirefoxLeft = null, TimeSpan? settle = null)
    {
        if (!CanRetryBrowser(result)) return result;
        browser ??= new Accounts.AccountBrowser();
        if (!browser.Close(TimeSpan.FromSeconds(10)) || browser.AnyRunning(out _)) return result;
        // VM test (0.19.18): the main process exits first, but preflight counts every firefox.exe
        // under the dedicated browser root; child processes linger 1-2 s, so an immediate rerun
        // failed again. Wait by the same criterion preflight uses before rerunning the plan.
        dedicatedFirefoxLeft ??= () => RunningProcesses().Any(p => p.Equals("firefox", StringComparison.OrdinalIgnoreCase));
        var deadline = DateTime.UtcNow + (settle ?? TimeSpan.FromSeconds(10));
        while (dedicatedFirefoxLeft() && DateTime.UtcNow < deadline) Thread.Sleep(250);
        return run();
    }
    public const string DefaultScript = "function main(config, profileName) { return config; }";
    public const string RulesRemain = "防火墙和域名保护规则还在：请重新卸载一次，或在开始菜单运行「Aegis 恢复网络」";

    public static UninstallPlan Plan(UninstallSnapshot state, string mode)
    {
        if (mode == "verge") return Plan(state);
        if (mode != "builtin") throw new ArgumentException("不支持的内核模式");
        return new(new UninstallStep[] {
            new("preflight", "确认 Claude 已关闭"),
            new("stop-core", "停止 Aegis 的线路服务"),
            new("disarm", "删除防火墙和域名保护规则", Administrator: true),
            new("timezone", "恢复电脑时区"),
            new("code", "还原 Claude Code 的代理设置（先备份）"),
            new("browser", "删除专用浏览器", Optional: true),
            new("shortcuts", "删除快捷方式和卸载项"),
            new("core-files", "删除 Aegis 的线路服务文件"),
            new("files", "关闭后删除程序文件"),
            new("accounts", "同时删除所有账号的登录资料", Optional: true, DefaultExecute: false),
            new("data", "同时删除日志和配置", Optional: true, DefaultExecute: false)
        }, state);
    }

    // This method and Capture perform reads only; preview must never create logs or directories.
    public static UninstallPlan Plan(UninstallSnapshot state)
    {
        var missing = state.Manifest is null ? state.ManifestError ?? "没有找到 Aegis 改过的 Clash 设置，跳过" : null;
        var scriptSkip = missing ?? (state.Script is ScriptState.Current or ScriptState.Stale or ScriptState.HandEdited ? null : "当前脚本不是 Aegis 写的，保留原样");
        var backupOk = state.Manifest is { } m && state.Backup is { } bytes &&
            Convert.ToHexString(SHA256.HashData(bytes)).Equals(m.BackupSha256, StringComparison.OrdinalIgnoreCase);
        return new(new UninstallStep[] {
            new("preflight", state.Processes.Count == 0 ? "确认 Claude 已关闭" : "请先关闭：" + string.Join("、", state.Processes)),
            new("script", "把 Clash Verge 的脚本改回原来的" + (scriptSkip is not null ? "" : state.Script == ScriptState.HandEdited ? "（你手动改过，默认保留）" : backupOk ? "" : "（没有找到原来的备份，改回 Verge 默认脚本）"), true,
                Optional: state.Script == ScriptState.HandEdited, DefaultExecute: state.Script != ScriptState.HandEdited, SkipReason: scriptSkip),
            new("verge", state.Manifest?.State == LegacyState ? "删除 Clash Verge 里 Aegis 的线路设置（模式和系统代理保持现状）" : "还原 Clash Verge 的模式和系统代理，删除 Aegis 的线路设置", true, SkipReason: missing),
            new("restart", "需要时重启 Clash Verge", RestartClash: true),
            new("disarm", "删除防火墙和域名保护规则", Administrator: true),
            new("timezone", "恢复电脑时区"),
            new("code", "还原 Claude Code 的代理设置（先备份）"),
            new("browser", "删除专用浏览器", Optional: true),
            new("shortcuts", "删除快捷方式和卸载项"),
            new("files", "关闭后删除程序文件"),
            new("accounts", "同时删除所有账号的登录资料", Optional: true, DefaultExecute: false),
            new("data", "同时删除日志和配置", Optional: true, DefaultExecute: false)
        }, state);
    }

    public static UninstallSnapshot Capture(string dataDir, GuardConfig? config)
    {
        if (config?.Clash.Mode == "builtin")
        {
            try { return new(null, ScriptState.Missing, null, RunningProcesses(), BuiltinManifest: BuiltinInstallManifest.Read(dataDir)); }
            catch { return new(null, ScriptState.Missing, null, RunningProcesses(), "自有内核清单缺失或无效，文件保留以便重试"); }
        }
        InstallManifest? manifest = null; byte[]? backup = null; string? error = null;
        var path = Path.Combine(dataDir, "install-manifest.json");
        try { if (File.Exists(path)) manifest = InstallManifestStore.Read(path); }
        catch (Exception ex) { error = "安装清单不可读，跳过 Clash 还原：" + ex.Message; }
        // Protection set up by a build from before install manifests (the author's host, 11-07 Debug build):
        // without this the script and selections stayed in Verge and claude.ai was rejected on Verge's own
        // port after uninstalling (0.21.5 VM, host replica).
        if (manifest is null && error is null && config is not null) manifest = LegacyManifest(dataDir, config);
        try { if (config?.Clash.Mode != "builtin" && manifest is not null && File.Exists(manifest.BackupFile)) backup = File.ReadAllBytes(manifest.BackupFile); } catch { }
        var state = ScriptState.Missing;
        if (manifest is not null && config is not null) {
            // Inspect the manifest's exact script, never guess the active subscription.
            var saved = config.Clash.ScriptFile;
            try { config.Clash.ScriptFile = manifest.ScriptPath; state = ClashHost.For(config).Inspect().ConfigState; }
            finally { config.Clash.ScriptFile = saved; }
        }
        return new(manifest, state, backup, RunningProcesses(), error);
    }

    public const string LegacyState = "legacy";

    /// <summary>
    /// Stand-in manifest for an install without install-manifest.json: the script bound to the active
    /// subscription, if it is an AEG script, restored from the oldest non-AEG backup in clash-backup (taken
    /// just before AEG first wrote it; later ones can be test scripts) or else Verge's default template.
    /// Mode and system proxy were never recorded, so they are left as they are.
    /// </summary>
    public static InstallManifest? LegacyManifest(string dataDir, GuardConfig config)
    {
        if (config.Clash.Mode == "builtin") return null;
        string? script;
        try { script = Clash.ClashProvisioner.ResolveScriptPath(config); } catch { return null; }
        if (script is null) return null;
        try { if (!File.ReadAllText(script).Contains(Clash.ClashProvisioner.ManagedMarker, StringComparison.Ordinal)) return null; }
        catch { return null; }
        string backupFile = "", sha = "";
        try
        {
            var dir = Path.Combine(dataDir, "clash-backup");
            if (Directory.Exists(dir))
                foreach (var file in Directory.GetFiles(dir, "script-*.js").OrderBy(f => Path.GetFileName(f), StringComparer.Ordinal))
                {
                    var bytes = File.ReadAllBytes(file);
                    if (Encoding.UTF8.GetString(bytes).Contains(Clash.ClashProvisioner.ManagedMarker, StringComparison.Ordinal)) continue;
                    backupFile = file; sha = Convert.ToHexString(SHA256.HashData(bytes)); break;
                }
        }
        catch { backupFile = ""; sha = ""; }
        return new InstallManifest(LegacyState, "", script, backupFile, sha, null, null, null, new());
    }

    public static string[] RunningProcesses()
    {
        var found = new List<string>();
        foreach (var p in Process.GetProcesses()) using (p) {
            try {
                var name = p.ProcessName;
                if (name.Equals("claude", StringComparison.OrdinalIgnoreCase) ||
                    (name.Equals("firefox", StringComparison.OrdinalIgnoreCase) && p.MainModule?.FileName is { } exe && exe.StartsWith(Browser.BrowserManager.BrowserRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))) found.Add(name);
                if (name.Equals("node", StringComparison.OrdinalIgnoreCase)) {
                    // W54 微项 2：跨权限/提权运行的无关 node.exe（OpenProcess 返回 ERROR_ACCESS_DENIED=5）或已退出进程（87）不误拦卸载。
                    var command = TryReadCommandLine(p.Id, out var win32Error);
                    if (command is null)
                    {
                        if (win32Error is not (5 or 87))
                            found.Add("node.exe（无法读取用途，请关闭后重试）");
                    }
                    else if (Regex.IsMatch(command, @"(?i)claude-code|[\\/]claude[\\/]"))
                        found.Add("node.exe (Claude Code)");
                }
            } catch { }
        }
        return found.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("ntdll.dll")] private static extern int NtQueryInformationProcess(IntPtr process, int informationClass, IntPtr buffer, int size, out int needed);
    [StructLayout(LayoutKind.Sequential)] private struct UnicodeString { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    public static string? ReadCommandLine(int processId) => TryReadCommandLine(processId, out _);
    internal static string? TryReadCommandLine(int processId, out int win32Error)
    {
        win32Error = 0;
        var handle = OpenProcess(0x1000, false, processId); // PROCESS_QUERY_LIMITED_INFORMATION
        if (handle == IntPtr.Zero) { win32Error = Marshal.GetLastWin32Error(); return null; }
        try {
            NtQueryInformationProcess(handle, 60, IntPtr.Zero, 0, out var size);
            if (size <= 0 || size > 1024 * 1024) return null;
            var buffer = Marshal.AllocHGlobal(size);
            try {
                if (NtQueryInformationProcess(handle, 60, buffer, size, out _) < 0) return null;
                var value = Marshal.PtrToStructure<UnicodeString>(buffer);
                return Marshal.PtrToStringUni(value.Buffer, value.Length / 2);
            } finally { Marshal.FreeHGlobal(buffer); }
        } finally { CloseHandle(handle); }
    }

    public static UninstallResult Execute(UninstallPlan plan, IUninstallExecutor executor, string dataDir,
        IReadOnlyDictionary<string, bool>? choices = null, string? tempDir = null, Action<UninstallProgress>? progress = null)
    {
        bool Enabled(UninstallStep s) => s.Optional && choices?.TryGetValue(s.Id, out var choice) == true ? choice : s.DefaultExecute;
        var removeData = Enabled(plan.Steps.Single(s => s.Id == "data"));
        var log = Path.Combine(removeData ? tempDir ?? Path.GetTempPath() : dataDir, $"uninstall-{DateTime.Now:yyyyMMdd-HHmmss-fff}.log");
        var results = new List<UninstallStepResult>();
        void Record(UninstallStepResult r) {
            results.Add(r);
            try { executor.Log(log, $"{r.Status} {r.Id}: {r.Detail}"); } catch (Exception ex) { results.Add(new("log", UninstallStatus.Failed, ex.Message)); }
            progress?.Invoke(new(null, results.ToArray()));
        }
        foreach (var s in plan.Steps) {
            progress?.Invoke(new(s.Id, results.ToArray()));
            try { executor.Log(log, $"Running {s.Id}: {s.Description}"); } catch { }
            UninstallStepResult r;
            if (s.SkipReason is not null || !Enabled(s)) r = new(s.Id, UninstallStatus.Skipped, s.SkipReason ?? "用户选择保留");
            else if (s.Id == "restart" && !results.Any(r => r.Id is "script" or "verge" && r.Changed)) r = new(s.Id, UninstallStatus.Skipped, "Clash 配置没有改动");
            else try { r = executor.Execute(s); } catch (Exception ex) { r = new(s.Id, UninstallStatus.Failed, ex.Message); }
            if (s.Id == "disarm" && r.Status is UninstallStatus.Failed or UninstallStatus.Cancelled) r = r with { Detail = r.Detail + "；" + RulesRemain };
            Record(r);
            if (plan.Steps.Any(s => s.Id == "stop-core") && r.Status is UninstallStatus.Failed or UninstallStatus.Cancelled)
            {
                foreach (var remaining in plan.Steps.SkipWhile(x => x != s).Skip(1))
                    Record(new(remaining.Id, UninstallStatus.Skipped, "卸载未完成，保留配置、数据及恢复入口"));
                break;
            }
            if (s.Id == "preflight" && r.Status != UninstallStatus.Success) {
                foreach (var remaining in plan.Steps.Skip(1)) Record(new(remaining.Id, UninstallStatus.Skipped, "前置检查未通过，请关闭进程后重新卸载"));
                break;
            }
        }
        if (results.Any(r => r.Status is UninstallStatus.Failed or UninstallStatus.Cancelled))
            Record(new("recovery", UninstallStatus.Skipped, "可以在开始菜单运行「Aegis 恢复网络」来清理网络规则"));
        else try { executor.DeleteRecovery(); } catch (Exception ex) { Record(new("recovery", UninstallStatus.Failed, ex.Message + "；可以在开始菜单运行「Aegis 恢复网络」来清理网络规则")); }
        return new(results, log);
    }

    public static string RemoveSelections(string yaml)
    {
        var lines = yaml.Replace("\r\n", "\n").Split('\n');
        var output = new List<string>(); int selectedIndent = -1, skipIndent = -1;
        foreach (var line in lines) {
            var indent = line.TakeWhile(char.IsWhiteSpace).Count(); var text = line.Trim();
            if (text.Length > 0 && skipIndent >= 0) { if (indent > skipIndent) continue; skipIndent = -1; }
            if (text.Length > 0 && selectedIndent >= 0 && (indent < selectedIndent || (indent == selectedIndent && !Regex.IsMatch(text, @"^-\s*name\s*:")))) selectedIndent = -1;
            if (Regex.IsMatch(text, @"^selected\s*:")) selectedIndent = indent;
            if (selectedIndent >= 0 && indent >= selectedIndent && Regex.IsMatch(text, "^-\\s*name\\s*:\\s*['\"]?AEG-")) { skipIndent = indent; continue; }
            output.Add(line);
        }
        return string.Join(yaml.Contains("\r\n") ? "\r\n" : "\n", output);
    }
}
