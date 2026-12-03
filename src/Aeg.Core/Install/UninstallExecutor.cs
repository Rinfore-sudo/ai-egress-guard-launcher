using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Clash;
using Aeg.Core.Monitor;
using Microsoft.Win32;

namespace Aeg.Core.Install;

public sealed class UninstallExecutor(GuardConfig? config, UninstallPlan plan, string dataDir,
    string baseDir, string cli, Action<string> deferDelete, Func<bool>? confirmAccounts = null,
    Accounts.AccountStore? accounts = null) : IUninstallExecutor
{
    public void DeleteRecovery() { if (!_preserveCore) Recovery.Delete(); }
    private bool _appScheduled;
    private bool _accountsDeleted;
    private bool _preserveCore;
    internal Func<bool>? ConfirmCoreStoppedOverride { get; init; }
    internal Func<string[]>? RunningProcessesOverride { get; init; }
    internal Action? CleanupStaleOverride { get; init; }
    private bool ConfirmCoreStopped() => config is not null
        && (ConfirmCoreStoppedOverride?.Invoke() ?? CoreHost.ConfirmStoppedForUninstall(config, dataDir));
    // The time zone step runs after disarm; turning Windows automatic time zone back on inside
    // the same elevated process saves a second UAC prompt (0.19.22 VM showed two).
    internal Func<bool>? DisarmRestoresAutoTimeZoneOverride { get; init; }
    private bool DisarmRestoresAutoTimeZone()
    {
        if (DisarmRestoresAutoTimeZoneOverride is { } check) return check();
        try
        {
            var sync = TimeZoneSync.CreateDefault();
            return sync.ReadState() is { AutoTimeZoneOriginal: true } && !sync.AutoTimeZoneEnabled;
        }
        catch { return false; }
    }
    private UninstallStepResult Ok(string id, string detail, bool changed = false) => new(id, UninstallStatus.Success, detail, changed);
    public void Log(string path, string message) {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.AppendAllText(path, DateTimeOffset.Now.ToString("O") + " " + message + Environment.NewLine, new UTF8Encoding(false));
    }
    public UninstallStepResult Execute(UninstallStep step)
    {
        try { return ExecuteCore(step); }
        catch (Exception ex) { return new(step.Id, UninstallStatus.Failed, "操作失败，账号资料保留：" + ex.Message); }
    }
    private UninstallStepResult ExecuteCore(UninstallStep step)
    {
        switch (step.Id) {
            case "accounts":
                if (confirmAccounts?.Invoke() != true) return new(step.Id, UninstallStatus.Skipped, "未确认，账号登录资料已保留");
                var store = accounts ?? new Accounts.AccountStore();
                var ownerProfile = store.Enabled ? store.Catalog().Accounts.First().BrowserProfile : null;
                var desktopDefault = store.Read<Accounts.DesktopCatalog>("desktop.json")?.DefaultPath;
                var targets = new[] { store.Root, ownerProfile, desktopDefault }.Where(p => p is not null).Cast<string>()
                    .Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                // Check every resolved target and descendant before any recursive deletion.
                foreach (var target in targets) ValidateAccountTree(target);
                foreach (var target in targets) DeleteDirectory(target);
                _accountsDeleted = true;
                return Ok(step.Id, "所有账号的登录资料已永久删除", true);
            case "timezone":
                if (!TimeZoneSync.CreateDefault(enabled => {
                    using var helper = Process.Start(new ProcessStartInfo(cli, "auto-timezone --mode " + (enabled ? "on" : "off"))
                        { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden });
                    if (helper is null) return false;
                    helper.WaitForExit(); return helper.ExitCode == 0;
                }).Restore(restoreAutomatic: true)) throw new IOException("恢复电脑时区失败");
                return Ok(step.Id, "电脑时区已恢复");
            case "stop-core":
                if (config is null || config.Clash.Mode != "builtin") throw new IOException("自有内核配置缺失");
                if (!ConfirmCoreStopped()) throw new IOException("自有内核尚未确认退出；请从托盘退出启动器后重试");
                return Ok(step.Id, "线路服务已停止");
            case "core-files":
                if (!ConfirmCoreStopped()) throw new IOException("自有内核尚未确认退出");
                try { return RemoveCoreFiles(step); }
                catch (FileNotFoundException) when (!File.Exists(BuiltinInstallManifest.FilePath(dataDir))) { return MissingCoreManifest(step); }
                catch (DirectoryNotFoundException) when (!Directory.Exists(Path.Combine(dataDir, "core"))) { return MissingCoreManifest(step); }
            case "preflight":
                if (CleanupStaleOverride is { } cleanup) cleanup();
                else new Accounts.KycChecker().CleanupStaleAsync().GetAwaiter().GetResult();
                var processes = RunningProcessesOverride?.Invoke() ?? Uninstaller.RunningProcesses();
                if (processes.Length > 0) return new(step.Id, UninstallStatus.Failed, "请先关闭：" + string.Join("、", processes));
                if (config?.Clash.Mode == "builtin" && !ConfirmCoreStopped()) throw new IOException("自有内核尚未确认退出；请从托盘退出启动器后重试");
                // --uninstall owns the launcher mutex and never starts monitoring/TrafficWatch.
                return Ok(step.Id, "Claude 已关闭");
            case "script":
                return RestoreScript();
            case "verge":
                return RestoreVerge();
            case "restart":
                if (config?.Clash.Mode == "builtin")
                {
                    var stopped = BuiltinHostChannel.Send(HostCommand.Stop, config.Path);
                    if (!stopped.Result.Ok) throw new IOException(stopped.Result.Detail);
                    return Ok(step.Id, "线路服务已停止");
                }
                if (config is null) throw new IOException("找不到 Verge 配置");
                using (MaintenanceWindow.Begin("uninstall", 120))
                using (var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs)) {
                    if (held is null) throw new IOException("其他操作正在进行");
                    var restart = ClashManager.Restart(config, expectProtected: false);
                    if (!restart.Ok) throw new IOException(restart.Detail);
                }
                return Ok(step.Id, "Clash Verge 已重启");
            case "disarm":
                try {
                    var disarmArgs = (config?.Clash.Mode == "builtin" ? "disarm --config \"" + config.Path + "\"" : "disarm")
                        + (DisarmRestoresAutoTimeZone() ? " --auto-timezone on" : "");
                    using var p = Process.Start(new ProcessStartInfo(cli, disarmArgs) { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden });
                    if (p is null) throw new IOException("未启动 aeg disarm");
                    p.WaitForExit();
                    return new(step.Id, p.ExitCode == 0 ? UninstallStatus.Success : UninstallStatus.Failed, (p.ExitCode == 0 ? "已删除" : "没能删除（代码 " + p.ExitCode + "）"));
                } catch (Win32Exception ex) when (ex.NativeErrorCode == 1223) { return new(step.Id, UninstallStatus.Cancelled, "你取消了 Windows 确认"); }
            case "code":
                var path = CodeProxy.SettingsPath();
                if (!File.Exists(path)) return new(step.Id, UninstallStatus.Skipped, "没有 Claude Code 设置");
                var original = File.ReadAllText(path);
                var updated = CodeProxy.WithoutProxy(original, config?.Mihomo.ProtectedListener.Port ?? 7901) ?? throw new IOException("settings.json 无法解析，保留原样");
                if (updated == original) return new(step.Id, UninstallStatus.Skipped, "没有 Aegis 加的设置");
                var backup = Path.Combine(dataDir, "config-backup", $"claude-settings-uninstall-{DateTime.Now:yyyyMMdd-HHmmss-fff}.json");
                Directory.CreateDirectory(Path.GetDirectoryName(backup)!); File.Copy(path, backup);
                File.WriteAllText(path + ".aeg-tmp", updated, new UTF8Encoding(false)); File.Move(path + ".aeg-tmp", path, true);
                return Ok(step.Id, "已还原（原文件已备份）", true);
            case "browser":
                var browserTarget = Accounts.AccountStore.HasState(accounts?.Root) ? BrowserManager.FirefoxDir : BrowserManager.BrowserRoot;
                DeleteDirectory(browserTarget);
                return Ok(step.Id, "专用浏览器已删除");
            case "shortcuts":
                // Keep these independent even if shortcut deletion fails.
                Exception? failure = null;
                try { ShortcutManager.Delete(); } catch (Exception ex) { failure = ex; }
                Registry.CurrentUser.DeleteSubKeyTree(ShortcutManager.RegistryPath, false);
                if (failure is not null) throw failure;
                return Ok(step.Id, "快捷方式和卸载项已删除");
            case "files":
                if (!InstallLayout.TryGetUninstallTarget(baseDir, out var app))
                {
                    var version = new DirectoryInfo(Path.GetFullPath(baseDir));
                    if (Version.TryParse(version.Name, out _) && version.Parent is { } parent
                        && parent.Name.Equals("app", StringComparison.OrdinalIgnoreCase)
                        && !Directory.Exists(parent.FullName) && !File.Exists(parent.FullName))
                        return new(step.Id, UninstallStatus.Skipped, "程序文件已不存在，跳过");
                    throw new IOException("安装目录安全校验失败，不删除程序文件");
                }
                deferDelete(app);
                _appScheduled = true;
                return Ok(step.Id, "关闭这个窗口后删除");
            case "data":
                if (!_accountsDeleted && Accounts.AccountStore.HasState(accounts?.Root)) return Ok(step.Id, "已保留账号资料及其所在的数据目录");
                if (Directory.Exists(Path.Combine(dataDir, "app")) && !_appScheduled)
                    throw new IOException("程序目录尚未通过删除校验，保留用户数据以便重新卸载");
                if (_preserveCore)
                {
                    var entries = Directory.Exists(dataDir) ? Directory.GetFileSystemEntries(dataDir)
                        .Where(p => !Path.GetFileName(p).Equals("core", StringComparison.OrdinalIgnoreCase)
                            && !Path.GetFileName(p).Equals("app", StringComparison.OrdinalIgnoreCase)).ToArray() : [];
                    foreach (var entry in entries) ValidateAccountTree(entry);
                    foreach (var entry in entries) { if (Directory.Exists(entry)) DeleteDirectory(entry); else DeleteFile(entry); }
                    return Ok(step.Id, "日志和配置已删除", true);
                }
                deferDelete(Path.GetFullPath(dataDir));
                return Ok(step.Id, "关闭这个窗口后删除");
            default: throw new ArgumentException("未知卸载步骤");
        }
    }

    private UninstallStepResult MissingCoreManifest(UninstallStep step)
    {
        var core = Path.Combine(dataDir, "core");
        // Never traverse links or infer ownership from an untrusted directory.
        ValidateAccountTree(core);
        var files = Directory.Exists(core) ? Directory.GetFiles(core, "*", SearchOption.AllDirectories) : [];
        _preserveCore = files.Length > 0;
        var executable = files.Any(p => Path.GetExtension(p).Equals(".exe", StringComparison.OrdinalIgnoreCase));
        return new(step.Id, UninstallStatus.Skipped, executable
            ? "内核清单不存在，残留文件已保留以便重试"
            : "内核已不存在，跳过" + (_preserveCore ? "；其他 core 文件已保留以便重试" : ""));
    }

    private UninstallStepResult RemoveCoreFiles(UninstallStep step)
    {
        var owned = BuiltinInstallManifest.Read(dataDir);
        if (plan.Snapshot.BuiltinManifest is not { } preview
            || !owned.OwnedFiles.SequenceEqual(preview.OwnedFiles) || owned.ConfigDigest != preview.ConfigDigest)
            throw new IOException("清单已改变，请重新卸载");
        var backups = new[] { "transactions", "generations" }.Select(name => Path.Combine(dataDir, "core", name)).ToArray();
        foreach (var directory in backups) CoreBackupDirectories.ValidateTree(dataDir, directory);
        var handles = new List<FileStream>();
        try {
            foreach (var file in owned.OwnedFiles)
            {
                try { handles.Add(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None)); }
                catch (FileNotFoundException) { }
                catch (DirectoryNotFoundException) { }
            }
        } finally { foreach (var handle in handles) handle.Dispose(); }
        BuiltinSetup.PreserveSubscription(dataDir);
        foreach (var file in owned.OwnedFiles.Where(p => p != BuiltinInstallManifest.FilePath(dataDir))) {
            if (!BuiltinInstallManifest.SafeFile(dataDir, file)) throw new IOException("清单路径无效");
            DeleteFile(file);
        }
        foreach (var directory in backups) new CoreBackupDirectories(dataDir).Delete(directory);
        DeleteFile(BuiltinInstallManifest.FilePath(dataDir));
        return Ok(step.Id, "线路服务文件已删除", true);
    }

    private static void DeleteFile(string path)
    {
        try { File.Delete(path); } catch (DirectoryNotFoundException) { }
    }
    private static void DeleteDirectory(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, true); } catch (DirectoryNotFoundException) { }
    }

    private static void ValidateAccountTree(string path)
    {
        Accounts.AccountStore.RejectLinks(path);
        if (!Directory.Exists(path)) return;
        foreach (var child in Directory.EnumerateFileSystemEntries(path))
        {
            Accounts.AccountStore.RejectLinks(child);
            if (Directory.Exists(child)) ValidateAccountTree(child);
        }
    }

    private UninstallStepResult RestoreScript()
    {
        if (config?.Clash.Mode == "builtin") return Ok("script", "builtin 无需还原 Verge 脚本");
        if (config is null) throw new IOException("找不到安装配置，保留脚本");
        var manifest = plan.Snapshot.Manifest!;
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) throw new IOException("其他操作正在进行");
        string current;
        try { current = File.ReadAllText(manifest.ScriptPath); }
        catch (FileNotFoundException) { return new("script", UninstallStatus.Skipped, "脚本已不存在，跳过"); }
        catch (DirectoryNotFoundException) { return new("script", UninstallStatus.Skipped, "脚本已不存在，跳过"); }
        var state = ClashProvisioner.Classify(current, config);
        if (state != plan.Snapshot.Script) throw new IOException("预览后脚本已改变，请重新卸载");
        if (state is not (ScriptState.Current or ScriptState.Stale or ScriptState.HandEdited)) throw new IOException("脚本不属于 AEG，保留原样");
        byte[]? backup = null;
        try { backup = File.ReadAllBytes(manifest.BackupFile); } catch (IOException) { }
        var valid = backup is not null && Convert.ToHexString(SHA256.HashData(backup)).Equals(manifest.BackupSha256, StringComparison.OrdinalIgnoreCase);
        var bytes = valid ? backup! : Encoding.UTF8.GetBytes(Uninstaller.DefaultScript);
        var changed = !File.ReadAllBytes(manifest.ScriptPath).SequenceEqual(bytes);
        if (changed) File.WriteAllBytes(manifest.ScriptPath, bytes);
        return Ok("script", valid ? "已改回原来的脚本" : "没有找到原来的备份，已改回 Verge 默认脚本", changed);
    }

    private UninstallStepResult RestoreVerge()
    {
        if (config?.Clash.Mode == "builtin") return Ok("verge", "builtin 无需还原 Verge 设置");
        if (config?.Clash.VergeDir is not { } dir) throw new IOException("找不到 Verge 配置目录");
        var manifest = plan.Snapshot.Manifest!;
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) throw new IOException("其他操作正在进行");
        var changed = false; var failures = new List<string>();
        void Update(string name, Func<string, string> transform) {
            try {
                var path = Path.Combine(dir, name); var old = File.ReadAllText(path); var text = transform(old);
                if (old != text) { File.WriteAllText(path, text, new UTF8Encoding(false)); changed = true; }
            } catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
            catch (Exception ex) { failures.Add(name + "：" + ex.Message); }
        }
        string Set(string text, string key, string? value) {
            var pattern = @"(?m)^" + Regex.Escape(key) + @"\s*:[^\r\n]*(?:\r?\n|$)";
            if (value is null) return Regex.Replace(text, pattern, "");
            var replacement = key + ": " + value + Environment.NewLine;
            return Regex.IsMatch(text, pattern) ? Regex.Replace(text, pattern, _ => replacement) : text + Environment.NewLine + replacement;
        }
        // A legacy install never recorded the original mode / system proxy: leave the user's current ones.
        if (manifest.State != Uninstaller.LegacyState)
        {
            Update("config.yaml", text => Set(text, "mode", manifest.Mode));
            Update("verge.yaml", text => Set(text, "enable_system_proxy", manifest.SystemProxy?.ToString().ToLowerInvariant()));
        }
        Update("profiles.yaml", Uninstaller.RemoveSelections);
        return new("verge", failures.Count == 0 ? UninstallStatus.Success : UninstallStatus.Failed,
            failures.Count == 0 ? "已删除 Aegis 的设置，你自己的选择保留" : string.Join("；", failures), changed);
    }
}
