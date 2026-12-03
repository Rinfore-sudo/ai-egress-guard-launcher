using System.Diagnostics;
using System.IO.Compression;
using Aeg.Core.Install;
using Microsoft.Win32;

namespace Aeg.Setup;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        var silent = args.Contains("--silent");
        var i = Array.IndexOf(args, "--root");
        if (i >= 0 && i + 1 == args.Length) return 1;
        var root = InstallRules.Root(i >= 0 ? args[i + 1] : null);
        if (!silent) { Application.Run(new SetupForm(root, i >= 0, args.Contains("--no-shortcuts"), args.Contains("--no-registry"))); return 0; }
        try { Install(root, i >= 0, args.Contains("--no-shortcuts"), args.Contains("--no-registry")); return 0; } catch { return 1; }
    }

    internal static void Install(string root, bool rootWasSpecified, bool noShortcuts, bool noRegistry)
    {
        var available = true;
        using var mutex = InstallRules.CheckLauncherMutex(rootWasSpecified) ? new Mutex(true, @"Local\AiEgressGuard.Launcher", out available) : null;
        if (!available) throw new InvalidOperationException("请先在托盘右键 Aegis →「退出」，再点重试");
        var version = typeof(Program).Assembly.GetName().Version!.ToString(3);
        var app = InstallRules.App(root); var target = InstallRules.VersionDirectory(root, version);
        // W54 P1-17：覆盖安装同版本前检查目标目录中仍在运行的进程（如 --fix-browsing 独立窗或后台 aeg.exe），给出明确指引而非权限报错。
        var runningInTarget = FindRunningProcessesInDirectory(target);
        if (runningInTarget.Count > 0)
            throw new InvalidOperationException($"检测到仍在运行的程序（{string.Join("、", runningInTarget)}），请先关闭「修复浏览器上网」窗口或退出 Aegis 后再重试");
        var temp = target + ".tmp";
        Directory.CreateDirectory(app);
        if (Directory.Exists(temp)) Directory.Delete(temp, true);
        var shortcuts = new Dictionary<string, byte[]?>();
        if (!noShortcuts) foreach (var path in ShortcutManager.ManagedPaths()) shortcuts[path] = File.Exists(path) ? File.ReadAllBytes(path) : null;
        var registry = new Dictionary<string, (object Value, RegistryValueKind Kind)>();
        var registryExisted = false;
        if (!noRegistry) { using var key = Registry.CurrentUser.OpenSubKey(ShortcutManager.RegistryPath); registryExisted = key is not null; if (key is not null) foreach (var name in key.GetValueNames()) registry[name] = (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)!, key.GetValueKind(name)); }
        // W54 P1-17：备份开机自启注册表项，安装失败回滚时同步恢复，避免 Run\Aegis 指向已删除目录。
        var autoStartSnapshot = !noShortcuts ? SnapshotAutoStart() : (Existed: false, Value: (object?)null, Kind: RegistryValueKind.String);
        try
        {
            using var zip = typeof(Program).Assembly.GetManifestResourceStream("Aeg.Setup.payload.zip") ?? throw new InvalidDataException("安装包不完整，请重新下载。");
            ZipFile.ExtractToDirectory(zip, temp);
            var manifest = InstallRules.ReadManifest(temp);
            if (manifest.Version != version) throw new InvalidDataException("安装包不完整，请重新下载。");
            InstallRules.Validate(temp, manifest);
            InstallRules.ValidateCorePayload(temp, CoreRelease.Expected);
            Recovery.Write(Recovery.DirectoryPath);
            VersionSwitch.Commit(root, version, temp, () => {
                if (!noShortcuts) { ShortcutManager.Create(target); AutoStart.ApplyOnInstall(target); }
                if (!noRegistry) { using var key = Registry.CurrentUser.CreateSubKey(ShortcutManager.RegistryPath); foreach (var pair in InstallRules.UninstallValues(root, version)) key.SetValue(pair.Key, pair.Value); }
            });
            foreach (var name in VersionSwitch.DirectoriesToRemove(Directory.GetDirectories(app).Select(Path.GetFileName).OfType<string>(), version))
            {
                var candidate = Path.GetFullPath(Path.Combine(app, name));
                if (!string.Equals(Path.GetDirectoryName(candidate), Path.GetFullPath(app), StringComparison.OrdinalIgnoreCase)) continue;
                try { Directory.Delete(candidate, true); }
                catch (Exception ex) { try { File.AppendAllText(Path.Combine(root, "setup-cleanup.log"), name + ": " + ex.Message + Environment.NewLine); } catch { } }
            }
        }
        catch
        {
            foreach (var (path, data) in shortcuts) { if (data is null) { if (File.Exists(path)) File.Delete(path); } else { Directory.CreateDirectory(Path.GetDirectoryName(path)!); File.WriteAllBytes(path, data); } }
            if (!noShortcuts) RestoreAutoStart(autoStartSnapshot);
            if (!noRegistry) { Registry.CurrentUser.DeleteSubKeyTree(ShortcutManager.RegistryPath, false); if (registryExisted) { using var key = Registry.CurrentUser.CreateSubKey(ShortcutManager.RegistryPath); foreach (var (name, value) in registry) key.SetValue(name, value.Value, value.Kind); } }
            if (Directory.Exists(temp)) Directory.Delete(temp, true);
            throw;
        }
    }

    internal static IReadOnlyList<string> FindRunningProcessesInDirectory(string directory)
    {
        if (!Directory.Exists(directory)) return Array.Empty<string>();
        var prefix = Path.GetFullPath(directory).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var currentPid = Environment.ProcessId;
        var hits = new List<string>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (p.Id == currentPid) continue;
                try
                {
                    var exe = p.MainModule?.FileName;
                    if (string.IsNullOrWhiteSpace(exe)) continue;
                    if (Path.GetFullPath(exe).StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                        hits.Add(Path.GetFileName(exe));
                }
                catch { }
            }
        }
        return hits.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static (bool Existed, object? Value, RegistryValueKind Kind) SnapshotAutoStart()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(AutoStart.RunKey);
            if (key is null) return (false, null, RegistryValueKind.String);
            var value = key.GetValue(AutoStart.ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (value is null) return (false, null, RegistryValueKind.String);
            return (true, value, key.GetValueKind(AutoStart.ValueName));
        }
        catch { return (false, null, RegistryValueKind.String); }
    }

    private static void RestoreAutoStart((bool Existed, object? Value, RegistryValueKind Kind) snapshot)
    {
        try
        {
            if (snapshot.Existed && snapshot.Value is not null)
            {
                using var key = Registry.CurrentUser.CreateSubKey(AutoStart.RunKey);
                key.SetValue(AutoStart.ValueName, snapshot.Value, snapshot.Kind);
            }
            else
            {
                AutoStart.Remove();
            }
        }
        catch { }
    }
}

internal sealed class SetupForm : Form
{
    public SetupForm(string root, bool rootWasSpecified, bool noShortcuts, bool noRegistry)
    {
        Text = "Aegis · Clavis"; Size = new Size(560, 380); FormBorderStyle = FormBorderStyle.FixedSingle; MaximizeBox = false; StartPosition = FormStartPosition.CenterScreen;
        BackColor = ColorTranslator.FromHtml("#fffaf5"); Font = new Font("Microsoft YaHei UI", 10);
        AppIcon.ApplyTo(this);
        var version = typeof(Program).Assembly.GetName().Version!.ToString(3);
        var icon = new PictureBox { Left = 26, Top = 24, Width = 48, Height = 48, SizeMode = PictureBoxSizeMode.Zoom, Image = AppIcon.Load(48).ToBitmap() };
        var title = new Label { Left = 88, Top = 20, Width = 450, Height = 32, Text = "Aegis · Clavis — for Claude", Font = new Font(Font.FontFamily, 16), ForeColor = ColorTranslator.FromHtml("#2b1d12") };
        var subtitle = new Label { Left = 90, Top = 55, Width = 400, Height = 24, Text = "版本 " + version, Font = new Font(Font.FontFamily, 9), ForeColor = ColorTranslator.FromHtml("#7a6656") };
        var info = new Label { Left = 28, Top = 102, Width = 495, Height = 132, ForeColor = title.ForeColor, Text = "•  装在你自己的用户目录里，不需要管理员权限。\n\n•  会在桌面和开始菜单放快捷方式；安装过程不会改动你原来的代理软件。\n\n•  Windows 可能提示“未知发布者”，这是因为没有购买签名证书，可以放心继续。" };
        var path = new Label { Left = 28, Top = 242, Width = 495, Height = 24, Font = new Font(Font.FontFamily, 9), ForeColor = ColorTranslator.FromHtml("#a8968a") };
        var fullPath = InstallRules.VersionDirectory(root, version); var left = fullPath.Length / 2; var right = fullPath.Length - left;
        path.Text = fullPath;
        while (TextRenderer.MeasureText(path.Text, path.Font).Width > path.Width && left > 1 && right > 1) { if (left >= right) left--; else right--; path.Text = fullPath[..left] + "…" + fullPath[^right..]; }
        var status = new Label { Left = 28, Top = 283, Width = 335, Height = 43, ForeColor = ColorTranslator.FromHtml("#16794a") };
        var install = new Button { Left = 375, Top = 283, Width = 140, Height = 36, Text = "安装", FlatStyle = FlatStyle.Flat, BackColor = ColorTranslator.FromHtml("#ea580c"), ForeColor = Color.White };
        install.FlatAppearance.BorderColor = install.BackColor;
        var installed = false;
        install.Click += (_, _) => {
            if (installed) { Process.Start(new ProcessStartInfo(Path.Combine(InstallRules.VersionDirectory(root, version), "AegLauncher.exe")) { UseShellExecute = true }); Close(); return; }
            install.Enabled = false; install.Text = "正在安装…"; status.Text = ""; Refresh();
            try { Program.Install(root, rootWasSpecified, noShortcuts, noRegistry); installed = true; status.ForeColor = ColorTranslator.FromHtml("#16794a"); status.Text = "✓ 安装完成"; install.Text = InstallRules.CompletionButtonText(InstallRules.ConfigCandidates(root)); }
            catch (Exception ex) { status.ForeColor = ColorTranslator.FromHtml("#b42323"); status.Text = "安装失败：" + ex.Message; install.Text = "重试"; }
            install.Enabled = true;
        };
        Controls.AddRange([icon, title, subtitle, info, path, status, install]);
    }
}
