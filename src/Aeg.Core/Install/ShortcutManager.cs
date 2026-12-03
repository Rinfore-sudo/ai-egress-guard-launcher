using System.Runtime.InteropServices;

namespace Aeg.Core.Install;

public static class ShortcutManager
{
    public const string RegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\AiEgressGuard";
    public static string[] Directories() => [Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "Aegis")];
    public static string[] ManagedPaths(string desktop, string programs) =>
        (from dir in new[] { desktop, Path.Combine(programs, "Aegis"), Path.Combine(programs, "AI Egress Guard") }
         from name in InstallRules.Shortcuts().Select(s => s.Name).Concat(InstallRules.RetiredShortcutNames).Select(n => n + ".lnk").Append("AI Egress Guard.lnk").Append(Recovery.RetiredShortcutName)
         select Path.Combine(dir, name)).Append(Path.Combine(programs, Recovery.ShortcutName)).Append(Path.Combine(programs, BrowsingRepairShortcutName)).ToArray();
    /// <summary>W48: next to "Aegis 恢复网络"; opens only the small repair window (--fix-browsing).</summary>
    public const string BrowsingRepairShortcutName = "Aegis 修复浏览器上网.lnk";
    public static string[] ManagedPaths() => ManagedPaths(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Environment.GetFolderPath(Environment.SpecialFolder.Programs));
    public static void DeleteLegacy(string desktop, string programs)
    {
        var oldDir = Path.Combine(programs, "AI Egress Guard");
        foreach (var path in ManagedPaths(desktop, programs).Where(p => Path.GetDirectoryName(p) == oldDir || p == Path.Combine(desktop, "AI Egress Guard.lnk")))
            if (File.Exists(path)) File.Delete(path);
        if (Directory.Exists(oldDir) && !Directory.EnumerateFileSystemEntries(oldDir).Any()) Directory.Delete(oldDir);
    }
    /// <summary>
    /// The desktop carries only the "Aegis" shortcut (user decision 2026-11-13). Remove the other
    /// shortcuts earlier versions put there, including the old dedicated-browser one.
    /// </summary>
    public static void DeleteExtraDesktop(string desktop) => DeleteNamed(desktop,
        InstallRules.Shortcuts().Where(s => !s.Desktop).Select(s => s.Name).Concat(InstallRules.RetiredShortcutNames).Select(n => n + ".lnk").Append(Aeg.Core.Browser.BrowserManager.ShortcutName));
    /// <summary>Removes retired shortcuts from the Start menu "Aegis" folder ("Aegis 恢复网络" now sits next to the folder).</summary>
    public static void DeleteRetiredStartMenu(string programs) =>
        DeleteNamed(Path.Combine(programs, "Aegis"), InstallRules.RetiredShortcutNames.Select(n => n + ".lnk").Append(Recovery.RetiredShortcutName));
    private static void DeleteNamed(string dir, IEnumerable<string> names)
    {
        var deleted = false;
        foreach (var name in names)
        {
            var path = Path.Combine(dir, name);
            try
            {
                if (!File.Exists(path)) continue;
                File.Delete(path); deleted = true;
                ShellNotify(0x00000004 /* SHCNE_DELETE */, path);
            }
            catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        // Explorer keeps drawing deleted desktop icons until told to refresh (seen in the VM test).
        if (deleted) ShellNotify(0x00001000 /* SHCNE_UPDATEDIR */, dir);
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern void SHChangeNotify(int eventId, uint flags, string? item1, IntPtr item2);
    private static void ShellNotify(int eventId, string path)
    {
        try { SHChangeNotify(eventId, 0x0005 /* SHCNF_PATHW */, path, IntPtr.Zero); } catch { }
    }
    public static void Create(string target)
    {
        DeleteLegacy(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Environment.GetFolderPath(Environment.SpecialFolder.Programs));
        DeleteExtraDesktop(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        DeleteRetiredStartMenu(Environment.GetFolderPath(Environment.SpecialFolder.Programs));
        var type = Type.GetTypeFromProgID("WScript.Shell") ?? throw new InvalidOperationException("无法创建快捷方式。");
        dynamic shell = Activator.CreateInstance(type)!;
        try { var desktopDir = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory); foreach (var dir in Directories()) { Directory.CreateDirectory(dir); foreach (var spec in InstallRules.Shortcuts().Where(s => s.Desktop || !string.Equals(dir, desktopDir, StringComparison.OrdinalIgnoreCase))) { dynamic link = shell.CreateShortcut(Path.Combine(dir, spec.Name + ".lnk")); try { link.TargetPath = Path.Combine(target, "AegLauncher.exe"); link.Arguments = spec.Arguments; link.WorkingDirectory = target; link.Save(); } finally { Marshal.FinalReleaseComObject(link); } } } dynamic recovery = shell.CreateShortcut(Recovery.ShortcutPath); try { recovery.TargetPath = Path.Combine(Recovery.DirectoryPath, "恢复网络.cmd"); recovery.WorkingDirectory = Recovery.DirectoryPath; recovery.Save(); } finally { Marshal.FinalReleaseComObject(recovery); }
            dynamic repair = shell.CreateShortcut(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), BrowsingRepairShortcutName));
            try { repair.TargetPath = Path.Combine(target, "AegLauncher.exe"); repair.Arguments = Repair.BrowsingRepair.StandaloneArg; repair.WorkingDirectory = target; repair.Save(); } finally { Marshal.FinalReleaseComObject(repair); } }
        finally { Marshal.FinalReleaseComObject(shell); }
    }
    /// <summary>卸载 shortcuts 步骤实际要删的快捷方式：排除「Aegis 恢复网络.lnk」，该逃生口仅在全卸载成功后由 Recovery.Delete() 清理（W54 P0-10）。</summary>
    public static string[] PathsForUninstallDelete(string desktop, string programs)
    {
        var recovery = Path.Combine(programs, Recovery.ShortcutName);
        return ManagedPaths(desktop, programs)
            .Where(p => !string.Equals(p, recovery, StringComparison.OrdinalIgnoreCase))
            .ToArray();
    }
    public static void Delete()
    {
        AutoStart.Remove();
        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
        var legacy = Path.Combine(desktop, Aeg.Core.Browser.BrowserManager.ShortcutName);
        if (File.Exists(legacy)) File.Delete(legacy);
        foreach (var path in PathsForUninstallDelete(desktop, programs))
            if (File.Exists(path)) File.Delete(path);
        foreach (var dir in Directories().Skip(1).Append(Path.Combine(programs, "AI Egress Guard")))
            if (Directory.Exists(dir) && !Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir);
    }
}
