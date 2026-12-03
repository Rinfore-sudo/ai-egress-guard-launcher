using Microsoft.Win32;

namespace Aeg.Core.Install;

/// <summary>
/// Starts Aegis (hidden, in the tray) when the user signs in, so a Claude Desktop that starts by itself
/// at sign-in is found and handled within seconds instead of whenever the user opens Aegis (2026-11-17).
/// The user can turn it off; that choice survives reinstalls through a marker file in the data folder.
/// </summary>
public static class AutoStart
{
    public const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string ValueName = "Aegis";
    public const string BackgroundArg = "--background";
    public static string OffMarker => Path.Combine(AuditLog.UserDataDir(), "autostart-off");

    public static string Command(string appDirectory) => "\"" + Path.Combine(appDirectory, "AegLauncher.exe") + "\" " + BackgroundArg;

    public static bool IsEnabled()
    {
        try { using var key = Registry.CurrentUser.OpenSubKey(RunKey); return key?.GetValue(ValueName) is string s && s.Length > 0; }
        catch { return false; }
    }

    /// <summary>Installer: (re)point the entry at this version unless the user turned it off.</summary>
    public static void ApplyOnInstall(string appDirectory)
    {
        if (File.Exists(OffMarker)) { Remove(); return; }
        Set(appDirectory);
    }

    public static void Set(string appDirectory)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        key.SetValue(ValueName, Command(appDirectory));
    }

    public static void Remove()
    {
        try { using var key = Registry.CurrentUser.OpenSubKey(RunKey, writable: true); key?.DeleteValue(ValueName, throwOnMissingValue: false); }
        catch { }
    }

    /// <summary>The launcher's menu switch.</summary>
    public static void SetEnabled(bool on, string appDirectory)
    {
        if (on)
        {
            try { if (File.Exists(OffMarker)) File.Delete(OffMarker); } catch { }
            Set(appDirectory);
        }
        else
        {
            Remove();
            try { Directory.CreateDirectory(Path.GetDirectoryName(OffMarker)!); File.WriteAllText(OffMarker, DateTimeOffset.Now.ToString("o")); } catch { }
        }
    }
}
