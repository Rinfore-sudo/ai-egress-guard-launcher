using System.Reflection;
using System.Runtime.InteropServices;

namespace Aeg.Launcher;

/// <summary>W46 A2: the target of a .lnk file through WScript.Shell. Null when it cannot be read (web links, MSI advertised shortcuts).</summary>
internal static class ShortcutTarget
{
    private static readonly Type? ShellType = Type.GetTypeFromProgID("WScript.Shell");

    public static string? Read(string linkPath)
    {
        if (ShellType is null) return null;
        object? shell = null, link = null;
        try
        {
            shell = Activator.CreateInstance(ShellType);
            link = ShellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, [linkPath]);
            var target = link?.GetType().InvokeMember("TargetPath", BindingFlags.GetProperty, null, link, null) as string;
            return string.IsNullOrWhiteSpace(target) ? null : target;
        }
        catch { return null; }
        finally
        {
            if (link is not null && Marshal.IsComObject(link)) Marshal.FinalReleaseComObject(link);
            if (shell is not null && Marshal.IsComObject(shell)) Marshal.FinalReleaseComObject(shell);
        }
    }
}
