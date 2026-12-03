using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Aeg.Core.Apps;

namespace Aeg.Core.WebUi;

/// <summary>Text that came from outside (line names, lookup answers) on its way into a dialog.</summary>
public static class UiText
{
    /// <summary>
    /// W43 E7. A line name with a line break in it could add made-up lines to a confirmation ("归属：…").
    /// Control characters, line / paragraph separators and text-direction controls become a space.
    /// </summary>
    public static string Inline(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        var result = new StringBuilder(text.Length);
        foreach (var c in text) result.Append(Breaks(c) ? ' ' : c);
        return result.ToString();
    }

    private static bool Breaks(char c) => char.IsControl(c) || c is '\u2028' or '\u2029' or '\u200E' or '\u200F' or '\u061C'
        || c is >= '\u202A' and <= '\u202E' || c is >= '\u2066' and <= '\u2069';
}

/// <summary>Facts read from an open process handle, so they describe that process and no later owner of its number.</summary>
public static class ProcessProbe
{
    private const int ProcessCommandLineInformation = 60;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(SafeHandle process, int flags, [Out] char[] buffer, ref int size);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(SafeHandle process, int informationClass, IntPtr buffer, int length, out int returnLength);

    private const int ProcessQueryLimitedInformation = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern Microsoft.Win32.SafeHandles.SafeProcessHandle OpenProcess(int access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    /// <summary>Path and command line of a process, read with the least access that allows it. Unreadable parts are null.</summary>
    public static RunningProcess Read(int processId)
    {
        try
        {
            using var handle = OpenProcess(ProcessQueryLimitedInformation, false, processId);
            if (handle.IsInvalid) return new(null, null);
            return new(ImagePath(handle), CommandLine(handle));
        }
        catch { return new(null, null); }
    }

    public static string? ImagePath(SafeHandle process)
    {
        try
        {
            var buffer = new char[32768];
            var size = buffer.Length;
            return QueryFullProcessImageNameW(process, 0, buffer, ref size) && size > 0 ? new string(buffer, 0, size) : null;
        }
        catch { return null; }
    }

    public static string? CommandLine(SafeHandle process)
    {
        try
        {
            NtQueryInformationProcess(process, ProcessCommandLineInformation, IntPtr.Zero, 0, out var needed);
            var header = IntPtr.Size * 2; // UNICODE_STRING: Length, MaximumLength, (padding), Buffer
            if (needed < header || needed > 1 << 20) return null;
            var buffer = Marshal.AllocHGlobal(needed);
            try
            {
                if (NtQueryInformationProcess(process, ProcessCommandLineInformation, buffer, needed, out _) != 0) return null;
                var bytes = (ushort)Marshal.ReadInt16(buffer);
                var text = Marshal.ReadIntPtr(buffer, IntPtr.Size);
                if (bytes == 0) return "";
                // The kernel points the string into the buffer we passed; anything else is not ours to read.
                var start = text.ToInt64() - buffer.ToInt64();
                if (start < header || start + bytes > needed) return null;
                return Marshal.PtrToStringUni(text, bytes / 2);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        catch { return null; }
    }
}

/// <summary>
/// W43 E3. The list of Claude Desktop processes not started by Aegis comes from a query that takes a
/// second or two. Before ending one by number, look at it again through an open handle.
/// </summary>
public static class StrayDesktopCheck
{
    public static bool StillStray(string? path, string? commandLine, int port)
        => !string.IsNullOrEmpty(path) && commandLine is not null && ClaudeProcessDiscovery.IsUnprotected(path, commandLine, port);

    /// <summary>
    /// Opens the process first: while the handle is open its number cannot pass to another program, and
    /// <see cref="Process.Kill(bool)"/> on the same object ends exactly the process examined here.
    /// Anything that cannot be read counts as "not the same": the caller leaves it alone.
    /// </summary>
    public static bool StillStray(Process process, int port)
    {
        try
        {
            var handle = process.SafeHandle;
            if (process.HasExited) return false;
            return StillStray(ProcessProbe.ImagePath(handle), ProcessProbe.CommandLine(handle), port);
        }
        catch { return false; }
    }
}

/// <summary>
/// W43 E4. Handing a bare folder path to the shell lets it pick a same-named program next to the folder
/// ("AiEgressGuard.exe" beside "AiEgressGuard"). Explorer is started by its full path with the folder as
/// its argument instead.
/// </summary>
public static class FolderOpener
{
    public static (string FileName, string Arguments)? Command(string? directory, string windowsDirectory)
    {
        if (string.IsNullOrWhiteSpace(directory) || string.IsNullOrWhiteSpace(windowsDirectory)) return null;
        if (!Path.IsPathFullyQualified(directory)) return null;
        var folder = Path.TrimEndingDirectorySeparator(directory);
        // A drive root keeps its backslash, which would escape the closing quote; nothing here opens one.
        if (folder.EndsWith('\\') || folder.EndsWith('/')) return null;
        if (folder.Any(c => c == '"' || char.IsControl(c))) return null;
        return (Path.Combine(windowsDirectory, "explorer.exe"), "\"" + folder + "\"");
    }
}

public sealed record CleanupCommand(string Script, IReadOnlyDictionary<string, string> Environment);

/// <summary>
/// W43 E10. The clean-up that runs after the uninstaller exits. Paths used to be pasted into the script
/// as '...' strings; PowerShell also ends such a string at a curly quote (U+2018, U+2019, U+201A, U+201B),
/// so a folder name containing one could break out of it. The script text is now fixed and reads every
/// path from the environment of the process it runs in.
/// </summary>
public static class CleanupScript
{
    public const string AppVariable = "AEG_CLEANUP_APP";
    public const string DataVariable = "AEG_CLEANUP_DATA";
    public const string LogVariable = "AEG_CLEANUP_LOG";
    public const string TargetPrefix = "AEG_CLEANUP_T";

    public static CleanupCommand Build(IReadOnlyList<string> paths, string app, string data, string log, int waitForProcessId)
    {
        var allowedApp = Path.GetFullPath(app);
        var allowedData = Path.GetFullPath(data);
        var environment = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [AppVariable] = allowedApp, [DataVariable] = allowedData, [LogVariable] = log
        };
        var names = new List<string>();
        foreach (var path in paths)
        {
            var full = Path.GetFullPath(path);
            if (!full.Equals(allowedApp, StringComparison.OrdinalIgnoreCase) && !full.Equals(allowedData, StringComparison.OrdinalIgnoreCase))
                throw new IOException("清理目录不在允许范围");
            var name = TargetPrefix + names.Count;
            names.Add(name);
            environment[name] = path;
        }
        var script = new StringBuilder("$ErrorActionPreference='Stop'; Wait-Process -Id " + waitForProcessId + " -ErrorAction SilentlyContinue; ");
        script.Append("foreach ($name in @(" + string.Join(",", names.Select(n => "'" + n + "'")) + ")) { ");
        script.Append("try { $target=[IO.Path]::GetFullPath([Environment]::GetEnvironmentVariable($name)); ");
        script.Append("if ($target -ne $env:" + AppVariable + " -and $target -ne $env:" + DataVariable + ") { throw 'Unsafe target' }; ");
        script.Append("if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }; ");
        script.Append("Add-Content -LiteralPath $env:" + LogVariable + " -Value ('Success deleted: ' + $target) -Encoding UTF8 } ");
        script.Append("catch { Add-Content -LiteralPath $env:" + LogVariable + " -Value ('Failed delete: ' + $_.Exception.Message) -Encoding UTF8 } }");
        return new(script.ToString(), environment);
    }
}
