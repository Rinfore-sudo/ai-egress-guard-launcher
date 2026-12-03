using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Aeg.Core.Clash;
using Microsoft.Win32.SafeHandles;

namespace Aeg.Core.Win;

public static class PipeIdentity
{
    public static bool Matches(CoreIdentity actual, CoreIdentity expected) => actual.Pid == expected.Pid
        && actual.StartTimeUtcTicks == expected.StartTimeUtcTicks
        && string.Equals(Path.GetFullPath(actual.ExePath), Path.GetFullPath(expected.ExePath), StringComparison.OrdinalIgnoreCase)
        && string.Equals(actual.Sha256, expected.Sha256, StringComparison.OrdinalIgnoreCase)
        && actual.PipeName == expected.PipeName;

    private sealed record CachedHash(string Path, long Length, long LastWriteTicks, string Sha256);
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, CachedHash> HashCache = new(StringComparer.OrdinalIgnoreCase);

    private static string CachedSha256(string path)
    {
        var full = Path.GetFullPath(path);
        var info = new FileInfo(full);
        var len = info.Length;
        var write = info.LastWriteTimeUtc.Ticks;
        if (HashCache.TryGetValue(full, out var hit) && hit.Length == len && hit.LastWriteTicks == write)
            return hit.Sha256;
        using var stream = File.OpenRead(full);
        var sha = Convert.ToHexString(SHA256.HashData(stream));
        HashCache[full] = new(full, len, write, sha);
        return sha;
    }

    public static bool ProcessMatches(CoreIdentity expected)
    {
        try
        {
            using var process = Process.GetProcessById(expected.Pid);
            if (process.HasExited || process.StartTime.ToUniversalTime().Ticks != expected.StartTimeUtcTicks) return false;
            var path = process.MainModule?.FileName;
            if (path is null) return false;
            return Matches(new(process.Id, process.StartTime.ToUniversalTime().Ticks, path,
                CachedSha256(path), expected.PipeName), expected);
        }
        catch { return false; }
    }

    public static bool Verify(NamedPipeClientStream pipe, CoreIdentity expected) =>
        GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid) && pid == expected.Pid && ProcessMatches(expected);

    // ---- Verge mode (W43 B5) ----------------------------------------------------------------
    // Verge's controller pipe is found by name or prefix, and anyone can create a pipe with such a
    // name first. Before the secret goes out, the process at the other end must be Verge's core:
    // an image named verge-mihomo*.exe in the directory of the configured Verge program, or, in
    // service mode, in the service's own core directory and running in session 0.
    //
    // Service mode runs that core as SYSTEM. A normal user usually cannot open such a process, not
    // even for PROCESS_QUERY_LIMITED_INFORMATION, so the path is read without opening it
    // (NtQuerySystemInformation / SystemProcessIdInformation, which the kernel answers for any pid).
    // Both lookups give the kernel's own path form (\Device\HarddiskVolumeN\...); the Verge
    // directory is turned into the same form, so drive letters, 8.3 names and junctions do not
    // matter. If no path can be had, the controller is treated as unavailable (fail closed).

    private static readonly System.Text.RegularExpressions.Regex VergeCoreName = new(
        @"\Averge-mihomo[a-z0-9._-]*\.exe\z",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>Pure (unit-tested): the image is a verge-mihomo*.exe directly inside the Verge directory.</summary>
    public static bool IsVergeCoreImage(string? imagePath, string? vergeDirectory)
    {
        if (string.IsNullOrWhiteSpace(imagePath) || string.IsNullOrWhiteSpace(vergeDirectory)) return false;
        var slash = imagePath.LastIndexOf('\\');
        if (slash <= 0) return false;
        var dir = imagePath[..slash].TrimEnd('\\');
        return dir.Length > 0 && string.Equals(dir, vergeDirectory.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
            && VergeCoreName.IsMatch(imagePath[(slash + 1)..]);
    }

    public static int? ServerProcessId(NamedPipeClientStream pipe)
        => GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid) && pid != 0 ? (int)pid : null;

    /// <summary>Where Verge's core may run from, in kernel path form; either may be null when unknown.</summary>
    public sealed record VergeCoreDirectories(string? Install, string? Service);

    /// <summary>
    /// The configured Verge program's directory (sidecar mode), and the directory Verge's service
    /// runs its core from in service mode: %ProgramData%\clash-verge-service\cores (seen on the
    /// author's machine, 2026-11-17; normal users cannot even list it).
    /// </summary>
    public static VergeCoreDirectories VergeCoreDirectoriesFor(string? vergeExe)
    {
        string? service = null;
        try
        {
            var programData = FinalPathNt(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
            if (programData is not null) service = programData.TrimEnd('\\') + @"\clash-verge-service\cores";
        }
        catch { }
        return new(VergeDirectoryNt(vergeExe), service);
    }

    /// <summary>
    /// Pure (unit-tested). A core in the Verge program directory is accepted as is. One in the
    /// service's directory only when it runs in session 0: only a service starts processes there,
    /// so a user's own copy of the program cannot pass even if that directory were writable.
    /// </summary>
    public static bool AcceptsVergeCore(string? imagePath, int? sessionId, VergeCoreDirectories directories)
        => IsVergeCoreImage(imagePath, directories.Install)
           || sessionId == 0 && IsVergeCoreImage(imagePath, directories.Service);

    /// <summary>Null when the pipe's server is Verge's core; otherwise why not (never sends anything).</summary>
    public static string? CheckVergeCore(NamedPipeClientStream pipe, VergeCoreDirectories directories)
    {
        if (directories.Install is null && directories.Service is null) return "找不到 Clash Verge 的安装目录";
        if (ServerProcessId(pipe) is not int pid) return "读不到控制器管道另一端的进程";
        var image = ImagePathNt(pid);
        if (image is null) return "读不到控制器管道另一端的程序路径";
        return AcceptsVergeCore(image, SessionOf(pid), directories) ? null : "控制器管道另一端不是 Clash Verge 的内核";
    }

    /// <summary>Session of a process, read from the system process list (no handle needed).</summary>
    public static int? SessionOf(int pid)
    {
        try { using var process = Process.GetProcessById(pid); return process.SessionId; }
        catch { return null; }
    }

    /// <summary>The Verge program's directory in kernel path form, or null when it cannot be opened.</summary>
    public static string? VergeDirectoryNt(string? vergeExe)
    {
        if (string.IsNullOrWhiteSpace(vergeExe)) return null;
        try
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(vergeExe));
            return dir is null ? null : FinalPathNt(dir);
        }
        catch { return null; }
    }

    /// <summary>Kernel path form of a directory (\Device\HarddiskVolumeN\...), resolving links.</summary>
    public static string? FinalPathNt(string directory)
    {
        using var handle = CreateFileW(directory, FileReadAttributes, FileShareAll, IntPtr.Zero, OpenExisting, FileFlagBackupSemantics, IntPtr.Zero);
        if (handle.IsInvalid) return null;
        var buffer = new StringBuilder(1024);
        var length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, VolumeNameNt);
        if (length == 0) return null;
        if (length >= buffer.Capacity)
        {
            buffer = new StringBuilder((int)length + 1);
            length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, VolumeNameNt);
            if (length == 0 || length >= buffer.Capacity) return null;
        }
        return buffer.ToString(0, (int)length);
    }

    /// <summary>A process's image path in kernel form: via a limited-query handle, else without opening it.</summary>
    public static string? ImagePathNt(int pid) => ImagePathByHandle(pid) ?? ImagePathBySystemQuery(pid);

    internal static string? ImagePathByHandle(int pid)
    {
        using var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process.IsInvalid) return null;
        var buffer = new StringBuilder(32768);
        var size = buffer.Capacity;
        return QueryFullProcessImageNameW(process, ProcessNameNative, buffer, ref size) && size > 0 ? buffer.ToString(0, size) : null;
    }

    internal static string? ImagePathBySystemQuery(int pid)
    {
        const int maxBytes = 65534;
        var buffer = Marshal.AllocHGlobal(maxBytes);
        try
        {
            var info = new SystemProcessIdInformation
            {
                ProcessId = (IntPtr)pid,
                ImageName = new UnicodeString { Length = 0, MaximumLength = maxBytes, Buffer = buffer }
            };
            var status = NtQuerySystemInformation(SystemProcessIdInformationClass, ref info, Marshal.SizeOf<SystemProcessIdInformation>(), out _);
            if (status != 0 || info.ImageName.Length == 0 || info.ImageName.Buffer != buffer) return null;
            return Marshal.PtrToStringUni(buffer, info.ImageName.Length / 2);
        }
        catch { return null; }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint ProcessNameNative = 1;
    private const uint FileReadAttributes = 0x80;
    private const uint FileShareAll = 0x7;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint VolumeNameNt = 0x2;
    private const int SystemProcessIdInformationClass = 88;

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemProcessIdInformation { public IntPtr ProcessId; public UnicodeString ImageName; }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, StringBuilder name, ref int size);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint length, uint flags);

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int infoClass, ref SystemProcessIdInformation info, int length, out int returned);
}
