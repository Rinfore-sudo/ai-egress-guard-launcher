using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using Aeg.Core.Apps;
using Aeg.Core.Monitor;
using Aeg.Core.Win;
using Microsoft.Win32.SafeHandles;

namespace Aeg.Core.Accounts;

public sealed class NtfsDirectoryIdentity : IDirectoryIdentity
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        public uint VolumeSerialNumber, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);
    public DirectoryIdentity Read(string path)
    {
        AccountStore.RejectLinks(path);
        using var h = CreateFileW(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (h.IsInvalid || !GetFileInformationByHandle(h, out var info)) throw new IOException("Cannot read NTFS directory ID", Marshal.GetLastWin32Error());
        return new(info.VolumeSerialNumber, ((ulong)info.IndexHigh << 32) | info.IndexLow);
    }
    public uint Volume(string path)
    {
        AccountStore.RejectLinks(path);
        var p = Path.GetFullPath(path);
        while (!Directory.Exists(p)) p = Path.GetDirectoryName(p) ?? throw new IOException("Missing volume");
        return Read(p).VolumeSerialNumber;
    }
}
public sealed class AtomicDesktopRename : IDesktopRename
{
    public void Move(string source, string destination)
    {
        AccountStore.RejectLinks(source); AccountStore.RejectLinks(destination);
        var ids = new NtfsDirectoryIdentity();
        if (ids.Volume(source) != ids.Volume(destination)) throw new IOException("Cross-volume Desktop rename rejected");
        Directory.Move(source, destination);
    }
}
public sealed record DesktopPackage(string Family, string Location)
{
    public static DesktopPackage FromFacts(JsonElement facts)
    {
        var packages = facts.GetProperty("claudeDesktop").GetProperty("appx").EnumerateArray()
            .Select(p => new DesktopPackage(WindowsFacts.Str(p, "family"), WindowsFacts.Str(p, "location")))
            .Where(p => p.Family.Length > 0 && p.Location.Length > 0).Distinct().ToArray();
        if (packages.Length != 1) throw new IOException("无法唯一识别已安装的 Claude Desktop 包家族");
        return packages[0];
    }
}
public sealed record DesktopProcessInfo(int Id, int Parent, string Path, DateTime StartedUtc);
public sealed class WindowsDesktopProcess(GuardConfig config, DesktopPackage package, string dataPath) : IDesktopProcess
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Entry
    {
        public uint Size, Usage, Pid; public UIntPtr Heap; public uint Module, Threads, Parent; public int Priority; public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Exe;
    }
    [DllImport("kernel32.dll")] private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern bool Process32FirstW(IntPtr h, ref Entry entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern bool Process32NextW(IntPtr h, ref Entry entry);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    private DateTime launchedUtc;
    private int? launchedPid;
    public static HashSet<int> Select(IReadOnlyList<DesktopProcessInfo> all, string packageRoot, string workspace, string? family = null)
    {
        bool Under(string p, string root) => p.StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
        bool SamePackage(string path)
        {
            var split = family?.LastIndexOf('_') ?? -1;
            if (family is null || split <= 0) return false;
            var parent = Path.GetDirectoryName(packageRoot)!;
            if (!Under(path, parent)) return false;
            var directory = path[(parent.Length + 1)..].Split('\\')[0];
            return directory.StartsWith(family[..split] + "_", StringComparison.OrdinalIgnoreCase) && directory.EndsWith("_" + family[(split + 1)..], StringComparison.OrdinalIgnoreCase);
        }
        var ids = all.Where(p => Under(p.Path, packageRoot) || SamePackage(p.Path) || Under(p.Path, workspace)).Select(p => p.Id).ToHashSet();
        for (var n = 0; n < all.Count; n++) foreach (var p in all) if (ids.Contains(p.Parent)) ids.Add(p.Id);
        return ids;
    }
    private List<DesktopProcessInfo> All()
    {
        var h = CreateToolhelp32Snapshot(2, 0);
        if (h == new IntPtr(-1)) throw new IOException("Cannot inspect Desktop process tree");
        var all = new List<DesktopProcessInfo>();
        try
        {
            var e = new Entry { Size = (uint)Marshal.SizeOf<Entry>(), Exe = "" };
            if (!Process32FirstW(h, ref e)) throw new IOException("Cannot inspect Desktop processes");
            do
            {
                try
                {
                    using var p = Process.GetProcessById((int)e.Pid);
                    all.Add(new(p.Id, (int)e.Parent, p.MainModule?.FileName ?? "", p.StartTime.ToUniversalTime()));
                }
                catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception)
                {
                    if (e.Exe.Contains("claude", StringComparison.OrdinalIgnoreCase) || e.Exe.Equals("Update.exe", StringComparison.OrdinalIgnoreCase) ||
                        e.Exe.Equals("updater.exe", StringComparison.OrdinalIgnoreCase)) throw new IOException("无法核验 Claude 或更新器进程路径");
                }
            } while (Process32NextW(h, ref e));
        }
        finally { CloseHandle(h); }
        return all;
    }
    private List<DesktopProcessInfo> Running()
    { var all = All(); var ids = Select(all, package.Location, dataPath, package.Family); return all.Where(p => ids.Contains(p.Id)).ToList(); }
    public bool AnyRunning() { try { return Running().Count > 0; } catch { return true; } }
    public bool Close(TimeSpan grace)
    {
        try
        {
            foreach (var p in Running()) try { using var live = Process.GetProcessById(p.Id); live.CloseMainWindow(); } catch (ArgumentException) { }
            var timer = Stopwatch.StartNew();
            while (timer.Elapsed < grace && AnyRunning()) Thread.Sleep(100);
            foreach (var p in Running()) try
            { using var live = Process.GetProcessById(p.Id); if (live.StartTime.ToUniversalTime() == p.StartedUtc) { live.Kill(true); live.WaitForExit(2000); } }
            catch (ArgumentException) { }
            return !AnyRunning();
        }
        catch { return false; }
    }
    public bool Launch()
    {
        launchedUtc = DateTime.UtcNow;
        var result = AppLauncher.LaunchDesktop(config, [new ResolvedApp { Id = "desktop", Kind = "claude-desktop", Executables = [Path.Combine(package.Location, "app", "Claude.exe")] }], false);
        launchedPid = result.ProcessId;
        return result.Result == LaunchResult.Started;
    }
    public bool AliveFor(TimeSpan duration)
    {
        try { return launchedPid is { } pid && Running().Any(p => p.Id == pid && p.StartedUtc >= launchedUtc.AddSeconds(-1) && DateTime.UtcNow - p.StartedUtc >= duration); }
        catch { return false; }
    }
    public bool OwnsConnection(TrafficConn connection)
    {
        try { return TcpOwners.ReadOwners().TryGetValue(connection.SourcePort, out var pid) && Running().Any(p => p.Id == pid); }
        catch { return false; }
    }
}
