using System.Runtime.InteropServices;

namespace Aeg.Core.Win;

/// <summary>
/// 只读查询正在运行的 Windows 服务（按 PID 聚合）及无高权限句柄进程映像名，
/// 用于在 53 端口被 svchost 等系统进程占用时准确识别具体服务（如 SharedAccess）。
/// </summary>
public static class ServiceLookup
{
    private const uint ScManagerEnumerateService = 0x0004;
    private const uint ScEnumProcessInfo = 0;
    private const uint ServiceWin32 = 0x00000030;
    private const uint ServiceActive = 0x00000001;
    private const int ErrorMoreData = 234;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceStatusProcess
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct EnumServiceStatusProcess
    {
        public IntPtr lpServiceName;
        public IntPtr lpDisplayName;
        public ServiceStatusProcess ServiceStatusProcess;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumServicesStatusExW(
        IntPtr hSCManager,
        uint infoLevel,
        uint dwServiceType,
        uint dwServiceState,
        IntPtr lpServices,
        uint cbBufSize,
        out uint pcbBytesNeeded,
        out uint lpServicesReturned,
        ref uint lpResumeHandle,
        string? pszGroupName);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    /// <summary>枚举当前所有活动 Win32 服务，按 PID 分组返回服务短名称；权限不足或调用失败时返回空字典。</summary>
    public static IReadOnlyDictionary<int, IReadOnlyList<string>> RunningServicesByPid()
    {
        var map = new Dictionary<int, List<string>>();
        var scm = OpenSCManagerW(null, null, ScManagerEnumerateService);
        if (scm == IntPtr.Zero) return new Dictionary<int, IReadOnlyList<string>>();
        try
        {
            uint resumeHandle = 0;
            EnumServicesStatusExW(scm, ScEnumProcessInfo, ServiceWin32, ServiceActive, IntPtr.Zero, 0,
                out var bytesNeeded, out _, ref resumeHandle, null);
            var err = Marshal.GetLastWin32Error();
            if (bytesNeeded == 0 || (err != 0 && err != ErrorMoreData))
                return new Dictionary<int, IReadOnlyList<string>>();

            // 预留额外空间防止两次调用之间有新服务启动导致缓冲区再次不足
            var bufSize = bytesNeeded + 4096;
            var buffer = Marshal.AllocHGlobal((int)bufSize);
            try
            {
                resumeHandle = 0;
                if (!EnumServicesStatusExW(scm, ScEnumProcessInfo, ServiceWin32, ServiceActive, buffer, bufSize,
                    out _, out var count, ref resumeHandle, null))
                {
                    if (Marshal.GetLastWin32Error() != ErrorMoreData || count == 0)
                        return new Dictionary<int, IReadOnlyList<string>>();
                }

                var entrySize = Marshal.SizeOf<EnumServiceStatusProcess>();
                for (var i = 0; i < count; i++)
                {
                    var item = Marshal.PtrToStructure<EnumServiceStatusProcess>(IntPtr.Add(buffer, i * entrySize));
                    var pid = unchecked((int)item.ServiceStatusProcess.dwProcessId);
                    if (pid <= 0 || item.lpServiceName == IntPtr.Zero) continue;
                    var name = Marshal.PtrToStringUni(item.lpServiceName);
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    if (!map.TryGetValue(pid, out var list)) map[pid] = list = new List<string>();
                    if (!list.Contains(name, StringComparer.OrdinalIgnoreCase)) list.Add(name);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        catch
        {
            return new Dictionary<int, IReadOnlyList<string>>();
        }
        finally
        {
            CloseServiceHandle(scm);
        }

        return map.ToDictionary(p => p.Key, p => (IReadOnlyList<string>)p.Value.ToArray());
    }

    /// <summary>判断服务名是否为 Windows 移动热点或 Internet 连接共享（ICS）服务。</summary>
    public static bool IsWindowsHotspotService(string? serviceName)
        => string.Equals(serviceName, "SharedAccess", StringComparison.OrdinalIgnoreCase)
           || string.Equals(serviceName, "icssvc", StringComparison.OrdinalIgnoreCase);

    /// <summary>判断服务名是否为 WSL2 / Hyper-V 等主机虚拟网络服务。</summary>
    public static bool IsVirtualNetworkService(string? serviceName)
        => string.Equals(serviceName, "hns", StringComparison.OrdinalIgnoreCase)
           || string.Equals(serviceName, "WSLService", StringComparison.OrdinalIgnoreCase)
           || string.Equals(serviceName, "vmcompute", StringComparison.OrdinalIgnoreCase);

    /// <summary>判断当前活动服务快照中是否包含 WSL2 / Hyper-V 等主机虚拟网络服务。</summary>
    public static bool HasRunningVirtualNetworkService(IReadOnlyDictionary<int, IReadOnlyList<string>> runningServices)
        => runningServices.Values.Any(list => list.Any(IsVirtualNetworkService));

    /// <summary>无需高权限进程句柄，通过内核映像路径提取进程文件名。</summary>
    public static string? ImageNameForPid(int pid)
    {
        try
        {
            var ntPath = PipeIdentity.ImagePathNt(pid);
            if (string.IsNullOrWhiteSpace(ntPath)) return null;
            var slash = ntPath.LastIndexOf('\\');
            var name = slash >= 0 ? ntPath[(slash + 1)..] : ntPath;
            return string.IsNullOrWhiteSpace(name) ? null : name;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>生成进程及其承载 Windows 服务的可读描述，并标识是否命中移动热点/共享服务。</summary>
    public static (string Label, bool IsWindowsHotspot) DescribeProcess(
        int pid,
        string? processPath,
        Func<int, string?>? imageNameForPid = null,
        Func<int, IReadOnlyList<string>>? servicesForPid = null)
    {
        var name = string.IsNullOrWhiteSpace(processPath) ? null : Path.GetFileName(processPath);
        if (string.IsNullOrWhiteSpace(name))
            name = (imageNameForPid ?? ImageNameForPid)(pid);
        if (string.IsNullOrWhiteSpace(name))
            name = $"PID {pid}";

        if (string.Equals(name, "svchost.exe", StringComparison.OrdinalIgnoreCase))
        {
            var services = (servicesForPid ?? (id => RunningServicesByPid().TryGetValue(id, out var list) ? list : Array.Empty<string>()))(pid);
            if (services.Count > 0)
            {
                var isHotspot = services.Any(IsWindowsHotspotService);
                return ($"svchost.exe ({string.Join("、", services.Take(3))})", isHotspot);
            }
        }

        return (name, false);
    }
}
