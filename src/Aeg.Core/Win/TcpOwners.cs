using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;

namespace Aeg.Core.Win;

public sealed record OwnedEndpoint(AddressFamily Family, ProtocolType Protocol, IPEndPoint Local, int Pid, long StartTimeUtcTicks, string? ProcessPath);
public sealed record OwnedConnection(AddressFamily Family, ProtocolType Protocol, IPEndPoint Local, IPEndPoint Remote, int Pid, long StartTimeUtcTicks, string? ProcessPath, TcpState State);

public static class TcpOwners
{
    public static IReadOnlyList<OwnedEndpoint> ReadListeners(bool resolveIdentity = true)
    {
        var endpoints = new List<OwnedEndpoint>();
        var identities = new Dictionary<int, (long Ticks, string? Path)>();
        (long Ticks, string? Path) Lookup(int pid)
        {
            if (!resolveIdentity) return (0, null);
            if (!identities.TryGetValue(pid, out var identity)) identities[pid] = identity = Identity(pid);
            return identity;
        }
        foreach (var family in new[] { 2, 23 })
            ReadTable(true, family, (row, v6) =>
            {
                if ((TcpState)Marshal.ReadInt32(row, v6 ? 48 : 0) != TcpState.Listen) return;
                var pid = Marshal.ReadInt32(row, v6 ? 52 : 20);
                var identity = Lookup(pid);
                endpoints.Add(new(v6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork, ProtocolType.Tcp,
                    Endpoint(row, v6 ? 0 : 4, v6 ? 20 : 8, v6), pid, identity.Ticks, identity.Path));
            });
        foreach (var family in new[] { 2, 23 })
            ReadTable(false, family, (row, v6) =>
            {
                var pid = Marshal.ReadInt32(row, v6 ? 24 : 8);
                var identity = Lookup(pid);
                endpoints.Add(new(v6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork, ProtocolType.Udp,
                    Endpoint(row, 0, v6 ? 20 : 4, v6), pid, identity.Ticks, identity.Path));
            });
        return endpoints;
    }

    public static IReadOnlyList<OwnedConnection> ReadConnections()
    {
        var result = new List<OwnedConnection>();
        foreach (var family in new[] { 2, 23 })
            ReadTable(true, family, (row, v6) =>
            {
                var pid = Marshal.ReadInt32(row, v6 ? 52 : 20);
                var identity = Identity(pid);
                result.Add(new(v6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork, ProtocolType.Tcp,
                    Endpoint(row, v6 ? 0 : 4, v6 ? 20 : 8, v6),
                    Endpoint(row, v6 ? 24 : 12, v6 ? 44 : 16, v6), pid, identity.Ticks, identity.Path,
                    (TcpState)Marshal.ReadInt32(row, v6 ? 48 : 0)));
            });
        return result;
    }

    private static (long Ticks, string? Path) Identity(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return (process.StartTime.ToUniversalTime().Ticks, process.MainModule?.FileName);
        }
        catch { return (0, null); }
    }
    private static IPEndPoint Endpoint(IntPtr row, int addressOffset, int portOffset, bool v6)
    {
        var bytes = new byte[v6 ? 16 : 4];
        Marshal.Copy(IntPtr.Add(row, addressOffset), bytes, 0, bytes.Length);
        var address = v6 ? new IPAddress(bytes, unchecked((uint)Marshal.ReadInt32(row, addressOffset + 16))) : new IPAddress(bytes);
        var raw = Marshal.ReadInt32(row, portOffset);
        return new(address, ((raw & 255) << 8) | ((raw >> 8) & 255));
    }
    private static void ReadTable(bool tcp, int family, Action<IntPtr, bool> read)
    {
        var size = 0;
        uint Fetch(IntPtr ptr) => tcp ? GetExtendedTcpTable(ptr, ref size, false, family, 5, 0)
            : GetExtendedUdpTable(ptr, ref size, false, family, 1, 0);
        Fetch(IntPtr.Zero);
        for (var attempt = 0; attempt < 3 && size > 0; attempt++)
        {
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                var status = Fetch(buffer);
                if (status == 122) continue;
                if (status != 0) throw new IOException("无法读取监听归属");
                var rowSize = tcp ? (family == 2 ? 24 : 56) : (family == 2 ? 12 : 28);
                for (var i = 0; i < Marshal.ReadInt32(buffer); i++) read(IntPtr.Add(buffer, 4 + i * rowSize), family == 23);
                return;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new IOException("监听快照读取失败");
    }
    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);
    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);

    public static IReadOnlyList<(int Port, int Pid)> ReadLoopbackListeners()
    {
        var result = new List<(int, int)>(); var size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 3, 0);
        if (size <= 0) return result;
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, 2, 3, 0) != 0) return result;
            for (var i = 0; i < Marshal.ReadInt32(buffer); i++)
            {
                var row = IntPtr.Add(buffer, 4 + i * 24);
                var address = unchecked((uint)Marshal.ReadInt32(row, 4));
                if (address != 0 && (address & 255) != 127) continue;
                var raw = Marshal.ReadInt32(row, 8);
                result.Add((((raw & 255) << 8) | ((raw >> 8) & 255), Marshal.ReadInt32(row, 20)));
            }
        }
        finally { Marshal.FreeHGlobal(buffer); }
        size = 0; GetExtendedUdpTable(IntPtr.Zero, ref size, false, 2, 1, 0);
        if (size <= 0) return result;
        buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedUdpTable(buffer, ref size, false, 2, 1, 0) != 0) return result;
            for (var i = 0; i < Marshal.ReadInt32(buffer); i++)
            {
                var row = IntPtr.Add(buffer, 4 + i * 12);
                var address = unchecked((uint)Marshal.ReadInt32(row));
                if (address != 0 && (address & 255) != 127) continue;
                var raw = Marshal.ReadInt32(row, 4);
                result.Add((((raw & 255) << 8) | ((raw >> 8) & 255), Marshal.ReadInt32(row, 8)));
            }
        }
        finally { Marshal.FreeHGlobal(buffer); }
        return result;
    }

    public static IReadOnlyDictionary<int, int> ReadOwners()
    {
        var owners = new Dictionary<int, int>();
        foreach (var family in new[] { 2, 23 })
        {
            try
            {
                var size = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 5, 0);
                if (size <= 0) continue;
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    if (GetExtendedTcpTable(buffer, ref size, false, family, 5, 0) != 0) continue;
                    var count = Marshal.ReadInt32(buffer);
                    var rowSize = family == 2 ? 24 : 56;
                    var portOffset = family == 2 ? 8 : 20;
                    var pidOffset = family == 2 ? 20 : 52;
                    for (var i = 0; i < count; i++)
                    {
                        var row = IntPtr.Add(buffer, 4 + i * rowSize);
                        var raw = Marshal.ReadInt32(row, portOffset);
                        var port = ((raw & 255) << 8) | ((raw >> 8) & 255);
                        owners.TryAdd(port, Marshal.ReadInt32(row, pidOffset));
                    }
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            catch { }
        }
        return owners;
    }

    public static string? PathForPid(int pid)
    {
        try { using var process = Process.GetProcessById(pid); return process.MainModule?.FileName; }
        catch { return null; }
    }

    // Querying the image avoids loading/enumerating every module of every process.
    internal static string ImagePath(Process process)
    {
        var handle = OpenProcess(0x1000, false, process.Id);
        if (handle == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var path = new System.Text.StringBuilder(32768);
            var size = path.Capacity;
            if (!QueryFullProcessImageName(handle, 0, path, ref size))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            return path.ToString();
        }
        finally { CloseHandle(handle); }
    }
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, System.Text.StringBuilder path, ref int size);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}
