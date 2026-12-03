namespace Aeg.Core.Monitor;

/// <summary>
/// W46 A5: after Aegis opens a program, watch the development-tools listener for a minute and say
/// whether that program (or anything started from its folder) actually used it. Fed by TrafficWatch,
/// which already resolves each connection's program.
/// </summary>
public sealed class ToolLaunchWatch
{
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan RecentFor = TimeSpan.FromMinutes(10);
    private readonly object _gate = new();
    private readonly Dictionary<string, (string Name, DateTimeOffset Since)> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _lastSeen = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _watched = new();

    public void Started(string path, string name, DateTimeOffset now)
    { lock (_gate) { _pending[path] = (name, now); if (!_watched.Contains(path, StringComparer.OrdinalIgnoreCase)) _watched.Add(path); } }

    /// <summary>The configured list: their traffic is noted even when they were opened some other way.</summary>
    public void Track(IEnumerable<string> paths)
    { lock (_gate) foreach (var path in paths) if (!_watched.Contains(path, StringComparer.OrdinalIgnoreCase)) _watched.Add(path); }

    public bool HasPending { get { lock (_gate) return _pending.Count > 0; } }

    /// <summary>Same program, or a program in the same folder or below (helpers and child tools).</summary>
    public static bool BelongsTo(string programPath, string? connectionPath)
    {
        if (string.IsNullOrWhiteSpace(connectionPath)) return false;
        if (string.Equals(programPath, connectionPath, StringComparison.OrdinalIgnoreCase)) return true;
        var folder = Path.GetDirectoryName(programPath);
        return folder is { Length: > 3 } && connectionPath.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A new connection on <paramref name="inbound"/>; only the tools listener counts.
    /// W47: also counts when one of the connecting process's parents is the program (curl.exe started from a
    /// listed PowerShell lives in another folder). <paramref name="lookup"/> gives a pid's parent pid and path.</summary>
    public void Observe(string inbound, string toolsInbound, string? processPath, DateTimeOffset now,
        int? pid = null, Func<int, (int Parent, string? Path)?>? lookup = null)
    {
        if (!string.Equals(inbound, toolsInbound, StringComparison.Ordinal)) return;
        string[] watched;
        lock (_gate) watched = _watched.ToArray();
        if (watched.Length == 0) return;
        var owners = new List<string?> { processPath };
        if (pid is > 0 && lookup is not null && !watched.Any(w => BelongsTo(w, processPath)))
            owners.AddRange(AncestorPaths(pid.Value, lookup));
        lock (_gate)
            foreach (var path in watched)
                if (owners.Any(o => BelongsTo(path, o))) _lastSeen[path] = now;
    }

    /// <summary>Paths of the parent, grandparent, ... of <paramref name="pid"/> (at most 8, stops on loops or unknown pids).</summary>
    public static IReadOnlyList<string?> AncestorPaths(int pid, Func<int, (int Parent, string? Path)?> lookup)
    {
        var result = new List<string?>();
        var seen = new HashSet<int> { pid };
        var current = pid;
        for (var i = 0; i < 8; i++)
        {
            if (lookup(current) is not { } self || self.Parent <= 0 || !seen.Add(self.Parent)) break;
            if (lookup(self.Parent) is not { } parent) break;
            result.Add(parent.Path);
            current = self.Parent;
        }
        return result;
    }

    /// <summary>pid -> parent pid for every running process (one Toolhelp snapshot).</summary>
    public static Dictionary<int, int> ParentTable()
    {
        var table = new Dictionary<int, int>();
        var snapshot = CreateToolhelp32Snapshot(2, 0);
        if (snapshot == new IntPtr(-1)) return table;
        try
        {
            var entry = new ProcessEntry { Size = (uint)System.Runtime.InteropServices.Marshal.SizeOf<ProcessEntry>(), Exe = "" };
            if (Process32FirstW(snapshot, ref entry))
                do table[(int)entry.Pid] = (int)entry.Parent; while (Process32NextW(snapshot, ref entry));
        }
        finally { CloseHandle(snapshot); }
        return table;
    }
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private struct ProcessEntry
    {
        public uint Size, Usage, Pid;
        public UIntPtr Heap;
        public uint Module, Threads, Parent;
        public int Priority;
        public uint Flags;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr, SizeConst = 260)] public string Exe;
    }
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)] private static extern bool Process32FirstW(IntPtr snapshot, ref ProcessEntry entry);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)] private static extern bool Process32NextW(IntPtr snapshot, ref ProcessEntry entry);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);

    /// <summary>Messages that are due: seen within the window, or the window ran out.</summary>
    public IReadOnlyList<string> Poll(DateTimeOffset now, int port)
    {
        var messages = new List<string>();
        lock (_gate)
        {
            foreach (var (path, (name, since)) in _pending.ToArray())
            {
                if (_lastSeen.TryGetValue(path, out var seen) && seen >= since)
                { messages.Add($"已经看到 {name} 在走开发工具线路。"); _pending.Remove(path); }
                else if (now - since >= Window)
                { messages.Add($"还没看到 {name} 的流量。它可能不读取代理设置，可以在它自己的设置里把代理填成 http://127.0.0.1:{port}。"); _pending.Remove(path); }
            }
        }
        return messages;
    }

    /// <summary>For the program list: "recent" when its traffic was seen in the last ten minutes, "none" when it was watched but not seen, null otherwise.</summary>
    public string? Status(string path, DateTimeOffset now)
    {
        lock (_gate)
        {
            if (_lastSeen.TryGetValue(path, out var seen) && now - seen <= RecentFor) return "recent";
            return _watched.Contains(path, StringComparer.OrdinalIgnoreCase) ? "none" : null;
        }
    }
}
