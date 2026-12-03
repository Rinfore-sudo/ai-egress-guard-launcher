using System.Runtime.InteropServices;
using System.Text;

namespace Aeg.Core.Win;

public static class ProcessStarter
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<OwnedProcess, byte> Owned = new();
    public static bool StopAllOwned()
    {
        var ok = true;
        foreach (var process in Owned.Keys) try { process.Dispose(); } catch { ok = false; }
        return ok && Owned.IsEmpty;
    }
    public sealed class OwnedProcess : IDisposable
    {
        private IntPtr _job;
        public System.Diagnostics.Process Process { get; }
        internal OwnedProcess(IntPtr job, int pid)
        {
            _job = job;
            Process = System.Diagnostics.Process.GetProcessById(pid);
            // Keep the native handle before resume so exit status survives immediate process exit.
            _ = Process.Handle;
            Owned.TryAdd(this, 0);
        }
        public void Dispose()
        {
            lock (this)
            {
                if (!Owned.ContainsKey(this)) return;
                if (_job != IntPtr.Zero) { CloseHandle(_job); _job = IntPtr.Zero; }
                // W54 P1-5: 提高等待预算并在超时后显式 Kill 进程树兜底，避免高负载/杀软扫描超 750ms 遗留僵尸条目。
                var exited = Process.WaitForExit(3000);
                if (!exited)
                {
                    try { if (!Process.HasExited) Process.Kill(entireProcessTree: true); } catch { }
                    exited = Process.WaitForExit(2000);
                }
                if (!exited) throw new TimeoutException("自有测试进程未在清理预算内退出");
                Owned.TryRemove(this, out _);
                Process.Dispose();
            }
        }
    }

    public static OwnedProcess StartInJob(string exe, string args, string workingDir, IDictionary<string, string> env)
    {
        var job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
        var limits = new JobLimits { Basic = new BasicLimits { Flags = 0x2000 } };
        var memory = Marshal.AllocHGlobal(Marshal.SizeOf<JobLimits>());
        var block = Marshal.StringToHGlobalUni(SerializeEnvironment(env));
        try
        {
            Marshal.StructureToPtr(limits, memory, false);
            if (!SetInformationJobObject(job, 9, memory, (uint)Marshal.SizeOf<JobLimits>())) throw new System.ComponentModel.Win32Exception();
            var si = new StartupInfo { cb = Marshal.SizeOf<StartupInfo>() };
            if (!CreateProcess(exe, new StringBuilder("\"" + exe + "\" " + args), IntPtr.Zero, IntPtr.Zero,
                false, 0x08000404, block, workingDir, ref si, out var pi)) throw new System.ComponentModel.Win32Exception();
            try
            {
                // Assign while suspended: the child cannot outlive us between start and assignment.
                if (!AssignProcessToJobObject(job, pi.hProcess))
                { TerminateProcess(pi.hProcess, 1); throw new System.ComponentModel.Win32Exception(); }
                // Capture a process handle before resume: even a very short validation process is owned.
                var owned = new OwnedProcess(job, pi.dwProcessId);
                if (ResumeThread(pi.hThread) == uint.MaxValue)
                { owned.Dispose(); job = IntPtr.Zero; throw new System.ComponentModel.Win32Exception(); }
                return owned;
            }
            finally { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
        }
        catch { CloseHandle(job); throw; }
        finally { Marshal.FreeHGlobal(memory); Marshal.FreeHGlobal(block); }
    }

    // Caller verifies the full identity before and after adoption. A failed assignment
    // leaves the foreign process untouched.
    internal static OwnedProcess? TryAdopt(System.Diagnostics.Process process)
    {
        var job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) return null;
        var memory = Marshal.AllocHGlobal(Marshal.SizeOf<JobLimits>());
        try
        {
            Marshal.StructureToPtr(new JobLimits { Basic = new BasicLimits { Flags = 0x2000 } }, memory, false);
            if (!SetInformationJobObject(job, 9, memory, (uint)Marshal.SizeOf<JobLimits>())
                || !AssignProcessToJobObject(job, process.Handle)) return null;
            var result = new OwnedProcess(job, process.Id);
            job = IntPtr.Zero;
            return result;
        }
        finally { Marshal.FreeHGlobal(memory); if (job != IntPtr.Zero) CloseHandle(job); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorking, MaxWorking;
        public uint ActiveProcesses;
        public UIntPtr Affinity;
        public uint Priority, Scheduling;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct JobLimits
    {
        public BasicLimits Basic;
        public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr attributes, string? name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int kind, IntPtr info, uint length);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll")]
    private static extern bool TerminateProcess(IntPtr process, uint code);
    public sealed record Result(int ProcessId, int ErrorCode);

    public static string SerializeEnvironment(IDictionary<string, string> env)
        => string.Concat(env.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase)
            .Select(p => p.Key + "=" + p.Value + "\0")) + (env.Count == 0 ? "\0\0" : "\0");

    public static Result Start(string exe, string args, string workingDir, IDictionary<string, string> env)
    {
        var block = Marshal.StringToHGlobalUni(SerializeEnvironment(env));
        try
        {
            var si = new StartupInfo { cb = Marshal.SizeOf<StartupInfo>() };
            var command = new StringBuilder("\"" + exe + "\" " + args);
            if (!CreateProcess(exe, command, IntPtr.Zero, IntPtr.Zero, false, 0x400, block,
                    string.IsNullOrEmpty(workingDir) ? null : workingDir, ref si, out var pi))
                return new Result(0, Marshal.GetLastWin32Error());
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return new Result(pi.dwProcessId, 0);
        }
        finally { Marshal.FreeHGlobal(block); }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int cb;
        public string? reserved, desktop, title;
        public int x, y, xSize, ySize, xCountChars, yCountChars, fillAttribute, flags;
        public short showWindow, reserved2;
        public IntPtr reserved2Ptr, stdInput, stdOutput, stdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }
    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcess(string applicationName, StringBuilder commandLine, IntPtr processAttributes,
        IntPtr threadAttributes, bool inheritHandles, uint creationFlags, IntPtr environment, string? currentDirectory,
        ref StartupInfo startupInfo, out ProcessInformation processInformation);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}
