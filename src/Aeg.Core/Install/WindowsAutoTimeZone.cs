using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Aeg.Core.Install;

public static class WindowsAutoTimeZone
{
    // Windows Settings uses this same DWORD (3 = on, 4 = off).
    public const string RegistryPath = @"SYSTEM\CurrentControlSet\Services\tzautoupdate";
    public const int EnabledStart = 3, DisabledStart = 4;
    public static bool Set(bool enabled)
    {
        if (!OperatingSystem.IsWindows()) return false;
        var start = enabled ? EnabledStart : DisabledStart;
        if (!Service("config", "tzautoupdate", "start=", enabled ? "demand" : "disabled")) return false;
        using (var key = Registry.LocalMachine.OpenSubKey(RegistryPath, writable: true))
        {
            if (key is null) return false;
            key.SetValue("Start", start, RegistryValueKind.DWord);
            if (key.GetValue("Start") is not int value || value != start) return false;
        }
        // Stop a running updater before tzutil changes the zone. A stopped service is fine.
        var changed = Service(enabled ? "start" : "stop", "tzautoupdate");
        if (!changed && lastExitCode != (enabled ? 1056 : 1062)) return false;
        return (enabled || WaitStopped()) && TzUtilSystem.IsAutoTimeZoneEnabled() == enabled;
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus status);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr handle);
    [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus { public uint Type, State, Controls, ExitCode, ServiceExitCode, Checkpoint, WaitHint; }
    private static bool WaitStopped()
    {
        var manager = OpenSCManager(null, null, 1); if (manager == IntPtr.Zero) return false;
        try
        {
            var service = OpenService(manager, "tzautoupdate", 4); if (service == IntPtr.Zero) return false;
            try
            {
                var watch = Stopwatch.StartNew();
                while (watch.Elapsed < TimeSpan.FromSeconds(10))
                {
                    if (!QueryServiceStatus(service, out var status)) return false;
                    if (status.State == 1) return true;
                    Thread.Sleep(100);
                }
                return false;
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }
    [ThreadStatic] private static int lastExitCode;
    private static bool Service(params string[] args)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"))
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(10000)) { try { process.Kill(true); } catch { } lastExitCode = -1; return false; }
        Task.WhenAll(output, error).GetAwaiter().GetResult();
        lastExitCode = process.ExitCode; return lastExitCode == 0;
    }
}
