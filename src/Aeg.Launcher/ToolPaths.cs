using System.Diagnostics;
using System.Security.Principal;
using Aeg.Core.Win;

namespace Aeg.Launcher;

/// <summary>
/// Locates the aeg CLI used for the privileged operations (arm / reset / disarm) and provides
/// elevation helpers. The launcher itself runs unelevated by design: it only needs admin rights
/// for the moment a firewall rule is written.
/// </summary>
internal static class ToolPaths
{
    private static string? _aeg;

    public static string? AegCli
    {
        get
        {
            if (_aeg is not null) return _aeg;

            // Published side by side.
            var local = Path.Combine(AppContext.BaseDirectory, "aeg.exe");
            if (File.Exists(local)) return _aeg = local;

#if DEBUG
            // Dev layout (debug builds only): walk up until the repository root is found, then
            // descend into the CLI. A release build must never run - let alone elevate - an
            // aeg.exe it finds by wandering up the folder tree (W43 A4).
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            for (var i = 0; i < 8 && dir is not null; i++, dir = dir.Parent)
            {
                var cliBin = Path.Combine(dir.FullName, "src", "Aeg.Cli", "bin");
                if (!Directory.Exists(cliBin)) continue;
                var hit = Directory.EnumerateFiles(cliBin, "aeg.exe", SearchOption.AllDirectories)
                    .OrderByDescending(File.GetLastWriteTimeUtc)
                    .FirstOrDefault();
                if (hit is not null) return _aeg = hit;
            }
#endif
            return null;
        }
    }

    public static bool IsElevated
    {
        get
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    /// <summary>
    /// Runs aeg.exe elevated and returns its output. aeg.exe is started directly: nothing is
    /// written to disk that another program could rewrite while the UAC prompt is showing (an
    /// earlier version went through a .cmd file in %TEMP%). aeg writes its own output to
    /// <see cref="ElevatedLog"/>, named by a random id passed as <c>--elevated-log</c>.
    /// </summary>
    public static (bool ok, string output) RunElevated(string exe, string arguments)
    {
        if (Aeg.Core.Win.SystemShutdown.IsShuttingDown)
            return (false, "系统正在关机或重启，已取消启动后台程序");
        // Only aeg.exe understands --elevated-log, and every caller passes AegCli.
        if (!Path.IsPathFullyQualified(exe) || !Path.GetFileName(exe).Equals("aeg.exe", StringComparison.OrdinalIgnoreCase))
            return (false, "只能以管理员身份运行 aeg.exe");

        var id = ElevatedLog.NewId();
        try
        {
            ElevatedLog.PurgeStale(TimeSpan.FromHours(1));
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = ElevatedLog.AppendTo(arguments, id),
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using var proc = Process.Start(psi);
            if (proc is null) return (false, "无法启动提权进程");
            proc.WaitForExit();

            var output = ElevatedLog.Read(id).Trim();
            return (proc.ExitCode == 0, output.Length > 0 ? output : $"(无输出，退出码 {proc.ExitCode})");
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return (false, "提权被取消（UAC 未确认）");
        }
        catch (Exception ex)
        {
            return (false, ex.GetType().Name + ": " + ex.Message);
        }
        finally
        {
            ElevatedLog.Delete(id);
        }
    }

    /// <summary>Runs the CLI in-process (no elevation needed for read-only commands).</summary>
    public static (int code, string output) Run(string exe, string arguments, int timeoutMs = 120000)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8,
                StandardErrorEncoding = System.Text.Encoding.UTF8
            };
            using var proc = Process.Start(psi);
            if (proc is null) return (-1, "无法启动进程");
            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(timeoutMs);
            return (proc.ExitCode, (stdout + "\n" + stderr).Trim());
        }
        catch (Exception ex)
        {
            return (-1, ex.GetType().Name + ": " + ex.Message);
        }
    }
}
