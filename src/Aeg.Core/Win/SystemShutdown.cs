using System.Runtime.InteropServices;

namespace Aeg.Core.Win;

/// <summary>
/// 检测与协调 Windows 系统关机/注销/重启，避免在会话销毁阶段继续拉起子进程（防止 0xC0000142 弹窗）
/// 或把正常关机误判为主程序崩溃。
/// </summary>
public static class SystemShutdown
{
    private const int SmShuttingDown = 0x2000;
    private const uint SemFailCriticalErrors = 0x0001;
    private const uint SemNoGpFaultErrorBox = 0x0002;
    private const uint CtrlCloseEvent = 2;
    private const uint CtrlLogoffEvent = 5;
    private const uint CtrlShutdownEvent = 6;

    private static int _marked;
    internal static Func<bool>? OverrideCheck;

    public static bool IsShuttingDown
    {
        get
        {
            if (OverrideCheck is { } check) return check();
            if (Volatile.Read(ref _marked) != 0 || Environment.HasShutdownStarted) return true;
            try { return GetSystemMetrics(SmShuttingDown) != 0; }
            catch { return false; }
        }
    }

    /// <summary>由主窗口收到 WM_QUERYENDSESSION / SessionEnding 或控制台收到关机事件时调用。</summary>
    public static void MarkShuttingDown() => Interlocked.Exchange(ref _marked, 1);

    /// <summary>仅供单元测试恢复状态。</summary>
    internal static void ResetForTests()
    {
        Interlocked.Exchange(ref _marked, 0);
        OverrideCheck = null;
    }

    /// <summary>抑制非交互 CLI 子进程在异常或关机阶段弹出系统模态错误框。</summary>
    public static void SuppressErrorDialogs()
    {
        try { SetErrorMode(SemFailCriticalErrors | SemNoGpFaultErrorBox); }
        catch { }
    }

    /// <summary>为控制台进程（如 aeg.exe watchdog）注册关机/注销事件处理程序，保持委托引用直到释放。</summary>
    public static IDisposable RegisterConsoleShutdownHandler(Action onShutdown)
    {
        ConsoleCtrlHandler routine = ctrlType =>
        {
            if (ctrlType is CtrlCloseEvent or CtrlLogoffEvent or CtrlShutdownEvent)
            {
                MarkShuttingDown();
                try { onShutdown(); } catch { }
                return true;
            }
            return false;
        };
        var registered = false;
        try { registered = SetConsoleCtrlHandler(routine, true); }
        catch { }
        return new HandlerRegistration(routine, registered);
    }

    private sealed class HandlerRegistration(ConsoleCtrlHandler routine, bool registered) : IDisposable
    {
        private ConsoleCtrlHandler? _routine = routine;
        public void Dispose()
        {
            var r = Interlocked.Exchange(ref _routine, null);
            if (r is not null && registered)
            {
                try { SetConsoleCtrlHandler(r, false); } catch { }
            }
        }
    }

    private delegate bool ConsoleCtrlHandler(uint ctrlType);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("kernel32.dll")]
    private static extern uint SetErrorMode(uint uMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCtrlHandler(ConsoleCtrlHandler handler, bool add);
}
