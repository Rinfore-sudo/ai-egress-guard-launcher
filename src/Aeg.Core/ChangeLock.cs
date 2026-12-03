namespace Aeg.Core;

/// <summary>
/// Serialises everything that changes the guard's Clash side or its config (node sync, node
/// switch, fixes, the other-apps route) across the launcher's UI work, its monitor and the CLI.
/// The maintenance window only tells a monitor to be lenient; it does not stop two writers.
///
/// A Mutex belongs to the thread that took it: hold this only around synchronous work, never
/// across an await. It is recursive, so a locked operation may call another locked one. Do not
/// hold it while waiting for an elevated aeg.exe that takes it too.
/// </summary>
public sealed class ChangeLock : IDisposable
{
    private const string Name = @"Local\AiEgressGuard.Change";
    public const int GuiWaitMs = 60_000;

    private readonly Mutex _mutex;
    private bool _held = true;

    private ChangeLock(Mutex mutex) => _mutex = mutex;

    /// <summary>Null when another change holds the lock past the timeout.</summary>
    public static ChangeLock? TryEnter(GuardConfig config, int timeoutMs)
    {
        var held = TryEnterRaw(timeoutMs);
        if (held is not null) GuardConfigStore.Refresh(config);
        return held;
    }

    /// <summary>
    /// The lock alone, for the config writer itself: every write is a read-modify-write of one
    /// file, whoever calls it. Recursive, so a write inside a locked change just passes through.
    /// </summary>
    internal static ChangeLock? TryEnterRaw(int timeoutMs)
    {
        Mutex mutex;
        try { mutex = new Mutex(false, Name); }
        catch (UnauthorizedAccessException) { return null; } // created by an elevated process
        try
        {
            if (!mutex.WaitOne(timeoutMs)) { mutex.Dispose(); return null; }
        }
        catch (AbandonedMutexException)
        {
            // The previous holder died mid-change; we own it now.
        }
        return new ChangeLock(mutex);
    }

    public void Dispose()
    {
        if (!_held) return;
        _held = false;
        _mutex.ReleaseMutex();
        _mutex.Dispose();
    }
}

/// <summary>
/// P0 #1 跨进程独占保护：所有对 <c>AEG-PROBE</c> 探测通道的切组、读回、出口观测与恢复 REJECT
/// 必须串行在同一命名互斥锁下，防止候选测速与启动放行核验并发改写探测通道。
/// 禁止跨 await 持有；拿不到锁必须 fail-closed 放弃操作且绝不触碰探测组。
/// </summary>
internal sealed class ProbeLock : IDisposable
{
    private const string Name = @"Local\AiEgressGuard.Probe";
    public const int DefaultWaitMs = 15_000;

    private readonly Mutex _mutex;
    private bool _held = true;

    private ProbeLock(Mutex mutex) => _mutex = mutex;

    public static ProbeLock? TryEnter(int timeoutMs = DefaultWaitMs)
    {
        Mutex mutex;
        try { mutex = new Mutex(false, Name); }
        catch (UnauthorizedAccessException) { return null; }
        try
        {
            if (!mutex.WaitOne(timeoutMs)) { mutex.Dispose(); return null; }
        }
        catch (AbandonedMutexException)
        {
            // 前持有者中途崩溃退出；当前进程已接管，继续前必须先清理/闭门。
        }
        return new ProbeLock(mutex);
    }

    public void Dispose()
    {
        if (!_held) return;
        _held = false;
        _mutex.ReleaseMutex();
        _mutex.Dispose();
    }
}
