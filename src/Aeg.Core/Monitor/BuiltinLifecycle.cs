namespace Aeg.Core.Monitor;

public static class BuiltinLifecycle
{
    internal static bool RejectOrStop(Func<bool> reject, Func<bool> stop)
    {
        try { if (reject()) return true; } catch { }
        try { return stop(); } catch { return false; }
    }

    public static bool Quit(Func<bool> stopCore, Func<bool> stopTests, Action releaseHost, Action stopObservers)
    {
        try
        {
            if (!stopCore() || !stopTests()) return false;
            releaseHost();
            stopObservers();
            return true;
        }
        catch { return false; }
    }
}
