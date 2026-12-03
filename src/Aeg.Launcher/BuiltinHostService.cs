using Aeg.Core;
using Aeg.Core.Clash;

namespace Aeg.Launcher;

internal static class BuiltinHostService
{
    public static IDisposable Start(GuardConfig config) => Start(config, out _);

    public static IDisposable Start(GuardConfig config, out HostResult startResult)
    {
        var service = BuiltinHostChannel.Serve(config);
        startResult = CoreHost.EnsureStarted(config);
        return service;
    }
}
