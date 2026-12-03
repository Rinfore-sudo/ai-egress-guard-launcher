using Aeg.Core.Mihomo;

namespace Aeg.Core.Clash;

public sealed class VergeClashHost : IClashHost
{
    private readonly IClashHost _runtime;
    public VergeClashHost(GuardConfig config) : this(new VergeRuntime(config)) { }
    internal VergeClashHost(IClashHost runtime) => _runtime = runtime;
    public HostSnapshot Inspect() => _runtime.Inspect();
    public HostResult WriteConfig(bool overwriteTampered) => _runtime.WriteConfig(overwriteTampered);
    public HostResult Restart(int readyTimeoutSec = 30, bool expectProtected = true) => _runtime.Restart(readyTimeoutSec, expectProtected);
    public HostResult FinalizeRuntime() => _runtime.FinalizeRuntime();
    public HostResult ReleaseForRecovery() => _runtime.ReleaseForRecovery();
    public bool RuntimeHealthy() => _runtime.RuntimeHealthy();
    public void SaveLastGood() => _runtime.SaveLastGood();
    public HostResult Rollback() => _runtime.Rollback();
    public HostResult RestartAndVerify() => _runtime.RestartAndVerify();
    public bool PersistMode(string mode) => _runtime.PersistMode(mode);
    public bool PersistSelection(params (string Group, string Now)[] selections) => _runtime.PersistSelection(selections);
}

internal sealed class VergeRuntime(GuardConfig config) : IClashHost
{
    private static HostResult Result(ClashManager.RestartResult result) => new(result.Ok, result.Ok ? "complete" : "verge", result.Detail);
    public HostSnapshot Inspect() => new("verge", ClashProvisioner.Inspect(config), System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(p => p.Port == config.Mihomo.ProtectedListener.Port), false, ClashProvisioner.ResolveScriptPath(config) ?? "");
    public HostResult WriteConfig(bool overwriteTampered)
    {
        var result = ClashProvisioner.WriteScript(config, overwriteTampered);
        return new(result.Ok, result.Ok ? "complete" : "write", result.Detail);
    }
    public HostResult Restart(int readyTimeoutSec = 30, bool expectProtected = true) => Result(ClashManager.Restart(config, readyTimeoutSec, expectProtected));
    public HostResult FinalizeRuntime() => Result(ClashManager.FinalizeRuntime(config));
    public bool RuntimeHealthy() => ScriptRecovery.RuntimeHealthy(config);
    public void SaveLastGood() => ScriptRecovery.SaveLastGood(config);
    public HostResult Rollback() => Result(ScriptRecovery.Rollback(config));
    public HostResult RestartAndVerify() => Result(ScriptRecovery.RestartAndVerify(config));
    public bool PersistMode(string mode) => ClashManager.PersistVergeMode(config, mode);
    public bool PersistSelection(params (string Group, string Now)[] selections) => ClashManager.PersistVergeSelection(config, selections);
}
