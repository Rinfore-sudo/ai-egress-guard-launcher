using Aeg.Core.Mihomo;

namespace Aeg.Core.Clash;

public sealed class BuiltinClashHost(GuardConfig config) : IClashHost
{
    private readonly Func<HostCommand, bool, HostReply>? _dispatch;
    internal BuiltinClashHost(GuardConfig config, Func<HostCommand, bool, HostReply> dispatch) : this(config) => _dispatch = dispatch;
    private HostResult Run(HostCommand command) => _dispatch is not null ? _dispatch(command, false).Result : CoreHost.HasLocalOwner(config)
        ? BuiltinHostChannel.Execute(command, config).Result : BuiltinHostChannel.Send(command, config.Path).Result;
    public HostSnapshot Inspect()
    {
        var paths = BuiltinPaths.For(AuditLog.UserDataDir());
        var identity = CoreHost.ReadIdentity(config);
        return new("builtin", BuiltinTransaction.InspectConfig(config), identity is not null, identity is not null, paths.Config);
    }
    public HostResult WriteConfig(bool overwriteTampered)
    {
        if (_dispatch is not null) return _dispatch(HostCommand.Apply, overwriteTampered).Result;
        // Explicit overwrite is an authorized command, never inferred from file state.
        if (CoreHost.HasLocalOwner(config)) return new BuiltinTransaction().Stage(config, overwriteTampered);
        return BuiltinHostChannel.Send(HostCommand.Apply, config.Path, overwriteTampered).Result;
    }
    public HostResult Restart(int readyTimeoutSec = 30, bool expectProtected = true) => Run(HostCommand.Restart);
    public HostResult FinalizeRuntime() => Run(HostCommand.Finalize);
    public HostResult ReleaseForRecovery() => Run(HostCommand.ReleaseForRecovery);
    public bool RuntimeHealthy() => CoreHost.Healthy(config, new CoreRuntime());
    public bool RuntimeHealthy(bool quarantineRelease) => CoreHost.Healthy(config, new CoreRuntime(), quarantineRelease: quarantineRelease);
    public void SaveLastGood()
    {
        if (!CoreHost.HasLocalOwner(config)) throw new InvalidOperationException("先打开启动器");
        new BuiltinTransaction().SaveLastGood(config);
    }
    public HostResult Rollback() => Run(HostCommand.Rollback);
    public HostResult RestartAndVerify() => Run(HostCommand.Restart);
    public bool PersistMode(string mode) => true;
    public bool PersistSelection(params (string Group, string Now)[] selections) => true;
}
