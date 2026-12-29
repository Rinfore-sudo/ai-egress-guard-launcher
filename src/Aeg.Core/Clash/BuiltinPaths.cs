namespace Aeg.Core.Clash;

public sealed class BuiltinPaths
{
    public const string CoreExeName = "aeg-netcore.exe";
    public const string LegacyCoreExeName = "aeg-mihomo.exe";
    private readonly string _core;
    private BuiltinPaths(string dataDir) => _core = Path.Combine(Path.GetFullPath(dataDir), "core");
    public static BuiltinPaths For(string dataDir) => new(dataDir);
    public string Exe => Path.Combine(_core, CoreExeName);
    public string LegacyExe => Path.Combine(_core, LegacyCoreExeName);
    public string Config => Path.Combine(_core, "config.yaml");
    public string Subscription => Path.Combine(_core, "subscription.yaml");
    public string EncryptedSubscription => Path.Combine(_core, "subscription.dat");
    public string LastGood => Path.Combine(_core, "last-good.yaml");
    public string State => Path.Combine(_core, "state.json");
    public string Transaction => Path.Combine(_core, "transaction.json");
}
