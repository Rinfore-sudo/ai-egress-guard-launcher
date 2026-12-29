using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;

namespace Aeg.Core.Install;

public sealed record BootstrapRuntime(IReadOnlyList<RuntimeListener> Listeners, bool Protected, bool SafeMode, GroupSnapshot? Pinned, string? ProbeNow);
public sealed record BootstrapResult(bool Ok, string Detail);

public interface IBootstrapRuntime
{
    bool Restart(bool protectedConfig);
    BootstrapRuntime Read();
    bool CanReachExternal();
    IDisposable Maintenance();
}

public sealed class RealBootstrapRuntime(GuardConfig config) : IBootstrapRuntime
{
    public bool Restart(bool protectedConfig) => ClashHost.For(config).Restart(expectProtected: protectedConfig).Ok;
    public IDisposable Maintenance() => MaintenanceWindow.Begin("bootstrap", 120);
    public BootstrapRuntime Read()
    {
        using var client = MihomoClient.FromConfig(config);
        return new(RuntimeListeners.TryLoad(config.Mihomo.RuntimeConfigPath), client.TryGetGroup(ClashProvisioner.ProtectedGroupName) is not null,
            client.TryGetGroup(ScriptRecovery.SafeGroup) is not null, client.TryGetGroup(ClashProvisioner.PinnedGroupName), client.GetGroupNow(ClashProvisioner.ProbeGroupName));
    }
    public bool CanReachExternal()
    {
        try
        {
            using var handler = new HttpClientHandler { Proxy = new WebProxy("http://127.0.0.1:7901"), UseProxy = true };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };
            using var response = client.GetAsync("http://example.com/").GetAwaiter().GetResult();
            return response.StatusCode != HttpStatusCode.BadGateway;
        }
        catch { return false; }
    }
}

public static class Bootstrap
{
    public const string Placeholder = "AEG-BOOTSTRAP-PLACEHOLDER";
    private static readonly string[] DefaultProbeEndpoints =
    {
        "https://api.ip.sb/ip",
        "https://api.ipify.org",
        "https://icanhazip.com"
    };

    public static GuardConfig CreateBuiltinDraft(string configPath)
    {
        var config = new GuardConfig { SetupStage = "bootstrap", Path = configPath, BrowserPrivateMode = false };
        config.Clash.Mode = "builtin";
        config.Mihomo.ControllerPipe = GuardConfig.NewBuiltinPipeName();
        config.Mihomo.Secret = GuardConfig.NewBuiltinSecret();
        config.Mihomo.RuntimeConfigPath = BuiltinPaths.For(AuditLog.UserDataDir()).Config;
        config.Mihomo.ProtectedGroup = ClashProvisioner.ProtectedGroupName;
        config.Mihomo.PinnedEgress = Placeholder;
        config.Mihomo.ProtectedListener = new() { Name = "aeg-protected-in", Port = 7901 };
        config.Egress.ProbeEndpoints.AddRange(DefaultProbeEndpoints);
        config.ProtectedApps.Add(new() { Id = "desktop", Kind = "claude-desktop" });
        config.ProtectedApps.Add(new() { Id = "code", Kind = "claude-code" });
        return config;
    }

    public static GuardConfig CreateDraft(string vergeExe, string vergeDir, string scriptPath, string configPath)
    {
        var config = new GuardConfig { SetupStage = "bootstrap", Path = configPath, BrowserPrivateMode = false };
        config.Clash.VergeExe = vergeExe; config.Clash.VergeDir = vergeDir; config.Clash.ScriptFile = scriptPath;
        config.Clash.MihomoExe = Path.Combine(Path.GetDirectoryName(vergeExe)!, "verge-mihomo.exe");
        config.Mihomo.ControllerPipe = "verge-mihomo";
        config.Mihomo.RuntimeConfigPath = Path.Combine(vergeDir, "clash-verge.yaml");
        config.Mihomo.ProtectedGroup = ClashProvisioner.ProtectedGroupName;
        config.Mihomo.PinnedEgress = Placeholder;
        config.Mihomo.ProtectedListener = new() { Name = "aeg-protected-in", Port = 7901 };
        config.Egress.ProbeEndpoints.AddRange(DefaultProbeEndpoints);
        config.ProtectedApps.Add(new() { Id = "desktop", Kind = "claude-desktop" });
        config.ProtectedApps.Add(new() { Id = "code", Kind = "claude-code" });
        return config;
    }

    public static string? ValidateRuntime(BootstrapRuntime runtime, bool externalReachable)
    {
        foreach (var (name, port) in new[] { ("aeg-protected-in", 7901), ("aeg-probe-in", 7902), ("aeg-tools-in", 7903) })
            if (!runtime.Listeners.Any(l => l.Name == name && l.Port == port && l.Listen == "127.0.0.1" && (port != 7901 || l.Proxy == ClashProvisioner.ProtectedGroupName) && (port != 7902 || l.Proxy == ClashProvisioner.ProbeGroupName))) return "监听器验证失败";
        if (!runtime.Protected || runtime.SafeMode) return "保护组验证失败";
        if (runtime.Pinned is null || runtime.Pinned.Members.Count != 1 || runtime.Pinned.Members[0] != "REJECT" || runtime.Pinned.Now != "REJECT") return "固定出口组未处于拒绝状态";
        if (externalReachable) return "保护端口未拒绝外网访问";
        if (runtime.ProbeNow != "REJECT") return "探测通道未关闭";
        return null;
    }

    public static BootstrapResult Run(GuardConfig config, string uid, string dataDir, IBootstrapRuntime runtime, Action<string>? progress = null)
    {
        if (config.Clash.Mode == "builtin")
        {
            var applied = ClashHost.For(config).RestartAndVerify();
            return new(applied.Ok, applied.Detail);
        }
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) return new(false, "其他操作正在进行");
        var script = config.Clash.ScriptFile!;
        var manifestPath = Path.Combine(dataDir, "install-manifest.json");
        var backup = Path.Combine(dataDir, "clash-backup", "bootstrap-original-" + Guid.NewGuid().ToString("N") + ".js");
        var changed = false;
        using var maintenance = runtime.Maintenance();
        try
        {
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (dataDir.Equals(Path.Combine(local, "AiEgressGuard"), StringComparison.OrdinalIgnoreCase) &&
                (File.Exists(Path.Combine(local, "AiEgressGuard", "p0", "guard.config.json")) ||
                 (File.Exists(config.Path) && GuardConfig.Load(config.Path).SetupStage != "bootstrap")))
                throw new IOException("已存在正式配置，不能重新引导");
            var profilesPath = Path.Combine(config.Clash.VergeDir!, "profiles.yaml");
            var profiles = SubscriptionImport.ParseProfiles(File.ReadAllText(profilesPath));
            var active = profiles.Remote.FirstOrDefault(p => p.Uid == uid && profiles.Current == uid);
            if (active?.Script is null || !Path.GetFullPath(script).Equals(Path.GetFullPath(Path.Combine(config.Clash.VergeDir!, "profiles", active.Script + ".js")), StringComparison.OrdinalIgnoreCase))
                throw new IOException("订阅已变更或缺少脚本绑定，请重新选择订阅");
            config.Mihomo.PinnedEgress = Placeholder;
            config.Mihomo.CandidateEgress.Clear();
            if (!File.Exists(script)) throw new IOException("找不到订阅脚本");
            var original = File.ReadAllBytes(script);
            var vergeDir = config.Clash.VergeDir!;
            string Read(string filename) { var p = Path.Combine(vergeDir, filename); return File.Exists(p) ? File.ReadAllText(p) : ""; }
            var settings = Read("verge.yaml"); var core = Read("config.yaml");
            string? Value(string text, string key) { var m = Regex.Match(text, @"(?m)^" + Regex.Escape(key) + @"\s*:\s*([^\s#]+)"); return m.Success ? m.Groups[1].Value.Trim('\'', '"') : null; }
            bool? Bool(string key) => bool.TryParse(Value(settings, key), out var b) ? b : null;
            var selected = ReadSelections(Read("profiles.yaml"), uid);
            Directory.CreateDirectory(Path.GetDirectoryName(backup)!);
            var manifest = new InstallManifest("pending", uid, script, backup, Convert.ToHexString(SHA256.HashData(original)), Value(core, "mode"), Bool("enable_system_proxy"), Bool("enable_tun_mode"), selected);
            InstallManifestStore.WritePending(manifestPath, manifest); progress?.Invoke("已记录安装清单");
            File.WriteAllBytes(backup, original); progress?.Invoke("已备份原脚本");
            changed = true; File.WriteAllText(script, ClashProvisioner.BuildScript(config), new UTF8Encoding(false)); progress?.Invoke("已写入保护脚本");
            if (!runtime.Restart(true)) throw new IOException("重启 Clash 失败");
            progress?.Invoke("Clash 已重启，正在验证");
            var failure = ValidateRuntime(runtime.Read(), runtime.CanReachExternal());
            if (failure is not null) throw new IOException(failure);
            File.Copy(script, Path.Combine(dataDir, "clash-backup", "bootstrap-good.js"), true);
            config.Validate();
            Directory.CreateDirectory(Path.GetDirectoryName(config.Path)!);
            var tmp = config.Path + ".tmp"; File.WriteAllText(tmp, JsonSerializer.Serialize(config, GuardConfig.JsonOptions), new UTF8Encoding(false)); File.Move(tmp, config.Path, true);
            InstallManifestStore.Commit(manifestPath); progress?.Invoke("验证通过");
            return new(true, "保护结构已写入并验证");
        }
        catch (Exception ex)
        {
            var reason = ex is IOException ? ex.Message : "引导失败（" + ex.GetType().Name + "）";
            if (changed)
            {
                try { File.Copy(backup, script, true); if (!runtime.Restart(false)) reason += "；恢复后重启失败"; }
                catch { reason += "；恢复原脚本失败"; }
            }
            try { if (File.Exists(manifestPath)) InstallManifestStore.Fail(manifestPath, reason); } catch { reason += "；无法更新安装清单"; }
            progress?.Invoke(reason); return new(false, reason);
        }
    }

    public static Dictionary<string, string> ReadSelections(string yaml, string uid)
    {
        var result = new Dictionary<string, string>();
        var item = Regex.Match(yaml, @"(?ms)^-\s*uid:\s*['\"" ]?" + Regex.Escape(uid) + @"['\"" ]?\s*\r?\n(?:(?:[ \t]+.*|\s*)\r?\n)*");
        if (!item.Success) return result;
        foreach (Match m in Regex.Matches(item.Value, @"(?m)^\s*-\s*name:\s*([^\r\n]+)\r?\n\s*now:\s*([^\r\n]+)"))
        {
            var name = m.Groups[1].Value.Trim().Trim('\'', '"');
            if (!name.StartsWith("AEG-", StringComparison.Ordinal)) result[name] = m.Groups[2].Value.Trim().Trim('\'', '"');
        }
        return result;
    }
}
