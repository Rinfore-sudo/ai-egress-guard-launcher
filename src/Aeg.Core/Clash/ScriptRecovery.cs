using Aeg.Core.Mihomo;

namespace Aeg.Core.Clash;

public static class ScriptRecovery
{
    public const string SafeGroup = "AEG-SAFE-MODE";
    public static string LastGoodPath => Path.Combine(AuditLog.UserDataDir(), "clash-backup", "last-good.js");
    public static bool Healthy(bool listener, bool protectedGroup, bool safeGroup) => listener && protectedGroup && !safeGroup;

    /// <summary>校验受保护监听器在 builtin 与 Verge（含 B8 规则路由）下是否符合预期（W54 P1-7）。</summary>
    public static bool ProtectedListenerMatches(GuardConfig config, RuntimeListener listener)
    {
        if (listener.Port != config.Mihomo.ProtectedListener.Port) return false;
        if (config.Clash.Mode == "builtin")
            return BuiltinConfig.ListenerTargets(config, listener, config.Mihomo.ProtectedGroup);
        if (Monitor.HostRoutePolicy.IsB8Active(config))
            return string.IsNullOrEmpty(listener.Proxy) && string.IsNullOrEmpty(listener.Rule);
        return listener.Proxy == config.Mihomo.ProtectedGroup;
    }

    public static bool RuntimeHealthy(GuardConfig config)
    {
        try
        {
            var listener = RuntimeListeners.TryLoad(config.Mihomo.RuntimeConfigPath)
                .Any(l => ProtectedListenerMatches(config, l));
            using var client = MihomoClient.FromConfig(config);
            return Healthy(listener, client.TryGetGroup(config.Mihomo.ProtectedGroup) is not null, client.TryGetGroup(SafeGroup) is not null);
        }
        catch { return false; }
    }

    public static void SaveLastGood(GuardConfig config)
    {
        var script = ClashProvisioner.ResolveScriptPath(config) ?? throw new IOException("找不到当前增强脚本");
        Directory.CreateDirectory(Path.GetDirectoryName(LastGoodPath)!);
        File.Copy(script, LastGoodPath, true);
    }

    public static ClashManager.RestartResult Rollback(GuardConfig config)
    {
        if (!File.Exists(LastGoodPath)) return new(false, "没有上一版，请把 clash-backup 里最近的备份交给维护者");
        var script = ClashProvisioner.ResolveScriptPath(config);
        if (script is null) return new(false, "找不到当前增强脚本，无法恢复");
        File.Copy(LastGoodPath, script, true);
        var result = ClashManager.Restart(config);
        return result.Ok && RuntimeHealthy(config) ? new(true, "新配置在 Clash Verge 中失败，已恢复上一版") : new(false, "恢复上一版后仍未就绪：" + result.Detail);
    }

    public static ClashManager.RestartResult RestartAndVerify(GuardConfig config)
    {
        var restart = ClashManager.Restart(config);
        if (restart.Ok && RuntimeHealthy(config)) { SaveLastGood(config); return restart; }
        var rollback = Rollback(config);
        return new(false, rollback.Detail);
    }
}
