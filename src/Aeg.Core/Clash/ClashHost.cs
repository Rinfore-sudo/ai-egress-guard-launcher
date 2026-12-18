using Aeg.Core.Mihomo;

namespace Aeg.Core.Clash;

public sealed record HostResult(bool Ok, string Code, string Detail)
{
    public static HostResult Success(string code = "complete", string? detail = null) => new(true, code, detail ?? "操作完成");
    public static HostResult Failure(string code, string? detail = null) => new(false, code, detail ?? DescribeFailure(code));

    /// <summary>将内核宿主步骤码转为可读中文说明，避免失败原因被吞成黑盒。</summary>
    public static string DescribeFailure(string code) => code switch
    {
        "dns-candidates-exhausted" => "本机 DNS 端口 53 被其他程序占用（常见于其他代理软件或加速器），请先关闭它们的 DNS/TUN 功能后再重试 [dns-candidates-exhausted]",
        "foreign-pipe" => "检测到其他程序占用了保护通信管道，请关闭冲突程序或重启电脑后重试 [foreign-pipe]",
        "core-hash" => "自带内核文件校验未通过，请点「一键修复」或重新安装以恢复内核 [core-hash]",
        "validate" => "线路配置校验未通过，请重新更新订阅或更换线路来源 [validate]",
        "egress-unknown" => "固定线路当前连不上或出口暂不可确认，已保持 Claude 断网（安全）[egress-unknown]",
        "egress-denied" => "固定线路的出口地区或运营商与设定不符，已保持 Claude 断网（安全）[egress-denied]",
        "job-adoption" or "unowned-process" => "上次运行的自带内核未能接管，已尝试清理，请再点一次「一键修复」[" + code + "]",
        "confirm-overwrite" => "检测到自带内核配置被外部改动，需要确认覆盖 [confirm-overwrite]",
        "apply-rolled-back" => "启动自带内核或核验线路失败，已回滚并保持 Claude 断网 [apply-rolled-back]",
        "rollback-failed" or "recovery" => "恢复上一次自带内核配置失败，已保持 Claude 断网 [" + code + "]",
        "protection-incomplete" => "系统保护规则尚未完成，已保持 Claude 断网，请点「一键修复」 [protection-incomplete]",
        "lock" => "另一个保护操作正在进行中，请稍后再试 [lock]",
        _ => $"操作失败，原保护策略保持拒绝（原因码：{code}）"
    };
}
public sealed record HostSnapshot(string Mode, ScriptState ConfigState, bool Running, bool IdentityTrusted, string ConfigPath);
public interface IClashHost
{
    HostSnapshot Inspect();
    HostResult WriteConfig(bool overwriteTampered);
    HostResult Restart(int readyTimeoutSec = 30, bool expectProtected = true);
    HostResult FinalizeRuntime();
    HostResult ReleaseForRecovery() => FinalizeRuntime();
    bool RuntimeHealthy();
    bool RuntimeHealthy(bool quarantineRelease) => RuntimeHealthy();
    void SaveLastGood();
    HostResult Rollback();
    HostResult RestartAndVerify();
    bool PersistMode(string mode);
    bool PersistSelection(params (string Group, string Now)[] selections);
}
public static class ClashHost
{
    public static bool EnforceQuarantine(GuardConfig config)
    {
        if (config.Clash.Mode != "builtin") return false;
        return Monitor.BuiltinLifecycle.RejectOrStop(() =>
        {
            using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
            if (held is null) return false;
            CoreHost.SetQuarantined(config, true);
            using var client = MihomoClient.FromConfig(config);
            return client.SelectProxy(config.Mihomo.ProtectedGroup, config.Mihomo.RejectName)
                && client.GetGroupNow(config.Mihomo.ProtectedGroup) == config.Mihomo.RejectName;
        }, () => CoreHost.HasLocalOwner(config) ? CoreHost.Stop(config).Ok
            : BuiltinHostChannel.Send(HostCommand.Stop, config.Path).Result.Ok);
    }

    public static void SetQuarantined(GuardConfig config, bool value)
    {
        if (config.Clash.Mode == "builtin") CoreHost.SetQuarantined(config, value);
        // W43 B8: Verge mode keeps its own marker so a Verge restart does not re-pin an isolated Claude.
        else if (config.Clash.Mode == "verge") ClashManager.SetVergeQuarantined(value);
    }

    /// <summary>Isolation recorded on disk for the configured mode (builtin state file or Verge marker).</summary>
    public static bool IsQuarantined(GuardConfig config) => config.Clash.Mode switch
    {
        "builtin" => CoreHost.IsQuarantined(),
        "verge" => ClashManager.IsVergeQuarantined(),
        _ => false
    };
    public static IClashHost For(GuardConfig config) => config.Clash.Mode switch
    {
        "verge" => new VergeClashHost(config),
        "builtin" => new BuiltinClashHost(config),
        _ => throw new InvalidOperationException("不支持的内核模式")
    };
}
