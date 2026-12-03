namespace Aeg.Core.Monitor;

public static class GuardStateText
{
    public static string For(GuardState state) => state switch
    {
        GuardState.Unarmed => "保护未开启",
        GuardState.Armed => "尚未检查",
        GuardState.Preflighting => "检查中…",
        GuardState.Blocked => "有问题需要处理",
        GuardState.Ready => "可以启动",
        GuardState.Launching => "启动中…",
        GuardState.Running => "运行中",
        GuardState.Degraded => "网络不通",
        GuardState.Quarantining => "隔离中…",
        GuardState.Quarantined => "已隔离",
        _ => state.ToString()
    };
}
