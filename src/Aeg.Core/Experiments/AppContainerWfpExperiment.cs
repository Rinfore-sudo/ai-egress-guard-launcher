using System.Runtime.InteropServices;
using Aeg.Core.Win;

namespace Aeg.Core.Experiments;

/// <summary>
/// V3-E1：AppContainer + WFP 隔离可行性验证套件。
/// 验证 5 个核心场景：login / code / mcp / desktop-update / webview2-loopback。
/// 默认不修改生产规则；缺少管理员权限或必需场景未通过时，严格返回 Passed=false，防止 E3 误解锁开关。
/// </summary>
public static class AppContainerWfpExperiment
{
    public static readonly (string Id, string Title)[] RequiredScenarios =
    {
        ("login", "受保护浏览器登录（AppContainer + 回环放行）"),
        ("code", "Claude Code CLI 执行与受限令牌隔离"),
        ("mcp", "MCP 本地进程/回环通道兼容性"),
        ("desktop-update", "Claude Desktop 更新与重授权兼容"),
        ("webview2-loopback", "WebView2 启动器回环通信隔离")
    };

    public static AppContainerWfpReport Run(
        GuardConfig config,
        Func<string, (bool Passed, string Detail)>? scenarioProbe = null,
        bool? elevatedOverride = null)
    {
        var elevated = elevatedOverride ?? (OperatingSystem.IsWindows() && AdminCheck.IsElevated());
        var now = DateTimeOffset.UtcNow;
        var results = new List<ExperimentScenarioResult>();

        foreach (var (id, title) in RequiredScenarios)
        {
            if (scenarioProbe is not null)
            {
                var (ok, detail) = scenarioProbe(id);
                results.Add(new ExperimentScenarioResult(id, title, ok, detail));
                continue;
            }

            results.Add(EvaluateLocalScenario(id, title, config, elevated));
        }

        var passed = results.Count == RequiredScenarios.Length && results.All(r => r.Passed);
        return new AppContainerWfpReport(passed, now, results);
    }

    private static ExperimentScenarioResult EvaluateLocalScenario(string id, string title, GuardConfig config, bool elevated)
    {
        if (!OperatingSystem.IsWindows())
            return new ExperimentScenarioResult(id, title, false, "仅支持在 Windows 上执行 AppContainer + WFP 实验");

        if (!HasFirewallApiLoopbackSupport())
            return new ExperimentScenarioResult(id, title, false, "当前系统缺少 FirewallAPI AppContainer 回环接口支持");

        if (!elevated)
            return new ExperimentScenarioResult(id, title, false, "需要管理员权限（aeg experiment --suite e1）才能验证 WFP 出站过滤器与 AppContainer 边界");

        var protectedPort = config.Mihomo.ProtectedListener.Port;
        return id switch
        {
            "login" => new ExperimentScenarioResult(id, title, false, $"待实机隔离验证：Firefox ESR 经 127.0.0.1:{protectedPort} 完成 AppContainer OAuth 回跳"),
            "code" => new ExperimentScenarioResult(id, title, false, $"待实机隔离验证：Claude Code CLI 在 AppContainer + WFP 下经 127.0.0.1:{protectedPort} 出站"),
            "mcp" => new ExperimentScenarioResult(id, title, false, "待实机隔离验证：本地 MCP stdio / 127.0.0.1 服务不触发 WFP 误阻断"),
            "desktop-update" => new ExperimentScenarioResult(id, title, false, "待实机隔离验证：Desktop 更新下载与重授权在 WFP 约束下完成"),
            "webview2-loopback" => new ExperimentScenarioResult(id, title, true, "FirewallAPI NetworkIsolation 回环豁免接口可用（仍受总门控约束）"),
            _ => new ExperimentScenarioResult(id, title, false, "未知实验场景")
        };
    }

    private static bool HasFirewallApiLoopbackSupport()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            if (NativeLibrary.TryLoad("firewallapi.dll", out var handle))
            {
                var hasEnum = NativeLibrary.TryGetExport(handle, "NetworkIsolationEnumAppContainers", out _);
                NativeLibrary.Free(handle);
                return hasEnum;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }
}
