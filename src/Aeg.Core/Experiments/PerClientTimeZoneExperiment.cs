using System.Diagnostics;

namespace Aeg.Core.Experiments;

/// <summary>
/// V3-E2：按客户端独立时区（不改 Windows 系统全局时区）的能力探测实验。
/// 依次评估 firefox-esr / claude-desktop / claude-code 是否能稳定使用独立 TZ 而不依赖本机全局时钟。
/// </summary>
public static class PerClientTimeZoneExperiment
{
    public const string SampleIanaZone = "America/New_York";

    public static readonly (string Id, string Title)[] TargetClients =
    {
        ("firefox-esr", "专用 Firefox ESR 浏览器（浏览器内指纹/TZ 隔离）"),
        ("claude-desktop", "Claude Desktop（Electron 独立 TZ 环境变量验证）"),
        ("claude-code", "Claude Code CLI（Node.js TZ 环境变量验证）")
    };

    public static PerClientTimeZoneReport Run(
        Func<string, (bool Supported, bool Isolated, string Detail)>? probe = null)
    {
        var now = DateTimeOffset.UtcNow;
        var beforeLocal = TimeZoneInfo.Local.Id;
        var list = new List<ClientTimeZoneCapability>();

        foreach (var (id, title) in TargetClients)
        {
            if (probe is not null)
            {
                var (sup, iso, detail) = probe(id);
                list.Add(new ClientTimeZoneCapability(id, title, sup, iso, detail));
                continue;
            }

            list.Add(ProbeClient(id, title, beforeLocal));
        }

        var passed = list.Count == TargetClients.Length && list.All(c => c.Supported && c.Isolated);
        return new PerClientTimeZoneReport(passed, now, list);
    }

    private static ClientTimeZoneCapability ProbeClient(string clientId, string title, string hostLocalTz)
    {
        return clientId switch
        {
            "claude-code" => ProbeNodeTz(clientId, title, hostLocalTz),
            "firefox-esr" => new ClientTimeZoneCapability(
                clientId,
                title,
                Supported: false,
                Isolated: TimeZoneInfo.Local.Id == hostLocalTz,
                Detail: "Firefox ESR 在 Windows 下默认读取系统 Win32 时区，仅 TZ 环境变量不足以覆盖全 JS/Web API，需配合专用扩展或系统时区同步"),
            "claude-desktop" => new ClientTimeZoneCapability(
                clientId,
                title,
                Supported: false,
                Isolated: TimeZoneInfo.Local.Id == hostLocalTz,
                Detail: "Electron 渲染/主进程在 Windows 上混用 ICU 与 Win32 API，单纯注入 TZ=IANA 存在子进程漂移风险，暂不替代系统时区方案"),
            _ => new ClientTimeZoneCapability(clientId, title, false, false, "未知客户端")
        };
    }

    private static ClientTimeZoneCapability ProbeNodeTz(string clientId, string title, string hostLocalTz)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "node",
                Arguments = "-e \"console.log(Intl.DateTimeFormat().resolvedOptions().timeZone)\"",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.Environment["TZ"] = SampleIanaZone;
            using var proc = Process.Start(psi);
            if (proc is null)
                return new ClientTimeZoneCapability(clientId, title, false, true, "无法启动 node 验证 TZ 隔离");
            var output = proc.StandardOutput.ReadToEnd().Trim();
            proc.WaitForExit(3000);
            var afterLocal = TimeZoneInfo.Local.Id;
            var isolated = string.Equals(hostLocalTz, afterLocal, StringComparison.Ordinal);
            var ok = proc.ExitCode == 0 && output.Equals(SampleIanaZone, StringComparison.OrdinalIgnoreCase);
            return new ClientTimeZoneCapability(
                clientId,
                title,
                Supported: ok,
                Isolated: isolated,
                Detail: ok
                    ? $"Node.js 响应 TZ={SampleIanaZone} -> {output}（系统全局时区保持 {afterLocal}）"
                    : $"Node.js TZ 验证失败（exit={proc.ExitCode}，out={output}）");
        }
        catch (Exception ex)
        {
            return new ClientTimeZoneCapability(clientId, title, false, true, "未检测到可用的 node 运行时：" + ex.Message);
        }
    }
}
