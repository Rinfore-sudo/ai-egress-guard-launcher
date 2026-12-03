using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Win;

namespace Aeg.Core.Install;

public sealed record HelpFactsSnapshot(
    string FirewallRuleCount,
    string NrptRuleCount,
    DateTime CheckedAt,
    IReadOnlyDictionary<int, bool>? ListeningPorts = null,
    string? Port53Conflict = null,
    string? VergeSummary = null)
{
    public static HelpFactsSnapshot FromFacts(System.Text.Json.JsonElement root, DateTime checkedAt) => new(
        root.TryGetProperty("aegRuleCount", out var count) && count.TryGetInt32(out var n) ? n.ToString() : "读取失败",
        root.TryGetProperty("nrptRules", out var rules) && rules.ValueKind == System.Text.Json.JsonValueKind.Array
            ? rules.EnumerateArray().Count(r => WindowsFacts.Str(r, "comment").Contains("AEG", StringComparison.OrdinalIgnoreCase)).ToString() : "读取失败", checkedAt);

    /// <summary>在检查完成后一次性捕获规则计数、关键端口、53 端口冲突与 Clash Verge 状态快照，供随时秒级复制求助信息。</summary>
    public static HelpFactsSnapshot Capture(System.Text.Json.JsonElement root, DateTime checkedAt, GuardConfig? config = null)
    {
        var baseSnap = FromFacts(root, checkedAt);
        IReadOnlyDictionary<int, bool>? listeningPorts = null;
        try
        {
            var active = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Select(x => x.Port).ToHashSet();
            listeningPorts = new Dictionary<int, bool>
            {
                [7901] = active.Contains(7901),
                [7902] = active.Contains(7902),
                [7903] = active.Contains(7903)
            };
        }
        catch { }

        string? port53 = null;
        try
        {
            var trusted = config?.Clash.Mode == "builtin" ? Clash.CoreHost.ReadIdentity(config) : null;
            port53 = Clash.BuiltinDns.DescribePort53SummaryForHelp(trustedIdentity: trusted);
        }
        catch { }

        string? verge = null;
        try
        {
            var (vp, vv) = EnvironmentDiscovery.DetectVergeInstall();
            verge = vp is null ? "未安装" : "已安装 " + vv;
        }
        catch { }

        return baseSnap with { ListeningPorts = listeningPorts, Port53Conflict = port53, VergeSummary = verge };
    }
}

public static class HelpInfo
{
    public static string Build(GuardConfig? config, IReadOnlyList<CompletionStep>? lastCompletion, PreflightOutcome? lastPreflight, string? webView2Version = null, HelpFactsSnapshot? snapshot = null, Func<System.Text.Json.JsonDocument>? collectFacts = null,
        Accounts.AccountStore? accountStore = null, bool allowLiveFacts = true, IEnumerable<string>? sensitiveNames = null)
    {
        var b = new StringBuilder();
        void Add(string name, object? value) => b.AppendLine($"{name}: {value ?? "未检测到"}");
        var version = Assembly.GetEntryAssembly()?.GetName().Version ?? typeof(HelpInfo).Assembly.GetName().Version;
        var checkedAt = snapshot is { CheckedAt: var dt } && dt != default ? dt : (DateTime?)null;
        var versionLine = $"程序版本: {version?.ToString(3)}{Environment.NewLine}";
        Add("Windows 版本", Environment.OSVersion.Version);
        Add("系统描述", RuntimeInformation.OSDescription);
        Add("64 位", Environment.Is64BitOperatingSystem ? "是" : "否");
        Add("模式", config?.Clash.Mode is "builtin" or "verge" ? config.Clash.Mode : "未检测到");
        try
        {
            var accounts = accountStore ?? new Accounts.AccountStore();
            if (accounts.Enabled)
            {
                var catalog = accounts.Catalog().Accounts;
                Add("多账号", $"已启用，{catalog.Count} 个账号");
                b.AppendLine(Accounts.AccountIdentities.HelpStates(catalog));
            }
        }
        catch { }
        Add("setupStage", config?.SetupStage is null ? "已完成" : config.SetupStage is "bootstrap" or "nodes-selected" or "complete" ? config.SetupStage : "未检测到");
        Add("protectionIncomplete", config?.ProtectionIncomplete);
        Add("builtinScopeAccepted", config?.BuiltinScopeAccepted);
        try
        {
            var resolved = snapshot;
            if (resolved is null)
            {
                if (allowLiveFacts || collectFacts is not null)
                {
                    using var facts = collectFacts is null ? WindowsFacts.Collect() : collectFacts();
                    resolved = HelpFactsSnapshot.FromFacts(facts.RootElement, DateTime.Now);
                }
                else
                {
                    resolved = new("尚未检查", "尚未检查", default);
                }
            }
            Add("防火墙规则条数", resolved.FirewallRuleCount);
            Add("AEG NRPT 规则条数", resolved.NrptRuleCount);
        }
        catch { Add("防火墙规则条数", "读取失败"); Add("AEG NRPT 规则条数", "读取失败"); }
        try
        {
            if (snapshot?.ListeningPorts is { } cachedPorts)
            {
                foreach (var port in new[] { 7901, 7902, 7903 })
                    Add($"端口 {port} 监听", cachedPorts.TryGetValue(port, out var on) && on ? "是" : "否");
            }
            else if (allowLiveFacts)
            {
                var ports = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Select(x => x.Port).ToHashSet();
                foreach (var port in new[] { 7901, 7902, 7903 }) Add($"端口 {port} 监听", ports.Contains(port) ? "是" : "否");
            }
            else
            {
                foreach (var port in new[] { 7901, 7902, 7903 }) Add($"端口 {port} 监听", "尚未检查");
            }
        }
        catch { foreach (var port in new[] { 7901, 7902, 7903 }) Add($"端口 {port} 监听", "读取失败"); }
        try
        {
            var conflict = snapshot?.Port53Conflict;
            if (conflict is null && allowLiveFacts)
            {
                var trusted = config?.Clash.Mode == "builtin" ? Clash.CoreHost.ReadIdentity(config) : null;
                conflict = Clash.BuiltinDns.DescribePort53SummaryForHelp(trustedIdentity: trusted);
            }
            Add("端口 53 冲突", conflict ?? "尚未检查");
        }
        catch { Add("端口 53 冲突", "读取失败"); }
        if (config?.Clash.Mode == "builtin")
        {
            try { Add("待恢复事务", File.Exists(Clash.BuiltinPaths.For(AuditLog.UserDataDir()).Transaction) ? "存在" : "无"); }
            catch { Add("待恢复事务", "读取失败"); }
            try { Add("最近内核启动失败", Clash.CoreHost.LastStartFailure is { } fail ? $"{fail.Code} - {fail.Detail}" : "无"); }
            catch { Add("最近内核启动失败", "读取失败"); }
        }
        try { Add("专用浏览器", BrowserManager.IsInstalled ? "已安装 " + BrowserManager.GetVersion() : "未安装"); } catch { Add("专用浏览器", "读取失败"); }
        Add("WebView2 版本", webView2Version);
        try
        {
            var vergeSummary = snapshot?.VergeSummary;
            if (vergeSummary is null && allowLiveFacts)
            {
                var (vp, vv) = EnvironmentDiscovery.DetectVergeInstall();
                vergeSummary = vp is null ? "未安装" : "已安装 " + vv;
            }
            Add("Clash Verge", vergeSummary ?? "尚未检查");
        }
        catch { Add("Clash Verge", "读取失败"); }
        if (lastCompletion is not null) foreach (var step in lastCompletion) b.AppendLine($"[{step.Status}] {step.Name}");
        if (lastPreflight is not null) foreach (var item in lastPreflight.Results) b.AppendLine($"{item.Id} {item.Status}");
        return versionLine + (checkedAt is null ? "" : $"检查时间: {checkedAt:yyyy-MM-dd HH:mm:ss}{Environment.NewLine}") + Scrub(b.ToString(), sensitiveNames);
    }

    private static readonly HashSet<string> NonSensitiveBuiltins = new(StringComparer.OrdinalIgnoreCase)
    {
        "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL", "DNS",
        "auto", "rule", "fixed", "list", "builtin", "verge", "ok", "fail", "pass", "warn", "info"
    };

    public static string Scrub(string text) => Scrub(text, null);

    /// <summary>对文本执行敏感信息脱敏：环境变量路径、用户/主机名、URL、可选节点/代理名称、公网 IP 以及长十六进制/Base64 凭据。</summary>
    public static string Scrub(string text, IEnumerable<string>? sensitiveNames)
    {
        foreach (var (value, replacement) in new[] {
            (Environment.GetEnvironmentVariable("LOCALAPPDATA"), "<localappdata>"),
            (Environment.GetEnvironmentVariable("APPDATA"), "<appdata>"),
            (Environment.GetEnvironmentVariable("USERPROFILE"), "<profile>"),
            (Environment.UserName, "<user>"), (Environment.MachineName, "<pc>") })
            if (!string.IsNullOrEmpty(value)) text = text.Replace(value, replacement, StringComparison.OrdinalIgnoreCase);
        text = Regex.Replace(text, @"https?://[^\s<>\""']+", "<url>", RegexOptions.IgnoreCase);
        if (sensitiveNames is not null)
        {
            foreach (var name in sensitiveNames
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .Select(n => n.Trim())
                .Where(n => n.Length >= 2 && !NonSensitiveBuiltins.Contains(n))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(n => n.Length))
            {
                // 纯 ASCII 短词（<= 4 字符）仅按边界替换，避免误伤 JSON 字段值中的 status/true/PF-01 等正常英文词或编号。
                var isShortAscii = name.Length <= 4 && name.All(char.IsAscii);
                if (isShortAscii)
                    text = Regex.Replace(text, $@"(?<![A-Za-z0-9_-]){Regex.Escape(name)}(?![A-Za-z0-9_-])", "<node>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
                else
                    text = text.Replace(name, "<node>", StringComparison.OrdinalIgnoreCase);
            }
        }
        text = ScrubIps(text);
        text = Regex.Replace(text, @"(?<![A-Za-z0-9])[0-9a-f]{32,}(?![A-Za-z0-9])", "<hex>", RegexOptions.IgnoreCase);
        return Regex.Replace(text, @"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/])", "<base64>");
    }

    private static readonly Regex Ipv6Candidate = new(@"(?<![0-9A-Za-z:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:\.\d{1,3}){0,3}(?:%[0-9A-Za-z]+)?(?![0-9A-Za-z:])", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex Ipv4Literal = new(@"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\w|\.\d)", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>
    /// Masks every IPv4 and IPv6 literal as "&lt;ip&gt;" except the loopback addresses 127.0.0.1 and ::1
    /// (W43 D7: shared by the help text and the status report). An IPv6 candidate is masked only if
    /// it really parses as one, so clock times such as 22:00:00 are left alone; an IPv4 literal at the
    /// end of a sentence ("… 198.51.100.7.") is still masked.
    /// </summary>
    public static string ScrubIps(string text)
    {
        text = Ipv6Candidate.Replace(text, m =>
        {
            var value = m.Value.TrimEnd('.');
            if (!value.Contains("::", StringComparison.Ordinal) && value.Count(c => c == ':') < 7 && !value.Contains('.')) return m.Value;
            if (!System.Net.IPAddress.TryParse(value, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return m.Value;
            return (ip.Equals(System.Net.IPAddress.IPv6Loopback) ? value : "<ip>") + m.Value[value.Length..];
        });
        return Ipv4Literal.Replace(text, m => m.Value == "127.0.0.1" ? m.Value : "<ip>");
    }
}
