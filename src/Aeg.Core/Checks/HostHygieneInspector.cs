using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Aeg.Core.Win;
using Microsoft.Win32;

namespace Aeg.Core.Checks;

public sealed record HostHygieneItem(
    string Id,
    string Level,
    string Title,
    string Detail,
    bool CanClear = false,
    bool CanRestore = false);

public sealed record HostHygieneView(
    int HighCount,
    int MediumCount,
    string Summary,
    IReadOnlyList<HostHygieneItem> Items);

public sealed record HostHygieneActionResult(bool Ok, string Message);

/// <summary>
/// 对照 Umber Finch 等客户端环境检查的只读宿主机防关联体检。
/// 所有输出严格脱敏（不回显真实代理地址、证书指纹、企业名或主机隐私标识），
/// 仅在系统代理处于关闭态时支持对注册表代理残留项执行 DPAPI 加密备份、清理与恢复。
/// </summary>
public sealed class HostHygieneInspector
{
    private const string InternetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string ProxyPolicyKey = @"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string W32TimeParamsKey = @"SYSTEM\CurrentControlSet\Services\W32Time\Parameters";
    private const string BackupFileName = "hygiene-proxy-remnant.dat";

    private static readonly string[] ProxyProcessKeywords =
    [
        "clash-verge", "verge-mihomo", "clash", "mihomo", "cfw", "flclash",
        "mihomo-party", "sing-box", "v2ray", "v2rayn", "xray", "nekobox",
        "nekoray", "hiddify", "proxifier", "netch", "uu_service", "uu",
        "leigod", "xunyou"
    ];

    private static readonly int[] CommonProxyPorts =
        [7890, 7891, 7897, 7898, 7899, 9090, 9097, 1080, 2080, 10808, 10809];

    private static readonly string[] VirtualAdapterKeywords =
        ["clash", "mihomo", "meta", "sing", "wintun", "wireguard", "tap-windows", "netease_uu", "uu tap"];

    private static readonly string[] SuspiciousRootKeywords =
    [
        "fiddler", "charles", "mitmproxy", "mkcert", "adguard", "proxifier",
        "reqable", "burp", "clash", "sing-box", "netease", "uu ", "sangfor",
        "zscaler", "fortinet"
    ];

    private static readonly string[] ProtectedHostsKeywords =
        ["anthropic", "claude.ai", "claude.com", "claudeusercontent", "statsig", "datadoghq"];

    private static readonly string[] DomesticNtpKeywords =
        ["aliyun", "tencent", "cn.pool.ntp.org", "ntsc.ac.cn", "edu.cn"];

    internal sealed record ProxyRegistrySnapshot(
        bool Enabled,
        string? ProxyServer,
        string? ProxyOverride,
        string? AutoConfigUrl,
        bool PolicyForced);

    internal sealed record ProxyBackupPayload(
        string? ProxyServer,
        string? ProxyOverride,
        string? AutoConfigUrl);

    internal sealed record ListenerSnapshot(int Port, bool Wildcard);

    internal sealed record AdapterSnapshot(string Name, string Description, bool IsUp, IReadOnlyList<IPAddress> Addresses);

    internal sealed record RootCertAudit(int TotalFlagged, int UserStoreSelfSigned, IReadOnlyList<string> Categories);

    internal sealed record SystemFacts(
        ProxyRegistrySnapshot Proxy,
        IReadOnlyList<string> ProcessNames,
        IReadOnlyList<ListenerSnapshot> Listeners,
        IReadOnlyList<AdapterSnapshot> Adapters,
        RootCertAudit RootCerts,
        int HostsHitCount,
        string? NtpServer,
        string RegionCode,
        string UiLanguage);

    private readonly Func<SystemFacts> _collect;
    private readonly Func<ProxyRegistrySnapshot> _readProxy;
    private readonly Action<ProxyRegistrySnapshot> _clearProxyValues;
    private readonly Action<ProxyBackupPayload> _restoreProxyValues;
    private readonly string _backupPath;

    public HostHygieneInspector() : this(
        CollectRealFacts,
        ReadRealProxy,
        ClearRealProxyValues,
        RestoreRealProxyValues,
        Path.Combine(AuditLog.UserDataDir(), BackupFileName))
    { }

    internal HostHygieneInspector(
        Func<SystemFacts> collect,
        Func<ProxyRegistrySnapshot> readProxy,
        Action<ProxyRegistrySnapshot> clearProxyValues,
        Action<ProxyBackupPayload> restoreProxyValues,
        string backupPath)
    {
        _collect = collect;
        _readProxy = readProxy;
        _clearProxyValues = clearProxyValues;
        _restoreProxyValues = restoreProxyValues;
        _backupPath = backupPath;
    }

    public HostHygieneView Inspect(GuardConfig config)
    {
        var facts = _collect();
        var items = new List<HostHygieneItem>
        {
            EvaluateProxy(facts.Proxy),
            EvaluateCoexistingProxy(facts.ProcessNames, facts.Listeners),
            EvaluateAdapters(facts.Adapters),
            EvaluateRoots(facts.RootCerts),
            EvaluateHosts(facts.HostsHitCount),
            EvaluateRegionAndNtp(facts.NtpServer, facts.RegionCode, facts.UiLanguage, config.Egress.AllowedCountries)
        };
        var high = items.Count(i => i.Level == "high");
        var medium = items.Count(i => i.Level == "medium");
        var summary = high > 0
            ? $"检测到 {high} 项高暴露特征、{medium} 项中度提示（仅影响原生 Claude Desktop，专用浏览器网页版不受影响）。"
            : medium > 0
                ? $"未发现高暴露项，有 {medium} 项中度环境提示。"
                : "本机关键环境卫生项均已通过，未发现明显代理残留或冲突特征。";
        return new(high, medium, summary, items);
    }

    public HostHygieneActionResult ClearInactiveProxyRemnant()
    {
        try
        {
            var proxy = _readProxy();
            if (proxy.PolicyForced)
                return new(false, "系统代理由组策略管理，无法在此清理。");
            if (proxy.Enabled)
                return new(false, "系统代理当前处于开启状态，请先关闭系统代理后再清理残留记录。");
            if (string.IsNullOrWhiteSpace(proxy.ProxyServer) && string.IsNullOrWhiteSpace(proxy.AutoConfigUrl))
                return new(false, "当前未发现可清理的注册表代理残留。");

            var dir = Path.GetDirectoryName(_backupPath)!;
            Directory.CreateDirectory(dir);
            var payload = new ProxyBackupPayload(proxy.ProxyServer, proxy.ProxyOverride, proxy.AutoConfigUrl);
            var plain = JsonSerializer.SerializeToUtf8Bytes(payload, GuardConfig.JsonOptions);
            var encrypted = ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser);
            var pending = _backupPath + ".pending";
            File.WriteAllBytes(pending, encrypted);
            var verify = ProtectedData.Unprotect(File.ReadAllBytes(pending), null, DataProtectionScope.CurrentUser);
            if (!verify.SequenceEqual(plain))
            {
                try { File.Delete(pending); } catch { }
                return new(false, "加密备份校验失败，未修改系统注册表。");
            }
            File.Move(pending, _backupPath, overwrite: true);
            _clearProxyValues(proxy);
            return new(true, "已加密备份并清除关闭态的系统代理残留（保留 ProxyEnable=0），可随时一键恢复。");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return new(false, "未能清理系统代理残留，请检查当前用户权限后重试。");
        }
    }

    public HostHygieneActionResult RestoreProxyRemnant()
    {
        try
        {
            if (!File.Exists(_backupPath))
                return new(false, "未找到可用的代理残留加密备份。");
            var proxy = _readProxy();
            if (proxy.PolicyForced)
                return new(false, "系统代理由组策略管理，无法恢复备份。");
            if (proxy.Enabled)
                return new(false, "系统代理当前处于开启状态，为避免覆盖现有配置已取消恢复。");

            var plain = ProtectedData.Unprotect(File.ReadAllBytes(_backupPath), null, DataProtectionScope.CurrentUser);
            var payload = JsonSerializer.Deserialize<ProxyBackupPayload>(plain, GuardConfig.JsonOptions);
            if (payload is null)
                return new(false, "代理残留备份内容损坏，无法恢复。");
            _restoreProxyValues(payload);
            return new(true, "已恢复之前的注册表代理残留记录（ProxyEnable 仍保持关闭）。");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            return new(false, "未能恢复代理残留备份，请检查备份文件是否完好。");
        }
    }

    private HostHygieneItem EvaluateProxy(ProxyRegistrySnapshot proxy)
    {
        if (proxy.Enabled)
            return new("proxy-remnant", "high", "系统代理处于开启状态",
                "原生 Claude Desktop 会直接读取系统代理设置并上报代理特征；建议使用「打开 Claude 网页」，或先关闭系统代理。");
        var hasRemnant = !string.IsNullOrWhiteSpace(proxy.ProxyServer) || !string.IsNullOrWhiteSpace(proxy.AutoConfigUrl);
        if (hasRemnant)
        {
            var canClear = !proxy.PolicyForced;
            var hint = canClear
                ? "系统代理虽已关闭，但注册表仍残留历史代理地址或 PAC 记录；可点击「备份并清除残留」抹除痕迹（不回显具体地址，可随时恢复）。"
                : "系统代理虽已关闭，但注册表残留了代理记录，且受组策略管理无法在此清理。";
            return new("proxy-remnant", "medium", "注册表残留已关闭的系统代理记录", hint, CanClear: canClear);
        }
        var hasBackup = File.Exists(_backupPath);
        return new("proxy-remnant", "ok", "系统代理与注册表记录干净",
            hasBackup ? "未发现系统代理或残留地址记录；本机保留了一份加密备份，可按需恢复。" : "未发现开启的系统代理或历史代理残留。",
            CanRestore: hasBackup && !proxy.PolicyForced);
    }

    private static HostHygieneItem EvaluateCoexistingProxy(IReadOnlyList<string> processNames, IReadOnlyList<ListenerSnapshot> listeners)
    {
        var matchedApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in processNames)
        {
            var name = raw.Trim();
            if (name.Length == 0
                || name.Equals("aeg-netcore", StringComparison.OrdinalIgnoreCase)
                || name.Equals("aeg-mihomo", StringComparison.OrdinalIgnoreCase)
                || name.Equals("AegLauncher", StringComparison.OrdinalIgnoreCase)
                || name.Equals("aeg", StringComparison.OrdinalIgnoreCase))
                continue;
            foreach (var kw in ProxyProcessKeywords)
            {
                if (name.Equals(kw, StringComparison.OrdinalIgnoreCase)
                    || (kw.Length >= 4 && name.Contains(kw, StringComparison.OrdinalIgnoreCase)))
                {
                    matchedApps.Add(CategorizeProxyName(kw));
                    break;
                }
            }
        }
        var hitPorts = listeners
            .Where(l => CommonProxyPorts.Contains(l.Port))
            .OrderBy(l => l.Port)
            .ToArray();
        if (matchedApps.Count == 0 && hitPorts.Length == 0)
            return new("coexisting-proxy", "ok", "未检测到并存的第三方代理或加速器",
                "未发现常见代理软件进程或默认代理端口监听。");

        var parts = new List<string>();
        if (matchedApps.Count > 0) parts.Add("活动软件类别：" + string.Join("、", matchedApps.OrderBy(x => x, StringComparer.Ordinal)));
        if (hitPorts.Length > 0)
        {
            var wildcard = hitPorts.Any(p => p.Wildcard);
            var portList = string.Join("、", hitPorts.Select(p => p.Port).Distinct());
            parts.Add($"常见代理端口监听：{portList}" + (wildcard ? "（含全地址监听）" : ""));
        }
        return new("coexisting-proxy", "high", "后台存在并存代理或加速器特征",
            string.Join("；", parts) + "。专用浏览器网页版完全免疫；若需运行原生 Claude Desktop，建议先退出无关代理或加速器。");
    }

    private static string CategorizeProxyName(string kw) => kw switch
    {
        "clash-verge" or "verge-mihomo" or "clash" or "mihomo" or "cfw" or "flclash" or "mihomo-party" => "Clash / Mihomo 系",
        "sing-box" or "v2ray" or "v2rayn" or "xray" or "nekobox" or "nekoray" or "hiddify" => "Sing-box / V2Ray 系",
        "proxifier" or "netch" => "全局进程重定向工具",
        "uu" or "uu_service" or "leigod" or "xunyou" => "网络加速器",
        _ => "第三方代理软件"
    };

    private static HostHygieneItem EvaluateAdapters(IReadOnlyList<AdapterSnapshot> adapters)
    {
        var activeTun = false;
        var fakeIp = false;
        var staleTap = 0;
        foreach (var ad in adapters)
        {
            var isFakeIp = ad.Addresses.Any(IsFakeIpAddress);
            if (isFakeIp) fakeIp = true;
            var label = ad.Name + " " + ad.Description;
            var isVirtual = VirtualAdapterKeywords.Any(k => label.Contains(k, StringComparison.OrdinalIgnoreCase));
            if (!isVirtual) continue;
            if (ad.IsUp) activeTun = true;
            else staleTap++;
        }
        if (activeTun || fakeIp)
            return new("tun-fakeip", "high", "检测到活跃的 TUN 虚拟网卡或 Fake-IP 网段",
                "本机存在活跃的代理虚拟适配器或 198.18.0.0/15 地址段，原生客户端可直接识别 VPN/代理网卡特征。");
        if (staleTap > 0)
            return new("tun-fakeip", "medium", $"检测到 {staleTap} 张未连接的虚拟 TAP 网卡残留",
                "当前未处于活跃接管状态，但设备列表仍留有历史 VPN/加速器虚拟网卡；影响有限，可按需在设备管理器清理。");
        return new("tun-fakeip", "ok", "未检测到 TUN / Fake-IP 虚拟网卡",
            "活动网络接口中未发现常见代理 TUN 网卡或 198.18.0.0/15 地址段。");
    }

    private static bool IsFakeIpAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var bytes = address.GetAddressBytes();
        return bytes[0] == 198 && (bytes[1] == 18 || bytes[1] == 19);
    }

    private static HostHygieneItem EvaluateRoots(RootCertAudit audit)
    {
        if (audit.TotalFlagged == 0 && audit.UserStoreSelfSigned == 0)
            return new("nonpublic-roots", "ok", "未检测到常见抓包或异常自签名根证书",
                "系统根证书存储中未命中常见抓包工具、代理或个人自签名根证书。");
        var summary = new List<string>();
        if (audit.Categories.Count > 0)
            summary.Add("命中的证书类型：" + string.Join("、", audit.Categories));
        if (audit.UserStoreSelfSigned > 0)
            summary.Add($"当前用户根存储含 {audit.UserStoreSelfSigned} 张自签名证书");
        if (audit.TotalFlagged > audit.Categories.Count && summary.Count == 0)
            summary.Add($"共检测到 {audit.TotalFlagged} 张可疑自签名根证书");
        return new("nonpublic-roots", "medium", "检测到非公共自签名根证书",
            string.Join("；", summary) + "。为避免误伤企业 VPN，Aegis 不会自动删除系统根证书；废弃的抓包或加速器证书可在 certlm.msc 中手动核对清理。");
    }

    private static HostHygieneItem EvaluateHosts(int hitCount)
        => hitCount > 0
            ? new("hosts-tamper", "high", $"hosts 文件含 {hitCount} 条 Claude/遥测相关记录",
                "系统 hosts 文件存在针对受保护域名的静态映射，既可能污染域名解析，也会被客户端完整性检查识别；请手动核对清理。")
            : new("hosts-tamper", "ok", "系统 hosts 文件干净",
                "未发现针对 Anthropic / Claude 或相关遥测域名的静态 hosts 映射。");

    private static HostHygieneItem EvaluateRegionAndNtp(string? ntpServer, string regionCode, string uiLanguage, IReadOnlyCollection<string> allowedCountries)
    {
        var ntpDomestic = !string.IsNullOrWhiteSpace(ntpServer)
            && DomesticNtpKeywords.Any(k => ntpServer.Contains(k, StringComparison.OrdinalIgnoreCase));
        if (ntpDomestic)
            return new("region-ntp", "high", "系统 NTP 时间服务器指向国内节点",
                "检测到 Windows 时间同步服务器为国内镜像，原生客户端可直接读取该配置；建议改回系统默认 time.windows.com。");

        var isCnHost = regionCode.Equals("CN", StringComparison.OrdinalIgnoreCase)
                       || uiLanguage.StartsWith("zh-CN", StringComparison.OrdinalIgnoreCase);
        var egressOverseas = allowedCountries.Count > 0
                             && !allowedCountries.Any(c => c.Equals("CN", StringComparison.OrdinalIgnoreCase));
        if (isCnHost && egressOverseas)
            return new("region-ntp", "medium", "系统语言或地区设置为中国大陆（与海外出口不一致）",
                "专用浏览器网页版已按出口地区自动对齐语言与时区；但原生 Claude Desktop 仍可读取 Windows 系统的语言与国家/地区设置。");

        return new("region-ntp", "ok", "系统区域与 NTP 配置未见明显冲突",
            "NTP 服务器未指向国内节点，且未发现明显的区域设置冲突。");
    }

    private static SystemFacts CollectRealFacts()
    {
        var proxy = ReadRealProxy();
        var procNames = new List<string>();
        try
        {
            foreach (var p in Process.GetProcesses())
            {
                using (p)
                {
                    try { procNames.Add(p.ProcessName); } catch { }
                }
            }
        }
        catch { }

        var listeners = new List<ListenerSnapshot>();
        try
        {
            foreach (var ep in TcpOwners.ReadListeners(resolveIdentity: false))
            {
                var wildcard = ep.Local.Address.Equals(IPAddress.Any) || ep.Local.Address.Equals(IPAddress.IPv6Any);
                listeners.Add(new(ep.Local.Port, wildcard));
            }
        }
        catch { }

        var adapters = new List<AdapterSnapshot>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                var addrs = new List<IPAddress>();
                try
                {
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                        addrs.Add(ua.Address);
                }
                catch { }
                adapters.Add(new(ni.Name, ni.Description, ni.OperationalStatus == OperationalStatus.Up, addrs));
            }
        }
        catch { }

        return new(
            proxy,
            procNames,
            listeners,
            adapters,
            ReadRealRoots(),
            CountHostsHits(),
            ReadNtpServer(),
            SafeRegionCode(),
            SafeUiLanguage());
    }

    private static ProxyRegistrySnapshot ReadRealProxy()
    {
        var enabled = false;
        string? server = null, overrideList = null, pac = null;
        var forced = false;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsKey);
            if (key is not null)
            {
                enabled = key.GetValue("ProxyEnable") is int v && v == 1;
                server = key.GetValue("ProxyServer") as string;
                overrideList = key.GetValue("ProxyOverride") as string;
                pac = key.GetValue("AutoConfigURL") as string;
            }
        }
        catch { }
        try
        {
            using var hkcuPol = Registry.CurrentUser.OpenSubKey(ProxyPolicyKey);
            using var hklmPol = Registry.LocalMachine.OpenSubKey(ProxyPolicyKey);
            forced = (hkcuPol?.GetValue("ProxyServer") is not null) || (hklmPol?.GetValue("ProxyServer") is not null);
        }
        catch { }
        return new(enabled, server, overrideList, pac, forced);
    }

    private static void ClearRealProxyValues(ProxyRegistrySnapshot _)
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true)
                        ?? throw new UnauthorizedAccessException();
        key.DeleteValue("ProxyServer", throwOnMissingValue: false);
        key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
    }

    private static void RestoreRealProxyValues(ProxyBackupPayload payload)
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsKey, writable: true)
                        ?? throw new UnauthorizedAccessException();
        if (payload.ProxyServer is not null) key.SetValue("ProxyServer", payload.ProxyServer, RegistryValueKind.String);
        if (payload.ProxyOverride is not null) key.SetValue("ProxyOverride", payload.ProxyOverride, RegistryValueKind.String);
        if (payload.AutoConfigUrl is not null) key.SetValue("AutoConfigURL", payload.AutoConfigUrl, RegistryValueKind.String);
    }

    private static RootCertAudit ReadRealRoots()
    {
        var categories = new HashSet<string>(StringComparer.Ordinal);
        var total = 0;
        var userSelf = 0;
        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            try
            {
                using var store = new X509Store(StoreName.Root, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var cert in store.Certificates)
                {
                    using (cert)
                    {
                        var isSelfSigned = string.Equals(cert.Subject, cert.Issuer, StringComparison.OrdinalIgnoreCase);
                        if (!isSelfSigned) continue;
                        var label = cert.Subject + " " + cert.FriendlyName;
                        var matched = SuspiciousRootKeywords.FirstOrDefault(k => label.Contains(k, StringComparison.OrdinalIgnoreCase));
                        if (matched is not null)
                        {
                            total++;
                            categories.Add(CategorizeRootKeyword(matched));
                        }
                        else if (location == StoreLocation.CurrentUser
                                 && !label.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
                        {
                            userSelf++;
                            total++;
                        }
                    }
                }
            }
            catch { }
        }
        return new(total, userSelf, categories.OrderBy(x => x, StringComparer.Ordinal).ToArray());
    }

    private static string CategorizeRootKeyword(string kw) => kw switch
    {
        "fiddler" or "charles" or "mitmproxy" or "reqable" or "burp" => "抓包/调试根证书",
        "mkcert" => "本地开发根证书（mkcert）",
        "adguard" or "proxifier" or "clash" or "sing-box" => "代理/过滤软件根证书",
        "netease" or "uu " => "加速器根证书",
        "sangfor" or "zscaler" or "fortinet" => "企业安全网关/VPN 根证书",
        _ => "非公共自签名根证书"
    };

    private static int CountHostsHits()
    {
        try
        {
            var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
            if (!File.Exists(path)) return 0;
            var count = 0;
            foreach (var raw in File.ReadLines(path))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#')) continue;
                var comment = line.IndexOf('#');
                if (comment >= 0) line = line[..comment];
                if (ProtectedHostsKeywords.Any(k => line.Contains(k, StringComparison.OrdinalIgnoreCase)))
                    count++;
            }
            return count;
        }
        catch { return 0; }
    }

    private static string? ReadNtpServer()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(W32TimeParamsKey);
            return key?.GetValue("NtpServer") as string;
        }
        catch { return null; }
    }

    private static string SafeRegionCode()
    {
        // AegLauncher 启用了 InvariantGlobalization，优先从注册表 Geo 键读取真实国家/地区（45 = CN）。
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Control Panel\International\Geo");
            if (key?.GetValue("Name") is string name && name.Length == 2) return name.ToUpperInvariant();
            if (key?.GetValue("Nation") is string nation && nation == "45") return "CN";
        }
        catch { }
        try
        {
            var code = RegionInfo.CurrentRegion.TwoLetterISORegionName;
            return code == "IV" ? "" : code;
        }
        catch { return ""; }
    }

    private static string SafeUiLanguage()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Control Panel\Desktop");
            if (key?.GetValue("PreferredUILanguages") is string[] langs && langs.Length > 0 && !string.IsNullOrWhiteSpace(langs[0]))
                return langs[0].Trim();
            using var mui = Registry.CurrentUser.OpenSubKey(@"Control Panel\Desktop\MuiCached");
            if (mui?.GetValue("MachinePreferredUILanguages") is string[] ml && ml.Length > 0 && !string.IsNullOrWhiteSpace(ml[0]))
                return ml[0].Trim();
            using var intl = Registry.CurrentUser.OpenSubKey(@"Control Panel\International");
            if (intl?.GetValue("LocaleName") is string loc && !string.IsNullOrWhiteSpace(loc))
                return loc.Trim();
        }
        catch { }
        try { return CultureInfo.InstalledUICulture.Name; }
        catch { return ""; }
    }
}
