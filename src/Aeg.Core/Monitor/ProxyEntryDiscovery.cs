using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Aeg.Core.Win;
using Microsoft.Win32;

namespace Aeg.Core.Monitor;

public static class ProxyEntryDiscovery
{
    /// <summary>
    /// 常见第三方代理软件的内核可执行文件名：仅用于把它们监听的回环端口标记为“外部代理入口”（阻断/监控目标），
    /// 绝不用于反向信任。配合精确路径列表覆盖 v2rayN / xray / sing-box / FlClash / Mihomo Party / Hiddify / nekobox 等。
    /// </summary>
    public static readonly IReadOnlySet<string> RecognizedCoreFileNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "verge-mihomo.exe",
        "verge-mihomo-alpha.exe",
        "clash-win64.exe",
        "clash-meta.exe",
        "clash.meta.exe",
        "clash.exe",
        "mihomo.exe",
        "mihomo-windows-amd64.exe",
        "mihomo-windows-amd64-compatible.exe",
        "xray.exe",
        "v2ray.exe",
        "sing-box.exe",
        "hysteria.exe",
        "flclashcore.exe",
        "nekobox_core.exe",
        "hiddifycli.exe"
    };

    // Exact installation paths, never a process-name or substring trust decision.
    public static IReadOnlyCollection<string> RecognizedPaths()
    {
        var program = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return new[] {
            Path.Combine(program, "Clash Verge", "verge-mihomo.exe"),
            Path.Combine(program, "Clash Verge", "verge-mihomo-alpha.exe"),
            Path.Combine(program, "Clash for Windows", "resources", "static", "files", "win", "x64", "clash-win64.exe"),
            Path.Combine(local, "Programs", "Clash for Windows", "resources", "static", "files", "win", "x64", "clash-win64.exe"),
            Clash.BuiltinPaths.For(AuditLog.UserDataDir()).Exe
        };
    }

    public static IReadOnlyList<ProxyEntry> Collect()
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        var enabled = Convert.ToInt32(key?.GetValue("ProxyEnable") ?? 0) != 0;
        var pac = key?.GetValue("AutoConfigURL") as string;
        var systemProxy = enabled ? key?.GetValue("ProxyServer") as string : null;
        return Classify(TcpOwners.ReadListeners(), RecognizedPaths(), systemProxy, pac, RecognizedCoreFileNames);
    }

    public static IReadOnlyList<ProxyEntry> Classify(IReadOnlyList<OwnedEndpoint> listeners,
        IReadOnlyCollection<string> recognizedPaths, string? systemProxy)
        => Classify(listeners, recognizedPaths, systemProxy, null, null);

    public static IReadOnlyList<ProxyEntry> Classify(IReadOnlyList<OwnedEndpoint> listeners,
        IReadOnlyCollection<string> recognizedPaths, string? systemProxy, string? pacUrl, IReadOnlySet<string>? coreFileNames = null)
    {
        var result = listeners.Where(e => e.Protocol == ProtocolType.Tcp && e.StartTimeUtcTicks > 0 && e.ProcessPath is not null
            && (recognizedPaths.Contains(e.ProcessPath, StringComparer.OrdinalIgnoreCase)
                || (coreFileNames is not null && coreFileNames.Contains(Path.GetFileName(e.ProcessPath)))))
            .Select(e => new ProxyEntry(e.ProcessPath!, e.Local, e.Pid)).ToList();
        foreach (var part in (systemProxy ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var value = part[(part.IndexOf('=') + 1)..].Trim();
            if (!Uri.TryCreate(value.Contains("://") ? value : "http://" + value, UriKind.Absolute, out var uri)
                || uri.Port <= 0 || uri.Port > 65535 || uri.AbsolutePath != "/" || uri.UserInfo.Length > 0) continue;
            var host = uri.Host.Trim('[', ']');
            var addresses = host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                ? new[] { IPAddress.Loopback, IPAddress.IPv6Loopback }
                : IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(LoopbackProxyWatch.Normalize(address)) ? new[] { address } : Array.Empty<IPAddress>();
            foreach (var a in addresses) result.Add(new("system-proxy", new(a, uri.Port), null));
        }
        foreach (var endpoint in ParsePacEndpoints(pacUrl))
            result.Add(new("system-pac", endpoint, null));
        return result;
    }

    /// <summary>从 PAC 地址（指向本机回环地址或本地 PAC 文件）提取可能被浏览器使用的回环代理端点。</summary>
    public static IReadOnlyList<IPEndPoint> ParsePacEndpoints(string? pacUrl, string? pacBodyOverride = null)
    {
        var list = new List<IPEndPoint>();
        if (string.IsNullOrWhiteSpace(pacUrl) && string.IsNullOrWhiteSpace(pacBodyOverride)) return list;
        string? body = pacBodyOverride;
        if (!string.IsNullOrWhiteSpace(pacUrl) && Uri.TryCreate(pacUrl.Trim(), UriKind.Absolute, out var uri))
        {
            if (uri.Scheme is "http" or "https" && uri.Port is > 0 and <= 65535)
            {
                var host = uri.Host.Trim('[', ']');
                if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
                {
                    list.Add(new(IPAddress.Loopback, uri.Port));
                    list.Add(new(IPAddress.IPv6Loopback, uri.Port));
                }
                else if (IPAddress.TryParse(host, out var addr) && IPAddress.IsLoopback(LoopbackProxyWatch.Normalize(addr)))
                {
                    list.Add(new(addr, uri.Port));
                }
            }
            if (body is null && uri.IsFile)
            {
                try
                {
                    var fi = new FileInfo(uri.LocalPath);
                    if (fi.Exists && fi.Length <= 256 * 1024) body = File.ReadAllText(fi.FullName);
                }
                catch { }
            }
        }
        if (!string.IsNullOrWhiteSpace(body))
        {
            foreach (Match m in Regex.Matches(body, @"(?:PROXY|SOCKS|SOCKS5|HTTP|HTTPS)\s+(127\.0\.0\.1|localhost|\[::1\]):(\d{1,5})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            {
                if (!int.TryParse(m.Groups[2].Value, out var port) || port <= 0 || port > 65535) continue;
                var h = m.Groups[1].Value;
                if (h.Equals("localhost", StringComparison.OrdinalIgnoreCase))
                {
                    list.Add(new(IPAddress.Loopback, port));
                    list.Add(new(IPAddress.IPv6Loopback, port));
                }
                else if (h.Equals("[::1]", StringComparison.Ordinal))
                    list.Add(new(IPAddress.IPv6Loopback, port));
                else
                    list.Add(new(IPAddress.Loopback, port));
            }
        }
        return list.Distinct().ToList();
    }
}
