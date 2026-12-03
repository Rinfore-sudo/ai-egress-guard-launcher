using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace Aeg.Core.Repair;

// W48: a small, separate tool for "other browsers cannot open any page". It only reads and writes
// the current user's system proxy switch (HKCU Internet Settings); it never touches the firewall,
// name rules, Clash / Verge / Mesl, Aegis's own configuration or the dedicated browser, and needs
// no administrator rights. Nothing changes until the user clicks a button, and a copy of the old
// values is saved first so the change can be undone.

public enum FindingLevel { Problem, Hint, Ok }

public sealed record BrowsingFinding(string Id, FindingLevel Level, string Text, bool Fixable = false);

public sealed record BrowsingReport(IReadOnlyList<BrowsingFinding> Findings, bool Fixable, bool CanTurnOff, bool PolicyForced, bool CanUndo)
{
    public bool HasProblem => Findings.Any(f => f.Level == FindingLevel.Problem);
}

public sealed record BrowsingRepairResult(bool Ok, string Message, BrowsingReport Report);

/// <summary>A registry value as read: value plus kind.</summary>
public sealed record RegItem(object Value, RegistryValueKind Kind);

/// <summary>One saved value. Present=false means "there was no such value".</summary>
public sealed record StoredValue(string Name, bool Present, string? Kind = null, string? Text = null, long? Number = null, string[]? Lines = null, string? Base64 = null);

public sealed record BrowsingBackup(DateTimeOffset Time, IReadOnlyList<StoredValue> Values);

public sealed record ProxyTarget(string? Scheme, string Host, int Port);

/// <summary>Everything the tool reads or writes on the computer; unit tests use a fake.</summary>
public interface IBrowsingSystem
{
    RegItem? ReadUser(string name);
    /// <summary>null deletes the value.</summary>
    void WriteUser(string name, RegItem? item);
    /// <summary>Proxy values set by policy (only the ones that force a proxy).</summary>
    IReadOnlyDictionary<string, object> ReadPolicy();
    byte[]? ReadWinHttp();
    IReadOnlyList<IPAddress> ActiveDns();
    bool Listening(int port, bool udp, out string? owner);
    bool? DirectProbe();
    void Notify();
}

public interface IBrowsingBackupStore
{
    void Save(BrowsingBackup backup);
    BrowsingBackup? Load();
    void Delete();
}

public sealed class BrowsingRepair
{
    public const string StandaloneArg = "--fix-browsing";
    public static readonly string[] SavedNames = ["ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"];
    public const string ReenableHint = "要重新用代理上网，回到你的代理软件里再打开一次「系统代理」。";

    /// <summary>
    /// Pure: the launcher's Main checks this before the single-instance mutex and before any config
    /// is looked up, so this process never signals a running Aegis or reads its configuration.
    /// </summary>
    public static bool IsStandalone(IReadOnlyList<string> args) => args.Any(a => string.Equals(a, StandaloneArg, StringComparison.OrdinalIgnoreCase));

    private readonly IBrowsingSystem _sys;
    private readonly IBrowsingBackupStore _store;
    private readonly Action<string> _log;
    private readonly Func<DateTimeOffset> _now;

    public BrowsingRepair(IBrowsingSystem sys, IBrowsingBackupStore store, Action<string>? log = null, Func<DateTimeOffset>? now = null)
    {
        _sys = sys; _store = store; _log = log ?? (_ => { }); _now = now ?? (() => DateTimeOffset.Now);
    }

    public static BrowsingRepair CreateDefault() => new(new WindowsBrowsingSystem(), new FileBrowsingBackupStore(),
        message => { try { new AuditLog().Write("browsing_repair", new { message }); } catch { } });

    // ---------------- pure helpers ----------------

    /// <summary>Both "host:port" and "http=h:p;https=h:p;socks=h:p".</summary>
    public static IReadOnlyList<ProxyTarget> ParseProxyServer(string? value)
    {
        var result = new List<ProxyTarget>();
        if (string.IsNullOrWhiteSpace(value)) return result;
        foreach (var raw in value.Split([';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string? scheme = null;
            var part = raw.Trim();
            var eq = part.IndexOf('=');
            if (eq >= 0) { scheme = part[..eq].Trim().ToLowerInvariant(); part = part[(eq + 1)..].Trim(); }
            var sep = part.IndexOf("://", StringComparison.Ordinal);
            if (sep >= 0) { scheme ??= part[..sep].ToLowerInvariant(); part = part[(sep + 3)..]; }
            part = part.TrimEnd('/');
            if (part.Length == 0) continue;
            var defaultPort = scheme is "socks" or "socks5" or "socks4" ? 1080 : 80;
            string host; var port = defaultPort;
            if (part.StartsWith('['))
            {
                var close = part.IndexOf(']');
                if (close < 0) continue;
                host = part[..(close + 1)];
                var rest = part[(close + 1)..];
                if (rest.StartsWith(':') && !int.TryParse(rest[1..], out port)) continue;
            }
            else
            {
                var colons = part.Count(c => c == ':');
                if (colons == 1)
                {
                    var i = part.IndexOf(':');
                    host = part[..i];
                    if (!int.TryParse(part[(i + 1)..], out port)) continue;
                }
                else if (colons == 0) host = part;
                else host = part; // bare IPv6 without a port
            }
            if (host.Length == 0 || port is < 1 or > 65535) continue;
            result.Add(new(scheme, host, port));
        }
        return result;
    }

    public static bool IsLocalHost(string host)
    {
        var h = host.Trim().ToLowerInvariant();
        if (h is "localhost" or "::1" or "[::1]") return true;
        return IPAddress.TryParse(h.Trim('[', ']'), out var ip) && IPAddress.IsLoopback(ip);
    }

    /// <summary>Local http(s) script address -> its port; anything else -> null.</summary>
    public static int? LocalPacPort(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)) return null;
        if (uri.Scheme is not ("http" or "https")) return null;
        return IsLocalHost(uri.Host) ? uri.Port : null;
    }

    /// <summary>WinHttpSettings: flags at offset 8, bit 2 = a proxy is set. Missing = direct.</summary>
    public static bool WinHttpIsDirect(byte[]? data) => data is null || data.Length < 12 || (BitConverter.ToInt32(data, 8) & 2) == 0;

    /// <summary>Loopback or the 198.18.0.0/15 range proxy programs use for their fake addresses.</summary>
    public static bool IsProxyOnlyDns(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        return b[0] == 198 && (b[1] == 18 || b[1] == 19);
    }

    // Windows lists fec0:0:0:ffff::1..3 on adapters with IPv6 but no IPv6 server; they say nothing.
    private static bool IsPlaceholderDns(IPAddress ip) => ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ToString().StartsWith("fec0:0:0:ffff::", StringComparison.OrdinalIgnoreCase);

    // ---------------- reading ----------------

    private sealed record State(bool Enabled, IReadOnlyList<ProxyTarget> Targets, string? Pac, bool Forced,
        IReadOnlyList<int> DeadPorts, IReadOnlyList<(int Port, string Owner)> LivePorts, bool RemoteProxy, int? DeadPacPort, (int Port, string Owner)? LivePac, bool RemotePac)
    {
        public bool DeadProxy => Enabled && DeadPorts.Count > 0;
        public bool DeadPac => DeadPacPort is not null;
    }

    private State ReadState()
    {
        var enabled = _sys.ReadUser("ProxyEnable")?.Value is int i && i == 1;
        var server = _sys.ReadUser("ProxyServer")?.Value as string;
        var pac = _sys.ReadUser("AutoConfigURL")?.Value as string;
        var forced = _sys.ReadPolicy().Count > 0;
        var targets = enabled ? ParseProxyServer(server) : [];
        var dead = new List<int>(); var live = new List<(int, string)>(); var remote = false;
        foreach (var port in targets.Where(t => IsLocalHost(t.Host)).Select(t => t.Port).Distinct())
        {
            if (_sys.Listening(port, false, out var owner)) live.Add((port, owner ?? "未知程序"));
            else dead.Add(port);
        }
        if (targets.Any(t => !IsLocalHost(t.Host))) remote = true;
        int? deadPac = null; (int, string)? livePac = null; var remotePac = false;
        if (!string.IsNullOrWhiteSpace(pac))
        {
            if (LocalPacPort(pac) is { } p)
            {
                if (_sys.Listening(p, false, out var owner)) livePac = (p, owner ?? "未知程序");
                else deadPac = p;
            }
            else remotePac = true;
        }
        return new(enabled, targets, pac, forced, dead, live, remote, deadPac, livePac, remotePac);
    }

    /// <summary>Light check for the main window's notice: registry + listening ports only.</summary>
    public bool HasDeadLocalProxy()
    {
        try { var s = ReadState(); return !s.Forced && (s.DeadProxy || s.DeadPac); }
        catch { return false; }
    }

    public BrowsingReport Diagnose(bool probe = true)
    {
        var s = ReadState();
        var f = new List<BrowsingFinding>();
        if (s.Forced) f.Add(new("policy", FindingLevel.Hint, "代理是由电脑的管理策略设置的，这个工具改不了。"));
        foreach (var port in s.DeadPorts)
            f.Add(new("proxy-dead", FindingLevel.Problem, $"系统代理开着，指向本机端口 {port}，但这个端口现在没有程序在用（多半是代理软件已经关掉或出错退出了）。浏览器因此打不开网页。", !s.Forced));
        foreach (var (port, owner) in s.LivePorts)
            f.Add(new("proxy-live", FindingLevel.Ok, $"系统代理开着，指向本机端口 {port}，{owner} 正在用这个端口。"));
        if (s.Enabled && s.RemoteProxy) f.Add(new("proxy-remote", FindingLevel.Hint, "系统代理指向另一台电脑上的代理，Aegis 判断不了它是否可用。"));
        if (s.Enabled && s.Targets.Count == 0) f.Add(new("proxy-empty", FindingLevel.Ok, "系统代理开着，但没有填代理地址，浏览器会直接上网。"));
        if (s.DeadPacPort is { } pacPort)
            f.Add(new("pac-dead", FindingLevel.Problem, $"自动配置脚本指向本机端口 {pacPort}，但这个端口现在没有程序在用。浏览器因此可能打不开网页。", !s.Forced));
        if (s.LivePac is { } livePac) f.Add(new("pac-live", FindingLevel.Ok, $"自动配置脚本来自本机端口 {livePac.Port}，{livePac.Owner} 正在用这个端口。"));
        if (s.RemotePac) f.Add(new("pac-remote", FindingLevel.Hint, "设置了来自别处的自动配置脚本，Aegis 判断不了它是否可用。"));
        if (!s.Enabled && string.IsNullOrWhiteSpace(s.Pac)) f.Add(new("direct", FindingLevel.Ok, "系统代理关着，浏览器现在是直接上网。"));

        try { if (!WinHttpIsDirect(_sys.ReadWinHttp())) f.Add(new("winhttp", FindingLevel.Hint, "系统里另有一个给后台程序用的代理设置（一般不影响浏览器），这个工具不改它。")); } catch { }
        try
        {
            var dns = _sys.ActiveDns().Where(ip => !IsPlaceholderDns(ip)).ToList();
            if (dns.Count > 0 && dns.All(IsProxyOnlyDns) && !_sys.Listening(53, true, out _) && !_sys.Listening(53, false, out _))
                f.Add(new("dns", FindingLevel.Hint, "网卡的域名解析服务器设成了本机地址，但现在没有程序在提供这项服务，网址可能都打不开。可以在「设置 → 网络和 Internet → 正在用的网络 → 硬件属性 → DNS 服务器分配」里点「编辑」，改回「自动(DHCP)」。"));
        }
        catch { }
        if (probe)
        {
            bool? direct = null;
            try { direct = _sys.DirectProbe(); } catch { direct = false; }
            if (direct == true) f.Add(new("probe", FindingLevel.Ok, "不经过代理时，这台电脑能上网。"));
            else if (direct == false) f.Add(new("probe", FindingLevel.Hint, "不经过代理也连不上测试网址，网络本身可能也有问题。"));
        }
        var fixable = f.Any(x => x.Fixable);
        return new(f, fixable, !s.Forced && s.Enabled, s.Forced, HasBackup());
    }

    private bool HasBackup() { try { return _store.Load() is not null; } catch { return false; } }

    // ---------------- changing ----------------

    /// <summary>
    /// Turns the system proxy off (after saving the old values). force = "仍然关闭系统代理" when
    /// nothing looks broken. The script address is removed only when it points at a dead local port.
    /// </summary>
    public BrowsingRepairResult Fix(bool force = false, bool probeAfter = true)
    {
        var s = ReadState();
        if (s.Forced) return new(false, "代理是由电脑的管理策略设置的，这个工具改不了。", Diagnose(probeAfter));
        if (!s.DeadProxy && !s.DeadPac && !(force && s.Enabled)) return new(false, "没有需要改的设置。", Diagnose(probeAfter));

        var backup = new BrowsingBackup(_now(), SavedNames.Select(n => Store(n, _sys.ReadUser(n))).ToArray());
        try { _store.Save(backup); }
        catch { return new(false, "没能先把原来的设置存一份，所以什么都没有改。", Diagnose(probeAfter)); }

        foreach (var port in s.DeadPorts) _log($"系统代理指向本机端口 {port}，没人监听");
        if (s.DeadPacPort is { } pacPort) _log($"自动配置脚本指向本机端口 {pacPort}，没人监听");
        try
        {
            if (s.Enabled) _sys.WriteUser("ProxyEnable", new RegItem(0, RegistryValueKind.DWord));
            if (s.DeadPac) _sys.WriteUser("AutoConfigURL", null);
        }
        catch (Exception ex)
        {
            try { _sys.Notify(); } catch { }
            return new(false, "改设置时出错了（" + ex.GetType().Name + "），可以点「撤销」改回原样。", Diagnose(probeAfter));
        }
        try { _sys.Notify(); } catch { }
        if (s.Enabled) _log("已关闭系统代理");
        if (s.DeadPac) _log("已删除失效的自动配置脚本");
        var message = s.Enabled ? "已关闭系统代理。" : "已去掉失效的自动配置脚本。";
        return new(true, message, Diagnose(probeAfter));
    }

    public BrowsingRepairResult Undo(bool probeAfter = true)
    {
        BrowsingBackup? backup;
        try { backup = _store.Load(); } catch { backup = null; }
        if (backup is null) return new(false, "没有可以撤销的修改。", Diagnose(probeAfter));
        try
        {
            foreach (var v in backup.Values.Where(v => SavedNames.Contains(v.Name, StringComparer.Ordinal)))
                _sys.WriteUser(v.Name, Restore(v));
        }
        catch (Exception ex)
        {
            try { _sys.Notify(); } catch { }
            return new(false, "撤销时出错了（" + ex.GetType().Name + "），可以再点一次「撤销」。", Diagnose(probeAfter));
        }
        try { _sys.Notify(); } catch { }
        try { _store.Delete(); } catch { }
        _log("已撤销");
        return new(true, "已改回原来的设置。", Diagnose(probeAfter));
    }

    public static StoredValue Store(string name, RegItem? item)
    {
        if (item is null) return new(name, false);
        var kind = item.Kind.ToString();
        return item.Kind switch
        {
            RegistryValueKind.DWord => new(name, true, kind, Number: Convert.ToInt64(item.Value)),
            RegistryValueKind.QWord => new(name, true, kind, Number: Convert.ToInt64(item.Value)),
            RegistryValueKind.MultiString => new(name, true, kind, Lines: (string[])item.Value),
            RegistryValueKind.Binary => new(name, true, kind, Base64: Convert.ToBase64String((byte[])item.Value)),
            _ => new(name, true, item.Kind == RegistryValueKind.ExpandString ? kind : RegistryValueKind.String.ToString(), Text: item.Value?.ToString() ?? "")
        };
    }

    public static RegItem? Restore(StoredValue v)
    {
        if (!v.Present) return null;
        var kind = Enum.TryParse<RegistryValueKind>(v.Kind, out var k) ? k : RegistryValueKind.String;
        return kind switch
        {
            RegistryValueKind.DWord => new RegItem(unchecked((int)(v.Number ?? 0)), kind),
            RegistryValueKind.QWord => new RegItem(v.Number ?? 0L, kind),
            RegistryValueKind.MultiString => new RegItem(v.Lines ?? [], kind),
            RegistryValueKind.Binary => new RegItem(Convert.FromBase64String(v.Base64 ?? ""), kind),
            RegistryValueKind.ExpandString => new RegItem(v.Text ?? "", kind),
            _ => new RegItem(v.Text ?? "", RegistryValueKind.String)
        };
    }
}

/// <summary>
/// The main window's notice: shown once two checks at least 20 seconds apart both found a system
/// proxy pointing at a closed local port, with no good check in between. Never while Aegis itself
/// restarts Verge, converts, uninstalls or holds a maintenance window. "不再提示" lasts this run.
/// Rides on the main window's existing refresh: samples at most every 10 seconds.
/// </summary>
public sealed class BrowsingHintTracker
{
    public const string Text = "别的浏览器可能打不开网页：系统代理指向一个已经关掉的代理软件";
    public static readonly TimeSpan MinGap = TimeSpan.FromSeconds(20);
    public static readonly TimeSpan SampleEvery = TimeSpan.FromSeconds(10);
    private readonly object _gate = new();
    private DateTimeOffset? _firstBad, _lastSample;
    private bool _dismissed;

    public void Dismiss() { lock (_gate) _dismissed = true; }
    public bool Dismissed { get { lock (_gate) return _dismissed; } }

    public string? Observe(DateTimeOffset now, bool suppressed, Func<bool> deadLocalProxy)
    {
        lock (_gate)
        {
            if (_dismissed) return null;
            if (suppressed) { _firstBad = null; _lastSample = null; return null; }
            if (_lastSample is null || now - _lastSample.Value >= SampleEvery)
            {
                _lastSample = now;
                bool bad;
                try { bad = deadLocalProxy(); } catch { bad = false; }
                if (!bad) _firstBad = null; else _firstBad ??= now;
            }
            return _firstBad is { } first && _lastSample!.Value - first >= MinGap ? Text : null;
        }
    }
}

public sealed class FileBrowsingBackupStore : IBrowsingBackupStore
{
    public static string DefaultPath => Path.Combine(AuditLog.UserDataDir(), "browsing-repair.json");
    private readonly string _path;
    public FileBrowsingBackupStore(string? path = null) => _path = path ?? DefaultPath;
    public void Save(BrowsingBackup backup)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var temp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(backup, new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
        File.Move(temp, _path, overwrite: true);
    }
    public BrowsingBackup? Load()
    {
        if (!File.Exists(_path)) return null;
        try { return JsonSerializer.Deserialize<BrowsingBackup>(File.ReadAllText(_path)); } catch { return null; }
    }
    public void Delete() { if (File.Exists(_path)) File.Delete(_path); }
}

public sealed class WindowsBrowsingSystem : IBrowsingSystem
{
    private const string UserKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string PolicyKey = @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
    private static readonly string[] PolicyProxyValues = ["ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL", "AutoDetect"];

    public RegItem? ReadUser(string name)
    {
        using var k = Registry.CurrentUser.OpenSubKey(UserKey);
        var value = k?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        return value is null ? null : new RegItem(value, k!.GetValueKind(name));
    }

    public void WriteUser(string name, RegItem? item)
    {
        using var k = Registry.CurrentUser.CreateSubKey(UserKey, writable: true);
        if (item is null) k.DeleteValue(name, throwOnMissingValue: false);
        else k.SetValue(name, item.Value, item.Kind);
    }

    public IReadOnlyDictionary<string, object> ReadPolicy()
    {
        var found = new Dictionary<string, object>();
        foreach (var (hive, label) in new[] { (Registry.LocalMachine, "HKLM"), (Registry.CurrentUser, "HKCU") })
        {
            try
            {
                using var k = hive.OpenSubKey(PolicyKey);
                if (k?.GetValue("ProxySettingsPerUser") is int perUser && perUser == 0) found[label + ":ProxySettingsPerUser"] = 0;
                foreach (var name in PolicyProxyValues) if (k?.GetValue(name) is { } v) found[label + ":" + name] = v;
            }
            catch { }
        }
        return found;
    }

    public byte[]? ReadWinHttp()
    {
        using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections");
        return k?.GetValue("WinHttpSettings") as byte[];
    }

    public IReadOnlyList<IPAddress> ActiveDns() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel))
            .SelectMany(n => { try { return n.GetIPProperties().DnsAddresses.ToArray(); } catch { return []; } })
            .ToArray();

    public bool Listening(int port, bool udp, out string? owner)
    {
        owner = null;
        var protocol = udp ? ProtocolType.Udp : ProtocolType.Tcp;
        var match = Win.TcpOwners.ReadListeners(resolveIdentity: false).FirstOrDefault(e => e.Protocol == protocol && e.Local.Port == port
            && (IPAddress.IsLoopback(e.Local.Address) || e.Local.Address.Equals(IPAddress.Any) || e.Local.Address.Equals(IPAddress.IPv6Any)));
        if (match is null) return false;
        try { using var p = Process.GetProcessById(match.Pid); owner = p.ProcessName + ".exe"; } catch { owner = "未知程序"; }
        return true;
    }

    public bool? DirectProbe()
    {
        try
        {
            using var handler = new SocketsHttpHandler { UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(5) };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
            var text = client.GetStringAsync("http://www.msftconnecttest.com/connecttest.txt").GetAwaiter().GetResult();
            return text.Contains("Microsoft Connect Test", StringComparison.Ordinal);
        }
        catch { return false; }
    }

    public void Notify() => Clash.SystemProxy.NotifyChanged();
}
