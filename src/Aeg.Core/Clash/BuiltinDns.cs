using System.Net;
using System.Net.Sockets;
using Aeg.Core.Probe;
using Aeg.Core.Win;
using Aeg.Core.Install;
using System.Diagnostics;

namespace Aeg.Core.Clash;

public sealed record DnsValidationResult(bool Ok, string Code, string Listen, string Detail = "", IReadOnlyList<string>? Evidence = null);

public static class BuiltinDns
{
    public static IReadOnlyList<IPAddress> Candidates() => new[] { IPAddress.Parse("127.0.0.2"), IPAddress.Loopback, IPAddress.IPv6Loopback };

    /// <summary>返回按粘性优先排序的 DNS 监听候选地址：若当前配置已在候选列表中则排在首位，防止无谓切换触发 UAC。</summary>
    public static IReadOnlyList<IPAddress> CandidatesFor(GuardConfig? config)
    {
        var defaults = Candidates();
        if (config is null) return defaults;
        try
        {
            var current = DnsEndpoint.Parse(config.Dns.MihomoDnsListen).Address;
            if (defaults.Any(a => a.Equals(current)))
                return new[] { current }.Concat(defaults.Where(a => !a.Equals(current))).ToArray();
        }
        catch { }
        return defaults;
    }

    // A v6 wildcard may be dual mode; the owner table cannot prove v6-only. Treat it as
    // overlapping IPv4 too, then let the actual exclusive bind decide availability.
    public static bool Overlaps(IPEndPoint left, IPEndPoint right)
        => left.Port == right.Port && (left.Address.Equals(right.Address)
            || left.Address.Equals(IPAddress.IPv6Any) || right.Address.Equals(IPAddress.IPv6Any)
            || left.AddressFamily == right.AddressFamily && (left.Address.Equals(IPAddress.Any) || right.Address.Equals(IPAddress.Any)));

    public static bool Trusted(OwnedEndpoint endpoint, CoreIdentity identity)
        => endpoint.Pid == identity.Pid && endpoint.StartTimeUtcTicks != 0
            && endpoint.StartTimeUtcTicks == identity.StartTimeUtcTicks && endpoint.ProcessPath is not null
            && string.Equals(endpoint.ProcessPath, identity.ExePath, StringComparison.OrdinalIgnoreCase);

    public static bool Owns(IPEndPoint expected, ProtocolType protocol, IReadOnlyList<OwnedEndpoint> endpoints, CoreIdentity identity)
    {
        var matching = endpoints.Where(e => e.Protocol == protocol && Overlaps(e.Local, expected)).ToArray();
        return matching.Any(e => e.Local.Equals(expected) && Trusted(e, identity))
            && matching.All(e => e.Local.Equals(expected) && Trusted(e, identity));
    }

    public static bool TryBind(IPAddress candidate)
    {
        try
        {
            var endpoint = DnsEndpoint.Parse(new IPEndPoint(candidate, 53).ToString());
            using var tcp = new Socket(candidate.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
            using var udp = new Socket(candidate.AddressFamily, SocketType.Dgram, ProtocolType.Udp) { ExclusiveAddressUse = true };
            if (candidate.AddressFamily == AddressFamily.InterNetworkV6) { tcp.DualMode = false; udp.DualMode = false; }
            tcp.Bind(endpoint); tcp.Listen(1); udp.Bind(endpoint);
            return true;
        }
        catch { return false; }
    }

    internal static bool TryBindCore(string exe, IPAddress candidate, string dataDir, CoreIdentity? trustedIdentity = null)
    {
        if (candidate.AddressFamily == AddressFamily.InterNetworkV6 && !Socket.OSSupportsIPv6) return false;
        try
        {
            if (Port53Conflicts(new IPEndPoint(candidate, 53), trustedIdentity: trustedIdentity).Count > 0) return false;
        }
        catch { return false; }
        if (!TryBind(candidate)) return false;
        var directory = Path.Combine(dataDir, "core", "dns-bind", Guid.NewGuid().ToString("N"));
        try
        {
            new SubscriptionFiles().SecureDirectory(directory);
            var configPath = Path.Combine(directory, "config.yaml");
            var root = new YamlDotNet.RepresentationModel.YamlMappingNode
            {
                { "mode", BuiltinConfig.Text("rule") }, { "ipv6", BuiltinConfig.Flag(false) }, { "mixed-port", BuiltinConfig.Number(0) },
                { "external-controller-pipe", BuiltinConfig.Text(@"\\.\pipe\aeg-dns-" + Guid.NewGuid().ToString("N")) },
                { "dns", new YamlDotNet.RepresentationModel.YamlMappingNode {
                    { "enable", BuiltinConfig.Flag(true) }, { "listen", BuiltinConfig.Text(new IPEndPoint(candidate, 53).ToString()) },
                    { "enhanced-mode", BuiltinConfig.Text("redir-host") },
                    { "nameserver", BuiltinConfig.Strings(new[] { "rcode://refused" }) } } },
                { "rules", BuiltinConfig.Strings(new[] { "MATCH,REJECT" }) }
            };
            File.WriteAllText(configPath, BuiltinConfig.Serialize(root));
            using var process = ProcessStarter.StartInJob(exe, CoreRuntime.Arguments(configPath, directory), directory, CoreRuntime.EnvironmentBlock());
            var identity = new CoreIdentity(process.Process.Id, process.Process.StartTime.ToUniversalTime().Ticks, Path.GetFullPath(exe), "", "");
            var timer = Stopwatch.StartNew();
            while (timer.Elapsed < TimeSpan.FromSeconds(5) && !process.Process.HasExited)
            {
                var snapshot = TcpOwners.ReadListeners();
                if (new[] { ProtocolType.Tcp, ProtocolType.Udp }.All(p => Owns(new(candidate, 53), p, snapshot, identity))) return true;
                Thread.Sleep(50);
            }
            return false;
        }
        catch { return false; }
        finally
        {
            var deleted = false;
            for (var i = 0; i < 3 && !deleted; i++)
            {
                try { if (Directory.Exists(directory)) Directory.Delete(directory, true); deleted = true; }
                catch { if (i < 2) Thread.Sleep(100); }
            }
            if (!deleted) System.Diagnostics.Trace.TraceWarning("dns-bind-cleanup-pending");
        }
    }

    public static DnsValidationResult SelectCandidate(Func<IPAddress, DnsValidationResult> validate)
        => SelectCandidate(Candidates(), validate);

    /// <summary>按当前配置的粘性顺序依次验证 DNS 候选地址，返回首个可用项。</summary>
    public static DnsValidationResult SelectCandidateFor(GuardConfig? config, Func<IPAddress, DnsValidationResult> validate)
        => SelectCandidate(CandidatesFor(config), validate);

    private static DnsValidationResult SelectCandidate(IReadOnlyList<IPAddress> candidates, Func<IPAddress, DnsValidationResult> validate)
    {
        foreach (var candidate in candidates)
        {
            var result = validate(candidate);
            if (result.Ok) return result;
        }
        return new(false, "dns-candidates-exhausted", "");
    }

    public static DnsValidationResult Validate(GuardConfig config, IPAddress candidate)
        => Validate(config, candidate, true);

    public static DnsValidationResult ValidateBeforeNrpt(GuardConfig config, IPAddress candidate)
        => Validate(config, candidate, false);

    internal static DnsValidationResult Validate(GuardConfig config, IPAddress candidate, bool checkSystem,
        Func<GuardConfig, CoreIdentity?>? readIdentity = null)
    {
        var listen = new IPEndPoint(candidate, 53).ToString();
        try
        {
            var endpoint = DnsEndpoint.Parse(listen);
            var identity = (readIdentity ?? CoreHost.ReadIdentity)(config);
            if (identity is null) return new(false, "dns-identity", listen, "自带内核未运行或身份未通过校验");
            var endpoints = TcpOwners.ReadListeners();
            if (new[] { ProtocolType.Tcp, ProtocolType.Udp }.Any(p => !Owns(endpoint, p, endpoints, identity)))
                return new(false, "dns-owner", listen, DescribePort53ConflictOrNull(endpoint, endpoints, identity) ?? "本机 53 端口未由自带内核独占监听");
            return Evaluate(config, listen, DnsQuery.QueryValidated, DnsQuery.QueryTcp, SystemResolve, checkSystem);
        }
        catch { return new(false, "dns-validation", listen, "本机域名保护校验异常"); }
    }

    public static IReadOnlyList<OwnedEndpoint> Conflicts(GuardConfig config, IReadOnlyList<OwnedEndpoint> endpoints)
    {
        var identity = CoreHost.ReadIdentity(config);
        var targets = new[] { DnsEndpoint.Parse(config.Dns.MihomoDnsListen) }
            .Concat(new[] { config.Mihomo.ProtectedListener, config.Mihomo.ProbeListener, config.Mihomo.ToolsListener }
                .Select(s => new IPEndPoint(IPAddress.Parse(s.BindHost), s.Port))).ToArray();
        return endpoints.Where(e => targets.Any(t => Overlaps(e.Local, t)) && (identity is null || !Trusted(e, identity))).ToArray();
    }

    /// <summary>返回与目标本机 DNS 端口（53）重叠且不属于可信自带内核的监听项。</summary>
    public static IReadOnlyList<OwnedEndpoint> Port53Conflicts(
        IPEndPoint? expected = null,
        IReadOnlyList<OwnedEndpoint>? endpoints = null,
        CoreIdentity? trustedIdentity = null)
    {
        var list = endpoints ?? TcpOwners.ReadListeners();
        var targets = expected is null ? Candidates().Select(ip => new IPEndPoint(ip, 53)).ToArray() : new[] { expected };
        return list.Where(e => targets.Any(t => Overlaps(e.Local, t)) && (trustedIdentity is null || !Trusted(e, trustedIdentity))).ToArray();
    }

    /// <summary>判断当前配置的本机 DNS 端口（53）是否存在不属于可信自带内核的外部占用或重叠监听。</summary>
    public static bool HasExternalPort53Conflict(
        GuardConfig config,
        CoreIdentity? trustedIdentity = null,
        IReadOnlyList<OwnedEndpoint>? endpoints = null)
    {
        try
        {
            var current = DnsEndpoint.Parse(config.Dns.MihomoDnsListen);
            return Port53Conflicts(current, endpoints, trustedIdentity).Count > 0;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>检查除当前配置地址外，是否还有无 53 端口冲突且可独占绑定的回环 DNS 候选（如 [::1]:53）。</summary>
    public static bool HasAlternateCandidate(
        GuardConfig config,
        IReadOnlyList<OwnedEndpoint>? endpoints = null,
        Func<IPAddress, bool>? tryBind = null,
        CoreIdentity? trustedIdentity = null)
    {
        try
        {
            IPAddress? current = null;
            try { current = DnsEndpoint.Parse(config.Dns.MihomoDnsListen).Address; } catch { }
            var list = endpoints ?? TcpOwners.ReadListeners();
            var bind = tryBind ?? TryBind;
            foreach (var ip in Candidates())
            {
                if (current is not null && ip.Equals(current)) continue;
                if (ip.AddressFamily == AddressFamily.InterNetworkV6 && tryBind is null && !Socket.OSSupportsIPv6) continue;
                if (Port53Conflicts(new IPEndPoint(ip, 53), list, trustedIdentity).Count == 0 && bind(ip))
                    return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static (IReadOnlyList<string> Names, bool HasHotspot, bool HasVirtualNetwork) CollectPort53ConflictNames(
        IPEndPoint? expected,
        IReadOnlyList<OwnedEndpoint>? endpoints,
        CoreIdentity? trustedIdentity,
        Func<int, IReadOnlyList<string>>? servicesForPid,
        Func<int, string?>? imageNameForPid,
        Func<bool>? isVirtualNetworkRunning)
    {
        var list = endpoints ?? TcpOwners.ReadListeners();
        var conflicts = Port53Conflicts(expected, list, trustedIdentity);
        if (conflicts.Count == 0) return (Array.Empty<string>(), false, false);

        var svcLookup = servicesForPid;
        var hasVirtualNet = isVirtualNetworkRunning?.Invoke() ?? false;
        if (svcLookup is null)
        {
            var runningServices = ServiceLookup.RunningServicesByPid();
            svcLookup = pid => runningServices.TryGetValue(pid, out var s) ? s : Array.Empty<string>();
            if (isVirtualNetworkRunning is null)
                hasVirtualNet = ServiceLookup.HasRunningVirtualNetworkService(runningServices);
        }

        var names = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hasHotspot = false;
        foreach (var group in conflicts.GroupBy(e => e.Pid))
        {
            var path = group.Select(x => x.ProcessPath).FirstOrDefault(p => !string.IsNullOrWhiteSpace(p));
            var (label, isHotspot) = ServiceLookup.DescribeProcess(group.Key, path, imageNameForPid, svcLookup);
            if (isHotspot) hasHotspot = true;
            if (!string.IsNullOrWhiteSpace(label) && seen.Add(label))
                names.Add(label);
        }
        return (names, hasHotspot, hasVirtualNet);
    }

    /// <summary>检测到 53 端口冲突时返回带服务/进程定位的可读提示，无冲突或读取失败返回 null。</summary>
    public static string? DescribePort53ConflictOrNull(
        IPEndPoint? expected = null,
        IReadOnlyList<OwnedEndpoint>? endpoints = null,
        CoreIdentity? trustedIdentity = null,
        Func<int, IReadOnlyList<string>>? servicesForPid = null,
        Func<int, string?>? imageNameForPid = null,
        Func<bool>? isVirtualNetworkRunning = null)
    {
        try
        {
            var (names, hasHotspot, virtualNet) = CollectPort53ConflictNames(
                expected, endpoints, trustedIdentity, servicesForPid, imageNameForPid, isVirtualNetworkRunning);
            if (names.Count == 0) return null;
            if (hasHotspot && virtualNet)
                return $"本机 DNS 端口 53 被 WSL2 / Hyper-V 主机网络服务链（hns → {string.Join("、", names)}）占用，且回环候选（含 [::1]:53）均不可用。请确认系统已启用 IPv6 回环，或在管理员终端依次执行 wsl --shutdown、net stop hns、net stop SharedAccess 后再点「一键修复」[dns-candidates-exhausted]";
            return hasHotspot
                ? $"本机 DNS 端口 53 被 Windows 移动热点 / 网络共享服务（{string.Join("、", names)}）占用，请先关闭 Windows「移动热点」或在管理员终端停止 SharedAccess 服务后再点「一键修复」[dns-candidates-exhausted]"
                : $"本机 DNS 端口 53 被其他程序占用（{string.Join("、", names)}），请先关闭它们的 DNS/TUN 功能或退出后再点「一键修复」[dns-candidates-exhausted]";
        }
        catch
        {
            return null;
        }
    }

    /// <summary>识别与候选本机 DNS 端口（53）冲突的进程文件名或服务名，用于给出可读排障提示。</summary>
    public static string DescribePort53Conflicts(IReadOnlyList<OwnedEndpoint>? endpoints = null)
        => DescribePort53ConflictOrNull(null, endpoints) ?? HostResult.DescribeFailure("dns-candidates-exhausted");

    /// <summary>为「复制求助信息」生成不含 IP 的 53 端口占用摘要。</summary>
    public static string DescribePort53SummaryForHelp(
        IReadOnlyList<OwnedEndpoint>? endpoints = null,
        Func<int, IReadOnlyList<string>>? servicesForPid = null,
        Func<int, string?>? imageNameForPid = null,
        CoreIdentity? trustedIdentity = null)
    {
        try
        {
            var (names, _, _) = CollectPort53ConflictNames(null, endpoints, trustedIdentity, servicesForPid, imageNameForPid, null);
            return names.Count == 0 ? "无" : string.Join("、", names);
        }
        catch
        {
            return "读取失败";
        }
    }

    internal static bool? SystemResolve(string host)
    {
        try { return Dns.GetHostAddressesAsync(host).WaitAsync(TimeSpan.FromSeconds(4)).GetAwaiter().GetResult().Length > 0; }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.HostNotFound or SocketError.NoData) { return false; }
        catch { return null; }
    }

    internal static DnsValidationResult Evaluate(GuardConfig config, string listen,
        Func<string, int, string, int, DnsQuery.Answer> udp, Func<string, int, string, int, DnsQuery.Answer> tcp,
        Func<string, bool?> system, bool checkSystem = true)
    {
        var endpoint = DnsEndpoint.Parse(listen);
        var result = DnsPathVerdict.Evaluate(endpoint.Address.ToString(), endpoint.Port, config.Dns.BlockedDomains(), udp, tcp, system, checkSystem);
        return new(result.Ok, result.Code, listen, result.Detail, result.Evidence);
    }
}
