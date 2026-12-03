using System.Text.Json;

namespace Aeg.Core.Mihomo;

/// <summary>
/// Read-mostly wrapper over the Mihomo controller. The only write operations are the ones the
/// quarantine sequence needs (selecting the reject proxy, closing protected connections).
/// </summary>
public sealed class MihomoClient : IDisposable
{
    private readonly IMihomoTransport _transport;

    public MihomoClient(IMihomoTransport transport) => _transport = transport;

    public string TransportDescription => _transport.Description;

    public static MihomoClient FromConfig(GuardConfig cfg)
        => new(TransportFactory.Create(cfg));

    public string Raw(string method, string path, string? body = null, TimeSpan? readTimeout = null)
    {
        var resp = readTimeout.HasValue ? _transport.Send(method, path, body, readTimeout) : _transport.Send(method, path, body);
        if (!resp.IsSuccess)
            throw new MihomoException((int)resp.StatusCode, $"{method} {path} failed with HTTP {resp.StatusCode}");
        return resp.Body;
    }

    public JsonDocument GetJson(string path) => JsonDocument.Parse(Raw("GET", path));

    public string? TryGetVersion()
    {
        try
        {
            using var doc = GetJson("/version");
            return doc.RootElement.TryGetProperty("version", out var v) ? v.GetString() : null;
        }
        catch { return null; }
    }

    /// <summary>Reads the group; returns null only when the group does not exist (HTTP 404).</summary>
    public GroupSnapshot? TryGetGroup(string name)
    {
        try
        {
            using var doc = GetJson($"/proxies/{Uri.EscapeDataString(name)}");
            var members = new List<string>();
            if (doc.RootElement.TryGetProperty("all", out var all) && all.ValueKind == JsonValueKind.Array)
                members = all.EnumerateArray().Select(e => e.GetString() ?? "").Where(s => s.Length > 0).ToList();
            var now = doc.RootElement.TryGetProperty("now", out var n) ? n.GetString() : null;
            return new GroupSnapshot(members, now);
        }
        catch (MihomoException ex) when (ex.StatusCode == 404) { return null; }
    }

    public IReadOnlyList<string> GetGroupMembers(string group)
    {
        using var doc = GetJson($"/proxies/{Uri.EscapeDataString(group)}");
        if (!doc.RootElement.TryGetProperty("all", out var all) || all.ValueKind != JsonValueKind.Array)
            return Array.Empty<string>();
        return all.EnumerateArray().Select(e => e.GetString() ?? "").Where(s => s.Length > 0).ToArray();
    }

    public string? GetGroupNow(string group)
    {
        using var doc = GetJson($"/proxies/{Uri.EscapeDataString(group)}");
        return doc.RootElement.TryGetProperty("now", out var now) ? now.GetString() : null;
    }

    public bool SelectProxy(string group, string name)
    {
        var body = JsonSerializer.Serialize(new { name });
        var resp = _transport.Send("PUT", $"/proxies/{Uri.EscapeDataString(group)}", body);
        return resp.IsSuccess;
    }

    /// <summary>
    /// The general-purpose inbound ordinary apps can use (mixed-port, else the HTTP port).
    /// 0 when neither is open.
    /// </summary>
    public int GetGeneralProxyPort()
    {
        using var doc = GetJson("/configs");
        int Port(string name) => doc.RootElement.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Number ? p.GetInt32() : 0;
        var mixed = Port("mixed-port");
        return mixed > 0 ? mixed : Port("port");
    }

    /// <summary>The rules the core is actually enforcing, in order (GET /rules).</summary>
    public IReadOnlyList<RuntimeRule> GetRules()
    {
        using var doc = GetJson("/rules");
        if (!doc.RootElement.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array)
            return Array.Empty<RuntimeRule>();
        string S(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
        return rules.EnumerateArray().Select(r => new RuntimeRule(S(r, "type"), S(r, "payload"), S(r, "proxy"))).ToList();
    }

    /// <summary>Switches the running mode (rule / global / direct) via PATCH /configs.</summary>
    public bool SetMode(string mode)
    {
        var body = JsonSerializer.Serialize(new { mode });
        var resp = _transport.Send("PATCH", "/configs", body);
        return resp.IsSuccess;
    }

    public string? GetMode()
    {
        try
        {
            using var doc = GetJson("/configs");
            return doc.RootElement.TryGetProperty("mode", out var m) ? m.GetString() : null;
        }
        catch { return null; }
    }

    /// <summary>
    /// Runs a delay test against a specific node through the controller. Returns null on timeout
    /// or error (node unreachable), or the delay in milliseconds when it answers. Uses a neutral
    /// 204 endpoint so the result reflects the node's reachability, not a specific service.
    /// </summary>
    public int? TestNodeDelay(string nodeName, int timeoutMs = 6000)
    {
        try
        {
            var path = $"/proxies/{Uri.EscapeDataString(nodeName)}/delay" +
                       $"?url={Uri.EscapeDataString("https://www.gstatic.com/generate_204")}" +
                       $"&timeout={timeoutMs}";
            var body = Raw("GET", path, readTimeout: TimeSpan.FromMilliseconds(Math.Max(timeoutMs + 3000, 6000)));
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("delay", out var d) && d.ValueKind == JsonValueKind.Number)
                return d.GetInt32();
            return null; // {"message":"Timeout"} or similar
        }
        catch { return null; }
    }

    /// <summary>Lists all proxy names (nodes + groups), used by the node picker.</summary>
    public IReadOnlyList<string> ListProxies()
    {
        try
        {
            using var doc = GetJson("/proxies");
            if (!doc.RootElement.TryGetProperty("proxies", out var proxies))
                return Array.Empty<string>();
            var names = new List<string>();
            foreach (var p in proxies.EnumerateObject())
                names.Add(p.Name);
            return names;
        }
        catch { return Array.Empty<string>(); }
    }

    private static readonly HashSet<string> NonNodeTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Selector", "URLTest", "Fallback", "LoadBalance", "Relay",
        "Direct", "Reject", "RejectDrop", "Compatible", "Pass", "Dns"
    };

    /// <summary>
    /// Real nodes in subscription order (GLOBAL lists them in config order; the /proxies map does
    /// not). Null when the controller could not answer: a failed read must never look like "every
    /// node is gone".
    /// </summary>
    public IReadOnlyList<string>? TryListNodes()
    {
        try
        {
            using var doc = GetJson("/proxies");
            if (!doc.RootElement.TryGetProperty("proxies", out var proxies)) return null;
            var nodes = new List<string>();
            foreach (var p in proxies.EnumerateObject())
                if (p.Value.TryGetProperty("type", out var t) && !NonNodeTypes.Contains(t.GetString() ?? ""))
                    nodes.Add(p.Name);

            if (proxies.TryGetProperty("GLOBAL", out var global) && global.TryGetProperty("all", out var all)
                && all.ValueKind == JsonValueKind.Array)
            {
                var position = all.EnumerateArray().Select((e, i) => (Name: e.GetString() ?? "", i))
                    .GroupBy(x => x.Name).ToDictionary(g => g.Key, g => g.First().i);
                return nodes.OrderBy(n => position.TryGetValue(n, out var i) ? i : int.MaxValue).ToList();
            }
            return nodes;
        }
        catch { return null; }
    }

    /// <summary>
    /// Delay of every member of a group in one call (GET /group/x/delay). Members that time out
    /// are simply absent. Empty on failure.
    /// </summary>
    public IReadOnlyDictionary<string, int> TestGroupDelay(string group, int timeoutMs = 5000)
    {
        var result = new Dictionary<string, int>();
        try
        {
            var path = $"/group/{Uri.EscapeDataString(group)}/delay" +
                       $"?url={Uri.EscapeDataString("https://www.gstatic.com/generate_204")}&timeout={timeoutMs}";
            using var doc = JsonDocument.Parse(Raw("GET", path, readTimeout: TimeSpan.FromMilliseconds(Math.Max(timeoutMs + 3000, 8000))));
            foreach (var p in doc.RootElement.EnumerateObject())
                if (p.Value.ValueKind == JsonValueKind.Number) result[p.Name] = p.Value.GetInt32();
        }
        catch { }
        return result;
    }

    public JsonDocument GetConnections() => GetJson("/connections");

    public static IEnumerable<JsonElement> ReadConnections(JsonElement root)
    {
        if (!root.TryGetProperty("connections", out var list) || list.ValueKind == JsonValueKind.Null) return [];
        if (list.ValueKind != JsonValueKind.Array) throw new InvalidDataException("Invalid connections response");
        return list.EnumerateArray();
    }

    /// <summary>Open connections whose chain passes through this group.</summary>
    public IReadOnlyList<string> ConnectionsThrough(string group)
    {
        var ids = new List<string>();
        try
        {
            using var doc = GetConnections();
            foreach (var c in ReadConnections(doc.RootElement))
            {
                if (!c.TryGetProperty("chains", out var chains) || chains.ValueKind != JsonValueKind.Array) continue;
                if (chains.EnumerateArray().Any(e => e.GetString() == group) && c.TryGetProperty("id", out var id))
                    ids.Add(id.GetString() ?? "");
            }
        }
        catch { }
        return ids;
    }

    public bool CloseConnection(string id)
    {
        var resp = _transport.Send("DELETE", $"/connections/{Uri.EscapeDataString(id)}");
        return resp.IsSuccess;
    }

    public void Dispose() => _transport.Dispose();
}

public sealed record GroupSnapshot(IReadOnlyList<string> Members, string? Now);

public sealed record RuntimeRule(string Type, string Payload, string Proxy);

/// <summary>
/// Is every Claude domain rejected on the ordinary (non-protected) proxy path? Pure, shared by
/// PF-25 and RT-16. Each domain needs a DomainSuffix/Domain REJECT rule, and all of them must sit
/// before the first rule that sends anything elsewhere, so no earlier rule can route Claude out
/// directly. A subscription refresh that replaces our rules is exactly what this catches.
/// </summary>
public static class ClaudeRejectRules
{
    public static bool EvaluateProcessRules(IReadOnlyList<RuntimeRule> rules, IReadOnlyList<string> patterns, string rejectName, out string detail)
    {
        var head = rules.TakeWhile(r => r.Proxy.Equals(rejectName, StringComparison.OrdinalIgnoreCase)).ToList();
        var missing = patterns.Count(pattern => !head.Any(r =>
            r.Type.Equals("ProcessPathRegex", StringComparison.OrdinalIgnoreCase)
            && r.Payload.Equals(pattern, StringComparison.Ordinal)));
        if (missing != 0)
        {
            detail = $"Claude 程序走普通端口不会被拒绝：{missing} 条进程拒绝规则缺失或顺序错误，需要重新写入";
            return false;
        }
        detail = $"{patterns.Count} 条进程拒绝规则有效";
        return true;
    }

    public static bool Evaluate(IReadOnlyList<RuntimeRule> rules, IReadOnlyList<string> claudeDomains, string rejectName, out string detail)
    {
        if (rules.Count == 0) { detail = "运行规则为空"; return false; }

        var firstNonReject = -1;
        for (var i = 0; i < rules.Count; i++)
            if (!rules[i].Proxy.Equals(rejectName, StringComparison.OrdinalIgnoreCase)) { firstNonReject = i; break; }
        var head = firstNonReject < 0 ? rules : rules.Take(firstNonReject).ToList();

        var missing = claudeDomains.Where(d => !head.Any(r =>
                (r.Type.Equals("DomainSuffix", StringComparison.OrdinalIgnoreCase) || r.Type.Equals("Domain", StringComparison.OrdinalIgnoreCase))
                && r.Payload.Trim('.').Equals(d.Trim('.'), StringComparison.OrdinalIgnoreCase)))
            .ToList();

        if (missing.Count > 0)
        {
            var anywhere = missing.Where(d => rules.Any(r => r.Payload.Trim('.').Equals(d, StringComparison.OrdinalIgnoreCase))).ToList();
            detail = anywhere.Count > 0
                ? $"以下 Claude 域名的拒绝规则不在最前面（前面已有放行规则）：{string.Join(",", missing)}"
                : $"缺少以下 Claude 域名的拒绝规则：{string.Join(",", missing)}（订阅更新可能覆盖了配置）";
            return false;
        }
        detail = $"{claudeDomains.Count} 个 Claude 域名均在最前面被拒绝（共 {rules.Count} 条规则）";
        return true;
    }

    /// <summary>检查 IP-CIDR / IP-CIDR6 拒绝规则是否位于非受保护入口的头部拒绝段（V3-C3）。</summary>
    public static bool EvaluateCidrRejectRules(IReadOnlyList<RuntimeRule> rules, IReadOnlyList<string> cidrs, string rejectName, out string detail)
    {
        if (cidrs.Count == 0) { detail = "未配置受管 IP 段拒绝规则"; return true; }
        var head = rules.TakeWhile(r => r.Proxy.Equals(rejectName, StringComparison.OrdinalIgnoreCase)).ToList();
        var missing = cidrs.Where(cidr => !head.Any(r =>
            Monitor.HostRoutePolicy.NormalizeRuleType(r.Type) == Monitor.HostRoutePolicy.NormalizeRuleType(DnsSection.CidrRuleType(cidr))
            && r.Payload.Trim().Equals(cidr.Trim(), StringComparison.OrdinalIgnoreCase))).ToList();
        if (missing.Count > 0)
        {
            detail = $"缺少受管 IP 段拒绝规则或顺序被改动：{string.Join(",", missing)}";
            return false;
        }
        detail = $"{cidrs.Count} 条受管 IP 段拒绝规则有效";
        return true;
    }

    /// <summary>按当前配置剥离合法的所有权拒绝与 B8 7901 受管前缀，以便后续复用普通入口 REJECT 前缀校验。</summary>
    public static bool TryStripManagedPrefix(GuardConfig config, IReadOnlyList<RuntimeRule> rules, out IReadOnlyList<RuntimeRule> stripped, out string? error)
    {
        stripped = rules;
        error = null;
        var rest = rules;
        if (config.Clash.Mode == "builtin")
        {
            var ownerRules = Clash.BuiltinConfig.OwnerRejectRules(config);
            if (ownerRules.Length > 0)
            {
                if (rest.Count < ownerRules.Length || !rest.Take(ownerRules.Length).Select(r =>
                        Monitor.HostRoutePolicy.NormalizeRuleType(r.Type) == "PROCESSPATHREGEX"
                            ? "PROCESS-PATH-REGEX," + r.Payload + "," + r.Proxy : "invalid").SequenceEqual(ownerRules))
                {
                    error = "多账号进程拒绝前缀缺失或被篡改";
                    return false;
                }
                rest = rest.Skip(ownerRules.Length).ToList();
            }
        }
        return Monitor.HostRoutePolicy.TryStripVerifiedB8Prefix(config, rest, out stripped, out error);
    }
}

public sealed class MihomoException : Exception
{
    public int StatusCode { get; }
    public MihomoException(int status, string message) : base(message) => StatusCode = status;
}
