namespace Aeg.Core;

/// <summary>
/// The Mihomo controller API does not expose the DNS block or the listener list
/// (verified against v1.19.33: /configs returns ports, tun, mode but no dns/listeners).
/// So DNS must be read from the runtime config file the client actually generated.
/// This is a deliberately narrow reader for that structure, not a general YAML parser.
/// </summary>
public sealed class RuntimeDnsConfig
{
    public string SourcePath { get; init; } = "";
    public string? Listen { get; init; }
    public bool? RespectRules { get; init; }
    public List<string> Nameserver { get; init; } = new();
    public List<string> DefaultNameserver { get; init; } = new();
    public List<string> ProxyServerNameserver { get; init; } = new();
    public List<string> DirectNameserver { get; init; } = new();
    public List<string> Fallback { get; init; } = new();
    public List<string> NameserverPolicyKeys { get; init; } = new();
    public List<string> TunDnsHijack { get; init; } = new();

    public static RuntimeDnsConfig? TryLoad(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
        var lines = File.ReadAllLines(path);
        var dnsStart = Array.FindIndex(lines, l => l.TrimEnd() == "dns:" || l.StartsWith("dns:"));
        if (dnsStart < 0) return null;

        var block = new List<string>();
        for (var i = dnsStart + 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (line.Length > 0 && !char.IsWhiteSpace(line[0])) break;
            block.Add(line);
        }

        string? listen = null;
        bool? respectRules = null;
        var lists = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        string? current = null;
        var policyKeys = new List<string>();

        foreach (var raw in block)
        {
            if (string.IsNullOrWhiteSpace(raw) || raw.TrimStart().StartsWith("#")) continue;
            var indent = raw.Length - raw.TrimStart().Length;
            var text = raw.Trim();

            if (text.StartsWith("- "))
            {
                if (current is not null && lists.TryGetValue(current, out var list))
                    list.Add(Unquote(text[2..]));
                continue;
            }

            var colon = text.IndexOf(':');
            if (colon <= 0) continue;
            var key = text[..colon].Trim();
            var value = text[(colon + 1)..].Trim();

            if (indent <= 2 && value.Length == 0)
            {
                current = key;
                if (!lists.ContainsKey(key)) lists[key] = new List<string>();
                continue;
            }

            // 支持 YAML 单行数组写法（例如 default-nameserver: [system, 223.5.5.5]），避免漏检明文或被禁止 DNS。
            if (indent <= 2 && value.StartsWith('[') && value.EndsWith(']'))
            {
                current = null;
                if (!lists.TryGetValue(key, out var flowList)) lists[key] = flowList = new List<string>();
                foreach (var item in value[1..^1].Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    var cleaned = Unquote(item);
                    if (cleaned.Length > 0) flowList.Add(cleaned);
                }
                continue;
            }

            current = null;
            switch (key)
            {
                case "listen": listen = Unquote(value); break;
                case "respect-rules": respectRules = value.Equals("true", StringComparison.OrdinalIgnoreCase); break;
                case "nameserver-policy":
                    // flow-style map on one line: { ".claude.ai": [...] }
                    policyKeys.AddRange(ExtractPolicyKeys(value));
                    break;
                default:
                    if (indent > 2 && lists.ContainsKey("nameserver-policy"))
                        policyKeys.Add(Unquote(key));
                    break;
            }
        }

        List<string> Get(string name) => lists.TryGetValue(name, out var l) ? l : new List<string>();

        return new RuntimeDnsConfig
        {
            SourcePath = path!,
            Listen = listen,
            RespectRules = respectRules,
            Nameserver = Get("nameserver"),
            DefaultNameserver = Get("default-nameserver"),
            ProxyServerNameserver = Get("proxy-server-nameserver"),
            DirectNameserver = Get("direct-nameserver"),
            Fallback = Get("fallback"),
            NameserverPolicyKeys = policyKeys.Distinct().ToList(),
            TunDnsHijack = Get("dns-hijack")
        };
    }

    private static IEnumerable<string> ExtractPolicyKeys(string value)
    {
        var start = value.IndexOf('{');
        var end = value.LastIndexOf('}');
        if (start < 0 || end <= start) yield break;
        var inner = value[(start + 1)..end];
        foreach (var part in inner.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            var colon = part.IndexOf(':');
            if (colon > 0) yield return Unquote(part[..colon].Trim());
        }
    }

    private static string Unquote(string s)
        => s.Trim().Trim('"').Trim('\'');

    public static bool IsEncrypted(string server)
        => server.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
           || server.StartsWith("tls://", StringComparison.OrdinalIgnoreCase)
           || server.StartsWith("quic://", StringComparison.OrdinalIgnoreCase)
           || server.StartsWith("h3://", StringComparison.OrdinalIgnoreCase);

    public static bool IsForbiddenScheme(string server, IReadOnlyList<string> forbidden)
        => forbidden.Any(f => server.StartsWith(f, StringComparison.OrdinalIgnoreCase))
           || server.Equals("system", StringComparison.OrdinalIgnoreCase);

    public static bool IsPlainUdp(string server)
    {
        var hash = server.IndexOf('#');
        var core = (hash >= 0 ? server[..hash] : server).Trim();
        return core.Length > 0 && !core.Contains("://");
    }
}
