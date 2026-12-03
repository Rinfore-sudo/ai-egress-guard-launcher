using System.Text;
using System.Text.Json.Serialization;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.RepresentationModel;

namespace Aeg.Core.Clash;

public sealed class SubscriptionEmptyException : IOException
{
    public SubscriptionEmptyException() : base("订阅返回了 0 个节点。可能是机场限制了客户端类型，或者订阅已过期、流量已用完。请先在原来的代理软件里确认这个订阅能正常更新出节点。") { }
    // W43 C1: every entry was skipped (direct-style types or addresses on this computer).
    internal SubscriptionEmptyException(bool allSkipped) : base(allSkipped
        ? "订阅里没有能用的代理线路：里面的条目都是直连、拒绝这类特殊条目，或者指向这台电脑自己的地址。请确认复制的是机场提供的 Clash/Mihomo 订阅链接。"
        : "订阅返回了 0 个节点。可能是机场限制了客户端类型，或者订阅已过期、流量已用完。请先在原来的代理软件里确认这个订阅能正常更新出节点。") { }
}

public sealed class SubscriptionNodes
{
    private readonly YamlMappingNode _document;
    [JsonIgnore] public IReadOnlyList<string> Names { get; }
    /// <summary>W43 C1/C6: entries left out because they are not usable proxies. Count only, never names.</summary>
    [JsonIgnore] public int SkippedCount { get; }
    /// <summary>
    /// W45: the subscription's own encrypted DNS servers for looking up where its line servers are
    /// (<c>dns.proxy-server-nameserver</c>, then <c>dns.nameserver</c>), filtered by
    /// <see cref="ClashSubscription.SafeProxyDns"/>. Empty when there are none. Only ever used for the
    /// line servers' own names: the provider controls those servers anyway, and Claude's names are
    /// refused locally without asking any upstream.
    /// </summary>
    [JsonIgnore] public IReadOnlyList<string> ProxyDns { get; }
    // Return independent trees so callers cannot mutate the validated collection.
    [JsonIgnore] public IReadOnlyList<YamlMappingNode> Nodes => Load().Children["proxies"] is YamlSequenceNode sequence
        ? sequence.Children.Cast<YamlMappingNode>().ToArray() : throw new InvalidOperationException();
    internal SubscriptionNodes(YamlMappingNode document, string[] names, int skipped = 0, IReadOnlyList<string>? proxyDns = null)
    {
        _document = document; Names = Array.AsReadOnly(names); SkippedCount = skipped;
        ProxyDns = Array.AsReadOnly((proxyDns ?? []).ToArray());
    }
    public string ToYaml()
    {
        using var writer = new StringWriter();
        new YamlStream(new YamlDocument(_document)).Save(writer, false);
        return writer.ToString().Replace("\r\n", "\n");
    }
    private YamlMappingNode Load() { var stream = new YamlStream(); stream.Load(new StringReader(ToYaml())); return (YamlMappingNode)stream.Documents[0].RootNode; }
    public override string ToString() => "SubscriptionNodes";
}

public static class ClashSubscription
{
    /// <summary>
    /// W43 C1: outbound types that reach a remote proxy server. Checked against the bundled
    /// Mihomo v1.19.33 with <c>-t</c>: it also accepts direct, dns and reject (local outcomes,
    /// never a proxy) and the overlay networks easytier, zerotier and tailscale (they join a
    /// virtual LAN instead of naming a server); those are left out on purpose. Matching is
    /// ordinal because Mihomo's own type switch is case-sensitive.
    /// </summary>
    public static readonly IReadOnlySet<string> ProxyTypes = new HashSet<string>(StringComparer.Ordinal)
    {
        "ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "wireguard", "snell",
        "http", "socks5", "ssh", "anytls", "mieru", "sudoku", "masque", "trusttunnel"
    };

    /// <summary>W43 C6: names with control characters (line breaks included) never reach configs, logs or dialogs.</summary>
    public static bool HasControlCharacters(string text) => text.Any(c => char.IsControl(c) || c is '\u2028' or '\u2029');

    /// <summary>
    /// W43 C1: an empty server, "localhost" (and *.localhost), a loopback address or an
    /// unspecified address (0.0.0.0/8, ::). Such a "proxy" is a port on this computer, for
    /// example another proxy program, so its exit was never chosen by the user.
    /// </summary>
    public static bool IsLocalServer(string? server)
    {
        var host = (server ?? "").Trim();
        if (host.StartsWith('[') && host.EndsWith(']') && host.Length >= 2) host = host[1..^1];
        var zone = host.IndexOf('%');
        if (zone >= 0) host = host[..zone];
        host = host.TrimEnd('.');
        if (host.Length == 0) return true;
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)) return true;
        if (!System.Net.IPAddress.TryParse(host, out var address)) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (System.Net.IPAddress.IsLoopback(address) || address.Equals(System.Net.IPAddress.IPv6Any)
            || address.Equals(System.Net.IPAddress.IPv6None)) return true;
        return address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && address.GetAddressBytes()[0] == 0;
    }

    public const int MaxProxyDns = 4;
    private static readonly System.Text.RegularExpressions.Regex DnsShape = new(
        @"^(?<scheme>https|tls|quic|h3)://(?<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?)(?::(?<port>[0-9]{1,5}))?(?<path>/[A-Za-z0-9._~\-/]*)?$",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>
    /// W45: which of a subscription's DNS entries may look up its line servers. Encrypted only
    /// (https, tls, quic, h3; never plain DNS), safe characters only (no "#" options, spaces,
    /// quotes or control characters), at most 200 characters, not this computer, not a private or
    /// link-local address. Duplicates removed, at most <see cref="MaxProxyDns"/> kept.
    /// </summary>
    public static IReadOnlyList<string> SafeProxyDns(IEnumerable<string?> entries)
    {
        var kept = new List<string>();
        foreach (var entry in entries)
        {
            if (entry is null || entry.Length > 200) continue;
            var match = DnsShape.Match(entry);
            if (!match.Success) continue;
            var host = match.Groups["host"].Value;
            if (match.Groups["port"].Success && (!int.TryParse(match.Groups["port"].Value, out var port) || port is < 1 or > 65535)) continue;
            if (IsLocalServer(host) || IsPrivateAddress(host)) continue;
            if (kept.Contains(entry, StringComparer.OrdinalIgnoreCase)) continue;
            kept.Add(entry);
            if (kept.Count == MaxProxyDns) break;
        }
        return kept;
    }

    private static bool IsPrivateAddress(string host)
    {
        if (host.StartsWith('[') && host.EndsWith(']')) host = host[1..^1];
        if (!System.Net.IPAddress.TryParse(host, out var address)) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            return b[0] == 10 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168
                || b[0] == 169 && b[1] == 254 || b[0] == 100 && b[1] is >= 64 and <= 127 || b[0] == 198 && b[1] is 18 or 19 || b[0] >= 224;
        }
        return address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6UniqueLocal || address.IsIPv6Multicast;
    }

    /// <summary>
    /// W45/W46: what looks up line servers: the subscription's own encrypted DNS when it has one (some
    /// providers' server names only resolve correctly there), else Aegis's encrypted DNS. Never the system resolver.
    /// </summary>
    public static IReadOnlyList<string> LineServerDns(SubscriptionNodes nodes, IEnumerable<string> ours)
        // W46: only the provider's DNS when it has one. Mihomo asks every listed server at once and takes
        // the first answer; public DNS answers first with a different address for these names, so a mixed
        // list failed every line (VM 2026-11-18: 0 of 4 with the mixed list, 4 of 4 with the provider's only).
        => nodes.ProxyDns.Count == 0 ? ours.ToArray() // unchanged output for subscriptions without their own DNS
            : nodes.ProxyDns.ToArray();

    private static bool Usable(string name, YamlMappingNode node)
    {
        if (HasControlCharacters(name)) return false;
        string? Scalar(string key) => node.Children.TryGetValue(key, out var value) && value is YamlScalarNode scalar ? scalar.Value : null;
        return Scalar("type") is { } type && ProxyTypes.Contains(type) && !IsLocalServer(Scalar("server"));
    }

    // Limits against hostile documents. The text itself is capped at 16 MB before parsing. Reading
    // builds one small object per YAML node; expanding (aliases and merge keys resolved) only happens
    // for the proxies list, so its limit is what stops alias bombs.
    internal const int MaxParsedNodes = 400_000;
    internal const int MaxExpandedNodes = 200_000;

    private sealed class Tree
    {
        internal Scalar? Scalar;
        internal string? Alias;
        internal bool Mapping;
        internal List<Tree> Children = new();
    }

    public static SubscriptionNodes Parse(string yaml)
    {
        try
        {
            if (Encoding.UTF8.GetByteCount(yaml) > 16 * 1024 * 1024) throw new FormatException();
            var parser = new Parser(new StringReader(yaml));
            parser.Consume<StreamStart>(); parser.Consume<DocumentStart>();
            var anchors = new Dictionary<string, Tree>(StringComparer.Ordinal);
            var parsed = 0;
            Tree Read(int depth)
            {
                if (depth > 64 || ++parsed > MaxParsedNodes) throw new FormatException();
                if (parser.TryConsume<AnchorAlias>(out var alias))
                {
                    if (!anchors.ContainsKey(alias.Value.Value)) throw new FormatException();
                    return new Tree { Alias = alias.Value.Value };
                }
                var current = parser.Current as NodeEvent ?? throw new FormatException();
                if (!current.Tag.IsEmpty && current.Tag.Value is not ("tag:yaml.org,2002:str" or "tag:yaml.org,2002:int"
                    or "tag:yaml.org,2002:float" or "tag:yaml.org,2002:bool" or "tag:yaml.org,2002:null"
                    or "tag:yaml.org,2002:map" or "tag:yaml.org,2002:seq" or "tag:yaml.org,2002:merge")) throw new FormatException();
                var tree = new Tree();
                if (!current.Anchor.IsEmpty && !anchors.TryAdd(current.Anchor.Value, tree)) throw new FormatException();
                if (parser.TryConsume<Scalar>(out var scalar)) tree.Scalar = scalar;
                else if (parser.TryConsume<MappingStart>(out _))
                {
                    tree.Mapping = true;
                    var keys = new HashSet<string>(StringComparer.Ordinal);
                    while (!parser.TryConsume<MappingEnd>(out _))
                    {
                        var key = Read(depth + 1);
                        if (key.Scalar is null || !keys.Add(key.Scalar.Value)) throw new FormatException();
                        tree.Children.Add(key); tree.Children.Add(Read(depth + 1));
                    }
                }
                else
                {
                    parser.Consume<SequenceStart>();
                    while (!parser.TryConsume<SequenceEnd>(out _)) tree.Children.Add(Read(depth + 1));
                }
                return tree;
            }
            var root = Read(1);
            parser.Consume<DocumentEnd>(); parser.Consume<StreamEnd>();
            var expanded = 0;
            var active = new HashSet<Tree>();
            static bool IsMergeKey(Scalar key) => key.Tag.IsEmpty
                ? key.Value == "<<" && key.Style is not (ScalarStyle.SingleQuoted or ScalarStyle.DoubleQuoted)
                : key.Tag.Value == "tag:yaml.org,2002:merge";
            YamlNode Expand(Tree tree, int depth)
            {
                if (depth > 64 || ++expanded > MaxExpandedNodes || !active.Add(tree)) throw new FormatException();
                try
                {
                    if (tree.Alias is { } name)
                        return anchors.TryGetValue(name, out var target) ? Expand(target, depth) : throw new FormatException();
                    if (tree.Scalar is { } value)
                    {
                        var node = new YamlScalarNode(value.Value) { Style = value.Style };
                        if (!value.Tag.IsEmpty) node.Tag = value.Tag;
                        return node;
                    }
                    if (!tree.Mapping) return new YamlSequenceNode(tree.Children.Select(c => Expand(c, depth + 1)));
                    var map = new YamlMappingNode();
                    for (var i = 0; i < tree.Children.Count; i += 2)
                    {
                        var key = tree.Children[i].Scalar!;
                        if (!IsMergeKey(key)) continue;
                        var inherited = Expand(tree.Children[i + 1], depth + 1);
                        var maps = inherited is YamlSequenceNode sequence ? sequence.Children : new[] { inherited }.AsEnumerable();
                        foreach (var entry in maps)
                        {
                            if (entry is not YamlMappingNode source) throw new FormatException();
                            foreach (var pair in source.Children) if (!map.Children.ContainsKey(pair.Key)) map.Add(pair.Key, pair.Value);
                        }
                    }
                    for (var i = 0; i < tree.Children.Count; i += 2)
                    {
                        var key = tree.Children[i].Scalar!;
                        if (IsMergeKey(key)) continue;
                        map.Children[Expand(tree.Children[i], depth + 1)] = Expand(tree.Children[i + 1], depth + 1);
                    }
                    return map;
                }
                finally { active.Remove(tree); }
            }
            // Only the proxies are used. A full Clash profile also carries thousands of rules and
            // proxy groups that each list every node; expanding (and counting) those made ordinary
            // subscriptions with ~170 nodes fail as "invalid" (seen 2026-11-17).
            if (!root.Mapping) throw new FormatException();
            Tree? proxiesTree = null;
            for (var i = 0; i < root.Children.Count; i += 2)
                if (root.Children[i].Scalar is { Value: "proxies" }) proxiesTree = root.Children[i + 1];
            if (proxiesTree is null || Expand(proxiesTree, 2) is not YamlSequenceNode nodes) throw new FormatException();
            if (nodes.Children.Count == 0) throw new SubscriptionEmptyException();
            var byName = new Dictionary<string, YamlMappingNode>(StringComparer.Ordinal);
            string Field(YamlMappingNode node, string key) => node.Children.TryGetValue(key, out var value)
                ? value is YamlScalarNode scalar ? scalar.Value ?? "" : throw new FormatException() : "";
            foreach (var entry in nodes.Children)
            {
                if (entry is not YamlMappingNode node) throw new FormatException();
                var name = Field(node, "name");
                if (string.IsNullOrWhiteSpace(name) || name.StartsWith("AEG-", StringComparison.OrdinalIgnoreCase)
                    || new[] { "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL" }.Contains(name, StringComparer.OrdinalIgnoreCase)
                    || !byName.TryAdd(name, node)) throw new FormatException();
            }
            var states = new Dictionary<string, int>(StringComparer.Ordinal);
            void Visit(string name)
            {
                var chain = new List<string>();
                while (true)
                {
                    if (!byName.TryGetValue(name, out var node)) throw new FormatException();
                    if (states.TryGetValue(name, out var state)) { if (state == 1) throw new FormatException(); break; }
                    states[name] = 1; chain.Add(name);
                    if (!node.Children.ContainsKey("dialer-proxy")) break;
                    name = Field(node, "dialer-proxy");
                    if (name.Length == 0) throw new FormatException();
                }
                foreach (var visited in chain) states[visited] = 2;
            }
            foreach (var name in byName.Keys) Visit(name);
            // W43 C1/C6: drop entries that are not real remote proxies, and every entry whose
            // dialer chain reaches one. The rest of the subscription stays usable.
            var unusable = byName.Where(pair => !Usable(pair.Key, pair.Value)).Select(pair => pair.Key).ToHashSet(StringComparer.Ordinal);
            bool Skipped(string name)
            {
                // Chains were proven finite and complete by Visit above.
                for (var current = name; ; current = Field(byName[current], "dialer-proxy"))
                {
                    if (unusable.Contains(current)) return true;
                    if (!byName[current].Children.ContainsKey("dialer-proxy")) return false;
                }
            }
            var skipped = byName.Keys.Where(Skipped).ToHashSet(StringComparer.Ordinal);
            var kept = new YamlSequenceNode(nodes.Children.Where(entry => !skipped.Contains(Field((YamlMappingNode)entry, "name"))));
            if (kept.Children.Count == 0) throw new SubscriptionEmptyException(allSkipped: true);
            // W45: the provider's encrypted DNS for its own line servers. Read from the unexpanded tree:
            // only plain string entries count (aliases, maps and anything else are ignored, never expanded).
            var proxyDns = new List<string>();
            Tree? dnsTree = null;
            for (var i = 0; i < root.Children.Count; i += 2)
                if (root.Children[i].Scalar is { Value: "dns" }) dnsTree = root.Children[i + 1];
            if (dnsTree is { Mapping: true })
                foreach (var key in new[] { "proxy-server-nameserver", "nameserver" })
                    for (var i = 0; i < dnsTree.Children.Count; i += 2)
                        if (dnsTree.Children[i].Scalar?.Value == key && dnsTree.Children[i + 1] is { Mapping: false, Scalar: null, Alias: null } list)
                            proxyDns.AddRange(list.Children.Where(c => c.Scalar is not null && c.Alias is null).Select(c => c.Scalar!.Value));
            var safeDns = SafeProxyDns(proxyDns);
            var document = new YamlMappingNode { { "proxies", kept } };
            if (safeDns.Count > 0)
                document.Add("dns", new YamlMappingNode { { "proxy-server-nameserver", new YamlSequenceNode(safeDns.Select(s => new YamlScalarNode(s) { Style = ScalarStyle.DoubleQuoted })) } });
            return new SubscriptionNodes(document, byName.Keys.Where(name => !skipped.Contains(name)).ToArray(), skipped.Count, safeDns);
        }
        catch (Exception ex) when (ex is YamlException or FormatException or ArgumentException or InvalidOperationException)
        {
            throw new InvalidDataException("订阅格式无效，请复制自带 proxies 的 Clash/Mihomo 订阅链接");
        }
    }
}
