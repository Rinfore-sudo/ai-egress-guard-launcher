using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;

namespace Aeg.Core.Clash;

public static class BuiltinConfig
{
    public static string[] OwnerPatterns(GuardConfig config) => (config.Mihomo.OwnerRejectPaths ?? [])
        .Select(path => "(?i)^" + Regex.Escape(path) + "$").ToArray();
    public static string[] OwnerRejectRules(GuardConfig config) => OwnerPatterns(config)
        .Select(pattern => "PROCESS-PATH-REGEX," + pattern + ",REJECT").ToArray();
    public static IReadOnlyList<string> ProcessPatterns(GuardConfig config) => OwnerPatterns(config).Concat(config.Mihomo.ProtectedProcessPatterns).ToArray();
    public static IReadOnlyList<RuntimeRule> ExpectedRules(GuardConfig config) => OwnerPatterns(config)
        .Select(p => new RuntimeRule("ProcessPathRegex", p, "REJECT"))
        .Concat(HostRoutePolicy.ExpectedProtectedPrefixRules(config))
        .Concat(config.Mihomo.ProtectedProcessPatterns.Select(p => new RuntimeRule("ProcessPathRegex", p, "REJECT")))
        .Concat(config.Dns.BlockedDomains().Select(d => new RuntimeRule("DomainSuffix", d, "REJECT")))
        .Concat(config.Dns.EffectiveBlockedCidrs().Select(c => new RuntimeRule(DnsSection.CidrRuleType(c), c, "REJECT")))
        .Concat([new RuntimeRule("InName", config.Mihomo.ToolsListener.Name, ClashProvisioner.ToolsGroupName),
            new RuntimeRule("Match", "", "REJECT")]).ToArray();

    public static bool RuntimeRulesMatch(GuardConfig config, IReadOnlyList<RuntimeRule> rules)
    {
        var expected = ExpectedRules(config);
        return rules.Count == expected.Count && rules.Zip(expected).All(pair => HostRoutePolicy.RuleEquals(pair.First, pair.Second));
    }

    private static string RuleText(RuntimeRule rule) => rule.Type switch
    {
        "ProcessPathRegex" => "PROCESS-PATH-REGEX," + rule.Payload + "," + rule.Proxy,
        "DomainSuffix" => "DOMAIN-SUFFIX," + rule.Payload + "," + rule.Proxy,
        "IP-CIDR" => "IP-CIDR," + rule.Payload + "," + rule.Proxy + ",no-resolve",
        "IP-CIDR6" => "IP-CIDR6," + rule.Payload + "," + rule.Proxy + ",no-resolve",
        "AND" => "AND," + rule.Payload + "," + rule.Proxy,
        "InName" => "IN-NAME," + rule.Payload + "," + rule.Proxy,
        "Match" => "MATCH," + rule.Proxy,
        _ => throw new InvalidOperationException(rule.Type)
    };
    public static bool ListenerTargets(GuardConfig config, RuntimeListener? listener, string proxy)
    {
        if (listener is null) return false;
        if (HostRoutePolicy.IsB8Active(config) && listener.Name == config.Mihomo.ProtectedListener.Name)
            return string.IsNullOrEmpty(listener.Proxy) && string.IsNullOrEmpty(listener.Rule);
        var rules = OwnerRejectRules(config);
        return rules.Length == 0 ? listener.Proxy == proxy && string.IsNullOrEmpty(listener.Rule)
            : string.IsNullOrEmpty(listener.Proxy) && listener.Rule == "aeg-owner-" + listener.Name
                && listener.Rules.SequenceEqual(rules.Append("MATCH," + proxy));
    }
    private const string Marker = "# AEG-BUILTIN ";
    private const string Version = "1";
    internal static YamlScalarNode Text(string value) => new(value) { Style = ScalarStyle.DoubleQuoted };
    internal static YamlScalarNode Flag(bool value) => new(value ? "true" : "false");
    internal static YamlScalarNode Number(int value) => new(value.ToString(CultureInfo.InvariantCulture));
    internal static YamlSequenceNode Strings(IEnumerable<string> values) => new(values.Select(Text));
    internal static string Serialize(YamlMappingNode document)
    {
        using var writer = new StringWriter(CultureInfo.InvariantCulture) { NewLine = "\n" };
        new YamlStream(new YamlDocument(document)).Save(writer, false);
        return writer.ToString().Replace("\r\n", "\n");
    }

    // Reconcile the in-memory candidate; the host transaction persists it with the config generation.
    public static void ReconcileToolsSelection(GuardConfig config, SubscriptionNodes nodes)
    {
        if (config.Mihomo.ToolsNode is { } selected && !nodes.Names.Contains(selected, StringComparer.Ordinal))
            config.Mihomo.ToolsNode = null;
    }

    public static string Build(GuardConfig config, SubscriptionNodes nodes)
    {
        if (config.Clash.Mode != "builtin") throw new InvalidOperationException("需要 builtin 模式");
        config.Validate();
        ReconcileToolsSelection(config, nodes);
        var pipeName = string.IsNullOrWhiteSpace(config.Mihomo.ControllerPipe) ? "aeg-mihomo" : config.Mihomo.ControllerPipe;
        var root = new YamlMappingNode
        {
            { "mode", Text("rule") }, { "allow-lan", Flag(false) }, { "ipv6", Flag(false) },
            { "port", Number(0) }, { "socks-port", Number(0) }, { "mixed-port", Number(0) },
            { "redir-port", Number(0) }, { "tproxy-port", Number(0) },
            { "external-controller-pipe", Text(@"\\.\pipe\" + pipeName) },
            { "find-process-mode", Text("always") }, { "log-level", Text("warning") },
            { "tun", new YamlMappingNode { { "enable", Flag(false) } } },
            { "profile", new YamlMappingNode { { "store-selected", Flag(false) }, { "store-fake-ip", Flag(false) } } },
            { "proxies", new YamlSequenceNode(nodes.Nodes) }
        };
        if (!string.IsNullOrEmpty(config.Mihomo.Secret))
            root.Add("secret", Text(config.Mihomo.Secret));
        YamlMappingNode Group(string name, IEnumerable<string> members, bool rejectWhenEmpty = false)
        {
            var group = new YamlMappingNode
                { { "name", Text(name) }, { "type", Text("select") }, { "proxies", Strings(members) } };
            // 固定的自带内核缺省会用相当于直连的 COMPATIBLE；保护组空时必须拒绝。
            if (rejectWhenEmpty) group.Add("empty-fallback", Text("REJECT"));
            return group;
        }
        root.Add("proxy-groups", new YamlSequenceNode(
            Group(ClashProvisioner.PinnedGroupName,
                [nodes.Names.Contains(config.Mihomo.PinnedEgress, StringComparer.Ordinal) ? config.Mihomo.PinnedEgress : "REJECT"],
                rejectWhenEmpty: true),
            // Keep the listener closed until the owner has restored and verified runtime state.
            Group(ClashProvisioner.ProtectedGroupName, ["REJECT", ClashProvisioner.PinnedGroupName], rejectWhenEmpty: true),
            Group(ClashProvisioner.ProbeGroupName, new[] { "REJECT" }.Concat(nodes.Names)),
            Group(ClashProvisioner.ToolsGroupName, new[] { "DIRECT" }.Concat(nodes.Names))));
        YamlMappingNode Listener(ListenerSpec spec, string? proxy)
        {
            var listener = new YamlMappingNode { { "name", Text(spec.Name) }, { "type", Text("mixed") },
                { "listen", Text(spec.BindHost) }, { "port", Number(spec.Port) } };
            if (proxy is not null)
            {
                if (OwnerRejectRules(config).Length > 0) listener.Add("rule", Text("aeg-owner-" + spec.Name));
                else listener.Add("proxy", Text(proxy));
            }
            if (spec == config.Mihomo.ToolsListener && ToolPrograms.EffectiveRestrict(config)) listener.Add("rule", Text("aeg-tools-rules"));
            return listener;
        }
        var b8Active = HostRoutePolicy.IsB8Active(config);
        var cidrs = config.Dns.EffectiveBlockedCidrs();
        root.Add("listeners", new YamlSequenceNode(Listener(config.Mihomo.ProtectedListener, b8Active ? null : ClashProvisioner.ProtectedGroupName),
            Listener(config.Mihomo.ProbeListener, ClashProvisioner.ProbeGroupName), Listener(config.Mihomo.ToolsListener, null)));
        var domains = config.Dns.BlockedDomains();
        var subRules = new YamlMappingNode();
        if (OwnerRejectRules(config).Length > 0)
        {
            var targets = b8Active
                ? new[] { (config.Mihomo.ProbeListener, ClashProvisioner.ProbeGroupName) }
                : new[] { (config.Mihomo.ProtectedListener, ClashProvisioner.ProtectedGroupName), (config.Mihomo.ProbeListener, ClashProvisioner.ProbeGroupName) };
            foreach (var (spec, proxy) in targets)
                subRules.Add("aeg-owner-" + spec.Name, Strings(OwnerRejectRules(config).Append("MATCH," + proxy)));
        }
        if (ToolPrograms.EffectiveRestrict(config))
            subRules.Add("aeg-tools-rules", Strings(OwnerRejectRules(config).Concat(config.Mihomo.ProtectedProcessPatterns.Select(p => "PROCESS-PATH-REGEX," + p + ",REJECT"))
                .Concat(domains.Select(d => "DOMAIN-SUFFIX," + d + ",REJECT"))
                .Concat(cidrs.Select(c => DnsSection.CidrRuleType(c) + "," + c + ",REJECT,no-resolve"))
                .Concat(config.Mihomo.ToolsPrograms.Select(p => "PROCESS-PATH," + p.Path + "," + ClashProvisioner.ToolsGroupName)).Concat(["MATCH,REJECT"])));
        if (subRules.Children.Count > 0) root.Add("sub-rules", subRules);
        root.Add("rules", Strings(ExpectedRules(config).Select(RuleText)));
        var policy = new YamlMappingNode();
        foreach (var domain in domains) policy.Add(Text("+." + domain), Text("rcode://refused"));
        root.Add("dns", new YamlMappingNode {
            { "enable", Flag(true) }, { "listen", Text(config.Dns.MihomoDnsListen) },
            { "enhanced-mode", Text("fake-ip") }, { "fake-ip-range", Text("198.18.0.1/16") },
            { "fake-ip-filter-mode", Text("blacklist") }, { "prefer-h3", Flag(false) },
            { "respect-rules", Flag(false) }, { "use-hosts", Flag(false) }, { "use-system-hosts", Flag(false) },
            { "fake-ip-filter", Strings(new[] { "*.lan", "*.local", "*.arpa", "*.msftncsi.com", "www.msftconnecttest.com" }.Concat(domains.Select(d => "+." + d))) },
            { "default-nameserver", Strings(config.Dns.EncryptedNameservers) },
            { "nameserver", Strings(config.Dns.EncryptedNameservers) },
            // W45: line server names may need the provider's own encrypted DNS (it comes first). Only
            // line servers are looked up this way; Claude's names stay refused by nameserver-policy.
            { "proxy-server-nameserver", Strings(ClashSubscription.LineServerDns(nodes, config.Dns.EncryptedNameservers)) }, { "nameserver-policy", policy }
        });
        var body = Serialize(root);
        return Marker + Version + " " + Hash(body) + "\n" + body;
    }

    private static string Hash(string body) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(body)));
    public static ScriptState Classify(string existing, GuardConfig config, SubscriptionNodes nodes)
    {
        if (string.IsNullOrEmpty(existing)) return ScriptState.Missing;
        if (!existing.StartsWith(Marker, StringComparison.Ordinal)) return ScriptState.Foreign;
        var newline = existing.IndexOf('\n');
        if (newline < 0) return ScriptState.HandEdited;
        var header = existing[Marker.Length..newline].Split(' ');
        var body = existing[(newline + 1)..];
        if (header.Length != 2 || header[1] != Hash(body)) return ScriptState.HandEdited;
        return existing == Build(config, nodes) ? ScriptState.Current : ScriptState.Stale;
    }
}
