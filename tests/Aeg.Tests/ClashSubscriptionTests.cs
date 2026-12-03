using System.Text.Json;
using Aeg.Core.Clash;
using YamlDotNet.RepresentationModel;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestClashSubscription()
    {
        bool Reject(string yaml)
        {
            try { ClashSubscription.Parse(yaml); return false; }
            catch (InvalidDataException ex) { return ex.InnerException == null && !ex.ToString().Contains("private-sentinel"); }
            catch (SubscriptionEmptyException ex) { return ex.InnerException == null && !ex.ToString().Contains("private-sentinel"); }
        }
        var forms = new[]
        {
            "proxies:\n- name: fixture\n  type: ss\n  server: 192.0.2.1\n",
            "proxies:\n  - name: fixture\n    type: ss\n    server: 192.0.2.1\n",
            "{proxies: [{name: fixture, type: ss, server: 192.0.2.1}]}",
            "# comment\nproxies: # comment\n- {name: fixture, type: ss, server: 192.0.2.1} # comment\n",
            "proxies:\n- name: fixture\n  type: ss\n  server: 192.0.2.1\n  custom: |\n    first\n    second\n",
            "proxies:\n- name: fixture\n  type: ss\n  server: 192.0.2.1\n  custom: >-\n    first\n    second\n"
        };
        for (var i = 0; i < forms.Length; i++)
        {
            var parsed = ClashSubscription.Parse(forms[i]);
            Check("yaml form " + i, parsed.Names.Count == 1 && ClashSubscription.Parse(parsed.ToYaml()).Names.SequenceEqual(parsed.Names));
        }
        var merged = ClashSubscription.Parse("defaults: &base {type: ss, server: 192.0.2.1, custom: {enabled: true, values: [one, 2]}}\n"
            + "proxies:\n- <<: *base\n  name: fixture\n  type: socks5\n  note: 'private-sentinel'\n"
            + "rules: [MATCH,DIRECT]\nproxy-providers: {}\n");
        var node = merged.Nodes[0];
        Check("yaml merge explicit override", ((YamlScalarNode)node.Children["type"]).Value == "socks5");
        Check("yaml unknown nested fields", node.Children["custom"] is YamlMappingNode custom && custom.Children["values"] is YamlSequenceNode values && values.Children.Count == 2);
        Check("yaml drops other sections and anchors", !merged.ToYaml().Contains("defaults:") && !merged.ToYaml().Contains("proxy-providers") && !merged.ToYaml().Contains("*base") && !merged.ToYaml().Contains("rules:"));
        Check("yaml export sanitized", JsonSerializer.Serialize(merged) == "{}" && !merged.ToString().Contains("private-sentinel"));
        node.Children["name"] = new YamlScalarNode("mutated");
        Check("yaml nodes independent", ((YamlScalarNode)merged.Nodes[0].Children["name"]).Value == "fixture");
        var precedence = ClashSubscription.Parse("a: &a {type: ss, server: 192.0.2.1, x: first}\nb: &b {type: socks5, y: second}\nproxies: [{<<: [*a, *b], name: fixture}]");
        Check("yaml merge sequence precedence", ((YamlScalarNode)precedence.Nodes[0].Children["type"]).Value == "ss" && precedence.Nodes[0].Children.ContainsKey("y"));
        var literalMergeKey = ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080, !!str <<: retained}]");
        bool HasLiteralMergeKey(SubscriptionNodes parsed) => parsed.Nodes[0].Children.Any(pair =>
            pair.Key is YamlScalarNode key && key.Value == "<<" && pair.Value is YamlScalarNode value && value.Value == "retained");
        Check("yaml explicit string merge key preserved", HasLiteralMergeKey(literalMergeKey)
            && HasLiteralMergeKey(ClashSubscription.Parse(literalMergeKey.ToYaml())));
        var taggedMerge = ClashSubscription.Parse("base: &base {type: ss, server: 192.0.2.1}\nproxies: [{name: fixture, !!merge '<<': *base}]");
        Check("yaml explicit merge tag expanded", ((YamlScalarNode)taggedMerge.Nodes[0].Children["type"]).Value == "ss"
            && !taggedMerge.Nodes[0].Children.ContainsKey("<<"));
        Check("yaml literal multiline value", ((YamlScalarNode)ClashSubscription.Parse(forms[4]).Nodes[0].Children["custom"]).Value == "first\nsecond\n");
        Check("yaml folded multiline value", ((YamlScalarNode)ClashSubscription.Parse(forms[5]).Nodes[0].Children["custom"]).Value == "first second");
        var text = ClashSubscription.Parse("proxies: [{name: '中文 😀:#\\', type: socks5, server: 192.0.2.1, port: 1080, text: \"line\\nnext\\tend\", flag: 'true', numeric: '0123'}]");
        var again = ClashSubscription.Parse(text.ToYaml());
        Check("yaml scalar fidelity", again.Names[0] == text.Names[0] && ((YamlScalarNode)again.Nodes[0].Children["text"]).Value == "line\nnext\tend"
            && ((YamlScalarNode)again.Nodes[0].Children["numeric"]).Value == "0123");
        var invalid = new[]
        {
            "", "[]", "scalar", "{}", "proxy-providers: {}", "proxies: []", "proxies: {}", "proxies: [text]",
            "proxies: [{type: ss}]", "proxies: [{name: ' '}]", "proxies: [{name: [a]}]",
            "proxies: [{name: fixture, name: second}]", "proxies: [{name: fixture}, {name: fixture}]",
            "proxies: [{name: fixture}]\nproxies: [{name: second}]",
            "proxies: [{name: fixture}]\n---\nproxies: [{name: second}]",
            "proxies: !custom [{name: fixture}]", "proxies: [{name: fixture, field: !private-sentinel value}]",
            "proxies: [*missing]", "proxies: &cycle [*cycle]", "a: &a {child: *a}\nproxies: [{name: fixture}]",
            "proxies: [{<<: 1, name: fixture}]", "proxies: [{name: fixture, dialer-proxy: missing}]",
            "proxy-groups: [{name: group}]\nproxies: [{name: fixture, dialer-proxy: group}]",
            "proxies: [{name: fixture, dialer-proxy: fixture}]",
            "proxies: [{name: fixture, dialer-proxy: second}, {name: second, dialer-proxy: fixture}]",
            "proxies: [{name: fixture, dialer-proxy: ''}]",
            "proxies: [*later]\nlater: &later {name: fixture}"
        };
        for (var i = 0; i < invalid.Length; i++) Check("yaml rejects invalid " + i, Reject(invalid[i]));
        foreach (var reserved in new[] { "AEG-custom", "aeg-custom", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL" })
            Check("yaml reserved name", Reject("proxies: [{name: '" + reserved + "'}]"));
        Check("yaml ordinal names", ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}, {name: Fixture, type: socks5, server: 192.0.2.1, port: 1080}]").Names.Count == 2);
        var dependency = ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080, dialer-proxy: second}, {name: second, type: socks5, server: 192.0.2.1, port: 1080, dialer-proxy: hidden}, {name: hidden, type: socks5, server: 192.0.2.1, port: 1080, custom: retained}]");
        Check("yaml retains full dependency chain", dependency.Names.Count == 3 && dependency.ToYaml().Contains("retained"));
        Check("yaml depth limit", Reject("proxies: [{name: fixture, custom: " + new string('[', 65) + "0" + new string(']', 65) + "}]"));
        Check("yaml deep allowed", ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080, custom: " + new string('[', 55) + "0" + new string(']', 55) + "}]").Names.Count == 1);
        Check("yaml byte limit", Reject("#" + new string('x', 16 * 1024 * 1024)));
        Check("yaml parsed node limit", Reject("proxies: [{name: fixture, custom: [" + string.Join(",", Enumerable.Repeat("0", 10001)) + "]}]"));
        var bomb = "a: &a [0,0,0,0,0,0,0,0,0,0]\n";
        for (var i = 0; i < 4; i++) bomb += $"a{i}: &a{i} [" + string.Join(",", Enumerable.Repeat(i == 0 ? "*a" : $"*a{i - 1}", 10)) + "]\n";
        Check("yaml expanded node limit", Reject(bomb + "proxies: [{name: fixture}]"));
    }
}
