using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Win;
using YamlDotNet.RepresentationModel;

namespace Aeg.Tests;

internal static partial class Program
{
    private static YamlMappingNode ReadYaml(string yaml)
    {
        var stream = new YamlStream(); stream.Load(new StringReader(yaml));
        return (YamlMappingNode)stream.Documents.Single().RootNode;
    }
    private static string Value(YamlNode node) => ((YamlScalarNode)node).Value!;
    private static string[] Values(YamlNode node) => ((YamlSequenceNode)node).Children.Select(Value).ToArray();
    private static void TestBuiltinConfig()
    {
        var old = Config(pipe: "fixture");
        var oldJson = JsonSerializer.Serialize(old, GuardConfig.JsonOptions);
        var legacyJson = System.Text.Json.Nodes.JsonNode.Parse(oldJson)!.AsObject();
        legacyJson["Clash"]!.AsObject().Remove("Mode");
        var legacy = JsonSerializer.Deserialize<GuardConfig>(legacyJson.ToJsonString(), GuardConfig.JsonOptions)!;
        Check("B2 missing mode remains verge", legacy.Clash.Mode == "verge" && Validate(legacy, true));
        Check("B2 legacy script snapshot unchanged", ClashProvisioner.BuildScript(legacy) == ClashProvisioner.BuildScript(old));
        Check("B2 missing mode preserves v2 output", ClashProvisioner.BuildLegacyV2ForTests(legacy) == ClashProvisioner.BuildLegacyV2ForTests(old));
        legacy.Clash.Mode = "unknown"; Check("B2 unknown mode rejected", Validate(legacy, false));
        var c = Bootstrap.CreateBuiltinDraft("");
        Check("B2 new builtin draft valid", c.Clash.Mode == "builtin" && Validate(c, true));
        var nodes = ClashSubscription.Parse("base: &base {type: socks5, server: 192.0.2.1, port: 1080}\nproxies: [{name: fixture, <<: *base}, {name: dependency, type: socks5, server: 192.0.2.1, port: 1080, dialer-proxy: fixture}]\nrules: [MATCH,DIRECT]\ndns: {enable: false}\n");
        c.Mihomo.PinnedEgress = "fixture";
        var yaml = BuiltinConfig.Build(c, nodes);
        var root = ReadYaml(yaml);
        var listeners = ((YamlSequenceNode)root["listeners"]).Children.Cast<YamlMappingNode>().ToArray();
        Check("B2 three loopback listeners", listeners.Length == 3 && listeners.All(l => Value(l["listen"]) == "127.0.0.1")
            && listeners.Select(l => Value(l["port"])).SequenceEqual(["7901", "7902", "7903"]));
        Check("B2 protected and probe direct binding", Value(listeners[0]["proxy"]) == ClashProvisioner.ProtectedGroupName && Value(listeners[1]["proxy"]) == ClashProvisioner.ProbeGroupName && !listeners[2].Children.ContainsKey("proxy"));
        var groups = ((YamlSequenceNode)root["proxy-groups"]).Children.Cast<YamlMappingNode>().ToDictionary(g => Value(g["name"]));
        Check("B2 fixed inner and outer members", Values(groups[ClashProvisioner.PinnedGroupName]["proxies"]).SequenceEqual(["fixture"])
            && Values(groups[ClashProvisioner.ProtectedGroupName]["proxies"]).SequenceEqual(["REJECT", ClashProvisioner.PinnedGroupName]));
        Check("B3 protected listener starts closed before finalization", Values(groups[ClashProvisioner.ProtectedGroupName]["proxies"])[0] == "REJECT"
            && Value(((YamlMappingNode)root["profile"])["store-selected"]) == "false");
        Check("B2 probe closed and tools direct first", Values(groups[ClashProvisioner.ProbeGroupName]["proxies"]).SequenceEqual(new[] { "REJECT" }.Concat(nodes.Names))
            && Values(groups[ClashProvisioner.ToolsGroupName]["proxies"]).SequenceEqual(new[] { "DIRECT" }.Concat(nodes.Names)));
        var rules = Values(root["rules"]);
        var expected = c.Mihomo.ProtectedProcessPatterns.Select(p => "PROCESS-PATH-REGEX," + p + ",REJECT")
            .Concat(c.Dns.BlockedDomains().Select(d => "DOMAIN-SUFFIX," + d + ",REJECT"))
            .Concat(c.Dns.EffectiveBlockedCidrs().Select(cidr => DnsSection.CidrRuleType(cidr) + "," + cidr + ",REJECT,no-resolve"))
            .Concat(["IN-NAME,aeg-tools-in,AEG-TOOLS", "MATCH,REJECT"]);
        Check("B2 complete security prefix order", rules.SequenceEqual(expected));
        Check("B2 no general port group or imported rules", groups.Count == 4 && !groups.ContainsKey(ClashProvisioner.GeneralGroupName)
            && new[] { "port", "socks-port", "mixed-port", "redir-port", "tproxy-port" }.All(k => Value(root[k]) == "0")
            && Value(((YamlMappingNode)root["tun"])["enable"]) == "false" && !root.Children.ContainsKey("proxy-providers") && !root.Children.ContainsKey("rule-providers"));
        Check("B2 only managed pipe and optional secret", Value(root["external-controller-pipe"]) == @"\\.\pipe\" + c.Mihomo.ControllerPipe
            && !root.Children.ContainsKey("external-controller") && (c.Mihomo.Secret is null ? !root.Children.ContainsKey("secret") : Value(root["secret"]) == c.Mihomo.Secret) && Value(root["find-process-mode"]) == "always");
        var dns = (YamlMappingNode)root["dns"];
        Check("B2 managed DNS preserved", Value(dns["listen"]) == c.Dns.MihomoDnsListen && Value(dns["enable"]) == "true"
            && Value(dns["respect-rules"]) == "false" && Values(dns["proxy-server-nameserver"]).SequenceEqual(c.Dns.EncryptedNameservers)
            && c.Dns.BlockedDomains().All(d => Value(((YamlMappingNode)dns["nameserver-policy"])["+." + d]) == "rcode://refused"));
        Check("B2 current and deterministic LF", BuiltinConfig.Classify(yaml, c, nodes) == ScriptState.Current && BuiltinConfig.Build(c, nodes) == yaml && !yaml.Contains('\r'));
        Check("B2 missing and foreign", BuiltinConfig.Classify("", c, nodes) == ScriptState.Missing && BuiltinConfig.Classify("mode: rule", c, nodes) == ScriptState.Foreign);
        Check("B2 edited body rejected", BuiltinConfig.Classify(yaml + "# edit\n", c, nodes) == ScriptState.HandEdited);
        Check("B2 damaged header rejected", BuiltinConfig.Classify("# AEG-BUILTIN invalid\n", c, nodes) == ScriptState.HandEdited);
        c.Dns.AdditionalBlockedDomains.Add("fixture.invalid");
        Check("B2 expected config change stale", BuiltinConfig.Classify(yaml, c, nodes) == ScriptState.Stale);
        c.Dns.AdditionalBlockedDomains.Remove("fixture.invalid");
        Check("B2 previous format stale", BuiltinConfig.Classify(yaml.Replace("# AEG-BUILTIN 1 ", "# AEG-BUILTIN 0 "), c, nodes) == ScriptState.Stale);
        c.Mihomo.PinnedEgress = "missing"; c.Mihomo.ToolsNode = "missing";
        var missing = ReadYaml(BuiltinConfig.Build(c, nodes));
        Check("B2 missing fixed only reject", Values(((YamlMappingNode)((YamlSequenceNode)missing["proxy-groups"]).Children[0])["proxies"]).SequenceEqual(["REJECT"]));
        Check("B2 missing tools clears local selection", c.Mihomo.ToolsNode is null);
        c.Mihomo.ToolsNode = "fixture"; BuiltinConfig.Build(c, nodes);
        Check("B2 existing tools selection retained", c.Mihomo.ToolsNode == "fixture");
        foreach (var text in new[] { "a\"b\\c: # d", "中文😀", "a\n\t\0\u0085" })
        {
            // W43 C6: names with control characters are skipped; other fields keep them verbatim.
            var name = ClashSubscription.HasControlCharacters(text) ? "control-fixture" : text;
            var special = ClashSubscription.Parse("proxies: [{name: " + JsonSerializer.Serialize(name) + ", type: socks5, server: 192.0.2.1, port: 1080, extra: " + JsonSerializer.Serialize(text) + "}]");
            c.Mihomo.PinnedEgress = name;
            var parsed = ReadYaml(BuiltinConfig.Build(c, special));
            Check("B2 scalar round trip", Value(((YamlMappingNode)((YamlSequenceNode)parsed["proxies"]).Children[0])["extra"]) == text
                && Values(((YamlMappingNode)((YamlSequenceNode)parsed["proxy-groups"]).Children[0])["proxies"])[0] == name);
        }
        var testConfig = ReadYaml(AssessmentCoreConfig.Build(nodes, [new("dependency", 12345)], "fixture-pipe", "fixture-password"));
        Check("B2 test config preserves expanded dependencies", ((YamlSequenceNode)testConfig["proxies"]).Children.Count == 2
            && Value(((YamlMappingNode)((YamlSequenceNode)testConfig["proxies"]).Children[1])["dialer-proxy"]) == "fixture");
        // W45: DNS is on now, encrypted only (it was off, so line servers went to the system resolver).
        Check("B2 test config encrypted DNS authenticated reject", Value(((YamlMappingNode)testConfig["dns"])["enable"]) == "true" && !((YamlMappingNode)testConfig["dns"]).Children.ContainsKey("listen")
            && Values(testConfig["rules"]).SequenceEqual(["MATCH,REJECT"])
            && ((YamlMappingNode)((YamlSequenceNode)testConfig["listeners"]).Children[0]).Children.ContainsKey("users"));
        var calls = 0;
        try { NodeAssessment.SerialFallback(c, () => { calls++; return new([], false, false); }); }
        catch (InvalidOperationException) { }
        Check("B2 builtin failure never calls serial", calls == 0);
        var rows = new List<AssessedNode>();
        NodeAssessment.SerialFallback(old, () => NodeAssessment.RunDetailed(new AssessmentFake(), [], completed: rows.Add));
        Check("B2 verge fallback streams rows", rows.Count > 0);

        TestBuiltinOffline(c, nodes);
    }

    private static void TestBuiltinOffline(GuardConfig config, SubscriptionNodes nodes)
    {
        var scratch = Path.Combine(Path.GetTempPath(), "aeg-b2-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(scratch);
        try
        {
            Exception? startupFailure = null;
            try
            {
                using var unexpected = AssessmentCore.Start(Path.Combine(scratch, "private-path-canary.exe"), nodes,
                    ["fixture"], scratch, CancellationToken.None, TimeSpan.FromSeconds(10));
            }
            catch (Exception ex) { startupFailure = ex; }
            Check("B2 startup failure does not expose raw source path", startupFailure is InvalidOperationException
                && startupFailure.Message == "测试内核启动失败，请重试" && startupFailure.InnerException is null
                && !startupFailure.ToString().Contains("private-path-canary"));
            Check("B2 startup failure removes credential directory", !Directory.EnumerateDirectories(Path.Combine(scratch, "assess")).Any());
            var paths = BuiltinPaths.For(scratch); Directory.CreateDirectory(Path.GetDirectoryName(paths.Subscription)!);
            Check("B2 owned path layout", paths.Exe.EndsWith(Path.Combine("core", BuiltinPaths.CoreExeName)) && paths.LegacyExe.EndsWith(Path.Combine("core", BuiltinPaths.LegacyCoreExeName)) && paths.Config.EndsWith("config.yaml")
                && paths.EncryptedSubscription.EndsWith("subscription.dat") && paths.LastGood.EndsWith("last-good.yaml") && paths.State.EndsWith("state.json") && paths.Transaction.EndsWith("transaction.json"));
            File.WriteAllText(paths.Subscription, nodes.ToYaml());
            config.Mihomo.ControllerPipe = "unavailable-main";
            Check("B2 source no main controller", NodeAssessment.CreateAssessmentSource(config, scratch).Names.SequenceEqual(nodes.Names));
            // W70：验证新建草稿自动使用随机中性管道与 256-bit 密钥，不再暴露 mihomo 关键字。
            var hardenedDraft = Bootstrap.CreateBuiltinDraft(Path.Combine(scratch, "hardened.json"));
            Check("W70 builtin draft generates random pipe and bearer secret",
                hardenedDraft.Mihomo.ControllerPipe is { } hp && hp.StartsWith("aeg-ctl-", StringComparison.Ordinal)
                && !hp.Contains("mihomo", StringComparison.OrdinalIgnoreCase)
                && hardenedDraft.Mihomo.Secret is { Length: 64 } hs && hs.All(Uri.IsHexDigit));
            var hardenedYaml = ReadYaml(BuiltinConfig.Build(hardenedDraft, nodes));
            Check("W70 builtin yaml emits random pipe and secret",
                Value(hardenedYaml["external-controller-pipe"]) == @"\\.\pipe\" + hardenedDraft.Mihomo.ControllerPipe
                && Value(hardenedYaml["secret"]) == hardenedDraft.Mihomo.Secret);
            config.Mihomo.ControllerPipe = hardenedDraft.Mihomo.ControllerPipe;
            config.Mihomo.Secret = hardenedDraft.Mihomo.Secret;
            var source = @"C:\Program Files\Clash Verge\verge-mihomo.exe";
            var exe = Path.Combine(scratch, "fixture-core.exe"); File.Copy(source, exe);
            var candidate = Path.Combine(scratch, "candidate.yaml");
            config.Mihomo.PinnedEgress = "fixture";
            File.WriteAllText(candidate, BuiltinConfig.Build(config, nodes), new UTF8Encoding(false));
            var env = new Dictionary<string, string>();
            using (var child = ProcessStarter.StartInJob(exe, $"-t -d \"{scratch}\" -f \"{candidate}\"", scratch, env))
            {
                Check("B2 parsed generated candidate kernel validation", child.Process.WaitForExit(10000) && child.Process.ExitCode == 0);
            }
            // Live pipe creation by the Go core is denied by this sandbox's ACL.
            // The standalone runtime/UI check is recorded in B2-report.md for a normal Windows session.
        }
        finally
        {
            for (var i = 0; i < 20; i++)
            {
                try { if (Directory.Exists(scratch)) Directory.Delete(scratch, true); break; }
                catch (IOException) { Thread.Sleep(250); }
                catch (UnauthorizedAccessException) { Thread.Sleep(250); }
            }
        }
    }
}
