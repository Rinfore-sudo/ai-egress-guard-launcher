using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestLineTestSession()
    {
        TestChooserAndFlags();
        var empty = LineTestSession.Recommend([], false, false);
        Check("line session empty", empty.Selection is null && empty.Country is null);
        AssessedNode[] nodes = [new("A", 2, 30, "JP", "AS1", "org"), new("B", 2, 10, "JP", "AS1", "org"), new("C", 2, 20, "JP", "AS1", "org")];
        var result = LineTestSession.Recommend(nodes, false, false);
        Check("line session defaults", result.Country == "JP" && result.Selection?.Pinned == NodeAssessment.DefaultSelection(nodes, "JP")[0].Name && result.Selection.Source == "list" && result.Selection.Failover == "auto");
        AssessedNode[] countries = [.. nodes, new("US", 2, 1, "US", "AS2", "org")];
        Check("line session country", LineTestSession.Recommend(countries, false, false).Country == NodeAssessment.Countries(countries).First());
        var legacy = new GuardConfig(); legacy.Clash.Mode = "verge";
        Check("line session builtin only", LineTestSession.Run(legacy, null, default).Failure == LineTestSession.NotBuiltin);
        var dir = Path.Combine(Path.GetTempPath(), "aeg-line-" + Guid.NewGuid().ToString("N"));
        try
        {
            var config = BuiltinSetup.CreateDraft(Path.Combine(dir, "guard.config.json"), dir);
            var subscription = ClashSubscription.Parse("proxies: [{name: first, type: socks5, server: 192.0.2.1, port: 1080}, {name: second, type: socks5, server: 192.0.2.1, port: 1080}]");
            var url = new Uri("https://example.com/private-token");
            var imported = BuiltinSetup.ImportDraftSubscription(config, dir, subscription, url,
                bytes => bytes.Select(b => (byte)(b ^ 0x5a)).ToArray());
            var paths = BuiltinPaths.For(dir);
            Check("line session draft import", imported.Ok && imported.NodeCount == 2 && File.Exists(paths.Subscription) && ClashSubscription.Parse(File.ReadAllText(paths.Subscription)).Names.Count == 2 && File.Exists(paths.EncryptedSubscription) && !Encoding.UTF8.GetString(File.ReadAllBytes(paths.EncryptedSubscription)).Contains(url.AbsoluteUri));
            var before = File.Exists(paths.Subscription) ? File.ReadAllText(paths.Subscription) : "original";
            if (!File.Exists(paths.Subscription)) File.WriteAllText(paths.Subscription, before);
            config.SetupStage = "nodes-selected"; BuiltinSetup.Save(config);
            var rejected = BuiltinSetup.ImportDraftSubscription(config, dir, subscription, null);
            Check("line session stage changed", !rejected.Ok && File.ReadAllText(paths.Subscription) == before);
            var file = Path.Combine(dir, "empty.yaml"); File.WriteAllText(file, "proxies: []");
            var noNodes = BuiltinSetup.ImportDraftFromFile(config, dir, file);
            Check("line session empty file", !noNodes.Ok && noNodes.Message.Contains("0 个节点"));
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }

    private static void TestChooserAndFlags()
    {
        var path = Path.Combine(Path.GetTempPath(), "aeg-flags-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var draft = Bootstrap.CreateBuiltinDraft(path);
            var original = JsonSerializer.Serialize(draft, GuardConfig.JsonOptions);
            void Flags(string fields, bool expected, string label)
            {
                var root = JsonNode.Parse(original)!.AsObject(); root.Remove("protectionIncomplete"); root.Remove("builtinScopeAccepted"); root.Remove("launcherHintShown");
                foreach (var kv in JsonNode.Parse("{" + fields + "}")!.AsObject().ToArray()) root[kv.Key] = kv.Value?.DeepClone();
                File.WriteAllText(path, root.ToJsonString());
                Check("config flags " + label, GuardConfig.Load(path).ProtectionIncomplete == expected);
            }
            Flags("\"ProtectionIncomplete\":true", true, "legacy");
            Flags("\"ProtectionIncomplete\":false,\"protectionIncomplete\":true", true, "current true");
            Flags("\"ProtectionIncomplete\":true,\"protectionIncomplete\":false", true, "legacy true");
            Flags("\"ProtectionIncomplete\":false,\"protectionIncomplete\":false", false, "both false");
            var obj = JsonNode.Parse(original)!.AsObject(); obj["BuiltinScopeAccepted"] = true; obj["builtinScopeAccepted"] = false; obj["LauncherHintShown"] = true; obj["launcherHintShown"] = false;
            File.WriteAllText(path, obj.ToJsonString()); var config = GuardConfig.Load(path);
            Check("config flags scope and hint", !config.BuiltinScopeAccepted && config.LauncherHintShown);
            BuiltinSetup.Save(config); var saved = JsonNode.Parse(File.ReadAllText(path))!.AsObject();
            Check("config flags saved lowercase", saved.ContainsKey("protectionIncomplete") && saved.ContainsKey("builtinScopeAccepted") && saved.ContainsKey("launcherHintShown") && !saved.ContainsKey("ProtectionIncomplete") && !saved.ContainsKey("BuiltinScopeAccepted") && !saved.ContainsKey("LauncherHintShown"));
        }
        finally { if (File.Exists(path)) File.Delete(path); }
        AssessedNode[] nodes = [.. Enumerable.Range(0, 7).Select(i => new AssessedNode("J" + i, 2, i + 1, "JP", "AS1", "org")), new("U", 2, 2, "US", "AS2", "org")];
        var c = LineChooser.Default(nodes, "JP");
        Check("line chooser default max", c.Chosen.Count == 5);
        Check("line chooser full and region", ReferenceEquals(c, LineChooser.Toggle(c, nodes, "J5")) && ReferenceEquals(c, LineChooser.Toggle(c, nodes, "U")));
        c = LineChooser.Toggle(c, nodes, "J0"); c = LineChooser.Toggle(c, nodes, "J5");
        Check("line chooser toggle", c.Chosen.Count == 5 && c.Chosen[^1].Name == "J5" && c.Chosen.All(n => n.Name != "J0"));
        c = LineChooser.Move(c, "J5", true); c = LineChooser.Move(c, "J1", false);
        Check("line chooser move", c.Chosen[1].Name == "J1" && c.Chosen[3].Name == "J5" && ReferenceEquals(c, LineChooser.Move(c, c.Chosen[0].Name, true)) && ReferenceEquals(c, LineChooser.Move(c, c.Chosen[^1].Name, false)));
        var selection = LineChooser.ToSelection(c);
        Check("line chooser selection", selection!.Pinned == c.Chosen[0].Name && selection.Candidates.SequenceEqual(c.Chosen.Select(n => n.Name)) && LineChooser.ToSelection(new("JP", [])) is null);
        var view = JsonSerializer.SerializeToNode(LineChooser.View(c, nodes))!;
        var changedView = JsonSerializer.SerializeToNode(LineChooser.View(LineChooser.Toggle(c, nodes, "J0"), nodes))!;
        Check("line chooser view", view["regions"]![0]!["code"]!.GetValue<string>() == "JP" && view["lines"]!.AsArray().Select(x => x!["name"]!.GetValue<string>()).SequenceEqual(Enumerable.Range(0, 7).Select(i => "J" + i)) && changedView["lines"]!.AsArray().Select(x => x!["name"]!.GetValue<string>()).SequenceEqual(view["lines"]!.AsArray().Select(x => x!["name"]!.GetValue<string>())) && view["lines"]![0]!["chosen"]!.GetValue<bool>() == false && view["lines"]![1]!["order"]!.GetValue<int>() == 2);
        Check("region name TW is Chinese", ClaudeRegions.Name("TW") == "台湾");
        AssessedNode[] orgNodes = [new("org", 2, 1, "JP", "AS38136", "as38136  Akari Networks"), new("empty", 2, 2, "JP", "AS1", "AS1   ")];
        var orgView = JsonSerializer.SerializeToNode(LineChooser.View(LineChooser.Default(orgNodes, "JP"), orgNodes))!;
        Check("line chooser org without duplicated asn", orgView["lines"]![0]!["org"]!.GetValue<string>() == "Akari Networks" && orgView["lines"]![1]!["org"] is null);
        bool Valid(UiCommandKind kind, params (string, string)[] args) => CommandSchema.ValidateArgs(kind, args.ToDictionary(x => x.Item1, x => x.Item2), out _);
        Check("line chooser commands", Valid(UiCommandKind.SelectRegion, ("region", "JP")) && !Valid(UiCommandKind.SelectRegion, ("region", "jp")) && Valid(UiCommandKind.ToggleLine, ("line", "A")) && !Valid(UiCommandKind.ToggleLine) && Valid(UiCommandKind.MoveLine, ("line", "A"), ("dir", "up")) && !Valid(UiCommandKind.MoveLine, ("line", "A")) && !Valid(UiCommandKind.MoveLine, ("line", "A"), ("dir", "left")) && Valid(UiCommandKind.RetestLines) && !Valid(UiCommandKind.RetestLines, ("line", "A")));
    }
}
