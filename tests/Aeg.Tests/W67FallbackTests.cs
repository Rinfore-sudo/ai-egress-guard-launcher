using Aeg.Core.Clash;
using Aeg.Core.Install;
using YamlDotNet.RepresentationModel;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW67Fallback()
    {
        var config = Bootstrap.CreateBuiltinDraft("");
        config.Mihomo.PinnedEgress = "fixture";
        var nodes = ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]");
        var root = ReadYaml(BuiltinConfig.Build(config, nodes));
        var groups = ((YamlSequenceNode)root["proxy-groups"]).Children.Cast<YamlMappingNode>()
            .ToDictionary(group => Value(group["name"]));
        var pinned = groups[ClashProvisioner.PinnedGroupName];
        var protectedGroup = groups[ClashProvisioner.ProtectedGroupName];
        Check("W67 bundled fixed groups reject when empty without changing their members or other groups",
            Value(pinned["empty-fallback"]) == "REJECT" && Value(protectedGroup["empty-fallback"]) == "REJECT"
            && Values(pinned["proxies"]).SequenceEqual(["fixture"])
            && Values(protectedGroup["proxies"]).SequenceEqual(["REJECT", ClashProvisioner.PinnedGroupName])
            && groups.Where(pair => pair.Key != ClashProvisioner.PinnedGroupName && pair.Key != ClashProvisioner.ProtectedGroupName)
                .All(pair => !pair.Value.Children.ContainsKey("empty-fallback")));
    }
}
