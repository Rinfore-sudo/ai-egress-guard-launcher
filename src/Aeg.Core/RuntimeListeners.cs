namespace Aeg.Core;

public sealed class RuntimeListener
{
    public string Name { get; init; } = "";
    public string Type { get; init; } = "";
    public string Listen { get; init; } = "";
    public int Port { get; init; }
    public string Proxy { get; init; } = "";
    public string Rule { get; init; } = "";
    public IReadOnlyList<string> Rules { get; internal set; } = [];
}

/// <summary>
/// Reads the `listeners:` block from the generated runtime config.
/// The controller API does not expose listeners, so this is the only way to confirm that the
/// dedicated inbound listener still pins to the protected group.
/// </summary>
public static class RuntimeListeners
{
    public static List<RuntimeListener> TryLoad(string? path)
    {
        var result = new List<RuntimeListener>();
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return result;

        var lines = File.ReadAllLines(path);
        var start = Array.FindIndex(lines, l => l.TrimEnd() == "listeners:");
        if (start < 0) return result;

        var current = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var inBlock = false;

        for (var i = start + 1; i < lines.Length; i++)
        {
            var raw = lines[i];
            var text = raw.Trim();

            // A non-indented line ends the block — unless it is a list item. Verge emits the
            // listener entries at column zero ("- name: aeg-protected-in"), so the old check
            // (break on any non-whitespace first char) silently dropped every listener.
            var isListItem = text.StartsWith("- ", StringComparison.Ordinal);
            if (raw.Length > 0 && !char.IsWhiteSpace(raw[0]) && !isListItem) break;

            if (text.Length == 0 || text.StartsWith("#")) continue;

            if (isListItem)
            {
                Flush(current, result);
                current = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                inBlock = true;
                AddKeyValue(current, text[2..]);
                continue;
            }
            if (inBlock) AddKeyValue(current, text);
        }
        Flush(current, result);
        if (result.Any(l => l.Rule.Length > 0))
        {
            var yaml = new YamlDotNet.RepresentationModel.YamlStream();
            yaml.Load(new StringReader(File.ReadAllText(path)));
            if (yaml.Documents[0].RootNode is YamlDotNet.RepresentationModel.YamlMappingNode root
                && root.Children.TryGetValue(new YamlDotNet.RepresentationModel.YamlScalarNode("sub-rules"), out var sub)
                && sub is YamlDotNet.RepresentationModel.YamlMappingNode mapping)
                foreach (var listener in result.Where(l => l.Rule.Length > 0))
                    if (mapping.Children.TryGetValue(new YamlDotNet.RepresentationModel.YamlScalarNode(listener.Rule), out var rules)
                        && rules is YamlDotNet.RepresentationModel.YamlSequenceNode sequence)
                        listener.Rules = sequence.Children.Cast<YamlDotNet.RepresentationModel.YamlScalarNode>().Select(s => s.Value ?? "").ToArray();
        }
        return result;
    }

    private static void AddKeyValue(Dictionary<string, string> target, string text)
    {
        var colon = text.IndexOf(':');
        if (colon <= 0) return;
        var key = text[..colon].Trim();
        var value = text[(colon + 1)..].Trim().Trim('"').Trim('\'');
        if (key.Length > 0) target[key] = value;
    }

    private static void Flush(Dictionary<string, string> current, List<RuntimeListener> result)
    {
        if (current.Count == 0) return;
        int.TryParse(current.GetValueOrDefault("port", "0"), out var port);
        result.Add(new RuntimeListener
        {
            Name = current.GetValueOrDefault("name", ""),
            Type = current.GetValueOrDefault("type", ""),
            Listen = current.GetValueOrDefault("listen", ""),
            Port = port,
            Proxy = current.GetValueOrDefault("proxy", ""),
            Rule = current.GetValueOrDefault("rule", "")
        });
    }
}
