using System.Security.Cryptography;
using System.Text;
using Aeg.Core.Clash;
using YamlDotNet.RepresentationModel;

namespace Aeg.Core.Install;

public enum VergeImportStatus { Ok, NotInstalled, NoProfile, Unsupported, Empty, Changed, Unreadable }
public sealed record VergeSnapshot(SubscriptionNodes Nodes, Uri? SubscriptionUrl, string ProfileName, string SourceSha256);
public sealed record VergeImportResult(VergeImportStatus Status, VergeSnapshot? Snapshot, string Message);

public static class VergeNodeImport
{
    public static string DefaultDataDir { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "io.github.clash-verge-rev.clash-verge-rev");

    public static VergeImportResult Read(string? dataDir = null)
    {
        const string unreadable = "读取 Clash Verge 的订阅文件失败";
        const string unsupported = "这个订阅的格式暂时不支持（例如节点放在 proxy-providers 里），请改用粘贴订阅链接";
        static VergeImportResult Result(VergeImportStatus status, string message) => new(status, null, message);
        static byte[] ReadBytes(string path)
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var memory = new MemoryStream();
            stream.CopyTo(memory);
            return memory.ToArray();
        }
        static string? Field(YamlMappingNode node, string key) => node.Children.TryGetValue(key, out var value) && value is YamlScalarNode scalar ? scalar.Value : null;
        try
        {
            dataDir ??= DefaultDataDir;
            var listPath = Path.Combine(dataDir, "profiles.yaml");
            if (!Directory.Exists(dataDir) || !File.Exists(listPath)) return Result(VergeImportStatus.NotInstalled, "没有找到 Clash Verge 的配置");
            YamlMappingNode root;
            try
            {
                var yaml = new YamlStream();
                using var stream = new FileStream(listPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream, new UTF8Encoding(false, true));
                yaml.Load(reader);
                root = (YamlMappingNode)yaml.Documents[0].RootNode;
            }
            catch { return Result(VergeImportStatus.Unreadable, "读不懂 Clash Verge 的订阅列表"); }
            var current = Field(root, "current");
            var profile = current is not null && root.Children.TryGetValue("items", out var items) && items is YamlSequenceNode sequence
                ? sequence.Children.OfType<YamlMappingNode>().FirstOrDefault(item => Field(item, "uid") == current) : null;
            var type = profile is null ? null : Field(profile, "type");
            if (profile is null || type is not ("remote" or "local")) return Result(VergeImportStatus.NoProfile, "Clash Verge 里没有正在使用的订阅");
            var file = Field(profile, "file");
            if (string.IsNullOrEmpty(file) || file.Contains("..") || file.Contains('/') || file.Contains('\\') || Path.GetFileName(file) != file)
                return Result(VergeImportStatus.Unreadable, unreadable);
            var path = Path.Combine(dataDir, "profiles", file);
            if (!File.Exists(path)) return Result(VergeImportStatus.NoProfile, "Clash Verge 里没有正在使用的订阅");
            var bytes = ReadBytes(path);
            var hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            string text;
            try { text = new UTF8Encoding(false, true).GetString(bytes); }
            catch (DecoderFallbackException) { return Result(VergeImportStatus.Unsupported, unsupported); }
            SubscriptionNodes nodes;
            try { nodes = ClashSubscription.Parse(text); }
            catch (SubscriptionEmptyException ex) { return Result(VergeImportStatus.Empty, ex.Message); }
            catch (InvalidDataException) { return Result(VergeImportStatus.Unsupported, unsupported); }
            var secondHash = Convert.ToHexString(SHA256.HashData(ReadBytes(path))).ToLowerInvariant();
            if (hash != secondHash) return Result(VergeImportStatus.Changed, "Clash Verge 正在更新订阅，请稍等几秒再试");
            var urlText = Field(profile, "url");
            Uri? url = type == "remote" && Uri.TryCreate(urlText, UriKind.Absolute, out var parsed) && parsed.Scheme is "http" or "https" ? parsed : null;
            var snapshot = new VergeSnapshot(nodes, url, Field(profile, "name") ?? "未命名订阅", hash);
            // W43 C1: ClashSubscription.Parse already left out direct-style and local entries; say how many.
            return new(VergeImportStatus.Ok, snapshot, $"已从 Clash Verge 读取 {nodes.Names.Count} 条线路"
                + (nodes.SkippedCount > 0 ? $"（另有 {nodes.SkippedCount} 条不是可用的代理线路，已跳过）" : ""));
        }
        catch { return Result(VergeImportStatus.Unreadable, unreadable); }
    }
}
