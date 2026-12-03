using System.Text.RegularExpressions;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestVergeNodeImport()
    {
        const string nodes = "proxies: [{name: first, type: ss, server: 192.0.2.1}, {name: second, type: ss, server: 192.0.2.1}]";
        const string remote = "current: A\nitems:\n- {uid: A, type: remote, name: Test, file: A.yaml, url: 'https://sub.example/x'}\n- {uid: M, type: merge}\n- {uid: S, type: script}\n";
        void Run(string name, string? list, string? content, Func<string, VergeImportResult, bool> verify)
        {
            var dir = Path.Combine(Path.GetTempPath(), "aeg-verge-" + Guid.NewGuid().ToString("N"));
            try
            {
                if (list is not null)
                {
                    Directory.CreateDirectory(Path.Combine(dir, "profiles"));
                    File.WriteAllText(Path.Combine(dir, "profiles.yaml"), list);
                    if (content is not null) File.WriteAllText(Path.Combine(dir, "profiles", "A.yaml"), content);
                }
                var result = VergeNodeImport.Read(dir);
                Check("verge import " + name, verify(dir, result));
            }
            finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
        }
        Run("remote", remote, nodes, (_, r) => r.Status == VergeImportStatus.Ok && r.Snapshot is { } s && s.Nodes.Names.Count == 2 && s.SubscriptionUrl?.Host == "sub.example" && s.ProfileName == "Test" && Regex.IsMatch(s.SourceSha256, "^[0-9a-f]{64}$"));
        Run("local", remote.Replace("type: remote", "type: local"), nodes, (_, r) => r.Status == VergeImportStatus.Ok && r.Snapshot?.SubscriptionUrl is null);
        Run("not installed", null, null, (_, r) => r.Status == VergeImportStatus.NotInstalled);
        Run("merge", remote.Replace("current: A", "current: M"), nodes, (_, r) => r.Status == VergeImportStatus.NoProfile);
        Run("missing uid", remote.Replace("current: A", "current: missing"), nodes, (_, r) => r.Status == VergeImportStatus.NoProfile);
        Run("unsafe file", remote.Replace("file: A.yaml", "file: '..\\evil.yaml'"), nodes, (_, r) => r.Status == VergeImportStatus.Unreadable);
        Run("empty", remote, "proxies: []", (_, r) => r.Status == VergeImportStatus.Empty && r.Message.Contains("0 个节点"));
        Run("provider", remote, "proxy-providers: {}", (_, r) => r.Status == VergeImportStatus.Unsupported);
        Run("bad yaml", "items: [", nodes, (_, r) => r.Status == VergeImportStatus.Unreadable);
        Run("message privacy", remote, nodes, (dir, r) => !r.Message.Contains("sub.example") && !r.Message.Contains(dir));
        var root = Path.Combine(Path.GetTempPath(), "aeg-verge-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "profiles"));
            File.WriteAllText(Path.Combine(root, "profiles.yaml"), remote);
            File.WriteAllText(Path.Combine(root, "profiles", "A.yaml"), nodes);
            var files = Directory.GetFiles(root, "*", SearchOption.AllDirectories);
            var before = files.Select(f => (Content: File.ReadAllBytes(f), Time: File.GetLastWriteTimeUtc(f))).ToArray();
            var result = VergeNodeImport.Read(root);
            Check("verge import read only", result.Status == VergeImportStatus.Ok && files.Select((f, i) => File.GetLastWriteTimeUtc(f) == before[i].Time && File.ReadAllBytes(f).SequenceEqual(before[i].Content)).All(x => x));
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }
}
