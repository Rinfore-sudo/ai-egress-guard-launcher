using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aeg.Core.Clash;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class MemorySubscriptionFiles : ISubscriptionFiles
    {
        internal readonly Dictionary<string, byte[]> Files = new();
        internal readonly HashSet<string> Secured = new();
        internal bool FailWrite, FailReplace;
        internal Action? AfterWrite;
        public void SecureDirectory(string path) => Secured.Add(path);
        public byte[] Read(string path) => Files[path].ToArray();
        public void WriteNew(string path, byte[] bytes)
        {
            if (!Secured.Contains(Path.GetDirectoryName(path)!)) throw new IOException("private-sentinel");
            if (FailWrite) { Files.Add(path, [0]); throw new IOException("private-sentinel"); }
            Files.Add(path, bytes.ToArray());
            AfterWrite?.Invoke();
        }
        public void Replace(string source, string target)
        {
            if (FailReplace) throw new IOException("private-sentinel");
            Files[target] = Files[source]; Files.Remove(source);
        }
        public void Delete(string path) => Files.Remove(path);
    }

    private static void TestSubscriptionStorage() => TestSubscriptionStorageAsync().GetAwaiter().GetResult();
    private static async Task TestSubscriptionStorageAsync()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-subscription-" + Guid.NewGuid().ToString("N"));
        var source = new Uri("https://example.invalid/private-sentinel?token=private-sentinel");
        var files = new MemorySubscriptionFiles();
        byte[] Transform(byte[] bytes) => bytes.Select(b => (byte)(b ^ 0x5a)).ToArray();
        var store = new SubscriptionStore(files, Transform, Transform);
        var saved = Path.Combine(root, "core", "subscription.dat");
        var formal = Path.Combine(root, "core", "subscription.yaml");
        bool Sanitized(Action action)
        {
            try { action(); return false; }
            catch (InvalidDataException ex) { return ex.InnerException == null && !ex.ToString().Contains("private-sentinel"); }
        }
        store.SaveUri(root, source);
        Check("storage encrypted uri roundtrip", store.ReadUri(root) == source && !Encoding.UTF8.GetString(files.Files[saved]).Contains("private-sentinel"));
        var previous = files.Files[saved].ToArray();
        Check("storage decrypt failure sanitized", Sanitized(() => new SubscriptionStore(files, Transform, _ => throw new CryptographicException("private-sentinel")).ReadUri(root))
            && files.Files[saved].SequenceEqual(previous));
        Check("storage encrypt failure preserves", Sanitized(() => new SubscriptionStore(files, _ => throw new CryptographicException("private-sentinel"), Transform).SaveUri(root, source))
            && files.Files[saved].SequenceEqual(previous));
        files.FailReplace = true;
        Check("storage replace failure preserves", Sanitized(() => store.SaveUri(root, source)) && files.Files[saved].SequenceEqual(previous) && files.Files.Count == 1);
        files.FailReplace = false; files.FailWrite = true;
        Check("storage partial write failure preserves", Sanitized(() => store.SaveUri(root, source)) && files.Files[saved].SequenceEqual(previous) && files.Files.Count == 1);
        files.FailWrite = false;
        var nodes = ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080, credential: private-sentinel}]\nrules: [MATCH,DIRECT]");
        files.Files[formal] = Encoding.UTF8.GetBytes("previous");
        var stage = store.Stage(root, nodes, default);
        var stage2 = store.Stage(root, nodes, default);
        Check("storage stage independent and preserves formal", stage.StagedPath != stage2.StagedPath && Encoding.UTF8.GetString(files.Files[formal]) == "previous"
            && files.Files[saved].SequenceEqual(previous));
        Check("storage stage normalized and hashed", !Encoding.UTF8.GetString(files.Files[stage.StagedPath]).Contains("rules:")
            && stage.Sha256 == Convert.ToHexString(SHA256.HashData(files.Files[stage.StagedPath])).ToLowerInvariant());
        Check("storage result export sanitized", JsonSerializer.Serialize(stage) == "{}" && !stage.ToString().Contains("private-sentinel"));
        files.FailWrite = true;
        var before = files.Files.Count;
        Check("storage stage partial failure cleaned", Sanitized(() => store.Stage(root, nodes, default)) && files.Files.Count == before && Encoding.UTF8.GetString(files.Files[formal]) == "previous");
        files.FailWrite = false;
        using (var cancelled = new CancellationTokenSource())
        {
            cancelled.Cancel();
            var stopped = false;
            try { store.Stage(root, nodes, cancelled.Token); } catch (OperationCanceledException) { stopped = true; }
            Check("storage cancelled before write", stopped && files.Files.Count == before);
        }
        using (var cancelled = new CancellationTokenSource())
        {
            files.AfterWrite = cancelled.Cancel;
            var stopped = false;
            try { store.Stage(root, nodes, cancelled.Token); } catch (OperationCanceledException) { stopped = true; }
            files.AfterWrite = null;
            Check("storage cancellation after write cleaned", stopped && files.Files.Count == before);
        }
        var downloader = new SubscriptionDownloader(() => false, _ => new SubscriptionHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        { Content = new StringContent("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080, credential: private-sentinel}]\ndns: {enable: true}") })));
        var downloaded = await BuiltinSubscription.StageWithAsync(source, root, downloader, store, default);
        Check("subscription complete pipeline", downloaded.Nodes.Names.Count == 1 && !Encoding.UTF8.GetString(files.Files[downloaded.StagedPath]).Contains("dns:")
            && files.Files[saved].SequenceEqual(previous) && Encoding.UTF8.GetString(files.Files[formal]) == "previous");
        var count = files.Files.Count;
        downloader = new SubscriptionDownloader(() => false, _ => new SubscriptionHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        { Content = new StringContent("proxies: !private-sentinel []") })));
        var rejected = false;
        try { await BuiltinSubscription.StageWithAsync(source, root, downloader, store, default); }
        catch (InvalidDataException ex) { rejected = ex.InnerException == null && !ex.ToString().Contains("private-sentinel"); }
        Check("subscription invalid body never staged", rejected && files.Files.Count == count);
        downloader = new SubscriptionDownloader(() => false, _ => new SubscriptionHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        { Content = new ByteArrayContent([0xff, 0xfe, 0xff]) })));
        rejected = false;
        try { await BuiltinSubscription.StageWithAsync(source, root, downloader, store, default); }
        catch (InvalidDataException) { rejected = true; }
        Check("subscription invalid utf8 never staged", rejected && files.Files.Count == count);
        var agents = new List<string>();
        SubscriptionDownloader UaDownloader(Func<string, HttpResponseMessage> response) => new(() => false, _ =>
            new SubscriptionHandler((request, _) =>
            {
                var agent = request.Headers.UserAgent.ToString();
                agents.Add(agent);
                return Task.FromResult(response(agent));
            }));
        HttpResponseMessage Yaml(string value) => new(HttpStatusCode.OK) { Content = new StringContent(value) };
        downloader = UaDownloader(_ => Yaml("proxies: []"));
        await downloader.DownloadBodyAsync(source, default);
        Check("subscription ua default", agents.SequenceEqual(new[] { "clash-verge/v2.5.10" }) && !agents[0].Contains("AEG"));
        agents.Clear();
        downloader = UaDownloader(agent => Yaml(agent == "clash.meta" ? "proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]" : "proxies: []"));
        downloaded = await BuiltinSubscription.StageWithAsync(source, root, downloader, store, default);
        Check("subscription ua retry empty", downloaded.Nodes.Names.Count == 1 && agents.SequenceEqual(new[] { "clash-verge/v2.5.10", "clash.meta" }));
        agents.Clear();
        downloader = UaDownloader(_ => Yaml("proxies: []"));
        var empty = false;
        try { await BuiltinSubscription.StageWithAsync(source, root, downloader, store, default); }
        catch (SubscriptionEmptyException ex) { empty = ex.Message.Contains("0 个节点"); }
        Check("subscription ua all empty", empty && agents.SequenceEqual(SubscriptionDownloader.UserAgents));
        downloader = UaDownloader(_ => Yaml("dns: {}"));
        rejected = false;
        try { await BuiltinSubscription.StageWithAsync(source, root, downloader, store, default); }
        catch (InvalidDataException ex) { rejected = ex.Message.Contains("订阅格式无效"); }
        Check("subscription ua missing proxies", rejected);
        agents.Clear();
        downloader = UaDownloader(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError));
        rejected = false;
        try { await BuiltinSubscription.StageWithAsync(source, root, downloader, store, default); }
        catch (SubscriptionDownloadException) { rejected = true; }
        Check("subscription ua download failure", rejected && agents.Count > 0 && agents.All(agent => agent == SubscriptionDownloader.UserAgents[0]));
        empty = false;
        try { ClashSubscription.Parse("proxies: []\n"); }
        catch (SubscriptionEmptyException) { empty = true; }
        Check("subscription ua parse empty", empty);
        // Real DPAPI and actual private files, entirely within a fresh scratch directory.
        try
        {
            var realStage = new SubscriptionStore().Stage(root, nodes, default);
            var security = new DirectoryInfo(Path.GetDirectoryName(saved)!).GetAccessControl();
            Check("storage protected directory acl", security.AreAccessRulesProtected && security.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)).Count == 1);
            Check("storage actual stage contents", File.ReadAllText(realStage.StagedPath) == nodes.ToYaml());
            var dpapiAvailable = true;
            try { ProtectedData.Protect([1], null, DataProtectionScope.CurrentUser); }
            catch (CryptographicException) { dpapiAvailable = false; }
            if (dpapiAvailable)
            {
                BuiltinSubscription.SaveUri(root, source);
                Check("storage real dpapi roundtrip", BuiltinSubscription.ReadSavedUri(root) == source
                    && !Encoding.UTF8.GetString(File.ReadAllBytes(saved)).Contains("private-sentinel"));
            }
            else
            {
                File.WriteAllBytes(saved, [9]);
                Check("storage unavailable dpapi fails closed", Sanitized(() => BuiltinSubscription.SaveUri(root, source)) && File.ReadAllBytes(saved).SequenceEqual(new byte[] { 9 }));
                Console.WriteLine("  info  real DPAPI roundtrip unavailable in restricted environment; injected roundtrip passed");
            }
            File.WriteAllBytes(saved, [1, 2, 3, 4]);
            Check("storage actual corrupted dpapi retained", Sanitized(() => BuiltinSubscription.ReadSavedUri(root)) && File.ReadAllBytes(saved).SequenceEqual(new byte[] { 1, 2, 3, 4 }));
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }
}
