using System.Net;
using System.Security.AccessControl;
using System.Text;
using System.Text.Json;
using Aeg.Core.Accounts;
using Aeg.Core.Browser;
using Aeg.Core.WebUi;
using Aeg.Launcher;

namespace Aeg.Tests;

internal static partial class Program
{
    private const string KycBootstrap = """{"account":{"uuid":"synthetic-account","email":"never-store@example.invalid","memberships":[{"organization":{"uuid":"synthetic-org","name":"never-store","capabilities":["chat"]}}]}}""";
    private sealed class KycMemoryFiles : IKycFiles
    {
        public readonly Dictionary<string, string> Text = [];
        public readonly HashSet<string> Dirs = [];
        public bool Copied;
        public int DeleteFailures, Deletes;
        public void CreatePrivateDirectory(string path) => Dirs.Add(path);
        public void CopyCookies(string source, string target) => Copied = true;
        public void Write(string path, string text) => Text[path] = text;
        public string? Read(string path) => Text.GetValueOrDefault(path);
        public IEnumerable<string> Directories(string path) => Dirs.Where(p => Path.GetDirectoryName(p) == path).ToArray();
        public void DeleteDirectory(string path) { Deletes++; if (DeleteFailures-- > 0) throw new IOException(); Dirs.Remove(path); }
    }
    private sealed class KycFakeProcess : IKycProcess
    {
        public bool Ended;
        public void Dispose() => Ended = true;
    }
    private sealed class KycFakeRuntime : IKycRuntime, IKycPage
    {
        public KycFakeProcess Process = new();
        public KycResponse Bootstrap = new(200, "application/json", KycBootstrap);
        public KycResponse Status = new(200, "application/json", """{"status":"not_required"}""");
        public bool Fail, Block, Disposed;
        public readonly TaskCompletionSource Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly List<Uri> Requests = [];
        public IKycProcess Start(string profile, int port) { Process = new(); return Process; }
        public int ReservePort() => 12345;
        public Task<IKycPage> ConnectAsync(int port, CancellationToken token) => Task.FromResult<IKycPage>(this);
        public async Task<KycResponse> ReadAsync(Uri url, CancellationToken token)
        {
            Requests.Add(url); Started.TrySetResult();
            if (Block) await Task.Delay(Timeout.Infinite, token);
            if (Fail) throw new IOException("sensitive remote failure");
            return url.AbsolutePath.EndsWith("bootstrap") ? Bootstrap : Status;
        }
        public ValueTask DisposeAsync() { Disposed = true; return ValueTask.CompletedTask; }
    }
    private sealed class KycClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => new(2026, 11, 13, 7, 20, 0, TimeSpan.Zero);
    }
    private static void TestKyc() => TestKycAsync().GetAwaiter().GetResult();
    private static async Task TestKycAsync()
    {
        var root = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "aeg-kyc-unit-" + Guid.NewGuid().ToString("N")));
        var files = new KycMemoryFiles(); var runtime = new KycFakeRuntime(); var logs = new List<string>();
        var checker = new KycChecker(files, runtime, new KycClock(), Path.Combine(root, "kyc-tmp"), logs.Add, detectLogin: _ => null, loadIdentitySalt: IdentityFixtureSalt);
        var request = new KycRequest(Path.Combine(root, "synthetic-profile"), Path.Combine(root, "kyc.json"), "local-account", BaseUri: new("http://127.0.0.1:1234/"), IdentityRoot: root);
        KycResponse Json(string text) => new(200, "application/json", text);
        foreach (var raw in new[] { "not_required", "approved", "required", "pending", "needs_verification", "in_review", "rejected", "new_state" })
        {
            var result = checker.Map(Json(JsonSerializer.Serialize(new { status = raw })));
            Check("kyc mapping " + raw, result.Status == (raw is "not_required" or "approved" ? "ok" : raw is "required" or "pending" or "needs_verification" or "in_review" ? "required" : "unrecognized") && result.Raw == raw && (result.Status != "unrecognized" || result.Label == "未识别的状态" && result.Detail.Contains(raw)));
        }
        foreach (var (response, reason) in new[] {
            (new KycResponse(401, "application/json", "{}"), "未登录"),
            (new KycResponse(403, "application/json", "{}"), "被网站拦截"),
            (new KycResponse(200, "text/html", "<html>Just a moment</html>"), "被网站拦截"),
            (Json("{}"), "缺少字段"), (Json("plain text"), "非 JSON"),
            (Json("{\"status\":null}"), "缺少字段"), (Json("{\"status\":17}"), "缺少字段") })
        {
            var result = checker.Map(response);
            Check("kyc unknown " + reason + " " + response.StatusCode + response.Text.Length, result.Status == "unknown" && result.Raw!.Contains(reason));
        }
        var multiple = """{"account":{"uuid":"a","memberships":[{"organization":{"uuid":"one","capabilities":["api"]}},{"organization":{"uuid":"two","capabilities":["chat"]}}]}}""";
        Check("kyc select only chat organization", KycChecker.SelectAccount(Json(multiple)).Organization == "two");
        Check("kyc multiple chat organizations", KycChecker.SelectAccount(Json(multiple.Replace("api", "chat"))).Reason is { } multiReason && multiReason.Contains("多个组织") && multiReason.Contains("2"));
        Check("kyc missing bootstrap fields", KycChecker.SelectAccount(Json("{}")).Reason!.Contains("缺少字段"));
        Check("kyc logged out bootstrap", KycChecker.SelectAccount(Json("{\"account\":null}")).Reason == "未登录");
        var first = await checker.CheckAsync(request);
        Check("kyc fingerprint first record and success cleanup", first.Status == "ok" && !first.AccountChanged && first.AccountFingerprint == KycChecker.Fingerprint("synthetic-account", IdentityFixtureSalt(root)) && first.AccountFingerprint.Length == 16 && files.Copied && files.Dirs.Count == 0 && runtime.Process.Ended && runtime.Disposed);
        Check("kyc injectable clock", first.CheckedAtUtc == new KycClock().GetUtcNow());
        var same = await checker.CheckAsync(request);
        Check("kyc fingerprint same account", !same.AccountChanged);
        runtime.Bootstrap = Json(KycBootstrap.Replace("synthetic-account", "different-account"));
        var different = await checker.CheckAsync(request);
        Check("kyc fingerprint changed account", different.AccountChanged && different.Detail.Contains("登录账号和上次不同"));
        var store = files.Text[request.StorageFile];
        using (var json = JsonDocument.Parse(store))
            Check("kyc storage only allowed fields", json.RootElement.GetProperty(request.AccountId).EnumerateObject().Select(p => p.Name).Order().SequenceEqual(new[] { "accountFingerprint", "checkedAtUtc", "fingerprintVersion", "raw", "status" }));
        Check("kyc storage excludes identity and cookie", !store.Contains("synthetic") && !store.Contains("different-account") && !store.Contains("never-store") && checker.Load(request)?.Status == "ok");
        Check("kyc per account storage", checker.Load(request with { AccountId = "other" }) is null);
        runtime.Bootstrap = Json(multiple.Replace("api", "chat"));
        var ambiguous = await checker.CheckAsync(request);
        Check("kyc ambiguous organization still records account change", ambiguous.Status == "unknown" && ambiguous.AccountChanged && ambiguous.AccountFingerprint == KycChecker.Fingerprint("a", IdentityFixtureSalt(root)));
        runtime.Fail = true;
        var failed = await checker.CheckAsync(request);
        Check("kyc failure cleanup", failed.Status == "unknown" && runtime.Process.Ended && files.Dirs.Count == 0);
        runtime.Fail = false; runtime.Block = true;
        var timed = await new KycChecker(files, runtime, tempRoot: checker.TempRoot, timeout: TimeSpan.FromMilliseconds(30), detectLogin: _ => null).CheckAsync(request);
        Check("kyc timeout cleanup", timed.Raw == "超时" && timed.Status == "unknown" && runtime.Process.Ended && files.Dirs.Count == 0);
        files.Dirs.Add(Path.Combine(checker.TempRoot, "stale")); files.DeleteFailures = 3;
        await checker.CleanupStaleAsync();
        Check("kyc startup stale cleanup retries", files.Dirs.Count == 0 && files.DeleteFailures == -1);
        Check("kyc logs contain only fixed summaries", logs.All(x => x is "KYC 检查：无需" or "KYC 检查：需要" or "KYC 检查：无法读取"));

        string? unavailable = "保护还没有就绪";
        var sessionRuntime = new KycFakeRuntime { Block = true };
        var sessionFiles = new KycMemoryFiles();
        var session = new KycSession(new(sessionFiles, sessionRuntime, tempRoot: checker.TempRoot, detectLogin: _ => null), () => request, () => unavailable, () => { });
        var privateSession = new KycSession(checker, () => request, () => KycSession.PrivacyReason(true), () => { });
        Check("kyc privacy mode unavailable", !privateSession.View().Available && privateSession.View().Reason == "隐私模式下不保存登录，无法自动检查" && !await privateSession.CheckAsync());
        Check("kyc protection unavailable rejects check", !session.View().Available && !await session.CheckAsync() && sessionRuntime.Requests.Count == 0);
        unavailable = "账号切换未完成";
        Check("kyc transaction unavailable rejects check", !session.View().Available && !await session.CheckAsync());
        unavailable = null;
        var check = session.CheckAsync(); await sessionRuntime.Started.Task;
        Check("kyc single running check", session.View().Running && !await session.CheckAsync());
        unavailable = "账号切换未完成"; await session.CancelAndWaitAsync(); await check;
        Check("kyc cancel before switch waits for cleanup", !session.View().Running && sessionRuntime.Process.Ended && sessionFiles.Dirs.Count == 0 && !session.View().Available);
        Check("kyc open web cancellation ends fake session", sessionRuntime.Process.Ended && sessionFiles.Dirs.Count == 0);
        unavailable = null;
        Check("kyc cooldown after cancellation", !session.View().Available && session.View().Reason!.StartsWith("冷却中，请 ") && !await session.CheckAsync());

        foreach (var kind in new[] { UiCommandKind.CheckKyc, UiCommandKind.CancelKyc })
        {
            Check("kyc command accepts empty " + kind, CommandSchema.ValidateArgs(kind, new Dictionary<string, string>(), out _));
            Check("kyc command rejects extra " + kind, !CommandSchema.ValidateArgs(kind, new Dictionary<string, string> { ["url"] = "bad" }, out _));
            var wire = UiJson.Serialize(new UiCommand(1, "kyc-test", 1, kind, new Dictionary<string, string>()));
            Check("kyc command wire name " + kind, wire.Contains(kind == UiCommandKind.CheckKyc ? "checkKyc" : "cancelKyc") && WebUiPolicy.ParseCommand(wire, UiProtocol.Origin, 1).Ok);
        }
        var snapshot = new SessionSnapshot(Aeg.Core.Monitor.GuardState.Blocked, null, false, new("test"), false, null, [], [], "direct", 7903, true, false, false);
        var view = MainViewBuilder.BuildView(snapshot, "test") with { Kyc = new(true, null, false, KycSession.ToView(different)) };
        using (var json = JsonDocument.Parse(MainMessages.Main(1, view)))
        {
            var kyc = json.RootElement.GetProperty("view").GetProperty("kyc");
            var value = kyc.GetProperty("result");
            Check("kyc main view serialization", kyc.GetProperty("available").GetBoolean() && !kyc.GetProperty("running").GetBoolean() && kyc.GetProperty("reason").ValueKind == JsonValueKind.Null && value.GetProperty("status").GetString() == "ok" && value.GetProperty("label").GetString() == "无需 KYC" && value.GetProperty("accountChanged").GetBoolean() && value.GetProperty("checkedAt").GetString()!.Length == 16);
            Check("kyc view contains no fingerprint", !kyc.ToString().Contains("accountFingerprint"));
        }
        Check("kyc builder unavailable without protection", MainViewBuilder.BuildView(snapshot, "test").Kyc is { Available: false, Reason: "保护还没有就绪" });
        await TestKycFilesAsync(root);
        await TestKycFirefoxAsync(root);
    }
    private static async Task TestKycFilesAsync(string root)
    {
        var source = Path.Combine(root, "synthetic-source"); var target = Path.Combine(root, "copy");
        Directory.CreateDirectory(source);
        try
        {
            var fs = new KycFiles(); fs.CreatePrivateDirectory(target);
            foreach (var file in new[] { "cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm", "logins.json" }) File.WriteAllText(Path.Combine(source, file), "synthetic");
            using (var held = new FileStream(Path.Combine(source, "cookies.sqlite"), FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete)) fs.CopyCookies(source, target);
            Check("kyc shared read copies cookies and sidecars only", Directory.GetFiles(target).Length == 3 && !File.Exists(Path.Combine(target, "logins.json")));
            var acl = new DirectoryInfo(target).GetAccessControl();
            Check("kyc temporary ACL is private", acl.AreAccessRulesProtected && acl.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)).Count == 1);
            var preferences = KycChecker.ProfilePreferences(7901);
            Check("kyc preferences disable scripts and preserve protection", preferences.Contains("\"javascript.enabled\", false") && preferences.Contains("\"devtools.jsonview.enabled\", false") && preferences.Contains("\"network.proxy.http_port\", 7901") && preferences.Contains("\"network.trr.mode\", 5") && preferences.Contains("\"media.peerconnection.enabled\", false"));
            var stale = Path.Combine(root, "stale-root"); Directory.CreateDirectory(Path.Combine(stale, "old"));
            await new KycChecker(tempRoot: stale).CleanupStaleAsync();
            Check("kyc real startup residual removal", !Directory.EnumerateDirectories(stale).Any());
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }
    private static async Task TestKycFirefoxAsync(string root)
    {
        if (!BrowserManager.IsInstalled) { Console.WriteLine("  SKIP  kyc firefox end to end: dedicated Firefox unavailable"); return; }
        try { using var executable = File.OpenRead(BrowserManager.FirefoxExe); }
        catch (UnauthorizedAccessException) { Console.WriteLine("  SKIP  kyc firefox end to end: dedicated Firefox access denied"); return; }
        using var listener = new HttpListener();
        var port = new FirefoxKycRuntime().ReservePort();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        try { listener.Start(); }
        catch (HttpListenerException ex) { Console.WriteLine("  SKIP  kyc firefox end to end: HttpListener unavailable (" + ex.ErrorCode + ")"); return; }
        var requests = new List<string>();
        var server = Task.Run(async () =>
        {
            while (listener.IsListening)
            {
                try
                {
                    var c = await listener.GetContextAsync(); var path = c.Request.Url!.AbsolutePath;
                    lock (requests) requests.Add(path);
                    var body = Encoding.UTF8.GetBytes(path == "/api/bootstrap" ? KycBootstrap : "{\"status\":\"approved\"}");
                    c.Response.ContentType = "application/json"; await c.Response.OutputStream.WriteAsync(body); c.Response.Close();
                }
                catch (HttpListenerException) { break; }
                catch (ObjectDisposedException) { break; }
            }
        });
        try
        {
            // Empty synthetic source: never read a user's browser profile.
            var source = Path.Combine(root, "empty"); Directory.CreateDirectory(source);
            var checker = new KycChecker(runtime: new FirefoxKycRuntime(loopbackOnly: true), tempRoot: Path.Combine(root, "e2e-tmp"), detectLogin: _ => null, loadIdentitySalt: IdentityFixtureSalt);
            var result = await checker.CheckAsync(new(source, Path.Combine(root, "e2e.json"), "fixture", BaseUri: new($"http://127.0.0.1:{port}/"), IdentityRoot: root));
            // Firefox also asks for /favicon.ico on its own (ordinary browser behaviour); count only the two API reads.
            var apiRequests = requests.Where(r => r.StartsWith("/api/", StringComparison.Ordinal)).ToArray();
            if (result.Status != "ok" || apiRequests.Length != 2) Console.WriteLine($"    kyc e2e detail: status={result.Status} label={result.Label} detail={result.Detail} requests=[{string.Join(",", requests)}]");
            Check("kyc firefox end to end local JSON with scripts disabled", result.Status == "ok" && apiRequests.Length == 2 && !Directory.EnumerateDirectories(checker.TempRoot).Any());
        }
        finally { listener.Stop(); await server; if (Directory.Exists(root)) Directory.Delete(root, true); }
    }
}
