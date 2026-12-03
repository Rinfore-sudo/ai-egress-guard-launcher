using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Aeg.Core.Browser;

namespace Aeg.Core.Accounts;

public sealed record KycResult(string Status, string? Raw, DateTimeOffset CheckedAtUtc, string? AccountFingerprint,
    bool AccountChanged = false, int FingerprintVersion = 2, bool IdentityObserved = false)
{
    public string Label => Status switch { "ok" => "无需 KYC", "required" => "需要 KYC", "unrecognized" => "未识别的状态", _ => "无法读取" };
    public string Detail => (Status is "required" or "unknown" or "unrecognized" ? Raw : null) is { } text
        ? text + (AccountChanged ? "；这次查到的登录账号和上次不同" : "")
        : AccountChanged ? "这次查到的登录账号和上次不同" : "";
}
public sealed record KycStoredResult(string Status, string? Raw, DateTimeOffset CheckedAtUtc, string? AccountFingerprint, int FingerprintVersion = 0);
public sealed record KycRequest(string Profile, string StorageFile, string AccountId, int ProxyPort = 7901,
    Uri? BaseUri = null, string? IdentityRoot = null)
{
    public static KycRequest ReadSafely(Func<KycRequest> read, Action failed)
    {
        try { return read(); }
        catch { failed(); return new("", "", "recovery-failed"); }
    }
}
public sealed record KycResponse(int StatusCode, string ContentType, string Text);
public interface IKycProcess : IDisposable { }
public interface IKycPage : IAsyncDisposable
{
    Task<KycResponse> ReadAsync(Uri url, CancellationToken cancellationToken);
}
public interface IKycRuntime
{
    IKycProcess Start(string profile, int debugPort);
    int ReservePort();
    Task<IKycPage> ConnectAsync(int debugPort, CancellationToken cancellationToken);
}
public interface IKycFiles
{
    void CreatePrivateDirectory(string path);
    void CopyCookies(string source, string target);
    void Write(string path, string text);
    string? Read(string path);
    IEnumerable<string> Directories(string path);
    void DeleteDirectory(string path);
}

/// <summary>Only cookie sidecars cross into the disposable profile. No response or identity is logged.</summary>
public sealed class KycChecker
{
    private static readonly string[] RequiredStatuses = ["required", "pending", "needs_verification", "in_review"];
    private readonly IKycFiles files;
    private readonly IKycRuntime runtime;
    private readonly TimeProvider clock;
    private readonly Action<string> log;
    private readonly TimeSpan timeout;
    private readonly Func<string, bool?> detectLogin;
    private readonly Func<string?, byte[]> loadIdentitySalt;
    public string TempRoot { get; }
    public KycChecker(IKycFiles? files = null, IKycRuntime? runtime = null, TimeProvider? clock = null,
        string? tempRoot = null, Action<string>? log = null, TimeSpan? timeout = null, Func<string, bool?>? detectLogin = null,
        Func<string?, byte[]>? loadIdentitySalt = null)
    {
        this.files = files ?? new KycFiles(); this.runtime = runtime ?? new FirefoxKycRuntime();
        this.clock = clock ?? TimeProvider.System; this.log = log ?? (_ => { });
        TempRoot = Path.GetFullPath(tempRoot ?? Path.Combine(AuditLog.UserDataDir(), "kyc-tmp"));
        this.timeout = timeout ?? TimeSpan.FromSeconds(60);
        this.detectLogin = detectLogin ?? (profile => AccountLogin.Detect(profile, false));
        this.loadIdentitySalt = loadIdentitySalt ?? (root => IdentitySalt.Load(root));
    }
    public KycResult? Load(KycRequest request)
    {
        try
        {
            var stored = ReadStore(request.StorageFile).GetValueOrDefault(request.AccountId);
            return stored is null ? null : new(stored.Status, stored.Raw, stored.CheckedAtUtc, stored.AccountFingerprint, FingerprintVersion: stored.FingerprintVersion);
        }
        catch { return null; }
    }
    private Dictionary<string, KycStoredResult> ReadStore(string path)
        => files.Read(path) is { } json ? JsonSerializer.Deserialize<Dictionary<string, KycStoredResult>>(json, AccountStore.Json) ?? [] : [];
    private void Save(KycRequest request, KycResult result)
    {
        var all = ReadStore(request.StorageFile);
        all[request.AccountId] = new(result.Status, result.Raw, result.CheckedAtUtc, result.AccountFingerprint, result.FingerprintVersion);
        files.Write(request.StorageFile, JsonSerializer.Serialize(all, AccountStore.Json));
    }
    public async Task CleanupStaleAsync()
    {
        try { foreach (var directory in files.Directories(TempRoot).ToArray()) await DeleteAsync(directory); }
        catch { log("KYC 检查：无法读取"); }
    }
    private async Task DeleteAsync(string directory)
    {
        var path = Path.GetFullPath(directory);
        if (!string.Equals(Path.GetDirectoryName(path), TempRoot, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Invalid KYC temporary path");
        for (var attempt = 0; attempt < 20; attempt++)
        {
            try { files.DeleteDirectory(path); return; }
            catch { if (attempt < 19) await Task.Delay(TimeSpan.FromMilliseconds(250), clock); }
        }
        log("KYC 临时目录清理失败：" + path);
    }
    public async Task<KycResult> CheckAsync(KycRequest request, CancellationToken cancellationToken = default)
    {
        if (detectLogin(request.Profile) == false) return Unknown("未登录", null) with { IdentityObserved = true };
        using var deadline = new CancellationTokenSource(timeout, clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        var token = linked.Token;
        var directory = Path.Combine(TempRoot, Guid.NewGuid().ToString("N"));
        IKycProcess? process = null; IKycPage? page = null;
        var previous = Load(request);
        var observedFingerprint = previous?.AccountFingerprint;
        var identityObserved = false;
        var result = Unknown("接口变化", previous?.AccountFingerprint);
        try
        {
            token.ThrowIfCancellationRequested();
            files.CreatePrivateDirectory(directory);
            files.CopyCookies(request.Profile, directory);
            files.Write(Path.Combine(directory, "user.js"), ProfilePreferences(request.ProxyPort, request.BaseUri?.IsLoopback == true));
            token.ThrowIfCancellationRequested();
            var port = runtime.ReservePort();
            process = runtime.Start(directory, port);
            page = await runtime.ConnectAsync(port, token);
            var origin = request.BaseUri ?? new Uri("https://claude.ai/");
            var bootstrap = await page.ReadAsync(new Uri(origin, "api/bootstrap"), token);
            var selection = SelectAccount(bootstrap);
            var hasIdentity = selection.Account is not null || selection.Reason == "未登录";
            var fingerprint = selection.Account is { } account ? Fingerprint(account, loadIdentitySalt(request.IdentityRoot))
                : hasIdentity ? null : previous?.AccountFingerprint;
            identityObserved = hasIdentity;
            observedFingerprint = fingerprint;
            if (selection.Reason is { } reason) result = Unknown(reason, fingerprint);
            else
            {
                var response = await page.ReadAsync(new Uri(origin, "api/organizations/" + Uri.EscapeDataString(selection.Organization!) + "/kyc_status"), token);
                result = Map(response, fingerprint);
            }
        }
        catch (OperationCanceledException) { result = Unknown(cancellationToken.IsCancellationRequested ? "已取消" : "超时", observedFingerprint); }
        catch { result = Unknown("无法读取浏览器或接口", observedFingerprint); }
        finally
        {
            // Close the owning Job first, including all Firefox content processes.
            try { process?.Dispose(); } catch { log("KYC 检查：无法读取"); }
            try { if (page is not null) await page.DisposeAsync(); } catch { }
            await DeleteAsync(directory);
        }
        result = result with {
            AccountChanged = identityObserved && observedFingerprint is not null && previous is { FingerprintVersion: 2, AccountFingerprint: { } old } && old != observedFingerprint,
            FingerprintVersion = identityObserved ? 2 : previous?.FingerprintVersion ?? 0,
            IdentityObserved = identityObserved && !cancellationToken.IsCancellationRequested
        };
        if (!cancellationToken.IsCancellationRequested)
        {
            try { Save(request, result); } catch { result = result with { Status = "unknown", Raw = "无法保存检查结果" }; }
            log(result.Status switch { "ok" => "KYC 检查：无需", "required" => "KYC 检查：需要", _ => "KYC 检查：无法读取" });
        }
        return result;
    }
    private KycResult Unknown(string reason, string? fingerprint = null) => new("unknown", reason, clock.GetUtcNow(), fingerprint);
    public static string Fingerprint(string account, byte[]? salt = null) => IdentitySalt.Fingerprint(account, salt ?? IdentitySalt.Load());
    private static string? ResponseError(KycResponse response)
    {
        if (response.StatusCode == 401) return "未登录";
        if (response.StatusCode == 403 || response.ContentType.Contains("html", StringComparison.OrdinalIgnoreCase)
            || response.Text.TrimStart().StartsWith('<')) return "被网站拦截";
        if (response.StatusCode is < 200 or >= 300) return "接口变化";
        return null;
    }
    public static (string? Account, string? Organization, string? Reason) SelectAccount(KycResponse response)
    {
        if (ResponseError(response) is { } error) return (null, null, error);
        try
        {
            using var json = JsonDocument.Parse(response.Text);
            var account = json.RootElement.GetProperty("account");
            if (account.ValueKind == JsonValueKind.Null) return (null, null, "未登录");
            var uuid = account.GetProperty("uuid").GetString();
            if (string.IsNullOrWhiteSpace(uuid)) return (null, null, "未登录");
            if (!account.TryGetProperty("memberships", out var memberships) || memberships.ValueKind != JsonValueKind.Array)
                return (uuid, null, "接口变化：缺少字段");
            var organizations = memberships.EnumerateArray().Select(m => m.GetProperty("organization")).ToArray();
            if (organizations.Length > 1)
                organizations = organizations.Where(o => o.TryGetProperty("capabilities", out var c) && c.ValueKind == JsonValueKind.Array && c.EnumerateArray().Any(x => x.ValueKind == JsonValueKind.String && x.GetString() == "chat")).ToArray();
            if (organizations.Length > 1) return (uuid, null, $"有多个组织，无法自动判断（{organizations.Length} 个）");
            if (organizations.Length == 0) return (uuid, null, "接口变化：没有可用组织");
            var org = organizations[0].GetProperty("uuid").GetString();
            return string.IsNullOrWhiteSpace(org) ? (uuid, null, "接口变化：缺少字段") : (uuid, org, null);
        }
        catch (JsonException) { return (null, null, "接口变化：非 JSON"); }
        catch { return (null, null, "接口变化：缺少字段"); }
    }
    public KycResult Map(KycResponse response, string? fingerprint = null)
    {
        if (ResponseError(response) is { } reason) return Unknown(reason, fingerprint);
        try
        {
            using var json = JsonDocument.Parse(response.Text);
            var raw = json.RootElement.GetProperty("status").GetString();
            if (string.IsNullOrWhiteSpace(raw)) return Unknown("接口变化：缺少字段", fingerprint);
            return new(raw is "not_required" or "approved" ? "ok" : RequiredStatuses.Contains(raw) ? "required" : "unrecognized", raw, clock.GetUtcNow(), fingerprint);
        }
        catch (JsonException) { return Unknown("接口变化：非 JSON", fingerprint); }
        catch { return Unknown("接口变化：缺少字段", fingerprint); }
    }
    public static string ProfilePreferences(int port, bool localOnly = false)
    {
        var prefs = new Dictionary<string, object>
        {
            ["network.proxy.type"] = localOnly ? 0 : 1,
            ["network.proxy.http"] = "127.0.0.1", ["network.proxy.http_port"] = port,
            ["network.proxy.ssl"] = "127.0.0.1", ["network.proxy.ssl_port"] = port,
            ["network.proxy.share_proxy_settings"] = true, ["network.proxy.no_proxies_on"] = "",
            ["network.proxy.failover_direct"] = false, ["network.proxy.socks_remote_dns"] = true,
            ["network.trr.mode"] = 5, ["media.peerconnection.enabled"] = false,
            ["javascript.enabled"] = false, ["devtools.jsonview.enabled"] = false,
            ["browser.startup.page"] = 0, ["browser.startup.homepage"] = "about:blank",
            ["browser.sessionstore.resume_from_crash"] = false, ["browser.sessionstore.resume_session_once"] = false,
            ["browser.shell.checkDefaultBrowser"] = false, ["browser.startup.homepage_override.mstone"] = "ignore",
            ["startup.homepage_welcome_url"] = "", ["startup.homepage_welcome_url.additional"] = "",
            ["browser.newtabpage.enabled"] = false, ["browser.newtabpage.activity-stream.feeds.telemetry"] = false,
            ["datareporting.policy.dataSubmissionEnabled"] = false, ["datareporting.healthreport.uploadEnabled"] = false,
            ["toolkit.telemetry.enabled"] = false, ["toolkit.telemetry.unified"] = false,
            ["toolkit.telemetry.server"] = "", ["app.update.auto"] = false, ["app.update.enabled"] = false,
            ["app.normandy.enabled"] = false, ["app.shield.optoutstudies.enabled"] = false,
            ["network.dns.disablePrefetch"] = true, ["network.prefetch-next"] = false,
            ["network.http.speculative-parallel-limit"] = 0, ["network.captive-portal-service.enabled"] = false,
            ["network.connectivity-service.enabled"] = false, ["browser.safebrowsing.downloads.enabled"] = false,
            ["browser.safebrowsing.phishing.enabled"] = false, ["browser.safebrowsing.malware.enabled"] = false,
            ["extensions.update.enabled"] = false, ["extensions.systemAddon.update.enabled"] = false
        };
        return string.Join("\n", prefs.Select(p => $"user_pref({JsonSerializer.Serialize(p.Key)}, {JsonSerializer.Serialize(p.Value)});"));
    }
}

public sealed class KycFiles : IKycFiles
{
    public void CreatePrivateDirectory(string path)
    {
        AccountStore.RejectLinks(path);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        var user = WindowsIdentity.GetCurrent().User!;
        security.SetOwner(user);
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        FileSystemAclExtensions.CreateDirectory(security, path);
    }
    public void CopyCookies(string source, string target)
    {
        foreach (var name in new[] { "cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm" })
        {
            var path = Path.Combine(source, name); AccountStore.RejectLinks(path);
            if (!File.Exists(path)) continue;
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var output = new FileStream(Path.Combine(target, name), FileMode.CreateNew, FileAccess.Write, FileShare.None);
            input.CopyTo(output);
        }
    }
    public void Write(string path, string text)
    {
        AccountStore.RejectLinks(path); Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".tmp";
        AccountStore.RejectLinks(temp);
        File.WriteAllText(temp, text, new UTF8Encoding(false)); File.Move(temp, path, true);
    }
    public string? Read(string path) { AccountStore.RejectLinks(path); return File.Exists(path) ? File.ReadAllText(path) : null; }
    public IEnumerable<string> Directories(string path) { AccountStore.RejectLinks(path); return Directory.Exists(path) ? Directory.GetDirectories(path) : []; }
    public void DeleteDirectory(string path) { AccountStore.RejectLinks(path); if (Directory.Exists(path)) Directory.Delete(path, true); }
}

public sealed class FirefoxKycRuntime(bool loopbackOnly = false) : IKycRuntime
{
    private sealed class JobProcess(Win.ProcessStarter.OwnedProcess process) : IKycProcess { public void Dispose() => process.Dispose(); }
    public int ReservePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; } finally { listener.Stop(); }
    }
    public IKycProcess Start(string profile, int debugPort)
    {
        var environment = Environment.GetEnvironmentVariables().Cast<System.Collections.DictionaryEntry>()
            .ToDictionary(e => (string)e.Key, e => e.Value?.ToString() ?? "", StringComparer.OrdinalIgnoreCase);
        environment["MOZ_CRASHREPORTER_DISABLE"] = "1";
        if (loopbackOnly) environment["MOZ_DISABLE_NONLOCAL_CONNECTIONS"] = "1";
        return new JobProcess(Win.ProcessStarter.StartInJob(BrowserManager.FirefoxExe,
            $"--headless --no-remote --profile \"{profile}\" --remote-debugging-port {debugPort} about:blank",
            Path.GetDirectoryName(BrowserManager.FirefoxExe)!, environment));
    }
    public Task<IKycPage> ConnectAsync(int debugPort, CancellationToken cancellationToken) => FirefoxKycPage.ConnectAsync(debugPort, cancellationToken);
}
