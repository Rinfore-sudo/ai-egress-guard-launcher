using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Install;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static readonly Lazy<bool> IdentityNativeDpapi = new(() => {
        try { ProtectedData.Protect(new byte[32], null, DataProtectionScope.CurrentUser); return true; }
        catch (CryptographicException) { Console.WriteLine("  SKIP  identity native DPAPI: user profile unavailable; using injected fixture protector"); return false; }
    });
    // Only the tests use this protector when the execution account has no loaded Windows profile.
    private static byte[] IdentityFixtureProtect(byte[] bytes) => IdentityNativeDpapi.Value
        ? ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser) : bytes.Select(b => (byte)(b ^ 0xa5)).ToArray();
    private static byte[] IdentityFixtureUnprotect(byte[] bytes) => IdentityNativeDpapi.Value
        ? ProtectedData.Unprotect(bytes, null, DataProtectionScope.CurrentUser) : bytes.Select(b => (byte)(b ^ 0xa5)).ToArray();
    private static byte[] IdentityFixtureSalt(string? root) => IdentitySalt.Load(root, IdentityFixtureProtect, IdentityFixtureUnprotect);
    private static string[] IdentityEventKeys(string log)
    {
        var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(log));
        using var json = JsonDocument.ParseValue(ref reader);
        return json.RootElement.EnumerateObject().Select(p => p.Name).Order().ToArray();
    }
    private static void TestIdentity() => TestIdentityAsync().GetAwaiter().GetResult();
    private static async Task TestIdentityAsync()
    {
        using var f = new AccountFixture();
        const string uuid = "11111111-2222-3333-4444-555555555555";
        var salt = IdentityFixtureSalt(f.Store.Root);
        var fingerprint = IdentitySalt.Fingerprint(uuid, salt);
        var other = IdentitySalt.Fingerprint("different-person", salt);
        var protectedBytes = File.ReadAllBytes(Path.Combine(f.Store.Root, "identity-salt.bin"));
        Check("identity protected salt persisted", salt.Length == 32 && salt.SequenceEqual(IdentityFixtureSalt(f.Store.Root))
            && !salt.SequenceEqual(protectedBytes) && salt.SequenceEqual(IdentityFixtureUnprotect(protectedBytes)));
        Check("identity different machine salts", fingerprint.Length == 16 && fingerprint != IdentitySalt.Fingerprint(uuid, IdentityFixtureSalt(Path.Combine(f.DirectoryPath, "second-machine"))));
        Check("identity HMAC SHA256 first 16", fingerprint == Convert.ToHexString(HMACSHA256.HashData(salt, Encoding.UTF8.GetBytes(uuid)))[..16].ToLowerInvariant());
        Account Get(string id) => f.Store.Catalog().Accounts.Single(a => a.Id == id);
        AccountIdentities.Observe(f.Store, f.From.Id, fingerprint);
        var bound = Get(f.From.Id).Identity!;
        Check("identity first binding", bound.Fingerprint == fingerprint && bound.State == "bound" && bound.BoundUtc > DateTimeOffset.UnixEpoch);
        AccountIdentities.Observe(f.Store, f.From.Id, other);
        Check("identity changed retains original binding", Get(f.From.Id).Identity is { State: "changed" } identity && identity.Fingerprint == fingerprint && identity.BoundUtc == bound.BoundUtc);
        var beforeConfirm = Get(f.From.Id).Identity!.BoundUtc;
        var confirmed = AccountIdentities.Confirm(f.Store, f.From.Id);
        Check("identity confirmation rebinds current observation", confirmed.Ok && Get(f.From.Id).Identity is { State: "bound" } rebound && rebound.Fingerprint == other && rebound.BoundUtc >= beforeConfirm);
        AccountIdentities.Observe(f.Store, f.To.Id, other);
        Check("identity duplicate both profiles", f.Store.Catalog().Accounts.All(a => a.Identity?.State == "duplicate")
            && AccountIdentities.View(Get(f.From.Id), f.Store.Catalog().Accounts).DuplicateWith == "B");
        var before = File.ReadAllBytes(f.Store.FilePath("accounts.json"));
        Check("identity duplicate confirmation refused without mutation", AccountIdentities.Confirm(f.Store, f.To.Id).Code == "identity-duplicate"
            && before.SequenceEqual(File.ReadAllBytes(f.Store.FilePath("accounts.json"))));
        async Task RejectUnchanged(string state)
        {
            var files = Directory.GetFiles(f.DirectoryPath, "*", SearchOption.AllDirectories).ToDictionary(p => p, File.ReadAllBytes);
            var machine = f.Machine;
            var fake = f.Fake();
            var result = await fake.Transaction().SwitchAsync(f.To.Id, closeBrowser: true, closeDesktop: true);
            var after = Directory.GetFiles(f.DirectoryPath, "*", SearchOption.AllDirectories);
            Check("identity " + state + " switch rejected exact snapshot", !result.Ok && result.Code == "identity-" + state
                && fake.Calls.Count == 0 && machine == f.Machine && after.Length == files.Count
                && after.All(p => files.TryGetValue(p, out var bytes) && bytes.SequenceEqual(File.ReadAllBytes(p))));
        }
        await RejectUnchanged("duplicate");
        var warning = AccountIdentities.Warning(Get(f.From.Id), f.Store.Catalog().Accounts)!;
        Check("identity duplicate warning names both profiles", warning == "同一个 Claude 账号登录在「A」和「B」两个资料里，会从两个出口出现，请先在其中一个里退出");
        AccountIdentities.Observe(f.Store, f.From.Id, null);
        Check("identity logout clears duplicate but preserves binding", AccountIdentities.View(Get(f.From.Id), f.Store.Catalog().Accounts).State == "none"
            && Get(f.From.Id).Identity?.Fingerprint == other && Get(f.To.Id).Identity?.State == "bound"
            && AccountIdentities.SwitchDenied(Get(f.From.Id), f.Store.Catalog().Accounts) is null);
        Check("identity logout cannot confirm", !AccountIdentities.Confirm(f.Store, f.From.Id).Ok);
        AccountIdentities.Observe(f.Store, f.To.Id, fingerprint);
        await RejectUnchanged("changed");
        Check("identity changed warning exact text", AccountIdentities.Warning(Get(f.To.Id), f.Store.Catalog().Accounts)
            == "这个资料里登录的 Claude 账号和之前绑定的不同，请确认后再切换");
        AccountIdentities.Observe(f.Store, f.From.Id, fingerprint);
        Check("identity logout then different login detected", Get(f.From.Id).Identity?.State == "duplicate");
        AccountIdentities.Observe(f.Store, f.From.Id, null);
        Check("identity duplicate resolved restores changed", Get(f.To.Id).Identity?.State == "changed");
        Check("identity confirm after duplicate resolved", AccountIdentities.Confirm(f.Store, f.To.Id).Ok && Get(f.To.Id).Identity?.State == "bound");

        var logs = new AuditLog(Path.Combine(f.DirectoryPath, "audit"));
        AccountIdentities.Observe(f.Store, f.To.Id, other, (account, state) => logs.Write("identity_state", new { account, state }));
        var help = HelpInfo.Build(null, null, null, snapshot: new("0", "0", DateTime.Now), accountStore: f.Store);
        var log = File.ReadAllText(logs.CurrentFile);
        Check("identity help and logs exclude fingerprints and uuids", new[] { fingerprint, other, uuid, f.From.Id, f.To.Id }.All(secret => !help.Contains(secret) && !log.Contains(secret))
            && help.Contains("identity 2: changed") && log.Contains("identity_state"));
        Check("identity event payload only ordinal and state", IdentityEventKeys(log)
            .SequenceEqual(new[] { "account", "event", "host", "state", "ts" }));
        var wire = UiJson.Serialize(AccountIdentities.View(Get(f.To.Id), f.Store.Catalog().Accounts));
        Check("identity public contract excludes fingerprint", wire == "{\"state\":\"changed\",\"duplicateWith\":null}");
        var command = new UiCommand(1, "identity-test", 1, UiCommandKind.ConfirmIdentity, new Dictionary<string, string> { ["id"] = f.To.Id });
        Check("identity confirm command wire and schema", WebUiPolicy.ParseCommand(UiJson.Serialize(command), UiProtocol.Origin, 1).Ok
            && !CommandSchema.ValidateArgs(UiCommandKind.ConfirmIdentity, new Dictionary<string, string> { ["id"] = f.To.Id.ToUpperInvariant() }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.ConfirmIdentity, new Dictionary<string, string> { ["id"] = f.To.Id, ["force"] = "true" }, out _));
        var snapshot = new SessionSnapshot(Aeg.Core.Monitor.GuardState.Armed, null, true, new("test"), false, null, [], [], "direct", 7903, true, false, false);
        var items = f.Store.Catalog().Accounts.Select(a => new MainAccountItem(a.Id, a.Name, a.Color, a.Id == f.From.Id, a.Line.Primary, null, true, [], Identity: AccountIdentities.View(a, f.Store.Catalog().Accounts))).ToArray();
        var view = MainViewBuilder.BuildView(snapshot, "test") with { Accounts = new(true, null, true, f.To.Id, f.From.Id, null, false, items, []) };
        var warned = MainViewBuilder.WithIdentityWarnings(view);
        Check("identity current warning does not isolate", warned.State == view.State && warned.Issues.Any(i => i.Id == "identity-changed" && i.Severity == "warning"));

        var memory = new KycMemoryFiles(); var runtime = new KycFakeRuntime();
        var request = new KycRequest(f.To.BrowserProfile, Path.Combine(f.DirectoryPath, "kyc.json"), f.To.Id, IdentityRoot: f.Store.Root);
        var legacy = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("synthetic-account")))[..16].ToLowerInvariant();
        memory.Text[request.StorageFile] = JsonSerializer.Serialize(new Dictionary<string, object> { [f.To.Id] = new { status = "ok", raw = "not_required", checkedAtUtc = DateTimeOffset.UtcNow, accountFingerprint = legacy } }, AccountStore.Json);
        var checker = new KycChecker(memory, runtime, tempRoot: Path.Combine(f.DirectoryPath, "kyc-temp"), detectLogin: _ => null, loadIdentitySalt: IdentityFixtureSalt);
        var migrated = await checker.CheckAsync(request);
        Check("identity legacy unsalted migration without changed", !migrated.AccountChanged && migrated.FingerprintVersion == 2 && migrated.IdentityObserved
            && migrated.AccountFingerprint != legacy && migrated.AccountFingerprint == IdentitySalt.Fingerprint("synthetic-account", salt) && checker.Load(request)?.FingerprintVersion == 2);
        runtime.Fail = true;
        var failed = await checker.CheckAsync(request);
        Check("identity unreadable check keeps observation untouched", !failed.IdentityObserved && failed.AccountFingerprint == migrated.AccountFingerprint);
        runtime.Fail = false; runtime.Bootstrap = new(401, "application/json", "{}");
        var loggedOut = await checker.CheckAsync(request);
        Check("identity bootstrap logout clears cached fingerprint", loggedOut.IdentityObserved && loggedOut.AccountFingerprint is null && !loggedOut.AccountChanged && checker.Load(request)?.AccountFingerprint is null);
        runtime.Bootstrap = new(200, "application/json", KycBootstrap);
        var session = new KycSession(checker, () => request, () => null, () => { }, (req, result) => AccountIdentities.Observe(f.Store, req.AccountId, result.AccountFingerprint));
        Check("identity KYC session binds observed identity", await session.CheckAsync() && Get(f.To.Id).ObservedIdentityFingerprint == IdentitySalt.Fingerprint("synthetic-account", salt));
        using var uninstallFixture = new AccountFixture();
        IdentityFixtureSalt(uninstallFixture.Store.Root);
        var executor = new UninstallExecutor(null, new([], new(null, Aeg.Core.Clash.ScriptState.Missing, null, [])),
            uninstallFixture.DirectoryPath, uninstallFixture.DirectoryPath, "unused", _ => { }, () => false, uninstallFixture.Store);
        Check("identity uninstall retains salt without confirmation", executor.Execute(new("accounts", "fixture")).Status == UninstallStatus.Skipped
            && File.Exists(Path.Combine(uninstallFixture.Store.Root, "identity-salt.bin")));
        executor = new UninstallExecutor(null, new([], new(null, Aeg.Core.Clash.ScriptState.Missing, null, [])),
            uninstallFixture.DirectoryPath, uninstallFixture.DirectoryPath, "unused", _ => { }, () => true, uninstallFixture.Store);
        Check("identity uninstall deletes salt with login profiles", executor.Execute(new("accounts", "fixture")).Status == UninstallStatus.Success
            && !Directory.Exists(uninstallFixture.Store.Root) && !Directory.Exists(uninstallFixture.Claimed));
    }
}
