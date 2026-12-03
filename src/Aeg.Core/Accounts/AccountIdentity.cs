using System.Security.Cryptography;
using System.Text;
using Aeg.Core.WebUi;

namespace Aeg.Core.Accounts;

public sealed record AccountIdentity(string Fingerprint, DateTimeOffset BoundUtc, string State);

public static class IdentitySalt
{
    private static readonly object Gate = new();
    public static byte[] Load(string? root = null, Func<byte[], byte[]>? protect = null, Func<byte[], byte[]>? unprotect = null)
    {
        lock (Gate)
        {
            root = Path.GetFullPath(root ?? AccountStore.DefaultRoot);
            var path = Path.Combine(root, "identity-salt.bin");
            AccountStore.RejectLinks(path);
            if (File.Exists(path))
            {
                var bytes = File.ReadAllBytes(path);
                var salt = unprotect is null ? ProtectedData.Unprotect(bytes, null, DataProtectionScope.CurrentUser) : unprotect(bytes);
                if (salt.Length != 32) throw new InvalidDataException("Invalid identity salt");
                return salt;
            }
            Directory.CreateDirectory(root);
            var created = RandomNumberGenerator.GetBytes(32);
            var protectedSalt = protect is null ? ProtectedData.Protect(created, null, DataProtectionScope.CurrentUser) : protect(created);
            using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            file.Write(protectedSalt); file.Flush(true);
            return created;
        }
    }
    public static string Fingerprint(string uuid, byte[] salt)
        => Convert.ToHexString(HMACSHA256.HashData(salt, Encoding.UTF8.GetBytes(uuid)))[..16].ToLowerInvariant();
}

public static class AccountIdentities
{
    // Keep the binding across logout; a subsequent different login still requires confirmation.
    private static string? Current(Account a) => a.IdentityLoggedIn == false ? null : a.ObservedIdentityFingerprint ?? a.Identity?.Fingerprint;
    public static List<Account> Reconcile(IReadOnlyList<Account> accounts) => accounts.Select(a =>
    {
        if (a.Identity is null) return a;
        var current = Current(a);
        var duplicate = current is not null && accounts.Any(other => other.Id != a.Id && Current(other) == current);
        return a with { Identity = a.Identity with { State = duplicate ? "duplicate" : current is not null && current != a.Identity.Fingerprint ? "changed" : "bound" } };
    }).ToList();
    public static MainAccountIdentity View(Account account, IReadOnlyList<Account> accounts) => new(
        account.IdentityLoggedIn == false ? "none" : account.Identity?.State ?? "none",
        account.Identity?.State == "duplicate" ? accounts.FirstOrDefault(a => a.Id != account.Id && Current(a) == Current(account))?.Name : null);
    public static string? Warning(Account account, IReadOnlyList<Account> accounts) => View(account, accounts) switch
    {
        { State: "changed" } => "这个资料里登录的 Claude 账号和之前绑定的不同，请确认后再切换",
        { State: "duplicate", DuplicateWith: var name } => $"同一个 Claude 账号登录在「{account.Name}」和「{name}」两个资料里，会从两个出口出现，请先在其中一个里退出",
        _ => null
    };
    public static AccountSwitchResult? SwitchDenied(Account account, IReadOnlyList<Account> accounts)
        => Warning(account, accounts) is { } message ? new(false, false, message, "identity", "identity-" + account.Identity!.State) : null;

    public static void Observe(AccountStore store, string id, string? fingerprint, Action<int, string>? log = null)
    {
        using var held = store.Enter();
        if (store.HasJournal) throw new InvalidOperationException("账号切换未完成");
        var catalog = store.Catalog(); var index = catalog.Accounts.FindIndex(a => a.Id == id);
        if (index < 0) throw new ArgumentException("Unknown account");
        var account = catalog.Accounts[index];
        catalog.Accounts[index] = account with {
            Identity = account.Identity ?? (fingerprint is null ? null : new(fingerprint, DateTimeOffset.UtcNow, "bound")),
            ObservedIdentityFingerprint = fingerprint, IdentityLoggedIn = fingerprint is not null
        };
        Persist(store, catalog, log);
    }
    public static AccountSwitchResult Confirm(AccountStore store, string id, Action<int, string>? log = null)
    {
        AccountStore.ValidateId(id);
        using var held = store.Enter();
        if (store.HasJournal) return new(false, false, "账号切换未完成");
        var catalog = store.Catalog(); var index = catalog.Accounts.FindIndex(a => a.Id == id);
        if (index < 0) throw new ArgumentException("Unknown account");
        var account = catalog.Accounts[index]; var current = Current(account);
        if (current is null) return new(false, false, "未登录，请登录后重新检查");
        if (catalog.Accounts.Any(a => a.Id != id && Current(a) == current))
            return new(false, false, Warning(account with { Identity = account.Identity! with { State = "duplicate" } }, catalog.Accounts)!, "identity", "identity-duplicate");
        catalog.Accounts[index] = account with { Identity = new(current, DateTimeOffset.UtcNow, "bound") };
        Persist(store, catalog, log);
        return new(true, false, "已重新绑定当前登录身份");
    }
    private static void Persist(AccountStore store, AccountCatalog catalog, Action<int, string>? log)
    {
        var accounts = Reconcile(catalog.Accounts);
        store.Write("accounts.json", catalog with { Accounts = accounts });
        for (var i = 0; i < accounts.Count; i++) log?.Invoke(i + 1, View(accounts[i], accounts).State);
    }
    public static string HelpStates(IReadOnlyList<Account> accounts)
        => string.Join(Environment.NewLine, accounts.Select((a, i) => $"identity {i + 1}: {View(a, accounts).State}"));
}
