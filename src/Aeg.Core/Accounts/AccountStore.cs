using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Aeg.Core.Accounts;

public sealed record AccountLine(string Primary, List<string> Backups)
{
    [JsonIgnore] public IEnumerable<string> Nodes => new[] { Primary }.Concat(Backups).Distinct(StringComparer.Ordinal);
}
public sealed record Account(string Id, string Name, string Color, AccountLine Line, EgressSection EgressRules,
    List<string> SharedExitAck, string BrowserProfile, DateTimeOffset CreatedUtc, bool LineValid = true,
    Dictionary<string, string>? ObservedIps = null, bool PartialBackupsInvalid = false, string? ExitSummary = null, string? ExitTimeZone = null,
    AccountIdentity? Identity = null, string? ObservedIdentityFingerprint = null, bool? IdentityLoggedIn = null,
    string? TimeZoneChoice = null, string? TimeZoneChoiceTarget = null);
public sealed record AccountCatalog(int Version, List<Account> Accounts);
public sealed record ActiveAccount(string Active, string? Previous, string State, DateTimeOffset Since);

public sealed class SharedExitConfirmation(IReadOnlyList<string> sharedWith) : InvalidOperationException("共用出口需要明确确认")
{
    public IReadOnlyList<string> SharedWith { get; } = sharedWith;
}

/// <summary>Contains no credentials. The first profile is an explicitly claimed external path; all others stay inside Root.</summary>
public sealed class AccountStore
{
    public static string DefaultRoot => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AiEgressGuard-Accounts");
    public static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };
    public string Root { get; }
    private readonly string claimedProfile;
    public AccountStore(string? root = null, string? claimedProfile = null)
    {
        RejectLinks(root ?? DefaultRoot);
        Root = Path.GetFullPath(root ?? DefaultRoot);
        this.claimedProfile = Path.GetFullPath(claimedProfile ?? Browser.BrowserManager.ProfileDir);
        RejectLinks(Root);
    }
    public string FilePath(string name)
    {
        if (name is not ("accounts.json" or "active.json" or "journal.json" or "transaction.lock" or "desktop.json")) throw new InvalidDataException("Invalid account file");
        var path = Path.Combine(Root, name); CheckPath(path); return path;
    }
    public bool Enabled => File.Exists(FilePath("accounts.json"));
    public bool HasJournal => File.Exists(FilePath("journal.json"));
    public FileStream Enter()
    {
        Directory.CreateDirectory(Root); RejectLinks(Root);
        return new FileStream(FilePath("transaction.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
    }
    public T? Read<T>(string name) where T : class => File.Exists(FilePath(name))
        ? JsonSerializer.Deserialize<T>(ReadShared(FilePath(name)), Json) ?? throw new InvalidDataException("Empty account file") : null;
    // Write() swaps files with File.Replace; a concurrent reader (the UI timer) can briefly hit a
    // sharing violation. 0.19.11 VM: that unhandled IOException crashed the launcher mid-rollback.
    internal static byte[] ReadShared(string path)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var memory = new MemoryStream();
                stream.CopyTo(memory);
                return memory.ToArray();
            }
            catch (IOException ex) when (attempt < 20 && ex is not FileNotFoundException and not DirectoryNotFoundException) { Thread.Sleep(25); }
        }
    }
    public void Write<T>(string name, T value)
    {
        var path = FilePath(name); Directory.CreateDirectory(Root); RejectLinks(Root);
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            { stream.Write(JsonSerializer.SerializeToUtf8Bytes(value, Json)); stream.Flush(true); }
            CheckPath(path);
            if (File.Exists(path)) File.Replace(temp, path, null); else File.Move(temp, path);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
    public AccountCatalog Catalog()
    {
        var catalog = Read<AccountCatalog>("accounts.json") ?? new(1, []);
        if (catalog.Version != 1 || catalog.Accounts.Select(a => a.Id).Distinct().Count() != catalog.Accounts.Count) throw new InvalidDataException("Invalid account catalog");
        for (var i = 0; i < catalog.Accounts.Count; i++)
        {
            var a = catalog.Accounts[i]; ValidateId(a.Id); ValidateName(a.Name);
            CheckPath(a.BrowserProfile);
            if (i == 0 && Path.GetFullPath(a.BrowserProfile).Equals(claimedProfile, StringComparison.OrdinalIgnoreCase)) RejectLinks(a.BrowserProfile);
            else if (!Path.GetFullPath(a.BrowserProfile).Equals(ProfilePath(a.Id), StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Invalid profile path");
        }
        return catalog;
    }
    public ActiveAccount Active()
    {
        var active = Read<ActiveAccount>("active.json") ?? throw new InvalidDataException("Missing active account");
        var accounts = Catalog().Accounts;
        if (!accounts.Any(a => a.Id == active.Active) || active.Previous is { } previous && !accounts.Any(a => a.Id == previous)
            || active.State is not ("verified" or "switched-unverified")) throw new InvalidDataException("Invalid active account");
        return active;
    }
    public Account Current => Catalog().Accounts.Single(a => a.Id == Active().Active);
    public bool IsOwner(string id) => Catalog().Accounts.First().Id == id;
    public static void ValidateId(string id) { if (!Guid.TryParseExact(id, "D", out _)) throw new InvalidDataException("Invalid account id"); }
    public static void ValidateName(string name) { if (!Regex.IsMatch(name, @"\A[^\p{Cc}]{1,20}\z")) throw new ArgumentException("账号名称须为 1–20 字"); }
    public static void RejectLinks(string path, string? root = null)
    {
        if (path.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Contains("..")) throw new InvalidDataException("Parent traversal rejected");
        var boundary = Path.GetFullPath(root ?? path).TrimEnd(Path.DirectorySeparatorChar);
        var full = Path.GetFullPath(path);
        if (!full.Equals(boundary, StringComparison.OrdinalIgnoreCase) && !full.StartsWith(boundary + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Outside account root");
        for (var p = Path.GetFullPath(path); p is not null; p = Path.GetDirectoryName(p))
        {
            if ((File.Exists(p) || Directory.Exists(p)) && (File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Linked account path rejected");
            if (p.Equals(boundary, StringComparison.OrdinalIgnoreCase)) break;
        }
    }
    private void CheckPath(string path) => RejectLinks(path, Path.GetFullPath(path).Equals(claimedProfile, StringComparison.OrdinalIgnoreCase) ? claimedProfile : Root);
    public string ProfilePath(string id) { ValidateId(id); var p = Path.Combine(Root, "profiles", id); CheckPath(p); return p; }
    // Read these markers before opening the store: a broken unused store must not block ordinary use.
    public static bool HasState(string? root = null) => File.Exists(Path.Combine(root ?? DefaultRoot, "accounts.json")) || File.Exists(Path.Combine(root ?? DefaultRoot, "journal.json"));
    /// <summary>多账号色点轮换调色板（与前端 ACCOUNT_DOT_TONES 严格对齐）。</summary>
    public static readonly string[] Palette = { "#f97316", "#2563eb", "#16a34a", "#d97706", "#ef4444", "#7a6656" };

    public static string NextColor(IEnumerable<Account> existing)
    {
        var used = existing.Select(a => a.Color).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var c in Palette)
            if (!used.Contains(c)) return c;
        return Palette[existing.Count() % Palette.Length];
    }

    public Account Enable(string name, AccountLine line, EgressSection rules, Dictionary<string, string>? observedIps = null)
    {
        using var held = Enter(); if (Enabled || HasJournal) throw new InvalidOperationException("Accounts already enabled or recovering");
        ValidateName(name); RejectLinks(claimedProfile);
        var a = new Account(Guid.NewGuid().ToString(), name, Palette[0], line, Clone(rules), [], claimedProfile, DateTimeOffset.UtcNow, true, observedIps);
        Write("accounts.json", new AccountCatalog(1, [a]));
        // A crash between these writes is completed by AccountRecovery; the claimed directory never moves.
        Write("active.json", new ActiveAccount(a.Id, null, "verified", DateTimeOffset.UtcNow)); return a;
    }
    // W46 B3: turning multi-account off keeps every account's data: the two record files are set aside
    // under these names (nothing else moves) and come back when it is turned on again.
    public const string DisabledSuffix = ".disabled";
    private string DisabledPath(string name) { var p = Path.Combine(Root, name + DisabledSuffix); RejectLinks(p, Root); return p; }
    public bool HasDisabled => File.Exists(Path.Combine(Root, "accounts.json" + DisabledSuffix));

    /// <summary>Only while the first account (the one using the normal browser profile) is active and nothing is half-done.</summary>
    public void Disable()
    {
        using var held = Enter();
        if (!Enabled || HasJournal) throw new InvalidOperationException("多账号没有开启，或账号切换还没完成");
        var active = Active();
        if (!IsOwner(active.Active)) throw new InvalidOperationException("请先切回第一个账号，再关闭多账号");
        File.Move(FilePath("accounts.json"), DisabledPath("accounts.json"), true);
        File.Move(FilePath("active.json"), DisabledPath("active.json"), true);
    }

    /// <summary>
    /// Brings back accounts set aside by <see cref="Disable"/>. The first account takes the line and exit rules
    /// in use now (they may have changed while multi-account was off), and becomes the active one.
    /// </summary>
    public Account? Reenable(AccountLine ownerLine, EgressSection rules, Dictionary<string, string>? observedIps = null)
    {
        using var held = Enter();
        if (Enabled || HasJournal || !HasDisabled) return null;
        File.Move(DisabledPath("accounts.json"), FilePath("accounts.json"), true);
        var stale = DisabledPath("active.json");
        if (File.Exists(stale)) File.Delete(stale);
        var c = Catalog();
        var owner = c.Accounts[0] with { Line = ownerLine, EgressRules = Clone(rules), LineValid = true, PartialBackupsInvalid = false,
            ObservedIps = observedIps ?? c.Accounts[0].ObservedIps };
        c.Accounts[0] = owner;
        Write("accounts.json", c);
        Write("active.json", new ActiveAccount(owner.Id, null, "verified", DateTimeOffset.UtcNow));
        return owner;
    }

    public static T Clone<T>(T value) => JsonSerializer.Deserialize<T>(JsonSerializer.SerializeToUtf8Bytes(value, Json), Json)!;
    private void AssertEditable() { if (HasJournal) throw new InvalidOperationException("账号切换未完成"); _ = Active(); }
    private static void ValidateLine(AccountLine line, IReadOnlyCollection<string> candidates)
    {
        _ = AccountLineTests.ValidateSelection(line.Nodes);
        if (line.Nodes.Any(n => !candidates.Contains(n))) throw new ArgumentException("请选择现有线路，最多 5 条");
    }
    public IReadOnlyList<string> SharedWith(Account target, IEnumerable<Account>? others = null)
        => (others ?? Catalog().Accounts).Where(a => a.Id != target.Id &&
            target.Line.Nodes.Any(n => a.Line.Nodes.Contains(n) ||
             target.ObservedIps?.GetValueOrDefault(n) is { } ip &&
             a.Line.Nodes.Any(other => a.ObservedIps?.GetValueOrDefault(other) == ip))).Select(a => a.Id).ToArray();

    /// <summary>检测不同出口 IP 是否落在同一 IPv4 /24 子网（同机房/同出口池防串联预警）。</summary>
    public static string? Ipv4Prefix24(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip) || !System.Net.IPAddress.TryParse(ip.Trim(), out var addr)
            || addr.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return null;
        var b = addr.GetAddressBytes();
        return $"{b[0]}.{b[1]}.{b[2]}.0/24";
    }

    public IReadOnlyList<string> SameSubnetWith(Account target, IEnumerable<Account>? others = null)
        => (others ?? Catalog().Accounts).Where(a => a.Id != target.Id &&
            target.Line.Nodes.Any(n =>
                Ipv4Prefix24(target.ObservedIps?.GetValueOrDefault(n)) is { } prefix &&
                a.Line.Nodes.Any(other => string.Equals(Ipv4Prefix24(a.ObservedIps?.GetValueOrDefault(other)), prefix, StringComparison.Ordinal))))
            .Select(a => a.Id).ToArray();

    private Account Acknowledge(Account a, IEnumerable<Account> others, bool ack)
    {
        var shared = SharedWith(a, others);
        if (shared.Any(id => !a.SharedExitAck.Contains(id)) && !ack)
            throw new SharedExitConfirmation(others.Where(other => shared.Contains(other.Id)).Select(other => other.Name).ToArray());
        return a with { SharedExitAck = a.SharedExitAck.Union(shared).ToList() };
    }
    public Account Add(string name, AccountLine line, EgressSection rules, IReadOnlyCollection<string> candidates, bool ackShared = false,
        Dictionary<string, string>? observedIps = null, string? exitSummary = null, string? exitTimeZone = null)
    {
        using var held = Enter(); AssertEditable(); ValidateName(name); ValidateLine(line, candidates);
        var catalog = Catalog(); var id = Guid.NewGuid().ToString();
        var color = NextColor(catalog.Accounts);
        var a = Acknowledge(new(id, name, color, line, Clone(rules), [], ProfilePath(id), DateTimeOffset.UtcNow, true, observedIps, ExitSummary: exitSummary, ExitTimeZone: exitTimeZone), catalog.Accounts, ackShared);
        Directory.CreateDirectory(a.BrowserProfile); catalog.Accounts.Add(a); Write("accounts.json", catalog); return a;
    }
    public void Rename(string id, string name)
    {
        using var held = Enter(); AssertEditable(); ValidateName(name); var c = Catalog();
        var i = c.Accounts.FindIndex(a => a.Id == id); if (i < 0) throw new ArgumentException("Unknown account");
        c.Accounts[i] = c.Accounts[i] with { Name = name }; Write("accounts.json", c);
    }
    public void SetLine(string id, AccountLine line, IReadOnlyCollection<string> candidates, bool ackShared = false,
        Dictionary<string, string>? observedIps = null, EgressSection? rules = null, string? exitSummary = null, string? exitTimeZone = null)
    {
        using var held = Enter(); AssertEditable(); ValidateLine(line, candidates); var c = Catalog();
        var i = c.Accounts.FindIndex(a => a.Id == id); if (i < 0) throw new ArgumentException("Unknown account");
        c.Accounts[i] = Acknowledge(c.Accounts[i] with { Line = line, LineValid = true, PartialBackupsInvalid = false,
            EgressRules = rules is null ? c.Accounts[i].EgressRules : Clone(rules),
            ExitSummary = exitSummary,
            ExitTimeZone = exitTimeZone,
            TimeZoneChoice = AccountTimeZone.SameTarget(c.Accounts[i].ExitTimeZone, exitTimeZone) ? c.Accounts[i].TimeZoneChoice : null,
            TimeZoneChoiceTarget = AccountTimeZone.SameTarget(c.Accounts[i].ExitTimeZone, exitTimeZone) ? c.Accounts[i].TimeZoneChoiceTarget : null,
            ObservedIps = observedIps ?? c.Accounts[i].ObservedIps }, c.Accounts, ackShared);
        Write("accounts.json", c);
    }
    public void ValidateLines(IReadOnlyCollection<string> candidates)
    {
        if (!Enabled) return;
        using var held = Enter(); var c = Catalog();
        var updated = c.Accounts.Select(a => a with { LineValid = candidates.Contains(a.Line.Primary), PartialBackupsInvalid = a.Line.Backups.Any(n => !candidates.Contains(n)) }).ToList();
        if (!updated.SequenceEqual(c.Accounts)) Write("accounts.json", c with { Accounts = updated });
    }
    public IReadOnlyList<string> FailoverPool() => Current.LineValid ? Current.Line.Nodes.ToArray() : [];
    public void RecordLineObservation(string line, string ip, string? exitTimeZone = null)
    {
        if (!Enabled) return;
        using var held = Enter(); AssertEditable(); var c = Catalog();
        Write("accounts.json", c with { Accounts = c.Accounts.Select(a => {
            if (!a.Line.Nodes.Contains(line)) return a;
            var observed = new Dictionary<string, string>(a.ObservedIps ?? []) { [line] = ip };
            return AccountTimeZone.WithExit(a, a.Line.Primary == line ? exitTimeZone : a.ExitTimeZone) with { ObservedIps = observed };
        }).ToList() });
    }
    internal void RecordTimeZone(Account account, string? exitTimeZone)
    {
        var c = Catalog(); var i = c.Accounts.FindIndex(a => a.Id == account.Id);
        c.Accounts[i] = AccountTimeZone.WithExit(c.Accounts[i], exitTimeZone);
        Write("accounts.json", c);
    }
    internal void RecordTimeZoneChoice(Account account, string? exitTimeZone, string? choice)
    {
        var c = Catalog(); var i = c.Accounts.FindIndex(a => a.Id == account.Id);
        c.Accounts[i] = AccountTimeZone.WithChoice(c.Accounts[i], exitTimeZone, choice);
        Write("accounts.json", c);
    }
    public void SetCurrentTimeZoneChoice(string? exitTimeZone, string choice)
    {
        using var held = Enter(); AssertEditable();
        RecordTimeZoneChoice(Current, exitTimeZone, choice);
    }
    public string? SyncCurrentTimeZone(string? exitTimeZone, TimeZoneSection legacy)
    {
        using var held = Enter(); AssertEditable();
        var account = Current;
        var exit = exitTimeZone ?? account.ExitTimeZone;
        var updated = AccountTimeZone.WithExit(account, exit);
        // Existing account choices always win over an older global answer.
        if (account.TimeZoneChoice is null && updated.TimeZoneChoice is null
            && Install.TimeZoneSync.WindowsIdFor(exit) is { } target
            && legacy.Decisions.TryGetValue(target, out var old) && old is "accept" or "decline")
            updated = AccountTimeZone.WithChoice(updated, exit, old);
        if (updated != account)
        {
            var c = Catalog(); c.Accounts[c.Accounts.FindIndex(a => a.Id == account.Id)] = updated;
            Write("accounts.json", c);
        }
        if (Install.TimeZoneSync.WindowsIdFor(exit) is not null) legacy.Decisions.Clear();
        return AccountTimeZone.Choice(updated, exit);
    }
    internal void RecordProbe(Account account, string ip)
    {
        var c = Catalog(); var i = c.Accounts.FindIndex(a => a.Id == account.Id);
        var observed = new Dictionary<string, string>(c.Accounts[i].ObservedIps ?? []);
        observed[account.Line.Primary] = ip;
        var updated = c.Accounts[i] with { ObservedIps = observed };
        c.Accounts[i] = updated; Write("accounts.json", c);
        if (SharedWith(updated, c.Accounts).Any(id => !updated.SharedExitAck.Contains(id))) throw new InvalidOperationException("共用出口需要明确确认");
    }
    public void Remove(string id)
    {
        using var held = Enter(); AssertEditable(); var c = Catalog();
        if (Active().Active == id || c.Accounts[0].Id == id) throw new InvalidOperationException("当前账号和账号 1 不能删除");
        var a = c.Accounts.Single(a => a.Id == id); var source = ProfilePath(id);
        var removed = Path.Combine(Root, "removed"); CheckPath(removed); Directory.CreateDirectory(removed);
        if (Directory.Exists(source))
        {
            CheckTree(source);
            Directory.Move(source, Path.Combine(removed, id + "-" + DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));
        }
        c.Accounts.Remove(a);
        var active = Active(); if (active.Previous == id) Write("active.json", active with { Previous = null });
        Write("accounts.json", c with { Accounts = AccountIdentities.Reconcile(c.Accounts.Select(x => x with { SharedExitAck = x.SharedExitAck.Where(y => y != id).ToList() }).ToList()) });
    }
    /// <summary>How long a removed account's profile is kept under removed\ before it is deleted (W43 D9).</summary>
    public static readonly TimeSpan RemovedRetention = TimeSpan.FromDays(30);

    /// <summary>
    /// Deletes entries under removed\ that were moved there more than <see cref="RemovedRetention"/>
    /// ago (the age comes from the "&lt;id&gt;-&lt;unix ms&gt;" name <see cref="Remove"/> gives them).
    /// Anything else in the folder is left alone. A reparse point (junction, symbolic link) anywhere
    /// in an entry stops that entry: it is never followed and never deleted, so a link planted there
    /// cannot steer the delete outside the store. Returns how many entries were deleted completely.
    /// Never throws.
    /// </summary>
    public int PurgeRemoved(DateTimeOffset now)
    {
        var purged = 0;
        try
        {
            var removed = Path.Combine(Root, "removed");
            if (!Directory.Exists(removed)) return 0;
            CheckPath(removed);
            foreach (var entry in Directory.EnumerateFileSystemEntries(removed))
            {
                try
                {
                    var match = Regex.Match(Path.GetFileName(entry), @"\A([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})-(\d{1,15})\z");
                    if (!match.Success || !Guid.TryParseExact(match.Groups[1].Value, "D", out _)) continue;
                    var movedAt = DateTimeOffset.FromUnixTimeMilliseconds(long.Parse(match.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture));
                    if (now - movedAt <= RemovedRetention) continue;
                    if ((File.GetAttributes(entry) & FileAttributes.ReparsePoint) != 0 || !Directory.Exists(entry)) continue;
                    CheckPath(entry);
                    // Look first, so an entry with a link in it is left whole; DeleteTree checks again as it goes.
                    if (ContainsReparsePoint(entry)) continue;
                    if (DeleteTree(entry)) purged++;
                }
                catch { /* Leave it for the next run. */ }
            }
        }
        catch { }
        return purged;
    }

    private static bool ContainsReparsePoint(string directory)
    {
        foreach (var item in Directory.EnumerateFileSystemEntries(directory))
        {
            var attributes = File.GetAttributes(item);
            if ((attributes & FileAttributes.ReparsePoint) != 0) return true;
            if ((attributes & FileAttributes.Directory) != 0 && ContainsReparsePoint(item)) return true;
        }
        return false;
    }

    /// <summary>Depth-first delete that checks every item before touching it. False (and stops) at the first reparse point.</summary>
    private static bool DeleteTree(string directory)
    {
        foreach (var item in Directory.EnumerateFileSystemEntries(directory).ToList())
        {
            var attributes = File.GetAttributes(item);
            if ((attributes & FileAttributes.ReparsePoint) != 0) return false;
            if ((attributes & FileAttributes.Directory) != 0)
            {
                if (!DeleteTree(item)) return false;
            }
            else
            {
                if ((attributes & FileAttributes.ReadOnly) != 0) File.SetAttributes(item, attributes & ~FileAttributes.ReadOnly);
                File.Delete(item);
            }
        }
        var own = File.GetAttributes(directory);
        if ((own & FileAttributes.ReparsePoint) != 0) return false;
        if ((own & FileAttributes.ReadOnly) != 0) File.SetAttributes(directory, own & ~FileAttributes.ReadOnly);
        Directory.Delete(directory, recursive: false);
        return true;
    }

    private static void CheckTree(string directory)
    {
        foreach (var item in Directory.EnumerateFileSystemEntries(directory))
        { RejectLinks(item); if (Directory.Exists(item)) CheckTree(item); }
    }
}
