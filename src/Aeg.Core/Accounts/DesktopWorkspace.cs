using System.Text.Json.Serialization;
using Aeg.Core.Monitor;

namespace Aeg.Core.Accounts;

public sealed class DesktopSwapSettings
{
    [JsonPropertyName("desktopSwap")]
    public bool DesktopSwap { get; set; }
    [JsonPropertyName("desktopSwapExperimentsPassed")]
    public bool DesktopSwapExperimentsPassed { get; set; }
    [JsonPropertyName("desktopSwapPlaceholder")]
    public bool DesktopSwapPlaceholder { get; set; }
    public void RequireEnable(bool on)
    { if (on && !DesktopSwapExperimentsPassed) throw new InvalidOperationException("需要先完成虚拟机实验"); }
}
public sealed record DirectoryIdentity(uint VolumeSerialNumber, ulong FileIndex);
public interface IDirectoryIdentity
{
    DirectoryIdentity Read(string path);
    uint Volume(string path);
}
public interface IDesktopRename { void Move(string source, string destination); }
public interface IDesktopProcess
{
    bool AnyRunning();
    bool Close(TimeSpan grace);
    bool Launch();
    bool AliveFor(TimeSpan duration);
    bool OwnsConnection(TrafficConn connection) => false;
}
public sealed record DesktopCatalog(string DefaultPath, string RoamingPath, string PackageFamily,
    Dictionary<string, DirectoryIdentity?> Workspaces);
public sealed record DesktopMove(string Source, string Destination, DirectoryIdentity Identity, bool Done = false);
public sealed record DesktopJournal(string DefaultPath, string RoamingPath, string FromPath, string ToPath,
    DirectoryIdentity? FromId, DirectoryIdentity? ToId, DateTimeOffset PreparedUtc, bool OpenDesktop, bool Placeholder,
    string Phase = "prepared", DesktopMove? Move = null, DateTimeOffset? LaunchUtc = null,
    string? RoamingBefore = null, bool Verified = false);

/// <summary>Only renames user directories. Every operation is recoverable from the on-disk journal.</summary>
public sealed class DesktopWorkspace(AccountStore store, IDirectoryIdentity identities, IDesktopRename rename,
    IDesktopProcess process, DesktopSwapSettings settings, Action<TimeSpan>? delay = null)
{
    public string DataPath(string id) { AccountStore.ValidateId(id); return Path.Combine(store.Root, "desktop", id, "data"); }
    public DesktopCatalog? Catalog => store.Read<DesktopCatalog>("desktop.json");
    public bool Enabled => settings.DesktopSwap && settings.DesktopSwapExperimentsPassed;
    public bool Available(out string? reason)
    {
        reason = null;
        try
        {
            var c = Catalog;
            if (c is null) { reason = "未发现已安装的 Desktop 包工作区"; return false; }
            Validate(c);
            if (identities.Volume(c.DefaultPath) != identities.Volume(store.Root))
            { reason = "Desktop 默认目录与账号仓库不在同一卷"; return false; }
            return true;
        }
        catch { reason = "Desktop 工作区路径或文件 ID 无法核验"; return false; }
    }
    private void Validate(DesktopCatalog c)
    {
        if (string.IsNullOrWhiteSpace(c.PackageFamily) || c.PackageFamily.IndexOfAny(['\\', '/', ':']) >= 0 ||
            !Path.GetFileName(c.DefaultPath).Equals(c.PackageFamily, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Invalid Desktop package path");
        AccountStore.RejectLinks(c.DefaultPath, Path.GetDirectoryName(c.DefaultPath));
        AccountStore.RejectLinks(c.RoamingPath, Path.GetDirectoryName(c.RoamingPath));
        foreach (var id in c.Workspaces.Keys) AccountStore.ValidateId(id);
    }
    public void Claim(string defaultPath, string roamingPath, string family)
    {
        using var held = store.Enter();
        if (store.HasJournal) throw new IOException("账号切换未完成");
        if (!store.IsOwner(store.Active().Active)) throw new IOException("请先切回账号 1 再启用 Desktop 工作区");
        if (Catalog is not null)
        {
            if (!Available(out var reason)) throw new IOException(reason);
            return;
        }
        var c = new DesktopCatalog(Path.GetFullPath(defaultPath), Path.GetFullPath(roamingPath), family, []);
        Validate(c);
        if (identities.Volume(defaultPath) != identities.Volume(store.Root)) throw new IOException("Desktop 默认目录与账号仓库不在同一卷");
        c.Workspaces[store.Catalog().Accounts[0].Id] = Id(defaultPath);
        store.Write("desktop.json", c); // Zero moves, no marker in the claimed directory.
    }
    public bool Quiesce(bool consent) => !process.AnyRunning() || consent && process.Close(TimeSpan.FromSeconds(10)) && !process.AnyRunning();
    public DesktopJournal Prepare(string from, string to, bool openDesktop)
    {
        if (!Available(out var reason)) throw new IOException(reason);
        var c = Catalog!;
        var fromId = c.Workspaces.GetValueOrDefault(from);
        var toId = c.Workspaces.GetValueOrDefault(to);
        if (Id(c.DefaultPath) != fromId || from != to && Id(DataPath(to)) != toId || Directory.Exists(DataPath(from)))
            throw Unknown(c.DefaultPath, DataPath(from), DataPath(to));
        return Describe(from, to, openDesktop);
    }
    public DesktopJournal Describe(string from, string to, bool openDesktop)
    {
        var c = Catalog ?? throw new InvalidDataException("Missing Desktop catalog");
        return new(c.DefaultPath, c.RoamingPath, DataPath(from), DataPath(to), c.Workspaces.GetValueOrDefault(from), c.Workspaces.GetValueOrDefault(to),
            DateTimeOffset.UtcNow, openDesktop, settings.DesktopSwapPlaceholder);
    }
    private DirectoryIdentity? Id(string p)
    {
        var withinStore = Path.GetFullPath(p).StartsWith(store.Root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        AccountStore.RejectLinks(p, withinStore ? store.Root : Path.GetDirectoryName(p));
        if (File.Exists(p)) throw Unknown(p);
        return Directory.Exists(p) ? identities.Read(p) : null;
    }
    private static IOException Unknown(params string[] paths) => new("无法判断 Desktop 目录归属，保持隔离，请导出求助信息：" + string.Join("；", paths));
    private AccountJournal Save(AccountJournal j, DesktopJournal d, string phase, Action<string>? checkpoint)
    {
        j = j with { Step = phase.StartsWith("rollback", StringComparison.Ordinal) ? "rollback-desktop" :
            phase.StartsWith("quiesce", StringComparison.Ordinal) ? "desktop-quiesce" :
            phase.StartsWith("launch", StringComparison.Ordinal) ? "desktop-launch" : phase.StartsWith("verify", StringComparison.Ordinal) ? "desktop-verify" : "desktop-swap",
            Desktop = d with { Phase = phase } };
        store.Write("journal.json", j); checkpoint?.Invoke("desktop:" + phase); return j;
    }
    private AccountJournal Move(AccountJournal j, string source, string destination, DirectoryIdentity id, string phase, Action<string>? checkpoint)
    {
        j = Save(j, j.Desktop! with { Move = new(source, destination, id) }, phase + "-intent", checkpoint);
        for (var attempt = 0; ; attempt++)
        {
            if (process.AnyRunning()) throw new IOException("请手动退出 Claude Desktop 后点重试恢复");
            if (Id(source) != id || Id(destination) is not null) throw Unknown(source, destination);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                rename.Move(source, destination);
                break;
            }
            catch (IOException) when (attempt < 3) { (delay ?? Thread.Sleep)(TimeSpan.FromSeconds(1)); }
        }
        checkpoint?.Invoke("desktop:" + phase + "-renamed");
        if (Id(destination) != id || Directory.Exists(source) && !(phase == "out" && source == j.Desktop!.DefaultPath)) throw Unknown(source, destination);
        return Save(j, j.Desktop! with { Move = j.Desktop!.Move! with { Done = true } }, phase + "-done", checkpoint);
    }
    private string PlaceholderText(AccountJournal j) => "aeg-placeholder:" + j.Id;
    private AccountJournal Placeholder(AccountJournal j, bool create, Action<string>? checkpoint)
    {
        if (!j.Desktop!.Placeholder) return j;
        var p = j.Desktop.DefaultPath;
        j = Save(j, j.Desktop, create ? "placeholder-intent" : "unplaceholder-intent", checkpoint);
        if (create)
        {
            if (!Directory.Exists(p) && !File.Exists(p))
            {
                using var f = new FileStream(p, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                var bytes = System.Text.Encoding.ASCII.GetBytes(PlaceholderText(j)); f.Write(bytes); f.Flush(true);
            }
        }
        else if (File.Exists(p))
        {
            if (File.ReadAllText(p) != PlaceholderText(j)) throw Unknown(p);
            File.Delete(p); // Only our ordinary placeholder file; never user directories/data.
        }
        return Save(j, j.Desktop!, create ? "placeholder-done" : "unplaceholder-done", checkpoint);
    }
    private AccountJournal ArchiveUnexpected(AccountJournal j, Action<string>? checkpoint)
    {
        var d = j.Desktop!; var id = Id(d.DefaultPath);
        if (id is null) return j;
        var archive = Path.Combine(store.Root, "desktop", "unclaimed", DateTime.UtcNow.ToString("yyyyMMddHHmmssfffffff") + "-" + Guid.NewGuid().ToString("N"));
        return Move(j, d.DefaultPath, archive, id, "archive", checkpoint);
    }
    public AccountJournal Swap(AccountJournal j, Action<string>? checkpoint)
    {
        j = Save(j, j.Desktop!, "quiesce-intent", checkpoint);
        if (!Quiesce(false)) throw new IOException("请先关闭 Claude Desktop、内置 Code 和更新器");
        j = Save(j, j.Desktop!, "quiesce-done", checkpoint);
        if (j.From == j.To) return Save(j, j.Desktop!, "swapped", checkpoint);
        if (j.Desktop!.FromId is { } from) j = Move(j, j.Desktop.DefaultPath, j.Desktop.FromPath, from, "out", checkpoint);
        j = ArchiveUnexpected(j, checkpoint);
        j = Placeholder(j, true, checkpoint);
        j = Placeholder(j, false, checkpoint);
        j = ArchiveUnexpected(j, checkpoint);
        if (j.Desktop!.ToId is { } to) j = Move(j, j.Desktop.ToPath, j.Desktop.DefaultPath, to, "in", checkpoint);
        return Save(j, j.Desktop!, "swapped", checkpoint);
    }
    public AccountJournal LaunchAndVerify(AccountJournal j, Action<string>? checkpoint)
    {
        var d = j.Desktop!;
        if (!d.OpenDesktop) return Persist(j, checkpoint);
        if (!Quiesce(false)) throw new IOException("Desktop 在核验前被外部启动");
        if (Id(d.DefaultPath) != d.ToId) throw Unknown(d.DefaultPath, d.ToPath);
        d = d with { LaunchUtc = DateTimeOffset.UtcNow, RoamingBefore = Metadata(d.RoamingPath) };
        j = Save(j, d, "launch-intent", checkpoint);
        if (!process.Launch()) throw new IOException("Claude Desktop 启动失败");
        checkpoint?.Invoke("desktop:launch-started");
        j = CaptureNew(j);
        j = Save(j, j.Desktop!, "launch-done", checkpoint);
        j = Save(j, j.Desktop!, "verify-intent", checkpoint);
        var timer = System.Diagnostics.Stopwatch.StartNew();
        do
        {
            d = j.Desktop!;
            if (Metadata(d.RoamingPath) != d.RoamingBefore) throw new IOException("Desktop 在 APPDATA\\Claude 写入了新数据");
            if (process.AliveFor(TimeSpan.FromSeconds(20)) && Directory.Exists(d.DefaultPath) &&
                Id(d.DefaultPath) == d.ToId && d.ToId is not null && Written(d.DefaultPath, d.LaunchUtc!.Value.UtcDateTime))
                return Persist(Save(j, d with { Verified = true }, "verify-done", checkpoint), checkpoint);
            if (!process.AnyRunning()) break;
            (delay ?? Thread.Sleep)(TimeSpan.FromMilliseconds(250));
            j = CaptureNew(j);
        } while (timer.Elapsed < TimeSpan.FromSeconds(90));
        throw new IOException("Claude Desktop 启动核验失败");
    }
    private AccountJournal CaptureNew(AccountJournal j)
    {
        var d = j.Desktop!;
        if (d.ToId is null && Directory.Exists(d.DefaultPath))
        {
            if (Id(d.DefaultPath) == d.FromId) return j;
            if (d.LaunchUtc is null || Directory.GetCreationTimeUtc(d.DefaultPath) < d.LaunchUtc.Value.UtcDateTime)
                throw Unknown(d.DefaultPath, d.ToPath);
            j = j with { Desktop = d with { ToId = Id(d.DefaultPath) } };
            store.Write("journal.json", j);
        }
        return j;
    }
    private AccountJournal Persist(AccountJournal j, Action<string>? checkpoint)
    {
        var c = Catalog ?? throw new InvalidDataException("Missing Desktop catalog");
        var prefix = j.Step == "rollback-desktop" ? "rollback-catalog" : "verify-catalog";
        j = Save(j, j.Desktop!, prefix + "-intent", checkpoint);
        c.Workspaces[j.From] = j.Desktop!.FromId; c.Workspaces[j.To] = j.Desktop.ToId;
        store.Write("desktop.json", c);
        return Save(j, j.Desktop, prefix + "-done", checkpoint);
    }
    public AccountJournal Rollback(AccountJournal j, Action<string>? checkpoint)
    {
        ValidateJournal(j);
        var pending = j.Desktop!.Move;
        j = Save(j, j.Desktop!, "rollback-close-intent", checkpoint);
        if (!Quiesce(true)) throw new IOException("请手动退出 Claude Desktop 后点重试恢复");
        j = Save(j, j.Desktop!, "rollback-close-done", checkpoint);
        j = Placeholder(j, false, checkpoint);
        if (pending is { Done: false } && pending.Source == j.Desktop!.DefaultPath &&
            pending.Destination.StartsWith(Path.Combine(store.Root, "desktop", "unclaimed") + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
        {
            AccountStore.RejectLinks(pending.Destination, store.Root);
            if (Id(pending.Source) == pending.Identity && Id(pending.Destination) is null)
                j = Move(j, pending.Source, pending.Destination, pending.Identity, "rollback-archive", checkpoint);
        }
        j = CaptureNew(j);
        var d = j.Desktop!;
        var root = Id(d.DefaultPath); var old = Id(d.FromPath); var target = Id(d.ToPath);
        // A deferred first launch stays with the same account. Preserve newly created data in place.
        if (j.From == j.To)
        {
            if (old is not null || root is not null && root != d.FromId && root != d.ToId || d.FromId is not null && root != d.FromId)
                throw Unknown(d.DefaultPath, d.FromPath);
            j = j with { Desktop = d with { ToId = root } };
            return Persist(Save(j, j.Desktop!, "rollback-verified", checkpoint), checkpoint);
        }
        if (old is not null && old != d.FromId || target is not null && target != d.ToId ||
            root is not null && root != d.FromId && root != d.ToId ||
            d.FromId is not null && (root == d.FromId) == (old == d.FromId) ||
            d.ToId is not null && (root == d.ToId) == (target == d.ToId)) throw Unknown(d.DefaultPath, d.FromPath, d.ToPath);
        if (root is not null && root == d.ToId) j = Move(j, d.DefaultPath, d.ToPath, root, "rollback-target", checkpoint);
        if (Id(d.FromPath) is { } from) j = Move(j, d.FromPath, d.DefaultPath, from, "rollback-from", checkpoint);
        if (Id(d.DefaultPath) != d.FromId || Id(d.ToPath) != j.Desktop!.ToId) throw Unknown(d.DefaultPath, d.FromPath, d.ToPath);
        return Persist(Save(j, j.Desktop!, "rollback-verified", checkpoint), checkpoint);
    }
    public void ValidateJournal(AccountJournal j)
    {
        var d = j.Desktop ?? throw new InvalidDataException(); var c = Catalog ?? throw new InvalidDataException();
        Validate(c);
        if (d.DefaultPath != c.DefaultPath || d.RoamingPath != c.RoamingPath || d.FromPath != DataPath(j.From) || d.ToPath != DataPath(j.To) ||
            c.Workspaces.GetValueOrDefault(j.From) != d.FromId && !(j.From == j.To && c.Workspaces.GetValueOrDefault(j.From) == d.ToId) ||
            c.Workspaces.GetValueOrDefault(j.To) is { } knownTo && knownTo != d.ToId ||
            j.From != j.To && d.FromId is not null && d.FromId == d.ToId || identities.Volume(d.DefaultPath) != identities.Volume(store.Root))
            throw Unknown(c.DefaultPath, DataPath(j.From), DataPath(j.To));
    }
    public string Locations
    {
        get { try { return Catalog is { } c ? string.Join("；", new[] { c.DefaultPath, Path.Combine(store.Root, "desktop") }) : Path.Combine(store.Root, "desktop"); }
            catch { return Path.Combine(store.Root, "desktop"); } }
    }
    internal static string Metadata(string root)
    {
        if (!Directory.Exists(root)) return "absent";
        AccountStore.RejectLinks(root);
        var entries = new List<string> { Directory.GetLastWriteTimeUtc(root).Ticks.ToString() };
        void Walk(string dir)
        {
            foreach (var p in Directory.EnumerateFileSystemEntries(dir).Order(StringComparer.Ordinal))
            {
                AccountStore.RejectLinks(p);
                entries.Add(p + ":" + File.GetLastWriteTimeUtc(p).Ticks + ":" + (File.Exists(p) ? new FileInfo(p).Length : 0));
                if (Directory.Exists(p)) Walk(p);
            }
        }
        Walk(root); return string.Join("|", entries);
    }
    internal static bool Written(string root, DateTime since) =>
        File.Exists(Path.Combine(root, "Local State")) && File.GetLastWriteTimeUtc(Path.Combine(root, "Local State")) >= since ||
        Directory.Exists(Path.Combine(root, "Network")) && (Directory.GetLastWriteTimeUtc(Path.Combine(root, "Network")) >= since ||
            Directory.EnumerateFiles(Path.Combine(root, "Network"), "*", SearchOption.AllDirectories).Any(p => File.GetLastWriteTimeUtc(p) >= since));
}
