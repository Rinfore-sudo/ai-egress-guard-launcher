using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Aeg.Core.Clash;
using Aeg.Core.Win;
using YamlDotNet.RepresentationModel;

namespace Aeg.Core.Install;

/// <summary>W47: another proxy program on this computer whose lines Aegis can read.</summary>
public sealed record LineSourceApp(string Id, string DisplayName, string[] ProcessNames);

/// <summary>
/// W47: one readable subscription of a <see cref="LineSourceApp"/>. <see cref="FilePath"/> and the
/// subscription address stay in the backend; the page only ever sees an entry's index in the list.
/// </summary>
public sealed record LineSourceEntry(LineSourceApp App, string ProfileName, bool IsCurrent, bool HasUrl, bool Running, bool Exists, string FileName)
{
    [JsonIgnore] internal string FilePath { get; init; } = "";
    [JsonIgnore] internal Uri? Url { get; init; }
}

/// <summary>W47: what is remembered in the configuration: the program and the file name (no path, no address).</summary>
public sealed record LineSourceRecord([property: JsonPropertyName("app")] string App, [property: JsonPropertyName("file")] string File);

/// <summary>W47: one Discover() result. The page names an entry by (list id, index).</summary>
public sealed record LineSourceList(string Id, IReadOnlyList<LineSourceEntry> Entries)
{
    public LineSourceEntry? Find(string listId, int index) => listId == Id && index >= 0 && index < Entries.Count ? Entries[index] : null;
}

/// <summary>Where each program keeps its data; tests point these at fake folders.</summary>
public sealed record LineSourceRoots(string Verge, string Mesl, string Cfw)
{
    public static LineSourceRoots Default { get; } = new(
        VergeNodeImport.DefaultDataDir,
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "cloud.mesl", "mesl_lite"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config", "clash", "profiles"));
}

public static class LineSources
{
    public static readonly LineSourceApp Verge = new("verge", "Clash Verge", ["clash-verge", "Clash Verge"]);
    public static readonly LineSourceApp Mesl = new("mesl", "Mesl", ["mesl_lite"]);
    public static readonly LineSourceApp Cfw = new("cfw", "Clash for Windows", ["Clash for Windows"]);
    public static IReadOnlyList<LineSourceApp> Apps { get; } = [Verge, Mesl, Cfw];
    public static LineSourceApp? App(string? id) => Apps.FirstOrDefault(a => a.Id == id);

    public const string MeslFile = "profile.yaml";
    public const string MeslMissing = "没有找到 Mesl 的线路。请先打开 Mesl 并登录，再点一次。";

    internal static bool IsRunning(string[] names)
    {
        foreach (var name in names)
        {
            var found = Process.GetProcessesByName(name);
            try { if (found.Length > 0) return true; }
            finally { foreach (var p in found) p.Dispose(); }
        }
        return false;
    }

    private static bool SafeFileName(string? file) => !string.IsNullOrEmpty(file) && !file.Contains("..") && !file.Contains('/') && !file.Contains('\\')
        && !file.Contains(':') && Path.GetFileName(file) == file;

    private static string? Field(YamlMappingNode node, string key) => node.Children.TryGetValue(key, out var value) && value is YamlScalarNode scalar ? scalar.Value : null;

    private static YamlMappingNode? LoadMapping(string path)
    {
        try
        {
            if (new FileInfo(path).Length > SubscriptionDownloader.MaxBytes) return null;
            var yaml = new YamlStream();
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream, new UTF8Encoding(false, true));
            yaml.Load(reader);
            return yaml.Documents.Count > 0 ? yaml.Documents[0].RootNode as YamlMappingNode : null;
        }
        catch { return null; }
    }

    private static Uri? WebUrl(string? text) => Uri.TryCreate(text, UriKind.Absolute, out var url) && url.Scheme is "http" or "https" ? url : null;

    /// <summary>
    /// The programs found on this computer and their subscriptions. Running programs first, the
    /// program's current subscription first. Light checks only (folders and files); nothing is parsed
    /// beyond each program's own list of subscriptions.
    /// </summary>
    public static IReadOnlyList<LineSourceEntry> Discover(LineSourceRoots? roots = null, Func<string[], bool>? isRunning = null)
    {
        roots ??= LineSourceRoots.Default; isRunning ??= IsRunning;
        var found = new List<LineSourceEntry>();
        try { found.AddRange(DiscoverVerge(roots.Verge, isRunning)); } catch { }
        try { found.AddRange(DiscoverMesl(roots.Mesl, isRunning)); } catch { }
        try { found.AddRange(DiscoverCfw(roots.Cfw, isRunning)); } catch { }
        return found.Select((e, i) => (e, i)).OrderBy(x => x.e.Running ? 0 : 1).ThenBy(x => Apps.ToList().IndexOf(x.e.App))
            .ThenBy(x => x.e.IsCurrent ? 0 : 1).ThenBy(x => x.i).Select(x => x.e).ToArray();
    }

    private static IEnumerable<LineSourceEntry> DiscoverVerge(string dir, Func<string[], bool> isRunning)
    {
        var list = Path.Combine(dir, "profiles.yaml");
        if (!Directory.Exists(dir) || !File.Exists(list)) yield break;
        // Verge is read through VergeNodeImport (its current subscription only), unchanged.
        var root = LoadMapping(list);
        var current = root is null ? null : Field(root, "current");
        var item = current is not null && root!.Children.TryGetValue("items", out var items) && items is YamlSequenceNode sequence
            ? sequence.Children.OfType<YamlMappingNode>().FirstOrDefault(i => Field(i, "uid") == current) : null;
        var file = item is null ? null : Field(item, "file");
        var name = item is null ? null : Field(item, "name");
        yield return new LineSourceEntry(Verge, Clean(name) ?? "当前订阅", true, item is not null && WebUrl(Field(item, "url")) is not null,
            isRunning(Verge.ProcessNames), item is not null, SafeFileName(file) ? file! : "")
        { FilePath = dir };
    }

    private static IEnumerable<LineSourceEntry> DiscoverMesl(string dir, Func<string[], bool> isRunning)
    {
        if (!Directory.Exists(dir)) yield break;
        var path = Path.Combine(dir, MeslFile);
        yield return new LineSourceEntry(Mesl, "Mesl 的线路", true, false, isRunning(Mesl.ProcessNames), File.Exists(path), MeslFile) { FilePath = path };
    }

    private static IEnumerable<LineSourceEntry> DiscoverCfw(string dir, Func<string[], bool> isRunning)
    {
        var list = Path.Combine(dir, "list.yml");
        if (!Directory.Exists(dir) || !File.Exists(list)) yield break;
        var root = LoadMapping(list);
        if (root is null || !root.Children.TryGetValue("files", out var filesNode) || filesNode is not YamlSequenceNode files) yield break;
        var index = int.TryParse(Field(root, "index"), out var i) ? i : -1;
        var running = isRunning(Cfw.ProcessNames);
        var position = 0;
        foreach (var item in files.Children)
        {
            var at = position++;
            if (item is not YamlMappingNode entry) continue;
            var file = Field(entry, "time");
            if (!SafeFileName(file)) continue;
            var path = Path.Combine(dir, file!);
            if (!File.Exists(path)) continue;
            var url = WebUrl(Field(entry, "url"));
            yield return new LineSourceEntry(Cfw, Clean(Field(entry, "name")) ?? file!, at == index, url is not null, running, true, file!) { FilePath = path, Url = url };
        }
    }

    /// <summary>Names from another program end up on the page: one line, no control characters, at most 60 characters.</summary>
    private static string? Clean(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || ClashSubscription.HasControlCharacters(name)) return null;
        var text = name.Trim();
        return text.Length == 0 ? null : text.Length > 60 ? text[..60] : text;
    }

    public static string ReadMenuText(LineSourceApp app) => "从 " + app.DisplayName + " 重新读取线路";

    public static LineSourceList List(IReadOnlyList<LineSourceEntry> entries)
        => new(Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant(), entries);

    /// <summary>What the page sends back for an entry: "verge" (kept for the W46 conversion) or "app-&lt;list&gt;-&lt;n&gt;".</summary>
    public static string PageId(LineSourceList list, int index) => list.Entries[index].App == Verge ? "verge" : $"app-{list.Id}-{index}";

    private static readonly System.Text.RegularExpressions.Regex PageIdShape = new(@"\Aapp-(?<list>[0-9a-f]{12})-(?<n>[0-9]{1,2})\z", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>The entry a page id names in this list; null for a stale list, a wrong number or anything else.</summary>
    public static LineSourceEntry? FromPageId(LineSourceList? list, string? id)
    {
        if (list is null || id is null) return null;
        if (id == "verge") return list.Entries.FirstOrDefault(e => e.App == Verge);
        var match = PageIdShape.Match(id);
        if (!match.Success) return null;
        var entry = list.Find(match.Groups["list"].Value, int.Parse(match.Groups["n"].Value, System.Globalization.CultureInfo.InvariantCulture));
        return entry?.App == Verge ? null : entry;
    }

    public sealed record PageItem(string Id, string Title, string Detail, string? Badge, bool Available);

    public static IReadOnlyList<PageItem> PageItems(LineSourceList list) => list.Entries.Select((e, i) => new PageItem(PageId(list, i), "从 " + e.App.DisplayName + " 读取",
        !e.Exists ? (e.App == Mesl ? "请先打开 Mesl 并登录" : "没有找到正在使用的订阅")
            : e.App == Mesl ? "登录后自动得到的线路"
            : (e.IsCurrent ? "当前订阅：" : "另一份订阅：") + e.ProfileName,
        e.Running ? "正在运行" : null, e.Exists)).ToArray();

    public const string MorePrefix = "more-";

    /// <summary>
    /// W49: one card per program. A program's other subscriptions sit behind one "其他订阅" card until
    /// it is opened (a computer with Clash for Windows had seven cards, which pushed the test progress
    /// and messages out of sight). <paramref name="keep"/> stays visible when it is one of the hidden ones.
    /// </summary>
    public static IReadOnlyList<PageItem> CollapsedPageItems(LineSourceList list, IReadOnlySet<string> expanded, string? keep = null)
    {
        var items = PageItems(list);
        var result = new List<PageItem>();
        foreach (var group in list.Entries.Select((e, i) => (e, i)).GroupBy(x => x.e.App))
        {
            var members = group.ToArray();
            if (members.Length <= 1 || expanded.Contains(group.Key.Id)) { result.AddRange(members.Select(m => items[m.i])); continue; }
            var shown = members.Where(m => items[m.i].Id == keep).Concat(members.OrderBy(m => m.e.IsCurrent ? 0 : 1)).First();
            result.Add(items[shown.i]);
            result.Add(new PageItem(MorePrefix + group.Key.Id, group.Key.DisplayName + " 的其他订阅", $"还有 {members.Length - 1} 份，点这里展开", null, true));
        }
        return result;
    }

    /// <summary>Only one program found, or only one running: that one is chosen in advance.</summary>
    public static string? Preselect(LineSourceList list)
    {
        var usable = list.Entries.Select((e, i) => (e, i)).Where(x => x.e.Exists).ToArray();
        var apps = usable.Select(x => x.e.App.Id).Distinct().ToArray();
        var running = usable.Where(x => x.e.Running).Select(x => x.e.App.Id).Distinct().ToArray();
        var pick = apps.Length == 1 ? apps[0] : running.Length == 1 ? running[0] : null;
        if (pick is null) return null;
        var first = usable.Where(x => x.e.App.Id == pick).OrderBy(x => x.e.IsCurrent ? 0 : 1).First();
        return PageId(list, first.i);
    }

    /// <summary>W47 B3: the clipboard holds exactly one http/https link (read once, when the paste box opens).</summary>
    public static Uri? LinkFromClipboard(string? text)
    {
        var value = text?.Trim();
        if (string.IsNullOrEmpty(value) || value.Length > 2048 || value.Any(char.IsWhiteSpace) || value.Any(char.IsControl)) return null;
        return Uri.TryCreate(value, UriKind.Absolute, out var url) && url.Scheme is "http" or "https" && !string.IsNullOrEmpty(url.Host) ? url : null;
    }

    /// <summary>The entry the configuration remembers, from a fresh Discover(); null when it is gone.</summary>
    public static LineSourceEntry? Remembered(LineSourceRecord? record, IReadOnlyList<LineSourceEntry> entries)
        => record is null ? null : entries.FirstOrDefault(e => e.App.Id == record.App && (e.App == Verge || e.FileName == record.File));

    public const string OtherWays = "也可以在「更多 → 更换线路来源…」里换一个来源，或粘贴订阅链接。";

    /// <summary>
    /// W47 B2: "更新" reads the remembered place again (no record: Clash Verge, as before). When that
    /// is gone or unreadable the message says why and names the other two ways.
    /// </summary>
    public static (LineSourceEntry? Entry, VergeImportResult Result) ReadRemembered(LineSourceRecord? record, LineSourceRoots? roots = null, Func<string[], bool>? isRunning = null)
    {
        var app = App(record?.App) ?? Verge;
        var entries = Discover(roots, isRunning);
        var entry = record is null ? entries.FirstOrDefault(e => e.App == Verge) : Remembered(record, entries);
        if (entry is null) return (null, new(VergeImportStatus.NotInstalled, null, $"在这台电脑上没有找到 {app.DisplayName} 的这份线路。" + OtherWays));
        var result = Read(entry);
        return (entry, result.Status == VergeImportStatus.Ok ? result : result with { Message = result.Message.TrimEnd('。') + "。" + OtherWays });
    }

    public static LineSourceRecord Record(LineSourceEntry entry) => new(entry.App.Id, entry.App == Verge ? "" : entry.FileName);

    /// <summary>
    /// Reads one entry. Another program's file is untrusted input: only ClashSubscription.Parse is used
    /// (no rules, groups, ports or controller settings are taken over), links and junctions are refused,
    /// the file is read twice and must not change in between.
    /// </summary>
    public static VergeImportResult Read(LineSourceEntry entry, Action? betweenReads = null)
    {
        if (entry.App == Verge) return VergeNodeImport.Read(entry.FilePath);
        var name = entry.App.DisplayName;
        var unreadable = $"读取 {name} 的线路文件失败";
        const string unsupported = "这个订阅的格式暂时不支持（例如节点放在 proxy-providers 里），请改用粘贴订阅链接";
        static VergeImportResult Result(VergeImportStatus status, string message) => new(status, null, message);
        try
        {
            if (!SafeFileName(entry.FileName) || !SafeFileName(Path.GetFileName(entry.FilePath)) || Path.GetFileName(entry.FilePath) != entry.FileName)
                return Result(VergeImportStatus.Unreadable, unreadable);
            if (!File.Exists(entry.FilePath))
                return Result(VergeImportStatus.NoProfile, entry.App == Mesl ? MeslMissing : $"{name} 里没有找到这个订阅的文件，请先在 {name} 里更新一次");
            if (ReparseGuard.FirstLink(entry.FilePath) is not null) return Result(VergeImportStatus.Unreadable, unreadable + "（文件位置里有链接，已拒绝）");
            if (new FileInfo(entry.FilePath).Length > SubscriptionDownloader.MaxBytes) return Result(VergeImportStatus.Unsupported, "线路文件太大，请改用粘贴订阅链接");
            var bytes = ReadBytes(entry.FilePath);
            var hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            string text;
            try { text = new UTF8Encoding(false, true).GetString(bytes); }
            catch (DecoderFallbackException) { return Result(VergeImportStatus.Unsupported, unsupported); }
            SubscriptionNodes nodes;
            try { nodes = ClashSubscription.Parse(text); }
            catch (SubscriptionEmptyException ex) { return Result(VergeImportStatus.Empty, ex.Message); }
            catch (InvalidDataException) { return Result(VergeImportStatus.Unsupported, unsupported); }
            betweenReads?.Invoke();
            if (hash != Convert.ToHexString(SHA256.HashData(ReadBytes(entry.FilePath))).ToLowerInvariant())
                return Result(VergeImportStatus.Changed, $"{name} 正在更新线路，请稍等几秒再试");
            var snapshot = new VergeSnapshot(nodes, entry.Url, entry.ProfileName, hash);
            return new(VergeImportStatus.Ok, snapshot, $"已从 {name} 读取 {nodes.Names.Count} 条线路"
                + (nodes.SkippedCount > 0 ? $"（另有 {nodes.SkippedCount} 条不是可用的代理线路，已跳过）" : ""));
        }
        catch { return Result(VergeImportStatus.Unreadable, unreadable); }
    }

    private static byte[] ReadBytes(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (stream.Length > SubscriptionDownloader.MaxBytes) throw new InvalidDataException();
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return memory.ToArray();
    }
}
