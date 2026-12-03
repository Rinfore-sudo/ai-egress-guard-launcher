using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Install;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    // Made-up data only (documentation names and addresses), never a real subscription.
    private static string W47Yaml(int lines, bool dns = true, string prefix = "line") =>
        "port: 7890\nmixed-port: 7891\nexternal-controller: 127.0.0.1:9090\nmode: rule\n"
        + (dns ? "dns:\n  enable: true\n  default-nameserver: [223.5.5.5]\n  nameserver: ['https://dns.example.net/dns-query']\n  proxy-server-nameserver: ['https://ns.example.org/dns-query']\n  direct-nameserver: ['https://dns.example.net/dns-query']\n" : "")
        + "proxies:\n" + string.Concat(Enumerable.Range(1, lines).Select(i => $"  - {{ name: '{prefix}-{i}', type: anytls, server: s{i}.example.com, port: 443, password: test-{i} }}\n"))
        + "  - { name: 'direct-one', type: direct }\n"
        + "proxy-groups:\n  - { name: G, type: select, proxies: ['" + prefix + "-1'] }\nrules:\n  - MATCH,G\n";

    private sealed class W47Dirs : IDisposable
    {
        public readonly string Root = Path.Combine(Path.GetTempPath(), "aeg-w47-" + Guid.NewGuid().ToString("N")[..8]);
        public LineSourceRoots Roots => new(Path.Combine(Root, "verge"), Path.Combine(Root, "mesl"), Path.Combine(Root, "cfw"));
        public W47Dirs() => Directory.CreateDirectory(Root);
        public string Write(string relative, string text) { var p = Path.Combine(Root, relative); Directory.CreateDirectory(Path.GetDirectoryName(p)!); File.WriteAllText(p, text, new UTF8Encoding(false)); return p; }
        public void Dispose() { try { Directory.Delete(Root, true); } catch { } }
    }

    private static void TestW47()
    {
        using var d = new W47Dirs();
        // Verge: current profile; Mesl: logged in; CFW: two profiles, index 1 is current, one entry's file missing.
        d.Write(@"verge\profiles.yaml", "current: u1\nitems:\n  - { uid: u1, type: remote, name: V, file: v1.yaml, url: 'https://sub.example.com/v' }\n");
        d.Write(@"verge\profiles\v1.yaml", W47Yaml(3));
        d.Write(@"mesl\profile.yaml", W47Yaml(5));
        d.Write(@"cfw\list.yml", "files:\n  - { time: '1.yml', name: A, url: 'https://sub.example.com/a' }\n  - { time: '2.yml', name: B, url: '' }\n  - { time: '3.yml', name: Gone }\n  - { time: '..\\x.yml', name: Bad }\nindex: 1\n");
        d.Write(@"cfw\1.yml", W47Yaml(2)); d.Write(@"cfw\2.yml", W47Yaml(4)); d.Write(@"x.yml", W47Yaml(1));
        bool MeslRuns(string[] names) => names.Contains("mesl_lite");
        var found = LineSources.Discover(d.Roots, MeslRuns);
        Check("W47 discover: three programs, CFW skips the missing and the path-like entry",
            found.Count == 4 && found.Count(e => e.App == LineSources.Cfw) == 2 && !found.Any(e => e.FileName.Contains("..")));
        Check("W47 discover: the running program first, then by program; current subscription first within a program",
            found[0].App == LineSources.Mesl && found[0].Running && found[1].App == LineSources.Verge
            && found[2].App == LineSources.Cfw && found[2].IsCurrent && found[2].ProfileName == "B" && !found[3].IsCurrent);
        Check("W47 discover: CFW address remembered only as 'has one'", found[3].HasUrl && !found[2].HasUrl);
        var none = LineSources.Discover(new(Path.Combine(d.Root, "no1"), Path.Combine(d.Root, "no2"), Path.Combine(d.Root, "no3")), _ => false);
        Check("W47 discover: nothing installed -> no entries (the page shows no program block)", none.Count == 0);

        // Reads.
        var mesl = LineSources.Read(found[0]);
        Check("W47 read Mesl: lines read, direct entry skipped, rules/groups/ports not taken over",
            mesl.Status == VergeImportStatus.Ok && mesl.Snapshot!.Nodes.Names.Count == 5 && mesl.Snapshot.Nodes.SkippedCount == 1
            && mesl.Snapshot.SubscriptionUrl is null && !mesl.Snapshot.Nodes.ToYaml().Contains("rules") && !mesl.Snapshot.Nodes.ToYaml().Contains("mixed-port")
            && mesl.Message.StartsWith("已从 Mesl 读取 5 条线路"));
        Check("W47 read Mesl: the provider's own encrypted DNS goes along (proxy-server-nameserver first)",
            mesl.Snapshot!.Nodes.ProxyDns.Count == 2 && mesl.Snapshot.Nodes.ProxyDns[0] == "https://ns.example.org/dns-query"
            && mesl.Snapshot.Nodes.ToYaml().Contains("proxy-server-nameserver"));
        var verge = LineSources.Read(found[1]);
        var direct = VergeNodeImport.Read(d.Roots.Verge);
        Check("W47 read Verge: same as VergeNodeImport", verge.Status == VergeImportStatus.Ok && verge.Message == direct.Message
            && verge.Snapshot!.SourceSha256 == direct.Snapshot!.SourceSha256 && verge.Snapshot.SubscriptionUrl?.Host == "sub.example.com");
        var cfwA = LineSources.Read(found[3]);
        Check("W47 read CFW: the non-current entry and its http(s) address", cfwA.Status == VergeImportStatus.Ok && cfwA.Snapshot!.Nodes.Names.Count == 2 && cfwA.Snapshot.SubscriptionUrl is not null);

        File.Delete(Path.Combine(d.Roots.Mesl, "profile.yaml"));
        var meslGone = LineSources.Discover(d.Roots, MeslRuns).First(e => e.App == LineSources.Mesl);
        var meslMissing = LineSources.Read(meslGone);
        Check("W47 Mesl not logged in: listed but not available, plain message", !meslGone.Exists && meslMissing.Status == VergeImportStatus.NoProfile && meslMissing.Message == LineSources.MeslMissing);
        d.Write(@"mesl\profile.yaml", W47Yaml(5));

        d.Write(@"cfw\list.yml", "files:\n  - { time: '1.yml', name: A }\nindex: 7\n");
        var outOfRange = LineSources.Discover(d.Roots, _ => false).Where(e => e.App == LineSources.Cfw).ToArray();
        Check("W47 CFW index out of range: still listed, none marked current", outOfRange.Length == 1 && !outOfRange[0].IsCurrent);

        var crafted = found[3] with { FileName = @"..\x.yml" };
        Check("W47 read: a file name with a path separator is refused", LineSources.Read(crafted).Status == VergeImportStatus.Unreadable);

        // Junction (no administrator rights needed) in the way: refused.
        var target = Path.Combine(d.Root, "real"); Directory.CreateDirectory(target); File.WriteAllText(Path.Combine(target, "profile.yaml"), W47Yaml(2));
        var link = Path.Combine(d.Root, "linked");
        var mk = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true });
        mk!.WaitForExit(10000);
        if (Directory.Exists(link))
        {
            var viaLink = LineSources.Discover(new(d.Roots.Verge, link, d.Roots.Cfw), _ => false).First(e => e.App == LineSources.Mesl);
            Check("W47 read: a junction on the way is refused", LineSources.Read(viaLink).Status == VergeImportStatus.Unreadable);
            Directory.Delete(link);
        }
        else Check("W47 read: junction test could not create a junction", false);

        var changing = LineSources.Read(found[0], betweenReads: () => File.AppendAllText(Path.Combine(d.Roots.Mesl, "profile.yaml"), "# changed\n"));
        Check("W47 read: the file changed between the two reads -> 'please wait'", changing.Status == VergeImportStatus.Changed && changing.Message.Contains("请稍等"));

        File.WriteAllBytes(Path.Combine(d.Roots.Mesl, "profile.yaml"), new byte[] { 0x70, 0x3a, 0x20, 0xff, 0xfe });
        Check("W47 read: not UTF-8 -> unsupported, not an exception", LineSources.Read(found[0]).Status == VergeImportStatus.Unsupported);
        d.Write(@"mesl\profile.yaml", W47Yaml(5));

        // Page ids.
        var list = LineSources.List(LineSources.Discover(d.Roots, MeslRuns));
        var items = LineSources.PageItems(list);
        Check("W47 page ids: Verge keeps 'verge', the others 'app-<list>-<n>'; no path in what the page gets",
            items.Any(i => i.Id == "verge") && items.Where(i => i.Id != "verge").All(i => i.Id.StartsWith("app-" + list.Id + "-"))
            && !JsonSerializer.Serialize(items).Contains(d.Root.Replace("\\", "\\\\")) && !JsonSerializer.Serialize(list.Entries).Contains("example.com"));
        var meslId = items.First(i => i.Title.Contains("Mesl")).Id;
        Check("W47 page ids: own list -> entry; another list, out of range, junk -> nothing",
            LineSources.FromPageId(list, meslId)?.App == LineSources.Mesl && LineSources.FromPageId(list, "verge")?.App == LineSources.Verge
            && LineSources.FromPageId(list, "app-000000000000-0") is null && LineSources.FromPageId(list, $"app-{list.Id}-99") is null
            && LineSources.FromPageId(list, @"C:\x.yaml") is null && LineSources.FromPageId(null, meslId) is null);
        Check("W47 page ids: command check accepts app ids, refuses paths",
            CommandSchema.ValidateArgs(UiCommandKind.ChooseLineSource, new Dictionary<string, string> { ["source"] = meslId }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.ChooseLineSource, new Dictionary<string, string> { ["source"] = @"C:\x.yaml" }, out _)
            && !CommandSchema.ValidateArgs(UiCommandKind.ChooseLineSource, new Dictionary<string, string> { ["source"] = "app-zz-1" }, out _));
        Check("W47 preselect: only one running -> that one", LineSources.Preselect(list) == meslId);
        Check("W47 preselect: several, none running -> none", LineSources.Preselect(LineSources.List(LineSources.Discover(d.Roots, _ => false))) is null);
        var onlyMesl = LineSources.List(LineSources.Discover(new(Path.Combine(d.Root, "no1"), d.Roots.Mesl, Path.Combine(d.Root, "no3")), _ => false));
        Check("W47 preselect: only one found -> that one", LineSources.Preselect(onlyMesl) == LineSources.PageId(onlyMesl, 0));

        // Remembered source.
        var config = Bootstrap.CreateBuiltinDraft("");
        config.Path = Path.Combine(d.Root, "config.json");
        File.WriteAllBytes(config.Path, JsonSerializer.SerializeToUtf8Bytes(config, GuardConfig.JsonOptions));
        GuardConfigStore.SetLineSource(config, LineSources.Record(found[3]));
        var loaded = JsonSerializer.Deserialize<GuardConfig>(File.ReadAllBytes(config.Path), GuardConfig.JsonOptions)!;
        Check("W47 record: program id + file name only, read back", loaded.LineSource == new LineSourceRecord("cfw", "1.yml")
            && !File.ReadAllText(config.Path).Contains(d.Root.Replace("\\", "\\\\")));
        d.Write(@"cfw\list.yml", "files:\n  - { time: '1.yml', name: A }\n  - { time: '2.yml', name: B }\nindex: 1\n");
        var again = LineSources.ReadRemembered(loaded.LineSource, d.Roots, _ => false);
        Check("W47 update: reads the remembered entry again (not the current one)", again.Entry?.FileName == "1.yml" && again.Result.Snapshot?.Nodes.Names.Count == 2);
        var gone = LineSources.ReadRemembered(new("cfw", "9.yml"), d.Roots, _ => false);
        Check("W47 update: remembered entry gone -> says so and names the other ways", gone.Entry is null && gone.Result.Message.Contains("更换线路来源") && gone.Result.Message.Contains("粘贴订阅链接"));
        var noRecord = LineSources.ReadRemembered(null, d.Roots, _ => false);
        Check("W47 update: nothing remembered -> Clash Verge, as before", noRecord.Entry?.App == LineSources.Verge && noRecord.Result.Status == VergeImportStatus.Ok);
        GuardConfigStore.SetLineSource(config, null);
        Check("W47 record: cleared for a link or a file", JsonSerializer.Deserialize<GuardConfig>(File.ReadAllBytes(config.Path), GuardConfig.JsonOptions)!.LineSource is null);
        Check("W47 menu text", LineSources.ReadMenuText(LineSources.Mesl) == "从 Mesl 重新读取线路" && SessionSnapshot.MenuActions.Contains("changeLineSource"));

        // Clipboard link.
        Check("W47 clipboard: one http(s) link only",
            LineSources.LinkFromClipboard("  https://sub.example.com/api?token=x \r\n")?.Host == "sub.example.com"
            && LineSources.LinkFromClipboard("ftp://x.example.com/") is null && LineSources.LinkFromClipboard("hello https://x.example.com") is null
            && LineSources.LinkFromClipboard(null) is null && LineSources.LinkFromClipboard("https://a.example.com/\nhttps://b.example.com/") is null);
    }

    /// <summary>
    /// W47 read-only check against this computer's real files. Prints counts only: never names,
    /// addresses, passwords or subscription addresses.
    /// </summary>
    private static int W47HostCheck()
    {
        var entries = LineSources.Discover();
        Console.WriteLine($"sources={entries.Select(e => e.App.Id).Distinct().Count()}");
        foreach (var group in entries.GroupBy(e => e.App.Id))
        {
            Console.WriteLine($"[{group.Key}] entries={group.Count()} running={group.Any(e => e.Running)}");
            var i = 0;
            foreach (var entry in group)
            {
                var read = LineSources.Read(entry);
                var nodes = read.Snapshot?.Nodes;
                Console.WriteLine($"  #{i++} current={entry.IsCurrent} hasUrl={entry.HasUrl} status={read.Status} lines={nodes?.Names.Count ?? 0} skipped={nodes?.SkippedCount ?? 0} proxyDns={nodes?.ProxyDns.Count ?? 0}");
            }
        }
        return 0;
    }
}
