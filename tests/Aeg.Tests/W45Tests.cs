using System.Net;
using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Win;
using YamlDotNet.RepresentationModel;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW45() => TestW45Async().GetAwaiter().GetResult();

    private static async Task TestW45Async()
    {
        TestW45ProxyDnsRules();
        TestW45ConfigDns();
        TestW45PartialResults();
        await TestW45Downloads();
        TestW45KeepLogin();
        TestW45Wording();
    }

    private const string W45Proxies = "proxies:\n  - {name: one, type: socks5, server: 192.0.2.1, port: 1080}\n";

    private static void TestW45ProxyDnsRules()
    {
        var kept = ClashSubscription.SafeProxyDns([
            "https://dns.example.com/dns-query", "tls://1.1.1.1:853", "udp://8.8.8.8", "8.8.8.8", "tcp://8.8.8.8",
            "https://127.0.0.1/dns-query", "https://localhost/dns-query", "https://192.168.1.1/dns-query", "tls://10.0.0.1",
            "https://[fd00::1]/dns-query", "https://198.18.0.2/dns-query", "https://dns.example.com/dns-query#PROXY",
            "https://dns.example.com/dns query", "https://dns.example.com/\"x", "https://DNS.EXAMPLE.COM/dns-query",
            "https://a.example/" + new string('x', 200), "tls://dns.example.org:99999", null,
            "quic://dns.example.org", "h3://dns.example.net/q", "https://more.example/dns-query"]);
        Check("W45 subscription DNS: only encrypted, public, plain-shaped entries; duplicates removed; at most four",
            kept.SequenceEqual(["https://dns.example.com/dns-query", "tls://1.1.1.1:853", "quic://dns.example.org", "h3://dns.example.net/q"]));

        var nodes = ClashSubscription.Parse(W45Proxies + "dns:\n  enable: true\n  nameserver: ['https://b.example/dns-query', 223.5.5.5, {x: 1}, 'https://a.example/dns-query']\n"
            + "  proxy-server-nameserver: ['https://a.example/dns-query', 'tls://8.8.8.8']\n  fallback: ['https://c.example/dns-query']\nrules: [MATCH,DIRECT]\n");
        Check("W45 subscription DNS: proxy-server-nameserver first, then nameserver; maps, plain and fallback ignored",
            nodes.ProxyDns.SequenceEqual(["https://a.example/dns-query", "tls://8.8.8.8", "https://b.example/dns-query"]));
        var again = ClashSubscription.Parse(nodes.ToYaml());
        Check("W45 subscription DNS: survives the saved copy (ToYaml -> Parse)", again.ProxyDns.SequenceEqual(nodes.ProxyDns) && again.Names.SequenceEqual(nodes.Names)
            && again.ToYaml() == nodes.ToYaml() && !nodes.ToYaml().Contains("rules") && !nodes.ToYaml().Contains("fallback"));
        var plain = ClashSubscription.Parse(W45Proxies + "dns: {enable: true, nameserver: [223.5.5.5]}\n");
        Check("W45 subscription DNS: none usable -> nothing saved", plain.ProxyDns.Count == 0 && !plain.ToYaml().Contains("dns"));
        var aliased = ClashSubscription.Parse("x: &x 'https://evil.example/dns-query'\n" + W45Proxies + "dns: {nameserver: [*x]}\n");
        Check("W45 subscription DNS: aliases are not followed", aliased.ProxyDns.Count == 0);
    }

    private static void TestW45ConfigDns()
    {
        var c = Bootstrap.CreateBuiltinDraft("");
        c.Mihomo.PinnedEgress = "one";
        var withDns = ClashSubscription.Parse(W45Proxies + "dns: {proxy-server-nameserver: ['https://a.example/dns-query', 'tls://1.1.1.1:853']}\n");
        var without = ClashSubscription.Parse(W45Proxies);
        var a = (YamlMappingNode)ReadYaml(BuiltinConfig.Build(c, withDns))["dns"];
        var b = (YamlMappingNode)ReadYaml(BuiltinConfig.Build(c, without))["dns"];
        // W46: only the subscription's own DNS (a mixed list races, and public DNS answers first with other addresses).
        Check("W45 runtime: line servers use only the subscription's DNS when it has one",
            Values(a["proxy-server-nameserver"]).SequenceEqual(["https://a.example/dns-query", "tls://1.1.1.1:853"]));
        Check("W45 runtime: every other DNS field is unchanged (Claude names still refused)",
            a.Children.Keys.Select(Value).SequenceEqual(b.Children.Keys.Select(Value))
            && a.Children.Where(p => Value(p.Key) != "proxy-server-nameserver").All(p => BuiltinConfig.Serialize(new YamlMappingNode { { "v", p.Value } }) == BuiltinConfig.Serialize(new YamlMappingNode { { "v", b[p.Key] } })));
        Check("W45 runtime: a subscription without DNS gives the same output as before", Values(b["proxy-server-nameserver"]).SequenceEqual(c.Dns.EncryptedNameservers));
        var old = BuiltinConfig.Build(c, without);
        Check("W45 runtime: an existing config without the new DNS is stale (regenerated), not hand-edited",
            BuiltinConfig.Classify(old, c, withDns) == ScriptState.Stale && BuiltinConfig.Classify(BuiltinConfig.Build(c, withDns), c, withDns) == ScriptState.Current);

        var test = ReadYaml(AssessmentCoreConfig.Build(withDns, [new("one", 12345)], "fixture-pipe", "fixture-password", c.Dns.EncryptedNameservers));
        var dns = (YamlMappingNode)test["dns"];
        Check("W45 test core: DNS on, encrypted only, no listener, no fake addresses, no hosts files",
            Value(dns["enable"]) == "true" && !dns.Children.ContainsKey("listen") && Value(dns["enhanced-mode"]) == "redir-host"
            && Value(dns["use-hosts"]) == "false" && Value(dns["use-system-hosts"]) == "false"
            && Values(dns["default-nameserver"]).SequenceEqual(c.Dns.EncryptedNameservers) && Values(dns["nameserver"]).SequenceEqual(c.Dns.EncryptedNameservers)
            && Values(dns["proxy-server-nameserver"]).SequenceEqual(Values(a["proxy-server-nameserver"])));

        // The real core must accept both generated files.
        var scratch = Path.Combine(Path.GetTempPath(), "aeg-w45-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(scratch);
        try
        {
            var exe = Path.Combine(scratch, "fixture-core.exe"); File.Copy(@"C:\Program Files\Clash Verge\verge-mihomo.exe", exe);
            bool Valid(string yaml)
            {
                var path = Path.Combine(scratch, Guid.NewGuid().ToString("N") + ".yaml");
                File.WriteAllText(path, yaml, new UTF8Encoding(false));
                using var child = ProcessStarter.StartInJob(exe, $"-t -d \"{scratch}\" -f \"{path}\"", scratch, new Dictionary<string, string>());
                return child.Process.WaitForExit(15000) && child.Process.ExitCode == 0;
            }
            Check("W45 core accepts the test-core config with DNS", Valid(AssessmentCoreConfig.Build(withDns, [new("one", 12345)], "fixture-pipe", "fixture-password", c.Dns.EncryptedNameservers)));
            Check("W45 core accepts the runtime config with the subscription's DNS", Valid(BuiltinConfig.Build(c, withDns)));
        }
        finally { try { Directory.Delete(scratch, true); } catch { } }
    }

    private static void TestW45PartialResults()
    {
        AssessedNode Dead(string n) => new(n, 0, null, null, null, null);
        AssessedNode Good(string n, string country = "US") => new(n, 2, 120, country, "AS64500", "Example");
        var partial = LineTestSession.Recommend([Good("a"), Dead("b")], timedOut: true, stopped: false, total: 172);
        Check("W45 time limit: a usable line already measured is recommended, with how many were left",
            partial.Selection is not null && partial.Failure is null && partial.Untested == 170 && partial.PartialNotice == "还有 170 条线路没来得及测，已从测过的线路里推荐");
        var full = LineTestSession.Recommend([Good("a")], timedOut: false, stopped: false, total: 1);
        Check("W45 finished test: no partial notice", full.Selection is not null && full.PartialNotice is null);
        var dead = LineTestSession.Recommend([Dead("a"), Dead("b")], timedOut: true, stopped: false, total: 10);
        Check("W45 nothing reachable: plain advice incl. TUN, and how many were left",
            dead.Selection is null && dead.Failure!.StartsWith(LineTestSession.NoneReachable) && dead.Failure.Contains("还有 8 条没来得及测") && dead.Failure.Contains("TUN"));
        Check("W45 reachable but not usable for Claude: says so", LineTestSession.Recommend([Good("a", "CN")], false, false, 1).Failure == LineTestSession.NoneEligible);
        Check("W45 nothing measured before the limit", LineTestSession.Recommend([], true, false, 50).Failure == LineTestSession.NothingTested);
        Check("W45 stopped by the person: no failure text", LineTestSession.Recommend([], false, true, 50).Failure is null);
    }

    private static async Task TestW45Downloads()
    {
        Check("W45 content: web page, also with leading space and lower case", SubscriptionContent.Classify("<!DOCTYPE html><html>") == SubscriptionContent.Kind.WebPage
            && SubscriptionContent.Classify("  \r\n<HTML lang=\"zh\">") == SubscriptionContent.Kind.WebPage);
        Check("W45 content: base64 and share links are not Clash", SubscriptionContent.Classify(Convert.ToBase64String(Encoding.UTF8.GetBytes("ss://YWVzLTEyOC1nY206cA@192.0.2.1:1#x\n"))) == SubscriptionContent.Kind.NotClash
            && SubscriptionContent.Classify("ss://abc@192.0.2.1:1#a\nvmess://eyJhIjoxfQ==\ntrojan://p@192.0.2.1:443") == SubscriptionContent.Kind.NotClash);
        Check("W45 content: a Clash profile is not misread", SubscriptionContent.Classify(W45Proxies) == SubscriptionContent.Kind.Other
            && SubscriptionContent.Classify("port: 7890\nproxies: []") == SubscriptionContent.Kind.Other);

        var root = Path.Combine(Path.GetTempPath(), "aeg-w45-sub-" + Guid.NewGuid().ToString("N"));
        var source = new Uri("https://example.invalid/private-sentinel?token=private-sentinel");
        var files = new MemorySubscriptionFiles();
        byte[] Same(byte[] bytes) => bytes;
        var store = new SubscriptionStore(files, Same, Same);
        var agents = new List<string>();
        SubscriptionDownloader Fake(Func<string, HttpResponseMessage> respond) => new(() => true, _ => new SubscriptionHandler((request, _) =>
        { var agent = request.Headers.UserAgent.ToString(); agents.Add(agent); return Task.FromResult(respond(agent)); }));
        HttpResponseMessage Body(string text) => new(HttpStatusCode.OK) { Content = new StringContent(text) };
        async Task<Exception?> Fail(SubscriptionDownloader downloader)
        {
            try { await BuiltinSubscription.StageWithAsync(source, root, downloader, store, default); return null; }
            catch (Exception ex) { return ex; }
        }
        bool Clean(Exception? ex) => ex is not null && !ex.ToString().Contains("private-sentinel") && !ex.ToString().Contains("example.invalid");

        foreach (var status in new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden, HttpStatusCode.NotFound, HttpStatusCode.Gone })
        {
            var refused = await Fail(Fake(_ => new HttpResponseMessage(status) { Content = new StringContent("<html>private-sentinel</html>") }));
            Check("W45 download: " + (int)status + " says the link was refused, probably expired", refused is SubscriptionDownloadException { Rejected: true } r
                && r.Message == SubscriptionDownloadException.RejectedText && Clean(refused));
        }
        var broken = await Fail(Fake(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError)));
        Check("W45 download: other failures keep the general message", broken is SubscriptionDownloadException { Rejected: false } && Clean(broken));

        agents.Clear();
        var page = await Fail(Fake(_ => Body("\n <!doctype html><title>private-sentinel</title>")));
        Check("W45 download: a web page tries every client name, then says it is a web page",
            page is InvalidDataException && page.Message == SubscriptionContent.WebPageText && agents.SequenceEqual(SubscriptionDownloader.UserAgents) && Clean(page));
        agents.Clear();
        var base64 = await Fail(Fake(agent => Body(agent == "clash.meta" ? "<html></html>" : "c3M6Ly9hYmNAMTkyLjAuMi4xOjEjYQ==")));
        Check("W45 download: the most telling problem wins (wrong format over web page)",
            base64 is InvalidDataException && base64.Message == SubscriptionContent.NotClashText && agents.Count == 3);
        agents.Clear();
        var staged = await BuiltinSubscription.StageWithAsync(source, root, Fake(agent => Body(agent == "mihomo/1.19.33" ? W45Proxies : "<!DOCTYPE html>")), store, default);
        Check("W45 download: a web page for one client name, a profile for another -> the profile is used",
            staged.Nodes.Names.SequenceEqual(["one"]) && agents.Count == 3);
        agents.Clear();
        var invalid = await Fail(Fake(agent => Body(agent == "clash.meta" ? "proxies: []" : "dns: {}")));
        Check("W45 download: empty beats invalid", invalid is SubscriptionEmptyException && agents.Count == 3);
    }

    private static void TestW45KeepLogin()
    {
        var path = Path.Combine(Path.GetTempPath(), "aeg-w45-config-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var draft = Bootstrap.CreateBuiltinDraft(path);
            File.WriteAllText(path, JsonSerializer.Serialize(draft, GuardConfig.JsonOptions));
            var loaded = GuardConfig.Load(path);
            Check("W45 keep login: a new install starts with login kept (not private), and it is saved that way",
                draft.BrowserPrivateMode == false && loaded.BrowserPrivateMode == false
                && Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, loaded.BrowserPrivateMode) == Aeg.Core.Browser.BrowserManager.BuildPoliciesJson(7901, false));
            var legacy = JsonSerializer.Deserialize<GuardConfig>("{}", GuardConfig.JsonOptions)!;
            Check("W45 keep login: an existing install without the setting is left alone (migrated by the main window)", legacy.BrowserPrivateMode is null);
        }
        finally { try { File.Delete(path); } catch { } }
    }

    private static void TestW45Wording()
    {
        var completion = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Core", "Install", "Completion.cs"));
        Check("W45 wording: the protection steps use plain names", !completion.Contains("受管") && completion.Contains("写入线路设置并验证域名保护")
            && completion.Contains("写入防火墙和域名保护") && completion.Contains("让 Claude Code 走固定线路"));
        var dialogs = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "GuardSessionDialogs.cs"))
            + File.ReadAllText(Path.Combine(RepoRoot(), "src", "Aeg.Launcher", "RealWizardBackend.cs"));
        Check("W45 clipboard: copying retries and reports a plain message", !dialogs.Contains("Clipboard.SetText(") && dialogs.Contains("ClipboardText.Set("));
    }
}
