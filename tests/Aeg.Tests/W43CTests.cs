using System.IO.Pipes;
using System.Net;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;
using Aeg.Core.Win;
using YamlDotNet.RepresentationModel;

namespace Aeg.Tests;

// W43 security fixes, group C. See artifacts/plan-v3/pkg/security-w43-spec.md.
internal static partial class Program
{
    private const string W43Proxy = "type: socks5, server: 192.0.2.1, port: 1080";
    private const string W43LocalCore = @"C:\Program Files\Clash Verge\verge-mihomo.exe";

    private static void TestW43C()
    {
        TestW43CNodeTypes();
        TestW43CNodeNames();
        TestW43CRedirects();
        TestW43CPipeAccess();
        TestW43CReleaseAfterVetting();
        TestW43CRecoveryHashFirst();
    }

    private static void W43DeleteScratch(string scratch)
    {
        for (var i = 0; i < 20; i++)
        {
            try { if (Directory.Exists(scratch)) Directory.Delete(scratch, true); break; }
            catch (IOException) { Thread.Sleep(250); }
            catch (UnauthorizedAccessException) { Thread.Sleep(250); }
        }
    }

    // C1: only remote proxy types; local servers and chains through skipped entries are dropped.
    private static void TestW43CNodeTypes()
    {
        var yaml = "proxies:\n"
            + "- {name: 示例线路 A, type: direct}\n"
            + "- {name: 示例线路 B, type: http, server: 127.0.0.1, port: 7897}\n"
            + "- {name: 示例线路 C, type: socks5, server: localhost, port: 7898}\n"
            + "- {name: 示例线路 D, type: socks5, server: 0.0.0.0, port: 1080}\n"
            + "- {name: 示例线路 E, type: vmess, server: '', port: 443}\n"
            + "- {name: 示例线路 F, type: trojan, server: '[::1]', port: 443}\n"
            + "- {name: 示例线路 G, type: ss, server: '::ffff:127.0.0.1', port: 443}\n"
            + "- {name: 示例线路 H, type: dns}\n"
            + "- {name: 示例线路 I, type: reject}\n"
            + "- {name: 示例线路 J, server: 192.0.2.1, port: 1080}\n"
            + "- {name: 示例线路 K, type: SS, server: 192.0.2.1, port: 1080}\n"
            + "- {name: 示例线路 L, " + W43Proxy + ", dialer-proxy: 示例线路 A}\n"
            + "- {name: 示例线路 M, " + W43Proxy + ", dialer-proxy: 示例线路 L}\n"
            + "- {name: 示例线路 N, " + W43Proxy + "}\n"
            + "- {name: 示例线路 O, " + W43Proxy + ", dialer-proxy: 示例线路 N}\n"
            + "- {name: 示例线路 P, type: socks5, server: 127.1, port: 1080}\n"
            + "- {name: 示例线路 Q, type: http, server: sub.localhost, port: 80}\n"
            + "- {name: 示例线路 R, type: http, server: [a], port: 80}\n";
        var nodes = ClashSubscription.Parse(yaml);
        Check("w43c skips non-proxy and local entries", nodes.Names.SequenceEqual(new[] { "示例线路 N", "示例线路 O" }) && nodes.SkippedCount == 16);
        var generated = nodes.ToYaml();
        Check("w43c skipped entries leave the document", !generated.Contains("示例线路 A") && !generated.Contains("127.0.0.1") && !generated.Contains("direct"));
        Check("w43c kept dialer chain intact", nodes.Nodes.Count == 2 && generated.Contains("dialer-proxy"));

        var config = Bootstrap.CreateBuiltinDraft("");
        config.Mihomo.PinnedEgress = "示例线路 A";
        var root = ReadYaml(BuiltinConfig.Build(config, nodes));
        var groups = ((YamlSequenceNode)root["proxy-groups"]).Children.Cast<YamlMappingNode>().ToDictionary(g => Value(g["name"]));
        Check("w43c pinned direct entry falls back to reject", Values(groups[ClashProvisioner.PinnedGroupName]["proxies"]).SequenceEqual(["REJECT"])
            && Values(groups[ClashProvisioner.ProbeGroupName]["proxies"]).SequenceEqual(["REJECT", "示例线路 N", "示例线路 O"])
            && ((YamlSequenceNode)root["proxies"]).Children.Count == 2);

        foreach (var type in ClashSubscription.ProxyTypes)
            Check("w43c proxy type accepted " + type, ClashSubscription.Parse("proxies: [{name: x, type: " + type + ", server: 192.0.2.1, port: 1}]").Names.Count == 1);
        foreach (var type in new[] { "direct", "dns", "reject", "reject-drop", "pass", "compatible", "Direct", "easytier", "zerotier", "tailscale" })
        {
            var all = false;
            try { ClashSubscription.Parse("proxies: [{name: x, type: " + type + ", server: 192.0.2.1, port: 1}]"); }
            catch (SubscriptionEmptyException ex) { all = !ex.Message.Contains("0 个节点") && ex.Message.Contains("没有能用的代理线路"); }
            Check("w43c type skipped " + type, all);
        }
        foreach (var server in new[] { "", " ", "localhost", "LOCALHOST.", "a.localhost", "127.0.0.1", "127.8.9.10", "127.1", "0.0.0.0", "0.1.2.3", "::", "::1", "[::1]", "::ffff:127.0.0.1", "0:0:0:0:0:0:0:1" })
            Check("w43c local server " + JsonSerializer.Serialize(server), ClashSubscription.IsLocalServer(server));
        foreach (var server in new[] { "192.0.2.1", "example.com", "10.0.0.1", "2001:db8::1", "localhost.example.com" })
            Check("w43c remote server " + server, !ClashSubscription.IsLocalServer(server));

        VerifyProxyTypesWithCore();

        // Verge import goes through the same parser and says how many entries it skipped.
        var dir = Path.Combine(Path.GetTempPath(), "aeg-w43c-verge-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "profiles"));
            File.WriteAllText(Path.Combine(dir, "profiles.yaml"), "current: A\nitems:\n- {uid: A, type: local, name: Test, file: A.yaml}\n");
            File.WriteAllText(Path.Combine(dir, "profiles", "A.yaml"), "proxies: [{name: 示例线路 A, type: direct}, {name: 示例线路 N, " + W43Proxy + "}]");
            var result = VergeNodeImport.Read(dir);
            Check("w43c verge import skips direct entries", result.Status == VergeImportStatus.Ok && result.Snapshot!.Nodes.Names.SequenceEqual(new[] { "示例线路 N" })
                && result.Message.Contains("1 条线路") && result.Message.Contains("已跳过"));
            File.WriteAllText(Path.Combine(dir, "profiles", "A.yaml"), "proxies: [{name: 示例线路 A, type: direct}]");
            result = VergeNodeImport.Read(dir);
            Check("w43c verge import only direct entries is empty", result.Status == VergeImportStatus.Empty && result.Message.Contains("没有能用的代理线路"));
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }

    // The type list must match what the core really parses. The local Verge core is the same
    // v1.19.33 version as the bundled one (different file hash), copied to a scratch directory.
    private static void VerifyProxyTypesWithCore()
    {
        if (!File.Exists(W43LocalCore)) { Console.WriteLine("  skip  w43c proxy types vs core (no local v1.19.33 core)"); return; }
        var scratch = Path.Combine(Path.GetTempPath(), "aeg-w43c-core-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(scratch);
        try
        {
            var exe = Path.Combine(scratch, "fixture-core.exe"); File.Copy(W43LocalCore, exe);
            string Validate(string type)
            {
                var file = Path.Combine(scratch, "c.yaml");
                File.WriteAllText(file, "mode: rule\nlog-level: error\nproxies:\n- {name: x, type: " + type + ", server: 192.0.2.1, port: 1}\nrules:\n- MATCH,REJECT\n", new UTF8Encoding(false));
                var start = new System.Diagnostics.ProcessStartInfo(exe, $"-t -d \"{scratch}\" -f \"{file}\"")
                { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = scratch };
                foreach (var key in new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY" }) start.Environment.Remove(key);
                using var process = System.Diagnostics.Process.Start(start)!;
                var output = process.StandardOutput.ReadToEndAsync(); var error = process.StandardError.ReadToEndAsync();
                if (!process.WaitForExit(10000)) { process.Kill(); return "timeout"; }
                return output.Result + error.Result;
            }
            foreach (var type in ClashSubscription.ProxyTypes)
                Check("w43c core parses proxy type " + type, !Validate(type).Contains("unsupport proxy type", StringComparison.OrdinalIgnoreCase));
            Check("w43c core rejects unknown type probe", Validate("w43c-unknown").Contains("unsupport proxy type", StringComparison.OrdinalIgnoreCase));
        }
        finally { W43DeleteScratch(scratch); }
    }

    // C6: control characters (line breaks included) in a name skip that entry.
    private static void TestW43CNodeNames()
    {
        var nodes = ClashSubscription.Parse("proxies:\n"
            + "- {name: \"示例\\n线路\", " + W43Proxy + "}\n"
            + "- {name: \"示例\\t线路\", " + W43Proxy + "}\n"
            + "- {name: \"示例\\u2028线路\", " + W43Proxy + "}\n"
            + "- {name: \"示例\\u0085线路\", " + W43Proxy + "}\n"
            + "- {name: \"示例\\u001b[31m\", " + W43Proxy + "}\n"
            + "- {name: \"示例 线路 🇯🇵\", " + W43Proxy + "}\n"
            + "- {name: \"示例 B\", " + W43Proxy + ", dialer-proxy: \"示例\\n线路\"}\n");
        Check("w43c control character names skipped", nodes.Names.SequenceEqual(new[] { "示例 线路 🇯🇵" }) && nodes.SkippedCount == 6);
        Check("w43c filter names drops control characters", NodeAssessment.FilterNames(new[] { "a\nb", "a\rb", "a\u2029b", "日本 01", "a\u0000" }, [])
            .SequenceEqual(new[] { "日本 01" }));
        var rule = new CandidateRule { Include = ["日本"] };
        Check("w43c candidate sync ignores control names", !NodeSync.Matches(rule, "日本\n01") && NodeSync.Matches(rule, "日本 01")
            && NodeSync.Merge([], ["日本\r02", "日本 03"], rule).SequenceEqual(new[] { "日本 03" }));
    }

    // C4: redirects may not downgrade or point at this computer / a private network.
    private static void TestW43CRedirects() => TestW43CRedirectsAsync().GetAwaiter().GetResult();
    private static async Task TestW43CRedirectsAsync()
    {
        void Throws(string from, string to, bool expected)
        {
            var thrown = false;
            try { SubscriptionDownloader.ValidateRedirect(new Uri(from), new Uri(to)); }
            catch (SubscriptionDownloadException) { thrown = true; }
            Check("w43c redirect " + from + " -> " + to, thrown == expected);
        }
        Throws("https://example.com/a", "http://example.com/b", true);
        Throws("http://example.com/a", "https://example.com/b", false);
        Throws("http://example.com/a", "http://example.org/b", false);
        Throws("https://example.com/a", "https://192.0.2.1/b", false);
        foreach (var target in new[] { "https://127.0.0.1/", "https://localhost/", "https://LOCALHOST./", "https://a.localhost/", "https://10.1.2.3/",
            "https://172.16.0.1/", "https://172.31.255.255/", "https://192.168.1.1/", "https://169.254.169.254/", "https://100.64.0.1/", "https://0.0.0.0/",
            "https://[::1]/", "https://[fe80::1]/", "https://[fc00::1]/", "https://[fd12:3456::1]/", "https://[::ffff:192.168.0.1]/", "https://[::]/",
            "https://2130706433/", "https://0x7f.1/", "https://127.1/", "https://224.0.0.1/" })
            Throws("https://example.com/a", target, true);
        foreach (var target in new[] { "https://172.32.0.1/", "https://11.0.0.1/", "https://[2001:db8::1]/", "https://sub.example.com/" })
            Throws("https://example.com/a", target, false);

        HttpResponseMessage Redirect(string target)
        {
            var response = new HttpResponseMessage(HttpStatusCode.Redirect);
            response.Headers.Location = new Uri(target, UriKind.RelativeOrAbsolute);
            return response;
        }
        foreach (var (target, ok) in new[] { ("http://example.invalid/next", false), ("https://127.0.0.1/next", false),
            ("https://other.invalid/next", true), ("/next", true) })
        {
            var requested = new List<string>();
            var downloader = new SubscriptionDownloader(() => false, _ => new SubscriptionHandler((request, _) =>
            {
                requested.Add(request.RequestUri!.AbsoluteUri);
                return Task.FromResult(request.RequestUri!.AbsolutePath == "/next"
                    ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([5]) } : Redirect(target));
            }));
            var succeeded = false;
            try { succeeded = (await downloader.DownloadBodyAsync(new Uri("https://example.invalid/sub"), default))[0] == 5; }
            catch (SubscriptionDownloadException) { }
            Check("w43c download redirect " + target, succeeded == ok && (ok || requested.All(u => u == "https://example.invalid/sub")));
        }
        // The address the user typed is not limited: a local converter is a normal setup.
        var local = new SubscriptionDownloader(() => false, _ => new SubscriptionHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([6]) })));
        Check("w43c typed local address still allowed", (await local.DownloadBodyAsync(new Uri("http://127.0.0.1:25500/sub"), default))[0] == 6);
    }

    // C3: the core gets an SDDL that names this user and SYSTEM; the read-back recognises both outcomes.
    private static void TestW43CPipeAccess()
    {
        var user = WindowsIdentity.GetCurrent().User!;
        var sddl = CorePipeAccess.CurrentSddl();
        Check("w43c pipe sddl names user and system only", sddl == "D:PAI(A;OICI;GWGR;;;" + user.Value + ")(A;OICI;GWGR;;;SY)");
        Check("w43c own sddl accepted", CorePipeAccess.Evaluate(sddl, user) is null);
        Check("w43c mihomo default rejected", CorePipeAccess.Evaluate("D:PAI(A;OICI;GWGR;;;BU)(A;OICI;GWGR;;;SY)", user) == "other-principal");
        Check("w43c everyone rejected", CorePipeAccess.Evaluate("D:(A;;GA;;;WD)", user) == "other-principal");
        Check("w43c system only flagged", CorePipeAccess.Evaluate("D:(A;;GA;;;SY)", user) == "user-missing");
        Check("w43c null dacl flagged", CorePipeAccess.Evaluate("O:SY", user) == "no-dacl");
        var previous = Environment.GetEnvironmentVariable(CorePipeAccess.Variable);
        try
        {
            Environment.SetEnvironmentVariable("listen_namedpipe_sddl", "D:(A;;GA;;;WD)");
            var environment = CoreRuntime.EnvironmentBlock();
            Check("w43c core environment overrides inherited sddl", environment.Count(p => p.Key.Equals(CorePipeAccess.Variable, StringComparison.OrdinalIgnoreCase)) == 1
                && environment[CorePipeAccess.Variable] == sddl);
        }
        finally { Environment.SetEnvironmentVariable(CorePipeAccess.Variable, previous); }

        // Read-back against real pipes created by this process with each descriptor.
        string? Live(string descriptor, int? pid = null)
        {
            var name = "aeg-w43c-" + Guid.NewGuid().ToString("N");
            var security = new PipeSecurity(); security.SetSecurityDescriptorSddlForm(descriptor);
            using var server = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
            var waiting = server.WaitForConnectionAsync();
            var result = CorePipeAccess.Check(name, pid ?? Environment.ProcessId);
            try { waiting.Wait(2000); } catch { }
            return result;
        }
        Check("w43c live pipe with own sddl passes", Live(sddl) is null);
        Check("w43c live pipe with users sddl flagged", Live("D:PAI(A;OICI;GWGR;;;BU)(A;OICI;GWGR;;;SY)(A;OICI;GA;;;" + user.Value + ")") == "other-principal");
        Check("w43c live pipe wrong server flagged", Live(sddl, Environment.ProcessId + 100000) == "server-mismatch");
    }

    private sealed class W43ReleaseTransport : IMihomoTransport
    {
        public string Description => "w43c release fixture";
        public string Mode = "rule";
        public readonly Dictionary<string, (string[] All, string Now)> Groups = new();
        public readonly List<string> Puts = [];
        public bool FailProbeClose;
        public MihomoResponse Send(string method, string path, string? body = null)
        {
            MihomoResponse Ok(object value) => new(200, JsonSerializer.Serialize(value), new Dictionary<string, string>());
            if (path == "/configs") { if (method == "PATCH") Mode = JsonDocument.Parse(body!).RootElement.GetProperty("mode").GetString()!; return Ok(new { mode = Mode }); }
            if (path == "/connections") return Ok(new { connections = Array.Empty<object>() });
            if (path.StartsWith("/proxies/"))
            {
                var group = Uri.UnescapeDataString(path["/proxies/".Length..]);
                if (!Groups.TryGetValue(group, out var state)) return new(404, "{}", new Dictionary<string, string>());
                if (method == "PUT")
                {
                    var name = JsonDocument.Parse(body!).RootElement.GetProperty("name").GetString()!;
                    Puts.Add(group + "=" + name);
                    if (FailProbeClose && group == ClashProvisioner.ProbeGroupName && name == "REJECT") return new(500, "{}", new Dictionary<string, string>());
                    if (!state.All.Contains(name)) return new(400, "{}", new Dictionary<string, string>());
                    Groups[group] = (state.All, name);
                    return new(204, "", new Dictionary<string, string>());
                }
                return Ok(new { now = state.Now, all = state.All });
            }
            return new(200, "{}", new Dictionary<string, string>());
        }
        public void Dispose() { }
    }

    // C2: the protected group opens only after the pinned node's exit passed through the probe channel.
    private static void TestW43CReleaseAfterVetting()
    {
        const string node = "示例线路 A";
        GuardConfig Config()
        {
            var config = Bootstrap.CreateBuiltinDraft("");
            config.Mihomo.PinnedEgress = node;
            config.Egress.AllowedAsns = new() { "AS64500" }; config.Egress.AllowedCountries = new() { "US" };
            return config;
        }
        W43ReleaseTransport Transport(string pinned = node, string protectedNow = "REJECT")
        {
            var transport = new W43ReleaseTransport();
            transport.Groups[ClashProvisioner.ProtectedGroupName] = (["REJECT", ClashProvisioner.PinnedGroupName], protectedNow);
            transport.Groups[ClashProvisioner.PinnedGroupName] = ([pinned], pinned);
            transport.Groups[ClashProvisioner.ProbeGroupName] = (["REJECT", node, "示例线路 B"], "REJECT");
            return transport;
        }
        string Now(W43ReleaseTransport t, string group) => t.Groups[group].Now;
        var allowed = new EgressInfo("192.0.2.1", "US", "AS64500");
        var denied = new EgressInfo("192.0.2.1", "CN", "AS64501");

        var t = Transport(); var observed = 0; var closedWhileObserving = true;
        var result = CoreHost.FinalizeLocked(Config(), new MihomoClient(t), false, _ => true, _ =>
        {
            observed++;
            closedWhileObserving = Now(t, ClashProvisioner.ProtectedGroupName) == "REJECT" && Now(t, ClashProvisioner.ProbeGroupName) == node;
            return allowed;
        });
        var probeAt = t.Puts.IndexOf(ClashProvisioner.ProbeGroupName + "=" + node);
        var openAt = t.Puts.IndexOf(ClashProvisioner.ProtectedGroupName + "=" + ClashProvisioner.PinnedGroupName);
        Check("w43c allowed exit releases after probe", result.Ok && observed == 1 && closedWhileObserving && probeAt >= 0 && openAt > probeAt
            && Now(t, ClashProvisioner.ProtectedGroupName) == ClashProvisioner.PinnedGroupName && Now(t, ClashProvisioner.ProbeGroupName) == "REJECT");

        foreach (var (name, info) in new[] { ("denied", denied), ("unknown", (EgressInfo?)null), ("no labels", new EgressInfo("192.0.2.1", null, null)) })
        {
            t = Transport();
            result = CoreHost.FinalizeLocked(Config(), new MihomoClient(t), false, _ => true, _ => info);
            Check("w43c " + name + " exit keeps protected closed", !result.Ok && result.Code == (name == "denied" ? CoreHost.ExitDenied : CoreHost.ExitUnknown)
                && Now(t, ClashProvisioner.ProtectedGroupName) == "REJECT" && !t.Puts.Contains(ClashProvisioner.ProtectedGroupName + "=" + ClashProvisioner.PinnedGroupName)
                && Now(t, ClashProvisioner.ProbeGroupName) == "REJECT");
        }

        t = Transport(); observed = 0;
        result = CoreHost.FinalizeLocked(Config(), new MihomoClient(t), false, _ => false, _ => { observed++; return allowed; });
        Check("w43c probe listener not ours waits", result.Code == CoreHost.ExitPending && observed == 0 && t.Puts.Count == 0 && Now(t, ClashProvisioner.ProtectedGroupName) == "REJECT");

        t = Transport(); t.FailProbeClose = true;
        result = CoreHost.FinalizeLocked(Config(), new MihomoClient(t), false, _ => true, _ => allowed);
        Check("w43c unclosed probe channel does not count", result.Code == CoreHost.ExitUnknown && Now(t, ClashProvisioner.ProtectedGroupName) == "REJECT");

        t = Transport(); observed = 0;
        result = CoreHost.FinalizeLocked(Config(), new MihomoClient(t), true, _ => true, _ => { observed++; return allowed; });
        Check("w43c quarantine stays rejected without probing", result.Ok && observed == 0 && Now(t, ClashProvisioner.ProtectedGroupName) == "REJECT");

        t = Transport(pinned: "REJECT"); observed = 0;
        result = CoreHost.FinalizeLocked(Config(), new MihomoClient(t), false, _ => true, _ => { observed++; return allowed; });
        Check("w43c closed pinned group needs no probe", result.Ok && observed == 0 && Now(t, ClashProvisioner.ProtectedGroupName) == ClashProvisioner.PinnedGroupName);

        t = Transport(protectedNow: ClashProvisioner.PinnedGroupName); observed = 0;
        result = CoreHost.FinalizeLocked(Config(), new MihomoClient(t), false, _ => true, _ => { observed++; return denied; });
        Check("w43c already open group is not re-probed", result.Ok && observed == 0);

        t = Transport(pinned: "示例线路 B"); observed = 0;
        result = CoreHost.FinalizeLocked(Config(), new MihomoClient(t), false, _ => true, _ => { observed++; return allowed; });
        Check("w43c pinned group mismatch refused", !result.Ok && observed == 0 && Now(t, ClashProvisioner.ProtectedGroupName) == "REJECT");
    }

    private sealed class W43RecoveryRuntime(List<string> events) : ICoreRuntime
    {
        public bool Validate(string exe, string path, string data, TimeSpan budget) { events.Add("validate:" + Path.GetFileName(exe)); return true; }
        public ProcessStarter.OwnedProcess Start(string exe, string path, string data) => throw new Exception("Test must not start a process");
        public bool Stop(CoreIdentity identity) => throw new Exception("Test must not stop a process");
        public FinalizeRuntime Read(GuardConfig c) => throw new IOException("not started");
        public EgressInfo? Observe(GuardConfig c, int port) => null;
    }
    private sealed class W43Hold(List<string> events, string name) : IDisposable { public void Dispose() => events.Add("release:" + name); }

    // C5: recovery hashes (and holds) the restored core before running it with -t.
    private static void TestW43CRecoveryHashFirst()
    {
        BuiltinTransaction Recovering(TransactionFixture f, List<string> events, Func<string, bool> trusted, Func<GuardConfig, HostResult> start) =>
            new(f.Files, new W43RecoveryRuntime(events), f.Data, start, _ => HostResult.Success(), () => f.Source, () => new FinalizeScope(), () => new FinalizeScope(), null, null,
                path => { events.Add("hash:" + Path.GetFileName(path)); return trusted(path) ? new W43Hold(events, Path.GetFileName(path)) : null; });
        void Journal(TransactionFixture f)
        {
            var id = Guid.NewGuid().ToString("N");
            var targets = new[] { f.Config.Path, f.Paths.Subscription, f.Paths.EncryptedSubscription, f.Paths.Config, f.Paths.LastGood, f.Paths.Exe, f.Paths.State, Path.Combine(f.Data, "core", "good-generation.json") };
            for (var i = 0; i < targets.Length; i++)
                if (f.Files.Exists(targets[i])) f.Files.Write(Path.Combine(f.Data, "core", "transactions", id, i + ".snapshot"), f.Files.Read(targets[i]));
            f.Files.Write(f.Paths.Transaction, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { Id = id, Phase = "Applied", Present = targets.Select(f.Files.Exists).ToArray() })));
        }

        var f = new TransactionFixture(); Journal(f);
        var events = new List<string>(); var starts = 0;
        var result = Recovering(f, events, _ => true, _ => { starts++; events.Add("start"); return HostResult.Failure("stop-here"); }).Recover(f.Config);
        Check("w43c restored core hashed before -t", events.Take(3).SequenceEqual(new[] { "hash:aeg-netcore.exe", "validate:aeg-netcore.exe", "release:aeg-netcore.exe" })
            && events.IndexOf("start") > events.IndexOf("release:aeg-netcore.exe") && !result.Ok);

        f = new TransactionFixture(); Journal(f); events = new(); starts = 0;
        result = Recovering(f, events, path => !path.EndsWith("aeg-netcore.exe"), _ => { starts++; return HostResult.Success(); }).Recover(f.Config);
        Check("w43c unverified restored core never runs", !result.Ok && !events.Any(e => e.StartsWith("validate:")) && starts == 0 && f.Config.ProtectionIncomplete);

        // A stale (older version) config with an older core: syntax-check with the bundled core instead.
        f = new TransactionFixture();
        var old = Bootstrap.CreateBuiltinDraft(f.Config.Path); old.Mihomo.PinnedEgress = "fixture"; old.Dns.AdditionalBlockedDomains.Add("w43c-stale.invalid");
        f.Files.Write(f.Paths.Config, Encoding.UTF8.GetBytes(BuiltinConfig.Build(old, ClashSubscription.Parse(Encoding.UTF8.GetString(f.Files.Read(f.Paths.Subscription))))));
        Journal(f); events = new(); starts = 0;
        result = Recovering(f, events, path => !path.EndsWith("aeg-netcore.exe"), _ => { starts++; return HostResult.Success(); }).Recover(f.Config);
        Check("w43c stale recovery validates with bundled core", result.Ok && starts == 0
            && events.SequenceEqual(new[] { "hash:aeg-netcore.exe", "hash:trusted.exe", "validate:trusted.exe", "release:trusted.exe" }));

        // The real hold: a hash match returns a handle that blocks writers but lets the core run -t.
        if (!File.Exists(W43LocalCore)) { Console.WriteLine("  skip  w43c core hold (no local core)"); return; }
        var scratch = Path.Combine(Path.GetTempPath(), "aeg-w43c-hold-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(scratch);
        try
        {
            var exe = Path.Combine(scratch, "aeg-netcore.exe"); File.Copy(W43LocalCore, exe);
            var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(exe)));
            Check("w43c hold refuses wrong hash", BuiltinTransaction.HoldVerifiedCore(exe, new string('0', 64)) is null);
            using (var held = BuiltinTransaction.HoldVerifiedCore(exe, hash))
            {
                var blocked = false;
                try { using var write = new FileStream(exe, FileMode.Open, FileAccess.Write, FileShare.ReadWrite); }
                catch (IOException) { blocked = true; }
                var deleteBlocked = false;
                try { File.Delete(exe); } catch (IOException) { deleteBlocked = true; } catch (UnauthorizedAccessException) { deleteBlocked = true; }
                var config = Path.Combine(scratch, "c.yaml");
                File.WriteAllText(config, "mode: rule\nlog-level: silent\nproxies: []\nrules:\n- MATCH,REJECT\n", new UTF8Encoding(false));
                var ran = new CoreRuntime().Validate(exe, config, scratch, TimeSpan.FromSeconds(10));
                Check("w43c held core blocks replacement but still runs -t", held is not null && blocked && deleteBlocked && File.Exists(exe) && ran);
            }
        }
        finally { W43DeleteScratch(scratch); }
    }
}
