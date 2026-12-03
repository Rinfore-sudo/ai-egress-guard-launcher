using System.IO.Pipes;
using System.Text;
using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Win;

namespace Aeg.Tests;

// W43 security fixes, group B. See artifacts/plan-v3/pkg/security-w43-spec.md.
// The script behaviour itself (B1, B2) is exercised in Node and Boa by tests\script\run.js.
internal static partial class Program
{
    private static string W43BFixture(string name) => Path.Combine(RepoRoot(), "tests", "script", "fixtures", name);

    private static GuardConfig W43BCustomV2Config()
    {
        var cfg = Config(pipe: "pipe", port: 7911);
        cfg.Mihomo.PinnedEgress = "示例线路 A \"quoted\" +x";
        cfg.Dns.ClaudeDomains = new() { "claude.ai", "example-one.test", "sub.example-two.test" };
        cfg.Dns.MihomoDnsListen = "127.0.0.1:1053";
        return cfg;
    }

    private static void TestW43B()
    {
        if (Environment.GetEnvironmentVariable("AEG_W43B_WRITE_V2_BASELINE") == "1")
        {
            File.WriteAllText(W43BFixture("v2-legacy-default.js"), ClashProvisioner.BuildLegacyV2ForTests(Config(pipe: "pipe", port: 7901)), new UTF8Encoding(false));
            File.WriteAllText(W43BFixture("v2-legacy-custom.js"), ClashProvisioner.BuildLegacyV2ForTests(W43BCustomV2Config()), new UTF8Encoding(false));
            Console.WriteLine("baseline written");
        }
        TestW43BScript();
        TestW43BUpgrade();
        TestW43BYaml();
        TestW43BMode();
        TestW43BPipe();
        TestW43BQuarantine();
    }

    // ---- B2 / B6: generator side ------------------------------------------------------------
    private static void TestW43BScript()
    {
        var cfg = Config(pipe: "pipe", port: 7901);
        var script = ClashProvisioner.BuildScript(cfg);
        Check("W43B B2 script gates node types", script.Contains("function aegRealNode(p)") && script.Contains("'direct', 'reject', 'reject-drop', 'pass', 'compatible', 'dns'"));
        Check("W43B B2 pinned and probe use gated names", script.Contains("var pinnedTarget = nodeNames.indexOf(pinned) >= 0 ? pinned : reject;")
            && script.Contains("proxies: [reject].concat(nodeNames)"));
        Check("W43B B2 provider exclude-type keeps the group's own REJECT",
            script.Contains("\"exclude-type\": \"Direct|RejectDrop|Compatible|Pass|Dns\"") && !script.Contains("Direct|Reject|"));
        Check("W43B B1 DNS transform drops subdomain keys", script.Contains("key.split(',')") && script.Contains("labels.length >= want.length"));
        Check("W43B script has no stray control characters", !script.Any(c => char.IsControl(c) && c is not ('\r' or '\n')));

        foreach (var good in new[] { "claude.ai", "anthropic.com", "a-b.example-one.test", "x1.y2.z3", "Claude.AI" })
            Check("W43B B6 domain accepted " + good, ClashProvisioner.IsScriptSafeDomain(good));
        foreach (var bad in new[] { "", "com", "claude.ai\"", "claude.ai,REJECT", "claude.ai\n", "-a.com", "a-.com", "a..com", "*.claude.ai", "+.claude.ai",
                     "claude.ai\\", "claude ai.com", "claude.ai/x", "\u0441laude.ai", new string('a', 64) + ".com", string.Join(".", Enumerable.Repeat("abcdefgh", 30)) })
            Check("W43B B6 domain refused " + bad.Replace("\n", "\\n"), !ClashProvisioner.IsScriptSafeDomain(bad));
        foreach (var good in new[] { "160.79.104.0/23", "2607:6bc0::/48", "::/0", "0.0.0.0/0", "::ffff:1.2.3.4/128" })
            Check("W43B B6 cidr accepted " + good, ClashProvisioner.IsScriptSafeCidr(good));
        foreach (var bad in new[] { "", "1.2.3.4", "1.2.3.4/33", "999.1.1.1/8", "1.2.3/8", "1.2.3.4/8\"", "1.2.3.4/8,REJECT", "2607:6bc0::/129", "zz::/8", "1.2.3.4/ 8", "1.2.3.4/8\n" })
            Check("W43B B6 cidr refused " + bad.Replace("\n", "\\n"), !ClashProvisioner.IsScriptSafeCidr(bad));

        var badDomain = Config(pipe: "pipe", port: 7901);
        badDomain.Dns.AdditionalBlockedDomains = new() { "evil.example\",\"MATCH,DIRECT" };
        var threw = false;
        try { ClashProvisioner.BuildScript(badDomain); } catch (InvalidDataException) { threw = true; }
        Check("W43B B6 bad domain stops generation", threw);
        var badCidr = Config(pipe: "pipe", port: 7901);
        badCidr.Dns.AdditionalBlockedCidrs = new() { "10.0.0.0/8\",\"MATCH,DIRECT" };
        // EffectiveBlockedCidrs already drops what it cannot parse; whatever reaches the script is checked again.
        Check("W43B B6 bad cidr never reaches the script", !ClashProvisioner.BuildScript(badCidr).Contains("MATCH,DIRECT\",\"", StringComparison.Ordinal));
        threw = false;
        var legacyBad = Config(pipe: "pipe", port: 7901);
        legacyBad.Dns.ClaudeDomains = new() { "claude.ai\nMATCH" };
        try { ClashProvisioner.BuildLegacyV2ForTests(legacyBad); } catch (InvalidDataException) { threw = true; }
        Check("W43B B6 legacy generator checks too", threw);

        var dir = Path.Combine(Path.GetTempPath(), "aeg-w43b-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "s.js");
            var before = File.ReadAllText(W43BFixture("v1.0.0-generated.js"));
            File.WriteAllText(path, before, new UTF8Encoding(false));
            badDomain.Clash.ScriptFile = path;
            var write = ClashProvisioner.WriteScript(badDomain, overwriteTampered: true);
            Check("W43B B6 refused config leaves the script alone", !write.Ok && write.Detail.Contains("不合规") && File.ReadAllText(path) == before);
            Check("W43B B6 refused config still classifies an untouched old script", ClashProvisioner.Classify(before, badDomain) == ScriptState.Stale);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    // ---- B7 + rule 8: old managed scripts are recognised and upgraded without a question --------
    private static void TestW43BUpgrade()
    {
        var cfg = Config(pipe: "pipe", port: 7901);
        var v1 = File.ReadAllText(W43BFixture("v1.0.0-generated.js"));
        var v1b8 = File.ReadAllText(W43BFixture("v1.0.0-generated-b8.js"));
        var current = ClashProvisioner.BuildScript(cfg);
        Check("W43B B7 this build changes the script (upgrade needed)", current != v1 && !v1.Contains("aegRealNode") && current.Contains("aegRealNode"));
        Check("W43B B7 1.0.0 script is an untouched old script", ClashProvisioner.Classify(v1, cfg) == ScriptState.Stale);
        Check("W43B B7 1.0.0 new-address script is an untouched old script", ClashProvisioner.Classify(v1b8, cfg) == ScriptState.Stale);
        Check("W43B B7 1.0.0 script with CRLF/trailing newline still old", ClashProvisioner.Classify(v1.TrimEnd() + "\r\n\r\n", cfg) == ScriptState.Stale);
        var edited = v1.Replace("\"DOMAIN-SUFFIX,claude.ai,REJECT\",", "", StringComparison.Ordinal);
        Check("W43B B7 edited 1.0.0 script is hand-edited", edited != v1 && ClashProvisioner.Classify(edited, cfg) == ScriptState.HandEdited);
        Check("W43B B7 current script is current", ClashProvisioner.Classify(current, cfg) == ScriptState.Current);

        // Rule 8: the v2 branch is byte-for-byte what the base build wrote (fixtures generated from it).
        Check("W43B v2 output unchanged (default)", ClashProvisioner.BuildLegacyV2ForTests(cfg) == File.ReadAllText(W43BFixture("v2-legacy-default.js")));
        Check("W43B v2 output unchanged (custom)", ClashProvisioner.BuildLegacyV2ForTests(W43BCustomV2Config()) == File.ReadAllText(W43BFixture("v2-legacy-custom.js")));
        Check("W43B v2 script still upgrades without a question", ClashProvisioner.Classify(File.ReadAllText(W43BFixture("v2-legacy-default.js")), cfg) == ScriptState.Stale
            && ClashProvisioner.Classify(File.ReadAllText(W43BFixture("v2-legacy-custom.js")), W43BCustomV2Config()) == ScriptState.Stale);

        // What one-click repair does with it: PF-28 says "old version", the fix is Reprovision, and it runs unattended.
        var check = Preflight.EvaluateScript(ClashProvisioner.Classify(v1, cfg), null, null, false);
        var remedies = Remediation.For(check, cfg);
        var auto = LaunchFlow.AutoFixes(remedies, scriptHandEdited: false);
        Check("W43B B7 old script -> PF-28 old version", check.Status == CheckStatus.Fail && check.Detail.Contains("旧版本"));
        Check("W43B B7 old script is rewritten unattended", remedies.Any(r => r.Kind == RemedyKind.Reprovision) && auto.Any(r => r.Kind == RemedyKind.Reprovision));
        Check("W43B B7 hand-edited script still asks", LaunchFlow.Next(remedies, scriptHandEdited: true).Stage == RepairStage.Decide
            && LaunchFlow.AutoFixes(remedies, scriptHandEdited: true).Count == 0);
    }

    // ---- B3: writing Verge's profiles.yaml ------------------------------------------------------
    private static void TestW43BYaml()
    {
        var prof = "current: u2\nitems:\n- uid: u2\n  name: mine\n  selected:\n  - name: GLOBAL\n    now: n-x\n  - name: 'true'\n    now: x\n";
        foreach (var bad in new[] { "a\nb", "a\r\nnow: DIRECT", "a\rb", "tab\there", "nul\0", "nel\u0085", "ls\u2028", "ps\u2029", "bom\uFEFF", "del\u007F", "esc\u001B" })
        {
            var okGroup = ClashManager.TryWithSelection(prof, "u2", bad, "REJECT", out var g, out var gReason);
            var okValue = ClashManager.TryWithSelection(prof, "u2", "AEG-PROTECTED", bad, out var v, out var vReason);
            Check("W43B B3 refuses control characters " + Uri.EscapeDataString(bad),
                !okGroup && !okValue && g == prof && v == prof && gReason is not null && vReason is not null
                && ClashManager.WithSelection(prof, "u2", "AEG-PROTECTED", bad) == prof);
        }
        Check("W43B B3 injected key never written",
            !ClashManager.WithSelection(prof, "u2", "AEG-PROTECTED", "x\n  - name: AEG-PROTECTED\n    now: DIRECT").Contains("now: DIRECT"));

        foreach (var quoted in new[] { "true", "False", "yes", "No", "on", "OFF", "y", "N", "null", "Null", "~", "123", "1.5", ".5", "+1", "-1", "0x1F", "0o17", "1e3",
                     "1:30", "2026-01-01", ".inf", "-.INF", ".NaN", "", "trailing ", " lead", "a: b", "x #y", "end:", "'q", "\"q", "#c", "&a", "*a", "!t", "%p", "@a", "`b", "|l", ">f", "[s", "{m", "?k", ",c" })
        {
            var scalar = ClashManager.YamlScalar(quoted);
            Check("W43B B3 quoted " + quoted, scalar.StartsWith('\'') && scalar.EndsWith('\'') && ClashManager.Unquote(scalar) == quoted);
        }
        foreach (var plain in new[] { "REJECT", "AEG-PINNED-EGRESS", "node A1|opt", "n-y", "示例线路 A", "中文🙂", "yes-node", "nullable", "Tokyo 01" })
            Check("W43B B3 plain " + plain, ClashManager.YamlScalar(plain) == plain && ClashManager.Unquote(plain) == plain);
        Check("W43B B3 unquote single quotes", ClashManager.Unquote("'it''s'") == "it's");
        Check("W43B B3 unquote double-quoted escapes", ClashManager.Unquote("\"a\\\"b\\\\c\\u00e9\\U0001F600\\x41\\t\"") == "a\"b\\cé\U0001F600A\t");
        Check("W43B B3 unquote plain comment", ClashManager.Unquote("node # note") == "node");

        var updated = ClashManager.WithSelection(prof, "u2", "true", "REJECT");
        Check("W43B B3 quoted existing name is found, not duplicated", updated.Contains("  - name: 'true'\n    now: REJECT\n") && updated.Split("name: 'true'").Length == 2);
        var appended = ClashManager.WithSelection(prof, "u2", "AEG-PROTECTED", "123");
        Check("W43B B3 numeric value written quoted", appended.Contains("  - name: AEG-PROTECTED\n    now: '123'"));

        var dir = Path.Combine(Path.GetTempPath(), "aeg-w43b-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "profiles.yaml");
            File.WriteAllText(path, prof);
            var cfg = Config(pipe: "pipe", port: 7901);
            cfg.Clash.VergeDir = dir;
            var refused = ClashManager.PersistVergeSelection(cfg, out var reason, ("AEG-PROTECTED", "AEG-PINNED-EGRESS"), ("AEG-PINNED-EGRESS", "line\nbreak"));
            Check("W43B B3 one bad value leaves the whole file unchanged", !refused && reason is not null && reason.Contains("换行") && File.ReadAllText(path) == prof
                && !File.Exists(path + ".aeg-tmp"));
            var written = ClashManager.PersistVergeSelection(cfg, out var none, ("AEG-PROTECTED", "AEG-PINNED-EGRESS"), ("AEG-PINNED-EGRESS", "示例线路 A"));
            Check("W43B B3 safe values are written", written && none is null && File.ReadAllText(path).Contains("  - name: AEG-PINNED-EGRESS\n    now: 示例线路 A"));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    // ---- B4: global mode with the new-address rules -------------------------------------------
    private static void TestW43BMode()
    {
        var plain = Config(pipe: "pipe", port: 7901);
        var b8 = Config(pipe: "pipe", port: 7901);
        b8.Traffic.HostRoutes = [new() { Host = "telemetry-drop.example", Action = "reject" }];
        var builtin = Config(pipe: "pipe", port: 7901);
        builtin.Clash.Mode = "builtin";
        Check("W43B B4 fixture has new-address rules", HostRoutePolicy.IsB8Active(b8) && !HostRoutePolicy.IsB8Active(plain) && ModePolicy.ListenerUnpinned(b8));
        Check("W43B B4 pinned listener: global on a node is left alone", !ModePolicy.MustRestore(plain, "global", "node-x") && !ModePolicy.MustRestore(plain, "Global", null));
        Check("W43B B4 unpinned listener: any global goes back to rule", ModePolicy.MustRestore(b8, "global", "node-x") && ModePolicy.MustRestore(b8, "GLOBAL", null));
        Check("W43B B4 direct always restored", ModePolicy.MustRestore(plain, "direct", null) && ModePolicy.MustRestore(b8, "Direct", null)
            && ModePolicy.MustRestore(plain, "global", "DIRECT"));
        Check("W43B B4 rule left alone", !ModePolicy.MustRestore(b8, "rule", null) && !ModePolicy.MustRestore(plain, "rule", null));
        Check("W43B B4 builtin unchanged", ModePolicy.MustRestore(builtin, "global", "node-x") && !ModePolicy.MustRestore(builtin, "rule", null));
        Check("W43B B4 notice names the reason", ModePolicy.RestoredNotice(b8, "global", "node-x").Contains("全局模式")
            && ModePolicy.RestoredNotice(b8, "direct", null).Contains("直连") && ModePolicy.RestoredNotice(plain, "global", "DIRECT").Contains("直连"));
    }

    // ---- B5: Verge controller pipe ----------------------------------------------------------------
    private static (Task<byte[]> Received, NamedPipeServerStream Server) W43BFakeController(string name, bool reply)
    {
        var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        var received = Task.Run(async () =>
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var buffer = new MemoryStream();
            try
            {
                await server.WaitForConnectionAsync(timeout.Token);
                var chunk = new byte[4096];
                while (true)
                {
                    var n = await server.ReadAsync(chunk, timeout.Token);
                    if (n == 0) break;
                    buffer.Write(chunk, 0, n);
                    if (reply && Encoding.ASCII.GetString(buffer.ToArray()).Contains("\r\n\r\n"))
                    {
                        await server.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"), timeout.Token);
                        await server.FlushAsync(timeout.Token);
                        server.Disconnect();
                        break;
                    }
                }
            }
            catch (Exception) { }
            return buffer.ToArray();
        });
        return (received, server);
    }

    private static void TestW43BPipe()
    {
        var verge = @"\Device\HarddiskVolume3\Program Files\Clash Verge";
        Check("W43B B5 core image accepted", PipeIdentity.IsVergeCoreImage(verge + @"\verge-mihomo.exe", verge)
            && PipeIdentity.IsVergeCoreImage(verge + @"\Verge-Mihomo-Alpha.EXE", verge + "\\")
            && PipeIdentity.IsVergeCoreImage(@"\DEVICE\harddiskvolume3\program files\clash verge\verge-mihomo.exe", verge));
        foreach (var (image, why) in new[]
                 {
                     (verge + @"\clash-verge.exe", "gui"), (verge + @"\mihomo.exe", "plain mihomo"), (verge + @"\verge-mihomo.exe.bak", "suffix"),
                     (verge + @"\resources\verge-mihomo.exe", "subdir"), (@"\Device\HarddiskVolume3\Users\u\Downloads\verge-mihomo.exe", "other dir"),
                     (@"\Device\HarddiskVolume3\Program Files\Clash Verge2\verge-mihomo.exe", "prefix dir"), (verge + @"\verge-mihomo .exe", "space"),
                     ("verge-mihomo.exe", "no dir"), ("", "empty")
                 })
            Check("W43B B5 core image refused (" + why + ")", !PipeIdentity.IsVergeCoreImage(image, verge));
        Check("W43B B5 no Verge directory refuses", !PipeIdentity.IsVergeCoreImage(verge + @"\verge-mihomo.exe", null));
        var service = @"\Device\HarddiskVolume3\ProgramData\clash-verge-service\cores";
        var dirs = new PipeIdentity.VergeCoreDirectories(verge, service);
        Check("W43B B5 sidecar core accepted in any session", PipeIdentity.AcceptsVergeCore(verge + @"\verge-mihomo.exe", 1, dirs)
            && PipeIdentity.AcceptsVergeCore(verge + @"\verge-mihomo.exe", null, dirs));
        Check("W43B B5 service core accepted in session 0", PipeIdentity.AcceptsVergeCore(service + @"\verge-mihomo.exe", 0, dirs)
            && PipeIdentity.AcceptsVergeCore(service + @"\verge-mihomo-alpha.exe", 0, dirs));
        Check("W43B B5 service-directory copy outside session 0 refused", !PipeIdentity.AcceptsVergeCore(service + @"\verge-mihomo.exe", 1, dirs)
            && !PipeIdentity.AcceptsVergeCore(service + @"\verge-mihomo.exe", null, dirs));
        Check("W43B B5 other program in service directory refused", !PipeIdentity.AcceptsVergeCore(service + @"\clash-verge-service.exe", 0, dirs)
            && !PipeIdentity.AcceptsVergeCore(service + @"\sub\verge-mihomo.exe", 0, dirs));
        Check("W43B B5 unknown directories refuse", !PipeIdentity.AcceptsVergeCore(service + @"\verge-mihomo.exe", 0, new(verge, null))
            && !PipeIdentity.AcceptsVergeCore(verge + @"\verge-mihomo.exe", 0, new(null, service)));
        var programDataNt = PipeIdentity.FinalPathNt(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        Check("W43B B5 service directory derived from ProgramData", programDataNt is not null
            && PipeIdentity.VergeCoreDirectoriesFor(null).Service == programDataNt.TrimEnd('\\') + @"\clash-verge-service\cores"
            && PipeIdentity.VergeCoreDirectoriesFor(null).Install is null);
        Check("W43B B5 session readable for a SYSTEM process", PipeIdentity.SessionOf(4) == 0 && PipeIdentity.SessionOf(Environment.ProcessId) is not null && PipeIdentity.SessionOf(int.MaxValue - 3) is null);

        // Path lookups: our own process both ways, and a SYSTEM process without opening it.
        var self = Environment.ProcessId;
        var selfPath = Environment.ProcessPath!;
        var selfDirNt = PipeIdentity.FinalPathNt(Path.GetDirectoryName(selfPath)!);
        var byHandle = PipeIdentity.ImagePathByHandle(self);
        var byQuery = PipeIdentity.ImagePathBySystemQuery(self);
        Check("W43B B5 own image path by handle", selfDirNt is not null && byHandle is not null
            && string.Equals(byHandle, selfDirNt + "\\" + Path.GetFileName(selfPath), StringComparison.OrdinalIgnoreCase));
        Check("W43B B5 own image path without a handle", byQuery is not null && string.Equals(byQuery, byHandle, StringComparison.OrdinalIgnoreCase));
        var services = System.Diagnostics.Process.GetProcessesByName("services").FirstOrDefault();
        var systemPath = services is null ? null : PipeIdentity.ImagePathBySystemQuery(services.Id);
        Console.WriteLine("  info  W43B B5 services.exe by handle: " + (services is null ? "n/a" : PipeIdentity.ImagePathByHandle(services.Id) is null ? "denied" : "allowed")
            + ", elevated: " + AdminCheck.IsElevated());
        services?.Dispose();
        Check("W43B B5 SYSTEM process path readable as a normal user", systemPath is not null
            && systemPath.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
            && systemPath.EndsWith(@"\Windows\System32\services.exe", StringComparison.OrdinalIgnoreCase));
        Check("W43B B5 unknown pid has no path", PipeIdentity.ImagePathNt(int.MaxValue - 3) is null);

        var tempDir = Path.Combine(Path.GetTempPath(), "aeg-w43b-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var tempNt = PipeIdentity.VergeDirectoryNt(Path.Combine(tempDir, "clash-verge.exe"));
            Check("W43B B5 Verge directory in kernel form", tempNt is not null && tempNt.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
                && tempNt.EndsWith(Path.GetFileName(tempDir), StringComparison.OrdinalIgnoreCase));
            Check("W43B B5 missing Verge directory -> unavailable", PipeIdentity.VergeDirectoryNt(Path.Combine(tempDir, "nope", "clash-verge.exe")) is null
                && PipeIdentity.VergeDirectoryNt(null) is null && PipeIdentity.VergeDirectoryNt("") is null);

            // A squatter: our own process serves a pipe with the configured name. Neither another
            // directory nor the right directory with a wrong program passes, and nothing is sent.
            foreach (var (vergeExe, why) in new[] { (Path.Combine(tempDir, "clash-verge.exe"), "other dir"), (Path.Combine(Path.GetDirectoryName(selfPath)!, "clash-verge.exe"), "same dir, not the core") })
            {
                var name = "aeg-w43b-" + Guid.NewGuid().ToString("N");
                var (received, server) = W43BFakeController(name, reply: true);
                using (server)
                {
                    var cfg = Config(pipe: name, port: 7901);
                    cfg.Clash.VergeExe = vergeExe;
                    cfg.Mihomo.Secret = "w43b-test-secret";
                    string? error = null;
                    try { using var t = TransportFactory.Create(cfg); t.Send("GET", "/version"); }
                    catch (InvalidOperationException ex) { error = ex.Message; }
                    var bytes = received.Wait(TimeSpan.FromSeconds(10)) ? received.Result : null;
                    Check("W43B B5 fake controller refused (" + why + ")", error is not null && error.Contains("不是 Clash Verge 的内核"));
                    Check("W43B B5 fake controller got no secret (" + why + ")", bytes is not null && bytes.Length == 0);
                }
            }

            // Order and fallback: a refused server gets nothing; the next candidate that passes gets the request.
            var spoof = "aeg-w43b-" + Guid.NewGuid().ToString("N");
            var real = "aeg-w43b-" + Guid.NewGuid().ToString("N");
            var (spoofReceived, spoofServer) = W43BFakeController(spoof, reply: false);
            var (realReceived, realServer) = W43BFakeController(real, reply: true);
            using (spoofServer)
            using (realServer)
            {
                var calls = 0;
                using var transport = new PipeTransport(spoof, () => new[] { spoof, real }, _ => calls++ == 0 ? "refused for the test" : null, "w43b-test-secret");
                var response = transport.Send("GET", "/version");
                var spoofBytes = spoofReceived.Wait(TimeSpan.FromSeconds(10)) ? spoofReceived.Result : null;
                var realBytes = realReceived.Wait(TimeSpan.FromSeconds(10)) ? realReceived.Result : null;
                Check("W43B B5 refused candidate skipped, next one used", response.StatusCode == 200 && calls == 2 && transport.Description == "pipe:" + real);
                Check("W43B B5 refused candidate got no bytes", spoofBytes is not null && spoofBytes.Length == 0);
                Check("W43B B5 secret only after the check passed", realBytes is not null && Encoding.ASCII.GetString(realBytes).Contains("Authorization: Bearer w43b-test-secret"));
            }

            var lone = "aeg-w43b-" + Guid.NewGuid().ToString("N");
            var (loneReceived, loneServer) = W43BFakeController(lone, reply: true);
            using (loneServer)
            {
                string? error = null;
                try { using var t = new PipeTransport(lone, () => new[] { lone }, _ => "refused for the test", "w43b-test-secret"); t.Send("GET", "/version"); }
                catch (InvalidOperationException ex) { error = ex.Message; }
                var bytes = loneReceived.Wait(TimeSpan.FromSeconds(10)) ? loneReceived.Result : null;
                Check("W43B B5 all candidates refused -> controller unavailable", error is not null && error.StartsWith("控制器不可用") && bytes is { Length: 0 });
            }
            Check("W43B B5 candidates fall back to the configured name", PipeDiscovery.Candidates("aeg-w43b-absent-" + Guid.NewGuid().ToString("N")).Count == 1);
            Check("W43B B5 all prefix matches offered, exact first", PipeDiscovery.MatchAll("verge-mihomo", ["verge-mihomo-x", "other", "verge-mihomo", "verge-mihomo-y"])
                .SequenceEqual(new[] { "verge-mihomo", "verge-mihomo-x", "verge-mihomo-y" }));
        }
        finally { try { Directory.Delete(tempDir, true); } catch { } }
    }

    // ---- B8: Verge-mode isolation survives a Verge restart ---------------------------------------
    private static void TestW43BQuarantine()
    {
        Check("W43B B8 restart keeps REJECT while isolated", ClashManager.ProtectedTargetAfterRestart(true) == "REJECT"
            && ClashManager.ProtectedTargetAfterRestart(true, "REJECT-DROP") == "REJECT-DROP");
        Check("W43B B8 restart re-pins when not isolated", ClashManager.ProtectedTargetAfterRestart(false) == ClashProvisioner.PinnedGroupName);
        var dir = Path.Combine(Path.GetTempPath(), "aeg-w43b-" + Guid.NewGuid().ToString("N"));
        try
        {
            Check("W43B B8 no marker = not isolated", !ClashManager.ReadVergeQuarantined(dir));
            ClashManager.WriteVergeQuarantined(dir, true);
            Check("W43B B8 marker set", ClashManager.ReadVergeQuarantined(dir));
            ClashManager.WriteVergeQuarantined(dir, false);
            Check("W43B B8 marker cleared", !ClashManager.ReadVergeQuarantined(dir) && !File.Exists(ClashManager.VergeQuarantinePath(dir) + ".tmp"));
            File.WriteAllText(ClashManager.VergeQuarantinePath(dir), "{broken");
            Check("W43B B8 unreadable marker = isolated", ClashManager.ReadVergeQuarantined(dir));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
