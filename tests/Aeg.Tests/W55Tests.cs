using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW55()
    {
        var now = DateTimeOffset.UtcNow;

        // 1. P1-2: SuspendGuard catches short Modern Standby sleeps (11~14.9s < 15s TTL) while keeping steady loops non-grace.
        var ttl = TimeSpan.FromSeconds(15);
        var sg = new WatchdogLeasePolicy.SuspendGuard();
        var s0 = !sg.InGrace(now, ttl) && !sg.InGrace(now.AddSeconds(2), ttl) && !sg.InGrace(now.AddSeconds(4), ttl);
        var shortSleepWake = sg.InGrace(now.AddSeconds(16), ttl); // 12s gap -> enters grace!
        var stillGrace = sg.InGrace(now.AddSeconds(28), ttl);     // 12s into 15s grace -> still in grace, does not re-extend
        var afterGrace = !sg.InGrace(now.AddSeconds(32), ttl);    // 16s after wake -> judging resumes
        Check("W55 P1-2 SuspendGuard catches 11-14.9s short sleep without breaking steady/post-grace",
            s0 && shortSleepWake && stillGrace && afterGrace);

        // 2. P1-4: ProtectionWatch catches COM/InvalidOperationException without crashing, and invokes removal callback outside ChangeLock.
        {
            var tmp = Path.Combine(Path.GetTempPath(), "aeg-w55-pw-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmp);
            try
            {
                var marker = Path.Combine(tmp, "network-restored.json");
                using (var crashing = new ProtectionWatch(() => false, _ => { }, () => { }, marker, () => throw new InvalidOperationException("simulated WMI COM error")))
                {
                    var threw = false;
                    try { crashing.Poll(); } catch { threw = true; }
                    Check("W55 P1-4 ProtectionWatch swallows unexpected read exceptions safely", !threw);
                }
                var lockFreeInCallback = false;
                var hitCount = 0;
                using (var watch = new ProtectionWatch(() => false, _ =>
                {
                    hitCount++;
                    using var testLock = ChangeLock.TryEnterRaw(0);
                    lockFreeInCallback = testLock is not null;
                }, () => { }, marker, () => new(0, 0)))
                {
                    watch.Poll();
                    watch.Poll();
                }
                Check("W55 P1-4 ProtectionWatch invokes removal callback outside ChangeLock",
                    hitCount == 1 && lockFreeInCallback);
            }
            finally { try { Directory.Delete(tmp, true); } catch { } }
        }

        // 3. P1-7: ScriptRecovery.ProtectedListenerMatches accepts unpinned 7901 in Verge + B8 mode and rejects in non-B8 Verge mode.
        {
            var b8Cfg = Config();
            b8Cfg.Clash.Mode = "verge";
            b8Cfg.Traffic.HostRoutes = [new() { Host = "drop.example", Action = "reject" }];
            var unpinned = new RuntimeListener { Name = "aeg-protected-in", Port = 7901, Listen = "127.0.0.1", Proxy = "", Rule = "" };
            var pinned = new RuntimeListener { Name = "aeg-protected-in", Port = 7901, Listen = "127.0.0.1", Proxy = b8Cfg.Mihomo.ProtectedGroup, Rule = "" };
            var plainCfg = Config();
            plainCfg.Clash.Mode = "verge";
            Check("W55 P1-7 ScriptRecovery accepts Verge+B8 unpinned listener and keeps non-B8 pinned check",
                ScriptRecovery.ProtectedListenerMatches(b8Cfg, unpinned)
                && !ScriptRecovery.ProtectedListenerMatches(b8Cfg, pinned)
                && ScriptRecovery.ProtectedListenerMatches(plainCfg, pinned)
                && !ScriptRecovery.ProtectedListenerMatches(plainCfg, unpinned));
        }

        // 4. P1-7: Nested MaintenanceWindow inner dispose does not truncate outer 90s window to 10s settle tail.
        {
            var outer = MaintenanceWindow.Begin("outer-switch", 90);
            try
            {
                using (MaintenanceWindow.Begin("inner-restart", 30))
                {
                }
                var json = File.ReadAllText(MaintenanceWindow.MarkerPath());
                using var doc = JsonDocument.Parse(json);
                var until = DateTimeOffset.Parse(doc.RootElement.GetProperty("until").GetString()!);
                var remainingSec = (until - DateTimeOffset.Now).TotalSeconds;
                Check("W55 P1-7 nested MaintenanceWindow keeps outer duration after inner dispose",
                    remainingSec > 45);
            }
            finally { outer.Dispose(); }
        }

        // 5. P1-9: WebUiPolicy.TryBuildRejectReply replies on bad_format/unknown_key and returns null on bad_origin; comma node names work via JSON array.
        {
            var badFormatJson = "{\"protocol\":1,\"requestId\":\"req-bad-1\",\"generation\":3,\"kind\":\"fixIssue\",\"args\":{\"code\":\"lower_invalid\"}}";
            var parsed = WebUiPolicy.ParseCommand(badFormatJson, UiProtocol.Origin, 3);
            var rejectReply = WebUiPolicy.TryBuildRejectReply(badFormatJson, parsed);
            var badOriginParsed = WebUiPolicy.ParseCommand(badFormatJson, "https://evil.example", 3);
            var badOriginReply = WebUiPolicy.TryBuildRejectReply(badFormatJson, badOriginParsed);
            Check("W55 P1-9 TryBuildRejectReply returns error reply for schema rejections and null for bad origin",
                !parsed.Ok && parsed.ReasonCode == "bad_format"
                && rejectReply is not null && rejectReply.Contains("\"req-bad-1\"") && rejectReply.Contains("\"ok\":false")
                && badOriginReply is null);

            var commaLines = JsonSerializer.Serialize(new[] { "US, Los Angeles 01", "JP, Tokyo 02" });
            var commaArgs = new Dictionary<string, string> { ["lines"] = commaLines };
            var schemaOk = CommandSchema.ValidateArgs(UiCommandKind.TestAccountLines, commaArgs, out _);
            var decoded = AccountLineTests.ParseLines(commaLines);
            Check("W55 P1-9 comma-containing node names accepted in JSON array format",
                schemaOk && decoded.Length == 2 && decoded[0] == "US, Los Angeles 01" && decoded[1] == "JP, Tokyo 02");
        }

        // 6. P1-10: DemoWizardBackend handles WizardBack from protect -> line -> check.
        {
            var wizard = new DemoWizardBackend("protect");
            var steps = new List<string>();
            void Capture(string msg)
            {
                using var doc = JsonDocument.Parse(msg);
                if (doc.RootElement.TryGetProperty("view", out var w) && w.TryGetProperty("step", out var st))
                    steps.Add(st.GetString() ?? "");
            }
            wizard.Handle(new(UiProtocol.Version, "b1", wizard.Generation, UiCommandKind.WizardBack, new Dictionary<string, string>()), Capture);
            wizard.Handle(new(UiProtocol.Version, "b2", wizard.Generation, UiCommandKind.WizardBack, new Dictionary<string, string>()), Capture);
            Check("W55 P1-10 WizardBack steps back from protect -> line -> check",
                steps.Count == 2 && steps[0] == "line" && steps[1] == "check");
        }

        // 7. P1-14: FirewallSelfTest.ClearSavedResult removes stale failed report so PF-12/13/14 returns to Untested.
        {
            var tmp = Path.Combine(Path.GetTempPath(), "aeg-w55-st-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmp);
            try
            {
                var path = Path.Combine(tmp, "last-result.json");
                var report = new SelfTestReport(now, "test", new()
                {
                    ["ipv4"] = new("pass", "ok"),
                    ["proxy"] = new("fail", "保护端口不可用"),
                    ["cleanup"] = new("pass", "ok")
                });
                File.WriteAllText(path, JsonSerializer.Serialize(report));
                var before = FirewallSelfTest.Evaluate(FirewallSelfTest.Read(path), "ipv4", now);
                var cleared = FirewallSelfTest.ClearSavedResult(path);
                var after = FirewallSelfTest.Evaluate(FirewallSelfTest.Read(path), "ipv4", now);
                Check("W55 P1-14 ClearSavedResult clears stale 7-day failed selftest report",
                    before == CheckStatus.Fail && cleared && !File.Exists(path) && after == CheckStatus.Untested);
            }
            finally { try { Directory.Delete(tmp, true); } catch { } }
        }

        // 8. P1-15: Completion.SyncDedicatedBrowserRegistration detaches uninstalled browser and re-adds once installed.
        {
            var cfg = Bootstrap.CreateBuiltinDraft("");
            cfg.ProtectedApps.Add(new() { Id = "browser", Kind = "dedicated-browser" });
            Completion.SyncDedicatedBrowserRegistration(cfg, installed: false);
            var detached = !cfg.ProtectedApps.Any(a => a.Kind == "dedicated-browser");
            Completion.SyncDedicatedBrowserRegistration(cfg, installed: true);
            var reattached = cfg.ProtectedApps.Count(a => a.Kind == "dedicated-browser") == 1;
            Check("W55 P1-15 SyncDedicatedBrowserRegistration detaches when skipped and restores when installed",
                detached && reattached);
        }

        // 9. P1-16: Preflight in AccountRecovery mode skips external PF-20 TLS probe and does not fail-block on npm PF-19.
        {
            using var facts = JsonDocument.Parse("{\"claudeCode\":{\"nativeExists\":false,\"npmClaudeCode\":true,\"npmShims\":[\"claude.cmd\"],\"resolution\":[]}}");
            var cfg = Config();
            var dns = new RuntimeDnsConfig
            {
                Listen = "127.0.0.1:53",
                DefaultNameserver = ["https://192.0.2.1/dns-query"], // TEST-NET-1 unreachable offline address
                ProxyServerNameserver = ["tls://192.0.2.1:853"]
            };
            var ctx = new PreflightContext { Config = cfg, Facts = facts.RootElement, Dns = dns, AccountRecovery = true };
            var results = Preflight.Run(ctx);
            var pf19 = results.Single(r => r.Id == "PF-19");
            var pf20 = results.Single(r => r.Id == "PF-20");
            Check("W55 P1-16 AccountRecovery does not deadlock on offline PF-20 or npm PF-19",
                !pf19.BlocksLaunch && pf19.Status == CheckStatus.Gap
                && !pf20.BlocksLaunch && pf20.Status == CheckStatus.Untested);
        }

        // 10. P1-16: AccountRuntime.FullCheck waits for core health after StartClash/Reprovision before spending UAC on ArmPolicy.
        {
            using var f = new AccountFixture();
            var cfg = Config(); cfg.Clash.Mode = "builtin";
            var audit = new AuditLog(Path.Combine(f.DirectoryPath, "audit"));
            using var controller = new GuardController(cfg, audit);
            var runtime = new AccountRuntime(cfg,
                new TimeZoneSync(new FakeZone(), new TimeZoneFileStore(Path.Combine(f.DirectoryPath, "zone.json"))),
                controller, new AccountBrowser());
            var events = new List<string>();
            var started = false;
            var armed = false;
            var passed = runtime.FullCheck(
                () =>
                {
                    var list = new List<CheckResult>();
                    if (!started) list.Add(new() { Id = "PF-01", Title = "core", Status = CheckStatus.Fail });
                    if (!armed) list.Add(new() { Id = "PF-10", Title = "fw", Status = CheckStatus.Fail });
                    return new(list, [], null, null);
                },
                outcome => AccountRuntime.AutoFixes(outcome, cfg, false, allowAdmin: true),
                remedy => { events.Add("apply:" + remedy.Kind); started = true; return new(true, "started"); },
                () => { events.Add("waitHealthy"); return true; },
                () => { },
                remedy => { events.Add("admin:" + remedy.Kind); armed = true; return new(true, "armed"); });
            Check("W55 P1-16 AccountRuntime waits for core health before invoking ArmPolicy UAC",
                passed
                && events.IndexOf("apply:StartClash") >= 0
                && events.IndexOf("waitHealthy") > events.IndexOf("apply:StartClash")
                && events.IndexOf("admin:ArmPolicy") > events.IndexOf("waitHealthy"));
        }

        // 11. Minor 1: PowerShellNrptBackend.ApplyScript normalizes Namespace with Trim('.').ToLowerInvariant() when matching old rules.
        Check("W55 Minor-1 NrptPolicy ApplyScript normalizes old rule Namespace with Trim('.')",
            PowerShellNrptBackend.ApplyScript.Contains("$specNorm", StringComparison.Ordinal)
            && PowerShellNrptBackend.ApplyScript.Contains("$specNorm -notcontains", StringComparison.Ordinal));

        // 12. P1-13 & P1-17: Source guards verify Reset collects fresh facts and Setup snapshots AutoStart.
        {
            var repoRoot = RepoRoot();
            var cliProgram = File.ReadAllText(Path.Combine(repoRoot, "src", "Aeg.Cli", "Program.cs"));
            var setupProgram = File.ReadAllText(Path.Combine(repoRoot, "src", "Aeg.Setup", "Program.cs"));
            var resetIdx = cliProgram.IndexOf("public static int Reset(", StringComparison.Ordinal);
            var resetSlice = resetIdx >= 0 ? cliProgram[resetIdx..Math.Min(cliProgram.Length, resetIdx + 3500)] : "";
            Check("W55 P1-13 & P1-17 CLI Reset re-collects facts and Setup snapshots AutoStart & checks running files",
                resetSlice.Contains("using var verifiedFacts = Discovery.CollectFacts();", StringComparison.Ordinal)
                && resetSlice.Contains("PreflightRunner.Run(cfg, verifiedFacts.RootElement", StringComparison.Ordinal)
                && setupProgram.Contains("SnapshotAutoStart()", StringComparison.Ordinal)
                && setupProgram.Contains("RestoreAutoStart(", StringComparison.Ordinal)
                && setupProgram.Contains("FindRunningProcessesInDirectory(", StringComparison.Ordinal));
        }
    }
}
