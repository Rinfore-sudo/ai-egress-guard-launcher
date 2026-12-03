using System.Security.Cryptography;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;

namespace Aeg.Tests;

internal static partial class Program
{
    private static string[] W26Snapshot(string root) => Directory.GetFiles(root, "*", SearchOption.AllDirectories)
        .OrderBy(p => p, StringComparer.Ordinal).Select(p => Path.GetRelativePath(root, p) + ":"
            + Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p))) + ":" + File.GetLastWriteTimeUtc(p).Ticks).ToArray();

    private static void TestBrowserW26()
    {
        // Upgrade path: a signed browser with no hash record (installed before W26a) is trusted once
        // and recorded, instead of blocking every switch until a repair (0.19.10 review finding).
        {
            var dir = Path.Combine(Path.GetTempPath(), "aeg-w26-nomanifest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                File.WriteAllText(Path.Combine(dir, "firefox.exe"), "signed firefox");
                var first = BrowserRepair.VerifyInstalled(dir, _ => (true, "Mozilla"));
                var recorded = File.Exists(Path.Combine(dir, "installed-browser.json"));
                File.WriteAllText(Path.Combine(dir, "firefox.exe"), "tampered");
                Check("w26 upgrade without hash record trusts signed file once and records it",
                    first && recorded && !BrowserRepair.VerifyInstalled(dir, _ => (true, "Mozilla")));
                File.Delete(Path.Combine(dir, "installed-browser.json"));
                Check("w26 upgrade without hash record still rejects unsigned", !BrowserRepair.VerifyInstalled(dir, _ => (false, "invalid")));
            }
            finally { Directory.Delete(dir, true); }
        }
        foreach (var state in new[] { "missing", "changed", "unsigned" })
        using (var f = new AccountFixture())
        {
            var directory = Path.Combine(f.DirectoryPath, "browser", "firefox");
            Directory.CreateDirectory(directory);
            var exe = Path.Combine(directory, "firefox.exe");
            if (state != "missing")
            {
                File.WriteAllText(exe, "original");
                if (state != "no-manifest") BrowserRepair.RecordInstalled(directory);
                if (state == "changed") File.WriteAllText(exe, "modified");
            }
            f.Machine = f.Machine with { Browser = f.From.BrowserProfile };
            var fake = f.Fake();
            fake.ExecutableCheck = () => BrowserRepair.VerifyInstalled(directory, _ => (state != "unsigned", "Mozilla"));
            var before = W26Snapshot(f.DirectoryPath);
            var checks = 0;
            var result = AccountSwitchFlow.RunAsync(() => fake.Transaction().SwitchAsync(f.To.Id, closeBrowser: true),
                () => { checks++; return Task.CompletedTask; }, () => { }).GetAwaiter().GetResult();
            Check("w26 switch rejects " + state, !result.Ok && !result.Recovered && result.Code == "browser-missing"
                && result.ErrorStep == "browser" && result.Message == BrowserRepair.SwitchDenied);
            Check("w26 switch unchanged snapshot and no full check " + state,
                before.SequenceEqual(W26Snapshot(f.DirectoryPath)) && fake.Calls.Count == 0 && checks == 0 && !f.Store.HasJournal);
        }

        using (var facts = JsonDocument.Parse("{\"aegRuleCount\":12}"))
        {
            var config = Config();
            var context = new PreflightContext { Config = config, Facts = facts.RootElement };
            var missing = new ResolvedApp { Id = "browser", Kind = "dedicated-browser" };
            foreach (var apps in new List<ResolvedApp>[] { [missing], [missing, new() { Id = "desktop", Kind = "claude-desktop", Executables = ["desktop.exe"] }] })
            {
                var result = Preflight.CheckCoverage(context, apps, facts.RootElement);
                Check("w26 PF-10 browser missing detail " + apps.Count, result.Status == CheckStatus.Fail
                    && result.Detail == BrowserRepair.MissingDetail);
                var remedy = Remediation.For(result, config).Single();
                Check("w26 PF-10 offers browser repair " + apps.Count, remedy.Kind == RemedyKind.InstallBrowser
                    && remedy.Label == "修复专用浏览器" && !remedy.NeedsAdmin);
            }
            Check("w26 PF-10 generic empty detail retained", Preflight.CheckCoverage(context, [], facts.RootElement).Detail == "未发现任何受保护可执行文件");
        }

        using (var f = new AccountFixture())
        {
            var directory = Path.Combine(f.DirectoryPath, "browser", "firefox");
            var installer = Path.Combine(f.DirectoryPath, "redist", "firefox-esr-setup.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(installer)!);
            File.WriteAllText(installer, "signed installer fixture");
            var before = W26Snapshot(f.DirectoryPath);
            var calls = new List<string>();
            var repaired = BrowserRepair.Run(installer, directory, 7901, false, path => { calls.Add(path); return (true, "Mozilla"); }, start =>
            {
                Check("w26 repair uses only offline installer and program directory", start.FileName == installer
                    && start.ArgumentList.Contains("/InstallDirectoryPath=" + directory)
                    && start.ArgumentList.Contains("/MaintenanceService=false")
                    && start.ArgumentList.All(arg => !arg.Contains("profile", StringComparison.OrdinalIgnoreCase))
                    && calls.SequenceEqual([installer]));
                Directory.CreateDirectory(directory);
                File.WriteAllText(Path.Combine(directory, "firefox.exe"), "restored firefox");
            });
            Check("w26 repair preserves every existing file including account profiles", repaired.Ok
                && before.All(line => W26Snapshot(f.DirectoryPath).Contains(line)));
            Check("w26 repair validates installed signature and records hash", calls.SequenceEqual([installer, Path.Combine(directory, "firefox.exe")])
                && BrowserRepair.VerifyInstalled(directory, _ => (true, "Mozilla")));
            Check("w26 repair restores matching policies", File.ReadAllText(Path.Combine(directory, "distribution", "policies.json"))
                == BrowserManager.BuildPoliciesJson(7901, false));
            var after = W26Snapshot(f.DirectoryPath);
            var ran = false;
            Check("w26 repair refuses invalid installer signature without changes", !BrowserRepair.Run(installer, directory, 7901, false,
                _ => (false, "invalid"), _ => ran = true).Ok && !ran && after.SequenceEqual(W26Snapshot(f.DirectoryPath)));
            Check("w26 repair missing offline installer never downloads", !BrowserRepair.Run(installer + ".missing", directory, 7901, false,
                _ => throw new Exception("must not verify"), _ => ran = true).Ok && !ran && after.SequenceEqual(W26Snapshot(f.DirectoryPath)));
        }

        using (var f = new AccountFixture())
        {
            var fake = f.Fake("launch");
            var checks = 0;
            fake.CheckAction = () => ++checks == 1;
            fake.FailedCheckDetails = ["PF-10：" + BrowserRepair.MissingDetail];
            var failed = fake.Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("w26 recovery error names browser and next action", failed.Code == "browser-missing"
                && failed.Message == "PF-10：" + BrowserRepair.MissingDetail + "，修复后点重试恢复" && f.Store.HasJournal && f.Machine.Gated);
            var recoveries = 0;
            var recovered = false;
            var postChecks = 0;
            BrowserRepair.AfterAsync(true, true, async () =>
            {
                recoveries++;
                var result = await new AccountRecovery(f.Fake().Transaction()).RecoverAsync();
                recovered = result.Recovered;
                postChecks++;
            }, () => { postChecks++; return Task.CompletedTask; }).GetAwaiter().GetResult();
            Check("w26 repair automatically retries pending recovery", recoveries == 1 && recovered && postChecks == 1 && f.CompleteFrom && !f.Store.HasJournal);
            BrowserRepair.AfterAsync(true, false, () => throw new Exception("must not recover"),
                () => { postChecks++; return Task.CompletedTask; }).GetAwaiter().GetResult();
            Check("w26 repair automatically rechecks ordinary state", postChecks == 2 && recoveries == 1);
            BrowserRepair.AfterAsync(false, true, () => throw new Exception("must not recover"),
                () => throw new Exception("must not check")).GetAwaiter().GetResult();
            Check("w26 failed repair leaves recovery pending", postChecks == 2 && recoveries == 1);
        }
    }
}
