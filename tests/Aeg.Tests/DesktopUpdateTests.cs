using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Checks;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;
using Aeg.Core.WebUi;
using CoverageRule = Aeg.Core.Policy.FirewallPolicy.CoverageRule;

namespace Aeg.Tests;

internal static partial class Program
{
    private static CoverageRule[] DesktopRules(params string[] paths) => FirewallPolicy.BuildArmed(paths.Select(p =>
        new ResolvedApp { Id = "desktop", Kind = "claude-desktop", Executables = [p] })).Select(s =>
            new CoverageRule(s.Name, s.Program, "Outbound", "Block", true, s.Remote)).ToArray();

    private static void TestDesktopUpdate()
    {
        const string old = @"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__publisher\app\Claude.exe";
        const string next = @"C:\Program Files\WindowsApps\Claude_1.1.0.0_x64__publisher\app\Claude.exe";
        var oldRules = DesktopRules(old);
        DesktopSignature Signed(string _) => new(true, "CN=Anthropic, O=Anthropic");
        Check("desktop update same family and signer", DesktopUpdateClassifier.IsUpdate(next, oldRules, Signed));
        Check("desktop update invalid signature remains leak", !DesktopUpdateClassifier.IsUpdate(next, oldRules, p => new(p != next, "CN=Anthropic")));
        Check("desktop update invalid old signature remains leak", !DesktopUpdateClassifier.IsUpdate(next, oldRules, p => new(p != old, "CN=Anthropic")));
        Check("desktop update different signer remains leak", !DesktopUpdateClassifier.IsUpdate(next, oldRules, p => new(true, p == old ? "CN=Anthropic" : "CN=Other")));
        Check("desktop update different package publisher remains leak", !DesktopUpdateClassifier.IsUpdate(next.Replace("publisher", "other"), oldRules, Signed));
        Check("desktop update arbitrary path remains leak", !DesktopUpdateClassifier.IsUpdate(@"C:\Downloads\Claude.exe", oldRules, Signed));
        Check("desktop update no coverage or partial old remains leak", !DesktopUpdateClassifier.IsUpdate(next, [], Signed) && !DesktopUpdateClassifier.IsUpdate(next, oldRules.Take(1), Signed));
        Check("desktop update downgrade remains leak", !DesktopUpdateClassifier.IsUpdate(old, DesktopRules(next), Signed));
        Check("desktop update covered new is not pending", !DesktopUpdateClassifier.IsUpdate(next, DesktopRules(old, next), Signed));

        var session = new DesktopUpdateSession();
        var close = new List<string>();
        session.Observe([next], paths => { close.AddRange(paths); return true; });
        var report = new MonitorReport();
        var updateOutcome = new PreflightOutcome([new() { Id = "PF-10", Title = "Coverage", Status = CheckStatus.Pass, Detail = DesktopUpdateSession.Reason }], [], null, null, DesktopUpdates: [next]);
        Check("desktop update closes running new without quarantine", close.SequenceEqual([next]) && session.View?.State == "needed"
            && !PreflightIsolation.ShouldIsolate(updateOutcome, true) && report.State != GuardState.Quarantined);
        var baseline = new HashSet<string>([old], StringComparer.OrdinalIgnoreCase);
        Check("desktop update RT-07 recognized path accepted", !MonitorRunner.EvaluateDesktopPaths(baseline, [next], oldRules, session.Paths).IsViolation);
        Check("desktop update RT-07 unknown path violation", MonitorRunner.EvaluateDesktopPaths(baseline, [next, @"C:\Other\Claude.exe"], oldRules, session.Paths).IsViolation);
        Check("desktop update account old rules remain authoritative", DesktopUpdateClassifier.AccountPaths([next, @"C:\code.exe"], [next], [old, @"C:\code.exe"]).ToHashSet().SetEquals([old, @"C:\code.exe"]));

        var uac = 0; var rechecks = 0;
        var fakeFw = new FakeFirewallBackend();
        var success = session.Reauthorize(() => { uac++; Check("desktop update working before UAC", session.View?.State == "working"); return fakeFw.Apply(FirewallPolicy.BuildArmed([new() { Id = "desktop", Kind = "claude-desktop", Executables = [next] }])); },
            () => DesktopRules(next), () => rechecks++);
        Check("desktop update authorization success one elevation readback recheck", success && uac == 1 && fakeFw.Writes == 1 && rechecks == 1 && session.View is null && !session.BlocksDesktop);
        foreach (bool denied in new[] { true, false })
        {
            var failure = new DesktopUpdateSession(); failure.Observe([next], _ => true);
            var ok = failure.Reauthorize(() => new(!denied, denied ? "UAC canceled" : "fake success", []), () => oldRules, () => rechecks++);
            Check("desktop update authorization failure " + (denied ? "elevation" : "readback"), !ok && failure.View?.State == "failed" && failure.View.Detail.Length > 0 && failure.BlocksDesktop && rechecks == 1);
            failure.Reconcile(DesktopRules(next));
            Check("desktop update manual repair clears state " + denied, failure.View is null);
        }
        var failedStop = new DesktopUpdateSession(); failedStop.Observe([next], _ => false);
        Check("desktop update stop failure keeps entry gate", failedStop.View?.State == "failed" && failedStop.BlocksDesktop);

        var snapshot = new SessionSnapshot(GuardState.Ready, updateOutcome, true, new("line"), true, null, [], [], "direct", 7903, true, true, true, DesktopUpdate: new("needed", DesktopUpdateSession.Message, ""));
        var view = MainViewBuilder.BuildView(snapshot, "test");
        Check("desktop update Desktop Code gated web unaffected", view.Entries[0].Ready && view.Entries.Skip(1).All(e => !e.Ready && e.Reason == DesktopUpdateSession.Reason));
        using var contract = JsonDocument.Parse(MainMessages.Main(1, view));
        Check("desktop update exact contract and command", contract.RootElement.GetProperty("view").GetProperty("desktopUpdate").GetProperty("state").GetString() == "needed"
            && UiJson.Serialize(UiCommandKind.ReauthorizeDesktop) == "\"reauthorizeDesktop\"" && CommandSchema.ValidateArgs(UiCommandKind.ReauthorizeDesktop, new Dictionary<string, string>(), out _));

        // Real directory discovery with fake Authenticode and fake firewall facts; no OS mutations.
        var root = Path.Combine(Path.GetTempPath(), "aeg-desktop-update-" + Guid.NewGuid().ToString("N"), "WindowsApps");
        var oldFile = Path.Combine(root, "Claude_1.0.0.0_x64__publisher", "app", "Claude.exe");
        var newFile = oldFile.Replace("1.0.0.0", "1.1.0.0");
        try
        {
            foreach (var file in new[] { oldFile, newFile }) { Directory.CreateDirectory(Path.GetDirectoryName(file)!); File.WriteAllBytes(file, []); }
            var rules = DesktopRules(oldFile);
            using var facts = JsonDocument.Parse(JsonSerializer.Serialize(new { aegRuleCount = rules.Length,
                aegRules = rules.Select(r => new { displayName = r.Name, program = r.Program, direction = r.Direction, action = r.Action, enabled = "True", remote = r.Remote }) }));
            List<ResolvedApp> apps = [new() { Id = "desktop", Kind = "claude-desktop", Executables = [newFile] }];
            var ctx = new PreflightContext { Config = new(), Facts = facts.RootElement };
            var coverage = Preflight.CheckCoverage(ctx, apps, facts.RootElement, Signed);
            Check("desktop update PF-10 classifies without leak", !coverage.Leak && !coverage.BlocksLaunch && ctx.DesktopUpdates.SequenceEqual([newFile]));
            Check("desktop update discovers staged version before launch", DesktopUpdateClassifier.Discover([new() { Id = "desktop", Kind = "claude-desktop", Executables = [oldFile] }], facts.RootElement, Signed).SequenceEqual([newFile]));
            var invalid = Preflight.CheckCoverage(ctx, apps, facts.RootElement, _ => new(false, ""));
            Check("desktop update PF-10 bad signature still leak", invalid.Leak && invalid.Status == CheckStatus.Fail);

            // MSIX 原地升级旧目录被移入 Deleted 时的验签回退与 fail-closed 定向验证。
            var embeddedPeer = Path.Combine(Path.GetDirectoryName(root)!, "Claude-Data", "claude_pzs8sxrjxfjjc", "claude-code", "2.1.345", "a93061786b48", "claude.exe");
            var standalonePeer = Path.Combine(Path.GetDirectoryName(root)!, ".local", "bin", "claude.exe");
            var foreignPeer = Path.Combine(Path.GetDirectoryName(root)!, "browser", "firefox.exe");
            foreach (var p in new[] { embeddedPeer, standalonePeer, foreignPeer }) { Directory.CreateDirectory(Path.GetDirectoryName(p)!); File.WriteAllBytes(p, []); }
            var rulesWithEmbedded = DesktopRules(oldFile, embeddedPeer);
            var rulesWithStandalone = DesktopRules(oldFile, standalonePeer);
            var rulesWithForeign = DesktopRules(oldFile, foreignPeer);
            DesktopSignature RealLikeSig(string p) => File.Exists(p) ? Signed(p) : new(false, "");

            // 1) 旧 MSIX 仍存在于磁盘但签名不匹配/无效时，必须拒绝且不得绕过回退到同类锚点。
            Check("desktop update existing old with bad or mismatched signer must not fallback",
                !DesktopUpdateClassifier.IsUpdate(newFile, rulesWithEmbedded, p => p.Equals(oldFile, StringComparison.OrdinalIgnoreCase) ? new(true, "CN=Other") : Signed(p))
                && !DesktopUpdateClassifier.IsUpdate(newFile, rulesWithEmbedded, p => p.Equals(oldFile, StringComparison.OrdinalIgnoreCase) ? new(false, "") : Signed(p)));

            // 2) 旧 MSIX 已被 AppX 删除时，优先以磁盘上已覆盖的嵌入式或独立 Claude Code 锚点放行。
            File.Delete(oldFile);
            Check("desktop update deleted old falls back to covered Claude peer anchor",
                DesktopUpdateClassifier.IsUpdate(newFile, rulesWithEmbedded, RealLikeSig)
                && DesktopUpdateClassifier.IsUpdate(newFile, rulesWithStandalone, RealLikeSig));

            // 3) 旧 MSIX 已被删除但候选签名不匹配、无效或仅存在非 Claude 锚点时，必须 fail-closed 拒绝。
            Check("desktop update deleted old rejects mismatched signer, invalid sig, or non-Claude peer",
                !DesktopUpdateClassifier.IsUpdate(newFile, rulesWithEmbedded, p => p.Equals(newFile, StringComparison.OrdinalIgnoreCase) ? new(true, "CN=Evil") : RealLikeSig(p))
                && !DesktopUpdateClassifier.IsUpdate(newFile, rulesWithEmbedded, p => p.Equals(newFile, StringComparison.OrdinalIgnoreCase) ? new(false, "") : RealLikeSig(p))
                && !DesktopUpdateClassifier.IsUpdate(newFile, rulesWithForeign, RealLikeSig));

            // 4) 纯 Desktop 无同类锚点且旧目录已删时，仅当证书 Subject 派生 MSIX PublisherId 严格一致才放行。
            const string anthropicSubject = "CN=\"Anthropic, PBC\", O=\"Anthropic, PBC\", L=San Francisco, S=California, C=US, SERIALNUMBER=4860621, OID.2.5.4.15=Private Organization, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US";
            var pubId = DesktopUpdateClassifier.ComputeAppxPublisherId(anthropicSubject);
            var oldRealPub = Path.Combine(root, $"Claude_19.9903.1.0_x64__{pubId}", "app", "Claude.exe");
            var newRealPub = oldRealPub.Replace("19.9903.1.0", "19.28495.1.0");
            Directory.CreateDirectory(Path.GetDirectoryName(newRealPub)!); File.WriteAllBytes(newRealPub, []);
            var desktopOnlyRules = DesktopRules(oldRealPub);
            Check("desktop update deleted old without peers validates MSIX PublisherId binding",
                pubId == "pzs8sxrjxfjjc"
                && DesktopUpdateClassifier.IsUpdate(newRealPub, desktopOnlyRules, p => File.Exists(p) ? new(true, anthropicSubject) : new(false, ""))
                && !DesktopUpdateClassifier.IsUpdate(newRealPub, desktopOnlyRules, p => File.Exists(p) ? new(true, "CN=Evil, O=Evil") : new(false, "")));
        }
        finally { if (Directory.Exists(Path.GetDirectoryName(root))) Directory.Delete(Path.GetDirectoryName(root)!, true); }
    }
}
