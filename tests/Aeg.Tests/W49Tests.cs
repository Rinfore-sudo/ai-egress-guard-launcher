using Aeg.Core;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW49()
    {
        // An old Verge-mode draft: put aside only when it never changed anything.
        GuardConfig Verge(string? stage, string? script = null) { var c = new GuardConfig { SetupStage = stage }; c.Clash.Mode = "verge"; c.Clash.ScriptFile = script ?? ""; return c; }
        string? NoFile(string _) => null;
        Check("w49 legacy none for builtin", LegacySetup.Inspect(Bootstrap.CreateBuiltinDraft(Path.Combine(Path.GetTempPath(), "x.json")), 0, 0, NoFile) == LegacySetupKind.None);
        Check("w49 legacy none without file", LegacySetup.Inspect(null, 0, 0, NoFile) == LegacySetupKind.None);
        Check("w49 legacy draft untouched", LegacySetup.Inspect(Verge("bootstrap"), 0, 0, NoFile) == LegacySetupKind.Draft
            && LegacySetup.Inspect(Verge("nodes-selected", "s.js"), 0, 0, _ => "// other script") == LegacySetupKind.Draft);
        Check("w49 legacy applied: finished setup", LegacySetup.Inspect(Verge(null), 0, 0, NoFile) == LegacySetupKind.Applied);
        Check("w49 legacy applied: rules or unknown", LegacySetup.Inspect(Verge("bootstrap"), 3, 0, NoFile) == LegacySetupKind.Applied
            && LegacySetup.Inspect(Verge("bootstrap"), 0, 1, NoFile) == LegacySetupKind.Applied
            && LegacySetup.Inspect(Verge("bootstrap"), -1, 0, NoFile) == LegacySetupKind.Applied);
        Check("w49 legacy applied: managed script", LegacySetup.Inspect(Verge("bootstrap", "s.js"), 0, 0, _ => "// AEG-MANAGED v3\n") == LegacySetupKind.Applied
            && LegacySetup.Inspect(Verge("bootstrap", "s.js"), 0, 0, _ => throw new IOException()) == LegacySetupKind.Applied);
        var mode = new GuardConfig(); // a file without "mode" reads as Verge mode
        mode.SetupStage = "bootstrap";
        Check("w49 legacy missing mode field is legacy", mode.Clash.Mode == "verge" && LegacySetup.Inspect(mode, 0, 0, NoFile) == LegacySetupKind.Draft);

        var dir = Path.Combine(Path.GetTempPath(), "aeg-w49-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "guard.config.json"); File.WriteAllText(path, "{}");
            var at = new DateTime(2026, 11, 18, 9, 30, 0);
            var first = LegacySetup.Backup(path, at);
            File.WriteAllText(path, "{}");
            var second = LegacySetup.Backup(path, at);
            Check("w49 legacy backup keeps file", !File.Exists(path) && File.Exists(first) && File.Exists(second) && first != second
                && Path.GetFileName(first) == "guard.config.legacy-20261118-093000.json");
        }
        finally { try { Directory.Delete(dir, true); } catch { } }

        // The check page: old setup and a core that does not start.
        var facts = new DiscoveryFacts { X64 = true, CoreVerified = true, EndpointSnapshotValid = true, DnsCandidateAvailable = true };
        Check("w49 check clean", !EnvironmentDiscovery.Evaluate(facts, "builtin").HasBlock);
        facts.Legacy = LegacySetupKind.Draft;
        var draft = EnvironmentDiscovery.Evaluate(facts, "builtin");
        Check("w49 check draft is a hint first", !draft.HasBlock && draft.Items[0].Id == "legacy" && draft.Items[0].Level == DiscoveryLevel.Warn && draft.Items[0].Detail.Contains("备份"));
        facts.Legacy = LegacySetupKind.Applied;
        Check("w49 check applied blocks", EnvironmentDiscovery.Evaluate(facts, "builtin").Items.Any(i => i.Id == "legacy" && i.Level == DiscoveryLevel.Block && i.Detail.Contains("全部删除")));
        facts.Legacy = LegacySetupKind.None; facts.CoreRuns = false;
        var core = EnvironmentDiscovery.Evaluate(facts, "builtin");
        Check("w49 check core blocked", core.HasBlock && core.Items.Any(i => i.Id == "core-run" && i.Detail.Contains("安全软件") && i.Detail.Contains("重新检查")));
        facts.CoreRuns = null;
        Check("w49 check core not tried is not a block", !EnvironmentDiscovery.Evaluate(facts, "builtin").HasBlock);

        // Wording.
        Check("w49 not builtin wording", !LineTestSession.NotBuiltin.Contains("内核模式") && LineTestSession.NotBuiltin.Contains("重新打开"));
        Check("w49 core blocked wording", LineTestSession.CoreBlocked(@"C:\X").Contains(@"C:\X") && LineTestSession.CoreBlocked(@"C:\X").Contains("火绒"));
        Check("w49 tun hint", WizardLineText.WithTunHint("出口验证超时").Contains("TUN") && WizardLineText.WithTunHint("连不上线路服务器。").EndsWith(WizardLineText.TunHint)
            && !WizardLineText.WithTunHint("请重新选择线路").Contains("TUN") && WizardLineText.WithTunHint(null).Length > 0
            && WizardLineText.WithTunHint(LineTestSession.NoneReachable) == LineTestSession.NoneReachable);
        var notBuiltin = new GuardConfig(); notBuiltin.Clash.Mode = "verge";
        var refused = LineTestSession.Run(notBuiltin, null, CancellationToken.None);
        Check("w49 line test refuses old mode in words", refused.Selection is null && refused.Failure == LineTestSession.NotBuiltin && refused.Diagnostic == "mode:verge");

        // One card per program; the rest behind "其他订阅".
        var cfw = LineSources.Cfw; var mesl = LineSources.Mesl;
        var list = new LineSourceList("0123456789ab", new[] {
            new LineSourceEntry(mesl, "Mesl 的线路", true, false, true, true, "profile.yaml"),
            new LineSourceEntry(cfw, "A", false, true, false, true, "1.yml"),
            new LineSourceEntry(cfw, "B", true, true, false, true, "2.yml"),
            new LineSourceEntry(cfw, "B", false, true, false, true, "3.yml") });
        var folded = LineSources.CollapsedPageItems(list, new HashSet<string>());
        Check("w49 cards folded", folded.Count == 3 && folded[0].Id == "app-0123456789ab-0" && folded[1].Id == "app-0123456789ab-2"
            && folded[2].Id == "more-cfw" && folded[2].Title.Contains("其他订阅") && folded[2].Detail.Contains("2"));
        Check("w49 cards keep chosen", LineSources.CollapsedPageItems(list, new HashSet<string>(), "app-0123456789ab-3")[1].Id == "app-0123456789ab-3");
        Check("w49 cards expanded", LineSources.CollapsedPageItems(list, new HashSet<string> { "cfw" }).Count == 4);
        Check("w49 preselect unchanged", LineSources.Preselect(list) == "app-0123456789ab-0" && LineSources.FromPageId(list, "app-0123456789ab-0")?.App == mesl);
    }
}
