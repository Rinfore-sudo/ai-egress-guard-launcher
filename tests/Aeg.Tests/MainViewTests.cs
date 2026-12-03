using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestMainView()
    {
        static CheckResult Result(string id, CheckStatus status) => new() { Id = id, Status = status, Title = "检查 " + id, Detail = "说明 " + id };
        var passed = new PreflightOutcome([Result("PF-16", CheckStatus.Pass), Result("PF-17", CheckStatus.Pass)], [], "1.19", null);
        var snapshot = new SessionSnapshot(GuardState.Ready, passed, true, new("线路 A", "台湾", "AS64500"), true, null,
            Enumerable.Range(1, 105).Select(i => "日志 " + i).ToArray(), [new("direct", "直连"), new("node:线路 A", "线路 A", "线路 A")],
            "direct", 7903, true, false, true);
        var view = MainViewBuilder.BuildView(snapshot, "0.12.0");
        Check("main view protected and installed entries", view.State == "protected" && view.Title == "已受保护"
            && view.Entries[0].Ready && !view.Entries[1].Ready && view.Entries[2].Ready
            && view.Entries[1].Reason == "这台电脑没有安装 Claude Desktop");
        Check("main view exit DNS and tools", view.Exit == snapshot.Exit && view.Pills.Any(p => p.Text == "域名保护已开")
            && view.Tools.Options.Count == 2 && view.Tools.Selected == "direct" && view.Tools.Note == "开发工具走这条线路；Claude 不能用它" && !view.Tools.Note.Contains("7903"));
        var failed = new PreflightOutcome([Result("PF-10", CheckStatus.Fail)], [], null, null);
        var blocked = MainViewBuilder.BuildView(snapshot with { State = GuardState.Blocked, Outcome = failed, CanRepair = true }, "v");
        Check("main view PF-10 blocked repair", blocked.State == "blocked" && blocked.Issues.Single().Id == "PF-10"
            && blocked.Issues[0].Title == "防火墙保护不完整" && blocked.CanRepair && blocked.Entries.All(e => !e.Ready));
        var setup = MainViewBuilder.BuildView(snapshot with { ProtectionComplete = false }, "v");
        Check("main view not set up disables entries", setup.State == "notSetUp" && setup.Entries.All(e => !e.Ready && e.Reason == "保护还没有就绪"));
        var busy = MainViewBuilder.BuildView(snapshot with { State = GuardState.Preflighting, Busy = "正在检查…" }, "v");
        Check("main view checking busy", busy.State == "checking" && busy.Detail == "正在检查电脑和线路，通常需要 20 秒左右" && busy.Pills.All(p => p.Text == "检查中" && p.Tone == "neutral") && busy.Entries.All(e => !e.Ready && e.Reason == "正在检查…"));
        var starting = MainViewBuilder.BuildView(snapshot with { State = GuardState.Armed, Outcome = null, HasCheckResult = false, Busy = "正在启动保护会话…" }, "v");
        Check("main view startup without result", starting.State == "checking" && starting.Title == "正在检查" && starting.Detail == "正在检查电脑和线路，通常需要 20 秒左右" && starting.Pills.All(p => p.Text == "检查中") && starting.Entries.All(e => e.Reason == "正在检查…"));
        Check("main view isolated overrides old success", MainViewBuilder.BuildView(snapshot with { State = GuardState.Quarantined }, "v").State == "isolated");
        Check("main view missing DNS and unverified block", MainViewBuilder.BuildView(snapshot with { Outcome = failed }, "v").Pills.Any(p => p.Text == "域名保护未开")
            && MainViewBuilder.BuildView(snapshot with { Outcome = new([Result("PF-10", CheckStatus.Unverified)], [], null, null) }, "v").State == "blocked");
        Check("guard session recent log snapshot", view.Log.Count == 100 && view.Log[0] == "日志 6" && view.Log[^1] == "日志 105" && snapshot.Log.Count == 105);
        Check("guard session builtin menu actions", SessionSnapshot.MenuActions.Count == 25 && SessionSnapshot.MenuActions.Distinct().Count() == 25 /* W46: convertToBuiltin, W47: changeLineSource, W48: fixBrowsing + dismissBrowsingHint, W60: exportLogs, W61: cleanVergeRemnant */
            && SessionSnapshot.MenuActions.Contains("newHosts") && SessionSnapshot.MenuActions.Contains("exportLogs")
            && SessionSnapshot.MenuActions.Contains("cleanVergeRemnant")
            && SessionSnapshot.MenuActions.Contains("firefoxTerms") && SessionSnapshot.MenuActions.Contains("autoStart")
            && SessionSnapshot.MenuActions.Contains("rereadVerge") && SessionSnapshot.MenuActions.Contains("disarm")
            && SessionSnapshot.MenuActions.Contains("restoreAutoTimeZone") && SessionSnapshot.MenuActions.Contains("disableAutoTimeZone")
            && !SessionSnapshot.MenuActions.Contains("reprovision") && !SessionSnapshot.MenuActions.Contains("setRuleMode") && !SessionSnapshot.MenuActions.Contains("clashService"));
        using var document = JsonDocument.Parse(MainMessages.Main(9, view));
        var json = document.RootElement;
        Check("main view serialized contract", json.GetProperty("type").GetString() == "main" && json.GetProperty("generation").GetInt64() == 9
            && json.GetProperty("view").GetProperty("entries")[0].GetProperty("id").GetString() == "web"
            && json.GetProperty("view").GetProperty("busy").ValueKind == JsonValueKind.Null);
    }
}
