using System.Text.Json;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestUiContracts()
    {
        static bool Rejects<T>(string json)
        {
            try { return !UiJson.TryDeserialize<T>(json, out _); }
            catch { return false; }
        }

        static Dictionary<string, string> Args(params (string Key, string Value)[] pairs)
        {
            var map = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var (key, value) in pairs) map[key] = value;
            return map;
        }

        static bool Accepts(UiCommandKind kind, Dictionary<string, string> args, out string reason) =>
            CommandSchema.ValidateArgs(kind, args, out reason) && reason.Length == 0;

        static bool RejectsArgs(UiCommandKind kind, Dictionary<string, string> args, out string reason) =>
            !CommandSchema.ValidateArgs(kind, args, out reason);

        var issues = new List<UiIssue>
        {
            new("NEED_CLOSE_DESKTOP", "需要关闭桌面端", "请先退出 Claude Desktop 再试。", UiCommandKind.FixIssue, "NEED_CLOSE_DESKTOP")
        };
        var snapshot = new UiSnapshot(UiProtocol.Version, 7, ProtectionState.Protected, "受保护", "Claude 出口正常",
            issues, new UiLineInfo("东京线路 🚀", "JP", "AS64500"),
            new List<UiEntry> { new("web", "打开 Claude 网页", true, null) }, DateTimeOffset.UtcNow);
        var snapshotJson = UiJson.Serialize(snapshot);
        Check("ui contract snapshot round trip and json shape",
            UiJson.TryDeserialize<UiSnapshot>(snapshotJson, out var snapshotBack)
            && snapshotBack is not null
            && snapshotBack.State == ProtectionState.Protected
            && snapshotBack.Issues.Count == 1
            && snapshotBack.Line?.DisplayName == "东京线路 🚀"
            && snapshotJson.Contains("\"protected\"", StringComparison.Ordinal)
            && snapshotJson.Contains("\"stateTitle\"", StringComparison.Ordinal));

        const string commandJson = "{\"protocol\":1,\"requestId\":\"req-1\",\"generation\":3,\"kind\":\"getSnapshot\",\"args\":{}}";
        const string unknownPropertyJson = "{\"protocol\":1,\"requestId\":\"req-1\",\"generation\":3,\"kind\":\"getSnapshot\",\"args\":{},\"extra\":1}";
        Check("ui contract unknown property rejected",
            UiJson.TryDeserialize<UiCommand>(commandJson, out var command)
            && command is not null
            && command.Kind == UiCommandKind.GetSnapshot
            && Rejects<UiCommand>(unknownPropertyJson));

        const string numericKindJson = "{\"protocol\":1,\"requestId\":\"req-1\",\"generation\":3,\"kind\":0,\"args\":{}}";
        Check("ui contract numeric enum rejected", Rejects<UiCommand>(numericKindJson));

        const string brokenJson = "{\"protocol\":1,\"requestId\":\"req-1\",\"generation\":3,\"kind\":\"getSnapshot\",\"args\":{}";
        const string commentJson = "{\"protocol\":1,/* comment */\"requestId\":\"req-1\",\"generation\":3,\"kind\":\"getSnapshot\",\"args\":{}}";
        const string trailingCommaJson = "{\"protocol\":1,\"requestId\":\"req-1\",\"generation\":3,\"kind\":\"getSnapshot\",\"args\":{},}";
        Check("ui contract malformed json, comment and trailing comma rejected",
            Rejects<UiCommand>(brokenJson) && Rejects<UiCommand>(commentJson) && Rejects<UiCommand>(trailingCommaJson));

        var deepJson = new string('[', 10) + "0" + new string(']', 10);
        Check("ui contract nesting deeper than 8 rejected", Rejects<JsonElement>(deepJson));

        var emptyArgs = Args();
        foreach (var (kind, key, good, bad) in new[] {
            (UiCommandKind.Launch, "target", "desktop", "other"),
            (UiCommandKind.SetToolsExit, "id", "node:1", "\n"),
            (UiCommandKind.SetMonitor, "on", "true", "yes"),
            (UiCommandKind.Menu, "action", "openLink", "open-link") })
            Check("main command " + kind, Accepts(kind, Args((key, good)), out _) && RejectsArgs(kind, Args((key, bad)), out _));
        foreach (var kind in new[] { UiCommandKind.Recheck, UiCommandKind.Repair, UiCommandKind.TestToolsExit })
            Check("main command " + kind, Accepts(kind, emptyArgs, out _) && RejectsArgs(kind, Args(("x", "y")), out _));
        Check("ui contract GetSnapshot accepts only empty args",
            Accepts(UiCommandKind.GetSnapshot, emptyArgs, out var emptyReason) && emptyReason.Length == 0
            && RejectsArgs(UiCommandKind.GetSnapshot, Args(("x", "y")), out var extraReason) && extraReason == "unknown_key");

        Check("ui contract FixIssue code rules",
            Accepts(UiCommandKind.FixIssue, Args(("code", "NEED_CLOSE_DESKTOP")), out var fixReason) && fixReason.Length == 0
            && RejectsArgs(UiCommandKind.FixIssue, Args(), out var fixMissing) && fixMissing == "missing_key"
            && RejectsArgs(UiCommandKind.FixIssue, Args(("code", "need_close_desktop")), out var fixLower) && fixLower == "bad_format"
            && RejectsArgs(UiCommandKind.FixIssue, Args(("code", "NEED CLOSE")), out var fixSpace) && fixSpace == "bad_format"
            && RejectsArgs(UiCommandKind.FixIssue, Args(("code", new string('A', 33))), out var fixLong) && fixLong == "too_long");

        var sourcesOk = true;
        foreach (var source in new[] { "verge", "subscription", "file" })
        {
            sourcesOk &= Accepts(UiCommandKind.ChooseLineSource, Args(("source", source)), out var sourceReason)
                && sourceReason.Length == 0;
        }
        Check("ui contract ChooseLineSource rules",
            sourcesOk
            && RejectsArgs(UiCommandKind.ChooseLineSource, Args(("source", "Verge")), out var sourceUpper) && sourceUpper == "bad_format"
            && RejectsArgs(UiCommandKind.ChooseLineSource, Args(("source", "http")), out var sourceHttp) && sourceHttp == "bad_format");

        Check("ui contract SelectLine rules",
            Accepts(UiCommandKind.SelectLine, Args(("line", "东京线路 🚀")), out var lineReason) && lineReason.Length == 0
            && RejectsArgs(UiCommandKind.SelectLine, Args(("line", "东京\n线路")), out var lineNewline) && lineNewline == "bad_format"
            && RejectsArgs(UiCommandKind.SelectLine, Args(("line", "东京\u0007线路")), out var lineBell) && lineBell == "bad_format"
            && RejectsArgs(UiCommandKind.SelectLine, Args(("line", new string('a', 201))), out var lineLong) && lineLong == "too_long");

        Check("ui contract OpenLoginLink rules",
            Accepts(UiCommandKind.OpenLoginLink, Args(("url", "https://claude.ai/magic-link#abc")), out var urlReason) && urlReason.Length == 0
            && RejectsArgs(UiCommandKind.OpenLoginLink, Args(("url", "http://claude.ai/x")), out var urlHttp) && urlHttp == "bad_format"
            && RejectsArgs(UiCommandKind.OpenLoginLink, Args(("url", "https://claude.ai.evil.com/x")), out var urlSuffix) && urlSuffix == "bad_format"
            && RejectsArgs(UiCommandKind.OpenLoginLink, Args(("url", "https://evil.com/claude.ai/")), out var urlPath) && urlPath == "bad_format"
            && RejectsArgs(UiCommandKind.OpenLoginLink, Args(("url", "https://claude.ai/" + new string('a', 2031))), out var urlLong) && urlLong == "too_long");

        Check("ui contract every command kind has rules",
            Enum.GetValues<UiCommandKind>().All(kind => CommandSchema.RulesFor(kind) is not null));

        Check("ui contract trailing newline rejected for all patterns",
            RejectsArgs(UiCommandKind.ChooseLineSource, Args(("source", "verge\n")), out var nlSource) && nlSource == "bad_format"
            && RejectsArgs(UiCommandKind.SelectLine, Args(("line", "Tokyo2\n")), out var nlLine) && nlLine == "bad_format"
            && RejectsArgs(UiCommandKind.FixIssue, Args(("code", "ABC\n")), out var nlCode) && nlCode == "bad_format"
            && RejectsArgs(UiCommandKind.OpenLoginLink, Args(("url", "https://claude.ai/x\n")), out var nlUrl) && nlUrl == "bad_format");
    }
}
