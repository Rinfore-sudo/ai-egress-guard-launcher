using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW64SessionCommands()
    {
        const string id = "0fa85f6457174562b3fc2c963f66afa6";
        ParseResult Parse(UiCommandKind kind, string key, string origin = UiProtocol.Origin, long current = 3) =>
            WebUiPolicy.ParseCommand(UiJson.Serialize(new UiCommand(1, "code-fixture", 3, kind,
                new Dictionary<string, string> { ["key"] = key })), origin, current);

        Check("W64 会话动作只接受本地列表的不透明键，并保留来源和代际检查",
            Parse(UiCommandKind.GetCodeTranscript, "s-" + id).Ok
            && Parse(UiCommandKind.LaunchCodeProject, "p-" + id).Ok
            && !Parse(UiCommandKind.GetCodeTranscript, "p-" + id).Ok
            && !Parse(UiCommandKind.LaunchCodeProject, @"C:\fixture\project").Ok
            && !Parse(UiCommandKind.LaunchCodeProject, "p-" + id, current: 4).Ok
            && !Parse(UiCommandKind.GetCodeTranscript, "s-" + id, "https://fixture.invalid").Ok);
    }
}
