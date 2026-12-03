using System.Text.Json;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestWizardBackend()
    {
        var messages = new List<string>();
        var backend = new DemoWizardBackend();
        backend.Start(messages.Add);
        using (var doc = JsonDocument.Parse(messages[0]))
        {
            var root = doc.RootElement;
            Check("wizard backend initial", root.GetProperty("type").GetString() == "wizard"
                && root.GetProperty("generation").GetInt64() == 1
                && root.GetProperty("view").GetProperty("step").GetString() == "check"
                && root.GetProperty("view").GetProperty("check").GetProperty("issues").GetArrayLength() == 2);
        }
        UiCommand Command(UiCommandKind kind, IReadOnlyDictionary<string, string>? args = null) =>
            new(1, "request-1", backend.Generation, kind, args ?? new Dictionary<string, string>());
        backend.Handle(Command(UiCommandKind.StartSetupCheck), messages.Add);
        backend.Handle(Command(UiCommandKind.SelectLine, new Dictionary<string, string> { ["line"] = "东京 2" }), messages.Add);
        using (var line = JsonDocument.Parse(messages[1]))
        using (var protect = JsonDocument.Parse(messages[2]))
            Check("wizard backend transitions", line.RootElement.GetProperty("view").GetProperty("step").GetString() == "line"
                && protect.RootElement.GetProperty("view").GetProperty("step").GetString() == "protect"
                && line.RootElement.GetProperty("generation").GetInt64() == 2
                && protect.RootElement.GetProperty("generation").GetInt64() == 3);
        backend.Handle(Command(UiCommandKind.ChooseLineSource, new Dictionary<string, string> { ["source"] = "file" }), messages.Add);
        using (var doc = JsonDocument.Parse(messages[3]))
            Check("wizard backend source", doc.RootElement.GetProperty("view").GetProperty("step").GetString() == "line"
                && doc.RootElement.GetProperty("view").GetProperty("line").GetProperty("selectedSource").GetString() == "file");
        using var login = new ManualResetEventSlim();
        var working = false;
        var gotLogin = false;
        backend.Handle(Command(UiCommandKind.StartProtection), json =>
        {
            using var doc = JsonDocument.Parse(json);
            var step = doc.RootElement.GetProperty("view").GetProperty("step").GetString();
            if (step == "working") working = true;
            if (step == "login") { gotLogin = true; login.Set(); }
        });
        Check("wizard backend protection", working && login.Wait(TimeSpan.FromSeconds(4)) && gotLogin);
        string? reply = null;
        backend.Handle(Command(UiCommandKind.CopyHelpInfo), json => reply = json);
        using (var doc = JsonDocument.Parse(reply!))
            Check("wizard backend reply", doc.RootElement.GetProperty("type").GetString() == "reply"
                && doc.RootElement.GetProperty("reply").GetProperty("ok").GetBoolean()
                && doc.RootElement.GetProperty("reply").GetProperty("requestId").GetString() == "request-1");
        var serialized = WizardMessages.Wizard(1, new { SampleValue = 1 });
        Check("wizard backend camelCase", serialized.Contains("\"generation\"") && !serialized.Contains("\"Generation\"") && serialized.Contains("\"sampleValue\""));
    }
}
