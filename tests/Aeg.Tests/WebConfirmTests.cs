using System.Collections.Concurrent;
using System.Text.Json;
using Aeg.Core.WebUi;
using Aeg.Launcher;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestWebConfirm()
    {
        var messages = new BlockingCollection<string>();
        var confirm = new WebConfirm(messages.Add, () => false, TimeSpan.FromSeconds(2));
        var first = Task.Run(() => confirm.Request("第一行\n第二行", new GuardPrompt("", Warning: true)));
        using var message = JsonDocument.Parse(messages.Take());
        var root = message.RootElement;
        var id = root.GetProperty("id").GetString()!;
        Check("web confirm blocks all other commands", Enum.GetValues<UiCommandKind>().All(k => confirm.Blocks(k) == (k != UiCommandKind.ConfirmReply)));
        Check("web confirm message", root.GetProperty("type").GetString() == "confirm" &&
            System.Text.RegularExpressions.Regex.IsMatch(id, @"\Ac-[0-9a-f]{12}\z") &&
            root.GetProperty("title").GetString() == "请确认" && root.GetProperty("text").GetString() == "第一行\n第二行" &&
            root.GetProperty("tone").GetString() == "warning" && root.GetProperty("okText").GetString() == "仍然继续" &&
            root.GetProperty("cancelText").GetString() == "取消" && root.EnumerateObject().Count() == 7);
        confirm.Reply("c-000000000000", true);
        Check("web confirm wrong id", !first.IsCompleted);
        confirm.Reply(id, true);
        Check("web confirm reply true", first.Result);
        var pendingExit = Task.Run(() => confirm.Request("exit pending"));
        messages.Take(); confirm.Cancel();
        Check("recovery tray exit cancels pending confirmation", !pendingExit.Result && !confirm.IsPending);
        Check("web confirm unblocks commands", !confirm.Blocks(UiCommandKind.Menu) && !confirm.IsPending);
        var old = Task.Run(() => confirm.Request("old"));
        messages.Take();
        var next = Task.Run(() => confirm.Request("next"));
        using var nextMessage = JsonDocument.Parse(messages.Take());
        Check("web confirm replaces pending", !old.Result);
        confirm.Reply(nextMessage.RootElement.GetProperty("id").GetString()!, false);
        Check("web confirm reply false", !next.Result);
        Check("web confirm timeout", !new WebConfirm(_ => { }, () => false, TimeSpan.FromMilliseconds(20)).Request("timeout"));
        var args = new Dictionary<string, string> { ["id"] = id, ["ok"] = "true" };
        Check("web confirm schema valid", CommandSchema.ValidateArgs(UiCommandKind.ConfirmReply, args, out _));
        args["ok"] = "false";
        Check("web confirm schema false", CommandSchema.ValidateArgs(UiCommandKind.ConfirmReply, args, out _));
        args["id"] = "c-ABCDEF000000";
        Check("web confirm schema id", !CommandSchema.ValidateArgs(UiCommandKind.ConfirmReply, args, out _));
        args["id"] = id; args["ok"] = "True";
        Check("web confirm schema ok", !CommandSchema.ValidateArgs(UiCommandKind.ConfirmReply, args, out _));
        args["ok"] = "true"; args["extra"] = "x";
        Check("web confirm schema extra", !CommandSchema.ValidateArgs(UiCommandKind.ConfirmReply, args, out _));
    }
}
