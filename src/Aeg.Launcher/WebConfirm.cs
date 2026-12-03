using System.Diagnostics;
using System.Security.Cryptography;
using Aeg.Core.WebUi;

namespace Aeg.Launcher;

/// <param name="OkText">Button text that says what "yes" does (a bare 继续 under a yes/no question was misread, 2026-11-17).</param>
internal sealed record GuardPrompt(string Title, bool Warning = false, bool DefaultNo = false, bool Plain = false, string? OkText = null, string? CancelText = null);

internal sealed class WebConfirm
{
    private readonly object sync = new();
    private readonly Action<string> send;
    private readonly Func<bool> isUiThread;
    private readonly TimeSpan timeout;
    private (string Id, TaskCompletionSource<bool> Completion)? pending;
    internal bool IsPending { get { lock (sync) return pending is not null; } }
    internal bool Blocks(UiCommandKind kind) => kind != UiCommandKind.ConfirmReply && IsPending;

    internal WebConfirm(Action<string> send, Func<bool> isUiThread, TimeSpan? timeout = null)
    { this.send = send; this.isUiThread = isUiThread; this.timeout = timeout ?? TimeSpan.FromMinutes(10); }

    internal bool Request(string text, GuardPrompt? prompt = null)
    {
        var id = "c-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();
        var completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (sync)
        {
            pending?.Completion.TrySetResult(false);
            pending = (id, completion);
        }
        try
        {
            send(UiJson.Serialize(new { type = "confirm", id, title = string.IsNullOrEmpty(prompt?.Title) ? "请确认" : prompt.Title,
                text, okText = prompt?.OkText ?? (prompt?.Warning == true ? "仍然继续" : "继续"), cancelText = prompt?.CancelText ?? "取消",
                tone = prompt?.Warning == true ? "warning" : "normal" }));
            if (isUiThread())
            {
                // WebView2 replies arrive on the UI thread, so keep dispatching messages while waiting.
                var timer = Stopwatch.StartNew();
                while (!completion.Task.IsCompleted && timer.Elapsed < timeout)
                { Application.DoEvents(); Thread.Sleep(15); }
            }
            else completion.Task.Wait(timeout);
            return completion.Task.IsCompleted && completion.Task.Result;
        }
        finally
        {
            lock (sync) { if (pending?.Id == id) pending = null; }
        }
    }

    internal void Reply(string id, bool ok)
    { lock (sync) { if (pending?.Id == id) { pending.Value.Completion.TrySetResult(ok); pending = null; } } }

    internal void Cancel()
    { lock (sync) { pending?.Completion.TrySetResult(false); pending = null; } }
}
