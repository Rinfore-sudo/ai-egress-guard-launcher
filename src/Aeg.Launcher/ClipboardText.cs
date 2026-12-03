using System.Runtime.InteropServices;

namespace Aeg.Launcher;

/// <summary>
/// W45: copying help text failed in the VM with the English "Requested Clipboard operation did not
/// succeed": another program (clipboard sync, a clipboard manager) held the clipboard. Retry for
/// about three seconds, then say so in plain words. Must run on the UI (STA) thread.
/// </summary>
internal static class ClipboardText
{
    public const string BusyText = "剪贴板正被别的程序占用，没能复制。请稍等几秒再点一次。";

    /// <summary>
    /// W47 B3: read once when the paste box opens (never watched in the background). Only a single
    /// http/https link counts; nothing is logged. UI (STA) thread.
    /// </summary>
    public static Uri? TryGetLink()
    {
        try { return Aeg.Core.Install.LineSources.LinkFromClipboard(Clipboard.ContainsText() ? Clipboard.GetText() : null); }
        catch { return null; }
    }

    public static void Set(string text, Action<string>? setOnce = null, int attempts = 3)
    {
        setOnce ??= value => Clipboard.SetDataObject(new DataObject(DataFormats.UnicodeText, value), true, 10, 100);
        for (var attempt = 1; ; attempt++)
        {
            try { setOnce(text); return; }
            catch (ExternalException) when (attempt < attempts) { Thread.Sleep(200); }
            catch (ExternalException) { throw new InvalidOperationException(BusyText); }
        }
    }
}
