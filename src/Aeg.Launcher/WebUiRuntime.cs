using Microsoft.Web.WebView2.Core;

namespace Aeg.Launcher;

internal sealed record RuntimeCheck(bool Available, string? Version, string Reason);

internal static class WebUiRuntime
{
    internal const string MinimumVersion = "120.0.0.0";
    internal static RuntimeCheck Check()
    {
        try
        {
            var version = CoreWebView2Environment.GetAvailableBrowserVersionString();
            if (version is null) return new(false, null, "这台电脑缺少显示界面用的组件（Microsoft Edge WebView2）");
            return CoreWebView2Environment.CompareBrowserVersions(version, MinimumVersion) < 0
                ? new(false, version, "显示界面用的组件版本太旧，需要更新")
                : new(true, version, "");
        }
        catch { return new(false, null, "这台电脑缺少显示界面用的组件（Microsoft Edge WebView2）"); }
    }
}
