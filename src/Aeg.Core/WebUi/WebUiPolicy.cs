using System.Text;
using System.Text.RegularExpressions;

namespace Aeg.Core.WebUi;

public sealed record ParseResult(bool Ok, UiCommand? Command, string ReasonCode);

public static class WebUiPolicy
{
    public static readonly IReadOnlySet<string> Pages = new HashSet<string>(StringComparer.Ordinal)
    {
        "/index.html", "/wizard.html"
    };

    public const string ContentSecurityPolicy =
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
        "connect-src 'none'; frame-src 'none'; worker-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none'";

    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
        { ".html", ".js", ".css", ".png", ".svg", ".woff2", ".woff", ".json" };

    private static bool SafeOriginAndPath(Uri uri) =>
        uri is not null && uri.IsAbsoluteUri && uri.Scheme == "https"
        && string.Equals(uri.Host, UiProtocol.Host, StringComparison.Ordinal)
        && uri.IsDefaultPort && uri.UserInfo.Length == 0
        && !uri.OriginalString.Contains('\\')
        && !uri.OriginalString.Contains("%2e", StringComparison.OrdinalIgnoreCase)
        && !uri.OriginalString.Contains("%5c", StringComparison.OrdinalIgnoreCase)
        && !uri.OriginalString.Contains("..", StringComparison.Ordinal);

    public static bool AllowNavigation(Uri uri) => SafeOriginAndPath(uri)
        && Pages.Contains(uri.AbsolutePath) && uri.Query.Length == 0;

    public static bool AllowRequest(Uri uri) => SafeOriginAndPath(uri)
        && (Pages.Contains(uri.AbsolutePath)
            || ((uri.AbsolutePath.StartsWith("/assets/", StringComparison.Ordinal)
                 || uri.AbsolutePath.StartsWith("/vendor/", StringComparison.Ordinal))
                && Extensions.Contains(Path.GetExtension(uri.AbsolutePath))));

    /// <summary>
    /// W43 E6. The WebView2 loader reads overrides from the environment of the process that creates it:
    /// WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS can switch on remote debugging, WEBVIEW2_BROWSER_EXECUTABLE_FOLDER
    /// swaps the browser binaries, WEBVIEW2_USER_DATA_FOLDER moves the profile. None of them is ours.
    /// </summary>
    public static bool IsWebView2Override(string? name) => name is not null
        && (name.StartsWith("WEBVIEW2_", StringComparison.OrdinalIgnoreCase) || name.StartsWith("COREWEBVIEW2_", StringComparison.OrdinalIgnoreCase));

    /// <summary>Removes those variables from this process; call before creating a WebView2 environment. Returns the names removed.</summary>
    public static IReadOnlyList<string> ClearWebView2Overrides()
    {
        var cleared = new List<string>();
        try
        {
            foreach (var key in Environment.GetEnvironmentVariables().Keys.Cast<object>().Select(k => k?.ToString()).ToArray())
            {
                if (!IsWebView2Override(key)) continue;
                Environment.SetEnvironmentVariable(key!, null);
                cleared.Add(key!);
            }
        }
        catch { }
        return cleared;
    }

    public static ParseResult ParseCommand(string json, string sourceOrigin, long currentGeneration)
    {
        try
        {
            if (!string.Equals(sourceOrigin, UiProtocol.Origin, StringComparison.Ordinal)) return new(false, null, "bad_origin");
            if (json is null || Encoding.UTF8.GetByteCount(json) > UiProtocol.MaxMessageBytes) return new(false, null, "too_large");
            if (!UiJson.TryDeserialize<UiCommand>(json, out var cmd) || cmd is null) return new(false, null, "bad_json");
            if (cmd.Protocol != UiProtocol.Version) return new(false, null, "bad_protocol");
            if (cmd.RequestId is null || !Regex.IsMatch(cmd.RequestId, @"\A[A-Za-z0-9-]{1,64}\z", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100))) return new(false, null, "bad_request_id");
            if (!Enum.IsDefined(cmd.Kind)) return new(false, null, "bad_kind");
            // W54 P0-4: ConfirmReply 靠 48 位一次性随机 id 绑定待决弹窗；弹窗等待期间后台 10 秒心跳/日志推送会递增 generation，
            // 若此处按 stale_generation 拦截会导致弹窗已关但后端阻塞 10 分钟、全界面按钮置灰。
            if (cmd.Kind != UiCommandKind.ConfirmReply && cmd.Generation != currentGeneration) return new(false, null, "stale_generation");
            if (!CommandSchema.ValidateArgs(cmd.Kind, cmd.Args ?? new Dictionary<string, string>(), out var reason)) return new(false, null, reason);
            return new(true, cmd.Args is null ? cmd with { Args = new Dictionary<string, string>() } : cmd, "");
        }
        catch { return new(false, null, "internal_error"); }
    }

    /// <summary>当命令因代际过期被拒绝时，构造标准失败回执以复位前端等待状态并提示重试。</summary>
    public static string? TryBuildStaleReply(string json, ParseResult result)
    {
        if (result.Ok || result.ReasonCode != "stale_generation") return null;
        if (!UiJson.TryDeserialize<UiCommand>(json, out var cmd) || cmd is null || string.IsNullOrWhiteSpace(cmd.RequestId))
            return null;
        return WizardMessages.Reply(new UiReply(cmd.RequestId, false, "stale_generation", "界面已更新，请重试"));
    }

    /// <summary>
    /// W54 P1-9：对已通过来源/协议/请求 ID 校验、但因代际过期或参数校验失败被拒绝的命令返回标准失败回执，
    /// 避免前端等待锁永远不释放导致按钮卡死。
    /// </summary>
    public static string? TryBuildRejectReply(string json, ParseResult result)
    {
        if (result.Ok) return null;
        if (result.ReasonCode == "stale_generation") return TryBuildStaleReply(json, result);
        if (result.ReasonCode is "bad_origin" or "too_large" or "bad_json" or "bad_protocol" or "bad_request_id")
            return null;
        if (!UiJson.TryDeserialize<UiCommand>(json, out var cmd) || cmd is null || string.IsNullOrWhiteSpace(cmd.RequestId))
            return null;
        var message = result.ReasonCode switch
        {
            "bad_format" or "too_long" or "missing_key" or "unknown_key" => "操作参数格式不被支持，请检查后重试",
            "bad_kind" => "不支持这个操作",
            _ => "操作未能执行，请重试"
        };
        return WizardMessages.Reply(new UiReply(cmd.RequestId, false, result.ReasonCode, message));
    }
}
