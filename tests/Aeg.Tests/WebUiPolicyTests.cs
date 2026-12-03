using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestWebUiPolicy()
    {
        foreach (var url in new[] { "https://aeg-ui.example/index.html", "https://aeg-ui.example/wizard.html#step2" })
            Check("webui policy navigation allow " + url, WebUiPolicy.AllowNavigation(new Uri(url)));
        foreach (var url in new[] { "http://aeg-ui.example/index.html", "https://aeg-ui.example.evil.com/index.html", "https://evil.com/index.html", "https://aeg-ui.example:8443/index.html", "https://user@aeg-ui.example/index.html", "https://aeg-ui.example/index.html?x=1", "https://aeg-ui.example/other.html", "https://aeg-ui.example/Index.html", "https://aeg-ui.example/assets/../index.html", "https://aeg-ui.example/%2e%2e/index.html", "file:///C:/x/index.html" })
            Check("webui policy navigation reject " + url, !WebUiPolicy.AllowNavigation(new Uri(url)));
        foreach (var path in new[] { "/assets/app.js", "/assets/styles/tokens.css", "/vendor/tabler/tabler-icons.min.css", "/vendor/tabler/fonts/tabler-icons.woff2", "/assets/fonts/brand-serif-sc.woff", "/index.html" })
            Check("webui policy request allow " + path, WebUiPolicy.AllowRequest(new Uri(UiProtocol.Origin + path)));
        foreach (var url in new[] { UiProtocol.Origin + "/assets/app.exe", UiProtocol.Origin + "/secret.txt", "https://cdn.jsdelivr.net/x.css", "data:text/html,hi", UiProtocol.Origin + "/assets/..%2fsecret.js", UiProtocol.Origin + @"/assets/a\b.js" })
            Check("webui policy request reject " + url, !WebUiPolicy.AllowRequest(new Uri(url)));

        const string valid = "{\"protocol\":1,\"requestId\":\"req-1\",\"generation\":3,\"kind\":\"getSnapshot\",\"args\":{}}";
        const string fix = "{\"protocol\":1,\"requestId\":\"req-1\",\"generation\":3,\"kind\":\"fixIssue\",\"args\":{\"code\":\"ISSUE_1\"}}";
        Check("webui policy valid snapshot", WebUiPolicy.ParseCommand(valid, UiProtocol.Origin, 3).Ok);
        var fixResult = WebUiPolicy.ParseCommand(fix, UiProtocol.Origin, 3);
        Check("webui policy valid fix", fixResult.Ok && fixResult.Command?.Args["code"] == "ISSUE_1");
        void Reject(string name, string json, string origin, long generation, string reason) =>
            Check("webui policy " + name, WebUiPolicy.ParseCommand(json, origin, generation).ReasonCode == reason);
        Reject("bad origin", valid, "https://evil.com", 3, "bad_origin");
        Reject("origin slash", valid, UiProtocol.Origin + "/", 3, "bad_origin");
        Reject("too large", new string('a', 65537), UiProtocol.Origin, 3, "too_large");
        Reject("bad json", "not json", UiProtocol.Origin, 3, "bad_json");
        Reject("bad protocol", valid.Replace("\"protocol\":1", "\"protocol\":2"), UiProtocol.Origin, 3, "bad_protocol");
        Reject("request id space", valid.Replace("req-1", "req 1"), UiProtocol.Origin, 3, "bad_request_id");
        Reject("request id long", valid.Replace("req-1", new string('a', 65)), UiProtocol.Origin, 3, "bad_request_id");
        Reject("stale generation", valid, UiProtocol.Origin, 4, "stale_generation");
        var staleResult = WebUiPolicy.ParseCommand(valid, UiProtocol.Origin, 4);
        var staleReply = WebUiPolicy.TryBuildStaleReply(valid, staleResult);
        Check("webui policy stale reply generated",
            staleReply is not null && staleReply.Contains("\"ok\":false") && staleReply.Contains("\"req-1\"") && staleReply.Contains("stale_generation"));
        Check("webui policy non-stale failure returns null reply",
            WebUiPolicy.TryBuildStaleReply("not json", WebUiPolicy.ParseCommand("not json", UiProtocol.Origin, 4)) is null
            && WebUiPolicy.TryBuildStaleReply(valid, WebUiPolicy.ParseCommand(valid, UiProtocol.Origin, 3)) is null);
        Reject("unknown kind", valid.Replace("getSnapshot", "deleteEverything"), UiProtocol.Origin, 3, "bad_json");
        Reject("unknown argument", valid.Replace("\"args\":{}", "\"args\":{\"extra\":\"x\"}"), UiProtocol.Origin, 3, "unknown_key");
        Reject("unknown property", valid.Replace("\"args\":{}", "\"args\":{},\"extra\":1"), UiProtocol.Origin, 3, "bad_json");

        const string noArgs = "{\"protocol\":1,\"requestId\":\"req-1\",\"generation\":3,\"kind\":\"getSnapshot\"}";
        var noArgsResult = WebUiPolicy.ParseCommand(noArgs, UiProtocol.Origin, 3);
        Check("webui policy missing args defaults to empty",
            noArgsResult.Ok && noArgsResult.Command is not null
            && noArgsResult.Command.Args is not null && noArgsResult.Command.Args.Count == 0);
    }
}
