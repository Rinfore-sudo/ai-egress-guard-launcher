using System.Text.Json;

namespace Aeg.Core.WebUi;

public static class MainMessages
{
    public static string Main(long generation, object view) =>
        JsonSerializer.Serialize(new { type = "main", generation, view }, UiJson.Options);

    public static string Usage(object usage) =>
        JsonSerializer.Serialize(new { type = "usage", usage }, UiJson.Options);

    // 独立回执只送给请求正文的页面；不要把会话放进周期快照。
    public static string CodeSessions(string requestId, object view) =>
        UiJson.Serialize(new { type = "codeSessions", requestId, view });

    public static string CodeTranscript(string requestId, object view) =>
        UiJson.Serialize(new { type = "codeTranscript", requestId, view });

    public static string CodeConfig(string requestId, object view) =>
        UiJson.Serialize(new { type = "codeConfig", requestId, view });

    public static string CodeEnvironment(string requestId, object view) =>
        UiJson.Serialize(new { type = "codeEnvironment", requestId, view });

    public static string HostHygiene(string requestId, object view) =>
        UiJson.Serialize(new { type = "hostHygiene", requestId, view });
}
