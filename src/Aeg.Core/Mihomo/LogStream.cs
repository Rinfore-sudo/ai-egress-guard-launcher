using System.IO.Pipes;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Aeg.Core.Mihomo;

public sealed record LogConnection(int SourcePort, string? ProcessName, string Host, int Port, string Proxy);

public static class LogStream
{
    private static readonly Regex Entry = new(@"\[(?:TCP|UDP)\]\s+\S+:(?<source>\d+)(?:\((?<process>[^)]+)\))?\s+-->\s+(?<target>\[[^\]]+\]|[^\s:]+):(?<port>\d+)\s+.*?\busing\s+(?<proxy>.+?)\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    public static LogConnection? ParseLogLine(string payload)
    {
        try
        {
            using var json = JsonDocument.Parse(payload);
            if (!json.RootElement.TryGetProperty("payload", out var value) || value.ValueKind != JsonValueKind.String) return null;
            var match = Entry.Match(value.GetString() ?? "");
            if (!match.Success || !int.TryParse(match.Groups["source"].Value, out var source) || !int.TryParse(match.Groups["port"].Value, out var port)) return null;
            return new(source, match.Groups["process"].Success ? match.Groups["process"].Value : null,
                match.Groups["target"].Value.Trim('[', ']'), port, match.Groups["proxy"].Value);
        }
        catch (JsonException) { return null; }
    }

    public static async Task Read(GuardConfig config, Action<LogConnection> onLine, Action<bool> connected, CancellationToken token)
    {
        using var handler = new SocketsHttpHandler { UseProxy = false };
        Uri baseUri;
        if (config.Clash.Mode == "builtin" || !string.IsNullOrWhiteSpace(config.Mihomo.ControllerPipe))
        {
            baseUri = new Uri("http://localhost/");
            Win.PipeIdentity.VergeCoreDirectories? vergeDirs = null;
            handler.ConnectCallback = async (_, ct) =>
            {
                var identity = config.Clash.Mode == "builtin" ? Clash.CoreHost.ReadIdentity(config)
                    ?? throw new InvalidOperationException("内核身份未通过校验") : null;
                if (identity is null)
                {
                    // Verge mode (W43 B5): the request with the secret is written only after this returns.
                    if (vergeDirs is not { Install: not null, Service: not null }) vergeDirs = Win.PipeIdentity.VergeCoreDirectoriesFor(config.Clash.VergeExe);
                    var dirs = vergeDirs;
                    return (await PipeTransport.ConnectCheckedAsync(PipeDiscovery.Candidates(config.Mihomo.ControllerPipe!),
                        p => Win.PipeIdentity.CheckVergeCore(p, dirs), 5000, ct).ConfigureAwait(false)).Pipe;
                }
                var pipe = new NamedPipeClientStream(".", "aeg-mihomo", PipeDirection.InOut, PipeOptions.Asynchronous);
                try
                {
                    await pipe.ConnectAsync(5000, ct).ConfigureAwait(false);
                    if (identity is not null && !Win.PipeIdentity.Verify(pipe, identity)) throw new InvalidOperationException("内核管道身份不匹配");
                    return pipe;
                }
                catch { pipe.Dispose(); throw; }
            };
        }
        else
        {
            baseUri = new Uri(config.Mihomo.ControllerUrl ?? throw new InvalidOperationException("no controller"));
            if (!baseUri.IsLoopback) throw new InvalidOperationException("controller must be loopback");
        }
        using var client = new HttpClient(handler) { BaseAddress = baseUri, Timeout = Timeout.InfiniteTimeSpan };
        var secret = config.Clash.Mode == "builtin" ? null : config.ResolveSecret();
        if (!string.IsNullOrEmpty(secret)) client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        using var response = await client.GetAsync("/logs?level=info", HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        connected(true);
        try
        {
            await using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
            using var reader = new StreamReader(stream, System.Text.Encoding.UTF8);
            while (await reader.ReadLineAsync(token).ConfigureAwait(false) is { } line)
                if (ParseLogLine(line) is { } parsed) onLine(parsed);
        }
        finally { connected(false); }
    }
}
