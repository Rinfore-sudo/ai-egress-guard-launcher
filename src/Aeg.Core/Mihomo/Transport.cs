using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace Aeg.Core.Mihomo;

public sealed record MihomoResponse(int StatusCode, string Body, IReadOnlyDictionary<string, string> Headers)
{
    public bool IsSuccess => StatusCode is >= 200 and < 300;
}

public interface IMihomoTransport : IDisposable
{
    /// <summary>Secret-free description used in audit output, e.g. "pipe:verge-mihomo".</summary>
    string Description { get; }
    MihomoResponse Send(string method, string path, string? jsonBody = null);
    /// <summary>支持为耗时请求（如 Mihomo 延迟测速）覆写读超时；默认退回 Send。</summary>
    MihomoResponse Send(string method, string path, string? jsonBody, TimeSpan? readTimeoutOverride)
        => Send(method, path, jsonBody);
}

/// <summary>
/// Talks HTTP over Mihomo's external-controller-pipe. Clash Verge Rev disables the HTTP controller
/// by default, so this is the normal path and must not be replaced by opening the HTTP port.
/// </summary>
public sealed class PipeTransport : IMihomoTransport
{
    private string _pipeName;
    private readonly string? _secret;
    private readonly TimeSpan _readTimeout;
    private readonly int? _expectedServerPid;
    private readonly int _connectTimeoutMs;
    private readonly CancellationToken _cancellationToken;
    private readonly Aeg.Core.Clash.CoreIdentity? _identity;
    // Verge mode (W43 B5): the names to try, and the check the server must pass before anything is sent.
    private readonly Func<IReadOnlyList<string>>? _candidates;
    private readonly Func<NamedPipeClientStream, string?>? _serverCheck;

    public PipeTransport(string pipeName, string? secret, TimeSpan? readTimeout = null, int? expectedServerPid = null, int connectTimeoutMs = 5000,
        CancellationToken cancellationToken = default, Aeg.Core.Clash.CoreIdentity? identity = null)
    {
        _pipeName = pipeName;
        _secret = secret;
        _readTimeout = readTimeout ?? TimeSpan.FromSeconds(15);
        _expectedServerPid = expectedServerPid;
        _connectTimeoutMs = connectTimeoutMs;
        _cancellationToken = cancellationToken;
        _identity = identity;
    }

    /// <summary>
    /// A transport that only talks to a pipe whose server passes <paramref name="serverCheck"/>
    /// (null = accepted, otherwise the reason). Each name is connected and checked in turn; the
    /// request, and with it the secret, is written only after a check has passed.
    /// </summary>
    internal PipeTransport(string displayName, Func<IReadOnlyList<string>> candidates, Func<NamedPipeClientStream, string?> serverCheck, string? secret,
        TimeSpan? readTimeout = null, int connectTimeoutMs = 5000)
        : this(displayName, secret, readTimeout, null, connectTimeoutMs)
    {
        _candidates = candidates;
        _serverCheck = serverCheck;
    }

    /// <summary>Verge's controller pipe, accepted only when its server is Verge's own core.</summary>
    public static PipeTransport ForVerge(string configuredName, string? secret, string? vergeExe)
    {
        Win.PipeIdentity.VergeCoreDirectories? dirs = null;
        return new PipeTransport(configuredName, () => PipeDiscovery.Candidates(configuredName), pipe =>
        {
            if (dirs is not { Install: not null, Service: not null }) dirs = Win.PipeIdentity.VergeCoreDirectoriesFor(vergeExe);
            return Win.PipeIdentity.CheckVergeCore(pipe, dirs);
        }, secret);
    }

    public string Description => $"pipe:{_pipeName}";

    /// <summary>
    /// Connects to the first candidate whose server passes the check. A pipe that fails it is closed
    /// without a byte written; when none passes, the controller counts as unavailable.
    /// </summary>
    internal static async Task<(NamedPipeClientStream Pipe, string Name)> ConnectCheckedAsync(IReadOnlyList<string> names,
        Func<NamedPipeClientStream, string?> serverCheck, int connectTimeoutMs, CancellationToken token)
    {
        string? refused = null;
        Exception? connectError = null;
        foreach (var name in names)
        {
            var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            try
            {
                await pipe.ConnectAsync(connectTimeoutMs, token).ConfigureAwait(false);
                string? reason;
                try { reason = serverCheck(pipe); } catch (Exception ex) { reason = "核对控制器失败: " + ex.GetType().Name; }
                if (reason is null) return (pipe, name);
                refused = reason;
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { pipe.Dispose(); throw; }
            catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException) { connectError = ex; }
            pipe.Dispose();
        }
        if (refused is not null) throw new InvalidOperationException("控制器不可用：" + refused);
        throw connectError ?? new TimeoutException("找不到控制器管道");
    }

    public MihomoResponse Send(string method, string path, string? jsonBody = null)
        => Send(method, path, jsonBody, null);

    public MihomoResponse Send(string method, string path, string? jsonBody, TimeSpan? readTimeoutOverride)
    {
        NamedPipeClientStream connected;
        if (_serverCheck is not null)
        {
            var names = _candidates!();
            (connected, _pipeName) = ConnectCheckedAsync(names, _serverCheck, _connectTimeoutMs, _cancellationToken).GetAwaiter().GetResult();
        }
        else
        {
            connected = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            try { connected.ConnectAsync(_connectTimeoutMs, _cancellationToken).GetAwaiter().GetResult(); }
            catch { connected.Dispose(); throw; }
        }
        using var pipe = connected;
        if (_identity is not null && !Win.PipeIdentity.Verify(pipe, _identity))
            throw new InvalidOperationException("内核管道身份不匹配");
        if (_expectedServerPid is int expected && (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid) || pid != expected))
            throw new InvalidOperationException("测试内核管道服务端进程不匹配");
        pipe.ReadMode = PipeTransmissionMode.Byte;

        var bodyBytes = jsonBody is null ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(jsonBody);
        var sb = new StringBuilder();
        sb.Append($"{method} {path} HTTP/1.1\r\n");
        sb.Append("Host: localhost\r\n");
        sb.Append("Accept: application/json\r\n");
        sb.Append("Connection: close\r\n");
        if (!string.IsNullOrEmpty(_secret)) sb.Append($"Authorization: Bearer {_secret}\r\n");
        if (bodyBytes.Length > 0)
        {
            sb.Append("Content-Type: application/json\r\n");
            sb.Append($"Content-Length: {bodyBytes.Length}\r\n");
        }
        sb.Append("\r\n");

        var headBytes = Encoding.ASCII.GetBytes(sb.ToString());
        pipe.Write(headBytes, 0, headBytes.Length);
        if (bodyBytes.Length > 0) pipe.Write(bodyBytes, 0, bodyBytes.Length);
        pipe.Flush();

        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cancellationToken);
        timeout.CancelAfter(readTimeoutOverride ?? _readTimeout);
        try
        {
            while ((read = pipe.ReadAsync(chunk.AsMemory(), timeout.Token).AsTask().GetAwaiter().GetResult()) > 0)
                buffer.Write(chunk, 0, read);
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested) { throw new TimeoutException("Controller pipe read timed out"); }

        return ParseResponse(buffer.ToArray());
    }

    internal static MihomoResponse ParseResponse(byte[] raw)
    {
        // Chunk sizes are byte counts. Decoding the whole response to a string first and then
        // slicing by characters corrupts any non-ASCII payload (node names, rule remarks), so
        // framing is parsed on the byte array and only each chunk's payload is decoded.
        var split = IndexOf(raw, "\r\n\r\n"u8.ToArray());
        if (split < 0)
            return new MihomoResponse(0, Encoding.UTF8.GetString(raw), new Dictionary<string, string>());

        var headText = Encoding.ASCII.GetString(raw, 0, split);
        var headLines = headText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        var statusParts = headLines[0].Split(' ');
        var status = statusParts.Length > 1 && int.TryParse(statusParts[1], out var code) ? code : 0;

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in headLines.Skip(1))
        {
            var idx = line.IndexOf(':');
            if (idx > 0) headers[line[..idx].Trim()] = line[(idx + 1)..].Trim();
        }

        var bodyStart = split + 4;
        var isChunked = headers.TryGetValue("Transfer-Encoding", out var te)
                        && te.Contains("chunked", StringComparison.OrdinalIgnoreCase);

        var bodyBytes = isChunked
            ? DecodeChunkedBytes(raw, bodyStart)
            : raw[bodyStart..];

        return new MihomoResponse(status, Encoding.UTF8.GetString(bodyBytes), headers);
    }

    private static byte[] DecodeChunkedBytes(byte[] raw, int start)
    {
        using var output = new MemoryStream();
        var pos = start;

        while (pos < raw.Length)
        {
            // Chunk header line: hex size, optional ";ext", terminated by CRLF.
            var lineEnd = IndexOf(raw, "\r\n"u8.ToArray(), pos);
            if (lineEnd < 0) break;

            var sizeText = Encoding.ASCII.GetString(raw, pos, lineEnd - pos).Split(';')[0].Trim();
            if (sizeText.Length == 0) break;
            if (!int.TryParse(sizeText, System.Globalization.NumberStyles.HexNumber, null, out var size) || size == 0)
                break;

            var dataStart = lineEnd + 2;
            if (dataStart + size > raw.Length) break;
            output.Write(raw, dataStart, size);

            // Skip the chunk's trailing CRLF.
            pos = dataStart + size;
            if (pos + 1 < raw.Length && raw[pos] == (byte)'\r' && raw[pos + 1] == (byte)'\n') pos += 2;
        }

        return output.ToArray();
    }

    private static int IndexOf(byte[] haystack, byte[] needle, int start = 0)
    {
        if (needle.Length == 0) return -1;
        for (var i = start; i <= haystack.Length - needle.Length; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j]) { match = false; break; }
            }
            if (match) return i;
        }
        return -1;
    }

    public void Dispose() { }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint pid);
}

public sealed class HttpTransport : IMihomoTransport
{
    private readonly HttpClient _http;
    private readonly string _baseUrl;

    public HttpTransport(string baseUrl, string? secret)
    {
        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri) || !uri.IsLoopback)
            throw new ArgumentException("controllerUrl must be a loopback http(s) URL");

        _baseUrl = baseUrl.TrimEnd('/');
        _http = new HttpClient { BaseAddress = new Uri(_baseUrl), Timeout = TimeSpan.FromSeconds(10) };
        if (!string.IsNullOrEmpty(secret))
            _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);
    }

    public string Description => $"http:{_baseUrl}";

    public MihomoResponse Send(string method, string path, string? jsonBody = null)
        => Send(method, path, jsonBody, null);

    public MihomoResponse Send(string method, string path, string? jsonBody, TimeSpan? readTimeoutOverride)
    {
        using var req = new HttpRequestMessage(new HttpMethod(method), path);
        if (jsonBody is not null) req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        using var cts = readTimeoutOverride.HasValue ? new CancellationTokenSource(readTimeoutOverride.Value) : null;
        using var resp = cts is null ? _http.Send(req) : _http.Send(req, cts.Token);
        var body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        var headers = resp.Headers
            .Concat(resp.Content.Headers)
            .ToDictionary(h => h.Key, h => string.Join(", ", h.Value), StringComparer.OrdinalIgnoreCase);
        return new MihomoResponse((int)resp.StatusCode, body, headers);
    }

    public void Dispose() => _http.Dispose();
}

public static class TransportFactory
{
    /// <summary>
    /// The only way to a controller with the secret. Verge's pipe is used only after its server has
    /// been checked to be Verge's core (W43 B5); the builtin core's pipe after its recorded identity.
    /// </summary>
    public static IMihomoTransport Create(GuardConfig config)
    {
        if (config.Clash.Mode != "builtin")
        {
            var section = config.Mihomo;
            if (!string.IsNullOrWhiteSpace(section.ControllerPipe))
                return PipeTransport.ForVerge(section.ControllerPipe!, config.ResolveSecret(), config.Clash.VergeExe);
            if (!string.IsNullOrWhiteSpace(section.ControllerUrl))
                return new HttpTransport(section.ControllerUrl!, config.ResolveSecret());
            throw new InvalidOperationException("no controller transport configured");
        }
        var identity = Clash.CoreHost.ReadIdentity(config) ?? throw new InvalidOperationException("内核身份未通过校验");
        return new PipeTransport(identity.PipeName, config.ResolveSecret(), TimeSpan.FromSeconds(2), connectTimeoutMs: 1000, identity: identity);
    }
}

/// <summary>
/// Clash Verge does not honour the literal pipe name in its template: it rewrites the runtime
/// controller pipe to "verge-mihomo-&lt;mode&gt;-&lt;hash&gt;". The hash is a Verge implementation
/// detail, so we resolve the configured name to the actual pipe by exact-then-prefix match.
/// </summary>
public static class PipeDiscovery
{
    public static string Resolve(string configuredName)
    {
        return Match(configuredName, ListPipes()) ?? configuredName;
    }

    public static string? Match(string configuredName, IEnumerable<string> pipes) => MatchAll(configuredName, pipes).FirstOrDefault();

    /// <summary>Every matching pipe, exact names first, then prefix matches in listing order.</summary>
    public static IReadOnlyList<string> MatchAll(string configuredName, IEnumerable<string> pipes)
    {
        var names = pipes.ToArray();
        return names.Where(p => p.Equals(configuredName, StringComparison.OrdinalIgnoreCase))
            .Concat(names.Where(p => p.StartsWith(configuredName + "-", StringComparison.OrdinalIgnoreCase)))
            .ToList();
    }

    /// <summary>
    /// Names to try for a configured pipe. Anyone can create a pipe whose name matches, so the
    /// caller checks each server; with no match the configured name itself (connecting then times out).
    /// </summary>
    public static IReadOnlyList<string> Candidates(string configuredName)
    {
        var all = MatchAll(configuredName, ListPipes());
        return all.Count > 0 ? all : new[] { configuredName };
    }

    private static List<string> ListPipes()
    {
        try { return Directory.GetFiles(@"\\.\pipe\").Select(p => p[(p.LastIndexOf('\\') + 1)..]).ToList(); }
        catch { /* Older Windows environments may require the shell fallback. */ }
        try
        {
            var result = Win.ShellRunner.RunPowerShell(ListScript, null, 15000);
            if (!result.Ok) return new List<string>();
            return result.StdOut
                .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim())
                .Where(s => s.Length > 0)
                .ToList();
        }
        catch { return new List<string>(); }
    }

    private const string ListScript = """
$ErrorActionPreference = 'SilentlyContinue'
Get-ChildItem '\\.\pipe\' | ForEach-Object { $_.Name }
""";
}
