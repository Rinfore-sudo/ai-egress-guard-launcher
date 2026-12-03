using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using Aeg.Core.Accounts;

namespace Aeg.Core.Browser;

/// <summary>Loopback-only BiDi transport; browser cookies and HTTP requests stay inside Firefox.</summary>
public sealed class FirefoxKycPage : IKycPage
{
    private readonly ClientWebSocket socket;
    private string context = "";
    private int sequence;
    private readonly Dictionary<string, (int Status, string Mime)> responses = new(StringComparer.Ordinal);
    private FirefoxKycPage(ClientWebSocket socket) => this.socket = socket;
    public static async Task<IKycPage> ConnectAsync(int port, CancellationToken cancellationToken)
    {
        ClientWebSocket socket;
        for (;;)
        {
            cancellationToken.ThrowIfCancellationRequested();
            socket = new ClientWebSocket(); socket.Options.Proxy = null;
            try { await socket.ConnectAsync(new Uri($"ws://127.0.0.1:{port}/session"), cancellationToken); break; }
            catch (WebSocketException) { socket.Dispose(); await Task.Delay(100, cancellationToken); }
        }
        var page = new FirefoxKycPage(socket);
        try
        {
            await page.Call("session.new", new { capabilities = new { } }, cancellationToken);
            var tree = await page.Call("browsingContext.getTree", new { }, cancellationToken);
            page.context = tree.GetProperty("contexts")[0].GetProperty("context").GetString()!;
            await page.Call("session.subscribe", new { events = new[] { "network.responseStarted" }, contexts = new[] { page.context } }, cancellationToken);
            return page;
        }
        catch { socket.Dispose(); throw; }
    }
    public async Task<KycResponse> ReadAsync(Uri url, CancellationToken cancellationToken)
    {
        responses.Clear();
        await Call("browsingContext.navigate", new { context, url = url.AbsoluteUri, wait = "complete" }, cancellationToken);
        var text = await Call("script.evaluate", new { expression = "document.body.innerText", target = new { context }, awaitPromise = false }, cancellationToken);
        if (text.GetProperty("type").GetString() != "success") throw new InvalidDataException("KYC text unavailable");
        if (!responses.TryGetValue(url.AbsoluteUri, out var response)) throw new InvalidDataException("KYC response unavailable");
        return new(response.Status, response.Mime, text.GetProperty("result").GetProperty("value").GetString() ?? "");
    }
    private async Task<JsonElement> Call(string method, object parameters, CancellationToken token)
    {
        var id = ++sequence;
        await socket.SendAsync(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { id, method, @params = parameters })), WebSocketMessageType.Text, true, token);
        for (;;)
        {
            using var message = new MemoryStream();
            WebSocketReceiveResult received;
            do
            {
                var buffer = new byte[16384]; received = await socket.ReceiveAsync(buffer, token);
                if (received.MessageType == WebSocketMessageType.Close) throw new IOException("KYC debug connection closed");
                message.Write(buffer, 0, received.Count);
                if (message.Length > 4 * 1024 * 1024) throw new InvalidDataException("KYC response too large");
            } while (!received.EndOfMessage);
            using var json = JsonDocument.Parse(message.ToArray());
            var root = json.RootElement;
            if (root.TryGetProperty("id", out var responseId) && responseId.GetInt32() == id)
            {
                if (root.TryGetProperty("error", out _)) throw new InvalidDataException("KYC debug command failed");
                return root.GetProperty("result").Clone();
            }
            if (root.TryGetProperty("method", out var name) && name.GetString() == "network.responseStarted")
            {
                var p = root.GetProperty("params");
                if (p.GetProperty("context").GetString() != context) continue;
                var response = p.GetProperty("response");
                responses[response.GetProperty("url").GetString()!] = (response.GetProperty("status").GetInt32(), response.GetProperty("mimeType").GetString() ?? "");
            }
        }
    }
    public ValueTask DisposeAsync() { socket.Abort(); socket.Dispose(); return ValueTask.CompletedTask; }
}
