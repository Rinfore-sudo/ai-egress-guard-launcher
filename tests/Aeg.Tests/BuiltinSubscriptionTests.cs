using System.Net;
using System.Text;
using System.Text.Json;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class SubscriptionHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        internal bool Disposed;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) => send(request, token);
        protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
    }

    private static void TestBuiltinSubscription() => TestBuiltinSubscriptionAsync().GetAwaiter().GetResult();

    private static async Task TestBuiltinSubscriptionAsync()
    {
        var source = new Uri("https://example.invalid/subscription");
        HttpResponseMessage Body(byte[] bytes) => new(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };
        HttpResponseMessage Redirect(string target)
        {
            var response = new HttpResponseMessage(HttpStatusCode.Redirect);
            response.Headers.Location = new Uri(target, UriKind.RelativeOrAbsolute);
            return response;
        }
        async Task<bool> Fails(SubscriptionDownloader downloader, Uri? uri = null)
        {
            try { await downloader.DownloadBodyAsync(uri ?? source, default); return false; }
            catch (SubscriptionDownloadException ex)
            {
                return ex.InnerException == null && !ex.ToString().Contains(source.Host)
                    && !JsonSerializer.Serialize(new { ex.Message }).Contains(source.Host);
            }
        }

        var routes = new List<SubscriptionRoute>();
        var handlers = new List<SubscriptionHandler>();
        var userAgent = false;
        var downloader = new SubscriptionDownloader(() => true, route =>
        {
            routes.Add(route);
            var handler = new SubscriptionHandler((request, _) =>
            {
                userAgent = request.Headers.UserAgent.ToString().Contains("clash");
                return route == SubscriptionRoute.BuiltinTools ? Task.FromResult(Body(Encoding.UTF8.GetBytes("fixture")))
                    : Task.FromException<HttpResponseMessage>(new HttpRequestException(source.AbsoluteUri));
            });
            handlers.Add(handler);
            return handler;
        });
        Check("subscription routes ordered", Encoding.UTF8.GetString(await downloader.DownloadBodyAsync(source, default)) == "fixture"
            && routes.SequenceEqual(new[] { SubscriptionRoute.Direct, SubscriptionRoute.SystemProxy, SubscriptionRoute.BuiltinTools }));
        Check("subscription clash user agent and disposal", userAgent && handlers.All(h => h.Disposed));

        foreach (var trusted in new[] { false, true })
        {
            routes.Clear();
            downloader = new SubscriptionDownloader(() => trusted, route =>
            {
                routes.Add(route);
                return new SubscriptionHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadGateway)));
            });
            Check("subscription sanitized failure and trusted gating " + trusted, await Fails(downloader) && routes.Count == (trusted ? 3 : 2));
        }
        routes.Clear();
        downloader = new SubscriptionDownloader(() => false, route =>
        {
            routes.Add(route);
            return new SubscriptionHandler((_, _) => Task.FromResult(Body([1, 2, 3])));
        });
        Check("subscription success stops fallback", (await downloader.DownloadBodyAsync(source, default)).SequenceEqual(new byte[] { 1, 2, 3 }) && routes.Count == 1);
        foreach (var scheme in new[] { "file:///fixture", "ftp://example.invalid/fixture", "relative" })
            Check("subscription invalid scheme", await Fails(downloader, new Uri(scheme, UriKind.RelativeOrAbsolute)) && routes.Count == 1);

        var requests = 0;
        downloader = new SubscriptionDownloader(() => false, _ => new SubscriptionHandler((request, _) =>
        {
            requests++;
            return Task.FromResult(request.RequestUri!.AbsolutePath == "/next" ? Body([9]) : Redirect("/next"));
        }));
        Check("subscription relative redirect", (await downloader.DownloadBodyAsync(source, default))[0] == 9 && requests == 2);
        foreach (var target in new[] { "file:///fixture", "ftp://example.invalid/fixture", "/loop" })
        {
            requests = 0;
            downloader = new SubscriptionDownloader(() => false, _ => new SubscriptionHandler((_, _) =>
            {
                requests++;
                return Task.FromResult(Redirect(target));
            }));
            Check("subscription redirect validation and bound", await Fails(downloader) && requests == (target == "/loop" ? 12 : 2));
        }
        requests = 0;
        downloader = new SubscriptionDownloader(() => false, _ => new SubscriptionHandler((_, _) =>
            Task.FromResult(++requests <= 5 ? Redirect("/next") : Body([7]))));
        Check("subscription permits five redirects", (await downloader.DownloadBodyAsync(source, default))[0] == 7 && requests == 6);

        foreach (var size in new[] { SubscriptionDownloader.MaxBytes, SubscriptionDownloader.MaxBytes + 1 })
        {
            downloader = new SubscriptionDownloader(() => false, _ => new SubscriptionHandler((_, _) => Task.FromResult(Body(new byte[size]))));
            Check("subscription declared byte bound " + (size == SubscriptionDownloader.MaxBytes), size == SubscriptionDownloader.MaxBytes
                ? (await downloader.DownloadBodyAsync(source, default)).Length == size : await Fails(downloader));
        }
        downloader = new SubscriptionDownloader(() => false, _ => new SubscriptionHandler((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new SubscriptionLargeStream()) })));
        Check("subscription unknown length byte bound", await Fails(downloader));

        routes.Clear();
        downloader = new SubscriptionDownloader(() => true, route =>
        {
            routes.Add(route);
            return new SubscriptionHandler(async (_, token) => { await Task.Delay(Timeout.Infinite, token); return Body([]); });
        }, TimeSpan.FromMilliseconds(20));
        Check("subscription route timeouts advance fallback", await Fails(downloader) && routes.Count == 3);
        routes.Clear();
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        var cancelled = false;
        try { await downloader.DownloadBodyAsync(source, cancel.Token); }
        catch (OperationCanceledException) { cancelled = true; }
        Check("subscription pre cancellation skips all routes", cancelled && routes.Count == 0);
        using var activeCancel = new CancellationTokenSource();
        downloader = new SubscriptionDownloader(() => true, route =>
        {
            routes.Add(route);
            return new SubscriptionHandler(async (_, token) =>
            {
                activeCancel.Cancel();
                await Task.Delay(Timeout.Infinite, token);
                return Body([]);
            });
        });
        cancelled = false;
        try { await downloader.DownloadBodyAsync(source, activeCancel.Token); }
        catch (OperationCanceledException ex) { cancelled = ex.InnerException == null && ex.CancellationToken == activeCancel.Token; }
        Check("subscription active cancellation skips fallback", cancelled && routes.Count == 1);
    }

    private sealed class SubscriptionLargeStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) { Array.Clear(buffer, offset, count); return count; }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        { token.ThrowIfCancellationRequested(); buffer.Span.Clear(); return ValueTask.FromResult(buffer.Length); }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
