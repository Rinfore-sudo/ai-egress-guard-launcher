using Aeg.Core.WebUi;

namespace Aeg.Core.Accounts;

/// <summary>Owns one check. Cancellation completes only after the process and temporary files are gone.</summary>
public sealed class KycSession(KycChecker checker, Func<KycRequest> request, Func<string?> unavailable, Action changed,
    Action<KycRequest, KycResult>? observed = null)
{
    public static string? PrivacyReason(bool? privateMode) => (privateMode ?? true) ? "隐私模式下不保存登录，无法自动检查" : null;
    private readonly object gate = new();
    private CancellationTokenSource? cancellation;
    private Task? running;
    private KycRequest? lastRequest;
    private KycResult? result;
    private DateTimeOffset? lastStarted;
    private string? Reason()
    {
        var reason = unavailable();
        if (reason is not null) return reason;
        var remaining = lastStarted is { } started ? 60 - (DateTimeOffset.UtcNow - started).TotalSeconds : 0;
        return remaining > 0 ? $"冷却中，请 {(int)Math.Ceiling(remaining)} 秒后再试" : null;
    }
    public MainKyc View()
    {
        lock (gate)
        {
            var reason = Reason();
            var current = request();
            if (lastRequest != current) { lastRequest = current; result = checker.Load(current); }
            return new(reason is null, reason, running is not null, ToView(result));
        }
    }
    public static MainKycResult? ToView(KycResult? result) => result is null ? null : new(result.Status, result.Label,
        result.Detail, result.CheckedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm"), result.AccountChanged);
    public async Task<bool> CheckAsync()
    {
        TaskCompletionSource completion;
        KycRequest current;
        CancellationTokenSource source;
        lock (gate)
        {
            if (running is not null || Reason() is not null) return false;
            lastStarted = DateTimeOffset.UtcNow;
            current = request(); lastRequest = current;
            source = cancellation = new CancellationTokenSource();
            completion = new(TaskCreationOptions.RunContinuationsAsynchronously); running = completion.Task;
        }
        changed();
        try
        {
            var value = await Task.Run(() => checker.CheckAsync(current, source.Token)).ConfigureAwait(false);
            if (value.IdentityObserved) observed?.Invoke(current, value);
            lock (gate) result = value;
            return true;
        }
        finally
        {
            lock (gate) { running = null; cancellation = null; source.Dispose(); }
            completion.SetResult(); changed();
        }
    }
    public void Cancel() { lock (gate) cancellation?.Cancel(); }
    public Task CancelAndWaitAsync()
    {
        lock (gate) { cancellation?.Cancel(); return running ?? Task.CompletedTask; }
    }
}
