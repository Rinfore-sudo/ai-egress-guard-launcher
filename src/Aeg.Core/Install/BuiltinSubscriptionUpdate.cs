using Aeg.Core.Clash;

namespace Aeg.Core.Install;

public static class BuiltinSubscriptionUpdate
{
    public static Task<HostResult> RunAsync(GuardConfig config, CancellationToken token) => RunAsync(config,
        ct => BuiltinSubscription.StageAsync(BuiltinSubscription.ReadSavedUri(AuditLog.UserDataDir()), config, ct),
        download => new BuiltinTransaction().Apply(config, download, null, false), token);

    /// <summary>W47: lines read from another program's file, through the same staged transaction and pinned-line check.</summary>
    public static Task<HostResult> RunSnapshotAsync(GuardConfig config, VergeSnapshot snapshot, CancellationToken token) => RunAsync(config,
        ct => Task.FromResult(BuiltinSubscription.StageSnapshot(config, snapshot, ct)),
        download => new BuiltinTransaction().Apply(config, download, null, false), token);

    /// <summary>W47: a newly pasted link (downloaded at once; it becomes the saved subscription address).</summary>
    public static Task<HostResult> RunLinkAsync(GuardConfig config, Uri link, CancellationToken token) => RunAsync(config,
        ct => BuiltinSubscription.StageAsync(link, config, ct),
        download => new BuiltinTransaction().Apply(config, download, null, false), token);

    internal static async Task<HostResult> RunAsync(GuardConfig config, Func<CancellationToken, Task<SubscriptionDownload>> stage,
        Func<SubscriptionDownload, HostResult> apply, CancellationToken token)
    {
        if (config.Clash.Mode != "builtin") return HostResult.Failure("mode");
        SubscriptionDownload? download = null;
        try
        {
            // Stage captures the generation before downloading. Apply rechecks it under ChangeLock.
            download = await stage(token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            var missing = !download.Nodes.Names.Contains(config.Mihomo.PinnedEgress, StringComparer.Ordinal);
            var result = apply(download);
            return result.Ok && missing ? new(true, "pinned-missing", "订阅已更新，固定出口保持拒绝；请重新选择已授权节点") : result;
        }
        catch (OperationCanceledException) { return HostResult.Failure("cancelled-or-timeout"); }
        // W46: the same plain reasons as the first import (refused / web page / not Clash / empty).
        // These messages never contain the address or the response.
        catch (SubscriptionDownloadException ex) when (ex.Rejected) { return new(false, "subscription-rejected", ex.Message); }
        catch (SubscriptionEmptyException ex) { return new(false, "subscription-empty", ex.Message); }
        catch (InvalidDataException ex) when (ex.Message is SubscriptionContent.WebPageText or SubscriptionContent.NotClashText
            || ex.Message.StartsWith("订阅格式无效", StringComparison.Ordinal)) { return new(false, "subscription-format", ex.Message); }
        catch { return HostResult.Failure("subscription-update"); }
        finally
        {
            if (download is not null)
            {
                try { File.Delete(download.StagedPath); File.Delete(Path.Combine(Path.GetDirectoryName(download.StagedPath)!, "subscription.dat")); }
                catch { System.Diagnostics.Trace.TraceWarning("subscription-cleanup-pending"); }
            }
        }
    }
}
