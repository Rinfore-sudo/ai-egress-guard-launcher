using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;

namespace Aeg.Core.Install;

/// <summary>Only network labels are retained; the observed IP is never stored.</summary>
public sealed record AssessedNode(string Name, int Successes, double? MedianMs, string? Country, string? Asn, string? Org)
{
    public string? IneligibleReason => Successes == 0 ? "连不上" :
        string.IsNullOrWhiteSpace(Country) || string.IsNullOrWhiteSpace(Asn) ? "查不到" :
        !ClaudeRegions.Supports(Country) ? "不支持地区" : null;
    public bool Eligible => IneligibleReason is null;
}

public sealed record NodePolicyPreview(string Pinned, IReadOnlyList<string> Candidates, IReadOnlyList<string> Asns, string Country);

public interface INodeAssessmentRuntime
{
    IReadOnlyList<string>? ListNodes();
    int? Delay(string node);
    IDisposable? Lock();
    bool Select(string node);
    string? ReadSelected();
    EgressInfo? Lookup(int timeoutSeconds);
    void CloseConnections();
    void EnsureClosed() { }
}

public sealed class RealNodeAssessmentRuntime(GuardConfig config, MihomoClient client) : INodeAssessmentRuntime, IDisposable
{
    public IReadOnlyList<string>? ListNodes() => client.TryListNodes();
    public int? Delay(string node) => client.TestNodeDelay(node, 4000);
    public IDisposable? Lock()
    {
        var change = ChangeLock.TryEnter(config, 0);
        if (change is null) return null;
        var probe = ProbeLock.TryEnter(0);
        if (probe is null) { change.Dispose(); return null; }
        return new CompositeLock(change, probe);
    }
    public bool Select(string node) => client.SelectProxy(ClashProvisioner.ProbeGroupName, node);
    public string? ReadSelected() => client.GetGroupNow(ClashProvisioner.ProbeGroupName);
    public EgressInfo? Lookup(int timeoutSeconds) => EgressProbe.LookupThroughListener(7902, timeoutSeconds);
    public void CloseConnections() { foreach (var id in client.ConnectionsThrough(ClashProvisioner.ProbeGroupName)) client.CloseConnection(id); }
    public void EnsureClosed() => ProbeChannel.EnsureClosed(config, client, new AuditLog(memoryOnly: true));
    public void Dispose() => client.Dispose();

    private sealed class CompositeLock(IDisposable outer, IDisposable inner) : IDisposable
    {
        public void Dispose() { inner.Dispose(); outer.Dispose(); }
    }
}

public sealed record AssessmentRunResult(IReadOnlyList<AssessedNode> Nodes, bool TimedOut, bool PreviousStillRunning, bool Stopped = false);

public interface IParallelNodeAssessmentRuntime
{
    IReadOnlyList<string>? ListNodes();
    int? Delay(string name);
    EgressInfo? Lookup(string name);
}

public sealed class ParallelNodeAssessmentRuntime(AssessmentCore core, IReadOnlyList<string> names) : IParallelNodeAssessmentRuntime
{
    public IReadOnlyList<string> ListNodes() => names;
    public int? Delay(string name) => core.Client.TestNodeDelay(name, 4000);
    public EgressInfo? Lookup(string name) => EgressProbe.LookupThroughListener(core.PortFor(name), 4, "aeg", core.Password);
}

public static class NodeAssessment
{
    public static SubscriptionNodes CreateAssessmentSource(GuardConfig config, string? dataDir = null)
    {
        var path = config.Clash.Mode == "builtin" ? BuiltinPaths.For(dataDir ?? AuditLog.UserDataDir()).Subscription : config.Mihomo.RuntimeConfigPath;
        try { return ClashSubscription.Parse(File.ReadAllText(path ?? throw new IOException())); }
        catch { throw new InvalidOperationException("无法读取测试节点配置"); }
    }

    public static bool AllowsSerialFallback(GuardConfig config) => config.Clash.Mode == "verge";

    public static AssessmentRunResult SerialFallback(GuardConfig config, Func<AssessmentRunResult> run)
    {
        if (!AllowsSerialFallback(config)) throw new InvalidOperationException("测试内核启动失败，请重试");
        return run();
    }

    public static IReadOnlyList<string> FilterNames(IEnumerable<string> names, IReadOnlyList<string> exclude)
        => names.Where(n => !n.StartsWith("AEG-", StringComparison.OrdinalIgnoreCase)
            && !ClashSubscription.HasControlCharacters(n) // W43 C6
            && !IsInformation(n)
            && !exclude.Any(k => !string.IsNullOrWhiteSpace(k) && n.Contains(k, StringComparison.OrdinalIgnoreCase))).Distinct().ToArray();

    internal static bool IsInformation(string name) =>
        new[] { "剩余流量", "距离下次重置", "套餐到期", "过期时间", "官网" }.Any(name.Contains)
        || name.Contains("流量") && System.Text.RegularExpressions.Regex.IsMatch(name, @"[:：]|\d\s*(?:[KMGT]B|%|天)|剩余|重置|到期", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    public static AssessmentRunResult RunParallel(IParallelNodeAssessmentRuntime runtime, IReadOnlyList<string> exclude,
        Action<int, int>? progress = null, Action<AssessedNode>? completed = null,
        CancellationToken cancellationToken = default, TimeSpan? limit = null)
    {
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var duration = limit is { } requested && requested < TimeSpan.FromMinutes(2) ? requested : TimeSpan.FromMinutes(2);
        if (duration <= TimeSpan.Zero || cancellationToken.IsCancellationRequested)
            return new([], !cancellationToken.IsCancellationRequested, false, cancellationToken.IsCancellationRequested);
        cancel.CancelAfter(duration);
        var gate = new object();
        var results = new List<AssessedNode>();
        var accepting = true;
        // Synchronous runtime calls may still be unwinding after cancellation. They cannot publish late results.
        var worker = Task.Run(() =>
        {
            var names = FilterNames(runtime.ListNodes() ?? Array.Empty<string>(), exclude);
            lock (gate) { if (accepting) progress?.Invoke(0, names.Count); }
            Parallel.ForEach(names, new ParallelOptions { MaxDegreeOfParallelism = 16 }, name =>
            {
                bool Stop() { lock (gate) return !accepting || cancel.IsCancellationRequested; }
                if (Stop()) return;
                var samples = new List<double>();
                for (var i = 0; i < 2 && !Stop(); i++)
                    try { if (runtime.Delay(name) is int delay) samples.Add(delay); } catch { }
                EgressInfo? info = null;
                if (samples.Count > 0)
                    for (var i = 0; i < 2 && !Stop(); i++)
                    {
                        try { info = runtime.Lookup(name); } catch { }
                        if (info is not null && !string.IsNullOrWhiteSpace(info.Asn) && !string.IsNullOrWhiteSpace(info.Country)) break;
                    }
                lock (gate)
                {
                    if (!accepting) return;
                    var node = new AssessedNode(name, samples.Count, samples.Count == 0 ? null : Median(samples), info?.Country, info?.Asn, info?.Org);
                    results.Add(node); completed?.Invoke(node); progress?.Invoke(results.Count, names.Count);
                }
            });
        });
        try { worker.Wait(cancel.Token); }
        catch (OperationCanceledException) { }
        finally { lock (gate) accepting = false; }
        lock (gate) return new(Ordered(results), cancel.IsCancellationRequested && !cancellationToken.IsCancellationRequested, false, cancellationToken.IsCancellationRequested);
    }
    private static readonly SemaphoreSlim RunGate = new(1, 1);
    private static readonly object ResultGate = new();
    private static Task? _previous;
    private static long _generation;

    public static IReadOnlyList<AssessedNode> Run(INodeAssessmentRuntime runtime, IReadOnlyList<string> exclude, Action<int, int>? progress = null, TimeSpan? limit = null)
        => RunDetailed(runtime, exclude, progress, limit).Nodes;

    public static AssessmentRunResult RunDetailed(INodeAssessmentRuntime runtime, IReadOnlyList<string> exclude, Action<int, int>? progress = null, TimeSpan? limit = null, TimeSpan? cleanupWait = null, CancellationToken cancellationToken = default, Action<AssessedNode>? completed = null)
    {
        RunGate.Wait();
        try
        {
            if (_previous is { IsCompleted: false } previous)
            {
                var cleanup = Task.Run(() => { try { runtime.EnsureClosed(); } catch { } });
                var done = false;
                try { done = Task.WaitAll([previous, cleanup], cleanupWait ?? TimeSpan.FromSeconds(10)); }
                catch (AggregateException) { done = previous.IsCompleted && cleanup.IsCompleted; }
                if (!done)
                {
                    _previous = Task.WhenAll(previous, cleanup);
                    _ = cleanup.ContinueWith(_ => (runtime as IDisposable)?.Dispose(), TaskScheduler.Default);
                    return new(Array.Empty<AssessedNode>(), false, true);
                }
            }
            var cancel = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var results = new List<AssessedNode>();
            var generation = Interlocked.Increment(ref _generation);
            var worker = Task.Run(() =>
            {
                try { RunCore(runtime, exclude, progress, cancel.Token, generation, results, completed); }
                finally { (runtime as IDisposable)?.Dispose(); }
            });
            _previous = worker;
            bool timedOut;
            try { timedOut = !worker.Wait(limit ?? TimeSpan.FromMinutes(4), cancellationToken); }
            catch (OperationCanceledException) { timedOut = true; }
            lock (ResultGate)
            {
                if (timedOut) { cancel.Cancel(); Interlocked.Increment(ref _generation); }
                var snapshot = results.ToArray();
                if (worker.IsCompleted) cancel.Dispose();
                else _ = worker.ContinueWith(_ => cancel.Dispose(), TaskScheduler.Default);
                return new(snapshot, timedOut && !cancellationToken.IsCancellationRequested, false, cancellationToken.IsCancellationRequested);
            }
        }
        finally { RunGate.Release(); }
    }

    private static void RunCore(INodeAssessmentRuntime runtime, IReadOnlyList<string> exclude, Action<int, int>? progress, CancellationToken cancel, long generation, List<AssessedNode> result, Action<AssessedNode>? completed)
    {
        var names = FilterNames(runtime.ListNodes() ?? Array.Empty<string>(), exclude).ToArray();
        progress?.Invoke(0, names.Length);
        var delays = new int?[names.Length, 2];
        Parallel.For(0, names.Length, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
        {
            for (var j = 0; j < 2 && !cancel.IsCancellationRequested; j++)
            {
                try { delays[i, j] = runtime.Delay(names[i]); } catch { }
            }
        });
        for (var i = 0; i < names.Length && !cancel.IsCancellationRequested; i++)
        {
            var samples = new[] { delays[i, 0], delays[i, 1] }.Where(x => x.HasValue).Select(x => (double)x!.Value).ToArray();
            EgressInfo? info = null;
            if (samples.Length > 0)
            {
                using var held = runtime.Lock();
                if (held is null) break;
                try
                {
                    if (!cancel.IsCancellationRequested && runtime.Select(names[i]) && !cancel.IsCancellationRequested && runtime.ReadSelected() == names[i])
                        for (var attempt = 0; attempt < 2 && !cancel.IsCancellationRequested; attempt++)
                        {
                            try { info = runtime.Lookup(4); } catch { }
                            if (info is not null && !string.IsNullOrWhiteSpace(info.Asn) && !string.IsNullOrWhiteSpace(info.Country)) break;
                        }
                }
                catch { /* the channel must still be closed below */ }
                finally
                {
                    var closed = false;
                    try
                    {
                        try { runtime.Select("REJECT"); }
                        finally { closed = runtime.ReadSelected() == "REJECT"; }
                    }
                    finally { runtime.CloseConnections(); }
                    if (!closed) throw new InvalidOperationException("探测通道未能确认关闭");
                }
            }
            lock (ResultGate)
            {
                if (cancel.IsCancellationRequested || Interlocked.Read(ref _generation) != generation) break;
                result.Add(new(names[i], samples.Length, samples.Length == 0 ? null : Median(samples), info?.Country, info?.Asn, info?.Org));
                completed?.Invoke(result[^1]);
            }
            if (!cancel.IsCancellationRequested && Interlocked.Read(ref _generation) == generation) progress?.Invoke(i + 1, names.Length);
        }
    }
    public static IReadOnlyList<AssessedNode> Ordered(IEnumerable<AssessedNode> nodes) => nodes
        .OrderByDescending(n => n.Successes).ThenBy(n => n.MedianMs ?? double.MaxValue)
        .ThenBy(n => n.Name, StringComparer.Ordinal).ToList();

    public static IReadOnlyList<string> Countries(IEnumerable<AssessedNode> nodes) => nodes.Where(n => n.Eligible)
        .GroupBy(n => n.Country!, StringComparer.OrdinalIgnoreCase)
        .OrderByDescending(g => g.Count()).ThenBy(g => Median(g.Select(n => n.MedianMs ?? double.MaxValue)))
        .ThenBy(g => g.Key, StringComparer.Ordinal).Select(g => g.Key).ToList();

    public static IReadOnlyList<AssessedNode> DefaultSelection(IEnumerable<AssessedNode> nodes, string country)
    {
        var group = nodes.Where(n => n.Eligible && string.Equals(n.Country, country, StringComparison.OrdinalIgnoreCase))
            .GroupBy(n => n.Asn!, StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Count())
            .ThenBy(g => Median(g.Select(n => n.MedianMs ?? double.MaxValue))).ThenBy(g => g.Key, StringComparer.Ordinal).FirstOrDefault();
        return group is null ? Array.Empty<AssessedNode>() : Ordered(group).Take(5).ToList();
    }

    public static NodePolicyPreview Preview(IReadOnlyList<AssessedNode> selected, string country)
    {
        if (selected.Count == 0 || selected.Any(n => !n.Eligible || !string.Equals(n.Country, country, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("请选择同一国家的合格节点");
        return new(selected[0].Name, selected.Select(n => n.Name).ToList(), selected.Select(n => n.Asn!).Distinct(StringComparer.OrdinalIgnoreCase).ToList(), country);
    }

    public static IReadOnlyList<string> PreviewRule(IEnumerable<string> nodes, CandidateRule rule) => nodes.Where(n => NodeSync.Matches(rule, n)).ToList();
    public static string CommonKeyword(IEnumerable<string> names)
    {
        var items = names.ToArray();
        if (items.Length == 0) return "";
        var segments = System.Text.RegularExpressions.Regex.Split(items[0], @"[^\p{L}\p{N}\p{P}]+")
            .Where(s => s.Any(char.IsLetterOrDigit)).ToArray();
        var best = "";
        foreach (var segment in segments)
            for (var length = segment.Length; length > best.Length; length--)
                for (var start = 0; start + length <= segment.Length; start++)
                {
                    var candidate = segment.Substring(start, length);
                    if (candidate.Any(char.IsLetterOrDigit) && items.All(n => n.Contains(candidate, StringComparison.OrdinalIgnoreCase))) best = candidate;
                }
        return best;
    }
    public static double Median(IEnumerable<double> values)
    {
        var sorted = values.OrderBy(x => x).ToArray();
        return sorted.Length == 0 ? double.MaxValue : (sorted[(sorted.Length - 1) / 2] + sorted[sorted.Length / 2]) / 2;
    }
}
