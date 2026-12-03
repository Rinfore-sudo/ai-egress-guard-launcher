using System.Diagnostics;
using System.Text.Json.Serialization;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;

namespace Aeg.Core.Accounts;

public sealed record AccountLineTest(bool Ok, int? LatencyMs, string? Country, string? CountryName,
    string? Asn, string? Org, string At, string? Error,
    [property: JsonIgnore] DateTimeOffset TestedUtc, [property: JsonIgnore] string? Ip,
    [property: JsonIgnore] string? TimeZone = null);

public sealed record AccountLineResult(bool Ok, string? Code = null, string? Message = null, IReadOnlyList<string>? SharedWith = null,
    IReadOnlyList<string>? Untested = null, string? ExitSummary = null);
public sealed record AccountLinesTestResult(bool Ok, IReadOnlyList<AccountLineTestItem> Lines);
public sealed record AccountLineTestItem(string Name, AccountLineTest Test);

/// <summary>Runtime-only results; a failed retest replaces an earlier success.</summary>
public sealed class AccountLineTests(Func<DateTimeOffset>? clock = null)
{
    private readonly object sync = new();
    private readonly Dictionary<string, AccountLineTest> results = new(StringComparer.Ordinal);
    private DateTimeOffset Now => clock?.Invoke() ?? DateTimeOffset.UtcNow;
    public IReadOnlyDictionary<string, AccountLineTest> Snapshot() { lock (sync) return new Dictionary<string, AccountLineTest>(results); }

    public static string[] ValidateSelection(IEnumerable<string> selected)
    {
        var list = selected.ToArray();
        if (list.Length is < 1 or > 5 || list.Any(n => string.IsNullOrWhiteSpace(n) || n.Length > 200 || n.Any(char.IsControl))
            || list.Distinct(StringComparer.Ordinal).Count() != list.Length)
            throw new ArgumentException("请选择 1–5 条不同的线路，第一条为主线路");
        return list;
    }

    public static string[] ParseLines(string? lines, string? line = null, string? backups = null)
    {
        string[] selected;
        if (lines is not null)
        {
            // W54 P1-9：优先解析 JSON 字符串数组以支持含逗号的节点名，兼容旧版逗号分隔字符串。
            string[]? parsedJson = null;
            if (lines.StartsWith("[\"", StringComparison.Ordinal) && lines.EndsWith("\"]", StringComparison.Ordinal))
            {
                try { parsedJson = System.Text.Json.JsonSerializer.Deserialize<string[]>(lines); }
                catch { parsedJson = null; }
            }
            selected = parsedJson ?? lines.Split(',');
        }
        else
        {
            selected = new[] { line ?? "" }.Concat(string.IsNullOrEmpty(backups) ? [] : backups.Split(',')).ToArray();
        }
        return ValidateSelection(selected);
    }

    public AccountLinesTestResult RunMany(IReadOnlyList<string> lines, Func<string, INodeAssessmentRuntime> runtime,
        Action<AccountLineTestItem>? completed = null)
    {
        _ = ValidateSelection(lines);
        var tested = new List<AccountLineTestItem>();
        foreach (var line in lines)
        {
            var item = new AccountLineTestItem(line, Run(line, runtime(line)));
            tested.Add(item); completed?.Invoke(item);
        }
        return new(tested.All(item => item.Test.Ok), tested);
    }

    public AccountLineTest Run(string line, INodeAssessmentRuntime runtime)
    {
        var now = Now;
        int? latency = null;
        EgressInfo? info = null;
        string? error = null;
        using var held = runtime.Lock();
        if (held is null) error = "其他线路操作正在进行";
        else
        {
            try
            {
                if (!runtime.Select(line) || runtime.ReadSelected() != line) throw new IOException("探测通道切换失败");
                latency = runtime.Delay(line);
                if (latency is null) throw new IOException("线路延迟测试失败");
                info = runtime.Lookup(4);
                if (info is null || string.IsNullOrWhiteSpace(info.Country) || string.IsNullOrWhiteSpace(info.Asn))
                    throw new IOException("查不到线路出口");
            }
            catch (Exception ex) { error = ex.Message; }
            finally
            {
                try
                {
                    try { runtime.Select("REJECT"); }
                    finally { if (runtime.ReadSelected() != "REJECT") error = "探测通道未能确认关闭"; }
                }
                catch { error = "探测通道未能确认关闭"; }
                finally { try { runtime.CloseConnections(); } catch { error = "探测连接未能关闭"; } }
            }
        }
        var result = new AccountLineTest(error is null, latency, info?.Country, info?.Country is { } country ? ClaudeRegions.Name(country) : null,
            info?.Asn, info?.Org, now.ToLocalTime().ToString("HH:mm"), error, now, info?.Ip, info?.TimeZone);
        lock (sync) results[line] = result;
        return result;
    }

    public AccountLineResult Save(AccountStore store, IReadOnlyCollection<string> nodes, string nameOrId,
        string line, IReadOnlyList<string> backups, bool ackShared, bool adding)
    {
        if (!nodes.Contains(line) || backups.Any(n => !nodes.Contains(n))) throw new ArgumentException("请选择现有线路");
        var selected = ValidateSelection(new[] { line }.Concat(backups).ToArray());
        var snapshot = Snapshot(); var now = Now;
        var untested = selected.Where(n => !snapshot.TryGetValue(n, out var t) || !t.Ok || now - t.TestedUtc > TimeSpan.FromMinutes(10) || now < t.TestedUtc).ToArray();
        if (untested.Length > 0) return new(false, "needLineTest", "请先测试这条线路", Untested: untested);
        var tested = selected.Select(n => snapshot[n]).ToArray();
        var summary = string.Join(" / ", tested.Select(t => $"{t.CountryName ?? t.Country} · {t.Org ?? t.Asn}").Distinct());
        var rules = new EgressSection { AllowedCountries = tested.Select(t => t.Country!).Distinct().ToList(),
            AllowedAsns = tested.Select(t => t.Asn!).Distinct().ToList(), ProbeEndpoints = ["https://api.ip.sb/ip"] };
        var observed = snapshot.Where(p => p.Value.Ok && p.Value.Ip is not null && selected.Contains(p.Key))
            .ToDictionary(p => p.Key, p => p.Value.Ip!, StringComparer.Ordinal);
        try
        {
            if (adding) store.Add(nameOrId, new(line, backups.ToList()), rules, nodes, ackShared, observed, summary, tested[0].TimeZone);
            else store.SetLine(nameOrId, new(line, backups.ToList()), nodes, ackShared, observed, rules, summary, tested[0].TimeZone);
            return new(true, ExitSummary: summary);
        }
        catch (SharedExitConfirmation ex)
        { return new(false, "sharedExitConfirm", $"这条线路和「{string.Join("、", ex.SharedWith)}」用的是同一个出口", ex.SharedWith); }
    }
}

/// <summary>Both latency and exit lookup travel through the probe listener, never 7901.</summary>
public sealed class AccountLineRuntime(GuardConfig config, MihomoClient client) : INodeAssessmentRuntime
{
    public IReadOnlyList<string>? ListNodes() => client.TryListNodes();
    public IDisposable? Lock()
    {
        var change = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (change is null) return null;
        var probe = ProbeLock.TryEnter(ProbeLock.DefaultWaitMs);
        if (probe is null) { change.Dispose(); return null; }
        return new CompositeLock(change, probe);
    }
    public bool Select(string node) => config.Mihomo.ProbeListener.Port == 7902 && client.SelectProxy(ClashProvisioner.ProbeGroupName, node);

    private sealed class CompositeLock(IDisposable outer, IDisposable inner) : IDisposable
    {
        public void Dispose() { inner.Dispose(); outer.Dispose(); }
    }
    public string? ReadSelected() => client.GetGroupNow(ClashProvisioner.ProbeGroupName);
    public int? Delay(string node)
    {
        var watch = Stopwatch.StartNew();
        var probe = EgressProbe.ThroughListener(7902, ["https://api.ipify.org"], 4);
        return probe.Ok ? (int)watch.ElapsedMilliseconds : null;
    }
    public EgressInfo? Lookup(int timeoutSeconds) => EgressProbe.LookupThroughListener(7902, timeoutSeconds);
    public void CloseConnections()
    {
        foreach (var id in client.ConnectionsThrough(ClashProvisioner.ProbeGroupName))
            if (!client.CloseConnection(id)) throw new IOException("探测连接未能关闭");
    }
}
