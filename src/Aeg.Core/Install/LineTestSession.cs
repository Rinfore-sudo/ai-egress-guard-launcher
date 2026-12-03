using System.Diagnostics;
using Aeg.Core.Clash;

namespace Aeg.Core.Install;

public sealed record LineTestResult(IReadOnlyList<AssessedNode> Nodes, string? Country, IReadOnlyList<AssessedNode> Recommended,
    NodeSelection? Selection, bool TimedOut, bool Stopped, string? Failure, int Untested = 0, string? Diagnostic = null)
{
    /// <summary>W45: shown next to a recommendation that came from a partial test.</summary>
    public string? PartialNotice => Selection is not null && Untested > 0 ? $"还有 {Untested} 条线路没来得及测，已从测过的线路里推荐" : null;
}

public sealed record LineChoice(string Region, IReadOnlyList<AssessedNode> Chosen);
public static class LineChooser
{
    public const int Max = 5;
    public static LineChoice Default(IReadOnlyList<AssessedNode> assessed, string region) => new(region, NodeAssessment.DefaultSelection(assessed, region).Take(Max).ToArray());
    public static LineChoice Toggle(LineChoice c, IReadOnlyList<AssessedNode> assessed, string name)
    {
        var chosen = c.Chosen.ToList();
        var index = chosen.FindIndex(n => n.Name == name);
        if (index >= 0) { chosen.RemoveAt(index); return c with { Chosen = chosen }; }
        var node = assessed.FirstOrDefault(n => n.Name == name && n.Eligible && string.Equals(n.Country, c.Region, StringComparison.OrdinalIgnoreCase));
        if (node is null || chosen.Count >= Max) return c;
        chosen.Add(node); return c with { Chosen = chosen };
    }
    public static LineChoice Move(LineChoice c, string name, bool up)
    {
        var chosen = c.Chosen.ToList(); var index = chosen.FindIndex(n => n.Name == name); var target = index + (up ? -1 : 1);
        if (index < 0 || target < 0 || target >= chosen.Count) return c;
        (chosen[index], chosen[target]) = (chosen[target], chosen[index]); return c with { Chosen = chosen };
    }
    public static NodeSelection? ToSelection(LineChoice c)
    {
        if (c.Chosen.Count == 0) return null;
        var p = NodeAssessment.Preview(c.Chosen, c.Region);
        return new(p.Pinned, p.Candidates, new CandidateRule { RequireAll = [] }, p.Asns, [p.Country], "list", "auto");
    }
    public static object View(LineChoice c, IReadOnlyList<AssessedNode> assessed)
    {
        var regions = NodeAssessment.Countries(assessed).Select(code => new { code, name = ClaudeRegions.Name(code), count = assessed.Count(n => n.Eligible && string.Equals(n.Country, code, StringComparison.OrdinalIgnoreCase)) }).ToArray();
        var lines = assessed.Where(n => string.Equals(n.Country, c.Region, StringComparison.OrdinalIgnoreCase) && (n.Eligible || c.Chosen.Any(x => x.Name == n.Name)))
            .Select(n => new { node = n, index = c.Chosen.ToList().FindIndex(x => x.Name == n.Name) })
            .OrderBy(x => x.node.MedianMs is null).ThenBy(x => x.node.MedianMs).ThenBy(x => x.node.Name, StringComparer.Ordinal)
            .Select(x => new { name = x.node.Name, latencyMs = x.node.MedianMs is double ms ? (int?)Math.Round(ms, MidpointRounding.AwayFromZero) : null, asn = x.node.Asn, org = DisplayOrg(x.node.Asn, x.node.Org), chosen = x.index >= 0, order = x.index >= 0 ? (int?)(x.index + 1) : null }).ToArray();
        return new { region = c.Region, regions, lines, max = Max };
    }
    private static string? DisplayOrg(string? asn, string? org)
    {
        if (!string.IsNullOrEmpty(asn) && org?.StartsWith(asn, StringComparison.OrdinalIgnoreCase) == true)
            org = org[asn.Length..].TrimStart();
        return string.IsNullOrEmpty(org) ? null : org;
    }
}

/// <summary>W49: wording for the wizard's line step.</summary>
public static class WizardLineText
{
    public const string Stale = "页面刚才没跟上，已经刷新，请再点一次";
    public const string TunHint = "如果电脑上另一个代理软件开着「虚拟网卡 / TUN 模式」，先把它关掉再试。";

    /// <summary>Adds the TUN hint when the reason says a line server could not be reached or the check timed out.</summary>
    public static string WithTunHint(string? message)
    {
        var text = string.IsNullOrWhiteSpace(message) ? "这条线路没能准备好，请换一条或重试。" : message.Trim();
        if (text.Contains("TUN", StringComparison.OrdinalIgnoreCase)) return text;
        return System.Text.RegularExpressions.Regex.IsMatch(text, "连不上|连接|超时|timeout|timed out|验证", System.Text.RegularExpressions.RegexOptions.IgnoreCase)
            ? text.TrimEnd('。') + "。" + TunHint : text;
    }
}

public static class LineTestSession
{
    public static LineTestResult Run(GuardConfig config, Action<int, int>? progress, CancellationToken token)
    {
        try
        {
            if (config.Clash.Mode != "builtin") return new([], null, [], null, false, false, NotBuiltin, Diagnostic: "mode:" + config.Clash.Mode);
            var elapsed = Stopwatch.StartNew();
            using var session = CancellationTokenSource.CreateLinkedTokenSource(token);
            session.CancelAfter(TimeSpan.FromSeconds(118));
            TimeSpan Remaining() => TimeSpan.FromMinutes(2) - elapsed.Elapsed;
            AssessmentCore core;
            IReadOnlyList<string> names;
            try
            {
                var source = NodeAssessment.CreateAssessmentSource(config);
                names = NodeAssessment.FilterNames(source.Names, config.Mihomo.NodeExcludeKeywords);
                token.ThrowIfCancellationRequested();
                var exe = AssessmentCore.ResolveExe(config, session.Token);
                core = AssessmentCore.Start(exe, source, names, AuditLog.UserDataDir(), session.Token, Remaining(), config.Dns.EncryptedNameservers);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { return Recommend([], false, true); }
            // W49: a security program that blocks or quarantines the core ends here within a second;
            // say so in plain words (the bare "测试内核启动失败" was all a user saw on such a computer).
            catch (Exception ex) { return new([], null, [], null, false, false, CoreBlocked(AuditLog.UserDataDir()), Diagnostic: "core-start:" + ex.GetType().Name); }
            using (core)
            {
                var result = NodeAssessment.RunParallel(new ParallelNodeAssessmentRuntime(core, names),
                    config.Mihomo.NodeExcludeKeywords, progress ?? ((_, _) => { }), _ => { }, token, Remaining() - TimeSpan.FromSeconds(2));
                return Recommend(NodeAssessment.Ordered(result.Nodes), result.TimedOut, result.Stopped, names.Count);
            }
        }
        catch (OperationCanceledException) { return Recommend([], false, true); }
        catch (Exception ex) { return new([], null, [], null, false, false, "线路测试失败，请重试", Diagnostic: "test:" + ex.GetType().Name); }
    }

    /// <summary>W49: never reached from the setup wizard any more (its check step stops an old Verge-mode setup first).</summary>
    public const string NotBuiltin = "这台电脑上的 Aegis 设置是以前借 Clash Verge 运行的旧方式，不能在这里测试线路。请关掉这个窗口，重新打开 Aegis，按第一步的提示处理。";

    /// <summary>W49: the test core did not start; most often a security program blocked or quarantined it.</summary>
    public static string CoreBlocked(string folder, bool recheck = false)
        => $"线路测试程序没能启动，可能被安全软件（例如火绒、360）拦住或隔离了。请在安全软件里把 Aegis 的文件夹（{folder}）加入信任，恢复被隔离的文件后"
            + (recheck ? "点「重新检查」。" : "再点一次线路来源。");

    public const string NoneReachable = "这些线路一条都连不上。请先确认这个订阅在原来的代理软件里能正常使用；如果电脑上开着别的代理软件的「虚拟网卡 / TUN」模式，可以先关掉再试。";
    public const string NoneEligible = "能连上的线路都不在 Claude 支持的地区，或者查不到线路所在地。请换一个订阅，或在原来的代理软件里确认线路所在地。";
    public const string NothingTested = "线路测试超时，一条都没测完。请检查网络后重试。";

    /// <summary>
    /// W45: the test has a two-minute budget. When it runs out, whatever was measured is used: a
    /// recommendation from the lines already tested (with how many were left), and a failure only
    /// when none of them can be used.
    /// </summary>
    public static LineTestResult Recommend(IReadOnlyList<AssessedNode> assessed, bool timedOut, bool stopped, int total = 0)
    {
        var country = NodeAssessment.Countries(assessed).FirstOrDefault();
        var recommended = country is null ? Array.Empty<AssessedNode>() : NodeAssessment.DefaultSelection(assessed, country);
        NodeSelection? selection = null;
        if (recommended.Count > 0)
        {
            var preview = NodeAssessment.Preview(recommended, country!);
            selection = new(preview.Pinned, preview.Candidates, new CandidateRule { RequireAll = [] }, preview.Asns, [preview.Country], "list", "auto");
        }
        var untested = timedOut ? Math.Max(0, total - assessed.Count) : 0;
        string? failure = selection is not null || stopped ? null
            : assessed.Count == 0 ? (timedOut ? NothingTested : null)
            : assessed.All(n => n.Successes == 0) ? NoneReachable + (untested > 0 ? $"（还有 {untested} 条没来得及测）" : "")
            : NoneEligible;
        return new(assessed, country, recommended, selection, timedOut, stopped, failure, untested);
    }
}
