using Aeg.Core.Checks;

namespace Aeg.Core.Install;

public enum CompletionStatus { Passed, NeedsAttention, Skipped, Cancelled }
public sealed record CompletionStep(string Name, CompletionStatus Status, string Detail);
public sealed record ProtectionResult(bool Ok, bool Cancelled, string Detail);
public sealed record CompletionResult(bool CanOpenMain, bool ReturnToNodes, IReadOnlyList<CompletionStep> Steps);

public interface ICompletionActions
{
    FinalizeResult Finalize();
    RemedyResult InstallBrowser();
    RemedyResult PinCode();
    bool? ClaudeCodeInstalled() => null;
    ProtectionResult Protect();
    void SetProtectionIncomplete(bool value);
    PreflightOutcome Check();
    bool ScriptHandEdited();
    RemedyResult Repair(RemedyKind kind);
}

public static class Completion
{
    public const string ProtectionWarning = "保护未完成：防火墙和 DNS 规则未写入，不要使用 Claude";
    public static CompletionResult Run(GuardConfig config, ICompletionActions actions, bool installBrowser = true,
        Action<CompletionStep>? progress = null)
    {
        if (config.Clash.Mode == "builtin") return RunBuiltin(config, actions, installBrowser, progress);
        var steps = new List<CompletionStep>();
        void Report(string name, CompletionStatus status, string detail)
        { var step = new CompletionStep(name, status, detail); steps.Add(step); progress?.Invoke(step); }
        var finalized = false;
        var current = "写入线路设置";
        try
        {
            var result = actions.Finalize();
            Report(current, result.Ok ? CompletionStatus.Passed : CompletionStatus.NeedsAttention,
                result.Ok ? result.Reason : $"{result.Step}：{result.Reason}；返回重新选择节点");
            if (!result.Ok) return new(false, true, steps);
            finalized = true;
            current = "安装专用浏览器";
            if (installBrowser)
            {
                RemedyResult browser;
                try { browser = actions.InstallBrowser(); } catch (Exception ex) { browser = new(false, ex.Message); }
                Report(current, browser.Ok ? CompletionStatus.Passed : CompletionStatus.NeedsAttention,
                    browser.Detail + (browser.Ok ? "" : "；稍后可在‘更多’里安装"));
            }
            else Report(current, CompletionStatus.Skipped, "已跳过，可稍后在‘更多’里安装");
            current = "让 Claude Code 走固定线路";
            var code = actions.PinCode();
            Report(current, code.Ok ? CompletionStatus.Passed : CompletionStatus.NeedsAttention, code.Detail);
            current = "写入防火墙和域名保护";
            // Persist before UAC so interruption also leaves the visible reminder.
            actions.SetProtectionIncomplete(true);
            var protect = actions.Protect();
            if (protect.Ok) actions.SetProtectionIncomplete(false);
            Report(current, protect.Ok ? CompletionStatus.Passed : protect.Cancelled ? CompletionStatus.Cancelled : CompletionStatus.NeedsAttention,
                protect.Ok ? protect.Detail : ProtectionWarning + "；" + protect.Detail);
            current = "全面检查";
            var outcome = actions.Check();
            var seen = new HashSet<string>();
            for (var round = 0; round < LaunchFlow.MaxRounds && outcome.BlocksLaunch; round++)
            {
                var fixes = LaunchFlow.AutoFixes(Remediation.ForOutcome(outcome, config), actions.ScriptHandEdited())
                    .Where(f => LaunchFlow.IsAutoFixable(f.Kind)).ToArray();
                if (fixes.Length == 0) break;
                var fingerprint = string.Join(",", outcome.Blocking.Select(r => r.Id)) + "|" + string.Join(",", fixes.Select(f => f.Kind));
                if (!seen.Add(fingerprint)) break;
                foreach (var fix in fixes)
                {
                    var repaired = actions.Repair(fix.Kind);
                    Report(fix.Label, repaired.Ok ? CompletionStatus.Passed : CompletionStatus.NeedsAttention, repaired.Detail);
                }
                outcome = actions.Check();
            }
            foreach (var check in outcome.Results)
                Report(check.Title, check.BlocksLaunch ? CompletionStatus.NeedsAttention : CompletionStatus.Passed,
                    check.Detail + (check.BlocksLaunch ? "；下一步：" + LaunchFlow.NextStepFor(check) : ""));
        }
        catch (Exception ex) { Report(current, CompletionStatus.NeedsAttention, ex.Message + "；请点「复制求助信息」后重试"); }
        return new(finalized, !finalized, steps);
    }

    private static CompletionResult RunBuiltin(GuardConfig config, ICompletionActions actions, bool installBrowser,
        Action<CompletionStep>? progress)
    {
        var steps = new List<CompletionStep>();
        void Report(string name, CompletionStatus status, string detail)
        { var step = new CompletionStep(name, status, detail); steps.Add(step); progress?.Invoke(step); }
        if (!config.BuiltinScopeAccepted)
        { Report("保护范围", CompletionStatus.NeedsAttention, "请先确认保护范围"); return new(false, false, steps); }
        var finalized = false;
        try
        {
            actions.SetProtectionIncomplete(true);
            var result = actions.Finalize();
            Report("写入线路设置并验证域名保护", result.Ok ? CompletionStatus.Passed : CompletionStatus.NeedsAttention, result.Reason);
            if (!result.Ok) return new(result.Step == "dns", result.Step != "dns", steps);
            finalized = true;
            var browserReady = false;
            if (installBrowser)
            {
                try
                {
                    var browser = actions.InstallBrowser();
                    browserReady = browser.Ok;
                    Report("安装专用浏览器", browser.Ok ? CompletionStatus.Passed : CompletionStatus.NeedsAttention, browser.Detail);
                }
                catch { Report("安装专用浏览器", CompletionStatus.NeedsAttention, "没装好，可以稍后在主界面重试；在那之前 Claude 网页打不开"); }
            }
            else Report("安装专用浏览器", CompletionStatus.Skipped, "已跳过，可以稍后在主界面安装；在那之前 Claude 网页打不开");
            // W54 P1-15：若跳过专用浏览器安装或本次安装失败且系统里确实尚未安装，临时从受保护列表中移除未安装的 dedicated-browser，
            // 避免 PF-10 报“未找到专用浏览器程序”连坐封锁 Claude Desktop 与 Code；后续安装浏览器时会自动补回。
            SyncDedicatedBrowserRegistration(config, browserReady || Browser.BrowserManager.IsInstalled);
            var code = actions.ClaudeCodeInstalled() == false
                ? new RemedyResult(true, "这台电脑没装 Claude Code，已跳过")
                : actions.PinCode();
            Report("让 Claude Code 走固定线路", code.Ok ? CompletionStatus.Passed : CompletionStatus.NeedsAttention, code.Detail);
            var protection = actions.Protect();
            Report("写入防火墙和域名保护", protection.Ok ? CompletionStatus.Passed : protection.Cancelled ? CompletionStatus.Cancelled : CompletionStatus.NeedsAttention, protection.Detail);
            var checks = actions.Check();
            foreach (var check in checks.Results)
                Report(check.Title, check.BlocksLaunch ? CompletionStatus.NeedsAttention : CompletionStatus.Passed, check.Detail);
            if (code.Ok && protection.Ok && !checks.BlocksLaunch) actions.SetProtectionIncomplete(false);
        }
        catch { actions.SetProtectionIncomplete(true); Report("开启保护", CompletionStatus.NeedsAttention, "保护没有开好，请点「重试」"); }
        return new(finalized, false, steps);
    }

    /// <summary>同步配置中的 dedicated-browser 条目（W54 P1-15）。</summary>
    public static void SyncDedicatedBrowserRegistration(GuardConfig config, bool installed)
    {
        var changed = false;
        if (installed)
        {
            if (!config.ProtectedApps.Any(a => string.Equals(a.Kind, "dedicated-browser", StringComparison.OrdinalIgnoreCase)))
            {
                config.ProtectedApps.Add(new() { Id = "browser", Kind = "dedicated-browser" });
                changed = true;
            }
        }
        else
        {
            var removed = config.ProtectedApps.RemoveAll(a => string.Equals(a.Kind, "dedicated-browser", StringComparison.OrdinalIgnoreCase));
            changed = removed > 0;
        }
        if (changed && !string.IsNullOrWhiteSpace(config.Path) && File.Exists(config.Path))
        {
            try { BuiltinSetup.Save(config); } catch { }
        }
    }
}
