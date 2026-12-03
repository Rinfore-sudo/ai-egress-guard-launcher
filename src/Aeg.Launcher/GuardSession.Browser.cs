using Aeg.Core;
using Aeg.Core.Browser;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    // Firefox shows "欢迎使用 Firefox" on a fresh profile; clicking 继续 accepts Mozilla's terms. The policy
    // SkipTermsOfUse hides it, which accepts those terms on the user's behalf, so it is the user's choice:
    // asked once before the first web launch, changeable later from 更多 → Firefox 欢迎弹窗… (2026-11-16).
    internal const string FirefoxTermsQuestion =
        "专用浏览器（Firefox）第一次打开时会弹出「欢迎使用 Firefox」，点它的「继续」就表示同意 Mozilla 的使用条款。\n\n"
        + "选「跳过」，Aegis 会替你关掉这个弹窗，等于你同意 Mozilla 的使用条款（Firefox 的诊断数据已被 Aegis 关闭，不会发送）。以后可以在「更多 → Firefox 欢迎弹窗…」里改。";

    /// <summary>Before the first web launch only. Never while the browser runs: the policy file would then
    /// differ from what the running browser loaded, which the checks treat as tampering.</summary>
    private void AskFirefoxTermsOnce()
    {
        MigrateBrowserKeepLogin();
        if (_config.BrowserSkipTermsOfUse is not null || !BrowserManager.IsInstalled || BrowserManager.IsRunning()) return;
        var skip = _ui.Confirm(FirefoxTermsQuestion, new("跳过 Firefox 欢迎弹窗？", OkText: "跳过（同意条款）", CancelText: "保留弹窗"));
        ApplyFirefoxTerms(skip);
    }

    /// <summary>
    /// Installs set up by older builds never chose a browser mode, and null meant private browsing: every
    /// start forgot the Claude login. The user wants the login kept (2026-11-17), so switch such installs to
    /// the normal profile. Only while the browser is closed (policy file and running browser must agree) and
    /// only from a file that is ours (a tampered file stays for PF-24 to report).
    /// </summary>
    private void MigrateBrowserKeepLogin()
    {
        if (_config.BrowserPrivateMode is not null || _layoutOnly) return;
        try
        {
            if (!BrowserManager.IsInstalled) { GuardConfigStore.SetBrowserPrivateMode(_config, false); return; }
            if (BrowserManager.IsRunning()) return;
            var port = _config.Mihomo.ProtectedListener.Port;
            if (BrowserManager.CheckPolicies(port, null, _config.SkipFirefoxTerms) is not (BrowserManager.PolicyState.Matches or BrowserManager.PolicyState.Outdated)) return;
            GuardConfigStore.SetBrowserPrivateMode(_config, false);
            if (BrowserManager.WritePolicies(port, false, _config.SkipFirefoxTerms) is { } error) { Log("没能把专用浏览器改为记住登录：" + error); return; }
            _controller.AcceptBrowserPolicies();
            try { _audit.Write("browser_keep_login", new { migrated = true }); } catch { }
            Log("专用浏览器以后会记住登录，不用每次重新登录。");
        }
        catch (Exception ex) { Log("没能把专用浏览器改为记住登录：" + ex.Message); }
    }

    /// <summary>
    /// After an upgrade that added browser settings, the old file is "outdated" (never tampered: anything else
    /// stays Differs for PF-24). With the browser closed, rewriting it is strictly safer and needs no decision,
    /// so do it at start instead of listing it for one-click repair (0.21.12 VM: the item showed with the
    /// browser already closed).
    /// </summary>
    private void RefreshOutdatedBrowserPolicies()
    {
        if (_layoutOnly || !BrowserManager.IsInstalled || BrowserManager.IsRunning()) return;
        try
        {
            var port = _config.Mihomo.ProtectedListener.Port;
            if (BrowserManager.CheckPolicies(port, _config.BrowserPrivateMode, _config.SkipFirefoxTerms) != BrowserManager.PolicyState.Outdated) return;
            if (BrowserManager.WritePolicies(port, _config.BrowserPrivateMode, _config.SkipFirefoxTerms) is { } error) { Log("没能更新专用浏览器的设置：" + error); return; }
            _controller.AcceptBrowserPolicies();
            try { _audit.Write("browser_policies_refreshed", new { reason = "outdated" }); } catch { }
            Log("已更新专用浏览器的设置。");
        }
        catch (Exception ex) { Log("没能更新专用浏览器的设置：" + ex.Message); }
    }

    /// <summary>Language preference follows the exit region, under the same switch as the computer time zone.</summary>
    private void ApplyBrowserLanguage(string profile)
    {
        try
        {
            var exit = _config.TimeZone?.Mode == "off" ? null : _lastOutcome?.EgressTimeZone ?? _accountExitTimeZone;
            BrowserLanguage.Apply(profile, BrowserLanguage.For(exit));
        }
        catch (Exception ex) { Log("没能设置专用浏览器的语言：" + ex.Message); }
    }

    public void ToggleFirefoxTerms()
    {
        if (BrowserManager.IsRunning()) { _ui.ShowInfo("请先关闭专用浏览器，再修改这个设置。"); return; }
        var on = _config.SkipFirefoxTerms;
        var text = on
            ? "现在会跳过「欢迎使用 Firefox」弹窗。\n\n改回让 Firefox 照常弹出吗？"
            : FirefoxTermsQuestion;
        if (!_ui.Confirm(text, on
            ? new("恢复 Firefox 欢迎弹窗？", OkText: "恢复弹窗", CancelText: "不改")
            : new("跳过 Firefox 欢迎弹窗？", OkText: "跳过（同意条款）", CancelText: "保留弹窗"))) return;
        ApplyFirefoxTerms(!on);
    }

    private void ApplyFirefoxTerms(bool skip)
    {
        try
        {
            GuardConfigStore.SetBrowserSkipTermsOfUse(_config, skip);
            if (BrowserManager.IsInstalled && !BrowserManager.IsRunning())
            {
                if (BrowserManager.WritePolicies(_config.Mihomo.ProtectedListener.Port, _config.BrowserPrivateMode, skip) is { } error)
                { Log("没能保存 Firefox 欢迎弹窗的设置：" + error); return; }
                _controller.AcceptBrowserPolicies();
            }
            try { _audit.Write("firefox_terms", new { skip }); } catch { }
            Log(skip ? "以后打开专用浏览器时会跳过 Firefox 欢迎弹窗。" : "专用浏览器会照常弹出 Firefox 欢迎弹窗。");
        }
        catch (Exception ex) { Log("没能保存 Firefox 欢迎弹窗的设置：" + ex.Message); }
    }
}
