using System.Diagnostics;
using Aeg.Core;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    private readonly List<(RegisteredWaitHandle Wait, EventWaitHandle Handle)> _requests = new();
    public void ListenForRequests(Action<string> receive)
    {
        if (_requests.Count > 0) return;
        foreach (var request in Program.Requests)
        {
            var handle = new EventWaitHandle(false, EventResetMode.AutoReset, Program.EventName(request));
            var wait = ThreadPool.RegisterWaitForSingleObject(handle, (_, _) => { if (!_disposed) receive(request); }, null, Timeout.Infinite, false);
            _requests.Add((wait, handle));
        }
    }
    public void SetNodePolicy(string? failover, string? source)
    {
        try
        {
            using var change = ChangeLock.TryEnter(_config, ChangeLock.GuiWaitMs);
            if (change is null) { Log("其他操作正在进行，稍后再试"); return; }
            GuardConfigStore.SetNodePolicy(_config, failover, source);
        }
        catch (Exception ex) { Log("保存设置失败：" + ex.Message); }
    }
    public async Task MenuAsync(string action)
    {
        if (!SessionSnapshot.MenuActions.Contains(action, StringComparer.Ordinal)) throw new ArgumentException("Unknown menu action", nameof(action));
        switch (action)
        {
            case "reselectLine": await ReselectLineAsync(); break;
            // W47: both read the remembered program again when the lines came from one.
            case "rereadVerge": await RereadVergeAsync(); break;
            case "updateSubscription": if (_config.LineSource is not null) await RereadLineSourceAsync(); else await UpdateSubscriptionAsync(); break;
            case "changeLineSource": await OpenLineSourcePickerAsync(); break;
            case "switchPinned": await SwitchPinnedAsync(); break;
            case "openLink": OpenLink(); break;
            case "reinstallBrowser": await ReinstallBrowserAsync(); break;
            case "firefoxTerms": await Task.Run(ToggleFirefoxTerms); break;
            case "autoStart": await Task.Run(ToggleAutoStart); break;
            case "openHistory": OpenHistory(); break;
            case "newHosts": ShowNewHostsRequested?.Invoke(); break;
            case "exportStatus": ExportStatus(); break;
            case "openLogDir": OpenLogDir(); break;
            case "exportLogs": ExportDiagLogs(); break;
            case "firewallSelfTest": await RunFirewallSelfTestAsync(); break;
            case "environmentCheck": EnvironmentCheck(); break;
            case "resetQuarantine": await ResetQuarantineAsync(); break;
            case "disarm": await DisarmAsync(); break;
            case "restoreAutoTimeZone": RestoreWindowsAutoTimeZone(); break;
            case "disableAutoTimeZone": RetryDisableAutoTimeZone(); break;
            case "exit": RequestExit(); break;
            case "convertToBuiltin": await ConvertToBuiltinAsync(); break;
            case "cleanVergeRemnant": await CleanVergeRemnantAsync(); break;
            // W48: separate small tool; both modes.
            case "fixBrowsing": OpenBrowsingRepair(); break;
            case "dismissBrowsingHint": DismissBrowsingHint(); break;
        }
    }
    public async Task ReselectLineAsync()
    {
        if (!BeginBusy("正在重新选择线路…")) return;
        try { if (_ui.ReselectLine(_config, _audit)) { GuardConfigStore.Refresh(_config); ValidateAccountLines(); Log("节点选择已更新并通过验证"); await RefreshRouteAsync(); } }
        finally { EndBusy(); }
    }
    /// <summary>
    /// "重新从 Clash Verge 读取线路" / W47 "从 X 重新读取线路": the remembered program (none recorded:
    /// Clash Verge, as before), through the same staged transaction as subscription updates.
    /// </summary>
    public Task RereadVergeAsync() => RereadLineSourceAsync();
    public async Task SwitchPinnedAsync()
    {
        if (_config.Mihomo.FailoverMode == "fixed" && !_ui.Confirm("现在设置的是「不自动换线路」。确定手动换到下一条备用线路吗？", new("换线路"))) return;
        await RunRemedyAsync(Remediation.Failover);
    }
    public Task ReinstallBrowserAsync() => RunRemedyAsync(Remediation.ReinstallBrowser);
    public void RequestExit() => ExitRequested?.Invoke();
    public void OpenLink()
    {
        // 自动识别剪贴板中合法的 Claude 登录/网页链接并预填，减少手动粘贴步骤。
        string? prefill = null;
        try
        {
            var clip = ClipboardText.TryGetLink();
            if (clip is not null && BrowserManager.IsAllowedUrl(clip.AbsoluteUri, _config.Dns.ClaudeDomains, out var allowed))
                prefill = allowed!.AbsoluteUri;
        }
        catch { }
        var hint = prefill is not null
            ? "已识别剪贴板里的 Claude 链接，可直接点「打开」："
            : "在专用浏览器中打开 Claude 链接（https://claude.ai/...）：";
        var text = _ui.AskText("在专用浏览器中打开链接", hint, okText: "打开", initialText: prefill);
        if (text is not null) OpenLoginLink(text);
    }
    public bool OpenLoginLink(string text)
    {
        if (_controller.ProtectionRemoved) { Log(ProtectionWatch.RemovedNotice); return false; }
        if (AccountsBlocked()) return false;
        if (!BrowserManager.IsAllowedUrl(text, _config.Dns.ClaudeDomains, out var uri))
        {
            _ui.ShowInfo("只能打开 https:// 开头、属于 Claude 域名的链接：\n  " + string.Join("、", _config.Dns.ClaudeDomains) + "（含其子域名）。\n\n其他链接请用普通浏览器打开。");
            return false;
        }
        if (!BrowserManager.IsInstalled) { Log("专用浏览器未安装，无法打开链接。"); return false; }
        if (_controller.State is not (GuardState.Ready or GuardState.Running or GuardState.Armed or GuardState.Launching))
        { Log("检查还没通过，请先点「一键修复」，再打开链接。"); return false; }
        try
        {
            LaunchCurrentAccountWeb(uri!.AbsoluteUri);
            _audit.Write("open_link", new { host = uri.Host });
            Log($"已在专用浏览器中打开 {uri.Host} 的链接。"); return true;
        }
        catch (Exception ex) { Log("打开链接失败: " + ex.Message); return false; }
    }
    public event Action? ShowNewHostsRequested;

    public void OpenHistory()
    {
        try
        {
            var directory = Path.GetDirectoryName(TrafficWatch.RecordPath)!;
            Directory.CreateDirectory(directory);
            OpenFolder(directory);
        }
        catch (Exception ex) { Log("打开 Claude 访问记录失败: " + ex.Message); }
    }
    public void EnvironmentCheck() => _ui.ShowEnvironment(_config.Path);
    public async Task ResetQuarantineAsync() { await RunPolicyAsync("reset", "重置隔离"); await CheckAsync(true); }
    public async Task DisarmAsync()
    {
        if (_ui.Confirm("撤销全部保护？\n\n会删除防火墙和域名保护规则。之后 Claude 一旦没走固定线路，就可能暴露你的真实网络。", new("撤销全部保护？", Warning: true, DefaultNo: true, OkText: "撤销保护")))
            await RunPolicyAsync("disarm", "撤销全部保护");
    }
    public async Task DisconnectAsync()
    {
        if (_ui.Confirm("让 Claude 断网？\n\nClaude 会马上断网，正在运行的 Claude 程序会被关闭。", new("让 Claude 断网？", Warning: true, OkText: "断网"))) await StopAsync();
    }
    public async Task CopyHelpInfoAsync()
    {
        var diag = _controller.CurrentDiagSnapshot;
        var outcome = diag.Outcome ?? _lastOutcome;
        var facts = diag.Facts;
        var sensitiveNames = CollectSensitiveNodeNames();
        var text = await Task.Run(() => HelpInfo.Build(_config, null, outcome, WebUiRuntime.Check().Version, facts, allowLiveFacts: false, sensitiveNames: sensitiveNames));
        _ui.CopyText(text);
    }
    public async Task RunFirewallSelfTestAsync()
    {
        if (!_ui.Confirm("自检会临时测试防火墙能不能拦住直接连接，不影响正在用的 Claude，约需几十秒，会弹出一次 Windows 确认。继续吗？", new("防火墙自检", Plain: true))) return;
        if (!BeginBusy("正在运行防火墙自检，将请求管理员权限……")) return;
        try
        {
            var exe = ToolPaths.AegCli;
            if (exe is null) { _ui.ShowInfo("找不到 aeg.exe。"); return; }
            var (ok, output) = await Task.Run(() => ToolPaths.RunElevated(exe, $"selftest --config \"{_config.Path}\""));
            var report = Aeg.Core.Policy.FirewallSelfTest.Read();
            if (report is null || report.Time < DateTimeOffset.Now.AddMinutes(-10)) { _ui.ShowInfo("自检未完成：" + output); return; }
            _ui.ShowFirewallReport(report);
            Log(ok ? "防火墙自检完成。" : "防火墙自检存在失败项。");
        }
        finally { EndBusy(); }
        await CheckAsync(false);
    }
}
