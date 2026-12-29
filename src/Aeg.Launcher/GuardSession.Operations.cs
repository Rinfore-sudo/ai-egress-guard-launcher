using System.Diagnostics;
using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Usage;
using Aeg.Core.WebUi;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    private enum Target { Browser, Desktop, Code }
    private sealed record RouteChoice(string Mode, string? Node, string Text);
    internal Task<LaunchResult> LaunchCodeSelectionAsync(Func<CodeSessionLaunch?> resolve)
    {
        ArgumentNullException.ThrowIfNull(resolve);
        return LaunchCoreAsync(Target.Code, resolveCodeSelection: resolve);
    }

    private async Task<LaunchResult> LaunchCoreAsync(Target target, string? browserUrl = null, Func<CodeSessionLaunch?>? resolveCodeSelection = null)
    {
        var snapshot = Snapshot;
        if (snapshot.ProtectionRemoved || snapshot.AccountRecoveryPending || snapshot.Quarantined) { Log(snapshot.StatusText); return LaunchResult.Failed; }
        // Tray / Start-menu launches have no page to show the reason, so say it in a dialog too.
        if (target is Target.Desktop or Target.Code && _controller.DesktopUpdate.BlocksDesktop) { Log(DesktopUpdateSession.Reason); _ui.ShowInfo(DesktopUpdateSession.Reason); return LaunchResult.Failed; }
        if (target == Target.Browser) await CancelKycAndWaitAsync();
        if (target is Target.Desktop or Target.Code && AccountLaunchDenied(target) is { } reason) { Log(reason); _ui.ShowInfo(reason); return LaunchResult.Failed; }
        if (target == Target.Desktop && DesktopSwapEnabled &&
            AccountStore.Read<Aeg.Core.Accounts.DesktopCatalog>("desktop.json")?.Workspaces.GetValueOrDefault(AccountStore.Current.Id) is null)
            return (await SwitchAccountAsync(AccountStore.Current.Id, resync: true)).Ok ? LaunchResult.Started : LaunchResult.Failed;
        // W44: a check that passed moments ago (or a healthy running monitor) stands for this launch.
        var reuse = CanReuseRecentCheck();
        if (!BeginBusy(reuse ? "正在启动…" : "正在检查并准备启动…")) return LaunchResult.Failed;
        var result = LaunchResult.Failed;
        try
        {
            PreflightOutcome? outcome;
            if (reuse && _controller.TryReuseRecentCheck(out var recent))
            {
                Log("刚检查过，直接启动。");
                outcome = recent;
            }
            else
            {
                outcome = await Task.Run(() => _controller.PrepareLaunch());
                if (outcome is not null)
                {
                    RenderOutcome(outcome);
                }
            }
            if (target is Target.Desktop or Target.Code && _controller.DesktopUpdate.BlocksDesktop) { Log(DesktopUpdateSession.Reason); return LaunchResult.Failed; }
            if (_controller.ProtectionRemoved || outcome is null || outcome.BlocksLaunch || _controller.State == GuardState.Quarantined)
            {
                Log("还有问题没解决：点「一键修复」，完成后再点一次刚才的按钮。");
                return LaunchResult.Failed;
            }
            // W50: the time zone is settled (asked, or switched) before any Claude program starts.
            var gate = await Task.Run(TimeZoneGateBeforeLaunch);
            if (!gate.Launch)
            {
                var text = gate.Message ?? TimeZoneGate.NotDecided;
                Log(text);
                if (gate.Message is not null) _ui.ShowInfo(text);
                return LaunchResult.Failed;
            }

            if (_controller.ProtectionRemoved || _controller.NeedsProtectionRecovery || ClashHost.IsQuarantined(_config)
                || _controller.State is GuardState.Quarantined or GuardState.Quarantining)
            {
                Log("处于隔离或保护未完整状态，需先恢复后再启动");
                return LaunchResult.Failed;
            }

            switch (target)
            {
                case Target.Desktop:
                    if (!_controller.MarkLaunching()) return LaunchResult.Failed;
                    try
                    {
                        var exitZone = _controller.LastPreflight?.EgressTimeZone ?? _accountExitTimeZone;
                        try
                        {
                            var hygiene = await Task.Run(() => new Aeg.Core.Checks.HostHygieneInspector().Inspect(_config));
                            if (hygiene.HighCount > 0)
                                Log($"防关联提示：检测到本机存在 {hygiene.HighCount} 项高暴露环境特征，原生 Desktop 可读取本机环境；若需强隔离建议使用「打开 Claude 网页」，详情见「设置 → 本机防关联与环境卫生体检」。");
                        }
                        catch { }
                        var desktop = await Task.Run(() => AppLauncher.LaunchDesktop(_config, _controller.Apps, restartIfRunning: true, exitIanaTimeZone: exitZone));
                        Log(desktop.Detail);
                        result = desktop.Result;
                        if (desktop.Result != LaunchResult.Started) return desktop.Result;
                    }
                    finally
                    {
                        if (_controller.State == GuardState.Launching && !_controller.NeedsProtectionRecovery)
                            _controller.MarkArmed();
                    }
                    break;

                case Target.Code:
                {
                    CodeSessionLaunch? selection = null;
                    if (resolveCodeSelection is not null)
                    {
                        // 安全检查结束后重新解析当前选择；旧记录失效时不退回默认目录启动。
                        selection = await Task.Run(resolveCodeSelection);
                        if (selection is null || string.IsNullOrWhiteSpace(selection.WorkingDirectory))
                        {
                            Log("项目目录或会话已不可用，未启动 Claude Code");
                            return LaunchResult.Failed;
                        }
                        if (_controller.DesktopUpdate.BlocksDesktop)
                        {
                            Log(DesktopUpdateSession.Reason);
                            return LaunchResult.Failed;
                        }
                    }
                    if (!_controller.MarkLaunching()) return LaunchResult.Failed;
                    try
                    {
                        var code = await Task.Run(() => AppLauncher.LaunchCodeConsole(_config, selection?.WorkingDirectory,
                            _controller.Apps.ToList(), selection?.SessionId));
                        Log(code.Detail);
                        result = code.Result;
                        if (resolveCodeSelection is not null && result != LaunchResult.Started) return result;
                        if (resolveCodeSelection is null) _ui.ShowLoginLinkInput();
                        Log("Claude Code 要求登录时，复制终端里的登录链接，用「更多 → 在专用浏览器中打开链接」打开。");
                    }
                    finally
                    {
                        if (_controller.State == GuardState.Launching && !_controller.NeedsProtectionRecovery)
                            _controller.MarkArmed();
                    }
                    break;
                }

                case Target.Browser:
                    if (!BrowserManager.IsInstalled)
                    {
                        Log("专用浏览器未安装：点「一键修复」，或「更多 → 修复专用浏览器」。");
                        return LaunchResult.NotInstalled;
                    }
                    await Task.Run(AskFirefoxTermsOnce);
                    if (!_controller.MarkLaunching()) return LaunchResult.Failed;
                    try
                    {
                        await Task.Run(() => LaunchCurrentAccountWeb(browserUrl ?? BrowserManager.DefaultUrl));
                        Log(_config.BrowserPrivateMode != false ? "已打开专用浏览器（隐私模式：关闭后不保留登录）。" : "已打开专用浏览器。");
                        result = LaunchResult.Started;
                    }
                    finally
                    {
                        if (_controller.State == GuardState.Launching && !_controller.NeedsProtectionRecovery)
                            _controller.MarkArmed();
                    }
                    break;
            }
            if (!_monitorManuallyDisabled) SetMonitor(true);
        }
        catch (Exception ex)
        {
            Log(resolveCodeSelection is null ? "启动失败: " + ex.Message : "未能启动受保护的 Claude Code 终端");
        }
        finally
        {
            EndBusy();
        }
        return result;
    }

    internal async Task CheckAsync(bool includeProbe)
    {
        if (!BeginBusy("正在检查…")) return;
        try
        {
            var outcome = await Task.Run(() => _controller.RunPreflight(includeProbe));
            if (_controller.NeedsProtectionRecovery && outcome is { BlocksLaunch: false })
            {
                var recovery = await Task.Run(() => _controller.RecoverProtectionDetailed(outcome));
                outcome = recovery.Outcome ?? _controller.LastPreflight;
                if (!recovery.Ok && !string.IsNullOrWhiteSpace(recovery.Detail))
                    Log("未能恢复保护状态：" + recovery.Detail);
            }
            if (outcome is not null) RenderOutcome(outcome);
            Publish();
            await RefreshRouteAsync();
        }
        finally
        {
            EndBusy();
        }
    }

    public async Task RepairAsync()
    {
        if (_accountRecoveryFailed && _lastOutcome?.Results.Any(r => r.Id == "PF-10" && r.Detail == BrowserRepair.MissingDetail) == true)
        { await ReinstallBrowserAsync(); return; }
        if (_controller.DesktopUpdate.BlocksDesktop) { await ReauthorizeDesktopAsync(manual: true); return; }
        if (!BeginBusy("一键修复：正在准备…")) return;
        var restartAgreed = false;
        try
        {
            if (BuiltinSetup.NeedsCoreReinstall(_config, AuditLog.UserDataDir()))
            {
                SetBusyText("一键修复：正在恢复自带内核…");
                var data = AuditLog.UserDataDir();
                BuiltinSetup.RestoreSubscription(data);
                _builtinHost ??= BuiltinHostChannel.Serve(_config);
                if (!File.Exists(BuiltinPaths.For(data).Subscription))
                {
                    CoreHost.SetQuarantined(_config, true);
                    // 0.19.17 removed the subscription along with all core files. Let the
                    // user supply it here so retained accounts never require manual file edits.
                    var input = _ui.AskText("恢复自带内核", "旧版卸载删除了线路资料，请重新粘贴原订阅链接：");
                    if (string.IsNullOrWhiteSpace(input)) return;
                    SetBusyText("一键修复：正在下载线路订阅…");
                    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(100));
                    var download = await BuiltinSubscription.StageAsync(new Uri(input.Trim()), _config, deadline.Token);
                    try
                    {
                        SetBusyText("一键修复：正在恢复自带内核…");
                        var restored = await Task.Run(() => new BuiltinTransaction().Apply(_config, download, null, false));
                        Log(restored.Detail);
                        if (!restored.Ok) return;
                    }
                    finally
                    {
                        File.Delete(download.StagedPath);
                        File.Delete(Path.Combine(Path.GetDirectoryName(download.StagedPath)!, "subscription.dat"));
                    }
                }
                else
                {
                    var restored = await Task.Run(() => BuiltinSetup.RestoreCore(_config, data));
                    Log(restored.Detail);
                    if (!restored.Ok) return;
                }
            }
            if (_config.Clash.Mode == "builtin")
            {
                HostResult? startAttempt = null;
                var dnsBefore = _config.Dns.MihomoDnsListen;
                if (_builtinHost is null)
                {
                    SetBusyText("一键修复：正在启动自带内核…");
                    try { startAttempt = await Task.Run(StartBuiltinHost); }
                    catch (Exception ex)
                    {
                        Log("启动自带内核失败：" + ex.Message);
                        startAttempt = HostResult.Failure("host-start", ex.Message);
                    }
                }
                else if (CoreHost.ReadIdentity(_config) is not { } liveId
                    || BuiltinDns.HasExternalPort53Conflict(_config, liveId)
                    || BuiltinTransaction.InspectConfig(_config) == ScriptState.Stale)
                {
                    SetBusyText("一键修复：正在启动自带内核…");
                    startAttempt = await Task.Run(() => CoreHost.EnsureStarted(_config));
                    if (!startAttempt.Ok) Log("自带内核未能启动：" + startAttempt.Detail);
                    else if (startAttempt.Code == "started-closed") Log(startAttempt.Detail);
                }

                if (!string.Equals(dnsBefore, _config.Dns.MihomoDnsListen, StringComparison.OrdinalIgnoreCase))
                    Log($"自带内核 DNS 已自动切换至 {_config.Dns.MihomoDnsListen} 以避开本机 53 端口占用。");

                if (CoreHost.ReadIdentity(_config) is null && startAttempt is { Ok: false } && startAttempt.Code != "confirm-overwrite")
                {
                    Log("一键修复已中止：自带内核未能启动，后续修复无法继续。请先按上方提示处理后，再点「一键修复」。");
                    Publish();
                    return;
                }
            }
            // Always from a fresh check: the last result may predate the fault being repaired.
            var checkRound = 0;
            var outcome = await LaunchFlow.RepairAsync(_config, async () =>
            {
                SetBusyText(checkRound++ == 0 ? "一键修复：正在检查…" : "一键修复：正在复查保护状态…");
                var checkedOutcome = await Task.Run(() => _controller.RunPreflight(true));
                if (checkedOutcome is not null) RenderOutcome(checkedOutcome);
                return checkedOutcome;
            }, () => Task.Run(() => Remediation.ScriptLooksHandEdited(_config)), async step =>
            {
                if (_config.Clash.Mode == "builtin" && CoreHost.ReadIdentity(_config) is null
                    && step.Stage is RepairStage.Quick or RepairStage.Switch or RepairStage.Admin)
                {
                    Log("自带内核尚未运行，已停止后续依赖内核的修复步骤（避免无效提权）。");
                    return new RepairAttempt(Stop: true);
                }
                var skip = new HashSet<RemedyKind>();
                if (step.Fixes.Any(f => f.RestartsClash) && !restartAgreed && ClaudeLooksActive())
                {
                    var go = _ui.Confirm("修复需要重启 Clash，正在使用的 Claude 会断开十几秒（期间不会泄露，也不会被隔离）。\n\n继续吗？", new("一键修复"));
                    if (go != true)
                    {
                        skip.UnionWith(step.Fixes.Where(f => f.RestartsClash).Select(f => f.Kind));
                        return new RepairAttempt(skip.ToArray());
                    }
                    restartAgreed = true;
                }

                SetBusyText(LaunchFlow.RepairProgressText(step));
                switch (step.Stage)
                {
                    case RepairStage.Admin:
                        // Off the UI thread: this waits for the UAC prompt and the elevated process.
                        var label = step.Fixes[0].Label;
                        var aeg = ToolPaths.AegCli;
                        if (aeg is null)
                        {
                            Log("找不到 aeg.exe，无法执行提权操作。");
                            skip.Add(RemedyKind.ArmPolicy);
                            break;
                        }
                        Log($"执行 {label}（将请求管理员权限）…");
                        var (armed, output) = await Task.Run(() => ToolPaths.RunElevated(aeg, $"protect --config \"{_config.Path}\""));
                        Log(armed ? $"{label}完成" : $"{label}失败: {output}");
                        if (!armed) skip.Add(RemedyKind.ArmPolicy);
                        else _protectionDisarmed = false;
                        break;

                    case RepairStage.Decide:
                        var fix = step.Fixes[0];
                        skip.Add(fix.Kind); // one question per run, whatever the answer
                        if (fix.Kind == RemedyKind.ConfirmEgress)
                        {
                            await ConfirmEgressCoreAsync();
                        }
                        else if (fix.Kind == RemedyKind.OpenFirewallSettings)
                        {
                            Log(_controller.ApplyRemedy(fix.Kind).Detail);
                        }
                        else if (ConfirmRemedy(fix, out var overwrite))
                        {
                            var one = new[] { fix };
                            var applied = await Task.Run(() => _controller.ApplyFixes(one, overwrite));
                            if (applied.Any(r => r.Remedy.Kind == RemedyKind.InstallBrowser && !r.Result.Ok))
                                return new RepairAttempt(Stop: true);
                        }
                        break;

                    default:
                        var results = await Task.Run(() => _controller.ApplyFixes(step.Fixes));
                        if (results.Any(r => r.Remedy.Kind == RemedyKind.Reprovision && !r.Result.Ok)) skip.Add(RemedyKind.Reprovision);
                        if (results.Any(r => r.Remedy.Kind == RemedyKind.StartClash && !r.Result.Ok)) skip.Add(RemedyKind.StartClash);
                        if (results.Any(r => r.Remedy.Kind == RemedyKind.RollbackScript && !r.Result.Ok)) skip.Add(RemedyKind.RollbackScript);
                        break;
                }

                return new RepairAttempt(skip.ToArray());
            }, () => _exitCancellation.IsCancellationRequested, Log);

            if (_controller.NeedsProtectionRecovery && outcome is { BlocksLaunch: false })
            {
                SetBusyText("一键修复：正在恢复保护状态…");
                var recovery = await Task.Run(() => _controller.RecoverProtectionDetailed(outcome));
                outcome = recovery.Outcome ?? _controller.LastPreflight;
                if (!recovery.Ok && !string.IsNullOrWhiteSpace(recovery.Detail))
                    Log("一键修复：恢复保护状态失败：" + recovery.Detail);
                if (outcome is not null) RenderOutcome(outcome);
            }
            ReportRepair(outcome);
            Publish();
            await RefreshRouteAsync();
        }
        catch (Exception ex)
        {
            Log("一键修复失败: " + ex.Message);
        }
        finally
        {
            EndBusy();
        }
    }

    private void ReportRepair(PreflightOutcome? outcome)
    {
        if (outcome is null)
        {
            Log("一键修复结束：检查没有完成，见上面的日志。");
            return;
        }
        var left = outcome.Blocking.ToList();
        var stillIsolated = _controller.ProtectionRemoved || _controller.NeedsProtectionRecovery || ClashHost.IsQuarantined(_config);
        if (left.Count == 0 && !stillIsolated)
        {
            Log("一键修复完成：全部检查通过，可以启动。");
            return;
        }
        if (left.Count == 0)
        {
            var reason = _controller.LastRecoveryError ?? IsolationText.Banner(_controller.IsolationReason, false, false);
            Log("一键修复结束：基础检查通过，但保护恢复/解除隔离未完成：" + reason);
            return;
        }
        Log($"一键修复结束：还有 {left.Count} 项没解决，需要你处理：");
        foreach (var r in left)
            Log($"  {r.Title}：{r.Detail}。下一步：{LaunchFlow.NextStepFor(r, Remediation.For(r, _config, outcome).Any(f => f.Kind != RemedyKind.Recheck))}");
    }

    private static bool ClaudeLooksActive()
    {
        if (BrowserManager.IsRunning()) return true;
        var claude = Process.GetProcessesByName("claude");
        foreach (var p in claude) p.Dispose();
        return claude.Length > 0;
    }

    public async Task SetToolsExitAsync(string id)
    {
        var choice = ToolsChoices.FirstOrDefault(c => c.Id == id);
        if (choice is null) throw new ArgumentException("开发工具出口已变化，请刷新后重试", nameof(id));
        if (choice.Node is not null && choice.Node == _config.Mihomo.PinnedEgress && !_ui.Confirm("这个节点也是 Claude 的出口，开发工具会共用同一出口。继续吗？", new("共用出口", Warning: true))) { await RefreshRouteAsync(); return; }
        if (!BeginBusy("正在切换开发工具路由…")) return;
        try { var result = await Task.Run(() => Aeg.Core.Clash.GeneralRoute.ApplyTools(_config, choice.Node)); Log((result.Ok ? "完成：" : "失败：") + result.Detail); await RefreshRouteAsync(); }
        catch (Exception ex) { Log("切换失败：" + ex.Message); }
        finally { EndBusy(); }
    }

    public async Task ApplyRouteAsync(string mode, string? node)
    {
        var choice = new RouteChoice(mode, node, node ?? mode);
        if (choice.Node is not null && choice.Node == _config.Mihomo.PinnedEgress &&
            !_ui.Confirm("这个节点也是 Claude 的出口，其他应用的流量会和 Claude 共用同一 IP，可能带来账号关联风险。继续吗？", new("共用出口", Warning: true)))
        {
            await RefreshRouteAsync();
            return;
        }
        if (!BeginBusy(choice.Mode switch
            {
                "subscription" => "正在把其他应用改为按订阅规则…",
                "direct" => "正在把其他应用改回直连…",
                _ => "正在把其他应用切到所选节点…"
            })) return;
        try
        {
            var r = await Task.Run(() => Aeg.Core.Clash.GeneralRoute.Apply(_config, choice.Mode, choice.Node, _audit));
            Log((r.Ok ? "完成：" : "失败：") + r.Detail);
            await RefreshRouteAsync();
        }
        catch (Exception ex)
        {
            Log("切换失败: " + ex.Message);
        }
        finally
        {
            EndBusy();
        }
    }

    public async Task TestRouteDelayAsync()
    {
        if (!BeginBusy("正在测速（约 5 秒）…")) return;
        try
        {
            var delays = await Task.Run(() =>
            {
                using var client = Aeg.Core.Mihomo.MihomoClient.FromConfig(_config);
                return client.TestGroupDelay(_config.Clash.Mode == "builtin" ? Aeg.Core.Clash.ClashProvisioner.ToolsGroupName : Aeg.Core.Clash.ClashProvisioner.GeneralGroupName);
            });
            if (delays.Count == 0) Log("测速没有结果：Clash 配置可能还是旧版，或当前网络全部不通。");
            await RefreshRouteAsync(delays);
        }
        catch (Exception ex)
        {
            Log("测速失败: " + ex.Message);
        }
        finally
        {
            EndBusy();
        }
    }

    public async Task UpdateNodesAsync()
    {
        if (!BeginBusy("正在更新节点列表…")) return;
        try
        {
            var r = await Task.Run(() => _controller.SyncNodes(ChangeLock.GuiWaitMs));
            Log(r?.Detail ?? "读不到 Clash，节点列表没有更新。");
            if (r?.PinnedMissing == true) Log("当前固定节点已不在订阅里：点\"重新检查\"会自动切到候选节点。");
            await RefreshRouteAsync();
        }
        finally
        {
            EndBusy();
        }
    }

    public async Task RunRemedyAsync(Remedy remedy)
    {
        switch (remedy.Kind)
        {
            case RemedyKind.ConfirmEgress:
                await ConfirmEgressAsync();
                return;
            case RemedyKind.ArmPolicy:
                await RunPolicyAsync("protect", remedy.Label);
                return;
            case RemedyKind.Recheck:
                await CheckAsync(true);
                return;
        }

        if (!ConfirmRemedy(remedy, out var overwrite)) return;

        if (!BeginBusy($"正在执行：{remedy.Label}…")) return;
        RemedyResult result;
        try
        {
            result = await Task.Run(() => _controller.ApplyRemedy(remedy.Kind, overwrite));
        }
        finally
        {
            EndBusy();
        }
        Log((result.Ok ? "完成：" : "失败：") + result.Detail);
        if (remedy.Kind == RemedyKind.InstallBrowser)
        {
            await BrowserRepair.AfterAsync(result.Ok, _accountRecoveryFailed, RetryAccountRecoveryAsync, () => CheckAsync(true));
            return;
        }
        await CheckAsync(true);
    }

    private bool ConfirmRemedy(Remedy remedy, out bool overwrite)
    {
        overwrite = false;
        if (remedy.Kind == RemedyKind.Reprovision && Remediation.ScriptLooksHandEdited(_config))
        {
            var ow = _ui.Confirm("Clash 增强脚本被手动修改过。\n\n覆盖为启动器生成的版本吗？原文件会先备份。", new("覆盖增强脚本", Warning: true, DefaultNo: true));
            overwrite = ow == true;
            return overwrite;
        }
        if (remedy.RestartsClash && !_busy)
        {
            return _ui.Confirm($"{remedy.Label}需要重启 Clash，Claude 会断开几秒（期间不会泄露，也不会被隔离）。\n\n继续吗？", new(remedy.Label));
        }
        if (remedy.Kind == RemedyKind.InstallBrowser)
        {
            return true;
        }
        return true;
    }

    public async Task ConfirmEgressAsync()
    {
        if (_controller.LastPreflight?.NeedsEgressConfirmation != true) return;
        if (!BeginBusy("正在查询新出口的归属…")) return;
        bool confirmed;
        try
        {
            confirmed = await ConfirmEgressCoreAsync();
        }
        finally
        {
            EndBusy();
        }
        if (confirmed) await CheckAsync(true);
    }

    private async Task<bool> ConfirmEgressCoreAsync()
    {
        var ip = _controller.LastPreflight?.ProbeObserved;
        if (ip is null || _controller.LastPreflight?.NeedsEgressConfirmation != true) return false;
        var where = await Task.Run(() => Aeg.Core.Probe.EgressProbe.DescribeThroughListener(
            _config.Mihomo.ProtectedListener.Port, _config.Egress.ProbeTimeoutSec));

        // W43 E7: a line break in a line name or in the lookup answer must not add lines of its own here.
        var answer = _ui.Confirm($"当前固定节点：{UiText.Inline(_config.Mihomo.PinnedEgress)}\n" +
            $"探测到的出口：{UiText.Inline(ip)}\n" +
            $"归属：{(where is null ? "查询失败" : UiText.Inline(where))}\n\n" +
            "这个出口还没有被确认过。只有在你刚切换了节点、或知道该节点会轮换 IP 时才确认。\n" +
            "确认后，以后这个节点再出现这个 IP 就直接放行。\n\n确认为新出口吗？", new("确认新出口", DefaultNo: true));
        if (answer != true) return false;

        try
        {
            if (_controller.ConfirmObservedEgress()) return true;
            Log("没有可确认的出口（请先重新检查）。");
        }
        catch (Exception ex)
        {
            Log("写入配置失败: " + ex.Message);
        }
        return false;
    }

    public async Task StopAsync()
    {
        if (!BeginBusy("正在停止…")) return;
        try
        {
            var count = await Task.Run(() => AppLauncher.StopAll(_controller.Apps));
            Log($"已停止 {count} 个受保护进程。");
        }
        finally
        {
            EndBusy();
        }
    }

    public void ExportStatus()
    {
        try
        {
            var report = StatusReport.Build(new StatusReport.Input(
                DateTimeOffset.Now,
                _config,
                _controller.State,
                GuardStateText.For(_controller.State),
                _controller.LastPreflight ?? _lastOutcome,
                _controller.MonitorReport,
                _config.Clash.Mode == "builtin" ? null : Aeg.Core.Clash.SystemProxy.Read(_config).RegistryEnabled,
                RecentLog(80),
                _routeNode ?? "直连",
                  Traffic: _controller.Watch?.Snapshot(), RecentAudit: _audit.RecentEvents()));

            var dir = Path.Combine(AuditLog.UserDataDir(), "reports");
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, $"status-{DateTime.Now:yyyyMMdd-HHmmss}.txt");
            // Kept on this computer only and scrubbed like the help text: it carries line names and visited
            // hosts (PLAN-v2 3.8.10: visit records are not distributed with status exports). The main page
            // offers "复制求助信息" instead; this stays for the legacy window and maintainers.
            File.WriteAllText(path, Aeg.Core.Install.HelpInfo.Scrub(report), new System.Text.UTF8Encoding(true)); // BOM: Notepad-safe
            Log($"详细诊断已保存在本机：{path}（含线路名和访问过的网址，不要公开发送）");
        }
        catch (Exception ex)
        {
            Log("导出状态失败: " + ex.Message);
        }
    }

    internal bool CanReuseRecentCheck() => _controller.TryReuseRecentCheck(out _);

    public void OpenLogDir()
    {
        try
        {
            var dir = LauncherLogDir();
            Directory.CreateDirectory(dir);
            OpenFolder(dir);
        }
        catch (Exception ex) { Log("打开日志目录失败: " + ex.Message); }
    }

    /// <summary>打包最近 3 天的启动器日志、审计日志与求助信息快照为脱敏排障压缩包，并打开 logs 目录。</summary>
    public string? ExportDiagLogs()
    {
        try
        {
            var diag = _controller.CurrentDiagSnapshot;
            var outcome = diag.Outcome ?? _lastOutcome;
            var facts = diag.Facts;
            var sensitiveNames = CollectSensitiveNodeNames();
            var helpText = HelpInfo.Build(_config, null, outcome, WebUiRuntime.Check().Version, facts, allowLiveFacts: false, sensitiveNames: sensitiveNames);
            var path = BuildDiagArchive(AuditLog.UserDataDir(), LauncherLogDir(), helpText, DateTime.Now, sensitiveNames);
            Log($"排障日志包已导出：{Path.GetFileName(path)}（已脱敏，不含节点名称、IP 与账号密钥）");
            OpenFolder(LauncherLogDir());
            return path;
        }
        catch (Exception ex)
        {
            Log("导出排障日志包失败: " + ex.Message);
            return null;
        }
    }

    internal static string BuildDiagArchive(string dataDir, string logsDir, string helpText, DateTime now)
        => DiagArchive.Build(dataDir, logsDir, helpText, now);

    internal static string BuildDiagArchive(string dataDir, string logsDir, string helpText, DateTime now, IEnumerable<string>? sensitiveNames)
        => DiagArchive.Build(dataDir, logsDir, helpText, now, sensitiveNames);

    /// <summary>收集当前配置与账号资料中保存的所有代理节点名，用于脱敏屏蔽。</summary>
    internal IReadOnlyList<string> CollectSensitiveNodeNames()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string? value)
        {
            if (!string.IsNullOrWhiteSpace(value))
                names.Add(value.Trim());
        }

        Add(_config.Mihomo.PinnedEgress);
        foreach (var candidate in _config.Mihomo.CandidateEgress)
            Add(candidate);
        Add(_config.Mihomo.ToolsNode);
        Add(_config.Mihomo.GeneralNode);

        foreach (var choice in RouteChoices)
            Add(choice.Node);
        foreach (var choice in ToolsChoices)
        {
            if (choice.Id.StartsWith("node:", StringComparison.Ordinal))
                Add(choice.Id[5..]);
        }

        try
        {
            if (AccountStore.Enabled)
            {
                foreach (var account in AccountStore.Catalog().Accounts)
                {
                    foreach (var node in account.Line.Nodes)
                        Add(node);
                }
            }
        }
        catch
        {
        }

        return names.ToArray();
    }

    public async Task RunPolicyAsync(string command, string label)
    {
        if (!BeginBusy($"正在执行：{label}…")) return;
        var recheck = false;
        try
        {
        if (_config.Clash.Mode == "builtin" && command is "arm" or "protect" && !_config.BuiltinScopeAccepted)
        { Log("请先在向导或首页点「开启保护 / 一键修复」确认保护范围。"); return; }
        var aeg = ToolPaths.AegCli;
        if (aeg is null)
        {
            Log("找不到 aeg.exe，无法执行提权操作。");
            return;
        }

        if (_config.Clash.Mode == "builtin" && command is "arm" or "protect")
            GuardConfigStore.SetCompletionFlags(_config, protectionIncomplete: true);
        Log($"执行 {label}（将请求管理员权限）…");
        var (ok, output) = await Task.Run(() => ToolPaths.RunElevated(aeg, $"{command} --config \"{_config.Path}\""));
        Log(ok ? $"{label}完成" : $"{label}失败: {output}");
        if (!ok) return;

        if (command == "disarm") _protectionDisarmed = true;
        if (command is "arm" or "protect") _protectionDisarmed = false;
        recheck = true;
        }
        finally { EndBusy(); }
        if (recheck) await CheckAsync(false);
    }

    public async Task<bool> QuitBuiltinAsync()
    {
        var succeeded = false;
        lock (_sync)
        {
            if (_quittingBuiltin) return false;
            _quittingBuiltin = true;
        }
        try
        {
            _exitCancellation.Cancel();
            await CancelKycAndWaitAsync();
            var deadline = DateTime.UtcNow.AddSeconds(30);
            while (true)
            {
                lock (_sync) { if (!_busy && !_monitorBusy) break; }
                if (DateTime.UtcNow >= deadline) { Log("退出失败：当前操作未能在 30 秒内结束，请重试"); return false; }
                await Task.Delay(100);
            }
            if (_config.Clash.Mode != "builtin")
            {
                RestoreTimeZoneOnExit();
                // Stop the watchers off the UI thread (the builtin path does the same inside BuiltinLifecycle.Quit).
                // Stopping them from Dispose on the UI thread deadlocked: TrafficWatch waits for its loop, and the
                // loop was blocked posting a log line back to the UI thread (VM, Verge mode, host upgrade test).
                await Task.Run(DisposeController);
                succeeded = true; return true;
            }
            var ok = await Task.Run(() => BuiltinLifecycle.Quit(
                () => Aeg.Core.Clash.CoreHost.ConfirmStopped(_config), Aeg.Core.Win.ProcessStarter.StopAllOwned,
                StopBuiltinHost, DisposeController));
            if (!ok) Log("还没能完全退出，保护仍在运行。请再点一次退出。");
            if (ok) RestoreTimeZone();
            succeeded = ok;
            return ok;
        }
        finally { lock (_sync) { _quittingBuiltin = false; if (!succeeded) _exitCancellation = new CancellationTokenSource(); } Publish(); }
    }

    public async Task UpdateSubscriptionAsync()
    {
        if (!BeginBusy("正在更新订阅…")) return;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_exitCancellation.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(100));
            var result = await Task.Run(() => BuiltinSubscriptionUpdate.RunAsync(_config, deadline.Token));
            Log(result.Detail);
            ValidateAccountLines();
            await RefreshToolsAsync();
        }
        catch { Log("订阅更新失败，已保留原策略；可重试。"); }
        finally { EndBusy(); }
        await CheckAsync(true);
    }

    public async Task TestToolsDelayAsync()
    {
        if (_config.Clash.Mode != "builtin") { await TestRouteDelayAsync(); return; }
        if (!BeginBusy("正在测试开发工具节点…")) return;
        try
        {
            var delays = await Task.Run(() =>
            {
                using var client = MihomoClient.FromConfig(_config);
                return client.TestGroupDelay(BuiltinSetup.DelayGroup(_config));
            });
            await RefreshToolsAsync(delays);
        }
        catch { Log("工具节点测速失败，可重试。"); }
        finally { EndBusy(); }
    }
}
