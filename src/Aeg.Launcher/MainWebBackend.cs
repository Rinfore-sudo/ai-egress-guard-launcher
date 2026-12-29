using Aeg.Core.Apps;
using Aeg.Core.Usage;
using Aeg.Core.WebUi;

namespace Aeg.Launcher;

internal sealed class MainWebBackend : IWizardBackend, IDisposable
{
    private readonly object sync = new();
    private readonly GuardSession session;
    private readonly WebConfirm confirm;
    private readonly ClaudeCodeSessions codeSessions = new();
    private readonly ClaudeInstructionPresets codePresets = new();
    private readonly CodeEnvironmentInspector codeEnvironment = new();
    private readonly Aeg.Core.Checks.HostHygieneInspector hostHygiene = new();
    private readonly ClaudeConfigSwitches codeConfigSwitches = new();
    private Dictionary<string, string> codeConfigLabels = new(StringComparer.Ordinal);
    private readonly System.Threading.Timer timer;
    private Action<string>? post;
    private DateTime lastPush = DateTime.MinValue;
    private bool disposed, operating, initialized, readingCodeSessions, readingCodeConfig, generationDirty = true;
    private string? pendingLaunch;
    private string? operationText;
    private long generation = 1;
    public long Generation { get { lock (sync) return generation; } }
    internal GuardSession Session => session;
    internal bool IsBusy { get { lock (sync) return operating; } }

    internal MainWebBackend(GuardSession session, WebConfirm confirm)
    {
        this.session = session;
        this.confirm = confirm;
        session.Changed += OnChanged;
        timer = new System.Threading.Timer(_ => Flush(), null, Timeout.Infinite, Timeout.Infinite);
    }
    public void Start(Action<string> post)
    {
        lock (sync) { if (disposed) return; this.post = post; Schedule(); }
    }
    internal void Initialize(string? launch)
    {
        lock (sync) { if (initialized || disposed) return; initialized = true; }
        Run(async () =>
        {
            await session.StartAsync();
            if (launch is null) await session.RecheckAsync(); else await session.LaunchAsync(launch);
        }, text: "正在启动并检查…");
    }
    public void Handle(UiCommand command, Action<string> post)
    {
        lock (sync)
        {
            if (disposed) return;
            this.post = post;
            if (confirm.Blocks(command.Kind)) { Reply(command, false, "请先处理确认框"); return; }
            if (command.Kind != UiCommandKind.ConfirmReply && command.Generation != generation) { Reply(command, false, "界面已更新，请重试"); return; }
            if (!CommandSchema.ValidateArgs(command.Kind, command.Args, out _)) { Reply(command, false, "命令参数不正确"); return; }
            if (command.Kind == UiCommandKind.ConfirmReply) { confirm.Reply(command.Args["id"], command.Args["ok"] == "true"); return; }
            if (command.Kind == UiCommandKind.GetSnapshot) { Schedule(); return; }
            if (command.Kind == UiCommandKind.CancelKyc) { session.CancelKyc(); Reply(command, true, null); return; }
            // Read-only and local: answered even while another operation runs.
            if (command.Kind == UiCommandKind.GetUsage)
            {
                var range = command.Args["range"];
                _ = Task.Run(() =>
                {
                    string message;
                    try { message = MainMessages.Usage(session.UsageView(range)); }
                    catch (Exception ex) { try { session.Log("用量统计读取失败：" + ex.GetType().Name); } catch { } return; }
                    Send(message);
                });
                return;
            }
            if (command.Kind is UiCommandKind.GetCodeSessions or UiCommandKind.GetCodeTranscript)
            {
                if (readingCodeSessions) { Reply(command, false, "正在读取本地会话，请稍后重试"); return; }
                readingCodeSessions = true;
                _ = Task.Run(() => ReadCodeSessions(command));
                return;
            }
            if (command.Kind is UiCommandKind.GetCodeConfig or UiCommandKind.GetCodeEnvironment or UiCommandKind.GetHostHygiene)
            {
                // 确认期间保留原扫描所依据的状态，不用后台新值更新待确认操作。
                if (operating)
                { Reply(command, false, "当前操作尚未完成，请稍后再扫描"); return; }
                if (readingCodeConfig) { Reply(command, false, "正在读取本地配置，请稍后重试"); return; }
                readingCodeConfig = true;
                _ = Task.Run(() => ReadCodeConfig(command));
                return;
            }
            if (command.Kind == UiCommandKind.CheckKyc)
            {
                if (operating || !session.KycView().Available || session.KycView().Running) { Reply(command, false, session.KycView().Reason ?? "KYC 检查正在进行"); return; }
                _ = Task.Run(async () =>
                {
                    try { Reply(command, await session.CheckKycAsync(), null); }
                    catch { Reply(command, false, "KYC 检查：无法读取"); }
                });
                return;
            }
            if (command.Kind == UiCommandKind.Menu && command.Args["action"] == "exit")
            { _ = session.MenuAsync("exit"); return; }
            // W48: the separate repair window opens even while an operation runs.
            if (command.Kind == UiCommandKind.Menu && command.Args["action"] == "fixBrowsing")
            { _ = session.MenuAsync("fixBrowsing"); Reply(command, true, null); return; }
            // 只读诊断与日志导出在检查/修复阻塞或报错时也立即可用，且直接读取快照避免阻塞互斥锁。
            if (command.Kind == UiCommandKind.CopyHelpInfo)
            {
                _ = Task.Run(async () =>
                {
                    try { await session.CopyHelpInfoAsync(); Reply(command, true, "已复制"); }
                    catch (Exception ex) { Reply(command, false, ex.Message); }
                });
                return;
            }
            if (command.Kind == UiCommandKind.Menu && command.Args["action"] == "openLogDir")
            { _ = Task.Run(() => { session.OpenLogDir(); Reply(command, true, null); }); return; }
            if (command.Kind == UiCommandKind.Menu && command.Args["action"] == "exportLogs")
            {
                _ = Task.Run(() =>
                {
                    var exported = session.ExportDiagLogs();
                    Reply(command, exported is not null, exported is not null ? "已导出日志包" : "导出排障日志包失败，请查看日志");
                });
                return;
            }
            if (operating || session.Snapshot.Busy is not null) { Reply(command, false, "当前操作尚未完成，请稍后再试"); return; }
            if (readingCodeConfig && (command.Kind is UiCommandKind.ClearCodeEnvironment or UiCommandKind.RestoreCodeEnvironment
                or UiCommandKind.SetCodeConfigItem or UiCommandKind.ClearHostProxyRemnant or UiCommandKind.RestoreHostProxyRemnant))
            { Reply(command, false, "正在读取本地配置，请等扫描结束后重试"); return; }
            Run(async () =>
            {
                switch (command.Kind)
                {
                    case UiCommandKind.Launch: await session.LaunchAsync(command.Args["target"]); break;
                    case UiCommandKind.LaunchCodeProject:
                        try
                        {
                            var launch = await session.LaunchCodeSelectionAsync(() => codeSessions.ResolveLaunch(command.Args["key"]));
                            var started = launch == LaunchResult.Started;
                            Reply(command, started, started ? null : "未能启动，请刷新本地会话或检查保护状态");
                        }
                        catch { Reply(command, false, "未能启动本地项目"); }
                        return;
                    case UiCommandKind.SaveCodePreset:
                    case UiCommandKind.ApplyCodePreset:
                    case UiCommandKind.RestoreCodePreset:
                        WriteCodePreset(command);
                        return;
                    case UiCommandKind.ClearCodeEnvironment:
                    case UiCommandKind.RestoreCodeEnvironment:
                        WriteCodeEnvironment(command);
                        return;
                    case UiCommandKind.ClearHostProxyRemnant:
                    case UiCommandKind.RestoreHostProxyRemnant:
                        WriteHostProxyRemnant(command);
                        return;
                    case UiCommandKind.SetCodeConfigItem:
                        WriteCodeConfigItem(command);
                        return;
                    case UiCommandKind.Recheck: await session.RecheckAsync(); break;
                    case UiCommandKind.Repair: await session.RepairAsync(); break;
                    case UiCommandKind.ReauthorizeDesktop:
                        if (!await session.ReauthorizeDesktopAsync()) { Reply(command, false, session.Snapshot.DesktopUpdate?.Detail); return; }
                        break;
                    case UiCommandKind.SetToolsExit: await session.SetToolsExitAsync(command.Args["id"]); break;
                    case UiCommandKind.AddToolProgram: await session.AddToolProgramAsync(); break;
                    case UiCommandKind.RemoveToolProgram: await session.RemoveToolProgramAsync(command.Args["path"]); break;
                    case UiCommandKind.LaunchToolProgram: session.LaunchToolProgram(command.Args["path"]); break;
                    case UiCommandKind.SetToolsRestrict: await session.SetToolsRestrictAsync(command.Args["on"] == "true"); break;
                    case UiCommandKind.ListToolCandidates: await session.ListToolCandidatesAsync(); break;
                    case UiCommandKind.AddToolCandidate: await session.AddToolCandidateAsync(command.Args["list"], command.Args["index"]); break;
                    case UiCommandKind.ChooseLineSource: await session.ChooseLineSourceAsync(command.Args["source"]); break;
                    case UiCommandKind.OpenToolsTerminal: session.OpenToolsTerminal(); break;
                    case UiCommandKind.CopyToolsProxy: session.CopyToolsProxy(); break;
                    case UiCommandKind.TestToolsExit: await session.TestToolsDelayAsync(); break;
                    case UiCommandKind.SetMonitor: session.SetMonitor(command.Args["on"] == "true"); break;
                    case UiCommandKind.SetTimeZoneChoice: session.SetTimeZoneChoice(command.Args["choice"]); break;
                    case UiCommandKind.SetTimeZoneMode: session.SetTimeZoneMode(command.Args["mode"]); break;
                    case UiCommandKind.SetCodePrivacy: session.SetCodePrivacy(command.Args["key"], command.Args["on"] == "true"); break;
                    case UiCommandKind.SetFailoverMode: session.SetFailoverMode(command.Args["mode"]); break;
                    case UiCommandKind.DismissAutoTimeZoneNotice: session.DismissAutoTimeZoneNotice(); break;
                    case UiCommandKind.Menu: await session.MenuAsync(command.Args["action"]); break;
                    case UiCommandKind.CopyHelpInfo: await session.CopyHelpInfoAsync(); break;
                    case UiCommandKind.Disconnect: await session.DisconnectAsync(); break;
                    case UiCommandKind.OpenLoginLink:
                        if (!session.OpenLoginLink(command.Args["url"])) { Reply(command, false, "链接未打开，请查看日志"); return; }
                        break;
                    case UiCommandKind.EnableAccounts: session.EnableAccounts(command.Args["name"]); break;
                    case UiCommandKind.SetAccountsEnabled:
                        if (command.Args["on"] == "true") { Reply(command, false, "请输入第一个账号的名称后点「启用多账号」"); return; }
                        session.DisableAccounts(); break;
                    case UiCommandKind.TestAccountLine:
                        var tested = await session.TestAccountLineAsync(command.Args["line"]);
                        Reply(command, tested.Ok, tested.Error, test: tested); return;
                    case UiCommandKind.TestAccountLines:
                        var batch = await session.TestAccountLinesAsync(Aeg.Core.Accounts.AccountLineTests.ParseLines(command.Args["lines"]));
                        lock (sync) { if (!disposed) post?.Invoke(WizardMessages.Reply(new(command.RequestId, batch.Ok, null, null), batch)); }
                        return;
                    case UiCommandKind.AddAccount:
                        var added = session.AddAccount(command.Args["name"], Aeg.Core.Accounts.AccountLineTests.ParseLines(command.Args.GetValueOrDefault("lines"), command.Args.GetValueOrDefault("line")), command.Args["ackShared"] == "true");
                        Reply(command, added.Ok, added.Message, added.Code, added.SharedWith, untested: added.Untested, exitSummary: added.ExitSummary); return;
                    case UiCommandKind.RenameAccount: session.RenameAccount(command.Args["id"], command.Args["name"]); break;
                    case UiCommandKind.ConfirmIdentity:
                        var identity = await session.ConfirmIdentityAsync(command.Args["id"]);
                        Reply(command, identity.Ok, identity.Message, identity.Code); return;
                    case UiCommandKind.SetAccountLine:
                        var changed = session.SetAccountLine(command.Args["id"], Aeg.Core.Accounts.AccountLineTests.ParseLines(command.Args.GetValueOrDefault("lines"), command.Args.GetValueOrDefault("line"), command.Args.GetValueOrDefault("backups")), command.Args["ackShared"] == "true");
                        Reply(command, changed.Ok, changed.Message, changed.Code, changed.SharedWith, untested: changed.Untested, exitSummary: changed.ExitSummary); return;
                    case UiCommandKind.SwitchAccount:
                        var result = await session.SwitchAccountAsync(command.Args["id"], openDesktop: command.Args.GetValueOrDefault("openDesktop") != "false", timeZone: command.Args.GetValueOrDefault("timeZone"));
                        if (!result.Ok) { Reply(command, false, result.Message, result.Code); return; }
                        break;
                    case UiCommandKind.PrepareSwitch:
                        var preparation = await session.PrepareSwitchAsync(command.Args["id"]);
                        lock (sync) { if (!disposed) post?.Invoke(WizardMessages.Reply(new(command.RequestId, preparation.Ok, null, preparation.Message), preparation)); }
                        return;
                    case UiCommandKind.SetDesktopSwap: session.SetDesktopSwap(command.Args["on"] == "true"); break;
                    case UiCommandKind.RemoveAccount: session.RemoveAccount(command.Args["id"]); break;
                    case UiCommandKind.RetryAccountRecovery:
                        var recovery = await session.RetryAccountRecoveryAsync();
                        Reply(command, recovery.Ok || recovery.Recovered, recovery.Message, recovery.Code); return;
                    case UiCommandKind.ResyncAccount: await session.ResyncAccountAsync(); break;
                    case UiCommandKind.OpenKyc: session.OpenKyc(); break;
                    case UiCommandKind.OpenAccountLogin: await session.OpenAccountLoginAsync(); break;
                    case UiCommandKind.GetNewHosts: break;
                    case UiCommandKind.SetHostRoute:
                    {
                        var (ok, detail) = await session.SetHostRouteAsync(command.Args["host"], command.Args["action"]);
                        Reply(command, ok, detail);
                        return;
                    }
                    case UiCommandKind.OpenNewHostsDir: session.OpenNewHostsDir(); break;
                    // C6 (IP risk score) is out of PLAN-v3 scope and E1/E2 are CLI-only experiments (`aeg experiment`);
                    // the page no longer offers them, and a stale page must not trigger extra egress lookups.
                    case UiCommandKind.RefreshIpAdvice:
                    case UiCommandKind.RunExperiments:
                        Reply(command, false, "主界面不支持这个操作"); return;
                    default: Reply(command, false, "主界面不支持这个操作"); return;
                }
                Reply(command, true, command.Kind is UiCommandKind.CopyHelpInfo or UiCommandKind.CopyToolsProxy ? "已复制" : null);
            }, command, command.Kind switch {
                UiCommandKind.Recheck => "正在检查…", UiCommandKind.Repair => "正在修复…",
                UiCommandKind.PrepareSwitch => "正在检查线路…",
                UiCommandKind.Launch or UiCommandKind.LaunchCodeProject => session.CanReuseRecentCheck() ? "正在启动…" : "正在检查并准备启动…", UiCommandKind.TestToolsExit => "正在测速…",
                UiCommandKind.AddToolProgram or UiCommandKind.RemoveToolProgram or UiCommandKind.SetToolsRestrict or UiCommandKind.AddToolCandidate => "正在更新开发工具出口…",
                UiCommandKind.ListToolCandidates => "正在查找电脑上的程序…",
                _ => "正在处理…"
            });
        }
    }
    private void ReadCodeSessions(UiCommand command)
    {
        string? result = null;
        try
        {
            result = command.Kind == UiCommandKind.GetCodeSessions
                ? MainMessages.CodeSessions(command.RequestId, codeSessions.ReadRecent())
                : MainMessages.CodeTranscript(command.RequestId, codeSessions.ReadTranscript(command.Args["key"]));
        }
        catch { /* 会话读取失败只反馈概况，不把路径、正文或异常写入日志。 */ }
        lock (sync)
        {
            readingCodeSessions = false;
            if (disposed) return;
            if (result is null) Reply(command, false, "无法读取本地会话");
            else post?.Invoke(result);
        }
    }

    private void ReadCodeConfig(UiCommand command)
    {
        string? result = null;
        Dictionary<string, string>? labels = null;
        try
        {
            if (command.Kind == UiCommandKind.GetCodeEnvironment)
                result = MainMessages.CodeEnvironment(command.RequestId, codeEnvironment.Read(session.CodeProtectedListenerPort));
            else if (command.Kind == UiCommandKind.GetHostHygiene)
                result = MainMessages.HostHygiene(command.RequestId, hostHygiene.Inspect(session.Config));
            else
            {
                var inventory = codeConfigSwitches.Read(session.CodeConfiguration);
                labels = new(StringComparer.Ordinal);
                foreach (var entry in inventory.Servers)
                    if (entry.CanToggle && entry.Key is { Length: > 0 } key) labels[key] = "本地 Desktop MCP「" + entry.Name + "」";
                foreach (var entry in inventory.Skills)
                    if (entry.CanToggle && entry.Key is { Length: > 0 } key) labels[key] = "个人 Skill「" + entry.Name + "」";
                result = MainMessages.CodeConfig(command.RequestId, new { inventory, presets = codePresets.Read() });
            }
        }
        catch { /* 不把本地配置路径或内容加入日志。 */ }
        lock (sync)
        {
            readingCodeConfig = false;
            if (disposed) return;
            if (command.Kind == UiCommandKind.GetCodeConfig) codeConfigLabels = result is null ? new(StringComparer.Ordinal) : labels!;
            if (result is null) Reply(command, false, "无法读取本地 Claude 配置");
            else post?.Invoke(result);
        }
    }

    private void WriteCodeConfigItem(UiCommand command)
    {
        try
        {
            var key = command.Args["key"];
            string? label;
            lock (sync) label = codeConfigLabels.GetValueOrDefault(key);
            if (label is null) { Reply(command, false, "此项已变化，请刷新配置清单"); return; }
            var enabled = command.Args["enabled"] == "true";
            var action = enabled ? "恢复" : key.StartsWith("s-", StringComparison.Ordinal) ? "隐藏" : "停用";
            if (!confirm.Request($"将{action}{label}。只更改已核对的本地配置，并在写入前加密备份；不探测或启动任何 MCP 服务。",
                new GuardPrompt(action + "本地配置？", Warning: true, DefaultNo: true, OkText: "备份并" + action)))
            { Reply(command, false, "已取消，配置未更改"); return; }
            var result = codeConfigSwitches.SetEnabled(key, enabled, session.CodeConfiguration);
            Reply(command, result.Ok, result.Message);
        }
        catch { Reply(command, false, "未能更新本地配置，请刷新后重试"); }
    }

    private void WriteCodePreset(UiCommand command)
    {
        try
        {
            if (command.Kind != UiCommandKind.SaveCodePreset)
            {
                var restore = command.Kind == UiCommandKind.RestoreCodePreset;
                if (!confirm.Request("先备份当前文件，再更改全局 CLAUDE.md。内容会影响后续 Claude Code 会话，不改代理或 MCP 设置。",
                    new GuardPrompt(restore ? "恢复上一份全局指令？" : "切换全局指令预设？",
                        DefaultNo: true, OkText: restore ? "备份并恢复" : "备份并切换")))
                { Reply(command, false, "已取消，配置未更改"); return; }
            }
            var result = command.Kind switch
            {
                UiCommandKind.SaveCodePreset => codePresets.SaveCurrent(command.Args["name"]),
                UiCommandKind.ApplyCodePreset => codePresets.Apply(command.Args["id"]),
                _ => codePresets.Restore()
            };
            Reply(command, result.Ok, result.Message);
        }
        catch { Reply(command, false, "未能更新全局指令，请检查本地文件后再试"); }
    }

    private void WriteCodeEnvironment(UiCommand command)
    {
        var key = command.Args["key"];
        var restore = command.Kind == UiCommandKind.RestoreCodeEnvironment;
        try
        {
            if (!confirm.Request(restore
                    ? "只在同名用户变量目前不存在时恢复备份。新开的终端和其他应用可能受影响。"
                    : "先加密备份，再清理这个用户变量。不改系统变量；新开的终端和其他应用可能受影响。",
                new GuardPrompt(restore ? $"恢复用户变量 {key}？" : $"清理用户变量 {key}？",
                    Warning: true, DefaultNo: true, OkText: restore ? "恢复备份" : "备份并清理")))
            { Reply(command, false, "已取消，变量未更改"); return; }
            var result = restore ? codeEnvironment.RestoreUser(key) : codeEnvironment.ClearUser(key, session.CodeProtectedListenerPort);
            Reply(command, result.Ok, result.Message);
        }
        catch { Reply(command, false, "未能更新用户变量，请重新检查"); }
    }

    private void WriteHostProxyRemnant(UiCommand command)
    {
        var restore = command.Kind == UiCommandKind.RestoreHostProxyRemnant;
        try
        {
            if (!confirm.Request(restore
                    ? "仅在系统代理当前关闭时恢复之前备份的注册表代理地址记录（不会重新开启系统代理）。"
                    : "先用当前用户密钥加密备份，再删除关闭态系统代理残留的地址与 PAC 记录（保留 ProxyEnable=0）。",
                new GuardPrompt(restore ? "恢复系统代理残留备份？" : "备份并清除系统代理残留？",
                    Warning: true, DefaultNo: true, OkText: restore ? "恢复备份" : "备份并清除")))
            { Reply(command, false, "已取消，系统注册表未更改"); return; }
            var result = restore ? hostHygiene.RestoreProxyRemnant() : hostHygiene.ClearInactiveProxyRemnant();
            Reply(command, result.Ok, result.Message);
        }
        catch { Reply(command, false, "未能处理系统代理残留，请重新体检后再试"); }
    }
    internal void Send(string message) { lock (sync) { if (!disposed) post?.Invoke(message); } }
    internal void RequestLaunch(string target)
    {
        lock (sync)
        {
            if (disposed) return;
            if (operating || session.Snapshot.Busy is not null) { pendingLaunch = target; session.Log("已收到快捷方式的请求，当前操作结束后执行。"); return; }
            Run(async () => { await session.LaunchAsync(target); }, text: "正在检查并准备启动…");
        }
    }
    private void Run(Func<Task> work, UiCommand? command = null, string text = "正在处理…")
    {
        lock (sync) { if (disposed || operating) return; operating = true; operationText = text; Schedule(); }
        _ = Task.Run(async () =>
        {
            try { await work(); }
            catch (Exception ex) { session.Log("操作失败：" + ex.Message); if (command is not null) Reply(command, false, ex.Message); }
            finally
            {
                string? next;
                lock (sync) { operating = false; operationText = null; next = pendingLaunch; pendingLaunch = null; if (!disposed) Schedule(); }
                if (next is not null) RequestLaunch(next);
            }
        });
    }
    private void Reply(UiCommand command, bool ok, string? message, string? code = null,
        IReadOnlyList<string>? sharedWith = null, Aeg.Core.Accounts.AccountLineTest? test = null,
        IReadOnlyList<string>? untested = null, string? exitSummary = null)
    { lock (sync) { if (!disposed) post?.Invoke(command.Kind == UiCommandKind.PrepareSwitch
        ? WizardMessages.Reply(new(command.RequestId, ok, null, message), new Aeg.Core.Accounts.AccountSwitchPreparation(ok, null, message))
        : WizardMessages.Reply(new(command.RequestId, ok, null, message, code, sharedWith, untested, exitSummary), test)); } }
    private void OnChanged(SessionSnapshot snapshot)
    {
        string? next = null;
        lock (sync)
        {
            if (disposed) return;
            generationDirty = true;
            Schedule();
            // W54 P2-1：若此前因非 Run() 路径（如托盘断开/启动恢复）的 session.Snapshot.Busy 暂存了快捷方式启动，
            // 状态回到空闲时在此自动派发，不再永久滞留。
            if (!operating && snapshot.Busy is null && pendingLaunch is not null)
            {
                next = pendingLaunch;
                pendingLaunch = null;
            }
        }
        if (next is not null) RequestLaunch(next);
    }
    private void Schedule()
    {
        var delay = (int)Math.Max(1, 300 - (DateTime.UtcNow - lastPush).TotalMilliseconds);
        timer.Change(delay, Timeout.Infinite);
    }
    private void Flush()
    {
        lock (sync)
        {
            if (disposed || post is null) return;
            var elapsed = (DateTime.UtcNow - lastPush).TotalMilliseconds;
            if (elapsed < 300) { timer.Change((int)Math.Ceiling(300 - elapsed), Timeout.Infinite); return; }
            // Timer callback: an exception here terminates the process (0.19.11 VM crash mid-rollback).
            try { FlushCore(); }
            catch (Exception ex)
            {
                try { session.Log("界面刷新暂时失败，1 秒后重试（" + ex.GetType().Name + "）"); } catch { }
                try { timer.Change(1000, Timeout.Infinite); } catch (ObjectDisposedException) { }
            }
        }
    }
    private void FlushCore()
    {
        {
            var snapshot = session.Snapshot;
            lastPush = DateTime.UtcNow;
            if (operating && snapshot.Busy is null) snapshot = snapshot with { Busy = operationText };
            var accounts = MainAccounts.ReadSafely(session.AccountView, session.DesktopRecoveryLocations, snapshot.AccountRecoveryPending);
            // While a switch or startup recovery owns the records, an unreadable view means
            // "in progress", not "recovery failed" (0.19.11 VM showed the failure banner mid-recovery).
            if (accounts.RecoveryFailed && accounts.LastError is null && session.AccountOperationRunning)
                accounts = accounts with { RecoveryFailed = false, Recovering = true, Reason = "正在恢复上次中断的账号切换…" };
            snapshot = snapshot with { AccountRecoveryPending = snapshot.AccountRecoveryPending || accounts.RecoveryFailed };
            var view = MainViewBuilder.BuildView(snapshot, Application.ProductVersion) with
            {
                Accounts = accounts,
                Kyc = session.KycView(),
                Watchdog = session.WatchdogMainView(),
                NewHosts = session.NewHostsMainView(),
                LineSources = session.LineSourcesView(),
                BrowsingHint = session.BrowsingHintView(snapshot.Busy is not null),
                Settings = session.SettingsView()
            };
            view = view with { Tools = session.WithToolsExtras(view.Tools) };
            view = MainViewBuilder.WithIdentityWarnings(view);
            if (accounts.Enabled && accounts.Items.FirstOrDefault(x => x.IsOwner) is { } owner && accounts.Active != owner.Id)
                view = view with { Entries = view.Entries.Select(e => e.Id == "code" || e.Id == "desktop" && !accounts.DesktopSwap.Enabled ? e with { Ready = false, Reason = $"这个程序只属于账号「{owner.Name}」，切回该账号后可用" } : e).ToArray() };
            var gen = generationDirty ? ++generation : generation;
            generationDirty = false;
            post?.Invoke(MainMessages.Main(gen, view));
            timer.Change(10000, Timeout.Infinite);
        }
    }
    public void Dispose()
    {
        lock (sync) { if (disposed) return; disposed = true; timer.Dispose(); session.Changed -= OnChanged; }
        session.Dispose();
    }
}
