using Aeg.Core.WebUi;

namespace Aeg.Launcher;

internal sealed class MainWebBackend : IWizardBackend, IDisposable
{
    private readonly object sync = new();
    private readonly GuardSession session;
    private readonly WebConfirm confirm;
    private readonly System.Threading.Timer timer;
    private Action<string>? post;
    private DateTime lastPush = DateTime.MinValue;
    private bool disposed, operating, initialized, generationDirty = true;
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
            Run(async () =>
            {
                switch (command.Kind)
                {
                    case UiCommandKind.Launch: await session.LaunchAsync(command.Args["target"]); break;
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
                UiCommandKind.Launch => session.CanReuseRecentCheck() ? "正在启动…" : "正在检查并准备启动…", UiCommandKind.TestToolsExit => "正在测速…",
                UiCommandKind.AddToolProgram or UiCommandKind.RemoveToolProgram or UiCommandKind.SetToolsRestrict or UiCommandKind.AddToolCandidate => "正在更新开发工具出口…",
                UiCommandKind.ListToolCandidates => "正在查找电脑上的程序…",
                _ => "正在处理…"
            });
        }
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
