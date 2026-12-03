using System.Diagnostics;
using System.Text.RegularExpressions;
using Aeg.Core;
using Aeg.Core.Browser;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.WebUi;
using Aeg.Core.Win;

namespace Aeg.Launcher;

internal sealed class RealWizardBackend : IWizardBackend, IDisposable
{
    private readonly Control ui;
    private readonly string configPath, dataDir;
    private readonly object sync = new();
    private readonly CancellationTokenSource cancel = new();
    private IDisposable? host;
    private bool busy, disposed, pushed;
    private string step = "check", note = "正在检查电脑……";
    private DiscoveryReport? report;
    // W47: the programs found on this computer; the page names one by its id in this list.
    private LineSourceList? sources;
    private LineSourceEntry? selectedEntry;
    private string? selectedSource;
    private Uri? selectedUri;
    private string? selectedPath;
    private object? testing;
    // W49: the last failure on the line step stays on the page until the next action; "用这条线路" shows
    // that it is working; a program's extra subscriptions stay folded until opened.
    private string? lineError;
    private bool preparing;
    private readonly HashSet<string> expandedApps = new(StringComparer.Ordinal);
    private string? lastFailure;
    private HelpFactsSnapshot? helpFacts;
    private LegacySetupKind legacy;
    private LineTestResult? lineResult;
    private LineChoice? choice;
    private readonly List<(string label, string state, int seconds)> progressItems = new();
    private long lastProgressSeconds;
    private CompletionResult? completion;
    private string failureWhat = "开启保护没有完成";
    private readonly Stopwatch elapsed = new();
    public long Generation { get; private set; } = 1;

    // W46 B: present while a Verge-mode install is being switched to the bundled core.
    private readonly ConversionCarry? carry;

    internal RealWizardBackend(Control ui, string configPath, string dataDir)
    { this.ui = ui; this.configPath = configPath; this.dataDir = dataDir; carry = ConversionCarry.Read(dataDir); }

    public void Start(Action<string> post)
    {
        lock (sync) { if (disposed) return; if (busy || report is not null || step != "check") { Push(post); return; } Check(post); }
    }

    public void Handle(UiCommand command, Action<string> post)
    {
        if (command.Kind is UiCommandKind.SelectRegion or UiCommandKind.ToggleLine or UiCommandKind.MoveLine)
        {
            if (disposed) return;
            if (testing is not null) { Reply(post, command, false, "正在测试线路，请稍等"); return; }
            if (preparing) { Reply(post, command, false, "正在准备这条线路，请稍等"); return; }
            // W49: nothing the page sends goes unanswered.
            if (step != "line") { Push(post); Reply(post, command, false, WizardLineText.Stale); return; }
            switch (command.Kind)
            {
                case UiCommandKind.SelectRegion when lineResult is not null:
                    if (NodeAssessment.Countries(lineResult.Nodes).Contains(command.Args["region"])) choice = LineChooser.Default(lineResult.Nodes, command.Args["region"]); Push(post); break;
                case UiCommandKind.ToggleLine when choice is not null && lineResult is not null:
                    choice = LineChooser.Toggle(choice, lineResult.Nodes, command.Args["line"]); Push(post); break;
                case UiCommandKind.MoveLine when choice is not null:
                    choice = LineChooser.Move(choice, command.Args["line"], command.Args["dir"] == "up"); Push(post); break;
                default: Push(post); Reply(post, command, false, "请先选一个线路来源，等测试完成"); break;
            }
            return;
        }
        // W54 P1-8：subscription/file 会弹出模态对话框，不能在持 lock(sync) 期间调用 ui.Invoke(ShowDialog)。
        if (command.Kind == UiCommandKind.ChooseLineSource)
        {
            ChooseLineSourceOutsideLock(command, post);
            return;
        }
        // 只读诊断：向导忙碌/等待期间也可直接从快照瞬时复制求助信息，不再现场执行 PowerShell 扫描。
        if (command.Kind == UiCommandKind.CopyHelpInfo)
        {
            HelpFactsSnapshot? cachedFacts; CompletionResult? lastCompletion; string? lastErr;
            lock (sync)
            {
                if (disposed) return;
                cachedFacts = helpFacts; lastCompletion = completion; lastErr = lastFailure;
            }
            _ = Task.Run(() =>
            {
                try
                {
                    var help = HelpInfo.Build(File.Exists(configPath) ? GuardConfig.Load(configPath) : null,
                        lastCompletion?.Steps, null, WebUiRuntime.Check().Version, cachedFacts, allowLiveFacts: false)
                        + (lastErr is null ? "" : Environment.NewLine + "向导上次失败: " + lastErr);
                    ui.Invoke((Action)(() => ClipboardText.Set(help)));
                    Reply(post, command, true, "已复制，可以直接粘贴发给帮你安装的人");
                }
                catch { Reply(post, command, false, "复制失败，请重试"); }
            });
            return;
        }
        lock (sync)
        {
            try
            {
                if (disposed) return;
                if (busy) { Reply(post, command, false, testing is not null ? "正在测试线路，请稍等" : preparing ? "正在准备这条线路，请稍等" : "正在处理，请稍等"); return; }
                switch (command.Kind)
                {
                    case UiCommandKind.GetSnapshot: Push(post); break;
                    case UiCommandKind.WizardBack:
                        // W54 P1-10：真实响应向导「上一步」按钮。
                        if (step == "protect") { step = "line"; preparing = false; lineError = null; note = "到目前为止没有改动你的电脑"; Push(post); }
                        else if (step == "line") { step = "check"; testing = null; preparing = false; lineError = null; note = "到目前为止没有改动你的电脑"; Push(post); }
                        else Push(post);
                        break;
                    case UiCommandKind.Disconnect: Reply(post, command, false, "安装还没完成，没有可断开的保护"); break;
                    case UiCommandKind.FixIssue: Reply(post, command, false, "这一项要你自己处理，处理好以后点「重新检查」"); break;
                    case UiCommandKind.StartSetupCheck:
                        if (step == "failed") { step = "protect"; Push(post); }
                        else if (step == "check" && (report is null || report.HasBlock)) Check(post);
                        else if (step == "check") Run(post, command, () => EnterLineStep(command, post));
                        break;
                    case UiCommandKind.SelectLine when step == "line": Select(command, post); break;
                    case UiCommandKind.RetestLines when step == "line":
                        if (selectedSource is not null) TestSource(command, post, selectedSource, selectedUri, selectedPath); else Reply(post, command, false, "请先选择线路来源"); break;
                    case UiCommandKind.StartProtection when step == "protect": Protect(command, post); break;
                    // W49: the wizard no longer opens the browser itself (that skipped the time zone and
                    // browser language set from the exit): it closes and the main window opens the page.
                    case UiCommandKind.OpenClaudeWeb when step == "login":
                        Program.WizardRequestedWeb = true;
                        Reply(post, command, true, "");
                        ui.BeginInvoke((Action)(() => ui.FindForm()?.Close()));
                        break;
                    case UiCommandKind.OpenLoginLink when step == "login":
                        Reply(post, command, false, "请先点「完成，打开 Claude 网页」，再点主界面首页的「粘贴登录链接」打开");
                        break;
                    // W49: a command for another step (the page was out of date) gets the current page back and a sentence.
                    default: Push(post); Reply(post, command, false, WizardLineText.Stale); break;
                }
            }
            catch (Exception ex) { WizardLog.Write("向导命令出错：" + command.Kind + " " + ex.GetType().Name); Reply(post, command, false, "出了点问题，请重试"); }
        }
    }

    private void Check(Action<string> post)
    {
        step = "check"; report = null; note = "正在检查电脑……"; Push(post);
        Run(post, null, () =>
        {
            var facts = EnvironmentDiscovery.Collect("builtin");
            // W49: the file this wizard carries on with (it may be the old "p0" location, not the one Collect reads).
            GuardConfig? existing = null;
            try { if (File.Exists(configPath)) existing = GuardConfig.Load(configPath); } catch { facts.Legacy = LegacySetupKind.Applied; }
            if (existing is not null) facts.Legacy = LegacySetup.Inspect(existing, facts.AegFirewallRules, facts.AegNrptRules, LegacySetup.ReadOrNull);
            var result = EnvironmentDiscovery.Evaluate(facts, "builtin");
            var verge = EnvironmentDiscovery.DetectVergeInstall();
            var fwText = facts.AegFirewallRules >= 0 ? facts.AegFirewallRules.ToString() : "尚未检查";
            var nrptText = facts.AegNrptRules >= 0 ? facts.AegNrptRules.ToString() : "尚未检查";
            var snapshot = new HelpFactsSnapshot(fwText, nrptText, DateTime.Now,
                VergeSummary: verge.Path is null ? "未安装" : "已安装 " + verge.Version);
            if (facts.Legacy != LegacySetupKind.None) WizardLog.Write("向导·检查：发现旧设置（" + facts.Legacy + "，模式 " + existing?.Clash.Mode + "）");
            if (facts.CoreRuns == false) WizardLog.Write("向导·检查：线路测试程序没能启动");
            lock (sync) { report = result; legacy = facts.Legacy; helpFacts = snapshot; note = "到目前为止没有改动你的电脑"; Push(post); }
        });
    }

    private void EnterLineStep(UiCommand command, Action<string> post)
    {
        LegacySetupKind old; lock (sync) old = legacy;
        // W49: an old Verge-mode draft that never changed anything is put aside (kept as a backup) before a
        // new bundled-core draft is made; the check page said so and the person pressed "继续".
        if (old == LegacySetupKind.Draft && File.Exists(configPath))
        {
            var backup = LegacySetup.Backup(configPath);
            WizardLog.Write("向导·旧设置已改名备份：" + Path.GetFileName(backup));
            lock (sync) legacy = LegacySetupKind.None;
        }
        var fresh = !File.Exists(configPath);
        var config = fresh ? BuiltinSetup.CreateDraft(configPath, dataDir) : GuardConfig.Load(configPath);
        if (config.Clash.Mode != "builtin")
        {
            // Never carry on with a setup the line test cannot use: back to step 1, which explains it.
            WizardLog.Write("向导·设置不是自带内核模式（" + config.Clash.Mode + "），回到检查");
            lock (sync) { step = "check"; report = new(new[] { new DiscoveryItem("legacy", LegacySetup.AppliedTitle, DiscoveryLevel.Block, LegacySetup.AppliedDetail) }); Push(post); }
            return;
        }
        if (fresh && carry is not null) { carry.ApplyTo(config); BuiltinSetup.Save(config); }
        BuiltinSetup.AcceptScope(config, true);
        var found = carry is null ? null : VergeNodeImport.Read();
        var list = LineSources.List(LineSources.Discover());
        string? auto = null; LineSourceEntry? autoEntry = null;
        if (carry is not null && found?.Status == VergeImportStatus.Ok) auto = "verge";
        // W49: a program chosen in advance is read and tested straight away; the card used to look chosen
        // while nothing had been read, and "用这条线路" could only answer "请先选择线路".
        else if (carry is null && LineSources.Preselect(list) is { } pick && LineSources.FromPageId(list, pick) is { } entry) { auto = pick; autoEntry = entry; }
        lock (sync)
        {
            sources = list; selectedEntry = autoEntry; step = "line"; note = "到目前为止没有改动你的电脑"; lineError = null;
            if (auto is not null) { selectedSource = auto; selectedUri = null; selectedPath = null; choice = null; testing = new { done = 0, total = 0 }; lineResult = null; }
            else { selectedSource = null; testing = null; }
            Push(post);
        }
        if (auto is not null) TestSourceCore(command, post, auto, null, null, automatic: carry is null);
    }

    private void ChooseLineSourceOutsideLock(UiCommand command, Action<string> post)
    {
        string source;
        LineSourceEntry? entry = null;
        var needDialog = false;
        lock (sync)
        {
            if (disposed) return;
            if (busy) { Reply(post, command, false, testing is not null ? "正在测试线路，请稍等" : preparing ? "正在准备这条线路，请稍等" : "正在处理，请稍等"); return; }
            if (step != "line") { Push(post); Reply(post, command, false, WizardLineText.Stale); return; }
            if (!command.Args.TryGetValue("source", out source!)) { Push(post); Reply(post, command, false, "请重新选择线路来源"); return; }
            if (source.StartsWith(LineSources.MorePrefix, StringComparison.Ordinal))
            {
                if (LineSources.App(source[LineSources.MorePrefix.Length..]) is { } app) expandedApps.Add(app.Id);
                Push(post); Reply(post, command, true, ""); return;
            }
            if (source == "verge" || source.StartsWith("app-", StringComparison.Ordinal))
            {
                entry = LineSources.FromPageId(sources, source);
                if (entry is null && !(source == "verge" && carry is not null)) { Reply(post, command, false, "列表已经更新，请重新选择"); return; }
                selectedSource = source; selectedUri = null; selectedPath = null; selectedEntry = entry;
                TestSource(command, post, source, null, null);
                return;
            }
            if (source is not ("subscription" or "file"))
            {
                Push(post); Reply(post, command, false, "列表已经更新，请重新选择"); return;
            }
            // 在弹模态框期间标记 busy，但释放 lock(sync) 避免阻塞后台线程或关闭流程。
            busy = true;
            needDialog = true;
        }

        if (!needDialog) return;
        Uri? uri = null;
        string? path = null;
        var accepted = false;
        try
        {
            if (SystemShutdown.IsShuttingDown || ui.IsDisposed || ui.Disposing) return;
            if (source == "subscription")
            {
                // W47 B3: the backend reads the clipboard once, when the box opens; the page never sees the link.
                var initial = ui.Invoke((Func<Uri?>)(() => ClipboardText.TryGetLink()));
                using var dialog = new SubscriptionInputForm(initial);
                if (ui.Invoke((Func<DialogResult>)(() => dialog.ShowDialog(ui.FindForm()))) == DialogResult.OK)
                {
                    uri = dialog.Result;
                    accepted = true;
                }
            }
            else if (source == "file")
            {
                using var dialog = new OpenFileDialog { Filter = "Clash 配置|*.yaml;*.yml" };
                if (ui.Invoke((Func<DialogResult>)(() => dialog.ShowDialog(ui.FindForm()))) == DialogResult.OK)
                {
                    path = dialog.FileName;
                    accepted = true;
                }
            }
        }
        catch (Exception ex)
        {
            WizardLog.Write("向导选择来源对话框失败：" + ex.GetType().Name);
        }
        finally
        {
            lock (sync)
            {
                busy = false;
                if (accepted && !disposed && step == "line")
                {
                    selectedSource = source; selectedUri = uri; selectedPath = path; selectedEntry = null;
                    TestSource(command, post, source, uri, path);
                }
            }
        }
    }

    private void TestSource(UiCommand command, Action<string> post, string source, Uri? uri, string? path)
    {
        choice = null; testing = new { done = 0, total = 0 }; lineResult = null; lineError = null; Push(post);
        Run(post, command, () => TestSourceCore(command, post, source, uri, path));
    }

    /// <summary>W49: every failure on the line step stays on the page, goes to the launcher log and into the help text.</summary>
    private void LineFailed(Action<string> post, UiCommand? command, string message, string diagnostic)
    {
        testing = null; preparing = false; lineError = message; lastFailure = message + "（" + diagnostic + "）";
        WizardLog.Write("向导·选线路失败：" + lastFailure);
        Push(post);
        if (command is not null) Reply(post, command, false, message);
    }

    private void TestSourceCore(UiCommand command, Action<string> post, string source, Uri? uri, string? path, bool automatic = false)
    {
        {
            var config = GuardConfig.Load(configPath);
            DraftImportResult imported;
            LineSourceEntry? entry;
            lock (sync) entry = selectedEntry;
            if (source == "verge" || source.StartsWith("app-", StringComparison.Ordinal))
            {
                var found = entry is null ? VergeNodeImport.Read() : LineSources.Read(entry);
                if (found.Status != VergeImportStatus.Ok || found.Snapshot is null)
                {
                    lock (sync)
                    {
                        // W49: a program chosen in advance that cannot be read is no longer shown as chosen.
                        if (automatic) { selectedSource = null; selectedEntry = null; }
                        LineFailed(post, command, found.Message, "read:" + found.Status);
                    }
                    return;
                }
                imported = BuiltinSetup.ImportDraftSubscription(config, dataDir, found.Snapshot.Nodes, found.Snapshot.SubscriptionUrl);
                // W47 B2: remember where the lines came from, so "更新" reads the same place again.
                if (imported.Ok) try { GuardConfigStore.SetLineSource(config, entry is null ? new(LineSources.Verge.Id, "") : LineSources.Record(entry)); } catch { }
            }
            else if (source == "file") imported = BuiltinSetup.ImportDraftFromFile(config, dataDir, path!);
            else { using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel.Token); timeout.CancelAfter(TimeSpan.FromSeconds(100)); imported = BuiltinSetup.ImportDraftFromUrlAsync(config, dataDir, uri!, timeout.Token).GetAwaiter().GetResult(); }
            if (!imported.Ok) { lock (sync) { if (automatic) { selectedSource = null; selectedEntry = null; } LineFailed(post, command, imported.Message, "import"); } return; }
            if (source is "subscription" or "file") try { GuardConfigStore.SetLineSource(config, null); } catch { }
            var clock = Stopwatch.StartNew(); long last = -500;
            var result = LineTestSession.Run(GuardConfig.Load(configPath), (done, total) => { lock (sync) { if (clock.ElapsedMilliseconds - last < 500) return; last = clock.ElapsedMilliseconds; testing = new { done, total }; Push(post); } }, cancel.Token);
            lock (sync)
            {
                lineResult = result; testing = null;
                // W46 B: switching from Verge mode keeps the old line when it is still usable.
                choice = carry?.Preselect(result.Nodes) is { Chosen.Count: > 0 } kept ? kept
                    : result.Country is null ? null : LineChooser.Default(result.Nodes, result.Country);
                note = result.PartialNotice is { } partial ? partial + "。到目前为止没有改动你的电脑" : "到目前为止没有改动你的电脑";
                if (result.Selection is null) LineFailed(post, command, result.Failure ?? "没有找到可用的线路，请换一个来源", result.Diagnostic ?? "test");
                else Push(post);
            }
        }
    }

    private void Select(UiCommand command, Action<string> post)
    {
        var selection = choice is null ? null : LineChooser.ToSelection(choice);
        if (selection is null || !command.Args.TryGetValue("line", out var name) || name != selection.Pinned) { Push(post); Reply(post, command, false, "请重新选择线路"); return; }
        // W49: the page shows "正在准备这条线路…" until the next page or a failure.
        preparing = true; lineError = null; Push(post);
        Run(post, command, () =>
        {
            var config = GuardConfig.Load(configPath); var expected = NodeSelection.FromConfig(config);
            void SaveDraft() => GuardConfigStore.SetSelectedNodes(config, new(selection.Pinned, selection.Candidates, selection.Asns, selection.Countries.Single()), selection.Rule, selection.Source, selection.Failover);
            var result = BuiltinSetup.SaveSelection(config, expected, SaveDraft, () => NodeReselection.Run(config, selection, dataDir, new RealFinalizeRuntime(config), expected: expected));
            lock (sync) { if (!result.Ok) LineFailed(post, command, WizardLineText.WithTunHint(result.Detail), "select"); else { preparing = false; step = "protect"; Push(post); } }
        });
    }

    private void Protect(UiCommand command, Action<string> post)
    {
        step = "working"; progressItems.Clear(); lastProgressSeconds = 0; elapsed.Restart(); Push(post);
        Run(post, command, () =>
        {
            if (cancel.IsCancellationRequested || SystemShutdown.IsShuttingDown || disposed) return;
            using var timer = new System.Threading.Timer(_ => { lock (sync) { if (!disposed && step == "working") Push(post); } }, null, 2000, 2000);
            var config = GuardConfig.Load(configPath); BuiltinSetup.AcceptScope(config, true);
            if (cancel.IsCancellationRequested || SystemShutdown.IsShuttingDown || disposed) return;
            if (!CoreHost.HasLocalOwner(config)) { lock (sync) { if (!disposed && !SystemShutdown.IsShuttingDown) host ??= BuiltinHostChannel.Serve(config); } }
            if (cancel.IsCancellationRequested || SystemShutdown.IsShuttingDown || disposed) return;
            var result = Completion.Run(config, new SetupWizardForm.WizardCompletionActions(config), installBrowser: true, progress: item =>
            {
                lock (sync)
                {
                    if (disposed || SystemShutdown.IsShuttingDown) return;
                    var now = (long)elapsed.Elapsed.TotalSeconds;
                    progressItems.Add((item.Name, item.Status is CompletionStatus.NeedsAttention or CompletionStatus.Cancelled ? "failed" : "done", (int)(now - lastProgressSeconds)));
                    lastProgressSeconds = now;
                    Push(post);
                }
            });
            if (disposed || SystemShutdown.IsShuttingDown) return;
            var complete = !GuardConfig.Load(configPath).ProtectionIncomplete;
            if (complete && carry is not null) ConversionCarry.Delete(dataDir);
            lock (sync) { if (disposed) return; completion = result; if (complete) step = "login"; else { var failed = result.Steps.FirstOrDefault(s => s.Status is not (CompletionStatus.Passed or CompletionStatus.Skipped)); failureWhat = failed is null ? "开启保护没有完成" : $"{failed.Name}：{failed.Detail}"; step = "failed"; } Push(post); }
        });
    }

    private bool WizardLinkAllowed(string url, out string allowed)
    {
        allowed = "";
        try
        {
            var config = GuardConfig.Load(configPath);
            if (!BrowserManager.IsAllowedUrl(url, config.Dns.ClaudeDomains, out var uri) || uri is null) return false;
            allowed = uri.AbsoluteUri;
            return true;
        }
        catch { return false; }
    }

    private void OpenBrowser(UiCommand command, Action<string> post, string? url) => Run(post, command, () =>
    {
        try
        {
            var config = GuardConfig.Load(configPath);
            if (url is null) BrowserManager.Launch(config.BrowserPrivateMode);
            // Checked again right before use: the link must still pass with the configuration being launched with.
            else if (BrowserManager.IsAllowedUrl(url, config.Dns.ClaudeDomains, out var uri) && uri is not null) BrowserManager.Launch(uri.AbsoluteUri, config.BrowserPrivateMode);
            else lock (sync) Reply(post, command, false, "只能打开属于 Claude 的 https 链接");
        }
        catch { lock (sync) Reply(post, command, false, "打不开专用浏览器，请在主界面重试"); }
    });
    private void Run(Action<string> post, UiCommand? command, Action work)
    {
        busy = true;
        _ = Task.Run(() => { try { work(); } catch (Exception ex) { lock (sync) { if (step == "working") { step = "failed"; failureWhat = "开启保护没有完成"; Push(post); } else if (step == "line" && (testing is not null || preparing)) { LineFailed(post, null, "出了点问题，请再点一次。一直这样的话，点「上一步」重新检查。", "error:" + ex.GetType().Name); }
            // The computer check itself failed: say so and let "重新检查" run it again. Without this
            // the page stayed on "正在检查电脑……" for ever with every button disabled.
            else if (step == "check" && report is null) { report = new(new[] { new DiscoveryItem("check", "电脑检查没能完成", DiscoveryLevel.Block, "请点「重新检查」再试一次。一直这样的话，重启电脑后重新打开 Aegis。") }); note = "到目前为止没有改动你的电脑"; Push(post); } if (command is not null) Reply(post, command, false, "出了点问题，请重试"); else if (!disposed) post(WizardMessages.Reply(new UiReply("", false, null, "出了点问题，请重试"))); } } finally { lock (sync) busy = false; } });
    }
    private void Reply(Action<string> post, UiCommand command, bool ok, string message) { if (!disposed) post(WizardMessages.Reply(new UiReply(command.RequestId, ok, null, message))); }
    private void Push(Action<string> post) { if (disposed) return; if (pushed) Generation++; pushed = true; post(WizardMessages.Wizard(Generation, View())); }
    private object View() => step switch
    {
        // level: "block" must be dealt with before continuing; "hint" is only shown. No fix button is
        // offered (fixLabel null): nothing here can be fixed by Aegis, each detail says what to do.
        "check" => new { step, note, check = new { running = report is null, blocked = report?.HasBlock ?? false, issues = (report?.Items ?? []).Where(i => i.Level is DiscoveryLevel.Block or DiscoveryLevel.Warn).OrderBy(i => i.Level == DiscoveryLevel.Block ? 0 : 1).Select(i => new { code = Regex.Replace(i.Id.ToUpperInvariant(), "[^A-Z0-9_-]", "_")[..Math.Min(32, i.Id.Length)], title = i.Title, detail = i.Detail, level = i.Level == DiscoveryLevel.Block ? "block" : "hint", fixLabel = (string?)null }).ToArray(), okCount = report?.Items.Count(i => i.Level is DiscoveryLevel.Ok or DiscoveryLevel.Info) ?? 0 } },
        // W49: selectedSource is only what was really chosen (and read); no more card drawn as chosen in advance.
        "line" => new { step, note, line = new { sources = (sources is null ? Array.Empty<LineSources.PageItem>() : LineSources.CollapsedPageItems(sources, expandedApps, selectedSource)).Select(i => new { id = i.Id, title = i.Title, detail = i.Detail, available = i.Available, badge = i.Badge }).Concat(new[] { new { id = "subscription", title = "粘贴订阅链接", detail = "机场后台里的订阅地址", available = true, badge = (string?)null }, new { id = "file", title = "选择配置文件", detail = ".yaml 格式的配置文件", available = true, badge = (string?)null } }).ToArray(), selectedSource, testing, preparing, error = lineError, recommended = Recommendation(), chooser = choice is null || lineResult is null ? null : LineChooser.View(choice, lineResult.Nodes) } },
        "protect" => new { step, note = "点“开启保护”后才会请求授权" },
        "working" => new { step, note = "正在开启保护，请不要关闭窗口", progress = new { items = progressItems.Select(x => new { x.label, x.state, x.seconds }).Append(new { label = "正在进行下一步", state = "running", seconds = (int)elapsed.Elapsed.TotalSeconds - (int)lastProgressSeconds }).ToArray() } },
        "failed" => new { step, note = "开启保护没有完成", failure = new { what = failureWhat, safe = "Claude 暂时不能用，你的其他软件不受影响", action = "点“重试”再试一次；仍不行就复制求助信息发给帮你安装的人", actionLabel = "重试" } },
        _ => new { step, note = "保护已开启 · 随时可在主界面解除" }
    };
    private object? Recommendation() => choice is null || choice.Chosen.Count == 0 ? null : new { name = choice.Chosen[0].Name, region = ClaudeRegions.Name(choice.Region), detail = choice.Chosen.Count == 1 ? "没有备用线路" : $"主线路 + {choice.Chosen.Count - 1} 条备用" };
    public void Dispose()
    {
        IDisposable? toDispose;
        lock (sync)
        {
            if (disposed) return;
            disposed = true;
            toDispose = host;
            host = null;
        }
        try { cancel.Cancel(); } catch { }
        try { toDispose?.Dispose(); } catch { }
        try { cancel.Dispose(); } catch { }
    }
}

/// <summary>W49: the wizard writes its failures to the same daily launcher log as the main window (no line names or addresses).</summary>
internal static class WizardLog
{
    internal static void Write(string message)
    {
        try
        {
            var dir = DiagArchive.LauncherLogDir(); Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "launcher-" + DateTime.Now.ToString("yyyyMMdd") + ".log"),
                $"[{DateTime.Now:HH:mm:ss}] {message}" + Environment.NewLine, new System.Text.UTF8Encoding(true));
        }
        catch { }
    }
}
