using Aeg.Core.Accounts;
using Aeg.Core.Browser;
using Aeg.Core.WebUi;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    private AccountStore? _accountStore;
    internal AccountStore AccountStore => _accountStore ??= new();
    private bool _accountSwitching, _accountRecoveryFailed, _accountRecoveryNeedsAdmin, _startingSession;
    // Quitting mid-switch used to cancel work, wait 30 s and then report a vague failure
    // (0.19.11 VM). The forms refuse up front instead and touch nothing.
    internal const string QuitDuringSwitchText = "正在切换账号，请等切换结束（约 1 分钟）后再退出。";
    // 0.19.25 VM: the refusal dialog opened behind the browser the switch had just launched,
    // so the click looked ignored. The web form now queues the exit instead.
    internal const string QuitAfterSwitchText = "正在切换账号，切换完成后会自动退出。";
    internal const string SwitchBusyText = SessionSnapshot.SwitchingText;
    internal bool AccountOperationRunning { get { lock (_sync) return _accountSwitching; } }
    private string? _accountExitTimeZone;
    private string? _accountTimeZoneDecision;
    private MainAccountError? _accountLastError;
    private readonly AccountLineTests _accountLineTests = new();
    private AccountTimeZones? _accountTimeZones;
    private AccountTimeZones AccountTimeZones => _accountTimeZones ??= new(AccountStore,
        () => Aeg.Core.ChangeLock.TryEnter(_config, 0), account => {
            using var client = Aeg.Core.Mihomo.MihomoClient.FromConfig(_config);
            return Aeg.Core.Clash.ProbeChannel.Lookup(_config, client, account.Line.Primary, account.EgressRules.ProbeTimeoutSec)?.TimeZone;
        }, (account, ok) => _audit.Write("account_timezone_backfill", new { account, ok }));
    private readonly System.Threading.Timer _accountTimeZoneBackfillTimer;
    private bool _accountTimeZoneBackfillStarted;

    private void BackfillAccountTimeZone()
    {
        if (!Aeg.Core.Accounts.AccountStore.HasState() || !AccountTimeZones.HasPending()) return;
        lock (_sync)
        {
            if (_disposed || _quittingBuiltin || _busy || _monitorBusy || _accountSwitching
                || _lastOutcome is null || _config.Clash.Mode != "builtin") return;
            _busy = true; _busyText = "正在检查线路…";
        }
        try
        {
            if (_kyc.View().Running || !Aeg.Core.Accounts.AccountStore.HasState()) return;
            if (AccountTimeZones.BackfillOne(busy: false)) Publish();
        }
        catch { }
        finally { EndBusy(); }
    }

    public async Task<AccountSwitchPreparation> PrepareSwitchAsync(string id)
    {
        RequireAccountsMode();
        if (!BeginBusy("正在检查线路…")) return new(false, null, "当前操作尚未完成，请稍后再试");
        try
        {
            if (_kyc.View().Running) return new(false, null, "KYC 检查正在进行，请稍后再试");
            var result = await Task.Run(() => AccountTimeZones.Prepare(id));
            Publish(); return result;
        }
        finally { EndBusy(); }
    }

    private bool DesktopSwapEnabled => _config.Accounts is { DesktopSwap: true, DesktopSwapExperimentsPassed: true };
    internal IReadOnlyList<string> DesktopRecoveryLocations()
    {
        var root = Path.Combine(Aeg.Core.Accounts.AccountStore.DefaultRoot, "desktop");
        try { return AccountStore.Read<DesktopCatalog>("desktop.json") is { } state ? [state.DefaultPath, root] : [root]; }
        catch { return [root]; }
    }
    private DesktopWorkspace? CreateDesktopWorkspace(out WindowsDesktopProcess? process)
    {
        process = null;
        // An unfinished Desktop journal must recover even if the feature was disabled on disk.
        var state = AccountStore.Read<DesktopCatalog>("desktop.json");
        if (state is null && !DesktopSwapEnabled) return null;
        using var facts = Aeg.Core.Win.WindowsFacts.Facts();
        var package = DesktopPackage.FromFacts(facts.RootElement);
        var path = state?.DefaultPath ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Claude-Data", package.Family);
        if (state is not null && !state.PackageFamily.Equals(package.Family, StringComparison.OrdinalIgnoreCase)) throw new IOException("Claude Desktop 安装包已更新，请点「复制求助信息」反馈");
        process = new(_config, package, path);
        return new(AccountStore, new NtfsDirectoryIdentity(), new AtomicDesktopRename(), process, _config.Accounts ?? new());
    }
    private MainDesktopSwap DesktopSwapView()
    {
        var options = _config.Accounts;
        if (options is null) return new(Available: Snapshot.DesktopInstalled, Reason: Snapshot.DesktopInstalled ? null : "未安装 Claude Desktop");
        var state = AccountStore.Read<DesktopCatalog>("desktop.json");
        var available = Snapshot.DesktopInstalled;
        string? reason = available ? null : "未安装 Claude Desktop";
        if (state is not null && new NtfsDirectoryIdentity().Volume(state.DefaultPath) != new NtfsDirectoryIdentity().Volume(AccountStore.Root))
        { available = false; reason = "Desktop 默认目录与账号仓库不在同一卷（需在同一个磁盘分区）"; }
        return new(DesktopSwapEnabled, available, reason, options.DesktopSwapExperimentsPassed, options.DesktopSwapPlaceholder);
    }
    private string OwnerDisplayName()
    {
        try { return AccountStore.Catalog().Accounts.FirstOrDefault()?.Name is { Length: > 0 } n ? $"「{n}」" : "主账号"; }
        catch { return "主账号"; }
    }
    public void SetDesktopSwap(bool on)
    {
        RequireAccountsMode();
        (_config.Accounts ?? new()).RequireEnable(on);
        if (AccountsBlocked()) throw new InvalidOperationException("账号切换未完成");
        if (!on && !AccountStore.IsOwner(AccountStore.Active().Active)) throw new InvalidOperationException($"请先切回主账号{OwnerDisplayName()}再关闭 Desktop 工作区");
        if (on)
        {
            using var facts = Aeg.Core.Win.WindowsFacts.Facts();
            var package = DesktopPackage.FromFacts(facts.RootElement);
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Claude-Data", package.Family);
            new DesktopWorkspace(AccountStore, new NtfsDirectoryIdentity(), new AtomicDesktopRename(),
                new WindowsDesktopProcess(_config, package, root), _config.Accounts!).Claim(root,
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Claude"), package.Family);
        }
        var json = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllBytes(_config.Path))!.AsObject();
        var options = new DesktopSwapSettings { DesktopSwap = on, DesktopSwapExperimentsPassed = _config.Accounts?.DesktopSwapExperimentsPassed ?? false,
            DesktopSwapPlaceholder = _config.Accounts?.DesktopSwapPlaceholder ?? false };
        json["accounts"] = System.Text.Json.JsonSerializer.SerializeToNode(options, Aeg.Core.GuardConfig.JsonOptions);
        new Aeg.Core.Install.FinalizeFiles().Write(_config.Path, System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(json, Aeg.Core.GuardConfig.JsonOptions));
        _config.Accounts = options; Publish();
    }
    internal MainAccounts AccountView()
    {
        if (_config.Clash.Mode != "builtin") return new(false, "多账号需要使用自带内核模式", false, null, null, null, false, [], []);
        // Not enabled yet is "available but not enabled": the page then shows the enable card.
        // (available=false is only for modes that cannot do multi-account at all.)
        if (!Aeg.Core.Accounts.AccountStore.HasState()) return new(true, null, false, null, null, null, false, [], MainViewBuilder.AccountLines(AccountCandidates(), [], _accountLineTests.Snapshot()));
        var catalog = AccountStore.Catalog().Accounts;
        var active = AccountStore.Active();
        var journal = AccountStore.Read<AccountJournal>("journal.json");
        var items = catalog.Select((a, i) => new MainAccountItem(a.Id, a.Name, a.Color, i == 0, a.Line.Primary, null, a.LineValid,
            catalog.Where(other => a.SharedExitAck.Contains(other.Id)).Select(other => other.Name).ToArray(), LoginState(a.BrowserProfile),
            a.Line.Nodes.ToArray(), a.ExitSummary ?? string.Join(" / ", a.EgressRules.AllowedCountries),
            !DesktopSwapEnabled ? "owner-only" : AccountStore.Read<DesktopCatalog>("desktop.json")?.Workspaces.GetValueOrDefault(a.Id) is not null ? "own" : "new",
            MainAccountTimeZone.Build(a.ExitTimeZone, TimeZoneInfo.Local, DateTimeOffset.UtcNow), AccountIdentities.View(a, catalog))).ToArray();
        var identityWarning = AccountIdentities.Warning(catalog.Single(a => a.Id == active.Active), catalog);
        return new(true, null, true, active.Active, active.Previous, MainAccountSwitch.WhileRunning(journal, _accountSwitching, _accountRecoveryFailed),
            journal is not null && !_accountSwitching, items, MainViewBuilder.AccountLines(AccountCandidates(), catalog, _accountLineTests.Snapshot()),
            _accountLastError ?? (identityWarning is null ? null : new("identity", identityWarning, DateTime.Now.ToString("HH:mm"))), _accountRecoveryFailed,
            _controller.AccountConsistency.Ok ? "ok" : "mismatch", _controller.AccountConsistency.Message, DesktopSwapView(),
            journal?.Desktop is { } d ? [d.DefaultPath, d.FromPath, d.ToPath] : _accountRecoveryFailed ? [Path.Combine(AccountStore.Root, "desktop")] : null,
            RecoveryNeedsAdmin: _accountRecoveryFailed && _accountRecoveryNeedsAdmin);
    }
    private AccountTransaction CreateAccountTransaction(bool userRetry = false)
    {
        var browser = new AccountBrowser();
        var desktop = CreateDesktopWorkspace(out var process);
        var runtime = new AccountRuntime(_config, _timeZone, _controller, browser)
        {
            UserRecoveryRepair = userRetry ? RepairAccountProtection : null,
            RecoveryNeedsAdminChanged = needed => _accountRecoveryNeedsAdmin = needed,
            DesktopConnectionAllowed = process is null ? null : process.OwnsConnection,
            TimeZoneDecisionReady = (exit, decision) =>
            {
                lock (_sync)
                {
                    _accountExitTimeZone = exit;
                    if (_lastOutcome is { } outcome) _lastOutcome = outcome with { EgressTimeZone = exit };
                }
            }
        };
        return new(AccountStore, runtime, browser, new OwnerRules(_config), _ => Publish(), _controller.AccountError, desktop);
    }
    private Aeg.Core.Checks.RemedyResult RepairAccountProtection(Aeg.Core.Checks.Remedy remedy)
    {
        if (remedy.Kind != Aeg.Core.Checks.RemedyKind.ArmPolicy) return new(false, "恢复不支持此提权修复");
        if (!_config.BuiltinScopeAccepted) return new(false, "请先确认保护范围");
        if (ToolPaths.AegCli is not { } aeg) return new(false, "找不到 aeg.exe，无法执行提权操作");
        var (ok, output) = ToolPaths.RunElevated(aeg, $"protect --config \"{_config.Path}\"");
        if (ok) _protectionDisarmed = false;
        return new(ok, output);
    }
    private bool AccountsBlocked()
    {
        if (!AccountTransaction.BlocksRelease(out var reason)) return false;
        Log(reason!); return true;
    }
    private void RequireAccountsMode()
    {
        if (_config.Clash.Mode != "builtin") throw new InvalidOperationException("多账号需要使用自带内核模式");
    }
    private string[] AccountCandidates()
    {
        string[] nodes;
        try
        {
            using var client = Aeg.Core.Mihomo.MihomoClient.FromConfig(_config);
            nodes = client.TryListNodes()?.ToArray() ?? [];
        }
        catch { nodes = []; }
        return MainViewBuilder.AccountLines(Aeg.Core.Install.NodeAssessment.FilterNames(nodes, _config.Mihomo.NodeExcludeKeywords), []).Select(l => l.Name).ToArray();
    }
    public async Task<AccountLineTest> TestAccountLineAsync(string line)
    {
        RequireAccountsMode();
        if (MainViewBuilder.BuildView(Snapshot, "").State != "protected" || _accountSwitching || AccountsBlocked())
            throw new InvalidOperationException("保护尚未就绪或账号切换未完成");
        if (!BeginBusy("正在测试账号线路…")) throw new InvalidOperationException("其他测试或操作正在进行");
        try
        {
            if (!AccountCandidates().Contains(line)) throw new ArgumentException("请选择现有线路");
            await CancelKycAndWaitAsync();
            var result = await Task.Run(() => {
                using var client = Aeg.Core.Mihomo.MihomoClient.FromConfig(_config);
                return _accountLineTests.Run(line, new AccountLineRuntime(_config, client));
            });
            if (result.Ok && result.Ip is { } ip && Aeg.Core.Accounts.AccountStore.HasState()) AccountStore.RecordLineObservation(line, ip, result.TimeZone);
            return result;
        }
        finally { EndBusy(); }
    }
    public Account EnableAccounts(string name)
    {
        RequireAccountsMode();
        var observed = _controller.LastPreflight?.ProbeObserved;
        var line = new AccountLine(_config.Mihomo.PinnedEgress, _config.Mihomo.CandidateEgress.Where(n => n != _config.Mihomo.PinnedEgress).ToList());
        var ips = observed is null ? null : new Dictionary<string, string> { [_config.Mihomo.PinnedEgress] = observed };
        // W46 B3: accounts that were turned off come back as they were.
        if (AccountStore.Reenable(line, _config.Egress, ips) is { } restored)
        {
            Log("已重新开启多账号，之前的账号都还在。");
            Publish();
            return restored;
        }
        return AccountStore.Enable(name, line, _config.Egress, ips);
    }

    /// <summary>W46 B3: back to a single account. Every account's data stays; turning it on again brings them back.</summary>
    public void DisableAccounts()
    {
        RequireAccountsMode();
        if (_accountSwitching || AccountsBlocked()) throw new InvalidOperationException("账号切换还没完成，请稍后再试");
        AccountStore.Disable();
        Log("已关闭多账号：现在只用第一个账号。其他账号的资料都保留着，以后重新开启就能回来。");
        Publish();
    }
    public async Task<AccountLinesTestResult> TestAccountLinesAsync(IReadOnlyList<string> lines)
    {
        RequireAccountsMode();
        _ = AccountLineTests.ParseLines(string.Join(',', lines));
        if (lines.Any(line => !AccountCandidates().Contains(line))) throw new ArgumentException("请选择现有线路");
        if (MainViewBuilder.BuildView(Snapshot, "").State != "protected" || _accountSwitching || AccountsBlocked())
            throw new InvalidOperationException("保护尚未就绪或账号切换未完成");
        if (!BeginBusy("正在测试账号线路…")) throw new InvalidOperationException("其他测试或操作正在进行");
        try
        {
            await CancelKycAndWaitAsync();
            return await Task.Run(() => {
                using var client = Aeg.Core.Mihomo.MihomoClient.FromConfig(_config);
                return _accountLineTests.RunMany(lines, _ => new AccountLineRuntime(_config, client), item => {
                    if (item.Test.Ok && item.Test.Ip is { } ip && Aeg.Core.Accounts.AccountStore.HasState()) AccountStore.RecordLineObservation(item.Name, ip, item.Test.TimeZone);
                    Publish();
                });
            });
        }
        finally { EndBusy(); }
    }
    public AccountLineResult AddAccount(string name, IReadOnlyList<string> lines, bool ackShared = false)
    {
        RequireAccountsMode(); return _accountLineTests.Save(AccountStore, AccountCandidates(), name, lines[0], lines.Skip(1).ToArray(), ackShared, adding: true);
    }
    public void RenameAccount(string id, string name) { RequireAccountsMode(); AccountStore.Rename(id, name); }
    public AccountLineResult SetAccountLine(string id, IReadOnlyList<string> lines, bool ackShared = false)
    { RequireAccountsMode(); return _accountLineTests.Save(AccountStore, AccountCandidates(), id, lines[0], lines.Skip(1).ToArray(), ackShared, adding: false); }
    public async Task<AccountSwitchResult> SwitchAccountAsync(string id, bool closeBrowser = false, bool resync = false, bool openDesktop = true, string? timeZone = null)
    {
        RequireAccountsMode();
        if (!await Task.Run(BrowserManager.VerifyInstalledIntegrity))
            return new(false, false, BrowserRepair.SwitchDenied, "browser", "browser-missing");
        var catalog = AccountStore.Catalog().Accounts;
        if (AccountIdentities.SwitchDenied(catalog.Single(a => a.Id == id), catalog) is { } denied) return denied;
        // Decide about an open dedicated browser before going busy: a refusal must not cost a
        // full re-check (VM test 8: "请先关闭专用浏览器" blocked the window for ~20 s).
        if (!closeBrowser && !resync && new AccountBrowser().AnyRunning(out _))
        {
            if (!_ui.Confirm("专用浏览器还开着。切换账号前要先关闭它（没保存的网页内容会丢失）。现在关闭并继续切换吗？", new("切换账号", DefaultNo: true)))
                return new(false, false, "请先关闭专用浏览器", "browser");
            closeBrowser = true;
        }
        if (!BeginBusy(SwitchBusyText, accountOperation: true)) return new(false, false, "其他操作正在进行");
        try
        {
            _accountSwitching = true; Publish();
            await CancelKycAndWaitAsync();
            var closeDesktop = false;
            if (DesktopSwapEnabled && CreateDesktopWorkspace(out var desktopProcess) is not null && desktopProcess!.AnyRunning())
            {
                closeDesktop = _ui.Confirm("请先关闭 Claude Desktop、内置 Code 和更新器。允许启动器等待 10 秒后结束残留进程吗？", new("切换 Desktop 工作区", DefaultNo: true));
                if (!closeDesktop) return new(false, false, "请先关闭 Claude Desktop、内置 Code 和更新器", "desktop-quiesce");
            }
            var result = await AccountSwitchFlow.RunAsync(async () =>
            {
                var switched = await CreateAccountTransaction().SwitchAsync(id, closeBrowser, resync, openDesktop, closeDesktop, timeZone);
                SetAccountResult(switched, recovery: false);
                if (!AccountTransaction.BlocksRelease(out _)) _controller.MarkArmed();
                return switched;
            }, CheckAfterAccountAsync, Publish);
            Log(result.Message); return result;
        }
        catch (Exception ex) { _controller.AccountError("account_switch_error", ex); _accountLastError = new("other", "账号记录读取或写入失败。原因：" + AccountDiagnostics.Message(ex), DateTime.Now.ToString("HH:mm")); throw; }
        finally { _accountSwitching = false; EndBusy(); }
    }
    private async Task CheckAfterAccountAsync()
    {
        var outcome = await Task.Run(() => _controller.RunPreflight(true));
        if (outcome is not null) RenderOutcome(outcome);
    }
    private void SetAccountResult(AccountSwitchResult result, bool recovery)
    {
        _accountRecoveryFailed = recovery ? !result.Ok && !result.Recovered : AccountTransaction.BlocksRelease(out _);
        _accountLastError = result.Ok ? null : new(result.ErrorStep ?? "other", result.Message, DateTime.Now.ToString("HH:mm"), result.Code);
    }
    public async Task<AccountSwitchResult> RetryAccountRecoveryAsync()
    {
        RequireAccountsMode();
        if (!BeginBusy("正在恢复账号…", accountOperation: true))
        {
            const string reason = "恢复未开始：当前操作尚未完成，请稍后重试恢复";
            _controller.AccountError("account_recovery_error", new InvalidOperationException(reason));
            _accountLastError = new("busy", reason, DateTime.Now.ToString("HH:mm"));
            Publish();
            return new(false, false, reason, "busy");
        }
        try
        {
            await CancelKycAndWaitAsync();
            if (_builtinHost is null) await Task.Run(StartBuiltinHost);
            await Task.Run(_controller.StartTrafficWatch);
            var result = await Task.Run(() => new AccountRecovery(CreateAccountTransaction(userRetry: true)).RecoverAsync());
            SetAccountResult(result, recovery: true); Log(result.Message);
            if (!AccountTransaction.BlocksRelease(out _)) _controller.MarkArmed();
            if (!AccountTransaction.BlocksRelease(out _)) await CheckAfterAccountAsync();
            return result;
        }
        catch (Exception ex)
        {
            _controller.AccountError("account_recovery_error", ex); _accountRecoveryFailed = true;
            _accountLastError = new("other", "账号记录读取或恢复失败，保持隔离。原因：" + AccountDiagnostics.Message(ex), DateTime.Now.ToString("HH:mm"));
            return new(false, false, _accountLastError.Message, "other");
        }
        finally { EndBusy(); }
    }
    public Task<AccountSwitchResult> ResyncAccountAsync() => SwitchAccountAsync(AccountStore.Active().Active, resync: true);
    private string? AccountLaunchDenied(Target target)
    {
        if (_config.Clash.Mode != "builtin" || !Aeg.Core.Accounts.AccountStore.HasState()) return null;
        try { return target == Target.Desktop && DesktopSwapEnabled || AccountStore.IsOwner(AccountStore.Active().Active) ? null : $"Desktop / Code 仅绑定主账号{OwnerDisplayName()}，请切回该账号后再启动"; }
        catch { return "账号记录需要恢复，暂时不能启动 Desktop / Code"; }
    }
    public void RemoveAccount(string id) { RequireAccountsMode(); AccountStore.Remove(id); }
    public void OpenKyc() { if (KycUnavailable() is { } reason) throw new InvalidOperationException(reason); LaunchCurrentAccountWeb("https://claude.ai/api/bootstrap"); }
    public async Task OpenAccountLoginAsync()
    {
        await LaunchCoreAsync(Target.Browser, "https://claude.ai/login");
    }
    public async Task<AccountSwitchResult> ConfirmIdentityAsync(string id)
    {
        RequireAccountsMode();
        await CancelKycAndWaitAsync();
        var account = AccountStore.Catalog().Accounts.Single(a => a.Id == id);
        if (account.Identity?.State == "duplicate")
            return AccountIdentities.SwitchDenied(account, AccountStore.Catalog().Accounts)!;
        // 前端已弹出完整说明的确认框，避免前后端连续两次重复弹窗。
        var result = AccountIdentities.Confirm(AccountStore, id, LogIdentityState);
        if (result.Ok) _accountLastError = null;
        Publish(); return result;
    }
    private void LaunchCurrentAccountWeb(string url = BrowserManager.DefaultUrl)
    {
        CancelKycAndWaitAsync().GetAwaiter().GetResult();
        if (AccountsBlocked()) throw new InvalidOperationException("账号切换未完成");
        string? profile = null;
        if (_config.Clash.Mode == "builtin" && Aeg.Core.Accounts.AccountStore.HasState())
        {
            profile = AccountStore.Current.BrowserProfile;
            if (new AccountBrowser().AnyRunning(out var running) && !string.Equals(running, profile, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("请先关闭其他账号的专用浏览器");
        }
        ApplyBrowserLanguage(profile ?? BrowserManager.ProfileDir);
        BrowserManager.Launch(url, _config.BrowserPrivateMode, profile);
    }
    private void ValidateAccountLines()
    {
        if (_config.Clash.Mode != "builtin" || !Aeg.Core.Accounts.AccountStore.HasState()) return;
        using var client = Aeg.Core.Mihomo.MihomoClient.FromConfig(_config);
        if (client.TryListNodes() is { } nodes) AccountStore.ValidateLines(nodes);
    }
}
