using Aeg.Core.Checks;
using Aeg.Core.Monitor;
using System.Text.Json.Serialization;

namespace Aeg.Core.WebUi;

public sealed record ToolsExitOption(string Id, string Name, [property: JsonIgnore] string? Node = null);
public sealed record SessionExit(string Line, string? Region = null, string? Asn = null, string? Org = null);
public sealed record SessionSnapshot(
    GuardState State, PreflightOutcome? Outcome, bool ProtectionComplete,
    SessionExit Exit, bool MonitorEnabled, string? Busy,
    IReadOnlyList<string> Log, IReadOnlyList<ToolsExitOption> ToolsOptions,
    string ToolsSelected, int ToolsPort, bool BrowserInstalled, bool DesktopInstalled, bool CodeInstalled,
    bool CanRepair = false, IReadOnlyList<ToolProgram>? ToolsPrograms = null, bool ToolsRestrict = false, bool ToolsRestrictSupported = false, bool HasCheckResult = true, MainTimeZone? TimeZone = null, Apps.DesktopUpdateView? DesktopUpdate = null,
    bool AccountRecoveryPending = false, bool Quarantined = false, bool ProtectionRemoved = false, bool AccountSwitching = false,
    string? IsolationReason = null, string? BuiltinStartError = null, string? RecoveryError = null, string? VergeRemnantWarning = null)
{
    // A switch the user just started keeps the gate closed like a recovery, but is not one:
    // 0.19.25 VM showed "已隔离：账号恢复未完成" in red during every normal switch.
    public const string SwitchingText = "正在切换账号…";
    [JsonIgnore]
    // While an operation runs the buttons are disabled; naming one there was wrong (0.19.23 VM showed
    // "点「重新检查」" mid-repair once the rules were back but before the recheck finished).
    public string RemovedText => Busy is { Length: > 0 } busy ? ProtectionWatch.RemovedPrefix + busy
        : ProtectionWatch.RemovalText(CanRepair && Outcome?.Blocking.Any() == true);
    [JsonIgnore]
    // The status bar says what the main card says (W44: "尚未检查" next to a "已受保护" card after a
    // passed check, because launching Desktop sets the state back to Armed). Only "检查中…", "网络不通"
    // and a run with no check yet keep the state word.
    public string StatusText => ProtectionRemoved ? RemovedText : AccountSwitching ? SwitchingText : AccountRecoveryPending ? "已隔离：账号恢复未完成" : Quarantined ? "已隔离" : Busy
        ?? (State is GuardState.Preflighting or GuardState.Degraded or GuardState.Launching || !HasCheckResult ? GuardStateText.For(State) : MainViewBuilder.Card(this).Title);

    public static IReadOnlyList<string> MenuActions { get; } = Array.AsReadOnly(new[] {
        "reselectLine", "rereadVerge", "updateSubscription", "switchPinned", "openLink",
        "reinstallBrowser", "firefoxTerms", "autoStart", "openHistory", "newHosts", "exportStatus", "openLogDir", "exportLogs", "firewallSelfTest",
        "environmentCheck", "resetQuarantine", "disarm", "exit", "restoreAutoTimeZone", "disableAutoTimeZone", "convertToBuiltin", "changeLineSource",
        "cleanVergeRemnant",
        // W48: "修复浏览器上网…" and the notice's "不再提示".
        "fixBrowsing", "dismissBrowsingHint"
    });
}
public sealed record MainEntry(string Id, string Title, string Detail, bool Ready, string? Reason);
public sealed record MainIssue(string Id, string Title, string Detail, string Severity);
public sealed record MainPill(string Icon, string Text, string Tone);
/// <summary>W46: Traffic is "recent" / "none" / null (not known).</summary>
public sealed record MainToolProgram(string Path, string Name, bool Exists, string? Traffic = null);
/// <summary>W46 A2: the "添加程序" dialog. State: "loading" / "ready" / "failed". The page sends back Id + Index only.</summary>
public sealed record MainToolPicker(string State, string? Id, IReadOnlyList<MainToolPickerItem> Items);
public sealed record MainToolPickerItem(int Index, string Name, string Path, string Group, bool Added);
/// <summary>
/// W47: "更新订阅" wording and the "更换线路来源…" dialog. RereadText names the remembered program
/// (null: lines came from a link or a file). Picker: null = closed, else "loading" / "ready" / "failed";
/// items carry ids like "app-&lt;list&gt;-&lt;n&gt;" or "verge" that the page sends back as is. No paths.
/// </summary>
public sealed record MainLineSources(string? RereadText, string? Picker, IReadOnlyList<MainLineSourceItem> Items);
public sealed record MainLineSourceItem(string Id, string Title, string Detail, string? Badge, bool Available);
public sealed record MainTools(IReadOnlyList<ToolsExitOption> Options, string Selected, string Note, IReadOnlyList<MainToolProgram> Programs, bool Restrict, bool RestrictAvailable, int Max,
    bool RestrictNeedsBuiltin = false, int Port = 0, MainToolPicker? Picker = null);
public sealed record MainMonitor(bool Enabled, string Text);
public sealed record MainTimeZone(string State, string Current, string? Target, bool ClockChanges, bool RestartDesktop, string Mode,
    string? Prompt = null, string? AcceptLabel = null, string? DeclineLabel = null,
    bool AutoDisabledNotice = false, bool AutoTimeZoneOriginal = false, bool AutoDisableBlocked = false, bool Automatic = false)
{
    public static MainTimeZone Build(string? exit, TimeZoneInfo current, DateTimeOffset now, TimeZoneSection settings,
        Install.TimeZoneState? ledger, bool automatic, bool restartDesktop, bool switching = false, string? region = null, string? accountDecision = null,
        Func<string?, bool>? autoAttempted = null, bool multiAccount = true)
    {
        var plan = Install.TimeZoneSync.Plan(exit, current, now, settings, accountDecision);
        var state = plan.State.ToString().ToLowerInvariant();
        // A ledger from the previous account must never cover up an Ask for the new account.
        if (plan.State == Install.TimeZonePlanState.Matched && ledger is not null
            && string.Equals(ledger.Applied, current.Id, StringComparison.OrdinalIgnoreCase)) state = "switched";
        // AutoSwitch only falls back to asking once the automatic switch was tried and did not
        // take. Before the first check runs it (0.19.22 VM: about 20 s after start) the question
        // flashed and then vanished on its own, inviting a needless click.
        if (plan.State == Install.TimeZonePlanState.AutoSwitch) state = autoAttempted?.Invoke(plan.TargetId) != false ? "ask" : "pending";
        if (switching) state = "unknown";
        if (automatic) state = !switching && plan.State == Install.TimeZonePlanState.Ask && accountDecision != "keep" ? "ask" : "autoTimeZone";
        string? target = null, prompt = null;
        try
        {
            if (plan.TargetId is { } id)
            {
                var zone = TimeZoneInfo.FindSystemTimeZoneById(id);
                target = Install.TimeZoneSync.CityName(zone);
                var offset = zone.GetUtcOffset(now);
                var utc = "UTC" + (offset < TimeSpan.Zero ? "-" : "+") + offset.Duration().Hours
                    + (offset.Minutes == 0 ? "" : ":" + offset.Duration().Minutes.ToString("D2"));
                if (state == "ask")
                    prompt = multiAccount
                        ? $"这个账号的出口在 {region ?? target}（{utc}），要把电脑时区改为 {target} 吗？"
                        : $"当前线路的出口在 {region ?? target}（{utc}），要把电脑时区改为 {target} 吗？（右下角时钟也会同步变化）";
            }
        }
        catch (TimeZoneNotFoundException) { }
        catch (InvalidTimeZoneException) { }
        return new(state, Install.TimeZoneSync.CityName(current), target, plan.ClockChanges, restartDesktop, settings.Mode,
            prompt, state == "ask" ? "改为 " + target : null, state == "ask" ? "保持现在" : null,
            !automatic && ledger?.AutoDisabledNotice == true, ledger?.AutoTimeZoneOriginal == true, Automatic: automatic);
    }
}
public sealed record MainAccountItem(string Id, string Name, string Color, bool IsOwner, string Line, string? ExitRegion, bool LineValid, IReadOnlyList<string> SharedWith, bool? LoggedIn = null,
    IReadOnlyList<string>? Lines = null, string? ExitSummary = null, string Desktop = "owner-only", MainAccountTimeZone? TimeZone = null,
    MainAccountIdentity? Identity = null)
{
    public MainAccountIdentity Identity { get; init; } = Identity ?? new("none", null);
}
public sealed record MainAccountIdentity(string State, string? DuplicateWith);
public sealed record MainAccountTimeZone(string Target, string Display, bool SameOffset)
{
    public static MainAccountTimeZone? Build(string? exit, TimeZoneInfo current, DateTimeOffset now)
    {
        if (Install.TimeZoneSync.WindowsIdFor(exit) is not { } id) return null;
        try
        {
            var zone = TimeZoneInfo.FindSystemTimeZoneById(id);
            var offset = zone.GetUtcOffset(now);
            var city = id == "Tokyo Standard Time" ? "大阪，札幌，东京" : Install.TimeZoneSync.CityName(zone);
            var display = $"(UTC{(offset < TimeSpan.Zero ? "-" : "+")}{offset.Duration().Hours:D2}:{offset.Duration().Minutes:D2}) {city}";
            return new(id, display, offset == current.GetUtcOffset(now));
        }
        catch (TimeZoneNotFoundException) { return null; }
        catch (InvalidTimeZoneException) { return null; }
    }
}
public sealed record MainDesktopSwap(bool Enabled = false, bool Available = true, string? Reason = null, bool ExperimentsPassed = false, bool Placeholder = false);
public sealed record MainAccountSwitch(string To, string Step, string Message, string TimeZone = "later", string? Hint = null)
{
    public static MainAccountSwitch? WhileRunning(Accounts.AccountJournal? journal, bool running, bool failed)
        => journal is not null && running && !failed ? FromJournal(journal) : null;

    public static MainAccountSwitch FromJournal(Accounts.AccountJournal journal)
    {
        var step = MainAccounts.Progress(journal.Step)!;
        return new(journal.To, step, step.StartsWith("rollback") ? "正在回到原来的账号…" : "正在切换账号", journal.TimeZone ?? "later",
            journal.Step == "launched" ? "正在核验专用浏览器，约 30 秒，请先不要关闭它" : null);
    }
}
public sealed record MainAccountLine(string Name, string? Region, IReadOnlyList<string> UsedBy, string? RegionCode = null, Accounts.AccountLineTest? Test = null);
public sealed record MainAccountError(string Step, string Message, string At, string? Code = null);
public sealed record MainAccounts(bool Available, string? Reason, bool Enabled, string? Active, string? Previous, MainAccountSwitch? Switching, bool Recovering, IReadOnlyList<MainAccountItem> Items, IReadOnlyList<MainAccountLine> Lines,
    MainAccountError? LastError = null, bool RecoveryFailed = false, string Consistency = "ok", string? ConsistencyMessage = null, MainDesktopSwap? DesktopSwap = null,
    IReadOnlyList<string>? DesktopLocations = null, bool RecoveryNeedsAdmin = false)
{
    public MainDesktopSwap DesktopSwap { get; init; } = DesktopSwap ?? new();
    public static MainAccounts ReadSafely(Func<MainAccounts> read, Func<IReadOnlyList<string>>? recoveryLocations = null, bool recoveryPending = true)
    {
        try { return read(); }
        catch { return new(false, recoveryPending ? "账号记录需要恢复，请重试恢复" : "暂时无法读取账号信息，请重新检查", true, null, null, null, false, [], [], RecoveryFailed: recoveryPending,
            DesktopLocations: recoveryLocations?.Invoke()); }
    }
    public static string? Progress(string? step) => step switch
    {
        "desktop:quiesce-intent" or "desktop:quiesce-done" => "desktop-quiesce",
        "node-switched" or "probed" => "node", "committed-unverified" or "launch" => "launch",
        "launched" or "verified" or "released" => "verify", "prepared" or "gating" => "gated",
        "rollback" => "rollback-browser", "rollback-restored" or "rollback-verified" or "rollback-active" or "rolled-back" => "rollback-node",
        _ => step
    };
}
public sealed record MainKycResult(string Status, string Label, string Detail, string CheckedAt, bool AccountChanged);
public sealed record MainKyc(bool Available, string? Reason, bool Running, MainKycResult? Result, bool? LoggedIn = null)
{
    public MainKyc WithLogin(bool? loggedIn, bool privateMode) => loggedIn == false && !privateMode
        ? this with { Available = false, Reason = "请先登录 Claude", LoggedIn = loggedIn }
        : this with { LoggedIn = loggedIn };
}
public sealed record MainNewHostItem(
    string Host,
    string Inbound,
    string FirstSeen,
    string LastSeen,
    int SnapshotCount,
    string Evidence,
    string UsersText,
    string Owner,
    string RawAction,
    string EffectiveAction,
    bool OverriddenByKnownList,
    bool Editable,
    string LockReason,
    string ApplyStatus);

public sealed record MainNewHosts(
    string Scope,
    int NoDomainCount,
    string ToolsCurrentNode,
    string? LastSaveError,
    IReadOnlyList<MainNewHostItem> Items,
    string ApplyNote = "");

public sealed record MainWatchdog(
    bool Active,
    bool Healthy,
    string StatusText,
    string? LastHeartbeat,
    string? WatchdogHeartbeat,
    string? LastShutdownReason,
    string LastShutdownDescription);

public sealed record MainIpAdvice(
    string Ip,
    string IpType,
    string RiskLevel,
    int? RiskScore,
    string SummaryText,
    string? WarningText,
    string Source,
    bool FromCache,
    string CheckedAt,
    string? Error,
    bool DisplayOnly = true);

public sealed record MainExperimentScenario(string Id, string Title, bool Passed, string Detail);
public sealed record MainExperimentClient(string ClientId, string Title, bool Supported, bool Isolated, string Detail);
public sealed record MainExperiments(
    bool AppContainerWfpPassed,
    bool PerClientTimeZonePassed,
    bool CanUnlockProductionToggles,
    string StatusText,
    IReadOnlyList<MainExperimentScenario> E1Scenarios,
    IReadOnlyList<MainExperimentClient> E2Clients,
    string? E1RanAt,
    string? E2RanAt);

public sealed record MainSettings(
    bool AutoStart,
    bool DisableTelemetry,
    bool DisableErrorReporting,
    bool DisableNonessentialTraffic,
    bool BrowserKeepLogin,
    bool SkipFirefoxTerms,
    string FailoverMode,
    bool BuiltinMode,
    int BackupCount);

public sealed record MainView(string State, string Title, string Detail, string Version, SessionExit Exit,
    IReadOnlyList<MainPill> Pills, IReadOnlyList<MainEntry> Entries, IReadOnlyList<MainIssue> Issues,
    bool CanRepair, MainTools Tools, MainMonitor Monitor, string? Busy, IReadOnlyList<string> Log, MainTimeZone? TimeZone = null, MainAccounts? Accounts = null, MainKyc? Kyc = null, Apps.DesktopUpdateView? DesktopUpdate = null,
    MainWatchdog? Watchdog = null, MainIpAdvice? IpAdvice = null, MainExperiments? Experiments = null, MainNewHosts? NewHosts = null, MainLineSources? LineSources = null,
    string? BrowsingHint = null, MainSettings? Settings = null, string? VergeRemnantWarning = null);

public static class MainViewBuilder
{
    public static MainView WithIdentityWarnings(MainView view)
    {
        var active = view.Accounts?.Items.FirstOrDefault(a => a.Id == view.Accounts.Active);
        if (active?.Identity.State is not ("changed" or "duplicate")) return view;
        var message = active.Identity.State == "changed"
            ? "这个资料里登录的 Claude 账号和之前绑定的不同，请确认后再切换"
            : $"同一个 Claude 账号登录在「{active.Name}」和「{active.Identity.DuplicateWith}」两个资料里，会从两个出口出现，请先在其中一个里退出";
        return view with { Issues = view.Issues.Append(new MainIssue("identity-" + active.Identity.State, "Claude 登录身份需要处理", message, "warning")).ToArray() };
    }
    public static MainAccountLine[] AccountLines(IEnumerable<string> candidates, IReadOnlyList<Accounts.Account> accounts,
        IReadOnlyDictionary<string, Accounts.AccountLineTest>? tests = null)
        => Install.NodeAssessment.FilterNames(candidates, []).Where(name =>
            !new[] { "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL", "DNS" }.Contains(name, StringComparer.OrdinalIgnoreCase))
            .Distinct(StringComparer.Ordinal).Select(name => {
                var test = tests?.GetValueOrDefault(name);
                var code = test?.Country ?? Install.ClaudeRegions.Infer(name);
                return new MainAccountLine(name, code is null ? null : Install.ClaudeRegions.Name(code),
                    accounts.Where(a => a.Line.Nodes.Contains(name, StringComparer.Ordinal)).Select(a => a.Name).ToArray(), code, test);
            }).OrderBy(line => line.RegionCode is null).ThenBy(line => line.RegionCode, StringComparer.Ordinal)
            .ThenBy(line => line.Name, StringComparer.Ordinal).ToArray();
    /// <summary>The main card's state and headline. The status bar uses the same answer (W44).</summary>
    public static (string State, string Title, bool Ready, bool Switching) Card(SessionSnapshot s)
    {
        var accountIsolation = s.AccountRecoveryPending;
        var isolated = s.ProtectionRemoved || accountIsolation || s.Quarantined || s.State is GuardState.Quarantined or GuardState.Quarantining;
        var checking = s.State == GuardState.Preflighting || !s.HasCheckResult;
        var ready = s.ProtectionComplete && s.Outcome is { BlocksLaunch: false } && !isolated
            && s.State is GuardState.Ready or GuardState.Armed or GuardState.Running or GuardState.Launching;
        var switching = s.AccountSwitching && !s.ProtectionRemoved && !s.Quarantined
            && s.State is not (GuardState.Quarantined or GuardState.Quarantining);
        var state = switching ? "checking" : isolated ? "isolated" : !s.ProtectionComplete ? "notSetUp" : checking ? "checking" : ready ? "protected" : "blocked";
        var title = state switch { "isolated" => "已隔离", "notSetUp" => "还没有完成设置", "checking" => "正在检查", "protected" => "已受保护", _ => "有问题需要处理" };
        if (accountIsolation) title = "已隔离：账号恢复未完成";
        if (switching) title = SessionSnapshot.SwitchingText;
        if (s.ProtectionRemoved) title = s.RemovedText;
        return (state, title, ready, switching);
    }

    public static MainView BuildView(SessionSnapshot s, string version)
    {
        var accountIsolation = s.AccountRecoveryPending;
        var (state, title, ready, switching) = Card(s);
        MainEntry Entry(string id, string title, string detail, bool installed)
        {
            var reason = s.ProtectionRemoved ? s.RemovedText : switching ? SessionSnapshot.SwitchingText : accountIsolation ? "已隔离：账号恢复未完成" : state == "checking" ? "正在检查…" : !ready ? "保护还没有就绪" : !installed ? "这台电脑没有安装 " + (id == "web" ? "专用浏览器" : title) : null;
            if (!s.ProtectionRemoved && id is "desktop" or "code" && s.DesktopUpdate is not null) reason = Apps.DesktopUpdateSession.Reason;
            return new(id, title, installed ? detail : "未安装", reason is null, reason);
        }
        bool Passed(string id) => s.Outcome is { } o && o.Results.Any(r => r.Id == id && r.Status is CheckStatus.Pass or CheckStatus.Verified);
        var dns = !s.ProtectionRemoved && Passed("PF-16") && Passed("PF-17");
        // The system rule is in place but the resolution path cannot be checked (Clash not running): saying
        // "未开" there was wrong (VM after a reboot with Verge not started).
        var dnsUnconfirmed = !s.ProtectionRemoved && !dns && Passed("PF-16");
        // Several checks share one plain headline (PF-03 and PF-04 both read "Claude 的线路设置被改动"): list it once.
        var issuesList = (s.Outcome?.Blocking ?? []).Select(r => new MainIssue(r.Id, LaunchFlow.ProblemTitle(r), LaunchFlow.NextStepFor(r, s.CanRepair), "fail"))
            .GroupBy(i => i.Title, StringComparer.Ordinal).Select(g => g.First()).ToList();
        if (!string.IsNullOrWhiteSpace(s.RecoveryError))
            issuesList.Insert(0, new MainIssue("recovery-failed", "无法解除隔离并恢复上网", s.RecoveryError, "fail"));
        if (!string.IsNullOrWhiteSpace(s.BuiltinStartError))
            issuesList.Insert(0, new MainIssue("builtin-core", "自带内核未能启动", s.BuiltinStartError, "fail"));
        if (!string.IsNullOrWhiteSpace(s.VergeRemnantWarning))
            issuesList.Add(new MainIssue("verge-remnant", "检测到旧版 Clash Verge 残留脚本", s.VergeRemnantWarning, "warning"));
        var issues = issuesList.ToArray();
        return new(state, title, s.ProtectionRemoved ? s.RemovedText : switching ? "切换完成前 Claude 不会联网" : state == "checking" ? "正在检查电脑和线路，通常需要 20 秒左右" : state == "protected" ? "Claude 只能经固定线路上网；其他程序照常上网" : state == "isolated" ? (accountIsolation ? "Claude 已被断网：账号恢复还没有完成。请按账号区域的提示重试恢复。" : IsolationText.Banner(s.IsolationReason, issues.Length > 0, s.CanRepair)) :"请处理下方问题，再重新检查", version, s.Exit,
            [new("ti-map-pin", state == "checking" ? "检查中" : s.Exit.Region ?? "地区待确认", "neutral"), new("ti-world-off", state == "checking" ? "检查中" : dns ? "域名保护已开" : dnsUnconfirmed ? "域名保护待确认" : "域名保护未开", state == "checking" || dnsUnconfirmed ? "neutral" : dns ? "ok" : "warn")],
            [Entry("web", "打开 Claude 网页", "专用浏览器 · 沙箱最高隔离（推荐）", s.BrowserInstalled), Entry("desktop", "Claude Desktop", "桌面应用 · 原生权限（暴露本机环境）", s.DesktopInstalled), Entry("code", "Claude Code", "命令行工具 · 无 Umber Finch（子会话已净化）", s.CodeInstalled)],
            issues, s.CanRepair, new(s.ToolsOptions, s.ToolsSelected, "开发工具走这条线路；Claude 不能用它", (s.ToolsPrograms ?? []).Select(p => new MainToolProgram(p.Path, p.Name, File.Exists(p.Path))).ToArray(), s.ToolsRestrictSupported && s.ToolsRestrict && (s.ToolsPrograms?.Count > 0), s.ToolsRestrictSupported && s.ToolsPrograms?.Count > 0, 20,
                RestrictNeedsBuiltin: !s.ToolsRestrictSupported, Port: s.ToolsPort),
            new(s.MonitorEnabled, s.MonitorEnabled ? "持续检查已开" : "持续检查未开"), s.Busy, s.Log.TakeLast(100).ToArray(), s.TimeZone,
            Kyc: new(ready && s.BrowserInstalled && s.Busy is null, !ready ? "保护还没有就绪" : !s.BrowserInstalled ? "专用浏览器未安装" : s.Busy is not null ? "当前操作尚未完成" : null, false, null), DesktopUpdate: s.DesktopUpdate, VergeRemnantWarning: s.VergeRemnantWarning);
    }

    public static MainNewHosts BuildNewHosts(
        GuardConfig config,
        Monitor.NewHostsSnapshot snapshot,
        string toolsCurrentNode,
        IReadOnlyDictionary<string, string>? applyStatusByHost = null)
    {
        var protectedIn = config.Mihomo.ProtectedListener.Name;
        var items = snapshot.Entries.Select(e =>
        {
            var effective = Monitor.HostRoutePolicy.ResolveEffectiveAction(config, e.Host, out var overridden, out var rawRule);
            var rawAction = rawRule is null ? Monitor.HostRoutePolicy.ActionClaude : Monitor.HostRoutePolicy.NormalizeAction(rawRule.Action);
            var has7901 = e.Inbound.Equals(protectedIn, StringComparison.OrdinalIgnoreCase)
                          && (e.SnapshotCount > 0 || e.Evidence is "snapshot" or "log");
            string policyLock = "";
            var canEdit = has7901 && Monitor.HostRoutePolicy.CanOverride(config, e.Host, out _, out policyLock);
            var lockReason = !has7901 ? "还没被实际看到，暂时不能改"
                : !canEdit ? policyLock
                : "";
            var applyStatus = overridden
                ? "属于 Claude 的网址，固定走 Claude 线路"
                : (applyStatusByHost is not null && applyStatusByHost.TryGetValue(e.Host, out var st)
                    ? st
                    : (effective == Monitor.HostRoutePolicy.ActionClaude ? "默认（Claude 出口）" : "当前配置已生效"));
            var users = (e.Users is { Length: > 0 } ? string.Join("、", e.Users) : "未知");
            return new MainNewHostItem(
                Host: e.Host,
                Inbound: e.Inbound,
                FirstSeen: e.FirstSeen.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                LastSeen: e.LastSeen.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                SnapshotCount: e.SnapshotCount,
                Evidence: e.Evidence,
                UsersText: users,
                Owner: e.Owner,
                RawAction: rawAction,
                EffectiveAction: effective,
                OverriddenByKnownList: overridden,
                Editable: canEdit,
                LockReason: lockReason,
                ApplyStatus: applyStatus);
        }).ToList();

        return new MainNewHosts(
            Scope: snapshot.Scope,
            NoDomainCount: snapshot.NoDomainCount,
            ToolsCurrentNode: string.IsNullOrWhiteSpace(toolsCurrentNode) ? "DIRECT" : toolsCurrentNode,
            LastSaveError: snapshot.LastSaveError,
            Items: items,
            // Applying a host rule rewrites the managed config and restarts the core (Verge itself in Verge mode).
            ApplyNote: config.Clash.Mode == "builtin" ? "应用时 Claude 会断开几秒。" : "应用时会重启 Clash Verge，Claude 和其他程序都会断网几秒。");
    }

    public static MainWatchdog BuildWatchdog(Monitor.WatchdogLeaseSummary summary)
        => new(
            Active: summary.Active,
            Healthy: summary.Healthy,
            StatusText: summary.StatusText,
            LastHeartbeat: summary.LastHeartbeatUtc?.ToLocalTime().ToString("HH:mm:ss"),
            WatchdogHeartbeat: summary.WatchdogHeartbeatUtc?.ToLocalTime().ToString("HH:mm:ss"),
            LastShutdownReason: summary.LastShutdownReason,
            LastShutdownDescription: summary.LastShutdownDescription);

    public static MainIpAdvice BuildIpAdvice(Probe.IpAdviceReport report)
        => new(
            Ip: report.Ip,
            IpType: report.IpType,
            RiskLevel: report.RiskLevel,
            RiskScore: report.RiskScore,
            SummaryText: report.SummaryText,
            WarningText: report.WarningText,
            Source: report.Source,
            FromCache: report.FromCache,
            CheckedAt: report.FetchedAtUtc.ToLocalTime().ToString("HH:mm:ss"),
            Error: report.Error,
            DisplayOnly: true);

    public static MainExperiments BuildExperiments(Experiments.ExperimentSuiteReport? report)
    {
        var summary = Experiments.ExperimentStore.Summarize(report);
        var e1Scenarios = (summary.AppContainerWfp?.Scenarios ?? [])
            .Select(s => new MainExperimentScenario(s.Id, s.Title, s.Passed, s.Detail))
            .ToArray();
        var e2Clients = (summary.PerClientTimeZone?.Clients ?? [])
            .Select(c => new MainExperimentClient(c.ClientId, c.Title, c.Supported, c.Isolated, c.Detail))
            .ToArray();
        return new MainExperiments(
            AppContainerWfpPassed: summary.AppContainerWfpPassed,
            PerClientTimeZonePassed: summary.PerClientTimeZonePassed,
            CanUnlockProductionToggles: summary.CanUnlockProductionToggles,
            StatusText: summary.StatusText,
            E1Scenarios: e1Scenarios,
            E2Clients: e2Clients,
            E1RanAt: summary.AppContainerWfp?.RanAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
            E2RanAt: summary.PerClientTimeZone?.RanAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"));
    }
}
