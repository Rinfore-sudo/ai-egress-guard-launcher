using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Probe;

namespace Aeg.Core.Accounts;

/// <summary>Small Firefox adapter. MA2 can replace this without changing transaction/recovery logic.</summary>
public sealed class AccountBrowser : IAccountBrowser
{
    public bool VerifyExecutable() => BrowserManager.VerifyInstalledIntegrity();
    private string? launchedProfile;
    private DateTime started;
    private int? launchPid;
    internal sealed record BrowserProcess(int ProcessId, int ParentProcessId, string? CommandLine);
    private static readonly object processLock = new();
    private static DateTime cachedAt;
    private static List<BrowserProcess> cached = [];
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry
    {
        public uint Size, Usage, Pid;
        public UIntPtr Heap;
        public uint Module, Threads, Parent;
        public int Priority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Exe;
    }
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern bool Process32FirstW(IntPtr snapshot, ref ProcessEntry entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern bool Process32NextW(IntPtr snapshot, ref ProcessEntry entry);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    internal static List<BrowserProcess> Processes()
    {
        lock (processLock)
        {
            if (DateTime.UtcNow - cachedAt < TimeSpan.FromMilliseconds(200)) return cached;
            var snapshot = CreateToolhelp32Snapshot(2, 0);
            if (snapshot == new IntPtr(-1)) throw new IOException("Browser process lookup failed");
            var result = new List<BrowserProcess>();
            try
            {
                var entry = new ProcessEntry { Size = (uint)Marshal.SizeOf<ProcessEntry>(), Exe = "" };
                if (!Process32FirstW(snapshot, ref entry)) throw new IOException("Browser process lookup failed");
                do
                {
                    if (!entry.Exe.Equals("firefox.exe", StringComparison.OrdinalIgnoreCase)) continue;
                    try
                    {
                        using var process = Process.GetProcessById((int)entry.Pid);
                        if (string.Equals(process.MainModule?.FileName, BrowserManager.FirefoxExe, StringComparison.OrdinalIgnoreCase))
                            result.Add(new((int)entry.Pid, (int)entry.Parent, Uninstaller.ReadCommandLine((int)entry.Pid)));
                    }
                    catch (InvalidOperationException) { }
                    catch (ArgumentException) { }
                } while (Process32NextW(snapshot, ref entry));
            }
            finally { CloseHandle(snapshot); }
            cached = result; cachedAt = DateTime.UtcNow; return result;
        }
    }
    public static string? Profile(string? command)
    {
        var match = Regex.Match(command ?? "", "(?:^|\\s)(?:\"--?profile\"|--?profile)\\s+(?:\"([^\"]+)\"|([^\"\\s]+))", RegexOptions.IgnoreCase);
        try { return match.Success ? Path.GetFullPath(match.Groups[1].Success ? match.Groups[1].Value : match.Groups[2].Value) : null; }
        catch { return null; }
    }
    internal static bool Dedicated(BrowserProcess p) => Profile(p.CommandLine) is { } profile &&
        !profile.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Contains("kyc-tmp", StringComparer.OrdinalIgnoreCase);
    internal static BrowserProcess? MainProcess(IEnumerable<BrowserProcess> all, string profile) =>
        all.FirstOrDefault(p => Dedicated(p) && string.Equals(Profile(p.CommandLine), Path.GetFullPath(profile), StringComparison.OrdinalIgnoreCase));
    internal static HashSet<int> ProcessTree(IReadOnlyList<BrowserProcess> all, int root)
    {
        var allowed = new HashSet<int> { root };
        for (var i = 0; i < all.Count; i++) foreach (var p in all) if (allowed.Contains(p.ParentProcessId)) allowed.Add(p.ProcessId);
        return allowed;
    }
    public bool AnyRunning(out string? profile)
    {
        try { var all = Processes().Where(Dedicated).ToArray(); profile = all.Select(p => Profile(p.CommandLine)).FirstOrDefault(); return all.Length > 0; }
        catch { profile = null; return true; }
    }
    public bool Close(TimeSpan grace)
    {
        try
        {
            var table = Processes();
            var ids = CloseTargets(table);
            var all = table.Where(p => ids.Contains(p.ProcessId)).ToArray();
            foreach (var p in all) try { using var process = Process.GetProcessById(p.ProcessId); process.CloseMainWindow(); } catch (ArgumentException) { }
            var watch = Stopwatch.StartNew();
            while (watch.Elapsed < grace)
            { if (all.All(p => !Alive(p.ProcessId))) return true; Thread.Sleep(100); }
            foreach (var p in all) try { using var process = Process.GetProcessById(p.ProcessId); process.Kill(true); process.WaitForExit(2000); } catch (ArgumentException) { }
            return !AnyRunning(out _);
        }
        catch { return false; }
    }
    // Processes() contains only the dedicated Firefox executable. Keep tree traversal inside
    // that table, so an unrelated browser can never be selected through a parent PID.
    internal static HashSet<int> CloseTargets(IReadOnlyList<BrowserProcess> table)
        => table.Where(Dedicated).SelectMany(p => ProcessTree(table, p.ProcessId)).ToHashSet();
    private static bool Alive(int pid) { try { using var p = Process.GetProcessById(pid); return !p.HasExited; } catch { return false; } }
    public LaunchResult Launch(string profileDir) => Launch(profileDir, BrowserManager.DefaultUrl, BrowserManager.ProfilePrivateMode());
    public LaunchResult Launch(string profileDir, string url, bool? privateMode)
    {
        try
        {
            var processes = Processes().Where(Dedicated).ToList();
            var existing = MainProcess(processes, profileDir);
            if (processes.Any(p => !string.Equals(Profile(p.CommandLine), Path.GetFullPath(profileDir), StringComparison.OrdinalIgnoreCase))) return LaunchResult.Failed;
            launchedProfile = Path.GetFullPath(profileDir);
            if (existing is not null) { using var old = Process.GetProcessById(existing.ProcessId); launchPid = existing.ProcessId; started = old.StartTime.ToUniversalTime(); return LaunchResult.AlreadyRunning; }
            Directory.CreateDirectory(profileDir); AccountStore.RejectLinks(profileDir);
            var psi = new ProcessStartInfo(BrowserManager.FirefoxExe) { UseShellExecute = false };
            psi.ArgumentList.Add("--wait-for-browser");
            foreach (var arg in BrowserManager.LaunchArguments(url, privateMode).Select(a => a == BrowserManager.ProfileDir ? profileDir : a)) psi.ArgumentList.Add(arg);
            started = DateTime.UtcNow; using var process = Process.Start(psi);
            launchPid = process?.Id;
            return process is null ? LaunchResult.Failed : LaunchResult.Started;
        }
        catch { return LaunchResult.Failed; }
    }
    public bool VerifyLaunched(LaunchResult r, string profileDir, TimeSpan timeout)
    {
        VerificationFailureCode = "browser-verification";
        if (r is not (LaunchResult.Started or LaunchResult.AlreadyRunning) || launchedProfile is null) return false;
        var timer = Stopwatch.StartNew();
        VerificationFailureCode = VerifyLaunch(timeout, () => MainProcess(Processes(), profileDir)?.ProcessId, Alive,
            () => Directory.EnumerateFiles(profileDir, "*", SearchOption.TopDirectoryOnly).Any(p =>
                (Path.GetFileName(p) == "prefs.js" || Path.GetFileName(p).StartsWith("sessionstore", StringComparison.OrdinalIgnoreCase)) && File.GetLastWriteTimeUtc(p) >= started),
            () => timer.Elapsed, () => Thread.Sleep(250), () => launchPid is { } pid && Alive(pid));
        return VerificationFailureCode is null;
    }
    public string? VerificationFailureCode { get; private set; }
    internal static string? VerifyLaunch(TimeSpan timeout, Func<int?> findMain, Func<int, bool> alive,
        Func<bool> profileWritten, Func<TimeSpan> elapsed, Action wait, Func<bool>? startupAlive = null)
    {
        int? mainPid = null;
        var aliveSince = TimeSpan.Zero;
        while (elapsed() < timeout)
        {
            try
            {
                if (mainPid is { } previous && !alive(previous)) return "browser-closed";
                var main = findMain();
                // Firefox may hand off from its launcher process; allow a fresh process-table
                // snapshot before treating an unseen, exited startup process as a closed browser.
                if (main is null && mainPid is null && elapsed() >= TimeSpan.FromSeconds(2) && startupAlive?.Invoke() == false) return "browser-closed";
                if (mainPid is not null && main != mainPid) return "browser-closed";
                if (main != mainPid) { mainPid = main; aliveSince = elapsed(); }
                if (main is { } pid)
                {
                    if (!alive(pid)) return "browser-closed";
                    if (elapsed() - aliveSince >= TimeSpan.FromSeconds(15) && profileWritten()) return null;
                }
            }
            catch { return "browser-verification"; }
            wait();
        }
        return mainPid is { } last && !alive(last) ? "browser-closed" : "browser-verification";
    }
    public bool OwnsConnection(TrafficConn conn)
    {
        if (launchedProfile is null) return false;
        try
        {
            if (!Win.TcpOwners.ReadOwners().TryGetValue(conn.SourcePort, out var pid)) return false;
            var processes = Processes(); var main = MainProcess(processes, launchedProfile);
            return main is not null && Alive(main.ProcessId) && ProcessTree(processes, main.ProcessId).Contains(pid);
        }
        catch { return false; }
    }
}

public sealed class AccountRuntime(GuardConfig config, TimeZoneSync timeZone, GuardController controller, AccountBrowser browser) : IAccountSteps
{
    // Supplied only by the explicit retry entry; one budget for the entire transaction.
    public Func<Remedy, RemedyResult>? UserRecoveryRepair { get; init; }
    public Action<bool>? RecoveryNeedsAdminChanged { get; init; }
    public const string RecoveryAdminRequired = "需要管理员确认才能补回防火墙和 DNS 规则，点「重试恢复」再试";
    private bool recoveryAdminAttempted;
    private PreflightOutcome? lastFullCheck;
    public Action<string?>? TimeZoneReady { get; set; }
    public Action<string?, string>? TimeZoneDecisionReady { get; set; }
    public Func<TrafficConn, bool>? DesktopConnectionAllowed { get; set; }
    private bool OwnsConnection(TrafficConn c) => browser.OwnsConnection(c) || DesktopConnectionAllowed?.Invoke(c) == true;
    public string? FailureReason { get; private set; }
    public AccountSnapshot Snapshot(bool isOwner) => new(config.Mihomo.PinnedEgress, timeZone.Snapshot(), isOwner,
        AccountStore.Clone(config.Egress), CoreHost.IsQuarantined());
    public bool Gate()
    {
        FailureReason = null;
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs); if (held is null) { FailureReason = "其他线路操作正在进行"; return false; }
        try
        {
            CoreHost.SetQuarantined(config, true);
            using var client = MihomoClient.FromConfig(config);
            return CloseGate(config, client);
        }
        catch (Exception ex) { FailureReason = AccountDiagnostics.Message(ex); controller.AccountError("account_gate_error", ex); return false; }
    }
    internal static bool CloseGate(GuardConfig config, MihomoClient client)
    {
        if (!client.SelectProxy(config.Mihomo.ProtectedGroup, config.Mihomo.RejectName) || client.GetGroupNow(config.Mihomo.ProtectedGroup) != config.Mihomo.RejectName)
            throw new IOException("保护组未确认拒绝");
        using var doc = client.GetConnections();
        foreach (var c in MihomoClient.ReadConnections(doc.RootElement).Where(c => ThroughProtected(config, c)))
            if (!client.CloseConnection(c.GetProperty("id").GetString()!)) throw new IOException("保护连接未能关闭");
        using var remaining = client.GetConnections();
        if (MihomoClient.ReadConnections(remaining.RootElement).Any(c => ThroughProtected(config, c))) throw new IOException("保护连接仍然存在");
        return true;
    }
    public bool EnsureRecovery() => CoreHost.EnsureStarted(config).Ok || CoreHost.Restart(config, 30, accountRecovery: true).Ok;
    private static bool ThroughProtected(GuardConfig config, JsonElement c) =>
        c.TryGetProperty("metadata", out var metadata) && metadata.TryGetProperty("inboundName", out var inbound) && inbound.GetString() == config.Mihomo.ProtectedListener.Name
        || c.TryGetProperty("chains", out var chains) && chains.ValueKind == JsonValueKind.Array && chains.EnumerateArray().Any(x => x.GetString() == config.Mihomo.ProtectedGroup);
    private bool SetNode(string node, EgressSection egress)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs); if (held is null) return false;
        PersistNodePolicy(config, egress);
        var selection = NodeSelection.FromConfig(config) with { Pinned = node };
        return new BuiltinTransaction().Apply(config, null, selection, false).Ok && CoreHost.Healthy(config, new CoreRuntime());
    }
    internal static void PersistNodePolicy(GuardConfig config, EgressSection egress)
    {
        // BuiltinTransaction refreshes from disk; persist the complete account policy first, while gated.
        // Case-sensitive parse: a case-insensitive JsonObject throws on duplicate case variants
        // (older builds wrote "timeZone" next to "TimeZone"); SetTopLevel also drops variants.
        var root = JsonNode.Parse(File.ReadAllBytes(config.Path), null, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true })!.AsObject();
        GuardConfigStore.DedupeTopLevel(root, "timeZone");
        GuardConfigStore.SetTopLevel(root, "egress",JsonSerializer.SerializeToNode(egress, GuardConfig.JsonOptions));
        new FinalizeFiles().Write(config.Path, JsonSerializer.SerializeToUtf8Bytes(root, GuardConfig.JsonOptions));
        config.Egress = AccountStore.Clone(egress);
    }
    public bool SwitchNode(Account target) => SetNode(target.Line.Primary, target.EgressRules);
    private string? _lastProbeTimeZone;

    public AccountProbe Probe(Account target)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs); if (held is null) return new(AccountProbeVerdict.Fail);
        using var probeHold = ProbeLock.TryEnter(ProbeLock.DefaultWaitMs); if (probeHold is null) return new(AccountProbeVerdict.Unknown);
        using var client = MihomoClient.FromConfig(config);
        var result = new AccountProbe(AccountProbeVerdict.Unknown);
        var closed = false;
        try
        {
            if (config.Mihomo.ProbeListener.Port != 7902 || !client.SelectProxy(ClashProvisioner.ProbeGroupName, target.Line.Primary)
                || client.GetGroupNow(ClashProvisioner.ProbeGroupName) != target.Line.Primary) return result;
            var info = EgressProbe.Observe(target.EgressRules, 7902, out _);
            if (info is not null)
            {
                _lastProbeTimeZone = info.TimeZone;
                result = new(EgressPolicy.Judge(target.EgressRules, target.Line.Primary, info, out _) == EgressVerdict.Allowed
                    ? AccountProbeVerdict.Pass : AccountProbeVerdict.Fail, info.TimeZone, info.Ip);
            }
        }
        finally { closed = ProbeChannel.Close(config, client); }
        return closed ? result : new(AccountProbeVerdict.Fail);
    }
    public bool ApplyTimeZone(string? exitTimeZone)
    {
        var choice = AccountStore.HasState() ? AccountTimeZone.Choice(new AccountStore().Current, exitTimeZone) : null;
        var plan = TimeZoneSync.AccountPlan(exitTimeZone, TimeZoneInfo.Local, DateTimeOffset.UtcNow, config.TimeZone, timeZone.ReadState(), choice);
        var from = TimeZoneInfo.Local.Id;
        if (plan.State == TimeZonePlanState.AutoSwitch && plan.TargetId is { } id && !timeZone.PrepareForChange(id)) return true;
        return ApplyTimeZonePlan(plan, timeZone.AutoTimeZoneEnabled, target =>
        {
            var ok = timeZone.Apply(target);
            controller.AccountTimeZoneChanged(from, target, ok);
            return ok;
        });
    }
    internal static bool ApplyTimeZonePlan(TimeZonePlan plan, bool automatic, Func<string, bool> apply) =>
        automatic || plan.State != TimeZonePlanState.AutoSwitch || plan.TargetId is { } target && apply(target);
    public void PrepareTimeZone(string? exitTimeZone, string decision)
    {
        if (decision is "switch" or "auto" && TimeZoneSync.WindowsIdFor(exitTimeZone) is { } target)
            timeZone.PrepareForChange(target);
    }
    public bool ApplyTimeZone(string? exitTimeZone, string decision) => ApplyTimeZoneDecision(exitTimeZone, decision,
        timeZone.AutoTimeZoneEnabled || timeZone.AutoDisableBlocked, target =>
        {
            var from = TimeZoneInfo.Local.Id;
            var ok = timeZone.Apply(target);
            controller.AccountTimeZoneChanged(from, target, ok); return ok;
        });
    internal static bool ApplyTimeZoneDecision(string? exit, string decision, bool automatic, Func<string, bool> apply) =>
        automatic || decision is not ("switch" or "auto") || TimeZoneSync.WindowsIdFor(exit) is not { } target || apply(target);
    public bool Restore(AccountSnapshot snapshot)
    {
        // Execute both restorations even if one fails; journal keeps the gate until both verify.
        var zone = RestoreTimeZone(snapshot.TimeZone);
        var node = SetNode(snapshot.Node, snapshot.EgressRules); return zone && node;
    }
    internal bool RestoreTimeZone(TimeZoneSnapshot snapshot) => timeZone.RestoreSnapshot(snapshot, controller.AccountTimeZoneRestored);
    public bool VerifyRestored(AccountSnapshot snapshot) => config.Mihomo.PinnedEgress == snapshot.Node
        && timeZone.MatchesSnapshot(snapshot.TimeZone)
        && JsonNode.DeepEquals(JsonSerializer.SerializeToNode(config.Egress, GuardConfig.JsonOptions), JsonSerializer.SerializeToNode(snapshot.EgressRules, GuardConfig.JsonOptions))
        && CoreHost.Healthy(config, new CoreRuntime(), accountRelease: true);
    public bool OpenForBrowser(string profileDir)
    {
        // W52：多账号切换首次拉起目标浏览器前对齐 Accept-Language，避免带着默认 zh-CN 首访 claude.ai。
        try
        {
            if (!string.IsNullOrWhiteSpace(profileDir))
            {
                var exit = config.TimeZone?.Mode == "off" ? null : _lastProbeTimeZone;
                BrowserLanguage.Apply(profileDir, BrowserLanguage.For(exit));
            }
        }
        catch { }
        return CheckBrowserPath(opening: true);
    }
    internal static bool ReleaseGate(AccountSnapshot snapshot, Action<bool> setQuarantined, Func<bool> restoreProtection)
    {
        if (snapshot.QuarantinedBeforeGate) return true;
        // Clear the host's durable override before selecting and reading back the pinned route.
        setQuarantined(false);
        return restoreProtection();
    }
    public bool VerifyBrowserPath()
    {
        return CheckBrowserPath(opening: false);
    }
    private bool CheckBrowserPath(bool opening)
    {
        FailureReason = null;
        var stage = opening ? "open-for-browser" : "verify-path";
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) { FailureReason = stage + ":lock"; return false; }
        var watch = controller.Watch;
        if (watch is null) { FailureReason = stage + ":watch-unavailable"; return false; }
        // This predicate stays installed throughout browser verification. Only sockets registered
        // before connecting to 7901 are exempt; no process-wide or host-wide bypass is needed.
        watch.AccountConnectionAllowed = c => ProbeConnections.IsProtectedProbe(c.SourcePort) || OwnsConnection(c);
        try
        {
            using var client = MihomoClient.FromConfig(config);
            FailureReason = AccountPathCheck.Run(config, client, opening, () => new CoreRuntime().Read(config), () =>
            {
                var info = EgressProbe.Observe(config.Egress, 7901, out var outcome);
                return (info, outcome);
            });
            if (FailureReason is not null)
            {
                // Close immediately, before rollback potentially waits for core recovery.
                try { CloseGate(config, client); }
                catch { FailureReason += ":gate-close-failed"; }
            }
            return FailureReason is null;
        }
        catch (Exception ex)
        {
            // Keep the real cause: 0.19.11 VM showed only "controller-unavailable" and the reason was lost.
            FailureReason = stage + ":controller-unavailable:" + ex.GetType().Name + ":" + AccountDiagnostics.Message(ex);
            return false;
        }
    }
    public bool Release(AccountSnapshot snapshot)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs); if (held is null) return false;
        return ReleaseAfterCheck(snapshot,
            () => ReleaseGate(snapshot, value => CoreHost.SetQuarantined(config, value), RestoreProtection), () =>
            {
                using var facts = Win.WindowsFacts.Facts();
                return PreflightRunner.RunForAccountRecovery(config, facts.RootElement);
            });
    }
    internal bool ReleaseAfterCheck(AccountSnapshot snapshot, Func<bool> release, Func<PreflightOutcome> recheck)
        => UserRecoveryRepair is not null && controller.ProtectionRemoved && !snapshot.QuarantinedBeforeGate
            ? controller.RecoverProtection(lastFullCheck, release, recheck) : release();
    private bool RestoreProtection()
    {
        using var client = MihomoClient.FromConfig(config);
        var state = new CoreRuntime().Read(config);
        if (state.Protected?.Now is not ("REJECT" or ClashProvisioner.PinnedGroupName) ||
            global::Aeg.Core.Install.Finalize.ValidateRuntime(config, state with
            { Protected = state.Protected with { Now = ClashProvisioner.PinnedGroupName } }) is not null) return false;
        if (Aeg.Core.Policy.FirewallPolicy.ReadActiveStore().HasQuarantine)
        {
            using var facts = Win.WindowsFacts.Facts();
            var armed = Aeg.Core.Policy.FirewallPolicy.Apply(Aeg.Core.Policy.FirewallPolicy.BuildArmedOnly(ProtectedAppResolver.Resolve(config, facts.RootElement)));
            if (!armed.Ok) throw new IOException("恢复防火墙保护失败：" + armed.Detail);
        }
        if (!client.SelectProxy(config.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName) || client.GetGroupNow(config.Mihomo.ProtectedGroup) != ClashProvisioner.PinnedGroupName) return false;
        if (controller.Watch is { } watch) watch.AccountConnectionAllowed = null;
        return true;
    }
    public void Completed() => controller.AccountReleased();
    public void Completed(string? exitTimeZone) { Completed(); TimeZoneReady?.Invoke(exitTimeZone); }
    public void Completed(string? exitTimeZone, string decision)
    {
        Completed(exitTimeZone); TimeZoneDecisionReady?.Invoke(exitTimeZone, decision);
    }
    public IReadOnlyList<string> FailedCheckIds { get; private set; } = [];
    public IReadOnlyList<string> FailedCheckDetails { get; private set; } = [];
    public bool FullCheck() => FullCheck(null, false);
    public bool FullCheck(AccountSnapshot? snapshot, bool accountRecovery)
    {
        var passed = FullCheck(() =>
        {
            using var facts = Win.WindowsFacts.Facts();
            return accountRecovery ? PreflightRunner.RunForAccountRecovery(config, facts.RootElement)
                : PreflightRunner.Run(config, facts.RootElement, includeProbe: false);
        }, outcome => AutoFixes(outcome, config, Remediation.ScriptLooksHandEdited(config), accountRecovery && UserRecoveryRepair is not null),
            fix => accountRecovery ? controller.ApplyAccountRecoveryRemedy(fix.Kind) : controller.ApplyRemedy(fix.Kind),
            () => WaitHealthy(accountRecovery), () =>
            {
                if (snapshot is { QuarantinedBeforeGate: false }) CoreHost.SetQuarantined(config, false);
            }, accountRecovery ? UserRecoveryRepair : null);
        // W54 P1-16：若复核未通过，恢复磁盘隔离标记，避免 beforeCheck 提前清除后在失败路径残留假放行标记。
        if (!passed && accountRecovery && snapshot is { QuarantinedBeforeGate: false })
            CoreHost.SetQuarantined(config, true);
        return passed;
    }
    public static bool RecoveryNeedsAdmin(PreflightOutcome outcome, GuardConfig config)
        => outcome.Blocking.Any(check => Remediation.For(check, config, outcome).Any(IsRecoveryAdminFix));
    private static bool IsRecoveryAdminFix(Remedy fix) => fix.NeedsAdmin && fix.Kind == RemedyKind.ArmPolicy;
    internal static IReadOnlyList<Remedy> AutoFixes(PreflightOutcome outcome, GuardConfig config, bool scriptHandEdited, bool allowAdmin = false)
    {
        bool CanRepair(CheckResult check)
        {
            var offered = Remediation.For(check, config, outcome);
            return LaunchFlow.AutoFixes(offered, scriptHandEdited).Count > 0 || allowAdmin && offered.Any(IsRecoveryAdminFix);
        }
        if (outcome.Blocking.Any(check => !CanRepair(check))) return [];
        var fixes = Remediation.ForOutcome(outcome, config);
        return LaunchFlow.AutoFixes(fixes, scriptHandEdited)
            .Concat(allowAdmin ? fixes.Where(IsRecoveryAdminFix) : []).ToArray();
    }
    internal bool FullCheck(Func<PreflightOutcome> check, Func<PreflightOutcome, IReadOnlyList<Remedy>> autoFixes,
        Func<Remedy, RemedyResult> apply, Func<bool> waitHealthy, Action beforeCheck, Func<Remedy, RemedyResult>? adminRepair = null)
    {
        FailedCheckIds = []; FailedCheckDetails = [];
        FailureReason = null;
        beforeCheck();
        var outcome = check();
        var skipReprovision = false;
        for (var round = 0; round < LaunchFlow.MaxRounds && outcome.BlocksLaunch; round++)
        {
            var fixes = autoFixes(outcome).Where(f => (!skipReprovision || f.Kind != RemedyKind.Reprovision)
                && (!f.NeedsAdmin || adminRepair is not null && !recoveryAdminAttempted && IsRecoveryAdminFix(f))).ToArray();
            if (fixes.Length == 0) break;
            var touchedCore = false;
            var coreHealthyForAdmin = true;
            foreach (var fix in fixes)
            {
                if (fix.NeedsAdmin)
                {
                    // W54 P1-16：若本轮刚启动/重写内核，先等内核健康后再调提权 ArmPolicy（aeg protect 依赖本地 DNS 验真），
                    // 避免不等内核就绪即抢跑提权、浪费唯一一次 UAC 配额。
                    if (touchedCore)
                    {
                        beforeCheck();
                        coreHealthyForAdmin = waitHealthy();
                        if (!coreHealthyForAdmin)
                        {
                            outcome = outcome with
                            {
                                Results = outcome.Results.Append(new CheckResult
                                { Id = "PF-01", Title = "内核健康", Status = CheckStatus.Unverified, Detail = "恢复修复后等待内核健康超时" }).ToArray()
                            };
                            return RecordFullCheck(outcome);
                        }
                    }
                    recoveryAdminAttempted = true;
                    var result = adminRepair!(fix);
                    if (!result.Ok)
                    {
                        FailureReason = result.Detail == "提权被取消（UAC 未确认）" ? RecoveryAdminRequired : "补回防火墙和 DNS 规则失败：" + result.Detail;
                        return RecordFullCheck(outcome);
                    }
                }
                else
                {
                    if (fix.Kind is RemedyKind.StartClash or RemedyKind.Reprovision) touchedCore = true;
                    if (!apply(fix).Ok && fix.Kind == RemedyKind.Reprovision) skipReprovision = true;
                }
            }
            beforeCheck();
            // Even on timeout, collect the final blockers and their details for recovery diagnostics.
            var healthy = waitHealthy();
            beforeCheck();
            outcome = check();
            if (!healthy)
            {
                if (!outcome.BlocksLaunch) outcome = outcome with { Results = outcome.Results.Append(new CheckResult
                    { Id = "PF-01", Title = "内核健康", Status = CheckStatus.Unverified, Detail = "恢复修复后等待内核健康超时" }).ToArray() };
                break;
            }
        }
        return RecordFullCheck(outcome);
    }
    private bool WaitHealthy(bool accountRecovery)
    {
        var timer = Stopwatch.StartNew();
        do
        {
            if (CoreHost.Healthy(config, new CoreRuntime(), accountRelease: !accountRecovery)) return true;
            Thread.Sleep(100);
        } while (timer.Elapsed < TimeSpan.FromSeconds(30));
        return false;
    }
    internal bool RecordFullCheck(PreflightOutcome outcome)
    {
        lastFullCheck = outcome;
        RecoveryNeedsAdminChanged?.Invoke(RecoveryNeedsAdmin(outcome, config));
        FailedCheckIds = outcome.Blocking.Select(check => check.Id).Distinct().ToArray();
        FailedCheckDetails = outcome.Blocking.Select(check => string.IsNullOrEmpty(check.Detail) ? check.Id : check.Id + "：" + check.Detail).Distinct().ToArray();
        return !outcome.BlocksLaunch;
    }
}
