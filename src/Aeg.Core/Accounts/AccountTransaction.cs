using Aeg.Core.Apps;
using Aeg.Core.Install;
using System.Text.Json.Serialization;

namespace Aeg.Core.Accounts;

public interface IAccountBrowser
{
    bool VerifyExecutable() => true;
    bool AnyRunning(out string? profile);
    bool Close(TimeSpan grace);
    LaunchResult Launch(string profileDir);
    bool VerifyLaunched(LaunchResult r, string profileDir, TimeSpan timeout);
    string? VerificationFailureCode => null;
}
public interface IOwnerRules { bool Apply(bool targetIsOwner); }
public sealed class EmptyOwnerRules : IOwnerRules { public bool Apply(bool targetIsOwner) => true; }
public sealed record AccountSnapshot(string Node, TimeZoneSnapshot TimeZone, bool IsOwner, EgressSection EgressRules,
    bool QuarantinedBeforeGate = false);
public sealed record AccountJournal(string Id, string From, string To, AccountSnapshot Snapshot, string Step,
    bool GateRequired = true,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DesktopJournal? Desktop = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool DesktopRequired = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ExitTimeZone = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? TimeZone = null);
public enum AccountProbeVerdict { Pass, Fail, Unknown }
public sealed record AccountProbe(AccountProbeVerdict Verdict, string? TimeZone = null, string? Ip = null);
public sealed record AccountSwitchResult(bool Ok, bool Recovered, string Message, string? ErrorStep = null, string? Code = null);

/// <summary>Each synchronous method owns its ChangeLock. No ChangeLock is held across an await.</summary>
public interface IAccountSteps
{
    AccountSnapshot Snapshot(bool isOwner);
    bool Gate();
    bool EnsureRecovery() => true;
    string? FailureReason => null;
    bool SwitchNode(Account target);
    AccountProbe Probe(Account target);
    bool ApplyTimeZone(string? exitTimeZone);
    bool ApplyTimeZone(string? exitTimeZone, string decision) => ApplyTimeZone(exitTimeZone);
    void PrepareTimeZone(string? exitTimeZone, string decision) { }
    bool Restore(AccountSnapshot snapshot);
    bool VerifyRestored(AccountSnapshot snapshot);
    bool OpenForBrowser(string profileDir);
    bool VerifyBrowserPath();
    bool Release(AccountSnapshot snapshot);
    bool FullCheck();
    bool FullCheck(AccountSnapshot snapshot, bool accountRecovery) => FullCheck();
    IReadOnlyList<string> FailedCheckIds => [];
    IReadOnlyList<string> FailedCheckDetails => FailedCheckIds;
    void Completed() { }
    void Completed(string? exitTimeZone) => Completed();
    void Completed(string? exitTimeZone, string decision) => Completed(exitTimeZone);
}

public sealed class AccountTransaction(AccountStore store, IAccountSteps steps, IAccountBrowser browser, IOwnerRules rules,
    Action<string>? checkpoint = null, Action<string, Exception>? diagnostic = null, DesktopWorkspace? desktop = null)
{
    public static bool BlocksRelease(out string? reason)
    {
        reason = null;
        if (!AccountStore.HasState()) return false;
        try { return BlocksRelease(new AccountStore(), out reason); }
        catch { reason = "账号切换未完成：账号记录需要恢复"; return true; }
    }
    public static bool BlocksRelease(AccountStore store, out string? reason)
    {
        try
        {
            if (!AccountStore.HasState(store.Root)) { reason = null; return false; }
            if (store.HasJournal || store.Enabled && store.Active().State != "verified")
            { reason = "账号切换未完成"; return true; }
        }
        catch { reason = "账号切换未完成：账号记录需要恢复"; return true; }
        reason = null; return false;
    }
    private AccountJournal Save(AccountJournal j, string step)
    {
        j = j with { Step = step }; store.Write("journal.json", j); checkpoint?.Invoke(step); return j;
    }
    private string errorStep = "other";
    private string errorMessage = "账号操作失败";
    private string? errorCode;
    private void Stage(string step, string message) { errorStep = step; errorMessage = message; }
    private void Require(bool ok) { if (!ok) throw new IOException(errorMessage); }
    private void RequirePath(bool ok, string fallback)
    {
        if (ok) return;
        errorMessage += "（代码：" + (steps.FailureReason ?? fallback) + "）";
        throw new IOException(errorMessage);
    }
    private void RequireFullCheck(string message, AccountSnapshot snapshot, bool accountRecovery = false)
    {
        Stage("verify", message);
        if (steps.FullCheck(snapshot, accountRecovery)) return;
        if (steps.FailureReason is { } reason)
        {
            errorMessage = reason + (steps.FailedCheckIds.Count > 0 ? "（" + string.Join("、", steps.FailedCheckIds) + "）" : "");
            throw new IOException(errorMessage);
        }
        if (steps.FailedCheckDetails.Any(d => d.Contains(Browser.BrowserRepair.MissingDetail, StringComparison.Ordinal)))
        {
            errorCode = "browser-missing";
            errorMessage = string.Join("、", steps.FailedCheckDetails) + "，修复后点重试恢复";
            throw new IOException(errorMessage);
        }
        if (steps.FailedCheckDetails.Count > 0) errorMessage += "：" + string.Join("、", steps.FailedCheckDetails);
        throw new IOException(errorMessage);
    }
    private AccountSwitchResult Failure(string step, string message) => new(false, false, message, step, errorCode);
    public async Task<AccountSwitchResult> SwitchAsync(string id, bool closeBrowser = false, bool resync = false, bool openDesktop = true, bool closeDesktop = false, string? timeZone = null)
    {
        if (timeZone is not (null or "switch" or "keep")) throw new ArgumentException("Invalid timeZone choice");
        errorCode = null;
        if (!browser.VerifyExecutable()) return new(false, false, Browser.BrowserRepair.SwitchDenied, "browser", "browser-missing");
        using var held = store.Enter();
        if (BlocksRelease(store, out var reason)) return Failure("other", reason!);
        var active = store.Active(); var catalog = store.Catalog().Accounts; var target = catalog.Single(a => a.Id == id);
        if (AccountIdentities.SwitchDenied(target, catalog) is { } denied) return denied;
        if (active.Active == id && !resync) return new(true, false, "当前已是该账号");
        if (!target.LineValid) return Failure("node", "目标账号主线路失效，请重新选择线路");
        DesktopJournal? workspace = null;
        if (desktop?.Enabled == true && (active.Active != id || resync))
        {
            // Check before *any* phase-one mutation, including closing the browser.
            if (!desktop.Quiesce(closeDesktop)) return Failure("desktop-quiesce", "请先关闭 Claude Desktop、内置 Code 和更新器");
            try { workspace = desktop.Prepare(active.Active, id, openDesktop); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                if (!ex.Message.Contains("同一卷", StringComparison.Ordinal) && !ex.Message.Contains("未发现", StringComparison.Ordinal))
                {
                    DesktopJournal? expected = null;
                    try { expected = desktop.Describe(active.Active, id, openDesktop); } catch { }
                    var blocked = new AccountJournal(Guid.NewGuid().ToString(), active.Active, id, steps.Snapshot(store.IsOwner(active.Active)),
                        "desktop-swap", Desktop: expected, DesktopRequired: true);
                    store.Write("journal.json", blocked); steps.Gate();
                }
                return Failure("desktop-swap", ex.Message);
            }
        }
        if (browser.AnyRunning(out _) && (!closeBrowser || !browser.Close(TimeSpan.FromSeconds(10)) || browser.AnyRunning(out _)))
            return Failure("browser", "请先关闭专用浏览器");
        var j = new AccountJournal(Guid.NewGuid().ToString(), active.Active, id, steps.Snapshot(store.IsOwner(active.Active)), "prepared", Desktop: workspace, DesktopRequired: workspace is not null);
        var choice = timeZone ?? AccountTimeZone.Choice(target, target.ExitTimeZone);
        j = Save(j with { TimeZone = AccountTimeZone.Decision(target.ExitTimeZone, target.ExitTimeZone, choice,
            TimeZoneInfo.FindSystemTimeZoneById(j.Snapshot.TimeZone.Current), DateTimeOffset.UtcNow) }, "prepared");
        var gateCompleted = false;
        try
        {
            Stage("other", "账号隔离闸门未能关闭"); j = Save(j, "gating");
            if (!steps.Gate()) throw new IOException(steps.FailureReason ?? errorMessage);
            gateCompleted = true; j = Save(j, "gated");
            Stage("node", "账号固定线路写入或核验失败");
            Require(steps.SwitchNode(target)); j = Save(j, "node-switched");
            Stage("probe", "目标线路出口探测未通过，请检查线路和出口规则");
            var probe = await Task.Run(() => steps.Probe(target));
            Require(probe.Verdict == AccountProbeVerdict.Pass);
            Stage("shared", "探测到共用出口，尚未获得确认");
            if (probe.Ip is { } ip) store.RecordProbe(target, ip);
            var decision = AccountTimeZone.Decision(target.ExitTimeZone, probe.TimeZone, choice,
                TimeZoneInfo.FindSystemTimeZoneById(j.Snapshot.TimeZone.Current), DateTimeOffset.UtcNow);
            store.RecordTimeZone(target, probe.TimeZone);
            if (AccountTimeZone.SameTarget(target.ExitTimeZone, probe.TimeZone) && choice is "switch" or "keep")
                store.RecordTimeZoneChoice(target, probe.TimeZone, choice);
            j = Save(j with { ExitTimeZone = probe.TimeZone, TimeZone = decision }, "probed");
            // Advisory preparation must never abort or roll back an account switch.
            try { steps.PrepareTimeZone(probe.TimeZone, decision); }
            catch (Exception ex) { diagnostic?.Invoke("timezone_auto_disable", ex); }
            Stage("timezone", "切换电脑时区失败");
            j = Save(j, "timezone"); Require(steps.ApplyTimeZone(probe.TimeZone, decision));
            Stage("rules", "Desktop / Code 拒绝规则写入或核验失败");
            Require(rules.Apply(store.IsOwner(id))); j = Save(j, "rules");
            if (j.Desktop is not null)
            {
                Stage("desktop-swap", "切换 Desktop 工作区失败");
                j = desktop!.Swap(j, checkpoint);
            }
            RequireFullCheck("切换后的保护检查未通过", j.Snapshot, accountRecovery: true);
            j = Save(j, "checked");
            Stage("other", "当前账号记录写入失败");
            // active.json is the commit authority, even if killed before the following journal write.
            store.Write("active.json", new ActiveAccount(id, j.From, "switched-unverified", DateTimeOffset.UtcNow));
            checkpoint?.Invoke("active-committed"); j = Save(j, "committed-unverified");
            return await CompleteCommitted(j);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            diagnostic?.Invoke(gateCompleted ? "account_switch_error" : "account_gate_error", ex);
            return gateCompleted ? Rollback(j) : AbortGate(j, AccountDiagnostics.Message(ex));
        }
    }
    private AccountSwitchResult AbortGate(AccountJournal j, string reason)
    {
        try
        {
            j = Save(j, "abort-gate");
            Require(steps.Release(j.Snapshot));
            Require(steps.VerifyRestored(j.Snapshot));
            File.Delete(store.FilePath("journal.json"));
            if (!j.Snapshot.QuarantinedBeforeGate) steps.Completed();
            return new(false, true, "切换没有开始：" + reason + (j.Snapshot.QuarantinedBeforeGate ? "；已回到原账号，但原本就处于隔离状态" : ""), "other");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            diagnostic?.Invoke("account_gate_error", ex);
            try { steps.Gate(); } catch { }
            return Failure("other", "切换没有开始：" + reason + "；原保护状态恢复失败，请重试恢复。原因：" + AccountDiagnostics.Message(ex));
        }
    }
    private async Task<AccountSwitchResult> CompleteCommitted(AccountJournal j, bool recheck = false)
    {
        if (j.Snapshot.QuarantinedBeforeGate) return Rollback(j);
        try
        {
            var target = store.Catalog().Accounts.Single(a => a.Id == j.To);
            // Recovery cannot reuse a full check from the interrupted process.
            if (recheck) RequireFullCheck("切换后的保护检查未通过", j.Snapshot, accountRecovery: true);
            Stage("verify", "目标账号受保护出口核验失败");
            RequirePath(steps.OpenForBrowser(target.BrowserProfile), "open-for-browser:failed"); j = Save(j, "launch");
            Stage("browser", "目标账号专用浏览器未能启动");
            var result = browser.Launch(target.BrowserProfile); j = Save(j, "launched");
            Require(result is LaunchResult.Started or LaunchResult.AlreadyRunning);
            Stage("browser", "专用浏览器未持续运行或未写入目标资料目录");
            if (!await Task.Run(() => browser.VerifyLaunched(result, target.BrowserProfile, TimeSpan.FromSeconds(30))))
            {
                errorCode = browser.VerificationFailureCode ?? "browser-verification";
                if (errorCode == "browser-closed") errorMessage = "专用浏览器在核验完成前被关闭了";
                else errorMessage += "（代码：" + errorCode + "）";
                throw new IOException(errorMessage);
            }
            j = Save(j, "verified");
            Stage("verify", "目标账号受保护出口核验失败");
            RequirePath(steps.VerifyBrowserPath(), "verify-path:failed");
            if (j.Desktop is not null)
            {
                Stage("desktop-verify", "Claude Desktop 启动核验失败");
                j = desktop!.LaunchAndVerify(j, checkpoint);
            }
            Stage("other", "已核验账号记录写入失败");
            store.Write("active.json", new ActiveAccount(j.To, j.From, "verified", DateTimeOffset.UtcNow));
            checkpoint?.Invoke("active-verified");
            Stage("verify", "账号切换后解除闸门失败"); Require(steps.Release(j.Snapshot)); j = Save(j, "released");
            File.Delete(store.FilePath("journal.json"));
            steps.Completed(j.ExitTimeZone, j.TimeZone ?? "later");
            return new(true, false, "账号切换完成");
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { diagnostic?.Invoke("account_switch_error", ex); return Rollback(j); }
    }
    private AccountSwitchResult Rollback(AccountJournal j)
    {
        var failedStep = errorStep; var failedMessage = errorMessage;
        try
        {
            // Desktop substeps may have persisted a newer ID or rename intent before throwing.
            if (j.Desktop is not null) j = store.Read<AccountJournal>("journal.json") ?? throw new InvalidDataException();
            j = Save(j, "rollback");
            Stage("other", "恢复内核启动失败"); Require(steps.EnsureRecovery());
            Stage("other", "回滚时隔离闸门关闭失败");
            Require(steps.Gate());
            j = Save(j, "rollback-browser"); Stage("browser", "回滚时未能关闭目标浏览器");
            Require(browser.Close(TimeSpan.FromSeconds(10)) && !browser.AnyRunning(out _));
            if (j.Desktop is not null)
            {
                Stage("rollback-desktop", "请手动退出 Claude Desktop 后点重试恢复");
                j = desktop!.Rollback(j, checkpoint);
            }
            j = Save(j, "rollback-rules"); Stage("rules", "回滚时拒绝规则恢复失败");
            Require(rules.Apply(j.Snapshot.IsOwner)); checkpoint?.Invoke("rollback-rules");
            j = Save(j, "rollback-timezone"); Stage("timezone", "回滚时区或固定线路失败");
            j = Save(j, "rollback-node");
            Require(steps.Restore(j.Snapshot)); checkpoint?.Invoke("rollback-restored");
            Stage("verify", "原账号恢复核验失败");
            Require(steps.VerifyRestored(j.Snapshot)); j = Save(j, "rollback-verified");
            store.Write("active.json", new ActiveAccount(j.From, j.To, "verified", DateTimeOffset.UtcNow));
            checkpoint?.Invoke("rollback-active");
            // An originally quarantined account is restored while still closed; open-route
            // preflight checks are not applicable and must not turn this into a recovery failure.
            if (!j.Snapshot.QuarantinedBeforeGate) RequireFullCheck("恢复后的保护检查未通过", j.Snapshot, accountRecovery: true);
            Stage("verify", "恢复后解除闸门失败"); Require(steps.Release(j.Snapshot)); j = Save(j, "rolled-back");
            File.Delete(store.FilePath("journal.json"));
            if (j.Snapshot.QuarantinedBeforeGate)
                return new(false, true, "已回到原账号，但原本就处于隔离状态");
            steps.Completed();
            return new(false, true, errorCode == "browser-closed"
                ? "专用浏览器在核验完成前被关闭了，已回到原账号。请重新切换，核验期间（约 30 秒）先不要关闭浏览器"
                : failedMessage + "，已回到原账号", failedStep, errorCode);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            diagnostic?.Invoke("account_rollback_error", ex);
            try { steps.Gate(); } catch { }
            if (errorCode == "browser-missing") return Failure(errorStep, errorMessage);
            // Require() throws with errorMessage itself; repeating it as the "cause" doubled the
            // banner text (0.19.13 VM). Only append a cause that adds something.
            var cause = AccountDiagnostics.Message(ex);
            var text = errorMessage + "，保持隔离，请重试恢复" +
                (string.IsNullOrWhiteSpace(cause) || (errorMessage ?? "").Contains(cause.Trim(), StringComparison.Ordinal) ? "" : "。原因：" + cause);
            return Failure(errorStep, text + (j.Desktop is not null ? "；目录位置：" + desktop?.Locations : ""));
        }
    }
    internal async Task<AccountSwitchResult> RecoverAsync()
    {
        // Rollback/commit helpers return failures themselves. They do not reach the outer catch.
        errorCode = null;
        var result = await RecoverCoreAsync();
        if (!result.Ok && !result.Recovered)
            diagnostic?.Invoke("account_recovery_error", new IOException(result.Message));
        return result;
    }
    private async Task<AccountSwitchResult> RecoverCoreAsync()
    {
        try
        {
            using var held = store.Enter();
            if (!store.HasJournal)
            {
                // Complete the only possible interrupted zero-move claim.
                if (store.Enabled && store.Read<ActiveAccount>("active.json") is null && store.Catalog().Accounts is { Count: 1 } accounts)
                    store.Write("active.json", new ActiveAccount(accounts[0].Id, null, "verified", DateTimeOffset.UtcNow));
                if (BlocksRelease(store, out var reason)) { steps.Gate(); return new(false, false, reason!); }
                return new(true, true, "无需恢复");
            }
            var j = store.Read<AccountJournal>("journal.json") ?? throw new InvalidDataException();
            if (j.DesktopRequired && j.Desktop is null) throw new InvalidDataException("Desktop journal needs recovery");
            AccountStore.ValidateId(j.Id); _ = store.Catalog().Accounts.Single(a => a.Id == j.From); _ = store.Catalog().Accounts.Single(a => a.Id == j.To);
            var active = store.Active();
            Stage("other", "恢复内核启动失败"); Require(steps.EnsureRecovery());
            if (j.Step is "prepared" or "gating" or "abort-gate" && active.Active == j.From && active.State == "verified")
            {
                var aborted = AbortGate(j, "上次切换在闸门阶段中断");
                return aborted.Recovered ? aborted with { Ok = true, Message = "已清除尚未执行的账号切换" } : aborted;
            }
            Stage("other", "恢复账号时隔离闸门关闭失败"); Require(steps.Gate());
            // The gate closed; a successful rollback reports this text, not the gate failure label
            // (0.19.10 VM test 8 step 36 showed "隔离闸门关闭失败，已回到原账号" after a clean recovery).
            Stage("other", "上次账号切换中途被打断");
            // Desktop recovery always restores the complete from state, using actual file IDs.
            if (j.Desktop is not null) return Rollback(j);
            if (!j.Step.StartsWith("rollback", StringComparison.Ordinal) && j.Step != "rolled-back" && active.Active == j.To)
                return await CompleteCommitted(j, recheck: true);
            return Rollback(j);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            try { steps.Gate(); } catch { }
            return Failure("other", "账号记录读取或恢复失败，保持隔离。原因：" + AccountDiagnostics.Message(ex) +
                (desktop is not null ? "；目录位置：" + desktop.Locations : ""));
        }
    }
}

public static class AccountSwitchFlow
{
    public static async Task<AccountSwitchResult> RunAsync(Func<Task<AccountSwitchResult>> operation, Func<Task> check, Action publish)
    {
        AccountSwitchResult? result = null;
        try { return result = await operation(); }
        finally { try { if (result is { Ok: true } or { Recovered: true }) await check(); } finally { publish(); } }
    }
}
