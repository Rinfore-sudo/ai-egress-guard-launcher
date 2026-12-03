using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Browser;
using Aeg.Core.WebUi;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    private KycSession _kyc = null!;
    private readonly object _loginGate = new();
    private readonly Dictionary<string, (DateTime At, bool? Value)> _loginCache = new(StringComparer.OrdinalIgnoreCase);
    private bool? LoginState(string profile)
    {
        lock (_loginGate)
        {
            if (_config.BrowserPrivateMode != false) return false;
            if (_loginCache.TryGetValue(profile, out var entry) && DateTime.UtcNow - entry.At < TimeSpan.FromSeconds(10)) return entry.Value;
            var value = AccountLogin.Detect(profile, false);
            _loginCache[profile] = (DateTime.UtcNow, value);
            return value;
        }
    }
    private void InitializeKyc(bool layoutOnly)
    {
        var checker = new KycChecker(log: Log);
        _kyc = new(checker, CurrentKycRequest, KycUnavailable, Publish, (request, result) => {
            if (Aeg.Core.Accounts.AccountStore.HasState())
                AccountIdentities.Observe(AccountStore, request.AccountId, result.AccountFingerprint, LogIdentityState);
        });
    }
    private void LogIdentityState(int account, string state) => _audit.Write("identity_state", new { account, state });
    private KycRequest CurrentKycRequest()
    {
        return KycRequest.ReadSafely(() =>
        {
            if (Aeg.Core.Accounts.AccountStore.HasState())
            {
                var current = AccountStore.Current;
                return new(current.BrowserProfile, Path.Combine(AccountStore.Root, "kyc.json"), current.Id, _config.Mihomo.ProtectedListener.Port);
            }
            return new(BrowserManager.ProfileDir, Path.Combine(AuditLog.UserDataDir(), "kyc.json"), "default", _config.Mihomo.ProtectedListener.Port);
        }, () => _accountRecoveryFailed = true);
    }
    private string? KycUnavailable()
    {
        if (KycSession.PrivacyReason(_config.BrowserPrivateMode) is { } privacy) return privacy;
        if (_disposed || _quittingBuiltin) return "正在退出";
        if (AccountTransaction.BlocksRelease(out var reason)) return reason;
        if (_busy) return "当前操作尚未完成";
        var view = MainViewBuilder.BuildView(Snapshot, "");
        return view.Kyc!.Reason;
    }
    internal MainKyc KycView()
    {
        try
        {
            var view = _kyc.View();
            var loggedIn = LoginState(CurrentKycRequest().Profile);
            // W52：不再在登录或切换后自动拉起无头浏览器（Headless BiDi）请求官方内部 KYC 接口，
            // 避免带自动化特征的无头请求增加风控暴露；仅保留用户在界面主动点击时才执行。
            return view.WithLogin(loggedIn, _config.BrowserPrivateMode != false);
        }
        catch { return new(false, "账号记录需要恢复", false, null); }
    }
    public Task<bool> CheckKycAsync() => _kyc.CheckAsync();
    public void CancelKyc() => _kyc.Cancel();
    private Task CancelKycAndWaitAsync() => _kyc.CancelAndWaitAsync();
}
