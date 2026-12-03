using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;

namespace Aeg.Launcher;

internal sealed partial class MainForm
{
    private void RetryBuiltinCompletion()
    {
        if (_busy) return;
        using var wizard = new SetupWizardForm(configPath: _config.Path);
        wizard.ShowDialog(this);
        GuardConfigStore.Refresh(_config);
        // The wizard may have reinstalled the browser and rewritten its policies: our own write (W44).
        // Only a file that is exactly what Aegis generates; anything else stays for the checks to report.
        if (Aeg.Core.Browser.BrowserManager.CheckPolicies(_config.Mihomo.ProtectedListener.Port, _config.BrowserPrivateMode, _config.SkipFirefoxTerms)
            == Aeg.Core.Browser.BrowserManager.PolicyState.Matches)
            _session.Controller.AcceptBrowserPolicies();
        UpdateMainButtons();
        _ = CheckAsync(true);
    }
    private Task UpdateSubscriptionAsync() => _session.UpdateSubscriptionAsync();
    private Task TestToolsDelayAsync() => _session.TestToolsDelayAsync();
}
