using Aeg.Core.Apps;
using Aeg.Core.Policy;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    public async Task<bool> ReauthorizeDesktopAsync(bool manual = false)
    {
        if (!BeginBusy("正在为新版 Claude Desktop 授权…")) return false;
        try
        {
            var ok = await Task.Run(() =>
            {
                lock (_desktopOperationSync) return _controller.DesktopUpdate.Reauthorize(() =>
            {
                Publish();
                var aeg = ToolPaths.AegCli;
                if (aeg is null) return new PolicyResult(false, "找不到 aeg.exe，请使用一键修复", []);
                var (success, output) = ToolPaths.RunElevated(aeg, $"{(manual ? "protect" : "reauthorize-desktop")} --config \"{_config.Path}\"");
                if (success && _config.Clash.Mode == "builtin" && Aeg.Core.Accounts.AccountStore.HasState()
                    && !AccountStore.IsOwner(AccountStore.Current.Id) && !new Aeg.Core.Accounts.OwnerRules(_config).Apply(false))
                    return new PolicyResult(false, "授权后同步 Desktop / Code 账号归属规则失败，请使用一键修复", []);
                return new PolicyResult(success, success ? "授权完成" : "授权失败：" + output, []);
            }, FirewallPolicy.ReadRules, () =>
            {
                var outcome = _controller.RunPreflight(true);
                if (outcome is not null) RenderOutcome(outcome);
                });
            });
            Log(ok ? "新版 Claude Desktop 已授权并重新检查" : _controller.DesktopUpdate.View?.Detail ?? "授权失败");
            return ok;
        }
        finally { EndBusy(); }
    }
}
