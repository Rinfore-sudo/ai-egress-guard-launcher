using Aeg.Core.Repair;

namespace Aeg.Launcher;

// W48: the "修复浏览器上网" entry points inside the main window (menu item and notice). The repair
// itself is a separate module; nothing here touches protection, checks, lines or Clash.
internal sealed partial class GuardSession
{
    private readonly BrowsingHintTracker _browsingHint = new();

    /// <summary>Called from the page's regular refresh: registry + listening ports only, at most every 10 s.</summary>
    internal string? BrowsingHintView(bool busy)
    {
        bool maintenance;
        try { maintenance = _controller.InMaintenanceAny; } catch { maintenance = true; }
        return _browsingHint.Observe(DateTimeOffset.Now, busy || maintenance, () => BrowsingRepair.CreateDefault().HasDeadLocalProxy());
    }

    private static void OpenBrowsingRepair() => BrowsingRepairForm.OpenShared();

    private void DismissBrowsingHint() { _browsingHint.Dismiss(); Publish(); }
}
