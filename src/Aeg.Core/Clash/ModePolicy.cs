using Aeg.Core.Mihomo;

namespace Aeg.Core.Clash;

public static class ModePolicy
{
    /// <summary>
    /// Whether a non-rule mode must be switched back. Builtin: anything but rule. Verge: direct, or
    /// global on DIRECT; and any global while new-address rules are on (W43 B4), because then the
    /// protected listener no longer names its group and global mode would carry Claude past it.
    /// </summary>
    public static bool MustRestore(GuardConfig config, string mode, string? global) => config.Clash.Mode == "builtin"
        ? !mode.Equals("rule", StringComparison.OrdinalIgnoreCase)
        : MustRestore(mode, global) || ListenerUnpinned(config) && mode.Equals("global", StringComparison.OrdinalIgnoreCase);
    public static bool MustRestore(string mode, string? global) => mode.Equals("direct", StringComparison.OrdinalIgnoreCase) || (mode.Equals("global", StringComparison.OrdinalIgnoreCase) && string.Equals(global, "DIRECT", StringComparison.OrdinalIgnoreCase));

    /// <summary>True when the generated config leaves the protected listener to the rules (new-address rules on).</summary>
    public static bool ListenerUnpinned(GuardConfig config) => Monitor.HostRoutePolicy.IsB8Active(config);

    /// <summary>What to tell the user after switching back to rule mode.</summary>
    public static string RestoredNotice(GuardConfig config, string mode, string? global)
        => config.Clash.Mode != "builtin" && !MustRestore(mode, global) && mode.Equals("global", StringComparison.OrdinalIgnoreCase) && ListenerUnpinned(config)
            ? "全局模式会让 Claude 绕开固定线路，已切回规则模式。"
            : "直连模式可能暴露真实出口，已切回规则模式。";

    public static bool Change(GuardConfig config, MihomoClient client, AuditLog audit, string source, string mode = "rule")
    {
        var before = client.GetMode() ?? "unknown"; var ok = false; var persisted = false;
        try { ok = client.SetMode(mode) && string.Equals(client.GetMode(), mode, StringComparison.OrdinalIgnoreCase); if (ok) persisted = ClashHost.For(config).PersistMode(mode); return ok; }
        finally { try { audit.Write("mode_change", new { source, from = before, to = mode, persisted, ok }); } catch { } }
    }
}
