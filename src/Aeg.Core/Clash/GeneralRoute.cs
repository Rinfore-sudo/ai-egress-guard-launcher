using Aeg.Core.Checks;
using Aeg.Core.Mihomo;

namespace Aeg.Core.Clash;

/// <summary>What the other apps do right now, as far as the core and Windows say.</summary>
public sealed record GeneralRouteStatus(string? Node, bool SystemProxyOn, string Mode = "direct", int Unwrapped = 0)
{
    public string Describe() => Mode == "subscription" ? "按订阅规则" : Node is null
        ? (SystemProxyOn ? "直连（经 Clash）" : "直连")
        : SystemProxyOn ? "走代理节点" : "已选节点，但系统代理没开";
}

/// <summary>
/// Sends the other apps through a chosen node, or back to direct, without touching Claude
/// (PLAN-v2 3.5). Deliberately NOT Mihomo's global mode: global would switch off the Claude REJECT
/// rules. The core stays in rule mode and the final rule points at a group the user picks a node
/// for, so an ordinary app that tries Claude is still refused whichever node is chosen. Claude's
/// own traffic enters on the protected listener and never reaches that rule.
///
/// Covers apps that honour the system proxy; there is no TUN.
/// </summary>
public static class GeneralRoute
{
    public const string Direct = "DIRECT";

    /// <summary>Nodes offered to the user, in subscription order. Null when unreadable.</summary>
    public static IReadOnlyList<string>? Choices(GuardConfig config, MihomoClient client)
        => client.TryListNodes()?
            .Where(n => !config.Mihomo.NodeExcludeKeywords.Any(k => n.Contains(k, StringComparison.OrdinalIgnoreCase)))
            .ToList();

    public static GeneralRouteStatus Read(GuardConfig config, MihomoClient client)
    {
        if (config.Clash.Mode == "builtin") return new(null, false);
        var now = client.TryGetGroup(ClashProvisioner.GeneralGroupName)?.Now;
        return new GeneralRouteStatus(now is null or Direct ? null : now, SystemProxy.Read(config).RegistryEnabled, config.Mihomo.GeneralMode, CountUnwrapped(client.GetRules(), config.Mihomo.ProtectedProcessPatterns.Count + config.Dns.BlockedDomains().Count));
    }

    public static int CountUnwrapped(IReadOnlyList<RuntimeRule> rules, int safetyPrefix) => rules.Skip(safetyPrefix).Count(r => !r.Proxy.StartsWith("AEG-W-", StringComparison.Ordinal) && r.Proxy is not ("REJECT" or "REJECT-DROP" or "PASS" or "AEG-TOOLS"));
    public static RemedyResult ApplyTools(GuardConfig config, string? node)
    {
        using var change = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (change is null) return new(false, "其他操作正在进行，稍后再试");
        using var client = MihomoClient.FromConfig(config);
        return ApplyTools(config, node, client, value => GuardConfigStore.SetToolsNode(config, value));
    }
    internal static RemedyResult ApplyTools(GuardConfig config, string? node, MihomoClient client, Action<string?> save)
    {
        var group = client.TryGetGroup(ClashProvisioner.ToolsGroupName);
        if (group?.Now is null) return new(false, "开发工具路由组不存在，请先更新保护配置");
        var wanted = node ?? Direct;
        try
        {
            if (!client.SelectProxy(ClashProvisioner.ToolsGroupName, wanted) || client.GetGroupNow(ClashProvisioner.ToolsGroupName) != wanted) throw new IOException("选择失败");
            if (!ClashHost.For(config).PersistSelection((ClashProvisioner.ToolsGroupName, wanted))) throw new IOException("无法保存 Verge 选择");
            save(node);
            return new(true, "开发工具路由已更新");
        }
        catch (Exception ex) { try { client.SelectProxy(ClashProvisioner.ToolsGroupName, group.Now); } catch { } return new(false, "切换失败：" + ex.Message); }
    }
    public static bool SelectAll(IReadOnlyDictionary<string, GroupSnapshot> groups, string mode, string? node, Func<string, string, bool> select, Func<string, string?> read)
    {
        if (mode is not ("subscription" or "direct" or "node") || (mode == "node" && string.IsNullOrWhiteSpace(node)) || !groups.ContainsKey(ClashProvisioner.GeneralGroupName) || groups.Values.Any(g => g.Now is null)) return false;
        var previous = groups.ToDictionary(p => p.Key, p => p.Value.Now);
        var targets = new List<(string Group, string Target)>();
        if (mode != "subscription") targets.Add((ClashProvisioner.GeneralGroupName, mode == "node" ? node! : Direct));
        foreach (var entry in groups.Where(p => p.Key.StartsWith("AEG-W-", StringComparison.Ordinal)))
        {
            if (entry.Value.Members.Count == 0) return false;
            targets.Add((entry.Key, mode == "subscription" ? entry.Value.Members[0] : ClashProvisioner.GeneralGroupName));
        }
        foreach (var (group, target) in targets)
        {
            try { if (select(group, target) && read(group) == target) continue; } catch { }
            foreach (var old in previous.Where(p => p.Value is not null)) { try { select(old.Key, old.Value!); } catch { } }
            return false;
        }
        return true;
    }

    private static Dictionary<string, GroupSnapshot> Groups(MihomoClient client)
    {
        using var doc = client.GetJson("/proxies");
        var proxies = doc.RootElement.GetProperty("proxies"); var result = new Dictionary<string, GroupSnapshot>();
        foreach (var p in proxies.EnumerateObject()) if ((p.Name == ClashProvisioner.GeneralGroupName || p.Name.StartsWith("AEG-W-", StringComparison.Ordinal)) && p.Value.TryGetProperty("all", out _))
        {
            var members = p.Value.TryGetProperty("all", out var all) && all.ValueKind == System.Text.Json.JsonValueKind.Array ? all.EnumerateArray().Select(e => e.GetString() ?? "").ToArray() : Array.Empty<string>();
            var now = p.Value.TryGetProperty("now", out var n) ? n.GetString() : null;
            result[p.Name] = new GroupSnapshot(members, now);
        }
        return result;
    }

    /// <summary>
    /// The group first, the system proxy last, in both directions: apps never land on the old
    /// route, and the proxy step may restart Clash (proxy guard on), which ends this client but
    /// finds the choice already stored. Old connections are listed before the switch and closed
    /// after it, so they cannot linger on the previous route and new ones are left alone.
    /// </summary>
    public static RemedyResult Apply(GuardConfig config, string mode, string? node, AuditLog audit)
    {
        if (config.Clash.Mode == "builtin") return new(false, "自带内核不管理其他应用或系统代理");
        using var change = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (change is null) return new RemedyResult(false, "其他操作正在进行，稍后再试");

        using var client = MihomoClient.FromConfig(config);
        if (client.TryGetVersion() is null) return new RemedyResult(false, "控制器无响应（先启动 Clash）");

        var group = ClashProvisioner.GeneralGroupName;
        if (client.TryGetGroup(group) is null)
            return new RemedyResult(false, "Clash 配置还是旧版，先\"一键修复\"或\"重新写入 Clash 配置\"");

        // Coming from a manual global mode: the group is ignored outside rule mode.
        if (!string.Equals(client.GetMode(), "rule", StringComparison.OrdinalIgnoreCase))
        {
            if (!ModePolicy.Change(config, client, audit, "GeneralRoute")) return new RemedyResult(false, "切回规则模式失败");
        }

        var port = client.GetGeneralProxyPort();
        if (mode != "direct" && port <= 0) return new RemedyResult(false, "Clash 没有开放普通代理端口");

        var old = client.ConnectionsThrough(group);
        var groups = Groups(client);
        if (!SelectAll(groups, mode, node, client.SelectProxy, client.GetGroupNow)) return new RemedyResult(false, "部分切换失败，已尝试回滚");
        var profiles = string.IsNullOrWhiteSpace(config.Clash.VergeDir) ? null : Path.Combine(config.Clash.VergeDir, "profiles.yaml");
        var yaml = SystemProxy.VergeYamlPath(config);
        byte[]? savedProfiles = null, savedYaml = null, savedConfig = null;
        var registry = new Dictionary<string, (object? Value, Microsoft.Win32.RegistryValueKind Kind)>();
        try
        {
            if (profiles is not null && File.Exists(profiles)) savedProfiles = File.ReadAllBytes(profiles);
            if (yaml is not null && File.Exists(yaml)) savedYaml = File.ReadAllBytes(yaml);
            if (File.Exists(config.Path)) savedConfig = File.ReadAllBytes(config.Path);
            using (var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
                foreach (var name in new[] { "ProxyEnable", "ProxyServer", "ProxyOverride" }) registry[name] = key?.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase) == true ? (key.GetValue(name), key.GetValueKind(name)) : (null, Microsoft.Win32.RegistryValueKind.None);
            var proxy = SystemProxy.SetQuick(config, mode != "direct", port, allowRestart: false);
            if (!proxy.Ok) throw new InvalidOperationException(proxy.Detail);
            var selections = groups.Keys.Select(k => (k, client.GetGroupNow(k)!)).ToArray();
            if (!ClashHost.For(config).PersistSelection(selections)) throw new IOException("无法保存 Verge 选择");
            GuardConfigStore.SetGeneralRoute(config, mode, node);
        }
        catch (Exception ex)
        {
            foreach (var oldGroup in groups.Where(p => p.Value.Now is not null)) try { client.SelectProxy(oldGroup.Key, oldGroup.Value.Now!); } catch { }
            try { if (savedProfiles is not null) File.WriteAllBytes(profiles!, savedProfiles); if (savedYaml is not null) File.WriteAllBytes(yaml!, savedYaml); if (savedConfig is not null) File.WriteAllBytes(config.Path, savedConfig); } catch { }
            try { using var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"); foreach (var (name, item) in registry) { if (item.Value is null) key.DeleteValue(name, false); else key.SetValue(name, item.Value, item.Kind); } SystemProxy.NotifyChanged(); } catch { }
            return new RemedyResult(false, "部分切换失败：" + ex.Message);
        }

        // After a restart these connections are gone and the old client may be too.
        try { foreach (var id in old) client.CloseConnection(id); } catch { }
        audit.Write("general_route", new { proxied = mode != "direct", ok = true, closed = old.Count });

        return new RemedyResult(true, mode == "subscription" ? "其他应用已按订阅规则路由" : node is null
            ? "其他应用已改回直连，Claude 节点不变"
            : "其他应用已走所选节点，Claude 节点不变（只影响遵守系统代理的应用）");
    }

    /// <summary>
    /// After a Clash restart: put the user's choice back, falling back to direct when the node no
    /// longer exists, and make sure the probe channel starts closed. Returns a problem to report,
    /// or null. Does not fail the restart: Claude does not depend on any of this, and a script
    /// from an older build has neither group.
    /// </summary>
    public static string? ReapplyAfterRestart(GuardConfig config, MihomoClient client)
    {
        try
        {
            string? problem = null;
            if (client.TryGetGroup(ClashProvisioner.ProbeGroupName) is not null
                && (!client.SelectProxy(ClashProvisioner.ProbeGroupName, config.Mihomo.RejectName)
                    || client.GetGroupNow(ClashProvisioner.ProbeGroupName) != config.Mihomo.RejectName))
                problem = "探测通道没能切回拒绝";

            if (client.TryGetGroup(ClashProvisioner.ToolsGroupName) is not null)
            {
                var wantedTools = config.Mihomo.ToolsNode ?? Direct;
                if (!client.SelectProxy(ClashProvisioner.ToolsGroupName, wantedTools) || client.GetGroupNow(ClashProvisioner.ToolsGroupName) != wantedTools || !ClashHost.For(config).PersistSelection((ClashProvisioner.ToolsGroupName, wantedTools)))
                    problem = "开发工具路由没能恢复";
            }

            if (config.Clash.Mode == "builtin") return problem;
            var group = ClashProvisioner.GeneralGroupName;
            if (client.TryGetGroup(group) is null) return problem;
            var groups = Groups(client);
            if (!SelectAll(groups, config.Mihomo.GeneralMode, config.Mihomo.GeneralNode, client.SelectProxy, client.GetGroupNow)) return "部分切换失败，已尝试回滚";
            var selections = groups.Keys.Select(k => (k, client.GetGroupNow(k)!)).ToArray();
            if (!ClashHost.For(config).PersistSelection(selections))
                problem ??= "其他应用的选择没能写入 Clash Verge 的设置";
            return problem;
        }
        catch (Exception ex)
        {
            return "恢复其他应用的路由失败: " + ex.GetType().Name;
        }
    }
}
