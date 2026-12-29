using System.Security.Cryptography;
using System.Text;
using Aeg.Core.Apps;
using Aeg.Core.Win;

namespace Aeg.Core.Policy;

public sealed class FirewallRuleSpec
{
    public string Name { get; set; } = "";
    public string Direction { get; set; } = "Outbound";
    public string Action { get; set; } = "Block";
    public string Program { get; set; } = "";
    public List<string> Remote { get; set; } = new();
    public string Profiles { get; set; } = "Any";
    public string Description { get; set; } = "";
}

public sealed record PolicyResult(bool Ok, string Detail, IReadOnlyList<string> Evidence);

/// <summary>
/// Owns the AiEgressGuard firewall rule group.
/// Design point: Windows Firewall evaluates Block before Allow, so "block everything then allow
/// loopback" is impossible. The armed rules therefore block every non-loopback remote address
/// and leave loopback untouched. Windows does not filter loopback with the quarantine rule
/// (measured 2026-11-07); the proxy selector and process termination provide containment.
/// </summary>
public static class FirewallPolicy
{
    public const string GroupName = "AiEgressGuard";

    // IPv4: everything except 127.0.0.0/8. IPv6: everything except ::1 (including ::ffff:0:0/96,
    // which is how IPv4-mapped addresses appear to the IPv6 stack).
    public static readonly string[] BlockedV4 =
    {
        "0.0.0.0-126.255.255.255",
        "128.0.0.0-255.255.255.255"
    };

    public static readonly string[] BlockedV6 =
    {
        "::",
        "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
    };

    /// <summary>
    /// Anthropic's own address ranges (same as DnsSection.BlockedCidrs' defaults). The per-app rules only
    /// cover Claude's programs; the system resolver refuses Claude's names for everyone, but a program that
    /// connects to a hard-coded Anthropic IP would still get out directly. This one rule blocks that for
    /// every program (2026-11-17, user decision). The proxy core is unaffected: it connects to the proxy
    /// node, never to Anthropic itself. Verified via ARIN RDAP (AP-2440) and BGP AS399358; excludes shared
    /// cloud blocks such as 34.8.0.0/16 (GOOGL-2).
    /// </summary>
    public static readonly string[] AnthropicRanges =
    {
        "160.79.104.0/21",
        "153.61.208.0/20",
        "153.61.224.0/22",
        "2607:6bc0::/48",
        "2607:6bc0:11::/48"
    };
    public const string AnthropicRuleName = "AEG-ANTHROPIC";
    public const string AnyProgram = "Any";
    public static bool IsAnyProgram(string? program) => string.IsNullOrWhiteSpace(program) || program.Equals(AnyProgram, StringComparison.OrdinalIgnoreCase) || program == "*";

    public static FirewallRuleSpec AnthropicRule() => new()
    {
        Name = AnthropicRuleName,
        Program = AnyProgram,
        Remote = AnthropicRanges.ToList(),
        Description = "Block direct connections from every program to Anthropic address ranges"
    };

    public static bool HasAnthropicRule(IEnumerable<CoverageRule> rules) => rules.Any(r =>
        r.Grouping.Equals(GroupName, StringComparison.OrdinalIgnoreCase) && r.Profiles == int.MaxValue
        && r.Name.Equals(AnthropicRuleName, StringComparison.OrdinalIgnoreCase) && IsAnyProgram(r.Program)
        && r.Direction.Equals("Outbound", StringComparison.OrdinalIgnoreCase)
        && r.Action.Equals("Block", StringComparison.OrdinalIgnoreCase) && r.Enabled
        && r.Remote.Select(NormalizeRemote).ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(AnthropicRanges.Select(NormalizeRemote)));

    public static List<FirewallRuleSpec> BuildArmed(IEnumerable<ResolvedApp> apps)
    {
        // Always part of every armed / quarantine set: Apply removes whatever the set leaves out.
        var rules = new List<FirewallRuleSpec> { AnthropicRule() };
        foreach (var exe in apps.Where(a => a.Found).SelectMany(a => a.Executables))
        {
            var tag = StableTag(exe);
            rules.Add(new FirewallRuleSpec
            {
                Name = $"AEG-B4-{tag}",
                Program = exe,
                Remote = BlockedV4.ToList(),
                Description = "Block non-loopback IPv4 egress for protected app"
            });
            rules.Add(new FirewallRuleSpec
            {
                Name = $"AEG-B6-{tag}",
                Program = exe,
                Remote = BlockedV6.ToList(),
                Description = "Block non-loopback IPv6 egress for protected app"
            });
        }
        return rules;
    }

    /// <summary>
    /// Quarantine is the armed rule set PLUS a rule targeting all addresses. It must be a
    /// superset: replacing the armed rules with only the quarantine rules would silently drop the
    /// IPv4/IPv6 block, and RT-05 would then report a missing block while the app is nominally
    /// isolated.
    /// </summary>
    public static List<FirewallRuleSpec> BuildQuarantine(IEnumerable<ResolvedApp> apps)
    {
        var appList = apps.ToList();
        var rules = BuildArmed(appList);
        foreach (var exe in appList.Where(a => a.Found).SelectMany(a => a.Executables))
        {
            rules.Add(new FirewallRuleSpec
            {
                Name = $"AEG-Q-{StableTag(exe)}",
                Program = exe,
                Remote = new List<string> { "Any" },
                Description = "Quarantine: block all remote addresses"
            });
        }
        return rules;
    }

    /// <summary>Armed-only rule set, used when leaving quarantine.</summary>
    public static List<FirewallRuleSpec> BuildArmedOnly(IEnumerable<ResolvedApp> apps) => BuildArmed(apps);

    /// <summary>Rule names must not contain a user path, so the executable is identified by a stable hash.</summary>
    public static string StableTag(string program)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(program.ToLowerInvariant()));
        return Convert.ToHexString(hash)[..8].ToLowerInvariant();
    }

    public sealed record CoverageRule(string Name, string Program, string Direction, string Action, bool Enabled, IReadOnlyList<string> Remote, string Grouping = GroupName, int Profiles = int.MaxValue, string InstanceName = "");

    public static string NormalizeRemote(string address)
    {
        var value = address.Trim();
        if (value.Equals("Any", StringComparison.OrdinalIgnoreCase) || value == "*") return "*";
        string Endpoint(string text) => System.Net.IPAddress.TryParse(text.Trim(), out var ip) ? ip.ToString() : text.Trim();
        var parts = value.Split('-');
        if (parts.Length == 2)
        {
            var first = Endpoint(parts[0]);
            var last = Endpoint(parts[1]);
            return first.Equals(last, StringComparison.OrdinalIgnoreCase) ? first : first + "-" + last;
        }
        var subnet = value.Split('/');
        if (subnet.Length == 2 && System.Net.IPAddress.TryParse(subnet[0], out var addressIp))
        {
            var bytes = addressIp.GetAddressBytes();
            byte[] mask;
            if (int.TryParse(subnet[1], out var prefix) && prefix >= 0 && prefix <= bytes.Length * 8)
                mask = Enumerable.Range(0, bytes.Length).Select(i => (byte)(255 << (8 - Math.Clamp(prefix - i * 8, 0, 8)))).ToArray();
            else if (System.Net.IPAddress.TryParse(subnet[1], out var maskIp) && maskIp.GetAddressBytes().Length == bytes.Length)
                mask = maskIp.GetAddressBytes();
            else return value;
            var first = new System.Net.IPAddress(bytes.Select((v, i) => (byte)(v & mask[i])).ToArray()).ToString();
            var last = new System.Net.IPAddress(bytes.Select((v, i) => (byte)(v | ~mask[i])).ToArray()).ToString();
            return first == last ? first : first + "-" + last;
        }
        return Endpoint(value);
    }

    public static IReadOnlyList<string> CoverageProblems(string exe, IEnumerable<CoverageRule> rules)
    {
        var all = rules.ToList();
        var problems = new List<string>();
        foreach (var (prefix, remote) in new[] { ("AEG-B4-", BlockedV4), ("AEG-B6-", BlockedV6) })
        {
            var name = prefix + StableTag(exe);
            if (!all.Any(r => r.Grouping.Equals(GroupName, StringComparison.OrdinalIgnoreCase) && r.Profiles == int.MaxValue && r.Name.Equals(name, StringComparison.OrdinalIgnoreCase)
                && r.Program.Equals(exe, StringComparison.OrdinalIgnoreCase)
                && r.Direction.Equals("Outbound", StringComparison.OrdinalIgnoreCase)
                && r.Action.Equals("Block", StringComparison.OrdinalIgnoreCase) && r.Enabled
                && r.Remote.Select(NormalizeRemote).ToHashSet(StringComparer.OrdinalIgnoreCase)
                    .SetEquals(remote.Select(NormalizeRemote)))) problems.Add(name);
        }
        return problems;
    }

    /// <summary>
    /// Sanity check on a program a block rule is about to be written for (W43 A5). The paths come
    /// from a config file and from folders any program of the user can write to, and the rules are
    /// written with administrator rights: a made-up entry must not be able to cut a Windows
    /// component off the network. Returns null when acceptable, otherwise a short reason.
    /// </summary>
    public static string? ProgramProblem(string? program, string? systemRoot = null)
    {
        if (IsAnyProgram(program)) return null;
        string full;
        try
        {
            if (!Path.IsPathFullyQualified(program!)) return "不是完整路径";
            full = Path.GetFullPath(program!);
        }
        catch { return "路径写法不对"; }
        if (!Path.GetExtension(full).Equals(".exe", StringComparison.OrdinalIgnoreCase)) return "不是 .exe 程序";
        if (!File.Exists(full)) return "文件不存在";
        var root = systemRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        // Also where the file really is: Windows identifies the program behind a rule by its real
        // location, so a link in a user folder pointing into Windows would hit the real file.
        if (IsUnder(full, root) || (ReparseGuard.ResolveFinalPath(full) is { } real && IsUnder(real, root)))
            return "是 Windows 自带的程序";
        return null;
    }

    private static bool IsUnder(string path, string root)
    {
        if (string.IsNullOrWhiteSpace(root)) return false;
        var prefix = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
        return path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Every program in <paramref name="rules"/> that fails <see cref="ProgramProblem"/>, as "path（reason）".</summary>
    public static IReadOnlyList<string> ProgramProblems(IEnumerable<FirewallRuleSpec> rules, string? systemRoot = null)
        => rules.Select(r => r.Program).Where(p => !IsAnyProgram(p)).Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(p => (Path: p, Problem: ProgramProblem(p, systemRoot))).Where(x => x.Problem is not null)
            .Select(x => $"{x.Path}（{x.Problem}）").ToList();

    public static PolicyResult Apply(IReadOnlyList<FirewallRuleSpec> rules)
    {
        // First, and whatever the caller: nothing is written for a set that names a bad program.
        if (ProgramProblems(rules) is { Count: > 0 } problems)
            return new(false, "要保护的程序不合适，没有写入任何规则：" + string.Join("；", problems), []);
        using var change = ChangeLock.TryEnterRaw(ChangeLock.GuiWaitMs);
        if (change is null) return new(false, "其他操作正在进行", []);
        if (!AdminCheck.IsElevated()) return new(false, "需要管理员权限才能写入防火墙规则", []);
        if (rules.Count == 0) return new(false, "没有可写入的防火墙规则", []);
        return Backend.Execute(b => b.Apply(rules));
    }

    public static PolicyResult Remove()
    {
        using var change = ChangeLock.TryEnterRaw(ChangeLock.GuiWaitMs);
        if (change is null) return new(false, "其他操作正在进行", []);
        if (!AdminCheck.IsElevated()) return new(false, "需要管理员权限", []);
        return Backend.Execute(b => b.Remove());
    }

    private static FirewallBackendFallback Backend => new(new ComFirewallBackend(), new PowerShellFirewallBackend(),
        (operation, reason) => new AuditLog(AuditLog.UserDataDir()).Write("firewall_backend_fallback", new { operation, reason }));

    public static IReadOnlyList<CoverageRule> ReadRules() => Backend.Read();

    public sealed record ActiveStoreView(IReadOnlyList<string> Names, bool HasV4, bool HasV6, bool HasQuarantine);

    public static ActiveStoreView ReadActiveStore()
    {
        try
        {
            var names = Backend.Read().Select(r => r.Name).ToArray();
            return new(names, names.Any(n => n.StartsWith("AEG-B4", StringComparison.OrdinalIgnoreCase)),
                names.Any(n => n.StartsWith("AEG-B6", StringComparison.OrdinalIgnoreCase)),
                names.Any(n => n.StartsWith("AEG-Q", StringComparison.OrdinalIgnoreCase)));
        }
        catch { return new([], false, false, false); }
    }
}
