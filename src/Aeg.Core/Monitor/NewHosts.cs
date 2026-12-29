using System.Globalization;
using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;

namespace Aeg.Core.Monitor;

/// <summary>B8 精确主机改道策略的规范化、冲突判定与前缀规则生成。</summary>
public static class HostRoutePolicy
{
    public const string ActionClaude = "claude";
    public const string ActionTools = "tools";
    public const string ActionReject = "reject";

    private static readonly IdnMapping Idn = new();
    private static readonly string[] DefaultProbeHosts = { "ipinfo.io", "api.ip.sb", "ifconfig.me" };

    /// <summary>验证并规范化精确 DNS 主机名（小写、去尾点、IDN 转 ASCII，拒绝 IP、通配与控制字符）。</summary>
    public static bool NormalizeHost(string? raw, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var s = raw.Trim();
        if (s.Length == 0 || s.Equals("(ip only)", StringComparison.OrdinalIgnoreCase)) return false;

        foreach (var ch in s)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch)) return false;
            if (ch is '/' or '\\' or '?' or '#' or '*' or ',' or '(' or ')' or ';' or ':' or '@' or '\'' or '"' or '[' or ']')
                return false;
        }

        if (s.EndsWith('.')) s = s[..^1];
        if (s.Length == 0) return false;
        if (IPAddress.TryParse(s, out _)) return false;

        string ascii;
        try { ascii = Idn.GetAscii(s).ToLowerInvariant(); }
        catch { return false; }

        if (ascii.EndsWith('.')) ascii = ascii[..^1];
        if (ascii.Length is < 1 or > 253 || IPAddress.TryParse(ascii, out _)) return false;

        var labels = ascii.Split('.');
        if (labels.Length < 2) return false;
        foreach (var label in labels)
        {
            if (label.Length is < 1 or > 63) return false;
            if (label[0] == '-' || label[^1] == '-') return false;
            foreach (var c in label)
                if (c is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '-'))
                    return false;
        }

        // 末级标签不能全为数字，避免与伪造 IP 混淆
        if (labels[^1].All(char.IsDigit)) return false;
        normalized = ascii;
        return true;
    }

    /// <summary>
    /// "走开发工具线路" for a new host is cancelled (user decision 2026-11-17): isolation only cuts Claude's
    /// line, so a host moved to the tools line kept flowing while Claude was cut off, and a host that is
    /// really Claude's would show Claude a second IP. Stored "tools" entries count as the default. Only the
    /// old B8 tests switch this on, to keep exercising the shared rule machinery; the product never does.
    /// </summary>
    internal static bool ToolsRoutingEnabled { get; set; }

    public static bool IsValidAction(string? action)
        => action is ActionClaude or ActionReject || action == ActionTools && ToolsRoutingEnabled;

    public static string NormalizeAction(string? action)
        => action?.Trim().ToLowerInvariant() switch
        {
            ActionTools => ActionTools,
            ActionReject => ActionReject,
            _ => ActionClaude
        };

    /// <summary>收集出口探测与 GEOIP 查询所用目标主机，防止被改道破坏 PF-11/RT-06。</summary>
    public static IReadOnlyList<string> ProbeHosts(GuardConfig config)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var host in DefaultProbeHosts)
            if (NormalizeHost(host, out var h)) set.Add(h);
        foreach (var endpoint in config.Egress.ProbeEndpoints)
        {
            if (Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) && NormalizeHost(uri.Host, out var h))
                set.Add(h);
            else if (NormalizeHost(endpoint, out var raw))
                set.Add(raw);
        }
        return set.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    /// <summary>验证、KYC 核验、反欺诈、客服或核心特性风控域名：仅允许保持在 7901 保护出口，禁止手动改为拒绝，绝不加入全局 NRPT/拒绝清单。</summary>
    public static readonly string[] ProtectedAuxiliaryDomains =
    [
        "challenges.cloudflare.com",
        "hcaptcha.com",
        "withpersona.com",
        "yoti.com",
        "siftscience.com",
        "statsigapi.net",
        "statsig.com",
        "featuregates.org",
        "stripe.com",
        "stripe.network",
        "intercom.io",
        "intercomcdn.com",
        "intercomassets.com",
        "intercom-messenger.com"
    ];

    public static bool IsProtectedAuxiliaryHost(string host)
        => NormalizeHost(host, out var h) && TrafficWatch.MatchesDomain(h, ProtectedAuxiliaryDomains);

    public static bool IsKnownBlockedHost(string host, GuardConfig config)
        => NormalizeHost(host, out var h) && TrafficWatch.MatchesDomain(h, config.Dns.BlockedDomains());

    public static bool IsProbeHost(string host, GuardConfig config)
        => NormalizeHost(host, out var h) && ProbeHosts(config).Contains(h, StringComparer.OrdinalIgnoreCase);

    public static bool CanOverride(GuardConfig config, string? rawHost, out string normalizedHost, out string reason)
    {
        if (!NormalizeHost(rawHost, out normalizedHost))
        {
            reason = "无合法域名，固定走 Claude 出口，不可改道";
            return false;
        }
        if (IsKnownBlockedHost(normalizedHost, config))
        {
            reason = "已知 Claude / 拒绝清单域名，固定走 Claude 保护出口";
            return false;
        }
        if (IsProbeHost(normalizedHost, config))
        {
            reason = "出口探测目标主机，固定走 Claude 保护出口";
            return false;
        }
        if (IsProtectedAuxiliaryHost(normalizedHost))
        {
            reason = "验证、支付或核心特性风控域名，拒绝会导致过盾失败或风控异常，固定走 Claude 保护出口";
            return false;
        }
        reason = "";
        return true;
    }

    /// <summary>返回当前真正生效的非默认改道规则（已剔除已知清单、探测主机和无效项，按主机名排序）。</summary>
    public static IReadOnlyList<HostRouteRule> EffectiveOverrides(GuardConfig config)
    {
        var map = new Dictionary<string, HostRouteRule>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in config.Traffic.HostRoutes)
        {
            if (!CanOverride(config, rule.Host, out var host, out _)) continue;
            var action = NormalizeAction(rule.Action);
            // "tools" is held back (W33): every isolation / switch gate only flips AEG-PROTECTED to REJECT, so a
            // host routed to AEG-TOOLS would keep working while Claude is supposed to be cut off. Until the gates
            // also cover it, a stored "tools" entry behaves like the default.
            if (action == ActionClaude || action == ActionTools && !ToolsRoutingEnabled)
            {
                map.Remove(host);
                continue;
            }
            map[host] = new HostRouteRule
            {
                Host = host,
                Action = action,
                UpdatedAt = rule.UpdatedAt
            };
        }
        return map.Values.OrderBy(r => r.Host, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>仅当存在生效的非默认 7901 改道策略时启用 B8 规则前缀结构。</summary>
    public static bool IsB8Active(GuardConfig config) => EffectiveOverrides(config).Count > 0;

    public static HostRouteRule? FindRawRule(GuardConfig config, string normalizedHost)
        => config.Traffic.HostRoutes.LastOrDefault(r => NormalizeHost(r.Host, out var h) && h.Equals(normalizedHost, StringComparison.OrdinalIgnoreCase));

    /// <summary>计算指定主机的最终有效策略及是否被已知清单/探测主机覆盖。</summary>
    public static string ResolveEffectiveAction(GuardConfig config, string? rawHost, out bool overriddenByKnownList, out HostRouteRule? rawRule)
    {
        overriddenByKnownList = false;
        rawRule = null;
        if (!NormalizeHost(rawHost, out var host)) return ActionClaude;
        rawRule = FindRawRule(config, host);
        var rawAction = rawRule is null ? ActionClaude : NormalizeAction(rawRule.Action);
        if (rawAction == ActionTools && !ToolsRoutingEnabled) rawAction = ActionClaude;
        if (IsKnownBlockedHost(host, config) || IsProbeHost(host, config) || IsProtectedAuxiliaryHost(host))
        {
            overriddenByKnownList = rawAction != ActionClaude;
            return ActionClaude;
        }
        return rawAction;
    }

    public static string TargetGroupForAction(GuardConfig config, string action) => action switch
    {
        ActionTools => ClashProvisioner.ToolsGroupName,
        ActionReject => config.Mihomo.RejectName,
        _ => ClashProvisioner.ProtectedGroupName
    };

    /// <summary>按 §3.8.10 约定生成 B8 7901 规则前缀：已知清单保护 -> 精确主机改道 -> 7901 IN-NAME 兜底。</summary>
    public static IReadOnlyList<string> ExpectedProtectedPrefixStrings(GuardConfig config)
    {
        if (!IsB8Active(config)) return Array.Empty<string>();
        var listener = config.Mihomo.ProtectedListener.Name;
        var protectedGroup = ClashProvisioner.ProtectedGroupName;
        var rules = new List<string>();
        foreach (var domain in config.Dns.BlockedDomains())
            rules.Add($"AND,((IN-NAME,{listener}),(DOMAIN-SUFFIX,{domain})),{protectedGroup}");
        foreach (var rule in EffectiveOverrides(config))
            rules.Add($"AND,((IN-NAME,{listener}),(DOMAIN,{rule.Host})),{TargetGroupForAction(config, rule.Action)}");
        rules.Add($"IN-NAME,{listener},{protectedGroup}");
        return rules;
    }

    public static IReadOnlyList<RuntimeRule> ExpectedProtectedPrefixRules(GuardConfig config)
    {
        if (!IsB8Active(config)) return Array.Empty<RuntimeRule>();
        var listener = config.Mihomo.ProtectedListener.Name;
        var protectedGroup = ClashProvisioner.ProtectedGroupName;
        var rules = new List<RuntimeRule>();
        foreach (var domain in config.Dns.BlockedDomains())
            rules.Add(new RuntimeRule("AND", $"((IN-NAME,{listener}),(DOMAIN-SUFFIX,{domain}))", protectedGroup));
        foreach (var rule in EffectiveOverrides(config))
            rules.Add(new RuntimeRule("AND", $"((IN-NAME,{listener}),(DOMAIN,{rule.Host}))", TargetGroupForAction(config, rule.Action)));
        rules.Add(new RuntimeRule("InName", listener, protectedGroup));
        return rules;
    }

    public static string NormalizeRuleType(string? type)
        => (type ?? "").Replace("-", "", StringComparison.Ordinal).ToUpperInvariant() switch
        {
            "INBOUNDNAME" => "INNAME",
            // Mihomo /rules 对 IP-CIDR 与 IP-CIDR6 统一上报 type="IPCIDR"
            "IPCIDR6" => "IPCIDR",
            var t => t
        };

    private static readonly Regex AndClauseTypeRegex = new(@"(?<=\()([A-Za-z0-9-]+),(?=[^()]*\))", RegexOptions.Compiled);

    public static string NormalizeAndPayload(string? payload)
    {
        // 真实 Mihomo /rules 对 AND 负载使用 "((InName,...) && (DomainSuffix,...))"，而配置写法为 "((IN-NAME,...),(DOMAIN-SUFFIX,...))"
        var compact = string.Concat((payload ?? "").Where(c => !char.IsWhiteSpace(c)))
            .Replace("),(", ")&&(", StringComparison.Ordinal);
        return AndClauseTypeRegex.Replace(compact, m => NormalizeRuleType(m.Groups[1].Value) + ",");
    }

    public static bool RuleEquals(RuntimeRule actual, RuntimeRule expected)
    {
        var type = NormalizeRuleType(actual.Type);
        if (type != NormalizeRuleType(expected.Type)) return false;
        if (!actual.Proxy.Equals(expected.Proxy, StringComparison.OrdinalIgnoreCase)) return false;
        if (type == "AND")
            return NormalizeAndPayload(actual.Payload).Equals(NormalizeAndPayload(expected.Payload), StringComparison.OrdinalIgnoreCase);
        return actual.Payload.Trim().Equals(expected.Payload.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>校验并跳过位于开头的 B8 7901 受管前缀，不允许任意其他放行规则混入。</summary>
    public static bool PrefixMatches(GuardConfig config, IReadOnlyList<RuntimeRule> rules, int offset, out int nextIndex)
    {
        var prefix = ExpectedProtectedPrefixRules(config);
        nextIndex = offset;
        if (prefix.Count == 0) return true;
        if (offset < 0 || offset + prefix.Count > rules.Count) return false;
        for (var i = 0; i < prefix.Count; i++)
        {
            if (!RuleEquals(rules[offset + i], prefix[i]))
                return false;
        }
        nextIndex = offset + prefix.Count;
        return true;
    }

    /// <summary>供 PF-25 / RT-16 使用：若启用 B8 则严格校验并剥离 B8 7901 前缀，否则原样返回。</summary>
    public static bool TryStripVerifiedB8Prefix(GuardConfig config, IReadOnlyList<RuntimeRule> rules, out IReadOnlyList<RuntimeRule> stripped, out string? error)
    {
        error = null;
        if (!IsB8Active(config))
        {
            stripped = rules;
            return true;
        }
        if (!PrefixMatches(config, rules, 0, out var next))
        {
            stripped = rules;
            error = "7901 受管前缀规则缺失、顺序被改动或与当前 B8 策略不一致，需要重新写入 Clash 配置";
            return false;
        }
        stripped = rules.Skip(next).ToList();
        return true;
    }

    /// <summary>检查 7901 主机是否属于允许的精确改道/已知清单，并给出预期出口链路（供 RT-03 与 TrafficWatch 使用）。</summary>
    public static string ExpectedActionFor7901Host(GuardConfig config, string? rawHost)
        => ResolveEffectiveAction(config, rawHost, out _, out _);
}

public sealed record NewHostEntry(
    [property: JsonPropertyName("host")] string Host,
    [property: JsonPropertyName("inbound")] string Inbound,
    [property: JsonPropertyName("firstSeen")] DateTimeOffset FirstSeen,
    [property: JsonPropertyName("lastSeen")] DateTimeOffset LastSeen,
    [property: JsonPropertyName("snapshotCount")] int SnapshotCount,
    [property: JsonPropertyName("evidence")] string Evidence,
    [property: JsonPropertyName("users")] string[] Users,
    [property: JsonPropertyName("owner")] string Owner,
    [property: JsonPropertyName("scope")] string Scope);

public sealed record NewHostFile(
    [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
    [property: JsonPropertyName("scope")] string Scope,
    [property: JsonPropertyName("noDomainCount")] int NoDomainCount,
    [property: JsonPropertyName("entries")] List<NewHostEntry> Entries);

public sealed record NewHostsSnapshot(string Scope, int NoDomainCount, IReadOnlyList<NewHostEntry> Entries, string? LastSaveError);

/// <summary>
/// %LOCALAPPDATA%\AiEgressGuard\traffic\new-hosts.json 的内存与持久化表格。
/// 与 claude-hosts.json 分开存储：仅保留严格规范化后的精确主机名，不经 SafeHost 合并。
/// </summary>
public sealed class NewHostsTable
{
    public const int CurrentSchemaVersion = 1;
    public const int MaxEntries = 5000;

    private readonly string _scope;
    private readonly Dictionary<string, NewHostEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _snapshotIds = new(StringComparer.Ordinal);
    private int _noDomainCount;

    public NewHostsTable(string scope) => _scope = scope;

    public string Scope => _scope;
    public int NoDomainCount => _noDomainCount;
    public IReadOnlyList<NewHostEntry> Entries => _entries.Values.OrderByDescending(x => x.LastSeen).ToList();

    public static string ComputeScope(string? configPath)
    {
        var full = string.IsNullOrWhiteSpace(configPath) ? "" : Path.GetFullPath(configPath).ToLowerInvariant();
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(full));
        return Convert.ToHexString(bytes).ToLowerInvariant()[..16];
    }

    public static string CleanProcessFileName(string? processPathOrName)
    {
        if (string.IsNullOrWhiteSpace(processPathOrName)) return "未知";
        var name = Path.GetFileName(processPathOrName.Replace('\\', '/').Trim());
        return string.IsNullOrWhiteSpace(name) ? "未知" : name;
    }

    public bool RecordSnapshot(string id, string? rawHost, string inbound, DateTimeOffset now, string? processFileName, string owner)
    {
        if (string.IsNullOrWhiteSpace(id) || !_snapshotIds.Add(id)) return false;
        if (!HostRoutePolicy.NormalizeHost(rawHost, out var host))
        {
            _noDomainCount++;
            return true;
        }
        var user = CleanProcessFileName(processFileName);
        var cleanOwner = string.IsNullOrWhiteSpace(owner) ? "unknown" : owner;
        if (_entries.TryGetValue(host, out var old))
        {
            var users = (old.Users ?? Array.Empty<string>())
                .Append(user)
                .Where(u => !string.IsNullOrWhiteSpace(u))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            _entries[host] = old with
            {
                Inbound = inbound,
                LastSeen = now > old.LastSeen ? now : old.LastSeen,
                SnapshotCount = old.SnapshotCount + 1,
                Evidence = "snapshot",
                Users = users,
                Owner = MergeOwner(old.Owner, cleanOwner)
            };
        }
        else
        {
            EvictIfFull();
            _entries[host] = new NewHostEntry(host, inbound, now, now, 1, "snapshot", new[] { user }, cleanOwner, _scope);
        }
        return true;
    }

    public void RecordVerifiedLog(string? rawHost, string inbound, DateTimeOffset now, string? processFileName, string owner)
    {
        if (!HostRoutePolicy.NormalizeHost(rawHost, out var host))
        {
            _noDomainCount++;
            return;
        }
        var user = CleanProcessFileName(processFileName);
        var cleanOwner = string.IsNullOrWhiteSpace(owner) ? "unknown" : owner;
        if (_entries.TryGetValue(host, out var old))
        {
            var users = (old.Users ?? Array.Empty<string>())
                .Append(user)
                .Where(u => !string.IsNullOrWhiteSpace(u))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            _entries[host] = old with
            {
                Inbound = inbound,
                LastSeen = now > old.LastSeen ? now : old.LastSeen,
                // 若此前已有快照精确证据则保留 snapshot；仅无快照时标为 log
                Evidence = old.SnapshotCount > 0 ? "snapshot" : "log",
                Users = users,
                Owner = MergeOwner(old.Owner, cleanOwner)
            };
        }
        else
        {
            EvictIfFull();
            _entries[host] = new NewHostEntry(host, inbound, now, now, 0, "log", new[] { user }, cleanOwner, _scope);
        }
    }

    public void TrimIds(IReadOnlyCollection<string> current)
    {
        if (_snapshotIds.Count > 20000) _snapshotIds.IntersectWith(current);
    }

    public NewHostFile Export() => new(CurrentSchemaVersion, _scope, _noDomainCount, Entries.ToList());

    public void Load(NewHostFile? file)
    {
        if (file is null || file.SchemaVersion != CurrentSchemaVersion) return;
        if (!string.Equals(file.Scope, _scope, StringComparison.OrdinalIgnoreCase)) return;
        _noDomainCount = Math.Max(0, file.NoDomainCount);
        foreach (var item in (file.Entries ?? []).OrderByDescending(x => x.LastSeen).Take(MaxEntries))
        {
            if (!HostRoutePolicy.NormalizeHost(item.Host, out var host)) continue;
            var users = (item.Users ?? Array.Empty<string>())
                .Select(CleanProcessFileName)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            _entries[host] = item with
            {
                Host = host,
                Scope = _scope,
                Owner = string.IsNullOrWhiteSpace(item.Owner) ? "unknown" : item.Owner,
                Evidence = item.SnapshotCount > 0 ? "snapshot" : (item.Evidence == "log" ? "log" : "snapshot"),
                Users = users
            };
        }
    }

    private void EvictIfFull()
    {
        if (_entries.Count >= MaxEntries)
            _entries.Remove(_entries.MinBy(x => x.Value.LastSeen).Key);
    }

    private static string MergeOwner(string oldOwner, string newOwner)
    {
        if (oldOwner.Equals("claude", StringComparison.OrdinalIgnoreCase) || newOwner.Equals("claude", StringComparison.OrdinalIgnoreCase))
            return "claude";
        if (oldOwner.Equals("other", StringComparison.OrdinalIgnoreCase) || newOwner.Equals("other", StringComparison.OrdinalIgnoreCase))
            return "other";
        if (oldOwner.Equals("guard", StringComparison.OrdinalIgnoreCase) || newOwner.Equals("guard", StringComparison.OrdinalIgnoreCase))
            return "guard";
        return "unknown";
    }
}

public static class NewHostsStore
{
    public static string DefaultPath => Path.Combine(AuditLog.UserDataDir(), "traffic", "new-hosts.json");

    public static void LoadInto(NewHostsTable table, string? path = null)
    {
        var target = path ?? DefaultPath;
        if (!File.Exists(target)) return;
        var json = File.ReadAllText(target);
        var file = JsonSerializer.Deserialize<NewHostFile>(json, GuardConfig.JsonOptions);
        table.Load(file);
    }

    public static (bool Ok, string? Error) TrySave(NewHostsTable table, string? path = null)
    {
        var target = path ?? DefaultPath;
        try
        {
            var dir = Path.GetDirectoryName(target)!;
            Directory.CreateDirectory(dir);
            TryRestrictToCurrentUser(dir);
            var tmp = target + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(table.Export(), GuardConfig.JsonOptions), new UTF8Encoding(false));
            TryRestrictToCurrentUser(tmp);
            File.Move(tmp, target, overwrite: true);
            TryRestrictToCurrentUser(target);
            return (true, null);
        }
        catch (Exception ex)
        {
            return (false, "统计写入失败：" + ex.Message);
        }
    }

    private static void TryRestrictToCurrentUser(string path)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var sid = WindowsIdentity.GetCurrent().User;
            if (sid is null) return;
            var rule = new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow);
            if (Directory.Exists(path))
            {
                var ds = new DirectorySecurity();
                ds.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                ds.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                new DirectoryInfo(path).SetAccessControl(ds);
            }
            else if (File.Exists(path))
            {
                var fs = new FileSecurity();
                fs.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                fs.AddAccessRule(rule);
                new FileInfo(path).SetAccessControl(fs);
            }
        }
        catch { }
    }
}
