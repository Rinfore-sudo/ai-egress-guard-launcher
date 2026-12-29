using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Nodes;

namespace Aeg.Core;

public enum CheckStatus
{
    /// <summary>Measured and satisfied.</summary>
    Pass,
    /// <summary>Configuration was read and is correct, but the runtime effect was not exercised.</summary>
    Verified,
    /// <summary>Could not be evaluated; never treat as Pass.</summary>
    Untested,
    /// <summary>Known limitation that this build does not cover.</summary>
    Gap,
    /// <summary>Evaluated and not satisfied.</summary>
    Fail,
    /// <summary>Could not be evaluated because a precondition (permission, service, network) is missing.</summary>
    Unverified
}

public sealed class CheckResult
{
    public required string Id { get; init; }
    public required string Title { get; init; }
    public CheckStatus Status { get; init; }
    public bool Leak { get; init; }
    /// <summary>Short, secret-free explanation. Never contains IPs, node names or secrets.</summary>
    public string Detail { get; init; } = "";
    public IReadOnlyList<string> Evidence { get; init; } = Array.Empty<string>();

    public bool BlocksLaunch => Status is CheckStatus.Fail or CheckStatus.Unverified;
}

public sealed class GuardConfig
{
    [JsonPropertyName("browserPrivateMode")] public bool? BrowserPrivateMode { get; set; }
    /// <summary>null = not asked yet; true = the user chose to skip Firefox's first-run terms dialog (accepting Mozilla's terms).</summary>
    [JsonPropertyName("browserSkipTermsOfUse")] public bool? BrowserSkipTermsOfUse { get; set; }
    [JsonIgnore] public bool SkipFirefoxTerms => BrowserSkipTermsOfUse == true;
    /// <summary>W47: where the lines were read from (another proxy program on this computer); null = link, file or not recorded.</summary>
    [JsonPropertyName("lineSource")] public Install.LineSourceRecord? LineSource { get; set; }
    public int SchemaVersion { get; set; } = 1;
    [JsonPropertyName("setupStage")] public string? SetupStage { get; set; }
    [JsonPropertyName("protectionIncomplete")] public bool ProtectionIncomplete { get; set; }
    [JsonPropertyName("builtinScopeAccepted")] public bool BuiltinScopeAccepted { get; set; }
    [JsonPropertyName("launcherHintShown")] public bool LauncherHintShown { get; set; }
    public MihomoSection Mihomo { get; set; } = new();
    public ClashSection Clash { get; set; } = new();
    public EgressSection Egress { get; set; } = new();
    public DnsSection Dns { get; set; } = new();
    public NetworkSection Network { get; set; } = new();
    public List<ProtectedApp> ProtectedApps { get; set; } = new();
    public CodePrivacyEnv CodePrivacyEnv { get; set; } = new();
    public MonitorSection Monitor { get; set; } = new();
    public QuarantineSection Quarantine { get; set; } = new();
    public TimeZoneSection TimeZone { get; set; } = new();
    [JsonPropertyName("traffic")]
    public TrafficSection Traffic { get; set; } = new();
    [JsonPropertyName("accounts"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Accounts.DesktopSwapSettings? Accounts { get; set; }

    [JsonIgnore] public string Path { get; set; } = "";

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static GuardConfig Load(string path)
    {
        if (!File.Exists(path)) throw new FileNotFoundException($"config not found: {path}", path);
        var json = File.ReadAllText(path);
        var root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }) as JsonObject
                   ?? throw new InvalidDataException("config root is not an object");
        MergeFlag(root, "protectionIncomplete", "ProtectionIncomplete", false);
        MergeFlag(root, "builtinScopeAccepted", "BuiltinScopeAccepted", true);
        MergeFlag(root, "launcherHintShown", "LauncherHintShown", false);
        json = root.ToJsonString();
        var cfg = JsonSerializer.Deserialize<GuardConfig>(json, JsonOptions)
                  ?? throw new InvalidDataException("config is empty");
        cfg.MigrateGeneralMode(json);
        cfg.Dns.MigrateBuiltinDefaults();
        cfg.Path = path;
        cfg.Egress.MigrateLegacyExpected(cfg.Mihomo.PinnedEgress);
        cfg.Validate();
        return cfg;
    }

    private static void MergeFlag(JsonObject root, string current, string legacy, bool requireBoth)
    {
        if (!root.TryGetPropertyValue(legacy, out var old)) return;
        bool oldValue = old?.GetValue<bool>() ?? false;
        bool hasCurrent = root.TryGetPropertyValue(current, out var value);
        bool currentValue = value?.GetValue<bool>() ?? false;
        root.Remove(legacy);
        root[current] = !hasCurrent ? oldValue : requireBoth ? oldValue && currentValue : oldValue || currentValue;
    }

    public void MigrateGeneralMode(string json)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        var section = doc.RootElement.EnumerateObject().FirstOrDefault(p => p.Name.Equals("mihomo", StringComparison.OrdinalIgnoreCase)).Value;
        if (section.ValueKind != JsonValueKind.Object || !section.EnumerateObject().Any(p => p.Name.Equals("generalMode", StringComparison.OrdinalIgnoreCase)))
            Mihomo.GeneralMode = string.IsNullOrWhiteSpace(Mihomo.GeneralNode) ? "direct" : "node";
    }

    /// <summary>为自带内核生成不含 mihomo 关键字的随机控制器命名管道名。</summary>
    public static string NewBuiltinPipeName()
        => "aeg-ctl-" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();

    /// <summary>为自带内核生成 256-bit 随机控制器鉴权密钥。</summary>
    public static string NewBuiltinSecret()
        => Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    /// <summary>兼容旧版固定管道名 aeg-mihomo 与新版随机管道名 aeg-ctl-&lt;hex&gt;。</summary>
    public static bool IsValidBuiltinPipeName(string? name)
        => name == "aeg-mihomo"
           || (name is { Length: >= 16 and <= 48 }
               && System.Text.RegularExpressions.Regex.IsMatch(name, @"\Aaeg-ctl-[0-9a-f]{8,40}\z", System.Text.RegularExpressions.RegexOptions.CultureInvariant));

    /// <summary>兼容旧版空密钥与新版十六进制随机 Bearer 密钥。</summary>
    public static bool IsValidBuiltinSecret(string? secret)
        => secret is null || (secret.Length is >= 32 and <= 128 && secret.All(Uri.IsHexDigit));

    public void Validate()
    {
        var errors = new List<string>();
        if (SchemaVersion != 1) errors.Add("schemaVersion must be 1");
        if (Clash.Mode is not ("verge" or "builtin")) errors.Add("clash.mode must be verge or builtin");
        if (Clash.Mode == "builtin")
        {
            try { Probe.DnsEndpoint.Parse(Dns.MihomoDnsListen); }
            catch { errors.Add("builtin DNS must use a loopback address on port 53"); }
            if (!IsValidBuiltinPipeName(Mihomo.ControllerPipe) || !string.IsNullOrEmpty(Mihomo.ControllerUrl)
                || !IsValidBuiltinSecret(Mihomo.Secret) || Mihomo.SecretFile is not null || Mihomo.SecretEnvVar is not null)
                errors.Add("builtin requires a managed controller pipe without TCP controller or external secret file");
            if (Mihomo.ProtectedGroup != "AEG-PROTECTED" || Mihomo.ProtectedListener.Name != "aeg-protected-in"
                || Mihomo.ProbeListener.Name != "aeg-probe-in" || Mihomo.ToolsListener.Name != "aeg-tools-in"
                || Mihomo.ProtectedListener.Port != 7901 || Mihomo.ProbeListener.Port != 7902 || Mihomo.ToolsListener.Port != 7903
                || new[] { Mihomo.ProtectedListener, Mihomo.ProbeListener, Mihomo.ToolsListener }.Any(l => l.BindHost != "127.0.0.1"))
                errors.Add("builtin requires the managed loopback listeners and protected group");
        }
        if (string.IsNullOrWhiteSpace(Mihomo.ProtectedGroup)) errors.Add("mihomo.protectedGroup is required");
        if (string.IsNullOrWhiteSpace(Mihomo.PinnedEgress)) errors.Add("mihomo.pinnedEgress is required");
        if (Mihomo.ProtectedListener.Port is < 1 or > 65535) errors.Add("mihomo.protectedListener.port out of range");
        if (Mihomo.ProbeListener.Port is < 1 or > 65535) errors.Add("mihomo.probeListener.port out of range");
        if (Mihomo.ProbeListener.Port == Mihomo.ProtectedListener.Port) errors.Add("mihomo.probeListener.port must differ from the protected listener");
        if (Mihomo.ToolsListener.Port is < 1 or > 65535 || Mihomo.ToolsListener.Port == Mihomo.ProtectedListener.Port || Mihomo.ToolsListener.Port == Mihomo.ProbeListener.Port) errors.Add("mihomo.toolsListener.port must be valid and different from the protected and probe listeners");
        if (string.IsNullOrWhiteSpace(Mihomo.ProtectedListener.Name)) errors.Add("mihomo.protectedListener.name is required");
        if (string.IsNullOrEmpty(Mihomo.ControllerPipe) && string.IsNullOrEmpty(Mihomo.ControllerUrl))
            errors.Add("one of mihomo.controllerPipe / mihomo.controllerUrl is required");
        if (!string.IsNullOrEmpty(Mihomo.ControllerUrl) && !IsLoopbackUrl(Mihomo.ControllerUrl))
            errors.Add("mihomo.controllerUrl must point at loopback");
        if (SetupStage != "bootstrap" && Egress.AllowedAsns.Count == 0
            && Egress.ConfirmedFor(Mihomo.PinnedEgress).Count == 0 && string.IsNullOrWhiteSpace(Egress.Expected))
            errors.Add("set egress.allowedAsns, or egress.confirmed / egress.expected for the pinned node");
        if (SetupStage == "nodes-selected" && (Egress.AllowedAsns.Count == 0 || Egress.AllowedCountries.Count == 0))
            errors.Add("nodes-selected requires allowedAsns and allowedCountries");
        if (Egress.ProbeEndpoints.Count == 0) errors.Add("egress.probeEndpoints is required");
        if (ProtectedApps.Count == 0) errors.Add("protectedApps is required");
        foreach (var app in ProtectedApps.Where(a => string.IsNullOrWhiteSpace(a.Id)))
            errors.Add("protectedApps[].id is required");
        if (errors.Count > 0)
            throw new InvalidDataException("config invalid: " + string.Join("; ", errors));
    }

    private static bool IsLoopbackUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme is not ("http" or "https")) return false;
        return uri.IsLoopback || uri.Host is "localhost" or "127.0.0.1" or "[::1]";
    }

    public string? ResolveSecret()
    {
        if (!string.IsNullOrEmpty(Mihomo.Secret)) return Mihomo.Secret;
        if (!string.IsNullOrEmpty(Mihomo.SecretEnvVar))
        {
            var v = Environment.GetEnvironmentVariable(Mihomo.SecretEnvVar, EnvironmentVariableTarget.Process);
            if (!string.IsNullOrEmpty(v)) return v;
        }
        if (!string.IsNullOrEmpty(Mihomo.SecretFile) && File.Exists(Mihomo.SecretFile))
            return File.ReadAllText(Mihomo.SecretFile).Trim();
        return null;
    }
}

public sealed class TimeZoneSection
{
    public string Mode { get; set; } = "auto";
    public Dictionary<string, string> Decisions { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class TrafficSection
{
    [JsonPropertyName("hostRoutes")]
    public List<HostRouteRule> HostRoutes { get; set; } = new();
}

public sealed class HostRouteRule
{
    [JsonPropertyName("host")]
    public string Host { get; set; } = "";
    [JsonPropertyName("action")]
    public string Action { get; set; } = "claude";
    [JsonPropertyName("updatedAt")]
    public DateTimeOffset UpdatedAt { get; set; }
}

public sealed class MihomoSection
{
    // Persisted with the validated builtin generation, including during account rollback.
    public List<string>? OwnerRejectPaths { get; set; }
    public List<string> ProtectedProcessPatterns { get; set; } = new()
    {
        @"(?i)\\claude-code\\[^\\]+\\[^\\]+\\claude\.exe$",
        @"(?i)\\WindowsApps\\Claude_[^\\]+\\(app\\)?Claude\.exe$",
        @"(?i)\\AnthropicClaude\\[^\\]+\\(Claude|Update)\.exe$",
        @"(?i)\\AnthropicClaude\\Update\.exe$",
        @"(?i)\\\.local\\bin\\claude\.exe$",
        @"(?i)\\AiEgressGuard\\browser\\.*\.exe$"
    };
    public string? ControllerPipe { get; set; }
    public string? ControllerUrl { get; set; }
    public string? SecretFile { get; set; }
    public string? SecretEnvVar { get; set; }
    public string? Secret { get; set; }
    /// <summary>
    /// Path to the runtime config the client actually generated (e.g. Clash Verge's
    /// clash-verge.yaml). The controller API does not expose the DNS block, so DNS checks
    /// read this file. Never commit this path.
    /// </summary>
    public string? RuntimeConfigPath { get; set; }
    public ListenerSpec ProtectedListener { get; set; } = new();
    public string ProtectedGroup { get; set; } = "";
    public string PinnedEgress { get; set; } = "PINNED_EGRESS";
    /// <summary>
    /// Failover order (PLAN-v2 3.4). When the pinned node fails its delay test, the guard
    /// switches to the first reachable entry here (the current node is skipped). Empty disables
    /// failover. Node names live only in the local config, never in the repo.
    /// </summary>
    public List<string> CandidateEgress { get; set; } = new();
    /// <summary>
    /// Which subscription nodes count as candidates. Providers rename nodes, so a list of names
    /// goes stale; NodeSync rebuilds <see cref="CandidateEgress"/> from this rule. Empty Include
    /// keeps the list as written by hand.
    /// </summary>
    public CandidateRule CandidateRule { get; set; } = new();
    /// <summary>Subscription entries that are not nodes (traffic left, expiry, website).</summary>
    public List<string> NodeExcludeKeywords { get; set; } = new() { "剩余流量", "距离下次重置", "套餐到期", "官网" };
    /// <summary>Loopback listener used only to test a candidate's exit before it is pinned.</summary>
    public ListenerSpec ProbeListener { get; set; } = new() { Name = "aeg-probe-in", Port = 7902 };
    public ListenerSpec ToolsListener { get; set; } = new() { Name = "aeg-tools-in", Port = 7903 };
    public string? ToolsNode { get; set; }
    [JsonPropertyName("toolsPrograms")] public List<ToolProgram> ToolsPrograms { get; set; } = new();
    [JsonPropertyName("toolsRestrict")] public bool ToolsRestrict { get; set; }
    /// <summary>Node the other apps use (GeneralRoute). Null = direct. Never affects Claude.</summary>
    public string? GeneralNode { get; set; }
    public string GeneralMode { get; set; } = "subscription";
    public string FailoverMode { get; set; } = "auto";
    public string CandidateSource { get; set; } = "rule";
    public bool AllowRejectMember { get; set; } = true;
    public string RejectName { get; set; } = "REJECT";
    /// <summary>
    /// When true, the protected group may hold a single-node selector instead of the node
    /// directly. Recommended: it keeps the listener binding stable when a subscription refresh
    /// renames nodes. The selector itself is still required to expose exactly one member.
    /// </summary>
    public bool AllowIndirectPinnedGroup { get; set; } = true;
    /// <summary>Name of that single-node selector, used only for reporting.</summary>
    public string? PinnedGroupName { get; set; }
}

/// <summary>W46: <paramref name="Kind"/> is "electron" for known Electron editors (they also get --proxy-server), else null.</summary>
public sealed record ToolProgram([property: JsonPropertyName("path")] string Path, [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("kind"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Kind = null);

public sealed class CandidateRule
{
    /// <summary>A node qualifies when its name contains any of these.</summary>
    public List<string> Include { get; set; } = new();
    /// <summary>Every keyword here must occur in the node name.</summary>
    public List<string> RequireAll { get; set; } = new();
    /// <summary>...and none of these.</summary>
    public List<string> Exclude { get; set; } = new();
}

public sealed class ListenerSpec
{
    public string Name { get; set; } = "";
    public int Port { get; set; }
    public string BindHost { get; set; } = "127.0.0.1";
}

/// <summary>
/// Clash Verge provisioning locations. All under the user profile, so writing them needs no
/// elevation. Never commit the concrete values; the paths are filled from the local config.
/// </summary>
public sealed class ClashSection
{
    public string Mode { get; set; } = "verge";
    /// <summary>Clash Verge config directory (e.g. %APPDATA%\io.github.clash-verge-rev...).</summary>
    public string? VergeDir { get; set; }
    /// <summary>The enhancement script file bound to the active subscription (option.script).</summary>
    public string? ScriptFile { get; set; }
    /// <summary>Clash Verge main executable, used to restart the app.</summary>
    public string VergeExe { get; set; } = @"C:\Program Files\Clash Verge\clash-verge.exe";
    /// <summary>Mihomo core executable, used for offline config validation.</summary>
    public string MihomoExe { get; set; } = @"C:\Program Files\Clash Verge\verge-mihomo.exe";
}

public sealed class EgressSection
{
    /// <summary>Legacy single expected egress. Folded into <see cref="Confirmed"/> on load.</summary>
    public string Expected { get; set; } = "";
    /// <summary>
    /// Per-node set of egress IPs (or CIDRs) the user has confirmed. "Native" nodes rotate their
    /// exit, so one exact IP per guard produced false alarms; an unseen IP still blocks until the
    /// user confirms it for that node.
    /// </summary>
    public Dictionary<string, List<string>> Confirmed { get; set; } = new();
    /// <summary>
    /// Network rule (PLAN-v2 3.4, user decision 2026-11-02): when non-empty, the egress passes if
    /// its ASN is listed here and its country is in <see cref="AllowedCountries"/>, whatever the
    /// exact IP. Residential "native" nodes rotate within one ISP hourly; exact IPs could not keep
    /// up. Empty = fall back to the per-node <see cref="Confirmed"/> sets. Values live only in the
    /// local config.
    /// </summary>
    public List<string> AllowedAsns { get; set; } = new();
    /// <summary>ISO country codes for the network rule. Empty = any country (ASN only).</summary>
    public List<string> AllowedCountries { get; set; } = new();
    public List<string> ProbeEndpoints { get; set; } = new();
    public string? AdviceEndpoint { get; set; }
    public int ProbeIntervalSec { get; set; } = 300;
    public int ProbeTimeoutSec { get; set; } = 15;

    public IReadOnlyList<string> ConfirmedFor(string node)
        => Confirmed.TryGetValue(node, out var list) ? list : Array.Empty<string>();

    /// <summary>
    /// Pre-3.4 configs only carry <see cref="Expected"/>, which was confirmed for whatever node
    /// was pinned at the time. Attribute it to the current pinned node, once, in memory.
    /// </summary>
    public void MigrateLegacyExpected(string pinnedNode)
    {
        if (Confirmed.Count > 0 || string.IsNullOrWhiteSpace(Expected) || string.IsNullOrWhiteSpace(pinnedNode)) return;
        Confirmed[pinnedNode] = new List<string> { Expected };
    }
}

/// <summary>
/// Writes the few fields the guard itself changes (pinned node, confirmed egress) back to the
/// local config. Edits the JSON tree in place so fields this build does not model survive, and
/// backs the file up first.
/// </summary>
public static class GuardConfigStore
{
    public static void SetTimeZone(GuardConfig config, TimeZoneSection settings)
        => SetTimeZone(config, settings, null);
    internal static void SetTimeZone(GuardConfig config, TimeZoneSection settings, string? backupDirectory)
    {
        Update(config.Path, root => SetTopLevel(root, "timeZone", JsonSerializer.SerializeToNode(settings, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase })), backupDirectory);
        config.TimeZone = settings;
    }
    public static void SetSelectedNodes(GuardConfig config, Aeg.Core.Install.NodePolicyPreview policy, CandidateRule rule, string source, string failover)
    {
        if (source is not ("list" or "rule") || failover is not ("auto" or "fixed") || policy.Candidates.Count == 0 || policy.Asns.Count == 0 || string.IsNullOrWhiteSpace(policy.Country))
            throw new ArgumentException("Invalid node policy");
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs) ?? throw new IOException("其他操作正在进行");
        Update(config.Path, root =>
        {
            var mihomo = Section(root, "mihomo"); var egress = Section(root, "egress");
            mihomo["pinnedEgress"] = policy.Pinned;
            mihomo["candidateEgress"] = JsonSerializer.SerializeToNode(policy.Candidates);
            mihomo["candidateRule"] = JsonSerializer.SerializeToNode(rule);
            mihomo["candidateSource"] = source; mihomo["failoverMode"] = failover;
            egress["allowedAsns"] = JsonSerializer.SerializeToNode(policy.Asns);
            egress["allowedCountries"] = JsonSerializer.SerializeToNode(new[] { policy.Country });
            root["setupStage"] = "nodes-selected";
        });
    }
    public static void SetPinnedEgress(GuardConfig config, string node)
    {
        Update(config.Path, root =>
        {
            Section(root, "mihomo")["pinnedEgress"] = node;
            // Persist the migrated confirmed sets too, so the legacy "expected" stays attributed
            // to the node it was confirmed for after the pinned node changes.
            Section(root, "egress")["confirmed"] = JsonSerializer.SerializeToNode(config.Egress.Confirmed);
        });
        config.Mihomo.PinnedEgress = node;
    }

    public static void AddConfirmedEgress(GuardConfig config, string node, string ip)
    {
        if (!config.Egress.Confirmed.TryGetValue(node, out var list))
            config.Egress.Confirmed[node] = list = new List<string>();
        if (!list.Contains(ip, StringComparer.OrdinalIgnoreCase)) list.Add(ip);
        Update(config.Path, root =>
            Section(root, "egress")["confirmed"] = JsonSerializer.SerializeToNode(config.Egress.Confirmed));
    }

    public static void SetCandidates(GuardConfig config, IReadOnlyList<string> nodes)
    {
        Update(config.Path, root => Section(root, "mihomo")["candidateEgress"] = JsonSerializer.SerializeToNode(nodes));
        config.Mihomo.CandidateEgress = nodes.ToList();
    }

    public static void SetGeneralNode(GuardConfig config, string? node)
    {
        Update(config.Path, root => Section(root, "mihomo")["generalNode"] = node);
        config.Mihomo.GeneralNode = node;
    }

    public static void SetGeneralRoute(GuardConfig config, string mode, string? node)
    {
        Update(config.Path, root => { var section = Section(root, "mihomo"); section["generalMode"] = mode; section["generalNode"] = node; });
        config.Mihomo.GeneralMode = mode; config.Mihomo.GeneralNode = node;
    }

    public static void SetBrowserPrivateMode(GuardConfig config, bool privateMode)
    {
        Update(config.Path, root => SetTopLevel(root, "browserPrivateMode", privateMode));
        config.BrowserPrivateMode = privateMode;
    }

    public static void SetLineSource(GuardConfig config, Install.LineSourceRecord? source)
    {
        Update(config.Path, root => SetTopLevel(root, "lineSource", source is null ? null
            : new System.Text.Json.Nodes.JsonObject { ["app"] = source.App, ["file"] = source.File }));
        config.LineSource = source;
    }

    public static void SetBrowserSkipTermsOfUse(GuardConfig config, bool skip)
    {
        Update(config.Path, root => SetTopLevel(root, "browserSkipTermsOfUse", skip));
        config.BrowserSkipTermsOfUse = skip;
    }

    public static void SetToolsNode(GuardConfig config, string? node)
    {
        Update(config.Path, root => Section(root, "mihomo")["toolsNode"] = node);
        config.Mihomo.ToolsNode = node;
    }

    public static void SetToolsPrograms(GuardConfig config, List<ToolProgram> programs, bool restrict)
    {
        Update(config.Path, root => { var s = Section(root, "mihomo"); s["toolsPrograms"] = JsonSerializer.SerializeToNode(programs); s["toolsRestrict"] = restrict; });
        config.Mihomo.ToolsPrograms = programs; config.Mihomo.ToolsRestrict = restrict;
    }

    public static void SetTrafficHostRoutes(GuardConfig config, List<HostRouteRule> routes)
    {
        var opts = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        Update(config.Path, root =>
        {
            var section = Section(root, "traffic");
            section["hostRoutes"] = JsonSerializer.SerializeToNode(routes, opts);
        });
        config.Traffic.HostRoutes = routes.Select(r => new HostRouteRule { Host = r.Host, Action = r.Action, UpdatedAt = r.UpdatedAt }).ToList();
    }

    public static void SetNodePolicy(GuardConfig config, string? failoverMode = null, string? candidateSource = null)
    {
        if (failoverMode is not null && failoverMode is not ("auto" or "fixed")) throw new ArgumentException("Invalid failover mode");
        if (candidateSource is not null && candidateSource is not ("rule" or "list")) throw new ArgumentException("Invalid candidate source");
        Update(config.Path, root => { var section = Section(root, "mihomo"); if (failoverMode is not null) section["failoverMode"] = failoverMode; if (candidateSource is not null) section["candidateSource"] = candidateSource; });
        if (failoverMode is not null) config.Mihomo.FailoverMode = failoverMode;
        if (candidateSource is not null) config.Mihomo.CandidateSource = candidateSource;
    }

    /// <summary>同步更新配置文件与内存中的 clash.scriptFile，防止切换订阅后配置仍指向旧脚本。</summary>
    public static void SetScriptFile(GuardConfig config, string scriptFile)
    {
        if (string.IsNullOrWhiteSpace(scriptFile)) return;
        Update(config.Path, root => Section(root, "clash")["scriptFile"] = scriptFile);
        config.Clash.ScriptFile = scriptFile;
    }

    /// <summary>
    /// Re-reads what other processes may have changed (aeg CLI, a second writer) into the shared
    /// in-memory config. Called on entering <see cref="ChangeLock"/>, so a change never starts
    /// from a stale pinned node. A missing or broken file leaves the memory as it is.
    /// </summary>
    public static void Refresh(GuardConfig config)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(config.Path) || !File.Exists(config.Path)) return;
            var json = File.ReadAllText(config.Path);
            var disk = JsonSerializer.Deserialize<GuardConfig>(json, GuardConfig.JsonOptions);
            if (disk is null) return;
            disk.MigrateGeneralMode(json);
            disk.Dns.MigrateBuiltinDefaults();
            if (!string.IsNullOrWhiteSpace(disk.Clash.ScriptFile))
                config.Clash.ScriptFile = disk.Clash.ScriptFile;
            if (config.Clash.Mode == "builtin" && disk.Clash.Mode == "builtin")
            {
                config.ProtectionIncomplete = disk.ProtectionIncomplete;
                config.BuiltinScopeAccepted = disk.BuiltinScopeAccepted;
                config.SetupStage = disk.SetupStage;
                config.Dns.MihomoDnsListen = disk.Dns.MihomoDnsListen;
                config.Dns.ClaudeDomains = disk.Dns.ClaudeDomains;
                config.Dns.AdditionalBlockedDomains = disk.Dns.AdditionalBlockedDomains;
                config.Dns.BlockedCidrs = disk.Dns.BlockedCidrs;
                config.Dns.AdditionalBlockedCidrs = disk.Dns.AdditionalBlockedCidrs;
            }
            config.Mihomo.PinnedEgress = disk.Mihomo.PinnedEgress;
            config.Mihomo.CandidateEgress = disk.Mihomo.CandidateEgress;
            config.Mihomo.CandidateRule = disk.Mihomo.CandidateRule;
            config.Mihomo.GeneralNode = disk.Mihomo.GeneralNode;
            config.Mihomo.GeneralMode = disk.Mihomo.GeneralMode;
            config.Mihomo.ToolsNode = disk.Mihomo.ToolsNode;
            config.Mihomo.ToolsPrograms = disk.Mihomo.ToolsPrograms;
            config.Mihomo.ToolsRestrict = disk.Mihomo.ToolsRestrict;
            config.Mihomo.OwnerRejectPaths = disk.Mihomo.OwnerRejectPaths;
            config.Traffic = disk.Traffic;
            config.Accounts = disk.Accounts;
            config.Mihomo.FailoverMode = disk.Mihomo.FailoverMode;
            config.Mihomo.CandidateSource = disk.Mihomo.CandidateSource;
        }
        catch { /* keep what we have */ }
    }

    public static void SetNetworkRule(GuardConfig config, IReadOnlyList<string> asns, IReadOnlyList<string> countries)
    {
        Update(config.Path, root =>
        {
            var egress = Section(root, "egress");
            egress["allowedAsns"] = JsonSerializer.SerializeToNode(asns);
            egress["allowedCountries"] = JsonSerializer.SerializeToNode(countries);
        });
        config.Egress.AllowedAsns = asns.ToList();
        config.Egress.AllowedCountries = countries.ToList();
    }

    /// <summary>
    /// Replaces a top-level key, reusing its existing spelling and dropping any other case variants:
    /// readers that parse case-insensitively throw on "TimeZone" + "timeZone" (0.19.8 VM finding).
    /// </summary>
    internal static void SetTopLevel(System.Text.Json.Nodes.JsonObject root, string name, System.Text.Json.Nodes.JsonNode? value)
    {
        var keys = root.Select(p => p.Key).Where(k => k.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
        var key = keys.FirstOrDefault() ?? name;
        foreach (var k in keys) root.Remove(k);
        root[key] = value;
    }

    /// <summary>Keeps only the last-written case variant of a top-level key (the newest value).</summary>
    internal static void DedupeTopLevel(System.Text.Json.Nodes.JsonObject root, string name)
    {
        var keys = root.Select(p => p.Key).Where(k => k.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
        if (keys.Count < 2) return;
        var value = root[keys[^1]]?.DeepClone();
        SetTopLevel(root, keys[0], value);
    }

    private static System.Text.Json.Nodes.JsonObject Section(System.Text.Json.Nodes.JsonObject root, string name)
    {
        // Match the existing key case-insensitively (the loader is case-insensitive too).
        var key = root.Select(p => p.Key).FirstOrDefault(k => k.Equals(name, StringComparison.OrdinalIgnoreCase)) ?? name;
        if (root[key] is System.Text.Json.Nodes.JsonObject obj) return obj;
        var created = new System.Text.Json.Nodes.JsonObject();
        root[key] = created;
        return created;
    }

    public static void SetCodePrivacy(GuardConfig config, CodePrivacyEnv privacy)
    {
        Update(config.Path, root =>
        {
            var sec = Section(root, "codePrivacyEnv");
            sec["DISABLE_TELEMETRY"] = privacy.DISABLE_TELEMETRY;
            sec["DISABLE_ERROR_REPORTING"] = privacy.DISABLE_ERROR_REPORTING;
            sec["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = privacy.DisableNonessentialTraffic;
        });
        config.CodePrivacyEnv.DISABLE_TELEMETRY = privacy.DISABLE_TELEMETRY;
        config.CodePrivacyEnv.DISABLE_ERROR_REPORTING = privacy.DISABLE_ERROR_REPORTING;
        config.CodePrivacyEnv.DisableNonessentialTraffic = privacy.DisableNonessentialTraffic;
    }

    public static void SetFailoverMode(GuardConfig config, string mode)
    {
        var normalized = string.Equals(mode, "fixed", StringComparison.OrdinalIgnoreCase) ? "fixed" : "auto";
        Update(config.Path, root =>
        {
            var mihomo = Section(root, "mihomo");
            mihomo["failoverMode"] = normalized;
        });
        config.Mihomo.FailoverMode = normalized;
    }

    public static void SetCompletionFlags(GuardConfig config, bool? protectionIncomplete = null, bool? launcherHintShown = null)
    {
        Update(config.Path, root =>
        {
            if (protectionIncomplete.HasValue) root["protectionIncomplete"] = protectionIncomplete.Value;
            if (launcherHintShown.HasValue) root["launcherHintShown"] = launcherHintShown.Value;
        });
        if (protectionIncomplete.HasValue) config.ProtectionIncomplete = protectionIncomplete.Value;
        if (launcherHintShown.HasValue) config.LauncherHintShown = launcherHintShown.Value;
    }

    /// <summary>W49: the unit tests point this at their own temp folder (they used to fill the real config-backup).</summary>
    internal static string? BackupDirectoryOverride;

    private static void Update(string path, Action<System.Text.Json.Nodes.JsonObject> mutate, string? backupDirectory = null)
    {
        backupDirectory ??= BackupDirectoryOverride;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            throw new FileNotFoundException("config not found", path);

        using var writing = ChangeLock.TryEnterRaw(ChangeLock.GuiWaitMs)
                            ?? throw new IOException("配置文件正被其他操作占用");

        var text = File.ReadAllText(path);
        var root = System.Text.Json.Nodes.JsonNode.Parse(text,
                       documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true })
                   as System.Text.Json.Nodes.JsonObject
                   ?? throw new InvalidDataException("config root is not an object");

        // An elevated aeg (protect / arm) also comes through here, writing into folders any program
        // of the user can change: there, no write may go through a link (W43 A6).
        var elevated = Aeg.Core.Win.AdminCheck.IsElevated();
        var utf8 = new System.Text.UTF8Encoding(false);
        var backupDir = backupDirectory ?? System.IO.Path.Combine(AuditLog.UserDataDir(), "config-backup");
        if (elevated) Aeg.Core.Win.ReparseGuard.Demand(backupDir);
        Directory.CreateDirectory(backupDir);
        var backup = System.IO.Path.Combine(backupDir, $"guard.config-{DateTime.Now:yyyyMMdd-HHmmss-fff}.json");
        if (elevated) WriteElevated(backup, utf8.GetBytes(text));
        else File.WriteAllText(backup, text, utf8);

        mutate(root);

        var tmp = path + ".tmp";
        var json = root.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        });
        if (elevated) Aeg.Core.Win.ReparseGuard.WriteNewFile(tmp, utf8.GetBytes(json));
        else File.WriteAllText(tmp, json, utf8);
        File.Move(tmp, path, overwrite: true);
    }

    // A new file only (never through an existing name); a name already taken gets a random suffix.
    internal static void WriteElevated(string path, byte[] content)
    {
        Aeg.Core.Win.ReparseGuard.Demand(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
        foreach (var candidate in new[] { path, System.IO.Path.ChangeExtension(path, null) + "-" + Guid.NewGuid().ToString("N")[..8] + System.IO.Path.GetExtension(path) })
        {
            try
            {
                using var stream = new FileStream(candidate, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                stream.Write(content, 0, content.Length);
                return;
            }
            catch (IOException) when (candidate == path && (File.Exists(candidate) || Aeg.Core.Win.ReparseGuard.IsLink(candidate))) { }
        }
    }
}

public sealed class DnsSection
{
    public string MihomoDnsListen { get; set; } = "127.0.0.1:53";
    /// <summary>
    /// v0.3 NRPT list. Ignored since v2 (still parsed so older configs load): NRPT now covers
    /// <see cref="ClaudeDomains"/> via <see cref="NrptNamespaces"/>. RT-11 kept reading this list
    /// after PF-16 and "aeg protect" moved on, so it never watched claudeusercontent.com (W8).
    /// </summary>
    [Obsolete("Use NrptNamespaces (derived from ClaudeDomains).")]
    public List<string> ProtectedNamespaces { get; set; } = new();

    /// <summary>The NRPT namespaces the guard writes and checks: every Claude domain, dot-prefixed.</summary>
    public IReadOnlyList<string> NrptNamespaces()
        => BlockedDomains().Select(d => "." + d).ToList();
    public string NrptRulePrefix { get; set; } = "AEG-NRPT";
    public List<string> ForbiddenNameserverSchemes { get; set; } = new() { "dhcp://", "system" };
    public bool RequireLoopbackListen { get; set; } = true;

    /// <summary>
    /// Domains whose resolution is refused locally (any non-protected app must not be able to
    /// resolve them, so it cannot reach Claude from the campus IP). The dedicated listener path
    /// resolves these at the node instead, so the protected apps are unaffected.
    /// </summary>
    public List<string> ClaudeDomains { get; set; } = new()
    {
        "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"
    };

    /// <summary>经 DNS/官方托管核实的 Anthropic 独占附加域名与短链默认清单（不含第三方公共 SaaS）。</summary>
    public static readonly string[] DefaultAdditionalBlockedDomains =
    {
        "http-intake.logs.us5.datadoghq.com",
        "browser-intake-us5-datadoghq.com",
        "claudemcpcontent.com",
        "clau.de",
        "claude.app",
        "claude.new",
        "claude.dev",
        "claude.site",
        "claudeacademy.com",
        "antspace.dev",
        "claudepages.dev",
        "claudestudio.com",
        "servd-anthropic-website.b-cdn.net",
        "anthropic-com.ghost.io"
    };

    public List<string> AdditionalBlockedDomains { get; set; } = new(DefaultAdditionalBlockedDomains);

    /// <summary>经 ARIN RDAP（AP-2440）与 BGP AS399358 核实的 Anthropic 官方独占网段（不含 34.8.0.0/16 等共享云段）。</summary>
    public static readonly string[] DefaultBlockedCidrs =
    {
        "160.79.104.0/21",
        "153.61.208.0/20",
        "153.61.224.0/22",
        "2607:6bc0::/48",
        "2607:6bc0:11::/48"
    };

    /// <summary>Anthropic 官方入站 IP 段，用于在受管普通入口与 7903 上补充 IP 级 REJECT 兜底（W71 扩充为完整独占网段）。</summary>
    public List<string> BlockedCidrs { get; set; } = new(DefaultBlockedCidrs);

    /// <summary>加载旧配置时，将非空默认清单平滑升级至最新官方独占网段与短链域名，保留用户自定义新增项。</summary>
    public void MigrateBuiltinDefaults()
    {
        if (BlockedCidrs.Count > 0)
        {
            BlockedCidrs.RemoveAll(c => string.Equals(c.Trim(), "160.79.104.0/23", StringComparison.OrdinalIgnoreCase));
            foreach (var cidr in DefaultBlockedCidrs)
                if (!BlockedCidrs.Any(existing => string.Equals(existing.Trim(), cidr, StringComparison.OrdinalIgnoreCase)))
                    BlockedCidrs.Add(cidr);
        }
        if (AdditionalBlockedDomains.Count > 0)
        {
            foreach (var domain in DefaultAdditionalBlockedDomains)
                if (!AdditionalBlockedDomains.Any(existing => string.Equals(existing.Trim().Trim('.'), domain, StringComparison.OrdinalIgnoreCase)))
                    AdditionalBlockedDomains.Add(domain);
        }
    }

    public List<string> AdditionalBlockedCidrs { get; set; } = new();

    public IReadOnlyList<string> BlockedDomains()
        => ClaudeDomains.Concat(AdditionalBlockedDomains).Select(d => d.Trim().Trim('.').ToLowerInvariant())
            .Where(d => d.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>返回去重且格式合法的受管入口拒绝 IP 段列表。</summary>
    public IReadOnlyList<string> EffectiveBlockedCidrs()
        => BlockedCidrs.Concat(AdditionalBlockedCidrs)
            .Select(c => c.Trim())
            .Where(IsValidCidr)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    public static bool IsValidCidr(string? cidr)
    {
        if (string.IsNullOrWhiteSpace(cidr)) return false;
        var slash = cidr.IndexOf('/');
        if (slash <= 0 || slash == cidr.Length - 1) return false;
        if (!System.Net.IPAddress.TryParse(cidr[..slash], out var ip)) return false;
        if (!int.TryParse(cidr[(slash + 1)..], out var prefix)) return false;
        return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            ? prefix is >= 0 and <= 32
            : prefix is >= 0 and <= 128;
    }

    public static string CidrRuleType(string cidr)
        => cidr.Contains(':') ? "IP-CIDR6" : "IP-CIDR";

    /// <summary>Encrypted upstreams for everything the local resolver still serves (DoT + 443 DoH fallback).</summary>
    public List<string> EncryptedNameservers { get; set; } = new()
    {
        "tls://223.5.5.5:853", "tls://1.1.1.1:853", "https://223.5.5.5/dns-query"
    };
}

public sealed class NetworkSection
{
    public int RecheckDebounceSec { get; set; } = 3;
    public int DegradedMaxSec { get; set; } = 1800;
}

public sealed class ProtectedApp
{
    public string Id { get; set; } = "";
    public string Kind { get; set; } = "explicit";
    public List<string> Paths { get; set; } = new();
    public string Inject { get; set; } = "none";
}

public sealed class CodePrivacyEnv
{
    public bool DISABLE_TELEMETRY { get; set; }
    public bool DISABLE_ERROR_REPORTING { get; set; }
    [JsonPropertyName("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")]
    public bool DisableNonessentialTraffic { get; set; }
}

public sealed class MonitorSection
{
    public int PollIntervalSec { get; set; } = 5;
    public int ConfigHashIntervalSec { get; set; } = 30;
}

public sealed class QuarantineSection
{
    public int GracefulStopTimeoutSec { get; set; } = 10;
}
