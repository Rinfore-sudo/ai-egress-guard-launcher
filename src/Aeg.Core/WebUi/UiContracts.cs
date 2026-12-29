using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Aeg.Core.WebUi;

public static class UiProtocol
{
    public const int Version = 1;
    public const int MaxMessageBytes = 64 * 1024;          // UTF-8 字节数
    public const string Host = "aeg-ui.example";            // WebView2 虚拟主机名
    public const string Origin = "https://aeg-ui.example";  // 页面来源，比较时必须完全相等
}

public enum UiCommandKind
{
    GetSnapshot, StartSetupCheck, FixIssue, ChooseLineSource, SelectLine,
    StartProtection, OpenClaudeWeb, OpenLoginLink, CopyHelpInfo, Disconnect,
    SelectRegion, ToggleLine, MoveLine, RetestLines,
    Launch, Recheck, Repair, SetToolsExit, TestToolsExit, SetMonitor, Menu,
    AddToolProgram, RemoveToolProgram, LaunchToolProgram, SetToolsRestrict, ConfirmReply, SetTimeZoneChoice, SetTimeZoneMode, DismissAutoTimeZoneNotice,
    EnableAccounts, AddAccount, RenameAccount, SetAccountLine, SwitchAccount, RemoveAccount, OpenKyc, CheckKyc, CancelKyc,
    RetryAccountRecovery, ResyncAccount, ReauthorizeDesktop, TestAccountLine, TestAccountLines, OpenAccountLogin, SetDesktopSwap, ConfirmIdentity, PrepareSwitch,
    GetNewHosts, SetHostRoute, OpenNewHostsDir, RefreshIpAdvice, RunExperiments, GetUsage,
    ListToolCandidates, AddToolCandidate, OpenToolsTerminal, CopyToolsProxy, SetAccountsEnabled, ConvertToBuiltin,
    SetCodePrivacy, SetFailoverMode, WizardBack,
    GetCodeSessions, GetCodeTranscript, LaunchCodeProject,
    GetCodeConfig, SaveCodePreset, ApplyCodePreset, RestoreCodePreset,
    GetCodeEnvironment, ClearCodeEnvironment, RestoreCodeEnvironment, SetCodeConfigItem,
    GetHostHygiene, ClearHostProxyRemnant, RestoreHostProxyRemnant
}

public enum ProtectionState { NotSetUp, Checking, Protected, NeedsAttention, Disconnected, Isolated }

public sealed record UiCommand(int Protocol, string RequestId, long Generation, UiCommandKind Kind,
    IReadOnlyDictionary<string, string> Args);

public sealed record UiReply(string RequestId, bool Ok, string? ReasonCode, string? Message,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Code = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? SharedWith = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? Untested = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ExitSummary = null);

public sealed record UiPrepareSwitchReply(string RequestId, bool Ok, MainAccountTimeZone? TimeZone, string? Message);

public sealed record UiIssue(string Code, string Title, string Detail, UiCommandKind? FixCommand, string? FixArg);

public sealed record UiLineInfo(string DisplayName, string? Region, string? Asn);

public sealed record UiEntry(string Id, string Title, bool Ready, string? MissingReason);

public sealed record UiSnapshot(int Protocol, long Generation, ProtectionState State, string StateTitle,
    string StateDetail, IReadOnlyList<UiIssue> Issues, UiLineInfo? Line, IReadOnlyList<UiEntry> Entries,
    DateTimeOffset UpdatedAt);

/// 每个命令允许的参数：键名 → 校验规则。不在表里的键一律拒绝；缺少必需键也拒绝。
public sealed record ArgRule(string Key, bool Required, int MaxLength, string Pattern);

public static class CommandSchema
{
    private const string FixIssuePattern = @"\A[A-Z0-9_-]{1,32}\z";
    // W47: "app-<list id>-<n>" names an entry of the backend's own list of programs; never a path.
    private const string ChooseLineSourcePattern = @"\A(verge|subscription|file|app-[0-9a-f]{12}-[0-9]{1,2})\z";
    private const string SelectLinePattern = @"\A[^\p{Cc}]{1,200}\z";
    private const string OpenLoginLinkPattern = @"\Ahttps://claude\.ai/[^\s\p{Cc}]{0,2030}\z";

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);

    private static readonly ArgRule[] NoArgs = Array.Empty<ArgRule>();

    private static readonly ArgRule[] FixIssueArgs =
    {
        new("code", Required: true, MaxLength: 32, Pattern: FixIssuePattern)
    };

    private static readonly ArgRule[] ChooseLineSourceArgs =
    {
        new("source", Required: true, MaxLength: 32, Pattern: ChooseLineSourcePattern)
    };

    private static readonly ArgRule[] SelectLineArgs =
    {
        new("line", Required: true, MaxLength: 200, Pattern: SelectLinePattern)
    };
    private static readonly ArgRule[] RegionArgs = { new("region", true, 2, @"\A[A-Z]{2}\z") };
    private static readonly ArgRule[] ToggleArgs = { new("line", true, 200, SelectLinePattern) };
    private static readonly ArgRule[] MoveArgs = { new("line", true, 200, SelectLinePattern), new("dir", true, 4, @"\A(up|down)\z") };
    private static readonly ArgRule[] LaunchArgs = { new("target", true, 7, @"\A(web|desktop|code)\z") };
    private static readonly ArgRule[] ToolsExitArgs = { new("id", true, 200, SelectLinePattern) };
    private static readonly ArgRule[] MonitorArgs = { new("on", true, 5, @"\A(true|false)\z") };
    private static readonly ArgRule[] TimeZoneChoiceArgs = { new("choice", true, 7, @"\A(accept|decline)\z") };
    private static readonly ArgRule[] TimeZoneModeArgs = { new("mode", true, 4, @"\A(auto|off)\z") };
    private static readonly ArgRule[] ToolPathArgs = { new("path", true, 260, @"\A[^\p{Cc},]{3,260}\z") };
    private static readonly ArgRule[] MenuArgs = { new("action", true, 32, @"\A[a-zA-Z]{1,32}\z") };
    private static readonly ArgRule[] ConfirmReplyArgs = { new("id", true, 14, @"\Ac-[0-9a-f]{12}\z"), new("ok", true, 5, @"\A(true|false)\z") };
    private static readonly ArgRule AccountName = new("name", true, 20, @"\A[^\p{Cc}]{1,20}\z");
    private static readonly ArgRule AccountId = new("id", true, 36, @"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z");
    private static readonly ArgRule AccountLine = new("line", true, 200, SelectLinePattern);
    // W54 P1-9：兼容旧版逗号拼接与新版 JSON 字符串数组（允许节点名包含逗号），最终由 AccountLineTests.ParseLines 严格校验。
    private static readonly ArgRule AccountLines = new("lines", false, 1200, @"\A(?:\[""[^\p{Cc}]{1,1196}""\]|[^,\p{Cc}]{1,200}(?:,[^,\p{Cc}]{1,200}){0,4})\z");
    private static readonly ArgRule AccountBackups = new("backups", false, 803, @"\A(?:[^,\p{Cc}]{1,200}(?:,[^,\p{Cc}]{1,200}){0,3})?\z");
    private static readonly ArgRule AckShared = new("ackShared", true, 5, @"\A(true|false)\z");
    private static readonly ArgRule[] SetHostRouteArgs = { new("host", true, 253, @"\A[a-zA-Z0-9.-]{1,253}\z"), new("action", true, 10, @"\A(claude|reject)\z") };
    // W46: the page names a picker entry by list id and position; paths never come from the page.
    private static readonly ArgRule[] ToolCandidateArgs = { new("list", true, 12, @"\A[0-9a-f]{12}\z"), new("index", true, 3, @"\A[0-9]{1,3}\z") };
    private static readonly ArgRule[] UsageArgs = { new("range", true, 5, @"\A(today|7d|30d)\z") };
    // 键只能引用后端本轮列出的条目，不能把路径或命令行从网页传进来。
    private static readonly ArgRule[] CodeTranscriptArgs = { new("key", true, 34, @"\As-[0-9a-f]{32}\z") };
    private static readonly ArgRule[] CodeLaunchArgs = { new("key", true, 34, @"\A[ps]-[0-9a-f]{32}\z") };
    private static readonly ArgRule[] CodePresetNameArgs = { new("name", true, 40, @"\A[^\p{Cc}\p{Cf}]{1,40}\z") };
    private static readonly ArgRule[] CodePresetIdArgs = { new("id", true, 32, @"\A[0-9a-f]{32}\z") };
    private static readonly ArgRule[] CodeEnvironmentArgs =
    {
        new("key", true, 32, @"\A(?:ANTHROPIC_BASE_URL|ANTHROPIC_API_KEY|ALL_PROXY|HTTP_PROXY|HTTPS_PROXY|NO_PROXY|NPM_CONFIG_REGISTRY|PIP_INDEX_URL|UV_INDEX_URL|GOPROXY|RUSTUP_DIST_SERVER|RUSTUP_UPDATE_ROOT|ELECTRON_MIRROR)\z")
    };
    private static readonly ArgRule[] CodeConfigItemArgs =
    {
        new("key", true, 34, @"\A[ms]-[0-9a-f]{32}\z"),
        new("enabled", true, 5, @"\A(true|false)\z")
    };
    private static readonly ArgRule[] CodePrivacyArgs =
    {
        new("key", true, 16, @"\A(telemetry|errorReporting|nonessential)\z"),
        new("on", true, 5, @"\A(true|false)\z")
    };
    private static readonly ArgRule[] FailoverModeArgs = { new("mode", true, 5, @"\A(auto|fixed)\z") };
    private static readonly ArgRule[] ExperimentSuiteArgs = { new("suite", false, 8, @"\A(all|e1|e2)\z") };

    private static readonly ArgRule[] OpenLoginLinkArgs =
    {
        new("url", Required: true, MaxLength: 2048, Pattern: OpenLoginLinkPattern)
    };

    private static readonly Dictionary<string, Regex> Patterns = new(StringComparer.Ordinal)
    {
        [FixIssuePattern] = new(FixIssuePattern, RegexOptions.CultureInvariant, RegexTimeout),
        [ChooseLineSourcePattern] = new(ChooseLineSourcePattern, RegexOptions.CultureInvariant, RegexTimeout),
        [SelectLinePattern] = new(SelectLinePattern, RegexOptions.CultureInvariant, RegexTimeout),
        [OpenLoginLinkPattern] = new(OpenLoginLinkPattern, RegexOptions.CultureInvariant, RegexTimeout)
    };

    public static IReadOnlyList<ArgRule> RulesFor(UiCommandKind kind) => kind switch
    {
        UiCommandKind.FixIssue => FixIssueArgs,
        UiCommandKind.ChooseLineSource => ChooseLineSourceArgs,
        UiCommandKind.SelectLine => SelectLineArgs,
        UiCommandKind.SelectRegion => RegionArgs,
        UiCommandKind.ToggleLine => ToggleArgs,
        UiCommandKind.MoveLine => MoveArgs,
        UiCommandKind.Launch => LaunchArgs,
        UiCommandKind.SetToolsExit => ToolsExitArgs,
        UiCommandKind.SetMonitor => MonitorArgs,
        UiCommandKind.SetTimeZoneChoice => TimeZoneChoiceArgs,
        UiCommandKind.SetTimeZoneMode => TimeZoneModeArgs,
        UiCommandKind.SetToolsRestrict => MonitorArgs,
        UiCommandKind.RemoveToolProgram or UiCommandKind.LaunchToolProgram => ToolPathArgs,
        UiCommandKind.Menu => MenuArgs,
        UiCommandKind.ConfirmReply => ConfirmReplyArgs,
        UiCommandKind.OpenLoginLink => OpenLoginLinkArgs,
        UiCommandKind.EnableAccounts => [AccountName],
        UiCommandKind.AddAccount => [AccountName, AccountLine with { Required = false }, AccountLines, AckShared],
        UiCommandKind.TestAccountLine => [AccountLine],
        UiCommandKind.TestAccountLines => [AccountLines with { Required = true }],
        UiCommandKind.RenameAccount => [AccountId, AccountName],
        UiCommandKind.SetAccountLine => [AccountId, AccountLine with { Required = false }, AccountLines, AccountBackups, AckShared],
        UiCommandKind.SwitchAccount => [AccountId, new("openDesktop", false, 5, @"\A(true|false)\z"), new("timeZone", false, 6, @"\A(switch|keep)\z")],
        UiCommandKind.RemoveAccount => [AccountId],
        UiCommandKind.ConfirmIdentity => [new("id", true, 36, @"\A[0-9a-f-]{36}\z")],
        UiCommandKind.PrepareSwitch => [new("id", true, 36, @"\A[0-9a-f-]{36}\z")],
        UiCommandKind.SetDesktopSwap => MonitorArgs,
        UiCommandKind.SetHostRoute => SetHostRouteArgs,
        UiCommandKind.RunExperiments => ExperimentSuiteArgs,
        UiCommandKind.GetUsage => UsageArgs,
        UiCommandKind.GetCodeTranscript => CodeTranscriptArgs,
        UiCommandKind.LaunchCodeProject => CodeLaunchArgs,
        UiCommandKind.SaveCodePreset => CodePresetNameArgs,
        UiCommandKind.ApplyCodePreset => CodePresetIdArgs,
        UiCommandKind.ClearCodeEnvironment or UiCommandKind.RestoreCodeEnvironment => CodeEnvironmentArgs,
        UiCommandKind.SetCodeConfigItem => CodeConfigItemArgs,
        UiCommandKind.AddToolCandidate => ToolCandidateArgs,
        UiCommandKind.SetAccountsEnabled => MonitorArgs,
        UiCommandKind.SetCodePrivacy => CodePrivacyArgs,
        UiCommandKind.SetFailoverMode => FailoverModeArgs,
        UiCommandKind.CheckKyc or UiCommandKind.CancelKyc or UiCommandKind.OpenAccountLogin
            or UiCommandKind.GetNewHosts or UiCommandKind.OpenNewHostsDir or UiCommandKind.RefreshIpAdvice
            or UiCommandKind.GetCodeSessions or UiCommandKind.GetCodeConfig or UiCommandKind.RestoreCodePreset
            or UiCommandKind.GetCodeEnvironment or UiCommandKind.GetHostHygiene
            or UiCommandKind.ClearHostProxyRemnant or UiCommandKind.RestoreHostProxyRemnant => NoArgs,
        _ => NoArgs
    };

    public static bool ValidateArgs(UiCommandKind kind, IReadOnlyDictionary<string, string> args, out string reasonCode)
    {
        reasonCode = string.Empty;
        var rules = RulesFor(kind);
        var supplied = args ?? new Dictionary<string, string>();

        foreach (var key in supplied.Keys)
        {
            if (!rules.Any(rule => string.Equals(rule.Key, key, StringComparison.Ordinal)))
            {
                reasonCode = "unknown_key";
                return false;
            }
        }

        foreach (var rule in rules)
        {
            if (rule.Required && !supplied.ContainsKey(rule.Key))
            {
                reasonCode = "missing_key";
                return false;
            }
        }

        foreach (var rule in rules)
        {
            if (!supplied.TryGetValue(rule.Key, out var value)) continue;
            var text = value ?? string.Empty;

            if (text.Length > rule.MaxLength)
            {
                reasonCode = "too_long";
                return false;
            }

            var regex = RegexFor(rule.Pattern);
            try
            {
                if (!regex.IsMatch(text))
                {
                    reasonCode = "bad_format";
                    return false;
                }
            }
            catch (RegexMatchTimeoutException)
            {
                reasonCode = "bad_format";
                return false;
            }
        }

        if (kind is UiCommandKind.AddAccount or UiCommandKind.SetAccountLine or UiCommandKind.TestAccountLines)
        {
            try { _ = Accounts.AccountLineTests.ParseLines(supplied.GetValueOrDefault("lines"), supplied.GetValueOrDefault("line"), supplied.GetValueOrDefault("backups")); }
            catch (ArgumentException) { reasonCode = "bad_format"; return false; }
        }
        return true;
    }

    private static Regex RegexFor(string pattern) =>
        Patterns.TryGetValue(pattern, out var regex)
            ? regex
            : new Regex(pattern, RegexOptions.CultureInvariant, RegexTimeout);
}

public static class UiJson
{
    public static JsonSerializerOptions Options { get; } = CreateOptions();

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Options);

    public static bool TryDeserialize<T>(string json, out T? value)
    {
        try
        {
            value = JsonSerializer.Deserialize<T>(json, Options);
            return value is not null;
        }
        catch
        {
            value = default;
            return false;
        }
    }

    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            AllowTrailingCommas = false,
            ReadCommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 8
        };
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false));
        return options;
    }
}
