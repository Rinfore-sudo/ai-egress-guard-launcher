using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Aeg.Core.Experiments;

public sealed record ExperimentScenarioResult(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("title")] string Title,
    [property: JsonPropertyName("passed")] bool Passed,
    [property: JsonPropertyName("detail")] string Detail);

public sealed record AppContainerWfpReport(
    [property: JsonPropertyName("passed")] bool Passed,
    [property: JsonPropertyName("ranAtUtc")] DateTimeOffset RanAtUtc,
    [property: JsonPropertyName("scenarios")] List<ExperimentScenarioResult> Scenarios);

public sealed record ClientTimeZoneCapability(
    [property: JsonPropertyName("clientId")] string ClientId,
    [property: JsonPropertyName("title")] string Title,
    [property: JsonPropertyName("supported")] bool Supported,
    [property: JsonPropertyName("isolated")] bool Isolated,
    [property: JsonPropertyName("detail")] string Detail);

public sealed record PerClientTimeZoneReport(
    [property: JsonPropertyName("passed")] bool Passed,
    [property: JsonPropertyName("ranAtUtc")] DateTimeOffset RanAtUtc,
    [property: JsonPropertyName("clients")] List<ClientTimeZoneCapability> Clients);

public sealed record ExperimentSuiteReport(
    [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
    [property: JsonPropertyName("appContainerWfp")] AppContainerWfpReport? AppContainerWfp,
    [property: JsonPropertyName("perClientTimeZone")] PerClientTimeZoneReport? PerClientTimeZone);

public sealed record ExperimentGateSummary(
    bool AppContainerWfpPassed,
    bool PerClientTimeZonePassed,
    bool CanUnlockProductionToggles,
    string StatusText,
    AppContainerWfpReport? AppContainerWfp,
    PerClientTimeZoneReport? PerClientTimeZone);

/// <summary>V3-E1/E2/E3 实验报告存储与严格门控逻辑：只有对应实验全部实测通过，界面才解锁生产开关。</summary>
public static class ExperimentStore
{
    public const int CurrentSchemaVersion = 1;
    public static string DefaultPath => Path.Combine(AuditLog.UserDataDir(), "experiments", "experiment-report.json");

    public static ExperimentSuiteReport Load(string? path = null)
    {
        var target = path ?? DefaultPath;
        if (!File.Exists(target))
            return new ExperimentSuiteReport(CurrentSchemaVersion, null, null);
        try
        {
            var report = JsonSerializer.Deserialize<ExperimentSuiteReport>(File.ReadAllText(target), GuardConfig.JsonOptions);
            return report ?? new ExperimentSuiteReport(CurrentSchemaVersion, null, null);
        }
        catch
        {
            return new ExperimentSuiteReport(CurrentSchemaVersion, null, null);
        }
    }

    public static void Save(ExperimentSuiteReport report, string? path = null)
    {
        var target = path ?? DefaultPath;
        var dir = Path.GetDirectoryName(target)!;
        Directory.CreateDirectory(dir);
        var tmp = target + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(report, GuardConfig.JsonOptions), new UTF8Encoding(false));
        File.Move(tmp, target, overwrite: true);
    }

    public static bool CanEnableAppContainerWfp(ExperimentSuiteReport? report)
        => report?.AppContainerWfp is { Passed: true } r && r.Scenarios.Count == 5 && r.Scenarios.All(s => s.Passed);

    public static bool CanEnablePerClientTimeZone(ExperimentSuiteReport? report)
        => report?.PerClientTimeZone is { Passed: true } r && r.Clients.Count == 3 && r.Clients.All(c => c.Supported && c.Isolated);

    public static ExperimentGateSummary Summarize(ExperimentSuiteReport? report)
    {
        var e1 = CanEnableAppContainerWfp(report);
        var e2 = CanEnablePerClientTimeZone(report);
        var status = e1 && e2 ? "E1 + E2 全部通过，可解锁实验性开关"
            : e1 ? "仅 E1（AppContainer + WFP）通过；E2 尚未通过"
            : e2 ? "仅 E2（按客户端时区）通过；E1 尚未通过"
            : "实验尚未全部通过，生产切换入口保持锁定";
        return new ExperimentGateSummary(e1, e2, e1 || e2, status, report?.AppContainerWfp, report?.PerClientTimeZone);
    }
}
