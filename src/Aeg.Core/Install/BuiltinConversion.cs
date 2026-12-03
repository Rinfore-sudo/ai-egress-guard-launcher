using System.Text.Json;
using System.Text.Json.Serialization;

namespace Aeg.Core.Install;

/// <summary>
/// W46 B: what a Verge-mode install keeps when it switches to the bundled core. Written before anything is
/// changed and read by the setup wizard, so a closed window can carry on where it stopped.
/// </summary>
public sealed record ConversionCarry(
    [property: JsonPropertyName("pinned")] string Pinned,
    [property: JsonPropertyName("candidates")] List<string> Candidates,
    [property: JsonPropertyName("toolsNode")] string? ToolsNode,
    [property: JsonPropertyName("toolsPrograms")] List<ToolProgram> ToolsPrograms,
    [property: JsonPropertyName("toolsRestrict")] bool ToolsRestrict,
    [property: JsonPropertyName("browserPrivateMode")] bool? BrowserPrivateMode,
    [property: JsonPropertyName("browserSkipTermsOfUse")] bool? BrowserSkipTermsOfUse,
    [property: JsonPropertyName("timeZone")] TimeZoneSection TimeZone,
    [property: JsonPropertyName("failoverMode")] string FailoverMode,
    [property: JsonPropertyName("backup")] string? BackupPath,
    [property: JsonPropertyName("vergeRestored")] bool VergeRestored)
{
    public static ConversionCarry From(GuardConfig config) => new(
        config.Mihomo.PinnedEgress, config.Mihomo.CandidateEgress.ToList(), config.Mihomo.ToolsNode,
        config.Mihomo.ToolsPrograms.ToList(), config.Mihomo.ToolsRestrict, config.BrowserPrivateMode, config.BrowserSkipTermsOfUse,
        Copy(config.TimeZone), config.Mihomo.FailoverMode, null, false);

    /// <summary>Into a fresh builtin draft. The line itself is chosen again in the wizard (it is re-tested there).</summary>
    public void ApplyTo(GuardConfig draft)
    {
        draft.Mihomo.ToolsNode = ToolsNode;
        draft.Mihomo.ToolsPrograms = ToolsPrograms.ToList();
        draft.Mihomo.ToolsRestrict = ToolsRestrict;
        draft.BrowserPrivateMode = BrowserPrivateMode ?? false;
        draft.BrowserSkipTermsOfUse = BrowserSkipTermsOfUse;
        draft.TimeZone = Copy(TimeZone);
        draft.Mihomo.FailoverMode = FailoverMode;
    }

    /// <summary>The old line, when it is still usable in the fresh test: same order, same region, at most five.</summary>
    public LineChoice? Preselect(IReadOnlyList<AssessedNode> assessed)
    {
        var pinned = assessed.FirstOrDefault(n => n.Name == Pinned && n.Eligible);
        if (pinned?.Country is not { } region) return null;
        var chosen = new[] { Pinned }.Concat(Candidates).Distinct(StringComparer.Ordinal)
            .Select(name => assessed.FirstOrDefault(n => n.Name == name && n.Eligible && string.Equals(n.Country, region, StringComparison.OrdinalIgnoreCase)))
            .Where(n => n is not null).Cast<AssessedNode>().Take(LineChooser.Max).ToArray();
        return new(region, chosen);
    }

    private static T Copy<T>(T value) => JsonSerializer.Deserialize<T>(JsonSerializer.Serialize(value, GuardConfig.JsonOptions), GuardConfig.JsonOptions)!;

    public static string MarkerPath(string dataDir) => Path.Combine(dataDir, "convert-builtin.json");
    public static ConversionCarry? Read(string dataDir)
    {
        try { var path = MarkerPath(dataDir); return File.Exists(path) ? JsonSerializer.Deserialize<ConversionCarry>(File.ReadAllText(path), GuardConfig.JsonOptions) : null; }
        catch { return null; }
    }
    public void Write(string dataDir) => new FinalizeFiles().Write(MarkerPath(dataDir), JsonSerializer.SerializeToUtf8Bytes(this, GuardConfig.JsonOptions));
    public static void Delete(string dataDir) { try { File.Delete(MarkerPath(dataDir)); } catch { } }
}

/// <summary>W46 B2: where the switch stands, and what a failure there must lead to.</summary>
public enum ConversionStage { Checking, RestoringVerge, SettingUpBuiltin }
public enum ConversionRecovery { NothingChanged, PutAegisBackIntoVerge, ContinueInWizard }

public static class BuiltinConversion
{
    public const string ConfirmText =
        "Aegis 会改用自己带的线路程序，以后不再依赖 Clash Verge 是否开着。\n\n"
        + "· Clash Verge 会重启一次，并恢复成没有 Aegis 之前的样子，其他软件照常用它上网；\n"
        + "· 接着进入设置向导重新选线路，开启保护时需要一次 Windows 确认；\n"
        + "· 过程中 Claude 暂时不能用，但不会绕开保护直接上网；\n"
        + "· 专用浏览器和里面的登录都会保留，开发工具列表也会带过去。\n\n继续吗？";

    /// <summary>
    /// Before Verge is touched nothing has changed. A failure while Verge is being restored puts Aegis's script
    /// back (Verge mode keeps working). After that, the wizard is where it continues: Claude stays offline
    /// (the firewall and name rules are never removed during the switch) until protection is set up again.
    /// </summary>
    public static ConversionRecovery OnFailure(ConversionStage stage) => stage switch
    {
        ConversionStage.Checking => ConversionRecovery.NothingChanged,
        ConversionStage.RestoringVerge => ConversionRecovery.PutAegisBackIntoVerge,
        _ => ConversionRecovery.ContinueInWizard
    };

    /// <summary>The Verge-mode config is kept as a dated backup next to where it was, never deleted.</summary>
    public static string BackupName(string configPath, DateTime now)
        => Path.Combine(Path.GetDirectoryName(configPath)!, $"guard.config.verge-backup-{now:yyyyMMdd-HHmmss}.json");

    /// <summary>Which of the uninstall steps the switch reuses: only the part that gives Verge back.</summary>
    public static readonly IReadOnlyList<string> VergeSteps = ["script", "verge", "restart"];
}
