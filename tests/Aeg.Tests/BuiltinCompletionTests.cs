using Aeg.Core;
using Aeg.Core.Install;
using Aeg.Core.Checks;
using System.Text.Json;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class BuiltinCompletionActions(GuardConfig config) : ICompletionActions
    {
        public bool Cancel, DnsOk = true, CodeOk = true, BrowserOk = true, ChecksOk = true;
        public bool? CodeInstalled = true;
        public readonly List<string> Calls = new();
        public FinalizeResult Finalize() => BuiltinSetup.Finalize(config, () => { Calls.Add("apply"); config.SetupStage = null; return new(true, "commit", "verified", false, false); }, () => { Calls.Add("dns"); return DnsOk; });
        public RemedyResult InstallBrowser() { Calls.Add("browser"); return new(BrowserOk, "browser"); }
        public RemedyResult PinCode() { Calls.Add("code"); return new(CodeOk, "code"); }
        public bool? ClaudeCodeInstalled() => CodeInstalled;
        public ProtectionResult Protect() { Calls.Add("protect"); return new(!Cancel, Cancel, "protection"); }
        public void SetProtectionIncomplete(bool value) { Calls.Add(value ? "incomplete" : "complete"); config.ProtectionIncomplete = value; }
        public PreflightOutcome Check() { Calls.Add("check"); return new(new[] { new CheckResult { Id = "PF-17", Title = "DNS", Status = ChecksOk ? CheckStatus.Pass : CheckStatus.Fail } }, new(), null, null); }
        public bool ScriptHandEdited() => false;
        public RemedyResult Repair(RemedyKind kind) => throw new Exception("No implicit repair during consent");
    }
    private static void TestBuiltinCompletion()
    {
        using var missing = JsonDocument.Parse("{\"claudeCode\":{\"nativeExists\":false,\"npmClaudeCode\":false,\"npmShims\":[],\"resolution\":[]}}");
        using var npm = JsonDocument.Parse("{\"claudeCode\":{\"nativeExists\":false,\"npmClaudeCode\":true,\"npmShims\":[],\"resolution\":[]}}");
        var missingPf = Preflight.CheckClaudeCodeNative(missing.RootElement);
        var temp = Path.Combine(Path.GetTempPath(), "aeg-pf19-" + Guid.NewGuid().ToString("N"));
        try
        {
            var embedded = Path.Combine(temp, "Claude-Data", "profile", "claude-code", "version", "hash");
            Directory.CreateDirectory(embedded);
            File.WriteAllText(Path.Combine(embedded, "claude.exe"), "");
            Check("missing client PF19 embedded desktop passes", Aeg.Core.Apps.ProtectedAppResolver.StandaloneClaudeCodeInstalled(missing.RootElement) == false
                && Preflight.CheckClaudeCodeNative(missing.RootElement).Status == CheckStatus.Pass
                && Aeg.Core.Apps.ProtectedAppResolver.ClaudeCodeInstalled(missing.RootElement, temp) == true);
        }
        finally { Directory.Delete(temp, true); }
        Check("missing client PF19 absent passes", missingPf.Status == CheckStatus.Pass && missingPf.Detail.Contains("未安装"));
        Check("missing client PF19 npm fails", Preflight.CheckClaudeCodeNative(npm.RootElement).Status == CheckStatus.Fail);
        GuardConfig Draft() { var c = Bootstrap.CreateBuiltinDraft(""); c.SetupStage = "nodes-selected"; return c; }
        var absentConfig = Draft(); absentConfig.BuiltinScopeAccepted = true;
        var absentActions = new BuiltinCompletionActions(absentConfig) { CodeInstalled = false, CodeOk = false };
        var absentResult = Completion.Run(absentConfig, absentActions, false);
        Check("missing client completion skips pin", absentResult.Steps.Any(s => s.Name == "让 Claude Code 走固定线路" && s.Status == CompletionStatus.Passed) && !absentActions.Calls.Contains("code") && !absentConfig.ProtectionIncomplete);
        var config = Draft(); var actions = new BuiltinCompletionActions(config);
        var result = Completion.Run(config, actions);
        Check("B6 scope not accepted never arms", !result.CanOpenMain && actions.Calls.Count == 0 && !BuiltinSetup.CanLaunch(config));
        var applyCalls = 0;
        var final = BuiltinSetup.Finalize(config, () => { applyCalls++; return new(true, "ok", "ok", false, false); }, () => true);
        Check("B6 finalize itself enforces consent", !final.Ok && final.Step == "scope" && applyCalls == 0);
        config.BuiltinScopeAccepted = true; actions.Cancel = true;
        result = Completion.Run(config, actions, false);
        Check("B6 UAC cancelled inspection allowed launch disabled", result.CanOpenMain && config.ProtectionIncomplete && !BuiltinSetup.CanLaunch(config) && result.Steps.Any(s => s.Status == CompletionStatus.Cancelled));
        Check("B6 completion order DNS before UAC", actions.Calls.IndexOf("dns") < actions.Calls.IndexOf("protect") && actions.Calls.Count(c => c == "protect") == 1);
        actions.Cancel = false; actions.Calls.Clear(); result = Completion.Run(config, actions, false);
        Check("B6 retry unlocks after success", result.CanOpenMain && !config.ProtectionIncomplete && BuiltinSetup.CanLaunch(config) && actions.Calls.Count(c => c == "protect") == 1);
        Check("B6 marker cleared only after full PF", actions.Calls.IndexOf("complete") > actions.Calls.IndexOf("check"));
        Check("B6 optional browser only web unavailable", BuiltinSetup.CanLaunch(config) && !BuiltinSetup.CanLaunchWeb(config, false) && BuiltinSetup.CanLaunchWeb(config, true));
        config = Draft(); config.BuiltinScopeAccepted = true; actions = new(config) { DnsOk = false };
        result = Completion.Run(config, actions);
        Check("B6 DNS failure stops protection allows repair view", result.CanOpenMain && config.ProtectionIncomplete && !actions.Calls.Contains("protect") && !actions.Calls.Contains("browser"));
        config = Draft(); config.BuiltinScopeAccepted = true; actions = new(config) { CodeOk = false };
        Completion.Run(config, actions, false);
        Check("B6 required Code failure remains gated", config.ProtectionIncomplete && !BuiltinSetup.CanLaunch(config));
        config = Draft(); config.BuiltinScopeAccepted = true; actions = new(config) { ChecksOk = false };
        Completion.Run(config, actions, false);
        Check("B6 full PF failure remains gated", config.ProtectionIncomplete && !BuiltinSetup.CanLaunch(config));
        config = Draft(); config.BuiltinScopeAccepted = true; actions = new(config) { BrowserOk = false };
        Completion.Run(config, actions);
        Check("B6 optional browser failure does not block Code Desktop", BuiltinSetup.CanLaunch(config) && !BuiltinSetup.CanLaunchWeb(config, false));
        config.BuiltinScopeAccepted = false;
        var pf10 = new CheckResult { Id = "PF-10", Title = "paths", Status = CheckStatus.Pass };
        Check("B6 durable scope gate blocks preflight", PreflightRunner.ApplyCompletionGate(config, new[] { pf10 }).Single().BlocksLaunch);
    }
}
