using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class FakeCompletion : ICompletionActions
    {
        public List<string> Calls = new();
        public bool FinalOk = true, BrowserOk = true, Cancel, RepairNeeded, Incomplete;
        public FinalizeResult Finalize() { Calls.Add("finalize"); return new(FinalOk, "validate", "result", !FinalOk, !FinalOk); }
        public RemedyResult InstallBrowser() { Calls.Add("browser"); return new(BrowserOk, "browser"); }
        public RemedyResult PinCode() { Calls.Add("code"); return new(true, "code"); }
        public ProtectionResult Protect() { Calls.Add("protect"); return new(!Cancel, Cancel, "protect"); }
        public void SetProtectionIncomplete(bool value) { Incomplete = value; }
        public bool ScriptHandEdited() => false;
        public PreflightOutcome Check()
        {
            Calls.Add("check");
            return new(new[] { new CheckResult { Id = "PF-22", Title = "规则模式", Status = RepairNeeded ? CheckStatus.Fail : CheckStatus.Pass, Detail = "mode" } }, new(), null, null);
        }
        public RemedyResult Repair(RemedyKind kind) { Calls.Add("repair:" + kind); RepairNeeded = false; return new(true, "repaired"); }
    }
    private static void TestCompletion()
    {
        var config = new GuardConfig();
        var all = new FakeCompletion(); var updates = new List<CompletionStep>();
        var result = Completion.Run(config, all, progress: updates.Add);
        Check("completion all success ordered", result.CanOpenMain && !result.ReturnToNodes && !all.Incomplete &&
            string.Join(",", all.Calls) == "finalize,browser,code,protect,check" && updates.Count == result.Steps.Count && result.Steps.All(s => s.Status == CompletionStatus.Passed));
        var fail = new FakeCompletion { FinalOk = false }; result = Completion.Run(config, fail);
        Check("completion finalize stops", !result.CanOpenMain && result.ReturnToNodes && fail.Calls.SequenceEqual(new[] { "finalize" }));
        var browser = new FakeCompletion { BrowserOk = false }; result = Completion.Run(config, browser);
        Check("completion browser failure continues", result.CanOpenMain && browser.Calls.Contains("check") && result.Steps.Any(s => s.Detail.Contains("更多")));
        var cancelled = new FakeCompletion { Cancel = true }; result = Completion.Run(config, cancelled);
        Check("completion UAC cancelled retained", result.CanOpenMain && cancelled.Incomplete && cancelled.Calls.Contains("check") && result.Steps.Any(s => s.Status == CompletionStatus.Cancelled && s.Detail.Contains(Completion.ProtectionWarning)));
        var repair = new FakeCompletion { RepairNeeded = true }; result = Completion.Run(config, repair);
        Check("completion repairs and rechecks", repair.Calls.Count(s => s == "check") == 2 && repair.Calls.Contains("repair:SetRuleMode") && result.Steps.Last().Status == CompletionStatus.Passed);
        var skip = new FakeCompletion(); result = Completion.Run(config, skip, false);
        Check("completion optional browser", !skip.Calls.Contains("browser") && result.Steps.Any(s => s.Status == CompletionStatus.Skipped));
    }
}
