using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Probe;
using System.Text.Json;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestNodeAssessment()
    {
        var good = new AssessedNode("JP A", 2, 80, "JP", "AS1", "org");
        Check("assessment eligibility", good.Eligible && new AssessedNode("x", 0, null, null, null, null).IneligibleReason == "连不上" && new AssessedNode("x", 1, 1, null, null, null).IneligibleReason == "查不到" && new AssessedNode("x", 1, 1, "CN", "AS1", null).IneligibleReason == "不支持地区");
        Check("assessment regions", new[] { "TW", "JP", "US" }.All(ClaudeRegions.Supports) && new[] { "CN", "HK", "MO", "RU" }.All(x => !ClaudeRegions.Supports(x)));
        var nodes = new List<AssessedNode> { good, new("JP B", 1, 10, "JP", "AS1", "org"), new("JP C", 2, 40, "JP", "AS2", "org"), new("US A", 2, 1, "US", "AS3", "org"), new("bad", 2, 1, "CN", "AS4", "org") };
        Check("assessment countries count", NodeAssessment.Countries(nodes).SequenceEqual(new[] { "JP", "US" }));
        Check("assessment country tie median", NodeAssessment.Countries(new[] { good, nodes[3] }).First() == "US");
        var selection = NodeAssessment.DefaultSelection(nodes, "JP");
        Check("assessment default ASN and order", selection.Select(n => n.Name).SequenceEqual(new[] { "JP A", "JP B" }));
        var many = Enumerable.Range(0, 7).Select(i => new AssessedNode("x" + i, 2, i, "JP", "AS1", null)).ToList();
        Check("assessment five maximum", NodeAssessment.DefaultSelection(many, "JP").Count == 5);
        Check("assessment sort", NodeAssessment.Ordered(nodes.Take(3)).Select(n => n.Name).SequenceEqual(new[] { "JP C", "JP A", "JP B" }));
        var preview = NodeAssessment.Preview(selection, "JP");
        Check("assessment policy preview", preview.Pinned == "JP A" && preview.Candidates.SequenceEqual(new[] { "JP A", "JP B" }) && preview.Asns.SequenceEqual(new[] { "AS1" }) && preview.Country == "JP");
        var rule = new CandidateRule { Include = ["JP", "US"], RequireAll = ["A"], Exclude = ["bad"] };
        Check("assessment require all", NodeSync.Matches(rule, "jp A") && !NodeSync.Matches(rule, "JP B") && !NodeSync.Matches(rule, "US A bad") && NodeSync.Matches(new CandidateRule { RequireAll = ["JP", "A"] }, "jp a"));
        Check("assessment rule preview", NodeAssessment.PreviewRule(nodes.Select(n => n.Name), rule).SequenceEqual(new[] { "JP A", "US A" }));
        Check("assessment common keyword", NodeAssessment.CommonKeyword(new[] { "🇯🇵 Tokyo 01", "🇯🇵 Tokyo 02" }) == "Tokyo");

        var fake = new AssessmentFake();
        var serialCallbacks = new List<AssessedNode>();
        var observed = NodeAssessment.RunDetailed(fake, ["quota"], completed: n => serialCallbacks.Add(n)).Nodes;
        Check("assessment serial callbacks", serialCallbacks.SequenceEqual(observed));
        Check("assessment partial delays and filtering", observed.Count == 2 && observed[0].Successes == 1 && observed[0].MedianMs == 30 && observed[1].IneligibleReason == "连不上");
        Check("assessment lookup retry", fake.Lookups == 2 && observed[0].Eligible);
        Check("assessment closes and reads", fake.Selected == "REJECT" && fake.RejectReads == 1 && fake.Closed == 1);
        Check("assessment does not retain IP", !JsonSerializer.Serialize(observed).Contains("192.0.2.9"));
        var locked = new AssessmentFake { LockAvailable = false };
        Check("assessment lock unavailable", NodeAssessment.Run(locked, []).Count == 0 && locked.Closed == 0);
        var failure = new AssessmentFake { ThrowOnSelect = true };
        var failedResult = NodeAssessment.Run(failure, []);
        Check("assessment exception closes", failedResult.Count == 3 && failure.Selected == "REJECT" && failure.RejectReads == 1 && failure.Closed == 1);
        var blocked = new BlockingAssessmentFake();
        var run = NodeAssessment.RunDetailed(blocked, [], limit: TimeSpan.FromMilliseconds(250));
        Check("assessment timeout retains completed results", run.TimedOut && run.Nodes.Count == 1 && run.Nodes[0].Name == "first" && blocked.Entered.IsSet);
        var next = new BlockingAssessmentFake();
        var blockedNext = NodeAssessment.RunDetailed(next, [], limit: TimeSpan.FromSeconds(1), cleanupWait: TimeSpan.FromMilliseconds(100));
        Check("assessment previous cleanup wait", blockedNext.PreviousStillRunning && next.EnsureCalls == 1);
        blocked.Release.Set();
        Check("assessment abandoned task closes", blocked.Finished.Wait(TimeSpan.FromSeconds(2)) && blocked.Selected == "REJECT" && blocked.RejectReads == 2);
        Check("assessment abandoned task cannot change snapshot", run.Nodes.Count == 1 && run.Nodes[0].Name == "first");
        var resumed = NodeAssessment.RunDetailed(new AssessmentFake(), ["quota"], cleanupWait: TimeSpan.FromSeconds(1));
        Check("assessment can restart after cleanup", !resumed.PreviousStillRunning && resumed.Nodes.Count == 2);
        using var abandon = new CancellationTokenSource();
        var closing = new BlockingAssessmentFake();
        var abandoned = Task.Run(() => NodeAssessment.RunDetailed(closing, [], cancellationToken: abandon.Token));
        try {
            Check("assessment window close entered probe", closing.Entered.Wait(TimeSpan.FromSeconds(2)));
            abandon.Cancel();
            Check("assessment cancellation retains completed results", abandoned.Wait(TimeSpan.FromSeconds(2)) && abandoned.Result.Nodes.Count == 1 && abandoned.Result.Stopped);
        } finally { closing.Release.Set(); }
        Check("assessment window close finishes REJECT", closing.Finished.Wait(TimeSpan.FromSeconds(2)) && closing.Selected == "REJECT");
    }

    private sealed class BlockingAssessmentFake : INodeAssessmentRuntime
    {
        public readonly ManualResetEventSlim Entered = new(), Release = new(), Finished = new();
        public int EnsureCalls, RejectReads;
        public string Selected = "REJECT";
        public IReadOnlyList<string> ListNodes() => ["first", "second"];
        public int? Delay(string node) => 10;
        public IDisposable? Lock() => new Noop();
        public bool Select(string node) { Selected = node; return true; }
        public string? ReadSelected() { if (Selected == "REJECT") RejectReads++; return Selected; }
        public EgressInfo? Lookup(int timeoutSeconds)
        {
            if (Selected == "second") { Entered.Set(); Release.Wait(); }
            return new("192.0.2.9", "JP", "AS1", "org");
        }
        public void CloseConnections() { if (Entered.IsSet) Finished.Set(); }
        public void EnsureClosed() => Interlocked.Increment(ref EnsureCalls);
        private sealed class Noop : IDisposable { public void Dispose() { } }
    }

    private sealed class AssessmentFake : INodeAssessmentRuntime
    {
        private int _delayCalls;
        public int Lookups, RejectReads, Closed;
        public bool LockAvailable = true, ThrowOnSelect;
        public string Selected = "REJECT";
        public IReadOnlyList<string> ListNodes() => ["ok", "down", "AEG-X", "quota"];
        public int? Delay(string node) => node == "ok" && Interlocked.Increment(ref _delayCalls) == 1 ? 30 : null;
        public IDisposable? Lock() => LockAvailable ? new Noop() : null;
        public bool Select(string node) { if (node != "REJECT" && ThrowOnSelect) throw new InvalidOperationException(); Selected = node; return true; }
        public string? ReadSelected() { if (Selected == "REJECT") RejectReads++; return Selected; }
        public EgressInfo? Lookup(int timeoutSeconds) { Lookups++; return Lookups == 1 ? null : new EgressInfo("192.0.2.9", "JP", "AS1", "org"); }
        public void CloseConnections() => Closed++;
        private sealed class Noop : IDisposable { public void Dispose() { } }
    }
}
