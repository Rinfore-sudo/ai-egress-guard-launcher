using System.Collections.Concurrent;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestParallelAssessment()
    {
        string[] flat = ["mode: rule", "proxies:", "- name: fixture", "  type: reject", "rules:", "- MATCH,REJECT"];
        Check("proxies column zero", ProxiesBlock.Extract(flat)!.SequenceEqual(flat.Skip(1).Take(3)));
        Check("proxies indented", ProxiesBlock.Extract(["proxies:", "  - name: fixture", "    type: reject", "dns:"])!.Count == 3);
        Check("proxies next top level", !ProxiesBlock.Extract(flat)!.Any(l => l == "rules:"));
        Check("proxies at EOF", ProxiesBlock.Extract(["proxies:", "- name: fixture"])!.Count == 2);
        Check("proxies comments blanks", ProxiesBlock.Extract(["proxies:", "# comment", "", "- name: fixture", "  # nested", "", "rules:"])!.Count == 6);
        Check("proxies absent", ProxiesBlock.Extract(["rules:", "- MATCH,REJECT"]) is null);
        var scalars = new[] {
            ("a\"b", "\"a\\\"b\""), ("a\\b", "\"a\\\\b\""), ("a: b", "\"a: b\""),
            ("a#b", "\"a#b\""), (" leading", "\" leading\""), ("中文", "\"中文\""), ("😀", "\"😀\""),
            ("a\n\t\0\u0085", "\"a\\x0A\\x09\\x00\\x85\"")
        };
        foreach (var (value, expected) in scalars) Check("yaml scalar " + expected, AssessmentCoreConfig.Quote(value) == expected);
        var listeners = scalars.Select((s, i) => new AssessmentListener(s.Item1, 10000 + i)).ToArray();
        var yaml = AssessmentCoreConfig.Build(ProxiesBlock.Extract(flat)!, listeners, "fixture-pipe", "fixture-password");
        Check("yaml proxies preserved", yaml.Contains(string.Join(Environment.NewLine, flat.Skip(1).Take(3))));
        Check("yaml listener names quoted", scalars.All(s => yaml.Contains("  proxy: " + s.Item2)));
        Check("yaml all listeners authenticated", yaml.Split("  users:").Length - 1 == listeners.Length
            && yaml.Split("  - username: aeg").Length - 1 == listeners.Length && yaml.Split("    password: \"fixture-password\"").Length - 1 == listeners.Length);
        Check("yaml only reject rule", yaml.Split("rules:").Length == 2 && yaml.Split("rules:")[1].Trim() == "- MATCH,REJECT");
        Check("yaml safe defaults", yaml.Contains("allow-lan: false") && yaml.Contains("dns:\n  enable: true") && !yaml.Contains("enhanced-mode: fake-ip") /* W45 */ && yaml.Contains("listen: 127.0.0.1"));
        Check("pipe exact before prefix", PipeDiscovery.Match("fixture", ["fixture-suffix", "fixture"]) == "fixture");
        Check("pipe prefix", PipeDiscovery.Match("fixture", ["other", "fixture-suffix"]) == "fixture-suffix");
        Check("pipe absent", PipeDiscovery.Match("fixture", ["other", "fixturex"]) is null);

        var fake = new ParallelAssessmentFake();
        var callbacks = new List<AssessedNode>();
        var result = NodeAssessment.RunParallel(fake, ["excluded"], completed: n => callbacks.Add(n));
        Check("parallel callbacks once per node", callbacks.Count == 42 && callbacks.Select(n => n.Name).Distinct().Count() == 42 && result.Nodes.Count == 42);
        Check("parallel two delays each", fake.Delays.Count == 42 && fake.Delays.Values.All(c => c == 2));
        Check("parallel failed delays skip lookup", !fake.Lookups.ContainsKey("down"));
        Check("parallel lookup retries once", fake.Lookups["retry"] == 2 && result.Nodes.Single(n => n.Name == "retry").Eligible);
        Check("parallel concurrency at most sixteen", fake.Peak is > 1 and <= 16 && fake.Active == 0);
        Check("parallel filter shared", !result.Nodes.Any(n => n.Name.StartsWith("AEG-") || n.Name.Contains("excluded")));

        using var cancel = new CancellationTokenSource();
        using var release = new ManualResetEventSlim();
        var streaming = new StreamingAssessmentFake(release);
        var streamed = new List<AssessedNode>();
        AssessmentRunResult partial;
        try
        {
            partial = NodeAssessment.RunParallel(streaming, [], completed: n => { streamed.Add(n); cancel.Cancel(); }, cancellationToken: cancel.Token);
            Check("parallel streams before others finish", streamed.Count == 1 && !release.IsSet);
            Check("parallel cancel retains partial", partial.Stopped && !partial.TimedOut && partial.Nodes.Count == 1);
        }
        finally { release.Set(); }
        Check("parallel cancellation workers finish", streaming.Finished.Wait(TimeSpan.FromSeconds(2)));
        Check("parallel no callbacks after return", streamed.Count == 1);

        using var timeoutRelease = new ManualResetEventSlim();
        var timeoutFake = new StreamingAssessmentFake(timeoutRelease);
        try
        {
            var timed = NodeAssessment.RunParallel(timeoutFake, [], limit: TimeSpan.FromMilliseconds(150));
            Check("parallel time limit retains partial", timed.TimedOut && !timed.Stopped && timed.Nodes.Count == 1);
        }
        finally { timeoutRelease.Set(); }
        Check("parallel timeout workers finish", timeoutFake.Finished.Wait(TimeSpan.FromSeconds(2)));
        var untouched = new ParallelAssessmentFake();
        var noTime = NodeAssessment.RunParallel(untouched, [], limit: TimeSpan.Zero);
        Check("parallel startup consumed budget does not probe", noTime.TimedOut && noTime.Nodes.Count == 0 && untouched.Delays.IsEmpty);
        using var preCancelled = new CancellationTokenSource(); preCancelled.Cancel();
        var noStart = NodeAssessment.RunParallel(untouched, [], cancellationToken: preCancelled.Token);
        Check("parallel cancelled session never starts workers", noStart.Stopped && untouched.Delays.IsEmpty);
    }

    private sealed class ParallelAssessmentFake : IParallelNodeAssessmentRuntime
    {
        public readonly ConcurrentDictionary<string, int> Delays = new(), Lookups = new();
        public int Active, Peak;
        public IReadOnlyList<string> ListNodes() => Enumerable.Range(0, 40).Select(i => "fixture-" + i).Concat(["down", "retry", "AEG-filtered", "excluded"]).ToArray();
        public int? Delay(string name)
        {
            var call = Delays.AddOrUpdate(name, 1, (_, count) => count + 1);
            if (call == 1)
            {
                var active = Interlocked.Increment(ref Active);
                int previous;
                do { previous = Peak; } while (active > previous && Interlocked.CompareExchange(ref Peak, active, previous) != previous);
            }
            Thread.Sleep(5);
            if (name != "down") return 12;
            if (call == 2) Interlocked.Decrement(ref Active);
            return null;
        }
        public EgressInfo? Lookup(string name)
        {
            var call = Lookups.AddOrUpdate(name, 1, (_, count) => count + 1);
            if (name == "retry" && call == 1) return null;
            Interlocked.Decrement(ref Active);
            return new("", "JP", "AS1");
        }
    }

    private sealed class StreamingAssessmentFake(ManualResetEventSlim release) : IParallelNodeAssessmentRuntime
    {
        public readonly ManualResetEventSlim Finished = new();
        private readonly ManualResetEventSlim _blocked = new();
        public IReadOnlyList<string> ListNodes() => ["fast", "blocked"];
        public int? Delay(string name) => 1;
        public EgressInfo? Lookup(string name)
        {
            if (name == "blocked") { _blocked.Set(); release.Wait(); Finished.Set(); }
            else _blocked.Wait(TimeSpan.FromSeconds(2));
            return new("", "JP", "AS1");
        }
    }
}
