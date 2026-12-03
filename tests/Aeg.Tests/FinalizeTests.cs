using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;
using System.Text;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestFinalizeChecks()
    {
        var outer = new GroupSnapshot(new[] { ClashProvisioner.PinnedGroupName, "REJECT" }, ClashProvisioner.PinnedGroupName);
        var inner = new GroupSnapshot(new[] { "node", "REJECT" }, "node");
        Check("finalize protected path", FinalizeChecks.ProtectedPath(outer, inner, "node", "REJECT"));
        Check("finalize rejects safe mode", !FinalizeChecks.Script(ScriptState.Current, true, true, true));
        Check("finalize current script", FinalizeChecks.Script(ScriptState.Current, false, true, true));
        TestFinalizeWorkflow();
    }

    private sealed class FinalizeScope : IDisposable { public void Dispose() { } }
    private sealed class FakeFinalizeFiles : IFinalizeFiles
    {
        public Dictionary<string, byte[]> Data = new();
        public List<string> Writes = new();
        public string? FailWrite;
        public bool Exists(string path) => Data.ContainsKey(path);
        public byte[] Read(string path) => Data[path];
        public void Write(string path, byte[] content)
        {
            Writes.Add(path);
            if (path == FailWrite) throw new IOException("write failed");
            Data[path] = content;
        }
        public void Delete(string path) => Data.Remove(path);
    }
    private sealed class FakeFinalizeRuntime(FinalizeRuntime state) : IFinalizeRuntime
    {
        public FinalizeRuntime State = state;
        public Queue<EgressInfo?> Observations = new();
        public Queue<bool> Restarts = new();
        public int Reads, Probes, RestartCount, Windows;
        public IDisposable Maintenance() { Windows++; return new FinalizeScope(); }
        public bool Restart() { RestartCount++; return Restarts.Count == 0 || Restarts.Dequeue(); }
        public FinalizeRuntime Read() { Reads++; return State; }
        public EgressInfo? Observe(int port)
        {
            if (port != 7901) throw new Exception("wrong port");
            Probes++;
            return Observations.Count == 0 ? new("192.0.2.1", "US", "AS64500") : Observations.Dequeue();
        }
    }

    private static void TestFinalizeWorkflow()
    {
        (GuardConfig Config, FakeFinalizeFiles Files, FakeFinalizeRuntime Runtime) Fixture()
        {
            var c = Bootstrap.CreateDraft("verge.exe", "verge", "script.js", "config.json");
            c.SetupStage = "nodes-selected";
            c.Mihomo.PinnedEgress = "node";
            c.Egress.AllowedAsns.Add("AS64500"); c.Egress.AllowedCountries.Add("US");
            var listeners = new[] {
                new RuntimeListener { Name = c.Mihomo.ProtectedListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7901, Proxy = ClashProvisioner.ProtectedGroupName },
                new RuntimeListener { Name = c.Mihomo.ProbeListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7902, Proxy = ClashProvisioner.ProbeGroupName },
                new RuntimeListener { Name = c.Mihomo.ToolsListener.Name, Type = "mixed", Listen = "127.0.0.1", Port = 7903 } };
            var rules = c.Mihomo.ProtectedProcessPatterns.Select(p => new RuntimeRule("ProcessPathRegex", p, "REJECT"))
                .Concat(c.Dns.BlockedDomains().Select(d => new RuntimeRule("DomainSuffix", d, "REJECT")))
                .Concat(c.Dns.EffectiveBlockedCidrs().Select(cidr => new RuntimeRule(DnsSection.CidrRuleType(cidr), cidr, "REJECT")))
                .Append(new RuntimeRule("IN-NAME", c.Mihomo.ToolsListener.Name, ClashProvisioner.ToolsGroupName)).ToArray();
            var runtime = new FakeFinalizeRuntime(new(listeners,
                new(new[] { ClashProvisioner.PinnedGroupName, "REJECT" }, ClashProvisioner.PinnedGroupName),
                new(new[] { "node", "REJECT" }, "node"), new(new[] { "REJECT" }, "REJECT"), false, rules, "always", ScriptState.Current));
            var files = new FakeFinalizeFiles();
            files.Data["script.js"] = Encoding.UTF8.GetBytes("original");
            files.Data["config.json"] = Encoding.UTF8.GetBytes("{\"setupStage\":\"nodes-selected\",\"preserved\":42}");
            files.Data[Path.Combine("data", "install-manifest.json")] = Encoding.UTF8.GetBytes("{\"State\":\"committed\"}");
            files.Data[Path.Combine("data", "clash-backup", "bootstrap-good.js")] = Encoding.UTF8.GetBytes("bootstrap");
            return (c, files, runtime);
        }
        FinalizeResult Run((GuardConfig Config, FakeFinalizeFiles Files, FakeFinalizeRuntime Runtime) f)
            => Aeg.Core.Install.Finalize.Run(f.Config, "data", f.Runtime, files: f.Files, acquireLock: () => new FinalizeScope());
        var last = Path.Combine("data", "clash-backup", "last-good.js");
        void Failed(string name, (GuardConfig Config, FakeFinalizeFiles Files, FakeFinalizeRuntime Runtime) f, bool rollback = true)
        {
            var result = Run(f);
            Check("finalize " + name, !result.Ok && result.RolledBack && result.RollbackSucceeded == rollback &&
                f.Config.SetupStage == "nodes-selected" && !f.Files.Writes.Contains(last) &&
                Encoding.UTF8.GetString(f.Files.Read("config.json")).Contains("nodes-selected") &&
                (!rollback || Encoding.UTF8.GetString(f.Files.Read("script.js")) == "bootstrap"));
        }
        var success = Fixture();
        Check("finalize workflow success", Run(success).Ok && success.Config.SetupStage is null && success.Files.Exists(last) &&
            !Encoding.UTF8.GetString(success.Files.Read("config.json")).Contains("setupStage") &&
            Encoding.UTF8.GetString(success.Files.Read("config.json")).Contains("preserved") &&
            Encoding.UTF8.GetString(success.Files.Read(Path.Combine("data", "install-manifest.json"))).Contains("finalizations"));
        var mutations = new List<(string, Func<FinalizeRuntime, FinalizeRuntime>)>();
        for (var i = 0; i < 3; i++)
        {
            var index = i;
            mutations.Add(("listener " + i, s => s with { Listeners = s.Listeners.Where((_, n) => n != index).ToArray() }));
        }
        mutations.AddRange(new (string, Func<FinalizeRuntime, FinalizeRuntime>)[] {
            ("outer", s => s with { Protected = s.Protected! with { Now = "REJECT" } }),
            ("inner", s => s with { Pinned = s.Pinned! with { Now = "REJECT" } }),
            ("safe", s => s with { SafeMode = true }),
            ("process", s => s with { Rules = s.Rules.Where(r => r.Type != "ProcessPathRegex").ToArray() }),
            ("domain", s => s with { Rules = s.Rules.Where(r => r.Type != "DomainSuffix").ToArray() }),
            ("in-name", s => s with { Rules = s.Rules.Reverse().ToArray() }),
            ("find-process", s => s with { FindProcessMode = "off" }),
            ("PF05", s => s with { Probe = new(new[] { "DIRECT" }, "DIRECT") }),
            ("PF28", s => s with { Script = ScriptState.Stale }) });
        foreach (var (name, mutate) in mutations)
        {
            var f = Fixture(); f.Runtime.State = mutate(f.Runtime.State); Failed(name, f);
        }
        var retry = Fixture(); retry.Runtime.Observations.Enqueue(null); retry.Runtime.Observations.Enqueue(new("192.0.2.1", null, null));
        Check("finalize unknown twice allowed", Run(retry).Ok && retry.Runtime.Probes == 3);
        var unknown = Fixture(); for (var i = 0; i < 3; i++) unknown.Runtime.Observations.Enqueue(null);
        Failed("unknown exhausted", unknown); Check("finalize three probes", unknown.Runtime.Probes == 3);
        var rejected = Fixture(); rejected.Runtime.Observations.Enqueue(new("192.0.2.1", "US", "AS64501"));
        Failed("rejected", rejected); Check("finalize rejected no retry", rejected.Runtime.Probes == 1);
        var restart = Fixture(); restart.Runtime.Restarts.Enqueue(false); Failed("restart", restart);
        var rollback = Fixture(); rollback.Runtime.Restarts.Enqueue(false); rollback.Runtime.Restarts.Enqueue(false); Failed("rollback restart", rollback, false);
        var writeFail = Fixture(); writeFail.Runtime.Restarts.Enqueue(false); writeFail.Files.FailWrite = "script.js"; Failed("rollback write", writeFail, false);
        var locked = Fixture();
        var lockedResult = Aeg.Core.Install.Finalize.Run(locked.Config, "data", locked.Runtime, files: locked.Files, acquireLock: () => null);
        Check("finalize lock no mutations", !lockedResult.Ok && lockedResult.Step == "lock" && locked.Files.Writes.Count == 0 && locked.Runtime.Windows == 0);
        var stage = Fixture(); stage.Config.SetupStage = "bootstrap";
        Check("finalize rejects stage", !Run(stage).Ok && stage.Files.Writes.Count == 0);
    }
}
