using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using System.Text.Json;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class HostBackend : IClashHost
    {
        public readonly List<string> Calls = new();
        public HostResult Result = new(false, "fixture", "fixture");
        public HostSnapshot Snapshot = new("verge", ScriptState.Stale, true, false, "fixture");
        public (int Timeout, bool Protected) RestartArgs;
        public bool Overwrite;
        public string? Mode;
        public (string Group, string Now)[]? Selections;
        private HostResult Run(string name) { Calls.Add(name); return Result; }
        public HostSnapshot Inspect() { Calls.Add("inspect"); return Snapshot; }
        public HostResult WriteConfig(bool value) { Overwrite = value; return Run("write"); }
        public HostResult Restart(int timeout = 30, bool expectProtected = true) { RestartArgs = (timeout, expectProtected); return Run("restart"); }
        public HostResult FinalizeRuntime() => Run("finalize");
        public bool RuntimeHealthy() { Calls.Add("healthy"); return false; }
        public void SaveLastGood() => Calls.Add("save");
        public HostResult Rollback() => Run("rollback");
        public HostResult RestartAndVerify() => Run("verify");
        public bool PersistMode(string mode) { Mode = mode; Calls.Add("mode"); return false; }
        public bool PersistSelection(params (string Group, string Now)[] selections) { Selections = selections; Calls.Add("selection"); return false; }
    }
    private static void TestClashHost()
    {
        var c = new GuardConfig();
        Check("B3 default host verge", ClashHost.For(c) is VergeClashHost);
        c.Clash.Mode = "builtin";
        Check("B3 explicit builtin host", ClashHost.For(c) is BuiltinClashHost);
        var backend = new HostBackend(); var host = new VergeClashHost(backend);
        Check("B3 verge inspect delegated", ReferenceEquals(host.Inspect(), backend.Snapshot));
        Check("B3 verge write delegated", ReferenceEquals(host.WriteConfig(true), backend.Result) && backend.Overwrite);
        Check("B3 verge restart delegated", ReferenceEquals(host.Restart(17, false), backend.Result) && backend.RestartArgs == (17, false));
        Check("B3 verge finalize delegated", ReferenceEquals(host.FinalizeRuntime(), backend.Result));
        Check("B3 verge healthy delegated", !host.RuntimeHealthy());
        host.SaveLastGood();
        Check("B3 verge rollback delegated", ReferenceEquals(host.Rollback(), backend.Result));
        Check("B3 verge verify delegated", ReferenceEquals(host.RestartAndVerify(), backend.Result));
        Check("B3 verge mode delegated", !host.PersistMode("global") && backend.Mode == "global");
        var selections = new[] { ("group", "fixture"), ("probe", "REJECT") };
        Check("B3 verge selections delegated", !host.PersistSelection(selections) && ReferenceEquals(selections, backend.Selections));
        Check("B3 verge exactly one side effect per operation", backend.Calls.SequenceEqual(new[] { "inspect", "write", "restart", "finalize", "healthy", "save", "rollback", "verify", "mode", "selection" }));
        var builtin = ClashHost.For(c);
        Check("B3 builtin persistence does not use Verge", builtin.PersistMode("rule") && builtin.PersistSelection(selections));
        foreach (var mode in new[] { "global", "direct", "unknown", "RULE", "rule" })
            Check("B3 builtin mode drift " + mode, ModePolicy.MustRestore(c, mode, "fixture") == !mode.Equals("rule", StringComparison.OrdinalIgnoreCase));
        Check("B3 verge global policy unchanged", !ModePolicy.MustRestore(new GuardConfig(), "global", "fixture") && ModePolicy.MustRestore(new GuardConfig(), "global", "DIRECT"));
        c.Path = Path.Combine(Path.GetTempPath(), "aeg-no-owner-" + Guid.NewGuid() + ".json");
        foreach (var command in Enum.GetValues<HostCommand>())
        {
            var reply = BuiltinHostChannel.Send(command, c.Path);
            Check("B3 CLI no owner " + command, !reply.Result.Ok && reply.Result.Code == "owner-required" && reply.Snapshot is null);
            Check("B3 local no owner " + command, BuiltinHostChannel.Execute(command, c).Result.Code == "owner-required");
        }
        Check("B3 core refuses detached start", CoreHost.EnsureStarted(c).Code == "owner-required");
        Check("B3 core refuses unowned stop", CoreHost.Stop(c).Code == "owner-required");
        var dispatched = new List<(HostCommand, bool)>();
        var remoteResult = new HostResult(true, "remote", "fixture");
        var remote = new BuiltinClashHost(c, (command, overwrite) => { dispatched.Add((command, overwrite)); return new(remoteResult, null); });
        Check("B3 owner dispatch preserves reply", ReferenceEquals(remote.WriteConfig(true), remoteResult)
            && ReferenceEquals(remote.Restart(), remoteResult) && ReferenceEquals(remote.Rollback(), remoteResult)
            && ReferenceEquals(remote.FinalizeRuntime(), remoteResult) && ReferenceEquals(remote.RestartAndVerify(), remoteResult));
        Check("B3 owner dispatch maps fixed commands", dispatched.SequenceEqual(new[] { (HostCommand.Apply, true), (HostCommand.Restart, false),
            (HostCommand.Rollback, false), (HostCommand.Finalize, false), (HostCommand.Restart, false) }));
        Check("B3 builtin rejects general route before any IO", !GeneralRoute.Apply(c, "node", "fixture", new AuditLog(Path.GetTempPath())).Ok);
        Check("B3 builtin rejects system proxy writes", !SystemProxy.Set(c, true).Ok && !SystemProxy.SetQuick(c, true, 7903).Ok);
        Check("B3 core strips inherited proxies", !CoreRuntime.EnvironmentBlock().Keys.Any(k => new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY" }.Contains(k, StringComparer.OrdinalIgnoreCase)));
        foreach (var failure in new[] { "select", "readback", "save" })
        {
            using var transport = new ToolsTransport { Failure = failure };
            using var client = new MihomoClient(transport);
            var saved = false;
            var result = GeneralRoute.ApplyTools(c, "next", client, _ => { if (failure == "save") throw new IOException(); saved = true; });
            Check("B3 tools failure rolls back " + failure, !result.Ok && transport.Now == "previous" && !saved
                && transport.Selections.SequenceEqual(new[] { "next", "previous" }));
        }
    }
    private sealed class ToolsTransport : IMihomoTransport
    {
        public string Description => "fixture";
        public string? Failure;
        public string Now = "previous";
        public List<string> Selections = new();
        public MihomoResponse Send(string method, string path, string? body = null)
        {
            if (method == "PUT")
            {
                var wanted = JsonDocument.Parse(body!).RootElement.GetProperty("name").GetString()!;
                Selections.Add(wanted);
                if (Failure == "select" && wanted == "next") return new(500, "{}", new Dictionary<string, string>());
                Now = wanted;
            }
            var shown = Failure == "readback" && Now == "next" ? "wrong" : Now;
            return new(200, JsonSerializer.Serialize(new { all = new[] { "previous", "next" }, now = shown }), new Dictionary<string, string>());
        }
        public void Dispose() { }
    }
}
