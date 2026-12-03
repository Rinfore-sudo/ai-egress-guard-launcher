using System.Text.Json;
using System.Runtime.InteropServices;
using Aeg.Core.Policy;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestNrptNative()
    {
        var store = new FakeNrptStore();
        var result = NrptRotation.Apply(store, [".claude.ai", ".anthropic.com"], "127.0.0.1");
        Check("nrpt native add verify delete order", result.Ok && store.Events.SequenceEqual(["rules", "add:.claude.ai", "add:.anthropic.com", "flush", "effective", "delete:old", "flush", "effective"]));
        Check("nrpt native unrelated and mixed namespace rules retained", !store.Events.Contains("delete:other") && !store.Events.Contains("delete:mixed"));
        var failed = new FakeNrptStore { Verified = false };
        Check("nrpt native verification failure preserves old", !NrptRotation.Apply(failed, [".claude.ai"], "127.0.0.1").Ok && !failed.Events.Contains("delete:old") && failed.Events.Contains("delete:new-.claude.ai"));
        var exception = new FakeNrptStore { ThrowOnSecondAdd = true };
        try { NrptRotation.Apply(exception, [".claude.ai", ".anthropic.com"], "127.0.0.1"); } catch (COMException) { }
        Check("nrpt native add exception preserves old and removes partial", !exception.Events.Contains("delete:old") && exception.Events.Contains("delete:new-.claude.ai"));
        foreach (bool throws in new[] { true, false })
        {
            var native = new FakeNrptBackend { Throws = throws, Ok = false };
            var ps = new FakeNrptBackend();
            var audits = new List<string>();
            var backend = new NrptBackendFallback(native, ps, (op, reason) => audits.Add("nrpt_backend_fallback:" + op + ":" + reason));
            var applied = backend.Execute(b => b.Apply([".claude.ai"], "127.0.0.1"));
            Check("nrpt native fallback " + (throws ? "COM exception" : "verification"), applied.Ok && applied.Detail.Contains("（已改用 PowerShell 方式）") && native.Writes == 1 && ps.Writes == 1 && audits.Count == 1
                && audits[0].Contains(throws ? "COMException" : "verification_failed"));
        }
        var untouched = new FakeNrptBackend(); var auditCount = 0;
        var successful = new NrptBackendFallback(new FakeNrptBackend(), untouched, (_, _) => auditCount++);
        Check("nrpt native success no fallback", successful.Execute(b => b.Remove()).Ok && untouched.Writes == 0 && auditCount == 0);
        var readFallback = new NrptBackendFallback(new FakeNrptBackend { Throws = true }, untouched, (_, _) => auditCount++);
        Check("nrpt native nonadmin read fallback audited", readFallback.Read().Count == 1 && untouched.Reads == 1 && auditCount == 1);

        // Microsoft Learn Get-DnsClientNrptPolicy example 2, projected to JSON properties.
        // https://learn.microsoft.com/en-us/powershell/module/dnsclient/get-dnsclientnrptpolicy#example-2-get-the-effective-nrpt-policy
        using var sample = JsonDocument.Parse("""
        [{"Namespace":"nls.corp.contoso.com","QueryPolicy":"QueryIPv6Only","NameServers":null},
         {"Namespace":".corp.contoso.com","DirectAccessDnsServers":["2001:db8:1::2","2001:db8:2::20","2001:db8:6::6"],"NameServers":null}]
        """);
        var parsed = NrptEffectiveRule.Parse(sample.RootElement);
        Check("nrpt native real policy sample namespaces and empty servers", parsed.Count == 2 && parsed[1].Namespace == "corp.contoso.com" && parsed.All(p => p.Servers.Count == 0));
        Check("nrpt native DirectAccess servers cannot satisfy local redirection", !NrptRotation.Covers(parsed, ".corp.contoso.com", "127.0.0.1"));
        using var synthetic = JsonDocument.Parse("""
        {"effective":[{"namespace":".CLAUDE.AI.","servers":["127.0.0.1"]},{"namespace":".anthropic.com","servers":"::1"}]}
        """);
        var loopback = NrptEffectiveRule.Parse(synthetic.RootElement);
        Check("nrpt native projection array scalar IPv4 IPv6", NrptRotation.Covers(loopback, "claude.ai", "127.0.0.1") && NrptRotation.Covers(loopback, ".anthropic.com", "0:0:0:0:0:0:0:1"));
        Check("nrpt native wrong server or conflicting effective entry rejected", !NrptRotation.Covers(loopback, "claude.ai", "192.0.2.1") && !NrptRotation.Covers(loopback.Append(new("claude.ai", ["192.0.2.1"])).ToArray(), "claude.ai", "127.0.0.1"));
    }

    private sealed class FakeNrptStore : INrptStore
    {
        public readonly List<string> Events = [];
        public bool Verified = true, ThrowOnSecondAdd;
        private int adds;
        public IReadOnlyList<NrptStoredRule> Rules() { Events.Add("rules"); return [new("old", "AEG", [".claude.ai"]), new("other", "OTHER", [".claude.ai"]), new("mixed", "AEG", [".claude.ai", ".unrelated.test"])]; }
        public string Add(string ns, string host) { Events.Add("add:" + ns); if (++adds == 2 && ThrowOnSecondAdd) throw new COMException(); return "new-" + ns; }
        public void Delete(string id) => Events.Add("delete:" + id);
        public void Flush() => Events.Add("flush");
        public IReadOnlyList<NrptEffectiveRule> Effective() { Events.Add("effective"); return Verified ? [new(".claude.ai", ["127.0.0.1"]), new(".anthropic.com", ["127.0.0.1"])] : []; }
    }
    private sealed class FakeNrptBackend : INrptBackend
    {
        public bool Throws, Ok = true;
        public int Writes, Reads;
        public PolicyResult Apply(IReadOnlyList<string> ns, string host) { Writes++; if (Throws) throw new COMException(); return new(Ok, "fake", []); }
        public PolicyResult Remove() => Apply([], "");
        public IReadOnlyList<NrptEffectiveRule> Read() { Reads++; if (Throws) throw new COMException(); return [new(".claude.ai", ["127.0.0.1"])]; }
    }
}
