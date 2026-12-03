using System.Reflection;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestAccountsW20a()
    {
        using var fixture = new AccountFixture();
        var config = Bootstrap.CreateBuiltinDraft("");
        config.Mihomo.PinnedEgress = "fixture";
        foreach (var owner in new[] { true, false })
        {
            config.Mihomo.OwnerRejectPaths = owner ? [] : [@"C:\Claude Desktop (test)\Claude.exe", @"C:\Code, test\claude.exe"];
            var yaml = BuiltinConfig.Build(config, ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]"));
            var path = Path.Combine(fixture.DirectoryPath, "w20a.yaml");
            File.WriteAllText(path, yaml);
            // Parse the generated YAML independently, preserving commas in regex payloads.
            var rules = Values(ReadYaml(yaml)["rules"]).Select(line =>
            {
                if (line.EndsWith(",no-resolve", StringComparison.Ordinal)) line = line[..^",no-resolve".Length];
                var first = line.IndexOf(','); var last = line.LastIndexOf(',');
                var type = line[..first] switch
                { "PROCESS-PATH-REGEX" => "ProcessPathRegex", "DOMAIN-SUFFIX" => "DomainSuffix", "IP-CIDR" => "IPCIDR", "IP-CIDR6" => "IPCIDR6", "IN-NAME" => "InboundName", "MATCH" => "Match", var other => other };
                return new RuntimeRule(type, first == last ? "" : line[(first + 1)..last], line[(last + 1)..]);
            }).ToArray();
            var probe = new GroupSnapshot(["REJECT", "fixture"], "REJECT");
            var tools = new GroupSnapshot(["DIRECT", "fixture"], "DIRECT");
            var state = new FinalizeRuntime(RuntimeListeners.TryLoad(path),
                new(["REJECT", ClashProvisioner.PinnedGroupName], ClashProvisioner.PinnedGroupName),
                new(["fixture"], "fixture"), probe, false, rules, "always", ScriptState.Current);
            var failure = Aeg.Core.Install.Finalize.ValidateRuntime(config, state);
            Check("accounts W20a generated rules pass ValidateRuntime owner=" + owner, failure is null);
            Check("accounts W20a PF28 generated config owner=" + owner, Preflight.EvaluateBuiltinConfig(
                new("builtin", ScriptState.Current, true, true, "fixture"), failure is null).Status == CheckStatus.Pass);
            Check("accounts W20a PF26 generated config owner=" + owner,
                Preflight.EvaluateBuiltinAuxiliary(config, state.Listeners, probe, tools, rules, "always").Status == CheckStatus.Pass);
            Check("accounts W20a PF25 RT16 rejection checks owner=" + owner,
                ClaudeRejectRules.EvaluateProcessRules(rules, BuiltinConfig.ProcessPatterns(config), "REJECT", out _)
                && ClaudeRejectRules.Evaluate(rules, config.Dns.BlockedDomains(), "REJECT", out _));
            using var facts = JsonDocument.Parse(JsonSerializer.Serialize(new
            { nrptEffective = config.Dns.NrptNamespaces().Select(ns => new { @namespace = ns, servers = new[] { "127.0.0.1" } }) }));
            Check("accounts W20a PF16 independent of account rules owner=" + owner,
                Preflight.EvaluateBuiltinNrpt(config, facts.RootElement).Status == CheckStatus.Pass);
            var ctx = new PreflightContext { Config = config, Facts = facts.RootElement };
            // W43 D6: the method is internal now and takes whether the system DNS protection passed.
            var pf25 = Preflight.CheckOrdinaryAppsBlocked(ctx, systemDnsProtected: true);
            Check("accounts W20a builtin PF25 permits account owner=" + owner, !pf25.BlocksLaunch);
            if (owner) continue;
            foreach (var mutation in new[] { rules.Skip(1).ToArray(), rules.Reverse().ToArray(),
                rules.Select((r, i) => i == 0 ? r with { Proxy = "DIRECT" } : r).ToArray(),
                rules.Select((r, i) => i == 0 ? r with { Payload = "wrong" } : r).ToArray() })
            {
                Check("accounts W20a altered owner rule fails PF28", Aeg.Core.Install.Finalize.ValidateRuntime(config, state with { Rules = mutation }) is not null);
                Check("accounts W20a altered owner rule fails PF26", Preflight.EvaluateBuiltinAuxiliary(config, state.Listeners, probe, tools, mutation, "always").BlocksLaunch);
            }
        }

        using (var f = new AccountFixture())
        {
            var fake = f.Fake("check");
            var result = fake.Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("accounts W20a failed FullCheck rolls back without browser launch", !result.Ok && result.Recovered && f.CompleteFrom
                && !fake.Calls.Contains("launch") && !fake.Calls.Contains("open") && !f.Store.HasJournal);
        }
        using (var f = new AccountFixture())
        {
            var fake = f.Fake(); var checkedBeforeCommit = false;
            fake.CheckAction = () => checkedBeforeCommit = f.Store.Active().Active == f.From.Id && f.Machine.Gated && f.Machine.Browser is null;
            var result = fake.Transaction(step => fake.Calls.Add("journal:" + step)).SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("accounts W20a FullCheck before commit open and Launch", result.Ok && checkedBeforeCommit && fake.Calls.Count(c => c == "check") == 1
                && fake.Calls.IndexOf("check") < fake.Calls.IndexOf("journal:active-committed")
                && fake.Calls.IndexOf("journal:active-committed") < fake.Calls.IndexOf("open") && fake.Calls.IndexOf("open") < fake.Calls.IndexOf("launch"));
            Check("accounts W20a browser verification then 7901 then completion", fake.Calls.IndexOf("launch") < fake.Calls.IndexOf("verify")
                && fake.Calls.IndexOf("verify") < fake.Calls.IndexOf("browser-path") && fake.Calls.IndexOf("browser-path") < fake.Calls.IndexOf("completed"));
        }
        using (var f = new AccountFixture())
        {
            var fake = f.Fake("browser-path");
            var result = fake.Transaction().SwitchAsync(f.To.Id).GetAwaiter().GetResult();
            Check("accounts W20a post launch 7901 failure rolls back", !result.Ok && result.Recovered && f.CompleteFrom && !f.Store.HasJournal);
        }
        using (var f = new AccountFixture())
        {
            try { f.Fake().Transaction(step => { if (step == "active-committed") throw new OperationCanceledException(); }).SwitchAsync(f.To.Id).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { }
            var fake = f.Fake("check");
            var result = new AccountRecovery(fake.Transaction()).RecoverAsync().GetAwaiter().GetResult();
            Check("accounts W20a recovery rechecks before Launch", result.Recovered && f.CompleteFrom && !fake.Calls.Contains("launch") && !fake.Calls.Contains("open"));
        }
    }
}
