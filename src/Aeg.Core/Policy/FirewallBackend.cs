using System.Collections;
using System.Runtime.InteropServices;
using System.Text.Json;
using Aeg.Core.Win;
using CoverageRule = Aeg.Core.Policy.FirewallPolicy.CoverageRule;

namespace Aeg.Core.Policy;

public interface IFirewallBackend
{
    PolicyResult Apply(IReadOnlyList<FirewallRuleSpec> rules);
    PolicyResult Remove();
    IReadOnlyList<CoverageRule> Read();
}

public sealed class FirewallBackendFallback(IFirewallBackend native, IFirewallBackend powershell, Action<string, string> audit)
{
    public PolicyResult Execute(Func<IFirewallBackend, PolicyResult> operation)
    {
        string reason;
        try
        {
            var result = operation(native);
            if (result.Ok) return result;
            reason = "verification_failed: " + result.Detail;
        }
        catch (Exception ex) { reason = ex.GetType().Name + ": " + ex.HResult; }
        audit("write", reason);
        var fallback = operation(powershell);
        return fallback with { Detail = fallback.Detail + "（已改用 PowerShell 方式）" };
    }

    public IReadOnlyList<CoverageRule> Read()
    {
        try { return native.Read(); }
        catch (Exception ex)
        {
            audit("read", ex.GetType().Name + ": " + ex.HResult);
            return powershell.Read();
        }
    }
}

public sealed record FirewallRotationStep(string Operation, int Index, string Name, string PreviousName = "");
public sealed record FirewallRotationPlan(IReadOnlyList<FirewallRotationStep> Forward, IReadOnlyList<FirewallRotationStep> Rollback);

public static class FirewallNativeRules
{
    public static FirewallRotationPlan Plan(IReadOnlyList<CoverageRule> old, IReadOnlyList<FirewallRuleSpec> desired, string generation)
    {
        var renames = old.Select((r, i) => new FirewallRotationStep("rename", i, r.Name + "-old-" + generation + "-" + i, r.Name)).ToArray();
        return new(renames.Concat(desired.Select((r, i) => new FirewallRotationStep("create", i, r.Name)))
                .Append(new("verify", -1, ""))
                .Concat(renames.Select(r => r with { Operation = "delete-old" })).ToArray(),
            desired.Select((r, i) => new FirewallRotationStep("delete-new", i, r.Name)).Reverse()
                .Concat(renames.Reverse().Select(r => r with { Operation = "restore" })).ToArray());
    }

    public static bool Matches(CoverageRule actual, FirewallRuleSpec expected) =>
        actual.Name.Equals(expected.Name, StringComparison.OrdinalIgnoreCase) &&
        actual.Grouping.Equals(FirewallPolicy.GroupName, StringComparison.OrdinalIgnoreCase) &&
        (actual.Program.Equals(expected.Program, StringComparison.OrdinalIgnoreCase) || FirewallPolicy.IsAnyProgram(actual.Program) && FirewallPolicy.IsAnyProgram(expected.Program)) &&
        actual.Direction.Equals(expected.Direction, StringComparison.OrdinalIgnoreCase) &&
        actual.Action.Equals(expected.Action, StringComparison.OrdinalIgnoreCase) && actual.Enabled && actual.Profiles == int.MaxValue &&
        actual.Remote.Select(FirewallPolicy.NormalizeRemote).ToHashSet(StringComparer.OrdinalIgnoreCase)
            .SetEquals(expected.Remote.Select(FirewallPolicy.NormalizeRemote));
}

public sealed class ComFirewallBackend : IFirewallBackend
{
    private static dynamic Create(string progId) => Activator.CreateInstance(Type.GetTypeFromProgID(progId, true)!)!;
    private static void Release(object? value) { if (value is not null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value); }

    private static CoverageRule Snapshot(object value)
    {
        dynamic rule = value;
        // A rule for every program has no ApplicationName (null).
        return new((string)rule.Name, (string?)rule.ApplicationName ?? FirewallPolicy.AnyProgram,
            (int)rule.Direction == 2 ? "Outbound" : "Inbound", (int)rule.Action == 0 ? "Block" : "Allow",
            (bool)rule.Enabled, ((string)rule.RemoteAddresses).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            (string)rule.Grouping, (int)rule.Profiles);
    }

    // Keep object identities for duplicate display names; never remove an old rule by its original name.
    private static List<object> Owned(object rules)
    {
        var result = new List<object>();
        try
        {
            foreach (var item in (IEnumerable)rules)
            {
                bool keep = false;
                try { keep = string.Equals((string)((dynamic)item).Grouping, FirewallPolicy.GroupName, StringComparison.OrdinalIgnoreCase); }
                finally { if (!keep) Release(item); }
                if (keep) result.Add(item);
            }
            return result;
        }
        catch { foreach (var item in result) Release(item); throw; }
    }

    public IReadOnlyList<CoverageRule> Read()
    {
        dynamic policy = Create("HNetCfg.FwPolicy2");
        object? rules = null;
        var owned = new List<object>();
        try
        {
            rules = policy.Rules;
            owned = Owned(rules);
            return owned.Select(Snapshot).ToArray();
        }
        finally { foreach (var item in owned) Release(item); Release(rules); Release(policy); }
    }

    public PolicyResult Apply(IReadOnlyList<FirewallRuleSpec> desired)
    {
        if (!AdminCheck.IsElevated()) return new(false, "需要管理员权限", []);
        if (desired.Count == 0 || desired.Select(r => r.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() != desired.Count)
            return new(false, "规则为空或名称重复", []);
        dynamic policy = Create("HNetCfg.FwPolicy2");
        object? collection = null;
        var old = new List<object>();
        var renamed = new HashSet<int>();
        var attempted = new HashSet<int>();
        bool verified = false;
        FirewallRotationPlan? plan = null;
        try
        {
            collection = policy.Rules;
            dynamic rules = collection;
            old = Owned(rules);
            plan = FirewallNativeRules.Plan(old.Select(Snapshot).ToArray(), desired, Guid.NewGuid().ToString("N"));
            foreach (var step in plan.Forward)
            {
                switch (step.Operation)
                {
                    case "rename":
                        renamed.Add(step.Index);
                        ((dynamic)old[step.Index]).Name = step.Name;
                        break;
                    case "create":
                        var spec = desired[step.Index];
                        dynamic rule = Create("HNetCfg.FWRule");
                        try
                        {
                            rule.Name = spec.Name;
                            rule.Grouping = FirewallPolicy.GroupName;
                            if (!FirewallPolicy.IsAnyProgram(spec.Program)) rule.ApplicationName = spec.Program;
                            rule.Direction = 2;
                            rule.Action = 0;
                            rule.Profiles = int.MaxValue;
                            rule.Enabled = true;
                            rule.Description = spec.Description;
                            rule.Protocol = 256;
                            rule.RemoteAddresses = string.Join(",", spec.Remote.Select(a => a.Equals("Any", StringComparison.OrdinalIgnoreCase) ? "*" : a));
                            attempted.Add(step.Index);
                            rules.Add(rule);
                        }
                        finally { Release(rule); }
                        break;
                    case "verify":
                        var readback = Read();
                        if (desired.Any(s => readback.Count(r => FirewallNativeRules.Matches(r, s)) != 1))
                            throw new InvalidOperationException("COM rule readback verification failed");
                        verified = true;
                        break;
                    case "delete-old": rules.Remove(step.Name); break;
                }
            }
            return new(true, $"已通过 COM 写入并核验 {desired.Count} 条规则", desired.Select(r => r.Name).ToArray());
        }
        catch (Exception failure)
        {
            var errors = new List<Exception> { failure };
            // Once verified, keep the new protection even if deleting obsolete rules fails partway.
            if (!verified && plan is not null)
                foreach (var step in plan.Rollback)
                    try
                    {
                        if (step.Operation == "delete-new" && attempted.Contains(step.Index)) ((dynamic)collection!).Remove(step.Name);
                        if (step.Operation == "restore" && renamed.Contains(step.Index)) ((dynamic)old[step.Index]).Name = step.PreviousName;
                    }
                    catch (Exception rollbackFailure) { errors.Add(rollbackFailure); }
            throw new AggregateException("COM firewall apply failed", errors);
        }
        finally { foreach (var item in old) Release(item); Release(collection); Release(policy); }
    }

    public PolicyResult Remove()
    {
        if (!AdminCheck.IsElevated()) return new(false, "需要管理员权限", []);
        dynamic policy = Create("HNetCfg.FwPolicy2");
        object? collection = null;
        var old = new List<object>();
        try
        {
            collection = policy.Rules;
            old = Owned(collection);
            foreach (dynamic rule in old)
            {
                var unique = "AEG-delete-" + Guid.NewGuid().ToString("N");
                rule.Name = unique;
                ((dynamic)collection).Remove(unique);
            }
            return Read().Count == 0 ? new(true, "已通过 COM 删除全部规则", []) : new(false, "COM 删除后仍有规则", []);
        }
        finally { foreach (var item in old) Release(item); Release(collection); Release(policy); }
    }
}

public sealed class PowerShellFirewallBackend : IFirewallBackend
{
    public PolicyResult Apply(IReadOnlyList<FirewallRuleSpec> rules)
    {
        if (!AdminCheck.IsElevated()) return new(false, "需要管理员权限", []);
        // Held open (no write / delete sharing) until PowerShell has exited: the rules an elevated
        // PowerShell writes must be the ones serialized here (W43 A2).
        using var spec = LockedTempFile.CreateJson("aeg-fw-", new { group = FirewallPolicy.GroupName, gen = Guid.NewGuid().ToString("N"), rules }, GuardConfig.JsonOptions);
        var result = ShellRunner.RunPowerShell(ApplyScript, spec.Path, 120000);
        if (!result.Ok) return new(false, "写入规则失败: " + result.StdErr.Trim(), []);
        var readback = Read();
        return new(rules.All(s => readback.Any(r => FirewallNativeRules.Matches(r, s))), "PowerShell ActiveStore 核验", readback.Select(r => r.Name).ToArray());
    }

    public PolicyResult Remove()
    {
        if (!AdminCheck.IsElevated()) return new(false, "需要管理员权限", []);
        var result = ShellRunner.RunPowerShell(RemoveScript, null, 60000);
        return new(result.Ok && Read().Count == 0, result.Ok ? "已移除规则组" : "移除失败: " + result.StdErr.Trim(), []);
    }

    public IReadOnlyList<CoverageRule> Read()
    {
        using var doc = ShellRunner.RunPowerShellJson(ReadScript, null, 60000);
        return WindowsFacts.Arr(doc.RootElement, "rules").Select(r => new CoverageRule(
            WindowsFacts.Str(r, "displayName"), WindowsFacts.Str(r, "program"), WindowsFacts.Str(r, "direction"),
            WindowsFacts.Str(r, "action"), WindowsFacts.Str(r, "enabled").Equals("True", StringComparison.OrdinalIgnoreCase),
            WindowsFacts.StrArr(r, "remote"), WindowsFacts.Str(r, "grouping"),
            WindowsFacts.Str(r, "profiles") == "Any" ? int.MaxValue : 0, WindowsFacts.Str(r, "name"))).ToArray();
    }
    private const string ApplyScript = """
param([string]$SpecPath)
$ErrorActionPreference = 'Stop'
$spec = Get-Content $SpecPath -Raw -Encoding UTF8 | ConvertFrom-Json
$group = $spec.group

function Normalize-Remote([string]$address) {
    $value = $address.Trim().ToLowerInvariant()
    $parts = $value.Split('-')
    if ($parts.Count -eq 2 -and $parts[0].Trim() -ieq $parts[1].Trim()) { return $parts[0].Trim() }
    if ($value.Contains('/')) {
        $slash = $value.Split('/')
        if ($slash.Count -eq 2) {
            $ipObj = $null
            if ([System.Net.IPAddress]::TryParse($slash[0].Trim(), [ref]$ipObj) -and $ipObj.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                $prefix = 0
                $maskIp = $null
                $maskText = $slash[1].Trim()
                if ([int]::TryParse($maskText, [ref]$prefix) -and $prefix -ge 0 -and $prefix -le 32) {
                    $octets = @(0, 0, 0, 0)
                    $rem = $prefix
                    for ($i = 0; $i -lt 4; $i++) {
                        $take = [Math]::Min(8, [Math]::Max(0, $rem))
                        $octets[$i] = if ($take -eq 0) { 0 } else { 256 - [int][Math]::Pow(2, 8 - $take) }
                        $rem -= $take
                    }
                    $maskText = $octets -join '.'
                } elseif ([System.Net.IPAddress]::TryParse($maskText, [ref]$maskIp) -and $maskIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                    $maskText = $maskIp.ToString()
                }
                return "$($ipObj.ToString())/$maskText"
            }
        }
    }
    return $value
}

$gen = $spec.gen
$created = @()
try {
    foreach ($r in $spec.rules) {
        $name = "$($r.name)-$gen"
        New-NetFirewallRule -Name $name -DisplayName $r.name -Group $group -Direction $r.direction -Action $r.action `
            -Program $r.program -Profile Any -Enabled True -RemoteAddress @($r.remote) `
            -Description $r.description | Out-Null
        $created += $name
    }
    $active = @(Get-NetFirewallRule -Group $group -PolicyStore ActiveStore | Where-Object { $created -contains $_.Name -and @($spec.rules.name) -contains $_.DisplayName })
    if ($active.Count -ne @($spec.rules).Count) { throw 'ActiveStore rule count mismatch' }
    foreach ($r in $spec.rules) {
        $rule = @($active | Where-Object { $_.Name -eq "$($r.name)-$gen" })
        if ($rule.Count -ne 1) { throw 'ActiveStore rule missing' }
        $app = $rule[0] | Get-NetFirewallApplicationFilter
        $addr = $rule[0] | Get-NetFirewallAddressFilter
        $expected = @($r.remote | ForEach-Object { Normalize-Remote "$_" } | Sort-Object)
        $actual = @($addr.RemoteAddress | ForEach-Object { Normalize-Remote "$_" } | Sort-Object)
        if ("$($rule[0].Profile)" -ne 'Any' -or $rule[0].Enabled -ne 'True' -or "$($rule[0].Direction)" -ne "$($r.direction)" -or
            "$($rule[0].Action)" -ne "$($r.action)" -or "$($app.Program)" -ne "$($r.program)" -or
            (Compare-Object $expected $actual)) { throw 'ActiveStore rule verification failed' }
    }
} catch {
    foreach ($name in $created) { Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue }
    throw
}
Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Where-Object { $created -notcontains $_.Name } | Remove-NetFirewallRule

'success'
""";

    private const string RemoveScript = """
$ErrorActionPreference = 'Stop'
Get-NetFirewallRule -Group 'AiEgressGuard' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
'success'
""";

    private const string ReadScript = """
$ErrorActionPreference = 'Stop'
$rules = @(Get-NetFirewallRule -Group 'AiEgressGuard' -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object {
    $app = $_ | Get-NetFirewallApplicationFilter -ErrorAction Stop
    $addr = $_ | Get-NetFirewallAddressFilter -ErrorAction Stop
    [ordered]@{ name = "$($_.Name)"; displayName = "$($_.DisplayName)"; grouping = "$($_.Group)";
        program = "$($app.Program)"; direction = "$($_.Direction)"; action = "$($_.Action)";
        enabled = "$($_.Enabled)"; profiles = "$($_.Profile)"; remote = @($addr.RemoteAddress) }
})
[ordered]@{ rules = $rules } | ConvertTo-Json -Depth 5
""";
}
