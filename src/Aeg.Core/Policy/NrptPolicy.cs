using System.Text.Json;
using Aeg.Core.Win;

namespace Aeg.Core.Policy;

/// <summary>
/// Scopes the protected namespaces to Mihomo's loopback DNS through NRPT.
///
/// Why not rewrite the adapter's DNS servers: the campus login page and intranet resources need the
/// campus resolver, and a campus auth expiry would then leave the machine unable to log back in.
/// NRPT only redirects the names we care about and leaves everything else alone.
/// </summary>
public static class NrptPolicy
{
    public const string CommentTag = "AEG";
    internal static bool CanWrite => AdminCheck.IsElevated() && System.Reflection.Assembly.GetEntryAssembly()?.GetName().Name == "aeg";
    private static NrptBackendFallback Backend => new(new ComNrptBackend(), new PowerShellNrptBackend(),
        (operation, reason) => new AuditLog(AuditLog.UserDataDir()).Write("nrpt_backend_fallback", new { operation, reason }));

    /// <summary>
    /// Sanity check on a name the system resolver is about to be told to hand to our local DNS
    /// (W43 A5). The list comes from a config file ordinary programs can write, and the rule is
    /// written with administrator rights: an entry like "." or "com" would take name resolution
    /// away from a whole top-level domain. Only a-z, 0-9, dots and hyphens, at least two labels,
    /// at most 253 characters; one leading dot is allowed. Null when acceptable.
    /// </summary>
    public static string? NamespaceProblem(string? ns)
    {
        if (string.IsNullOrEmpty(ns)) return "是空的";
        var name = ns[0] == '.' ? ns[1..] : ns;
        if (name.Length == 0) return "是空的";
        if (name.Length > 253) return "太长";
        if (name.Any(c => c is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '.' or '-'))) return "只能有小写字母、数字、点和短横线";
        var labels = name.Split('.');
        if (labels.Length < 2) return "至少要有两段，比如 claude.ai";
        if (labels.Any(l => l.Length is 0 or > 63)) return "有一段是空的或者太长";
        return null;
    }

    /// <summary>The local DNS the names are pointed at must be a loopback address.</summary>
    public static string? HostProblem(string? host)
        => System.Net.IPAddress.TryParse(host, out var ip) && System.Net.IPAddress.IsLoopback(ip) ? null : "不是本机地址";

    /// <summary>Everything wrong with a request, as "item（reason）"; empty when it may be written.</summary>
    public static IReadOnlyList<string> Problems(IEnumerable<string> namespaces, string upstreamHost)
    {
        var problems = namespaces.Select(n => (Name: n, Problem: NamespaceProblem(n))).Where(x => x.Problem is not null)
            .Select(x => $"{(string.IsNullOrEmpty(x.Name) ? "（空）" : x.Name)}（{x.Problem}）").ToList();
        if (HostProblem(upstreamHost) is { } host) problems.Add($"{upstreamHost}（{host}）");
        return problems;
    }

    public static PolicyResult Apply(IReadOnlyList<string> namespaces, string upstreamHost = "127.0.0.1")
    {
        // First, and whatever the caller: nothing is written for a list with a bad entry.
        if (Problems(namespaces, upstreamHost) is { Count: > 0 } problems)
            return new(false, "域名保护的设置不合适，没有写入：" + string.Join("；", problems), []);
        using var change = ChangeLock.TryEnterRaw(ChangeLock.GuiWaitMs);
        if (change is null) return new(false, "其他操作正在进行", []);
        if (!CanWrite) return new(false, "需要通过 aeg.exe 管理员进程写入 NRPT 规则", []);
        if (namespaces.Count == 0) return new(false, "没有需要定向的命名空间", []);
        return Backend.Execute(b => b.Apply(namespaces, upstreamHost));
    }
    public static PolicyResult Remove()
    {
        using var change = ChangeLock.TryEnterRaw(ChangeLock.GuiWaitMs);
        if (change is null) return new(false, "其他操作正在进行", []);
        if (!CanWrite) return new(false, "需要通过 aeg.exe 管理员进程写入 NRPT 规则", []);
        return Backend.Execute(b => b.Remove());
    }
    public static List<string> QueryEffective() => Backend.Read().Select(r => Normalize(r.Namespace)).Distinct().ToList();
    public static string Normalize(string ns) => ns.Trim().TrimStart('.').TrimEnd('.').ToLowerInvariant();
}

public sealed class PowerShellNrptBackend : INrptBackend
{
    private const string CommentTag = NrptPolicy.CommentTag;

    public PolicyResult Apply(IReadOnlyList<string> namespaces, string upstreamHost)
    {
        if (!NrptPolicy.CanWrite)
            return new PolicyResult(false, "需要管理员权限才能写入 NRPT 规则", Array.Empty<string>());
        if (namespaces.Count == 0)
            return new PolicyResult(false, "没有需要定向的命名空间", Array.Empty<string>());

        // Held open (no write / delete sharing) until PowerShell has exited (W43 A2).
        using var spec = LockedTempFile.CreateJson("aeg-nrpt-", new
        {
            comment = CommentTag,
            host = upstreamHost,
            @namespace = namespaces
        }, GuardConfig.JsonOptions);

        var result = ShellRunner.RunPowerShell(ApplyScript, spec.Path, 60000);
        if (!result.Ok)
            return new PolicyResult(false, "写入 NRPT 失败: " + result.StdErr.Trim(), Array.Empty<string>());

        var policies = Read();
        var effective = policies.Select(p => NrptPolicy.Normalize(p.Namespace)).ToList();
        var missing = namespaces.Where(ns => !NrptRotation.Covers(policies, ns, upstreamHost)).ToList();
        return missing.Count == 0
            ? new PolicyResult(true, $"已定向 {namespaces.Count} 个命名空间并核验生效", namespaces)
            : new PolicyResult(false, "NRPT 写入后未生效: " + string.Join(",", missing), effective);
    }

    public PolicyResult Remove()
    {
        if (!NrptPolicy.CanWrite)
            return new PolicyResult(false, "需要管理员权限", Array.Empty<string>());

        var result = ShellRunner.RunPowerShell(RemoveScript, null, 60000);
        return result.Ok
            ? new PolicyResult(true, "已移除本项目写入的 NRPT 规则", Array.Empty<string>())
            : new PolicyResult(false, "移除 NRPT 失败: " + result.StdErr.Trim(), Array.Empty<string>());
    }

    public IReadOnlyList<NrptEffectiveRule> Read()
    {
        using var doc = ShellRunner.RunPowerShellJson(QueryScript, null, 60000);
        return NrptEffectiveRule.Parse(doc.RootElement);
    }

    internal const string ApplyScript = """
param([string]$SpecPath)
$ErrorActionPreference = 'Stop'
$spec = Get-Content $SpecPath -Raw -Encoding UTF8 | ConvertFrom-Json

$specNorm = @($spec.namespace | ForEach-Object { "$_".Trim('.').ToLowerInvariant() })
$old = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object {
    $_.Comment -eq $spec.comment -and @($_.Namespace).Count -gt 0 -and @($_.Namespace | Where-Object { $specNorm -notcontains "$_".Trim('.').ToLowerInvariant() }).Count -eq 0
})
# W46: our own rules for these names that point at another local resolver (Verge mode 127.0.0.1, bundled
# core 127.0.0.2) stay in effect over a new rule, so they have to go before the new rules can be verified.
# W47: same order as NrptRotation.Apply - add the new rules first, then remove those, then verify, so there
# is never a moment with neither old nor new rules. Once removal has started the new rules stay even on
# failure: they point at our own resolver, which refuses Claude's names.
function Aeg-Same($servers) { @($servers).Count -gt 0 -and @($servers | Where-Object { ([ipaddress]"$_").ToString() -ne ([ipaddress]"$($spec.host)").ToString() }).Count -eq 0 }
$moving = @($old | Where-Object { -not (Aeg-Same $_.NameServers) })
$keepOnFailure = $false
$created = @()
try {
    foreach ($ns in @($spec.namespace)) {
        $new = Add-DnsClientNrptRule -Namespace $ns -NameServers $spec.host -Comment $spec.comment -PassThru
        $created += $new.Name
    }
    Clear-DnsClientCache
    if ($moving.Count -gt 0) {
        $keepOnFailure = $true
        $moving | Where-Object { $created -notcontains $_.Name } | Remove-DnsClientNrptRule -Force -ErrorAction Stop
        Clear-DnsClientCache
        $old = @($old | Where-Object { $moving.Name -notcontains $_.Name })
    }
    $effective = @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)
    foreach ($ns in @($spec.namespace)) {
        $hits = @($effective | Where-Object { "$($_.Namespace)".Trim('.').ToLowerInvariant() -eq "$ns".Trim('.').ToLowerInvariant() })
        if ($hits.Count -eq 0 -or @($hits | Where-Object { -not (Aeg-Same $_.NameServers) }).Count -gt 0) {
            throw "NRPT effective verification failed: $ns"
        }
    }
} catch {
    if (-not $keepOnFailure) { foreach ($name in $created) { Remove-DnsClientNrptRule -Name $name -Force -ErrorAction SilentlyContinue } }
    Clear-DnsClientCache
    throw
}
$old | Where-Object { $created -notcontains $_.Name } | Remove-DnsClientNrptRule -Force -ErrorAction Stop
Clear-DnsClientCache
$effective = @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)
foreach ($ns in @($spec.namespace)) {
    $hits = @($effective | Where-Object { "$($_.Namespace)".Trim('.').ToLowerInvariant() -eq "$ns".Trim('.').ToLowerInvariant() })
    if ($hits.Count -eq 0 -or @($hits | Where-Object { @($_.NameServers).Count -eq 0 -or @($_.NameServers | Where-Object { ([ipaddress]"$_").ToString() -ne ([ipaddress]"$($spec.host)").ToString() }).Count -gt 0 }).Count -gt 0) {
        throw "NRPT effective verification failed after cleanup: $ns"
    }
}
'success'
""";

    private const string RemoveScript = """
$ErrorActionPreference = 'Stop'
Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
    Where-Object { $_.Comment -eq 'AEG' } |
    Remove-DnsClientNrptRule -Force
Clear-DnsClientCache
if (@(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -eq 'AEG' }).Count -gt 0) { throw 'NRPT remove verification failed' }
'success'
""";

    private const string QueryScript = """
$ErrorActionPreference = 'Stop'
$items = @(Get-DnsClientNrptPolicy -Effective | ForEach-Object {
    [ordered]@{ namespace = "$($_.Namespace)"; servers = @($_.NameServers | ForEach-Object { "$_" }) }
})
[ordered]@{ effective = $items } | ConvertTo-Json -Depth 5
""";
}
