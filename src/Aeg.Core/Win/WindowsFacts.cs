using System.Text.Json;

namespace Aeg.Core.Win;

/// <summary>
/// One PowerShell round-trip that collects every OS-level fact the checks need.
/// Read-only: it never adds, removes or modifies a rule.
/// </summary>
public static class WindowsFacts
{
    private const string Script = """
param([string]$SpecPath)

$ErrorActionPreference = 'SilentlyContinue'
function Safe($sb) { try { & $sb } catch { $null } }

$facts = [ordered]@{}

# --- Firewall -----------------------------------------------------------------
$facts.mpsSvc = "$((Get-Service MpsSvc).Status)"
$facts.profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
    [ordered]@{ name = "$($_.Name)"; enabled = "$($_.Enabled)"; outbound = "$($_.DefaultOutboundAction)";
                inbound = "$($_.DefaultInboundAction)"; allowLocalRules = "$($_.AllowLocalFirewallRules)" }
})
$facts.thirdPartyFirewall = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct |
    ForEach-Object { "$($_.displayName)" })
$facts.securityProducts = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
    ForEach-Object { "$($_.displayName)" })

# Does any GPO disable locally-defined firewall rules?
$facts.allowLocalRulesGpoDisabled = $false
$reg = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' -ErrorAction SilentlyContinue
if ($null -ne $reg -and $null -ne $reg.AllowLocalPolicyMerge -and $reg.AllowLocalPolicyMerge -eq 0) {
    $facts.allowLocalRulesGpoDisabled = $true
}

# --- Our own rule group -------------------------------------------------------
$group = 'AiEgressGuard'
$comRulesOk = $false
$aegList = @()
try {
    $fwPolicy = New-Object -ComObject HNetCfg.FwPolicy2 -ErrorAction Stop
    if ($null -eq $fwPolicy -or $null -eq $fwPolicy.Rules) { throw 'FwPolicy2 unavailable' }
    $null = $fwPolicy.Rules.Count
    foreach ($r in $fwPolicy.Rules) {
        if ($r.Grouping -ieq $group) {
            $dir = if ([int]$r.Direction -eq 2) { 'Outbound' } else { 'Inbound' }
            $act = if ([int]$r.Action -eq 0) { 'Block' } else { 'Allow' }
            $prof = if ([int]$r.Profiles -eq [int]::MaxValue -or [int]$r.Profiles -eq 7) { 'Any' } else { "$($r.Profiles)" }
            $prog = if ([string]::IsNullOrWhiteSpace($r.ApplicationName)) { 'Any' } else { "$($r.ApplicationName)" }
            $rem = if ([string]::IsNullOrWhiteSpace($r.RemoteAddresses)) { @() } else { @($r.RemoteAddresses.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            $aegList += [ordered]@{
                name = "$($r.Name)"; displayName = "$($r.Name)";
                enabled = "$([bool]$r.Enabled)"; direction = $dir;
                action = $act; profile = $prof;
                program = $prog; remote = $rem
            }
        }
    }
    $comRulesOk = $true
} catch { $comRulesOk = $false }

if (-not $comRulesOk) {
    $rules = @(Get-NetFirewallRule -Group $group -PolicyStore ActiveStore)
    $aegList = @($rules | ForEach-Object {
        $app = $_ | Get-NetFirewallApplicationFilter
        $addr = $_ | Get-NetFirewallAddressFilter
        [ordered]@{
            # .Name is a GUID; the readable identifier we set lives in .DisplayName.
            name = "$($_.Name)"; displayName = "$($_.DisplayName)";
            enabled = "$($_.Enabled)"; direction = "$($_.Direction)";
            action = "$($_.Action)"; profile = "$($_.Profile)";
            program = "$($app.Program)"; remote = @($addr.RemoteAddress)
        }
    })
}
$facts.aegRuleCount = $aegList.Count
$facts.aegRules = $aegList
$facts.aegRuleNames = @($aegList | ForEach-Object { "$($_.displayName)" })

# --- NRPT ---------------------------------------------------------------------
$facts.nrptRules = @(Get-DnsClientNrptRule | ForEach-Object {
    [ordered]@{ name = "$($_.Name)"; namespace = @($_.Namespace); servers = @($_.NameServers | ForEach-Object { "$_" }); comment = "$($_.Comment)" }
})
# NameServers is a collection of IPAddress objects; casting each to string is required or the
# serialised JSON becomes a nested object and the reader sees no server addresses at all.
$facts.nrptEffective = @(Get-DnsClientNrptPolicy -Effective | ForEach-Object {
    [ordered]@{ namespace = "$($_.Namespace)"; servers = @($_.NameServers | ForEach-Object { "$_" }) }
})

# --- Listening ports ----------------------------------------------------------
$facts.listeners = @(Get-NetTCPConnection -State Listen |
    Where-Object { $_.LocalPort -in 53, 9090, 7897, 9097, 7890, 7891, 7901, 7900 } |
    ForEach-Object {
        [ordered]@{ port = $_.LocalPort; address = "$($_.LocalAddress)"; pid = $_.OwningProcess;
                    process = "$((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName)" }
    })

# --- IPv6 capability ----------------------------------------------------------
$v6 = @(Get-NetIPAddress -AddressFamily IPv6 |
    Where-Object { $_.PrefixOrigin -in 'RouterAdvertisement', 'Dhcp' -and $_.IPAddress -notlike 'fe80*' })
$facts.ipv6Global = ($v6.Count -gt 0)
$facts.ipv6AddressCount = $v6.Count
$v6route = @(Get-NetRoute -DestinationPrefix '::/0')
$facts.ipv6DefaultRoute = ($v6route.Count -gt 0)

# --- DNS Client operational log ----------------------------------------------
$log = Get-WinEvent -ListLog 'Microsoft-Windows-DNS-Client/Operational' -ErrorAction SilentlyContinue
$facts.dnsClientLogEnabled = if ($null -ne $log) { [bool]$log.IsEnabled } else { $false }

# --- Protected executables ----------------------------------------------------
# Resolve against the *persisted* PATH (user + machine), not this process's inherited copy.
# A newly logged-in shell gets the persisted value; the current process may be stale.
$persistedPath = @(
    [Environment]::GetEnvironmentVariable('Path', 'User')
    [Environment]::GetEnvironmentVariable('Path', 'Machine')
) -join ';'

function Resolve-Exe([string]$name) {
    $found = @()
    $exts = @('', '.exe', '.cmd', '.bat', '.ps1')
    foreach ($dir in ($persistedPath -split ';' | Where-Object { $_ -and (Test-Path $_) })) {
        foreach ($ext in $exts) {
            $candidate = Join-Path $dir ($name + $ext)
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                $found += [ordered]@{ type = 'Application'; path = $candidate }
            }
        }
        if ($found.Count -gt 0) { break }   # first directory wins, same as PATH order
    }
        if ($found.Count -eq 0) {
            $cmd = @(Get-Command $name -All -ErrorAction SilentlyContinue)
            $found = @($cmd | ForEach-Object { [ordered]@{ type = "$($_.CommandType)"; path = "$($_.Source)" } })
        }
        $found
    }

$nativeBinOnPath = $false
try {
    $target = (Resolve-Path "$env:USERPROFILE\.local\bin" -ErrorAction Stop).Path
    foreach ($dir in ($persistedPath -split ';' | Where-Object { $_ })) {
        try { if ((Resolve-Path $dir -ErrorAction Stop).Path -eq $target) { $nativeBinOnPath = $true; break } }
        catch { }
    }
} catch { }

$facts.claudeCode = [ordered]@{
    resolution = @(Resolve-Exe 'claude')
    nativeBin  = "$env:USERPROFILE\.local\bin\claude.exe"
    nativeExists = (Test-Path "$env:USERPROFILE\.local\bin\claude.exe")
    npmClaudeCode = (Test-Path "$env:APPDATA\npm\node_modules\@anthropic-ai\claude-code")
    npmShims = @(Get-ChildItem "$env:APPDATA\npm" -Filter 'claude*' -ErrorAction SilentlyContinue |
                 ForEach-Object { "$($_.FullName)" })
    nativeBinOnPath = $nativeBinOnPath
}

$facts.claudeDesktop = [ordered]@{
    appx = @(Get-AppxPackage -Name '*Claude*' | ForEach-Object {
        [ordered]@{ name = "$($_.Name)"; version = "$($_.Version)"; location = "$($_.InstallLocation)";
                    family = "$($_.PackageFamilyName)" }
    })
    squirrel = @(Get-ChildItem "$env:LOCALAPPDATA\AnthropicClaude" -Directory -ErrorAction SilentlyContinue |
                 ForEach-Object { "$($_.FullName)" })
}

$candidateProcs = @(Get-CimInstance Win32_Process -Filter "Name='claude.exe' OR Name='Update.exe'")
$facts.claudeProcesses = @($candidateProcs | Where-Object { $_.Name -ieq 'claude.exe' } | ForEach-Object {
    [ordered]@{ pid = $_.ProcessId; parent = $_.ParentProcessId; path = "$($_.ExecutablePath)";
                created = "$($_.CreationDate)" }
})

# --- Live connections owned by protected processes ----------------------------
# Used by RT-04: a protected process with any non-loopback established connection means the
# firewall rule is not holding. Remote addresses are summarised, never stored.
$protectedPids = @($candidateProcs | Where-Object {
    $_.ExecutablePath -and (
        $_.ExecutablePath -like '*\WindowsApps\Claude_*\app\Claude.exe' -or
        $_.ExecutablePath -like '*\AnthropicClaude\*\Claude.exe' -or
        $_.ExecutablePath -like '*\AnthropicClaude\Update.exe' -or
        $_.ExecutablePath -like '*\claude-code\*\*\claude.exe' -or
        $_.ExecutablePath -like "$env:USERPROFILE\.local\bin\claude.exe")
} | ForEach-Object { $_.ProcessId })

$facts.protectedConnections = @()
if ($protectedPids.Count -gt 0) {
    $facts.protectedConnections = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Where-Object { $protectedPids -contains $_.OwningProcess } |
        ForEach-Object {
            $remote = "$($_.RemoteAddress)"
            $isLoopback = ($remote -eq '127.0.0.1' -or $remote -eq '::1' -or $remote -like '127.*')
            [ordered]@{
                pid = $_.OwningProcess
                port = $_.RemotePort
                loopback = $isLoopback
                family = $(if ($remote -match ':') { 'v6' } else { 'v4' })
            }
        })
}
$facts.protectedPidCount = $protectedPids.Count

# --- Network context ----------------------------------------------------------
$facts.interfaces = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' |
    Where-Object { $_.DefaultIPGateway } | ForEach-Object {
        [ordered]@{
            ifIndex = $_.InterfaceIndex
            alias = "$((Get-NetAdapter -InterfaceIndex $_.InterfaceIndex).Name)"
            ipv4 = @($_.IPAddress | Where-Object { $_ -notmatch ':' })
            dnsV4 = @($_.DNSServerSearchOrder)
            dhcp = "$($_.DHCPEnabled)"
        }
    })

$facts | ConvertTo-Json -Depth 8
""";

    public static JsonDocument Collect(int timeoutMs = 90000)
        => ShellRunner.RunPowerShellJson(Script, null, timeoutMs);

    /// <summary>
    /// A detached snapshot: the returned document owns its own memory, so callers can hold it
    /// while starting other work (probes, controller calls) without invalidating the reader.
    /// </summary>
    public static JsonDocument Facts(int timeoutMs = 90000)
    {
        using var source = Collect(timeoutMs);
        return JsonDocument.Parse(source.RootElement.GetRawText());
    }

    /// <summary>
    /// Just the invariants the runtime monitor reads. The full snapshot takes ~13s on this
    /// machine (it enumerates adapters, NRPT, listeners, installs), which is far too slow for a
    /// 5-second poll. This variant touches only firewall rules, protected sockets and the
    /// desktop package path.
    /// </summary>
    /// <param name="protectedPaths">Exact executable paths of the protected apps. The OS
    /// connection table is matched against these (case-insensitive), so adding a protected app
    /// (e.g. the dedicated browser) is a data change, not a script change.</param>
    public static JsonDocument FactsLight(IReadOnlyList<string> protectedPaths, int timeoutMs = 30000)
    {
        using var spec = LockedTempFile.CreateJson("aeg-facts-", new { paths = protectedPaths }, GuardConfig.JsonOptions);
        using var result = ShellRunner.RunPowerShellJson(LightScript, spec.Path, timeoutMs);
        return JsonDocument.Parse(result.RootElement.GetRawText());
    }

    private const string LightScript = """
param([string]$SpecPath)
$ErrorActionPreference = 'SilentlyContinue'

$spec = $null
if ($SpecPath) { try { $spec = Get-Content $SpecPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $spec = $null } }
$wantedPaths = @()
if ($spec -and $spec.paths) { $wantedPaths = @($spec.paths | ForEach-Object { "$_".ToLowerInvariant() }) }

$facts = [ordered]@{}

$fwOk = $false
$aegList = @()
try {
    $fwPolicy = New-Object -ComObject HNetCfg.FwPolicy2 -ErrorAction Stop
    if ($null -eq $fwPolicy -or $null -eq $fwPolicy.Rules) { throw 'FwPolicy2 unavailable' }
    $null = $fwPolicy.Rules.Count
    foreach ($r in $fwPolicy.Rules) {
        if ($r.Grouping -ieq 'AiEgressGuard') {
            $dir = if ([int]$r.Direction -eq 2) { 'Outbound' } else { 'Inbound' }
            $act = if ([int]$r.Action -eq 0) { 'Block' } else { 'Allow' }
            $prof = if ([int]$r.Profiles -eq [int]::MaxValue -or [int]$r.Profiles -eq 7) { 'Any' } else { "$($r.Profiles)" }
            $prog = if ([string]::IsNullOrWhiteSpace($r.ApplicationName)) { 'Any' } else { "$($r.ApplicationName)" }
            $rem = if ([string]::IsNullOrWhiteSpace($r.RemoteAddresses)) { @() } else { @($r.RemoteAddresses.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            $aegList += [ordered]@{ displayName = "$($r.Name)"; program = $prog;
                enabled = "$([bool]$r.Enabled)"; direction = $dir; action = $act;
                profile = $prof; remote = $rem }
        }
    }
    $fwOk = $true
} catch {
    $rules = @()
    try {
        $rules = @(Get-NetFirewallRule -Group 'AiEgressGuard' -PolicyStore ActiveStore -ErrorAction Stop)
        $fwOk = $true
    } catch [Microsoft.Management.Infrastructure.CimException] {
        # 没有匹配规则时 NetSecurity 会抛出对象未找到（属于空集合，不是查询服务故障）
        if ($_.FullyQualifiedErrorId -match 'ObjectNotFound|No MSFT_NetFirewallRule') { $fwOk = $true }
    } catch {
        if ($_.FullyQualifiedErrorId -match 'ObjectNotFound|No MSFT_NetFirewallRule') { $fwOk = $true }
    }
    $aegList = @($rules | ForEach-Object {
        $app = $_ | Get-NetFirewallApplicationFilter
        $addr = $_ | Get-NetFirewallAddressFilter
        [ordered]@{ displayName = "$($_.DisplayName)"; program = "$($app.Program)";
            enabled = "$($_.Enabled)"; direction = "$($_.Direction)"; action = "$($_.Action)";
            profile = "$($_.Profile)"; remote = @($addr.RemoteAddress) }
    })
}
$facts.firewallReadOk = $fwOk
$facts.aegRuleCount = $aegList.Count
$facts.aegRuleNames = @($aegList | Where-Object { "$($_.enabled)" -eq "True" } | ForEach-Object { "$($_.displayName)" })
$facts.aegRules = $aegList

$protectedPids = @()
if ($wantedPaths.Count -gt 0) {
    $wantedNames = @($wantedPaths | ForEach-Object { [IO.Path]::GetFileName($_) } | Where-Object { $_ } | Sort-Object -Unique)
    if ($wantedNames.Count -gt 0) {
        $filter = ($wantedNames | ForEach-Object { "Name='" + $_.Replace("'", "''") + "'" }) -join ' OR '
        $protectedPids = @(Get-CimInstance Win32_Process -Filter $filter | Where-Object {
            $_.ExecutablePath -and ($wantedPaths -contains $_.ExecutablePath.ToLowerInvariant())
        } | ForEach-Object { $_.ProcessId })
    }
}
$facts.protectedPidCount = $protectedPids.Count

$facts.protectedConnections = @()
if ($protectedPids.Count -gt 0) {
    $facts.protectedConnections = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Where-Object { $protectedPids -contains $_.OwningProcess } |
        ForEach-Object {
            $remote = "$($_.RemoteAddress)"
            [ordered]@{
                pid = $_.OwningProcess
                port = $_.RemotePort
                loopback = ($remote -eq '127.0.0.1' -or $remote -eq '::1' -or $remote -like '127.*')
                family = $(if ($remote -match ':') { 'v6' } else { 'v4' })
            }
        })
}

$facts.claudeCode = [ordered]@{ nativeBin = "$env:USERPROFILE\.local\bin\claude.exe" }
$facts.claudeDesktop = [ordered]@{
    appx = @(Get-AppxPackage -Name '*Claude*' | ForEach-Object {
        [ordered]@{ name = "$($_.Name)"; version = "$($_.Version)"; location = "$($_.InstallLocation)" }
    })
    squirrel = @(Get-ChildItem "$env:LOCALAPPDATA\AnthropicClaude" -Directory -ErrorAction SilentlyContinue | ForEach-Object { "$($_.FullName)" })
}

# --- NRPT effective policy (RT-11): namespace -> servers ---------------------
# NameServers is IPAddress objects; cast to string or the JSON becomes nested objects.
$nrptOk = $false
$nrptRows = @()
try {
    $nrptRows = @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop | ForEach-Object {
        [ordered]@{ namespace = "$($_.Namespace)"; servers = @($_.NameServers | ForEach-Object { "$_" }) }
    })
    $nrptOk = $true
} catch {
    if ($_.FullyQualifiedErrorId -match 'ObjectNotFound') { $nrptOk = $true }
}
$facts.nrptReadOk = $nrptOk
$facts.nrptEffective = $nrptRows

# --- Network context (RT-12): adapter DNS, gateway, SSID ----------------------
# Campus DHCP rotates DNS servers; a change here is the signal to re-run the full
# gate (debounced), never a violation by itself.
$facts.network = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' |
    Where-Object { $_.DefaultIPGateway } | ForEach-Object {
        $na = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
        $v6dns = @((Get-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses)
        $prof = Get-NetConnectionProfile -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
        [ordered]@{
            ifIndex = $_.InterfaceIndex
            alias = "$($na.Name)"
            ipv4 = @($_.IPAddress | Where-Object { $_ -notmatch ':' })
            gateway = @($_.DefaultIPGateway | Where-Object { $_ -notmatch ':' })
            dnsV4 = @($_.DNSServerSearchOrder)
            dnsV6 = $v6dns
            ssid = "$($prof.Name)"
            category = "$($prof.NetworkCategory)"
            v4conn = "$($prof.IPv4Connectivity)"
        }
    })

$facts | ConvertTo-Json -Depth 6
""";

    // --- small typed readers over the JSON ------------------------------------

    public static string Str(JsonElement e, string name)
        => e.ValueKind == JsonValueKind.Object
           && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() ?? ""
            : "";

    public static bool Bool(JsonElement e, string name)
        => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

    public static int Int(JsonElement e, string name)
        => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number
            ? v.GetInt32()
            : 0;

    public static IReadOnlyList<JsonElement> Arr(JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object
            || !e.TryGetProperty(name, out var v) || v.ValueKind != JsonValueKind.Array)
            return Array.Empty<JsonElement>();
        // Skip non-object entries so a malformed payload degrades to "not found" instead of throwing.
        return v.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object).ToArray();
    }

    public static IReadOnlyList<string> StrArr(JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v))
            return Array.Empty<string>();

        // PowerShell collapses a single-element array to a scalar during serialisation, so a
        // one-server NRPT rule arrives as a string. Accept both shapes; treating the string
        // case as "empty" would make every single-server rule look unconfigured.
        if (v.ValueKind == JsonValueKind.String)
        {
            var single = v.GetString() ?? "";
            return single.Length > 0 ? new[] { single } : Array.Empty<string>();
        }

        if (v.ValueKind != JsonValueKind.Array) return Array.Empty<string>();

        return v.EnumerateArray()
            .Where(x => x.ValueKind == JsonValueKind.String)
            .Select(x => x.GetString() ?? "")
            .Where(s => s.Length > 0)
            .ToArray();
    }
}
