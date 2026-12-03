using System.Text;

namespace Aeg.Core.Install;

public static class Recovery
{
    // Top level of the Start menu, next to the Aegis folder: inside the folder (and with the old
    // "（卸载失败时使用）" suffix) users did not find it (2026-11-16).
    public const string ShortcutName = "Aegis 恢复网络.lnk";
    public const string RetiredShortcutName = "恢复网络（卸载失败时使用）.lnk";
    public static string DirectoryPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AiEgressGuard-Recovery");
    public static string ShortcutPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), ShortcutName);
    // Network first, unconditionally; the Desktop workspace part runs afterwards and can never stop
    // it. User-facing text is Chinese stored as base64 so the file itself stays ASCII.
    public const string Script = """
        # Removes AI Egress Guard firewall rules and NRPT rules. Safe to run more than once.
        param([string]$UserLocalAppData = '', [string]$UserProfile = '')
        $ErrorActionPreference = 'Continue'
        if (-not [string]::IsNullOrWhiteSpace($UserLocalAppData) -and [IO.Directory]::Exists($UserLocalAppData)) { $env:LOCALAPPDATA = $UserLocalAppData }
        $aegUserProfile = if (-not [string]::IsNullOrWhiteSpace($UserProfile) -and [IO.Directory]::Exists($UserProfile)) { $UserProfile } else { [Environment]::GetFolderPath('UserProfile') }
        function Aeg-Text($b64) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) }
        # This runs elevated inside folders any program of the user can change: no file operation
        # below goes through a junction or symbolic link planted there.
        function Aeg-IsLink($p) {
            try { (([IO.File]::GetAttributes($p)) -band [IO.FileAttributes]::ReparsePoint) -ne 0 }
            catch { $e = $_.Exception; if ($e.InnerException) { $e = $e.InnerException }; -not (($e -is [IO.FileNotFoundException]) -or ($e -is [IO.DirectoryNotFoundException])) }
        }
        function Aeg-LinkFree($p) {
            $stop = [IO.Path]::GetFullPath($aegUserProfile).TrimEnd('\')
            $c = [IO.Path]::GetFullPath($p).TrimEnd('\')
            $free = $true
            while ($free -and $c -and ($c -ine $stop)) { if (Aeg-IsLink $c) { $free = $false }; $c = [IO.Path]::GetDirectoryName($c) }
            $free
        }
        function Aeg-ClearTree($dir) {
            foreach ($item in @([IO.Directory]::GetFileSystemEntries($dir))) {
                $a = [IO.File]::GetAttributes($item)
                if ($a -band [IO.FileAttributes]::ReparsePoint) { if ($a -band [IO.FileAttributes]::Directory) { [IO.Directory]::Delete($item, $false) } else { [IO.File]::Delete($item) } }
                elseif ($a -band [IO.FileAttributes]::Directory) { Aeg-ClearTree $item; [IO.Directory]::Delete($item, $false) }
                else { if ($a -band [IO.FileAttributes]::ReadOnly) { [IO.File]::SetAttributes($item, ($a -band (-bnot [IO.FileAttributes]::ReadOnly))) }; [IO.File]::Delete($item) }
            }
        }
        # Account authority and transaction journals are recovered by the launcher only.
        $tzState = Join-Path $env:LOCALAPPDATA 'AiEgressGuard\timezone-state.json'
        $tzutil = Join-Path $env:SystemRoot 'System32\tzutil.exe'
        # A linked kyc-tmp (or a link above it) is left alone; links inside it are removed as links.
        $kycTmp = Join-Path $env:LOCALAPPDATA 'AiEgressGuard\kyc-tmp'
        try { if ((Aeg-LinkFree $kycTmp) -and [IO.Directory]::Exists($kycTmp)) { Aeg-ClearTree $kycTmp; [IO.Directory]::Delete($kycTmp, $false) } } catch { }
        if (Test-Path $tzState) {
            try {
                $tz = Get-Content -Raw $tzState | ConvertFrom-Json
                $current = (& $tzutil /g).Trim()
                if (($current -eq $tz.applied -or $current -eq $tz.pending) -and $current -ne $tz.original) { & $tzutil /s $tz.original; $current = (& $tzutil /g).Trim() }
                if ($tz.autoTimeZoneOriginal) {
                    $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
                    & $sc config tzautoupdate start= demand | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw 'Auto time zone service configuration failed' }
                    $autoKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate'
                    Set-ItemProperty $autoKey -Name Start -Value 3 -Type DWord -ErrorAction Stop
                    if ((Get-ItemProperty $autoKey -Name Start -ErrorAction Stop).Start -ne 3) { throw 'Auto time zone readback failed' }
                    & $sc start tzautoupdate | Out-Null
                    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1056) { throw 'Auto time zone service start failed' }
                }
                if ($current -eq $tz.original -or ($current -ne $tz.applied -and $current -ne $tz.pending)) { Remove-Item $tzState }
            } catch { }
        }
        $fwQueryOk = $false
        $fw = @()
        $leftFw = -1
        try {
            $fw = @(Get-NetFirewallRule -Group 'AiEgressGuard' -ErrorAction Stop)
            if ($fw.Count -gt 0) { $fw | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
            try { $leftFw = @(Get-NetFirewallRule -Group 'AiEgressGuard' -ErrorAction Stop).Count; $fwQueryOk = $true }
            catch { if ($_.FullyQualifiedErrorId -match 'ObjectNotFound|No MSFT_NetFirewallRule') { $leftFw = 0; $fwQueryOk = $true } }
        } catch {
            if ($_.FullyQualifiedErrorId -match 'ObjectNotFound|No MSFT_NetFirewallRule') { $leftFw = 0; $fwQueryOk = $true }
        }
        if (-not $fwQueryOk) {
            # Fallback to COM HNetCfg.FwPolicy2 when NetSecurity CIM module fails.
            try {
                $policy = New-Object -ComObject HNetCfg.FwPolicy2
                $names = @()
                foreach ($rule in $policy.Rules) { if ($rule.Grouping -eq 'AiEgressGuard') { $names += $rule.Name } }
                $fw = $names
                foreach ($n in $names) { try { $policy.Rules.Remove($n) } catch { } }
                $rem = 0
                foreach ($rule in $policy.Rules) { if ($rule.Grouping -eq 'AiEgressGuard') { $rem++ } }
                $leftFw = $rem
                $fwQueryOk = $true
            } catch { }
        }
        $nrQueryOk = $false
        $nr = @()
        $leftNr = -1
        try {
            $nr = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -eq 'AEG' })
            if ($nr.Count -gt 0) { $nr | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue } }
            $leftNr = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -eq 'AEG' }).Count
            $nrQueryOk = $true
        } catch {
            if ($_.FullyQualifiedErrorId -match 'ObjectNotFound') { $leftNr = 0; $nrQueryOk = $true }
        }
        if (-not $nrQueryOk) {
            # Fallback to registry DnsPolicyConfig cleanup when DnsClient CIM module fails.
            try {
                $regRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
                if (Test-Path $regRoot) {
                    $keys = @(Get-ChildItem $regRoot -ErrorAction Stop | Where-Object { (Get-ItemProperty $_.PSPath -Name Comment -ErrorAction SilentlyContinue).Comment -eq 'AEG' })
                    $nr = $keys
                    foreach ($k in $keys) { Remove-Item $k.PSPath -Force -ErrorAction SilentlyContinue }
                    $leftNr = @(Get-ChildItem $regRoot -ErrorAction Stop | Where-Object { (Get-ItemProperty $_.PSPath -Name Comment -ErrorAction SilentlyContinue).Comment -eq 'AEG' }).Count
                } else { $leftNr = 0 }
                $nrQueryOk = $true
            } catch { }
        }
        Clear-DnsClientCache -ErrorAction SilentlyContinue
        try {
            $marker = Join-Path $env:LOCALAPPDATA 'AiEgressGuard\network-restored.json'
            $markerDir = [IO.Path]::GetDirectoryName($marker)
            if (Aeg-LinkFree $markerDir) { [IO.Directory]::CreateDirectory($markerDir) | Out-Null }
            if ((Aeg-LinkFree $markerDir) -and -not (Aeg-IsLink $marker)) {
                $notice = [ordered]@{ utc = [DateTime]::UtcNow.ToString('o'); firewall = $(if ($fwQueryOk) { [Math]::Max(0, $fw.Count - $leftFw) } else { 0 }); nrpt = $(if ($nrQueryOk) { [Math]::Max(0, $nr.Count - $leftNr) } else { 0 }) }
                $bytes = [Text.Encoding]::ASCII.GetBytes(($notice | ConvertTo-Json -Compress))
                # Delete first, then CreateNew: never write through a link or hard link left under that name.
                if ([IO.File]::Exists($marker)) { [IO.File]::Delete($marker) }
                $stream = [IO.File]::Open($marker, 'CreateNew', 'Write', 'None')
                try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
            }
        } catch { }
        Add-Type -AssemblyName System.Windows.Forms
        if (-not $fwQueryOk -or -not $nrQueryOk) { [System.Windows.Forms.MessageBox]::Show((Aeg-Text '5peg5rOV5p+l6K+i6YOo5YiG57O757uf572R57uc6KeE5YiZ77yI5Y+v6IO957O757uf6Ziy54Gr5aKZ5oiWIEROUyDmnI3liqHlvILluLjvvInvvIzmnKrnoa7orqTop4TliJnlt7LmuIXnqbrjgILor7fku6XnrqHnkIblkZjouqvku73ph43or5XvvIzmiJbph43lkK/nlLXohJHlkI7lho3ov5DooYzjgIxBZWdpcyDmgaLlpI3nvZHnu5zjgI3jgII='), 'Aegis') | Out-Null }
        elseif ($leftFw -eq 0 -and $leftNr -eq 0) { [System.Windows.Forms.MessageBox]::Show(((Aeg-Text '572R57uc5bey5oGi5aSN77ya5Yig6Zmk5LqGIHswfSDmnaHpmLLngavlopnop4TliJnlkowgezF9IOadoSBETlMg6KeE5YiZ44CC6K+36YeN5paw5omT5byAIEFlZ2lz77yM5a6D5Lya6Ieq5bex5a6M5oiQ5Ymp5LiL55qE5oGi5aSN44CC') -f $fw.Count, $nr.Count), 'Aegis') | Out-Null }
        else { [System.Windows.Forms.MessageBox]::Show(((Aeg-Text '5pyJ5Lqb6KeE5YiZ5rKh6IO95Yig6Zmk77yI6Ziy54Gr5aKZIHswfSDmnaHvvIxETlMgezF9IOadoe+8ieOAguivt+WGjei/kOihjOS4gOasoe+8jOaIlumHjeWQr+eUteiEkeWQjuWGjei/kOihjOOAgg==') -f $leftFw, $leftNr), 'Aegis') | Out-Null }

        """ + Accounts.DesktopRecoveryScript.Script;
    // W43 A7: Windows PowerShell by full path on both sides (a bare "powershell" is looked up in the
    // current folder and PATH), and the script's path reaches PowerShell through an environment
    // variable instead of being spliced into its command text, so a folder name with a quote in it
    // (a user name like O'Brien) cannot break or change the command. [char]34 wraps it in double
    // quotes for the elevated command line; a Windows path can never contain that character.
    public const string Command =
        "@echo off\r\n" +
        "set \"AEG_RECOVERY_SCRIPT=%~dp0recover-network.ps1\"\r\n" +
        "set \"AEG_USER_LOCALAPPDATA=%LOCALAPPDATA%\"\r\n" +
        "set \"AEG_USER_PROFILE=%USERPROFILE%\"\r\n" +
        "\"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoProfile -ExecutionPolicy Bypass -Command " +
        "\"$ps = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\\v1.0\\powershell.exe'; " +
        "Start-Process -FilePath $ps -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',([char]34 + $env:AEG_RECOVERY_SCRIPT + [char]34),'-UserLocalAppData',([char]34 + $env:AEG_USER_LOCALAPPDATA + [char]34),'-UserProfile',([char]34 + $env:AEG_USER_PROFILE + [char]34))\"\r\n";
    public static void Write(string directory)
    {
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, "recover-network.ps1"), Script, Encoding.ASCII);
        File.WriteAllText(Path.Combine(directory, "恢复网络.cmd"), Command, Encoding.ASCII);
    }
    public static void Delete()
    {
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
        foreach (var path in new[] { Path.Combine(programs, ShortcutName) }.Concat(new[] { "Aegis", "AI Egress Guard" }.SelectMany(folder => new[] { Path.Combine(programs, folder, ShortcutName), Path.Combine(programs, folder, RetiredShortcutName) })))
            if (File.Exists(path)) File.Delete(path);
        if (Directory.Exists(DirectoryPath)) Directory.Delete(DirectoryPath, true);
    }
}
