# P4 negative controls that need elevation (FT-03 / FT-11).
# Uses a temporary rule on curl.exe with the exact remote-address shape of AEG-B4/AEG-B6,
# measures the result, and always removes the temporary rule group.
# ASCII-only on purpose: PowerShell 5.1 misreads UTF-8 without BOM.
param([string]$OutFile = "$env:LOCALAPPDATA\AiEgressGuard\p4\negctl.txt")

$ErrorActionPreference = 'Continue'
$curl = "$env:SystemRoot\System32\curl.exe"
$group = 'AiEgressGuardP4Test'
$log = New-Object System.Collections.Generic.List[string]
New-Item -ItemType Directory -Force -Path (Split-Path $OutFile) | Out-Null

function Code($argsList) { $r = & $curl @argsList 2>&1; return "$r|exit=$LASTEXITCODE" }

$v4 = @('-4','-s','-m','8','-o','NUL','-w','%{http_code}','https://www.baidu.com')
$v6 = @('-6','-s','-m','8','-o','NUL','-w','%{http_code}','https://mirrors.ustc.edu.cn')
$px = @('-s','-m','10','-x','http://127.0.0.1:7901','-o','NUL','-w','%{http_code}','https://www.baidu.com')

$log.Add("negative controls  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$log.Add("baseline v4 direct : $(Code $v4)")
$log.Add("baseline v6 direct : $(Code $v6)")
$log.Add("baseline via 7901  : $(Code $px)")

try {
  New-NetFirewallRule -DisplayName 'AEG-P4-B4' -Group $group -Direction Outbound -Action Block -Program $curl `
    -Profile Any -RemoteAddress @('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255') | Out-Null
  New-NetFirewallRule -DisplayName 'AEG-P4-B6' -Group $group -Direction Outbound -Action Block -Program $curl `
    -Profile Any -RemoteAddress @('::-::','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') | Out-Null
  Start-Sleep -Seconds 1
  $log.Add('temporary rules armed (same shape as AEG-B4/AEG-B6)')
  $log.Add("armed v4 direct    : $(Code $v4)   expect 000")
  $log.Add("armed v6 direct    : $(Code $v6)   expect 000 (FT-11)")
  $log.Add("armed via 7901     : $(Code $px)   expect 200 (loopback not blocked)")
}
finally {
  Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
  $left = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue).Count
  $log.Add("cleanup: remaining temp rules = $left")
}

$log | Out-File -FilePath $OutFile -Encoding UTF8
