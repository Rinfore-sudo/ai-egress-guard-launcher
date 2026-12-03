# P4 fault matrix against an ISOLATED mihomo instance.
# Separate config dir, separate ports (7911/7912/1053/9911). Never touches the user's
# Clash Verge config, its ports, or the protected Claude processes.
# ASCII-only on purpose: PowerShell 5.1 misreads UTF-8 without BOM.
param([string]$OutFile = "$env:LOCALAPPDATA\AiEgressGuard\p4\fault-matrix.txt")

$ErrorActionPreference = 'Continue'
$exe = 'C:\Program Files\Clash Verge\verge-mihomo.exe'
$vergeDir = "$env:APPDATA\io.github.clash-verge-rev.clash-verge-rev"
$work = Join-Path $env:TEMP "aeg-p4-$(Get-Date -Format 'HHmmss')"
New-Item -ItemType Directory -Force -Path $work | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path $OutFile) | Out-Null
foreach ($f in 'Country.mmdb','geoip.dat','geosite.dat') { Copy-Item "$vergeDir\$f" $work -ErrorAction SilentlyContinue }

$secret = [guid]::NewGuid().ToString('N')
$ctl = 'http://127.0.0.1:9911'
$curl = "$env:SystemRoot\System32\curl.exe"
$log = New-Object System.Collections.Generic.List[string]
function Rec($id, $expect, $actual, $pass) {
  $mark = if ($pass) { 'PASS' } else { 'FAIL' }
  $log.Add(('{0,-5} {1,-6} expect: {2} | actual: {3}' -f $mark, $id, $expect, $actual))
}

# The pinned "node" is an HTTP proxy. Upstream port decides whether it is alive.
function Write-Config($nodePort, $dnsUpstream) {
@"
mixed-port: 7912
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: warning
ipv6: true
external-controller: 127.0.0.1:9911
secret: $secret
listeners:
  - name: p4-protected-in
    type: mixed
    port: 7911
    listen: 127.0.0.1
    proxy: P4-PROTECTED
proxies:
  - name: P4-NODE
    type: http
    server: 127.0.0.1
    port: $nodePort
proxy-groups:
  - name: P4-PINNED
    type: select
    proxies:
      - P4-NODE
  - name: P4-PROTECTED
    type: select
    proxies:
      - P4-PINNED
      - REJECT
dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: redir-host
  default-nameserver:
    - $dnsUpstream
  nameserver:
    - $dnsUpstream
  proxy-server-nameserver:
    - $dnsUpstream
rules:
  - MATCH,DIRECT
"@ | Set-Content -Path "$work\config.yaml" -Encoding ASCII
}

$script:proc = $null
function Start-Instance {
  $script:proc = Start-Process -FilePath $exe -ArgumentList '-d', "`"$work`"", '-f', "`"$work\config.yaml`"" -PassThru -WindowStyle Hidden
  for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 300
    if (Get-NetTCPConnection -LocalPort 7911 -State Listen -ErrorAction SilentlyContinue) { return $true }
  }
  return $false
}
function Stop-Instance {
  if ($script:proc -and -not $script:proc.HasExited) { Stop-Process -Id $script:proc.Id -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Milliseconds 800
}
function Via($port) {
  $r = & $curl -s -m 10 -x "http://127.0.0.1:$port" -o NUL -w '%{http_code}' https://www.baidu.com 2>&1
  return "$r"
}
function Ctl($method, $path, $body) {
  # PS 5.1 strips the double quotes from JSON passed to a native exe, so the controller sees
  # an invalid body and silently ignores the change. Hand the body over through a file.
  $argsList = @('-s', '-m', '5', '-X', $method, '-H', "Authorization: Bearer $secret", "$ctl$path")
  if ($body) {
    $bf = Join-Path $work 'body.json'
    [IO.File]::WriteAllText($bf, $body, (New-Object Text.UTF8Encoding $false))
    $argsList += @('-H', 'Content-Type: application/json', '--data-binary', "@$bf")
  }
  return (& $curl @argsList 2>&1) -join ''
}

$log.Add("fault matrix  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  isolated dir=$work")
$log.Add("node = local HTTP proxy; alive when it points at Clash Verge mixed port 7897")
$log.Add('')

# ---- baseline: healthy node, healthy DNS ---------------------------------------------
Write-Config 7897 'tls://223.5.5.5:853'
$t = & $exe -t -d $work -f "$work\config.yaml" 2>&1 | Select-String 'successful'
Rec 'CFG' 'isolated config valid' $(if ($t) { 'mihomo -t ok' } else { 'mihomo -t failed' }) ([bool]$t)
$up = Start-Instance
Rec 'BASE' 'listener 7911 up' "listening=$up" $up
$b = Via 7911
Rec 'BASE' 'request via 7911 = 200 (positive control)' "http=$b" ($b -eq '200')
$sel = Ctl 'GET' '/proxies/P4-PROTECTED' $null
Rec 'BASE' 'protected group now=P4-PINNED' (($sel | Select-String -Pattern '"now":"[^"]*"' -AllMatches).Matches.Value -join ',') ($sel -match '"now":"P4-PINNED"')

# ---- guard response: select REJECT (quarantine step 3) -----------------------------
$null = Ctl 'PUT' '/proxies/P4-PROTECTED' '{"name":"REJECT"}'
$r = Via 7911
Rec 'Q-REJ' 'after selecting REJECT, request fails (not 200)' "http=$r" ($r -ne '200')
$null = Ctl 'PUT' '/proxies/P4-PROTECTED' '{"name":"P4-PINNED"}'
$r = Via 7911
Rec 'Q-REJ' 'reselect pinned restores 200' "http=$r" ($r -eq '200')

# ---- group cannot be pointed at DIRECT (not a member) ------------------------------
$resp = Ctl 'PUT' '/proxies/P4-PROTECTED' '{"name":"DIRECT"}'
$after = Ctl 'GET' '/proxies/P4-PROTECTED' $null
Rec 'G-DIR' 'selecting DIRECT is refused; group unchanged' "resp=$resp" ($after -match '"now":"P4-PINNED"')
Stop-Instance

# ---- FT-01: pinned node refuses connections ----------------------------------------
Write-Config 1 'tls://223.5.5.5:853'
$null = Start-Instance
$r = Via 7911
$now = Ctl 'GET' '/proxies/P4-PROTECTED' $null
Rec 'FT-01' 'dead node -> request fails, no switch' "http=$r" (($r -ne '200') -and ($now -match '"now":"P4-PINNED"'))
Stop-Instance

# ---- FT-02: pinned node removed from config ----------------------------------------
$cfg = (Get-Content "$work\config.yaml" -Raw) -replace '(?m)^      - P4-NODE\r?$', '      - P4-GONE'
Set-Content -Path "$work\config-ft02.yaml" -Value $cfg -Encoding ASCII
$edited = $cfg -match 'P4-GONE'
$t = & $exe -t -d $work -f "$work\config-ft02.yaml" 2>&1 | Out-String
$rejected = $edited -and ($t -notmatch 'successful')
Rec 'FT-02' 'config referencing a missing node is rejected (no silent substitute)' "edited=$edited mihomo-t=$(if ($t -match 'successful') { 'accepted' } else { 'refused' })" $rejected

# ---- FT-04: DNS upstream unreachable ----------------------------------------------
# Positive control first: with a live upstream the controller DNS endpoint must answer,
# otherwise "not answered" below would prove nothing.
Write-Config 7897 'tls://223.5.5.5:853'
$null = Start-Instance
$q = Ctl 'GET' '/dns/query?name=www.baidu.com&type=A' $null
$posAnswered = $q -match '"Answer":\s*\[\s*\{'
Rec 'FT-04' 'positive control: live upstream answers' $(if ($posAnswered) { 'answered' } else { "not answered: $($q.Substring(0,[Math]::Min(80,$q.Length)))" }) $posAnswered
Stop-Instance

Write-Config 7897 'tls://127.0.0.1:1'
$null = Start-Instance
$q = Ctl 'GET' '/dns/query?name=www.baidu.com&type=A' $null
$answered = $q -match '"Answer":\s*\[\s*\{'
Rec 'FT-04' 'dead DNS upstream -> query not answered (no fallback)' $(if ($answered) { 'answered' } else { 'not answered' }) ($posAnswered -and -not $answered)
Stop-Instance

# ---- FT-06: mihomo process exits ---------------------------------------------------
Write-Config 7897 'tls://223.5.5.5:853'
$null = Start-Instance
$b = Via 7911
Stop-Instance
$r = Via 7911
$listening = [bool](Get-NetTCPConnection -LocalPort 7911 -State Listen -ErrorAction SilentlyContinue)
Rec 'FT-06' 'after exit: 7911 closed, request fails' "before=$b after=$r listening=$listening" (($b -eq '200') -and ($r -ne '200') -and -not $listening)

$log.Add('')
$log.Add('not covered here (need elevation or the real profile): FT-03/FT-11 negative controls -> p4-negctl.ps1;')
$log.Add('FT-05/07/08/09/10/12 -> see IMPLEMENTATION.md P4 section.')

Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
$log | Out-File -FilePath $OutFile -Encoding UTF8
$log
