param([string]$CorePath = '', [string]$BrowserPath = '', [string]$WebView2Path = '')
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo
$version = ([xml](Get-Content Directory.Build.props)).Project.PropertyGroup.Version
$stage = Join-Path $repo 'artifacts/stage'
$dist = Join-Path $repo 'artifacts/dist'
$payload = Join-Path $repo 'src/Aeg.Setup/payload.zip'
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force $stage, $dist | Out-Null
Get-ChildItem $dist -Filter '*.pdb' -File | Remove-Item -Force
foreach ($project in @('src/Aeg.Launcher', 'src/Aeg.Cli')) {
    dotnet publish $project -c Release -r win-x64 --self-contained true --no-restore -p:DebugType=none -p:DebugSymbols=false -o $stage
    if ($LASTEXITCODE -ne 0) { throw 'Publish failed' }
}
dotnet publish 'src/Aeg.Probe' -c Release -r win-x64 --self-contained true --no-restore -p:PublishTrimmed=true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -p:DebugSymbols=false -o $stage
if ($LASTEXITCODE -ne 0) { throw 'Probe publish failed' }
Copy-Item 'scripts/release-readme.txt' (Join-Path $stage 'README.txt')
# --- builtin core payload (B7) ---------------------------------------------
$coreRelease = Get-Content 'assets/core-release.json' -Raw | ConvertFrom-Json
$coreFile = [string]$coreRelease.fileName
$coreVersion = [string]$coreRelease.version
$expectedSha = [string]$coreRelease.sha256
if ($CorePath) { $coreSource = $CorePath }
else { $coreSource = Join-Path $env:LOCALAPPDATA ('AiEgressGuard\core-cache\' + $coreVersion + '\' + $coreFile) }
if (-not (Test-Path -LiteralPath $coreSource)) { throw "Builtin core missing: $coreSource" }
$actualSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $coreSource).Hash
if ($actualSha.ToLowerInvariant() -ne $expectedSha.ToLowerInvariant()) { throw "Builtin core SHA-256 mismatch: $coreSource" }
$coreStage = Join-Path $stage 'core'
New-Item -ItemType Directory -Force $coreStage | Out-Null
Copy-Item -LiteralPath $coreSource -Destination (Join-Path $coreStage $coreFile)
$license = 'assets/licenses/mihomo-GPL-3.0.txt'
if (-not (Test-Path -LiteralPath $license)) { throw "Builtin license missing: $license" }
Copy-Item -LiteralPath $license -Destination (Join-Path $coreStage 'mihomo-GPL-3.0.txt')
$sourceLines = @(
  ('mihomo ' + $coreRelease.version + ' (' + $coreRelease.architecture + ')'),
  ('SHA-256: ' + $expectedSha.ToLowerInvariant()),
  ('Source archive: ' + $coreRelease.sourceArchive),
  ('Source revision: ' + $coreRelease.sourceRevision)
)
[IO.File]::WriteAllText((Join-Path $coreStage 'mihomo-source.txt'), ($sourceLines -join "`n"))
# --- bundled browser ---------------------------------------------------------
$browserRelease = Get-Content 'assets/browser-release.json' -Raw | ConvertFrom-Json
$browserVersion = [string]$browserRelease.version
$browserFile = [string]$browserRelease.fileName
if ($BrowserPath) { $browserSource = $BrowserPath }
else { $browserSource = Join-Path $env:LOCALAPPDATA ('AiEgressGuard\browser-cache\' + $browserVersion + '\' + $browserFile) }
if (-not (Test-Path -LiteralPath $browserSource)) { throw "Bundled browser missing: $browserSource" }
$browserSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $browserSource).Hash
if ($browserSha -ine [string]$browserRelease.sha256) { throw "Bundled browser SHA-256 mismatch: $browserSource" }
$browserSignature = Get-AuthenticodeSignature -LiteralPath $browserSource
if ($browserSignature.Status -ne 'Valid' -or $browserSignature.SignerCertificate.Subject -notlike '*O=Mozilla Corporation*') { throw "Bundled browser signature invalid: $browserSource" }
$redist = Join-Path $stage 'redist'
New-Item -ItemType Directory -Force $redist | Out-Null
Copy-Item -LiteralPath $browserSource -Destination (Join-Path $redist 'firefox-esr-setup.exe')
if ($WebView2Path) { $webViewSource = $WebView2Path }
else { $webViewSource = Join-Path $env:LOCALAPPDATA 'AiEgressGuard\webview2-cache\MicrosoftEdgeWebview2Setup.exe' }
if (-not (Test-Path -LiteralPath $webViewSource)) { throw "WebView2 installer missing: $webViewSource" }
$webViewSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $webViewSource).Hash
if ($webViewSha -ine 'cf2f2445fef0c5c14e372045f84998771eeb8bb01d59be4afd00692fa160082e') { throw "WebView2 SHA-256 mismatch: $webViewSource" }
$webViewSignature = Get-AuthenticodeSignature -LiteralPath $webViewSource
if ($webViewSignature.Status -ne 'Valid' -or $webViewSignature.SignerCertificate.Subject -notlike '*O=Microsoft Corporation*') { throw "WebView2 signature invalid: $webViewSource" }
Copy-Item -LiteralPath $webViewSource -Destination (Join-Path $redist 'MicrosoftEdgeWebview2Setup.exe')
$files = @(Get-ChildItem $stage -File -Recurse)
foreach ($d in @(Get-ChildItem $stage -Directory -Recurse)) {
    $rel = $d.FullName.Substring($stage.Length + 1).Replace('\','/')
    if ($rel -match '(^|/)(p0|traffic|reports)(/|$)') { throw "Forbidden stage directory: $rel" }
}
foreach ($f in $files) {
    $rel = $f.FullName.Substring($stage.Length + 1).Replace('\','/')
    if ($rel -match '(^|/)(p0|traffic|reports)(/|$)' -or $rel -match '\.(jsonl|log|pdb)$' -or ($rel -match '\.json$' -and $rel -notmatch '(^|/)manifest\.json$|\.deps\.json$|\.runtimeconfig\.json$')) { throw "Forbidden stage file: $rel" }
}
$entries = @($files | ForEach-Object { @{ Path = $_.FullName.Substring($stage.Length + 1).Replace('\','/'); Sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash } })
@{ Version = "$version"; Files = $entries } | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 (Join-Path $stage 'manifest.json')
if (Test-Path $payload) { Remove-Item $payload }
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $payload -CompressionLevel Optimal
try {
    dotnet publish src/Aeg.Setup -c Release -r win-x64 --self-contained true --no-restore -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -p:DebugSymbols=false -o $dist
    if ($LASTEXITCODE -ne 0) { throw 'Setup publish failed' }
    $exe = Join-Path $dist "Aegis-Setup-$version.exe"
    Move-Item -Force (Join-Path $dist 'Aeg.Setup.exe') $exe
    ((Get-FileHash -Algorithm SHA256 $exe).Hash + '  ' + [IO.Path]::GetFileName($exe)) | Set-Content -Encoding ASCII "$exe.sha256"
} finally { if (Test-Path $payload) { Remove-Item $payload } }
