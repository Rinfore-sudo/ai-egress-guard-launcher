# Create desktop shortcuts for the launcher (ASCII-only for PS5.1 safety)
# Every Claude shortcut goes THROUGH the launcher (--launch ...), so each start runs the
# launch gate, the safe auto-fixes and the runtime monitor. A running launcher receives the
# request instead of starting a second copy.
# Only creates shortcuts; changes no network/firewall config.

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot

$launcher = Join-Path $repo 'src\Aeg.Launcher\bin\Debug\net8.0-windows\AegLauncher.exe'
$cfg = "$env:LOCALAPPDATA\AiEgressGuard\p0\guard.config.json"

if (-not (Test-Path $launcher)) { throw "launcher not found: $launcher (build first)" }
if (-not (Test-Path $cfg))      { throw "config not found: $cfg" }

$desktopDir = [Environment]::GetFolderPath('Desktop')
$ws = New-Object -ComObject WScript.Shell

function New-LauncherShortcut([string]$name, [string]$launchArg, [string]$description) {
  $path = Join-Path $desktopDir $name
  $s = $ws.CreateShortcut($path)
  $s.TargetPath = $launcher
  $s.Arguments = "--config `"$cfg`"" + $(if ($launchArg) { " --launch $launchArg" } else { '' })
  $s.WorkingDirectory = (Split-Path $launcher)
  $s.Description = $description
  $s.IconLocation = "$launcher,0"
  $s.Save()
  return $path
}

$made = @()
$made += New-LauncherShortcut 'Aegis.lnk' '' 'Aegis launcher: check, launch and monitor protected Claude'
$made += New-LauncherShortcut 'Claude Web (protected).lnk' 'web' 'Check, then open claude.ai in the dedicated protected browser'
# Replaces the old shortcut that started Claude.exe directly with proxy flags, which skipped
# the launch gate and the monitor.
$made += New-LauncherShortcut 'Claude (protected).lnk' 'desktop' 'Check, then start Claude Desktop pinned to 127.0.0.1:7901'

Write-Output "created:"
$made | ForEach-Object { Write-Output "  $_" }
Write-Output ""
Write-Output "note: 'Claude (protected)' restarts a running Claude Desktop so the proxy flags apply."
