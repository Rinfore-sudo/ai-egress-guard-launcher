param(
    [Parameter(Mandatory=$true)][string]$CoreExe,
    [Parameter(Mandatory=$true)][string]$ScratchDir
)
$ErrorActionPreference = 'Stop'
if ($CoreExe -notmatch '^[A-Za-z]:[\\/]' -or $ScratchDir -notmatch '^[A-Za-z]:[\\/]') { throw 'Absolute local paths required' }
$CoreExe = [IO.Path]::GetFullPath($CoreExe)
$ScratchDir = [IO.Path]::GetFullPath($ScratchDir)
$runner = Join-Path $PSScriptRoot '..\tests\Aeg.Tests\bin\Release\net8.0-windows\Aeg.Tests.exe'
if (-not (Test-Path -LiteralPath $runner)) { throw 'Build the Release tests first' }
Remove-Item Env:HTTPS_PROXY,Env:HTTP_PROXY,Env:ALL_PROXY,Env:NO_PROXY -ErrorAction SilentlyContinue
# The runner verifies the core against its embedded release manifest before execution.
# It creates a unique child directory and owns every process in a Job.
# It never uses the production pipe, configuration, proxy ports or system rules.
& $runner --builtin-fault-matrix $CoreExe $ScratchDir
if ($LASTEXITCODE -ne 0) { throw 'Builtin fault matrix failed' }
