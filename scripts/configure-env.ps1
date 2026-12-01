# SPDX-License-Identifier: Apache-2.0
# Run from repository root:
#   .\scripts\configure-env.ps1
#   .\scripts\configure-env.ps1 -Wasm
#   .\scripts\configure-env.ps1 -Install
param([switch]$Install, [switch]$Wasm)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$configureFile = Join-Path $root 'configure'
$text = Get-Content -LiteralPath $configureFile -Raw
$parts = $text -split '(?m)^# WINDOWS CONFIGURE\r?$', 2
if ($parts.Count -ne 2) { throw 'Windows configure block not found.' }

# Run validation/setup in this PowerShell process rather than a disposable child.
$env:HCPABE_CONFIGURE_FILE = $configureFile
try {
    & ([scriptblock]::Create($parts[1])) -Install:$Install -Wasm:$Wasm
} finally {
    Remove-Item Env:HCPABE_CONFIGURE_FILE -ErrorAction SilentlyContinue
}

$activation = Join-Path $root $(if ($Wasm) { 'build/tools/activate-wasm.cmd' } else { 'build/tools/activate.cmd' })
if (-not (Test-Path -LiteralPath $activation)) {
    throw "No activation script found: $activation. Run configure with -Install or install the required tools."
}

# Batch files cannot directly mutate the parent PowerShell environment.
# Run the generated activation in cmd, then import its resulting environment.
$envLines = & $env:ComSpec /d /s /c ('call "' + $activation + '" && set')
if ($LASTEXITCODE -ne 0) { throw "Toolchain activation failed ($LASTEXITCODE)." }
foreach ($line in $envLines) {
    if ($line -match '^([^=]+)=(.*)$') {
        [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
    }
}
Write-Host '[OK] Toolchain activated in the current PowerShell session.'
