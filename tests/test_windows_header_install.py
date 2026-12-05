# SPDX-License-Identifier: Apache-2.0
"""Exercise the actual Crypto++ header installation loop without running MSBuild."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = shutil.which("powershell.exe") if os.name == "nt" else None


@unittest.skipUnless(POWERSHELL, "Windows PowerShell is required for header installation tests")
class WindowsHeaderInstallTests(unittest.TestCase):
    def run_install(self, mode):
        with tempfile.TemporaryDirectory(prefix="cryptopp headers ") as directory:
            root = Path(directory)
            source = root / "vendor/cryptopp/include"
            source.mkdir(parents=True)
            (source / "aes.h").write_text("new header", encoding="ascii")
            (source / "directory.h").mkdir()
            destination = root / "installed headers"
            destination.mkdir()
            (destination / "aes.h").write_text("old header", encoding="ascii")
            script = root / "check.ps1"
            script.write_text(r'''
param([string]$BuildScript, [string]$Mode)
$ErrorActionPreference = 'Stop'
$Tokens = $null
$ParseErrors = $null
$Ast = [System.Management.Automation.Language.Parser]::ParseFile($BuildScript, [ref]$Tokens, [ref]$ParseErrors)
if ($ParseErrors.Count) { throw ($ParseErrors | Out-String) }
$Function = $Ast.Find({ param($Node)
    $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq 'Build-CryptoPPStatic'
}, $true)
$Loop = $Function.Find({ param($Node)
    $Node -is [System.Management.Automation.Language.ForEachStatementAst] -and $Node.Variable.VariablePath.UserPath -eq 'Header'
}, $true)
if (-not $Loop) { throw 'Crypto++ header installation loop was not found' }
$DepIncludeDir = Join-Path $PWD 'installed headers'
$Target = Get-Item -LiteralPath (Join-Path $DepIncludeDir 'aes.h')
$Target.IsReadOnly = $true
$script:CopyAttempts = 0
function Start-Sleep { param([int]$Milliseconds) }
function Copy-Item {
    [CmdletBinding()]
    param([string]$LiteralPath, [string]$Destination, [switch]$Force)
    $script:CopyAttempts++
    if ($Mode -eq 'permanent' -or ($Mode -eq 'transient' -and $script:CopyAttempts -lt 3)) {
        throw [System.UnauthorizedAccessException]::new('simulated access denied')
    }
    Microsoft.PowerShell.Management\Copy-Item @PSBoundParameters
    (Get-Item -LiteralPath $Destination).IsReadOnly = $false
}
try {
    & ([scriptblock]::Create($Loop.Extent.Text))
    if ($Mode -eq 'permanent') { throw 'Permanent copy failure was ignored' }
    if ((Get-Content -LiteralPath (Join-Path $DepIncludeDir 'aes.h') -Raw) -ne 'new header') {
        throw 'Header contents were not replaced'
    }
    if (Test-Path -LiteralPath (Join-Path $DepIncludeDir 'directory.h')) { throw 'Header directory was copied' }
    if ($Mode -eq 'transient' -and $script:CopyAttempts -ne 3) { throw 'Transient failure was not retried' }
    Write-Output 'PASS header installation'
} catch {
    if ($Mode -ne 'permanent') { throw }
    if ($script:CopyAttempts -ne 5) { throw 'Permanent failure did not exhaust retries' }
    if ($_.Exception.Message -notlike '*Cannot install Crypto++ header*' -or
        -not $_.Exception.Message.Contains((Join-Path $PWD 'vendor\cryptopp\include\aes.h')) -or
        -not $_.Exception.Message.Contains((Join-Path $DepIncludeDir 'aes.h'))) {
        throw 'Copy failure did not identify the source and destination'
    }
    Write-Output 'PASS permanent copy failure reported'
} finally {
    (Get-Item -LiteralPath (Join-Path $DepIncludeDir 'aes.h')).IsReadOnly = $false
}
''', encoding="utf-8")
            result = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script),
                                     str(ROOT / "scripts/build-deps.ps1"), mode], cwd=root,
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("PASS", result.stdout)

    def test_read_only_destination_and_header_directory(self):
        self.run_install("normal")

    def test_transient_access_denied_is_retried(self):
        self.run_install("transient")

    def test_permanent_access_denied_reports_both_paths(self):
        self.run_install("permanent")


if __name__ == "__main__":
    unittest.main()
