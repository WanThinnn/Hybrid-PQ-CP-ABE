Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$Tokens = $null
$ParseErrors = $null
$Ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $Root 'scripts\build-deps.ps1'), [ref]$Tokens, [ref]$ParseErrors)
if ($ParseErrors.Count) { throw ($ParseErrors | Out-String) }
foreach ($FunctionName in @('Get-FileDigest', 'Get-FingerprintPath', 'Use-MsvcToolchain')) {
    $Definition = $Ast.Find({ param($Node)
        $Node -is [Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq $FunctionName
    }, $true)
    Invoke-Expression $Definition.Extent.Text
}
# Fail even if Get-FileHash happens to be installed on the test host.
function Get-FileHash { throw 'The dependency script must not call Get-FileHash' }
$OriginalLocation = (Get-Location).Path
$TestPrefix = Join-Path $Root 'build\tmp\test-dependency-hashes-'
$TestDirectory = $TestPrefix + [Guid]::NewGuid().ToString('N')
[void][IO.Directory]::CreateDirectory($TestDirectory)
try {
    Set-Location $TestDirectory
    # Simulate MSYS2's Unix link.exe preceding the Visual C++ linker on PATH.
    $FakeMsvc = Join-Path $TestDirectory 'MSVC tools'
    $FakeMsys = Join-Path $TestDirectory 'MSYS tools'
    New-Item -ItemType Directory -Force -Path $FakeMsvc, $FakeMsys | Out-Null
    foreach ($Executable in @('cl.exe', 'link.exe')) {
        [IO.File]::WriteAllBytes((Join-Path $FakeMsvc $Executable), [byte[]]@())
    }
    [IO.File]::WriteAllBytes((Join-Path $FakeMsys 'link.exe'), [byte[]]@())
    $OriginalPath = $env:PATH
    try {
        $env:PATH = "$FakeMsys;$FakeMsvc;$OriginalPath"
        $Selected = Use-MsvcToolchain
        if ($Selected.Compiler -ne (Join-Path $FakeMsvc 'cl.exe') -or
            $Selected.Linker -ne (Join-Path $FakeMsvc 'link.exe')) {
            throw 'MSVC tools were not selected from the same directory'
        }
        if ((Get-Command link.exe).Source -ne $Selected.Linker) {
            throw 'MSYS2 link.exe still takes precedence over the MSVC linker'
        }
        Remove-Item -LiteralPath (Join-Path $FakeMsvc 'link.exe')
        $MissingLinkerRejected = $false
        try {
            $null = Use-MsvcToolchain
        } catch {
            if ($_.Exception.Message -notlike 'MSVC linker not found beside cl.exe:*') { throw }
            $MissingLinkerRejected = $true
        }
        if (-not $MissingLinkerRejected) { throw 'Missing MSVC linker was accepted' }
        Write-Host 'PASS: MSVC link.exe wins over MSYS2 and missing linker fails closed'
    } finally {
        $env:PATH = $OriginalPath
    }
    [IO.File]::WriteAllBytes((Join-Path $TestDirectory 'empty.bin'), [byte[]]@())
    [IO.File]::WriteAllBytes((Join-Path $TestDirectory 'abc with spaces.bin'), [byte[]]@(97, 98, 99))
    $EmptyDigest = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    $AbcDigest = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    if ((Get-FileDigest 'empty.bin') -cne $EmptyDigest) { throw 'Empty-file SHA256 mismatch' }
    if ((Get-FileDigest 'abc with spaces.bin') -cne $AbcDigest) { throw 'SHA256 or PowerShell-relative path mismatch' }
    [IO.File]::Move((Join-Path $TestDirectory 'abc with spaces.bin'), (Join-Path $TestDirectory 'renamed.bin'))
    Write-Host 'PASS: SHA256 vectors, paths with spaces, PowerShell location, and stream disposal'
    try {
        $null = Get-FileDigest 'missing.bin'
        throw 'Expected a missing-file error'
    } catch {
        if ($_.Exception.Message -eq 'Expected a missing-file error') { throw }
    }
    # Readiness now validates output integrity via the shared Python helper.
    # Its complete/incomplete marker cases live in test_native_dependency_cache.py.
} finally {
    Set-Location $OriginalLocation
    $CleanupPath = [IO.Path]::GetFullPath($TestDirectory)
    if (-not $CleanupPath.StartsWith($TestPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Refusing cleanup outside the generated test directory'
    }
    [IO.Directory]::Delete($CleanupPath, $true)
}
