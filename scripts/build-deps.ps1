param(
    [ValidateSet("all", "cryptopp", "liboqs", "rabe", "circl", "covercrypt", "covercrypt-test", "pqc-underskrift")]
    [string]$Dependency = "all",
    [int]$Jobs = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# GitHub Actions starts this script from pwsh, but workers use Windows
# PowerShell. Prefer its own modules over inherited PowerShell 7 modules.
if ($PSVersionTable.PSEdition -eq "Desktop") {
    $NativeModules = Join-Path $PSHOME "Modules"
    $ModulePaths = @($env:PSModulePath -split ';' | Where-Object { $_ -and $_ -ne $NativeModules })
    $env:PSModulePath = (@($NativeModules) + $ModulePaths) -join ';'
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $Root

$DepsDir = Join-Path $Root "build\deps\windows"
$WorkDir = Join-Path $DepsDir ".work"
$IncludeDir = Join-Path $DepsDir "include"
$LibDir = Join-Path $DepsDir "lib"
$BuildVersion = "7"

$TotalJobs = $Jobs
if ($TotalJobs -le 0 -and $env:JOBS -match '^\d+$') {
    $TotalJobs = [int]$env:JOBS
} elseif ($TotalJobs -le 0 -and $env:MAKEFLAGS -match '(?:^|\s)-?j\s*(\d+)(?:\s|$)') {
    $TotalJobs = [int]$Matches[1]
} elseif ($TotalJobs -le 0 -and $env:MAKEFLAGS -match '--jobs(?:=|\s+)(\d+)') {
    $TotalJobs = [int]$Matches[1]
}
if ($TotalJobs -le 0) {
    $TotalJobs = [Environment]::ProcessorCount
}
if ($TotalJobs -le 0) {
    throw "Invalid job count: $TotalJobs"
}

Remove-Item Env:MAKEFLAGS -ErrorAction SilentlyContinue
Remove-Item Env:MFLAGS -ErrorAction SilentlyContinue
Remove-Item Env:MAKELEVEL -ErrorAction SilentlyContinue

$InnerJobs = $TotalJobs

Write-Host "Dependency build starting: windows (total jobs=$TotalJobs)"

New-Item -ItemType Directory -Force -Path $WorkDir, $IncludeDir, $LibDir | Out-Null

# Git Bash -> PowerShell may not transfer the Cargo binary path correctly.
# Use the standard rustup bin directory when present (only for the PDF crate).
if ($Dependency -eq "pqc-underskrift") {
    # Some Git Bash launches omit .EXE from PATHEXT, breaking 'Get-Command cargo'.
    if (($env:PATHEXT -split ';') -notcontains '.EXE') {
        $env:PATHEXT = '.COM;.EXE;.BAT;.CMD;' + $env:PATHEXT
    }
    $CargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } elseif ($env:USERPROFILE) { Join-Path $env:USERPROFILE ".cargo" } else { $null }
    if (-not $CargoHome) {
        $CargoCommand = Get-Command cargo.exe -ErrorAction SilentlyContinue
        if ($CargoCommand) { $CargoHome = Split-Path (Split-Path $CargoCommand.Source -Parent) -Parent }
    }
    if ($CargoHome) {
        # Fingerprint Python also needs a stable Cargo home when launched via make/Git Bash.
        $env:CARGO_HOME = $CargoHome
        $CargoBin = Join-Path $CargoHome "bin"
        if (Test-Path (Join-Path $CargoBin "cargo.exe")) {
            $env:PATH = $CargoBin + ";" + $env:PATH
        }
    }
}
$Required = if ($Dependency -eq "pqc-underskrift") { @("cargo", "rustup", "python") } else { @("cmake", "msbuild", "cargo", "go", "gcc", "lib.exe", "cl.exe", "python") }
foreach ($Tool in $Required) {
    if (-not (Get-Command $Tool -ErrorAction SilentlyContinue)) {
        throw "Missing required tool: $Tool"
    }
}

function Use-MsvcToolchain {
    # MSYS2 also ships link.exe (the Unix link utility). Resolve the real
    # MSVC linker beside cl.exe instead of trusting the inherited PATH.
    $Compiler = (Get-Command cl.exe -ErrorAction Stop).Source
    $BinDir = Split-Path $Compiler -Parent
    $Linker = Join-Path $BinDir 'link.exe'
    if (-not (Test-Path -LiteralPath $Linker -PathType Leaf)) {
        throw "MSVC linker not found beside cl.exe: $Linker"
    }
    $env:PATH = $BinDir + ';' + $env:PATH
    return [PSCustomObject]@{ Compiler = $Compiler; Linker = $Linker }
}

function Get-TextHash([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-FileDigest([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $Stream = $null
    try {
        # Resolve against PowerShell's location; Set-Location does not update
        # the process working directory used by System.IO relative paths.
        $ResolvedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $Stream = [System.IO.File]::OpenRead($ResolvedPath)
        return ([BitConverter]::ToString($sha.ComputeHash($Stream))).Replace("-", "").ToLowerInvariant()
    } finally {
        if ($Stream) { $Stream.Dispose() }
        $sha.Dispose()
    }
}

function Get-FingerprintPath([string]$Name) {
    if ($Name -eq 'cryptopp-dll') { return Join-Path $LibDir 'cryptopp\.dll-fingerprint' }
    return Join-Path (Join-Path $LibDir $Name) ".fingerprint"
}

function Get-NativeFingerprint([string]$Name, [string]$Context) {
    $Value = & python scripts/native-dependency-cache.py fingerprint windows $Name $Context
    if ($LASTEXITCODE -ne 0) { throw "Cannot fingerprint dependency: $Name" }
    return ($Value -join "`n").Trim()
}

function Test-DependencyCache([string]$Name, [string]$Fingerprint, [string[]]$Outputs) {
    # Render status text without adding it to this function's Boolean result.
    & python scripts/native-dependency-cache.py check windows $Name $Fingerprint | Out-Host
    if ($LASTEXITCODE -ne 0) { return $false }
    foreach ($Output in $Outputs) {
        if (-not (Test-Path $Output)) { return $false }
    }
    return $true
}

function Write-DependencyFingerprint([string]$Name, [string]$Fingerprint, [string[]]$Extra = @()) {
    & python scripts/native-dependency-cache.py record windows $Name $Fingerprint
    if ($LASTEXITCODE -ne 0) { throw "Cannot record dependency outputs: $Name" }
    $DepLibDir = Join-Path $LibDir $Name
    New-Item -ItemType Directory -Force -Path $DepLibDir | Out-Null

    @(
        "fingerprint=$Fingerprint",
        "platform=windows",
        "abi=msvc",
        "build_version=$BuildVersion"
    ) + $Extra | Set-Content (Get-FingerprintPath $Name)
}

function Get-Sccache {
    $Command = Get-Command sccache -ErrorAction SilentlyContinue
    if ($Command) { return $Command.Source }
    return $null
}

function Build-CryptoPP {
    Build-CryptoPPStatic
    Build-CryptoPPDll
}

function Build-CryptoPPStatic {
    $Upstream = Get-FileDigest "vendor\cryptopp\UPSTREAM.md"
    $Toolchain = (Get-Command cl.exe).Source
    $RuntimeProps = Join-Path $PSScriptRoot "cryptopp-msvc.props"
    $RuntimePropsHash = Get-FileDigest $RuntimeProps
    $Fingerprint = Get-NativeFingerprint "cryptopp" "cryptopp|$BuildVersion|windows|$Upstream|$Toolchain|Release|x64|MSVC|out-of-source|$RuntimePropsHash"

    $DepLibDir = Join-Path $LibDir "cryptopp"
    $DepIncludeDir = Join-Path $IncludeDir "cryptopp"
    $Work = Join-Path $WorkDir "cryptopp"
    $OutDir = Join-Path $Work "out"
    $ObjDir = Join-Path $Work "obj"
    $CryptoLib = Join-Path $DepLibDir "libcryptopp.lib"
    $CryptoHeader = Join-Path $DepIncludeDir "aes.h"

    if (Test-DependencyCache "cryptopp" $Fingerprint @($CryptoLib, $CryptoHeader)) {
        Write-Host "==> Crypto++: cached"
        return
    }

    Write-Host "==> Crypto++ ($InnerJobs jobs, MSVC)"
    Remove-Item $Work, $DepLibDir, $DepIncludeDir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $OutDir, $ObjDir, $DepLibDir, $DepIncludeDir | Out-Null

    $MsbuildOut = $OutDir.TrimEnd('\') + "\"
    $MsbuildObj = $ObjDir.TrimEnd('\') + "\"

    & msbuild "vendor\cryptopp\cryptlib.vcxproj" "/m:$InnerJobs" /p:Configuration=Release /p:Platform=x64 "/p:OutDir=$MsbuildOut" "/p:IntDir=$MsbuildObj" "/p:ForceImportBeforeCppTargets=$RuntimeProps"
    if ($LASTEXITCODE -ne 0) { throw "Crypto++ build failed" }

    $Built = Join-Path $OutDir "cryptlib.lib"
    if (-not (Test-Path $Built)) { throw "cryptlib.lib not found after Crypto++ build: $Built" }

    Copy-Item $Built $CryptoLib -Force
    # Install headers one-by-one. Avoid pipeline Copy-Item here: on GitHub
    # Windows runners it can fail with a generic UnauthorizedAccessException
    # and hide which source/destination caused the failure.
    foreach ($Header in Get-ChildItem "vendor\cryptopp\include" -Filter "*.h" -File) {
        $Target = Join-Path $DepIncludeDir $Header.Name
        $Copied = $false
        for ($Attempt = 1; $Attempt -le 5 -and -not $Copied; $Attempt++) {
            try {
                if (Test-Path $Target) {
                    $TargetItem = Get-Item -LiteralPath $Target -Force
                    if ($TargetItem.IsReadOnly) { $TargetItem.IsReadOnly = $false }
                }
                Copy-Item -LiteralPath $Header.FullName -Destination $Target -Force -ErrorAction Stop
                $Copied = $true
            } catch {
                if ($Attempt -eq 5) {
                    throw "Cannot install Crypto++ header '$($Header.FullName)' to '$Target' after $Attempt attempts: $($_.Exception.Message)"
                }
                Start-Sleep -Milliseconds (100 * $Attempt)
            }
        }
    }

    Write-DependencyFingerprint "cryptopp" $Fingerprint
    Remove-Item $Work -Recurse -Force
}

function Build-CryptoPPDll {
    $DllProps = Join-Path $PSScriptRoot "cryptopp-dll.props"
    $RuntimePropsHash = Get-FileDigest (Join-Path $PSScriptRoot "cryptopp-msvc.props")
    $DllPropsHash = Get-FileDigest $DllProps
    $SelfTestHash = Get-FileDigest "vendor\cryptopp\src\test\fipstest.cpp"
    $DllSourceHash = Get-FileDigest "vendor\cryptopp\src\core\dll.cpp"
    $Upstream = Get-FileDigest "vendor\cryptopp\UPSTREAM.md"
    $Toolchain = (Get-Command cl.exe).Source
    $Fingerprint = Get-NativeFingerprint "cryptopp-dll" "cryptopp-dll|$BuildVersion|$Upstream|$Toolchain|x64|Release|MD|$RuntimePropsHash|$DllPropsHash|$SelfTestHash|$DllSourceHash"
    $DepLibDir = Join-Path $LibDir "cryptopp"
    $Dll = Join-Path $DepLibDir "cryptopp.dll"
    $ImportLib = Join-Path $DepLibDir "cryptopp.lib"
    $FingerprintPath = Join-Path $DepLibDir ".dll-fingerprint"
    if (Test-DependencyCache "cryptopp-dll" $Fingerprint @($Dll, $ImportLib)) {
        Write-Host "==> Crypto++: cached"
        return
    }
    $Work = Join-Path $WorkDir "cryptopp-dll"
    $OutDir = Join-Path $Work "out"
    $ObjDir = Join-Path $Work "obj"
    Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $OutDir, $ObjDir | Out-Null
    Write-Host "==> Crypto++ ($InnerJobs jobs, MSVC x64, /MD)"
    & msbuild "vendor\cryptopp\cryptdll.vcxproj" "/m:$InnerJobs" /p:Configuration=Release /p:Platform=x64 "/p:OutDir=$OutDir\" "/p:IntDir=$ObjDir\" "/p:ForceImportBeforeCppTargets=$DllProps"
    if ($LASTEXITCODE -ne 0) { throw "Crypto++ build failed" }
    Copy-Item (Join-Path $OutDir "cryptopp.dll") $Dll -Force
    Copy-Item (Join-Path $OutDir "cryptopp.lib") $ImportLib -Force
    & python scripts/native-dependency-cache.py record windows cryptopp-dll $Fingerprint
    if ($LASTEXITCODE -ne 0) { throw "Cannot record Crypto++ outputs" }
    "fingerprint=$Fingerprint" | Set-Content $FingerprintPath
    Remove-Item $Work -Recurse -Force
    Write-Host "Crypto++: $Dll"
    Write-Host "Import library: $ImportLib"
}

function Build-LibOqs {
    $Upstream = Get-FileDigest "vendor\liboqs\UPSTREAM.md"
    $Toolchain = $MsvcTools.Compiler
    $Ninja = Get-Command ninja -ErrorAction SilentlyContinue
    $Generator = if ($Ninja) { "Ninja" } else { "Visual Studio 17 2022" }
    $CompilerOptsHash = Get-FileDigest "vendor\liboqs\.CMake\compiler_opts.cmake"
    $CMakeHash = Get-FileDigest "vendor\liboqs\CMakeLists.txt"
    $CommonHeaderHash = Get-FileDigest "vendor\liboqs\src\common\common.h"
    $Fingerprint = Get-NativeFingerprint "liboqs" "liboqs|$BuildVersion|windows|$Upstream|$Toolchain|$Generator|ML-KEM+ML-DSA|minimal|static+shared|PIC|no-openssl|MD|$CompilerOptsHash|$CMakeHash|$CommonHeaderHash"

    $DepLibDir = Join-Path $LibDir "liboqs"
    $DepIncludeDir = Join-Path $IncludeDir "liboqs"
    $WorkStatic = Join-Path $WorkDir "liboqs-static"
    $WorkShared = Join-Path $WorkDir "liboqs-shared"
    $StageStatic = Join-Path $WorkDir "liboqs-stage-static"
    $StageShared = Join-Path $WorkDir "liboqs-stage-shared"
    $OutStaticLib = Join-Path $DepLibDir "liboqs.lib"
    $OutDll = Join-Path $DepLibDir "liboqs.dll"
    $OutImportLib = Join-Path $DepLibDir "liboqs_import.lib"
    $OqsHeader = Join-Path $DepIncludeDir "oqs\oqs.h"

    if (Test-DependencyCache "liboqs" $Fingerprint @($OutStaticLib, $OutDll, $OutImportLib, $OqsHeader)) {
        Write-Host "==> liboqs: cached"
        return
    }

    Write-Host "==> liboqs ($InnerJobs jobs, $Generator, MSVC, static + shared)"
    Remove-Item $DepLibDir, (Join-Path $IncludeDir "oqs"), $DepIncludeDir, $StageStatic, $StageShared, $WorkStatic, $WorkShared -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $WorkStatic, $WorkShared, $StageStatic, $StageShared, $DepLibDir, $DepIncludeDir | Out-Null

    $BaseArgs = @(
        "-S", "vendor\liboqs",
        "-G", $Generator,
        "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
        "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL",
        "-DCMAKE_C_FLAGS=/GS /sdl /guard:cf",
        "-DCMAKE_CXX_FLAGS=/GS /sdl /guard:cf",
        "-DCMAKE_SHARED_LINKER_FLAGS=/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF",
        "-DOQS_BUILD_ONLY_LIB=ON",
        "-DOQS_USE_OPENSSL=OFF",
        "-DOQS_MINIMAL_BUILD=KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87"
    )

    if ($Generator -eq "Visual Studio 17 2022") {
        $BaseArgs += @("-A", "x64")
    } else {
        # Ninja must not auto-detect MinGW cc.exe and pass it MSVC-only flags.
        $BaseArgs += @("-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_C_COMPILER=$Toolchain", "-DCMAKE_CXX_COMPILER=$Toolchain")
    }

    $Sccache = Get-Sccache
    if ($Sccache) {
        $BaseArgs += @("-DCMAKE_C_COMPILER_LAUNCHER=$Sccache", "-DCMAKE_CXX_COMPILER_LAUNCHER=$Sccache")
    }

    # Static pass.
    & cmake @BaseArgs "-B" $WorkStatic "-DCMAKE_INSTALL_PREFIX=$StageStatic" "-DBUILD_SHARED_LIBS=OFF"
    if ($LASTEXITCODE -ne 0) { throw "liboqs static configure failed" }

    & cmake --build $WorkStatic --config Release --target install --parallel $InnerJobs
    if ($LASTEXITCODE -ne 0) { throw "liboqs static build failed" }

    $BuiltStatic = Get-ChildItem $StageStatic -Recurse -Filter "oqs.lib" | Select-Object -First 1
    if (-not $BuiltStatic) { throw "oqs.lib not found after liboqs static build" }

    Copy-Item $BuiltStatic.FullName $OutStaticLib -Force
    Copy-Item (Join-Path $StageStatic "include\oqs") (Join-Path $DepIncludeDir "oqs") -Recurse -Force

    # Shared pass uses a separate CMake cache to avoid Ninja regeneration loops.
    & cmake @BaseArgs "-B" $WorkShared "-DCMAKE_INSTALL_PREFIX=$StageShared" "-DBUILD_SHARED_LIBS=ON"
    if ($LASTEXITCODE -ne 0) { throw "liboqs shared configure failed" }

    & cmake --build $WorkShared --config Release --target install --parallel $InnerJobs
    if ($LASTEXITCODE -ne 0) { throw "liboqs shared build failed" }

    $BuiltDll = Get-ChildItem $StageShared -Recurse -Filter "oqs.dll" | Select-Object -First 1
    $BuiltImport = Get-ChildItem $StageShared -Recurse -Filter "oqs.lib" | Select-Object -First 1
    if (-not $BuiltDll) { throw "oqs.dll not found after liboqs shared build" }
    if (-not $BuiltImport) { throw "oqs.lib import library not found after liboqs shared build" }

    Copy-Item $BuiltDll.FullName $OutDll -Force
    Copy-Item $BuiltImport.FullName $OutImportLib -Force

    Write-DependencyFingerprint "liboqs" $Fingerprint
    Remove-Item $WorkStatic, $WorkShared, $StageStatic, $StageShared -Recurse -Force
}

function Build-Rabe {
    $RustTarget = "x86_64-pc-windows-msvc"
    $Upstream = Get-FileDigest "vendor\rabe\UPSTREAM.md"
    $Lock = Get-FileDigest "bindings\ffi\rabe\Cargo.lock"
    $Header = Get-FileDigest "bindings\ffi\rabe\include\rabe_ffi.h"
    $Rustup = Get-Command rustup -ErrorAction SilentlyContinue
    $RustToolchain = $null

    if ($Rustup) {
        $Toolchains = @(& rustup toolchain list) | ForEach-Object { ($_ -split '\s+')[0] }
        $RustToolchain = $Toolchains | Where-Object { $_ -eq "stable-x86_64-pc-windows-msvc" } | Select-Object -First 1
        if (-not $RustToolchain) {
            $RustToolchain = $Toolchains | Where-Object { $_ -match 'x86_64-pc-windows-msvc$' } | Select-Object -First 1
        }
        if (-not $RustToolchain) {
            throw "No x86_64-pc-windows-msvc Rust toolchain is installed."
        }
        $RustVersion = (& rustup run $RustToolchain rustc -vV) -join [Environment]::NewLine
    } else {
        $Rustc = Get-Command rustc -ErrorAction SilentlyContinue
        if (-not $Rustc) { throw "rustc was not found" }
        $RustVersion = (& rustc -vV) -join [Environment]::NewLine
    }

    $NormalizeScript = Join-Path $PSScriptRoot "normalize-msvc-library.ps1"
    $NormalizeHash = Get-FileDigest $NormalizeScript
    $Fingerprint = Get-NativeFingerprint "rabe" "rabe|$BuildVersion|windows|$Upstream|$Lock|$Header|$RustVersion|$RustTarget|$RustToolchain|release|panic=unwind|lto=false|$NormalizeHash"

    $DepLibDir = Join-Path $LibDir "rabe"
    $DepIncludeDir = Join-Path $IncludeDir "rabe"
    $Work = Join-Path $WorkDir "rabe-target"
    $OutLib = Join-Path $DepLibDir "librabe_ffi.lib"
    $RabeHeader = Join-Path $DepIncludeDir "rabe_ffi.h"

    if (Test-DependencyCache "rabe" $Fingerprint @($OutLib, (Join-Path $DepLibDir 'rabe_ffi.dll'), $RabeHeader)) {
        Write-Host "==> AC17 FFI: cached"
        return
    }

    Write-Host "==> AC17 FFI ($InnerJobs jobs, target=$RustTarget)"
    Remove-Item $Work, $DepLibDir, $DepIncludeDir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $DepLibDir, $DepIncludeDir | Out-Null

    if ($Rustup) {
        $InstalledTargets = @(& rustup target list --installed --toolchain $RustToolchain)
        if ($InstalledTargets -notcontains $RustTarget) {
            throw "Rust target $RustTarget is not installed for $RustToolchain"
        }
    }

    $env:CARGO_TARGET_DIR = $Work
    $Sccache = Get-Sccache
    if ($Sccache) { $env:RUSTC_WRAPPER = $Sccache }

    # Both Rust schemes share one runtime when linked into the native library.
    # LTO must not embed a second copy of std symbols in the Rabe FFI objects.
    $OldLto = $env:CARGO_PROFILE_RELEASE_LTO
    $OldPanic = $env:CARGO_PROFILE_RELEASE_PANIC
    try {
        $env:CARGO_PROFILE_RELEASE_LTO = 'false'
        $env:CARGO_PROFILE_RELEASE_PANIC = 'unwind'
        if ($RustToolchain) {
            & cargo "+$RustToolchain" build --locked --jobs $InnerJobs --target $RustTarget --manifest-path "bindings\ffi\rabe\Cargo.toml" --release
        } else {
            & cargo build --locked --jobs $InnerJobs --target $RustTarget --manifest-path "bindings\ffi\rabe\Cargo.toml" --release
        }
    } finally {
        $env:CARGO_PROFILE_RELEASE_LTO = $OldLto
        $env:CARGO_PROFILE_RELEASE_PANIC = $OldPanic
    }
    if ($LASTEXITCODE -ne 0) { throw "AC17 FFI build failed" }

    $Release = Join-Path $Work "$RustTarget\release"
    $BuiltLib = Join-Path $Release "rabe_ffi.lib"
    if (-not (Test-Path $BuiltLib)) { throw "MSVC rabe_ffi.lib not found after Cargo build" }

    & $NormalizeScript -InputLib $BuiltLib -OutputLib $OutLib
    $BuiltDll = Join-Path $Release "rabe_ffi.dll"
    if (Test-Path $BuiltDll) { Copy-Item $BuiltDll $DepLibDir -Force }

    Copy-Item "bindings\ffi\rabe\include\rabe_ffi.h" $RabeHeader -Force
    Write-DependencyFingerprint "rabe" $Fingerprint @("rust_target=$RustTarget", "rust_toolchain=$RustToolchain")
    Remove-Item $Work -Recurse -Force
}

function Build-CoverCrypt([bool]$RunTests = $false) {
    $Target = "x86_64-pc-windows-msvc"
    $Toolchains = @(& rustup toolchain list) | ForEach-Object { ($_ -split '\s+')[0] }
    $Toolchain = $Toolchains | Where-Object { $_ -eq "stable-x86_64-pc-windows-msvc" } | Select-Object -First 1
    if (-not $Toolchain) { $Toolchain = $Toolchains | Where-Object { $_ -match 'x86_64-pc-windows-msvc$' } | Select-Object -First 1 }
    if (-not $Toolchain) { throw "CoverCrypt requires an installed x64 MSVC Rust toolchain" }
    $Version = (& rustup run $Toolchain rustc -vV) -join "`n"
    $Inputs = @(Get-ChildItem "vendor\cover_crypt\src", "bindings\ffi\covercrypt\src" -Recurse -File) + @(
        Get-Item "vendor\cover_crypt\Cargo.toml", "vendor\cover_crypt\Cargo.lock", "vendor\cover_crypt\UPSTREAM.md",
            "bindings\ffi\covercrypt\Cargo.toml", "bindings\ffi\covercrypt\Cargo.lock", "bindings\ffi\covercrypt\include\covercrypt_ffi.h", "scripts\normalize-msvc-library.ps1"
    )
    $Digests = ($Inputs | Sort-Object FullName | ForEach-Object { Get-FileDigest $_.FullName }) -join '|'
    $Fingerprint = Get-NativeFingerprint "covercrypt" "covercrypt|$BuildVersion|$Target|$Version|$Digests|mlkem-768|curve25519"
    $DepLibDir = Join-Path $LibDir "covercrypt"
    $DepIncludeDir = Join-Path $IncludeDir "covercrypt"
    $OutLib = Join-Path $DepLibDir "libcovercrypt_ffi.lib"
    $OutDll = Join-Path $DepLibDir "covercrypt_ffi.dll"
    $OutImportLib = Join-Path $DepLibDir "covercrypt_ffi.dll.lib"
    $Header = Join-Path $DepIncludeDir "covercrypt_ffi.h"
    $Work = Join-Path $WorkDir "covercrypt-target"
    if ($RunTests) {
        $env:CARGO_TARGET_DIR = Join-Path $Root "build\artifacts\windows\covercrypt-rust-tests"
        & cargo "+$Toolchain" test --locked --release --jobs $InnerJobs --manifest-path "vendor\cover_crypt\Cargo.toml" --lib --no-default-features --features curve25519,mlkem-768
        if ($LASTEXITCODE -ne 0) { throw "CoverCrypt upstream tests failed" }
        return
    }
    if (Test-DependencyCache "covercrypt" $Fingerprint @($OutLib, $OutDll, $OutImportLib, $Header)) {
        Write-Host "==> CoverCrypt: cached"
        return
    }
    Write-Host "==> CoverCrypt ($InnerJobs jobs, MSVC, Curve25519 + ML-KEM-768, static + shared C ABI)"
    # Cargo's timestamp cache must not defeat content-based invalidation.
    Remove-Item $Work, $DepLibDir, $DepIncludeDir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $DepLibDir, $DepIncludeDir | Out-Null
    $env:CARGO_TARGET_DIR = $Work
    $Sccache = Get-Sccache
    if ($Sccache) { $env:RUSTC_WRAPPER = $Sccache }
    & cargo "+$Toolchain" build --locked --release --jobs $InnerJobs --target $Target --manifest-path "bindings\ffi\covercrypt\Cargo.toml"
    if ($LASTEXITCODE -ne 0) { throw "CoverCrypt native bridge build failed" }
    & (Join-Path $PSScriptRoot "normalize-msvc-library.ps1") -InputLib (Join-Path $Work "$Target\release\covercrypt_ffi.lib") -OutputLib $OutLib
    Copy-Item (Join-Path $Work "$Target\release\covercrypt_ffi.dll") $OutDll -Force
    Copy-Item (Join-Path $Work "$Target\release\covercrypt_ffi.dll.lib") $OutImportLib -Force
    Copy-Item "bindings\ffi\covercrypt\include\covercrypt_ffi.h" $Header -Force
    Write-DependencyFingerprint "covercrypt" $Fingerprint @("rust_target=$Target", "rust_toolchain=$Toolchain", "features=curve25519,mlkem-768")
}

function Build-PqcUnderskrift {
    # Build the C ABI bridge (static + DLL); do not link the core yet.
    $Target = "x86_64-pc-windows-msvc"
    $Toolchains = @(& rustup toolchain list) | ForEach-Object { ($_ -split '\s+')[0] }
    $Toolchain = $Toolchains | Where-Object { $_ -eq "stable-x86_64-pc-windows-msvc" } | Select-Object -First 1
    if (-not $Toolchain) {
        $Toolchain = $Toolchains | Where-Object { $_ -match 'x86_64-pc-windows-msvc$' } | Select-Object -First 1
    }
    if (-not $Toolchain) { throw "pqc-underskrift requires an installed x64 MSVC Rust toolchain" }
    $Version = (& rustup run $Toolchain rustc -vV) -join "`n"
    $Fingerprint = Get-NativeFingerprint "pqc-underskrift" "pqc-underskrift|$BuildVersion|$Target|$Version|$Toolchain|ffi-static+dll|external-composite|panic=unwind"
    $Work = Join-Path $WorkDir "pqc-underskrift-target"
    $DepLibDir = Join-Path $LibDir "pqc-underskrift"
    $IncludeDirPdf = Join-Path $IncludeDir "pqc-underskrift"
    $OutLib = Join-Path $DepLibDir "libpqc_underskrift_ffi.lib"
    $OutDll = Join-Path $DepLibDir "pqc_underskrift_ffi.dll"
    $OutImportLib = Join-Path $DepLibDir "pqc_underskrift_ffi.dll.lib"
    $Header = Join-Path $IncludeDirPdf "pqc_underskrift_ffi.h"
    if (Test-DependencyCache "pqc-underskrift" $Fingerprint @($OutLib, $OutDll, $OutImportLib, $Header)) {
        Write-Host "==> pqc-underskrift: cached"
        return
    }
    Write-Host "==> pqc-underskrift ($InnerJobs jobs, PDF C ABI static + DLL)"
    Remove-Item $Work, $DepLibDir, $IncludeDirPdf -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $DepLibDir, $IncludeDirPdf | Out-Null

    $OldTargetDir = $env:CARGO_TARGET_DIR
    $OldLto = $env:CARGO_PROFILE_RELEASE_LTO
    $OldPanic = $env:CARGO_PROFILE_RELEASE_PANIC
    $OldWrapper = $env:RUSTC_WRAPPER
    $OldTemp = $env:TEMP
    $OldTmp = $env:TMP
    $BuildTemp = Join-Path $WorkDir "pqc-underskrift-temp"
    New-Item -ItemType Directory -Force -Path $BuildTemp | Out-Null
    try {
        $env:TEMP = $BuildTemp
        $env:TMP = $BuildTemp
        $env:CARGO_TARGET_DIR = $Work
        $env:CARGO_PROFILE_RELEASE_LTO = 'false'
        $env:CARGO_PROFILE_RELEASE_PANIC = 'unwind'
        $Sccache = Get-Sccache
        if ($Sccache) { $env:RUSTC_WRAPPER = $Sccache }
        & cargo "+$Toolchain" build --locked --release --jobs $InnerJobs --target $Target --manifest-path "bindings\ffi\pqc-underskrift\Cargo.toml"
        if ($LASTEXITCODE -ne 0) { throw "pqc-underskrift PDF C ABI build failed" }
    } finally {
        $env:CARGO_TARGET_DIR = $OldTargetDir
        $env:CARGO_PROFILE_RELEASE_LTO = $OldLto
        $env:CARGO_PROFILE_RELEASE_PANIC = $OldPanic
        $env:RUSTC_WRAPPER = $OldWrapper
        $env:TEMP = $OldTemp
        $env:TMP = $OldTmp
    }
    $Release = Join-Path $Work "$Target\release"
    $Built = Join-Path $Release "pqc_underskrift_ffi.lib"
    if (-not (Test-Path $Built)) { throw "pqc-underskrift FFI MSVC archive missing: $Built" }
    & (Join-Path $PSScriptRoot "normalize-msvc-library.ps1") -InputLib $Built -OutputLib $OutLib
    Copy-Item (Join-Path $Release "pqc_underskrift_ffi.dll") $OutDll -Force
    Copy-Item (Join-Path $Release "pqc_underskrift_ffi.dll.lib") $OutImportLib -Force
    Copy-Item "bindings\ffi\pqc-underskrift\include\pqc_underskrift_ffi.h" $Header -Force
    Write-DependencyFingerprint "pqc-underskrift" $Fingerprint @("rust_target=$Target", "bridge=pqc-underskrift", "features=external-composite", "link=deferred-until-c++")
    Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
}

function Build-Circl {
    $Upstream = Get-FileDigest "vendor\circl\UPSTREAM.md"
    $GoMod = Get-FileDigest "bindings\ffi\circl\go.mod"
    $GoSum = Get-FileDigest "bindings\ffi\circl\go.sum"
    $TknBridge = Get-FileDigest "bindings\ffi\circl\tkn20.go"
    $Ed448Bridge = Get-FileDigest "bindings\ffi\circl\ed448.go"
    $MldsaBridge = (Get-FileDigest "bindings\ffi\circl\mldsa_keys.go") + (Get-FileDigest "bindings\ffi\circl\mldsa_native.go")
    $DefHash = Get-FileDigest "bindings\ffi\circl\libcircl_ffi.def"

    $HeaderHash = Get-FileDigest "bindings\ffi\circl\include\circl_ffi.h"
    $GoVersion = (& go version)
    $GccPath = (Get-Command gcc).Source
    $GccMachine = (& gcc -dumpmachine).Trim()

    if ($GccMachine -notmatch 'mingw') {
        throw "Windows CIRCL CGO requires MinGW-w64 gcc; detected: $GccMachine"
    }

    $Fingerprint = Get-NativeFingerprint "circl" "circl|$BuildVersion|windows|$Upstream|$GoMod|$GoSum|$TknBridge|$Ed448Bridge|$MldsaBridge|$DefHash|$HeaderHash|$GoVersion|$GccPath|$GccMachine|dll-c-abi|v6.2-canonical"

    $DepLibDir = Join-Path $LibDir "circl"
    $DepIncludeDir = Join-Path $IncludeDir "circl"


    $Work = Join-Path $WorkDir "circl"
    $OutDll = Join-Path $DepLibDir "libcircl_ffi.dll"
    $OutLib = Join-Path $DepLibDir "libcircl_ffi.lib"


    $Header = Join-Path $DepIncludeDir "circl_ffi.h"
    $CompatHeader = Join-Path $DepIncludeDir "cpabe_tkn20.h"

    # v6.2 migration: remove stale v6.1 binary/layout aliases even on a cache hit.
    $LegacyPaths = @(
        (Join-Path $LibDir "tkn20"),
        (Join-Path $IncludeDir "tkn20"),
        (Join-Path $DepLibDir "libcpabe_tkn20.dll"),
        (Join-Path $DepLibDir "libcpabe_tkn20.lib"),
        (Join-Path $Root "lib\libcpabe_tkn20.dll"),
        (Join-Path $Root "build\artifacts\windows\libcpabe_tkn20.dll")
    )
    Remove-Item $LegacyPaths -Recurse -Force -ErrorAction SilentlyContinue

    if (Test-DependencyCache "circl" $Fingerprint @($OutDll, $OutLib, $Header, $CompatHeader)) {
        Write-Host "==> CIRCL FFI: cached"
        return
    }

    Write-Host "==> CIRCL FFI ($InnerJobs jobs, MinGW CGO -> C ABI DLL -> MSVC import libs)"
    Remove-Item $Work, $DepLibDir, $DepIncludeDir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $Work, $DepLibDir, $DepIncludeDir | Out-Null

    Push-Location "bindings\ffi\circl"
    try {
        $env:CGO_ENABLED = "1"
        $env:CC = $GccPath
        & go build -p $InnerJobs -buildmode=c-shared -o (Join-Path $Work "libcircl_ffi.dll") .
        if ($LASTEXITCODE -ne 0) { throw "CIRCL Go bridge build failed" }


    } finally {
        Pop-Location
    }

    Copy-Item (Join-Path $Work "libcircl_ffi.dll") $OutDll -Force

    Copy-Item "bindings\ffi\circl\include\circl_ffi.h" $Header -Force
    Copy-Item "bindings\ffi\circl\include\cpabe_tkn20.h" $CompatHeader -Force


    Copy-Item "bindings\ffi\circl\libcircl_ffi.def" (Join-Path $DepLibDir "libcircl_ffi.def") -Force


    & lib.exe /NOLOGO "/DEF:$DepLibDir\libcircl_ffi.def" "/OUT:$OutLib" /MACHINE:X64
    if ($LASTEXITCODE -ne 0) { throw "CIRCL MSVC import library generation failed" }





    Write-DependencyFingerprint "circl" $Fingerprint @(
        "go_cc=$GccMachine",
        "boundary=C-ABI-DLL",
        "consumer_abi=MSVC",
        "consumer_runtime=libcircl_ffi"
    )
    Remove-Item $Work -Recurse -Force
}

function Start-DependencyProcess([string]$Name, [int]$JobCount) {
    $Args = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", ('"' + $PSCommandPath + '"'),
        "-Dependency", $Name,
        "-Jobs", $JobCount
    )
    $Process = Start-Process -FilePath "powershell.exe" -ArgumentList $Args -NoNewWindow -PassThru
    # Windows PowerShell can lose ExitCode after waiting unless the handle is retained.
    $null = $Process.Handle
    return [PSCustomObject]@{ Name = $Name; Process = $Process }
}

function Wait-DependencyProcesses([System.Collections.ArrayList]$Processes) {
    $Failures = @()
    foreach ($Worker in $Processes) {
        try {
            $Worker.Process.WaitForExit()
            $ExitCode = $Worker.Process.ExitCode
            if ($null -eq $ExitCode) {
                $Failures += "$($Worker.Name) (exit code unavailable)"
            } elseif ($ExitCode -ne 0) {
                $Failures += "$($Worker.Name) (exit code $ExitCode)"
            }
        } finally {
            $Worker.Process.Dispose()
        }
    }
    if ($Failures.Count -gt 0) { throw "Dependency builds failed: $($Failures -join ', ')" }
}

function Show-Outputs {
    Write-Host ""
    Write-Host "================================================================"
    Write-Host " Dependency build complete: windows"
    Write-Host " Includes : build/deps/windows/include/"
    Write-Host " Libraries: build/deps/windows/lib/"
    Write-Host "----------------------------------------------------------------"

    foreach ($Name in @("cryptopp", "liboqs", "rabe", "circl", "covercrypt", "pqc-underskrift")) {
        Write-Host " [$Name]"
        Write-Host "   include: build/deps/windows/include/$Name/"
        Write-Host "   lib    : build/deps/windows/lib/$Name/"
        $Dir = Join-Path $LibDir $Name
        if (Test-Path $Dir) {
            Get-ChildItem $Dir -File | Where-Object { $_.Name -notin @(".fingerprint", ".dll-fingerprint") } |
                ForEach-Object { Write-Host ("            " + $_.Name) }
        }
    }
    Write-Host "================================================================"
}

function Write-ReadyMarker {
    & python scripts/native-dependency-cache.py ready windows all
    if ($LASTEXITCODE -ne 0) { throw 'Cannot mark incomplete dependencies ready' }
}

function Build-All {
    $Priority = @("liboqs", "cryptopp", "rabe", "circl", "covercrypt", "pqc-underskrift")
    $Count = $Priority.Count

    if ($TotalJobs -lt $Count) {
        Write-Host "Dependency worker budget: total=$TotalJobs; up to $TotalJobs dependencies concurrently (1 job each)"
        for ($Offset = 0; $Offset -lt $Count; $Offset += $TotalJobs) {
            $Processes = [System.Collections.ArrayList]::new()
            $End = [Math]::Min($Offset + $TotalJobs, $Count)

            for ($i = $Offset; $i -lt $End; $i++) {
                [void]$Processes.Add((Start-DependencyProcess $Priority[$i] 1))
            }
            Wait-DependencyProcesses $Processes
        }
    } else {
        $Base = [Math]::Floor($TotalJobs / $Count)
        $Extra = $TotalJobs % $Count
        $Processes = [System.Collections.ArrayList]::new()

        Write-Host "Dependency worker budget: total=$TotalJobs"
        for ($i = 0; $i -lt $Count; $i++) {
            $Assigned = $Base
            if ($i -lt $Extra) { $Assigned++ }

            Write-Host ("  {0}: {1}" -f $Priority[$i], $Assigned)
            [void]$Processes.Add((Start-DependencyProcess $Priority[$i] $Assigned))
        }
        Wait-DependencyProcesses $Processes
    }

    Remove-Item $WorkDir -Recurse -Force -ErrorAction SilentlyContinue

    # Normal builds own only .work and known dependency outputs. Preserve other
    # directories here; deleting the whole cache belongs to explicit clean-deps.

    Write-ReadyMarker
    Show-Outputs
}

# Workers configure only their own toolchain, before computing fingerprints.
# Go/MinGW never receives MSVC flags. Preserve Cargo's encoded flag precedence.
if ($Dependency -in @('liboqs', 'rabe', 'covercrypt', 'covercrypt-test', 'pqc-underskrift')) {
    $MsvcTools = Use-MsvcToolchain
}
if ($Dependency -in @('rabe', 'covercrypt', 'covercrypt-test', 'pqc-underskrift')) {
    # Pin the linker for Rust build scripts as well as the final bridge DLL.
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $MsvcTools.Linker
    [string[]]$RustFlags = if ($null -ne $env:CARGO_ENCODED_RUSTFLAGS) {
        @($env:CARGO_ENCODED_RUSTFLAGS -split [char]31 | Where-Object { $_ })
    } else {
        @($env:RUSTFLAGS -split '\s+' | Where-Object { $_ })
    }
    $RustFlags += @('-Ccontrol-flow-guard=yes', '-Clink-arg=/DYNAMICBASE',
        '-Clink-arg=/HIGHENTROPYVA', '-Clink-arg=/NXCOMPAT', '-Clink-arg=/GUARD:CF')
    $env:CARGO_ENCODED_RUSTFLAGS = $RustFlags -join [char]31
}
if ($Dependency -in @('circl', 'tkn20')) {
    $env:CGO_LDFLAGS = ($env:CGO_LDFLAGS + ' -Wl,--dynamicbase -Wl,--high-entropy-va -Wl,--nxcompat').Trim()
}

switch ($Dependency) {
    "cryptopp" { Build-CryptoPP }
    "liboqs"   { Build-LibOqs }
    "rabe"     { Build-Rabe }
    "circl"    { Build-Circl }
    "tkn20"    { Build-Circl }
    "covercrypt" { Build-CoverCrypt }
    "covercrypt-test" { Build-CoverCrypt $true }
    "pqc-underskrift" { Build-PqcUnderskrift }
    "all"      { Build-All }
}
