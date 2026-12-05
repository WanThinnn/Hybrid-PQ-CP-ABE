---
icon: lucide/hammer
---

# Build from source

## Building (Multi-OS)
!!! important
    This library integrates the following cryptographic primitives and dependencies:

    - [CryptoPP Library](https://github.com/weidai11/cryptopp)
    - [CP-ABE AC17 (FAME) Scheme](https://eprint.iacr.org/2017/807) (via the SDK bridge in `bindings/ffi/rabe` and [RABE](https://github.com/WanThinnn/rabe))
    - [CP-ABE TKN20 Scheme](https://eprint.iacr.org/2019/966) (via [Cloudflare CIRCL](https://github.com/cloudflare/circl/tree/main/abe))
    - [Open Quantum Safe Library](https://github.com/open-quantum-safe/liboqs) (Open Quantum Safe - used for optional ML-DSA-87 signatures)
    - [HashiCorp Vault Secrets Engine](../../plugins/vault/README.md) (optional Go plugin for Enterprise Cryptography-as-a-Service)
    - [Cosmian CoverCrypt](https://eprint.iacr.org/2025/544) via [Cosmian CoverCrypt](https://github.com/Cosmian/cover_crypt) (native ABE integration with Classic, PostQuantum and Hybridized modes; see `vendor/cover_crypt/`)

!!! note
    **Dependency source of truth:** third-party source is vendored under `vendor/`. Built dependency headers and libraries are normalized under `build/deps/<platform>/`; the top level of that directory contains only `include/` and `lib/` after a successful dependency build.

    The vendored Crypto++ 8.9.0 source uses flat `vendor/cryptopp/include/*.h` headers and grouped `vendor/cryptopp/src/*` implementations. **This does not change the SDK consumer include layout:** installed headers must still reside under `build/deps/<platform>/include/cryptopp/` and be referenced as `<cryptopp/...>`. The layout migration has passed source-path and GNU Make/MSVC metadata checks, and SDK dependency staging scripts now copy all `vendor/cryptopp/include/*.h` (including the four `*_impl.h` headers). Staging/cache checks and isolated Windows x64 MSVC static/DLL builds pass, including header hashes, warm-cache integrity and Crypto++ validation/test vectors. Linux/macOS and WASM dependency build acceptance remains pending. Maintainers should follow `docs/plan/cryptopp-migrate/migration.md` before treating builds from the reorganized vendor tree as verified.


After building native dependencies, maintainers can build and run Crypto++'s own
test driver with `python scripts/test-cryptopp.py --platform windows --jobs 4`
in the configured x64 MSVC shell. On Linux/macOS, select `--platform linux` or
`--platform macos`. The helper reuses the staged static archive and runs
`cryptest v` and `cryptest tv all`; it preserves `cryptest.exe`, logs and copied
`TestData`/`TestVectors` under `build/artifacts/<platform>/cryptopp-tests/`.
Run the executable with that directory as the working directory to repeat tests.
These Crypto++ checks supplement the SDK tests.

For maintainer-only upstream Git histories and update commands, see
[vendor/README.md](../../vendor/README.md). Source stays vendored; ordinary clones do
not require submodule initialization.

### 1. Clone the repository

```sh
git clone https://github.com/WanThinnn/Hybrid-PQ-CP-ABE.git
cd Hybrid-PQ-CP-ABE
```

Required toolchains include CMake, Rust/Cargo, GNU Make, and a native C/C++
compiler with C++17 support (the default native build standard). Use the Go version declared in [the TKN20 module](../../bindings/ffi/circl/go.mod)
and check [the Vault module](../../plugins/vault/vault-plugin-abe/go.mod) when
building the plugin. Windows also requires the MSVC x64 build tools and
MinGW-w64 `gcc` for Go CGO/TKN20.

Linux native builds probe stack protector, stack-clash protection, glibc FORTIFY
and PIE/linker support before compiling. FORTIFY uses level 3 when the selected
compiler/libc support it, then level 2; the probe emits the actual flags in the
dependency build log. Core libraries retain PIC, while the CLI uses PIE. ELF
shared libraries and the CLI use a non-executable stack and full RELRO/NOW.
The core export map preserves the declared C and C++ APIs. CET is not enabled.
The native release workflow checks these ELF properties on both the build
outputs and the extracted SDK before upload. It retains build/package JSON
reports. The repaired Linux wheel's installed core is checked again for
NX stack and full RELRO/NOW before runtime tests.

macOS builds probe `-fstack-protector-strong` and inspect the probe object for a
stack-canary reference before compiling. The flags apply to the C++ core,
Crypto++, liboqs C/C++ and CIRCL's C/CGO compilation; they do not claim to
instrument Rust or Go native code. An exact dylib export list is generated from
the core objects and public C/C++ declarations, keeping public scheme adapters
while hiding dependency/runtime internals. CLI linkage explicitly requests PIE.

macOS SDK packaging signs the final CLI and dylib ad hoc after path changes.
The extracted ZIP must pass architecture/deployment-target, PIE, stack-check,
segment-permission, dependency-path and exact-export checks, followed by
`codesign --verify --strict` and a dynamic C++ adapter consumer. CI retains the
export list and per-binary report. Ad-hoc signatures verify file integrity;
they do not establish publisher identity, Developer ID or notarization. Repaired
macOS wheels also verify their installed dylib signatures before upload.

Windows native builds enable GS, SDL and CFG with explicit ASLR/NX/high-entropy
linker flags. CoverCrypt reads environment values through `_dupenv_s` on MSVC,
so its former SDL exception is removed. Rust MSVC dependencies enable CFG;
the Go/MinGW TKN20 DLL retains an explicit CFG exception. The release gate probes
the selected GCC's CFG option and records that capability separately from actual
PE instrumentation. It requires ASLR/NX/high-entropy on all three binaries and
CFG instrumentation/target tables on the core and CLI, including extracted ZIPs.

`WINDOWS_CET=1` opts MSVC core/CLI linkage into `/CETCOMPAT`; the default is `0`.
Manual SDK CI exposes the corresponding `windows_cet` input and requires the
marker when selected. CI also compiles a CET probe and queries process Shadow
Stack policy. A marker, a supported policy query or one successful consumer
does not establish enforced compatibility across every Rust/Go path and host.
Full ABI, wheel and runtime regression validation remains separate.
Final repaired wheels also undergo platform binary checks before their
isolated runtime tests: Windows requires core CFG and records CIRCL's exception;
macOS checks the core's architecture, deployment target, public exports,
stack-check reference, segment permissions and relocatable paths, then verifies
strict code signatures on all bundled dylibs. These checks consume built
binaries and do not trigger dependency rebuilds.

### 2. Configure for your machine

Choose the version file for this build session before configuring. The root
`VERSION` file is the default official version; use `VERSION-DEV` for a
development build. `configure` does not consume this variable itself, but
setting it here keeps the same selection for dependency, native and WASM build
commands that follow in this terminal.

Windows cmd:

```cmd
set VERSION_FILE=VERSION-DEV
```

PowerShell:

```powershell
$env:VERSION_FILE = 'VERSION-DEV'
```

Linux/macOS/WSL:

```bash
export VERSION_FILE=VERSION-DEV
```

Leave `VERSION_FILE` unset to build the official version. To return to the
official version later in the same session, clear it with `set VERSION_FILE=`
(cmd), `Remove-Item Env:VERSION_FILE` (PowerShell), or `unset VERSION_FILE`
(Linux/macOS/WSL).

The single `configure` file checks the host toolchain without installing or
downloading anything. Missing tools produce a nonzero exit status. Use
`--install` explicitly to install missing tools; OS installers may request
administrator access or interactive completion.

**Check-only does not create activation scripts.** If the check passes and the
current terminal already has the tools on `PATH`, continue directly to the build
steps. Do not source/call a missing activation file. If tools are missing, or
configure finds them but your terminal cannot run them, use the install command
to generate activation, then activate in this same terminal. Installation only
adds tools that are missing or too old.

#### **Linux / macOS**

Run these commands in a **Unix shell** from the repository root. No Make or
Python installation is needed to start the check:

```sh
chmod +x configure
./configure
```

**If the check passes and your shell can run the tools, continue to step 3.**
Otherwise, install missing tools and generate activation:

```sh
./configure --install
. ./build/tools/activate.sh
```

For a custom Linux/macOS toolchain with an explicitly controlled `PATH`, use
`HCPABE_CONFIGURE_DISCOVER_PATHS=0 ./configure`. This disables automatic search
paths for bundled Go, Cargo and Homebrew; ordinary checks retain discovery by
default. Configure tests use this mode so runner-installed tools cannot hide
the missing/old tool versions being tested.

Linux installation supports apt, dnf, pacman and zypper. Go is downloaded from
the official Go release metadata with SHA256 verification when needed. macOS
uses Apple Command Line Tools and Homebrew; finish any Apple installer dialog
and rerun `configure --install` if prompted. Rust uses the official rustup
installer. **After installation, run subsequent `make` commands in the same activated shell.**
Activation adds local tools to this shell's PATH.

#### **Windows**

**Prerequisite: install the Microsoft C++ build tools and use an x64 Native
Tools Command Prompt for all native `make` commands.**

1. Download **Build Tools for Visual Studio** or Visual Studio from the
    [official Microsoft downloads page](https://visualstudio.microsoft.com/downloads/).
    In Visual Studio Installer, select **Desktop development with C++**, including
    the **MSVC x64/x86 build tools** and a **Windows SDK**. If these components
    are already installed, keep your existing installation. See
    [Microsoft's command-line setup guide](https://learn.microsoft.com/en-us/cpp/build/building-on-the-command-line)
    for details.

2. Open the **Start menu**, search for **x64 Native Tools Command Prompt**,
    and open the shortcut for your installed Visual Studio version
    (for example, **x64 Native Tools Command Prompt for VS 2022** or **VS 2026**).
    **Use this one cmd session for setup, activation, build and tests.**

3. From that **x64 cmd**, enter your repository directory:

    ```cmd
    cd /d D:\path\to\Hybrid-PQ-CP-ABE
    ```

    **Check only** - report missing tools without installing or generating an
    activation script:

    ```cmd
    powershell.exe -NoProfile -Command ^
        "$text = Get-Content .\configure -Raw;" ^
        "$setup = [scriptblock]::Create(($text -split '(?m)^# WINDOWS CONFIGURE\r?$', 2)[1]);" ^
        "& $setup"
    ```

    **If the check passes and tools are already on this cmd session's `PATH`,
    continue to step 3 without activation.** A missing `activate.cmd` is expected
    after check-only. Configure can discover tools in its child process that are
    not yet on the parent cmd's `PATH`; in that case, generate activation below.

    **Install missing tools and generate activation** - use this when setup or
    activation is needed:

    ```cmd
    powershell.exe -NoProfile -Command ^
        "$text = Get-Content .\configure -Raw;" ^
        "$setup = [scriptblock]::Create(($text -split '(?m)^# WINDOWS CONFIGURE\r?$', 2)[1]);" ^
        "& $setup -Install"
    ```

    Both commands run PowerShell as a child process and return to the same cmd.
    The `^` characters continue the command across lines in cmd; copy the whole
    block. The install command uses WinGet and MSYS2's package manager for
    MSYS2/Make/CMake/MinGW, Go and Rust. If WinGet is missing, install
    [Microsoft App Installer](https://aka.ms/getwinget) first.

    **Only after successful install/script generation, activate** in the same cmd:

    ```cmd
    call build\tools\activate.cmd
    ```

    If using generated activation, run it in each new build session. It adds Windows system utilities,
    MSYS2/Make, Go and Rust to `PATH` and prepares MSVC x64. The MSYS2 location
    comes from configure (`MSYS2_ROOT`, or `C:\msys64` by default).

    To verify linker priority:

    ```cmd
    where.exe cl.exe
    where.exe link.exe
    ```

    **The first `link.exe` result must be the MSVC linker under your Visual Studio
    installation.** Activation preserves existing MSVC tool paths ahead of MSYS2.

**Continue with steps 3–5 in the same x64 cmd session, using its existing
environment or the activation generated above.**

**WebAssembly (both platforms):** Use `sh ./configure --wasm` to check, or
`sh ./configure --wasm --install` to install missing WASM tools, including
Emscripten and Rust nightly. If the check passes in an already configured shell,
build directly. After install, activate the generated `activate-wasm.sh`
(Unix/MSYS2) or `activate-wasm.cmd` (cmd) before building. See the
[WebAssembly guide](../../bindings/wasm/README.md) for the full command sequence.

### 3. Build native dependencies

```sh
make deps -j8
```
This builds Crypto++, liboqs, the SDK-owned AC17 (FAME) CP-ABE bridge (RABE), CIRCL, CoverCrypt, and the `pqc-underskrift` PDF/CMS bridge. liboqs is configured as a minimal ML-KEM + ML-DSA build only: ML-KEM-512/768/1024 and ML-DSA-44/65/87. The `-jN` budget is distributed across the dependency builds without oversubscribing the requested total.

**Dependency output**

```text
build/deps/<platform>/
├── include/
│   ├── cryptopp/
│   ├── liboqs/
│   ├── rabe/
│   ├── circl/
│   ├── covercrypt/
│   └── pqc-underskrift/
└── lib/
    ├── cryptopp/
    ├── liboqs/
    ├── rabe/
    ├── circl/
    ├── covercrypt/
    └── pqc-underskrift/
```
Temporary CMake/Cargo/Go/Crypto++ build trees are removed after success. Fingerprint metadata is kept inside each `lib/<dep>/` directory so unchanged dependencies can be skipped on the next build.

### 4. Build the Hybrid-CP-ABE native core

```sh
make -j8
```

The build uses the `VERSION_FILE` selection made in step 2. Make generates
`include/hybrid_pq_cp_abe/version.h` and embeds the selected value in the library
and CLI. Switching version files works even when the selected file is older than
the header; unchanged values preserve the header timestamp. The version is fixed
at build time, so deployed binaries do not read either version file or the
environment variable at runtime. This option selects the compiled version only;
release packaging continues to use the official `VERSION` file.
The core consumes headers and libraries directly from `build/deps/<platform>/`. Every native `make -jN` checks dependency input fingerprints and staged-output SHA-256 records before compiling the core. Unchanged dependencies retain their outputs and timestamps. Source, configuration, flags or toolchain changes rebuild the affected dependencies; missing or modified staged files also invalidate the cache. Python 3 is required (`python` on Windows, `python3` on Linux/macOS).

`build/deps/<platform>/lib/.ready` is written atomically only after all five dependencies have valid output records (including the separate Crypto++ on Windows). The marker is unchanged on a cache hit. The `.integrity.json` records are local cache checks, not signed provenance or protection against someone who can replace both a binary and its checksum record. Existing caches without these records rebuild once.

### 5. Run tests

```sh
make test -j8
```

`make test` and `make tests` use the SDK and test executables already produced
by `make`. They do not invoke dependency builders, regenerate version headers
or rebuild SDK/test binaries. Missing artifacts stop the test with a
`Run 'make' first` message. If sources or dependencies changed, run the build
explicitly before testing again.

On Windows, run these commands in the **x64 Native Tools Command Prompt**
prepared in step 2. Windows uses the MSVC x64 ABI; the SDK RABE bridge targets `x86_64-pc-windows-msvc`, while CIRCL uses Go/MinGW only behind a C ABI DLL plus an MSVC import `.lib`.

The native C++ library, Crypto++, and liboqs use the dynamic MSVC runtime (`/MD`). Crypto++ still links as a static `.lib`. The dependency builder removes byte-identical duplicate archive members from the Rust static library while preserving its symbols and COFF linker indexes.

After `make`, the build prints the exact include, dependency-library, native-library, shared-library, runtime-DLL, and CLI output paths. `include/` and `lib/` at the repository root are project-only: `include/hybrid_pq_cp_abe/` contains the public Hybrid-CP-ABE API, while `lib/` contains the project static and shared libraries side by side. All third-party headers/libraries stay exclusively under `build/deps/<platform>/`.

Normal core builds are incremental. Use `make clean` only to remove the project core/object output. Use `make clean-deps` to remove the complete dependency output for the current platform.

### Run built Windows artifacts

The configured x64 developer shell is required for source builds. After `make`
has produced the SDK and test executables, `make test` uses those existing
artifacts. Running the resulting CLI or an application linked against the SDK
does not require the developer shell.

After building, you can close the developer shell and use ordinary CMD,
PowerShell or Git Bash. Keep the required runtime DLLs beside the executable
and ensure the Microsoft Visual C++ x64 runtime is installed. Headers and `.lib`
files are build/link inputs, not runtime files. For shell-specific examples, see
[running the Windows file-encryption example](api.md#compile-and-run-on-windows)
and [running the prebuilt CLI](cli.md#run-a-prebuilt-cli-on-windows).

### Windows C++ compiler setup

This section concerns **applications using the prebuilt SDK**, not rebuilding
the SDK itself. A normal PowerShell, CMD, Git Bash or MSYS2 shell can compile a
C++ application when a suitable compiler is available. The shell does not decide
which compiler you must use.

For the [PowerShell example](api.md#compile-and-run-on-windows), make Windows
G++ available as `g++`. If necessary, install a native Windows MinGW-w64 toolchain
following [MSYS2's installation instructions](https://www.msys2.org/). Use a
64-bit Windows compiler, not a Linux/WSL compiler or the MSYS `/usr/bin/g++`.

If you already have the tested MINGW64 compiler in `C:\msys64\mingw64\bin`,
add it to **this PowerShell session** and check its version:

```powershell
$env:Path = "C:\msys64\mingw64\bin;$env:Path"
g++ --version
```

Adjust that directory if your compiler is installed elsewhere. MSYS2 also
provides other [compiler environments](https://www.msys2.org/docs/environments/);
the concrete compatibility checks below used MINGW64.

#### Tested C++ application compatibility

The downloaded **Windows v6.1.0 SDK** was tested with the documentation's
`demo.cpp`, the packaged headers, `libhybrid-pq-cp-abe_dll.lib`, and its two runtime
DLLs. Every successful check compiled the application, ran AC17 (FAME) setup, key
generation, encryption and decryption, and compared the recovered file byte for
byte. The library itself was not rebuilt.

| Shell | Compiler | Compile and file round trip |
| --- | --- | --- |
| Ordinary CMD | MSYS2 MinGW-w64 G++ 15.2.0 | Passed |
| Windows PowerShell 5.1 | Same G++ | Passed |
| PowerShell 7 | Same G++ | Passed |
| Git Bash | Same G++, compiler directory first in `PATH` | Passed |
| MSYS2 MINGW64 Bash | Same G++ | Passed |
| CMD with the MSVC developer environment initialized | MSVC x64 | Passed |

G++ linked directly to the SDK's existing DLL import `.lib`; generating a
different import library was not necessary for this C++ example. These checks
cover the public **native API with shared-library linking**. They do not establish
compatibility with the SDK's static C++ archive or every third-party compiler.

For Git Bash, put the compiler directory first **inside the shell** before
compiling, so Git's bundled tools do not take precedence:

```sh
export PATH="/c/msys64/mingw64/bin:$PATH"
g++ --version
```

With the SDK path assigned to `SDK`, the corresponding C++ compilation command is:

```sh
g++ -std=c++17 -DUSE_DLL -I"$SDK/include" demo.cpp "$SDK/lib/libhybrid-pq-cp-abe_dll.lib" -o demo.exe
```

Use a Bash SDK path such as `/c/Users/alex/Downloads/...`, and keep the two
packaged DLLs beside the executable. In ordinary CMD the same GCC command works
with `%SDK%` in place of `$SDK`. MSVC remains another option in a configured
developer shell; the native library source build above continues to use MSVC
on Windows.

### Windows MSVC runtime policy

Official Windows release binaries are built with the **dynamic MSVC runtime**:

```text
Release: /MD
Debug:   /MDd
```

Consumers of the official prebuilt Windows SDK must compile with the matching
runtime model. Do not mix an application built with `/MT` or `/MTd` with the
prebuilt SDK libraries. MSVC records the selected runtime model in object files,
so mixing `/MD` and `/MT` produces `LNK2038 RuntimeLibrary` mismatches and
can also lead to duplicate CRT symbols such as `LNK2005` or `LNK4098`.

This applies to both the static SDK archive and the shared-library import library.
`libhybrid-pq-cp-abe.lib` is a static SDK library, but the executable is not
fully static: the MSVC CRT remains dynamically linked under `/MD`, and the
CIRCL bridge is loaded through `libcircl_ffi.dll` on Windows.

For a static-SDK consumer:

```bat
cl /std:c++17 /EHsc /MD /I include main.cpp /link /LIBPATH:lib ^
  libhybrid-pq-cp-abe.lib libcircl_ffi.lib ^
  bcrypt.lib advapi32.lib ntdll.lib userenv.lib ws2_32.lib
```

For the shared SDK, compile with the same `/MD` runtime model and link
`libhybrid-pq-cp-abe_dll.lib` instead.

Windows release linking modes are:

| Mode | Link libraries | Runtime files |
| --- | --- | --- |
| Shared SDK | `libhybrid-pq-cp-abe_dll.lib` | `libhybrid-pq-cp-abe.dll` + `libcircl_ffi.dll` |
| Static SDK core | `libhybrid-pq-cp-abe.lib` + `libcircl_ffi.lib` + required Windows system libraries | `libcircl_ffi.dll` |

Therefore, `libhybrid-pq-cp-abe.lib` removes the Hybrid PQ-CP-ABE DLL dependency
from the final application, but it does **not** remove the CIRCL DLL dependency.
The current v6.2 Windows distribution does not provide a fully static CIRCL
archive for MSVC consumers.

Buffers allocated by the SDK must be released by the corresponding SDK-provided
release function (for example `freeBuffer`) rather than application-side `free`
or `delete[]`.

### Choose the C++ standard

The native Makefile defaults to `CXX_STANDARD ?= c++17`. Override it on the
command line or through the environment to select a standard supported by your
compiler. For example, to build and test with C++20 on Linux, macOS, or Windows:

```sh
make clean
make -j8 CXX_STANDARD=c++20
make test -j8 CXX_STANDARD=c++20
```

Pass the same value to each build and test invocation. Run `make clean` when
changing standards because Make does not track compiler flag changes; existing
objects would otherwise be reused. This only requires rebuilding the native core,
so you can keep the staged dependencies.

`CXX_STANDARD` supplies `-std=c++20` to GCC/Clang or `/std:c++20` to MSVC in
the example above. It controls the native core, CLI, and C++ tests; dependency
and WebAssembly builds use their own settings. Prefer this variable when changing
only the standard: setting `CXXFLAGS` on the Make command line replaces the
complete default flag list, including include paths and optimization flags.

The C header compatibility check built by `make` compiles `crypto_params.c` as C
and filters C++ standard flags from that command. Choosing C++17, C++20, or
another C++ standard therefore does not pass an incompatible C++ flag to the C
compiler mode.

See [build/README.md](../../build/README.md) for the output layout. Keep logs under
`build/logs/`, local reports under `build/reports/`, and temporary fixtures under
`build/tmp/`. Reusable diagnostic scripts live in `scripts/diagnostics/`.

### Available Make Commands

- `make deps -j8`: Build/check the five native dependencies and print their final include/library layout.
- `make -j8`: Check the dependency cache, rebuild dependencies as needed, then build the native C++ core incrementally.
- `make clean-deps`: Remove `build/deps/<platform>/`.
- `make static`: Build only the project static library.
- `make shared`: Build only the project shared library.
- `make executable`: Build only the CLI executable.
- `make test -j8`: Run tests against prebuilt artifacts; missing artifacts fail without starting a build.
- `make tests -j8`: Run native and security tests on Windows, Linux and macOS,
  including PKCS#8/PFX, offline CRLs, RFC 9879 vectors and OpenSSL interoperability.
  Uses prebuilt artifacts from `make`; requires Python and Node.js. OpenSSL is
  optional: without PBMAC1 and ML-DSA support, its interoperability tests report
  `[SKIP]` while SDK/RFC and other tests continue. `configure` reports this status.
  Release CI sets `HCPABE_REQUIRE_OPENSSL_TESTS=1` to require full interoperability.
  `make test -j8` runs the same suite.
- `make install`: Install the CLI, public headers, and native static/shared libraries to the system. On Windows, the default prefix is `%LOCALAPPDATA%\Programs\pq-cp-abe` with `bin/`, `include/`, and `lib/` subdirectories.
- `make vault -j8`: Build the Vault plugin on Linux against the current shared core.
- `make test-vault -j8`: Build/test on Linux, then run HTTP tests with only the Vault service in Docker.
- `make clean-vault`: Remove only the Linux Vault plugin output under `build/artifacts/linux/vault/`.
- `make abi-info`: Show the platform ABI/toolchain policy.
- `make clean`: Remove only project core/object output.

If installed, `sccache` is used automatically where supported. liboqs prefers Ninja when available.

On Windows, `make deps` builds Crypto++ as both a static library and an ordinary,
non-FIPS DLL with the upstream DLL API. `build/deps/windows/lib/cryptopp/` contains
`libcryptopp.lib` (static), `cryptopp.dll`, and `cryptopp.lib` (DLL import library).
DLL consumers include `cryptopp/dll.h` first and link `cryptopp.lib`.

## Repository Layout

```text
src/                    C++ core implementation only
include/                Public C/C++ API
bindings/python/        Python binding
bindings/ffi/circl/           Project-owned Go/C bridge for CIRCL TKN20
plugins/vault/          Optional HashiCorp Vault plugin
bindings/wasm/                WebAssembly SDK
bindings/npm/                 npm package distribution
bindings/ffi/covercrypt/      Native Rust/C bridge for CoverCrypt
bindings/ffi/pqc-underskrift/   Native Rust/C bridge for PDF/CMS
vendor/cryptopp/        Vendored Crypto++ source
vendor/liboqs/          Vendored Open Quantum Safe source
vendor/rabe/            MIT-licensed RABE backend
bindings/ffi/rabe/      SDK-owned AC17 CP-ABE-only bridge
vendor/circl/           Vendored Cloudflare CIRCL v1.6.4 source
vendor/cover_crypt/     Vendored Cosmian CoverCrypt source
lib/                    Generated/prebuilt native libraries
tests/cpp/              Native test suite
build/artifacts/        Core build output grouped by platform
```

`src/` is intentionally reserved for the project's C++ implementation. Optional integrations, bindings, and third-party source live outside it. Core build artifacts are grouped under `build/artifacts/<platform>/`; dependency output remains under `build/deps/<platform>/`.
