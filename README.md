# Hybrid PQ-CP-ABE SDK

A cross-platform post-quantum ciphertext-policy attribute-based encryption SDK for C/C++, Python, and WebAssembly. It supports AC17 (FAME), TKN20, and CoverCrypt, with AES-GCM for authenticated data encryption and optional ML-DSA signatures. CoverCrypt additionally supports ML-KEM-768 for post-quantum key encapsulation, while AC17 (FAME) and TKN20 remain classical ABE schemes.

[Latest release](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE/releases/latest) · [Release notes](release_notes/)

<p align="center">
  <img src="./docs/assets/og-preview.png" alt="OG-Preview" width="900"/>
</p>

## SDK 6.2 workflows

The [full SDK guide](docs/sdk/README.md) covers ABE authorities, independent
user signing keys, embedded PDF/CMS, profiles, trusted-server countersigning,
untrusted ciphertext envelopes and verified migration. Main Python/JavaScript
examples use `PqCpAbe`, `SignatureKey` and `UserProfile`; native examples use C APIs.
`setup_with_signing` / `setupWithSigning` create the agency signing pair.
`keygen_with_signing` / `keygenWithSigning` provision distinct user signing keys;
attributes restrict ABE decryption and do not themselves certify signing identity.
These additions require matching 6.2 bindings/runtime; stable installation links
are independent of the development checkout selected with `VERSION_FILE=VERSION-DEV`.

**6.2.1-beta (source build only):** default PKCS#8 signing keys, PKCS#12
identity exchange and offline CRL validation are available in the updated source.
PFX exports use RFC 9879 PBMAC1 with PBKDF2-HMAC-SHA256 and HMAC-SHA256;
legacy PKCS#12 MACs remain import-only.
The public **6.2.0 SDK does not include these features**. See
[key exchange and offline CRLs](docs/post-quantum-digital-signature/offline-pki.md).

## Quick install

### Python

Install a compatible wheel on Python 3.10 or later. PyPI installation becomes
available after the separate wheel publishing workflow succeeds.

```sh
python -m pip install pq-cp-abe
python -m pq_cp_abe --test
```

The import name is `pq_cp_abe`. Wheels bundle the native runtime for Windows
x64, Linux x64, and macOS Intel and Apple Silicon. For local wheel installation
and examples using the object API, see the
[Python bindings guide](bindings/python/README.md).


### Node.js

Install the WebAssembly SDK with npm on Node.js 18 or newer.

```sh
npm install @wanthinnn/pq-cp-abe
```

Save this example as `demo.mjs` and run `node demo.mjs` to encrypt and decrypt a message.

```js
import { PqCpAbe, Scheme } from '@wanthinnn/pq-cp-abe';

const abe = await PqCpAbe.create({ scheme: Scheme.AC17 });
const authority = abe.setup();
const secretKey = abe.keygen({ masterSecretKey: authority.masterSecretKey, attributes: 'admin' });
const ciphertext = abe.encrypt({ publicKey: authority.publicKey,
  plaintext: new TextEncoder().encode('hello'), policy: 'admin' });
console.log(new TextDecoder().decode(abe.decrypt({ secretKey, ciphertext })));
```

Run the bundled self-test with `npx @wanthinnn/pq-cp-abe --test`.

See the [Node.js SDK guide](bindings/npm/README.md) for CLI commands and a
CoverCrypt example, and the [WebAssembly guide](bindings/wasm/README.md) for
source builds, browser hosting, and C/C++ linking.

### Native SDK and CLI

Download the ZIP for your platform from the
[GitHub Releases page](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE/releases).
Extract it and run the CLI from the package root:

```sh
./bin/pq-cp-abe version
```

When building from source, run `make install` to make `pq-cp-abe` available
from your shell. See the [CLI installation guide](docs/native/cli.md) for the default
location on each platform and how to set `PREFIX`.

On Windows, run `bin\pq-cp-abe.exe version`. The archive includes headers and
libraries for C/C++ integration; shared linking uses `libhybrid-pq-cp-abe.dll` plus
`libcircl_ffi.dll`; static-core linking embeds the SDK core but still requires
`libcircl_ffi.dll` at runtime. See the [CLI examples](docs/native/cli.md) and
[build guide](docs/native/build.md) for source builds and toolchain setup. 

Native source builds default to C++17. To choose another supported standard,
pass `CXX_STANDARD=c++20` to `make` and `make test`; see the
[build example below](#native-sdk-and-cli-1).

The prebuilt Linux x86_64 SDK and Python wheel require glibc 2.34 or newer and
libstdc++ with `GLIBCXX_3.4.29`. Check your glibc with `getconf GNU_LIBC_VERSION`.

## Build from source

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

### Linux / macOS

No Make or Python installation is required just to start the toolchain check:

```sh
chmod +x configure

# Check only
./configure
```

If the check passes in your configured shell, skip to the build commands below.
Otherwise, install missing tools and generate activation:

```sh
./configure --install
. ./build/tools/activate.sh
```

### Windows

**Install the Microsoft C++ build tools first.** Download **Build Tools for
Visual Studio** or Visual Studio from
[Microsoft](https://visualstudio.microsoft.com/downloads/) and select
**Desktop development with C++**, including MSVC x64/x86 tools and a Windows SDK.

Open **x64 Native Tools Command Prompt** for your Visual Studio version from
the Start menu. **Use this one cmd session for setup, activation and build.**
From the repository root:

**Check only** (no installation or activation script generation):

```cmd
powershell.exe -NoProfile -Command ^
    "$text = Get-Content .\configure -Raw;" ^
    "$setup = [scriptblock]::Create(($text -split '(?m)^# WINDOWS CONFIGURE\r?$', 2)[1]);" ^
    "& $setup"
```

**If the check passes and tools are already on this x64 cmd's `PATH`, skip to
the build commands below.** If setup or activation is needed, install missing
tools and generate the script:

```cmd
powershell.exe -NoProfile -Command ^
    "$text = Get-Content .\configure -Raw;" ^
    "$setup = [scriptblock]::Create(($text -split '(?m)^# WINDOWS CONFIGURE\r?$', 2)[1]);" ^
    "& $setup -Install"
```

**After successful install/script generation, activate**, then continue building
in this same cmd:

```cmd
call build\tools\activate.cmd
```

Copy each multiline command including its `^` continuations. PowerShell runs as
a child process and returns to the same cmd. If using generated activation,
run it in each new build session. See the [Windows setup steps](docs/native/build.md#windows) for details.

For WebAssembly setup through MSYS2, see the
[WebAssembly build guide](bindings/wasm/README.md).

### Native SDK and CLI

After setting up the platform toolchain:

```sh
make deps -j8
make -j8
make test -j8
make install
```

The native build defaults to C++17 on Linux, macOS, and Windows. To use C++20,
override `CXX_STANDARD` for each invocation:

```sh
make clean
make -j8 CXX_STANDARD=c++20
make test -j8 CXX_STANDARD=c++20
make install CXX_STANDARD=c++20
```

Run `make clean` when changing standards so existing objects are rebuilt. Staged
dependencies can be reused. `CXX_STANDARD` preserves the other default compiler
flags; the C header check automatically filters out C++ standard flags.

On Linux and macOS, the default install prefix is `/usr/local`, so use
`sudo make install` when installing system-wide, or set a user-writable
`PREFIX`, for example `make install PREFIX="$HOME/.local"`.

See the [native build guide](docs/native/build.md) for detailed toolchain setup
on Windows, Linux, and macOS. 

### WebAssembly

On Linux, macOS, WSL, or an MSYS2 MINGW64 shell, check first:

```sh
sh ./configure --wasm                       # Check only
```

**If all tools are `[OK]`, build directly.** Check-only does not generate
activation scripts. If tools are missing, follow the platform-specific
[install and activation steps](bindings/wasm/README.md) first.

```sh
make wasm -j8
make wasm-test -j8
```

See the [WebAssembly build guide](bindings/wasm/README.md) for prerequisites
and output files.

## Benchmarks

v6.1.0 native Buffer API median latency on a 12th Gen Intel Core i5-12450HX
running Windows 10.0.26300, using 100 timed iterations after 5 warm-ups, a
4 KiB payload, and a 12-term policy. CoverCrypt ran in Hybridized mode
(Curve25519 + ML-KEM-768).

<p align="center">
  <img src="benchmark/published/2026-11-21_i5-12450HX_standard_20261121_183200/charts/01_core_latency.png" alt="Native AC17 (FAME), TKN20 and CoverCrypt core latency" width="900"/>
</p>

| Scheme | Setup | KeyGen | Encrypt | Decrypt |
| --- | ---: | ---: | ---: | ---: |
| AC17 (FAME) | 25.723 ms | 146.886 ms | 146.704 ms | 39.635 ms |
| TKN20 | 8.146 ms | 302.714 ms | 132.949 ms | 30.035 ms |
| CoverCrypt | 23.659 ms | 0.923 ms | 10.030 ms | 56.180 ms |

<p align="center">
  <img src="benchmark/published/2026-11-21_i5-12450HX_standard_20261121_183200/charts/00_abe_primitive_comparison.png" alt="ABE key-protection primitive comparison" width="900"/>
</p>

<p align="center">
  <img src="benchmark/published/2026-11-21_i5-12450HX_standard_20261121_183200/charts/03_pqc_overhead.png" alt="ML-DSA-87 Sign-then-Encrypt overhead by scheme" width="900"/>
</p>

See the [benchmark results and methodology](docs/project/benchmarks.md) for detailed
measurements and raw samples.

## Documentation

- [Architecture, CoverCrypt configuration and authority updates](docs/architecture/README.md)
- [Native build, toolchains and repository layout](docs/native/build.md)
- [HashiCorp Vault plugin](plugins/vault/README.md)
- [Release maintenance](docs/project/releases.md)

## Licensing and third-party components

The [Apache License 2.0](LICENSE) applies only to original Hybrid PQ-CP-ABE
project code for which this project has licensing authority. It does **not**
relicense vendored or transitive dependencies. See [NOTICE](NOTICE.md) and the
generated `THIRD_PARTY_LICENSES.txt` shipped with release packages for the
controlling third-party notices and license texts.

| Component | License / status | Notes |
| --- | --- | --- |
| Original Hybrid PQ-CP-ABE code | Apache-2.0 | Applies to first-party SDK code, bindings, packaging and project tooling unless a file states otherwise. |
| circl (Cloudflare) | BSD-3-Clause | Vendored upstream terms are retained. |
| liboqs (Open Quantum Safe) | MIT, with additional licenses in some submodules | The release license bundle includes discovered submodule license files. |
| Crypto++ | BSL-1.0 | Vendored upstream terms are retained. |
| rabe | MIT | Fraunhofer AISEC crate used by the ABE FFI dependency. |
| pqc-underskrift / underskrift | BSD-2-Clause | Fork of `kushaldas/underskrift`; the fork ships a BSD-2-Clause `LICENSE` file. |
| CoverCrypt (Cosmian) | BUSL-1.1 | The vendored license's Additional Use Grant limits production use to a total of 4 vCPUs on virtual machines or 2 physical cores on bare metal, and does not include offering the Licensed Work to third parties. See the vendored license for the controlling text. |
| AC17 (FAME) FFI | Apache-2.0 | Project-owned bridge in `bindings/ffi/rabe`, using the MIT-licensed backend in `vendor/rabe`. |
| Go dependencies | Respective upstream licenses | Release packaging resolves the actual Go module graph and requires discoverable license/notice files. |
| Emscripten WASM runtime | Emscripten MIT/NCSA; musl MIT; libc++/libc++abi Apache-2.0 WITH LLVM-exception | WASM release packages retain notices from the exact Emscripten toolchain used to build them. |

CoverCrypt is therefore **not** covered by the project's Apache-2.0 grant.
Read [the vendored CoverCrypt license](vendor/cover_crypt/LICENSE.md) before
production use or redistribution.

Contributions intentionally submitted for inclusion in original project code
are licensed under Apache-2.0 unless explicitly stated otherwise. Release
artifacts also include a CycloneDX SBOM and third-party license bundle for
dependency review.
