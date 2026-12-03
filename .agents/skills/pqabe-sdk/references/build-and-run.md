# Build and run SDK consumers

Read this reference when compiling an application against the SDK, running Python/JavaScript examples, or diagnosing a loader/linker failure. Paths are relative to the library checkout unless a different working directory is stated. Use the current machine's actual SDK location and configured toolchain. `rtk` is optional when not required by the session; omit its wrapper if unavailable. `python` means the selected environment's interpreter.

For downloaded native SDKs, follow [Use a prebuilt native SDK](use-prebuilt-sdk.md) first. That route compiles only the consuming application and requires no SDK source build.

## Choose the runtime first

| Consumer | Runtime/linkage | Preparation |
| --- | --- | --- |
| C/C++ | Static SDK archive or shared-library import/link | Matching OS/architecture headers and library; C++ linker for the SDK |
| Native CLI | Prebuilt executable plus its runtime dependencies | No compiler needed to run it |
| Python | `ctypes` loading the native shared library | Compatible wheel, or local binding plus matching shared build |
| Node.js/browser | Emscripten WASM plus Go/CIRCL WASM runtime | Published npm package or matching `lib/wasm/` source build |

Keep headers, wrappers, binaries and feature versions matched. Do not rebuild the SDK simply to run an already-compatible published package. For development changes, build from the current checkout rather than installing a stable release and expecting new exports.

## Build native outputs from source

Read `docs/native/build.md` for host-specific configure and activation. Check tools first; `configure --install` changes the host and is not needed for an already configured environment. On Windows, build in the configured x64 MSVC developer shell; preserve that environment throughout configure/build/test. Resolve MSYS2 from configuration rather than hardcoding its installation drive.

From the repository root, choose the needed targets:

```sh
rtk make static VERSION_FILE=VERSION-DEV -j8
rtk make shared VERSION_FILE=VERSION-DEV -j8
rtk make executable VERSION_FILE=VERSION-DEV -j8
```

These are alternatives, not a requirement to run three builds for every task. `make VERSION_FILE=VERSION-DEV -j8` builds the default outputs. Adjust the job budget to the host. Use `VERSION` when intentionally building the stable version. Native make checks dependency fingerprints; `make deps` is available for an explicit dependency build. Do not begin with cleanup.

Outputs are staged under `build/artifacts/<platform>/`, with public libraries under `lib/`. Read the printed paths instead of guessing a CLI's source-build path. Dependencies stage under `build/deps/<platform>/`. A release archive instead has `bin/`, `include/`, `lib/` and `VERSION`; set the consumer's SDK variable to that extracted directory, not the outer Actions-artifact wrapper.

## Compile a C/C++ consumer

Use the complete `demo.cpp` and round-trip checks from `docs/native/api.md`, or the application's own source. The commands below assume `app.cpp` exists in a separate consumer work directory. Include `hybrid_pq_cp_abe/hybrid-pq-cp-abe.h`. For C source, compile the C translation unit as C, then link with the matching C++ driver and SDK; do not compile `.c` as C++ merely to hide header problems.

### Windows / MSVC

In CMD inside an initialized x64 MSVC developer environment, set `SDK` to the actual extracted SDK or matching checkout. The following relative value is an example layout, not a required clone name:

```cmd
set "SDK=..\sdk"
```

Dynamic SDK:

```cmd
rtk proxy cl /std:c++17 /EHsc /MD /DUSE_DLL /I"%SDK%\include" app.cpp /Fe:app.exe /link /LIBPATH:"%SDK%\lib" libhybrid-pq-cp-abe_dll.lib
```

Keep `libhybrid-pq-cp-abe.dll` and `libcircl_ffi.dll` beside `app.exe`, using copies from that same SDK's `lib/`. Preserve any additional runtime files required by the actual package. The Microsoft Visual C++ x64 runtime must be available.

Static SDK core:

```cmd
rtk proxy cl /std:c++17 /EHsc /MD /I"%SDK%\include" app.cpp /Fe:app.exe /link /LIBPATH:"%SDK%\lib" libhybrid-pq-cp-abe.lib libcircl_ffi.lib bcrypt.lib advapi32.lib ntdll.lib userenv.lib ws2_32.lib
```

This removes the core SDK DLL dependency, but still needs `libcircl_ffi.dll` beside the application. `libcircl_ffi.lib` is an import library; do not mistake it for a fully static Go runtime. Both modes use `/MD`, not `/MT`; use matching debug artifacts if selecting `/MDd`. Run the resulting program in an ordinary shell after its runtime dependencies are in place.

MinGW-w64 can consume the shared SDK's public C ABI as documented in `docs/native/api.md`. That tested DLL-consumer path does not establish compatibility with the MSVC-built static C++ archive. Do not interchange import and static libraries based only on their `.lib` extension.

### Linux / macOS

In a POSIX shell, set `SDK` to the actual SDK directory, for example `SDK=../sdk` when that layout exists. Dynamic Linux example:

```sh
rtk proxy g++ -std=c++17 -I"$SDK/include" app.cpp -L"$SDK/lib" -lhybrid-pq-cp-abe -o app
LD_LIBRARY_PATH="$SDK/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" rtk proxy ./app
```

Dynamic macOS example:

```sh
rtk proxy clang++ -std=c++17 -I"$SDK/include" app.cpp -L"$SDK/lib" -lhybrid-pq-cp-abe -Wl,-rpath,"$SDK/lib" -o app
rtk proxy ./app
```

For a static SDK core, select the archive explicitly to avoid the linker's preference for a shared library:

```sh
# Linux
rtk proxy g++ -std=c++17 -I"$SDK/include" app.cpp "$SDK/lib/libhybrid-pq-cp-abe.a" -pthread -ldl -lm -o app
# macOS
rtk proxy clang++ -std=c++17 -I"$SDK/include" app.cpp "$SDK/lib/libhybrid-pq-cp-abe.a" -lpthread -lm -framework CoreFoundation -o app
```

These system libraries follow the current Makefile; recheck it when the dependency set changes. Static SDK linkage does not promise a fully static operating-system executable. Inspect remaining dynamic dependencies. Match the CPU architecture, deployment target and libc requirements of the selected package.

## Python

Use Python 3.10+ with architecture matching the native library. In an isolated application environment, a published wheel can be installed with:

```sh
rtk proxy python -m pip install pq-cp-abe
rtk proxy python -c "import pq_cp_abe as abe; print(abe.__version__, abe.get_version())"
rtk proxy python -m pq_cp_abe --help
```

For local development, first build the matching native shared output, then from the repository root:

```sh
rtk proxy python -m pip install -e ./bindings/python
rtk proxy python -c "import pq_cp_abe; print(pq_cp_abe.__file__)"
rtk proxy python -m pq_cp_abe --help
```

Editable installation updates Python sources, not native libraries. The loader uses packaged `_libs/` first, then the checkout's `lib/` fallback. An explicit `HCPABE_NATIVE_LIBRARY` overrides both; it must identify a real matching shared library. On Windows, keep `libcircl_ffi.dll` beside the selected main DLL. Restart the Python process after rebuilding a loaded DLL/SO.

For diagnostics, inspect `_native.abe_lib._name` in the current loader implementation to confirm the selected binary; this is an internal diagnostic, not a public application API. Do not solve a missing-export error by loading an unrelated stable binary. The distribution/console command is `pq-cp-abe`; the import/module name is `pq_cp_abe`. If the console script directory is not on PATH, use `python -m pq_cp_abe` from the same interpreter instead of installing again globally.

Run the object-API/file workflow in `docs/bindings/python/encrypt-files.md` or `docs/bindings/python-end-to-end.md`. Use a fresh writable work directory for keys and output files and verify the recovered bytes; a successful import alone is not a crypto round-trip test.

## Node.js and browser JavaScript

Use an isolated application directory for published-package examples:

```sh
rtk proxy npm install @wanthinnn/pq-cp-abe
rtk proxy npx @wanthinnn/pq-cp-abe --help
```

Save the object-API example from `bindings/npm/README.md` or `docs/bindings/wasm/encrypt-files.md` as an ES module (`app.mjs`, or `.js` with `type: module`), then run `rtk proxy node app.mjs`. Await `PqCpAbe.create(...)`; after initialization the crypto methods are synchronous. Modern binary values are `Uint8Array`. This package runs WASM, not the Python/native shared library.

For local WASM development, read `bindings/wasm/README.md`. Keep the activated Emscripten, Rust and Go environment in the same terminal; use the environment's compatible Node runtime, including native WASM exception support. From the repository root:

```sh
rtk make wasm VERSION_FILE=VERSION-DEV -j8
rtk make wasm-test VERSION_FILE=VERSION-DEV -j8
rtk proxy node bindings/wasm/cli.mjs --help
rtk proxy node bindings/wasm/cli.mjs --test
```

Local ES modules can import the generated `lib/wasm/loader.mjs` using a relative path appropriate to the script's location. Do not assume the private `bindings/npm/package.json` directory is a ready-to-run staged package. For package verification, use the packaging helper and install its tested `.tgz` in an isolated consumer.

Serve browser examples over HTTP(S). Deploy the Emscripten module/binary, the Go/CIRCL WASM module and matching `wasm_exec.js` together; configure the bundler/server to retain their loader-relative URLs and serve WASM correctly. Native `.dll`/`.so` files cannot replace these assets. Inspect browser console and network requests when initialization fails. Use workers for expensive synchronous crypto where appropriate.

JavaScript file APIs use the WASM virtual filesystem. Transfer bytes using the exposed FS API, or use buffer methods for browser files. The Node CLI explicitly bridges host paths. Do not pass a host path to a virtual-FS method and expect the file to appear automatically.

## Verify and report

For the selected language/linkage, check build/installation, library/runtime loading, successful encryption/decryption and denied-policy behavior. For signing changes, also verify tamper rejection and explicit trust. Compare binary output byte-for-byte, not just by filename. Record OS/architecture, compiler/runtime, linkage mode and SDK version. Report unavailable platform checks rather than treating them as passes. Building a skill reference does not mean these commands have been executed on every target.
