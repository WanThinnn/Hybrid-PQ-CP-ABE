# Use a prebuilt native SDK

This is the beginner route: download and extract the SDK, then compile only your own application. Do not run `configure`, `make deps` or `make` to use an already-built SDK. A C/C++ compiler is needed for your application's source, but not for running the bundled CLI or an executable already compiled by someone else.

Commands use `rtk proxy`; omit that wrapper when RTK is unavailable and not required by the session. Paths are examples relative to your application directory, not personal machine paths. Select the archive matching OS, CPU architecture and required SDK feature version. Keep headers and libraries from that same archive together.

## Understand the files and choose a mode

After extracting any outer Actions artifact and then the SDK ZIP, locate the SDK directory containing `include/`, `lib/`, `bin/` and `VERSION`.

| Platform/compiler | Dynamic SDK link input | Static SDK link input | Runtime implications |
| --- | --- | --- | --- |
| Windows MSVC x64 | `libhybrid-pq-cp-abe_dll.lib` | `libhybrid-pq-cp-abe.lib` + `libcircl_ffi.lib` + system libraries | Dynamic: core DLL + CIRCL DLL. Static core: CIRCL DLL remains. Both use the matching MSVC dynamic runtime. |
| Windows MinGW-w64/GNU x64 | Public C ABI using the supplied `libhybrid-pq-cp-abe_dll.lib` | The distributed MSVC static archive is not a documented, validated GNU static-consumer path | Use the DLL path with both SDK DLLs; also satisfy the GNU application's own runtime dependencies. |
| Linux GCC/compatible C++ linker | `libhybrid-pq-cp-abe.so` | `libhybrid-pq-cp-abe.a` + platform system libraries | Dynamic: loader must find the SO and its dependencies. Static SDK core still has system/runtime linkage requirements. |
| macOS Apple Clang | `libhybrid-pq-cp-abe.dylib` | `libhybrid-pq-cp-abe.a` + platform system libraries/frameworks | Dynamic: configure `@rpath`. Match Apple Silicon/Intel architecture and deployment target. |

`include/` is for declarations used at compile time. Static archives contribute code at link time. Windows import libraries describe DLL exports; they are not the DLL implementation. Both static and import libraries can end in `.lib`, so select by the documented filename, not the extension alone. `USE_DLL` imports the public API; do not define `BUILD_DLL` in an application.

Static SDK linkage does not mean a completely standalone executable. In particular, the official Windows static SDK still uses `libcircl_ffi.dll` and `/MD` CRT linkage. Do not promise a single EXE without DLL dependencies.

## One source file for all examples

Create an application folder with this layout and put the extracted SDK in the sibling `sdk` folder (or adjust the variable to its actual location):

```text
workspace/
  sdk/
    include/
    lib/
    bin/
    VERSION
  application/
    app.cpp
```

Save as `app.cpp`:

```cpp
#include <cstdio>
#include "hybrid_pq_cp_abe/hybrid-pq-cp-abe.h"

int main()
{
    std::puts(getVersion());
    return 0;
}
```

The version call verifies compile/link/runtime loading. For an actual encryption round trip, substitute the complete `demo.cpp` in `docs/native/api.md`, create its input file and compare the recovered bytes. That example creates key files, so run it in a fresh working directory.

## Windows with MSVC

Open an initialized x64 MSVC developer CMD and change to `application/`. Use the developer environment when compiling your application, even though the SDK itself is already built. The resulting EXE can run from an ordinary shell once dependencies are present.

```cmd
set "SDK=..\sdk"
```

### Dynamic SDK

```cmd
rtk proxy cl /std:c++17 /EHsc /MD /DUSE_DLL /I"%SDK%\include" app.cpp /Fe:app.exe /link /LIBPATH:"%SDK%\lib" libhybrid-pq-cp-abe_dll.lib
copy /Y "%SDK%\lib\libhybrid-pq-cp-abe.dll" .
copy /Y "%SDK%\lib\libcircl_ffi.dll" .
rtk proxy app.exe
```

Run each command only after the preceding command succeeds. Distribute the two SDK DLLs beside `app.exe` and ensure the Microsoft Visual C++ x64 runtime is installed. Use the SDK's packaged runtime set, not DLLs downloaded from an unrelated location.

### Static SDK core

```cmd
rtk proxy cl /std:c++17 /EHsc /MD /I"%SDK%\include" app.cpp /Fe:app.exe /link /LIBPATH:"%SDK%\lib" libhybrid-pq-cp-abe.lib libcircl_ffi.lib bcrypt.lib advapi32.lib ntdll.lib userenv.lib ws2_32.lib
copy /Y "%SDK%\lib\libcircl_ffi.dll" .
rtk proxy app.exe
```

The core DLL is no longer required, but CIRCL still is. Keep `/MD` consistent with the official Release SDK; `/MT` does not turn this prebuilt archive into a supported fully static SDK. Do not mix Debug/Release CRT models or x86/x64 libraries.

## Windows with MinGW-w64 / GNU

Use a native Windows x64 MinGW-w64 `g++`, not WSL/Linux G++ and not the MSYS `/usr/bin/g++`. A normal PowerShell window works once that compiler is on PATH. In `application/`:

```powershell
$SDK = "../sdk"
rtk proxy g++ --version
rtk proxy g++ -std=c++17 -DUSE_DLL "-I$SDK/include" app.cpp "$SDK/lib/libhybrid-pq-cp-abe_dll.lib" -o app.exe
if ($LASTEXITCODE -ne 0) { throw "Compilation failed" }
Copy-Item "$SDK/lib/libhybrid-pq-cp-abe.dll" .
Copy-Item "$SDK/lib/libcircl_ffi.dll" .
rtk proxy ./app.exe
```

The documented MinGW-w64 linker accepts this SDK's DLL import `.lib` directly for the public C ABI; an extra generated `.dll.a` was not needed for the documented tests. This does not establish support for every GNU linker version or MSVC-specific C++ adapter ABI. Use the public C API and SDK allocation/free functions across the boundary. MSVC's `/MD` is not a G++ option.

The application may also depend on GNU runtime DLLs such as libstdc++, libgcc or winpthreads, depending on its compiler and link options. Inspect actual dependencies and distribute the corresponding runtime files from that compiler, or choose its supported runtime-linking options. GNU `-static-libgcc`/`-static-libstdc++` options do not make the SDK DLL or CIRCL static.

For this official MSVC-built SDK, use dynamic SDK linkage with GNU. The project's recorded validation covers that route, not the MSVC static archive with GNU. If GNU static linkage is explicitly required, first establish an ABI-compatible SDK artifact and test it as a separate task; do not rename `.lib` to `.a`, substitute the import library or claim the current package supports it without evidence.

## Linux

In a POSIX shell inside `application/`:

```sh
SDK=../sdk
```

Dynamic SDK:

```sh
rtk proxy g++ -std=c++17 -I"$SDK/include" app.cpp -L"$SDK/lib" -lhybrid-pq-cp-abe -o app
LD_LIBRARY_PATH="$SDK/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" rtk proxy ./app
```

`-L` helps the linker; it does not set the runtime loader path. The environment assignment above applies only to this invocation. For application distribution, package the SO in the intended layout and configure an appropriate runtime path rather than relying on a developer's shell configuration.

Static SDK core:

```sh
rtk proxy g++ -std=c++17 -I"$SDK/include" app.cpp "$SDK/lib/libhybrid-pq-cp-abe.a" -pthread -ldl -lm -o app
rtk proxy ./app
```

Passing the archive explicitly selects static SDK code even when an SO exists in the same directory. Keep archive and system libraries after the object/source input. Check the candidate SDK and current Makefile for additional system requirements; do not add global `-static` as a substitute for choosing the SDK archive.

## macOS

In `application/`, use the SDK matching the compiler target's architecture:

```sh
SDK=../sdk
```

Dynamic SDK:

```sh
rtk proxy clang++ -std=c++17 -I"$SDK/include" app.cpp -L"$SDK/lib" -lhybrid-pq-cp-abe -Wl,-rpath,"$SDK/lib" -o app
rtk proxy ./app
```

The relative rpath example assumes execution from the same application directory. For a relocatable app, use an intentional layout with loader-relative paths such as `@executable_path` and inspect install names. Do not ship a developer-machine absolute path as the application's deployment configuration.

Static SDK core:

```sh
rtk proxy clang++ -std=c++17 -I"$SDK/include" app.cpp "$SDK/lib/libhybrid-pq-cp-abe.a" -lpthread -lm -framework CoreFoundation -o app
rtk proxy ./app
```

## Diagnose at the right stage

- Header not found: check the SDK variable and `include/`; installing another compiler will not fix a wrong include path.
- Unresolved SDK symbols: check static versus import library selection, public C API names, `USE_DLL`, input ordering and target architecture.
- MSVC `LNK2038 RuntimeLibrary`: check `/MD` and matching configurations; do not suppress the mismatch.
- Program fails to start: inspect required DLL/SO/DYLIB files and loader paths, including CIRCL and the application's own compiler runtimes. Link-time `-L` or `/LIBPATH` alone does not deploy them.
- Version call works but a new API is missing: verify the selected package's feature version instead of mixing headers from source with an older runtime.

This guide's commands follow current project declarations, Makefile linkage and existing native docs. Report actual validation separately: the historical Windows shared-consumer checks do not imply that every new SDK release, compiler or static-link combination was retested.
