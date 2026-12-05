# Hybrid-CP-ABE-Library build
# Windows ABI: MSVC. TKN20 is isolated behind a C ABI DLL built with Go/MinGW.
# Linux ABI: GNU. macOS ABI: Clang.
#
# Common usage:
#   make -j8
#   make deps -j8
#   make test -j8

BUILD_ROOT = build
VERSION_HEADER = include/hybrid_pq_cp_abe/version.h
VERSION_FILE ?= VERSION
# CET is opt-in until the mixed-language runtime has enforced Shadow Stack acceptance.
WINDOWS_CET ?= 0
# Override with e.g. make CXX_STANDARD=c++20.
CXX_STANDARD ?= c++17

ifeq ($(OS),Windows_NT)
    PLATFORM = windows
    COMPILER ?= msvc
else
    UNAME_S := $(shell uname -s)
    ifneq (,$(filter MINGW% MSYS% CYGWIN%,$(UNAME_S)))
        PLATFORM = windows
        COMPILER ?= msvc
    else ifeq ($(UNAME_S),Darwin)
        PLATFORM = macos
        COMPILER ?= clang
    else
        PLATFORM = linux
        COMPILER ?= gcc
    endif
endif

ifeq ($(COMPILER),msvc)
    PLATFORM = windows
endif

ifeq ($(PLATFORM),windows)
    SHELL = cmd.exe
    # MSYS/Cygwin also escapes embedded quotes when invoking cmd.exe directly.
    # Pass recipes through a batch file to preserve native Windows syntax.
    ifneq (,$(filter %msys %cygwin,$(MAKE_HOST)))
        SHELL = sh.exe
        .SHELLFLAGS = scripts/windows-shell.sh
    else
        .SHELLFLAGS = /c
    endif
endif

ifeq ($(PLATFORM),windows)
    VERSION_PYTHON = python
else
    VERSION_PYTHON = python3
endif

BUILD_DIR = $(BUILD_ROOT)/artifacts/$(PLATFORM)
DEPS_DIR = $(BUILD_ROOT)/deps/$(PLATFORM)
DEPS_LIB_DIR = $(DEPS_DIR)/lib
DEPS_READY = $(DEPS_LIB_DIR)/.ready
OBJ_DIR = $(BUILD_DIR)/obj

INC_DIR = include
DEPS_INC_DIR = $(DEPS_DIR)/include
OQS_INC_DIR = $(DEPS_INC_DIR)/liboqs
CIRCL_INC_DIR = $(DEPS_INC_DIR)/circl
SCHEMES_DIR = src/schemes
CORE_DIR = src/core
CRYPTO_DIR = src/crypto
SECURITY_DIR = src/security
SECURITY_SOURCE_DIRS = $(addprefix $(SECURITY_DIR)/,keys pki documents profiles workflows)
CLI_DIR = src/cli
LIB_DIR = lib
TEST_DIR = tests/cpp
TEST_CASE_DIR = $(TEST_DIR)/cases
BENCHMARK_BRIDGE_SRC = benchmark/native_primitive_bridge.cpp
BENCHMARK_BRIDGE_DIR = $(BUILD_DIR)/benchmark

SRCS = $(SCHEMES_DIR)/ac17.cpp \
       $(SCHEMES_DIR)/tkn20.cpp \
       $(SCHEMES_DIR)/covercrypt.cpp \
       src/hybrid-pq-cp-abe.cpp \
       $(CORE_DIR)/abe-setup.cpp \
       $(CORE_DIR)/abe-genkey.cpp \
       $(CORE_DIR)/abe-encrypt.cpp \
       $(CORE_DIR)/abe-decrypt.cpp \
       $(CORE_DIR)/abe-params.cpp \
       $(CRYPTO_DIR)/ml-dsa.cpp \
       $(SECURITY_DIR)/keys/composite-sign.cpp \
       $(SECURITY_DIR)/pki/der-internal.cpp \
       $(SECURITY_DIR)/pki/key-formats.cpp \
       $(SECURITY_DIR)/pki/pfx-mac-internal.cpp \
       $(SECURITY_DIR)/pki/certificate-revocation.cpp \
       $(SECURITY_DIR)/profiles/user-profile.cpp \
       $(SECURITY_DIR)/workflows/user-keys.cpp \
       $(SECURITY_DIR)/documents/pdf-signature.cpp \
       $(SECURITY_DIR)/workflows/signature-workflow.cpp \
       $(SECURITY_DIR)/documents/document-adapter.cpp \
       $(SECURITY_DIR)/documents/document-files.cpp \
       $(CRYPTO_DIR)/ml-kem.cpp \
       $(CRYPTO_DIR)/aes-gcm.cpp

MAIN_SRC = src/main.cpp
CLI_SRCS = $(CLI_DIR)/command-parser.cpp \
           $(CLI_DIR)/command-help.cpp \
           $(CLI_DIR)/abe-commands.cpp \
           $(CLI_DIR)/buffer-commands.cpp \
           $(CLI_DIR)/signature-commands.cpp \
           $(CLI_DIR)/key-format-commands.cpp
CLI_HEADERS = $(wildcard $(CLI_DIR)/*.h)
SOURCE_NAMES = $(notdir $(SRCS:.cpp=))
CLI_SOURCE_NAMES = $(notdir $(CLI_SRCS:.cpp=))

PROJECT_HEADERS = $(wildcard $(INC_DIR)/hybrid_pq_cp_abe/*.h) $(wildcard $(CRYPTO_DIR)/*.h $(addsuffix /*.h,$(SECURITY_SOURCE_DIRS))) $(VERSION_HEADER) $(CORE_DIR)/abe-internal.h
RABE_HEADER = $(DEPS_INC_DIR)/rabe/rabe_ffi.h
OQS_HEADER = $(OQS_INC_DIR)/oqs/oqs.h
CIRCL_HEADER = $(CIRCL_INC_DIR)/circl_ffi.h
COVERCRYPT_HEADER = $(DEPS_INC_DIR)/covercrypt/covercrypt_ffi.h
COVERCRYPT_TEST_SRC = tests/cpp/covercrypt_test.cpp
PARAMS_TEST_SRC = tests/cpp/params_test.cpp
SIGNATURE_LEGACY_SRC = tests/cpp/signature_legacy_test.cpp
SIGNATURE_LEGACY_TEST = $(BUILD_DIR)/signature-legacy-test$(if $(filter windows,$(PLATFORM)),.exe)
# Check dependency inputs and output integrity on every build. Cache hits keep
# staged files and .ready timestamps unchanged; only changed deps rebuild.
CRYPTOPP_HEADERS = $(DEPS_INC_DIR)/cryptopp/aes.h $(DEPS_INC_DIR)/cryptopp/gcm.h $(DEPS_INC_DIR)/cryptopp/filters.h \
                   $(DEPS_INC_DIR)/cryptopp/osrng.h $(DEPS_INC_DIR)/cryptopp/sha.h $(DEPS_INC_DIR)/cryptopp/sha3.h \
                   $(DEPS_INC_DIR)/cryptopp/base64.h $(DEPS_INC_DIR)/cryptopp/algebra_impl.h \
                   $(DEPS_INC_DIR)/cryptopp/eccrypto_impl.h $(DEPS_INC_DIR)/cryptopp/eprecomp_impl.h \
                   $(DEPS_INC_DIR)/cryptopp/strciphr_impl.h
GENERATED_HEADERS = $(RABE_HEADER) $(OQS_HEADER) $(CIRCL_HEADER) $(CRYPTOPP_HEADERS) $(COVERCRYPT_HEADER)
COMMON_HEADERS = $(PROJECT_HEADERS) $(GENERATED_HEADERS)

vpath %.cpp src $(CLI_DIR) $(SCHEMES_DIR) $(CORE_DIR) $(CRYPTO_DIR) $(SECURITY_SOURCE_DIRS)

# Optional compiler cache.
# Avoid $(shell ...) discovery on Windows: GNU Make for Windows captures shell
# output through an internal pipe and can emit "nonexistent pipe" even for
# non-build targets such as clean. Set CXX_WRAPPER=sccache explicitly if wanted.
ifeq ($(PLATFORM),windows)
    CXX_WRAPPER ?=
else
    SCCACHE_FOUND := $(shell command -v sccache 2>/dev/null)
    ifneq ($(strip $(SCCACHE_FOUND)),)
        CXX_WRAPPER ?= sccache
    else
        CXX_WRAPPER ?=
    endif
endif

ifeq ($(COMPILER),msvc)
    CXX_BASE = cl.exe
    CXX = $(CXX_WRAPPER) $(CXX_BASE)
    CXXFLAGS = /nologo /MD /GS /sdl /guard:cf /O2 /Z7 /EHsc /utf-8 /std:$(CXX_STANDARD) /I$(INC_DIR) /I$(DEPS_INC_DIR) /I$(OQS_INC_DIR) /I$(CIRCL_INC_DIR)
    DLL_DEFINE = /DBUILD_DLL

    STATIC_OBJ_DIR = $(OBJ_DIR)/static
    SHARED_OBJ_DIR = $(OBJ_DIR)/shared
    MAIN_OBJ_DIR = $(OBJ_DIR)/main

    STATIC_OBJS = $(addprefix $(STATIC_OBJ_DIR)/,$(addsuffix .obj,$(SOURCE_NAMES)))
    SHARED_OBJS = $(addprefix $(SHARED_OBJ_DIR)/,$(addsuffix .obj,$(SOURCE_NAMES)))
    MAIN_OBJS = $(MAIN_OBJ_DIR)/main.obj $(addprefix $(MAIN_OBJ_DIR)/,$(addsuffix .obj,$(CLI_SOURCE_NAMES)))

    STATIC_LIB = $(BUILD_DIR)/libhybrid-pq-cp-abe.lib
    SHARED_LIB = $(BUILD_DIR)/libhybrid-pq-cp-abe.dll
    SHARED_IMPORT_LIB = $(BUILD_DIR)/libhybrid-pq-cp-abe_dll.lib
    EXEC = $(BUILD_DIR)/pq-cp-abe.exe
    COVERCRYPT_LIB = $(DEPS_LIB_DIR)/covercrypt/libcovercrypt_ffi.lib
    COVERCRYPT_TEST = $(BUILD_DIR)/covercrypt-test.exe
    PARAMS_TEST = $(BUILD_DIR)/params-test.exe
    BENCHMARK_BRIDGE = $(BENCHMARK_BRIDGE_DIR)/native_primitive_bridge.dll

    PDF_LIB = $(DEPS_LIB_DIR)/pqc-underskrift/libpqc_underskrift_ffi.lib
    WIN_STATIC_DEPS = $(DEPS_LIB_DIR)/cryptopp/libcryptopp.lib $(DEPS_LIB_DIR)/liboqs/liboqs.lib $(DEPS_LIB_DIR)/rabe/librabe_ffi.lib $(COVERCRYPT_LIB) $(PDF_LIB)
    CIRCL_IMPORT_LIB = $(DEPS_LIB_DIR)/circl/libcircl_ffi.lib
    CIRCL_DLL = $(DEPS_LIB_DIR)/circl/libcircl_ffi.dll
    PUBLISHED_CIRCL_DLL = $(LIB_DIR)/libcircl_ffi.dll
    WIN_LINK_DEPS = $(WIN_STATIC_DEPS) $(CIRCL_IMPORT_LIB)
    WIN_SYSTEM_LIBS = bcrypt.lib advapi32.lib ntdll.lib userenv.lib ws2_32.lib
    LDFLAGS = /link /ignore:4099 /MACHINE:X64 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF
    ifeq ($(WINDOWS_CET),1)
        LDFLAGS += /CETCOMPAT
    else ifneq ($(WINDOWS_CET),0)
        $(error WINDOWS_CET must be 0 or 1)
    endif
else
    ifeq ($(PLATFORM),macos)
        CXX_BASE = clang++
        MACOS_EXPORT_LIST = $(BUILD_DIR)/exports.txt
        SHARED_FLAG = -DBUILD_DLL -dynamiclib -Wl,-install_name,@rpath/libhybrid-pq-cp-abe.dylib -Wl,-exported_symbols_list,$(MACOS_EXPORT_LIST)
        SHARED_LIB = $(BUILD_DIR)/libhybrid-pq-cp-abe.dylib
        # pqc-underskrift's Rust iana-time-zone dependency uses CFTimeZone* symbols.
        LDFLAGS = -lpthread -lm -framework CoreFoundation
    else
        CXX_BASE = g++
        # The CIRCL FFI static archive embeds a Go runtime. Keep archive symbols
        # private so a Go/CGO consumer (Vault) cannot interpose its own runtime.
        LINUX_EXPORT_MAP = $(BUILD_DIR)/exports.map
        SHARED_FLAG = -DBUILD_DLL -shared -Wl,--exclude-libs,ALL -Wl,--version-script,$(LINUX_EXPORT_MAP)
        SHARED_LIB = $(BUILD_DIR)/libhybrid-pq-cp-abe.so
        # Keep the stack non-executable even when an archive member lacks .note.GNU-stack.
        LDFLAGS = -lpthread -ldl -lm -Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now
    endif

    CXX = $(CXX_WRAPPER) $(CXX_BASE)
    CXXFLAGS = -O2 -g -Wall -std=$(CXX_STANDARD) -I$(INC_DIR) -I$(DEPS_INC_DIR) -I$(OQS_INC_DIR) -I$(CIRCL_INC_DIR) -fPIC -MMD -MP
    ifeq ($(PLATFORM),linux)
        LINUX_CXX_HARDENING := $(shell python3 scripts/linux-hardening.py --compiler "$(CXX_BASE)" --language c++ --format flags)
        ifeq ($(strip $(LINUX_CXX_HARDENING)),)
            $(error Linux hardening compiler probe failed)
        endif
        # Public C++ adapters are declared without visibility annotations.
        # Preserve those declarations; the linker map controls shared exports.
        CXXFLAGS += $(LINUX_CXX_HARDENING)
        CLI_CXXFLAGS = -fPIE
        CLI_LDFLAGS = -pie
    endif
    ifeq ($(PLATFORM),macos)
        MACOS_CXX_HARDENING := $(shell python3 scripts/macos-hardening.py probe --compiler "$(CXX_BASE)" --language c++)
        ifeq ($(strip $(MACOS_CXX_HARDENING)),)
            $(error macOS stack protector compiler probe failed)
        endif
        CXXFLAGS += $(MACOS_CXX_HARDENING)
        CLI_LDFLAGS = -Wl,-pie
    endif

    CORE_OBJ_DIR = $(OBJ_DIR)/core
    MAIN_OBJ_DIR = $(OBJ_DIR)/main
    OBJS = $(addprefix $(CORE_OBJ_DIR)/,$(addsuffix .o,$(SOURCE_NAMES)))
    MAIN_OBJS = $(MAIN_OBJ_DIR)/main.o $(addprefix $(MAIN_OBJ_DIR)/,$(addsuffix .o,$(CLI_SOURCE_NAMES)))
    DEPFILES = $(OBJS:.o=.d) $(MAIN_OBJS:.o=.d)

    STATIC_LIB = $(BUILD_DIR)/libhybrid-pq-cp-abe.a
    CORE_ARCHIVE = $(BUILD_DIR)/libhybrid-pq-cp-abe_core.a
    EXEC = $(BUILD_DIR)/pq-cp-abe
    COVERCRYPT_LIB = $(DEPS_LIB_DIR)/covercrypt/libcovercrypt_ffi.a
    COVERCRYPT_TEST = $(BUILD_DIR)/covercrypt-test
    PARAMS_TEST = $(BUILD_DIR)/params-test
    ifeq ($(PLATFORM),macos)
        BENCHMARK_BRIDGE = $(BENCHMARK_BRIDGE_DIR)/libnative_primitive_bridge.dylib
    else
        BENCHMARK_BRIDGE = $(BENCHMARK_BRIDGE_DIR)/libnative_primitive_bridge.so
    endif

    CRYPTOPP_LIB = $(DEPS_LIB_DIR)/cryptopp/libcryptopp.a
    RABE_LIB = $(DEPS_LIB_DIR)/rabe/librabe_ffi.a
    CIRCL_LIB = $(DEPS_LIB_DIR)/circl/libcircl_ffi.a
    OQS_LIB = $(DEPS_LIB_DIR)/liboqs/liboqs.a
    PDF_LIB = $(DEPS_LIB_DIR)/pqc-underskrift/libpqc_underskrift_ffi.a
    STATIC_LIBS_GCC = $(CRYPTOPP_LIB) $(RABE_LIB) $(CIRCL_LIB) $(OQS_LIB) $(COVERCRYPT_LIB) $(PDF_LIB)
endif

.DEFAULT_GOAL := all

# Focused external interoperability checks against already staged dependencies.
PFX_INTEROP_SRCS = tests/cpp/pfx_interop_test.cpp $(SECURITY_DIR)/keys/composite-sign.cpp \
    $(SECURITY_DIR)/pki/der-internal.cpp $(SECURITY_DIR)/pki/pfx-mac-internal.cpp $(SECURITY_DIR)/pki/key-formats.cpp
PFX_INTEROP_TEST = $(BUILD_DIR)/pfx-interop-test$(if $(filter windows,$(PLATFORM)),.exe,)
COVERCRYPT_ENV_TEST = $(BUILD_DIR)/covercrypt-environment-test$(if $(filter windows,$(PLATFORM)),.exe,)
.PHONY: test-pfx-interop test-security
# Test targets must not depend on file targets with build rules: even an existing
# binary would traverse .ready/FORCE_DEPS and could rebuild dependency outputs.
# `all` builds these binaries; test recipes only check and execute them.
test-pfx-interop:
	@$(VERSION_PYTHON) scripts/check-build-artifacts.py "$(PFX_INTEROP_TEST)"
	$(VERSION_PYTHON) tests/test_pfx_openssl_interop.py "$(PFX_INTEROP_TEST)"

test-security: test-pfx-interop
	@$(VERSION_PYTHON) scripts/check-build-artifacts.py "$(COVERCRYPT_ENV_TEST)"
	"$(COVERCRYPT_ENV_TEST)" "$(BUILD_DIR)/covercrypt-environment-fixture.json"
	$(VERSION_PYTHON) tests/test_unified_test_target.py
	$(VERSION_PYTHON) tests/test_optional_openssl.py
	$(VERSION_PYTHON) tests/test_windows_header_install.py
	$(VERSION_PYTHON) scripts/test-native-signatures.py --platform $(PLATFORM)


.PHONY: FORCE_DEPS
FORCE_DEPS:

# A phony prerequisite runs the check without forcing downstream recompiles:
# the builder writes .ready only when its contents change.
$(DEPS_READY): FORCE_DEPS

# Check even when switching to an older VERSION_FILE. The generator preserves
# the header timestamp on a no-op, so unchanged builds stay incremental.
.PHONY: FORCE_VERSION
FORCE_VERSION:
$(VERSION_HEADER): $(VERSION_FILE) scripts/generate-version-header.py FORCE_VERSION
	@$(VERSION_PYTHON) scripts/generate-version-header.py "$(VERSION_FILE)" "$@"

.PHONY: all clean deps clean-deps pdf-deps executable install python-install shared static benchmark-bridge help test test-composite test-signature-hardening tests abi-info vault test-vault clean-vault

# Install the editable Python bindings from locally built native binaries only.
# The active Python environment determines where the package is installed.
ifeq ($(PLATFORM),windows)
    # Prefer the Python selected by configure, then an active venv, then native py launcher.
    PYTHON ?= $(if $(strip $(HCPABE_PYTHON)),$(HCPABE_PYTHON),$(if $(strip $(VIRTUAL_ENV)),$(VIRTUAL_ENV)/Scripts/python.exe,py))
else
    PYTHON ?= $(VERSION_PYTHON)
endif
python-install:
	@"$(PYTHON)" bindings/python/stage_local.py
	"$(PYTHON)" -m pip install --no-index --no-deps --no-build-isolation --editable ./bindings/python

# Build test executables with the SDK; test targets run prebuilt artifacts only.
all: static shared executable $(COVERCRYPT_TEST) $(PARAMS_TEST) $(SIGNATURE_LEGACY_TEST) $(PFX_INTEROP_TEST) $(COVERCRYPT_ENV_TEST)
	@echo "================================================================"
	@echo " Native build complete"
	@echo " Platform : $(PLATFORM)"
	@echo " Compiler : $(COMPILER)"
	@echo "----------------------------------------------------------------"
	@echo " Project headers : include/hybrid_pq_cp_abe/"
	@echo " Dependency includes: build/deps/$(PLATFORM)/include/"
	@echo " Dependency libs    : build/deps/$(PLATFORM)/lib/"
	@echo "----------------------------------------------------------------"
ifeq ($(PLATFORM),windows)
	@echo " Native static : $(STATIC_LIB)"
	@echo " Native shared : $(SHARED_LIB)"
	@echo " CLI           : $(EXEC)"
	@echo " Runtime DLL   : $(BUILD_DIR)/libcircl_ffi.dll"
else
	@echo " Native static : $(STATIC_LIB)"
	@echo " Native shared : $(SHARED_LIB)"
	@echo " CLI           : $(EXEC)"
endif
	@echo " Published libraries: $(LIB_DIR)/"
	@echo "================================================================"

tests: test
test: test-signature-hardening test-security

test-composite:
	@$(VERSION_PYTHON) scripts/check-build-artifacts.py "$(SHARED_LIB)"
	$(VERSION_PYTHON) tests/test_composite_signature.py "$(SHARED_LIB)"

# Focused acceptance for signature integration; no benchmark/fuzzing.
test-signature-hardening:
	@$(VERSION_PYTHON) scripts/check-build-artifacts.py "$(SHARED_LIB)" "$(SIGNATURE_LEGACY_TEST)"
	"$(SIGNATURE_LEGACY_TEST)" vendor/pqc-underskrift/tests/fixtures/sample.pdf tests/fixtures/covercrypt-legacy.json
	$(VERSION_PYTHON) tests/test_signature_abi.py "$(SHARED_LIB)"
	$(VERSION_PYTHON) tests/test_pdf_signature_negative.py "$(SHARED_LIB)"
	$(VERSION_PYTHON) -c "import os,runpy,sys; sys.path.insert(0,'bindings/python'); os.environ['HCPABE_NATIVE_LIBRARY']=os.path.abspath('$(SHARED_LIB)'); runpy.run_path('tests/test_signature_replay.py',run_name='__main__')"

help:
	@echo "================================================================"
	@echo "             Hybrid CP-ABE Library Makefile"
	@echo "================================================================"
	@echo "  make -j8             Incremental parallel build (SDK and native test executables)"
	@echo "  make deps -j8        Build/check 6 native dependencies in parallel"
	@echo "  make clean-deps      Remove dependency build cache"
	@echo "  make static          Build only the static library"
	@echo "  make shared          Build only the shared library"
	@echo "  make executable      Build only the CLI"
	@echo "  make install         Install prebuilt CLI, headers, and libraries only (PREFIX=...)"
	@echo "  make python-install  Install editable Python SDK from local native build (PYTHON=...)"
	@echo "  make benchmark-bridge Build the benchmark-only primitive bridge"
	@echo "  make test -j8        Run tests using prebuilt artifacts only"
	@echo "  make tests -j8       Native, security, RFC and OpenSSL tests on Windows/Linux/macOS"
	@echo "  make vault -j8       Build Vault on Linux against the current shared core"
	@echo "  make test-vault -j8  Test Linux build and Vault HTTP service in Docker"
	@echo "  make clean-vault     Remove only Linux Vault plugin build output"
	@echo "  make abi-info        Show platform ABI policy"
	@echo "  make clean           Remove core build outputs only"
	@echo "  make wasm -j8        Build WASM on Linux/WSL, macOS, or Windows MSYS2"
	@echo "  make wasm-test -j8   Build WASM and run Node.js smoke tests"
	@echo ""
	@echo "sccache is used automatically when installed."
	@echo "================================================================"

abi-info:
ifeq ($(PLATFORM),windows)
	@echo Windows native ABI: MSVC x64
	@echo Rust target: x86_64-pc-windows-msvc
	@echo TKN20: Go/MinGW CGO DLL exposed through C ABI + MSVC import library
else ifeq ($(PLATFORM),macos)
	@echo macOS native ABI: Apple Clang
else
	@echo Linux native ABI: GNU
endif

# Dependency parallelism is orchestrated inside the platform script rather than
# by GNU Make's jobserver. This avoids stale jobserver pipe/file descriptors
# leaking into Cargo/sub-make/CMake/Go while still honoring make -jN.
ifeq ($(PLATFORM),windows)
deps: $(DEPS_READY)

$(DEPS_READY): SHELL = sh.exe
$(DEPS_READY): .SHELLFLAGS = -c
$(DEPS_READY):
	@powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/build-deps.ps1 -Dependency all

clean-deps: SHELL = sh.exe
clean-deps: .SHELLFLAGS = -c
clean-deps:
	@echo Cleaning dependency cache: $(DEPS_DIR)
	@rm -rf build/deps/windows
	@echo Done! Dependency cache cleared.
else
deps: $(DEPS_READY)

$(DEPS_READY):
	@bash scripts/build-deps.sh $(PLATFORM) all

clean-deps:
	@echo "Cleaning dependency cache: $(DEPS_DIR)"
	@rm -rf $(DEPS_DIR)
	@echo "Done! Dependency cache cleared."
endif

# Build the PDF Composite C ABI bridge as static + shared libraries; core integration follows.
ifeq ($(PLATFORM),windows)
pdf-deps: SHELL = sh.exe
pdf-deps: .SHELLFLAGS = -c
pdf-deps:
	@powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/build-deps.ps1 -Dependency pqc-underskrift
else
pdf-deps:
	@bash scripts/build-deps.sh $(PLATFORM) pqc-underskrift
endif

ifeq ($(PLATFORM),linux)
vault:
	VERSION_FILE="$(abspath $(VERSION_FILE))" go run scripts/build-vault.go

test-vault:
	VERSION_FILE="$(abspath $(VERSION_FILE))" go run scripts/build-vault.go -test
	VERSION_FILE="$(abspath $(VERSION_FILE))" python3 plugins/vault/tests/test_vault.py --docker --raft

clean-vault:
	@echo "Removing Vault output: $(BUILD_DIR)/vault"
	@rm -rf "$(BUILD_DIR)/vault"
else
vault test-vault clean-vault:
	@echo "Vault targets require Linux with the native toolchain. Run them inside your Linux or WSL environment."
	@exit 1
endif

# These files are generated by dependency builds. The rule makes fresh clones
# valid Make graphs; the compiler itself will fail clearly if a build did not
# produce a required header.
ifeq ($(PLATFORM),windows)
$(GENERATED_HEADERS): | $(DEPS_READY)
	@if not exist "$(subst /,\,$@)" (echo Missing generated header: $@ & exit /b 1)
else
$(GENERATED_HEADERS): | $(DEPS_READY)
	@test -f "$@" || (echo "Missing generated header: $@" >&2; exit 1)
endif

ifeq ($(COMPILER),msvc)

$(COVERCRYPT_TEST): $(COVERCRYPT_TEST_SRC) $(PROJECT_HEADERS) $(STATIC_LIB) $(COVERCRYPT_HEADER) $(CIRCL_IMPORT_LIB) $(CIRCL_DLL) | $(BUILD_DIR) $(MAIN_OBJ_DIR)
	$(CXX) $(CXXFLAGS) /Fo"$(subst /,\,$(MAIN_OBJ_DIR))\\" /Fe:"$(subst /,\,$@)" $(COVERCRYPT_TEST_SRC) $(LDFLAGS) "$(subst /,\,$(STATIC_LIB))" "$(subst /,\,$(CIRCL_IMPORT_LIB))" $(WIN_SYSTEM_LIBS)
	@copy /Y "$(subst /,\,$(CIRCL_DLL))" "$(subst /,\,$(BUILD_DIR))\" >nul

# Dependency artifacts are produced by the order-only deps phase.
$(WIN_STATIC_DEPS) $(CIRCL_IMPORT_LIB) $(CIRCL_DLL): | $(DEPS_READY)

$(BUILD_DIR) $(LIB_DIR):
	@if not exist "$(subst /,\,$@)" mkdir "$(subst /,\,$@)"

$(BENCHMARK_BRIDGE_DIR): | $(BUILD_DIR)
	@if not exist "$(subst /,\,$@)" mkdir "$(subst /,\,$@)"

# Keep the runtime beside the public DLL even on an otherwise up-to-date build.
$(PUBLISHED_CIRCL_DLL): $(CIRCL_DLL) | $(LIB_DIR)
	@copy /Y "$(subst /,\,$<)" "$(subst /,\,$@)" >nul

$(OBJ_DIR): | $(BUILD_DIR)
	@if not exist "$(subst /,\,$@)" mkdir "$(subst /,\,$@)"

$(STATIC_OBJ_DIR) $(SHARED_OBJ_DIR) $(MAIN_OBJ_DIR): | $(OBJ_DIR)
	@if not exist "$(subst /,\,$@)" mkdir "$(subst /,\,$@)"

$(STATIC_OBJ_DIR)/%.obj: %.cpp $(COMMON_HEADERS) Makefile $(DEPS_READY) | $(STATIC_OBJ_DIR)
	$(CXX) $(CXXFLAGS) /Fo"$(subst /,\,$@)" /c "$<"

$(SHARED_OBJ_DIR)/%.obj: %.cpp $(COMMON_HEADERS) Makefile $(DEPS_READY) | $(SHARED_OBJ_DIR)
	$(CXX) $(CXXFLAGS) $(DLL_DEFINE) /Fo"$(subst /,\,$@)" /c "$<"

$(MAIN_OBJ_DIR)/%.obj: %.cpp $(COMMON_HEADERS) $(CLI_HEADERS) Makefile $(DEPS_READY) | $(MAIN_OBJ_DIR)
	$(CXX) $(CXXFLAGS) /Fo"$(subst /,\,$@)" /c "$<"

static: $(STATIC_LIB) $(PUBLISHED_CIRCL_DLL)

$(STATIC_LIB): $(STATIC_OBJS) $(WIN_STATIC_DEPS) Makefile scripts/normalize-msvc-library.ps1 | $(BUILD_DIR) $(LIB_DIR)
	@if exist "$(subst /,\,$@)" del /Q "$(subst /,\,$@)"
	@rem Rust static libraries share runtime objects. Deduplicate identical members after merging.
	lib.exe /NOLOGO /IGNORE:4006 /OUT:"$(subst /,\,$@).merged" $(foreach o,$(STATIC_OBJS),"$(subst /,\,$(o))") $(foreach l,$(WIN_STATIC_DEPS),"$(subst /,\,$(l))")
	powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/normalize-msvc-library.ps1 -InputLib "$(subst /,\,$@).merged" -OutputLib "$(subst /,\,$@)"
	@del /Q "$(subst /,\,$@).merged"
	@copy /Y "$(subst /,\,$@)" "$(subst /,\,$(LIB_DIR))\" >nul
	@echo Done! Static library: $@

shared: $(SHARED_LIB) $(PUBLISHED_CIRCL_DLL)

$(SHARED_LIB): $(SHARED_OBJS) $(WIN_STATIC_DEPS) $(CIRCL_IMPORT_LIB) $(CIRCL_DLL) Makefile | $(BUILD_DIR) $(LIB_DIR)
	$(CXX) /nologo /LD /Fe:"$(subst /,\,$@)" $(foreach o,$(SHARED_OBJS),"$(subst /,\,$(o))") $(LDFLAGS) $(foreach l,$(WIN_LINK_DEPS),"$(subst /,\,$(l))") $(WIN_SYSTEM_LIBS) /IMPLIB:"$(subst /,\,$(BUILD_DIR))\libhybrid-pq-cp-abe_dll.lib"
	@copy /Y "$(subst /,\,$(CIRCL_DLL))" "$(subst /,\,$(BUILD_DIR))\" >nul
	@copy /Y "$(subst /,\,$@)" "$(subst /,\,$(LIB_DIR))\" >nul
	@copy /Y "$(subst /,\,$(SHARED_IMPORT_LIB))" "$(subst /,\,$(LIB_DIR))\" >nul
	@del /Q "$(subst /,\,$(BUILD_DIR))\*.exp" >nul 2>&1
	@echo Done! Shared library: $@

executable: $(EXEC) $(PUBLISHED_CIRCL_DLL)

# Install prebuilt artifacts only. Use `make` first if any are missing.
install:
	@powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/install-cli.ps1 -Executable "$(EXEC)" -Runtime "$(CIRCL_DLL)" -IncludeDirectory "$(INC_DIR)" -StaticLibrary "$(LIB_DIR)/libhybrid-pq-cp-abe.lib" -SharedLibrary "$(LIB_DIR)/libhybrid-pq-cp-abe.dll" -SharedImportLibrary "$(LIB_DIR)/libhybrid-pq-cp-abe_dll.lib" -RuntimeImportLibrary "$(CIRCL_IMPORT_LIB)" $(if $(strip $(PREFIX)),-Prefix "$(PREFIX)") $(if $(filter 0,$(UPDATE_PATH)),-SkipPathUpdate)

benchmark-bridge:
	@powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/build-benchmark-bridge.ps1

$(EXEC): $(MAIN_OBJS) $(STATIC_LIB) $(CIRCL_IMPORT_LIB) $(CIRCL_DLL) Makefile | $(BUILD_DIR)
	$(CXX) /nologo /Fe:"$(subst /,\,$@)" $(foreach o,$(MAIN_OBJS),"$(subst /,\,$(o))") $(LDFLAGS) "$(subst /,\,$(STATIC_LIB))" $(foreach l,$(WIN_LINK_DEPS),"$(subst /,\,$(l))") $(WIN_SYSTEM_LIBS)
	@copy /Y "$(subst /,\,$(CIRCL_DLL))" "$(subst /,\,$(BUILD_DIR))\" >nul
	@echo Done! Executable: $@

clean:
	@echo Cleaning core build outputs: $(BUILD_DIR)
	@if exist "$(subst /,\,$(BUILD_DIR))" rmdir /S /Q "$(subst /,\,$(BUILD_DIR))"
	@echo Cleaning test cases: $(TEST_CASE_DIR)
	@if exist "$(subst /,\,$(TEST_CASE_DIR))" rmdir /S /Q "$(subst /,\,$(TEST_CASE_DIR))"
	@echo Done! Core build outputs cleared.

$(BUILD_DIR)/crypto-params-header.obj: tests/cpp/header_checks/crypto_params.c $(PROJECT_HEADERS) | $(BUILD_DIR)
	$(CXX) $(filter-out /std:c++%,$(CXXFLAGS)) /TC /c /Fo"$(subst /,\,$@)" "$<"

$(PARAMS_TEST): $(PARAMS_TEST_SRC) $(PROJECT_HEADERS) $(STATIC_LIB) $(CIRCL_IMPORT_LIB) $(CIRCL_DLL) $(BUILD_DIR)/crypto-params-header.obj | $(BUILD_DIR) $(MAIN_OBJ_DIR)
	$(CXX) $(CXXFLAGS) /Fo"$(subst /,\,$(MAIN_OBJ_DIR))\\" /Fe:"$(subst /,\,$@)" $(PARAMS_TEST_SRC) $(LDFLAGS) "$(subst /,\,$(STATIC_LIB))" "$(subst /,\,$(CIRCL_IMPORT_LIB))" $(WIN_SYSTEM_LIBS)
	@copy /Y "$(subst /,\,$(CIRCL_DLL))" "$(subst /,\,$(BUILD_DIR))\\" >nul

$(COVERCRYPT_ENV_TEST): tests/cpp/covercrypt_environment_test.cpp $(PROJECT_HEADERS) $(STATIC_LIB) $(CIRCL_IMPORT_LIB) $(CIRCL_DLL) | $(BUILD_DIR) $(MAIN_OBJ_DIR)
	$(CXX) $(CXXFLAGS) /Fo"$(subst /,\,$(MAIN_OBJ_DIR))\\" /Fe:"$(subst /,\,$@)" "$<" $(LDFLAGS) "$(subst /,\,$(STATIC_LIB))" "$(subst /,\,$(CIRCL_IMPORT_LIB))" $(WIN_SYSTEM_LIBS)
	@copy /Y "$(subst /,\,$(CIRCL_DLL))" "$(subst /,\,$(BUILD_DIR))\\" >nul

$(PFX_INTEROP_TEST): $(PFX_INTEROP_SRCS) $(PROJECT_HEADERS) $(WIN_LINK_DEPS) Makefile | $(BUILD_DIR) $(MAIN_OBJ_DIR)
	$(CXX) $(CXXFLAGS) /Fo"$(subst /,\,$(MAIN_OBJ_DIR))\\" /Fe:"$(subst /,\,$@)" $(PFX_INTEROP_SRCS) $(LDFLAGS) $(foreach l,$(WIN_LINK_DEPS),"$(subst /,\,$(l))") $(WIN_SYSTEM_LIBS)
	@copy /Y "$(subst /,\,$(CIRCL_DLL))" "$(subst /,\,$(BUILD_DIR))\\" >nul

$(SIGNATURE_LEGACY_TEST): $(SIGNATURE_LEGACY_SRC) $(PROJECT_HEADERS) $(STATIC_LIB) $(CIRCL_IMPORT_LIB) $(CIRCL_DLL) | $(BUILD_DIR) $(MAIN_OBJ_DIR)
	$(CXX) $(CXXFLAGS) /Fo"$(subst /,\,$(MAIN_OBJ_DIR))\\" /Fe:"$(subst /,\,$@)" $(SIGNATURE_LEGACY_SRC) $(LDFLAGS) "$(subst /,\,$(STATIC_LIB))" "$(subst /,\,$(CIRCL_IMPORT_LIB))" $(WIN_SYSTEM_LIBS)

test:
	@$(VERSION_PYTHON) scripts/check-build-artifacts.py "$(EXEC)" "$(COVERCRYPT_TEST)" "$(PARAMS_TEST)" "$(SHARED_LIB)" "$(CIRCL_DLL)"
	@python tests/run_native_tests.py "$(EXEC)" "$(COVERCRYPT_TEST)" "$(PARAMS_TEST)"

else

$(COVERCRYPT_TEST): $(COVERCRYPT_TEST_SRC) $(PROJECT_HEADERS) $(STATIC_LIB) $(COVERCRYPT_HEADER)
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(COVERCRYPT_TEST_SRC) $(STATIC_LIB) -o "$@" $(LDFLAGS)

$(STATIC_LIBS_GCC): | $(DEPS_READY)

# GCC/Clang emit exact per-translation-unit dependencies via -MMD -MP.
# Keep dependency staging order-only so cache validation never makes every
# object stale, and let the generated .d files decide which headers matter.
$(CORE_OBJ_DIR)/%.o: %.cpp Makefile | $(DEPS_READY)
	@mkdir -p $(CORE_OBJ_DIR)
	$(CXX) $(CXXFLAGS) -c "$<" -o "$@"

$(MAIN_OBJ_DIR)/%.o: %.cpp Makefile | $(DEPS_READY)
	@mkdir -p $(MAIN_OBJ_DIR)
	$(CXX) $(CXXFLAGS) $(CLI_CXXFLAGS) -c "$<" -o "$@"

static: $(STATIC_LIB)

$(STATIC_LIB): $(OBJS) $(STATIC_LIBS_GCC) Makefile
	@mkdir -p $(BUILD_DIR)
	@rm -f $(CORE_ARCHIVE) $(STATIC_LIB)
	ar rcs $(CORE_ARCHIVE) $(OBJS)
ifeq ($(PLATFORM),macos)
	libtool -static -o $(STATIC_LIB) $(CORE_ARCHIVE) $(STATIC_LIBS_GCC)
else
	@printf '%s\n' \
	  "create $(STATIC_LIB)" \
	  "addlib $(CORE_ARCHIVE)" \
	  "addlib $(CIRCL_LIB)" \
	  "addlib $(RABE_LIB)" \
	  "addlib $(COVERCRYPT_LIB)" \
	  "addlib $(PDF_LIB)" \
	  "addlib $(OQS_LIB)" \
	  "addlib $(CRYPTOPP_LIB)" \
	  "save" "end" > $(BUILD_DIR)/merge.mri
	# gcc-ar selects GCC's plugin explicitly. Plain ar may auto-load an old
	# LLVMgold plugin which claims Rust objects, fails to read their newer
	# embedded LLVM bitcode, and silently omits native symbols from the index.
	gcc-ar -M < $(BUILD_DIR)/merge.mri
	@rm -f $(BUILD_DIR)/merge.mri
endif

	@rm -f $(CORE_ARCHIVE)
	@mkdir -p $(LIB_DIR)
	@cp $(STATIC_LIB) $(LIB_DIR)/
	@echo Done! Static library: $(STATIC_LIB)

shared: $(SHARED_LIB)

ifeq ($(PLATFORM),linux)
$(LINUX_EXPORT_MAP): $(INC_DIR)/hybrid_pq_cp_abe/hybrid-pq-cp-abe.h $(PROJECT_HEADERS) scripts/native-exports.py scripts/public_api.py
	@python3 scripts/native-exports.py "$<" "$@"
endif
ifeq ($(PLATFORM),macos)
$(MACOS_EXPORT_LIST): $(OBJS) $(PROJECT_HEADERS) scripts/macos-hardening.py scripts/public_api.py
	@python3 scripts/macos-hardening.py exports --header $(INC_DIR)/hybrid_pq_cp_abe/hybrid-pq-cp-abe.h --output "$@" --objects $(OBJS)
	@touch "$@"
endif

$(SHARED_LIB): $(OBJS) $(STATIC_LIBS_GCC) Makefile $(LINUX_EXPORT_MAP) $(MACOS_EXPORT_LIST)
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(SHARED_FLAG) $(OBJS) -o $(SHARED_LIB) $(STATIC_LIBS_GCC) $(LDFLAGS)
	@mkdir -p $(LIB_DIR)
	@cp $(SHARED_LIB) $(LIB_DIR)/
	@echo Done! Shared library: $(SHARED_LIB)

executable: $(EXEC)

PREFIX ?= /usr/local
bindir ?= $(PREFIX)/bin

# Installation must not trigger dependency builds (especially under sudo).
install:
	@test -f "$(EXEC)" || { echo "Missing executable: $(EXEC). Run 'make' first." >&2; exit 1; }
	@test -f "$(STATIC_LIB)" || { echo "Missing static library: $(STATIC_LIB). Run 'make' first." >&2; exit 1; }
	@test -f "$(SHARED_LIB)" || { echo "Missing shared library: $(SHARED_LIB). Run 'make' first." >&2; exit 1; }
	@test -n "$(wildcard $(INC_DIR)/hybrid_pq_cp_abe/*.h)" || { echo "Missing public headers. Run 'make' first." >&2; exit 1; }
	install -d "$(DESTDIR)$(bindir)" "$(DESTDIR)$(PREFIX)/include/hybrid_pq_cp_abe" "$(DESTDIR)$(PREFIX)/lib"
	install -m 755 "$(EXEC)" "$(DESTDIR)$(bindir)/pq-cp-abe"
	install -m 644 $(wildcard $(INC_DIR)/hybrid_pq_cp_abe/*.h) "$(DESTDIR)$(PREFIX)/include/hybrid_pq_cp_abe/"
	install -m 644 "$(STATIC_LIB)" "$(DESTDIR)$(PREFIX)/lib/"
	install -m 755 "$(SHARED_LIB)" "$(DESTDIR)$(PREFIX)/lib/"

benchmark-bridge: $(BENCHMARK_BRIDGE)

$(BENCHMARK_BRIDGE): $(BENCHMARK_BRIDGE_SRC) $(STATIC_LIB)
	@mkdir -p $(BENCHMARK_BRIDGE_DIR)
ifeq ($(PLATFORM),macos)
	$(CXX) $(CXXFLAGS) -dynamiclib $(BENCHMARK_BRIDGE_SRC) $(STATIC_LIB) -o "$@" $(LDFLAGS)
else
	$(CXX) $(CXXFLAGS) -shared $(BENCHMARK_BRIDGE_SRC) $(STATIC_LIB) -o "$@" $(LDFLAGS)
endif
	@echo Done! Benchmark primitive bridge: $@

$(EXEC): $(MAIN_OBJS) $(STATIC_LIB) $(STATIC_LIBS_GCC) Makefile
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(MAIN_OBJS) -o $(EXEC) $(STATIC_LIB) $(STATIC_LIBS_GCC) $(LDFLAGS) $(CLI_LDFLAGS)
	@echo Done! Executable: $(EXEC)

clean:
	@echo "Cleaning core build outputs: $(BUILD_DIR)"
	@rm -rf $(BUILD_DIR)
	@echo "Cleaning test cases: $(TEST_CASE_DIR)"
	@rm -rf $(TEST_CASE_DIR)
	@echo "Done! Core build outputs cleared."

$(BUILD_DIR)/crypto-params-header.o: tests/cpp/header_checks/crypto_params.c $(PROJECT_HEADERS)
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(filter-out -std=c++% -std=gnu++%,$(CXXFLAGS)) -x c -c "$<" -o "$@"

$(PARAMS_TEST): $(PARAMS_TEST_SRC) $(PROJECT_HEADERS) $(STATIC_LIB) $(BUILD_DIR)/crypto-params-header.o
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(PARAMS_TEST_SRC) $(STATIC_LIB) -o "$@" $(LDFLAGS)

$(COVERCRYPT_ENV_TEST): tests/cpp/covercrypt_environment_test.cpp $(PROJECT_HEADERS) $(STATIC_LIB)
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) "$<" $(STATIC_LIB) -o "$@" $(LDFLAGS)

$(PFX_INTEROP_TEST): $(PFX_INTEROP_SRCS) $(PROJECT_HEADERS) $(STATIC_LIBS_GCC) Makefile
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(PFX_INTEROP_SRCS) $(STATIC_LIBS_GCC) $(LDFLAGS) -o "$@"

$(SIGNATURE_LEGACY_TEST): $(SIGNATURE_LEGACY_SRC) $(PROJECT_HEADERS) $(STATIC_LIB)
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(SIGNATURE_LEGACY_SRC) $(STATIC_LIB) -o "$@" $(LDFLAGS)

test:
	@$(VERSION_PYTHON) scripts/check-build-artifacts.py "$(EXEC)" "$(COVERCRYPT_TEST)" "$(PARAMS_TEST)" "$(SHARED_LIB)"
	@python3 tests/run_native_tests.py "$(EXEC)" "$(COVERCRYPT_TEST)" "$(PARAMS_TEST)"

-include $(DEPFILES)

endif

.PHONY: wasm wasm-deps wasm-test clean-wasm wasm-pdf-deps
ifeq ($(PLATFORM),windows)
wasm wasm-deps wasm-test clean-wasm wasm-pdf-deps: SHELL := /bin/bash
wasm wasm-deps wasm-test clean-wasm wasm-pdf-deps: .SHELLFLAGS := -c
endif
wasm:
	$(MAKE) -f Makefile.wasm all
wasm-deps:
	$(MAKE) -f Makefile.wasm deps
wasm-pdf-deps:
	$(MAKE) -f Makefile.wasm pdf-deps
wasm-test:
	$(MAKE) -f Makefile.wasm test
clean-wasm:
	$(MAKE) -f Makefile.wasm clean
