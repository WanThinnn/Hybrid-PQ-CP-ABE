#!/bin/sh
# Source this file from the repository root:
#   . ./scripts/configure-env.sh [--wasm] [--install]
# Executing ./configure cannot modify the calling terminal's PATH.

if [ ! -f ./configure ] || [ ! -f ./Makefile ]; then
    echo "Run '. ./scripts/configure-env.sh' from the repository root." >&2
    return 1
fi

_hcpabe_previous_path=$PATH
_hcpabe_root=$PWD
PATH="$_hcpabe_root/build/tools/go/bin:/usr/local/go/bin:$HOME/go/bin:$HOME/.cargo/bin:/opt/homebrew/opt/make/libexec/gnubin:/usr/local/opt/make/libexec/gnubin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export PATH

_hcpabe_wasm=0
for _hcpabe_arg in "$@"; do
    if [ "$_hcpabe_arg" = "--wasm" ]; then _hcpabe_wasm=1; fi
done

if [ "$_hcpabe_wasm" = 1 ]; then
    # Use an explicitly configured emsdk first; fall back to project/local SDK.
    for _hcpabe_sdk in "${EMSDK:-}" "$_hcpabe_root/build/tools/emsdk" "$HOME/emsdk"; do
        if [ -n "$_hcpabe_sdk" ] && [ -f "$_hcpabe_sdk/emsdk_env.sh" ]; then
            . "$_hcpabe_sdk/emsdk_env.sh" >/dev/null
            break
        fi
    done
fi

if ./configure "$@"; then
    # An install run may have created or refreshed project-specific activation.
    if [ "$_hcpabe_wasm" = 1 ] && [ -f ./build/tools/activate-wasm.sh ]; then
        . ./build/tools/activate-wasm.sh
    elif [ -f ./build/tools/activate.sh ]; then
        . ./build/tools/activate.sh
    fi
    echo "[OK] Toolchain activated in this terminal (no global PATH changes)."
else
    PATH=$_hcpabe_previous_path
    export PATH
    echo "Toolchain validation failed; PATH restored." >&2
    unset _hcpabe_previous_path _hcpabe_root _hcpabe_wasm _hcpabe_arg _hcpabe_sdk
    return 1
fi

unset _hcpabe_previous_path _hcpabe_root _hcpabe_wasm _hcpabe_arg _hcpabe_sdk
