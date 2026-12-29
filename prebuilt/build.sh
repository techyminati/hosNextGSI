#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the binaries beside this script from pocketnt/, which Soong does not build: PocketNT's
# kernel and helpers with the Android NDK (28.2 was used), CMake and Ninja, and its Windows
# programs with Zig 0.17.0. ANDROID_NDK_HOME says which NDK.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=$here/../pocketnt
NDK=${ANDROID_NDK_HOME:-$(ls -d "$HOME"/Library/Android/sdk/ndk/* "$HOME"/Android/Sdk/ndk/* 2>/dev/null | sort -V | tail -1)}
export ANDROID_NDK_HOME="$NDK"
"$src/scripts/build_kernel.sh"
"$src/scripts/build_shell.sh"
"$src/scripts/build_driver.sh"
strip=$(ls "$NDK"/toolchains/llvm/prebuilt/*/bin/llvm-strip)
for f in pocketnt pntgpu pntvk pntsound pntsetup; do
    "$strip" -o "$here/$f" "$src/build/android/$f"
done
for f in pntshell.exe pntd3d.dll pntd3d64.dll pntd3d32.dll pntaudio.dll pntaudio64.dll pntaudio32.dll \
    pntsxs.dll pntsxs64.dll pntsxs32.dll; do
    cp "$src/build/guest/$f" "$here/guest/$f"
done
