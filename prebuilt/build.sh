#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the binaries beside this script, which Soong does not build. From pocketnt/: PocketNT's
# kernel and helpers with the Android NDK (28.2 was used), CMake and Ninja, and its Windows
# programs with Zig 0.17.0. From windroid/, into mobile/: WinDroid's kernel, the same way, and its
# unpacker with Rust (rustup target add aarch64-linux-android). ANDROID_NDK_HOME says which NDK.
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

mobile=$here/../windroid
OUT="$mobile/build/kernel" "$mobile/kernel/scripts/build.sh"
bin=$(dirname "$strip")
CC_aarch64_linux_android="$bin/aarch64-linux-android31-clang" \
AR_aarch64_linux_android="$bin/llvm-ar" \
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android31-clang" \
CARGO_TARGET_DIR="$mobile/build/cargo" \
    cargo build --locked --release --target aarch64-linux-android \
    --manifest-path "$mobile/crates/w10m-pack/Cargo.toml"
mkdir -p "$here/mobile"
for f in pocketnt pntgpu; do
    "$strip" -o "$here/mobile/$f" "$mobile/build/kernel/$f"
done
"$strip" -o "$here/mobile/w10m-pack" "$mobile/build/cargo/aarch64-linux-android/release/w10m-pack"
