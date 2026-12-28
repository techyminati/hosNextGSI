#!/usr/bin/env bash
# Builds the pocketnt kernel for Android arm64 with the NDK (from macOS or Linux).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NDK="${ANDROID_NDK_HOME:-}"
if [[ -z "$NDK" ]]; then
  NDK="$(ls -d "$HOME"/Library/Android/sdk/ndk/* "$HOME"/Android/Sdk/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
fi
[[ -d "$NDK" ]] || { echo "Set ANDROID_NDK_HOME" >&2; exit 1; }
OUT="$ROOT/build/android"
cmake -S "$ROOT/kernel" -B "$OUT" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-29 \
  -DCMAKE_BUILD_TYPE="${BUILD_TYPE:-Release}" >/dev/null
cmake --build "$OUT"
echo "[kernel] $OUT/pocketnt, $OUT/pntgpu, $OUT/pntsound, $OUT/pntsetup"
