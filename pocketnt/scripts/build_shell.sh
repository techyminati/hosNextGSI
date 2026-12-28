#!/usr/bin/env bash
# Builds pntshell.exe, the desktop's host and taskbar, with zig (which has the Windows headers and
# import libraries). It goes into Windows/System32 of the root filesystem.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v zig >/dev/null || { echo "zig is not installed" >&2; exit 1; }
mkdir -p build/guest
zig c++ -std=c++20 -target aarch64-windows-gnu -O2 -s -fno-exceptions -fno-rtti -municode -Wl,--subsystem,windows \
    -DUNICODE -D_UNICODE \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type -Wno-pragma-pack \
    -o build/guest/pntshell.exe shell/*.cpp -luser32 -lgdi32 -lshell32 -lole32 -luuid -ladvapi32 -lwindowscodecs -lversion -lcomctl32 -lshlwapi -lsecur32 -lnetapi32
rm -f build/guest/pntshell.pdb
echo "[shell] build/guest/pntshell.exe"
