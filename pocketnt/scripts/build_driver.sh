#!/usr/bin/env bash
# Builds pntd3d.dll, the Direct3D driver Windows loads for the phone's GPU, with zig (which has the
# Windows headers and import libraries). It goes into Windows/System32 of the root filesystem.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v zig >/dev/null || { echo "zig is not installed" >&2; exit 1; }
mkdir -p build/guest
# Each is made for three processors: x64 programs load the ones with 64 in their names, and those with 32 go into
# Windows/SysWOW64 without it.
build() {
cpu=$1 to=$2
zig c++ -target $cpu-windows-gnu -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type -Wno-pragma-pack \
    -o build/guest/pntd3d$to.dll driver/umd/*.cpp driver/umd/pntd3d.def -luser32 -lntdll
rm -f build/guest/pntd3d$to.lib build/guest/pntd3d$to.pdb
echo "[driver] build/guest/pntd3d$to.dll"
# pntaudio.dll, the audio library programs find where Windows' own would need a sound card's driver.
zig c++ -target $cpu-windows-gnu -std=c++20 -O2 -s -fno-exceptions -fno-rtti -fms-extensions -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers \
    -o build/guest/pntaudio$to.dll driver/audio/*.cpp driver/audio/pntaudio.def -lole32 -luser32
rm -f build/guest/pntaudio$to.lib build/guest/pntaudio$to.pdb
echo "[driver] build/guest/pntaudio$to.dll"
# pntvk.dll, the Vulkan ICD forwarding Phase 1 discovery to Android's pntvk daemon.
zig c++ -target $cpu-windows-gnu -std=c++20 -O2 -s -fno-exceptions -fno-rtti -shared \
    -Wall -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type \
    -o build/guest/pntvk$to.dll driver/vulkan/icd_dll.cpp driver/vulkan/icd_client.cpp driver/vulkan/pntvk.def -lgdi32 -lkernel32
rm -f build/guest/pntvk$to.lib build/guest/pntvk$to.pdb
echo "[driver] build/guest/pntvk$to.dll"
}
build aarch64 "" & a=$!
build x86_64 64 & b=$!
build x86 32 & c=$!
wait $a && wait $b && wait $c
