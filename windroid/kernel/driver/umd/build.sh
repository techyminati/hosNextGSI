#!/usr/bin/env bash
# build.sh OUT.dll: pntd3d.dll, our Direct3D 11 driver for Windows programs. With zig's headers for Windows and LLVM's
# linker; the import libraries are made from the DLLs of the image (ROOT).
# The same sources give the same file: /Brepro puts a checksum where the time would be.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; W="${W:-$(cd "$HERE/../../.." && pwd)}"; ROOT="${ROOT:-$W/work/rootfs/core/c}"
LLVM="${LLVM:-/opt/homebrew/opt/llvm@22/bin}" LLD="${LLD:-/opt/homebrew/opt/lld@22/bin}"
O="$(mktemp -d)"; trap 'rm -rf "$O"' EXIT
libs=(); objects=()
for d in kernelbase ntdll; do
    python3 -I "$W/kernel/tools/pe.py" "$ROOT/Windows/System32/$d.dll" > "$O/$d.def"
    "$LLVM/llvm-dlltool" -m arm64 -d "$O/$d.def" -l "$O/$d.lib"; libs+=("$O/$d.lib")
done
for f in client main runtime; do
    zig c++ -target aarch64-windows-gnu -O2 -fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-stack-protector -Wall -Wno-unknown-pragmas -c -o "$O/$f.obj" "$HERE/$f.cpp"
    objects+=("$O/$f.obj")
done
"$LLD/lld-link" /nologo /machine:arm64 /dll /entry:DllMain /nodefaultlib /opt:ref /Brepro "/out:$1" "${objects[@]}" "${libs[@]}"
rm -f "${1%.dll}.lib"
