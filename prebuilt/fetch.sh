#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The two files beside this one are Droidmony's own, out of its release 0.2.0, which is built from the
# source in droidmony/: msh, the runtime, and msh.bin, what is laid over a HarmonyOS (drivers,
# Turnip, PanVK, OpenGL ES, the security chip as software). No firmware of Huawei's is in them.
# They belong together: msh.bin has the address at which the runtime is entered.
set -e
cd "$(dirname "$0")"
sum=677ff3cda274d7450d34e5cb1d8da7ee2bf8045ed8021f699888548af74fbdb3
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
curl -fL -o "$t/a.apk" https://github.com/NarYuki/Droidmony/releases/download/v0.2.0/droidmony-0.2.0.apk
[ "$(shasum -a 256 "$t/a.apk" | cut -d' ' -f1)" = $sum ] || { echo "not the file it should be" >&2; exit 1; }
unzip -oqj "$t/a.apk" lib/arm64-v8a/libmsh.so assets/msh.bin -d "$t"
mv "$t/libmsh.so" msh && chmod 755 msh
mv "$t/msh.bin" msh.bin
