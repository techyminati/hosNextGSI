#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs wingsi-boot on a computer, with stand-ins for what it starts, and checks what it gives
# PocketNT and what it does to its data.
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
failed=0
fail() { echo "FAIL: $*"; failed=1; }
stub() { cat >"$1"; chmod 755 "$1"; }

mkdir -p "$t/bin" "$t/sys/bin/wingsi" "$t/sys/etc/wingsi/guest" "$t/data"
for f in pntshell.exe pntd3d.dll pntd3d64.dll pntd3d32.dll pntaudio.dll pntaudio64.dll pntaudio32.dll pntsxs.dll pntsxs64.dll \
    pntsxs32.dll; do
    echo "new $f" >"$t/sys/etc/wingsi/guest/$f"
done
stub "$t/bin/getprop" <<X
#!/bin/sh
[ \$1 != persist.wingsi.gpu ] || echo "\$GPU"
X
stub "$t/bin/setprop" <<X
#!/bin/sh
echo "\$*" >>"$t/props"
X
stub "$t/sys/bin/wingsi-display" <<X
#!/bin/sh
case \$1 in --print-size) echo 1080x2340 ;; --print-dpi) echo 170 ;; esac
X
stub "$t/sys/bin/wingsi/pocketnt" <<X
#!/bin/sh
printf '%s|' "\$@" >"$t/args"
env >"$t/env"
exit 7
X
windows() { mkdir -p "$1/Windows/System32" "$1/Windows/SysWOW64" && echo x >"$1/Windows/System32/ntdll.dll"; }
boot() { rm -f "$t/props"; PATH=$t/bin:$PATH WINGSI_DATA=$t/data WINGSI_SYSTEM=$t/sys sh "$here/wingsi-boot.sh"; }
R=$t/data/rootfs

windows "$R"
echo old >"$R/Windows/System32/pntshell.exe"
boot
[ "$(cat "$t/args")" = "--root|$R|--log|$t/data/tmp/pocketnt.log|-v|--no-console|--session|wingsi.session|" ] ||
    fail "arguments: $(cat "$t/args")"
grep -qx POCKETNT_SCREEN_SIZE=1080x2340 "$t/env" || fail "the screen's size"
grep -qx POCKETNT_DPI=170 "$t/env" || fail "the DPI"
grep -q ^POCKETNT_GPU= "$t/env" && fail "the GPU is off"
grep -q '^wingsi.ended 7:' "$t/props" || fail "the status: $(cat "$t/props")"
[ "$(cat "$R/Windows/System32/pntshell.exe")" = "new pntshell.exe" ] || fail "the shell is not updated"
[ "$(cat "$R/Windows/SysWOW64/pntd3d.dll")" = "new pntd3d32.dll" ] || fail "the 32-bit driver"
[ "$(cat "$R/Windows/SysWOW64/pntsxs.dll")" = "new pntsxs32.dll" ] || fail "the 32-bit assemblies"

# Options, variables and no GPU; the last log is kept.
printf -- '--iso\n/a b.iso' >"$t/data/pocketnt.args"
printf '# no\nPOCKETNT_STACK=x y\n' >"$t/data/environment"
GPU=0 boot
grep -qF '|--iso|/a b.iso|' "$t/args" || fail "more arguments: $(cat "$t/args")"
grep -qx 'POCKETNT_STACK=x y' "$t/env" || fail "more variables"
grep -qx POCKETNT_GPU=0 "$t/env" || fail "the GPU is not off"
grep -q 'updated System32/pntshell.exe' "$t/data/tmp/pocketnt.log.1" || fail "the last log"

# An installation that was cut short: the old Windows comes back.
mv "$R" "$t/data/rootfs.old"
boot
[ -e "$R/Windows/System32/ntdll.dll" ] || fail "the old Windows is not back"

[ $failed = 0 ] && echo ok
exit $failed
