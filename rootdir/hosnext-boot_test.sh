#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs hosnext-boot on a computer, with stand-ins for what it starts, and checks what it gives
# PocketNT and what it does to its data.
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
failed=0
fail() { echo "FAIL: $*"; failed=1; }
stub() { cat >"$1"; chmod 755 "$1"; }

mkdir -p "$t/bin" "$t/sys/bin/hosnext/mobile" "$t/sys/etc/hosnext/guest" "$t/data"
for f in pntshell.exe pntd3d.dll pntd3d64.dll pntd3d32.dll pntaudio.dll pntaudio64.dll pntaudio32.dll pntsxs.dll pntsxs64.dll \
    pntsxs32.dll; do
    echo "new $f" >"$t/sys/etc/hosnext/guest/$f"
done
stub "$t/bin/getprop" <<X
#!/bin/sh
case \$1 in persist.hosnext.gpu) echo "\$GPU" ;; persist.hosnext.system) echo "\$SYSTEM" ;; esac
X
stub "$t/bin/setprop" <<X
#!/bin/sh
echo "\$*" >>"$t/props"
X
stub "$t/sys/bin/hosnext-display" <<X
#!/bin/sh
case \$1 in --print-size) echo 1080x2340 ;; --print-dpi) echo 170 ;; esac
X
stub "$t/sys/bin/hosnext/pocketnt" <<X
#!/bin/sh
printf '%s|' "\$@" >"$t/args"
env >"$t/env"
exit 7
X
sed 's/exit 7/exit 9/; s/args/margs/; s/env"/menv"/' "$t/sys/bin/hosnext/pocketnt" >"$t/sys/bin/hosnext/mobile/pocketnt"
chmod 755 "$t/sys/bin/hosnext/mobile/pocketnt"
stub "$t/sys/bin/hosnext/mobile/w10m-pack" <<X
#!/bin/sh
echo "\$*" >>"$t/packs"
[ ! -e "$t/bad" ] || exit 1
mkdir -p "\$3/c/Windows/System32/config" && echo id >"\$3/.w10m-image"
case "\$*" in *--repair*) rm -f "\$3/c/Windows/System32/config/POCKETNT.JOURNAL" ;; esac
X
echo 'MemTotal:        7800000 kB' >"$t/meminfo"
windows() { mkdir -p "$1/Windows/System32" "$1/Windows/SysWOW64" && echo x >"$1/Windows/System32/ntdll.dll"; }
boot() { rm -f "$t/props"; PATH=$t/bin:$PATH HOSNEXT_DATA=$t/data HOSNEXT_SYSTEM=$t/sys \
    HOSNEXT_MEMINFO=$t/meminfo SYSTEM=$SYSTEM GPU=$GPU sh "$here/hosnext-boot.sh"; }
R=$t/data/rootfs

windows "$R"
echo old >"$R/Windows/System32/pntshell.exe"
boot
[ "$(cat "$t/args")" = "--root|$R|--log|$t/data/tmp/pocketnt.log|-v|--no-console|--session|hosnext.session|" ] ||
    fail "arguments: $(cat "$t/args")"
grep -qx POCKETNT_SCREEN_SIZE=1080x2340 "$t/env" || fail "the screen's size"
grep -qx POCKETNT_DPI=170 "$t/env" || fail "the DPI"
grep -q ^POCKETNT_GPU= "$t/env" && fail "the GPU is off"
grep -q '^hosnext.ended 7:' "$t/props" || fail "the status: $(cat "$t/props")"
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

# Windows 10 Mobile: unpacked if it is not, and on its own kernel. Windows 11 stays as it is.
SYSTEM=mobile
M=$t/data/mobile C=$t/data/mobile/c/Windows/System32/config
rm -f "$t/args" "$t/data/pocketnt.args" "$t/data/environment"
echo pack >"$t/data/mobile.w10p"
boot
[ "$(cat "$t/packs")" = "unpack $t/data/mobile.w10p $M --update" ] || fail "unpacking: $(cat "$t/packs")"
[ "$(cat "$t/margs")" = "--root|$M/c|--log|$t/data/tmp/pocketnt.log|-v|--no-console|--session|hosnext.session|--boot|" ] ||
    fail "arguments: $(cat "$t/margs")"
for v in SCREEN_SIZE=1440x2560 GPU=0 PROCESSES=0 SUSPENDED=8; do
    grep -qx POCKETNT_$v "$t/menv" || fail "POCKETNT_$v"
done
grep -q '^hosnext.ended 9:' "$t/props" || fail "the status: $(cat "$t/props")"
[ ! -e "$t/args" ] || fail "PocketNT ran, too"
[ -e "$t/data/mobile.w10p" ] || fail "the pack went before the first start was over"

# The first start was cut off: the drive is put back, once.
echo x >"$C/POCKETNT.JOURNAL"
boot
[ "$(tail -1 "$t/packs")" = "unpack $t/data/mobile.w10p $M --update --repair" ] || fail "no repair"
# It is over: the pack goes, and is not asked for again.
touch "$C/POCKETNT.JOURNAL" "$C/POCKETNT.SETUP"
boot
[ ! -e "$t/data/mobile.w10p" ] || fail "the pack stays"
n=$(wc -l <"$t/packs")
boot
[ "$(wc -l <"$t/packs")" = "$n" ] || fail "unpacked without a pack"
# A pack that is damaged, and a phone with less memory: what is installed starts.
echo 'MemTotal:        3900000 kB' >"$t/meminfo"
touch "$t/bad" "$t/data/mobile.w10p"
rm "$t/margs"
boot
[ -e "$t/margs" ] || fail "a damaged pack stops the installed Windows"
grep -qx POCKETNT_SUSPENDED=3 "$t/menv" || fail "less memory"
# With nothing installed it ends, and says so.
rm -rf "$M" "$t/margs"
boot
[ ! -e "$t/margs" ] && grep -q '^hosnext.ended 1:' "$t/props" || fail "started without Windows"

[ $failed = 0 ] && echo ok
exit $failed
