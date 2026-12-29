#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs hosnext-boot on a computer, with stand-ins for what it starts, and checks what it starts,
# what it leaves in the container and what it reports.
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
failed=0
fail() { echo "FAIL: $*"; failed=1; }
stub() { cat >"$1"; chmod 755 "$1"; }

D=$t/data E=$t/sys
mkdir -p "$t/bin" "$E/bin/hosnext" "$D"
stub "$t/bin/getprop" <<'X'
#!/bin/sh
case $1 in
persist.hosnext.system) echo "$SYSTEM" ;;
hosnext.display) [ -n "$NO_DISPLAY" ] || echo 0807060504030201 ;;
esac
X
stub "$t/bin/setprop" <<X
#!/bin/sh
echo "\$*" >>"$t/props"
X
stub "$E/bin/hosnext-setup" <<X
#!/bin/sh
echo "\$*" >>"$t/setup"
exit \${SETUP_STATUS:-0}
X
stub "$E/bin/hosnext-guest" <<X
#!/bin/sh
echo "\$*" >>"$t/guest"
exit \${GUEST_STATUS:-0}
X
# msh records how it was started. "-d ROOT", the helper, writes the magic (bytes 01..08) to the
# arena and stays; $t/die: it ends at once, before any magic. "1ROOT PROGRAM...", HarmonyOS, ends
# with the status in $t/status (43 by default). Read from files, as its environment is clean.
stub "$E/bin/hosnext/msh" <<X
#!/bin/sh
echo "\$*" >>"$t/msh"
printf 'PATH=%s LEAK=%s\n' "\$PATH" "\${LEAK-unset}" >>"$t/msh.env"
if [ "\$1" = -d ]; then
    [ ! -e "$t/die" ] || exit 5
    dir=\${2%/root}
    printf '\001\002\003\004\005\006\007\010' >"\$dir/run/arena"
    echo \$\$ >"$t/helper"
    exec sleep 30
fi
root=\${1#1}
[ ! -e "\$root/dev/unix/old" ] || touch "$t/stale"
exit \$(cat "$t/status" 2>/dev/null || echo 43)
X

# One boot. The container is installed, unless the test removes it. Environment: SYSTEM (the
# persist property), and the per-test variables.
boot() {
    rm -f "$t/props" "$t/msh" "$t/msh.env" "$t/setup" "$t/guest" "$t/stale"
    PATH=$t/bin:$PATH HOSNEXT_DATA=$D HOSNEXT_SYSTEM=$E SYSTEM=$SYSTEM HOSNEXT_DISPLAY_WAIT=3 \
        sh "$here/hosnext-boot.sh"
}
reset() {
    rm -rf "$D/phone" "$D/tmp"
    mkdir -p "$D/phone/run" "$D/phone/root/dev/msh" "$D/tmp"
    touch "$D/phone/installed"
    rm -f "$t/die" "$t/status"
    unset SYSTEM SETUP_STATUS GUEST_STATUS LEAK NO_DISPLAY
    SYSTEM=
    export LEAK=leaked
}
C=$D/phone

# Normal start: arguments, a clean environment, the magic, and the status 43 passed through.
reset
echo old1 >"$C/run/d.log"
echo old0 >"$C/run/d.log.1"
echo kernel >"$C/run/kmsg"
echo stale >"$C/run/arena"
mkdir -p "$C/root/dev/unix"
touch "$C/root/dev/unix/old"
boot
[ "$(cat "$t/setup")" = "upgrade phone" ] || fail "setup: $(cat "$t/setup")"
[ "$(cat "$t/guest")" = "prepare phone" ] || fail "guest: $(cat "$t/guest")"
[ "$(cat "$t/msh")" = "-d $C/root
1$C/root /system/bin/init /bin/init --second-stage 0" ] || fail "msh arguments: $(cat "$t/msh")"
[ "$(sort -u "$t/msh.env")" = "PATH=/system/bin:/bin LEAK=unset" ] || fail "environment: $(cat "$t/msh.env")"
grep -q "magic 0807060504030201" "$D/tmp/boot.log" || fail "the magic: $(cat "$D/tmp/boot.log")"
grep -q '^hosnext.ended 43:' "$t/props" || fail "status 43: $(cat "$t/props")"
[ ! -e "$t/stale" ] || fail "the last run's sockets are still there"
! kill -0 "$(cat "$t/helper")" 2>/dev/null || fail "the helper is still running"
[ "$(cat "$C/run/d.log.1")" = old1 ] || fail "d.log is not kept as .1"
[ "$(cat "$C/run/d.log.2")" = old0 ] || fail "d.log.1 is not kept as .2"
[ -e "$C/run/kmsg.1" ] && [ ! -e "$C/run/kmsg" ] || fail "kmsg is not rotated"
[ "$(od -An -tx1 -N1 "$C/run/arena" | tr -d ' ')" = 01 ] || fail "the arena is not the new run's"

# Status 42 passes through.
reset
echo 42 >"$t/status"
boot
grep -q '^hosnext.ended 42:' "$t/props" || fail "status 42: $(cat "$t/props")"

# The other kind: pc has its own container.
reset
SYSTEM=pc
mkdir -p "$D/pc/run" "$D/pc/root/dev/msh"
touch "$D/pc/installed"
boot
[ "$(cat "$t/setup")" = "upgrade pc" ] || fail "pc setup: $(cat "$t/setup")"
[ "$(head -1 "$t/msh")" = "-d $D/pc/root" ] || fail "pc msh arguments: $(cat "$t/msh")"
SYSTEM=

# A helper that dies before its magic: status 1, and the log says so.
reset
touch "$t/die"
boot
grep -q '^hosnext.ended 1:' "$t/props" || fail "dying helper: $(cat "$t/props")"
grep -q "msh ended before its magic" "$D/tmp/boot.log" || fail "dying helper is not logged"

# Setup or guest preparation fails: status 1, and nothing is started.
reset
SETUP_STATUS=3 boot
grep -q '^hosnext.ended 1:' "$t/props" || fail "setup failure: $(cat "$t/props")"
[ ! -e "$t/msh" ] || fail "msh started after a failed setup"
grep -q "hosnext-setup upgrade phone failed" "$D/tmp/boot.log" || fail "setup failure not logged"
reset
GUEST_STATUS=3 boot
grep -q '^hosnext.ended 1:' "$t/props" || fail "guest failure: $(cat "$t/props")"
[ ! -e "$t/msh" ] || fail "msh started after a failed guest prepare"
grep -q "hosnext-guest prepare phone failed" "$D/tmp/boot.log" || fail "guest failure not logged"

# A display that does not answer is logged, and HarmonyOS is started all the same.
reset
NO_DISPLAY=1
export NO_DISPLAY
boot
grep -q '^hosnext.ended 43:' "$t/props" || fail "no display: $(cat "$t/props")"
grep -q "hosnext-display does not answer" "$D/tmp/boot.log" || fail "no display is not logged"

# A note in misc, 64 KB as on the device. leave TEXT
leave() { { printf '%s' "$1"; head -c 65536 /dev/zero; } | head -c 65536 >"$C/root/dev/msh/misc"; }
cleared() {
    [ "$(head -c 2048 "$C/root/dev/msh/misc" | tr -d '\000' | wc -c | tr -d ' ')" = 0 ] &&
        [ "$(wc -c <"$C/root/dev/msh/misc" | tr -d ' ')" = 65536 ]
}

# Recovery asked for: shown, the note taken away, status 44, nothing started.
reset
leave boot_updater
boot
grep -q '^hosnext.ended 44:' "$t/props" || fail "recovery status: $(cat "$t/props")"
grep -qx "hosnext.recovery.show 1" "$t/props" || fail "recovery.show is not set"
[ ! -e "$t/msh" ] || fail "msh started when recovery was asked for"
cleared || fail "the note is still there"

# A factory reset asked for: done, and HarmonyOS starts.
reset
leave "boot_updater
updater
--user_wipe_data"
boot
[ "$(cat "$t/setup")" = "reset phone
upgrade phone" ] || fail "factory reset: $(cat "$t/setup")"
grep -q '^hosnext.ended 43:' "$t/props" || fail "after a reset: $(cat "$t/props")"
cleared || fail "the note of a reset is still there"

# Nothing there, or something else: a normal start.
for text in "" "bootloader"; do
    reset
    leave "$text"
    boot
    grep -q '^hosnext.ended 43:' "$t/props" || fail "misc '$text': $(cat "$t/props")"
done

[ $failed = 0 ] && echo ok
exit $failed
