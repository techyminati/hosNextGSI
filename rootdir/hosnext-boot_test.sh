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
case $1 in persist.hosnext.system) echo "$SYSTEM" ;; esac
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
# msh -d ROOT: records how it was started, writes the magic (bytes 01..08) to the arena, sleeps and
# ends with the status in $t/status (43 by default). $t/die: ends at once, before any magic. Read
# from files, as boot runs it with a clean environment.
stub "$E/bin/hosnext/msh" <<X
#!/bin/sh
echo "\$*" >>"$t/msh"
printf 'PATH=%s LEAK=%s\n' "\$PATH" "\${LEAK-unset}" >>"$t/msh.env"
[ ! -e "$t/die" ] || exit 5
dir=\${2%/root}
printf '\001\002\003\004\005\006\007\010' >"\$dir/run/arena"
sleep 1
exit \$(cat "$t/status" 2>/dev/null || echo 43)
X

# One boot. The container is installed, unless the test removes it. Environment: SYSTEM (the
# persist property), and the per-test variables.
boot() {
    rm -f "$t/props" "$t/msh" "$t/msh.env" "$t/setup" "$t/guest"
    PATH=$t/bin:$PATH HOSNEXT_DATA=$D HOSNEXT_SYSTEM=$E SYSTEM=$SYSTEM \
        sh "$here/hosnext-boot.sh"
}
reset() {
    rm -rf "$D/phone" "$D/tmp"
    mkdir -p "$D/phone/run" "$D/phone/root/dev/msh" "$D/tmp"
    touch "$D/phone/installed"
    rm -f "$t/die" "$t/status"
    unset SYSTEM SETUP_STATUS GUEST_STATUS LEAK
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
boot
[ "$(cat "$t/setup")" = "upgrade phone" ] || fail "setup: $(cat "$t/setup")"
[ "$(cat "$t/guest")" = "prepare phone" ] || fail "guest: $(cat "$t/guest")"
[ "$(cat "$t/msh")" = "-d $C/root" ] || fail "msh arguments: $(cat "$t/msh")"
grep -qx "PATH=/system/bin:/bin LEAK=unset" "$t/msh.env" || fail "environment: $(cat "$t/msh.env")"
grep -q "magic 0807060504030201" "$D/tmp/boot.log" || fail "the magic: $(cat "$D/tmp/boot.log")"
grep -q '^hosnext.ended 43:' "$t/props" || fail "status 43: $(cat "$t/props")"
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
[ "$(cat "$t/msh")" = "-d $D/pc/root" ] || fail "pc msh arguments: $(cat "$t/msh")"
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

# Recovery requested through misc: shown, cleared to 2048 bytes, status 44, nothing started.
reset
head -c 4096 /dev/zero | tr '\0' 'A' >"$C/root/dev/msh/misc"
boot
grep -q '^hosnext.ended 44:' "$t/props" || fail "recovery status: $(cat "$t/props")"
grep -qx "hosnext.recovery.show 1" "$t/props" || fail "recovery.show is not set"
[ ! -e "$t/msh" ] || fail "msh started when recovery was asked for"
m=$C/root/dev/msh/misc
[ "$(head -c 2048 $m | tr -d '\000' | wc -c | tr -d ' ')" = 0 ] || fail "the first 2048 bytes are not cleared"
[ "$(tail -c 2048 $m | tr -d A | wc -c | tr -d ' ')" = 0 ] || fail "the rest of misc is changed"
[ "$(wc -c <$m | tr -d ' ')" = 4096 ] || fail "misc changed its size"

# A misc that is empty or starts with a zero byte: no recovery, a normal start.
reset
: >"$C/root/dev/msh/misc"
boot
grep -q '^hosnext.ended 43:' "$t/props" || fail "empty misc: $(cat "$t/props")"
reset
printf '\000AAAA' >"$C/root/dev/msh/misc"
boot
grep -q '^hosnext.ended 43:' "$t/props" || fail "zero first byte: $(cat "$t/props")"

[ $failed = 0 ] && echo ok
exit $failed
