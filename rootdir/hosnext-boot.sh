#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# hosnext-boot: runs the HarmonyOS session, as init.hosnext.rc starts it (service hosnext-kernel,
# user 2900). msh is Droidmony's runtime: it runs HarmonyOS' own init in the container at C/root,
# and hosnext-display shows what HarmonyOS draws.
D=${HOSNEXT_DATA:-/data/hosnext}
E=${HOSNEXT_SYSTEM:-/system_ext}
KIND=$(getprop persist.hosnext.system)
KIND=${KIND:-phone}
C=$D/$KIND
LOG=$D/tmp
mkdir -p $LOG

note() { echo "[hosnext-boot] $*" >>$LOG/boot.log; }

# hosnext-setup installs HarmonyOS, from Recovery. Nothing to run until then.
while [ ! -e $C/installed ]; do sleep 5; done
mkdir -p $C/run

# The logs of the three runs before are kept: FILE.1 is the last one's.
for f in d.log init.log rt.log kmsg; do
    for i in 2 1; do [ ! -e $C/run/$f.$i ] || mv -f $C/run/$f.$i $C/run/$f.$((i + 1)); done
    [ ! -e $C/run/$f ] || mv -f $C/run/$f $C/run/$f.1
done

# The first 8 bytes of the arena are the magic: a u64 in little endian, so its hex digits are read
# from the last byte to the first. Zero until msh has set the arena up.
magic_ready() {
    magic=
    for b in $(od -An -v -tx1 -N8 $C/run/arena 2>/dev/null); do magic=$b$magic; done
    [ ${#magic} = 16 ] && [ "$magic" != 0000000000000000 ]
}

# Runs one session; sets $pid to msh when it is started. Returns its status.
session() {
    $E/bin/hosnext-setup upgrade $KIND >>$LOG/boot.log 2>&1 ||
        { note "hosnext-setup upgrade $KIND failed"; return 1; }
    $E/bin/hosnext-guest prepare $KIND >>$LOG/boot.log 2>&1 ||
        { note "hosnext-guest prepare $KIND failed"; return 1; }

    # HarmonyOS asks for Recovery by writing a command to its misc: the command is cleared, so
    # that it is not asked for again, and the session is not started.
    misc=$C/root/dev/msh/misc
    if [ -s $misc ] && [ "$(od -An -v -tx1 -N1 $misc | tr -d ' ')" != 00 ]; then
        setprop hosnext.recovery.show 1
        dd if=/dev/zero of=$misc bs=2048 count=1 conv=notrunc 2>/dev/null
        note "recovery asked for by $misc"
        return 44
    fi

    # A clean environment: nothing of the boot's is for HarmonyOS.
    rm -f $C/run/arena
    env -i PATH=/system/bin:/bin $E/bin/hosnext/msh -d $C/root >>$C/run/d.log 2>&1 &
    pid=$!
    until magic_ready; do
        if ! kill -0 $pid 2>/dev/null; then
            note "msh ended before its magic: see $C/run/d.log"
            wait $pid
            return 1
        fi
        sleep 1
    done
    note "magic $magic"
    # Its status is the session's: 43 HarmonyOS switched off, 42 restart wanted.
    wait $pid
}

session
status=$?

# It ended by itself (a stop kills this shell with it). Ends what it left in the service's
# cgroup, which init does not do for a oneshot, and has init decide (hosnext-watch).
if [ -n "$pid" ] && kill -0 $pid 2>/dev/null; then kill -9 $pid; fi
cg=$(sed -n 's/^0:://p' /proc/$$/cgroup 2>/dev/null)
case $cg in
*/pid_*) for p in $(cat /sys/fs/cgroup$cg/cgroup.procs); do
        [ $p = $$ ] || kill -9 $p 2>/dev/null
    done ;;
esac
setprop hosnext.ended "$status:$$"
