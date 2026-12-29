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

# HarmonyOS asks for Recovery, or for a factory reset, by a note in its misc partition before it
# restarts: "boot_updater", and behind it what to do. True if there is one; $wipe if it is a reset.
note_left() {
    misc=$C/root/dev/msh/misc
    wipe=
    text=$(head -c 2048 $misc 2>/dev/null | tr -c '[:print:]' ' ')
    case $text in
    boot_updater* | boot_recovery* | boot_erecovery*) ;;
    *) return 1 ;;
    esac
    case $text in *--user_wipe_data* | *--factory_wipe_data* | *--wipe_data*) wipe=1 ;; esac
    dd if=/dev/zero of=$misc bs=2048 count=1 conv=notrunc 2>/dev/null
}

# Runs one session; sets $helper to msh's own process when it is started. Returns HarmonyOS' status.
session() {
    if note_left; then
        if [ -z "$wipe" ]; then
            note "HarmonyOS asks for Recovery"
            setprop hosnext.recovery.show 1
            return 44
        fi
        note "HarmonyOS asks for a factory reset"
        $E/bin/hosnext-setup reset $KIND >>$LOG/boot.log 2>&1 ||
            { note "hosnext-setup reset $KIND failed"; return 1; }
    fi
    $E/bin/hosnext-setup upgrade $KIND >>$LOG/boot.log 2>&1 ||
        { note "hosnext-setup upgrade $KIND failed"; return 1; }
    # The last run's sockets and parameters are not this one's.
    rm -rf $C/root/dev/unix $C/root/dev/__parameters__
    $E/bin/hosnext-guest prepare $KIND >>$LOG/boot.log 2>&1 ||
        { note "hosnext-guest prepare $KIND failed"; return 1; }

    # The runtime's helper first: it makes the memory all of HarmonyOS' processes share. A clean
    # environment: nothing of the boot's is for HarmonyOS.
    rm -f $C/run/arena
    env -i PATH=/system/bin:/bin $E/bin/hosnext/msh -d $C/root >>$C/run/d.log 2>&1 &
    helper=$!
    until magic_ready; do
        if ! kill -0 $helper 2>/dev/null; then
            note "msh ended before its magic: see $C/run/d.log"
            return 1
        fi
        sleep 0.05
    done
    note "magic $magic"

    # hosnext-display listens for this run's drivers once it has seen the number.
    n=0
    until [ "$(getprop hosnext.display)" = "$magic" ]; do
        n=$((n + 1))
        [ $n -le ${HOSNEXT_DISPLAY_WAIT:-100} ] ||
            { note "hosnext-display does not answer"; break; }
        sleep 0.1
    done

    # What its graphics driver has to know about Android's; nothing on most GPUs.
    gpu=$($E/bin/hosnext-gpu 2>/dev/null)

    # HarmonyOS itself. Its status is the session's: 43 switched off, 42 restart wanted.
    env -i PATH=/system/bin:/bin $gpu $E/bin/hosnext/msh 1$C/root /system/bin/init /bin/init \
        --second-stage 0 >>$C/run/init.log 2>&1
}

helper=
session
status=$?

# It ended by itself (a stop kills this shell with it). Ends what it left in the service's
# cgroup, which init does not do for a oneshot, and has init decide (hosnext-watch).
[ -z "$helper" ] || kill -9 $helper 2>/dev/null
cg=$(sed -n 's/^0:://p' /proc/$$/cgroup 2>/dev/null)
case $cg in
*/pid_*) for p in $(cat /sys/fs/cgroup$cg/cgroup.procs); do
        [ $p = $$ ] || kill -9 $p 2>/dev/null
    done ;;
esac
setprop hosnext.ended "$status:$$"
