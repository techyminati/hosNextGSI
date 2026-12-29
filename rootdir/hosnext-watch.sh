#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# What init.hosnext.rc runs, as root, to look after HarmonyOS:
#   hosnext-watch ended STATUS:PID   the session (hosnext-boot) ended by itself
#   hosnext-watch healthy            something is on the screen: is it still there in a minute?
#                                   Then this boot slot works.
# Restart counts are in /dev: root's own, and gone with the boot.
RUN=${HOSNEXT_RUN:-/dev/hosnext-watch}
mkdir -p $RUN
say() { log -t hosnext-watch "$*"; }

healthy() {
    before=$(getprop init.svc_debug_pid.hosnext-kernel)
    sleep 60
    # Recovery's screens still up (a long setup), or HarmonyOS drew and has not ended since.
    if [ "$(getprop init.svc.hosnext-recovery)" != running ]; then
        [ "$(getprop init.svc.hosnext-kernel)" = running ] &&
            [ "$(getprop init.svc_debug_pid.hosnext-kernel)" = "$before" ] || return
    fi
    /system/bin/bootctl mark-boot-successful && say "boot marked successful"
}

ended() {
    # Shutting down: the service ends because it is told to.
    [ -z "$(getprop sys.powerctl)" ] || return
    status=${1%%:*}
    say "HarmonyOS ended, status $status"
    case $status in
    43)
        # HarmonyOS was switched off.
        setprop sys.powerctl shutdown,userrequested
        return
        ;;
    42)
        # Restart asked for: not a failure to count, and no wait.
        start hosnext-kernel
        [ -z "$(getprop hosnext.boot.ok)" ] || healthy
        return
        ;;
    44)
        # HarmonyOS asked for Recovery (hosnext-boot): its screens take over the display.
        stop hosnext-display
        start hosnext-recovery
        return
        ;;
    esac

    # Three restarts in ten minutes, then HosNextGSI Recovery: its "Start HarmonyOS" tries again.
    now=$(cut -d. -f1 /proc/uptime)
    recent=
    n=1
    for t in $(cat $RUN/restarts 2>/dev/null); do
        [ $((now - t)) -lt 600 ] && recent="$recent $t" && n=$((n + 1))
    done
    if [ $n -gt 3 ]; then
        say "keeps ending: giving up, logs are in /data/hosnext/tmp"
        rm -f $RUN/restarts
        setprop hosnext.recovery.show 1
        stop hosnext-display
        start hosnext-recovery
        return
    fi
    echo $recent $now >$RUN/restarts
    sleep $((n * n * 3))
    [ -z "$(getprop sys.powerctl)" ] || return
    start hosnext-kernel
    # If the first start never got its minute, this one may.
    [ -z "$(getprop hosnext.boot.ok)" ] || healthy
}

case $1 in
ended) ended "$2" ;;
healthy) healthy ;;
esac
