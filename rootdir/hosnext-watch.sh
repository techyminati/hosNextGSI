#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# What init.hosnext.rc runs, as root, to look after Windows:
#   hosnext-watch ended STATUS:PID   PocketNT's session (hosnext-boot) ended by itself
#   hosnext-watch healthy            something is on the screen: is it still there in a minute?
#                                   Then this boot slot works.
# Restart counts are in /dev: root's own, and gone with the boot.
RUN=${HOSNEXT_RUN:-/dev/hosnext-watch}
mkdir -p $RUN
say() { log -t hosnext-watch "$*"; }

healthy() {
    before=$(getprop init.svc_debug_pid.hosnext-kernel)
    sleep 60
    # Recovery's screens still up (a long setup), or Windows drew and has not ended since.
    if [ "$(getprop init.svc.hosnext-recovery)" != running ]; then
        [ "$(getprop init.svc.hosnext-kernel)" = running ] &&
            [ "$(getprop init.svc_debug_pid.hosnext-kernel)" = "$before" ] || return
    fi
    /system/bin/bootctl mark-boot-successful && say "boot marked successful"
}

ended() {
    # Shutting down: the service ends because it is told to.
    [ -z "$(getprop sys.powerctl)" ] || return
    say "Windows ended, status ${1%%:*}"
    # Windows' own Shut down and Restart, which hosnext-display hears of just before the end.
    sleep 1
    bye=$(getprop hosnext.bye)
    setprop hosnext.bye ""
    case $bye in
    shutdown)
        setprop sys.powerctl shutdown,userrequested
        return
        ;;
    restart)
        # Asked for: not a failure to count, and no wait.
        start hosnext-kernel
        [ -z "$(getprop hosnext.boot.ok)" ] || healthy
        return
        ;;
    esac

    # Three restarts in ten minutes, then HosNextGSI Recovery: its "Start Windows" tries again.
    # Windows 10 Mobile starts again whenever a process has ended that it cannot do without, as a
    # phone does, and as it installs its apps this may happen several times: eight, and no wait.
    most=3
    [ "$bye" != again ] || most=8
    now=$(cut -d. -f1 /proc/uptime)
    recent=
    n=1
    for t in $(cat $RUN/restarts 2>/dev/null); do
        [ $((now - t)) -lt 600 ] && recent="$recent $t" && n=$((n + 1))
    done
    if [ $n -gt $most ]; then
        say "keeps ending: giving up, logs are in /data/hosnext/tmp"
        rm -f $RUN/restarts
        setprop hosnext.recovery.show 1
        stop hosnext-display
        start hosnext-recovery
        return
    fi
    echo $recent $now >$RUN/restarts
    [ $most = 8 ] || sleep $((n * n * 3))
    [ -z "$(getprop sys.powerctl)" ] || return
    start hosnext-kernel
    # If the first start never got its minute, this one may.
    [ -z "$(getprop hosnext.boot.ok)" ] || healthy
}

case $1 in
ended) ended "$2" ;;
healthy) healthy ;;
esac
