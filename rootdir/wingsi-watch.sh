#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# What init.wingsi.rc runs, as root, to look after Windows:
#   wingsi-watch ended STATUS:PID   PocketNT's session (wingsi-boot) ended by itself
#   wingsi-watch healthy            something is on the screen: is it still there in a minute?
#                                   Then this boot slot works.
# Restart counts are in /dev: root's own, and gone with the boot.
RUN=${WINGSI_RUN:-/dev/wingsi-watch}
mkdir -p $RUN
say() { log -t wingsi-watch "$*"; }

healthy() {
    before=$(getprop init.svc_debug_pid.wingsi-kernel)
    sleep 60
    # Recovery's screens still up (a long setup), or Windows drew and has not ended since.
    if [ "$(getprop init.svc.wingsi-recovery)" != running ]; then
        [ "$(getprop init.svc.wingsi-kernel)" = running ] &&
            [ "$(getprop init.svc_debug_pid.wingsi-kernel)" = "$before" ] || return
    fi
    /system/bin/bootctl mark-boot-successful && say "boot marked successful"
}

ended() {
    # Shutting down: the service ends because it is told to.
    [ -z "$(getprop sys.powerctl)" ] || return
    say "Windows ended, status ${1%%:*}"
    # Windows' own Shut down and Restart, which wingsi-display hears of just before the end.
    sleep 1
    bye=$(getprop wingsi.bye)
    setprop wingsi.bye ""
    case $bye in
    shutdown)
        setprop sys.powerctl shutdown,userrequested
        return
        ;;
    restart)
        # Asked for: not a failure to count, and no wait.
        start wingsi-kernel
        [ -z "$(getprop wingsi.boot.ok)" ] || healthy
        return
        ;;
    esac

    # Three restarts in ten minutes, then winGSI Recovery: its "Start Windows" tries again.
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
        say "keeps ending: giving up, logs are in /data/wingsi/tmp"
        rm -f $RUN/restarts
        setprop wingsi.recovery.show 1
        stop wingsi-display
        start wingsi-recovery
        return
    fi
    echo $recent $now >$RUN/restarts
    [ $most = 8 ] || sleep $((n * n * 3))
    [ -z "$(getprop sys.powerctl)" ] || return
    start wingsi-kernel
    # If the first start never got its minute, this one may.
    [ -z "$(getprop wingsi.boot.ok)" ] || healthy
}

case $1 in
ended) ended "$2" ;;
healthy) healthy ;;
esac
