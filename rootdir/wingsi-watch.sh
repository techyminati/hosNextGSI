#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# What init.wingsi.rc runs, as root, to look after iOS:
#   wingsi-watch ended gpu|kernel:STATUS:PID   that process of wingsi-boot's ended by itself
#   wingsi-watch ended reboot:0:PID            a package in iOS asked for a restart (jailbreak)
#   wingsi-watch healthy                       something is on the screen: is it still there
#                                              in a minute? Then this boot slot works.
# Restart counts are in /dev: root's own, and gone with the boot.
RUN=/dev/wingsi-watch
mkdir -p $RUN
say() { log -t wingsi-watch "$*"; }

healthy() {
    pids() { echo "$(getprop init.svc_debug_pid.wingsi-gpu):$(getprop init.svc_debug_pid.wingsi-kernel)"; }
    before=$(pids)
    sleep 60
    # Recovery's screens still up (a long setup), or iOS drew and neither process has ended.
    if [ "$(getprop init.svc.wingsi-recovery)" != running ]; then
        [ "$(getprop init.svc.wingsi-gpu)" = running ] &&
            [ "$(getprop init.svc.wingsi-kernel)" = running ] && [ "$(pids)" = "$before" ] || return
    fi
    /system/bin/bootctl mark-boot-successful && say "boot marked successful"
}

ended() {
    what=${1%%:*}
    status=${1#*:}
    status=${status%%:*}
    # Shutting down: the services end because they are told to.
    [ -z "$(getprop sys.powerctl)" ] || return
    # One at a time: the other process often ends because this one did.
    mkdir $RUN/lock 2>/dev/null || return
    trap 'rmdir $RUN/lock' EXIT
    say "$what ended, status $status"
    # ikernel keeps its GPU host for the whole boot: the two start again together.
    stop wingsi-kernel
    stop wingsi-gpu

    # Asked for: not a failure to count, and no wait.
    if [ $what = reboot ]; then
        rmdir $RUN/lock
        trap - EXIT
        start wingsi-gpu
        start wingsi-kernel
        # As below: a restart within the first minute must not leave the boot unmarked.
        [ -n "$(getprop wingsi.boot.ok)" ] && healthy
        return
    fi

    # iOS's own Shut Down and Restart (kernel/bsd_misc.cpp): 'H', 'R' and a marker.
    if [ $what = kernel ]; then
        marker=/data/wingsi/$(getprop persist.wingsi.system)/ikernel.reboot
        how=$(head -c 7 $marker 2>/dev/null)
        rm -f $marker
        case "$status $how" in
        "72 "* | *" halt"*)
            say "iOS shut down"
            setprop sys.powerctl shutdown,userrequested
            return
            ;;
        esac
    fi

    # Three restarts in ten minutes, then winGSI Recovery: its "Start iOS" tries again.
    now=$(cut -d. -f1 /proc/uptime)
    recent=
    n=1
    for t in $(cat $RUN/restarts 2>/dev/null); do
        [ $((now - t)) -lt 600 ] && recent="$recent $t" && n=$((n + 1))
    done
    if [ $n -gt 3 ]; then
        say "keeps ending: giving up, logs are in /data/wingsi/tmp"
        rm -f $RUN/restarts
        setprop wingsi.recovery.show 1
        # It reads which system runs once, and Recovery may change that. First it turns the
        # panel on again, once ikernel is gone.
        sleep 1
        stop wingsi-display
        start wingsi-recovery
        return
    fi
    echo $recent $now >$RUN/restarts
    sleep $((n * n * 3))
    [ -z "$(getprop sys.powerctl)" ] || return
    # Unlocked before the start: either may end at once, and is then to be heard.
    rmdir $RUN/lock
    trap - EXIT
    start wingsi-gpu
    start wingsi-kernel
    # If the first start never got its minute, this one may.
    [ -n "$(getprop wingsi.boot.ok)" ] && healthy
}

case $1 in
ended) ended "$2" ;;
healthy) healthy ;;
esac
