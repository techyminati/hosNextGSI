#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# hosnext-boot: runs the session of the Windows that hosnext-display shows, as init.hosnext.rc starts
# it: Windows 11 on PocketNT, or Windows 10 Mobile on WinDroid's kernel (persist.hosnext.system,
# which HosNextGSI Recovery sets). What their apps do for them (PocketNT's Kernel.java, WinDroid's
# Windows.kt) is done here.
D=${HOSNEXT_DATA:-/data/hosnext}
E=${HOSNEXT_SYSTEM:-/system_ext}
B=$E/bin/hosnext
LOG=$D/tmp
R=$D/rootfs
M=$D/mobile         # what is unpacked of windows.w10p: drive C: in c, and what belongs to it
PACK=$D/mobile.w10p # which Recovery has put there
system=$(getprop persist.hosnext.system)
mkdir -p $LOG $D/cache

if [ "$system" = mobile ]; then
    R=$M/c
    while [ ! -e $M/.w10m-image ] && [ ! -e $PACK ]; do sleep 5; done
else
    # An installation that was cut short as it changed the old Windows for the new one.
    [ -e $R ] || [ ! -e $D/rootfs.old/Windows/System32/ntdll.dll ] || mv $D/rootfs.old $R

    # Recovery installs it. Nothing to run until then.
    while [ ! -e $R/Windows/System32/ntdll.dll ]; do sleep 5; done
fi

# The logs of the three runs before are kept: FILE.1 is the last one's.
for i in 2 1; do [ ! -e $LOG/pocketnt.log.$i ] || mv -f $LOG/pocketnt.log.$i $LOG/pocketnt.log.$((i + 1)); done
[ ! -e $LOG/pocketnt.log ] || mv -f $LOG/pocketnt.log $LOG/pocketnt.log.1

# More of the kernels' options and variables, for development: pocketnt.args has an option a line,
# environment NAME=value lines. Then the session, on kernel $1 with the options after it.
session() {
    kernel=$1
    shift
    if [ -f $D/pocketnt.args ]; then
        while IFS= read -r arg || [ -n "$arg" ]; do
            [ -z "$arg" ] || set -- "$@" "$arg"
        done <$D/pocketnt.args
    fi
    if [ -f $D/environment ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            case $line in [A-Z]*=*) export "$line" ;; esac
        done <$D/environment
    fi
    cd $D
    $kernel --root $R --log $LOG/pocketnt.log -v --no-console --session hosnext.session "$@" \
        >>$LOG/pocketnt.log 2>&1
    status=$?
}

export POCKETNT_LOGTIME=1 TMPDIR=$D/cache HOME=$D

# Windows 10 Mobile.
mobile() {
    config=$R/Windows/System32/config
    # The pack stays until the first start is over, which Windows does not take up again if it is
    # cut off: the drive is put back to how it was. An unpacking or an update that was cut off goes
    # on here, too; with nothing to do it is over at once.
    if [ -e $PACK ]; then
        how=
        [ ! -e $config/POCKETNT.JOURNAL ] || [ -e $config/POCKETNT.SETUP ] || how=--repair
        if $B/mobile/w10m-pack unpack $PACK $M --update $how >>$LOG/pocketnt.log 2>&1; then
            [ ! -e $config/POCKETNT.SETUP ] || rm -f $PACK
        else
            echo "[hosnext] $PACK: not unpacked" >>$LOG/pocketnt.log
        fi
    fi
    if [ ! -e $M/.w10m-image ]; then
        status=1
        return
    fi
    # How many apps that are not in front stay in memory, as WinDroid's app has it.
    kb=$(sed -n 's/^MemTotal: *\([0-9]*\).*/\1/p' ${HOSNEXT_MEMINFO:-/proc/meminfo})
    apps=8
    [ ${kb:-0} -ge 6835937 ] || apps=5
    [ ${kb:-0} -ge 4394531 ] || apps=3
    # One size (display/phone.h). No GPU, WinDroid's own default. As many processes as it likes: the
    # limit is Android's framework's, which is not here.
    export POCKETNT_SCREEN_SIZE=1440x2560 POCKETNT_LOG_LIMIT=4000000 POCKETNT_GPU=0
    export POCKETNT_PROCESSES=0 POCKETNT_SUSPENDED=$apps
    session $B/mobile/pocketnt --boot
}

# This image's own Windows programs, where the root has others (Kernel.java, updatePrograms).
update() {
    from=$E/etc/hosnext/guest/$1 to=$R/Windows/$2
    [ -f $from ] && [ -d ${to%/*} ] || return
    cmp -s $from $to && return
    cp $from $to.new && mv -f $to.new $to && echo "[hosnext] updated $2" >>$LOG/pocketnt.log
}

# Windows 11.
desktop() {
    update pntshell.exe System32/pntshell.exe
    update pntd3d.dll System32/pntd3d.dll
    update pntaudio.dll System32/pntaudio.dll
    update pntd3d64.dll System32/pntd3d64.dll
    update pntaudio64.dll System32/pntaudio64.dll
    update pntsxs.dll System32/pntsxs.dll
    update pntsxs64.dll System32/pntsxs64.dll
    # Where 32-bit programs look for the same names.
    update pntshell.exe SysWOW64/pntshell.exe
    update pntd3d32.dll SysWOW64/pntd3d.dll
    update pntaudio32.dll SysWOW64/pntaudio.dll
    update pntsxs32.dll SysWOW64/pntsxs.dll

    size=$($E/bin/hosnext-display --print-size)
    dpi=$($E/bin/hosnext-display --print-dpi)
    export POCKETNT_SCREEN_SIZE=${size:-1080x2400}
    export POCKETNT_DPI=${dpi:-180}
    export POCKETNT_LOG_LIMIT=2000000
    # The app's choice of services (Services.java): 3 starts one when it is wanted, 4 never.
    s=msiserver=3,VSS=3,swprv=3,AppXSvc=3,ClipSVC=3,InstallService=3,LicenseManager=3,Themes=3
    export POCKETNT_SERVICES=$s,Winmgmt=3,EventLog=3,fdPHost=4,SSDPSRV=4,WerSvc=4,lfsvc=4,PhoneSvc=4,WbioSrvc=4
    # Recovery's Graphics Driver: without the GPU, Direct3D is drawn by the CPU (WARP).
    [ "$(getprop persist.hosnext.gpu)" != 0 ] || export POCKETNT_GPU=0
    session $B/pocketnt
}

if [ "$system" = mobile ]; then mobile; else desktop; fi

# It ended by itself (a stop kills this shell with it). Ends what it left in the service's
# cgroup, which init does not do for a oneshot, and has init decide (hosnext-watch).
cg=$(sed -n 's/^0:://p' /proc/$$/cgroup 2>/dev/null)
case $cg in
*/pid_*) for p in $(cat /sys/fs/cgroup$cg/cgroup.procs); do
        [ $p = $$ ] || kill -9 $p 2>/dev/null
    done ;;
esac
setprop hosnext.ended "$status:$$"
