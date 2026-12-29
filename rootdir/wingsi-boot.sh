#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# wingsi-boot: runs PocketNT's session, the Windows that wingsi-display shows, as init.wingsi.rc
# starts it. What PocketNT's app does for it in Kernel.java is done here.
D=${WINGSI_DATA:-/data/wingsi}
E=${WINGSI_SYSTEM:-/system_ext}
B=$E/bin/wingsi
LOG=$D/tmp
R=$D/rootfs
mkdir -p $LOG $D/cache

# An installation that was cut short as it changed the old Windows for the new one.
[ -e $R ] || [ ! -e $D/rootfs.old/Windows/System32/ntdll.dll ] || mv $D/rootfs.old $R

# Recovery installs it. Nothing to run until then.
while [ ! -e $R/Windows/System32/ntdll.dll ]; do sleep 5; done

# The logs of the three runs before are kept: FILE.1 is the last one's.
for i in 2 1; do [ ! -e $LOG/pocketnt.log.$i ] || mv -f $LOG/pocketnt.log.$i $LOG/pocketnt.log.$((i + 1)); done
[ ! -e $LOG/pocketnt.log ] || mv -f $LOG/pocketnt.log $LOG/pocketnt.log.1

# This image's own Windows programs, where the root has others (Kernel.java, updatePrograms).
update() {
    from=$E/etc/wingsi/guest/$1 to=$R/Windows/$2
    [ -f $from ] && [ -d ${to%/*} ] || return
    cmp -s $from $to && return
    cp $from $to.new && mv -f $to.new $to && echo "[wingsi] updated $2" >>$LOG/pocketnt.log
}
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

size=$($E/bin/wingsi-display --print-size)
dpi=$($E/bin/wingsi-display --print-dpi)
export POCKETNT_SCREEN_SIZE=${size:-1080x2400}
export POCKETNT_DPI=${dpi:-180}
export POCKETNT_LOG_LIMIT=2000000 POCKETNT_LOGTIME=1
export TMPDIR=$D/cache HOME=$D
# The app's choice of services (Services.java): 3 starts one when it is wanted, 4 never.
s=msiserver=3,VSS=3,swprv=3,AppXSvc=3,ClipSVC=3,InstallService=3,LicenseManager=3,Themes=3
export POCKETNT_SERVICES=$s,Winmgmt=3,EventLog=3,fdPHost=4,SSDPSRV=4,WerSvc=4,lfsvc=4,PhoneSvc=4,WbioSrvc=4
# Recovery's Graphics Driver: without the GPU, Direct3D is drawn by the CPU (WARP).
[ "$(getprop persist.wingsi.gpu)" != 0 ] || export POCKETNT_GPU=0

# More of PocketNT's options and variables, for development: an option a line, NAME=value lines.
set --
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
$B/pocketnt --root $R --log $LOG/pocketnt.log -v --no-console --session wingsi.session "$@" \
    >>$LOG/pocketnt.log 2>&1
status=$?

# It ended by itself (a stop kills this shell with it). Ends what it left in the service's
# cgroup, which init does not do for a oneshot, and has init decide (wingsi-watch).
cg=$(sed -n 's/^0:://p' /proc/$$/cgroup 2>/dev/null)
case $cg in
*/pid_*) for p in $(cat /sys/fs/cgroup$cg/cgroup.procs); do
        [ $p = $$ ] || kill -9 $p 2>/dev/null
    done ;;
esac
setprop wingsi.ended "$status:$$"
