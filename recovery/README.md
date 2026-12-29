# HosNextGSI Recovery

First-run setup and recovery for HosNextGSI, with no Android framework.

| Part | What it is | Built from |
|---|---|---|
| `hosnext-recovery` | the UI (LVGL) on its own SurfaceFlinger layer | `ui/`, `host/`, `third_party/lvgl` |
| `hosnext-setup` | downloads, installs, resets and erases HarmonyOS | `setup/` |
| `hosnext-wifi` | Wi-Fi HAL, wpa_supplicant, DHCP, netd, DNS, clock | `wifi/` |

First run: Welcome, device check, Wi-Fi, which HarmonyOS (`setup/systems.h`), terms, download and
install. The firmware is HUAWEI's: the user downloads it from HUAWEI's server, or puts the update
package (`*.zip`) into `/data/hosnext/download`. HosNextGSI contains no HUAWEI software and is not
affiliated with HUAWEI.

Later boots show "Press Volume Down for Recovery" for four seconds. The menu has Start, HarmonyOS
(switch, install, remove), Wi-Fi, storage, factory reset, display (light or dark, rotation,
brightness), developer options (ADB), logs, the device check, power and About.

The check needs arm64, a 4.19 kernel or newer, 4 KB pages and an Adreno (`/dev/kgsl-3d0`) or Mali
(`/dev/mali0`, on trial) GPU. Below 6 GB of memory or with too little storage it warns. A system is
installed when `/data/hosnext/KIND/installed` exists (`KIND` is `phone` or `pc`);
`persist.hosnext.system` is the one that starts.

## Testing from adb

    adb -s SERIAL shell setprop hosnext.recovery.show 1
    adb -s SERIAL shell /system_ext/bin/hosnext-recovery --dir /data/hosnext-test --show
    adb -s SERIAL logcat -s hosnext-recovery hosnext-wifi

## Third-party code

- LVGL 9.5.0 (MIT, `third_party/lvgl/LICENCE.txt`), `src/libs/thorvg` removed.
- Inter (SIL OFL 1.1, `third_party/inter/LICENSE.txt`).
- Material Symbols by Google (Apache-2.0, `third_party/symbols/LICENSE.txt`): the icons, a small
  part of the font, made by `third_party/symbols/make.py`.
- From the AOSP tree, linked: libnetutils' DHCP client, netd's and DnsResolver's AIDL, the
  Wi-Fi HAL's AIDL and HIDL, libgui (Apache-2.0). The vendor's wpa_supplicant is run, not linked.
