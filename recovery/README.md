# winGSI Recovery

First-run setup and recovery for winGSI, with no Android framework. winGSI is based on iGSI and
iDroid; Windows runs on [PocketNT](https://github.com/everettjf/PocketNT) (`../pocketnt/`).

| Part | What it is | Built from |
|---|---|---|
| `wingsi-recovery` | the UI (LVGL) on its own SurfaceFlinger layer | `ui/`, `host/`, `third_party/lvgl` |
| `wingsi-wifi` | Wi-Fi HAL, wpa_supplicant, DHCP, netd, DNS, clock | `wifi/` |

It runs `wingsi-setup` (not in this directory) to download Windows from Microsoft and install it.
winGSI contains no Microsoft software, is not affiliated with Microsoft, and needs a Windows 11
license of your own.

The UI has a Metro-style look: tiles, drawn with LVGL, set in the Selawik font. It has an About
page with the credits and the license (see `CREDITS.md` at the top of the repo).

First run: device check, Wi-Fi, language (`ui/windows.h`), license terms, download and install.
Later boots show "Press Volume Down for Recovery" for four seconds. The menu has Wi-Fi,
reinstall, storage, the phone check, graphics driver (`persist.wingsi.gpu`), developer options
(ADB) and power.

The check needs arm64, 4 KB pages and 14 GB free; without Vulkan 1.3 it only warns. Windows
counts as installed when `/data/wingsi/rootfs/Windows/System32/ntdll.dll` exists.

On a debuggable build, `persist.wingsi.image_url` makes setup download from another server.

## Testing from adb

    adb -s SERIAL shell setprop wingsi.recovery.show 1
    adb -s SERIAL shell /system_ext/bin/wingsi-recovery --dir /data/wingsi-test --show
    adb -s SERIAL logcat -s wingsi-recovery wingsi-wifi

This version has not been compiled or run on a device.

## Third-party code

- LVGL 9.5.0 (MIT, `third_party/lvgl/LICENCE.txt`), `src/libs/thorvg` removed.
- Inter 4.1 (SIL OFL 1.1, `third_party/inter/LICENSE.txt`).
- From the AOSP tree, linked: libnetutils' DHCP client, netd's and DnsResolver's AIDL, the
  Wi-Fi HAL's AIDL and HIDL, libgui (Apache-2.0). The vendor's wpa_supplicant is run, not linked.
