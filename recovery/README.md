# HosNextGSI Recovery

First-run setup and recovery for HosNextGSI, with no Android framework. HosNextGSI is based on iGSI and
iDroid; Windows 11 runs on [PocketNT](https://github.com/everettjf/PocketNT) (`../pocketnt/`), Windows
10 Mobile on [WinDroid](https://github.com/WindySha/WinDroid)'s kernel (`../windroid/`).

| Part | What it is | Built from |
|---|---|---|
| `hosnext-recovery` | the UI (LVGL) on its own SurfaceFlinger layer | `ui/`, `host/`, `third_party/lvgl` |
| `hosnext-wifi` | Wi-Fi HAL, wpa_supplicant, DHCP, netd, DNS, clock | `wifi/` |

It runs `hosnext-setup` (`setup/`) to download Windows 11 from Microsoft and install it, or to unpack
Windows 10 Mobile from the `windows.w10p` that the user has put into `/data/hosnext/download`. HosNextGSI
contains no Microsoft software, is not affiliated with Microsoft, and needs a Windows license of
your own.

The UI has a Metro-style look: tiles, drawn with LVGL, set in the Selawik font. It has an About
page with the credits and the license (see `CREDITS.md` at the top of the repo).

First run: device check, which Windows, and then for Windows 11 Wi-Fi, language (`ui/windows.h`),
license terms, download and install; for Windows 10 Mobile the page that waits for its file.
Later boots show "Press Volume Down for Recovery" for four seconds. The menu has Wi-Fi,
Windows (choose, install, reinstall), storage, the phone check, graphics driver (`persist.hosnext.gpu`), developer options
(ADB) and power.

The check needs arm64, 4 KB pages and 4 GB free; below 14 GB (Windows 11) or without Vulkan 1.3 it
only warns. Windows 11 counts as installed when `/data/hosnext/rootfs/Windows/System32/ntdll.dll`
exists, Windows 10 Mobile when `/data/hosnext/mobile/.w10m-image` does. `persist.hosnext.system` is
the one that starts.

On a debuggable build, `persist.hosnext.image_url` makes setup download from another server.

## Testing from adb

    adb -s SERIAL shell setprop hosnext.recovery.show 1
    adb -s SERIAL shell /system_ext/bin/hosnext-recovery --dir /data/hosnext-test --show
    adb -s SERIAL logcat -s hosnext-recovery hosnext-wifi

This version has not been compiled or run on a device.

## Third-party code

- LVGL 9.5.0 (MIT, `third_party/lvgl/LICENCE.txt`), `src/libs/thorvg` removed.
- Selawik (SIL OFL 1.1, `third_party/selawik/LICENSE.txt`).
- From the AOSP tree, linked: libnetutils' DHCP client, netd's and DnsResolver's AIDL, the
  Wi-Fi HAL's AIDL and HIDL, libgui (Apache-2.0). The vendor's wpa_supplicant is run, not linked.
