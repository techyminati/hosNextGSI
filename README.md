# HosNextGSI

A generic arm64 Android GSI that boots straight into HUAWEI's HarmonyOS 7, with no zygote and no
Android apps. You choose which system to run in HosNextGSI Recovery, and you can keep both.

| | HarmonyOS 7 | HarmonyOS 7 Desktop |
| --- | --- | --- |
| Made for | the Pura 70 Pro+ | the MateBook Pro |
| Build | 7.0.0.107 | 7.0.0.105 |
| Download | 7 GB, from HUAWEI's server, on the phone | 12 GB, from HUAWEI's server, on the phone |
| Free space needed | 13 GB | 22 GB |
| Setting | `persist.hosnext.system` = `phone` (the default) | `persist.hosnext.system` = `pc` |

HosNextGSI keeps only enough of Android to run the device's own vendor HALs.

## How it works

Droidmony's runtime (`droidmony/runtime`) runs HarmonyOS' programs as ordinary Linux processes,
with no emulator and no Android framework under them; HarmonyOS keeps its own root directory
in the data partition. Turnip (Adreno) or PanVK (Mali) draw on the
GPU. `hosnext-display` shows HarmonyOS' layers on the screen through SurfaceFlinger.

## Status

**In development.**

## Screenshots

HosNextGSI Recovery, which installs HarmonyOS and looks after it:

| Start | Welcome | This Device | Wi-Fi |
| --- | --- | --- | --- |
| ![The ring and the HosNextGSI name at start](docs/images/recovery-splash.png) | ![The welcome page](docs/images/recovery-welcome.png) | ![What the device has and needs](docs/images/recovery-device.png) | ![The list of networks](docs/images/recovery-wifi.png) |

| Choose a system | Before you install | Installing | Dark mode |
| --- | --- | --- | --- |
| ![HarmonyOS 7 or HarmonyOS 7 Desktop](docs/images/recovery-systems.png) | ![The terms and sizes](docs/images/recovery-terms.png) | ![The download's progress](docs/images/recovery-install.png) | ![The menu in dark mode](docs/images/recovery-dark.png) |

| Menu | Storage | Power | About |
| --- | --- | --- | --- |
| ![The menu](docs/images/recovery-menu.png) | ![What to delete](docs/images/recovery-storage.png) | ![The power menu](docs/images/recovery-power.png) | ![Credits and license](docs/images/recovery-about.png) |

## Needs

- An unlocked bootloader.
- A phone that takes a GSI, arm64.
- A kernel 4.19 or newer, with 4 KB pages.
- A GPU: Adreno is supported. Newer Mali with a command stream frontend is on trial; see
  `docs/mali.md` in Droidmony's repository. Xclipse and PowerVR are not supported.
- 13 GB free for HarmonyOS 7, or 22 GB for HarmonyOS 7 Desktop.

## Not there yet

- Camera.
- Calls and mobile data.
- Bluetooth and NFC.
- Location and sensors.
- Auto-rotation.
- HUAWEI's own recovery program.
- AppGallery downloads.
- Installing HAP files from Recovery.
- Going on with an installation that was stopped: it starts over.

## Required patch

Apply to the LineageOS tree before building, and again after a `repo sync`:

| Patch | Tree | What it does |
| --- | --- | --- |
| [`patches/system_core/0001-init-force-permissive.patch`](patches/system_core/0001-init-force-permissive.patch) | `system/core` | init boots SELinux permissive on every build variant |

    cd <tree>/system/core
    git apply <tree>/device/hosnext/patches/system_core/*.patch

    # check that it is applied
    git apply --check -R <tree>/device/hosnext/patches/system_core/*.patch

Without it the product's `libinit.force_permissive` setting does nothing. It was made on
LineageOS 24.0 (`system/core` 65d661b1a).

## Build

This tree goes in `device/hosnext` of a LineageOS 24.0 checkout.

    export WITH_ADB_INSECURE=true
    source build/envsetup.sh
    source vendor/lineage/vars/aosp_target_release
    lunch lineage_gsi_hosnext_arm64-$aosp_target_release-userdebug
    m systemimage

Build `userdebug`; `user` builds are not supported.

The runtime and drivers in `prebuilt/` are those of Droidmony's release 0.2.0; `prebuilt/fetch.sh`
fetches them again. The source they come from is in `droidmony/`, see its
[README](droidmony/README.md).

## Flash

Needs an unlocked bootloader and a phone that takes a GSI. Keep your stock firmware at hand.
Verified boot has to be off for `system`; flash your device's `vbmeta` from the bootloader with
`--disable-verity --disable-verification`. Then:

    adb reboot fastboot
    fastboot flash system system.img
    fastboot reboot

The first boot opens HosNextGSI Recovery: choose a system and install it. Later boots go straight to
HarmonyOS. Press Volume Down while "Press Volume Down for Recovery" is on screen to open it again.

## Choose a system

Open Recovery, then the system you want, and tap Install. Recovery downloads HarmonyOS 7 or
HarmonyOS 7 Desktop from HUAWEI's server, and installs it.

To install from a package you already have, turn on ADB in Recovery's Developer Options, then:

    adb push PACKAGE.zip /data/hosnext/download/

Then tap Install. To change to the other system, open Recovery, tap it, and choose "Use This One".
Each system keeps its own files, and Storage erases them separately. The choice is the property
`persist.hosnext.system`: `phone` or `pc`. Unset means `phone`.

## Settings

Settings are properties, set with `setprop` or in the build:

- `persist.hosnext.rotation`: `0`, `90`, `180` or `270`.
- `persist.hosnext.brightness`: the backlight, `1` to `100`.

## ADB

**Off** until you turn it on in Recovery, under Developer Options. While it is on there is no
"allow this computer" question: anyone who can plug into the phone gets a shell.

That shell is **root**: `adbd` always runs as root here, so there is nothing to switch on.

## Layout

| Path | What |
| --- | --- |
| `recovery/` | HosNextGSI Recovery and `hosnext-setup`: the screens, Wi-Fi, installing either system |
| `display/` | `hosnext-display`: puts HarmonyOS' picture on the screen; touch, keys, brightness |
| `guest/` | `hosnext-guest`: prepares HarmonyOS' container, and follows it while it runs |
| `audio/` | what audioserver needs from system_server, on Android's HAL |
| `perf/` | `hosnext-power`: the power HAL hints that system_server would give |
| `droidmony/` | Droidmony's runtime, drivers and tools, imported from v0.2.0 ([README](droidmony/README.md)) |
| `prebuilt/` | the runtime (`msh`), its overlay (`msh.bin`) and `fetch.sh` |
| `rootdir/` | init scripts, and `hosnext-boot` |
| `slim/` | optional removal of unused parts, off by default |
| `patches/` | changes to the Android tree that cannot live here ([README](patches/README)) |

## Logs

Logs are in `/data/hosnext/tmp`. The logs of a running system are in `/data/hosnext/KIND/run`, where
`KIND` is `phone` or `pc`: `rt.log` (the runtime), `init.log` (HarmonyOS' init) and `d.log` (the
runtime's daemon), and `kmsg` for the kernel.

## License

The project's own code is GPL-3.0-or-later, see [`LICENSE`](LICENSE).

`droidmony/`, `prebuilt/` and the files derived from it (SPDX `AGPL-3.0-only`) are AGPL-3.0.
GPLv3 section 13 allows the combination, and the combined work carries the AGPL's network clause.
[`droidmony/LICENSE`](droidmony/LICENSE) and [`droidmony/THIRD_PARTY.md`](droidmony/THIRD_PARTY.md)
hold its notices. Credits and the licences of others are in [`CREDITS.md`](CREDITS.md).

HarmonyOS, HUAWEI, Pura, MateBook and AppGallery are trademarks of Huawei. HosNextGSI is not
affiliated with Huawei. No HUAWEI firmware is in this repository: Recovery downloads it from
HUAWEI's server on the phone.
