# HosNextGSI

A generic arm64 Android GSI that boots straight into Windows, with no zygote and no Android apps.
You choose which one in HosNextGSI Recovery, and can have both:

| | Windows 11 Pro 26H2 | Windows 10 Mobile |
| --- | --- | --- |
| Made for | Windows' programs, mouse and keyboard | a phone's screen and fingers |
| Runs on | [PocketNT](https://github.com/everettjf/PocketNT), a user-mode NT kernel | [WinDroid](https://github.com/WindySha/WinDroid)'s kernel, a modified PocketNT |
| Build | 26300.10251, ARM64 | 10.0.15254, ARM64 |
| Comes from | Microsoft's server, on the phone itself | a `windows.w10p` that you bring |
| Free space | about 14 GB | about 4 GB |
| Direct3D | on the GPU with Vulkan 1.3, else in software | in software |

HosNextGSI keeps only enough of Android to run the device's own vendor HALs.

HosNextGSI is free and open source software by Aryan Sinha (techyminati) under the GPL. Source: https://github.com/techyminati/winGSI

**HosNextGSI is based on [PocketNT](https://github.com/everettjf/PocketNT) and on [iGSI](https://github.com/erfanoabdi/iGSI) by Erfan Abdi (erfanoabdi), which is based on [iDroid](https://github.com/tiann/idroid).**
Windows 10 Mobile runs thanks to [WinDroid](https://github.com/WindySha/WinDroid) by WindySha.
It is not made or endorsed by any of these projects, or by Microsoft.

The image holds no Microsoft software, and you need your own Windows licence.

## Status

**In development.** Tested on a few devices. Windows 10 Mobile is new here and has not been tried
on a device yet.

## Screenshots

HosNextGSI Recovery, which installs Windows and looks after it:

| Start | Welcome | Choose Windows | Windows 10 Mobile |
| --- | --- | --- | --- |
| ![The HosNextGSI name at start](docs/images/recovery-splash.png) | ![The welcome page](docs/images/recovery-welcome.png) | ![Windows 11 Pro or Windows 10 Mobile](docs/images/recovery-windows.png) | ![How to bring the image](docs/images/recovery-mobile.png) |

| Wi-Fi | Language | License terms | Installing |
| --- | --- | --- | --- |
| ![The list of networks](docs/images/recovery-wifi.png) | ![The list of languages](docs/images/recovery-language.png) | ![The license terms](docs/images/recovery-license.png) | ![The download's progress](docs/images/recovery-install.png) |

| Menu | Storage | Power | About |
| --- | --- | --- | --- |
| ![The menu of tiles](docs/images/recovery-menu.png) | ![What to delete](docs/images/recovery-storage.png) | ![The power menu](docs/images/recovery-power.png) | ![Credits and license](docs/images/recovery-about.png) |

## Needs

- An unlocked bootloader.
- A phone that takes a GSI, arm64.
- A kernel with 4 KB pages.
- About 14 GB free for Windows 11, 4 GB for Windows 10 Mobile.
- Vulkan 1.3 for Windows 11's Direct3D on the GPU. Without it, Direct3D runs in software.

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

To rebuild the PocketNT and WinDroid binaries in `prebuilt/`, run `prebuilt/build.sh`. You need an
NDK, CMake, Ninja, Zig 0.17, and Rust with the target `aarch64-linux-android`.

## Flash

Needs an unlocked bootloader and a phone that takes a GSI. Keep your stock firmware at hand.
Verified boot has to be off for `system`; flash your device's `vbmeta` from the bootloader with
`--disable-verity --disable-verification`. Then:

    adb reboot fastboot
    fastboot flash system system.img
    fastboot reboot

The first boot opens HosNextGSI Recovery: choose a Windows and install it. Later boots go straight to
Windows. Press Volume Down while "Press Volume Down for Recovery" is on screen to open it again.

## Choose a Windows

**Windows 11 Pro:** join Wi-Fi, choose a language, accept the terms. Recovery downloads it from
Microsoft and installs it.

**Windows 10 Mobile:** Recovery does not download it, as Microsoft offers no download. You bring its
image, `windows.w10p`, and the right to use it; WinDroid's
[docs/windows-image.md](https://github.com/WindySha/WinDroid/blob/main/docs/windows-image.md) says how
one is made. Turn on ADB in Recovery's Developer Options, open Windows 10 Mobile there, and:

    adb push windows.w10p /data/hosnext/download/

Then tap Install. This Windows has had no security updates for years: keep accounts and passwords
that matter out of it.

To change to the other one, open Recovery, then Windows, tap it, and choose "Use This One". Each
keeps its own files, and Storage erases them separately. The choice is the property
`persist.hosnext.system`: `windows11` or `mobile`.

## Screen

In Windows 11:

- Tap is a click.
- Long press is a right click.
- Two fingers scroll.
- Hold Volume Up for a second to start Windows' own on-screen keyboard (`osk.exe`). This is untried.

In Windows 10 Mobile:

- It gets up to ten fingers as they are, and has its own keyboard.
- Its picture is always 1440 by 2560, scaled to the panel, with black where the shapes differ.
- A mouse's left button is a finger.
- Hold the power key for three seconds to shut it down.

In both:

- An external keyboard and mouse work through evdev. They need no Bluetooth.
- The power key turns the panel off.
- The volume keys are handled by `display/`.

Settings are properties, set with `setprop` or in the build:

- `persist.hosnext.dpi`: the scale, for Windows 11.
- `persist.hosnext.rotation`: `0`, `90`, `180` or `270`.
- `persist.hosnext.gpu=0`: GPU setting, off, for Windows 11.
- `persist.hosnext.brightness`: the backlight, `1` to `100`.
- `persist.hosnext.screen_timeout`: seconds until the screen turns off; `0` means never.

## ADB

**Off** until you turn it on in Recovery, under Developer Options. While it is on there is no
"allow this computer" question: anyone who can plug into the phone gets a shell.

That shell is **root**: `adbd` always runs as root here, so there is nothing to switch on.

## Not there yet

- Calls, SIM, and mobile data.
- Bluetooth.
- Camera.
- Location.
- Sensors.
- Suspend with the screen off.
- On-screen keyboard, beyond the untried `osk.exe` above.
- External display.

## Layout

| Path | What |
| --- | --- |
| `recovery/` | setup and recovery screens, Wi-Fi, installing either Windows |
| `display/` | puts Windows' picture on the screen; touch, volume keys, brightness |
| `audio/` | sound, on Android's HAL |
| `perf/` | power HAL hints |
| `pocketnt/` | PocketNT's source, vendored ([README](pocketnt/README.md)) |
| `windroid/` | WinDroid's kernel and unpacker for Windows 10 Mobile, vendored ([README](windroid/README.md)) |
| `prebuilt/` | the binaries of both and the build script |
| `rootdir/` | init scripts |
| `slim/` | optional removal of unused parts, off by default |
| `patches/` | changes to the Android tree that cannot live here ([README](patches/README)) |

## Logs

Logs are in `/data/hosnext/tmp`.

## License

GPL-3.0-or-later, see [`LICENSE`](LICENSE). PocketNT is GPL-3.0; its notices are in
[`pocketnt/LICENSE`](pocketnt/LICENSE). WinDroid is GPL-3.0, too: [`windroid/LICENSE`](windroid/LICENSE).
Credits and third-party licenses are in
[`CREDITS.md`](CREDITS.md).
