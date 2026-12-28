# winGSI

A generic arm64 Android GSI that boots straight into Windows 11 ARM64, with no zygote and no
Android apps. It runs Windows on PocketNT, a user-mode NT kernel. It keeps only enough of
Android to run the device's own vendor HALs.

winGSI is free and open source software by Aryan Sinha (techyminati) under the GPL. Source: https://github.com/techyminati/iGSI

**winGSI is based on [PocketNT](https://github.com/everettjf/PocketNT) and on [iGSI](https://github.com/erfanoabdi/iGSI) by Erfan Abdi (erfanoabdi), which is based on [iDroid](https://github.com/tiann/idroid).**
It is not made or endorsed by PocketNT, iDroid, or Microsoft.

The image holds no Microsoft software. winGSI Recovery downloads Windows 11 Pro 26H2 build
26300.10251 from Microsoft on the phone itself. You need your own Windows licence.

## Status

**Experimental. winGSI has not been built or booted on a phone yet.**

Do not expect it to work. Nothing here has been run on hardware.

## Screenshots

winGSI Recovery, which installs Windows and looks after it:

| Start | Welcome | Language | License terms |
| --- | --- | --- | --- |
| ![The winGSI name at start](docs/images/recovery-splash.png) | ![The welcome page](docs/images/recovery-welcome.png) | ![The list of languages](docs/images/recovery-language.png) | ![The license terms](docs/images/recovery-license.png) |

| Menu | Wi-Fi | Power | About |
| --- | --- | --- | --- |
| ![The menu of tiles](docs/images/recovery-menu.png) | ![The list of networks](docs/images/recovery-wifi.png) | ![The power menu](docs/images/recovery-power.png) | ![Credits and license](docs/images/recovery-about.png) |

## Needs

- An unlocked bootloader.
- A phone that takes a GSI, arm64.
- A kernel with 4 KB pages.
- About 14 GB free.
- Vulkan 1.3 for Direct3D on the GPU. Without it, Direct3D runs in software.

## Required patch

Apply to the LineageOS tree before building, and again after a `repo sync`:

| Patch | Tree | What it does |
| --- | --- | --- |
| [`patches/system_core/0001-init-force-permissive.patch`](patches/system_core/0001-init-force-permissive.patch) | `system/core` | init boots SELinux permissive on every build variant |

    cd <tree>/system/core
    git apply <tree>/device/wingsi/patches/system_core/*.patch

    # check that it is applied
    git apply --check -R <tree>/device/wingsi/patches/system_core/*.patch

Without it the product's `libinit.force_permissive` setting does nothing. It was made on
LineageOS 24.0 (`system/core` 65d661b1a).

## Build

This tree goes in `device/wingsi` of a LineageOS 24.0 checkout.

    export WITH_ADB_INSECURE=true
    source build/envsetup.sh
    source vendor/lineage/vars/aosp_target_release
    lunch lineage_gsi_wingsi_arm64-$aosp_target_release-userdebug
    m systemimage

Build `userdebug`; `user` builds are not supported.

To rebuild the PocketNT binaries in `prebuilt/`, run `prebuilt/build.sh`. You need an NDK,
CMake, Ninja and Zig 0.17.

## Flash

Needs an unlocked bootloader and a phone that takes a GSI. Keep your stock firmware at hand.
Verified boot has to be off for `system`; flash your device's `vbmeta` from the bootloader with
`--disable-verity --disable-verification`. Then:

    adb reboot fastboot
    fastboot flash system system.img
    fastboot reboot

The first boot opens winGSI Recovery: join Wi-Fi and install Windows. Later boots go straight to
Windows. Press Volume Down while "Press Volume Down for Recovery" is on screen to open it again.

## Screen

- Tap is a click.
- Long press is a right click.
- Two fingers scroll.
- An external keyboard and mouse work through evdev. They need no Bluetooth.
- The power key turns the panel off.
- The volume keys are handled by `display/`. Hold Volume Up for a second to start Windows' own
  on-screen keyboard (`osk.exe`). This is untried.

Settings are properties, set with `setprop` or in the build:

- `persist.wingsi.dpi`: the scale.
- `persist.wingsi.rotation`: `0`, `90`, `180` or `270`.
- `persist.wingsi.gpu=0`: GPU setting, off.
- `persist.wingsi.brightness`: the backlight, `1` to `100`.
- `persist.wingsi.screen_timeout`: seconds until the screen turns off; `0` means never.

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
| `recovery/` | setup and recovery screens, Wi-Fi, Windows download |
| `display/` | puts Windows' picture on the screen; touch, volume keys, brightness |
| `audio/` | sound, on Android's HAL |
| `perf/` | power HAL hints |
| `pocketnt/` | PocketNT's source, vendored ([README](pocketnt/README.md)) |
| `prebuilt/` | PocketNT's binaries and the build script |
| `rootdir/` | init scripts |
| `slim/` | optional removal of unused parts, off by default |
| `patches/` | changes to the Android tree that cannot live here ([README](patches/README)) |

## Logs

Logs are in `/data/wingsi/tmp`.

## License

GPL-3.0-or-later, see [`LICENSE`](LICENSE). PocketNT is GPL-3.0; its notices are in
[`pocketnt/LICENSE`](pocketnt/LICENSE). Credits and third-party licenses are in
[`CREDITS.md`](CREDITS.md).
