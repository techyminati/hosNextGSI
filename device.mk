# SPDX-License-Identifier: GPL-3.0-or-later
# PocketNT itself, and what starts and looks after it.
PRODUCT_PACKAGES += \
    init.wingsi.rc \
    wingsi-boot \
    wingsi-watch \
    pocketnt \
    pntgpu \
    pntvk \
    pntsound

# Its Windows programs: the shell, and for ARM64, x64 and x86 the graphics and sound drivers and
# what keeps the assemblies that programs share.
PRODUCT_PACKAGES += \
    wingsi-pntshell.exe \
    wingsi-pntd3d.dll \
    wingsi-pntd3d64.dll \
    wingsi-pntd3d32.dll \
    wingsi-pntaudio.dll \
    wingsi-pntaudio64.dll \
    wingsi-pntaudio32.dll \
    wingsi-pntsxs.dll \
    wingsi-pntsxs64.dll \
    wingsi-pntsxs32.dll

# The other Windows: 10 Mobile, on WinDroid's kernel, from an image the user brings.
PRODUCT_PACKAGES += \
    wingsi-mobile-pocketnt \
    wingsi-mobile-pntgpu \
    w10m-pack

# First-run setup and recovery (recovery/).
PRODUCT_PACKAGES += \
    wingsi-recovery \
    wingsi-recovery-wait \
    wingsi-wifi \
    wingsi-setup \
    pntsetup

# Windows on the phone's own screen, with its touches and buttons (display/).
PRODUCT_PACKAGES += wingsi-display

# Sound without the framework (audio/): what audioserver waits for. pntsound plays and records.
PRODUCT_PACKAGES += wingsi-audio-services

# The power HAL's hints while the screen is touched (perf/).
PRODUCT_PACKAGES += wingsi-power

# The Android apps nothing can run without zygote (remove_packages/Android.mk).
PRODUCT_PACKAGES += WingsiRemovePackages

# Opt-in slimming: nothing unless the build has WINGSI_SLIM set (slim/slim.mk).
$(call inherit-product, device/wingsi/slim/slim.mk)

# No Android boot animation: the screen stays on the bootloader's picture until Recovery or
# Windows draws.
PRODUCT_SYSTEM_EXT_PROPERTIES += debug.sf.nobootanimation=1

# A Mali vendor service logs every query about compression, over a thousand lines a second
# while something draws, pushing everything else out of logcat. Nothing on other GPUs uses the tag.
PRODUCT_SYSTEM_EXT_PROPERTIES += log.tag.mali_platform_hal=W

# ADB (rootdir/init.wingsi.rc): off until turned on in Recovery's Developer Options. Once on,
# every computer is trusted: no framework means no "allow USB debugging" prompt, and the image
# holds no keys. Not on user builds, which keep adb's authorisation.
PRODUCT_SYSTEM_EXT_PROPERTIES += ro.wingsi.adb.default=0
ifneq ($(TARGET_BUILD_VARIANT),user)
# Root too, always (the owner's choice): a plain "adb root" would be refused, as LineageOS asks
# for a switch in the Settings app, which is not here.
PRODUCT_SYSTEM_EXT_PROPERTIES += ro.adb.secure=0 service.adb.root=1
endif
