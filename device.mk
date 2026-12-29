# SPDX-License-Identifier: GPL-3.0-or-later
# HarmonyOS' runtime (Droidmony's msh, with its overlay) and what starts and looks after it.
PRODUCT_PACKAGES += \
    init.hosnext.rc \
    hosnext-boot \
    hosnext-watch \
    hosnext-msh \
    hosnext-msh.bin

# HarmonyOS' guest services, which run as root beside it (hosnext-guest follow).
PRODUCT_PACKAGES += hosnext-guest

# First-run setup and recovery (recovery/), and the install and upgrade of HarmonyOS (setup/).
PRODUCT_PACKAGES += \
    hosnext-recovery \
    hosnext-recovery-wait \
    hosnext-wifi \
    hosnext-setup

# HarmonyOS on the phone's own screen, with its touches and buttons (display/), and what its
# graphics driver has to know about the phone's (gpu/).
PRODUCT_PACKAGES += \
    hosnext-display \
    hosnext-gpu

# Sound without the framework (audio/): what audioserver waits for.
PRODUCT_PACKAGES += hosnext-audio-services

# The power HAL's hints while the screen is touched (perf/).
PRODUCT_PACKAGES += hosnext-power

# The Android apps nothing can run without zygote (remove_packages/Android.mk).
PRODUCT_PACKAGES += HosnextRemovePackages

# Opt-in slimming: nothing unless the build has HOSNEXT_SLIM set (slim/slim.mk).
$(call inherit-product, device/hosnext/slim/slim.mk)

# No Android boot animation: the screen stays on the bootloader's picture until Recovery or
# HarmonyOS draws.
PRODUCT_SYSTEM_EXT_PROPERTIES += debug.sf.nobootanimation=1

# A Mali vendor service logs every query about compression, over a thousand lines a second
# while something draws, pushing everything else out of logcat. Nothing on other GPUs uses the tag.
PRODUCT_SYSTEM_EXT_PROPERTIES += log.tag.mali_platform_hal=W

# ADB (rootdir/init.hosnext.rc): off until turned on in Recovery's Developer Options. Once on,
# every computer is trusted: no framework means no "allow USB debugging" prompt, and the image
# holds no keys. Not on user builds, which keep adb's authorisation.
PRODUCT_SYSTEM_EXT_PROPERTIES += ro.hosnext.adb.default=0
ifneq ($(TARGET_BUILD_VARIANT),user)
# Root too, always (the owner's choice): a plain "adb root" would be refused, as LineageOS asks
# for a switch in the Settings app, which is not here.
PRODUCT_SYSTEM_EXT_PROPERTIES += ro.adb.secure=0 service.adb.root=1
endif
