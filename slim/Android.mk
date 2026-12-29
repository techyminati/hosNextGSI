# SPDX-License-Identifier: GPL-3.0-or-later
# One module per slimming group, installing nothing: it only overrides what the group lists
# (groups.mk), as ../remove_packages does for the apps. slim.mk picks the groups.
LOCAL_PATH := $(call my-dir)
include $(LOCAL_PATH)/groups.mk

define hosnext-slim-group
include $$(CLEAR_VARS)
LOCAL_MODULE := HosnextSlim-$(1)
LOCAL_MODULE_CLASS := APPS
LOCAL_MODULE_TAGS := optional
LOCAL_OVERRIDES_PACKAGES := $$(HOSNEXT_SLIM_$(1))
LOCAL_UNINSTALLABLE_MODULE := true
LOCAL_CERTIFICATE := PRESIGNED
LOCAL_SRC_FILES := /dev/null
include $$(BUILD_PREBUILT)
endef

$(foreach g,$(HOSNEXT_SLIM_GROUPS),$(eval $(call hosnext-slim-group,$(g))))
