# SPDX-License-Identifier: GPL-3.0-or-later
# Opt-in slimming, off unless HOSNEXT_SLIM is set in the environment of the build:
#   HOSNEXT_SLIM=all m systemimage             every group but radios and tools
#   HOSNEXT_SLIM="virt mainline" m systemimage  only those (to bisect)
#   HOSNEXT_SLIM="all radios tools" m ...      everything
# Groups: groups.mk, and daemons for the rc that can stop unused services.
include device/hosnext/slim/groups.mk

hosnext_slim := $(HOSNEXT_SLIM)
ifneq ($(filter all,$(hosnext_slim)),)
hosnext_slim += virt mainline media art framework fonts daemons
endif
hosnext_slim := $(sort $(filter-out all,$(hosnext_slim)))

ifneq ($(filter-out $(HOSNEXT_SLIM_GROUPS) daemons,$(hosnext_slim)),)
$(error HOSNEXT_SLIM: no such group: $(filter-out $(HOSNEXT_SLIM_GROUPS) daemons,$(hosnext_slim)))
endif

PRODUCT_PACKAGES += $(addprefix HosnextSlim-,$(filter $(HOSNEXT_SLIM_GROUPS),$(hosnext_slim)))
ifneq ($(filter daemons,$(hosnext_slim)),)
PRODUCT_PACKAGES += init.hosnext-slim.rc
endif
