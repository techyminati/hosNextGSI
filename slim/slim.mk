# SPDX-License-Identifier: GPL-3.0-or-later
# Opt-in slimming, off unless WINGSI_SLIM is set in the environment of the build:
#   WINGSI_SLIM=all m systemimage             every group but radios and tools
#   WINGSI_SLIM="virt mainline" m systemimage  only those (to bisect)
#   WINGSI_SLIM="all radios tools" m ...      everything
# Groups: groups.mk, and daemons for the rc that can stop unused services.
include device/wingsi/slim/groups.mk

wingsi_slim := $(WINGSI_SLIM)
ifneq ($(filter all,$(wingsi_slim)),)
wingsi_slim += virt mainline media art framework fonts daemons
endif
wingsi_slim := $(sort $(filter-out all,$(wingsi_slim)))

ifneq ($(filter-out $(WINGSI_SLIM_GROUPS) daemons,$(wingsi_slim)),)
$(error WINGSI_SLIM: no such group: $(filter-out $(WINGSI_SLIM_GROUPS) daemons,$(wingsi_slim)))
endif

PRODUCT_PACKAGES += $(addprefix IdroidSlim-,$(filter $(WINGSI_SLIM_GROUPS),$(wingsi_slim)))
ifneq ($(filter daemons,$(wingsi_slim)),)
PRODUCT_PACKAGES += init.wingsi-slim.rc
endif
