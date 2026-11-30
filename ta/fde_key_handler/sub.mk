global-incdirs-y += include
global-incdirs-y += .

srcs-y += fde_key_handler_ta_entry.c
srcs-y += fde_key_handler_ta_handle.c
srcs-y += fde_key_handler_ta_v2.c

# CFG_FDE_V2_REQUIRE_RPMB=y (default), for a device whose RPMB key is
# provisioned: no usable RPMB fails every call that needs the counter, v1 keys
# included, and v2 keys sealed without the counter are refused.
#
# CFG_FDE_V2_REQUIRE_RPMB=n, only for a development device without a
# provisioned RPMB key: keys seal and unseal without the counter, and a normal
# world that blocks RPMB from the start of the boot downgrades the device to
# that, v1 keys included. See counter_state in fde_key_handler_ta_v2.c.
# CFG_FDE_TA_V1_ONLY=y builds the TA as v1, with an OP-TEE that could build v2:
# for the firmware of a stock Ubuntu Core system that converts to A/B slots
# later. Its v1 commands never touch RPMB, which a stock kernel cannot route
# without tee-supplicant, and it reports FDE_TA_VERSION_V1, so the conversion
# seals v1 handles; the conversion writes the firmware of the A/B system, with
# TA v2, whose first measured boot moves them. It is never the firmware of a
# device armed by TA v2: booting it there would take v1 handles again, so a
# device converted must not be able to boot this firmware back, as with any
# older firmware.
CFG_FDE_TA_V1_ONLY ?= n
ifeq ($(CFG_FDE_TA_V1_ONLY),y)
cflags-y += -DFDE_TA_V1_ONLY=1
$(warning CFG_FDE_TA_V1_ONLY=y: a v1 TA, for the firmware of a stock system before its conversion)
else ifneq ($(CFG_FDE_TA_V1_ONLY),n)
$(error CFG_FDE_TA_V1_ONLY must be y or n, not '$(CFG_FDE_TA_V1_ONLY)')
endif

CFG_FDE_V2_REQUIRE_RPMB ?= y
ifeq ($(CFG_FDE_V2_REQUIRE_RPMB),y)
cflags-fde_key_handler_ta_v2.c-y += -DFDE_V2_REQUIRE_RPMB=1
else ifeq ($(CFG_FDE_V2_REQUIRE_RPMB),n)
cflags-fde_key_handler_ta_v2.c-y += -DFDE_V2_REQUIRE_RPMB=0
$(warning CFG_FDE_V2_REQUIRE_RPMB=n: development build, the RPMB counter can be bypassed)
else
$(error CFG_FDE_V2_REQUIRE_RPMB must be y or n, not '$(CFG_FDE_V2_REQUIRE_RPMB)')
endif
