# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors
#
# Top-level standalone build & test entry point for renku-venus.

CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -std=c11 -D_GNU_SOURCE -Iinclude -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
LDFLAGS ?= -Wl,-z,relro,-z,now

BUILD_DIR ?= build

.PHONY: all guest libs check-security clean

all: guest libs

guest:
	$(MAKE) -C guest

libs: $(BUILD_DIR)/libvenus_transport.so $(BUILD_DIR)/libvulkan_renku_venus.so

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/libvenus_transport.so: lib/venus/venus_client.c include/graphics/venus/*.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -shared -fPIC -o $@ lib/venus/venus_client.c $(LDFLAGS) -lpthread -lm

$(BUILD_DIR)/libvulkan_renku_venus.so: lib/venus_vk/venus_vk_icd.c $(BUILD_DIR)/libvenus_transport.so include/graphics/venus/*.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -shared -fPIC -o $@ lib/venus_vk/venus_vk_icd.c -L$(BUILD_DIR) -lvenus_transport -Wl,-rpath,'$$ORIGIN' $(LDFLAGS) -lpthread -lm

check-security:
	./scripts/venus-security-ci.sh --mode strict

clean:
	$(MAKE) -C guest clean
	rm -rf $(BUILD_DIR)
