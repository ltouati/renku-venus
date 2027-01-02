# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors

CC ?= gcc
HARDEN_CFLAGS = -march=x86-64 -mno-avx -mno-avx2 -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fPIE
HARDEN_LDFLAGS = -pie -Wl,-z,relro,-z,now
CFLAGS ?= -O2 -Wall -Wextra -std=c11 -I../include $(HARDEN_CFLAGS)
LDFLAGS ?= $(HARDEN_LDFLAGS) -ldl -lpthread -lm

all: venus_guestd guest_init libvenus_sync_hook.so

VENUS_HEADERS = $(wildcard ../include/graphics/venus/*.h)
AUDIO_ROUTE_TEST = ../tests/venus_audio_route_test.c
VAAPI_PKGS = libavcodec libavutil libswscale libva libva-drm
VAAPI_CFLAGS = $(shell pkg-config --cflags $(VAAPI_PKGS) 2>/dev/null)
VAAPI_LIBS = $(shell pkg-config --libs $(VAAPI_PKGS) 2>/dev/null || echo "-lavcodec -lavutil -lswscale -lva -lva-drm")

venus_guestd: venus_guestd.c $(wildcard venus_*.h) $(VENUS_HEADERS)
	$(CC) $(CFLAGS) -o $@ venus_guestd.c $(LDFLAGS)

libvenus_vaapi.so: venus_vaapi_helper.c venus_vaapi_abi.h venus_vaapi_policy.h $(VENUS_HEADERS)
	$(CC) -O2 -Wall -Wextra -std=c11 -I../include -march=x86-64 -mno-avx -mno-avx2 -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -shared -fPIC -fvisibility=hidden $(VAAPI_CFLAGS) -o $@ venus_vaapi_helper.c -Wl,-z,relro,-z,now $(VAAPI_LIBS)

libvenus_sync_hook.so: venus_sync_hook.c
	$(CC) -O2 -Wall -Wextra -Werror -std=c11 -march=x86-64 -mno-avx -mno-avx2 -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -shared -fPIC -fvisibility=hidden -o $@ venus_sync_hook.c -Wl,-z,relro,-z,now -ldl -lpthread

guest_init: guest_init.c venus_s3_helpers.h venus_seccomp.h
	$(CC) -O2 -Wall -Wextra -Werror -std=c11 -I../include -march=x86-64 -mno-avx -mno-avx2 -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -static -o $@ guest_init.c

venus_audio_route_test: $(AUDIO_ROUTE_TEST) venus_guestd_audio.h $(VENUS_HEADERS)
	$(CC) $(CFLAGS) -D_GNU_SOURCE -Wno-unused-function -o $@ $< $(LDFLAGS)

check: venus_audio_route_test
	./venus_audio_route_test

clean:
	rm -f venus_guestd guest_init libvenus_vaapi.so libvenus_sync_hook.so venus_audio_route_test

.PHONY: all check clean
