# SPDX-License-Identifier: MIT
# Copyright (c) 2026 RenkuOS Contributors

CC ?= gcc
HARDEN_CFLAGS = -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fPIE
HARDEN_LDFLAGS = -pie -Wl,-z,relro,-z,now
CFLAGS ?= -O2 -Wall -Wextra -std=c11 -I../include $(HARDEN_CFLAGS)
LDFLAGS ?= $(HARDEN_LDFLAGS) -ldl -lpthread -lm

all: venus_guestd guest_init

VENUS_HEADERS = $(wildcard ../include/graphics/venus/*.h)
AUDIO_ROUTE_TEST = ../tests/venus_audio_route_test.c

venus_guestd: venus_guestd.c $(wildcard venus_*.h) $(VENUS_HEADERS)
	$(CC) $(CFLAGS) -o $@ venus_guestd.c $(LDFLAGS)

guest_init: guest_init.c
	$(CC) -O2 -Wall -Wextra -Werror -std=c11 -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -static -o $@ guest_init.c

venus_audio_route_test: $(AUDIO_ROUTE_TEST) venus_guestd_audio.h $(VENUS_HEADERS)
	$(CC) $(CFLAGS) -D_GNU_SOURCE -Wno-unused-function -o $@ $< $(LDFLAGS)

check: venus_audio_route_test
	./venus_audio_route_test

clean:
	rm -f venus_guestd guest_init venus_audio_route_test

.PHONY: all check clean
