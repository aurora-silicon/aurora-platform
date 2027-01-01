# SPDX-License-Identifier: MIT
PREFIX ?= /usr
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin
LIBDIR ?= $(PREFIX)/lib
SYSCONFDIR ?= /etc
BUILDDIR ?= .
CC ?= cc

WARN_CFLAGS := -Wall -Wextra -Werror -Wpedantic -Wshadow -Wformat=2 -Wstrict-prototypes
CFLAGS ?= -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2
override ALL_CFLAGS := -std=gnu11 $(WARN_CFLAGS) $(CFLAGS)
LDFLAGS ?=
LDLIBS ?= -lpthread

CORE_SRCS := \
	src/config.c \
	src/metrics.c \
	src/tuning.c \
	src/fs_swap.c \
	src/policy.c \
	src/status.c \
	src/daemon.c

HDRS := src/pager.h

BIN := $(BUILDDIR)/aurora-pagerd
TEST_BIN := $(BUILDDIR)/test_pager

.PHONY: all check install clean

all: $(BIN)

$(BIN): $(CORE_SRCS) src/main.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(ALL_CFLAGS) $(LDFLAGS) $(CORE_SRCS) src/main.c -o $@ $(LDLIBS)

$(TEST_BIN): $(CORE_SRCS) tests/test_pager.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(ALL_CFLAGS) -Isrc $(LDFLAGS) $(CORE_SRCS) tests/test_pager.c -o $@ $(LDLIBS)

check: $(TEST_BIN)
	$(TEST_BIN)

install: $(BIN)
	install -Dm755 $(BIN) $(DESTDIR)$(BINDIR)/aurora-pagerd
	install -Dm644 aurora-pagerd.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-pagerd.service
	sed -i 's|/usr/bin/aurora-pagerd|$(BINDIR)/aurora-pagerd|g' \
		$(DESTDIR)$(LIBDIR)/systemd/system/aurora-pagerd.service
	install -Dm644 aurora-pagerd-zram-fallback.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-pagerd-zram-fallback.service
	sed -i 's|/usr/bin/aurora-pagerd|$(BINDIR)/aurora-pagerd|g' \
		$(DESTDIR)$(LIBDIR)/systemd/system/aurora-pagerd-zram-fallback.service
	install -dm755 $(DESTDIR)$(LIBDIR)/systemd/system/multi-user.target.wants
	ln -sfn ../aurora-pagerd-zram-fallback.service \
		$(DESTDIR)$(LIBDIR)/systemd/system/multi-user.target.wants/aurora-pagerd-zram-fallback.service
	install -Dm644 20-modules.conf $(DESTDIR)$(LIBDIR)/systemd/system/aurora-pagerd.service.d/20-modules.conf
	install -Dm644 90-aurora-pagerd.preset $(DESTDIR)$(LIBDIR)/systemd/system-preset/90-aurora-pagerd.preset
	install -Dm644 90-aurora-pagerd-zram.conf $(DESTDIR)$(LIBDIR)/systemd/zram-generator.conf.d/90-aurora-pagerd.conf
	install -Dm644 pager.conf $(DESTDIR)$(SYSCONFDIR)/aurora/pager.conf
	install -Dm644 README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-memory-pager/README.md

clean:
	rm -f $(BIN) $(TEST_BIN)
