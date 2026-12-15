# SPDX-License-Identifier: 0BSD
# Top-level build orchestrator for KestrelFS (libkestrel, progs, kernel, man, tests).

KDIR       ?= /lib/modules/$(shell uname -r)/build
CC         ?= gcc
AR         ?= ar
INSTALL    ?= install
CFLAGS     ?= -std=c11 -O2 -Wall -Wextra -Werror
LDFLAGS    ?=

PREFIX     ?= /usr/local
SBINDIR    ?= $(PREFIX)/sbin
LIBDIR     ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include
MANDIR     ?= $(PREFIX)/share/man

BUILD_DIR  := build
MODEL_SRC  := tests/model/protocol_model_check.c
MODEL_BIN  := $(BUILD_DIR)/protocol_model_check
MAN5_PAGES := man/kestrel.5
MAN8_PAGES := man/mkfs.kestrel.8 man/fsck.kestrel.8 man/dump.kestrel.8 \
	      man/tune.kestrel.8 man/resize.kestrel.8 man/scrub.kestrel.8 \
	      man/defrag.kestrel.8

.PHONY: all lib progs kernel model check-model tests check \
	install install-man install-kernel uninstall uninstall-man clean

all: lib progs kernel model

lib:
	$(MAKE) -C libkestrel CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS)"

progs: lib
	$(MAKE) -C progs CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS)"

kernel:
	$(MAKE) -C kernel KDIR="$(KDIR)" modules

$(MODEL_BIN): $(MODEL_SRC) include/kfs_format.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -pedantic -Iinclude $(MODEL_SRC) -o $@

model: $(MODEL_BIN)

check-model: model
	./$(MODEL_BIN)

tests: lib progs
	$(MAKE) -C tests CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS)"

check: progs
	$(MAKE) -C tests CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS)" check

install-man:
	$(INSTALL) -d -m 0755 $(DESTDIR)$(MANDIR)/man5 $(DESTDIR)$(MANDIR)/man8
	@for m in $(MAN5_PAGES); do \
		$(INSTALL) -m 0644 $$m $(DESTDIR)$(MANDIR)/man5/$$(basename $$m); \
	done
	@for m in $(MAN8_PAGES); do \
		$(INSTALL) -m 0644 $$m $(DESTDIR)$(MANDIR)/man8/$$(basename $$m); \
	done

uninstall-man:
	@for m in $(MAN5_PAGES); do \
		rm -f $(DESTDIR)$(MANDIR)/man5/$$(basename $$m); \
	done
	@for m in $(MAN8_PAGES); do \
		rm -f $(DESTDIR)$(MANDIR)/man8/$$(basename $$m); \
	done

install: lib progs install-man
	$(MAKE) -C libkestrel CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS)" INSTALL="$(INSTALL)" \
		DESTDIR="$(DESTDIR)" PREFIX="$(PREFIX)" \
		LIBDIR="$(LIBDIR)" INCLUDEDIR="$(INCLUDEDIR)" install
	$(MAKE) -C progs CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS)" INSTALL="$(INSTALL)" \
		DESTDIR="$(DESTDIR)" PREFIX="$(PREFIX)" \
		SBINDIR="$(SBINDIR)" install

uninstall: uninstall-man
	$(MAKE) -C libkestrel DESTDIR="$(DESTDIR)" PREFIX="$(PREFIX)" \
		LIBDIR="$(LIBDIR)" INCLUDEDIR="$(INCLUDEDIR)" uninstall
	$(MAKE) -C progs DESTDIR="$(DESTDIR)" PREFIX="$(PREFIX)" \
		SBINDIR="$(SBINDIR)" uninstall

install-kernel:
	$(MAKE) -C kernel KDIR="$(KDIR)" modules_install

clean:
	$(MAKE) -C libkestrel clean
	$(MAKE) -C progs clean
	$(MAKE) -C tests clean
	$(MAKE) -C kernel KDIR="$(KDIR)" clean
	rm -rf $(BUILD_DIR)
