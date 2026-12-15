# SPDX-License-Identifier: 0BSD
# KestrelFS userspace utilities Makefile (pure C11, warning-free)

CC       ?= gcc
AR       ?= ar
INSTALL  ?= install
CFLAGS   ?= -std=c11 -O2 -Wall -Wextra -Werror
CPPFLAGS += -I../include -I../libkestrel -D_FILE_OFFSET_BITS=64
LDFLAGS  ?=

PREFIX   ?= /usr/local
SBINDIR  ?= $(PREFIX)/sbin

LIBKESTREL_DIR := ../libkestrel
LIBKESTREL_A   := $(LIBKESTREL_DIR)/libkestrel.a
HDRS           := ../include/kfs_format.h $(LIBKESTREL_DIR)/kestrel.h

LIB_PROGS   := mkfs.kestrel fsck.kestrel dump.kestrel tune.kestrel resize.kestrel
IOCTL_PROGS := scrub.kestrel defrag.kestrel
ALL_PROGS   := $(LIB_PROGS) $(IOCTL_PROGS)

.PHONY: all install uninstall clean

all: $(ALL_PROGS)

$(LIBKESTREL_A): $(LIBKESTREL_DIR)/csum.c $(LIBKESTREL_DIR)/io.c $(LIBKESTREL_DIR)/reader.c $(HDRS)
	$(MAKE) -C $(LIBKESTREL_DIR) CC="$(CC)" AR="$(AR)" CFLAGS="$(CFLAGS)"

mkfs.kestrel: mkfs.kestrel.c $(LIBKESTREL_A) $(HDRS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ mkfs.kestrel.c $(LIBKESTREL_A)

fsck.kestrel: fsck.kestrel.c $(LIBKESTREL_A) $(HDRS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ fsck.kestrel.c $(LIBKESTREL_A)

dump.kestrel: dump.kestrel.c $(LIBKESTREL_A) $(HDRS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ dump.kestrel.c $(LIBKESTREL_A)

tune.kestrel: tune.kestrel.c $(LIBKESTREL_A) $(HDRS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tune.kestrel.c $(LIBKESTREL_A)

resize.kestrel: resize.kestrel.c $(LIBKESTREL_A) $(HDRS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ resize.kestrel.c $(LIBKESTREL_A)

scrub.kestrel: scrub.kestrel.c $(HDRS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ scrub.kestrel.c

defrag.kestrel: defrag.kestrel.c $(HDRS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ defrag.kestrel.c

install: all
	$(INSTALL) -d -m 0755 $(DESTDIR)$(SBINDIR)
	@for p in $(ALL_PROGS); do \
		$(INSTALL) -m 0755 $$p $(DESTDIR)$(SBINDIR)/$$p; \
	done

uninstall:
	@for p in $(ALL_PROGS); do \
		rm -f $(DESTDIR)$(SBINDIR)/$$p; \
	done

clean:
	rm -f $(ALL_PROGS) *.o
