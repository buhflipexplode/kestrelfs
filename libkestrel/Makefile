# SPDX-License-Identifier: 0BSD
CC         ?= gcc
AR         ?= ar
INSTALL    ?= install
CFLAGS     ?= -std=c11 -O2 -Wall -Wextra -Werror
CPPFLAGS   += -I../include -I.

PREFIX     ?= /usr/local
LIBDIR     ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include

OBJS = csum.o io.o reader.o
LIB  = libkestrel.a

.PHONY: all install uninstall clean

.SUFFIXES: .c .o

all: $(LIB)

$(LIB): $(OBJS)
	$(AR) rcs $@ $(OBJS)

$(OBJS): kestrel.h ../include/kfs_format.h

.c.o:
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

install: all
	$(INSTALL) -d -m 0755 $(DESTDIR)$(LIBDIR) $(DESTDIR)$(INCLUDEDIR)
	$(INSTALL) -m 0644 $(LIB) $(DESTDIR)$(LIBDIR)/$(LIB)
	$(INSTALL) -m 0644 kestrel.h $(DESTDIR)$(INCLUDEDIR)/kestrel.h
	$(INSTALL) -m 0644 ../include/kfs_format.h $(DESTDIR)$(INCLUDEDIR)/kfs_format.h

uninstall:
	rm -f $(DESTDIR)$(LIBDIR)/$(LIB) \
	      $(DESTDIR)$(INCLUDEDIR)/kestrel.h \
	      $(DESTDIR)$(INCLUDEDIR)/kfs_format.h

clean:
	rm -f $(OBJS) $(LIB)
