# SPDX-License-Identifier: 0BSD
# KestrelFS self-contained test suite Makefile

CC       ?= gcc
CFLAGS   ?= -O2 -Wall -Wextra -Werror
C11FLAGS := -std=c11 $(CFLAGS)
GNUFLAGS := -std=gnu11 $(CFLAGS)
CPPFLAGS += -I../include -D_FILE_OFFSET_BITS=64
LDFLAGS  ?=

LIBKESTREL_DIR := ../libkestrel
LIBKESTREL_A   := $(LIBKESTREL_DIR)/libkestrel.a

BINS := abi_audit corrupt_fuzzer posix_torture fsx_kestrel \
	fsstress_kestrel crash_workload powerfail_sim protocol_model_check

.PHONY: all check clean

all: $(BINS)

$(LIBKESTREL_A):
	$(MAKE) -C $(LIBKESTREL_DIR) CC="$(CC)"

abi_audit: abi_audit.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(C11FLAGS) -pedantic $(LDFLAGS) -o $@ $<

corrupt_fuzzer: corrupt_fuzzer.c $(LIBKESTREL_A) ../include/kfs_format.h
	$(CC) $(CPPFLAGS) -I$(LIBKESTREL_DIR) $(C11FLAGS) $(LDFLAGS) -o $@ $< $(LIBKESTREL_A)

posix_torture: posix_torture.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(GNUFLAGS) $(LDFLAGS) -o $@ $<

fsx_kestrel: fsx_kestrel.c
	$(CC) $(CPPFLAGS) $(GNUFLAGS) $(LDFLAGS) -o $@ $<

fsstress_kestrel: fsstress_kestrel.c
	$(CC) $(CPPFLAGS) $(GNUFLAGS) $(LDFLAGS) -o $@ $<

crash_workload: crash_workload.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(GNUFLAGS) $(LDFLAGS) -o $@ $<

powerfail_sim: powerfail_sim.c
	$(CC) $(CPPFLAGS) $(C11FLAGS) $(LDFLAGS) -o $@ $<

protocol_model_check: model/protocol_model_check.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(C11FLAGS) -pedantic $(LDFLAGS) -o $@ $<

check: all
	./run_userspace_suite.sh

clean:
	rm -f $(BINS)
