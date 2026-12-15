/* SPDX-License-Identifier: 0BSD */
/*
 * fsx_kestrel.c - Deterministic shadow-buffer filesystem data-integrity exerciser.
 *
 * Maintains an exact in-memory byte image of a target file (default 16 MiB)
 * and hammers buffered unaligned R/W, O_DIRECT aligned R/W, ftruncate,
 * fallocate (prealloc, KEEP_SIZE, PUNCH_HOLE), fsync/fdatasync, reopen, and
 * optional kernel drop_caches—verifying every read byte-for-byte against the
 * shadow buffer and dumping a minimal op replay log on any divergence.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/falloc.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define BLK_ALIGN       4096U
#define MAX_OP_LEN      (256U * 1024U)
#define HISTORY_CAP     256U

enum op_kind {
	OP_BUF_WRITE = 0,
	OP_BUF_READ,
	OP_DIO_WRITE,
	OP_DIO_READ,
	OP_TRUNCATE,
	OP_FALLOC_ALLOC,
	OP_FALLOC_KEEP,
	OP_FALLOC_PUNCH,
	OP_FSYNC,
	OP_FDATASYNC,
	OP_REOPEN,
	OP_DROP_CACHES,
};

struct op_rec {
	uint64_t     seq;
	enum op_kind kind;
	size_t       off;
	size_t       len;
	size_t       size_before;
	size_t       size_after;
};

struct fsx_ctx {
	const char   *path;
	int           buf_fd;
	int           dio_fd;
	uint8_t      *shadow;
	uint8_t      *io_buf;      /* 4KiB-aligned scratch for O_DIRECT & reads */
	size_t        max_size;
	size_t        file_size;
	uint64_t      rng;
	uint64_t      seed;
	uint64_t      op_seq;
	bool          use_odirect;
	bool          use_punch;
	bool          use_keep_size;
	bool          quiet;
	struct op_rec hist[HISTORY_CAP];
	uint64_t      counts[12];
};

static const char *op_name(enum op_kind k)
{
	switch (k) {
	case OP_BUF_WRITE:    return "BUF_WRITE";
	case OP_BUF_READ:     return "BUF_READ";
	case OP_DIO_WRITE:    return "DIO_WRITE";
	case OP_DIO_READ:     return "DIO_READ";
	case OP_TRUNCATE:     return "TRUNCATE";
	case OP_FALLOC_ALLOC: return "FALLOC_ALLOC";
	case OP_FALLOC_KEEP:  return "FALLOC_KEEP";
	case OP_FALLOC_PUNCH: return "FALLOC_PUNCH";
	case OP_FSYNC:        return "FSYNC";
	case OP_FDATASYNC:    return "FDATASYNC";
	case OP_REOPEN:       return "REOPEN";
	case OP_DROP_CACHES:  return "DROP_CACHES";
	}
	return "UNKNOWN";
}

static uint64_t rng_next(struct fsx_ctx *c)
{
	uint64_t x = c->rng ? c->rng : 0x9e3779b97f4a7c15ULL;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	c->rng = x;
	return x * 0x2545f4914f6cdd1dULL;
}

static size_t rng_range(struct fsx_ctx *c, size_t lo, size_t hi)
{
	if (hi <= lo)
		return lo;
	return lo + (size_t)(rng_next(c) % (hi - lo + 1));
}

static void record_op(struct fsx_ctx *c, enum op_kind k,
		      size_t off, size_t len, size_t sz_before, size_t sz_after)
{
	struct op_rec *r = &c->hist[c->op_seq % HISTORY_CAP];
	r->seq = c->op_seq;
	r->kind = k;
	r->off = off;
	r->len = len;
	r->size_before = sz_before;
	r->size_after = sz_after;
	c->counts[k]++;
}

static void dump_history(const struct fsx_ctx *c)
{
	uint64_t start = (c->op_seq >= HISTORY_CAP) ? (c->op_seq - HISTORY_CAP + 1) : 0;
	fprintf(stderr, "=== fsx_kestrel op log (seed=%" PRIu64 " last %" PRIu64 " ops) ===\n",
		c->seed, c->op_seq - start + 1);
	for (uint64_t s = start; s <= c->op_seq; s++) {
		const struct op_rec *r = &c->hist[s % HISTORY_CAP];
		fprintf(stderr, "  op=%" PRIu64 " %-13s off=0x%zx len=0x%zx size=0x%zx->0x%zx\n",
			r->seq, op_name(r->kind), r->off, r->len,
			r->size_before, r->size_after);
	}
}

static void die_mismatch(const struct fsx_ctx *c, const char *ctx_msg,
			 size_t off, const uint8_t *got, size_t check_len)
{
	fprintf(stderr, "\nFATAL DATA CORRUPTION: %s at op=%" PRIu64 " (seed=%" PRIu64 ")\n",
		ctx_msg, c->op_seq, c->seed);
	for (size_t i = 0; i < check_len; i++) {
		if (got[i] != c->shadow[off + i]) {
			size_t bad = off + i;
			size_t win_start = (i >= 16) ? (i - 16) : 0;
			size_t win_end = (i + 16 < check_len) ? (i + 16) : check_len;
			fprintf(stderr, "  first mismatch at file_off=0x%zx: expected=0x%02x got=0x%02x\n",
				bad, c->shadow[bad], got[i]);
			fprintf(stderr, "  expected:");
			for (size_t j = win_start; j < win_end; j++)
				fprintf(stderr, " %02x", c->shadow[off + j]);
			fprintf(stderr, "\n  actual:  ");
			for (size_t j = win_start; j < win_end; j++)
				fprintf(stderr, " %02x", got[j]);
			fprintf(stderr, "\n");
			break;
		}
	}
	dump_history(c);
	exit(1);
}

static int pwrite_all(int fd, const void *buf, size_t len, off_t off)
{
	const uint8_t *p = buf;
	while (len > 0) {
		ssize_t n = pwrite(fd, p, len, off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += (size_t)n;
		off += n;
		len -= (size_t)n;
	}
	return 0;
}

static ssize_t pread_all(int fd, void *buf, size_t len, off_t off)
{
	uint8_t *p = buf;
	size_t total = 0;
	while (len > 0) {
		ssize_t n = pread(fd, p, len, off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			break;
		p += (size_t)n;
		off += n;
		len -= (size_t)n;
		total += (size_t)n;
	}
	return (ssize_t)total;
}

/* Fill buffer with non-zero bytes stamped with op_seq so stale blocks stand out. */
static void fill_pattern(struct fsx_ctx *c, uint8_t *buf, size_t off, size_t len)
{
	uint8_t tag = (uint8_t)((c->op_seq % 251U) + 1U);
	for (size_t i = 0; i < len; i++) {
		uint8_t v = (uint8_t)((tag ^ ((off + i) * 131U) ^ ((off + i) >> 8)) & 0xffU);
		buf[i] = v ? v : tag;
	}
}

static void check_size(const struct fsx_ctx *c, const char *where)
{
	struct stat st;
	if (fstat(c->buf_fd, &st) < 0) {
		perror("fstat");
		dump_history(c);
		exit(1);
	}
	if ((size_t)st.st_size != c->file_size) {
		fprintf(stderr, "FATAL SIZE MISMATCH (%s): op=%" PRIu64 " expected=0x%zx actual=0x%jx\n",
			where, c->op_seq, c->file_size, (uintmax_t)st.st_size);
		dump_history(c);
		exit(1);
	}
}

static void try_drop_caches(struct fsx_ctx *c)
{
	if (fsync(c->buf_fd) < 0) {
		perror("fsync before drop_caches");
		dump_history(c);
		exit(1);
	}
	int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);
	if (fd >= 0) {
		if (write(fd, "3\n", 2) < 0) {
			/* Non-fatal if unprivileged outside KVM */
		}
		close(fd);
		record_op(c, OP_DROP_CACHES, 0, 0, c->file_size, c->file_size);
	}
}

static void do_reopen(struct fsx_ctx *c)
{
	close(c->buf_fd);
	if (c->dio_fd >= 0)
		close(c->dio_fd);

	c->buf_fd = open(c->path, O_RDWR);
	if (c->buf_fd < 0) {
		perror("reopen buffered");
		dump_history(c);
		exit(1);
	}
	if (c->use_odirect) {
		c->dio_fd = open(c->path, O_RDWR | O_DIRECT);
		if (c->dio_fd < 0) {
			if (errno == EINVAL) {
				c->use_odirect = false;
			} else {
				perror("reopen O_DIRECT");
				dump_history(c);
				exit(1);
			}
		}
	}
	record_op(c, OP_REOPEN, 0, 0, c->file_size, c->file_size);
}

static void op_buf_write(struct fsx_ctx *c)
{
	/* Bias 20% of writes toward small inline-range offsets to hit promotion paths. */
	size_t off, len;
	if ((rng_next(c) % 5) == 0) {
		off = rng_range(c, 0, 8192);
		len = rng_range(c, 1, 4096);
	} else {
		off = rng_range(c, 0, c->max_size - 1);
		len = rng_range(c, 1, MAX_OP_LEN);
	}
	if (off + len > c->max_size)
		len = c->max_size - off;

	fill_pattern(c, c->io_buf, off, len);

	size_t before = c->file_size;
	if (pwrite_all(c->buf_fd, c->io_buf, len, (off_t)off) < 0) {
		perror("pwrite buffered");
		dump_history(c);
		exit(1);
	}
	if (off > c->file_size)
		memset(c->shadow + c->file_size, 0, off - c->file_size);
	memcpy(c->shadow + off, c->io_buf, len);
	if (off + len > c->file_size)
		c->file_size = off + len;

	record_op(c, OP_BUF_WRITE, off, len, before, c->file_size);
}

static void op_buf_read(struct fsx_ctx *c)
{
	check_size(c, "buf_read");
	if (c->file_size == 0)
		return;
	size_t off = rng_range(c, 0, c->file_size - 1);
	size_t max_l = c->file_size - off;
	if (max_l > MAX_OP_LEN)
		max_l = MAX_OP_LEN;
	size_t len = rng_range(c, 1, max_l);

	ssize_t n = pread_all(c->buf_fd, c->io_buf, len, (off_t)off);
	if (n < 0 || (size_t)n != len) {
		fprintf(stderr, "FATAL short pread: off=0x%zx want=0x%zx got=%zd errno=%d\n",
			off, len, n, errno);
		dump_history(c);
		exit(1);
	}
	record_op(c, OP_BUF_READ, off, len, c->file_size, c->file_size);
	if (memcmp(c->io_buf, c->shadow + off, len) != 0)
		die_mismatch(c, "buffered pread", off, c->io_buf, len);
}

static void op_dio_write(struct fsx_ctx *c)
{
	if (!c->use_odirect || c->dio_fd < 0) {
		op_buf_write(c);
		return;
	}
	size_t max_blks = c->max_size / BLK_ALIGN;
	size_t blk_off = rng_range(c, 0, max_blks - 1);
	size_t max_n = max_blks - blk_off;
	if (max_n > MAX_OP_LEN / BLK_ALIGN)
		max_n = MAX_OP_LEN / BLK_ALIGN;
	size_t n_blks = rng_range(c, 1, max_n);
	size_t off = blk_off * BLK_ALIGN;
	size_t len = n_blks * BLK_ALIGN;

	fill_pattern(c, c->io_buf, off, len);

	size_t before = c->file_size;
	if (pwrite_all(c->dio_fd, c->io_buf, len, (off_t)off) < 0) {
		perror("pwrite O_DIRECT");
		dump_history(c);
		exit(1);
	}
	if (off > c->file_size)
		memset(c->shadow + c->file_size, 0, off - c->file_size);
	memcpy(c->shadow + off, c->io_buf, len);
	if (off + len > c->file_size)
		c->file_size = off + len;

	record_op(c, OP_DIO_WRITE, off, len, before, c->file_size);
}

static void op_dio_read(struct fsx_ctx *c)
{
	if (!c->use_odirect || c->dio_fd < 0 || c->file_size < BLK_ALIGN) {
		op_buf_read(c);
		return;
	}
	check_size(c, "dio_read");
	size_t full_blks = c->file_size / BLK_ALIGN;
	size_t blk_off = rng_range(c, 0, full_blks - 1);
	size_t max_n = full_blks - blk_off;
	if (max_n > MAX_OP_LEN / BLK_ALIGN)
		max_n = MAX_OP_LEN / BLK_ALIGN;
	size_t n_blks = rng_range(c, 1, max_n);
	size_t off = blk_off * BLK_ALIGN;
	size_t len = n_blks * BLK_ALIGN;

	ssize_t n = pread_all(c->dio_fd, c->io_buf, len, (off_t)off);
	if (n < 0 || (size_t)n != len) {
		fprintf(stderr, "FATAL short O_DIRECT pread: off=0x%zx want=0x%zx got=%zd errno=%d\n",
			off, len, n, errno);
		dump_history(c);
		exit(1);
	}
	record_op(c, OP_DIO_READ, off, len, c->file_size, c->file_size);
	if (memcmp(c->io_buf, c->shadow + off, len) != 0)
		die_mismatch(c, "O_DIRECT pread", off, c->io_buf, len);
}

static void op_truncate(struct fsx_ctx *c)
{
	size_t new_sz;
	uint64_t r = rng_next(c) % 10;
	if (r == 0)
		new_sz = 0;
	else if (r <= 2)
		new_sz = rng_range(c, 1, 4096);
	else
		new_sz = rng_range(c, 0, c->max_size);

	size_t before = c->file_size;
	if (ftruncate(c->buf_fd, (off_t)new_sz) < 0) {
		perror("ftruncate");
		dump_history(c);
		exit(1);
	}
	if (new_sz > before)
		memset(c->shadow + before, 0, new_sz - before);
	c->file_size = new_sz;
	record_op(c, OP_TRUNCATE, 0, new_sz, before, c->file_size);
}

static void op_fallocate(struct fsx_ctx *c, enum op_kind kind)
{
	int mode = 0;
	if (kind == OP_FALLOC_KEEP) {
		if (!c->use_keep_size)
			return;
		mode = FALLOC_FL_KEEP_SIZE;
	} else if (kind == OP_FALLOC_PUNCH) {
		if (!c->use_punch || c->file_size == 0)
			return;
		mode = FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE;
	}

	size_t off, len;
	if (kind == OP_FALLOC_PUNCH) {
		off = rng_range(c, 0, c->file_size - 1);
		size_t max_l = c->file_size - off;
		if (max_l > MAX_OP_LEN)
			max_l = MAX_OP_LEN;
		len = rng_range(c, 1, max_l);
	} else {
		off = rng_range(c, 0, c->max_size - 1);
		len = rng_range(c, 1, MAX_OP_LEN);
		if (off + len > c->max_size)
			len = c->max_size - off;
	}

	size_t before = c->file_size;
	if (fallocate(c->buf_fd, mode, (off_t)off, (off_t)len) < 0) {
		if (errno == EOPNOTSUPP) {
			if (kind == OP_FALLOC_PUNCH)
				c->use_punch = false;
			else if (kind == OP_FALLOC_KEEP)
				c->use_keep_size = false;
			return;
		}
		perror("fallocate");
		dump_history(c);
		exit(1);
	}

	if (kind == OP_FALLOC_PUNCH) {
		size_t end = (off + len > c->file_size) ? c->file_size : (off + len);
		if (end > off)
			memset(c->shadow + off, 0, end - off);
	} else if (kind == OP_FALLOC_ALLOC) {
		if (off + len > c->file_size) {
			memset(c->shadow + c->file_size, 0, (off + len) - c->file_size);
			c->file_size = off + len;
		}
	}
	record_op(c, kind, off, len, before, c->file_size);
}

static void full_verify(struct fsx_ctx *c, const char *label)
{
	check_size(c, label);
	size_t off = 0;
	while (off < c->file_size) {
		size_t chunk = c->file_size - off;
		if (chunk > MAX_OP_LEN)
			chunk = MAX_OP_LEN;
		ssize_t n = pread_all(c->buf_fd, c->io_buf, chunk, (off_t)off);
		if (n < 0 || (size_t)n != chunk) {
			fprintf(stderr, "FATAL full_verify (%s) short read at 0x%zx\n", label, off);
			dump_history(c);
			exit(1);
		}
		if (memcmp(c->io_buf, c->shadow + off, chunk) != 0)
			die_mismatch(c, label, off, c->io_buf, chunk);
		off += chunk;
	}
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
			"usage: fsx_kestrel <file> [--ops N] [--max-size BYTES] [--seed S]\n"
			"       [--no-odirect] [--no-punch] [--sync-every N] [--drop-caches-every N]\n"
			"       [--reopen-every N] [--quiet]\n");
		return 2;
	}

	struct fsx_ctx c;
	memset(&c, 0, sizeof(c));
	c.path = argv[1];
	c.buf_fd = -1;
	c.dio_fd = -1;
	c.max_size = 16U * 1024U * 1024U;
	c.seed = 20261215ULL;
	c.use_odirect = true;
	c.use_punch = true;
	c.use_keep_size = true;

	uint64_t total_ops = 5000;
	uint64_t sync_every = 250;
	uint64_t drop_every = 1000;
	uint64_t reopen_every = 500;

	for (int i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--ops") == 0 && i + 1 < argc)
			total_ops = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--max-size") == 0 && i + 1 < argc)
			c.max_size = (size_t)strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc)
			c.seed = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--no-odirect") == 0)
			c.use_odirect = false;
		else if (strcmp(argv[i], "--no-punch") == 0)
			c.use_punch = false;
		else if (strcmp(argv[i], "--sync-every") == 0 && i + 1 < argc)
			sync_every = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--drop-caches-every") == 0 && i + 1 < argc)
			drop_every = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--reopen-every") == 0 && i + 1 < argc)
			reopen_every = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--quiet") == 0)
			c.quiet = true;
		else {
			fprintf(stderr, "unknown option: %s\n", argv[i]);
			return 2;
		}
	}

	c.max_size = (c.max_size / BLK_ALIGN) * BLK_ALIGN;
	if (c.max_size < 65536) {
		fprintf(stderr, "error: --max-size must be >= 65536\n");
		return 2;
	}
	c.rng = c.seed;

	c.shadow = calloc(1, c.max_size);
	if (!c.shadow || posix_memalign((void **)&c.io_buf, BLK_ALIGN, MAX_OP_LEN) != 0) {
		fprintf(stderr, "error: out of memory\n");
		return 1;
	}

	c.buf_fd = open(c.path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (c.buf_fd < 0) {
		perror(c.path);
		return 1;
	}
	if (c.use_odirect) {
		c.dio_fd = open(c.path, O_RDWR | O_DIRECT);
		if (c.dio_fd < 0 && errno == EINVAL)
			c.use_odirect = false;
	}

	for (c.op_seq = 0; c.op_seq < total_ops; c.op_seq++) {
		if (sync_every > 0 && c.op_seq > 0 && (c.op_seq % sync_every) == 0) {
			if ((c.op_seq / sync_every) % 2 == 0) {
				if (fsync(c.buf_fd) < 0) { perror("fsync"); return 1; }
				record_op(&c, OP_FSYNC, 0, 0, c.file_size, c.file_size);
			} else {
				if (fdatasync(c.buf_fd) < 0) { perror("fdatasync"); return 1; }
				record_op(&c, OP_FDATASYNC, 0, 0, c.file_size, c.file_size);
			}
		}
		if (reopen_every > 0 && c.op_seq > 0 && (c.op_seq % reopen_every) == 0)
			do_reopen(&c);
		if (drop_every > 0 && c.op_seq > 0 && (c.op_seq % drop_every) == 0) {
			try_drop_caches(&c);
			full_verify(&c, "post_drop_caches");
		}

		uint64_t pick = rng_next(&c) % 100;
		if (pick < 30)
			op_buf_write(&c);
		else if (pick < 52)
			op_buf_read(&c);
		else if (pick < 66)
			op_dio_write(&c);
		else if (pick < 76)
			op_dio_read(&c);
		else if (pick < 84)
			op_truncate(&c);
		else if (pick < 90)
			op_fallocate(&c, OP_FALLOC_ALLOC);
		else if (pick < 94)
			op_fallocate(&c, OP_FALLOC_KEEP);
		else
			op_fallocate(&c, OP_FALLOC_PUNCH);
	}

	/* Final cold verification pass */
	try_drop_caches(&c);
	full_verify(&c, "final_cold_verify");

	if (!c.quiet) {
		printf("[fsx_kestrel] PASSED ops=%" PRIu64 " seed=%" PRIu64
		       " final_size=%zu buf_rw=%" PRIu64 "/%" PRIu64
		       " dio_rw=%" PRIu64 "/%" PRIu64
		       " trunc=%" PRIu64 " falloc=%" PRIu64 "/%" PRIu64 "/%" PRIu64
		       " sync=%" PRIu64 " drop=%" PRIu64 "\n",
		       total_ops, c.seed, c.file_size,
		       c.counts[OP_BUF_WRITE], c.counts[OP_BUF_READ],
		       c.counts[OP_DIO_WRITE], c.counts[OP_DIO_READ],
		       c.counts[OP_TRUNCATE],
		       c.counts[OP_FALLOC_ALLOC], c.counts[OP_FALLOC_KEEP], c.counts[OP_FALLOC_PUNCH],
		       c.counts[OP_FSYNC] + c.counts[OP_FDATASYNC],
		       c.counts[OP_DROP_CACHES]);
	}

	close(c.buf_fd);
	if (c.dio_fd >= 0)
		close(c.dio_fd);
	free(c.io_buf);
	free(c.shadow);
	return 0;
}
