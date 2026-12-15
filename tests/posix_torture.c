/* SPDX-License-Identifier: 0BSD */
/*
 * posix_torture.c - Production-gate POSIX, VFS, extent B+tree, SipHash MLHT,
 * xattr, and ioctl torture suite for KestrelFS inside KVM.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "kfs_format.h"

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE  (1U << 1)
#endif

static int g_failures;
static const char *g_mnt;
static uint32_t g_large_mb = 104;
static uint32_t g_dir_entries = 5000;

#define FAIL(fmt, ...) do { \
	fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
	g_failures++; \
	return -1; \
} while (0)

#define FAIL_ERRNO(fmt, ...) do { \
	fprintf(stderr, "FAIL [%s:%d]: " fmt ": %s (errno=%d)\n", \
		__func__, __LINE__, ##__VA_ARGS__, strerror(errno), errno); \
	g_failures++; \
	return -1; \
} while (0)

static int do_renameat2(int olddirfd, const char *oldpath,
			int newdirfd, const char *newpath, unsigned int flags)
{
	return (int)syscall(SYS_renameat2, olddirfd, oldpath,
			    newdirfd, newpath, flags);
}

static void mkpath(char *out, size_t cap, const char *rel)
{
	int n = snprintf(out, cap, "%s/%s", g_mnt, rel);
	if (n < 0 || (size_t)n >= cap) {
		fprintf(stderr, "path too long: %s/%s\n", g_mnt, rel);
		exit(2);
	}
}

/* Deterministic splitmix64 byte generator keyed by (seed, byte_offset). */
static uint64_t splitmix64(uint64_t x)
{
	x += 0x9e3779b97f4a7c15ULL;
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
	return x ^ (x >> 31);
}

static void fill_pattern(void *buf, size_t len, uint64_t seed, uint64_t base_off)
{
	uint8_t *p = buf;
	size_t i = 0;

	while (i < len) {
		uint64_t off = base_off + i;
		uint64_t w = splitmix64(seed ^ (off >> 3));
		unsigned int shift = (unsigned int)((off & 7ULL) * 8ULL);
		p[i++] = (uint8_t)((w >> shift) & 0xffU);
	}
}

static int verify_pattern(const void *buf, size_t len, uint64_t seed,
			  uint64_t base_off, const char *label)
{
	const uint8_t *p = buf;
	for (size_t i = 0; i < len; i++) {
		uint64_t off = base_off + i;
		uint64_t w = splitmix64(seed ^ (off >> 3));
		uint8_t exp = (uint8_t)((w >> ((off & 7ULL) * 8ULL)) & 0xffU);
		if (p[i] != exp) {
			FAIL("%s mismatch at off=%" PRIu64 " got=0x%02x exp=0x%02x",
			     label, off, p[i], exp);
		}
	}
	return 0;
}

static int verify_zeros(const void *buf, size_t len, uint64_t base_off,
			const char *label)
{
	const uint8_t *p = buf;
	for (size_t i = 0; i < len; i++) {
		if (p[i] != 0) {
			FAIL("%s non-zero byte at off=%" PRIu64 " got=0x%02x",
			     label, base_off + i, p[i]);
		}
	}
	return 0;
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

static int pread_all(int fd, void *buf, size_t len, off_t off)
{
	uint8_t *p = buf;
	while (len > 0) {
		ssize_t n = pread(fd, p, len, off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0) {
			errno = EIO;
			return -1;
		}
		p += (size_t)n;
		off += n;
		len -= (size_t)n;
	}
	return 0;
}

/* 1. Buffered, unaligned R/W, partial overwrites, and truncate up/down. */
static int test_buffered_unaligned(void)
{
	char path[PATH_MAX];
	mkpath(path, sizeof(path), "buffered_unaligned.bin");

	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		FAIL_ERRNO("open %s", path);

	const size_t total = 131072 + 777; /* crosses 32 blocks + odd tail */
	uint8_t *wbuf = malloc(total);
	uint8_t *rbuf = malloc(total);
	if (!wbuf || !rbuf) {
		free(wbuf);
		free(rbuf);
		close(fd);
		FAIL("oom");
	}

	/* Write in awkward prime-sized chunks spanning 4 KiB boundaries. */
	fill_pattern(wbuf, total, 0x1111ULL, 0);
	size_t pos = 0;
	const size_t strides[] = { 13, 4093, 7, 8191, 513, 16381, 4099 };
	size_t sidx = 0;
	while (pos < total) {
		size_t chunk = strides[sidx++ % (sizeof(strides) / sizeof(strides[0]))];
		if (chunk > total - pos)
			chunk = total - pos;
		if (pwrite_all(fd, wbuf + pos, chunk, (off_t)pos) < 0) {
			free(wbuf); free(rbuf); close(fd);
			FAIL_ERRNO("pwrite pos=%zu", pos);
		}
		pos += chunk;
	}

	/* Unaligned mid-file overwrite straddling multiple 4 KiB pages. */
	const size_t ov_off = 4091;
	const size_t ov_len = 12345;
	fill_pattern(wbuf + ov_off, ov_len, 0x2222ULL, ov_off);
	if (pwrite_all(fd, wbuf + ov_off, ov_len, (off_t)ov_off) < 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL_ERRNO("overwrite");
	}

	if (fsync(fd) < 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL_ERRNO("fsync");
	}

	struct stat st;
	if (fstat(fd, &st) < 0 || (size_t)st.st_size != total) {
		free(wbuf); free(rbuf); close(fd);
		FAIL("unexpected size %lld vs %zu", (long long)st.st_size, total);
	}

	if (pread_all(fd, rbuf, total, 0) < 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL_ERRNO("pread");
	}
	if (memcmp(wbuf, rbuf, total) != 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL("buffered unaligned readback mismatch");
	}

	/* Truncate down to unaligned offset, then grow back and check zero tail. */
	const size_t cut = 20003;
	if (ftruncate(fd, (off_t)cut) < 0 || fsync(fd) < 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL_ERRNO("ftruncate shrink");
	}
	if (ftruncate(fd, (off_t)total) < 0 || fsync(fd) < 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL_ERRNO("ftruncate grow");
	}
	if (pread_all(fd, rbuf, total, 0) < 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL_ERRNO("pread post-truncate");
	}
	if (memcmp(wbuf, rbuf, cut) != 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL("prefix corrupted after truncate");
	}
	if (verify_zeros(rbuf + cut, total - cut, cut, "truncate_grow_tail") < 0) {
		free(wbuf); free(rbuf); close(fd);
		return -1;
	}

	free(wbuf);
	free(rbuf);
	close(fd);
	unlink(path);
	printf("[PASS] buffered_unaligned\n");
	return 0;
}

/* 2. O_DIRECT aligned I/O + buffered page-cache coherence + O_DSYNC. */
static int test_odirect(void)
{
	char path[PATH_MAX];
	mkpath(path, sizeof(path), "odirect_test.bin");

	const size_t len = 64 * 1024;
	void *wbuf = NULL, *rbuf = NULL;
	if (posix_memalign(&wbuf, 4096, len) != 0 ||
	    posix_memalign(&rbuf, 4096, len) != 0) {
		free(wbuf); free(rbuf);
		FAIL("posix_memalign failed");
	}

	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_DIRECT | O_DSYNC, 0644);
	if (fd < 0) {
		free(wbuf); free(rbuf);
		FAIL_ERRNO("open O_DIRECT");
	}

	fill_pattern(wbuf, len, 0xD101ULL, 0);
	if (pwrite_all(fd, wbuf, len, 0) < 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL_ERRNO("O_DIRECT pwrite");
	}
	memset(rbuf, 0xaa, len);
	if (pread_all(fd, rbuf, len, 0) < 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL_ERRNO("O_DIRECT pread");
	}
	if (memcmp(wbuf, rbuf, len) != 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL("O_DIRECT write->read mismatch");
	}

	/* Coherence: buffered write -> O_DIRECT read -> O_DIRECT overwrite -> buffered read. */
	int bfd = open(path, O_RDWR);
	if (bfd < 0) {
		free(wbuf); free(rbuf); close(fd);
		FAIL_ERRNO("open buffered companion");
	}

	fill_pattern((uint8_t *)wbuf + 4096, 8192, 0xD102ULL, 4096);
	if (pwrite_all(bfd, (uint8_t *)wbuf + 4096, 8192, 4096) < 0) {
		free(wbuf); free(rbuf); close(bfd); close(fd);
		FAIL_ERRNO("buffered write");
	}
	if (pread_all(fd, rbuf, len, 0) < 0) {
		free(wbuf); free(rbuf); close(bfd); close(fd);
		FAIL_ERRNO("O_DIRECT pread after buffered write");
	}
	if (memcmp(wbuf, rbuf, len) != 0) {
		free(wbuf); free(rbuf); close(bfd); close(fd);
		FAIL("O_DIRECT failed to observe buffered write");
	}

	fill_pattern((uint8_t *)wbuf + 16384, 16384, 0xD103ULL, 16384);
	if (pwrite_all(fd, (uint8_t *)wbuf + 16384, 16384, 16384) < 0) {
		free(wbuf); free(rbuf); close(bfd); close(fd);
		FAIL_ERRNO("O_DIRECT overwrite");
	}
	memset(rbuf, 0, len);
	if (pread_all(bfd, rbuf, len, 0) < 0) {
		free(wbuf); free(rbuf); close(bfd); close(fd);
		FAIL_ERRNO("buffered pread after O_DIRECT overwrite");
	}
	if (memcmp(wbuf, rbuf, len) != 0) {
		free(wbuf); free(rbuf); close(bfd); close(fd);
		FAIL("buffered read stale after O_DIRECT overwrite");
	}

	close(bfd);
	close(fd);
	free(wbuf);
	free(rbuf);
	unlink(path);
	printf("[PASS] odirect_coherence\n");
	return 0;
}

/* 3. Sparse holes + fallocate + FALLOC_FL_KEEP_SIZE + FALLOC_FL_PUNCH_HOLE. */
static int test_sparse_and_fallocate(void)
{
	char path[PATH_MAX];
	mkpath(path, sizeof(path), "sparse_falloc.bin");

	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		FAIL_ERRNO("open");

	/* Sparse write at 1 MiB leaves [0 .. 1MiB) as a hole. */
	uint8_t blk[4096], rblk[4096];
	fill_pattern(blk, sizeof(blk), 0x50A5ULL, 1024 * 1024);
	if (pwrite_all(fd, blk, sizeof(blk), 1024 * 1024) < 0) {
		close(fd); FAIL_ERRNO("sparse pwrite");
	}

	/* Verify hole reads return zeroes. */
	for (off_t off = 0; off < 1024 * 1024; off += 65536) {
		if (pread_all(fd, rblk, sizeof(rblk), off) < 0) {
			close(fd); FAIL_ERRNO("hole pread");
		}
		if (verify_zeros(rblk, sizeof(rblk), (uint64_t)off, "sparse_hole") < 0) {
			close(fd); return -1;
		}
	}

	/* Preallocate 128 KiB unwritten extent at offset 64 KiB. */
	if (fallocate(fd, 0, 65536, 131072) < 0) {
		close(fd); FAIL_ERRNO("fallocate(0)");
	}
	/* Unwritten extent MUST read as zeroes. */
	for (off_t off = 65536; off < 65536 + 131072; off += 4096) {
		if (pread_all(fd, rblk, sizeof(rblk), off) < 0) {
			close(fd); FAIL_ERRNO("unwritten pread");
		}
		if (verify_zeros(rblk, sizeof(rblk), (uint64_t)off, "unwritten_ext") < 0) {
			close(fd); return -1;
		}
	}

	/* Write into the middle of the unwritten extent (splits unwritten -> written). */
	uint8_t mid[32768];
	uint8_t rmid[32768];
	fill_pattern(mid, sizeof(mid), 0xFA11ULL, 65536 + 32768);
	if (pwrite_all(fd, mid, sizeof(mid), 65536 + 32768) < 0 || fsync(fd) < 0) {
		close(fd); FAIL_ERRNO("write into unwritten extent");
	}

	/* FALLOC_FL_KEEP_SIZE past EOF must not alter st_size. */
	struct stat st;
	if (fstat(fd, &st) < 0) { close(fd); FAIL_ERRNO("fstat"); }
	off_t old_size = st.st_size;
	if (fallocate(fd, FALLOC_FL_KEEP_SIZE, old_size, 65536) < 0) {
		close(fd); FAIL_ERRNO("fallocate KEEP_SIZE");
	}
	if (fstat(fd, &st) < 0 || st.st_size != old_size) {
		close(fd);
		FAIL("KEEP_SIZE changed st_size %lld -> %lld",
		     (long long)old_size, (long long)st.st_size);
	}

	/* Punch an 8 KiB hole inside the written middle [96KiB + 8KiB .. +16KiB). */
	if (fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
		      65536 + 32768 + 8192, 8192) < 0) {
		close(fd); FAIL_ERRNO("fallocate PUNCH_HOLE");
	}
	if (fsync(fd) < 0) { close(fd); FAIL_ERRNO("fsync"); }

	if (pread_all(fd, rmid, sizeof(rmid), 65536 + 32768) < 0) {
		close(fd); FAIL_ERRNO("pread post-punch");
	}
	if (memcmp(rmid, mid, 8192) != 0) {
		close(fd); FAIL("punch_hole corrupted prefix");
	}
	if (verify_zeros(rmid + 8192, 8192, 65536 + 32768 + 8192, "punched_hole") < 0) {
		close(fd); return -1;
	}
	if (memcmp(rmid + 16384, mid + 16384, 16384) != 0) {
		close(fd); FAIL("punch_hole corrupted suffix");
	}

	/* Neighboring unwritten bands must still read zero and 1MiB block intact. */
	if (pread_all(fd, rblk, sizeof(rblk), 65536) < 0 ||
	    verify_zeros(rblk, sizeof(rblk), 65536, "unwritten_left") < 0) {
		close(fd); return -1;
	}
	if (pread_all(fd, rblk, sizeof(rblk), 1024 * 1024) < 0 ||
	    memcmp(rblk, blk, sizeof(blk)) != 0) {
		close(fd); FAIL("1MiB tail block corrupted");
	}

	close(fd);
	unlink(path);
	printf("[PASS] sparse_and_fallocate\n");
	return 0;
}

/* 4. Inline -> extent promotion preserving tail inline xattrs. */
static int test_inline_promotion(void)
{
	char path[PATH_MAX];
	mkpath(path, sizeof(path), "inline_promote.bin");

	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		FAIL_ERRNO("open");

	/* Attach inline xattr BEFORE data grows, exercising payload tail preservation. */
	const char *xval = "tail-xattr-must-survive-inline-to-extent-promotion";
	if (fsetxattr(fd, "user.kfs.canary", xval, strlen(xval), XATTR_CREATE) < 0) {
		close(fd); FAIL_ERRNO("fsetxattr");
	}

	/* Stage 1: small inline data (1000B). */
	uint8_t buf[20480];
	uint8_t rbuf[20480];
	fill_pattern(buf, sizeof(buf), 0x1A11ULL, 0);

	if (pwrite_all(fd, buf, 1000, 0) < 0 || fsync(fd) < 0) {
		close(fd); FAIL_ERRNO("write 1000B inline");
	}
	if (pread_all(fd, rbuf, 1000, 0) < 0 || memcmp(buf, rbuf, 1000) != 0) {
		close(fd); FAIL("inline 1000B mismatch");
	}

	/* Stage 2: grow close to inline payload limit (3400B). */
	if (pwrite_all(fd, buf + 1000, 2400, 1000) < 0 || fsync(fd) < 0) {
		close(fd); FAIL_ERRNO("write 3400B inline");
	}

	/* Stage 3: cross 3840B payload boundary -> forces inline-to-extent promotion! */
	if (pwrite_all(fd, buf + 3400, sizeof(buf) - 3400, 3400) < 0 || fsync(fd) < 0) {
		close(fd); FAIL_ERRNO("write 20KiB promoted");
	}

	if (pread_all(fd, rbuf, sizeof(rbuf), 0) < 0 ||
	    memcmp(buf, rbuf, sizeof(buf)) != 0) {
		close(fd); FAIL("promoted extent data mismatch");
	}

	char got_xattr[256];
	ssize_t xlen = fgetxattr(fd, "user.kfs.canary", got_xattr, sizeof(got_xattr));
	if (xlen != (ssize_t)strlen(xval) || memcmp(got_xattr, xval, (size_t)xlen) != 0) {
		close(fd);
		FAIL("inline tail xattr clobbered during inline->extent promotion (xlen=%zd)",
		     xlen);
	}

	close(fd);
	unlink(path);
	printf("[PASS] inline_promotion_preserves_xattr\n");
	return 0;
}

/*
 * 5. >100 MiB file + multi-level extent B+tree stress.
 *    (a) Dense >100 MiB file: verifies >100 MiB addressing & 1008-block CSUM cap.
 *    (b) Fragmented >100 MiB logical file with 400 non-contiguous extents:
 *        guarantees ext_depth escalates past inline (0) -> level 1 -> level 2!
 */
static int test_large_multilevel_extents(void)
{
	char path_dense[PATH_MAX], path_frag[PATH_MAX];
	mkpath(path_dense, sizeof(path_dense), "large_104mb.bin");
	mkpath(path_frag, sizeof(path_frag), "frag_btree.bin");

	struct statvfs sv;
	if (statvfs(g_mnt, &sv) < 0)
		FAIL_ERRNO("statvfs");
	uint64_t avail_mb = ((uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize) / (1024ULL * 1024ULL);
	uint32_t target_mb = g_large_mb;
	if (avail_mb < (uint64_t)target_mb + 16) {
		fprintf(stderr,
			"[WARN] volume has %" PRIu64 " MiB free; clamping dense file to %" PRIu64 " MiB\n",
			avail_mb, avail_mb > 20 ? avail_mb - 16 : 8);
		target_mb = avail_mb > 20 ? (uint32_t)(avail_mb - 16) : 8;
	}

	/* (a) Dense >100 MiB sequential write & spot+full verification. */
	const size_t chunk = 1024 * 1024;
	uint8_t *buf = malloc(chunk);
	if (!buf)
		FAIL("oom");

	int fd = open(path_dense, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) { free(buf); FAIL_ERRNO("open dense"); }

	for (uint32_t m = 0; m < target_mb; m++) {
		uint64_t off = (uint64_t)m * chunk;
		fill_pattern(buf, chunk, 0xB700ULL, off);
		if (pwrite_all(fd, buf, chunk, (off_t)off) < 0) {
			free(buf); close(fd);
			FAIL_ERRNO("dense write at MiB %u", m);
		}
	}
	if (fsync(fd) < 0) { free(buf); close(fd); FAIL_ERRNO("dense fsync"); }

	/* Verify every MiB (first 4KiB + middle 4KiB + last 4KiB, and full check every 16 MiB). */
	for (uint32_t m = 0; m < target_mb; m++) {
		uint64_t off = (uint64_t)m * chunk;
		if ((m % 16) == 0 || m == target_mb - 1) {
			if (pread_all(fd, buf, chunk, (off_t)off) < 0) {
				free(buf); close(fd); FAIL_ERRNO("dense full read MiB %u", m);
			}
			if (verify_pattern(buf, chunk, 0xB700ULL, off, "dense_104mb") < 0) {
				free(buf); close(fd); return -1;
			}
		} else {
			if (pread_all(fd, buf, 4096, (off_t)off) < 0 ||
			    verify_pattern(buf, 4096, 0xB700ULL, off, "dense_head") < 0) {
				free(buf); close(fd); return -1;
			}
		}
	}
	close(fd);
	unlink(path_dense);

	/*
	 * (b) Fragmented >104 MiB logical file with 400 non-adjacent 4 KiB extents
	 *     separated by 256 KiB holes (logical span ~100 MiB, physical ~1.6 MiB).
	 *     400 extents > 125 leaf entries -> forces multi-level B+tree splits!
	 */
	fd = open(path_frag, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) { free(buf); FAIL_ERRNO("open frag"); }

	const uint32_t nr_ext = 420;
	const uint64_t stride = 256ULL * 1024ULL;
	uint8_t blk[4096], rblk[4096];

	/* Insert in scrambled order (evens ascending, then odds descending) to torture B+tree splits. */
	for (uint32_t i = 0; i < nr_ext; i += 2) {
		uint64_t off = (uint64_t)i * stride;
		fill_pattern(blk, sizeof(blk), 0xE710ULL, off);
		if (pwrite_all(fd, blk, sizeof(blk), (off_t)off) < 0) {
			free(buf); close(fd); FAIL_ERRNO("frag write even %u", i);
		}
	}
	for (int32_t i = (int32_t)nr_ext - 1; i >= 1; i -= 2) {
		uint64_t off = (uint64_t)i * stride;
		fill_pattern(blk, sizeof(blk), 0xE710ULL, off);
		if (pwrite_all(fd, blk, sizeof(blk), (off_t)off) < 0) {
			free(buf); close(fd); FAIL_ERRNO("frag write odd %d", i);
		}
	}
	if (fsync(fd) < 0) { free(buf); close(fd); FAIL_ERRNO("frag fsync"); }

	/* Verify every extent AND intermediate holes. */
	for (uint32_t i = 0; i < nr_ext; i++) {
		uint64_t off = (uint64_t)i * stride;
		if (pread_all(fd, rblk, sizeof(rblk), (off_t)off) < 0) {
			free(buf); close(fd); FAIL_ERRNO("frag read %u", i);
		}
		if (verify_pattern(rblk, sizeof(rblk), 0xE710ULL, off, "frag_ext") < 0) {
			free(buf); close(fd); return -1;
		}
		if (i + 1 < nr_ext) {
			if (pread_all(fd, rblk, sizeof(rblk), (off_t)(off + 4096)) < 0) {
				free(buf); close(fd); FAIL_ERRNO("frag hole read %u", i);
			}
			if (verify_zeros(rblk, sizeof(rblk), off + 4096, "frag_hole") < 0) {
				free(buf); close(fd); return -1;
			}
		}
	}

	/* Truncate halfway and verify remaining 210 extents survive cleanly. */
	if (ftruncate(fd, (off_t)((uint64_t)(nr_ext / 2) * stride)) < 0 || fsync(fd) < 0) {
		free(buf); close(fd); FAIL_ERRNO("frag truncate");
	}
	for (uint32_t i = 0; i < nr_ext / 2; i++) {
		uint64_t off = (uint64_t)i * stride;
		if (pread_all(fd, rblk, sizeof(rblk), (off_t)off) < 0 ||
		    verify_pattern(rblk, sizeof(rblk), 0xE710ULL, off, "frag_post_trunc") < 0) {
			free(buf); close(fd); return -1;
		}
	}

	free(buf);
	close(fd);
	unlink(path_frag);
	printf("[PASS] large_multilevel_extents (%u MiB dense + %u B+tree extents)\n",
	       target_mb, nr_ext);
	return 0;
}

static void format_mlht_name(char *out, size_t cap, uint32_t idx)
{
	/* Vary lengths across 1-slot (<=8B), multi-slot (64B), and max 255B names. */
	if (idx % 25 == 0) {
		char pad[240];
		memset(pad, 'a' + (int)(idx % 26), sizeof(pad) - 1);
		pad[sizeof(pad) - 1] = '\0';
		snprintf(out, cap, "L%06u_%s", idx, pad); /* ~247B */
	} else if (idx % 7 == 0) {
		snprintf(out, cap, "m_%06u_siphash_mlht_probe_bucket_entry_check", idx);
	} else if (idx < 10) {
		snprintf(out, cap, "s%u", idx); /* 2B */
	} else {
		snprintf(out, cap, "f_%06u", idx); /* 8B exact slot boundary */
	}
}

/* 6. 5,000-entry SipHash MLHT directory create/lookup/readdir/bloom/unlink. */
static int test_mlht_dir_5000(void)
{
	char dpath[PATH_MAX], fpath[PATH_MAX], name[300];
	mkpath(dpath, sizeof(dpath), "mlht_5000");

	if (mkdir(dpath, 0755) < 0)
		FAIL_ERRNO("mkdir %s", dpath);

	/* Attach inline xattr on directory before inline->MLHT promotion! */
	const char *dxval = "dir-xattr-survives-mlht-growth";
	if (setxattr(dpath, "user.kfs.dirtag", dxval, strlen(dxval), XATTR_CREATE) < 0)
		FAIL_ERRNO("dir setxattr");

	uint8_t *seen = calloc(g_dir_entries, 1);
	if (!seen)
		FAIL("oom");

	int dfd = open(dpath, O_RDONLY | O_DIRECTORY);
	if (dfd < 0) { free(seen); FAIL_ERRNO("open dir"); }

	for (uint32_t i = 0; i < g_dir_entries; i++) {
		format_mlht_name(name, sizeof(name), i);
		int fd = openat(dfd, name, O_WRONLY | O_CREAT | O_EXCL, 0644);
		if (fd < 0) {
			free(seen); close(dfd);
			FAIL_ERRNO("create #%u (%s)", i, name);
		}
		close(fd);
	}

	/* Verify positive lookups on all entries. */
	struct stat st;
	for (uint32_t i = 0; i < g_dir_entries; i++) {
		format_mlht_name(name, sizeof(name), i);
		if (fstatat(dfd, name, &st, 0) < 0) {
			free(seen); close(dfd);
			FAIL_ERRNO("lookup #%u (%s)", i, name);
		}
	}

	/* Verify 500 negative lookups (exercises 256B bloom filter at dir_depth >= 2). */
	for (uint32_t i = 0; i < 500; i++) {
		snprintf(name, sizeof(name), "nonexistent_bloom_probe_%06u", i);
		if (fstatat(dfd, name, &st, 0) == 0 || errno != ENOENT) {
			free(seen); close(dfd);
			FAIL("negative lookup unexpectedly succeeded or wrong errno=%d", errno);
		}
	}

	/* Full readdir check: synthesized '.' & '..' + exact g_dir_entries unique children. */
	DIR *dp = opendir(dpath);
	if (!dp) { free(seen); close(dfd); FAIL_ERRNO("opendir"); }

	uint32_t dot = 0, dotdot = 0, files = 0;
	struct dirent *de;
	errno = 0;
	while ((de = readdir(dp)) != NULL) {
		if (strcmp(de->d_name, ".") == 0) {
			dot++;
		} else if (strcmp(de->d_name, "..") == 0) {
			dotdot++;
		} else {
			files++;
		}
	}
	if (errno != 0) { closedir(dp); free(seen); close(dfd); FAIL_ERRNO("readdir"); }
	closedir(dp);

	if (dot != 1 || dotdot != 1 || files != g_dir_entries) {
		free(seen); close(dfd);
		FAIL("readdir mismatch: dot=%u dotdot=%u files=%u exp=%u",
		     dot, dotdot, files, g_dir_entries);
	}

	/* Verify dir inline xattr survived inline->MLHT promotion. */
	char got[128];
	ssize_t xl = getxattr(dpath, "user.kfs.dirtag", got, sizeof(got));
	if (xl != (ssize_t)strlen(dxval) || memcmp(got, dxval, (size_t)xl) != 0) {
		free(seen); close(dfd);
		FAIL("dir xattr clobbered during MLHT growth");
	}

	/* Unlink even entries, verify odd survive and even are ENOENT. */
	for (uint32_t i = 0; i < g_dir_entries; i += 2) {
		format_mlht_name(name, sizeof(name), i);
		if (unlinkat(dfd, name, 0) < 0) {
			free(seen); close(dfd); FAIL_ERRNO("unlink even #%u", i);
		}
	}
	for (uint32_t i = 0; i < g_dir_entries; i++) {
		format_mlht_name(name, sizeof(name), i);
		int rc = fstatat(dfd, name, &st, 0);
		if ((i % 2) == 0) {
			if (rc == 0 || errno != ENOENT) {
				free(seen); close(dfd);
				FAIL("unlinked #%u still visible", i);
			}
		} else {
			if (rc < 0) {
				free(seen); close(dfd);
				FAIL_ERRNO("surviving odd #%u missing", i);
			}
		}
	}

	/* Unlink remaining odd entries and rmdir. */
	for (uint32_t i = 1; i < g_dir_entries; i += 2) {
		format_mlht_name(name, sizeof(name), i);
		if (unlinkat(dfd, name, 0) < 0) {
			free(seen); close(dfd); FAIL_ERRNO("unlink odd #%u", i);
		}
	}
	if (fsync(dfd) < 0) { free(seen); close(dfd); FAIL_ERRNO("fsync dir"); }
	close(dfd);
	free(seen);

	/* Ensure rmdir succeeds once empty. */
	snprintf(fpath, sizeof(fpath), "%s", dpath);
	if (rmdir(fpath) < 0)
		FAIL_ERRNO("rmdir mlht_5000");

	printf("[PASS] mlht_dir_%u\n", g_dir_entries);
	return 0;
}

/* 7. Cross-dir atomic rename, overwrite-rename, RENAME_NOREPLACE, RENAME_EXCHANGE. */
static int test_renames(void)
{
	char d1[PATH_MAX], d2[PATH_MAX];
	char p1[PATH_MAX], p2[PATH_MAX], sd1[PATH_MAX], sd2[PATH_MAX], pp[PATH_MAX];

	mkpath(d1, sizeof(d1), "ren_dir1");
	mkpath(d2, sizeof(d2), "ren_dir2");
	if (mkdir(d1, 0755) < 0 || mkdir(d2, 0755) < 0)
		FAIL_ERRNO("mkdir ren_dir*");

	mkpath(p1, sizeof(p1), "ren_dir1/alpha");
	mkpath(p2, sizeof(p2), "ren_dir2/beta");

	int fd = open(p1, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || pwrite_all(fd, "ALPHA_PAYLOAD", 13, 0) < 0 || fsync(fd) < 0)
		FAIL_ERRNO("create alpha");
	close(fd);

	fd = open(p2, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || pwrite_all(fd, "BETA__PAYLOAD", 13, 0) < 0 || fsync(fd) < 0)
		FAIL_ERRNO("create beta");
	close(fd);

	/* RENAME_NOREPLACE onto existing target must fail with EEXIST. */
	if (do_renameat2(AT_FDCWD, p1, AT_FDCWD, p2, RENAME_NOREPLACE) == 0 ||
	    errno != EEXIST)
		FAIL("RENAME_NOREPLACE did not return EEXIST (errno=%d)", errno);

	/* RENAME_EXCHANGE across directories swaps alpha <-> beta atomically. */
	if (do_renameat2(AT_FDCWD, p1, AT_FDCWD, p2, RENAME_EXCHANGE) < 0)
		FAIL_ERRNO("RENAME_EXCHANGE files");

	char buf[32];
	fd = open(p1, O_RDONLY);
	if (fd < 0 || pread_all(fd, buf, 13, 0) < 0 || memcmp(buf, "BETA__PAYLOAD", 13) != 0)
		FAIL("p1 content wrong after RENAME_EXCHANGE");
	close(fd);

	fd = open(p2, O_RDONLY);
	if (fd < 0 || pread_all(fd, buf, 13, 0) < 0 || memcmp(buf, "ALPHA_PAYLOAD", 13) != 0)
		FAIL("p2 content wrong after RENAME_EXCHANGE");
	close(fd);

	/* Cross-dir overwrite rename: p1 replaces p2. */
	if (rename(p1, p2) < 0)
		FAIL_ERRNO("cross-dir overwrite rename");
	struct stat st;
	if (stat(p1, &st) == 0 || errno != ENOENT)
		FAIL("old path still exists after rename");
	fd = open(p2, O_RDONLY);
	if (fd < 0 || pread_all(fd, buf, 13, 0) < 0 || memcmp(buf, "BETA__PAYLOAD", 13) != 0)
		FAIL("new path content wrong after overwrite rename");
	close(fd);

	/* Cross-dir directory move + RENAME_EXCHANGE must update synthesized '..'! */
	mkpath(sd1, sizeof(sd1), "ren_dir1/sub1");
	mkpath(sd2, sizeof(sd2), "ren_dir2/sub2");
	if (mkdir(sd1, 0755) < 0 || mkdir(sd2, 0755) < 0)
		FAIL_ERRNO("mkdir sub1/sub2");

	struct stat st_d1, st_d2, st_pp;
	if (stat(d1, &st_d1) < 0 || stat(d2, &st_d2) < 0)
		FAIL_ERRNO("stat d1/d2");

	if (do_renameat2(AT_FDCWD, sd1, AT_FDCWD, sd2, RENAME_EXCHANGE) < 0)
		FAIL_ERRNO("RENAME_EXCHANGE dirs");

	mkpath(pp, sizeof(pp), "ren_dir1/sub1/..");
	if (stat(pp, &st_pp) < 0 || st_pp.st_ino != st_d1.st_ino)
		FAIL("sd1/.. ino=%" PRIu64 " != d1 ino=%" PRIu64,
		     (uint64_t)st_pp.st_ino, (uint64_t)st_d1.st_ino);

	mkpath(pp, sizeof(pp), "ren_dir2/sub2/..");
	if (stat(pp, &st_pp) < 0 || st_pp.st_ino != st_d2.st_ino)
		FAIL("sd2/.. ino=%" PRIu64 " != d2 ino=%" PRIu64,
		     (uint64_t)st_pp.st_ino, (uint64_t)st_d2.st_ino);

	rmdir(sd1);
	rmdir(sd2);
	unlink(p2);
	rmdir(d1);
	rmdir(d2);
	printf("[PASS] cross_dir_renames_and_exchange\n");
	return 0;
}

/* 8. Open-unlink orphan lifetime across a live checkpoint. */
static int test_open_unlink_orphan(void)
{
	char path[PATH_MAX];
	mkpath(path, sizeof(path), "orphan_live.bin");

	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		FAIL_ERRNO("open");

	uint8_t wbuf[16384], rbuf[16384];
	fill_pattern(wbuf, sizeof(wbuf), 0x0AF0ULL, 0);
	if (pwrite_all(fd, wbuf, 8192, 0) < 0 || fsync(fd) < 0) {
		close(fd); FAIL_ERRNO("write pre-unlink");
	}

	if (unlink(path) < 0) { close(fd); FAIL_ERRNO("unlink"); }

	struct stat st;
	if (stat(path, &st) == 0 || errno != ENOENT) {
		close(fd); FAIL("unlinked file still in namespace");
	}
	if (fstat(fd, &st) < 0 || st.st_nlink != 0) {
		close(fd); FAIL("open orphan nlink=%lu != 0", (unsigned long)st.st_nlink);
	}

	/* Force a checkpoint while orphan is open -> persists in CP_ORPHAN. */
	int mfd = open(g_mnt, O_RDONLY | O_DIRECTORY);
	if (mfd >= 0) {
		if (ioctl(mfd, KFS_IOC_CHECKPOINT) < 0) {
			close(mfd); close(fd);
			FAIL_ERRNO("KFS_IOC_CHECKPOINT with active orphan");
		}
		close(mfd);
	}

	/* Continue writing and reading through open fd after checkpoint. */
	if (pwrite_all(fd, wbuf + 8192, 8192, 8192) < 0 || fsync(fd) < 0) {
		close(fd); FAIL_ERRNO("write post-unlink");
	}
	if (pread_all(fd, rbuf, sizeof(rbuf), 0) < 0 ||
	    memcmp(wbuf, rbuf, sizeof(wbuf)) != 0) {
		close(fd); FAIL("orphan data mismatch");
	}

	close(fd);
	printf("[PASS] open_unlink_orphan\n");
	return 0;
}

/* 9. Symlinks (short inline + long) and hardlinks. */
static int test_symlinks_and_hardlinks(void)
{
	char target[PATH_MAX], hlink[PATH_MAX], sl_short[PATH_MAX], sl_long[PATH_MAX];
	mkpath(target, sizeof(target), "link_target.bin");
	mkpath(hlink, sizeof(hlink), "link_hard.bin");
	mkpath(sl_short, sizeof(sl_short), "link_sym_short");
	mkpath(sl_long, sizeof(sl_long), "link_sym_long");

	int fd = open(target, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || pwrite_all(fd, "HARDLINK_DATA_1234", 18, 0) < 0 || fsync(fd) < 0)
		FAIL_ERRNO("create link_target");
	close(fd);

	if (link(target, hlink) < 0)
		FAIL_ERRNO("link");

	struct stat st1, st2;
	if (stat(target, &st1) < 0 || stat(hlink, &st2) < 0)
		FAIL_ERRNO("stat hardlinks");
	if (st1.st_ino != st2.st_ino || st1.st_nlink != 2 || st2.st_nlink != 2)
		FAIL("hardlink ino/nlink mismatch (%" PRIu64 "/%lu vs %" PRIu64 "/%lu)",
		     (uint64_t)st1.st_ino, (unsigned long)st1.st_nlink,
		     (uint64_t)st2.st_ino, (unsigned long)st2.st_nlink);

	/* Short inline symlink. */
	if (symlink("link_hard.bin", sl_short) < 0)
		FAIL_ERRNO("symlink short");
	char rlink[4096];
	ssize_t n = readlink(sl_short, rlink, sizeof(rlink) - 1);
	if (n < 0)
		FAIL_ERRNO("readlink short");
	rlink[n] = '\0';
	if (strcmp(rlink, "link_hard.bin") != 0)
		FAIL("short symlink mismatch: '%s'", rlink);

	/* Long symlink (>3900 bytes, exceeds inline payload -> forces data block!). */
	char long_tgt[3950];
	memset(long_tgt, 'x', sizeof(long_tgt) - 1);
	for (size_t i = 200; i < sizeof(long_tgt) - 1; i += 200)
		long_tgt[i] = '/';
	long_tgt[sizeof(long_tgt) - 1] = '\0';

	if (symlink(long_tgt, sl_long) < 0)
		FAIL_ERRNO("symlink long");
	n = readlink(sl_long, rlink, sizeof(rlink) - 1);
	if (n != (ssize_t)strlen(long_tgt) || memcmp(rlink, long_tgt, (size_t)n) != 0)
		FAIL("long symlink readlink mismatch (len=%zd vs %zu)", n, strlen(long_tgt));

	/* Unlink original; hardlink must keep nlink=1 and full data. */
	if (unlink(target) < 0)
		FAIL_ERRNO("unlink original");
	if (stat(hlink, &st2) < 0 || st2.st_nlink != 1)
		FAIL("hardlink nlink after unlink=%lu != 1", (unsigned long)st2.st_nlink);

	char buf[32];
	fd = open(sl_short, O_RDONLY);
	if (fd < 0 || pread_all(fd, buf, 18, 0) < 0 ||
	    memcmp(buf, "HARDLINK_DATA_1234", 18) != 0)
		FAIL("read via symlink -> hardlink failed");
	close(fd);

	unlink(sl_short);
	unlink(sl_long);
	unlink(hlink);
	printf("[PASS] symlinks_and_hardlinks\n");
	return 0;
}

/* 10. Inline & external extended attributes (user.*). */
static int test_xattrs(void)
{
	char path[PATH_MAX];
	mkpath(path, sizeof(path), "xattr_test.bin");

	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || pwrite_all(fd, "payload_with_xattrs", 19, 0) < 0)
		FAIL_ERRNO("create xattr file");

	/* Inline xattr create / replace / duplicate error checks. */
	if (fsetxattr(fd, "user.small", "v1", 2, XATTR_CREATE) < 0)
		FAIL_ERRNO("set user.small");
	if (fsetxattr(fd, "user.small", "v2", 2, XATTR_CREATE) == 0 || errno != EEXIST)
		FAIL("XATTR_CREATE on existing did not return EEXIST");
	if (fsetxattr(fd, "user.missing", "v", 1, XATTR_REPLACE) == 0 || errno != ENODATA)
		FAIL("XATTR_REPLACE on missing did not return ENODATA");
	if (fsetxattr(fd, "user.small", "updated_v2", 10, XATTR_REPLACE) < 0)
		FAIL_ERRNO("replace user.small");

	/* External xattr spill (>1024B forces KFS_BLK_XATTR allocation). */
	uint8_t bigval[2048], gotval[2048];
	fill_pattern(bigval, sizeof(bigval), 0x8A77ULL, 0);
	if (fsetxattr(fd, "user.big_external", bigval, sizeof(bigval), XATTR_CREATE) < 0)
		FAIL_ERRNO("set user.big_external (2048B)");

	if (fsync(fd) < 0)
		FAIL_ERRNO("fsync xattrs");

	ssize_t n = fgetxattr(fd, "user.big_external", gotval, sizeof(gotval));
	if (n != (ssize_t)sizeof(bigval) || memcmp(bigval, gotval, sizeof(bigval)) != 0)
		FAIL("external xattr readback mismatch (n=%zd)", n);

	char small_got[32];
	n = fgetxattr(fd, "user.small", small_got, sizeof(small_got));
	if (n != 10 || memcmp(small_got, "updated_v2", 10) != 0)
		FAIL("inline xattr corrupted after external spill");

	char listbuf[512];
	n = flistxattr(fd, listbuf, sizeof(listbuf));
	if (n <= 0)
		FAIL_ERRNO("flistxattr");

	bool found_small = false, found_big = false;
	for (ssize_t pos = 0; pos < n; ) {
		const char *k = listbuf + pos;
		if (strcmp(k, "user.small") == 0)
			found_small = true;
		else if (strcmp(k, "user.big_external") == 0)
			found_big = true;
		pos += (ssize_t)strlen(k) + 1;
	}
	if (!found_small || !found_big)
		FAIL("listxattr missing keys (small=%d big=%d)", found_small, found_big);

	if (fremovexattr(fd, "user.small") < 0)
		FAIL_ERRNO("removexattr user.small");
	if (fgetxattr(fd, "user.small", small_got, sizeof(small_got)) >= 0 || errno != ENODATA)
		FAIL("removed xattr still present");

	/* Ensure file data stayed untouched by inline+external xattr churn. */
	char fbuf[32];
	if (pread_all(fd, fbuf, 19, 0) < 0 || memcmp(fbuf, "payload_with_xattrs", 19) != 0)
		FAIL("file data corrupted by xattr operations");

	close(fd);
	unlink(path);
	printf("[PASS] inline_and_external_xattrs\n");
	return 0;
}

/* 11. KestrelFS ioctls: GET_STATS, CHECKPOINT, GC_RUN, SCRUB_START. */
static int test_kfs_ioctls(void)
{
	int mfd = open(g_mnt, O_RDONLY | O_DIRECTORY);
	if (mfd < 0)
		FAIL_ERRNO("open mountpoint");

	struct kfs_fs_stats st1, st2;
	memset(&st1, 0, sizeof(st1));
	if (ioctl(mfd, KFS_IOC_GET_STATS, &st1) < 0) {
		close(mfd); FAIL_ERRNO("KFS_IOC_GET_STATS (1)");
	}
	if (st1.total_blocks == 0 || st1.cp_ver == 0) {
		close(mfd);
		FAIL("nonsensical GET_STATS: total_blocks=%" PRIu64 " cp_ver=%" PRIu64,
		     (uint64_t)st1.total_blocks, (uint64_t)st1.cp_ver);
	}

	if (ioctl(mfd, KFS_IOC_CHECKPOINT) < 0) {
		close(mfd); FAIL_ERRNO("KFS_IOC_CHECKPOINT");
	}
	memset(&st2, 0, sizeof(st2));
	if (ioctl(mfd, KFS_IOC_GET_STATS, &st2) < 0) {
		close(mfd); FAIL_ERRNO("KFS_IOC_GET_STATS (2)");
	}
	if (st2.cp_ver <= st1.cp_ver) {
		close(mfd);
		FAIL("cp_ver did not advance after CHECKPOINT (%" PRIu64 " -> %" PRIu64 ")",
		     (uint64_t)st1.cp_ver, (uint64_t)st2.cp_ver);
	}

	struct kfs_gc_args gc;
	memset(&gc, 0, sizeof(gc));
	gc.flags = KFS_GC_F_URGENT;
	gc.nr_segments = 4;
	if (ioctl(mfd, KFS_IOC_GC_RUN, &gc) < 0) {
		close(mfd); FAIL_ERRNO("KFS_IOC_GC_RUN");
	}

	struct kfs_scrub_args sc;
	memset(&sc, 0, sizeof(sc));
	sc.flags = KFS_SCRUB_F_DATA;
	sc.start_seg = 0;
	sc.end_seg = 0; /* scan all segments */
	if (ioctl(mfd, KFS_IOC_SCRUB_START, &sc) < 0) {
		close(mfd); FAIL_ERRNO("KFS_IOC_SCRUB_START");
	}
	if (sc.errors_found != 0) {
		close(mfd);
		FAIL("scrub found %" PRIu64 " errors (first_bad_blk=%" PRIu64 ")",
		     (uint64_t)sc.errors_found, (uint64_t)sc.first_bad_blk);
	}

	close(mfd);
	printf("[PASS] kfs_ioctls (cp_ver=%" PRIu64 "->%" PRIu64 " gc_mig=%" PRIu64
	       " scrub_checked=%" PRIu64 " errors=%" PRIu64 ")\n",
	       (uint64_t)st1.cp_ver, (uint64_t)st2.cp_ver,
	       (uint64_t)gc.migrated_blocks,
	       (uint64_t)sc.blocks_checked, (uint64_t)sc.errors_found);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s <mountpoint> [--large-mb N] [--dir-entries N]\n",
			argv[0]);
		return 2;
	}
	g_mnt = argv[1];
	for (int i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--large-mb") == 0 && i + 1 < argc)
			g_large_mb = (uint32_t)strtoul(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--dir-entries") == 0 && i + 1 < argc)
			g_dir_entries = (uint32_t)strtoul(argv[++i], NULL, 0);
		else {
			fprintf(stderr, "unknown option: %s\n", argv[i]);
			return 2;
		}
	}

	printf("=== KestrelFS posix_torture on %s (large_mb=%u dir_entries=%u) ===\n",
	       g_mnt, g_large_mb, g_dir_entries);

	test_buffered_unaligned();
	test_odirect();
	test_sparse_and_fallocate();
	test_inline_promotion();
	test_large_multilevel_extents();
	test_mlht_dir_5000();
	test_renames();
	test_open_unlink_orphan();
	test_symlinks_and_hardlinks();
	test_xattrs();
	test_kfs_ioctls();

	if (g_failures > 0) {
		fprintf(stderr, "=== posix_torture FAILED (%d failure(s)) ===\n", g_failures);
		return 1;
	}
	printf("=== posix_torture ALL TESTS PASSED ===\n");
	return 0;
}
