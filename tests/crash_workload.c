/* SPDX-License-Identifier: 0BSD */
/*
 * crash_workload.c - Deterministic crash-consistency workload generator and
 * post-recovery SHA-256 / atomic-rename / xattr manifest verifier.
 *
 * Modes:
 *   run    <mnt> <manifest> [--dm-name <dev>] [--shutdown] [--rounds N]
 *   verify <mnt> <manifest>
 *
 * Every durable operation (fsync, fdatasync, fsync-dir after atomic rename or
 * RENAME_EXCHANGE) appends or updates its expected post-crash state in the
 * host-side manifest file (stored OUTSIDE <mnt>). When --dm-name is supplied,
 * a dm-log-writes mark is emitted after each committed barrier so powerfail_sim
 * can replay and fuzz every epoch cleanly.
 */

#define _GNU_SOURCE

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
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "kfs_format.h"

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1U << 1)
#endif

/* Minimal standalone FIPS 180-4 SHA-256 (zero external library dependency). */
struct sha256_ctx {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t  buf[64];
	size_t   buflen;
};

static const uint32_t sha256_k[64] = {
	0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
	0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
	0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
	0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
	0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
	0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
	0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
	0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
	0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
	0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
	0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
	0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
	0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
	0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
	0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
	0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, unsigned int n)
{
	return (x >> n) | (x << (32U - n));
}

static void sha256_transform(struct sha256_ctx *ctx, const uint8_t block[64])
{
	uint32_t w[64];
	for (int i = 0; i < 16; i++) {
		w[i] = ((uint32_t)block[i * 4 + 0] << 24) |
		       ((uint32_t)block[i * 4 + 1] << 16) |
		       ((uint32_t)block[i * 4 + 2] << 8)  |
		       ((uint32_t)block[i * 4 + 3]);
	}
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
	uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

	for (int i = 0; i < 64; i++) {
		uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + S1 + ch + sha256_k[i] + w[i];
		uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;

		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}

	ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
	ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(struct sha256_ctx *ctx)
{
	ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
	ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
	ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
	ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
	ctx->bitlen = 0;
	ctx->buflen = 0;
}

static void sha256_update(struct sha256_ctx *ctx, const void *data, size_t len)
{
	const uint8_t *p = data;
	while (len > 0) {
		size_t take = 64 - ctx->buflen;
		if (take > len)
			take = len;
		memcpy(ctx->buf + ctx->buflen, p, take);
		ctx->buflen += take;
		p += take;
		len -= take;
		if (ctx->buflen == 64) {
			sha256_transform(ctx, ctx->buf);
			ctx->bitlen += 512;
			ctx->buflen = 0;
		}
	}
}

static void sha256_final_hex(struct sha256_ctx *ctx, char out_hex[65])
{
	ctx->bitlen += (uint64_t)ctx->buflen * 8ULL;
	ctx->buf[ctx->buflen++] = 0x80;
	if (ctx->buflen > 56) {
		memset(ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);
		sha256_transform(ctx, ctx->buf);
		ctx->buflen = 0;
	}
	memset(ctx->buf + ctx->buflen, 0, 56 - ctx->buflen);
	for (int i = 0; i < 8; i++)
		ctx->buf[63 - i] = (uint8_t)((ctx->bitlen >> (i * 8)) & 0xffU);
	sha256_transform(ctx, ctx->buf);

	static const char hex[] = "0123456789abcdef";
	for (int i = 0; i < 8; i++) {
		for (int b = 3; b >= 0; b--) {
			uint8_t v = (uint8_t)((ctx->state[i] >> (b * 8)) & 0xffU);
			out_hex[(i * 4 + (3 - b)) * 2 + 0] = hex[v >> 4];
			out_hex[(i * 4 + (3 - b)) * 2 + 1] = hex[v & 0xf];
		}
	}
	out_hex[64] = '\0';
}

static int sha256_file(const char *path, uint64_t *size_out, char hex_out[65])
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	struct sha256_ctx ctx;
	sha256_init(&ctx);
	uint8_t buf[16384];
	uint64_t total = 0;
	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		if (n == 0)
			break;
		sha256_update(&ctx, buf, (size_t)n);
		total += (uint64_t)n;
	}
	close(fd);
	sha256_final_hex(&ctx, hex_out);
	if (size_out)
		*size_out = total;
	return 0;
}

static uint64_t splitmix64(uint64_t x)
{
	x += 0x9e3779b97f4a7c15ULL;
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
	return x ^ (x >> 31);
}

static void fill_deterministic(uint8_t *buf, size_t len, uint64_t seed)
{
	for (size_t i = 0; i < len; i++) {
		uint64_t w = splitmix64(seed ^ (uint64_t)(i >> 3));
		buf[i] = (uint8_t)((w >> ((i & 7U) * 8U)) & 0xffU);
	}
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

static int fsync_dir_path(const char *path)
{
	int fd = open(path, O_RDONLY | O_DIRECTORY);
	if (fd < 0)
		return -1;
	int rc = fsync(fd);
	close(fd);
	return rc;
}

static int emit_dm_mark(const char *dm_name, const char *label)
{
	if (!dm_name || !dm_name[0])
		return 0;
	pid_t pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		execlp("dmsetup", "dmsetup", "message", dm_name, "0", "mark", label, (char *)NULL);
		_exit(127);
	}
	int status = 0;
	if (waitpid(pid, &status, 0) < 0)
		return -1;
	return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/*
 * Manifest record types (1 line per expectation):
 *   FILE <relpath> <size> <sha256> <xattr_or_->
 *   ABSENT <relpath>
 *   SYMLINK <relpath> <target>
 */
struct manifest_rec {
	char kind[16];
	char rel[256];
	uint64_t size;
	char sha256[65];
	char extra[256];
};

static struct manifest_rec *g_recs;
static size_t g_nrecs;
static size_t g_caprecs;

static void manifest_upsert(const char *kind, const char *rel,
			    uint64_t size, const char *sha256, const char *extra)
{
	for (size_t i = 0; i < g_nrecs; i++) {
		if (strcmp(g_recs[i].rel, rel) == 0) {
			snprintf(g_recs[i].kind, sizeof(g_recs[i].kind), "%s", kind);
			g_recs[i].size = size;
			snprintf(g_recs[i].sha256, sizeof(g_recs[i].sha256), "%s",
				 sha256 ? sha256 : "-");
			snprintf(g_recs[i].extra, sizeof(g_recs[i].extra), "%s",
				 extra ? extra : "-");
			return;
		}
	}
	if (g_nrecs == g_caprecs) {
		size_t ncap = g_caprecs ? g_caprecs * 2 : 64;
		struct manifest_rec *nr = realloc(g_recs, ncap * sizeof(*nr));
		if (!nr) {
			perror("realloc");
			exit(1);
		}
		g_recs = nr;
		g_caprecs = ncap;
	}
	struct manifest_rec *r = &g_recs[g_nrecs++];
	snprintf(r->kind, sizeof(r->kind), "%s", kind);
	snprintf(r->rel, sizeof(r->rel), "%s", rel);
	r->size = size;
	snprintf(r->sha256, sizeof(r->sha256), "%s", sha256 ? sha256 : "-");
	snprintf(r->extra, sizeof(r->extra), "%s", extra ? extra : "-");
}

static int manifest_flush(const char *manifest_path)
{
	char tmp[PATH_MAX];
	snprintf(tmp, sizeof(tmp), "%s.tmp", manifest_path);
	FILE *fp = fopen(tmp, "w");
	if (!fp) {
		perror(tmp);
		return -1;
	}
	for (size_t i = 0; i < g_nrecs; i++) {
		const struct manifest_rec *r = &g_recs[i];
		fprintf(fp, "%s %s %" PRIu64 " %s %s\n",
			r->kind, r->rel, r->size, r->sha256, r->extra);
	}
	if (fflush(fp) != 0 || fsync(fileno(fp)) < 0) {
		perror("manifest flush");
		fclose(fp);
		return -1;
	}
	fclose(fp);
	if (rename(tmp, manifest_path) < 0) {
		perror("manifest rename");
		return -1;
	}
	return 0;
}

static int write_durable_file(const char *mnt, const char *rel, size_t len,
			      uint64_t seed, bool use_fdatasync, const char *xval)
{
	char full[PATH_MAX];
	snprintf(full, sizeof(full), "%s/%s", mnt, rel);

	uint8_t *buf = malloc(len ? len : 1);
	if (!buf)
		return -1;
	fill_deterministic(buf, len, seed);

	int fd = open(full, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror(full);
		free(buf);
		return -1;
	}
	if (len > 0 && pwrite_all(fd, buf, len, 0) < 0) {
		perror("pwrite");
		close(fd);
		free(buf);
		return -1;
	}
	if (xval && strcmp(xval, "-") != 0) {
		if (fsetxattr(fd, "user.crash_tag", xval, strlen(xval), 0) < 0) {
			perror("fsetxattr");
			close(fd);
			free(buf);
			return -1;
		}
	}
	int rc = use_fdatasync ? fdatasync(fd) : fsync(fd);
	close(fd);
	if (rc < 0) {
		perror(use_fdatasync ? "fdatasync" : "fsync");
		free(buf);
		return -1;
	}

	struct sha256_ctx ctx;
	char hex[65];
	sha256_init(&ctx);
	sha256_update(&ctx, buf, len);
	sha256_final_hex(&ctx, hex);
	free(buf);

	manifest_upsert("FILE", rel, len, hex, xval ? xval : "-");
	return 0;
}

static int cmd_run(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
			"usage: crash_workload run <mnt> <manifest> "
			"[--dm-name <dev>] [--shutdown] [--rounds N]\n");
		return 2;
	}
	const char *mnt = argv[0];
	const char *manifest = argv[1];
	const char *dm_name = NULL;
	bool do_shutdown = false;
	int rounds = 3;

	for (int i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--dm-name") == 0 && i + 1 < argc)
			dm_name = argv[++i];
		else if (strcmp(argv[i], "--shutdown") == 0)
			do_shutdown = true;
		else if (strcmp(argv[i], "--rounds") == 0 && i + 1 < argc)
			rounds = atoi(argv[++i]);
		else {
			fprintf(stderr, "unknown option: %s\n", argv[i]);
			return 2;
		}
	}

	char dir_a[PATH_MAX], dir_b[PATH_MAX];
	snprintf(dir_a, sizeof(dir_a), "%s/dir_a", mnt);
	snprintf(dir_b, sizeof(dir_b), "%s/dir_b", mnt);
	if (mkdir(dir_a, 0755) < 0 && errno != EEXIST) { perror("mkdir dir_a"); return 1; }
	if (mkdir(dir_b, 0755) < 0 && errno != EEXIST) { perror("mkdir dir_b"); return 1; }
	if (fsync_dir_path(mnt) < 0) { perror("fsync mnt"); return 1; }

	/* Phase 1: Durable baseline files (inline + multi-block + xattrs + symlink). */
	if (write_durable_file(mnt, "dir_a/inline.dat", 1200, 0x1001ULL, false, "inline_v1") < 0)
		return 1;
	if (write_durable_file(mnt, "dir_a/extent_64k.dat", 65536, 0x1002ULL, false, "ext_v1") < 0)
		return 1;
	if (write_durable_file(mnt, "dir_b/target_swap.dat", 24576, 0x1003ULL, false, "swap_b") < 0)
		return 1;
	if (write_durable_file(mnt, "dir_a/src_swap.dat", 16384, 0x1004ULL, false, "swap_a") < 0)
		return 1;

	char sl_path[PATH_MAX];
	snprintf(sl_path, sizeof(sl_path), "%s/dir_b/sym_ext", mnt);
	unlink(sl_path);
	if (symlink("../dir_a/extent_64k.dat", sl_path) < 0) { perror("symlink"); return 1; }
	manifest_upsert("SYMLINK", "dir_b/sym_ext", 0, "-", "../dir_a/extent_64k.dat");

	if (fsync_dir_path(dir_a) < 0 || fsync_dir_path(dir_b) < 0) {
		perror("fsync dirs");
		return 1;
	}
	if (manifest_flush(manifest) < 0)
		return 1;
	emit_dm_mark(dm_name, "phase1_baseline");

	/*
	 * Phase 2..N: Interleaved fdatasync overwrites, cross-dir atomic rename(),
	 * and cross-dir RENAME_EXCHANGE exercising tx_id RFR chains.
	 */
	for (int r = 0; r < rounds; r++) {
		char rel_tmp[128], rel_dst[128];
		char p_tmp[PATH_MAX], p_dst[PATH_MAX];

		/* Atomic write-temp + fsync + cross-dir rename (classic POSIX commit pattern). */
		snprintf(rel_tmp, sizeof(rel_tmp), "dir_a/atomic_r%d.tmp", r);
		snprintf(rel_dst, sizeof(rel_dst), "dir_b/atomic_r%d.final", r);
		if (write_durable_file(mnt, rel_tmp, 12288 + (size_t)r * 4096,
				       0x2000ULL + (uint64_t)r, false, "atomic_final") < 0)
			return 1;

		snprintf(p_tmp, sizeof(p_tmp), "%s/%s", mnt, rel_tmp);
		snprintf(p_dst, sizeof(p_dst), "%s/%s", mnt, rel_dst);
		if (rename(p_tmp, p_dst) < 0) { perror("cross-dir rename"); return 1; }
		if (fsync_dir_path(dir_a) < 0 || fsync_dir_path(dir_b) < 0) {
			perror("fsync dirs post-rename");
			return 1;
		}

		/* Recompute final digest from manifest entry moved from rel_tmp -> rel_dst. */
		char hex[65];
		uint64_t sz = 0;
		if (sha256_file(p_dst, &sz, hex) < 0) { perror("sha256_file"); return 1; }
		manifest_upsert("ABSENT", rel_tmp, 0, "-", "-");
		manifest_upsert("FILE", rel_dst, sz, hex, "atomic_final");

		/* fdatasync overwrite of extent_64k.dat with new deterministic generation. */
		if (write_durable_file(mnt, "dir_a/extent_64k.dat", 65536 + (size_t)r * 4096,
				       0x3000ULL + (uint64_t)r, true, "ext_v1") < 0)
			return 1;

		/* Cross-dir RENAME_EXCHANGE between dir_a/src_swap.dat and dir_b/target_swap.dat. */
		char p1[PATH_MAX], p2[PATH_MAX];
		snprintf(p1, sizeof(p1), "%s/dir_a/src_swap.dat", mnt);
		snprintf(p2, sizeof(p2), "%s/dir_b/target_swap.dat", mnt);
		if (syscall(SYS_renameat2, AT_FDCWD, p1, AT_FDCWD, p2, RENAME_EXCHANGE) < 0) {
			perror("RENAME_EXCHANGE");
			return 1;
		}
		if (fsync_dir_path(dir_a) < 0 || fsync_dir_path(dir_b) < 0) {
			perror("fsync dirs post-exchange");
			return 1;
		}

		/* Refresh swapped hashes in manifest. */
		char h1[65], h2[65];
		uint64_t s1 = 0, s2 = 0;
		char x1[64] = {0}, x2[64] = {0};
		if (sha256_file(p1, &s1, h1) < 0 || sha256_file(p2, &s2, h2) < 0) {
			perror("sha256 swap");
			return 1;
		}
		ssize_t xl1 = getxattr(p1, "user.crash_tag", x1, sizeof(x1) - 1);
		ssize_t xl2 = getxattr(p2, "user.crash_tag", x2, sizeof(x2) - 1);
		manifest_upsert("FILE", "dir_a/src_swap.dat", s1, h1, xl1 > 0 ? x1 : "-");
		manifest_upsert("FILE", "dir_b/target_swap.dat", s2, h2, xl2 > 0 ? x2 : "-");

		if (manifest_flush(manifest) < 0)
			return 1;
		char mark[64];
		snprintf(mark, sizeof(mark), "round_%d_committed", r);
		emit_dm_mark(dm_name, mark);
	}

	/*
	 * Phase 3: Create an unlinked-but-open orphan inode AND an un-fsynced dirty
	 * file right before simulated power cut. After recovery:
	 *   - Every manifest entry MUST match 100%.
	 *   - The open-unlink orphan MUST be reclaimed (not present, zero fsck leaks).
	 */
	char orphan_path[PATH_MAX], dirty_path[PATH_MAX];
	snprintf(orphan_path, sizeof(orphan_path), "%s/dir_a/orphan_crash.bin", mnt);
	int ofd = open(orphan_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (ofd >= 0) {
		uint8_t obuf[16384];
		fill_deterministic(obuf, sizeof(obuf), 0x0AF9ULL);
		if (pwrite_all(ofd, obuf, sizeof(obuf), 0) == 0)
			(void)fsync(ofd);
		if (unlink(orphan_path) == 0)
			(void)fsync_dir_path(dir_a);
		manifest_upsert("ABSENT", "dir_a/orphan_crash.bin", 0, "-", "-");
		manifest_flush(manifest);
	}

	snprintf(dirty_path, sizeof(dirty_path), "%s/dir_b/unfsynced_noise.tmp", mnt);
	int dfd = open(dirty_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (dfd >= 0) {
		uint8_t nbuf[32768];
		fill_deterministic(nbuf, sizeof(nbuf), 0xDEADULL);
		(void)pwrite_all(dfd, nbuf, sizeof(nbuf), 0);
		/* Deliberately NOT fsynced! */
	}

	if (do_shutdown) {
		int mfd = open(mnt, O_RDONLY | O_DIRECTORY);
		if (mfd < 0) {
			perror("open mnt for shutdown");
			if (ofd >= 0) close(ofd);
			if (dfd >= 0) close(dfd);
			return 1;
		}
		__u32 mode = KFS_SHUTDOWN_NOFLUSH;
		if (ioctl(mfd, KFS_IOC_SHUTDOWN, &mode) < 0) {
			perror("KFS_IOC_SHUTDOWN(NOFLUSH)");
			close(mfd);
			if (ofd >= 0) close(ofd);
			if (dfd >= 0) close(dfd);
			return 1;
		}
		printf("[crash_workload] KFS_IOC_SHUTDOWN(KFS_SHUTDOWN_NOFLUSH) triggered\n");
		close(mfd);
	}

	if (ofd >= 0) close(ofd);
	if (dfd >= 0) close(dfd);
	printf("[crash_workload] run complete (%zu manifest entries in %s)\n",
	       g_nrecs, manifest);
	return 0;
}

static int cmd_verify(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: crash_workload verify <mnt> <manifest>\n");
		return 2;
	}
	const char *mnt = argv[0];
	const char *manifest = argv[1];

	FILE *fp = fopen(manifest, "r");
	if (!fp) {
		perror(manifest);
		return 1;
	}

	char kind[16], rel[256], exp_sha[65], extra[256];
	uint64_t exp_size = 0;
	int checked = 0, failures = 0;

	while (fscanf(fp, "%15s %255s %" SCNu64 " %64s %255s",
		      kind, rel, &exp_size, exp_sha, extra) == 5) {
		char full[PATH_MAX];
		snprintf(full, sizeof(full), "%s/%s", mnt, rel);
		checked++;

		if (strcmp(kind, "ABSENT") == 0) {
			struct stat st;
			if (lstat(full, &st) == 0 || errno != ENOENT) {
				fprintf(stderr, "FAIL: %s expected ABSENT (errno=%d)\n",
					rel, errno);
				failures++;
			}
		} else if (strcmp(kind, "SYMLINK") == 0) {
			char tgt[PATH_MAX];
			ssize_t n = readlink(full, tgt, sizeof(tgt) - 1);
			if (n < 0) {
				fprintf(stderr, "FAIL: symlink %s readlink: %s\n",
					rel, strerror(errno));
				failures++;
			} else {
				tgt[n] = '\0';
				if (strcmp(tgt, extra) != 0) {
					fprintf(stderr, "FAIL: symlink %s got='%s' exp='%s'\n",
						rel, tgt, extra);
					failures++;
				}
			}
		} else if (strcmp(kind, "FILE") == 0) {
			uint64_t got_size = 0;
			char got_sha[65];
			if (sha256_file(full, &got_size, got_sha) < 0) {
				fprintf(stderr, "FAIL: file %s unreadable: %s\n",
					rel, strerror(errno));
				failures++;
				continue;
			}
			if (got_size != exp_size) {
				fprintf(stderr, "FAIL: file %s size got=%" PRIu64 " exp=%" PRIu64 "\n",
					rel, got_size, exp_size);
				failures++;
			}
			if (strcmp(got_sha, exp_sha) != 0) {
				fprintf(stderr, "FAIL: file %s sha256 got=%s exp=%s\n",
					rel, got_sha, exp_sha);
				failures++;
			}
			if (strcmp(extra, "-") != 0) {
				char xbuf[256] = {0};
				ssize_t xl = getxattr(full, "user.crash_tag", xbuf, sizeof(xbuf) - 1);
				if (xl < 0 || strcmp(xbuf, extra) != 0) {
					fprintf(stderr, "FAIL: file %s xattr got='%s' (xl=%zd) exp='%s'\n",
						rel, xbuf, xl, extra);
					failures++;
				}
			}
		} else {
			fprintf(stderr, "FAIL: unknown manifest record '%s'\n", kind);
			failures++;
		}
	}
	fclose(fp);

	if (checked == 0) {
		fprintf(stderr, "FAIL: empty manifest %s\n", manifest);
		return 1;
	}
	if (failures > 0) {
		fprintf(stderr, "[crash_workload] VERIFY FAILED (%d/%d entries)\n",
			failures, checked);
		return 1;
	}
	printf("[crash_workload] VERIFY PASSED (%d/%d durable entries matched SHA-256 + xattrs)\n",
	       checked, checked);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s <run|verify> ...\n", argv[0]);
		return 2;
	}
	if (strcmp(argv[1], "run") == 0)
		return cmd_run(argc - 2, argv + 2);
	if (strcmp(argv[1], "verify") == 0)
		return cmd_verify(argc - 2, argv + 2);
	fprintf(stderr, "unknown subcommand: %s\n", argv[1]);
	return 2;
}
