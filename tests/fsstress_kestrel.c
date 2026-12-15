/* SPDX-License-Identifier: 0BSD */
/*
 * fsstress_kestrel.c - Multi-process seeded VFS namespace, data, xattr,
 * hardlink/symlink, cross-dir rename/RENAME_EXCHANGE, and open-unlink orphan
 * stress exerciser for KestrelFS.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/fs.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1U << 1)
#endif

#define PATH_BUF_SZ   512
#define MAX_SLOTS     32
#define MAX_SUBDIRS   8
#define XATTR_BIG_SZ  2048

struct worker_cfg {
	const char *root;
	int         id;
	uint64_t    ops;
	uint64_t    seed;
	bool        do_xattr;
	bool        do_exchange;
};

struct op_stats {
	uint64_t create_write;
	uint64_t read_chk;
	uint64_t mkdir_rmdir;
	uint64_t unlink_ops;
	uint64_t orphan_ok;
	uint64_t link_ops;
	uint64_t symlink_ok;
	uint64_t rename_ops;
	uint64_t exchange_ok;
	uint64_t xattr_ok;
	uint64_t fsync_ops;
	uint64_t readdir_ops;
};

static uint64_t rng_next(uint64_t *s)
{
	uint64_t x = *s ? *s : 0x9e3779b97f4a7c15ULL;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	*s = x;
	return x * 0x2545f4914f6cdd1dULL;
}

static bool is_fatal_errno(int e)
{
	switch (e) {
	case EIO:
	case EUCLEAN:
	case ESTALE:
	case ENOMEM:
	case EFAULT:
	case EBADF:
		return true;
	default:
		return false;
	}
}

static void fail_fatal(const struct worker_cfg *cfg, const char *op,
		       const char *path, int err)
{
	fprintf(stderr, "[fsstress w%d] FATAL %s(%s): errno=%d (%s)\n",
		cfg->id, op, path, err, strerror(err));
	_exit(1);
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
	size_t got = 0;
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
		got += (size_t)n;
	}
	return (ssize_t)got;
}

/* Pick either private worker tree (65%) or shared contention tree (35%). */
static void pick_dir(const struct worker_cfg *cfg, uint64_t *rng,
		     char *out, size_t cap)
{
	uint64_t r = rng_next(rng);
	if ((r % 100) < 35) {
		snprintf(out, cap, "%s/shared/d%u", cfg->root,
			 (unsigned)((r >> 8) % 4));
	} else {
		snprintf(out, cap, "%s/w%d/d%u", cfg->root, cfg->id,
			 (unsigned)((r >> 8) % MAX_SUBDIRS));
	}
}

static void pick_file(const struct worker_cfg *cfg, uint64_t *rng,
		      char *out, size_t cap)
{
	char dir[256];
	pick_dir(cfg, rng, dir, sizeof(dir));
	unsigned slot = (unsigned)(rng_next(rng) % MAX_SLOTS);
	snprintf(out, cap, "%s/f%02u", dir, slot);
}

static void op_create_or_write(const struct worker_cfg *cfg, uint64_t *rng,
			       struct op_stats *st, uint8_t *buf)
{
	char p[PATH_BUF_SZ];
	pick_file(cfg, rng, p, sizeof(p));

	int fd = open(p, O_RDWR | O_CREAT | O_NOFOLLOW, 0644);
	if (fd < 0) {
		if (is_fatal_errno(errno))
			fail_fatal(cfg, "open_create", p, errno);
		return;
	}

	uint64_t r = rng_next(rng);
	size_t off, len;
	if ((r % 3) == 0) {
		/* Inline-range write (< 3840 bytes) */
		off = (size_t)(r % 1500);
		len = 1 + (size_t)((r >> 12) % 1500);
	} else {
		/* Multi-block extent write (up to 64 KiB) */
		off = (size_t)(r % 65536);
		len = 1 + (size_t)((r >> 16) % 32768);
	}
	uint8_t fill = (uint8_t)((r & 0x7fU) | 0x20U);
	memset(buf, fill, len);

	if (pwrite_all(fd, buf, len, (off_t)off) < 0) {
		int e = errno;
		close(fd);
		if (is_fatal_errno(e))
			fail_fatal(cfg, "pwrite", p, e);
		return;
	}

	if ((r % 7) == 0) {
		off_t nsz = (off_t)((r >> 24) % 49152);
		if (ftruncate(fd, nsz) < 0 && is_fatal_errno(errno)) {
			int e = errno;
			close(fd);
			fail_fatal(cfg, "ftruncate", p, e);
		}
	}

	if ((r % 5) == 0) {
		if (fdatasync(fd) < 0 && is_fatal_errno(errno)) {
			int e = errno;
			close(fd);
			fail_fatal(cfg, "fdatasync", p, e);
		}
		st->fsync_ops++;
	}

	close(fd);
	st->create_write++;
}

static void op_read_check(const struct worker_cfg *cfg, uint64_t *rng,
			  struct op_stats *st, uint8_t *buf)
{
	char p[PATH_BUF_SZ];
	pick_file(cfg, rng, p, sizeof(p));

	int fd = open(p, O_RDONLY | O_NOFOLLOW);
	if (fd < 0) {
		if (is_fatal_errno(errno))
			fail_fatal(cfg, "open_read", p, errno);
		return;
	}
	struct stat sb;
	if (fstat(fd, &sb) < 0) {
		int e = errno;
		close(fd);
		if (is_fatal_errno(e))
			fail_fatal(cfg, "fstat", p, e);
		return;
	}
	if (S_ISREG(sb.st_mode) && sb.st_size > 0) {
		size_t todo = (sb.st_size > 32768) ? 32768 : (size_t)sb.st_size;
		if (pread_all(fd, buf, todo, 0) < 0) {
			int e = errno;
			close(fd);
			if (is_fatal_errno(e))
				fail_fatal(cfg, "pread", p, e);
			return;
		}
		st->read_chk++;
	}
	close(fd);
}

static void op_mkdir_rmdir(const struct worker_cfg *cfg, uint64_t *rng,
			   struct op_stats *st)
{
	char dir[256];
	char sub[PATH_BUF_SZ];
	pick_dir(cfg, rng, dir, sizeof(dir));
	unsigned k = (unsigned)(rng_next(rng) % 8);
	snprintf(sub, sizeof(sub), "%s/sub%u", dir, k);

	if ((rng_next(rng) & 1) == 0) {
		if (mkdir(sub, 0755) < 0 && is_fatal_errno(errno))
			fail_fatal(cfg, "mkdir", sub, errno);
	} else {
		if (rmdir(sub) < 0 && is_fatal_errno(errno))
			fail_fatal(cfg, "rmdir", sub, errno);
	}
	st->mkdir_rmdir++;
}

static void op_unlink(const struct worker_cfg *cfg, uint64_t *rng,
		      struct op_stats *st)
{
	char p[PATH_BUF_SZ];
	pick_file(cfg, rng, p, sizeof(p));
	if (unlink(p) < 0 && is_fatal_errno(errno))
		fail_fatal(cfg, "unlink", p, errno);
	st->unlink_ops++;
}

static void op_open_unlink_orphan(const struct worker_cfg *cfg, uint64_t *rng,
				  struct op_stats *st, uint8_t *buf)
{
	char p[PATH_BUF_SZ];
	uint64_t tag = rng_next(rng);
	snprintf(p, sizeof(p), "%s/w%d/orphan_%" PRIx64, cfg->root, cfg->id, tag);

	int fd = open(p, O_RDWR | O_CREAT | O_EXCL, 0644);
	if (fd < 0) {
		if (is_fatal_errno(errno))
			fail_fatal(cfg, "orphan_open", p, errno);
		return;
	}
	if (unlink(p) < 0) {
		int e = errno;
		close(fd);
		fail_fatal(cfg, "orphan_unlink", p, e);
	}

	/* Write, fdatasync, and verify data on unlinked-but-open orphan inode */
	size_t len = 4096 + (size_t)(tag % 12288);
	uint8_t expect = (uint8_t)((tag & 0x7fU) | 0x41U);
	memset(buf, expect, len);
	if (pwrite_all(fd, buf, len, 0) < 0) {
		int e = errno;
		close(fd);
		fail_fatal(cfg, "orphan_pwrite", p, e);
	}
	if (fdatasync(fd) < 0) {
		int e = errno;
		close(fd);
		fail_fatal(cfg, "orphan_fdatasync", p, e);
	}

	memset(buf, 0, len);
	ssize_t got = pread_all(fd, buf, len, 0);
	if (got != (ssize_t)len) {
		close(fd);
		fprintf(stderr, "[fsstress w%d] FATAL orphan readback short: %zd != %zu\n",
			cfg->id, got, len);
		_exit(1);
	}
	for (size_t i = 0; i < len; i++) {
		if (buf[i] != expect) {
			close(fd);
			fprintf(stderr, "[fsstress w%d] FATAL orphan corruption at %zu\n",
				cfg->id, i);
			_exit(1);
		}
	}
	close(fd);
	st->orphan_ok++;
}

static void op_hardlink(const struct worker_cfg *cfg, uint64_t *rng,
			struct op_stats *st)
{
	char src[PATH_BUF_SZ], dst[PATH_BUF_SZ];
	pick_file(cfg, rng, src, sizeof(src));
	pick_file(cfg, rng, dst, sizeof(dst));
	if (link(src, dst) < 0 && is_fatal_errno(errno))
		fail_fatal(cfg, "link", dst, errno);
	st->link_ops++;
}

static void op_symlink(const struct worker_cfg *cfg, uint64_t *rng,
		       struct op_stats *st)
{
	char p[PATH_BUF_SZ], target[128], rb[128];
	uint64_t r = rng_next(rng);
	snprintf(p, sizeof(p), "%s/w%d/sym_%u", cfg->root, cfg->id, (unsigned)(r % 16));
	snprintf(target, sizeof(target), "target_w%d_%" PRIx64, cfg->id, r);

	unlink(p);
	if (symlink(target, p) < 0) {
		if (is_fatal_errno(errno))
			fail_fatal(cfg, "symlink", p, errno);
		return;
	}
	ssize_t n = readlink(p, rb, sizeof(rb) - 1);
	if (n < 0) {
		if (is_fatal_errno(errno))
			fail_fatal(cfg, "readlink", p, errno);
		return;
	}
	rb[n] = '\0';
	if (strcmp(rb, target) != 0) {
		fprintf(stderr, "[fsstress w%d] FATAL readlink mismatch on %s: got '%s' want '%s'\n",
			cfg->id, p, rb, target);
		_exit(1);
	}
	st->symlink_ok++;
}

static void op_rename(const struct worker_cfg *cfg, uint64_t *rng,
		      struct op_stats *st)
{
	char src[PATH_BUF_SZ], dst[PATH_BUF_SZ];
	pick_file(cfg, rng, src, sizeof(src));
	pick_file(cfg, rng, dst, sizeof(dst));
	if (strcmp(src, dst) == 0)
		return;

	if (cfg->do_exchange && (rng_next(rng) % 4) == 0) {
		long rc = syscall(SYS_renameat2, AT_FDCWD, src, AT_FDCWD, dst, RENAME_EXCHANGE);
		if (rc == 0) {
			st->exchange_ok++;
			return;
		}
		if (is_fatal_errno(errno))
			fail_fatal(cfg, "renameat2(EXCHANGE)", dst, errno);
		return;
	}

	if (rename(src, dst) < 0 && is_fatal_errno(errno))
		fail_fatal(cfg, "rename", dst, errno);
	st->rename_ops++;
}

static void op_xattr(const struct worker_cfg *cfg, uint64_t *rng,
		     struct op_stats *st, uint8_t *buf)
{
	if (!cfg->do_xattr)
		return;
	char p[PATH_BUF_SZ];
	char name[64];
	uint64_t r = rng_next(rng);
	/* Use worker-private path so readback verification has no writer race. */
	snprintf(p, sizeof(p), "%s/w%d/d%u/xf%u", cfg->root, cfg->id,
		 (unsigned)(r % MAX_SUBDIRS), (unsigned)((r >> 8) % 8));
	snprintf(name, sizeof(name), "user.kfs_k%u", (unsigned)((r >> 16) % 6));

	int fd = open(p, O_RDWR | O_CREAT | O_NOFOLLOW, 0644);
	if (fd < 0) {
		if (is_fatal_errno(errno))
			fail_fatal(cfg, "xattr_open", p, errno);
		return;
	}
	close(fd);

	if ((r % 5) == 0) {
		if (removexattr(p, name) < 0 && errno != ENODATA && errno != EOPNOTSUPP &&
		    is_fatal_errno(errno))
			fail_fatal(cfg, "removexattr", p, errno);
		st->xattr_ok++;
		return;
	}

	/* Mix small 32B inline xattrs and 2KiB values to trigger external xattr blocks */
	size_t vlen = ((r % 3) == 0) ? XATTR_BIG_SZ : 32;
	uint8_t val = (uint8_t)((r & 0x5fU) + 0x20U);
	memset(buf, val, vlen);

	if (setxattr(p, name, buf, vlen, 0) < 0) {
		if (errno == EOPNOTSUPP || errno == ENOSPC)
			return;
		if (is_fatal_errno(errno))
			fail_fatal(cfg, "setxattr", p, errno);
		return;
	}

	uint8_t rb[XATTR_BIG_SZ];
	ssize_t got = getxattr(p, name, rb, sizeof(rb));
	if (got != (ssize_t)vlen || memcmp(rb, buf, vlen) != 0) {
		fprintf(stderr, "[fsstress w%d] FATAL xattr mismatch on %s (%s): got=%zd want=%zu\n",
			cfg->id, p, name, got, vlen);
		_exit(1);
	}
	st->xattr_ok++;
}

static void op_readdir_and_fsync(const struct worker_cfg *cfg, uint64_t *rng,
				 struct op_stats *st)
{
	char dir[PATH_BUF_SZ];
	pick_dir(cfg, rng, dir, sizeof(dir));
	DIR *dp = opendir(dir);
	if (!dp) {
		if (is_fatal_errno(errno))
			fail_fatal(cfg, "opendir", dir, errno);
		return;
	}
	errno = 0;
	while (readdir(dp) != NULL)
		;
	if (errno != 0 && is_fatal_errno(errno)) {
		int e = errno;
		closedir(dp);
		fail_fatal(cfg, "readdir", dir, e);
	}
	int dfd = dirfd(dp);
	if (dfd >= 0 && (rng_next(rng) % 3) == 0) {
		if (fsync(dfd) < 0 && is_fatal_errno(errno)) {
			int e = errno;
			closedir(dp);
			fail_fatal(cfg, "fsync(dir)", dir, e);
		}
		st->fsync_ops++;
	}
	closedir(dp);
	st->readdir_ops++;
}

static void run_worker(const struct worker_cfg *cfg)
{
	uint64_t rng = cfg->seed ^ ((uint64_t)(cfg->id + 1) * 0x9e3779b97f4a7c15ULL);
	struct op_stats st;
	memset(&st, 0, sizeof(st));

	uint8_t *buf = malloc(65536);
	if (!buf)
		_exit(1);

	/* Prepare private worker directories */
	char dir[PATH_BUF_SZ];
	snprintf(dir, sizeof(dir), "%s/w%d", cfg->root, cfg->id);
	mkdir(dir, 0755);
	for (unsigned d = 0; d < MAX_SUBDIRS; d++) {
		snprintf(dir, sizeof(dir), "%s/w%d/d%u", cfg->root, cfg->id, d);
		mkdir(dir, 0755);
	}

	for (uint64_t i = 0; i < cfg->ops; i++) {
		uint64_t p = rng_next(&rng) % 100;
		if (p < 28)
			op_create_or_write(cfg, &rng, &st, buf);
		else if (p < 42)
			op_read_check(cfg, &rng, &st, buf);
		else if (p < 50)
			op_mkdir_rmdir(cfg, &rng, &st);
		else if (p < 60)
			op_unlink(cfg, &rng, &st);
		else if (p < 66)
			op_open_unlink_orphan(cfg, &rng, &st, buf);
		else if (p < 72)
			op_hardlink(cfg, &rng, &st);
		else if (p < 78)
			op_symlink(cfg, &rng, &st);
		else if (p < 88)
			op_rename(cfg, &rng, &st);
		else if (p < 95)
			op_xattr(cfg, &rng, &st, buf);
		else
			op_readdir_and_fsync(cfg, &rng, &st);
	}

	printf("[fsstress w%d] OK ops=%" PRIu64 " wr=%" PRIu64 " rd=%" PRIu64
	       " mv=%" PRIu64 " xchg=%" PRIu64 " orph=%" PRIu64
	       " xattr=%" PRIu64 " sym=%" PRIu64 " sync=%" PRIu64 "\n",
	       cfg->id, cfg->ops, st.create_write, st.read_chk,
	       st.rename_ops, st.exchange_ok, st.orphan_ok,
	       st.xattr_ok, st.symlink_ok, st.fsync_ops);
	fflush(stdout);
	free(buf);
	_exit(0);
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
			"usage: fsstress_kestrel <dir> [--procs P] [--ops N] [--seed S]\n"
			"       [--no-xattr] [--no-exchange]\n");
		return 2;
	}

	const char *root = argv[1];
	int procs = 4;
	uint64_t ops = 2000;
	uint64_t seed = 20261215ULL;
	bool do_xattr = true;
	bool do_exchange = true;

	for (int i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--procs") == 0 && i + 1 < argc)
			procs = atoi(argv[++i]);
		else if (strcmp(argv[i], "--ops") == 0 && i + 1 < argc)
			ops = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc)
			seed = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--no-xattr") == 0)
			do_xattr = false;
		else if (strcmp(argv[i], "--no-exchange") == 0)
			do_exchange = false;
		else {
			fprintf(stderr, "unknown option: %s\n", argv[i]);
			return 2;
		}
	}

	if (procs < 1 || procs > 16) {
		fprintf(stderr, "error: --procs must be 1..16\n");
		return 2;
	}

	mkdir(root, 0755);
	char sdir[PATH_BUF_SZ];
	snprintf(sdir, sizeof(sdir), "%s/shared", root);
	mkdir(sdir, 0755);
	for (unsigned d = 0; d < 4; d++) {
		snprintf(sdir, sizeof(sdir), "%s/shared/d%u", root, d);
		mkdir(sdir, 0755);
	}

	pid_t pids[16];
	for (int w = 0; w < procs; w++) {
		struct worker_cfg cfg = {
			.root = root,
			.id = w,
			.ops = ops,
			.seed = seed,
			.do_xattr = do_xattr,
			.do_exchange = do_exchange,
		};
		pid_t pid = fork();
		if (pid < 0) {
			perror("fork");
			return 1;
		}
		if (pid == 0)
			run_worker(&cfg);
		pids[w] = pid;
	}

	int failed = 0;
	for (int w = 0; w < procs; w++) {
		int status = 0;
		if (waitpid(pids[w], &status, 0) < 0) {
			perror("waitpid");
			failed = 1;
		} else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			fprintf(stderr, "[fsstress] worker %d failed (status=0x%x)\n", w, status);
			failed = 1;
		}
	}

	if (failed)
		return 1;

	printf("[fsstress_kestrel] PASSED procs=%d ops_per_proc=%" PRIu64 " total_ops=%" PRIu64 " seed=%" PRIu64 "\n",
	       procs, ops, (uint64_t)procs * ops, seed);
	return 0;
}
