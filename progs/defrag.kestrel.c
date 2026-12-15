/* SPDX-License-Identifier: 0BSD */
/*
 * defrag.kestrel — Online extent defragmenter for KestrelFS.
 *
 * Inspects file fragmentation via FS_IOC_FIEMAP and rewrites fragmented
 * non-hole, non-inline data extents in contiguous 1 MiB CoW chunks followed
 * by fsync(), preserving inode numbers, hard links, xattrs, sparse holes,
 * and file timestamps. Optionally triggers KFS_IOC_GC_RUN and
 * KFS_IOC_CHECKPOINT to reclaim emptied segments.
 */
#define _POSIX_C_SOURCE 200809L

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "kestrel.h"

#define DEFRAG_CHUNK_BYTES	(1024U * 1024U)	/* 1 MiB = 256 x 4 KiB blocks */
#define FIEMAP_BATCH_EXTENTS	256U

struct defrag_opts {
	uint64_t	min_extents;
	uint32_t	gc_segments;
	bool		recursive;
	bool		dry_run;
	bool		run_gc;
	bool		gc_urgent;
	bool		run_checkpoint;
	bool		verbose;
};

struct defrag_summary {
	uint64_t	files_scanned;
	uint64_t	files_defragged;
	uint64_t	files_skipped;
	uint64_t	files_failed;
	uint64_t	bytes_rewritten;
};

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [OPTIONS] <path>...\n"
		"Options:\n"
		"  -r, --recursive        Recurse into directories (same mount only)\n"
		"  -m, --min-extents N    Only rewrite files with >= N extents (default: 2)\n"
		"  -n, --dry-run          Report fragmented files without rewriting\n"
		"  -g, --gc[=N]           Invoke KFS_IOC_GC_RUN after defrag (N segs)\n"
		"  -u, --urgent           Set KFS_GC_F_URGENT when running GC\n"
		"  -c, --checkpoint       Invoke KFS_IOC_CHECKPOINT when finished\n"
		"  -v, --verbose          Print per-file extent counts\n"
		"      --version          Show version information\n"
		"  -h, --help             Show this help\n",
		prog);
}

static int parse_u64(const char *arg, uint64_t *out)
{
	char *end = NULL;
	unsigned long long v;

	if (!arg || *arg < '0' || *arg > '9')
		return -1;
	errno = 0;
	v = strtoull(arg, &end, 0);
	if (errno != 0 || !end || *end != '\0')
		return -1;
	*out = (uint64_t)v;
	return 0;
}

/* Count mapped non-inline extents via FS_IOC_FIEMAP. */
static int count_extents(int fd, uint64_t *ext_count_out, bool *has_inline_out)
{
	size_t buf_sz = sizeof(struct fiemap) +
			FIEMAP_BATCH_EXTENTS * sizeof(struct fiemap_extent);
	struct fiemap *fm = calloc(1, buf_sz);
	uint64_t start = 0;
	uint64_t count = 0;
	bool has_inline = false;

	if (!fm)
		return -ENOMEM;

	for (;;) {
		fm->fm_start = start;
		fm->fm_length = FIEMAP_MAX_OFFSET - start;
		fm->fm_flags = FIEMAP_FLAG_SYNC;
		fm->fm_extent_count = FIEMAP_BATCH_EXTENTS;
		fm->fm_mapped_extents = 0;

		if (ioctl(fd, FS_IOC_FIEMAP, fm) < 0) {
			int err = -errno;
			free(fm);
			return err;
		}
		if (fm->fm_mapped_extents == 0)
			break;

		bool last = false;
		for (uint32_t i = 0; i < fm->fm_mapped_extents; i++) {
			const struct fiemap_extent *e = &fm->fm_extents[i];
			if (e->fe_flags & FIEMAP_EXTENT_DATA_INLINE)
				has_inline = true;
			count++;
			if (e->fe_flags & FIEMAP_EXTENT_LAST)
				last = true;
			start = e->fe_logical + e->fe_length;
		}
		if (last || start >= FIEMAP_MAX_OFFSET)
			break;
	}

	free(fm);
	*ext_count_out = count;
	*has_inline_out = has_inline;
	return 0;
}

static int rewrite_range(int fd, uint64_t off, uint64_t len, uint8_t *buf,
			 uint64_t *bytes_out)
{
	uint64_t pos = off;
	uint64_t rem = len;

	while (rem > 0) {
		size_t chunk = (rem > DEFRAG_CHUNK_BYTES) ?
			       DEFRAG_CHUNK_BYTES : (size_t)rem;
		size_t done = 0;

		while (done < chunk) {
			ssize_t r = pread(fd, buf + done, chunk - done,
					  (off_t)(pos + done));
			if (r < 0) {
				if (errno == EINTR)
					continue;
				return -errno;
			}
			if (r == 0)
				return 0;
			done += (size_t)r;
		}

		size_t written = 0;
		while (written < done) {
			ssize_t w = pwrite(fd, buf + written, done - written,
					   (off_t)(pos + written));
			if (w < 0) {
				if (errno == EINTR)
					continue;
				return -errno;
			}
			written += (size_t)w;
		}

		*bytes_out += written;
		pos += done;
		rem -= done;
	}
	return 0;
}

/*
 * Rewrite only allocated, written, non-inline extents so sparse holes and
 * fallocate() unwritten ranges remain untouched.
 */
static int rewrite_allocated_extents(int fd, uint64_t file_size,
				     uint64_t *bytes_out)
{
	size_t buf_sz = sizeof(struct fiemap) +
			FIEMAP_BATCH_EXTENTS * sizeof(struct fiemap_extent);
	struct fiemap *fm = calloc(1, buf_sz);
	uint8_t *io_buf = malloc(DEFRAG_CHUNK_BYTES);
	uint64_t start = 0;
	int ret = 0;

	if (!fm || !io_buf) {
		free(fm);
		free(io_buf);
		return -ENOMEM;
	}

	uint64_t run_start = 0;
	uint64_t run_len = 0;

	while (start < file_size) {
		fm->fm_start = start;
		fm->fm_length = file_size - start;
		fm->fm_flags = FIEMAP_FLAG_SYNC;
		fm->fm_extent_count = FIEMAP_BATCH_EXTENTS;
		fm->fm_mapped_extents = 0;

		if (ioctl(fd, FS_IOC_FIEMAP, fm) < 0) {
			ret = -errno;
			break;
		}
		if (fm->fm_mapped_extents == 0)
			break;

		bool last = false;
		for (uint32_t i = 0; i < fm->fm_mapped_extents; i++) {
			const struct fiemap_extent *e = &fm->fm_extents[i];
			uint64_t e_end = e->fe_logical + e->fe_length;

			if (e->fe_flags & FIEMAP_EXTENT_LAST)
				last = true;
			start = e_end;

			if (e->fe_flags & (FIEMAP_EXTENT_UNWRITTEN |
					   FIEMAP_EXTENT_DATA_INLINE))
				continue;
			if (e->fe_logical >= file_size)
				continue;

			uint64_t len = e->fe_length;
			if (e->fe_logical + len > file_size)
				len = file_size - e->fe_logical;

			/* Coalesce logically adjacent written extents before pwrite. */
			if (run_len > 0 && run_start + run_len == e->fe_logical) {
				run_len += len;
			} else {
				if (run_len > 0) {
					ret = rewrite_range(fd, run_start,
							    run_len, io_buf,
							    bytes_out);
					if (ret < 0)
						goto out;
				}
				run_start = e->fe_logical;
				run_len = len;
			}
		}
		if (last)
			break;
	}

	if (ret == 0 && run_len > 0)
		ret = rewrite_range(fd, run_start, run_len, io_buf, bytes_out);

out:
	free(fm);
	free(io_buf);
	return ret;
}

static void defrag_file(const char *path, const struct stat *st,
			const struct defrag_opts *opts,
			struct defrag_summary *sum)
{
	sum->files_scanned++;

	if (st->st_size <= 0) {
		sum->files_skipped++;
		return;
	}

	int open_flags = (opts->dry_run ? O_RDONLY : O_RDWR) |
			 O_NOFOLLOW | O_CLOEXEC;
	int fd = open(path, open_flags);
	if (fd < 0) {
		fprintf(stderr, "open(%s): %s\n", path, strerror(errno));
		sum->files_failed++;
		return;
	}

	uint64_t before_ext = 0;
	bool has_inline = false;
	int rc = count_extents(fd, &before_ext, &has_inline);
	if (rc < 0) {
		fprintf(stderr, "FIEMAP(%s): %s\n", path, strerror(-rc));
		sum->files_failed++;
		close(fd);
		return;
	}

	if (has_inline || before_ext < opts->min_extents) {
		if (opts->verbose)
			printf("skip %s (%" PRIu64 " extents%s)\n",
			       path, before_ext, has_inline ? ", inline" : "");
		sum->files_skipped++;
		close(fd);
		return;
	}

	if (opts->dry_run) {
		printf("would defrag %s (%" PRIu64 " extents, %" PRIu64 " bytes)\n",
		       path, before_ext, (uint64_t)st->st_size);
		sum->files_defragged++;
		close(fd);
		return;
	}

	struct timespec saved_times[2] = { st->st_atim, st->st_mtim };
	uint64_t rewritten = 0;

	rc = rewrite_allocated_extents(fd, (uint64_t)st->st_size, &rewritten);
	if (rc < 0) {
		fprintf(stderr, "defrag rewrite(%s): %s\n", path, strerror(-rc));
		sum->files_failed++;
		close(fd);
		return;
	}

	/* Preserve original atime/mtime before committing new extents. */
	(void)futimens(fd, saved_times);

	if (fsync(fd) < 0) {
		fprintf(stderr, "fsync(%s): %s\n", path, strerror(errno));
		sum->files_failed++;
		close(fd);
		return;
	}

	uint64_t after_ext = before_ext;
	(void)count_extents(fd, &after_ext, &has_inline);

	if (opts->verbose)
		printf("defrag %s: %" PRIu64 " -> %" PRIu64 " extents (%" PRIu64 " bytes)\n",
		       path, before_ext, after_ext, rewritten);

	sum->files_defragged++;
	sum->bytes_rewritten += rewritten;
	close(fd);
}

static void walk_path(const char *path, dev_t root_dev,
		      const struct defrag_opts *opts,
		      struct defrag_summary *sum)
{
	struct stat st;

	if (lstat(path, &st) < 0) {
		fprintf(stderr, "lstat(%s): %s\n", path, strerror(errno));
		sum->files_failed++;
		return;
	}
	if (st.st_dev != root_dev)
		return; /* Never cross filesystem mount boundaries */

	if (S_ISREG(st.st_mode)) {
		defrag_file(path, &st, opts, sum);
		return;
	}
	if (!S_ISDIR(st.st_mode))
		return;
	if (!opts->recursive) {
		fprintf(stderr, "skipping directory %s (use -r to recurse)\n", path);
		return;
	}

	DIR *dir = opendir(path);
	if (!dir) {
		fprintf(stderr, "opendir(%s): %s\n", path, strerror(errno));
		sum->files_failed++;
		return;
	}

	struct dirent *de;
	while ((de = readdir(dir)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;

		char child[PATH_MAX];
		int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
		if (n < 0 || (size_t)n >= sizeof(child)) {
			fprintf(stderr, "path too long under %s\n", path);
			sum->files_failed++;
			continue;
		}
		walk_path(child, root_dev, opts, sum);
	}
	closedir(dir);
}

int main(int argc, char **argv)
{
	struct defrag_opts opts;
	memset(&opts, 0, sizeof(opts));
	opts.min_extents = 2;

	enum { OPT_VERSION = 1000 };
	static const struct option long_opts[] = {
		{ "recursive",	no_argument,		NULL, 'r' },
		{ "min-extents",required_argument,	NULL, 'm' },
		{ "dry-run",	no_argument,		NULL, 'n' },
		{ "gc",		optional_argument,	NULL, 'g' },
		{ "urgent",	no_argument,		NULL, 'u' },
		{ "checkpoint",	no_argument,		NULL, 'c' },
		{ "verbose",	no_argument,		NULL, 'v' },
		{ "version",	no_argument,		NULL, OPT_VERSION },
		{ "help",	no_argument,		NULL, 'h' },
		{ NULL,		0,			NULL, 0 },
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "rm:ng::ucvh",
				  long_opts, NULL)) != -1) {
		switch (opt) {
		case 'r':
			opts.recursive = true;
			break;
		case 'm':
			if (parse_u64(optarg, &opts.min_extents) < 0 ||
			    opts.min_extents == 0) {
				fprintf(stderr, "invalid --min-extents: %s\n", optarg);
				return 2;
			}
			break;
		case 'n':
			opts.dry_run = true;
			break;
		case 'g':
			opts.run_gc = true;
			if (optarg) {
				uint64_t n = 0;
				if (parse_u64(optarg, &n) < 0 || n > UINT32_MAX) {
					fprintf(stderr, "invalid --gc count: %s\n", optarg);
					return 2;
				}
				opts.gc_segments = (uint32_t)n;
			}
			break;
		case 'u':
			opts.gc_urgent = true;
			break;
		case 'c':
			opts.run_checkpoint = true;
			break;
		case 'v':
			opts.verbose = true;
			break;
		case OPT_VERSION:
			printf("defrag.kestrel (kestrel-progs) %s\n", KFS_PROGS_VERSION);
			return 0;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 2;
		}
	}

	if (optind >= argc) {
		usage(argv[0]);
		return 2;
	}

	struct defrag_summary sum;
	memset(&sum, 0, sizeof(sum));

	for (int i = optind; i < argc; i++) {
		struct stat st;
		if (lstat(argv[i], &st) < 0) {
			fprintf(stderr, "lstat(%s): %s\n", argv[i], strerror(errno));
			sum.files_failed++;
			continue;
		}
		walk_path(argv[i], st.st_dev, &opts, &sum);
	}

	if (!opts.dry_run && (opts.run_gc || opts.run_checkpoint)) {
		int fd = open(argv[optind], O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			fprintf(stderr, "open(%s) for ioctl: %s\n",
				argv[optind], strerror(errno));
			return 1;
		}

		if (opts.run_gc) {
			struct kfs_gc_args gc;
			memset(&gc, 0, sizeof(gc));
			gc.flags = opts.gc_urgent ? KFS_GC_F_URGENT : 0;
			gc.nr_segments = opts.gc_segments;
			if (ioctl(fd, KFS_IOC_GC_RUN, &gc) < 0) {
				fprintf(stderr, "KFS_IOC_GC_RUN: %s\n",
					strerror(errno));
				sum.files_failed++;
			} else {
				printf("gc: migrated %" PRIu64 " blocks, reclaimed %" PRIu64 " segments\n",
				       (uint64_t)gc.migrated_blocks,
				       (uint64_t)gc.reclaimed_segs);
			}
		}

		if (opts.run_checkpoint) {
			if (ioctl(fd, KFS_IOC_CHECKPOINT) < 0) {
				fprintf(stderr, "KFS_IOC_CHECKPOINT: %s\n",
					strerror(errno));
				sum.files_failed++;
			} else if (opts.verbose) {
				printf("checkpoint committed\n");
			}
		}
		close(fd);
	}

	printf("defrag summary: scanned=%" PRIu64 " %s=%" PRIu64
	       " skipped=%" PRIu64 " failed=%" PRIu64 " rewritten=%" PRIu64 " bytes\n",
	       sum.files_scanned,
	       opts.dry_run ? "candidates" : "defragged",
	       sum.files_defragged, sum.files_skipped, sum.files_failed,
	       sum.bytes_rewritten);

	return (sum.files_failed > 0) ? 1 : 0;
}
