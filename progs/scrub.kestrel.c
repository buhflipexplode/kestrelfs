/* SPDX-License-Identifier: 0BSD */
/*
 * scrub.kestrel — Online metadata/data scrubber and flash telemetry inspector.
 *
 * Drives KFS_IOC_SCRUB_START (optionally in segment batches for progress
 * reporting) and KFS_IOC_GET_STATS to report live utilization and FS-WAF.
 *
 * Exit codes:
 *   0 — Clean (zero integrity errors detected)
 *   1 — Corruption detected (errors_found > 0)
 *   2 — Usage or operational/ioctl error
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "kestrel.h"

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [OPTIONS] <mountpoint>\n"
		"Options:\n"
		"  -d, --data             Verify metadata and KFS_BLK_CSUM data (default)\n"
		"  -m, --meta-only        Verify metadata only (NIT, SIT, sealed SSA)\n"
		"  -s, --start-seg N      First Main Area segment to scrub (default: 0)\n"
		"  -e, --end-seg N        Exclusive end segment (0 = end of volume)\n"
		"  -b, --batch-segs N     Scrub N segments per ioctl with progress\n"
		"  -S, --stats            Show volume statistics and FS-WAF\n"
		"      --stats-only       Show volume statistics without scrubbing\n"
		"  -q, --quiet            Suppress progress output\n"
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

static double elapsed_sec(const struct timespec *t0, const struct timespec *t1)
{
	return (double)(t1->tv_sec - t0->tv_sec) +
	       (double)(t1->tv_nsec - t0->tv_nsec) * 1e-9;
}

static void print_stats(const struct kfs_fs_stats *st)
{
	double util_pct = 0.0;

	if (st->total_blocks > 0)
		util_pct = (100.0 * (double)st->valid_blocks) /
			   (double)st->total_blocks;

	printf("KestrelFS Volume Statistics:\n");
	printf("  cp_ver:               %" PRIu64 "\n", (uint64_t)st->cp_ver);
	printf("  last_tx_id:           %" PRIu64 "\n", (uint64_t)st->last_tx_id);
	printf("  total_blocks:         %" PRIu64 " (%.1f MiB)\n",
	       (uint64_t)st->total_blocks,
	       ((double)st->total_blocks * KFS_BLOCK_SIZE) / (1024.0 * 1024.0));
	printf("  valid_blocks:         %" PRIu64 " (%.1f%%)\n",
	       (uint64_t)st->valid_blocks, util_pct);
	printf("  free_segments:        %" PRIu64 "\n", (uint64_t)st->free_segments);
	printf("  prefree_segments:     %" PRIu64 "\n", (uint64_t)st->prefree_segments);
	printf("  vfs_bytes_written:    %" PRIu64 "\n", (uint64_t)st->vfs_bytes_written);
	printf("  device_bytes_written: %" PRIu64 "\n", (uint64_t)st->device_bytes_written);
	if (st->vfs_bytes_written > 0) {
		double waf = (double)st->device_bytes_written /
			     (double)st->vfs_bytes_written;
		printf("  fs_waf:               %.2fx\n", waf);
	} else {
		printf("  fs_waf:               n/a (no VFS writes recorded)\n");
	}
}

int main(int argc, char **argv)
{
	uint32_t scrub_flags = KFS_SCRUB_F_DATA;
	uint64_t start_seg = 0;
	uint64_t end_seg = 0;
	uint64_t batch_segs = 0;
	bool show_stats = false;
	bool stats_only = false;
	bool quiet = false;

	enum { OPT_STATS_ONLY = 1000, OPT_VERSION = 1001 };
	static const struct option long_opts[] = {
		{ "data",	no_argument,		NULL, 'd' },
		{ "meta-only",	no_argument,		NULL, 'm' },
		{ "start-seg",	required_argument,	NULL, 's' },
		{ "end-seg",	required_argument,	NULL, 'e' },
		{ "batch-segs",	required_argument,	NULL, 'b' },
		{ "stats",	no_argument,		NULL, 'S' },
		{ "stats-only",	no_argument,		NULL, OPT_STATS_ONLY },
		{ "quiet",	no_argument,		NULL, 'q' },
		{ "version",	no_argument,		NULL, OPT_VERSION },
		{ "help",	no_argument,		NULL, 'h' },
		{ NULL,		0,			NULL, 0 },
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "dms:e:b:Sqh",
				  long_opts, NULL)) != -1) {
		switch (opt) {
		case 'd':
			scrub_flags = KFS_SCRUB_F_DATA;
			break;
		case 'm':
			scrub_flags = KFS_SCRUB_F_META_ONLY;
			break;
		case 's':
			if (parse_u64(optarg, &start_seg) < 0) {
				fprintf(stderr, "invalid --start-seg: %s\n", optarg);
				return 2;
			}
			break;
		case 'e':
			if (parse_u64(optarg, &end_seg) < 0) {
				fprintf(stderr, "invalid --end-seg: %s\n", optarg);
				return 2;
			}
			break;
		case 'b':
			if (parse_u64(optarg, &batch_segs) < 0) {
				fprintf(stderr, "invalid --batch-segs: %s\n", optarg);
				return 2;
			}
			break;
		case 'S':
			show_stats = true;
			break;
		case OPT_STATS_ONLY:
			show_stats = true;
			stats_only = true;
			break;
		case 'q':
			quiet = true;
			break;
		case OPT_VERSION:
			printf("scrub.kestrel (kestrel-progs) %s\n", KFS_PROGS_VERSION);
			return 0;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 2;
		}
	}

	if (optind + 1 != argc) {
		usage(argv[0]);
		return 2;
	}
	if (end_seg != 0 && end_seg <= start_seg) {
		fprintf(stderr, "end-seg (%" PRIu64 ") must exceed start-seg (%" PRIu64 ")\n",
			end_seg, start_seg);
		return 2;
	}

	const char *path = argv[optind];
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open(%s): %s\n", path, strerror(errno));
		return 2;
	}

	struct kfs_fs_stats stats;
	memset(&stats, 0, sizeof(stats));
	bool have_stats = (ioctl(fd, KFS_IOC_GET_STATS, &stats) == 0);
	if (!have_stats && stats_only) {
		fprintf(stderr, "KFS_IOC_GET_STATS(%s): %s\n",
			path, strerror(errno));
		close(fd);
		return 2;
	}

	if (stats_only) {
		print_stats(&stats);
		close(fd);
		return 0;
	}

	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);

	uint64_t total_checked = 0;
	uint64_t total_errors = 0;
	uint64_t first_bad = 0;

	/*
	 * If --batch-segs was requested and we know the upper segment bound
	 * (from --end-seg or total_blocks / 512), scrub in incremental chunks.
	 * Otherwise issue a single full-range KFS_IOC_SCRUB_START.
	 */
	uint64_t bound = end_seg;
	if (bound == 0 && batch_segs > 0 && have_stats && stats.total_blocks > 0)
		bound = stats.total_blocks >> KFS_BLOCKS_PER_SEG_SHIFT;

	if (batch_segs > 0 && bound > start_seg) {
		for (uint64_t cur = start_seg; cur < bound; cur += batch_segs) {
			uint64_t nxt = cur + batch_segs;
			if (nxt > bound || nxt < cur)
				nxt = bound;

			struct kfs_scrub_args args;
			memset(&args, 0, sizeof(args));
			args.flags = scrub_flags;
			args.start_seg = cur;
			args.end_seg = nxt;

			if (ioctl(fd, KFS_IOC_SCRUB_START, &args) < 0) {
				/*
				 * When end_seg was inferred from total_blocks
				 * (which may include Regions 0-4), EINVAL past
				 * the first batch marks end of Main Area.
				 */
				if (end_seg == 0 && cur > start_seg &&
				    errno == EINVAL)
					break;
				fprintf(stderr,
					"KFS_IOC_SCRUB_START([%" PRIu64 "..%" PRIu64 ")): %s\n",
					cur, nxt, strerror(errno));
				close(fd);
				return 2;
			}

			total_checked += args.blocks_checked;
			total_errors += args.errors_found;
			if (first_bad == 0 && args.first_bad_blk != 0)
				first_bad = args.first_bad_blk;

			if (!quiet) {
				double pct = (100.0 * (double)(nxt - start_seg)) /
					     (double)(bound - start_seg);
				printf("\rscrub %s: %.1f%% (%" PRIu64 " blocks, %" PRIu64 " errors)",
				       path, pct, total_checked, total_errors);
				fflush(stdout);
			}
		}
		if (!quiet)
			printf("\n");
	} else {
		struct kfs_scrub_args args;
		memset(&args, 0, sizeof(args));
		args.flags = scrub_flags;
		args.start_seg = start_seg;
		args.end_seg = end_seg;

		if (ioctl(fd, KFS_IOC_SCRUB_START, &args) < 0) {
			fprintf(stderr, "KFS_IOC_SCRUB_START(%s): %s\n",
				path, strerror(errno));
			close(fd);
			return 2;
		}
		total_checked = args.blocks_checked;
		total_errors = args.errors_found;
		first_bad = args.first_bad_blk;
	}

	clock_gettime(CLOCK_MONOTONIC, &t1);

	if (!quiet || total_errors > 0) {
		printf("scrub %s (%s): %" PRIu64 " blocks checked, %" PRIu64
		       " errors in %.3fs\n",
		       path,
		       (scrub_flags & KFS_SCRUB_F_META_ONLY) ? "meta-only" : "meta+data",
		       total_checked, total_errors, elapsed_sec(&t0, &t1));
		if (total_errors > 0)
			fprintf(stderr, "ERROR: first corrupt physical block: %" PRIu64 "\n",
				first_bad);
	}

	if (show_stats) {
		if (ioctl(fd, KFS_IOC_GET_STATS, &stats) == 0)
			print_stats(&stats);
		else if (have_stats)
			print_stats(&stats);
	}

	close(fd);
	return (total_errors > 0) ? 1 : 0;
}
