/* SPDX-License-Identifier: 0BSD */
/*
 * powerfail_sim.c - Deterministic block-write barrier recorder, replayer,
 * subset-reorder fuzzer, and 512-byte torn-sector injector.
 *
 * Speaks the Linux dm-log-writes v1 binary log format natively so traces
 * recorded either by the kernel dm-log-writes target or by `record` here
 * can be replayed through the exact same crash-consistency pipeline.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Linux drivers/md/dm-log-writes.c v1 on-disk protocol */
#define LOG_FLUSH_FLAG     (1ULL << 0)
#define LOG_FUA_FLAG       (1ULL << 1)
#define LOG_DISCARD_FLAG   (1ULL << 2)
#define LOG_MARK_FLAG      (1ULL << 3)
#define LOG_METADATA_FLAG  (1ULL << 4)

#define WRITE_LOG_VERSION  1ULL
#define WRITE_LOG_MAGIC    0x6a736677736872ULL
#define TORN_UNIT_BYTES    512U

struct log_super {
	uint64_t magic;
	uint64_t version;
	uint64_t nr_entries;
	uint32_t sectorsize;
};

struct log_entry {
	uint64_t sector;      /* in units of super.sectorsize */
	uint64_t nr_sectors;  /* in units of super.sectorsize */
	uint64_t flags;
	uint64_t data_len;    /* mark payload bytes (or inline data) */
	uint64_t payload_off; /* byte offset of data payload inside log file */
	char    *mark;        /* NUL-terminated copy when LOG_MARK_FLAG set */
};

struct log_trace {
	struct log_super  sb;
	struct log_entry *entries;
	size_t            count;
	int               fd;
};

static uint32_t get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] |
	       ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static uint64_t get_le64(const uint8_t *p)
{
	return (uint64_t)get_le32(p) | ((uint64_t)get_le32(p + 4) << 32);
}

static void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void put_le64(uint8_t *p, uint64_t v)
{
	put_le32(p, (uint32_t)(v & 0xffffffffULL));
	put_le32(p + 4, (uint32_t)(v >> 32));
}

static uint64_t xorshift64(uint64_t *state)
{
	uint64_t x = *state ? *state : 0x9e3779b97f4a7c15ULL;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	*state = x;
	return x * 0x2545f4914f6cdd1dULL;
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

static int copy_image(const char *src_path, const char *dst_path)
{
	int sfd = open(src_path, O_RDONLY);
	if (sfd < 0) {
		perror(src_path);
		return -1;
	}

	struct stat st;
	if (fstat(sfd, &st) < 0) {
		perror("fstat");
		close(sfd);
		return -1;
	}

	int dfd = open(dst_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (dfd < 0) {
		perror(dst_path);
		close(sfd);
		return -1;
	}

	if (ftruncate(dfd, st.st_size) < 0) {
		perror("ftruncate");
		close(sfd);
		close(dfd);
		return -1;
	}

	/* Preserve sparseness: skip all-zero 64 KiB chunks. */
	const size_t chunk = 65536;
	uint8_t *buf = malloc(chunk);
	uint8_t *zeros = calloc(1, chunk);
	if (!buf || !zeros) {
		free(buf);
		free(zeros);
		close(sfd);
		close(dfd);
		return -1;
	}

	off_t off = 0;
	while (off < st.st_size) {
		size_t todo = (size_t)((st.st_size - off < (off_t)chunk)
				       ? (st.st_size - off) : (off_t)chunk);
		if (pread_all(sfd, buf, todo, off) < 0) {
			perror("pread");
			free(buf);
			free(zeros);
			close(sfd);
			close(dfd);
			return -1;
		}
		if (memcmp(buf, zeros, todo) != 0) {
			if (pwrite_all(dfd, buf, todo, off) < 0) {
				perror("pwrite");
				free(buf);
				free(zeros);
				close(sfd);
				close(dfd);
				return -1;
			}
		}
		off += (off_t)todo;
	}

	free(buf);
	free(zeros);
	close(sfd);
	close(dfd);
	return 0;
}

static bool is_barrier(const struct log_entry *e)
{
	return (e->flags & (LOG_FLUSH_FLAG | LOG_FUA_FLAG)) != 0;
}

static bool has_payload(const struct log_entry *e)
{
	if (e->flags & (LOG_DISCARD_FLAG | LOG_MARK_FLAG))
		return false;
	return e->nr_sectors > 0;
}

static int load_trace(const char *path, struct log_trace *tr)
{
	memset(tr, 0, sizeof(*tr));
	tr->fd = open(path, O_RDONLY);
	if (tr->fd < 0) {
		perror(path);
		return -1;
	}

	uint8_t hdr[32];
	if (pread_all(tr->fd, hdr, sizeof(hdr), 0) < 0) {
		fprintf(stderr, "error: short superblock in %s\n", path);
		close(tr->fd);
		return -1;
	}

	tr->sb.magic = get_le64(hdr + 0);
	tr->sb.version = get_le64(hdr + 8);
	tr->sb.nr_entries = get_le64(hdr + 16);
	tr->sb.sectorsize = get_le32(hdr + 24);

	if (tr->sb.magic != WRITE_LOG_MAGIC || tr->sb.version != WRITE_LOG_VERSION) {
		fprintf(stderr, "error: bad dm-log-writes header (magic=0x%" PRIx64 " ver=%" PRIu64 ")\n",
			tr->sb.magic, tr->sb.version);
		close(tr->fd);
		return -1;
	}
	if (tr->sb.sectorsize < 512 || (tr->sb.sectorsize & (tr->sb.sectorsize - 1)) != 0) {
		fprintf(stderr, "error: invalid sectorsize %u\n", tr->sb.sectorsize);
		close(tr->fd);
		return -1;
	}

	if (tr->sb.nr_entries > 0) {
		tr->entries = calloc((size_t)tr->sb.nr_entries, sizeof(*tr->entries));
		if (!tr->entries) {
			perror("calloc");
			close(tr->fd);
			return -1;
		}
	}

	uint8_t *sec = malloc(tr->sb.sectorsize);
	if (!sec) {
		perror("malloc");
		free(tr->entries);
		close(tr->fd);
		return -1;
	}

	uint64_t off = tr->sb.sectorsize;
	for (uint64_t i = 0; i < tr->sb.nr_entries; i++) {
		if (pread_all(tr->fd, sec, tr->sb.sectorsize, (off_t)off) < 0) {
			fprintf(stderr, "error: truncated log at entry %" PRIu64 "\n", i);
			free(sec);
			free(tr->entries);
			close(tr->fd);
			return -1;
		}
		struct log_entry *e = &tr->entries[i];
		e->sector = get_le64(sec + 0);
		e->nr_sectors = get_le64(sec + 8);
		e->flags = get_le64(sec + 16);
		e->data_len = get_le64(sec + 24);

		off += tr->sb.sectorsize;

		if ((e->flags & LOG_MARK_FLAG) && e->data_len > 0) {
			size_t avail = tr->sb.sectorsize - 32;
			size_t mlen = (e->data_len < avail) ? (size_t)e->data_len : avail;
			e->mark = malloc(mlen + 1);
			if (e->mark) {
				memcpy(e->mark, sec + 32, mlen);
				e->mark[mlen] = '\0';
			}
		} else if (has_payload(e)) {
			e->payload_off = off;
			off += e->nr_sectors * (uint64_t)tr->sb.sectorsize;
		} else if (e->data_len > 0 && !(e->flags & LOG_MARK_FLAG)) {
			/* Inline non-mark data occupies sector-aligned blocks after header. */
			uint64_t aligned = (e->data_len + tr->sb.sectorsize - 1) &
					   ~((uint64_t)tr->sb.sectorsize - 1);
			off += aligned;
		}
		tr->count++;
	}

	free(sec);
	return 0;
}

static void free_trace(struct log_trace *tr)
{
	for (size_t i = 0; i < tr->count; i++)
		free(tr->entries[i].mark);
	free(tr->entries);
	if (tr->fd >= 0)
		close(tr->fd);
}

static int apply_entry(const struct log_trace *tr, int target_fd,
		       const struct log_entry *e, uint64_t tear_mask)
{
	uint64_t byte_off = e->sector * (uint64_t)tr->sb.sectorsize;
	uint64_t byte_len = e->nr_sectors * (uint64_t)tr->sb.sectorsize;

	if (e->flags & LOG_DISCARD_FLAG) {
		if (byte_len == 0)
			return 0;
		uint8_t *z = calloc(1, (size_t)byte_len);
		if (!z)
			return -1;
		int rc = pwrite_all(target_fd, z, (size_t)byte_len, (off_t)byte_off);
		free(z);
		return rc;
	}

	if (!has_payload(e))
		return 0;

	uint8_t *buf = malloc((size_t)byte_len);
	if (!buf)
		return -1;

	if (pread_all(tr->fd, buf, (size_t)byte_len, (off_t)e->payload_off) < 0) {
		free(buf);
		return -1;
	}

	int rc = 0;
	if (tear_mask == UINT64_MAX) {
		rc = pwrite_all(target_fd, buf, (size_t)byte_len, (off_t)byte_off);
	} else {
		/*
		 * Inject a 512-byte torn write: only 512B sectors whose bit is 1
		 * in tear_mask reach the platter; untouched sectors keep pre-write bytes.
		 */
		uint64_t n512 = byte_len / TORN_UNIT_BYTES;
		for (uint64_t s = 0; s < n512; s++) {
			if (s < 64 && ((tear_mask >> s) & 1ULL)) {
				rc = pwrite_all(target_fd,
						buf + s * TORN_UNIT_BYTES,
						TORN_UNIT_BYTES,
						(off_t)(byte_off + s * TORN_UNIT_BYTES));
				if (rc < 0)
					break;
			}
		}
	}

	free(buf);
	return rc;
}

static int cmd_init(int argc, char **argv)
{
	if (argc < 1) {
		fprintf(stderr, "usage: powerfail_sim init <log> [--sectorsize 512|4096]\n");
		return 2;
	}
	const char *path = argv[0];
	uint32_t sectorsize = 512;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--sectorsize") == 0 && i + 1 < argc) {
			sectorsize = (uint32_t)strtoul(argv[++i], NULL, 0);
		} else {
			fprintf(stderr, "unknown option: %s\n", argv[i]);
			return 2;
		}
	}

	if (sectorsize < 512 || (sectorsize & (sectorsize - 1)) != 0) {
		fprintf(stderr, "error: sectorsize must be a power of 2 >= 512\n");
		return 2;
	}

	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror(path);
		return 1;
	}

	uint8_t *sec = calloc(1, sectorsize);
	if (!sec) {
		close(fd);
		return 1;
	}

	put_le64(sec + 0, WRITE_LOG_MAGIC);
	put_le64(sec + 8, WRITE_LOG_VERSION);
	put_le64(sec + 16, 0);
	put_le32(sec + 24, sectorsize);

	int rc = pwrite_all(fd, sec, sectorsize, 0);
	free(sec);
	close(fd);
	if (rc < 0) {
		perror("pwrite");
		return 1;
	}
	return 0;
}

static int cmd_record(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
			"usage: powerfail_sim record <log> write <sector> <data-file> [--fua] [--meta]\n"
			"       powerfail_sim record <log> flush\n"
			"       powerfail_sim record <log> discard <sector> <nr_sectors>\n"
			"       powerfail_sim record <log> mark <label>\n");
		return 2;
	}

	const char *log_path = argv[0];
	const char *op = argv[1];

	int fd = open(log_path, O_RDWR);
	if (fd < 0) {
		perror(log_path);
		return 1;
	}

	uint8_t sb_raw[32];
	if (pread_all(fd, sb_raw, sizeof(sb_raw), 0) < 0) {
		fprintf(stderr, "error: cannot read superblock of %s\n", log_path);
		close(fd);
		return 1;
	}
	if (get_le64(sb_raw + 0) != WRITE_LOG_MAGIC ||
	    get_le64(sb_raw + 8) != WRITE_LOG_VERSION) {
		fprintf(stderr, "error: %s is not a dm-log-writes v1 file\n", log_path);
		close(fd);
		return 1;
	}

	uint64_t nr_entries = get_le64(sb_raw + 16);
	uint32_t sectorsize = get_le32(sb_raw + 24);

	off_t end_off = lseek(fd, 0, SEEK_END);
	if (end_off < (off_t)sectorsize || (end_off % sectorsize) != 0) {
		fprintf(stderr, "error: unaligned log file size\n");
		close(fd);
		return 1;
	}

	uint8_t *hdr_sec = calloc(1, sectorsize);
	if (!hdr_sec) {
		close(fd);
		return 1;
	}

	uint64_t sector = 0, nr_sectors = 0, flags = 0, data_len = 0;
	uint8_t *payload = NULL;
	size_t payload_len = 0;

	if (strcmp(op, "flush") == 0) {
		flags = LOG_FLUSH_FLAG;
	} else if (strcmp(op, "discard") == 0) {
		if (argc < 4) {
			fprintf(stderr, "usage: record <log> discard <sector> <nr_sectors>\n");
			goto err;
		}
		sector = strtoull(argv[2], NULL, 0);
		nr_sectors = strtoull(argv[3], NULL, 0);
		flags = LOG_DISCARD_FLAG;
	} else if (strcmp(op, "mark") == 0) {
		if (argc < 3) {
			fprintf(stderr, "usage: record <log> mark <label>\n");
			goto err;
		}
		flags = LOG_MARK_FLAG;
		size_t mlen = strlen(argv[2]);
		if (mlen > sectorsize - 32) {
			fprintf(stderr, "error: mark label too long for sectorsize %u\n", sectorsize);
			goto err;
		}
		data_len = mlen;
		memcpy(hdr_sec + 32, argv[2], mlen);
	} else if (strcmp(op, "write") == 0) {
		if (argc < 4) {
			fprintf(stderr, "usage: record <log> write <sector> <data-file> [--fua] [--meta]\n");
			goto err;
		}
		sector = strtoull(argv[2], NULL, 0);
		const char *data_path = argv[3];
		for (int i = 4; i < argc; i++) {
			if (strcmp(argv[i], "--fua") == 0)
				flags |= LOG_FUA_FLAG;
			else if (strcmp(argv[i], "--meta") == 0)
				flags |= LOG_METADATA_FLAG;
			else {
				fprintf(stderr, "unknown flag: %s\n", argv[i]);
				goto err;
			}
		}

		int dfd = open(data_path, O_RDONLY);
		if (dfd < 0) {
			perror(data_path);
			goto err;
		}
		struct stat st;
		if (fstat(dfd, &st) < 0 || st.st_size <= 0 || (st.st_size % sectorsize) != 0) {
			fprintf(stderr, "error: data file size must be a positive multiple of %u bytes\n",
				sectorsize);
			close(dfd);
			goto err;
		}
		payload_len = (size_t)st.st_size;
		nr_sectors = (uint64_t)(payload_len / sectorsize);
		payload = malloc(payload_len);
		if (!payload || pread_all(dfd, payload, payload_len, 0) < 0) {
			perror("read data");
			close(dfd);
			goto err;
		}
		close(dfd);
	} else {
		fprintf(stderr, "unknown record op: %s\n", op);
		goto err;
	}

	put_le64(hdr_sec + 0, sector);
	put_le64(hdr_sec + 8, nr_sectors);
	put_le64(hdr_sec + 16, flags);
	put_le64(hdr_sec + 24, data_len);

	if (pwrite_all(fd, hdr_sec, sectorsize, end_off) < 0) {
		perror("pwrite entry");
		goto err;
	}
	if (payload && pwrite_all(fd, payload, payload_len, end_off + sectorsize) < 0) {
		perror("pwrite payload");
		goto err;
	}

	put_le64(sb_raw + 16, nr_entries + 1);
	if (pwrite_all(fd, sb_raw, sizeof(sb_raw), 0) < 0) {
		perror("pwrite super");
		goto err;
	}

	free(payload);
	free(hdr_sec);
	close(fd);
	return 0;

err:
	free(payload);
	free(hdr_sec);
	close(fd);
	return 1;
}

static int cmd_inspect(int argc, char **argv)
{
	if (argc < 1) {
		fprintf(stderr, "usage: powerfail_sim inspect <log>\n");
		return 2;
	}
	struct log_trace tr;
	if (load_trace(argv[0], &tr) < 0)
		return 1;

	size_t barriers = 0, writes = 0, discards = 0, marks = 0;
	for (size_t i = 0; i < tr.count; i++) {
		const struct log_entry *e = &tr.entries[i];
		if (is_barrier(e))
			barriers++;
		if (has_payload(e))
			writes++;
		if (e->flags & LOG_DISCARD_FLAG)
			discards++;
		if (e->flags & LOG_MARK_FLAG)
			marks++;
	}

	printf("log=%s sectorsize=%u entries=%zu writes=%zu discards=%zu barriers=%zu marks=%zu\n",
	       argv[0], tr.sb.sectorsize, tr.count, writes, discards, barriers, marks);

	size_t epoch = 0;
	size_t epoch_writes = 0;
	for (size_t i = 0; i < tr.count; i++) {
		const struct log_entry *e = &tr.entries[i];
		if (has_payload(e) || (e->flags & LOG_DISCARD_FLAG))
			epoch_writes++;
		if (e->flags & LOG_MARK_FLAG) {
			printf("  entry=%zu MARK '%s'\n", i, e->mark ? e->mark : "");
		} else if (is_barrier(e)) {
			printf("  barrier=%zu entry=%zu type=%s epoch_ops=%zu\n",
			       epoch, i,
			       (e->flags & LOG_FUA_FLAG) ? "FUA" : "FLUSH",
			       epoch_writes);
			epoch++;
			epoch_writes = 0;
		}
	}
	if (epoch_writes > 0)
		printf("  tail(unflushed) ops=%zu\n", epoch_writes);

	free_trace(&tr);
	return 0;
}

static int cmd_replay(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr,
			"usage: powerfail_sim replay <log> <base-img> <out-img> "
			"[--barrier N | --entry N | --mark LABEL]\n");
		return 2;
	}

	const char *log_path = argv[0];
	const char *base_path = argv[1];
	const char *out_path = argv[2];

	long target_barrier = -1;
	long target_entry = -1;
	const char *target_mark = NULL;

	for (int i = 3; i < argc; i++) {
		if (strcmp(argv[i], "--barrier") == 0 && i + 1 < argc)
			target_barrier = strtol(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--entry") == 0 && i + 1 < argc)
			target_entry = strtol(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--mark") == 0 && i + 1 < argc)
			target_mark = argv[++i];
		else {
			fprintf(stderr, "unknown option: %s\n", argv[i]);
			return 2;
		}
	}

	struct log_trace tr;
	if (load_trace(log_path, &tr) < 0)
		return 1;

	size_t stop_idx = tr.count; /* exclusive */
	if (target_entry >= 0) {
		stop_idx = ((size_t)target_entry + 1 < tr.count)
			   ? (size_t)target_entry + 1 : tr.count;
	} else if (target_barrier >= 0) {
		long b = 0;
		bool found = false;
		for (size_t i = 0; i < tr.count; i++) {
			if (is_barrier(&tr.entries[i])) {
				if (b == target_barrier) {
					stop_idx = i + 1;
					found = true;
					break;
				}
				b++;
			}
		}
		if (!found) {
			fprintf(stderr, "error: barrier %ld not found\n", target_barrier);
			free_trace(&tr);
			return 1;
		}
	} else if (target_mark != NULL) {
		bool found = false;
		for (size_t i = 0; i < tr.count; i++) {
			if ((tr.entries[i].flags & LOG_MARK_FLAG) &&
			    tr.entries[i].mark &&
			    strcmp(tr.entries[i].mark, target_mark) == 0) {
				stop_idx = i + 1;
				found = true;
				break;
			}
		}
		if (!found) {
			fprintf(stderr, "error: mark '%s' not found\n", target_mark);
			free_trace(&tr);
			return 1;
		}
	}

	if (copy_image(base_path, out_path) < 0) {
		free_trace(&tr);
		return 1;
	}

	int tfd = open(out_path, O_RDWR);
	if (tfd < 0) {
		perror(out_path);
		free_trace(&tr);
		return 1;
	}

	for (size_t i = 0; i < stop_idx; i++) {
		if (apply_entry(&tr, tfd, &tr.entries[i], UINT64_MAX) < 0) {
			perror("apply_entry");
			close(tfd);
			free_trace(&tr);
			return 1;
		}
	}

	close(tfd);
	free_trace(&tr);
	printf("replayed=%zu out=%s\n", stop_idx, out_path);
	return 0;
}

static int apply_subset(const struct log_trace *tr, const char *base_snap,
			const char *out_path, const size_t *indices, size_t n_indices,
			ssize_t tear_pos, uint64_t tear_mask)
{
	if (copy_image(base_snap, out_path) < 0)
		return -1;
	int fd = open(out_path, O_RDWR);
	if (fd < 0) {
		perror(out_path);
		return -1;
	}
	for (size_t i = 0; i < n_indices; i++) {
		uint64_t mask = ((ssize_t)i == tear_pos) ? tear_mask : UINT64_MAX;
		if (apply_entry(tr, fd, &tr->entries[indices[i]], mask) < 0) {
			close(fd);
			return -1;
		}
	}
	close(fd);
	return 0;
}

static int cmd_fuzz_epoch(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr,
			"usage: powerfail_sim fuzz-epoch <log> <base-img> <out-dir> "
			"--barrier N [--samples K] [--seed S] [--tear]\n");
		return 2;
	}

	const char *log_path = argv[0];
	const char *base_path = argv[1];
	const char *out_dir = argv[2];
	long barrier_num = -1;
	size_t max_samples = 16;
	uint64_t seed = 0x51a7f00dcafe1234ULL;
	bool do_tear = false;

	for (int i = 3; i < argc; i++) {
		if (strcmp(argv[i], "--barrier") == 0 && i + 1 < argc)
			barrier_num = strtol(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--samples") == 0 && i + 1 < argc)
			max_samples = (size_t)strtoul(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc)
			seed = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--tear") == 0)
			do_tear = true;
		else {
			fprintf(stderr, "unknown option: %s\n", argv[i]);
			return 2;
		}
	}

	if (barrier_num < 0) {
		fprintf(stderr, "error: --barrier N is required\n");
		return 2;
	}

	struct log_trace tr;
	if (load_trace(log_path, &tr) < 0)
		return 1;

	/* Locate [epoch_start, epoch_end] for barrier_num. */
	size_t epoch_start = 0;
	size_t epoch_end = 0;
	long cur_b = 0;
	bool found = false;
	for (size_t i = 0; i < tr.count; i++) {
		if (is_barrier(&tr.entries[i])) {
			if (cur_b == barrier_num) {
				epoch_end = i;
				found = true;
				break;
			}
			cur_b++;
			epoch_start = i + 1;
		}
	}
	if (!found) {
		fprintf(stderr, "error: barrier %ld not found\n", barrier_num);
		free_trace(&tr);
		return 1;
	}

	if (mkdir(out_dir, 0755) < 0 && errno != EEXIST) {
		perror(out_dir);
		free_trace(&tr);
		return 1;
	}

	/* Build committed pre-epoch baseline (everything strictly before epoch_start). */
	char base_snap[1024];
	snprintf(base_snap, sizeof(base_snap), "%s/b%ld_base.img", out_dir, barrier_num);
	if (copy_image(base_path, base_snap) < 0) {
		free_trace(&tr);
		return 1;
	}
	int bfd = open(base_snap, O_RDWR);
	if (bfd < 0) {
		perror(base_snap);
		free_trace(&tr);
		return 1;
	}
	for (size_t i = 0; i < epoch_start; i++) {
		if (apply_entry(&tr, bfd, &tr.entries[i], UINT64_MAX) < 0) {
			close(bfd);
			free_trace(&tr);
			return 1;
		}
	}
	close(bfd);
	printf("%s b%ld baseline entries=0..%zu\n", base_snap, barrier_num, epoch_start);

	/* Collect all mutating ops in [epoch_start, epoch_end] (FUA barrier itself has payload). */
	size_t max_ops = epoch_end - epoch_start + 1;
	size_t *ops = malloc(max_ops * sizeof(*ops));
	size_t *order = malloc(max_ops * sizeof(*order));
	if (!ops || !order) {
		free(ops);
		free(order);
		free_trace(&tr);
		return 1;
	}

	size_t n_ops = 0;
	for (size_t i = epoch_start; i <= epoch_end; i++) {
		if (has_payload(&tr.entries[i]) || (tr.entries[i].flags & LOG_DISCARD_FLAG))
			ops[n_ops++] = i;
	}

	if (n_ops == 0) {
		free(ops);
		free(order);
		free_trace(&tr);
		return 0;
	}

	char out_path[1024];
	size_t produced = 0;

	/* 1. Reverse-order last-write-only: classic SSD reordering hazard (commit hits before data). */
	if (produced < max_samples) {
		order[0] = ops[n_ops - 1];
		snprintf(out_path, sizeof(out_path), "%s/b%ld_last_only.img", out_dir, barrier_num);
		if (apply_subset(&tr, base_snap, out_path, order, 1, -1, UINT64_MAX) < 0)
			goto fail;
		printf("%s b%ld reorder last_only entry=%zu\n", out_path, barrier_num, order[0]);
		produced++;
	}

	/* 2. Even/odd interleaved subsets (catches missing barrier between metadata & data). */
	if (n_ops >= 2 && produced < max_samples) {
		size_t cnt = 0;
		for (size_t i = 0; i < n_ops; i += 2)
			order[cnt++] = ops[i];
		snprintf(out_path, sizeof(out_path), "%s/b%ld_even.img", out_dir, barrier_num);
		if (apply_subset(&tr, base_snap, out_path, order, cnt, -1, UINT64_MAX) < 0)
			goto fail;
		printf("%s b%ld subset even count=%zu\n", out_path, barrier_num, cnt);
		produced++;
	}
	if (n_ops >= 2 && produced < max_samples) {
		size_t cnt = 0;
		for (size_t i = 1; i < n_ops; i += 2)
			order[cnt++] = ops[i];
		snprintf(out_path, sizeof(out_path), "%s/b%ld_odd.img", out_dir, barrier_num);
		if (apply_subset(&tr, base_snap, out_path, order, cnt, -1, UINT64_MAX) < 0)
			goto fail;
		printf("%s b%ld subset odd count=%zu\n", out_path, barrier_num, cnt);
		produced++;
	}

	/* 3. Deterministic Fisher-Yates shuffled random subsets up to max_samples. */
	uint64_t rng = seed ^ ((uint64_t)barrier_num * 0x9e3779b97f4a7c15ULL);
	for (size_t s = 0; produced < max_samples; s++, produced++) {
		memcpy(order, ops, n_ops * sizeof(*ops));
		for (size_t i = n_ops - 1; i > 0; i--) {
			size_t j = (size_t)(xorshift64(&rng) % (i + 1));
			size_t tmp = order[i];
			order[i] = order[j];
			order[j] = tmp;
		}
		size_t keep = 1 + (size_t)(xorshift64(&rng) % n_ops);
		snprintf(out_path, sizeof(out_path), "%s/b%ld_rand_%03zu.img",
			 out_dir, barrier_num, s);
		if (apply_subset(&tr, base_snap, out_path, order, keep, -1, UINT64_MAX) < 0)
			goto fail;
		printf("%s b%ld reorder rand_%03zu keep=%zu/%zu\n",
		       out_path, barrier_num, s, keep, n_ops);
	}

	/* 4. Optional 512-byte torn-sector snapshots on multi-sector writes in this epoch. */
	if (do_tear) {
		size_t tear_idx = 0;
		for (size_t i = 0; i < n_ops && tear_idx < max_samples; i++) {
			const struct log_entry *e = &tr.entries[ops[i]];
			uint64_t blen = e->nr_sectors * (uint64_t)tr.sb.sectorsize;
			if (!has_payload(e) || blen <= TORN_UNIT_BYTES)
				continue;

			uint64_t n512 = blen / TORN_UNIT_BYTES;
			uint64_t half = n512 / 2;
			if (half == 0)
				half = 1;
			if (half >= 64)
				half = 63;
			uint64_t mask = (1ULL << half) - 1ULL;

			/* Replay earlier ops cleanly, then tear ops[i] at 512B boundary. */
			snprintf(out_path, sizeof(out_path), "%s/b%ld_tear_%03zu.img",
				 out_dir, barrier_num, tear_idx);
			if (apply_subset(&tr, base_snap, out_path, ops, i + 1,
					 (ssize_t)i, mask) < 0)
				goto fail;
			printf("%s b%ld torn entry=%zu sectors512=%" PRIu64 "/%" PRIu64 "\n",
			       out_path, barrier_num, ops[i], half, n512);
			tear_idx++;
		}
	}

	free(ops);
	free(order);
	free_trace(&tr);
	return 0;

fail:
	free(ops);
	free(order);
	free_trace(&tr);
	return 1;
}

static int cmd_tear_sector(int argc, char **argv)
{
	if (argc < 4) {
		fprintf(stderr,
			"usage: powerfail_sim tear-sector <img> <byte-offset> <new-block-file> "
			"<good-512B-sectors | --mask HEX>\n");
		return 2;
	}

	const char *img_path = argv[0];
	uint64_t byte_off = strtoull(argv[1], NULL, 0);
	const char *blk_path = argv[2];
	uint64_t mask = 0;

	if (strcmp(argv[3], "--mask") == 0) {
		if (argc < 5) {
			fprintf(stderr, "error: --mask requires a hex bitmask\n");
			return 2;
		}
		mask = strtoull(argv[4], NULL, 0);
	} else {
		uint64_t n = strtoull(argv[3], NULL, 0);
		if (n >= 64)
			mask = UINT64_MAX;
		else
			mask = (n == 0) ? 0ULL : ((1ULL << n) - 1ULL);
	}

	int bfd = open(blk_path, O_RDONLY);
	if (bfd < 0) {
		perror(blk_path);
		return 1;
	}
	struct stat st;
	if (fstat(bfd, &st) < 0 || st.st_size <= 0 || (st.st_size % TORN_UNIT_BYTES) != 0) {
		fprintf(stderr, "error: block file size must be a positive multiple of 512 bytes\n");
		close(bfd);
		return 1;
	}
	size_t blen = (size_t)st.st_size;
	uint8_t *buf = malloc(blen);
	if (!buf || pread_all(bfd, buf, blen, 0) < 0) {
		perror("read block");
		free(buf);
		close(bfd);
		return 1;
	}
	close(bfd);

	int ifd = open(img_path, O_RDWR);
	if (ifd < 0) {
		perror(img_path);
		free(buf);
		return 1;
	}

	uint64_t n512 = blen / TORN_UNIT_BYTES;
	uint64_t written = 0;
	for (uint64_t s = 0; s < n512; s++) {
		if (s < 64 && ((mask >> s) & 1ULL)) {
			if (pwrite_all(ifd, buf + s * TORN_UNIT_BYTES, TORN_UNIT_BYTES,
				       (off_t)(byte_off + s * TORN_UNIT_BYTES)) < 0) {
				perror("pwrite");
				close(ifd);
				free(buf);
				return 1;
			}
			written++;
		}
	}

	close(ifd);
	free(buf);
	printf("torn_write img=%s off=%" PRIu64 " written_512B=%" PRIu64 "/%" PRIu64 " mask=0x%" PRIx64 "\n",
	       img_path, byte_off, written, n512, mask);
	return 0;
}

static void usage(void)
{
	fprintf(stderr,
		"powerfail_sim - dm-log-writes barrier replayer & torn-sector simulator\n"
		"commands:\n"
		"  init <log> [--sectorsize 512|4096]\n"
		"  record <log> write <sector> <data-file> [--fua] [--meta]\n"
		"  record <log> flush | discard <sector> <nr_sectors> | mark <label>\n"
		"  inspect <log>\n"
		"  replay <log> <base-img> <out-img> [--barrier N | --entry N | --mark LABEL]\n"
		"  fuzz-epoch <log> <base-img> <out-dir> --barrier N [--samples K] [--seed S] [--tear]\n"
		"  tear-sector <img> <byte-offset> <new-block-file> <good-512B-sectors | --mask HEX>\n");
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		usage();
		return 2;
	}
	const char *cmd = argv[1];
	if (strcmp(cmd, "init") == 0)
		return cmd_init(argc - 2, argv + 2);
	if (strcmp(cmd, "record") == 0)
		return cmd_record(argc - 2, argv + 2);
	if (strcmp(cmd, "inspect") == 0)
		return cmd_inspect(argc - 2, argv + 2);
	if (strcmp(cmd, "replay") == 0)
		return cmd_replay(argc - 2, argv + 2);
	if (strcmp(cmd, "fuzz-epoch") == 0)
		return cmd_fuzz_epoch(argc - 2, argv + 2);
	if (strcmp(cmd, "tear-sector") == 0)
		return cmd_tear_sector(argc - 2, argv + 2);

	usage();
	return 2;
}
