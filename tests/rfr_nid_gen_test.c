/* SPDX-License-Identifier: 0BSD */
/*
 * rfr_nid_gen_test.c - Targeted RFR regression synthesizer for recycled
 * PREFREE KFS_BLK_CSUM NID generation replay.
 *
 * Takes a clean KestrelFS image created with mkfs.kestrel -O data_csum
 * containing at least one extent-backed regular file, marks a free NID as
 * PREFREE with gen=7 in the active NIT block (matching post-CP N state before
 * CP N+1 persists the recycled gen=8), and appends a committed 2-block RFR
 * transaction referencing that recycled KFS_BLK_CSUM node with gen=8.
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

#include "kfs_format.h"
#include "kestrel.h"

static uint8_t *blk_ptr(uint8_t *buf, size_t len, uint64_t blkaddr)
{
	size_t off = (size_t)blkaddr * KFS_BLOCK_SIZE;

	if (off + KFS_BLOCK_SIZE > len)
		return NULL;
	return buf + off;
}

static uint64_t seg_to_blk(const struct kfs_super_block *sb, uint64_t seg)
{
	return kfs_le64_to_cpu(sb->main_blkaddr) +
	       (seg << KFS_BLOCKS_PER_SEG_SHIFT);
}

static struct kfs_nit_entry *find_nit_entry(uint8_t *buf, size_t len,
					    const struct kfs_super_block *sb,
					    const struct kfs_checkpoint *cp,
					    uint64_t nid,
					    uint8_t **nit_blk_out)
{
	uint32_t bidx = (uint32_t)(nid / KFS_NIT_ENTRIES_PER_BLOCK);
	uint32_t off = (uint32_t)(nid % KFS_NIT_ENTRIES_PER_BLOCK);
	uint32_t sit_bytes = kfs_le32_to_cpu(cp->sit_ver_bitmap_bytes);
	int slot = kfs_bit_test(cp->inline_bitmaps + sit_bytes, bidx) ? 1 : 0;
	uint64_t nb_addr = kfs_nit_blkaddr(sb, bidx, slot);
	uint8_t *p = blk_ptr(buf, len, nb_addr);

	if (!p)
		return NULL;
	if (nit_blk_out)
		*nit_blk_out = p;
	return &((struct kfs_nit_block *)p)->entries[off];
}

int main(int argc, char **argv)
{
	int fd;
	struct stat st;
	uint8_t *buf = NULL;
	struct kfs_super_block sb;
	struct kfs_checkpoint cp;
	uint64_t cp_ver, csum_seed, max_nid, last_tx_id;
	uint64_t target_ino = 0, target_ino_blk = 0;
	uint64_t prefree_cnid = 0;
	uint8_t *nit_blk = NULL;
	struct kfs_nit_entry *cne = NULL;
	struct kfs_inode new_ino;
	struct kfs_csum_block new_cblk;
	uint8_t data_blk[KFS_BLOCK_SIZE];
	uint64_t hot_seg, warm_seg, data_seg;
	uint16_t hot_off, warm_off, data_off;
	uint64_t hot_blk, warm_blk, data_pblk;
	uint64_t tx_id;
	const uint32_t old_gen = 7U;
	const uint32_t new_gen = 8U;
	struct kfs_extent *exts;
	uint8_t *dst;
	ssize_t wr;
	int rc = 1;

	if (argc != 2) {
		fprintf(stderr, "usage: %s <kestrel-image>\n", argv[0]);
		return 2;
	}

	fd = open(argv[1], O_RDWR);
	if (fd < 0) {
		perror("open");
		return 1;
	}
	if (fstat(fd, &st) < 0 || st.st_size < (off_t)(KFS_BLOCK_SIZE * 64)) {
		fprintf(stderr, "invalid image size\n");
		goto out;
	}

	buf = malloc((size_t)st.st_size);
	if (!buf) {
		fprintf(stderr, "oom\n");
		goto out;
	}
	if (pread(fd, buf, (size_t)st.st_size, 0) != st.st_size) {
		perror("pread");
		goto out;
	}

	memcpy(&sb, buf + KFS_SB0_OFFSET, sizeof(sb));
	if (kfs_le32_to_cpu(sb.magic) != KFS_MAGIC_SB || !kfs_sb_verify_csum(&sb)) {
		fprintf(stderr, "invalid superblock\n");
		goto out;
	}
	csum_seed = kfs_le64_to_cpu(sb.csum_seed);
	max_nid = kfs_le64_to_cpu(sb.max_nid);

	/* Pick the winning checkpoint pack (CP0 or CP1). */
	{
		uint64_t half_blks = (uint64_t)(kfs_le32_to_cpu(sb.segment_count_cp) / 2U)
				     << KFS_BLOCKS_PER_SEG_SHIFT;
		uint64_t base0 = kfs_le64_to_cpu(sb.cp_blkaddr);
		uint64_t base1 = base0 + half_blks;
		uint8_t *p0 = blk_ptr(buf, (size_t)st.st_size, base0);
		uint8_t *p1 = blk_ptr(buf, (size_t)st.st_size, base1);
		bool v0 = p0 && kfs_meta_verify(csum_seed, p0, KFS_BLK_CP_HDR, base0);
		bool v1 = p1 && kfs_meta_verify(csum_seed, p1, KFS_BLK_CP_HDR, base1);
		uint8_t *win = NULL;

		if (v0 && v1) {
			uint64_t ver0 = kfs_le64_to_cpu(((struct kfs_checkpoint *)p0)->hdr.cp_ver);
			uint64_t ver1 = kfs_le64_to_cpu(((struct kfs_checkpoint *)p1)->hdr.cp_ver);
			win = (ver1 > ver0) ? p1 : p0;
		} else if (v0) {
			win = p0;
		} else if (v1) {
			win = p1;
		}
		if (!win) {
			fprintf(stderr, "no valid checkpoint found\n");
			goto out;
		}
		memcpy(&cp, win, sizeof(cp));
	}

	cp_ver = kfs_le64_to_cpu(cp.hdr.cp_ver);
	last_tx_id = kfs_le64_to_cpu(cp.last_tx_id);

	/* Locate an existing extent-backed regular file and a free NID. */
	for (uint64_t nid = KFS_FIRST_FREE_NID; nid < max_nid; nid++) {
		struct kfs_nit_entry *ne = find_nit_entry(buf, (size_t)st.st_size,
							  &sb, &cp, nid, NULL);
		if (!ne)
			break;
		uint64_t ino = kfs_le64_to_cpu(ne->ino);
		uint64_t baddr = kfs_le64_to_cpu(ne->blk_addr);
		uint32_t flags = kfs_le32_to_cpu(ne->flags);

		if (ino == 0 && baddr == KFS_NULL_BLKADDR && flags == 0) {
			if (prefree_cnid == 0)
				prefree_cnid = nid;
			continue;
		}
		if (target_ino == 0 && ino == nid && baddr != KFS_NULL_BLKADDR) {
			uint8_t *p = blk_ptr(buf, (size_t)st.st_size, baddr);
			if (p && kfs_meta_verify(csum_seed, p, KFS_BLK_INODE, baddr)) {
				const struct kfs_inode *raw = (const void *)p;
				uint32_t mode = kfs_le32_to_cpu(raw->mode);
				uint64_t iflags = kfs_le64_to_cpu(raw->flags);
				uint16_t depth = kfs_le16_to_cpu(raw->ext_depth);
				uint16_t cnt = kfs_le16_to_cpu(raw->ext_count);

				if (S_ISREG(mode) &&
				    !(iflags & KFS_INODE_INLINE_DATA) &&
				    depth == 0 && cnt >= 1) {
					target_ino = nid;
					target_ino_blk = baddr;
					memcpy(&new_ino, raw, sizeof(new_ino));
				}
			}
		}
		if (target_ino != 0 && prefree_cnid != 0)
			break;
	}

	if (target_ino == 0 || prefree_cnid == 0) {
		fprintf(stderr, "failed to locate target inode or free NID\n");
		goto out;
	}

	/*
	 * Mark prefree_cnid as KFS_NIT_FLAG_PREFREE with gen=7 in the active
	 * NIT block (representing a NID freed prior to CP N and recycled in
	 * memory to gen=8 right after CP N committed).
	 */
	cne = find_nit_entry(buf, (size_t)st.st_size, &sb, &cp, prefree_cnid, &nit_blk);
	if (!cne || !nit_blk) {
		fprintf(stderr, "failed to resolve NIT block for prefree_cnid\n");
		goto out;
	}
	cne->ino = 0;
	cne->blk_addr = 0;
	cne->gen = kfs_cpu_to_le32(old_gen);
	cne->flags = kfs_cpu_to_le32(KFS_NIT_FLAG_PREFREE);
	kfs_meta_set_csum(csum_seed, nit_blk);

	hot_seg = kfs_le64_to_cpu(cp.curseg[CURSEG_HOT_NODE].segno);
	hot_off = kfs_le16_to_cpu(cp.curseg[CURSEG_HOT_NODE].next_blkoff);
	warm_seg = kfs_le64_to_cpu(cp.curseg[CURSEG_WARM_NODE].segno);
	warm_off = kfs_le16_to_cpu(cp.curseg[CURSEG_WARM_NODE].next_blkoff);
	data_seg = kfs_le64_to_cpu(cp.curseg[CURSEG_WARM_DATA].segno);
	data_off = kfs_le16_to_cpu(cp.curseg[CURSEG_WARM_DATA].next_blkoff);

	if (hot_off >= KFS_BLOCKS_PER_SEG - 1 ||
	    warm_off >= KFS_BLOCKS_PER_SEG - 1 ||
	    data_off >= KFS_BLOCKS_PER_SEG - 1) {
		fprintf(stderr, "curseg full in test image\n");
		goto out;
	}

	hot_blk = seg_to_blk(&sb, hot_seg) + hot_off;
	warm_blk = seg_to_blk(&sb, warm_seg) + warm_off;
	data_pblk = seg_to_blk(&sb, data_seg) + data_off;
	tx_id = last_tx_id + 1ULL;

	/* Write 1 deterministic 4 KiB data block into CURSEG_WARM_DATA. */
	memset(data_blk, 0x5A, sizeof(data_blk));
	memcpy(data_blk, "KESTREL_RFR_GEN_RECYCLE_OK", 26);
	dst = blk_ptr(buf, (size_t)st.st_size, data_pblk);
	if (!dst)
		goto out;
	memcpy(dst, data_blk, KFS_BLOCK_SIZE);

	/* Write tx_seq=0: KFS_BLK_CSUM at CURSEG_WARM_NODE for prefree_cnid. */
	memset(&new_cblk, 0, sizeof(new_cblk));
	new_cblk.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
	new_cblk.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_CSUM);
	new_cblk.hdr.flags = 0;
	new_cblk.hdr.cp_ver = kfs_cpu_to_le64(cp_ver);
	new_cblk.hdr.blk_addr = kfs_cpu_to_le64(warm_blk);
	new_cblk.hdr.next_blkaddr = kfs_cpu_to_le64(warm_blk + 1ULL);
	new_cblk.hdr.owner_nid = kfs_cpu_to_le64(prefree_cnid);
	new_cblk.hdr.tx_id = kfs_cpu_to_le64(tx_id);
	new_cblk.hdr.tx_seq = kfs_cpu_to_le32(0);
	new_cblk.hdr.tx_total = kfs_cpu_to_le32(2);
	new_cblk.csums[0] = kfs_cpu_to_le32(kfs_data_csum(csum_seed, data_blk));
	kfs_meta_set_csum(csum_seed, &new_cblk);

	dst = blk_ptr(buf, (size_t)st.st_size, warm_blk);
	if (!dst)
		goto out;
	memcpy(dst, &new_cblk, KFS_BLOCK_SIZE);

	/*
	 * Write tx_seq=1 (TX_COMMIT): updated KFS_BLK_INODE referencing
	 * data_pblk with recycled csum_nid_gen=(prefree_cnid, gen=8).
	 */
	memset(new_ino.payload, 0, KFS_INODE_PAYLOAD_SIZE -
	       kfs_le32_to_cpu(new_ino.inline_xattr_len));
	exts = (struct kfs_extent *)new_ino.payload;
	exts[0].logical_blk = 0;
	exts[0].physical_blk = kfs_cpu_to_le64(data_pblk);
	exts[0].len = kfs_cpu_to_le32(1);
	exts[0].flags = kfs_cpu_to_le16(KFS_EXT_CSUM_VALID);
	exts[0].csum_off = 0;
	exts[0].csum_nid_gen = kfs_cpu_to_le64(kfs_nid_gen_pack(prefree_cnid, new_gen));

	new_ino.size = kfs_cpu_to_le64(KFS_BLOCK_SIZE);
	new_ino.blocks = kfs_cpu_to_le64(1);
	new_ino.ext_depth = 0;
	new_ino.ext_count = kfs_cpu_to_le16(1);
	new_ino.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
	new_ino.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_INODE);
	new_ino.hdr.flags = kfs_cpu_to_le16(KFS_META_TX_COMMIT);
	new_ino.hdr.cp_ver = kfs_cpu_to_le64(cp_ver);
	new_ino.hdr.blk_addr = kfs_cpu_to_le64(hot_blk);
	new_ino.hdr.next_blkaddr = kfs_cpu_to_le64(hot_blk + 1ULL);
	new_ino.hdr.owner_nid = kfs_cpu_to_le64(target_ino);
	new_ino.hdr.tx_id = kfs_cpu_to_le64(tx_id);
	new_ino.hdr.tx_seq = kfs_cpu_to_le32(1);
	new_ino.hdr.tx_total = kfs_cpu_to_le32(2);
	kfs_meta_set_csum(csum_seed, &new_ino);

	dst = blk_ptr(buf, (size_t)st.st_size, hot_blk);
	if (!dst)
		goto out;
	memcpy(dst, &new_ino, KFS_BLOCK_SIZE);

	wr = pwrite(fd, buf, (size_t)st.st_size, 0);
	if (wr != st.st_size) {
		perror("pwrite");
		goto out;
	}

	printf("synthesized RFR prefree-recycle tx: ino=%" PRIu64
	       " (old_blk=%" PRIu64 ") csum_nid=%" PRIu64
	       " prefree_gen=%u->%u tx_id=%" PRIu64 "\n",
	       target_ino, target_ino_blk, prefree_cnid,
	       old_gen, new_gen, tx_id);
	rc = 0;

out:
	free(buf);
	close(fd);
	return rc;
}
