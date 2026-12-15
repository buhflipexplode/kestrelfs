/* SPDX-License-Identifier: 0BSD */
/*
 * corrupt_fuzzer.c - Adversarial corrupt-image generator for KestrelFS.
 *
 * Takes a valid golden image created by mkfs.kestrel -d and emits 125
 * deterministic hostile images (re-signing SB/metadata/CP checksums on
 * structural mutants so deep kernel & fsck parsers are exercised).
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

struct img_ctx {
	uint8_t *buf;
	size_t len;
	struct kfs_super_block sb;
	struct kfs_checkpoint cp;
	struct kfs_cp_ftr ftr;
	uint64_t csum_seed;
	uint64_t cp_base;
	uint64_t root_blk;
	uint64_t file_ino;
	uint64_t file_blk;
	uint64_t big_ino;
	uint64_t big_blk;
	uint64_t big_ext_nid;
	uint64_t big_ext_blk;
	uint64_t big_csum_nid;
	uint64_t big_csum_blk;
	uint64_t dir_ino;
	uint64_t dir_blk;
	uint64_t dir_data_blk;
	uint64_t xattr_ino;
	uint64_t xattr_blk;
	uint64_t xattr_ext_nid;
	uint64_t xattr_ext_blk;
	uint64_t sym_ino;
	uint64_t sym_blk;
};

static uint8_t *blk_ptr(struct img_ctx *c, uint64_t blkaddr)
{
	size_t off = (size_t)blkaddr * KFS_BLOCK_SIZE;
	if (off + KFS_BLOCK_SIZE > c->len)
		return NULL;
	return c->buf + off;
}

static void resign_sb_all(struct img_ctx *c, struct kfs_super_block *sb)
{
	sb->csum = kfs_cpu_to_le64(kfs_sb_csum(sb));
	if (c->len >= KFS_BLOCK_SIZE * 2) {
		memcpy(c->buf + KFS_SB0_OFFSET, sb, KFS_SB_SIZE);
		memcpy(c->buf + KFS_SB1_OFFSET, sb, KFS_SB_SIZE);
	}
	if (c->len >= KFS_BLOCK_SIZE * 3) {
		size_t tail = c->len - KFS_BLOCK_SIZE;
		memset(c->buf + tail, 0, KFS_BLOCK_SIZE);
		memcpy(c->buf + tail, sb, KFS_SB_SIZE);
	}
}

static void resign_cp_pack(struct img_ctx *c)
{
	uint8_t *hdr_p = blk_ptr(c, c->cp_base);
	if (!hdr_p)
		return;
	struct kfs_checkpoint *hdr = (struct kfs_checkpoint *)hdr_p;
	uint32_t pack_blks = kfs_le32_to_cpu(hdr->pack_blocks);
	if (pack_blks < 2)
		return;
	uint8_t *ftr_p = blk_ptr(c, c->cp_base + pack_blks - 1);
	if (!ftr_p)
		return;
	struct kfs_cp_ftr *ftr = (struct kfs_cp_ftr *)ftr_p;

	kfs_meta_set_csum(c->csum_seed, hdr);

	struct kfs_xxh64_state st;
	kfs_pack_csum_init(&st, c->csum_seed);
	for (uint32_t i = 0; i < pack_blks - 1; i++) {
		uint8_t *p = blk_ptr(c, c->cp_base + i);
		if (!p)
			return;
		kfs_pack_csum_update(&st, p);
	}
	ftr->cp_ver = hdr->hdr.cp_ver;
	ftr->hdr.cp_ver = hdr->hdr.cp_ver;
	ftr->pack_blocks = hdr->pack_blocks;
	ftr->ckpt_flags = hdr->ckpt_flags;
	ftr->orphan_blocks = hdr->orphan_blocks;
	ftr->pack_csum = kfs_cpu_to_le64(kfs_pack_csum_final(&st));
	kfs_meta_set_csum(c->csum_seed, ftr);
}

static uint64_t find_nit_blk(struct img_ctx *c, uint64_t nid,
			     struct kfs_nit_entry **out_entry,
			     uint8_t **out_nit_blk)
{
	uint32_t bidx = (uint32_t)(nid / KFS_NIT_ENTRIES_PER_BLOCK);
	uint32_t off = (uint32_t)(nid % KFS_NIT_ENTRIES_PER_BLOCK);
	uint32_t sit_bytes = kfs_le32_to_cpu(c->cp.sit_ver_bitmap_bytes);
	int slot = kfs_bit_test(c->cp.inline_bitmaps + sit_bytes, bidx) ? 1 : 0;
	uint64_t nb_addr = kfs_nit_blkaddr(&c->sb, bidx, slot);
	uint8_t *p = blk_ptr(c, nb_addr);
	if (!p)
		return 0;
	struct kfs_nit_block *nb = (struct kfs_nit_block *)p;
	if (out_entry)
		*out_entry = &nb->entries[off];
	if (out_nit_blk)
		*out_nit_blk = p;
	return kfs_le64_to_cpu(nb->entries[off].blk_addr);
}

static uint8_t *find_sit_entry(struct img_ctx *c, uint64_t segno,
			       struct kfs_sit_entry **out_entry)
{
	uint32_t bidx = (uint32_t)(segno / KFS_SIT_ENTRIES_PER_BLOCK);
	uint32_t off = (uint32_t)(segno % KFS_SIT_ENTRIES_PER_BLOCK);
	int slot = kfs_bit_test(c->cp.inline_bitmaps, bidx) ? 1 : 0;
	uint64_t sb_addr = kfs_sit_blkaddr(&c->sb, bidx, slot);
	uint8_t *p = blk_ptr(c, sb_addr);
	if (!p)
		return NULL;
	struct kfs_sit_block *sb_blk = (struct kfs_sit_block *)p;
	if (out_entry)
		*out_entry = &sb_blk->entries[off];
	return p;
}

static bool inspect_base(struct img_ctx *c)
{
	memcpy(&c->sb, c->buf + KFS_SB0_OFFSET, sizeof(c->sb));
	c->csum_seed = kfs_le64_to_cpu(c->sb.csum_seed);

	uint64_t best_ver = 0;
	int best_pack = -1;
	for (int p = 0; p < 2; p++) {
		uint64_t base = kfs_cp_pack_blkaddr(&c->sb, p);
		uint8_t *hp = blk_ptr(c, base);
		if (!hp)
			continue;
		if (!kfs_meta_verify(c->csum_seed, hp, KFS_BLK_CP_HDR, base))
			continue;
		struct kfs_checkpoint *cp = (struct kfs_checkpoint *)hp;
		uint64_t ver = kfs_le64_to_cpu(cp->hdr.cp_ver);
		if (best_pack < 0 || ver > best_ver) {
			best_pack = p;
			best_ver = ver;
			c->cp_base = base;
			c->cp = *cp;
		}
	}
	if (best_pack < 0)
		return false;

	uint32_t pblks = kfs_le32_to_cpu(c->cp.pack_blocks);
	uint8_t *fp = blk_ptr(c, c->cp_base + pblks - 1);
	if (!fp)
		return false;
	memcpy(&c->ftr, fp, sizeof(c->ftr));

	c->root_blk = find_nit_blk(c, KFS_ROOT_INO, NULL, NULL);
	uint64_t max_nid = kfs_le64_to_cpu(c->sb.max_nid);
	if (max_nid > 4096)
		max_nid = 4096;

	for (uint64_t nid = KFS_FIRST_FREE_NID; nid < max_nid; nid++) {
		uint64_t b = find_nit_blk(c, nid, NULL, NULL);
		if (b == 0)
			continue;
		uint8_t *p = blk_ptr(c, b);
		if (!p)
			continue;
		struct kfs_meta_hdr *h = (struct kfs_meta_hdr *)p;
		uint16_t bt = kfs_le16_to_cpu(h->blk_type);
		if (bt == KFS_BLK_INODE) {
			struct kfs_inode *in = (struct kfs_inode *)p;
			uint32_t mode = kfs_le32_to_cpu(in->mode);
			uint64_t flags = kfs_le64_to_cpu(in->flags);
			uint16_t depth = kfs_le16_to_cpu(in->ext_depth);
			uint32_t ddepth = kfs_le32_to_cpu(in->dir_depth);
			uint64_t xnid_gen = kfs_le64_to_cpu(in->xattr_nid_gen);
			if (S_ISREG(mode) && (flags & KFS_INODE_INLINE_DATA) &&
			    !c->file_ino) {
				c->file_ino = nid;
				c->file_blk = b;
			}
			if (S_ISREG(mode) && !(flags & KFS_INODE_INLINE_DATA) &&
			    !c->big_ino) {
				c->big_ino = nid;
				c->big_blk = b;
				if (depth > 0 && kfs_le16_to_cpu(in->ext_count) > 0) {
					struct kfs_ext_idx *idx =
						(struct kfs_ext_idx *)in->payload;
					uint64_t cnid = kfs_nid_gen_nid(
						kfs_le64_to_cpu(idx[0].child_nid_gen));
					c->big_ext_nid = cnid;
					c->big_ext_blk = find_nit_blk(c, cnid, NULL, NULL);
				}
			}
			if (S_ISDIR(mode) && ddepth >= 1 && !c->dir_ino) {
				c->dir_ino = nid;
				c->dir_blk = b;
				if (depth == 0 && kfs_le16_to_cpu(in->ext_count) > 0) {
					struct kfs_extent *ex =
						(struct kfs_extent *)in->payload;
					c->dir_data_blk = kfs_le64_to_cpu(ex[0].physical_blk);
				}
			}
			if (xnid_gen != 0 && !c->xattr_ino) {
				c->xattr_ino = nid;
				c->xattr_blk = b;
				c->xattr_ext_nid = kfs_nid_gen_nid(xnid_gen);
				c->xattr_ext_blk = find_nit_blk(c, c->xattr_ext_nid,
								NULL, NULL);
			}
			if (S_ISLNK(mode) && !c->sym_ino) {
				c->sym_ino = nid;
				c->sym_blk = b;
			}
		} else if (bt == KFS_BLK_CSUM && !c->big_csum_nid) {
			c->big_csum_nid = nid;
			c->big_csum_blk = b;
		} else if (bt == KFS_BLK_EXT_NODE && !c->big_ext_nid) {
			c->big_ext_nid = nid;
			c->big_ext_blk = b;
		}
	}
	return c->root_blk != 0;
}

static int write_img(const char *dir, int id, const char *name,
		     const uint8_t *buf, size_t len)
{
	char path[512];
	snprintf(path, sizeof(path), "%s/case_%03d_%s.img", dir, id, name);
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		return -errno;
	size_t off = 0;
	while (off < len) {
		/* Write sparse holes for all-zero 4K blocks to save NVMe space. */
		size_t chunk = (len - off >= KFS_BLOCK_SIZE) ?
			       KFS_BLOCK_SIZE : (len - off);
		bool all_zero = true;
		for (size_t i = 0; i < chunk; i++) {
			if (buf[off + i] != 0) {
				all_zero = false;
				break;
			}
		}
		if (all_zero && chunk == KFS_BLOCK_SIZE && off + chunk < len) {
			if (lseek(fd, (off_t)chunk, SEEK_CUR) < 0) {
				close(fd);
				return -errno;
			}
		} else {
			ssize_t w = write(fd, buf + off, chunk);
			if (w != (ssize_t)chunk) {
				close(fd);
				return -EIO;
			}
		}
		off += chunk;
	}
	if (ftruncate(fd, (off_t)len) < 0) {
		close(fd);
		return -errno;
	}
	close(fd);
	return 0;
}

static uint64_t xorshift64(uint64_t *st)
{
	uint64_t x = *st;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	*st = x;
	return x;
}

/* Mark active CP unclean so kernel mount runs kfs_recover_rfr(). */
static void make_cp_unclean(struct img_ctx *c)
{
	struct kfs_checkpoint *cp = (struct kfs_checkpoint *)blk_ptr(c, c->cp_base);
	uint32_t f = kfs_le32_to_cpu(cp->ckpt_flags) & ~KFS_CP_UMOUNT_FLAG;
	cp->ckpt_flags = kfs_cpu_to_le32(f);
	resign_cp_pack(c);
}

static uint64_t curseg_hot_node_addr(struct img_ctx *c)
{
	uint64_t seg = kfs_le64_to_cpu(c->cp.curseg[CURSEG_HOT_NODE].segno);
	uint16_t off = kfs_le16_to_cpu(c->cp.curseg[CURSEG_HOT_NODE].next_blkoff);
	return kfs_seg_to_blkaddr(&c->sb, seg) + off;
}

static int emit_case(const char *out_dir, int *next_id, const char *name,
		     const struct img_ctx *base,
		     void (*mutate)(struct img_ctx *c, uint64_t arg),
		     uint64_t arg, size_t trunc_len)
{
	struct img_ctx work = *base;
	work.buf = malloc(base->len);
	if (!work.buf)
		return -ENOMEM;
	memcpy(work.buf, base->buf, base->len);

	if (mutate)
		mutate(&work, arg);

	size_t out_len = (trunc_len > 0 && trunc_len < work.len) ?
			 trunc_len : work.len;
	int rc = write_img(out_dir, (*next_id)++, name, work.buf, out_len);
	free(work.buf);
	return rc;
}

/* --- SB geometry mutations (all re-signed) --- */
static void mut_sb_magic(struct img_ctx *c, uint64_t v)
{
	struct kfs_super_block sb = c->sb;
	sb.magic = kfs_cpu_to_le32((uint32_t)v);
	resign_sb_all(c, &sb);
}
static void mut_sb_major(struct img_ctx *c, uint64_t v)
{
	struct kfs_super_block sb = c->sb;
	sb.major_ver = kfs_cpu_to_le16((uint16_t)v);
	resign_sb_all(c, &sb);
}
static void mut_sb_log_blk(struct img_ctx *c, uint64_t v)
{
	struct kfs_super_block sb = c->sb;
	sb.log_blocksize = kfs_cpu_to_le32((uint32_t)v);
	resign_sb_all(c, &sb);
}
static void mut_sb_log_seg(struct img_ctx *c, uint64_t v)
{
	struct kfs_super_block sb = c->sb;
	sb.log_blocks_per_seg = kfs_cpu_to_le32((uint32_t)v);
	resign_sb_all(c, &sb);
}
static void mut_sb_zero_sec(struct img_ctx *c, uint64_t which)
{
	struct kfs_super_block sb = c->sb;
	if (which == 0) sb.segs_per_sec = 0;
	else sb.secs_per_zone = 0;
	resign_sb_all(c, &sb);
}
static void mut_sb_heads(struct img_ctx *c, uint64_t v)
{
	struct kfs_super_block sb = c->sb;
	sb.active_heads = kfs_cpu_to_le32((uint32_t)v);
	resign_sb_all(c, &sb);
}
static void mut_sb_incompat(struct img_ctx *c, uint64_t v)
{
	struct kfs_super_block sb = c->sb;
	sb.feature_incompat = kfs_cpu_to_le64(v);
	resign_sb_all(c, &sb);
}
static void mut_sb_ro_compat(struct img_ctx *c, uint64_t v)
{
	struct kfs_super_block sb = c->sb;
	sb.feature_ro_compat = kfs_cpu_to_le64(v);
	resign_sb_all(c, &sb);
}
static void mut_sb_seg_counts(struct img_ctx *c, uint64_t which)
{
	struct kfs_super_block sb = c->sb;
	switch (which) {
	case 0: sb.segment_count_cp = kfs_cpu_to_le32(1); break;
	case 1: sb.segment_count_cp = kfs_cpu_to_le32(5); break;
	case 2: sb.segment_count_sit = kfs_cpu_to_le32(1); break;
	case 3: sb.segment_count_nit = kfs_cpu_to_le32(0); break;
	case 4: sb.segment_count_main = 0; break;
	case 5: sb.segment_count_main = kfs_cpu_to_le64(0xFFFFFFFFFFFFULL); break;
	case 6: sb.reserved_segs_op = kfs_cpu_to_le32((uint32_t)kfs_le64_to_cpu(sb.segment_count_main)); break;
	case 7: sb.cp_blkaddr = 0; break;
	case 8: sb.sit_blkaddr = sb.cp_blkaddr; break;
	case 9: sb.total_blocks = kfs_cpu_to_le64(0xFFFFFFFFFFFFFFFFULL); break;
	case 10: sb.root_ino = 0; break;
	case 11: sb.root_ino = kfs_cpu_to_le64(kfs_le64_to_cpu(sb.max_nid) + 10); break;
	case 12: sb.meta_ino = kfs_cpu_to_le64(99); break;
	case 13: sb.max_nid = kfs_cpu_to_le64(2); break;
	case 14: sb.max_nid = kfs_cpu_to_le64(0xFFFFFFFFFFFFULL); break;
	case 15: sb.csum_type = kfs_cpu_to_le32(99); break;
	case 16: sb.csum_seed = kfs_cpu_to_le64(kfs_le64_to_cpu(sb.csum_seed) ^ 1ULL); break;
	}
	resign_sb_all(c, &sb);
}
static void mut_sb_mirror_damage(struct img_ctx *c, uint64_t mask)
{
	if (mask & 1) memset(c->buf + KFS_SB0_OFFSET, 0xEE, KFS_SB_SIZE);
	if (mask & 2) memset(c->buf + KFS_SB1_OFFSET, 0xEE, KFS_SB_SIZE);
	if (mask & 4) memset(c->buf + c->len - KFS_BLOCK_SIZE, 0xEE, KFS_SB_SIZE);
}

/* --- CP mutations --- */
static void mut_cp_field(struct img_ctx *c, uint64_t which)
{
	struct kfs_checkpoint *cp = (struct kfs_checkpoint *)blk_ptr(c, c->cp_base);
	uint32_t pblks = kfs_le32_to_cpu(cp->pack_blocks);
	struct kfs_cp_ftr *ftr = (struct kfs_cp_ftr *)blk_ptr(c, c->cp_base + pblks - 1);
	switch (which) {
	case 0: cp->pack_blocks = 0; kfs_meta_set_csum(c->csum_seed, cp); return;
	case 1: cp->pack_blocks = kfs_cpu_to_le32(1); kfs_meta_set_csum(c->csum_seed, cp); return;
	case 2: cp->pack_blocks = kfs_cpu_to_le32(0xFFFFFFFFU); kfs_meta_set_csum(c->csum_seed, cp); return;
	case 3: cp->active_ssa_blocks = kfs_cpu_to_le32(1); break;
	case 4: cp->active_ssa_blocks = kfs_cpu_to_le32(99); break;
	case 5: cp->sit_ver_bitmap_bytes = 0; break;
	case 6: cp->sit_ver_bitmap_bytes = kfs_cpu_to_le32(999999); break;
	case 7: cp->nit_ver_bitmap_bytes = 0; break;
	case 8: cp->nit_ver_bitmap_bytes = kfs_cpu_to_le32(999999); break;
	case 9:
		resign_cp_pack(c);
		ftr->cp_ver = kfs_cpu_to_le64(999);
		kfs_meta_set_csum(c->csum_seed, ftr);
		return;
	case 10:
		resign_cp_pack(c);
		ftr->pack_csum = kfs_cpu_to_le64(kfs_le64_to_cpu(ftr->pack_csum) ^ 1ULL);
		kfs_meta_set_csum(c->csum_seed, ftr);
		return;
	case 11: cp->curseg[0].segno = kfs_cpu_to_le64(999999); break;
	case 12: cp->curseg[0].next_blkoff = kfs_cpu_to_le16(9999); break;
	case 13: cp->orphan_blocks = kfs_cpu_to_le32(500); break;
	case 14: {
		/* Inject a corrupt CP_ORPHAN block by expanding pack by 1 block */
		struct kfs_cp_orphan *co = (struct kfs_cp_orphan *)blk_ptr(c, c->cp_base + pblks - 1);
		struct kfs_cp_ftr *nftr = (struct kfs_cp_ftr *)blk_ptr(c, c->cp_base + pblks);
		if (!co || !nftr) return;
		memcpy(nftr, ftr, KFS_BLOCK_SIZE);
		nftr->hdr.blk_addr = kfs_cpu_to_le64(c->cp_base + pblks);
		memset(co, 0, KFS_BLOCK_SIZE);
		co->hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
		co->hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_CP_ORPHAN);
		co->hdr.cp_ver = cp->hdr.cp_ver;
		co->hdr.blk_addr = kfs_cpu_to_le64(c->cp_base + pblks - 1);
		co->entry_count = kfs_cpu_to_le32(0xFFFFFFFFU);
		co->block_count = kfs_cpu_to_le32(1);
		co->inos[0] = 0;
		co->inos[1] = kfs_cpu_to_le64(0xFFFFFFFFFFFFULL);
		co->inos[2] = kfs_cpu_to_le64(KFS_ROOT_INO);
		kfs_meta_set_csum(c->csum_seed, co);
		cp->orphan_blocks = kfs_cpu_to_le32(1);
		cp->pack_blocks = kfs_cpu_to_le32(pblks + 1);
		cp->ckpt_flags = kfs_cpu_to_le32((kfs_le32_to_cpu(cp->ckpt_flags) | KFS_CP_ORPHAN_FLAG) & ~KFS_CP_UMOUNT_FLAG);
		break;
	}
	case 15: {
		/* Inject a corrupt CP_BITMAP block with huge valid_bytes */
		struct kfs_cp_bitmap *cb = (struct kfs_cp_bitmap *)blk_ptr(c, c->cp_base + pblks - 1);
		struct kfs_cp_ftr *nftr = (struct kfs_cp_ftr *)blk_ptr(c, c->cp_base + pblks);
		if (!cb || !nftr) return;
		memcpy(nftr, ftr, KFS_BLOCK_SIZE);
		nftr->hdr.blk_addr = kfs_cpu_to_le64(c->cp_base + pblks);
		nftr->bitmap_blocks = kfs_cpu_to_le32(1);
		memset(cb, 0, KFS_BLOCK_SIZE);
		cb->hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
		cb->hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_CP_BITMAP);
		cb->hdr.cp_ver = cp->hdr.cp_ver;
		cb->hdr.blk_addr = kfs_cpu_to_le64(c->cp_base + pblks - 1);
		cb->bitmap_type = kfs_cpu_to_le32(KFS_CP_BITMAP_SIT);
		cb->byte_offset = kfs_cpu_to_le32(0xFFFFFFFFU);
		cb->valid_bytes = kfs_cpu_to_le32(99999U);
		kfs_meta_set_csum(c->csum_seed, cb);
		cp->pack_blocks = kfs_cpu_to_le32(pblks + 1);
		break;
	}
	case 16:
		memset(ftr, 0xAA, KFS_BLOCK_SIZE);
		return;
	}
	resign_cp_pack(c);
}

/* --- SIT / NIT / SSA mutations --- */
static void mut_sit_nit_ssa(struct img_ctx *c, uint64_t which)
{
	struct kfs_sit_entry *se = NULL;
	uint8_t *sit_blk = find_sit_entry(c, 0, &se);
	struct kfs_nit_entry *ne = NULL;
	uint8_t *nit_blk = NULL;

	switch (which) {
	case 0:
		if (se && sit_blk) {
			se->valid_blocks = kfs_cpu_to_le16(999);
			kfs_meta_set_csum(c->csum_seed, sit_blk);
		}
		break;
	case 1:
		if (se && sit_blk) {
			se->valid_blocks = kfs_cpu_to_le16(kfs_le16_to_cpu(se->valid_blocks) ^ 1U);
			kfs_meta_set_csum(c->csum_seed, sit_blk);
		}
		break;
	case 2:
		if (se && sit_blk) {
			se->state = 99;
			kfs_meta_set_csum(c->csum_seed, sit_blk);
		}
		break;
	case 3:
		if (se && sit_blk) {
			se->seg_type = 99;
			kfs_meta_set_csum(c->csum_seed, sit_blk);
		}
		break;
	case 4:
		find_nit_blk(c, KFS_ROOT_INO, &ne, &nit_blk);
		if (ne && nit_blk) {
			ne->blk_addr = 0;
			kfs_meta_set_csum(c->csum_seed, nit_blk);
		}
		break;
	case 5:
		find_nit_blk(c, KFS_ROOT_INO, &ne, &nit_blk);
		if (ne && nit_blk) {
			ne->blk_addr = kfs_cpu_to_le64(0xFFFFFFFFFFFFULL);
			kfs_meta_set_csum(c->csum_seed, nit_blk);
		}
		break;
	case 6:
		if (c->file_ino) {
			find_nit_blk(c, c->file_ino, &ne, &nit_blk);
			if (ne && nit_blk) {
				ne->flags = kfs_cpu_to_le32(KFS_NIT_FLAG_PREFREE);
				kfs_meta_set_csum(c->csum_seed, nit_blk);
			}
		}
		break;
	case 7:
		if (c->big_ext_nid) {
			find_nit_blk(c, c->big_ext_nid, &ne, &nit_blk);
			if (ne && nit_blk) {
				ne->gen = kfs_cpu_to_le32(kfs_le32_to_cpu(ne->gen) + 1);
				kfs_meta_set_csum(c->csum_seed, nit_blk);
			}
		}
		break;
	case 8:
		if (c->big_csum_nid) {
			find_nit_blk(c, c->big_csum_nid, &ne, &nit_blk);
			if (ne && nit_blk) {
				ne->ino = kfs_cpu_to_le64(9999);
				kfs_meta_set_csum(c->csum_seed, nit_blk);
			}
		}
		break;
	case 9:
		if (c->xattr_ext_nid) {
			find_nit_blk(c, c->xattr_ext_nid, &ne, &nit_blk);
			if (ne && nit_blk) {
				ne->gen = kfs_cpu_to_le32(kfs_le32_to_cpu(ne->gen) + 7);
				kfs_meta_set_csum(c->csum_seed, nit_blk);
			}
		}
		break;
	case 10: {
		/* Corrupt first sealed SSA pair */
		uint64_t nsegs = kfs_le64_to_cpu(c->sb.segment_count_main);
		for (uint64_t s = 0; s < nsegs; s++) {
			struct kfs_sit_entry *tse = NULL;
			if (find_sit_entry(c, s, &tse) && tse &&
			    tse->state == KFS_SEG_SEALED) {
				uint8_t *sp = blk_ptr(c, kfs_le64_to_cpu(c->sb.ssa_blkaddr) + s * 2);
				if (sp) sp[0] ^= 0xFF;
				break;
			}
		}
		break;
	}
	case 11: {
		/* Sealed SSA with invalid ssa_type = 99, re-signed sit.ssa_csum */
		uint64_t nsegs = kfs_le64_to_cpu(c->sb.segment_count_main);
		for (uint64_t s = 0; s < nsegs; s++) {
			struct kfs_sit_entry *tse = NULL;
			uint8_t *tsb = find_sit_entry(c, s, &tse);
			if (tsb && tse && tse->state == KFS_SEG_SEALED) {
				uint8_t *sp = blk_ptr(c, kfs_le64_to_cpu(c->sb.ssa_blkaddr) + s * 2);
				if (sp) {
					struct kfs_ssa_entry *e = (struct kfs_ssa_entry *)sp;
					e[0].ofs_and_flags = kfs_cpu_to_le64(kfs_ssa_pack(0, 99));
					tse->ssa_csum = kfs_cpu_to_le64(kfs_ssa_pair_csum(c->csum_seed, e));
					kfs_meta_set_csum(c->csum_seed, tsb);
				}
				break;
			}
		}
		break;
	}
	case 12: {
		/* Spoof KFS_BLK_CP_SSA header type on file inode */
		uint8_t *p = blk_ptr(c, c->file_blk ? c->file_blk : c->root_blk);
		if (p) {
			struct kfs_meta_hdr *h = (struct kfs_meta_hdr *)p;
			h->blk_type = kfs_cpu_to_le16(KFS_BLK_CP_SSA);
			kfs_meta_set_csum(c->csum_seed, p);
		}
		break;
	}
	case 13: {
		/* Misdirected blk_addr on file inode, re-signed */
		uint8_t *p = blk_ptr(c, c->file_blk ? c->file_blk : c->root_blk);
		if (p) {
			struct kfs_meta_hdr *h = (struct kfs_meta_hdr *)p;
			h->blk_addr = kfs_cpu_to_le64(kfs_le64_to_cpu(h->blk_addr) + 1);
			kfs_meta_set_csum(c->csum_seed, p);
		}
		break;
	}
	}
}

/* --- Inode / Extent / Xattr / Data mutations --- */
static void mut_inode_ext(struct img_ctx *c, uint64_t which)
{
	uint8_t *rp = blk_ptr(c, c->root_blk);
	uint8_t *fp = c->file_blk ? blk_ptr(c, c->file_blk) : NULL;
	uint8_t *bp = c->big_blk ? blk_ptr(c, c->big_blk) : fp;
	struct kfs_inode *rin = (struct kfs_inode *)rp;
	struct kfs_inode *fin = (struct kfs_inode *)fp;
	struct kfs_inode *bin = (struct kfs_inode *)bp;

	switch (which) {
	case 0: /* Root inode is REG instead of DIR */
		rin->mode = kfs_cpu_to_le32(S_IFREG | 0644);
		kfs_meta_set_csum(c->csum_seed, rin);
		break;
	case 1: /* Root raw->ino mismatch */
		rin->ino = kfs_cpu_to_le64(999);
		kfs_meta_set_csum(c->csum_seed, rin);
		break;
	case 2: /* inline_xattr_len > KFS_INLINE_XATTR_MAX */
		if (fin) {
			fin->inline_xattr_len = kfs_cpu_to_le32(2048);
			kfs_meta_set_csum(c->csum_seed, fin);
		}
		break;
	case 3: /* inline_xattr_len unaligned */
		if (fin) {
			fin->inline_xattr_len = kfs_cpu_to_le32(33);
			kfs_meta_set_csum(c->csum_seed, fin);
		}
		break;
	case 4: /* inline_xattr_len = 0xFFFFFFFF (underflow trap) */
		if (fin) {
			fin->inline_xattr_len = kfs_cpu_to_le32(0xFFFFFFFFU);
			kfs_meta_set_csum(c->csum_seed, fin);
		}
		break;
	case 5: /* ext_depth = 10 */
		if (bin) {
			bin->ext_depth = kfs_cpu_to_le16(10);
			kfs_meta_set_csum(c->csum_seed, bin);
		}
		break;
	case 6: /* ext_depth = 0, ext_count = 5000 */
		if (bin) {
			bin->ext_depth = 0;
			bin->ext_count = kfs_cpu_to_le16(5000);
			kfs_meta_set_csum(c->csum_seed, bin);
		}
		break;
	case 7: /* ext_depth = 1, ext_count = 5000 */
		if (bin) {
			bin->ext_depth = kfs_cpu_to_le16(1);
			bin->ext_count = kfs_cpu_to_le16(5000);
			kfs_meta_set_csum(c->csum_seed, bin);
		}
		break;
	case 8: /* Cyclic ext_idx NID pointing to self inode */
		if (bin) {
			struct kfs_ext_idx *idx = (struct kfs_ext_idx *)bin->payload;
			bin->flags = kfs_cpu_to_le64(kfs_le64_to_cpu(bin->flags) & ~KFS_INODE_INLINE_DATA);
			bin->ext_depth = kfs_cpu_to_le16(1);
			bin->ext_count = kfs_cpu_to_le16(1);
			idx[0].logical_blk = 0;
			idx[0].child_nid_gen = kfs_cpu_to_le64(kfs_nid_gen_pack(c->big_ino, 0));
			kfs_meta_set_csum(c->csum_seed, bin);
		}
		break;
	case 9: /* Cyclic internal ext_node pointing to itself */
		if (c->big_ext_blk) {
			struct kfs_ext_node *en = (struct kfs_ext_node *)blk_ptr(c, c->big_ext_blk);
			struct kfs_nit_entry *ne = NULL;
			find_nit_blk(c, c->big_ext_nid, &ne, NULL);
			uint16_t gen = ne ? (uint16_t)(kfs_le32_to_cpu(ne->gen) & 0xFFFFU) : 0;
			if (en && bin) {
				bin->ext_depth = kfs_cpu_to_le16(2);
				kfs_meta_set_csum(c->csum_seed, bin);
				en->nhdr.level = kfs_cpu_to_le16(1);
				en->nhdr.entries = kfs_cpu_to_le16(1);
				en->nhdr.max_entries = kfs_cpu_to_le16(KFS_EXT_IDX_MAX);
				en->body.idx[0].logical_blk = 0;
				en->body.idx[0].child_nid_gen =
					kfs_cpu_to_le64(kfs_nid_gen_pack(c->big_ext_nid, gen));
				kfs_meta_set_csum(c->csum_seed, en);
			}
		}
		break;
	case 10: /* ext_node huge entries & wrong level */
		if (c->big_ext_blk) {
			struct kfs_ext_node *en = (struct kfs_ext_node *)blk_ptr(c, c->big_ext_blk);
			if (en) {
				en->nhdr.level = kfs_cpu_to_le16(99);
				en->nhdr.entries = kfs_cpu_to_le16(9999);
				kfs_meta_set_csum(c->csum_seed, en);
			}
		}
		break;
	case 11: /* ext_node owner_ino mismatch */
		if (c->big_ext_blk) {
			struct kfs_ext_node *en = (struct kfs_ext_node *)blk_ptr(c, c->big_ext_blk);
			if (en) {
				en->nhdr.owner_ino = kfs_cpu_to_le64(999);
				kfs_meta_set_csum(c->csum_seed, en);
			}
		}
		break;
	case 12: /* OOB physical_blk in extent */
		if (bin && kfs_le16_to_cpu(bin->ext_depth) == 0 &&
		    kfs_le16_to_cpu(bin->ext_count) > 0) {
			struct kfs_extent *ex = (struct kfs_extent *)bin->payload;
			ex[0].physical_blk = kfs_cpu_to_le64(0xFFFFFFFFFFFFULL);
			kfs_meta_set_csum(c->csum_seed, bin);
		} else if (c->big_ext_blk) {
			struct kfs_ext_node *en = (struct kfs_ext_node *)blk_ptr(c, c->big_ext_blk);
			en->body.leaf[0].physical_blk = kfs_cpu_to_le64(0xFFFFFFFFFFFFULL);
			kfs_meta_set_csum(c->csum_seed, en);
		}
		break;
	case 13: /* extent len = 0xFFFFFFFF */
		if (bin && kfs_le16_to_cpu(bin->ext_depth) == 0 &&
		    kfs_le16_to_cpu(bin->ext_count) > 0) {
			struct kfs_extent *ex = (struct kfs_extent *)bin->payload;
			ex[0].len = kfs_cpu_to_le32(0xFFFFFFFFU);
			kfs_meta_set_csum(c->csum_seed, bin);
		} else if (c->big_ext_blk) {
			struct kfs_ext_node *en = (struct kfs_ext_node *)blk_ptr(c, c->big_ext_blk);
			en->body.leaf[0].len = kfs_cpu_to_le32(0xFFFFFFFFU);
			kfs_meta_set_csum(c->csum_seed, en);
		}
		break;
	case 14: /* extent csum_off = 2000 (> 1007) */
		if (bin && kfs_le16_to_cpu(bin->ext_depth) == 0 &&
		    kfs_le16_to_cpu(bin->ext_count) > 0) {
			struct kfs_extent *ex = (struct kfs_extent *)bin->payload;
			ex[0].flags = kfs_cpu_to_le16(KFS_EXT_CSUM_VALID);
			ex[0].csum_off = kfs_cpu_to_le16(2000);
			kfs_meta_set_csum(c->csum_seed, bin);
		} else if (c->big_ext_blk) {
			struct kfs_ext_node *en = (struct kfs_ext_node *)blk_ptr(c, c->big_ext_blk);
			en->body.leaf[0].flags = kfs_cpu_to_le16(KFS_EXT_CSUM_VALID);
			en->body.leaf[0].csum_off = kfs_cpu_to_le16(2000);
			kfs_meta_set_csum(c->csum_seed, en);
		}
		break;
	case 15: /* extent csum_off + len > 1008 */
		if (bin && kfs_le16_to_cpu(bin->ext_depth) == 0 &&
		    kfs_le16_to_cpu(bin->ext_count) > 0) {
			struct kfs_extent *ex = (struct kfs_extent *)bin->payload;
			ex[0].flags = kfs_cpu_to_le16(KFS_EXT_CSUM_VALID);
			ex[0].csum_off = kfs_cpu_to_le16(1000);
			ex[0].len = kfs_cpu_to_le32(20);
			kfs_meta_set_csum(c->csum_seed, bin);
		} else if (c->big_ext_blk) {
			struct kfs_ext_node *en = (struct kfs_ext_node *)blk_ptr(c, c->big_ext_blk);
			en->body.leaf[0].flags = kfs_cpu_to_le16(KFS_EXT_CSUM_VALID);
			en->body.leaf[0].csum_off = kfs_cpu_to_le16(1000);
			en->body.leaf[0].len = kfs_cpu_to_le32(20);
			kfs_meta_set_csum(c->csum_seed, en);
		}
		break;
	case 16: /* ext_node sibling next_nid self-cycle */
		if (c->big_ext_blk) {
			struct kfs_ext_node *en = (struct kfs_ext_node *)blk_ptr(c, c->big_ext_blk);
			if (en) {
				en->nhdr.next_nid = kfs_cpu_to_le64(c->big_ext_nid);
				kfs_meta_set_csum(c->csum_seed, en);
			}
		}
		break;
	case 17: /* inline data file with size = 999999 */
		if (fin) {
			fin->size = kfs_cpu_to_le64(999999);
			kfs_meta_set_csum(c->csum_seed, fin);
		}
		break;
	case 18: /* corrupt inline xattr header used_bytes=60000 */
		if (fin) {
			uint32_t xlen = kfs_le32_to_cpu(fin->inline_xattr_len);
			if (xlen == 0) {
				xlen = 256;
				fin->inline_xattr_len = kfs_cpu_to_le32(xlen);
				fin->flags = kfs_cpu_to_le64(kfs_le64_to_cpu(fin->flags) | KFS_INODE_INLINE_XATTR);
			}
			struct kfs_xattr_hdr *xh = (struct kfs_xattr_hdr *)(fin->payload + (KFS_INODE_PAYLOAD_SIZE - xlen));
			xh->magic = kfs_cpu_to_le32(KFS_MAGIC_XATTR);
			xh->entry_count = kfs_cpu_to_le16(500);
			xh->used_bytes = kfs_cpu_to_le16(60000);
			struct kfs_xattr_entry *xe = (struct kfs_xattr_entry *)(xh + 1);
			xe->name_index = KFS_XATTR_IDX_USER;
			xe->name_len = 255;
			xe->val_len = kfs_cpu_to_le16(60000);
			kfs_meta_set_csum(c->csum_seed, fin);
		}
		break;
	case 19: /* corrupt external KFS_BLK_XATTR */
		if (c->xattr_ext_blk) {
			struct kfs_xattr_block *xb = (struct kfs_xattr_block *)blk_ptr(c, c->xattr_ext_blk);
			if (xb) {
				xb->xhdr.used_bytes = kfs_cpu_to_le16(60000);
				xb->xhdr.entry_count = kfs_cpu_to_le16(1000);
				struct kfs_xattr_entry *xe = (struct kfs_xattr_entry *)xb->body;
				xe->name_index = KFS_XATTR_IDX_USER;
				xe->name_len = 255;
				xe->val_len = kfs_cpu_to_le16(60000);
				kfs_meta_set_csum(c->csum_seed, xb);
			}
		}
		break;
	case 20: /* 1-bit data flip in checksummed file */
		if (bin && kfs_le16_to_cpu(bin->ext_depth) == 0 &&
		    kfs_le16_to_cpu(bin->ext_count) > 0) {
			struct kfs_extent *ex = (struct kfs_extent *)bin->payload;
			uint8_t *dp = blk_ptr(c, kfs_le64_to_cpu(ex[0].physical_blk));
			if (dp) dp[17] ^= 0x01;
		} else if (c->big_ext_blk) {
			struct kfs_ext_node *en = (struct kfs_ext_node *)blk_ptr(c, c->big_ext_blk);
			uint8_t *dp = blk_ptr(c, kfs_le64_to_cpu(en->body.leaf[0].physical_blk));
			if (dp) dp[17] ^= 0x01;
		}
		break;
	case 21: /* Huge symlink size */
		if (c->sym_blk) {
			struct kfs_inode *sin = (struct kfs_inode *)blk_ptr(c, c->sym_blk);
			if (sin) {
				sin->size = kfs_cpu_to_le64(100000);
				kfs_meta_set_csum(c->csum_seed, sin);
			}
		}
		break;
	}
}

/* --- Directory / MLHT mutations --- */
static void mut_dir(struct img_ctx *c, uint64_t which)
{
	struct kfs_inode *rin = (struct kfs_inode *)blk_ptr(c, c->root_blk);
	struct kfs_inode *din = c->dir_blk ? (struct kfs_inode *)blk_ptr(c, c->dir_blk) : NULL;
	struct kfs_dir_block *db = c->dir_data_blk ? (struct kfs_dir_block *)blk_ptr(c, c->dir_data_blk) : NULL;

	switch (which) {
	case 0: /* Inline dir nr_slots = 500 (> 158) */
		if (kfs_le64_to_cpu(rin->flags) & KFS_INODE_INLINE_DENTRY) {
			struct kfs_inline_dir_hdr *ih = (struct kfs_inline_dir_hdr *)rin->payload;
			ih->nr_slots = kfs_cpu_to_le16(500);
			kfs_meta_set_csum(c->csum_seed, rin);
		}
		break;
	case 1: /* Inline dir slot with name_len = 255 at last slot */
		if (kfs_le64_to_cpu(rin->flags) & KFS_INODE_INLINE_DENTRY) {
			struct kfs_inline_dir_hdr *ih = (struct kfs_inline_dir_hdr *)rin->payload;
			uint16_t nr = kfs_le16_to_cpu(ih->nr_slots);
			if (nr > 0 && nr <= 158) {
				struct kfs_dir_slot *sl = (struct kfs_dir_slot *)(ih + 1);
				kfs_bit_set(ih->valid_bitmap, nr - 1);
				sl[nr - 1].ino = kfs_cpu_to_le64(c->file_ino ? c->file_ino : KFS_ROOT_INO);
				sl[nr - 1].name_len = kfs_cpu_to_le16(255);
				sl[nr - 1].file_type = KFS_FT_REG_FILE;
				kfs_meta_set_csum(c->csum_seed, rin);
			}
		}
		break;
	case 2: /* Inline dir illegal "." and ".." entries */
		if (kfs_le64_to_cpu(rin->flags) & KFS_INODE_INLINE_DENTRY) {
			struct kfs_inline_dir_hdr *ih = (struct kfs_inline_dir_hdr *)rin->payload;
			uint16_t nr = kfs_le16_to_cpu(ih->nr_slots);
			if (nr >= 2 && nr <= 158) {
				struct kfs_dir_slot *sl = (struct kfs_dir_slot *)(ih + 1);
				uint8_t *names = (uint8_t *)(sl + nr);
				sl[0].name_len = kfs_cpu_to_le16(1);
				names[0] = '.';
				kfs_meta_set_csum(c->csum_seed, rin);
			}
		}
		break;
	case 3: /* Inline dir invalid UTF-8 / slash / NUL in filename */
		if (kfs_le64_to_cpu(rin->flags) & KFS_INODE_INLINE_DENTRY) {
			struct kfs_inline_dir_hdr *ih = (struct kfs_inline_dir_hdr *)rin->payload;
			uint16_t nr = kfs_le16_to_cpu(ih->nr_slots);
			if (nr >= 2 && nr <= 158) {
				struct kfs_dir_slot *sl = (struct kfs_dir_slot *)(ih + 1);
				uint8_t *names = (uint8_t *)(sl + nr);
				sl[0].name_len = kfs_cpu_to_le16(4);
				names[0] = 0xFF; names[1] = '/'; names[2] = '\0'; names[3] = 'x';
				kfs_meta_set_csum(c->csum_seed, rin);
			}
		}
		break;
	case 4: /* MLHT dir_depth = 100 (shift UB trap!) */
		if (din) {
			din->dir_depth = kfs_cpu_to_le32(100);
			kfs_meta_set_csum(c->csum_seed, din);
		}
		break;
	case 5: /* MLHT dir block slot 165 with name_len = 255 (OOB spill!) */
		if (db) {
			kfs_bit_set(db->valid_bitmap, 165);
			db->slots[165].ino = kfs_cpu_to_le64(c->file_ino ? c->file_ino : KFS_ROOT_INO);
			db->slots[165].name_len = kfs_cpu_to_le16(255);
			db->slots[165].file_type = KFS_FT_REG_FILE;
			kfs_meta_set_csum(c->csum_seed, db);
		}
		break;
	case 6: /* MLHT dir block slot with name_len = 0 & bogus file_type = 99 & dangling ino */
		if (db) {
			kfs_bit_set(db->valid_bitmap, 0);
			db->slots[0].ino = kfs_cpu_to_le64(99999);
			db->slots[0].name_len = 0;
			db->slots[0].file_type = 99;
			kfs_meta_set_csum(c->csum_seed, db);
		}
		break;
	case 7: /* Directory cycle: subdir entry pointing back to root_ino */
		if (db) {
			db->slots[0].ino = kfs_cpu_to_le64(KFS_ROOT_INO);
			db->slots[0].file_type = KFS_FT_DIR;
			kfs_meta_set_csum(c->csum_seed, db);
		}
		break;
	case 8: /* Directory self-cycle: subdir entry pointing to dir_ino */
		if (db && c->dir_ino) {
			db->slots[0].ino = kfs_cpu_to_le64(c->dir_ino);
			db->slots[0].file_type = KFS_FT_DIR;
			kfs_meta_set_csum(c->csum_seed, db);
		}
		break;
	case 9: /* Unreachable live file (clear its root dentry bit) */
		if (kfs_le64_to_cpu(rin->flags) & KFS_INODE_INLINE_DENTRY) {
			struct kfs_inline_dir_hdr *ih = (struct kfs_inline_dir_hdr *)rin->payload;
			memset(ih->valid_bitmap, 0, sizeof(ih->valid_bitmap));
			ih->valid_slots = 0;
			kfs_meta_set_csum(c->csum_seed, rin);
		}
		break;
	}
}

/* --- RFR chain & TX_DENTRY torture --- */
static void mut_rfr(struct img_ctx *c, uint64_t which)
{
	make_cp_unclean(c);
	uint64_t a0 = curseg_hot_node_addr(c);
	uint64_t a1 = a0 + 1;
	uint8_t *p0 = blk_ptr(c, a0);
	uint8_t *p1 = blk_ptr(c, a1);
	if (!p0 || !p1)
		return;

	struct kfs_meta_hdr *h0 = (struct kfs_meta_hdr *)p0;
	struct kfs_meta_hdr *h1 = (struct kfs_meta_hdr *)p1;
	memset(p0, 0, KFS_BLOCK_SIZE);
	memset(p1, 0, KFS_BLOCK_SIZE);

	h0->magic = kfs_cpu_to_le32(KFS_MAGIC_META);
	h0->blk_type = kfs_cpu_to_le16(KFS_BLK_INODE);
	h0->cp_ver = c->cp.hdr.cp_ver;
	h0->blk_addr = kfs_cpu_to_le64(a0);
	h0->owner_nid = kfs_cpu_to_le64(c->file_ino ? c->file_ino : KFS_ROOT_INO);

	h1->magic = kfs_cpu_to_le32(KFS_MAGIC_META);
	h1->blk_type = kfs_cpu_to_le16(KFS_BLK_INODE);
	h1->cp_ver = c->cp.hdr.cp_ver;
	h1->blk_addr = kfs_cpu_to_le64(a1);
	h1->owner_nid = kfs_cpu_to_le64(c->file_ino ? c->file_ino : KFS_ROOT_INO);

	switch (which) {
	case 0: /* 2-block RFR cycle: a0 -> a1 -> a0 */
		h0->next_blkaddr = kfs_cpu_to_le64(a1);
		h1->next_blkaddr = kfs_cpu_to_le64(a0);
		break;
	case 1: /* Self-loop RFR: a0 -> a0 */
		h0->next_blkaddr = kfs_cpu_to_le64(a0);
		break;
	case 2: /* tx_id==0 followed by committed valid inode tx_id=1 */
		if (c->file_blk)
			memcpy(p1, blk_ptr(c, c->file_blk), KFS_BLOCK_SIZE);
		h0->tx_id = 0;
		h0->next_blkaddr = kfs_cpu_to_le64(a1);
		h1->cp_ver = c->cp.hdr.cp_ver;
		h1->blk_addr = kfs_cpu_to_le64(a1);
		h1->next_blkaddr = kfs_cpu_to_le64(a1 + 1);
		h1->flags = kfs_cpu_to_le16(KFS_META_TX_COMMIT);
		h1->tx_id = kfs_cpu_to_le64(kfs_le64_to_cpu(c->cp.last_tx_id) + 1);
		h1->tx_seq = 0;
		h1->tx_total = kfs_cpu_to_le32(1);
		break;
	case 3: /* Incomplete tx (tx_total=5, only seq 0 + commit) */
		h0->tx_id = kfs_cpu_to_le64(kfs_le64_to_cpu(c->cp.last_tx_id) + 1);
		h0->tx_seq = 0;
		h0->tx_total = kfs_cpu_to_le32(5);
		h0->flags = kfs_cpu_to_le16(KFS_META_TX_COMMIT);
		h0->next_blkaddr = kfs_cpu_to_le64(a1);
		break;
	case 4: /* tx_total = 0 + TX_COMMIT */
		h0->tx_id = kfs_cpu_to_le64(kfs_le64_to_cpu(c->cp.last_tx_id) + 1);
		h0->tx_total = 0;
		h0->flags = kfs_cpu_to_le16(KFS_META_TX_COMMIT);
		break;
	case 5: /* tx_total = 0xFFFFFFFF + TX_COMMIT (OOM / alloc torture) */
		h0->tx_id = kfs_cpu_to_le64(kfs_le64_to_cpu(c->cp.last_tx_id) + 1);
		h0->tx_total = kfs_cpu_to_le32(0xFFFFFFFFU);
		h0->flags = kfs_cpu_to_le16(KFS_META_TX_COMMIT);
		break;
	case 6: /* Duplicate tx_seq = 0 across 2 blocks with tx_total = 2 */
		h0->tx_id = kfs_cpu_to_le64(kfs_le64_to_cpu(c->cp.last_tx_id) + 1);
		h0->tx_seq = 0;
		h0->next_blkaddr = kfs_cpu_to_le64(a1);
		h1->tx_id = h0->tx_id;
		h1->tx_seq = 0;
		h1->tx_total = kfs_cpu_to_le32(2);
		h1->flags = kfs_cpu_to_le16(KFS_META_TX_COMMIT);
		break;
	case 7: /* Spoofed KFS_BLK_CP_SSA in RFR chain */
		h0->blk_type = kfs_cpu_to_le16(KFS_BLK_CP_SSA);
		h0->tx_id = kfs_cpu_to_le64(kfs_le64_to_cpu(c->cp.last_tx_id) + 1);
		h0->tx_total = kfs_cpu_to_le32(1);
		h0->flags = kfs_cpu_to_le16(KFS_META_TX_COMMIT);
		break;
	case 8: { /* KFS_BLK_TX_DENTRY with old_name_len=600, new_name_len=600 (names[512] overflow!) */
		struct kfs_tx_dentry_rec *r = (struct kfs_tx_dentry_rec *)p0;
		h0->blk_type = kfs_cpu_to_le16(KFS_BLK_TX_DENTRY);
		h0->flags = kfs_cpu_to_le16(KFS_META_TX_COMMIT);
		h0->tx_id = kfs_cpu_to_le64(kfs_le64_to_cpu(c->cp.last_tx_id) + 1);
		h0->tx_seq = 0;
		h0->tx_total = kfs_cpu_to_le32(1);
		r->op = kfs_cpu_to_le32(KFS_TX_RENAME);
		r->old_name_len = kfs_cpu_to_le16(600);
		r->new_name_len = kfs_cpu_to_le16(600);
		r->old_dir_ino = kfs_cpu_to_le64(KFS_ROOT_INO);
		r->new_dir_ino = kfs_cpu_to_le64(KFS_ROOT_INO);
		r->target_ino = kfs_cpu_to_le64(c->file_ino ? c->file_ino : KFS_ROOT_INO);
		memset(r->names, 'A', sizeof(r->names));
		break;
	}
	case 9: { /* KFS_BLK_TX_DENTRY bogus op=99 & OOB dir inos */
		struct kfs_tx_dentry_rec *r = (struct kfs_tx_dentry_rec *)p0;
		h0->blk_type = kfs_cpu_to_le16(KFS_BLK_TX_DENTRY);
		h0->flags = kfs_cpu_to_le16(KFS_META_TX_COMMIT);
		h0->tx_id = kfs_cpu_to_le64(kfs_le64_to_cpu(c->cp.last_tx_id) + 1);
		h0->tx_seq = 0;
		h0->tx_total = kfs_cpu_to_le32(1);
		r->op = kfs_cpu_to_le32(99);
		r->old_dir_ino = kfs_cpu_to_le64(99999);
		r->new_dir_ino = kfs_cpu_to_le64(99999);
		r->target_ino = kfs_cpu_to_le64(99999);
		r->replaced_ino = kfs_cpu_to_le64(99999);
		break;
	}
	case 10: /* RFR next_blkaddr OOB */
		h0->next_blkaddr = kfs_cpu_to_le64(0xFFFFFFFFFFFFFFFFULL);
		break;
	}

	kfs_meta_set_csum(c->csum_seed, p0);
	kfs_meta_set_csum(c->csum_seed, p1);
}

/* --- Seeded random bitflip & re-signed structural fuzz --- */
static void mut_random_fuzz(struct img_ctx *c, uint64_t seed)
{
	uint64_t st = seed * 0x9E3779B97F4A7C15ULL + 1ULL;
	bool resign = (seed & 1) == 0;
	uint64_t targets[] = {
		c->cp_base,
		c->root_blk,
		c->file_blk ? c->file_blk : c->root_blk,
		c->big_blk ? c->big_blk : c->root_blk,
		c->dir_blk ? c->dir_blk : c->root_blk,
		c->dir_data_blk ? c->dir_data_blk : c->root_blk,
		c->big_ext_blk ? c->big_ext_blk : c->root_blk,
		c->xattr_ext_blk ? c->xattr_ext_blk : c->root_blk,
	};
	int nflips = 1 + (int)(xorshift64(&st) % 8);

	for (int i = 0; i < nflips; i++) {
		uint64_t b = targets[xorshift64(&st) % (sizeof(targets) / sizeof(targets[0]))];
		uint8_t *p = blk_ptr(c, b);
		if (!p)
			continue;
		/* Keep header magic intact when re-signing so parser runs deep */
		size_t off = resign ? (64 + (xorshift64(&st) % (KFS_BLOCK_SIZE - 64))) :
				      (xorshift64(&st) % KFS_BLOCK_SIZE);
		p[off] ^= (uint8_t)(1U << (xorshift64(&st) & 7));
		if (resign) {
			if (b == c->cp_base)
				resign_cp_pack(c);
			else
				kfs_meta_set_csum(c->csum_seed, p);
		}
	}
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "Usage: %s <base.img> <out_dir>\n", argv[0]);
		return 2;
	}

	int fd = open(argv[1], O_RDONLY);
	if (fd < 0) {
		perror("open base");
		return 2;
	}
	struct stat st;
	if (fstat(fd, &st) < 0 || st.st_size < KFS_BLOCK_SIZE * 16) {
		fprintf(stderr, "invalid base image\n");
		close(fd);
		return 2;
	}

	struct img_ctx base;
	memset(&base, 0, sizeof(base));
	base.len = (size_t)st.st_size;
	base.buf = malloc(base.len);
	if (!base.buf) {
		close(fd);
		return 2;
	}
	size_t got = 0;
	while (got < base.len) {
		ssize_t r = read(fd, base.buf + got, base.len - got);
		if (r <= 0) {
			fprintf(stderr, "short read base\n");
			free(base.buf);
			close(fd);
			return 2;
		}
		got += (size_t)r;
	}
	close(fd);

	if (!inspect_base(&base)) {
		fprintf(stderr, "failed to parse base image\n");
		free(base.buf);
		return 2;
	}

	const char *out_dir = argv[2];
	int id = 1;
	int rc = 0;

	/* SB geometry torture (26 cases) */
	rc |= emit_case(out_dir, &id, "sb_bad_magic", &base, mut_sb_magic, 0, 0);
	rc |= emit_case(out_dir, &id, "sb_bad_major", &base, mut_sb_major, 99, 0);
	rc |= emit_case(out_dir, &id, "sb_bad_blksize", &base, mut_sb_log_blk, 13, 0);
	rc |= emit_case(out_dir, &id, "sb_bad_segshift", &base, mut_sb_log_seg, 10, 0);
	rc |= emit_case(out_dir, &id, "sb_zero_segs_per_sec", &base, mut_sb_zero_sec, 0, 0);
	rc |= emit_case(out_dir, &id, "sb_zero_secs_per_zone", &base, mut_sb_zero_sec, 1, 0);
	rc |= emit_case(out_dir, &id, "sb_heads_0", &base, mut_sb_heads, 0, 0);
	rc |= emit_case(out_dir, &id, "sb_heads_3", &base, mut_sb_heads, 3, 0);
	rc |= emit_case(out_dir, &id, "sb_heads_7", &base, mut_sb_heads, 7, 0);
	rc |= emit_case(out_dir, &id, "sb_heads_max", &base, mut_sb_heads, 0xFFFFFFFFU, 0);
	rc |= emit_case(out_dir, &id, "sb_incompat_unk", &base, mut_sb_incompat, 1ULL << 60, 0);
	rc |= emit_case(out_dir, &id, "sb_incompat_compdev", &base, mut_sb_incompat, KFS_FEAT_INCOMPAT_COMPDEV, 0);
	rc |= emit_case(out_dir, &id, "sb_ro_compat_unk", &base, mut_sb_ro_compat, 1ULL << 60, 0);
	for (uint64_t i = 0; i <= 16; i++) {
		char nm[48];
		snprintf(nm, sizeof(nm), "sb_geom_%02" PRIu64, i);
		rc |= emit_case(out_dir, &id, nm, &base, mut_sb_seg_counts, i, 0);
	}
	rc |= emit_case(out_dir, &id, "sb_dmg_sb0", &base, mut_sb_mirror_damage, 1, 0);
	rc |= emit_case(out_dir, &id, "sb_dmg_sb0_sb1", &base, mut_sb_mirror_damage, 3, 0);
	rc |= emit_case(out_dir, &id, "sb_dmg_all", &base, mut_sb_mirror_damage, 7, 0);

	/* CP & bitmap torture (17 cases) */
	for (uint64_t i = 0; i <= 16; i++) {
		char nm[48];
		snprintf(nm, sizeof(nm), "cp_mut_%02" PRIu64, i);
		rc |= emit_case(out_dir, &id, nm, &base, mut_cp_field, i, 0);
	}

	/* SIT / NIT / SSA torture (14 cases) */
	for (uint64_t i = 0; i <= 13; i++) {
		char nm[48];
		snprintf(nm, sizeof(nm), "sit_nit_ssa_%02" PRIu64, i);
		rc |= emit_case(out_dir, &id, nm, &base, mut_sit_nit_ssa, i, 0);
	}

	/* Inode / Extent / Xattr / Data torture (22 cases) */
	for (uint64_t i = 0; i <= 21; i++) {
		char nm[48];
		snprintf(nm, sizeof(nm), "inode_ext_%02" PRIu64, i);
		rc |= emit_case(out_dir, &id, nm, &base, mut_inode_ext, i, 0);
	}

	/* Directory / MLHT / Cycle torture (10 cases) */
	for (uint64_t i = 0; i <= 9; i++) {
		char nm[48];
		snprintf(nm, sizeof(nm), "dir_mlht_%02" PRIu64, i);
		rc |= emit_case(out_dir, &id, nm, &base, mut_dir, i, 0);
	}

	/* RFR chain & TX_DENTRY torture (11 cases) */
	for (uint64_t i = 0; i <= 10; i++) {
		char nm[48];
		snprintf(nm, sizeof(nm), "rfr_mut_%02" PRIu64, i);
		rc |= emit_case(out_dir, &id, nm, &base, mut_rfr, i, 0);
	}

	/* Truncated image (1 case) */
	rc |= emit_case(out_dir, &id, "trunc_16k", &base, NULL, 0, 16384);

	/* Seeded random bitflip + re-signed structural fuzz (25 cases) */
	for (uint64_t s = 1; s <= 25; s++) {
		char nm[48];
		snprintf(nm, sizeof(nm), "rand_fuzz_%02" PRIu64, s);
		rc |= emit_case(out_dir, &id, nm, &base, mut_random_fuzz, s, 0);
	}

	free(base.buf);
	if (rc) {
		fprintf(stderr, "corrupt_fuzzer: failed emitting cases\n");
		return 1;
	}
	printf("corrupt_fuzzer: generated %d hostile images in %s\n",
	       id - 1, out_dir);
	return 0;
}
