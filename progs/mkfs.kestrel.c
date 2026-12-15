/* SPDX-License-Identifier: 0BSD */
/*
 * mkfs.kestrel — KestrelFS v1.1 volume formatter and offline tree populator.
 *
 * Formats conventional block devices/images and Hybrid Zoned (Topology A/B)
 * volumes, writes SB0/SB1/SB2 mirrors, initializes dual-slot shadow SIT/NIT,
 * writes active/sealed SSA and Checkpoint Pack 0, and optionally populates
 * the image from a host directory tree (-d <dir>) including regular files,
 * per-4KiB CRC32C checksum nodes, inline & SipHash MLHT directories, symlinks,
 * hardlinks, special files, and inline/external xattrs.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include "kestrel.h"

struct mkfs_opts {
	const char *dev_path;
	const char *meta_dev_path;
	const char *root_dir;
	const char *label;
	const char *uuid_str;
	uint64_t    create_bytes;
	uint64_t    max_resize_bytes;
	uint32_t    active_heads;
	uint32_t    segs_per_sec;
	uint32_t    secs_per_zone;
	uint32_t    error_behavior;
	bool        data_csum;
	bool        zoned;
	bool        no_discard;
	bool        force;
	bool        quiet;
	bool        verbose;
	bool        heads_explicit;
};

struct mkfs_curseg {
	uint64_t             segno;
	uint16_t             next_blkoff;
	struct kfs_ssa_entry ssa[KFS_SSA_ENTRIES_PER_SEG];
};

struct hardlink_ent {
	dev_t    src_dev;
	ino_t    src_ino;
	uint64_t kfs_ino;
	uint32_t nlink;
	uint64_t blkaddr;	/* On-disk inode block address for nlink patch */
};

struct mkfs_ctx {
	struct mkfs_opts       opts;
	struct kfs_dev         dev;
	struct kfs_super_block sb;
	uint64_t               csum_seed;
	uint64_t               hash_seed[2];
	uint64_t               cp_ver;
	uint64_t               now_sec;
	bool                   deterministic;

	struct kfs_sit_entry  *sit;
	uint64_t               main_segs;
	uint64_t               next_free_seg;
	uint64_t               sealed_segs;

	struct kfs_nit_entry  *nit;
	uint64_t               nit_cap;
	uint64_t               next_nid;

	struct mkfs_curseg     cursegs[KFS_MAX_CURSEGS];
	uint32_t               active_heads;

	uint64_t               valid_block_count;
	uint64_t               valid_node_count;
	uint64_t               valid_inode_count;

	struct hardlink_ent   *hardlinks;
	size_t                 nr_hardlinks;
	size_t                 cap_hardlinks;
};

static uint64_t div_ceil_u64(uint64_t a, uint64_t b)
{
	return (a + b - 1ULL) / b;
}

static size_t align4(size_t n)
{
	return (n + 3U) & ~(size_t)3U;
}

static size_t align32(size_t n)
{
	return (n + 31U) & ~(size_t)31U;
}

static int parse_size_bytes(const char *s, uint64_t *out)
{
	char *end = NULL;
	unsigned long long val;
	uint64_t mult = 1ULL;

	if (!s || !*s)
		return -EINVAL;
	errno = 0;
	val = strtoull(s, &end, 0);
	if (errno != 0 || end == s)
		return -EINVAL;

	if (*end != '\0') {
		switch (*end) {
		case 'k': case 'K': mult = 1024ULL; break;
		case 'm': case 'M': mult = 1024ULL * 1024ULL; break;
		case 'g': case 'G': mult = 1024ULL * 1024ULL * 1024ULL; break;
		case 't': case 'T': mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL; break;
		default: return -EINVAL;
		}
		if (end[1] != '\0' &&
		    !(end[1] == 'B' || end[1] == 'b' ||
		      ((end[1] == 'i' || end[1] == 'I') &&
		       (end[2] == 'B' || end[2] == 'b' || end[2] == '\0'))))
			return -EINVAL;
	}

	if (val > UINT64_MAX / mult)
		return -ERANGE;
	*out = (uint64_t)val * mult;
	return 0;
}

static void usage(FILE *fp)
{
	fprintf(fp,
		"Usage: mkfs.kestrel [options] <device|image>\n"
		"\n"
		"Options:\n"
		"  -L <label>           Volume label (up to 64 UTF-8 bytes)\n"
		"  -U <uuid>            Explicit RFC 4122 volume UUID\n"
		"  -d <dir>             Populate filesystem from host directory tree\n"
		"  -s <size>            Create/truncate image file to <size> (e.g. 64M, 1G)\n"
		"  -H <2|4|6>           Number of active open log heads (default: 6)\n"
		"  -S <segs>            Segments per section (default: 1)\n"
		"  -Z <secs>            Sections per zone (default: 1)\n"
		"  -e <policy>          Error policy: remount-ro|continue|panic\n"
		"  -O <feat[,...]>      Features: data_csum, ^data_csum, zoned\n"
		"  --meta-dev <dev>     Hybrid ZNS Topology B companion metadata device\n"
		"  --zoned              Enable Hybrid Zoned profile\n"
		"  --max-size <size>    Pre-size SIT/NIT/SSA slack for offline growth\n"
		"  -K                   Skip initial block-device discard\n"
		"  -f                   Force overwrite existing filesystem\n"
		"  -q                   Quiet output\n"
		"  -v                   Verbose output\n"
		"  --version            Show version information\n"
		"  -h, --help           Show this help\n");
}

/* ---- Head selection and segment/block allocator ---- */

static uint32_t select_data_head(const struct mkfs_ctx *ctx, bool hot)
{
	if (ctx->active_heads >= 4)
		return hot ? CURSEG_HOT_DATA : CURSEG_WARM_DATA;
	return CURSEG_HOT_DATA;
}

static uint32_t select_node_head(const struct mkfs_ctx *ctx, bool is_inode)
{
	if (ctx->active_heads >= 4)
		return is_inode ? CURSEG_HOT_NODE : CURSEG_WARM_NODE;
	return CURSEG_HOT_NODE;
}

static int alloc_fresh_segment(struct mkfs_ctx *ctx, uint32_t head_idx,
			       uint64_t *segno_out)
{
	if (ctx->next_free_seg >= ctx->main_segs)
		return -ENOSPC;

	uint64_t seg = ctx->next_free_seg++;
	struct kfs_sit_entry *se = &ctx->sit[seg];

	memset(se, 0, sizeof(*se));
	se->valid_blocks = kfs_cpu_to_le16(0);
	se->seg_type = (uint8_t)head_idx;
	se->state = KFS_SEG_ACTIVE;
	se->mtime = kfs_cpu_to_le64(ctx->now_sec);
	*segno_out = seg;
	return 0;
}

static int seal_curseg(struct mkfs_ctx *ctx, uint32_t head_idx)
{
	struct mkfs_curseg *cs = &ctx->cursegs[head_idx];
	struct kfs_sit_entry *se = &ctx->sit[cs->segno];
	uint64_t ssa_base = kfs_le64_to_cpu(ctx->sb.ssa_blkaddr) +
			    cs->segno * KFS_SSA_BLOCKS_PER_SEG;
	uint64_t new_seg;
	int ret;

	/* Persist the segment's 2 SSA blocks once into Region 4 before sealing. */
	for (uint32_t i = 0; i < KFS_SSA_BLOCKS_PER_SEG; i++) {
		ret = kfs_dev_write_blk(&ctx->dev, true, ssa_base + i,
					cs->ssa + (size_t)i * KFS_SSA_ENTRIES_PER_BLOCK);
		if (ret < 0)
			return ret;
	}

	se->ssa_csum = kfs_cpu_to_le64(kfs_ssa_pair_csum(ctx->csum_seed, cs->ssa));
	se->state = KFS_SEG_SEALED;
	se->seal_cp_ver = kfs_cpu_to_le64(ctx->cp_ver);
	ctx->sealed_segs++;

	ret = alloc_fresh_segment(ctx, head_idx, &new_seg);
	if (ret < 0)
		return ret;

	cs->segno = new_seg;
	cs->next_blkoff = 0;
	memset(cs->ssa, 0, sizeof(cs->ssa));
	return 0;
}

static int alloc_main_block(struct mkfs_ctx *ctx, uint32_t head_idx,
			    uint64_t ssa_nid, uint64_t logical_blk,
			    uint8_t ssa_type, uint64_t *blkaddr_out)
{
	struct mkfs_curseg *cs = &ctx->cursegs[head_idx];
	struct kfs_sit_entry *se;
	uint16_t off;
	uint64_t blkaddr;
	int ret;

	if (cs->next_blkoff >= KFS_BLOCKS_PER_SEG) {
		ret = seal_curseg(ctx, head_idx);
		if (ret < 0)
			return ret;
	}

	off = cs->next_blkoff++;
	se = &ctx->sit[cs->segno];
	kfs_bit_set(se->valid_bitmap, off);
	se->valid_blocks = kfs_cpu_to_le16(
		(uint16_t)(kfs_le16_to_cpu(se->valid_blocks) + 1U));
	se->mtime = kfs_cpu_to_le64(ctx->now_sec);

	cs->ssa[off].nid = kfs_cpu_to_le64(ssa_nid);
	cs->ssa[off].ofs_and_flags =
		kfs_cpu_to_le64(kfs_ssa_pack(logical_blk, ssa_type));

	blkaddr = kfs_seg_to_blkaddr(&ctx->sb, cs->segno) + off;
	ctx->valid_block_count++;
	if (ssa_type == KFS_SSA_TYPE_NODE)
		ctx->valid_node_count++;

	*blkaddr_out = blkaddr;
	return 0;
}

static int ensure_nit_cap(struct mkfs_ctx *ctx, uint64_t nid)
{
	uint64_t max_nid = kfs_le64_to_cpu(ctx->sb.max_nid);

	if (nid >= max_nid)
		return -ENOSPC;
	if (nid < ctx->nit_cap)
		return 0;

	uint64_t new_cap = ctx->nit_cap ? ctx->nit_cap * 2ULL : 4096ULL;
	while (new_cap <= nid)
		new_cap *= 2ULL;
	if (new_cap > max_nid)
		new_cap = max_nid;

	struct kfs_nit_entry *p = realloc(ctx->nit,
					  (size_t)new_cap * sizeof(*p));
	if (!p)
		return -ENOMEM;
	memset(p + ctx->nit_cap, 0,
	       (size_t)(new_cap - ctx->nit_cap) * sizeof(*p));
	ctx->nit = p;
	ctx->nit_cap = new_cap;
	return 0;
}

static int alloc_nid(struct mkfs_ctx *ctx, uint64_t *nid_out, uint16_t *gen_out)
{
	uint64_t nid = ctx->next_nid;
	int ret = ensure_nit_cap(ctx, nid);
	if (ret < 0)
		return ret;

	ctx->next_nid++;
	*nid_out = nid;
	if (gen_out)
		*gen_out = 1U;
	return 0;
}

static int nit_bind(struct mkfs_ctx *ctx, uint64_t nid, uint64_t owner_ino,
		    uint64_t blkaddr, uint32_t gen)
{
	int ret = ensure_nit_cap(ctx, nid);
	if (ret < 0)
		return ret;

	ctx->nit[nid].ino = kfs_cpu_to_le64(owner_ino);
	ctx->nit[nid].blk_addr = kfs_cpu_to_le64(blkaddr);
	ctx->nit[nid].gen = kfs_cpu_to_le32(gen);
	ctx->nit[nid].flags = kfs_cpu_to_le32(0);
	return 0;
}

static void init_meta_hdr(const struct mkfs_ctx *ctx, struct kfs_meta_hdr *hdr,
			  uint16_t blk_type, uint64_t blkaddr,
			  uint64_t owner_nid)
{
	hdr->magic = kfs_cpu_to_le32(KFS_MAGIC_META);
	hdr->blk_type = kfs_cpu_to_le16(blk_type);
	hdr->flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
	hdr->cp_ver = kfs_cpu_to_le64(ctx->cp_ver);
	hdr->blk_addr = kfs_cpu_to_le64(blkaddr);
	hdr->next_blkaddr = kfs_cpu_to_le64(0);
	hdr->owner_nid = kfs_cpu_to_le64(owner_nid);
	hdr->csum = kfs_cpu_to_le64(0);
	hdr->tx_id = kfs_cpu_to_le64(0);
	hdr->tx_seq = kfs_cpu_to_le32(0);
	hdr->tx_total = kfs_cpu_to_le32(0);
}

static int write_node_block(struct mkfs_ctx *ctx, uint64_t nid,
			    uint64_t owner_ino, uint16_t blk_type,
			    uint32_t gen, bool is_inode, void *blk,
			    uint64_t *blkaddr_out)
{
	uint32_t head = select_node_head(ctx, is_inode);
	uint64_t blkaddr;
	int ret;

	ret = alloc_main_block(ctx, head, nid, 0, KFS_SSA_TYPE_NODE, &blkaddr);
	if (ret < 0)
		return ret;

	init_meta_hdr(ctx, (struct kfs_meta_hdr *)blk, blk_type, blkaddr, nid);
	kfs_meta_set_csum(ctx->csum_seed, blk);

	ret = kfs_dev_write_blk(&ctx->dev, false, blkaddr, blk);
	if (ret < 0)
		return ret;

	ret = nit_bind(ctx, nid, owner_ino, blkaddr, gen);
	if (ret < 0)
		return ret;

	if (blkaddr_out)
		*blkaddr_out = blkaddr;
	return 0;
}

/* ---- Extent B+tree builder (0..3 levels, shared by files & MLHT dirs) ---- */

static int attach_extents_to_inode(struct mkfs_ctx *ctx,
				   struct kfs_inode *inode,
				   const struct kfs_extent *exts,
				   size_t nr_exts)
{
	uint32_t front_cap = kfs_inline_front_cap(inode);
	size_t max_inline_ext = front_cap / sizeof(struct kfs_extent);
	size_t max_root_idx = front_cap / sizeof(struct kfs_ext_idx);
	uint64_t owner_ino = kfs_le64_to_cpu(inode->ino);

	if (nr_exts == 0) {
		inode->ext_depth = kfs_cpu_to_le16(0);
		inode->ext_count = kfs_cpu_to_le16(0);
		return 0;
	}

	if (nr_exts <= max_inline_ext) {
		memcpy(inode->payload, exts, nr_exts * sizeof(*exts));
		inode->ext_depth = kfs_cpu_to_le16(0);
		inode->ext_count = kfs_cpu_to_le16((uint16_t)nr_exts);
		return 0;
	}

	/* Level 0: pack extents into KFS_BLK_EXT_NODE leaf blocks. */
	size_t nr_cur = (nr_exts + KFS_EXT_LEAF_MAX - 1U) / KFS_EXT_LEAF_MAX;
	struct kfs_ext_idx *cur_idxs = calloc(nr_cur, sizeof(*cur_idxs));
	uint64_t *nids = calloc(nr_cur, sizeof(*nids));
	if (!cur_idxs || !nids) {
		free(cur_idxs);
		free(nids);
		return -ENOMEM;
	}

	int ret = 0;
	for (size_t i = 0; i < nr_cur; i++) {
		uint16_t gen = 1;
		ret = alloc_nid(ctx, &nids[i], &gen);
		if (ret < 0)
			goto out_free;
	}

	for (size_t i = 0; i < nr_cur; i++) {
		struct kfs_ext_node node;
		size_t start = i * KFS_EXT_LEAF_MAX;
		size_t cnt = nr_exts - start;
		if (cnt > KFS_EXT_LEAF_MAX)
			cnt = KFS_EXT_LEAF_MAX;

		memset(&node, 0, sizeof(node));
		node.nhdr.level = kfs_cpu_to_le16(0);
		node.nhdr.entries = kfs_cpu_to_le16((uint16_t)cnt);
		node.nhdr.max_entries = kfs_cpu_to_le16(KFS_EXT_LEAF_MAX);
		node.nhdr.owner_ino = kfs_cpu_to_le64(owner_ino);
		node.nhdr.prev_nid = kfs_cpu_to_le64(i > 0 ? nids[i - 1] : 0ULL);
		node.nhdr.next_nid = kfs_cpu_to_le64(
			i + 1 < nr_cur ? nids[i + 1] : 0ULL);
		memcpy(node.body.leaf, exts + start, cnt * sizeof(*exts));

		ret = write_node_block(ctx, nids[i], owner_ino,
				       KFS_BLK_EXT_NODE, 1U, false, &node, NULL);
		if (ret < 0)
			goto out_free;

		cur_idxs[i].logical_blk = exts[start].logical_blk;
		cur_idxs[i].child_nid_gen =
			kfs_cpu_to_le64(kfs_nid_gen_pack(nids[i], 1U));
	}
	free(nids);
	nids = NULL;

	uint16_t depth = 1;
	while (nr_cur > max_root_idx) {
		if (depth >= KFS_EXT_MAX_DEPTH) {
			ret = -EFBIG;
			goto out_free;
		}
		size_t nr_next = (nr_cur + KFS_EXT_IDX_MAX - 1U) / KFS_EXT_IDX_MAX;
		struct kfs_ext_idx *next_idxs = calloc(nr_next, sizeof(*next_idxs));
		nids = calloc(nr_next, sizeof(*nids));
		if (!next_idxs || !nids) {
			free(next_idxs);
			ret = -ENOMEM;
			goto out_free;
		}

		for (size_t i = 0; i < nr_next; i++) {
			uint16_t gen = 1;
			ret = alloc_nid(ctx, &nids[i], &gen);
			if (ret < 0) {
				free(next_idxs);
				goto out_free;
			}
		}

		for (size_t i = 0; i < nr_next; i++) {
			struct kfs_ext_node node;
			size_t start = i * KFS_EXT_IDX_MAX;
			size_t cnt = nr_cur - start;
			if (cnt > KFS_EXT_IDX_MAX)
				cnt = KFS_EXT_IDX_MAX;

			memset(&node, 0, sizeof(node));
			node.nhdr.level = kfs_cpu_to_le16(depth);
			node.nhdr.entries = kfs_cpu_to_le16((uint16_t)cnt);
			node.nhdr.max_entries = kfs_cpu_to_le16(KFS_EXT_IDX_MAX);
			node.nhdr.owner_ino = kfs_cpu_to_le64(owner_ino);
			node.nhdr.prev_nid = kfs_cpu_to_le64(
				i > 0 ? nids[i - 1] : 0ULL);
			node.nhdr.next_nid = kfs_cpu_to_le64(
				i + 1 < nr_next ? nids[i + 1] : 0ULL);
			memcpy(node.body.idx, cur_idxs + start,
			       cnt * sizeof(*cur_idxs));

			ret = write_node_block(ctx, nids[i], owner_ino,
					       KFS_BLK_EXT_NODE, 1U, false,
					       &node, NULL);
			if (ret < 0) {
				free(next_idxs);
				goto out_free;
			}

			next_idxs[i].logical_blk = cur_idxs[start].logical_blk;
			next_idxs[i].child_nid_gen =
				kfs_cpu_to_le64(kfs_nid_gen_pack(nids[i], 1U));
		}

		free(cur_idxs);
		free(nids);
		nids = NULL;
		cur_idxs = next_idxs;
		nr_cur = nr_next;
		depth++;
	}

	memcpy(inode->payload, cur_idxs, nr_cur * sizeof(*cur_idxs));
	inode->ext_depth = kfs_cpu_to_le16(depth);
	inode->ext_count = kfs_cpu_to_le16((uint16_t)nr_cur);

out_free:
	free(cur_idxs);
	free(nids);
	return ret;
}

/* ---- Xattr reader & packer (inline tail + optional KFS_BLK_XATTR) ---- */

struct host_xattr {
	uint8_t   name_index;
	char     *name;
	uint8_t   name_len;
	uint8_t  *val;
	uint16_t  val_len;
};

static int map_xattr_prefix(const char *full, uint8_t *idx_out,
			    const char **suffix_out)
{
	if (strncmp(full, "user.", 5) == 0) {
		*idx_out = KFS_XATTR_IDX_USER;
		*suffix_out = full + 5;
		return 0;
	}
	if (strncmp(full, "trusted.", 8) == 0) {
		*idx_out = KFS_XATTR_IDX_TRUSTED;
		*suffix_out = full + 8;
		return 0;
	}
	if (strncmp(full, "security.", 9) == 0) {
		*idx_out = KFS_XATTR_IDX_SECURITY;
		*suffix_out = full + 9;
		return 0;
	}
	if (strcmp(full, "system.posix_acl_access") == 0) {
		*idx_out = KFS_XATTR_IDX_POSIX_ACL_ACCESS;
		*suffix_out = "";
		return 0;
	}
	if (strcmp(full, "system.posix_acl_default") == 0) {
		*idx_out = KFS_XATTR_IDX_POSIX_ACL_DEFAULT;
		*suffix_out = "";
		return 0;
	}
	return -ENOTSUP;
}

static int populate_xattrs(struct mkfs_ctx *ctx, const char *host_path,
			   struct kfs_inode *inode)
{
	ssize_t list_sz = llistxattr(host_path, NULL, 0);
	if (list_sz <= 0)
		return 0;

	char *list = malloc((size_t)list_sz);
	if (!list)
		return -ENOMEM;

	list_sz = llistxattr(host_path, list, (size_t)list_sz);
	if (list_sz <= 0) {
		free(list);
		return 0;
	}

	struct host_xattr *arr = NULL;
	size_t nr = 0, cap = 0;
	int ret = 0;

	for (ssize_t pos = 0; pos < list_sz; ) {
		const char *key = list + pos;
		size_t klen = strlen(key);
		uint8_t idx = 0;
		const char *suffix = NULL;

		pos += (ssize_t)klen + 1;
		if (map_xattr_prefix(key, &idx, &suffix) < 0)
			continue;
		size_t slen = strlen(suffix);
		if (slen > 255U)
			continue;

		ssize_t vsz = lgetxattr(host_path, key, NULL, 0);
		if (vsz < 0 || vsz > 4000)
			continue;

		uint8_t *vbuf = NULL;
		if (vsz > 0) {
			vbuf = malloc((size_t)vsz);
			if (!vbuf) {
				ret = -ENOMEM;
				goto out;
			}
			ssize_t got = lgetxattr(host_path, key, vbuf, (size_t)vsz);
			if (got < 0) {
				free(vbuf);
				continue;
			}
			vsz = got;
		}

		if (nr == cap) {
			size_t ncap = cap ? cap * 2U : 8U;
			struct host_xattr *tmp = realloc(arr, ncap * sizeof(*tmp));
			if (!tmp) {
				free(vbuf);
				ret = -ENOMEM;
				goto out;
			}
			arr = tmp;
			cap = ncap;
		}
		arr[nr].name_index = idx;
		arr[nr].name = strdup(suffix);
		if (!arr[nr].name) {
			free(vbuf);
			ret = -ENOMEM;
			goto out;
		}
		arr[nr].name_len = (uint8_t)slen;
		arr[nr].val = vbuf;
		arr[nr].val_len = (uint16_t)vsz;
		nr++;
	}

	if (nr == 0)
		goto out;

	/* Pack as many xattrs as fit into inline tail (<= KFS_INLINE_XATTR_MAX). */
	uint8_t inline_buf[KFS_INLINE_XATTR_MAX];
	size_t inl_used = 0;
	uint16_t inl_cnt = 0;
	size_t split = 0;
	const size_t inl_body_max = KFS_INLINE_XATTR_MAX - sizeof(struct kfs_xattr_hdr);

	memset(inline_buf, 0, sizeof(inline_buf));
	for (; split < nr; split++) {
		size_t rlen = align4(sizeof(struct kfs_xattr_entry) +
				     arr[split].name_len + arr[split].val_len);
		if (inl_used + rlen > inl_body_max)
			break;
		struct kfs_xattr_entry ent = {
			.name_index = arr[split].name_index,
			.name_len = arr[split].name_len,
			.val_len = kfs_cpu_to_le16(arr[split].val_len),
			.name_hash = kfs_cpu_to_le32(0),
		};
		uint8_t *dst = inline_buf + sizeof(struct kfs_xattr_hdr) + inl_used;
		memcpy(dst, &ent, sizeof(ent));
		if (arr[split].name_len > 0)
			memcpy(dst + sizeof(ent), arr[split].name, arr[split].name_len);
		if (arr[split].val_len > 0)
			memcpy(dst + sizeof(ent) + arr[split].name_len,
			       arr[split].val, arr[split].val_len);
		inl_used += rlen;
		inl_cnt++;
	}

	if (inl_cnt > 0) {
		size_t xlen = align32(sizeof(struct kfs_xattr_hdr) + inl_used);
		if (xlen < KFS_INLINE_XATTR_DEFAULT &&
		    xlen <= KFS_INLINE_XATTR_MAX)
			xlen = KFS_INLINE_XATTR_DEFAULT;
		struct kfs_xattr_hdr xhdr = {
			.magic = kfs_cpu_to_le32(KFS_MAGIC_XATTR),
			.entry_count = kfs_cpu_to_le16(inl_cnt),
			.used_bytes = kfs_cpu_to_le16((uint16_t)inl_used),
			.reserved = kfs_cpu_to_le64(0),
		};
		memcpy(inline_buf, &xhdr, sizeof(xhdr));
		memcpy(inode->payload + (KFS_INODE_PAYLOAD_SIZE - xlen),
		       inline_buf, xlen);
		inode->inline_xattr_len = kfs_cpu_to_le32((uint32_t)xlen);
		inode->flags = kfs_cpu_to_le64(
			kfs_le64_to_cpu(inode->flags) | KFS_INODE_INLINE_XATTR);
	}

	/* Spill any remaining xattrs into an external KFS_BLK_XATTR node. */
	if (split < nr) {
		struct kfs_xattr_block xblk;
		size_t ext_used = 0;
		uint16_t ext_cnt = 0;

		memset(&xblk, 0, sizeof(xblk));
		for (size_t i = split; i < nr; i++) {
			size_t rlen = align4(sizeof(struct kfs_xattr_entry) +
					     arr[i].name_len + arr[i].val_len);
			if (ext_used + rlen > KFS_XATTR_BLOCK_BODY_SIZE)
				break;
			struct kfs_xattr_entry ent = {
				.name_index = arr[i].name_index,
				.name_len = arr[i].name_len,
				.val_len = kfs_cpu_to_le16(arr[i].val_len),
				.name_hash = kfs_cpu_to_le32(0),
			};
			uint8_t *dst = xblk.body + ext_used;
			memcpy(dst, &ent, sizeof(ent));
			if (arr[i].name_len > 0)
				memcpy(dst + sizeof(ent), arr[i].name, arr[i].name_len);
			if (arr[i].val_len > 0)
				memcpy(dst + sizeof(ent) + arr[i].name_len,
				       arr[i].val, arr[i].val_len);
			ext_used += rlen;
			ext_cnt++;
		}

		if (ext_cnt > 0) {
			uint64_t xnid = 0;
			uint16_t xgen = 1;

			xblk.xhdr.magic = kfs_cpu_to_le32(KFS_MAGIC_XATTR);
			xblk.xhdr.entry_count = kfs_cpu_to_le16(ext_cnt);
			xblk.xhdr.used_bytes = kfs_cpu_to_le16((uint16_t)ext_used);

			ret = alloc_nid(ctx, &xnid, &xgen);
			if (ret < 0)
				goto out;
			ret = write_node_block(ctx, xnid,
					       kfs_le64_to_cpu(inode->ino),
					       KFS_BLK_XATTR, xgen, false,
					       &xblk, NULL);
			if (ret < 0)
				goto out;
			inode->xattr_nid_gen =
				kfs_cpu_to_le64(kfs_nid_gen_pack(xnid, xgen));
		}
	}

out:
	for (size_t i = 0; i < nr; i++) {
		free(arr[i].name);
		free(arr[i].val);
	}
	free(arr);
	free(list);
	return ret;
}

/* ---- Inode & file data population ---- */

static void fill_inode_from_stat(struct kfs_inode *inode, uint64_t ino,
				 uint64_t parent_ino, const struct stat *st,
				 uint64_t now_sec)
{
	inode->ino = kfs_cpu_to_le64(ino);
	inode->parent_ino = kfs_cpu_to_le64(parent_ino);
	inode->mode = kfs_cpu_to_le32((uint32_t)st->st_mode);
	inode->uid = kfs_cpu_to_le32((uint32_t)st->st_uid);
	inode->gid = kfs_cpu_to_le32((uint32_t)st->st_gid);
	inode->generation = kfs_cpu_to_le32(1U);
	inode->nlink = kfs_cpu_to_le32(1U);

	inode->atime_sec = kfs_cpu_to_le64((uint64_t)st->st_atim.tv_sec);
	inode->atime_nsec = kfs_cpu_to_le32((uint32_t)st->st_atim.tv_nsec);
	inode->mtime_sec = kfs_cpu_to_le64((uint64_t)st->st_mtim.tv_sec);
	inode->mtime_nsec = kfs_cpu_to_le32((uint32_t)st->st_mtim.tv_nsec);
	inode->ctime_sec = kfs_cpu_to_le64((uint64_t)st->st_ctim.tv_sec);
	inode->ctime_nsec = kfs_cpu_to_le32((uint32_t)st->st_ctim.tv_nsec);
	inode->crtime_sec = kfs_cpu_to_le64(now_sec);
	inode->crtime_nsec = kfs_cpu_to_le32(0);

	if (S_ISCHR(st->st_mode) || S_ISBLK(st->st_mode)) {
		inode->rdev_major = kfs_cpu_to_le32(major(st->st_rdev));
		inode->rdev_minor = kfs_cpu_to_le32(minor(st->st_rdev));
	}
}

static int read_fd_bytes(int fd, uint8_t *dst, size_t len)
{
	while (len > 0) {
		ssize_t n = read(fd, dst, len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			break;
		if ((size_t)n > len)
			return -EIO;
		dst += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int populate_regular_data(struct mkfs_ctx *ctx, const char *host_path,
				 const struct stat *st, struct kfs_inode *inode)
{
	uint64_t fsize = (uint64_t)st->st_size;
	uint32_t front_cap = kfs_inline_front_cap(inode);
	bool use_csum = ctx->opts.data_csum;
	uint64_t ino = kfs_le64_to_cpu(inode->ino);

	inode->size = kfs_cpu_to_le64(fsize);
	if (use_csum)
		inode->flags = kfs_cpu_to_le64(
			kfs_le64_to_cpu(inode->flags) | KFS_INODE_DATA_CSUM);

	if (fsize == 0) {
		inode->blocks = kfs_cpu_to_le64(0);
		return 0;
	}

	int fd = open(host_path, O_RDONLY);
	if (fd < 0)
		return -errno;

	/* Small regular files live inline in front payload (preserving tail xattrs). */
	if (fsize <= front_cap) {
		int err = read_fd_bytes(fd, inode->payload, (size_t)fsize);
		close(fd);
		if (err < 0)
			return err;
		inode->flags = kfs_cpu_to_le64(
			kfs_le64_to_cpu(inode->flags) | KFS_INODE_INLINE_DATA);
		inode->blocks = kfs_cpu_to_le64(0);
		return 0;
	}

	uint64_t nr_blks = div_ceil_u64(fsize, KFS_BLOCK_SIZE);
	uint32_t head = select_data_head(ctx, fsize <= 65536ULL);

	struct kfs_extent *exts = NULL;
	size_t nr_exts = 0, cap_exts = 0;

	struct kfs_csum_block cblk;
	uint64_t cur_cnid = 0;
	uint16_t cur_cgen = 1;
	uint16_t cur_coff = 0;
	bool cblk_dirty = false;
	uint8_t buf[KFS_BLOCK_SIZE];
	int ret = 0;

	memset(&cblk, 0, sizeof(cblk));

	for (uint64_t lblk = 0; lblk < nr_blks; lblk++) {
		size_t want = KFS_BLOCK_SIZE;
		uint64_t rem = fsize - lblk * KFS_BLOCK_SIZE;
		if (rem < want)
			want = (size_t)rem;

		memset(buf, 0, sizeof(buf));
		ret = read_fd_bytes(fd, buf, want);
		if (ret < 0)
			goto out;

		uint64_t pblk = 0;
		ret = alloc_main_block(ctx, head, ino, lblk,
				       KFS_SSA_TYPE_DATA, &pblk);
		if (ret < 0)
			goto out;

		ret = kfs_dev_write_blk(&ctx->dev, false, pblk, buf);
		if (ret < 0)
			goto out;

		uint64_t cng = 0;
		uint16_t this_coff = 0;
		if (use_csum) {
			if (!cblk_dirty) {
				memset(&cblk, 0, sizeof(cblk));
				ret = alloc_nid(ctx, &cur_cnid, &cur_cgen);
				if (ret < 0)
					goto out;
				cur_coff = 0;
				cblk_dirty = true;
			}
			this_coff = cur_coff++;
			cblk.csums[this_coff] =
				kfs_cpu_to_le32(kfs_data_csum(ctx->csum_seed, buf));
			cng = kfs_nid_gen_pack(cur_cnid, cur_cgen);
		}

		/* Merge into the previous extent when physically contiguous & same CSUM node. */
		bool merged = false;
		if (nr_exts > 0) {
			struct kfs_extent *prev = &exts[nr_exts - 1];
			uint32_t plen = kfs_le32_to_cpu(prev->len);
			uint32_t max_len = use_csum ? KFS_CSUM_PER_BLOCK :
						      KFS_EXT_MAX_LEN_NOCSUM;

			if (kfs_le64_to_cpu(prev->logical_blk) + plen == lblk &&
			    kfs_le64_to_cpu(prev->physical_blk) + plen == pblk &&
			    plen < max_len &&
			    (!use_csum ||
			     (kfs_le64_to_cpu(prev->csum_nid_gen) == cng &&
			      kfs_le16_to_cpu(prev->csum_off) + plen == this_coff))) {
				prev->len = kfs_cpu_to_le32(plen + 1U);
				merged = true;
			}
		}

		if (!merged) {
			if (nr_exts == cap_exts) {
				size_t ncap = cap_exts ? cap_exts * 2U : 16U;
				struct kfs_extent *tmp =
					realloc(exts, ncap * sizeof(*tmp));
				if (!tmp) {
					ret = -ENOMEM;
					goto out;
				}
				exts = tmp;
				cap_exts = ncap;
			}
			struct kfs_extent *e = &exts[nr_exts++];
			e->logical_blk = kfs_cpu_to_le64(lblk);
			e->physical_blk = kfs_cpu_to_le64(pblk);
			e->len = kfs_cpu_to_le32(1U);
			e->flags = kfs_cpu_to_le16(use_csum ? KFS_EXT_CSUM_VALID : 0U);
			e->csum_off = kfs_cpu_to_le16(this_coff);
			e->csum_nid_gen = kfs_cpu_to_le64(cng);
		}

		if (use_csum && cur_coff >= KFS_CSUM_PER_BLOCK) {
			ret = write_node_block(ctx, cur_cnid, ino,
					       KFS_BLK_CSUM, cur_cgen,
					       false, &cblk, NULL);
			if (ret < 0)
				goto out;
			cblk_dirty = false;
		}
	}

	if (cblk_dirty) {
		ret = write_node_block(ctx, cur_cnid, ino,
				       KFS_BLK_CSUM, cur_cgen,
				       false, &cblk, NULL);
		if (ret < 0)
			goto out;
	}

	inode->blocks = kfs_cpu_to_le64(nr_blks);
	ret = attach_extents_to_inode(ctx, inode, exts, nr_exts);

out:
	free(exts);
	close(fd);
	return ret;
}

static int populate_symlink_data(struct mkfs_ctx *ctx, const char *host_path,
				 struct kfs_inode *inode)
{
	char target[PATH_MAX + 1];
	ssize_t len = readlink(host_path, target, PATH_MAX);
	if (len < 0)
		return -errno;
	target[len] = '\0';

	uint32_t front_cap = kfs_inline_front_cap(inode);
	inode->size = kfs_cpu_to_le64((uint64_t)len);

	if ((uint32_t)len <= front_cap) {
		if (len > 0)
			memcpy(inode->payload, target, (size_t)len);
		inode->flags = kfs_cpu_to_le64(
			kfs_le64_to_cpu(inode->flags) | KFS_INODE_INLINE_DATA);
		inode->blocks = kfs_cpu_to_le64(0);
		return 0;
	}

	uint64_t nr_blks = div_ceil_u64((uint64_t)len, KFS_BLOCK_SIZE);
	uint32_t head = select_data_head(ctx, true);
	uint64_t ino = kfs_le64_to_cpu(inode->ino);
	struct kfs_extent *exts = calloc((size_t)nr_blks, sizeof(*exts));
	if (!exts)
		return -ENOMEM;

	int ret = 0;
	for (uint64_t i = 0; i < nr_blks; i++) {
		uint8_t blk[KFS_BLOCK_SIZE];
		uint64_t pblk = 0;
		size_t off = (size_t)i * KFS_BLOCK_SIZE;
		size_t chunk = (size_t)len - off;
		if (chunk > KFS_BLOCK_SIZE)
			chunk = KFS_BLOCK_SIZE;

		memset(blk, 0, sizeof(blk));
		memcpy(blk, target + off, chunk);

		ret = alloc_main_block(ctx, head, ino, i,
				       KFS_SSA_TYPE_DATA, &pblk);
		if (ret < 0)
			goto out;
		ret = kfs_dev_write_blk(&ctx->dev, false, pblk, blk);
		if (ret < 0)
			goto out;

		exts[i].logical_blk = kfs_cpu_to_le64(i);
		exts[i].physical_blk = kfs_cpu_to_le64(pblk);
		exts[i].len = kfs_cpu_to_le32(1U);
		exts[i].flags = kfs_cpu_to_le16(0);
		exts[i].csum_off = kfs_cpu_to_le16(0);
		exts[i].csum_nid_gen = kfs_cpu_to_le64(0);
	}

	inode->blocks = kfs_cpu_to_le64(nr_blks);
	ret = attach_extents_to_inode(ctx, inode, exts, (size_t)nr_blks);
out:
	free(exts);
	return ret;
}

/* ---- Directory builder (inline & SipHash MLHT) ---- */

struct dir_child {
	char     name[KFS_NAME_LEN + 1];
	uint16_t name_len;
	uint64_t ino;
	uint8_t  file_type;
};

struct mlht_bucket {
	uint64_t             lblk;
	struct kfs_dir_block blk;
};

static uint16_t compute_max_contig_free(const uint8_t *bm, uint16_t nr_slots)
{
	uint16_t best = 0, cur = 0;
	for (uint16_t s = 0; s < nr_slots; s++) {
		if (!kfs_bit_test(bm, s)) {
			cur++;
			if (cur > best)
				best = cur;
		} else {
			cur = 0;
		}
	}
	return best;
}

static int find_free_run(const uint8_t *bm, uint16_t nr_slots, uint16_t need)
{
	uint16_t run = 0;
	for (uint16_t s = 0; s < nr_slots; s++) {
		if (!kfs_bit_test(bm, s)) {
			run++;
			if (run == need)
				return (int)(s + 1U - need);
		} else {
			run = 0;
		}
	}
	return -1;
}

static void place_dir_entry(uint8_t *bm, struct kfs_dir_slot *slots,
			    uint8_t (*names)[KFS_DIR_SLOT_LEN],
			    uint16_t start_slot, const struct dir_child *ch,
			    uint32_t hash)
{
	uint16_t nslots = kfs_name_slots(ch->name_len);

	for (uint16_t k = 0; k < nslots; k++) {
		kfs_bit_set(bm, start_slot + k);
		memset(&slots[start_slot + k], 0, sizeof(slots[0]));
		memset(names[start_slot + k], 0, KFS_DIR_SLOT_LEN);
	}
	slots[start_slot].ino = kfs_cpu_to_le64(ch->ino);
	slots[start_slot].hash_code = kfs_cpu_to_le32(hash);
	slots[start_slot].name_len = kfs_cpu_to_le16(ch->name_len);
	slots[start_slot].file_type = ch->file_type;
	slots[start_slot].reserved = 0;
	memcpy(names[start_slot], ch->name, ch->name_len);
}

static struct mlht_bucket *find_or_add_bucket(struct mlht_bucket **arr,
					      size_t *nr, size_t *cap,
					      uint64_t lblk, bool create)
{
	for (size_t i = 0; i < *nr; i++) {
		if ((*arr)[i].lblk == lblk)
			return &(*arr)[i];
	}
	if (!create)
		return NULL;
	if (*nr == *cap) {
		size_t ncap = *cap ? (*cap) * 2U : 16U;
		struct mlht_bucket *tmp = realloc(*arr, ncap * sizeof(*tmp));
		if (!tmp)
			return NULL;
		*arr = tmp;
		*cap = ncap;
	}
	struct mlht_bucket *b = &(*arr)[(*nr)++];
	memset(b, 0, sizeof(*b));
	b->lblk = lblk;
	b->blk.valid_slots = kfs_cpu_to_le16(0);
	b->blk.free_slots = kfs_cpu_to_le16(KFS_DIR_SLOTS_PER_BLOCK);
	b->blk.max_contig_free = kfs_cpu_to_le16(KFS_DIR_SLOTS_PER_BLOCK);
	return b;
}

static int cmp_bucket_lblk(const void *a, const void *b)
{
	const struct mlht_bucket *ba = (const struct mlht_bucket *)a;
	const struct mlht_bucket *bb = (const struct mlht_bucket *)b;
	if (ba->lblk < bb->lblk)
		return -1;
	if (ba->lblk > bb->lblk)
		return 1;
	return 0;
}

static int build_directory_payload(struct mkfs_ctx *ctx,
				   struct kfs_inode *dir_inode,
				   const struct dir_child *children,
				   size_t nr_children)
{
	uint32_t front_cap = kfs_inline_front_cap(dir_inode);
	uint32_t dir_seed = kfs_le32_to_cpu(dir_inode->dir_hash_seed);
	uint64_t dir_ino = kfs_le64_to_cpu(dir_inode->ino);

	dir_inode->dir_entries = kfs_cpu_to_le64((uint64_t)nr_children);

	/* Compute total slot demand to see if the directory fits inline. */
	uint32_t max_inl_slots = 0;
	if (front_cap > sizeof(struct kfs_inline_dir_hdr)) {
		max_inl_slots = (front_cap - (uint32_t)sizeof(struct kfs_inline_dir_hdr)) /
				((uint32_t)sizeof(struct kfs_dir_slot) + KFS_DIR_SLOT_LEN);
		if (max_inl_slots > 158U)
			max_inl_slots = 158U;
	}

	size_t total_slots = 0;
	for (size_t i = 0; i < nr_children; i++)
		total_slots += kfs_name_slots(children[i].name_len);

	if (total_slots <= max_inl_slots && max_inl_slots > 0) {
		struct kfs_inline_dir_hdr *ihdr =
			(struct kfs_inline_dir_hdr *)dir_inode->payload;
		struct kfs_dir_slot *slots =
			(struct kfs_dir_slot *)(dir_inode->payload + sizeof(*ihdr));
		uint8_t (*names)[KFS_DIR_SLOT_LEN] =
			(uint8_t (*)[KFS_DIR_SLOT_LEN])
			(dir_inode->payload + sizeof(*ihdr) +
			 (size_t)max_inl_slots * sizeof(struct kfs_dir_slot));

		memset(dir_inode->payload, 0, front_cap);
		ihdr->nr_slots = kfs_cpu_to_le16((uint16_t)max_inl_slots);

		uint16_t cursor = 0;
		for (size_t i = 0; i < nr_children; i++) {
			uint32_t h = kfs_dir_hash(ctx->hash_seed, dir_seed,
						  children[i].name,
						  children[i].name_len);
			place_dir_entry(ihdr->valid_bitmap, slots, names,
					cursor, &children[i], h);
			cursor = (uint16_t)(cursor + kfs_name_slots(children[i].name_len));
		}

		ihdr->valid_slots = kfs_cpu_to_le16(cursor);
		ihdr->free_slots = kfs_cpu_to_le16((uint16_t)(max_inl_slots - cursor));

		dir_inode->flags = kfs_cpu_to_le64(
			kfs_le64_to_cpu(dir_inode->flags) | KFS_INODE_INLINE_DENTRY);
		dir_inode->dir_depth = kfs_cpu_to_le32(0);
		dir_inode->blocks = kfs_cpu_to_le64(0);
		dir_inode->size = kfs_cpu_to_le64(front_cap);
		return 0;
	}

	/* Promote to SipHash Multi-Level Hash Table (MLHT) directory blocks. */
	struct mlht_bucket *buckets = NULL;
	size_t nr_buckets = 0, cap_buckets = 0;
	uint32_t dir_depth = 1;
	int ret = 0;

	for (size_t i = 0; i < nr_children; i++) {
		uint32_t h = kfs_dir_hash(ctx->hash_seed, dir_seed,
					  children[i].name,
					  children[i].name_len);
		uint16_t need = kfs_name_slots(children[i].name_len);
		bool placed = false;

		for (uint32_t d = 0; d < dir_depth && !placed; d++) {
			uint32_t max_probe = (d == 0) ? 1U : 2U;
			for (uint32_t probe = 0; probe < max_probe; probe++) {
				uint64_t lblk = kfs_dir_level_blk(d, h, probe);
				struct mlht_bucket *b =
					find_or_add_bucket(&buckets, &nr_buckets,
							   &cap_buckets, lblk, true);
				if (!b) {
					ret = -ENOMEM;
					goto out;
				}
				int pos = find_free_run(b->blk.valid_bitmap,
							KFS_DIR_SLOTS_PER_BLOCK,
							need);
				if (pos >= 0) {
					place_dir_entry(b->blk.valid_bitmap,
							b->blk.slots,
							b->blk.names,
							(uint16_t)pos,
							&children[i], h);
					uint16_t vs = (uint16_t)(
						kfs_le16_to_cpu(b->blk.valid_slots) + need);
					b->blk.valid_slots = kfs_cpu_to_le16(vs);
					b->blk.free_slots = kfs_cpu_to_le16(
						(uint16_t)(KFS_DIR_SLOTS_PER_BLOCK - vs));
					b->blk.max_contig_free = kfs_cpu_to_le16(
						compute_max_contig_free(
							b->blk.valid_bitmap,
							KFS_DIR_SLOTS_PER_BLOCK));
					placed = true;
					break;
				}
			}
		}

		if (!placed) {
			if (dir_depth >= KFS_DIR_MAX_DEPTH) {
				ret = -ENOSPC;
				goto out;
			}
			uint32_t nd = dir_depth++;
			uint64_t lblk = kfs_dir_level_blk(nd, h, 0);
			struct mlht_bucket *b =
				find_or_add_bucket(&buckets, &nr_buckets,
						   &cap_buckets, lblk, true);
			if (!b) {
				ret = -ENOMEM;
				goto out;
			}
			place_dir_entry(b->blk.valid_bitmap, b->blk.slots,
					b->blk.names, 0, &children[i], h);
			b->blk.valid_slots = kfs_cpu_to_le16(need);
			b->blk.free_slots = kfs_cpu_to_le16(
				(uint16_t)(KFS_DIR_SLOTS_PER_BLOCK - need));
			b->blk.max_contig_free = kfs_cpu_to_le16(
				compute_max_contig_free(b->blk.valid_bitmap,
							KFS_DIR_SLOTS_PER_BLOCK));
		}
	}

	qsort(buckets, nr_buckets, sizeof(*buckets), cmp_bucket_lblk);

	struct kfs_extent *exts = calloc(nr_buckets ? nr_buckets : 1U,
					 sizeof(*exts));
	if (!exts) {
		ret = -ENOMEM;
		goto out;
	}

	uint32_t head = select_data_head(ctx, true);
	size_t nr_exts = 0;
	uint64_t max_lblk = 0;

	for (size_t i = 0; i < nr_buckets; i++) {
		uint64_t pblk = 0;

		ret = alloc_main_block(ctx, head, dir_ino, buckets[i].lblk,
				       KFS_SSA_TYPE_DIR, &pblk);
		if (ret < 0) {
			free(exts);
			goto out;
		}
		init_meta_hdr(ctx, &buckets[i].blk.hdr, KFS_BLK_DIR,
			      pblk, dir_ino);
		kfs_meta_set_csum(ctx->csum_seed, &buckets[i].blk);

		ret = kfs_dev_write_blk(&ctx->dev, false, pblk, &buckets[i].blk);
		if (ret < 0) {
			free(exts);
			goto out;
		}

		if (buckets[i].lblk > max_lblk)
			max_lblk = buckets[i].lblk;

		/* Merge contiguous logical+physical dir blocks into one extent. */
		if (nr_exts > 0) {
			struct kfs_extent *prev = &exts[nr_exts - 1];
			uint32_t plen = kfs_le32_to_cpu(prev->len);
			if (kfs_le64_to_cpu(prev->logical_blk) + plen == buckets[i].lblk &&
			    kfs_le64_to_cpu(prev->physical_blk) + plen == pblk) {
				prev->len = kfs_cpu_to_le32(plen + 1U);
				continue;
			}
		}

		struct kfs_extent *e = &exts[nr_exts++];
		e->logical_blk = kfs_cpu_to_le64(buckets[i].lblk);
		e->physical_blk = kfs_cpu_to_le64(pblk);
		e->len = kfs_cpu_to_le32(1U);
		e->flags = kfs_cpu_to_le16(0);
		e->csum_off = kfs_cpu_to_le16(0);
		e->csum_nid_gen = kfs_cpu_to_le64(0);
	}

	dir_inode->dir_depth = kfs_cpu_to_le32(dir_depth);
	dir_inode->blocks = kfs_cpu_to_le64((uint64_t)nr_buckets);
	dir_inode->size = kfs_cpu_to_le64((max_lblk + 1ULL) * KFS_BLOCK_SIZE);
	ret = attach_extents_to_inode(ctx, dir_inode, exts, nr_exts);
	free(exts);

out:
	free(buckets);
	return ret;
}

static uint8_t mode_to_kfs_ftype(mode_t m)
{
	switch (m & S_IFMT) {
	case S_IFREG:  return KFS_FT_REG_FILE;
	case S_IFDIR:  return KFS_FT_DIR;
	case S_IFCHR:  return KFS_FT_CHRDEV;
	case S_IFBLK:  return KFS_FT_BLKDEV;
	case S_IFIFO:  return KFS_FT_FIFO;
	case S_IFSOCK: return KFS_FT_SOCK;
	case S_IFLNK:  return KFS_FT_SYMLINK;
	default:       return KFS_FT_UNKNOWN;
	}
}

static struct hardlink_ent *find_hardlink(struct mkfs_ctx *ctx,
					  dev_t dev, ino_t ino)
{
	for (size_t i = 0; i < ctx->nr_hardlinks; i++) {
		if (ctx->hardlinks[i].src_dev == dev &&
		    ctx->hardlinks[i].src_ino == ino)
			return &ctx->hardlinks[i];
	}
	return NULL;
}

static int record_hardlink(struct mkfs_ctx *ctx, dev_t dev, ino_t ino,
			   uint64_t kfs_ino, uint64_t blkaddr)
{
	if (ctx->nr_hardlinks == ctx->cap_hardlinks) {
		size_t ncap = ctx->cap_hardlinks ? ctx->cap_hardlinks * 2U : 32U;
		struct hardlink_ent *tmp = realloc(ctx->hardlinks,
						   ncap * sizeof(*tmp));
		if (!tmp)
			return -ENOMEM;
		ctx->hardlinks = tmp;
		ctx->cap_hardlinks = ncap;
	}
	ctx->hardlinks[ctx->nr_hardlinks++] = (struct hardlink_ent){
		.src_dev = dev,
		.src_ino = ino,
		.kfs_ino = kfs_ino,
		.nlink = 1U,
		.blkaddr = blkaddr,
	};
	return 0;
}

static uint32_t next_dir_seed(const struct mkfs_ctx *ctx, uint64_t ino)
{
	if (ctx->deterministic)
		return (uint32_t)kfs_xxh64(&ino, sizeof(ino), ctx->hash_seed[0]);
	uint32_t v = 0;
	if (kfs_random_bytes(&v, sizeof(v)) < 0)
		v = (uint32_t)(ino * 2654435761ULL);
	return v;
}

static int cmp_child_name(const void *a, const void *b)
{
	const struct dir_child *ca = (const struct dir_child *)a;
	const struct dir_child *cb = (const struct dir_child *)b;
	return strcmp(ca->name, cb->name);
}

static int populate_dir_recursive(struct mkfs_ctx *ctx, const char *host_dir,
				  uint64_t dir_ino, uint64_t parent_ino)
{
	struct stat dir_st;
	struct kfs_inode dir_inode;
	DIR *dp = NULL;
	struct dir_child *children = NULL;
	size_t nr_children = 0, cap_children = 0;
	uint32_t subdir_count = 0;
	int ret = 0;

	if (lstat(host_dir, &dir_st) < 0)
		return -errno;

	memset(&dir_inode, 0, sizeof(dir_inode));
	fill_inode_from_stat(&dir_inode, dir_ino, parent_ino, &dir_st, ctx->now_sec);
	dir_inode.dir_hash_seed = kfs_cpu_to_le32(next_dir_seed(ctx, dir_ino));

	ret = populate_xattrs(ctx, host_dir, &dir_inode);
	if (ret < 0)
		return ret;

	dp = opendir(host_dir);
	if (!dp)
		return -errno;

	struct dirent *de;
	while ((de = readdir(dp)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;

		size_t nlen = strlen(de->d_name);
		if (nlen == 0 || nlen > KFS_NAME_LEN) {
			ret = -ENAMETOOLONG;
			goto out;
		}

		char child_path[PATH_MAX];
		int plen = snprintf(child_path, sizeof(child_path), "%s/%s",
				    host_dir, de->d_name);
		if (plen < 0 || (size_t)plen >= sizeof(child_path)) {
			ret = -ENAMETOOLONG;
			goto out;
		}

		struct stat cst;
		if (lstat(child_path, &cst) < 0) {
			ret = -errno;
			goto out;
		}

		uint8_t ftype = mode_to_kfs_ftype(cst.st_mode);
		uint64_t child_ino = 0;

		if (S_ISDIR(cst.st_mode)) {
			uint16_t gen = 1;
			ret = alloc_nid(ctx, &child_ino, &gen);
			if (ret < 0)
				goto out;
			ret = populate_dir_recursive(ctx, child_path,
						     child_ino, dir_ino);
			if (ret < 0)
				goto out;
			subdir_count++;
		} else {
			/* Deduplicate hardlinks for non-directory inodes. */
			struct hardlink_ent *hl = NULL;
			if (cst.st_nlink > 1)
				hl = find_hardlink(ctx, cst.st_dev, cst.st_ino);

			if (hl) {
				child_ino = hl->kfs_ino;
				hl->nlink++;
			} else {
				struct kfs_inode cinode;
				uint16_t gen = 1;
				uint64_t ino_blk = 0;

				ret = alloc_nid(ctx, &child_ino, &gen);
				if (ret < 0)
					goto out;

				memset(&cinode, 0, sizeof(cinode));
				fill_inode_from_stat(&cinode, child_ino,
						     dir_ino, &cst, ctx->now_sec);

				ret = populate_xattrs(ctx, child_path, &cinode);
				if (ret < 0)
					goto out;

				if (S_ISREG(cst.st_mode))
					ret = populate_regular_data(ctx, child_path,
								    &cst, &cinode);
				else if (S_ISLNK(cst.st_mode))
					ret = populate_symlink_data(ctx, child_path,
								    &cinode);
				if (ret < 0)
					goto out;

				ret = write_node_block(ctx, child_ino, child_ino,
						       KFS_BLK_INODE, gen, true,
						       &cinode, &ino_blk);
				if (ret < 0)
					goto out;
				ctx->valid_inode_count++;

				if (cst.st_nlink > 1) {
					ret = record_hardlink(ctx, cst.st_dev,
							      cst.st_ino,
							      child_ino, ino_blk);
					if (ret < 0)
						goto out;
				}
			}
		}

		if (nr_children == cap_children) {
			size_t ncap = cap_children ? cap_children * 2U : 32U;
			struct dir_child *tmp =
				realloc(children, ncap * sizeof(*tmp));
			if (!tmp) {
				ret = -ENOMEM;
				goto out;
			}
			children = tmp;
			cap_children = ncap;
		}
		memcpy(children[nr_children].name, de->d_name, nlen + 1U);
		children[nr_children].name_len = (uint16_t)nlen;
		children[nr_children].ino = child_ino;
		children[nr_children].file_type = ftype;
		nr_children++;
	}

	/* Sort entries for deterministic reproducible golden images. */
	if (nr_children > 1)
		qsort(children, nr_children, sizeof(*children), cmp_child_name);

	dir_inode.nlink = kfs_cpu_to_le32(2U + subdir_count);
	ret = build_directory_payload(ctx, &dir_inode, children, nr_children);
	if (ret < 0)
		goto out;

	ret = write_node_block(ctx, dir_ino, dir_ino, KFS_BLK_INODE,
			       1U, true, &dir_inode, NULL);
	if (ret < 0)
		goto out;
	ctx->valid_inode_count++;

out:
	if (dp)
		closedir(dp);
	free(children);
	return ret;
}

static int patch_hardlink_nlinks(struct mkfs_ctx *ctx)
{
	for (size_t i = 0; i < ctx->nr_hardlinks; i++) {
		if (ctx->hardlinks[i].nlink <= 1)
			continue;

		struct kfs_inode inode;
		uint64_t blk = ctx->hardlinks[i].blkaddr;
		int ret = kfs_dev_read_blk(&ctx->dev, false, blk, &inode);
		if (ret < 0)
			return ret;

		inode.nlink = kfs_cpu_to_le32(ctx->hardlinks[i].nlink);
		kfs_meta_set_csum(ctx->csum_seed, &inode);

		ret = kfs_dev_write_blk(&ctx->dev, false, blk, &inode);
		if (ret < 0)
			return ret;
	}
	return 0;
}

static int create_empty_root(struct mkfs_ctx *ctx)
{
	struct kfs_inode root;

	memset(&root, 0, sizeof(root));
	root.ino = kfs_cpu_to_le64(KFS_ROOT_INO);
	root.parent_ino = kfs_cpu_to_le64(KFS_ROOT_INO);
	root.mode = kfs_cpu_to_le32(S_IFDIR | 0755U);
	root.uid = kfs_cpu_to_le32((uint32_t)geteuid());
	root.gid = kfs_cpu_to_le32((uint32_t)getegid());
	root.nlink = kfs_cpu_to_le32(2U);
	root.generation = kfs_cpu_to_le32(1U);
	root.atime_sec = kfs_cpu_to_le64(ctx->now_sec);
	root.mtime_sec = kfs_cpu_to_le64(ctx->now_sec);
	root.ctime_sec = kfs_cpu_to_le64(ctx->now_sec);
	root.crtime_sec = kfs_cpu_to_le64(ctx->now_sec);
	root.dir_hash_seed = kfs_cpu_to_le32(next_dir_seed(ctx, KFS_ROOT_INO));

	int ret = build_directory_payload(ctx, &root, NULL, 0);
	if (ret < 0)
		return ret;

	ret = write_node_block(ctx, KFS_ROOT_INO, KFS_ROOT_INO,
			       KFS_BLK_INODE, 1U, true, &root, NULL);
	if (ret < 0)
		return ret;

	ctx->valid_inode_count++;
	return 0;
}

/* ---- Geometry calculation & final metadata flush (SIT, NIT, CP, SB) ---- */

static int compute_geometry(struct mkfs_ctx *ctx)
{
	struct kfs_super_block *sb = &ctx->sb;
	uint64_t data_blks = ctx->dev.data_bytes / KFS_BLOCK_SIZE;
	uint64_t meta_blks = ctx->dev.meta_bytes / KFS_BLOCK_SIZE;
	bool has_compdev = (ctx->dev.meta_fd >= 0);
	bool is_zoned = ctx->opts.zoned || ctx->dev.is_zoned || has_compdev;
	uint32_t segs_per_sec = ctx->opts.segs_per_sec;
	uint32_t secs_per_zone = ctx->opts.secs_per_zone;
	uint32_t heads = ctx->opts.active_heads;

	if (ctx->dev.is_zoned && ctx->dev.zone_size_bytes >= KFS_SEG_SIZE &&
	    segs_per_sec == 1) {
		segs_per_sec = (uint32_t)(ctx->dev.zone_size_bytes / KFS_SEG_SIZE);
	}
	if (segs_per_sec == 0)
		segs_per_sec = 1;
	if (secs_per_zone == 0)
		secs_per_zone = 1;

	/* Conventional volumes reserve the final 4 KiB block strictly for SB2. */
	uint64_t usable_blks = is_zoned ? data_blks :
			       (data_blks > 0 ? data_blks - 1ULL : 0ULL);
	uint64_t usable_segs = usable_blks / KFS_BLOCKS_PER_SEG;

	uint64_t target_bytes = ctx->dev.data_bytes;
	if (ctx->opts.max_resize_bytes > target_bytes)
		target_bytes = ctx->opts.max_resize_bytes;
	uint64_t target_segs = target_bytes / KFS_SEG_SIZE;

	/* Iterative sizing for SIT, NIT, SSA, CP metadata areas. */
	uint32_t seg_cp = KFS_MIN_CP_SEGS;
	uint32_t seg_sit = 2U;
	uint32_t seg_nit = 2U;
	uint32_t seg_ssa = 1U;
	uint64_t main_segs = 0;

	uint64_t est_main = target_segs > 10ULL ? target_segs - 10ULL : 0ULL;
	for (int iter = 0; iter < 4; iter++) {
		uint64_t sit_blks = div_ceil_u64(est_main ? est_main : 1ULL,
						 KFS_SIT_ENTRIES_PER_BLOCK);
		uint32_t sit_segs_slot = (uint32_t)div_ceil_u64(sit_blks,
								KFS_BLOCKS_PER_SEG);
		if (sit_segs_slot < 1U)
			sit_segs_slot = 1U;
		seg_sit = sit_segs_slot * 2U;

		/* Size NIT for ~1 NID per 8 blocks of main area (min 1 seg/slot = 86k NIDs). */
		uint64_t want_nids = (est_main * KFS_BLOCKS_PER_SEG) / 8ULL;
		uint64_t nit_blks = div_ceil_u64(want_nids ? want_nids : 1ULL,
						 KFS_NIT_ENTRIES_PER_BLOCK);
		uint32_t nit_segs_slot = (uint32_t)div_ceil_u64(nit_blks,
								KFS_BLOCKS_PER_SEG);
		if (nit_segs_slot < 1U)
			nit_segs_slot = 1U;
		seg_nit = nit_segs_slot * 2U;

		uint64_t ssa_blks = (est_main ? est_main : 1ULL) * KFS_SSA_BLOCKS_PER_SEG;
		seg_ssa = (uint32_t)div_ceil_u64(ssa_blks, KFS_BLOCKS_PER_SEG);
		if (seg_ssa < 1U)
			seg_ssa = 1U;

		/* Ensure CP half-pack can hold HDR + SSA + overflow bitmaps + FTR. */
		uint64_t sit_bm_bytes = div_ceil_u64((uint64_t)sit_segs_slot * KFS_BLOCKS_PER_SEG, 8ULL);
		uint64_t nit_bm_bytes = div_ceil_u64((uint64_t)nit_segs_slot * KFS_BLOCKS_PER_SEG, 8ULL);
		uint64_t bm_blks = 0;
		if (sit_bm_bytes + nit_bm_bytes > KFS_CP_INLINE_BITMAP_BYTES) {
			bm_blks = div_ceil_u64(sit_bm_bytes, KFS_CP_BITMAP_DATA_BYTES) +
				  div_ceil_u64(nit_bm_bytes, KFS_CP_BITMAP_DATA_BYTES);
		}
		uint64_t pack_need_blks = 2ULL + (uint64_t)heads * 2ULL + bm_blks + 16ULL;
		uint32_t cp_half_segs = (uint32_t)div_ceil_u64(pack_need_blks, KFS_BLOCKS_PER_SEG);
		if (cp_half_segs < KFS_MIN_CP_SEGS / 2U)
			cp_half_segs = KFS_MIN_CP_SEGS / 2U;
		seg_cp = cp_half_segs * 2U;

		if (!has_compdev) {
			uint64_t meta_segs = 1ULL + seg_cp + seg_sit + seg_nit + seg_ssa;
			if (meta_segs < target_segs)
				est_main = target_segs - meta_segs;
		}
	}

	uint64_t meta_segs = 1ULL + seg_cp + seg_sit + seg_nit + seg_ssa;
	uint64_t cp_blkaddr = KFS_BLOCKS_PER_SEG;
	uint64_t sit_blkaddr = cp_blkaddr + (uint64_t)seg_cp * KFS_BLOCKS_PER_SEG;
	uint64_t nit_blkaddr = sit_blkaddr + (uint64_t)seg_sit * KFS_BLOCKS_PER_SEG;
	uint64_t ssa_blkaddr = nit_blkaddr + (uint64_t)seg_nit * KFS_BLOCKS_PER_SEG;
	uint64_t main_blkaddr;

	if (has_compdev) {
		uint64_t meta_avail_segs = meta_blks / KFS_BLOCKS_PER_SEG;
		if (meta_avail_segs < meta_segs) {
			fprintf(stderr,
				"mkfs.kestrel: companion meta device too small "
				"(need %llu MiB, have %llu MiB)\n",
				(unsigned long long)(meta_segs * 2ULL),
				(unsigned long long)(meta_avail_segs * 2ULL));
			return -ENOSPC;
		}
		/*
		 * Skip the first section on the data device so block 0
		 * (KFS_NULL_BLKADDR) is never a valid Main Area address.
		 */
		uint64_t skip_segs = segs_per_sec;
		if (usable_segs <= skip_segs) {
			fprintf(stderr, "mkfs.kestrel: data device too small\n");
			return -ENOSPC;
		}
		main_blkaddr = skip_segs * KFS_BLOCKS_PER_SEG;
		main_segs = ((usable_segs - skip_segs) / segs_per_sec) * segs_per_sec;
	} else {
		uint64_t main_start_seg = meta_segs;
		if (ctx->dev.is_zoned && ctx->dev.nr_conv_zones == 0) {
			fprintf(stderr,
				"mkfs.kestrel: pure sequential zoned device requires "
				"--meta-dev for Hybrid ZNS Topology B\n");
			return -EINVAL;
		}
		if (ctx->dev.is_zoned && ctx->dev.nr_conv_zones > 0) {
			uint64_t conv_segs = (uint64_t)ctx->dev.nr_conv_zones * segs_per_sec;
			if (conv_segs < meta_segs) {
				fprintf(stderr,
					"mkfs.kestrel: conventional zones too small for metadata "
					"(need %" PRIu64 " segs, have %" PRIu64 ")\n",
					meta_segs, conv_segs);
				return -ENOSPC;
			}
			main_start_seg = conv_segs;
		} else if (segs_per_sec > 1) {
			main_start_seg = div_ceil_u64(meta_segs, segs_per_sec) * segs_per_sec;
		}

		if (usable_segs <= main_start_seg) {
			fprintf(stderr, "mkfs.kestrel: device too small (need >= %llu MiB)\n",
				(unsigned long long)((main_start_seg + heads + 2ULL) * 2ULL + 2ULL));
			return -ENOSPC;
		}
		main_blkaddr = main_start_seg * KFS_BLOCKS_PER_SEG;
		main_segs = ((usable_segs - main_start_seg) / segs_per_sec) * segs_per_sec;
	}

	if (main_segs < (uint64_t)heads + 2ULL) {
		if (!ctx->opts.heads_explicit && main_segs >= 4ULL) {
			heads = (main_segs >= 6ULL) ? 4U : 2U;
		} else {
			fprintf(stderr,
				"mkfs.kestrel: Main Area too small (%" PRIu64 " segments, "
				"need at least %u for %u active heads)\n",
				main_segs, heads + 2U, heads);
			return -ENOSPC;
		}
	}

	/* Compute over-provisioning reserve per spec §4.4, clamped on tiny images. */
	uint64_t gc_scratch = div_ceil_u64(main_segs * 3ULL, 100ULL);
	if (gc_scratch < 4ULL)
		gc_scratch = 4ULL;
	uint64_t op_segs = 2ULL * heads + gc_scratch + 1ULL;
	if (op_segs >= main_segs - heads) {
		op_segs = main_segs / 4ULL;
		if (op_segs < 2ULL)
			op_segs = 2ULL;
		if (op_segs >= main_segs - heads)
			op_segs = (main_segs > heads) ? (main_segs - heads - 1ULL) : 0ULL;
	}

	uint64_t nit_blks_per_slot = (uint64_t)(seg_nit / 2U) * KFS_BLOCKS_PER_SEG;
	uint64_t max_nid = nit_blks_per_slot * KFS_NIT_ENTRIES_PER_BLOCK;

	memset(sb, 0, sizeof(*sb));
	sb->magic = kfs_cpu_to_le32(KFS_MAGIC_SB);
	sb->major_ver = kfs_cpu_to_le16(KFS_FORMAT_MAJOR_VER);
	sb->minor_ver = kfs_cpu_to_le16(KFS_FORMAT_MINOR_VER);
	sb->log_blocksize = kfs_cpu_to_le32(KFS_BLOCK_SHIFT);
	sb->log_blocks_per_seg = kfs_cpu_to_le32(KFS_BLOCKS_PER_SEG_SHIFT);
	sb->segs_per_sec = kfs_cpu_to_le32(segs_per_sec);
	sb->secs_per_zone = kfs_cpu_to_le32(secs_per_zone);

	sb->total_blocks = kfs_cpu_to_le64(data_blks);
	sb->total_segments = kfs_cpu_to_le64(has_compdev ? main_segs : (meta_segs + main_segs));
	sb->cp_blkaddr = kfs_cpu_to_le64(cp_blkaddr);
	sb->sit_blkaddr = kfs_cpu_to_le64(sit_blkaddr);
	sb->nit_blkaddr = kfs_cpu_to_le64(nit_blkaddr);
	sb->ssa_blkaddr = kfs_cpu_to_le64(ssa_blkaddr);
	sb->main_blkaddr = kfs_cpu_to_le64(main_blkaddr);

	sb->segment_count_cp = kfs_cpu_to_le32(seg_cp);
	sb->segment_count_sit = kfs_cpu_to_le32(seg_sit);
	sb->segment_count_nit = kfs_cpu_to_le32(seg_nit);
	sb->segment_count_ssa = kfs_cpu_to_le32(seg_ssa);
	sb->segment_count_main = kfs_cpu_to_le64(main_segs);

	sb->root_ino = kfs_cpu_to_le64(KFS_ROOT_INO);
	sb->meta_ino = kfs_cpu_to_le64(KFS_META_INO);
	sb->max_nid = kfs_cpu_to_le64(max_nid);

	uint64_t ro_compat = ctx->opts.data_csum ? KFS_FEAT_RO_CSUM_DATA : 0ULL;
	uint64_t incompat = 0ULL;
	if (is_zoned)
		incompat |= KFS_FEAT_INCOMPAT_ZONED;
	if (has_compdev)
		incompat |= KFS_FEAT_INCOMPAT_COMPDEV;

	sb->feature_compat = kfs_cpu_to_le64(0);
	sb->feature_incompat = kfs_cpu_to_le64(incompat);
	sb->feature_ro_compat = kfs_cpu_to_le64(ro_compat);

	if (ctx->opts.uuid_str) {
		if (kfs_uuid_parse(ctx->opts.uuid_str, sb->uuid) < 0) {
			fprintf(stderr, "mkfs.kestrel: invalid UUID '%s'\n",
				ctx->opts.uuid_str);
			return -EINVAL;
		}
	} else if (ctx->deterministic) {
		uint64_t h0 = kfs_xxh64(&ctx->now_sec, sizeof(ctx->now_sec), 0x4B465331ULL);
		uint64_t h1 = kfs_xxh64(&data_blks, sizeof(data_blks), h0);
		memcpy(sb->uuid, &h0, 8);
		memcpy(sb->uuid + 8, &h1, 8);
		sb->uuid[6] = (uint8_t)((sb->uuid[6] & 0x0FU) | 0x40U);
		sb->uuid[8] = (uint8_t)((sb->uuid[8] & 0x3FU) | 0x80U);
	} else {
		int ret = kfs_uuid_generate(sb->uuid);
		if (ret < 0)
			return ret;
	}

	if (ctx->opts.label) {
		size_t llen = strlen(ctx->opts.label);
		if (llen > sizeof(sb->label))
			llen = sizeof(sb->label);
		memcpy(sb->label, ctx->opts.label, llen);
	}

	if (ctx->deterministic) {
		ctx->hash_seed[0] = kfs_xxh64(sb->uuid, 16, 1);
		ctx->hash_seed[1] = kfs_xxh64(sb->uuid, 16, 2);
	} else {
		int ret = kfs_random_bytes(ctx->hash_seed, sizeof(ctx->hash_seed));
		if (ret < 0)
			return ret;
	}
	sb->hash_seed[0] = kfs_cpu_to_le64(ctx->hash_seed[0]);
	sb->hash_seed[1] = kfs_cpu_to_le64(ctx->hash_seed[1]);

	ctx->csum_seed = kfs_derive_csum_seed(sb->uuid);
	sb->csum_seed = kfs_cpu_to_le64(ctx->csum_seed);
	sb->mkfs_time = kfs_cpu_to_le64(ctx->now_sec);

	sb->csum_type = kfs_cpu_to_le32(KFS_CSUM_XXH64_CRC32C);
	sb->active_heads = kfs_cpu_to_le32(heads);
	sb->gc_min_free_pct = kfs_cpu_to_le32(5U);
	sb->ipu_threshold_pct = kfs_cpu_to_le32(15U);
	sb->error_behavior = kfs_cpu_to_le32(ctx->opts.error_behavior);
	sb->reserved_segs_op = kfs_cpu_to_le32((uint32_t)op_segs);

	if (has_compdev) {
		uint8_t comp_uuid[16];
		if (ctx->deterministic) {
			uint64_t c0 = kfs_xxh64(sb->uuid, 16, 0x434F4D50ULL);
			uint64_t c1 = kfs_xxh64(&c0, sizeof(c0), ctx->csum_seed);
			memcpy(comp_uuid, &c0, 8);
			memcpy(comp_uuid + 8, &c1, 8);
			comp_uuid[6] = (uint8_t)((comp_uuid[6] & 0x0FU) | 0x40U);
			comp_uuid[8] = (uint8_t)((comp_uuid[8] & 0x3FU) | 0x80U);
		} else if (kfs_uuid_generate(comp_uuid) < 0) {
			return -EIO;
		}
		memcpy(sb->companion_meta_uuid, comp_uuid, 16);
	}

	sb->csum = kfs_cpu_to_le64(kfs_sb_csum(sb));

	ctx->active_heads = heads;
	ctx->main_segs = main_segs;
	return 0;
}

static int flush_sit_and_nit(struct mkfs_ctx *ctx)
{
	uint32_t sit_blks = kfs_sit_blocks_per_slot(&ctx->sb);
	uint32_t nit_blks = kfs_nit_blocks_per_slot(&ctx->sb);

	/* Write all Slot-0 SIT blocks with valid checksummed headers. */
	for (uint32_t b = 0; b < sit_blks; b++) {
		struct kfs_sit_block sblk;
		uint64_t blkaddr = kfs_sit_blkaddr(&ctx->sb, b, 0);
		uint64_t seg_start = (uint64_t)b * KFS_SIT_ENTRIES_PER_BLOCK;

		memset(&sblk, 0, sizeof(sblk));
		init_meta_hdr(ctx, &sblk.hdr, KFS_BLK_SIT, blkaddr, 0);
		for (uint32_t e = 0; e < KFS_SIT_ENTRIES_PER_BLOCK; e++) {
			if (seg_start + e < ctx->main_segs)
				sblk.entries[e] = ctx->sit[seg_start + e];
		}
		kfs_meta_set_csum(ctx->csum_seed, &sblk);

		int ret = kfs_dev_write_blk(&ctx->dev, true, blkaddr, &sblk);
		if (ret < 0)
			return ret;
	}

	/* Write all Slot-0 NIT blocks with valid checksummed headers. */
	for (uint32_t b = 0; b < nit_blks; b++) {
		struct kfs_nit_block nblk;
		uint64_t blkaddr = kfs_nit_blkaddr(&ctx->sb, b, 0);
		uint64_t nid_start = (uint64_t)b * KFS_NIT_ENTRIES_PER_BLOCK;

		memset(&nblk, 0, sizeof(nblk));
		init_meta_hdr(ctx, &nblk.hdr, KFS_BLK_NIT, blkaddr, 0);
		for (uint32_t e = 0; e < KFS_NIT_ENTRIES_PER_BLOCK; e++) {
			if (nid_start + e < ctx->nit_cap)
				nblk.entries[e] = ctx->nit[nid_start + e];
		}
		kfs_meta_set_csum(ctx->csum_seed, &nblk);

		int ret = kfs_dev_write_blk(&ctx->dev, true, blkaddr, &nblk);
		if (ret < 0)
			return ret;
	}

	return 0;
}

static int flush_initial_checkpoint(struct mkfs_ctx *ctx)
{
	struct kfs_checkpoint cp;
	struct kfs_cp_ftr ftr;
	struct kfs_xxh64_state pack_st;
	uint32_t sit_blks = kfs_sit_blocks_per_slot(&ctx->sb);
	uint32_t nit_blks = kfs_nit_blocks_per_slot(&ctx->sb);
	uint32_t sit_bm_bytes = (sit_blks + 7U) / 8U;
	uint32_t nit_bm_bytes = (nit_blks + 7U) / 8U;
	uint32_t active_ssa_blks = ctx->active_heads * KFS_SSA_BLOCKS_PER_SEG;
	uint32_t bitmap_blks = 0;
	bool overflow_bm = (sit_bm_bytes + nit_bm_bytes > KFS_CP_INLINE_BITMAP_BYTES);

	if (overflow_bm) {
		bitmap_blks = (uint32_t)div_ceil_u64(sit_bm_bytes, KFS_CP_BITMAP_DATA_BYTES) +
			      (uint32_t)div_ceil_u64(nit_bm_bytes, KFS_CP_BITMAP_DATA_BYTES);
	}

	uint32_t pack_blocks = 1U + active_ssa_blks + bitmap_blks + 1U;
	int pack_idx = (int)(ctx->cp_ver & 1ULL);
	uint64_t pack_base = kfs_cp_pack_blkaddr(&ctx->sb, pack_idx);
	uint64_t cur_blk = pack_base;

	/* Zero the inactive pack's header block so stale data cannot masquerade as CP. */
	uint8_t zero_blk[KFS_BLOCK_SIZE];
	memset(zero_blk, 0, sizeof(zero_blk));
	int ret = kfs_dev_write_blk(&ctx->dev, true,
				    kfs_cp_pack_blkaddr(&ctx->sb, pack_idx ^ 1),
				    zero_blk);
	if (ret < 0)
		return ret;

	uint64_t free_segs = ctx->main_segs - ctx->active_heads - ctx->sealed_segs;

	memset(&cp, 0, sizeof(cp));
	init_meta_hdr(ctx, &cp.hdr, KFS_BLK_CP_HDR, cur_blk, 0);
	cp.user_block_count = kfs_cpu_to_le64(ctx->main_segs * KFS_BLOCKS_PER_SEG);
	cp.valid_block_count = kfs_cpu_to_le64(ctx->valid_block_count);
	cp.valid_node_count = kfs_cpu_to_le64(ctx->valid_node_count);
	cp.valid_inode_count = kfs_cpu_to_le64(ctx->valid_inode_count);
	cp.free_segment_count = kfs_cpu_to_le64(free_segs);
	cp.prefree_segment_count = kfs_cpu_to_le64(0);
	cp.next_free_nid_hint = kfs_cpu_to_le64(ctx->next_nid);
	cp.last_tx_id = kfs_cpu_to_le64(0);
	cp.elapsed_time = kfs_cpu_to_le64(0);
	cp.ckpt_flags = kfs_cpu_to_le32(KFS_CP_UMOUNT_FLAG);
	cp.pack_blocks = kfs_cpu_to_le32(pack_blocks);
	cp.active_ssa_blocks = kfs_cpu_to_le32(active_ssa_blks);
	cp.sit_ver_bitmap_bytes = kfs_cpu_to_le32(sit_bm_bytes);
	cp.nit_ver_bitmap_bytes = kfs_cpu_to_le32(nit_bm_bytes);
	cp.orphan_blocks = kfs_cpu_to_le32(0);

	for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
		if (!kfs_curseg_is_active(ctx->active_heads, h))
			continue;
		cp.curseg[h].segno = kfs_cpu_to_le64(ctx->cursegs[h].segno);
		cp.curseg[h].next_blkoff = kfs_cpu_to_le16(ctx->cursegs[h].next_blkoff);
		cp.curseg[h].flags = kfs_cpu_to_le16(0);
		cp.curseg[h].reserved = kfs_cpu_to_le32(0);
	}
	/* All initial SIT & NIT blocks live in Slot 0, so version bitmaps stay 0. */
	kfs_meta_set_csum(ctx->csum_seed, &cp);

	kfs_pack_csum_init(&pack_st, ctx->csum_seed);
	kfs_pack_csum_update(&pack_st, &cp);

	ret = kfs_dev_write_blk(&ctx->dev, true, cur_blk++, &cp);
	if (ret < 0)
		return ret;

	/* Write active SSA blocks (2 per active curseg in ascending enum order). */
	for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
		if (!kfs_curseg_is_active(ctx->active_heads, h))
			continue;
		for (uint32_t s = 0; s < KFS_SSA_BLOCKS_PER_SEG; s++) {
			const void *sptr = ctx->cursegs[h].ssa +
					   (size_t)s * KFS_SSA_ENTRIES_PER_BLOCK;
			kfs_pack_csum_update(&pack_st, sptr);
			ret = kfs_dev_write_blk(&ctx->dev, true, cur_blk++, sptr);
			if (ret < 0)
				return ret;
		}
	}

	/* Overflow KFS_BLK_CP_BITMAP blocks if SIT+NIT bitmaps exceed 3840 bytes. */
	if (overflow_bm) {
		uint32_t off = 0;
		while (off < sit_bm_bytes) {
			struct kfs_cp_bitmap bblk;
			uint32_t chunk = sit_bm_bytes - off;
			if (chunk > KFS_CP_BITMAP_DATA_BYTES)
				chunk = KFS_CP_BITMAP_DATA_BYTES;
			memset(&bblk, 0, sizeof(bblk));
			init_meta_hdr(ctx, &bblk.hdr, KFS_BLK_CP_BITMAP, cur_blk, 0);
			bblk.bitmap_type = kfs_cpu_to_le32(KFS_CP_BITMAP_SIT);
			bblk.byte_offset = kfs_cpu_to_le32(off);
			bblk.valid_bytes = kfs_cpu_to_le32(chunk);
			kfs_meta_set_csum(ctx->csum_seed, &bblk);
			kfs_pack_csum_update(&pack_st, &bblk);
			ret = kfs_dev_write_blk(&ctx->dev, true, cur_blk++, &bblk);
			if (ret < 0)
				return ret;
			off += chunk;
		}
		off = 0;
		while (off < nit_bm_bytes) {
			struct kfs_cp_bitmap bblk;
			uint32_t chunk = nit_bm_bytes - off;
			if (chunk > KFS_CP_BITMAP_DATA_BYTES)
				chunk = KFS_CP_BITMAP_DATA_BYTES;
			memset(&bblk, 0, sizeof(bblk));
			init_meta_hdr(ctx, &bblk.hdr, KFS_BLK_CP_BITMAP, cur_blk, 0);
			bblk.bitmap_type = kfs_cpu_to_le32(KFS_CP_BITMAP_NIT);
			bblk.byte_offset = kfs_cpu_to_le32(off);
			bblk.valid_bytes = kfs_cpu_to_le32(chunk);
			kfs_meta_set_csum(ctx->csum_seed, &bblk);
			kfs_pack_csum_update(&pack_st, &bblk);
			ret = kfs_dev_write_blk(&ctx->dev, true, cur_blk++, &bblk);
			if (ret < 0)
				return ret;
			off += chunk;
		}
	}

	/* Flush barrier before writing the commit footer block. */
	ret = kfs_dev_sync(&ctx->dev);
	if (ret < 0)
		return ret;

	memset(&ftr, 0, sizeof(ftr));
	init_meta_hdr(ctx, &ftr.hdr, KFS_BLK_CP_FTR, cur_blk, 0);
	ftr.cp_ver = kfs_cpu_to_le64(ctx->cp_ver);
	ftr.pack_blocks = kfs_cpu_to_le32(pack_blocks);
	ftr.ckpt_flags = kfs_cpu_to_le32(KFS_CP_UMOUNT_FLAG);
	ftr.pack_csum = kfs_cpu_to_le64(kfs_pack_csum_final(&pack_st));
	ftr.bitmap_blocks = kfs_cpu_to_le32(bitmap_blks);
	ftr.orphan_blocks = kfs_cpu_to_le32(0);
	kfs_meta_set_csum(ctx->csum_seed, &ftr);

	ret = kfs_dev_write_blk(&ctx->dev, true, cur_blk, &ftr);
	if (ret < 0)
		return ret;

	return kfs_dev_sync(&ctx->dev);
}

static int parse_features(const char *arg, struct mkfs_opts *opts)
{
	char *dup = strdup(arg);
	if (!dup)
		return -ENOMEM;

	char *save = NULL;
	for (char *tok = strtok_r(dup, ",", &save); tok;
	     tok = strtok_r(NULL, ",", &save)) {
		bool clear = false;
		if (*tok == '^') {
			clear = true;
			tok++;
		}
		if (strcmp(tok, "data_csum") == 0) {
			opts->data_csum = !clear;
		} else if (strcmp(tok, "zoned") == 0) {
			opts->zoned = !clear;
		} else {
			fprintf(stderr, "mkfs.kestrel: unknown feature '%s'\n", tok);
			free(dup);
			return -EINVAL;
		}
	}
	free(dup);
	return 0;
}

static void print_summary(const struct mkfs_ctx *ctx)
{
	char uuid_str[37];
	const struct kfs_super_block *sb = &ctx->sb;

	if (ctx->opts.quiet)
		return;

	kfs_uuid_format(sb->uuid, uuid_str);
	printf("mkfs.kestrel v%u.%u (%s)\n",
	       KFS_FORMAT_MAJOR_VER, KFS_FORMAT_MINOR_VER,
	       ctx->opts.dev_path);
	printf("  UUID:          %s\n", uuid_str);
	if (sb->label[0] != '\0')
		printf("  Label:         %.64s\n", (const char *)sb->label);
	printf("  Block size:    %u bytes | Segment size: %u KiB\n",
	       KFS_BLOCK_SIZE, KFS_SEG_SIZE / 1024U);
	printf("  Volume size:   %llu MiB (%llu blocks)\n",
	       (unsigned long long)(ctx->dev.data_bytes / (1024ULL * 1024ULL)),
	       (unsigned long long)kfs_le64_to_cpu(sb->total_blocks));
	printf("  Regions:       CP=%u SIT=%u NIT=%u SSA=%u Main=%llu segments\n",
	       (unsigned)kfs_le32_to_cpu(sb->segment_count_cp),
	       (unsigned)kfs_le32_to_cpu(sb->segment_count_sit),
	       (unsigned)kfs_le32_to_cpu(sb->segment_count_nit),
	       (unsigned)kfs_le32_to_cpu(sb->segment_count_ssa),
	       (unsigned long long)kfs_le64_to_cpu(sb->segment_count_main));
	printf("  Active heads:  %u | OP reserve: %u segs | Max NIDs: %llu\n",
	       (unsigned)kfs_le32_to_cpu(sb->active_heads),
	       (unsigned)kfs_le32_to_cpu(sb->reserved_segs_op),
	       (unsigned long long)kfs_le64_to_cpu(sb->max_nid));
	printf("  Features:      data_csum=%s zoned=%s compdev=%s\n",
	       (kfs_le64_to_cpu(sb->feature_ro_compat) & KFS_FEAT_RO_CSUM_DATA) ? "on" : "off",
	       (kfs_le64_to_cpu(sb->feature_incompat) & KFS_FEAT_INCOMPAT_ZONED) ? "on" : "off",
	       (kfs_le64_to_cpu(sb->feature_incompat) & KFS_FEAT_INCOMPAT_COMPDEV) ? "on" : "off");
	if (ctx->opts.root_dir) {
		printf("  Populated:     %s (%" PRIu64 " inodes, %" PRIu64 " nodes, "
		       "%" PRIu64 " live blocks, %" PRIu64 " sealed segs)\n",
		       ctx->opts.root_dir,
		       ctx->valid_inode_count,
		       ctx->valid_node_count,
		       ctx->valid_block_count,
		       ctx->sealed_segs);
	}
}

int main(int argc, char **argv)
{
	struct mkfs_ctx ctx;
	int ret = 0;

	memset(&ctx, 0, sizeof(ctx));
	ctx.opts.active_heads = KFS_MAX_CURSEGS;
	ctx.opts.segs_per_sec = 1U;
	ctx.opts.secs_per_zone = 1U;
	ctx.opts.error_behavior = KFS_ERR_REMOUNT_RO;
	ctx.opts.data_csum = true;
	ctx.cp_ver = 1ULL;
	ctx.next_nid = KFS_FIRST_FREE_NID;

	const char *sde = getenv("SOURCE_DATE_EPOCH");
	if (sde && *sde) {
		ctx.now_sec = strtoull(sde, NULL, 10);
		ctx.deterministic = true;
	} else {
		ctx.now_sec = (uint64_t)time(NULL);
	}

	static const struct option long_opts[] = {
		{ "meta-dev", required_argument, NULL, 1001 },
		{ "zoned",    no_argument,       NULL, 1002 },
		{ "max-size", required_argument, NULL, 1003 },
		{ "version",  no_argument,       NULL, 1004 },
		{ "help",     no_argument,       NULL, 'h'  },
		{ NULL, 0, NULL, 0 }
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "L:U:d:s:H:S:Z:e:O:Kfqvh",
				  long_opts, NULL)) != -1) {
		switch (opt) {
		case 'L':
			ctx.opts.label = optarg;
			break;
		case 'U':
			ctx.opts.uuid_str = optarg;
			break;
		case 'd':
			ctx.opts.root_dir = optarg;
			break;
		case 's':
			if (parse_size_bytes(optarg, &ctx.opts.create_bytes) < 0) {
				fprintf(stderr, "mkfs.kestrel: invalid size '%s'\n", optarg);
				return 1;
			}
			break;
		case 'H': {
			unsigned long h = strtoul(optarg, NULL, 10);
			if (h != 2 && h != 4 && h != 6) {
				fprintf(stderr, "mkfs.kestrel: active heads must be 2, 4, or 6\n");
				return 1;
			}
			ctx.opts.active_heads = (uint32_t)h;
			ctx.opts.heads_explicit = true;
			break;
		}
		case 'S':
			ctx.opts.segs_per_sec = (uint32_t)strtoul(optarg, NULL, 10);
			if (ctx.opts.segs_per_sec == 0) {
				fprintf(stderr, "mkfs.kestrel: segs_per_sec must be >= 1\n");
				return 1;
			}
			break;
		case 'Z':
			ctx.opts.secs_per_zone = (uint32_t)strtoul(optarg, NULL, 10);
			if (ctx.opts.secs_per_zone == 0) {
				fprintf(stderr, "mkfs.kestrel: secs_per_zone must be >= 1\n");
				return 1;
			}
			break;
		case 'e':
			if (strcmp(optarg, "remount-ro") == 0)
				ctx.opts.error_behavior = KFS_ERR_REMOUNT_RO;
			else if (strcmp(optarg, "continue") == 0)
				ctx.opts.error_behavior = KFS_ERR_CONTINUE;
			else if (strcmp(optarg, "panic") == 0)
				ctx.opts.error_behavior = KFS_ERR_PANIC;
			else {
				fprintf(stderr, "mkfs.kestrel: invalid error policy '%s'\n", optarg);
				return 1;
			}
			break;
		case 'O':
			if (parse_features(optarg, &ctx.opts) < 0)
				return 1;
			break;
		case 1001:
			ctx.opts.meta_dev_path = optarg;
			break;
		case 1002:
			ctx.opts.zoned = true;
			break;
		case 1003:
			if (parse_size_bytes(optarg, &ctx.opts.max_resize_bytes) < 0) {
				fprintf(stderr, "mkfs.kestrel: invalid max-size '%s'\n", optarg);
				return 1;
			}
			break;
		case 'K':
			ctx.opts.no_discard = true;
			break;
		case 'f':
			ctx.opts.force = true;
			break;
		case 'q':
			ctx.opts.quiet = true;
			break;
		case 'v':
			ctx.opts.verbose = true;
			break;
		case 1004:
			printf("mkfs.kestrel (kestrel-progs) %s\n", KFS_PROGS_VERSION);
			return 0;
		case 'h':
			usage(stdout);
			return 0;
		default:
			usage(stderr);
			return 1;
		}
	}

	if (optind >= argc) {
		fprintf(stderr, "mkfs.kestrel: missing device or image path\n");
		usage(stderr);
		return 1;
	}
	ctx.opts.dev_path = argv[optind];

	ret = kfs_dev_open_create(&ctx.dev, ctx.opts.dev_path,
				  ctx.opts.meta_dev_path, ctx.opts.create_bytes);
	if (ret < 0) {
		fprintf(stderr, "mkfs.kestrel: cannot open '%s': %s\n",
			ctx.opts.dev_path, strerror(-ret));
		return 1;
	}

	/* Guard against accidentally clobbering an existing KestrelFS volume unless -f. */
	if (!ctx.opts.force && ctx.opts.create_bytes == 0) {
		struct kfs_super_block existing;
		if (kfs_sb_read_slot(&ctx.dev, 0, &existing) == 0) {
			fprintf(stderr,
				"mkfs.kestrel: '%s' already contains a KestrelFS volume "
				"(pass -f to overwrite)\n",
				ctx.opts.dev_path);
			ret = -EEXIST;
			goto out;
		}
	}

	ret = compute_geometry(&ctx);
	if (ret < 0)
		goto out;

	if (!ctx.opts.no_discard) {
		(void)kfs_dev_discard(&ctx.dev, false, 0, ctx.dev.data_bytes);
		if (ctx.dev.meta_fd >= 0)
			(void)kfs_dev_discard(&ctx.dev, true, 0, ctx.dev.meta_bytes);
	}

	ctx.sit = calloc((size_t)ctx.main_segs, sizeof(*ctx.sit));
	if (!ctx.sit) {
		ret = -ENOMEM;
		goto out;
	}

	/* Open initial ACTIVE segments for each active log head by enum index. */
	for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
		if (!kfs_curseg_is_active(ctx.active_heads, h))
			continue;
		uint64_t seg = 0;
		ret = alloc_fresh_segment(&ctx, h, &seg);
		if (ret < 0)
			goto out;
		ctx.cursegs[h].segno = seg;
		ctx.cursegs[h].next_blkoff = 0;
	}

	if (ctx.opts.root_dir) {
		ret = populate_dir_recursive(&ctx, ctx.opts.root_dir,
					     KFS_ROOT_INO, KFS_ROOT_INO);
		if (ret < 0) {
			fprintf(stderr, "mkfs.kestrel: failed populating '%s': %s\n",
				ctx.opts.root_dir, strerror(-ret));
			goto out;
		}
		ret = patch_hardlink_nlinks(&ctx);
		if (ret < 0) {
			fprintf(stderr, "mkfs.kestrel: failed patching hardlinks: %s\n",
				strerror(-ret));
			goto out;
		}
	} else {
		ret = create_empty_root(&ctx);
		if (ret < 0)
			goto out;
	}

	/*
	 * Seal any active head that landed on next_blkoff == 512 so every
	 * checkpointed curseg cursor strictly satisfies next_blkoff in [0..511].
	 */
	for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
		if (!kfs_curseg_is_active(ctx.active_heads, h))
			continue;
		if (ctx.cursegs[h].next_blkoff >= KFS_BLOCKS_PER_SEG) {
			ret = seal_curseg(&ctx, h);
			if (ret < 0) {
				fprintf(stderr, "mkfs.kestrel: failed sealing full head %u: %s\n",
					h, strerror(-ret));
				goto out;
			}
		}
	}

	ret = flush_sit_and_nit(&ctx);
	if (ret < 0) {
		fprintf(stderr, "mkfs.kestrel: failed writing SIT/NIT: %s\n",
			strerror(-ret));
		goto out;
	}

	ret = flush_initial_checkpoint(&ctx);
	if (ret < 0) {
		fprintf(stderr, "mkfs.kestrel: failed writing checkpoint: %s\n",
			strerror(-ret));
		goto out;
	}

	/* Write superblock mirrors last so a power loss mid-mkfs leaves no valid SB. */
	ret = kfs_sb_write_all(&ctx.dev, &ctx.sb);
	if (ret < 0) {
		fprintf(stderr, "mkfs.kestrel: failed writing superblocks: %s\n",
			strerror(-ret));
		goto out;
	}

	ret = kfs_dev_sync(&ctx.dev);
	if (ret < 0) {
		fprintf(stderr, "mkfs.kestrel: sync failed: %s\n", strerror(-ret));
		goto out;
	}

	print_summary(&ctx);

out:
	free(ctx.sit);
	free(ctx.nit);
	free(ctx.hardlinks);
	kfs_dev_close(&ctx.dev);
	return ret < 0 ? 1 : 0;
}
