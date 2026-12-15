/* SPDX-License-Identifier: 0BSD */
/*
 * abi_audit.c - Adversarial C11 on-disk ABI verifier for KestrelFS.
 *
 * Verifies exact struct sizes, field byte offsets, boundary packing math,
 * zero implicit compiler padding, little-endian wire encoding, and bitfield
 * edge cases against include/kfs_format.h.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kfs_format.h"

#define CHECK_SIZE(type, expected) \
	_Static_assert(sizeof(type) == (expected), \
		       "ABI size mismatch: sizeof(" #type ") != " #expected)

#define CHECK_OFF(type, field, expected) \
	_Static_assert(offsetof(type, field) == (expected), \
		       "ABI offset mismatch: " #type "." #field " != " #expected)

/* =========================================================================
 * 1. Exact On-Disk Structure Sizes
 * ========================================================================= */

CHECK_SIZE(struct kfs_meta_hdr, 64);
CHECK_SIZE(struct kfs_super_block, 3072);
CHECK_SIZE(struct kfs_curseg_disk, 16);
CHECK_SIZE(struct kfs_checkpoint, 4096);
CHECK_SIZE(struct kfs_cp_ftr, 4096);
CHECK_SIZE(struct kfs_cp_orphan, 4096);
CHECK_SIZE(struct kfs_cp_bitmap, 4096);
CHECK_SIZE(struct kfs_sit_entry, 96);
CHECK_SIZE(struct kfs_sit_block, 4096);
CHECK_SIZE(struct kfs_nit_entry, 24);
CHECK_SIZE(struct kfs_nit_block, 4096);
CHECK_SIZE(struct kfs_ssa_entry, 16);
CHECK_SIZE(struct kfs_ssa_block, 4096);
CHECK_SIZE(struct kfs_inode, 4096);
CHECK_SIZE(struct kfs_extent, 32);
CHECK_SIZE(struct kfs_ext_idx, 16);
CHECK_SIZE(struct kfs_ext_node_hdr, 32);
CHECK_SIZE(struct kfs_ext_node, 4096);
CHECK_SIZE(struct kfs_csum_block, 4096);
CHECK_SIZE(struct kfs_dir_slot, 16);
CHECK_SIZE(struct kfs_dir_block, 4096);
CHECK_SIZE(struct kfs_inline_dir_hdr, 32);
CHECK_SIZE(struct kfs_xattr_hdr, 16);
CHECK_SIZE(struct kfs_xattr_entry, 8);
CHECK_SIZE(struct kfs_xattr_block, 4096);
CHECK_SIZE(struct kfs_tx_dentry_rec, 4096);
CHECK_SIZE(struct kfs_scrub_args, 48);
CHECK_SIZE(struct kfs_gc_args, 32);
CHECK_SIZE(struct kfs_fs_stats, 64);

/* =========================================================================
 * 2. Boundary Packing Math
 * ========================================================================= */

_Static_assert(1024 + sizeof(struct kfs_super_block) == 4096,
	       "SB0 at offset 1024 must end exactly at 4096");
_Static_assert(4096 + sizeof(struct kfs_super_block) == 7168,
	       "SB1 at offset 4096 must end at 7168");
_Static_assert(64 + 42 * sizeof(struct kfs_sit_entry) == 4096,
	       "42 SIT entries + 64B hdr must equal 4096");
_Static_assert(64 + 168 * sizeof(struct kfs_nit_entry) == 4096,
	       "168 NIT entries + 64B hdr must equal 4096");
_Static_assert(64 + 1008 * sizeof(__le32) == 4096,
	       "1008 CSUM entries + 64B hdr must equal 4096");
_Static_assert(64 + 32 + 125 * sizeof(struct kfs_extent) == 4096,
	       "125 leaf extents + 32B node hdr + 64B meta hdr must equal 4096");
_Static_assert(64 + 32 + 250 * sizeof(struct kfs_ext_idx) == 4096,
	       "250 idx entries + 96B hdrs must equal 4096");
_Static_assert(512 * sizeof(struct kfs_ssa_entry) == 8192,
	       "512 SSA entries per 2MiB segment must equal 2 * 4096");
_Static_assert(64 + 24 + 8 + 166 * sizeof(struct kfs_dir_slot) + 166 * 8 + 16 == 4096,
	       "Directory block layout must sum to 4096");

/* =========================================================================
 * 3. Field Offset Checks (kestrelfs.rst v1.1 Byte-Exact ABI)
 * ========================================================================= */

/* kfs_meta_hdr */
CHECK_OFF(struct kfs_meta_hdr, magic,        0);
CHECK_OFF(struct kfs_meta_hdr, blk_type,     4);
CHECK_OFF(struct kfs_meta_hdr, flags,        6);
CHECK_OFF(struct kfs_meta_hdr, cp_ver,       8);
CHECK_OFF(struct kfs_meta_hdr, blk_addr,     16);
CHECK_OFF(struct kfs_meta_hdr, next_blkaddr, 24);
CHECK_OFF(struct kfs_meta_hdr, owner_nid,    32);
CHECK_OFF(struct kfs_meta_hdr, csum,         40);
CHECK_OFF(struct kfs_meta_hdr, tx_id,        48);
CHECK_OFF(struct kfs_meta_hdr, tx_seq,       56);
CHECK_OFF(struct kfs_meta_hdr, tx_total,     60);

/* kfs_super_block */
CHECK_OFF(struct kfs_super_block, magic,               0);
CHECK_OFF(struct kfs_super_block, major_ver,           4);
CHECK_OFF(struct kfs_super_block, minor_ver,           6);
CHECK_OFF(struct kfs_super_block, log_blocksize,       8);
CHECK_OFF(struct kfs_super_block, log_blocks_per_seg,  12);
CHECK_OFF(struct kfs_super_block, segs_per_sec,        16);
CHECK_OFF(struct kfs_super_block, secs_per_zone,       20);
CHECK_OFF(struct kfs_super_block, total_blocks,        24);
CHECK_OFF(struct kfs_super_block, total_segments,      32);
CHECK_OFF(struct kfs_super_block, cp_blkaddr,          40);
CHECK_OFF(struct kfs_super_block, sit_blkaddr,         48);
CHECK_OFF(struct kfs_super_block, nit_blkaddr,         56);
CHECK_OFF(struct kfs_super_block, ssa_blkaddr,         64);
CHECK_OFF(struct kfs_super_block, main_blkaddr,        72);
CHECK_OFF(struct kfs_super_block, segment_count_cp,    80);
CHECK_OFF(struct kfs_super_block, segment_count_sit,   84);
CHECK_OFF(struct kfs_super_block, segment_count_nit,   88);
CHECK_OFF(struct kfs_super_block, segment_count_ssa,   92);
CHECK_OFF(struct kfs_super_block, segment_count_main,  96);
CHECK_OFF(struct kfs_super_block, root_ino,            104);
CHECK_OFF(struct kfs_super_block, meta_ino,            112);
CHECK_OFF(struct kfs_super_block, max_nid,             120);
CHECK_OFF(struct kfs_super_block, feature_compat,      128);
CHECK_OFF(struct kfs_super_block, feature_incompat,    136);
CHECK_OFF(struct kfs_super_block, feature_ro_compat,   144);
CHECK_OFF(struct kfs_super_block, uuid,                152);
CHECK_OFF(struct kfs_super_block, label,               168);
CHECK_OFF(struct kfs_super_block, hash_seed,           232);
CHECK_OFF(struct kfs_super_block, csum_seed,           248);
CHECK_OFF(struct kfs_super_block, mkfs_time,           256);
CHECK_OFF(struct kfs_super_block, csum_type,           264);
CHECK_OFF(struct kfs_super_block, active_heads,        268);
CHECK_OFF(struct kfs_super_block, gc_min_free_pct,     272);
CHECK_OFF(struct kfs_super_block, ipu_threshold_pct,   276);
CHECK_OFF(struct kfs_super_block, error_behavior,      280);
CHECK_OFF(struct kfs_super_block, reserved_segs_op,    284);
CHECK_OFF(struct kfs_super_block, companion_meta_uuid, 288);
CHECK_OFF(struct kfs_super_block, reserved,            304);
CHECK_OFF(struct kfs_super_block, csum,                3064);

/* kfs_curseg_disk */
CHECK_OFF(struct kfs_curseg_disk, segno,       0);
CHECK_OFF(struct kfs_curseg_disk, next_blkoff, 8);
CHECK_OFF(struct kfs_curseg_disk, flags,       10);
CHECK_OFF(struct kfs_curseg_disk, reserved,    12);

/* kfs_checkpoint */
CHECK_OFF(struct kfs_checkpoint, hdr,                   0);
CHECK_OFF(struct kfs_checkpoint, user_block_count,      64);
CHECK_OFF(struct kfs_checkpoint, valid_block_count,     72);
CHECK_OFF(struct kfs_checkpoint, valid_node_count,      80);
CHECK_OFF(struct kfs_checkpoint, valid_inode_count,     88);
CHECK_OFF(struct kfs_checkpoint, free_segment_count,    96);
CHECK_OFF(struct kfs_checkpoint, prefree_segment_count, 104);
CHECK_OFF(struct kfs_checkpoint, next_free_nid_hint,    112);
CHECK_OFF(struct kfs_checkpoint, last_tx_id,            120);
CHECK_OFF(struct kfs_checkpoint, elapsed_time,          128);
CHECK_OFF(struct kfs_checkpoint, ckpt_flags,            136);
CHECK_OFF(struct kfs_checkpoint, pack_blocks,           140);
CHECK_OFF(struct kfs_checkpoint, active_ssa_blocks,     144);
CHECK_OFF(struct kfs_checkpoint, sit_ver_bitmap_bytes,  148);
CHECK_OFF(struct kfs_checkpoint, nit_ver_bitmap_bytes,  152);
CHECK_OFF(struct kfs_checkpoint, orphan_blocks,         156);
CHECK_OFF(struct kfs_checkpoint, curseg,                160);
CHECK_OFF(struct kfs_checkpoint, inline_bitmaps,        256);

/* kfs_sit_entry */
CHECK_OFF(struct kfs_sit_entry, valid_blocks, 0);
CHECK_OFF(struct kfs_sit_entry, seg_type,     2);
CHECK_OFF(struct kfs_sit_entry, state,        3);
CHECK_OFF(struct kfs_sit_entry, flags,        4);
CHECK_OFF(struct kfs_sit_entry, mtime,        8);
CHECK_OFF(struct kfs_sit_entry, ssa_csum,     16);
CHECK_OFF(struct kfs_sit_entry, seal_cp_ver,  24);
CHECK_OFF(struct kfs_sit_entry, valid_bitmap, 32);

/* kfs_nit_entry */
CHECK_OFF(struct kfs_nit_entry, ino,      0);
CHECK_OFF(struct kfs_nit_entry, blk_addr, 8);
CHECK_OFF(struct kfs_nit_entry, gen,      16);
CHECK_OFF(struct kfs_nit_entry, flags,    20);

/* kfs_ssa_entry */
CHECK_OFF(struct kfs_ssa_entry, nid,           0);
CHECK_OFF(struct kfs_ssa_entry, ofs_and_flags, 8);

/* kfs_inode */
CHECK_OFF(struct kfs_inode, hdr,              0);
CHECK_OFF(struct kfs_inode, ino,              64);
CHECK_OFF(struct kfs_inode, parent_ino,       72);
CHECK_OFF(struct kfs_inode, size,             80);
CHECK_OFF(struct kfs_inode, blocks,           88);
CHECK_OFF(struct kfs_inode, atime_sec,        96);
CHECK_OFF(struct kfs_inode, atime_nsec,       104);
CHECK_OFF(struct kfs_inode, mode,             108);
CHECK_OFF(struct kfs_inode, mtime_sec,        112);
CHECK_OFF(struct kfs_inode, mtime_nsec,       120);
CHECK_OFF(struct kfs_inode, uid,              124);
CHECK_OFF(struct kfs_inode, ctime_sec,        128);
CHECK_OFF(struct kfs_inode, ctime_nsec,       136);
CHECK_OFF(struct kfs_inode, gid,              140);
CHECK_OFF(struct kfs_inode, crtime_sec,       144);
CHECK_OFF(struct kfs_inode, crtime_nsec,      152);
CHECK_OFF(struct kfs_inode, nlink,            156);
CHECK_OFF(struct kfs_inode, flags,            160);
CHECK_OFF(struct kfs_inode, generation,       168);
CHECK_OFF(struct kfs_inode, projid,           172);
CHECK_OFF(struct kfs_inode, rdev_major,       176);
CHECK_OFF(struct kfs_inode, rdev_minor,       180);
CHECK_OFF(struct kfs_inode, xattr_nid_gen,    184);
CHECK_OFF(struct kfs_inode, inline_xattr_len, 192);
CHECK_OFF(struct kfs_inode, ext_depth,        196);
CHECK_OFF(struct kfs_inode, ext_count,        198);
CHECK_OFF(struct kfs_inode, dir_depth,        200);
CHECK_OFF(struct kfs_inode, dir_hash_seed,    204);
CHECK_OFF(struct kfs_inode, dir_entries,      208);
CHECK_OFF(struct kfs_inode, reserved,         216);
CHECK_OFF(struct kfs_inode, payload,          256);

/* kfs_extent */
CHECK_OFF(struct kfs_extent, logical_blk,  0);
CHECK_OFF(struct kfs_extent, physical_blk, 8);
CHECK_OFF(struct kfs_extent, len,          16);
CHECK_OFF(struct kfs_extent, flags,        20);
CHECK_OFF(struct kfs_extent, csum_off,     22);
CHECK_OFF(struct kfs_extent, csum_nid_gen, 24);

/* kfs_ext_idx */
CHECK_OFF(struct kfs_ext_idx, logical_blk,   0);
CHECK_OFF(struct kfs_ext_idx, child_nid_gen, 8);

/* kfs_ext_node_hdr */
CHECK_OFF(struct kfs_ext_node_hdr, level,       0);
CHECK_OFF(struct kfs_ext_node_hdr, entries,     2);
CHECK_OFF(struct kfs_ext_node_hdr, max_entries, 4);
CHECK_OFF(struct kfs_ext_node_hdr, flags,       6);
CHECK_OFF(struct kfs_ext_node_hdr, owner_ino,   8);
CHECK_OFF(struct kfs_ext_node_hdr, prev_nid,    16);
CHECK_OFF(struct kfs_ext_node_hdr, next_nid,    24);

/* kfs_csum_block */
CHECK_OFF(struct kfs_csum_block, hdr,   0);
CHECK_OFF(struct kfs_csum_block, csums, 64);

/* kfs_cp_ftr, kfs_cp_orphan, kfs_cp_bitmap */
CHECK_OFF(struct kfs_cp_ftr, hdr,           0);
CHECK_OFF(struct kfs_cp_ftr, cp_ver,        64);
CHECK_OFF(struct kfs_cp_ftr, pack_blocks,   72);
CHECK_OFF(struct kfs_cp_ftr, ckpt_flags,    76);
CHECK_OFF(struct kfs_cp_ftr, pack_csum,     80);
CHECK_OFF(struct kfs_cp_ftr, bitmap_blocks, 88);
CHECK_OFF(struct kfs_cp_ftr, orphan_blocks, 92);
CHECK_OFF(struct kfs_cp_ftr, reserved,      96);

CHECK_OFF(struct kfs_cp_orphan, hdr,         0);
CHECK_OFF(struct kfs_cp_orphan, entry_count, 64);
CHECK_OFF(struct kfs_cp_orphan, block_index, 68);
CHECK_OFF(struct kfs_cp_orphan, block_count, 72);
CHECK_OFF(struct kfs_cp_orphan, reserved,    76);
CHECK_OFF(struct kfs_cp_orphan, inos,        80);

CHECK_OFF(struct kfs_cp_bitmap, hdr,         0);
CHECK_OFF(struct kfs_cp_bitmap, bitmap_type, 64);
CHECK_OFF(struct kfs_cp_bitmap, byte_offset, 68);
CHECK_OFF(struct kfs_cp_bitmap, valid_bytes, 72);
CHECK_OFF(struct kfs_cp_bitmap, reserved,    76);
CHECK_OFF(struct kfs_cp_bitmap, data,        80);

/* kfs_dir_slot, kfs_dir_block, kfs_inline_dir_hdr */
CHECK_OFF(struct kfs_dir_slot, ino,       0);
CHECK_OFF(struct kfs_dir_slot, hash_code, 8);
CHECK_OFF(struct kfs_dir_slot, name_len,  12);
CHECK_OFF(struct kfs_dir_slot, file_type, 14);
CHECK_OFF(struct kfs_dir_slot, reserved,  15);

CHECK_OFF(struct kfs_dir_block, hdr,             0);
CHECK_OFF(struct kfs_dir_block, valid_bitmap,    64);
CHECK_OFF(struct kfs_dir_block, valid_slots,     88);
CHECK_OFF(struct kfs_dir_block, free_slots,      90);
CHECK_OFF(struct kfs_dir_block, max_contig_free, 92);
CHECK_OFF(struct kfs_dir_block, reserved,        94);
CHECK_OFF(struct kfs_dir_block, slots,           96);
CHECK_OFF(struct kfs_dir_block, names,           2752);
CHECK_OFF(struct kfs_dir_block, pad,             4080);

CHECK_OFF(struct kfs_inline_dir_hdr, nr_slots,     0);
CHECK_OFF(struct kfs_inline_dir_hdr, valid_slots,  2);
CHECK_OFF(struct kfs_inline_dir_hdr, free_slots,   4);
CHECK_OFF(struct kfs_inline_dir_hdr, reserved,     6);
CHECK_OFF(struct kfs_inline_dir_hdr, valid_bitmap, 8);

/* kfs_xattr_hdr, kfs_xattr_entry, kfs_xattr_block */
CHECK_OFF(struct kfs_xattr_hdr, magic,       0);
CHECK_OFF(struct kfs_xattr_hdr, entry_count, 4);
CHECK_OFF(struct kfs_xattr_hdr, used_bytes,  6);
CHECK_OFF(struct kfs_xattr_hdr, reserved,    8);

CHECK_OFF(struct kfs_xattr_entry, name_index, 0);
CHECK_OFF(struct kfs_xattr_entry, name_len,   1);
CHECK_OFF(struct kfs_xattr_entry, val_len,    2);
CHECK_OFF(struct kfs_xattr_entry, name_hash,  4);

CHECK_OFF(struct kfs_xattr_block, hdr,  0);
CHECK_OFF(struct kfs_xattr_block, xhdr, 64);
CHECK_OFF(struct kfs_xattr_block, body, 80);

/* kfs_tx_dentry_rec */
CHECK_OFF(struct kfs_tx_dentry_rec, hdr,          0);
CHECK_OFF(struct kfs_tx_dentry_rec, op,           64);
CHECK_OFF(struct kfs_tx_dentry_rec, old_name_len, 68);
CHECK_OFF(struct kfs_tx_dentry_rec, new_name_len, 70);
CHECK_OFF(struct kfs_tx_dentry_rec, old_dir_ino,  72);
CHECK_OFF(struct kfs_tx_dentry_rec, new_dir_ino,  80);
CHECK_OFF(struct kfs_tx_dentry_rec, target_ino,   88);
CHECK_OFF(struct kfs_tx_dentry_rec, replaced_ino, 96);
CHECK_OFF(struct kfs_tx_dentry_rec, file_type,    104);
CHECK_OFF(struct kfs_tx_dentry_rec, reserved,     105);
CHECK_OFF(struct kfs_tx_dentry_rec, names,        112);
CHECK_OFF(struct kfs_tx_dentry_rec, pad,          624);

/* Enum value stability */
_Static_assert(KFS_BLK_CP_HDR == 1 && KFS_BLK_TX_DENTRY == 13,
	       "enum kfs_blk_type numbering drifted");
_Static_assert(KFS_SEG_FREE == 0 && KFS_SEG_PREFREE == 3,
	       "enum kfs_seg_state numbering drifted");
_Static_assert(CURSEG_HOT_DATA == 0 && CURSEG_COLD_NODE == 5,
	       "enum kfs_curseg_type numbering drifted");
_Static_assert(KFS_TX_CREATE == 1 && KFS_TX_RENAME_EXCHANGE == 5,
	       "enum kfs_tx_dentry_op numbering drifted");
_Static_assert(KFS_CSUM_PER_BLOCK == 1008U,
	       "KFS_CSUM_PER_BLOCK must be 1008");

/* =========================================================================
 * 4. Runtime Endian, Bit-Packing & Zero-Padding Torture
 * ========================================================================= */

static int failures;

static void fail(const char *msg)
{
	fprintf(stderr, "FAIL: %s\n", msg);
	failures++;
}

static uint64_t read_le64_bytes(const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	return ((uint64_t)b[0])       | ((uint64_t)b[1] << 8)  |
	       ((uint64_t)b[2] << 16) | ((uint64_t)b[3] << 24) |
	       ((uint64_t)b[4] << 32) | ((uint64_t)b[5] << 40) |
	       ((uint64_t)b[6] << 48) | ((uint64_t)b[7] << 56);
}

static void write_le64_bytes(void *p, uint64_t v)
{
	uint8_t *b = (uint8_t *)p;
	b[0] = (uint8_t)(v & 0xFFU);
	b[1] = (uint8_t)((v >> 8) & 0xFFU);
	b[2] = (uint8_t)((v >> 16) & 0xFFU);
	b[3] = (uint8_t)((v >> 24) & 0xFFU);
	b[4] = (uint8_t)((v >> 32) & 0xFFU);
	b[5] = (uint8_t)((v >> 40) & 0xFFU);
	b[6] = (uint8_t)((v >> 48) & 0xFFU);
	b[7] = (uint8_t)((v >> 56) & 0xFFU);
}

static void test_nid_gen_packing(void)
{
	struct {
		uint64_t nid;
		uint32_t gen32;
		uint64_t exp_nid;
		uint16_t exp_gen;
	} cases[] = {
		{ 0ULL,                  0U,          0ULL,                  0U      },
		{ 1ULL,                  0U,          1ULL,                  0U      },
		{ 3ULL,                  1U,          3ULL,                  1U      },
		{ KFS_NID_MASK,          0U,          KFS_NID_MASK,          0U      },
		{ 0ULL,                  0xFFFFU,     0ULL,                  0xFFFFU },
		{ KFS_NID_MASK,          0xFFFFU,     KFS_NID_MASK,          0xFFFFU },
		{ 0x0000123456789ABCULL, 0xBEEFU,     0x0000123456789ABCULL, 0xBEEFU },
		/* High-bit bleed torture: upper 16 bits in nid, upper 16 bits in gen32 */
		{ 0xDEAD000000000005ULL, 0x00010002U, 0x0000000000000005ULL, 0x0002U },
		{ 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFU, KFS_NID_MASK,          0xFFFFU },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		uint64_t packed = (cases[i].nid & KFS_NID_MASK) |
			((uint64_t)(cases[i].gen32 & 0xFFFFU) << KFS_NID_GEN_SHIFT);
		uint8_t wire[8];
		write_le64_bytes(wire, packed);
		uint64_t decoded = read_le64_bytes(wire);

		uint64_t got_nid = decoded & KFS_NID_MASK;
		uint16_t got_gen = (uint16_t)(decoded >> KFS_NID_GEN_SHIFT);

		if (got_nid != cases[i].exp_nid || got_gen != cases[i].exp_gen)
			fail("48-bit NID + 16-bit gen round-trip mismatch");

		/* Verify kfs_format.h's own pack/unpack helpers match wire format */
		uint64_t hdr_packed = kfs_nid_gen_pack(cases[i].nid,
						       (uint16_t)(cases[i].gen32 & 0xFFFFU));
		if (hdr_packed != packed ||
		    kfs_nid_gen_nid(hdr_packed) != cases[i].exp_nid ||
		    kfs_nid_gen_gen(hdr_packed) != cases[i].exp_gen)
			fail("kfs_nid_gen_* helper mismatch");

		/* Verify wire byte ordering: gen must live in bytes [6..7] LE */
		if (wire[6] != (uint8_t)(cases[i].exp_gen & 0xFFU) ||
		    wire[7] != (uint8_t)((cases[i].exp_gen >> 8) & 0xFFU))
			fail("nid_gen wire bytes [6..7] do not match LE gen16");
	}
}

static void test_ssa_ofs_flags_packing(void)
{
	const uint64_t ofs_mask = (1ULL << 56) - 1;
	struct {
		uint64_t ofs;
		uint8_t type;
	} cases[] = {
		{ 0ULL,                 0U    },
		{ 1ULL,                 1U    },
		{ ofs_mask,             0xFFU },
		{ 0x0011223344556677ULL, 0xA5U },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		uint64_t packed = (cases[i].ofs & ofs_mask) |
			((uint64_t)cases[i].type << 56);
		uint8_t wire[8];
		write_le64_bytes(wire, packed);
		uint64_t decoded = read_le64_bytes(wire);

		if ((decoded & ofs_mask) != cases[i].ofs ||
		    (uint8_t)(decoded >> 56) != cases[i].type ||
		    wire[7] != cases[i].type)
			fail("kfs_ssa_entry ofs_and_flags bit-packing mismatch");

		uint64_t hdr_packed = kfs_ssa_pack(cases[i].ofs, cases[i].type);
		if (hdr_packed != packed ||
		    kfs_ssa_ofs(hdr_packed) != cases[i].ofs ||
		    kfs_ssa_type(hdr_packed) != cases[i].type)
			fail("kfs_ssa_* helper mismatch");
	}
}

static void test_endian_and_seed_helpers(void)
{
	if (kfs_bswap16(0x1234U) != 0x3412U)
		fail("kfs_bswap16 failed");
	if (kfs_bswap32(0x12345678U) != 0x78563412U)
		fail("kfs_bswap32 failed");
	if (kfs_bswap64(0x0123456789ABCDEFULL) != 0xEFCDAB8967452301ULL)
		fail("kfs_bswap64 failed");

	if (kfs_le16_to_cpu(kfs_cpu_to_le16(0xBEEFU)) != 0xBEEFU)
		fail("kfs le16 round-trip failed");
	if (kfs_le32_to_cpu(kfs_cpu_to_le32(0xDEADBEEFU)) != 0xDEADBEEFU)
		fail("kfs le32 round-trip failed");
	if (kfs_le64_to_cpu(kfs_cpu_to_le64(0x0123456789ABCDEFULL)) !=
	    0x0123456789ABCDEFULL)
		fail("kfs le64 round-trip failed");

	if (kfs_data_csum_seed(0xAABBCCDDEEFF0011ULL) !=
	    (0xEEFF0011U ^ 0xAABBCCDDU))
		fail("kfs_data_csum_seed fold mismatch");

#ifdef __linux__
	/* Ensure ioctl numbers are distinct and non-zero */
	unsigned long iocs[] = {
		KFS_IOC_CHECKPOINT,
		KFS_IOC_SCRUB_START,
		KFS_IOC_GC_RUN,
		KFS_IOC_GET_STATS,
		KFS_IOC_SHUTDOWN,
	};
	for (size_t i = 0; i < sizeof(iocs) / sizeof(iocs[0]); i++) {
		if (iocs[i] == 0)
			fail("zero ioctl command");
		for (size_t j = i + 1; j < sizeof(iocs) / sizeof(iocs[0]); j++) {
			if (iocs[i] == iocs[j])
				fail("duplicate ioctl command");
		}
	}
#endif
}

static void test_zero_padding_meta_hdr(void)
{
	struct kfs_meta_hdr h;
	uint8_t zeros[sizeof(h)];

	memset(&h, 0xA5, sizeof(h));
	memset(zeros, 0, sizeof(zeros));

	h.magic = 0;
	h.blk_type = 0;
	h.flags = 0;
	h.cp_ver = 0;
	h.blk_addr = 0;
	h.next_blkaddr = 0;
	h.owner_nid = 0;
	h.csum = 0;
	h.tx_id = 0;
	h.tx_seq = 0;
	h.tx_total = 0;

	if (memcmp(&h, zeros, sizeof(h)) != 0)
		fail("struct kfs_meta_hdr contains hidden compiler padding");
}

static void test_zero_padding_entries(void)
{
	struct kfs_sit_entry sit;
	struct kfs_nit_entry nit;
	struct kfs_ssa_entry ssa;
	struct kfs_extent ext;
	struct kfs_ext_idx idx;
	struct kfs_ext_node_hdr nhdr;
	struct kfs_curseg_disk cs;
	uint8_t zeros[128];

	memset(zeros, 0, sizeof(zeros));

	memset(&sit, 0xA5, sizeof(sit));
	sit.valid_blocks = 0;
	sit.seg_type = 0;
	sit.state = 0;
	sit.flags = 0;
	sit.mtime = 0;
	sit.ssa_csum = 0;
	sit.seal_cp_ver = 0;
	memset(sit.valid_bitmap, 0, sizeof(sit.valid_bitmap));
	if (memcmp(&sit, zeros, sizeof(sit)) != 0)
		fail("struct kfs_sit_entry contains hidden compiler padding");

	memset(&nit, 0xA5, sizeof(nit));
	nit.ino = 0;
	nit.blk_addr = 0;
	nit.gen = 0;
	nit.flags = 0;
	if (memcmp(&nit, zeros, sizeof(nit)) != 0)
		fail("struct kfs_nit_entry contains hidden compiler padding");

	memset(&ssa, 0xA5, sizeof(ssa));
	ssa.nid = 0;
	ssa.ofs_and_flags = 0;
	if (memcmp(&ssa, zeros, sizeof(ssa)) != 0)
		fail("struct kfs_ssa_entry contains hidden compiler padding");

	memset(&ext, 0xA5, sizeof(ext));
	ext.logical_blk = 0;
	ext.physical_blk = 0;
	ext.len = 0;
	ext.flags = 0;
	ext.csum_off = 0;
	ext.csum_nid_gen = 0;
	if (memcmp(&ext, zeros, sizeof(ext)) != 0)
		fail("struct kfs_extent contains hidden compiler padding");

	memset(&idx, 0xA5, sizeof(idx));
	idx.logical_blk = 0;
	idx.child_nid_gen = 0;
	if (memcmp(&idx, zeros, sizeof(idx)) != 0)
		fail("struct kfs_ext_idx contains hidden compiler padding");

	memset(&nhdr, 0xA5, sizeof(nhdr));
	nhdr.level = 0;
	nhdr.entries = 0;
	nhdr.max_entries = 0;
	nhdr.flags = 0;
	nhdr.owner_ino = 0;
	nhdr.prev_nid = 0;
	nhdr.next_nid = 0;
	if (memcmp(&nhdr, zeros, sizeof(nhdr)) != 0)
		fail("struct kfs_ext_node_hdr contains hidden compiler padding");

	memset(&cs, 0xA5, sizeof(cs));
	cs.segno = 0;
	cs.next_blkoff = 0;
	cs.flags = 0;
	cs.reserved = 0;
	if (memcmp(&cs, zeros, sizeof(cs)) != 0)
		fail("struct kfs_curseg_disk contains hidden compiler padding");
}

static void test_magic_constants(void)
{
	if (KFS_MAGIC_SB != 0x4B465331U)
		fail("KFS_MAGIC_SB != 0x4B465331U");
	if (KFS_MAGIC_META != 0x4B4D4554U)
		fail("KFS_MAGIC_META != 0x4B4D4554U");
}

int main(void)
{
	test_nid_gen_packing();
	test_ssa_ofs_flags_packing();
	test_endian_and_seed_helpers();
	test_zero_padding_meta_hdr();
	test_zero_padding_entries();
	test_magic_constants();

	if (failures) {
		fprintf(stderr, "abi_audit: %d failure(s)\n", failures);
		return EXIT_FAILURE;
	}

	printf("abi_audit: all static & runtime ABI checks passed\n");
	return EXIT_SUCCESS;
}
