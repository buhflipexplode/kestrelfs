// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS checksum and directory-hash primitives.
 *
 * Metadata blocks use UUID-seeded XXH64 over [0..39] || [48..4095], skipping
 * kfs_meta_hdr.csum without mutating caller buffers. Data blocks use seeded
 * CRC32C per 4 KiB block, and MLHT directories use SipHash-2-4 keyed by the
 * superblock hash_seed mixed with each directory's per-inode salt.
 */

#include <linux/crc32c.h>
#include <linux/siphash.h>
#include <linux/xxhash.h>

#include "kfs.h"

u64 kfs_derive_csum_seed(const u8 uuid[16])
{
	return xxh64(uuid, 16, 0);
}

u64 kfs_sb_csum(const struct kfs_super_block *sb)
{
	return xxh64(sb, KFS_SB_CSUM_OFFSET, le64_to_cpu(sb->csum_seed));
}

bool kfs_sb_verify_csum(const struct kfs_super_block *sb)
{
	u64 seed = le64_to_cpu(sb->csum_seed);

	if (seed != kfs_derive_csum_seed(sb->uuid))
		return false;

	return le64_to_cpu(sb->csum) == xxh64(sb, KFS_SB_CSUM_OFFSET, seed);
}

u64 kfs_meta_csum(u64 csum_seed, const void *blk)
{
	struct xxh64_state st;
	const u8 *p = blk;

	/*
	 * Stream [0..39] then [48..4095] so verification stays lock-free and
	 * never requires zeroing hdr.csum in a shared folio.
	 */
	xxh64_reset(&st, csum_seed);
	xxh64_update(&st, p, KFS_META_CSUM_OFF);
	xxh64_update(&st, p + KFS_META_CSUM_END,
		     KFS_BLOCK_SIZE - KFS_META_CSUM_END);
	return xxh64_digest(&st);
}

void kfs_meta_set_csum(u64 csum_seed, void *blk)
{
	struct kfs_meta_hdr *hdr = blk;

	hdr->csum = cpu_to_le64(kfs_meta_csum(csum_seed, blk));
}

bool kfs_meta_verify(u64 csum_seed, const void *blk,
		     u16 expected_type, u64 expected_blkaddr)
{
	const struct kfs_meta_hdr *hdr = blk;
	u16 blk_type;

	if (le32_to_cpu(hdr->magic) != KFS_MAGIC_META)
		return false;

	blk_type = le16_to_cpu(hdr->blk_type);
	if (blk_type < KFS_BLK_CP_HDR || blk_type > KFS_BLK_TX_DENTRY ||
	    blk_type == KFS_BLK_CP_SSA)
		return false;
	if (expected_type != 0 && blk_type != expected_type)
		return false;
	if (expected_blkaddr != KFS_NULL_BLKADDR &&
	    le64_to_cpu(hdr->blk_addr) != expected_blkaddr)
		return false;

	return le64_to_cpu(hdr->csum) == kfs_meta_csum(csum_seed, blk);
}

u64 kfs_ssa_pair_csum(u64 csum_seed, const struct kfs_ssa_entry *entries)
{
	return xxh64(entries, KFS_SSA_BLOCKS_PER_SEG * KFS_BLOCK_SIZE,
		     csum_seed);
}

void kfs_pack_csum_init(struct xxh64_state *st, u64 csum_seed)
{
	xxh64_reset(st, csum_seed);
}

void kfs_pack_csum_update(struct xxh64_state *st, const void *blk)
{
	xxh64_update(st, blk, KFS_BLOCK_SIZE);
}

u64 kfs_pack_csum_final(const struct xxh64_state *st)
{
	return xxh64_digest(st);
}

u32 kfs_data_csum(u64 csum_seed, const void *blk)
{
	return crc32c(kfs_data_csum_seed(csum_seed), blk, KFS_BLOCK_SIZE);
}

u32 kfs_dir_hash(const siphash_key_t *sb_key, u32 dir_seed,
		 const char *name, size_t len)
{
	siphash_key_t key;

	key.key[0] = sb_key->key[0] ^ (u64)dir_seed;
	key.key[1] = sb_key->key[1] ^ ((u64)dir_seed << 32);
	return (u32)siphash(name, len, &key);
}
