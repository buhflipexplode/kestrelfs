/* SPDX-License-Identifier: 0BSD */
/*
 * Standalone 0BSD checksum and directory-hash primitives for KestrelFS.
 *
 * Bit-for-bit identical to kernel/csum.c and Linux 6.12's xxh64(), crc32c(),
 * and siphash(). In particular, Linux's crc32c(seed, buf, len) computes raw
 * reflected Castagnoli (poly 0x82F63B78) without initial or final ~0 XOR.
 */
#include <string.h>

#include "kestrel.h"

/* Unaligned little-endian loads, safe on strict-alignment targets. */
static inline uint16_t load_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t load_le32(const uint8_t *p)
{
	return (uint32_t)p[0] |
	       ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static inline uint64_t load_le64(const uint8_t *p)
{
	return (uint64_t)p[0] |
	       ((uint64_t)p[1] << 8) |
	       ((uint64_t)p[2] << 16) |
	       ((uint64_t)p[3] << 24) |
	       ((uint64_t)p[4] << 32) |
	       ((uint64_t)p[5] << 40) |
	       ((uint64_t)p[6] << 48) |
	       ((uint64_t)p[7] << 56);
}

static inline uint64_t rotl64(uint64_t x, unsigned int r)
{
	return (x << r) | (x >> (64U - r));
}

/* ---- XXH64 ---- */

static const uint64_t XXH_P1 = 11400714785074694791ULL;
static const uint64_t XXH_P2 = 14029467366897019727ULL;
static const uint64_t XXH_P3 =  1609587929392839161ULL;
static const uint64_t XXH_P4 =  9650029242287828579ULL;
static const uint64_t XXH_P5 =  2870177450012600261ULL;

static inline uint64_t xxh64_round(uint64_t acc, uint64_t input)
{
	acc += input * XXH_P2;
	acc = rotl64(acc, 31);
	acc *= XXH_P1;
	return acc;
}

static inline uint64_t xxh64_merge_round(uint64_t acc, uint64_t val)
{
	val = xxh64_round(0, val);
	acc ^= val;
	acc = acc * XXH_P1 + XXH_P4;
	return acc;
}

static uint64_t xxh64_finalize(uint64_t h64, const uint8_t *p,
			       const uint8_t *end)
{
	while (p + 8 <= end) {
		h64 ^= xxh64_round(0, load_le64(p));
		h64 = rotl64(h64, 27) * XXH_P1 + XXH_P4;
		p += 8;
	}
	if (p + 4 <= end) {
		h64 ^= (uint64_t)load_le32(p) * XXH_P1;
		h64 = rotl64(h64, 23) * XXH_P2 + XXH_P3;
		p += 4;
	}
	while (p < end) {
		h64 ^= (uint64_t)(*p) * XXH_P5;
		h64 = rotl64(h64, 11) * XXH_P1;
		p++;
	}

	h64 ^= h64 >> 33;
	h64 *= XXH_P2;
	h64 ^= h64 >> 29;
	h64 *= XXH_P3;
	h64 ^= h64 >> 32;
	return h64;
}

uint64_t kfs_xxh64(const void *input, size_t len, uint64_t seed)
{
	const uint8_t *p = (const uint8_t *)input;
	const uint8_t *const end = p + len;
	uint64_t h64;

	if (len >= 32) {
		const uint8_t *const limit = end - 32;
		uint64_t v1 = seed + XXH_P1 + XXH_P2;
		uint64_t v2 = seed + XXH_P2;
		uint64_t v3 = seed;
		uint64_t v4 = seed - XXH_P1;

		do {
			v1 = xxh64_round(v1, load_le64(p));      p += 8;
			v2 = xxh64_round(v2, load_le64(p));      p += 8;
			v3 = xxh64_round(v3, load_le64(p));      p += 8;
			v4 = xxh64_round(v4, load_le64(p));      p += 8;
		} while (p <= limit);

		h64 = rotl64(v1, 1) + rotl64(v2, 7) +
		      rotl64(v3, 12) + rotl64(v4, 18);
		h64 = xxh64_merge_round(h64, v1);
		h64 = xxh64_merge_round(h64, v2);
		h64 = xxh64_merge_round(h64, v3);
		h64 = xxh64_merge_round(h64, v4);
	} else {
		h64 = seed + XXH_P5;
	}

	h64 += (uint64_t)len;
	return xxh64_finalize(h64, p, end);
}

void kfs_xxh64_reset(struct kfs_xxh64_state *st, uint64_t seed)
{
	memset(st, 0, sizeof(*st));
	st->v1 = seed + XXH_P1 + XXH_P2;
	st->v2 = seed + XXH_P2;
	st->v3 = seed;
	st->v4 = seed - XXH_P1;
}

void kfs_xxh64_update(struct kfs_xxh64_state *st, const void *input, size_t len)
{
	const uint8_t *p = (const uint8_t *)input;
	const uint8_t *const end = p + len;

	if (!input || len == 0)
		return;

	st->total_len += (uint64_t)len;

	if (st->memsize + len < 32U) {
		memcpy((uint8_t *)st->mem64 + st->memsize, p, len);
		st->memsize += (uint32_t)len;
		return;
	}

	if (st->memsize > 0) {
		const uint8_t *m = (const uint8_t *)st->mem64;
		size_t fill = 32U - st->memsize;

		memcpy((uint8_t *)st->mem64 + st->memsize, p, fill);
		st->v1 = xxh64_round(st->v1, load_le64(m));
		st->v2 = xxh64_round(st->v2, load_le64(m + 8));
		st->v3 = xxh64_round(st->v3, load_le64(m + 16));
		st->v4 = xxh64_round(st->v4, load_le64(m + 24));
		p += fill;
		st->memsize = 0;
	}

	if (p + 32 <= end) {
		const uint8_t *const limit = end - 32;
		uint64_t v1 = st->v1;
		uint64_t v2 = st->v2;
		uint64_t v3 = st->v3;
		uint64_t v4 = st->v4;

		do {
			v1 = xxh64_round(v1, load_le64(p));      p += 8;
			v2 = xxh64_round(v2, load_le64(p));      p += 8;
			v3 = xxh64_round(v3, load_le64(p));      p += 8;
			v4 = xxh64_round(v4, load_le64(p));      p += 8;
		} while (p <= limit);

		st->v1 = v1;
		st->v2 = v2;
		st->v3 = v3;
		st->v4 = v4;
	}

	if (p < end) {
		size_t rem = (size_t)(end - p);
		memcpy(st->mem64, p, rem);
		st->memsize = (uint32_t)rem;
	}
}

uint64_t kfs_xxh64_digest(const struct kfs_xxh64_state *st)
{
	const uint8_t *p = (const uint8_t *)st->mem64;
	const uint8_t *const end = p + st->memsize;
	uint64_t h64;

	if (st->total_len >= 32) {
		h64 = rotl64(st->v1, 1) + rotl64(st->v2, 7) +
		      rotl64(st->v3, 12) + rotl64(st->v4, 18);
		h64 = xxh64_merge_round(h64, st->v1);
		h64 = xxh64_merge_round(h64, st->v2);
		h64 = xxh64_merge_round(h64, st->v3);
		h64 = xxh64_merge_round(h64, st->v4);
	} else {
		h64 = st->v3 + XXH_P5;
	}

	h64 += st->total_len;
	return xxh64_finalize(h64, p, end);
}

/* ---- Castagnoli CRC32C (raw, matching Linux lib/libcrc32c.c) ---- */

#define KFS_CRC32C_POLY 0x82F63B78U

static uint32_t crc32c_table[256];
static bool crc32c_ready;

static void crc32c_init_table(void)
{
	for (uint32_t i = 0; i < 256; i++) {
		uint32_t c = i;
		for (int b = 0; b < 8; b++)
			c = (c >> 1) ^ ((c & 1U) ? KFS_CRC32C_POLY : 0U);
		crc32c_table[i] = c;
	}
	crc32c_ready = true;
}

uint32_t kfs_crc32c_raw(uint32_t seed, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	uint32_t crc = seed;

	if (!crc32c_ready)
		crc32c_init_table();

	while (len--)
		crc = (crc >> 8) ^ crc32c_table[(crc ^ *p++) & 0xFFU];

	return crc;
}

/* ---- SipHash-2-4 (matching Linux lib/siphash.c) ---- */

#define SIPROUND do { \
	v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32); \
	v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2; \
	v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0; \
	v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32); \
} while (0)

uint64_t kfs_siphash24(const void *data, size_t len, uint64_t k0, uint64_t k1)
{
	const uint8_t *p = (const uint8_t *)data;
	const uint8_t *const end = p + (len & ~(size_t)7U);
	const size_t left = len & 7U;
	uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
	uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
	uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
	uint64_t v3 = 0x7465646279746573ULL ^ k1;
	uint64_t b = ((uint64_t)len) << 56;

	for (; p != end; p += 8) {
		uint64_t m = load_le64(p);
		v3 ^= m;
		SIPROUND;
		SIPROUND;
		v0 ^= m;
	}

	switch (left) {
	case 7: b |= ((uint64_t)end[6]) << 48; /* fall through */
	case 6: b |= ((uint64_t)end[5]) << 40; /* fall through */
	case 5: b |= ((uint64_t)end[4]) << 32; /* fall through */
	case 4: b |= (uint64_t)load_le32(end); break;
	case 3: b |= ((uint64_t)end[2]) << 16; /* fall through */
	case 2: b |= (uint64_t)load_le16(end); break;
	case 1: b |= (uint64_t)end[0]; break;
	default: break;
	}

	v3 ^= b;
	SIPROUND;
	SIPROUND;
	v0 ^= b;

	v2 ^= 0xffULL;
	SIPROUND;
	SIPROUND;
	SIPROUND;
	SIPROUND;

	return (v0 ^ v1) ^ (v2 ^ v3);
}

/* ---- KestrelFS Checksum Wrappers (mirroring kernel/csum.c) ---- */

uint64_t kfs_derive_csum_seed(const uint8_t uuid[16])
{
	return kfs_xxh64(uuid, 16, 0);
}

uint64_t kfs_sb_csum(const struct kfs_super_block *sb)
{
	return kfs_xxh64(sb, KFS_SB_CSUM_OFFSET, kfs_le64_to_cpu(sb->csum_seed));
}

bool kfs_sb_verify_csum(const struct kfs_super_block *sb)
{
	uint64_t seed = kfs_le64_to_cpu(sb->csum_seed);

	if (seed != kfs_derive_csum_seed(sb->uuid))
		return false;
	return kfs_le64_to_cpu(sb->csum) ==
	       kfs_xxh64(sb, KFS_SB_CSUM_OFFSET, seed);
}

uint64_t kfs_meta_csum(uint64_t csum_seed, const void *blk)
{
	struct kfs_xxh64_state st;
	const uint8_t *p = (const uint8_t *)blk;

	kfs_xxh64_reset(&st, csum_seed);
	kfs_xxh64_update(&st, p, KFS_META_CSUM_OFF);
	kfs_xxh64_update(&st, p + KFS_META_CSUM_END,
			 KFS_BLOCK_SIZE - KFS_META_CSUM_END);
	return kfs_xxh64_digest(&st);
}

void kfs_meta_set_csum(uint64_t csum_seed, void *blk)
{
	struct kfs_meta_hdr *hdr = (struct kfs_meta_hdr *)blk;

	hdr->csum = kfs_cpu_to_le64(kfs_meta_csum(csum_seed, blk));
}

bool kfs_meta_verify(uint64_t csum_seed, const void *blk,
		     uint16_t expected_type, uint64_t expected_blkaddr)
{
	const struct kfs_meta_hdr *hdr = (const struct kfs_meta_hdr *)blk;
	uint16_t blk_type;

	if (kfs_le32_to_cpu(hdr->magic) != KFS_MAGIC_META)
		return false;

	blk_type = kfs_le16_to_cpu(hdr->blk_type);
	if (blk_type < KFS_BLK_CP_HDR || blk_type > KFS_BLK_TX_DENTRY ||
	    blk_type == KFS_BLK_CP_SSA)
		return false;
	if (expected_type != 0 && blk_type != expected_type)
		return false;
	if (expected_blkaddr != KFS_NULL_BLKADDR &&
	    kfs_le64_to_cpu(hdr->blk_addr) != expected_blkaddr)
		return false;

	return kfs_le64_to_cpu(hdr->csum) == kfs_meta_csum(csum_seed, blk);
}

uint64_t kfs_ssa_pair_csum(uint64_t csum_seed,
			   const struct kfs_ssa_entry *entries)
{
	return kfs_xxh64(entries, KFS_SSA_BLOCKS_PER_SEG * KFS_BLOCK_SIZE,
			 csum_seed);
}

void kfs_pack_csum_init(struct kfs_xxh64_state *st, uint64_t csum_seed)
{
	kfs_xxh64_reset(st, csum_seed);
}

void kfs_pack_csum_update(struct kfs_xxh64_state *st, const void *blk)
{
	kfs_xxh64_update(st, blk, KFS_BLOCK_SIZE);
}

uint64_t kfs_pack_csum_final(const struct kfs_xxh64_state *st)
{
	return kfs_xxh64_digest(st);
}

uint32_t kfs_data_csum(uint64_t csum_seed, const void *blk)
{
	return kfs_crc32c_raw(kfs_data_csum_seed(csum_seed),
			      blk, KFS_BLOCK_SIZE);
}

uint32_t kfs_dir_hash(const uint64_t hash_seed[2], uint32_t dir_seed,
		      const char *name, size_t len)
{
	uint64_t k0 = hash_seed[0] ^ (uint64_t)dir_seed;
	uint64_t k1 = hash_seed[1] ^ ((uint64_t)dir_seed << 32);

	return (uint32_t)kfs_siphash24(name, len, k0, k1);
}
