/* SPDX-License-Identifier: 0BSD */
/*
 * libkestrel — Userspace library and portable read-only reader for KestrelFS.
 *
 * Shared by mkfs.kestrel, dump.kestrel, fsck.kestrel, tune.kestrel, and
 * resize.kestrel. Every checksum, endian conversion, and on-disk geometry
 * calculation matches the Linux 6.12 kernel module bit-for-bit.
 */
#ifndef _LIBKESTREL_H
#define _LIBKESTREL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "kfs_format.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KFS_PROGS_VERSION	"1.0.0"

/* Streaming XXH64 state (layout-independent pure 0BSD implementation). */
struct kfs_xxh64_state {
	uint64_t total_len;
	uint64_t v1;
	uint64_t v2;
	uint64_t v3;
	uint64_t v4;
	uint64_t mem64[4];
	uint32_t memsize;
};

/*
 * Checksum and directory-hash primitives (csum.c).
 * Must match kernel/csum.c and Linux 6.12 lib/{xxhash,libcrc32c,siphash}.c.
 */
uint64_t kfs_xxh64(const void *input, size_t len, uint64_t seed);
void kfs_xxh64_reset(struct kfs_xxh64_state *st, uint64_t seed);
void kfs_xxh64_update(struct kfs_xxh64_state *st, const void *input, size_t len);
uint64_t kfs_xxh64_digest(const struct kfs_xxh64_state *st);

uint32_t kfs_crc32c_raw(uint32_t seed, const void *buf, size_t len);
uint64_t kfs_siphash24(const void *data, size_t len, uint64_t k0, uint64_t k1);

uint64_t kfs_derive_csum_seed(const uint8_t uuid[16]);
uint64_t kfs_sb_csum(const struct kfs_super_block *sb);
bool kfs_sb_verify_csum(const struct kfs_super_block *sb);

uint64_t kfs_meta_csum(uint64_t csum_seed, const void *blk);
void kfs_meta_set_csum(uint64_t csum_seed, void *blk);
bool kfs_meta_verify(uint64_t csum_seed, const void *blk,
		     uint16_t expected_type, uint64_t expected_blkaddr);

uint64_t kfs_ssa_pair_csum(uint64_t csum_seed,
			   const struct kfs_ssa_entry *entries);

void kfs_pack_csum_init(struct kfs_xxh64_state *st, uint64_t csum_seed);
void kfs_pack_csum_update(struct kfs_xxh64_state *st, const void *blk);
uint64_t kfs_pack_csum_final(const struct kfs_xxh64_state *st);

uint32_t kfs_data_csum(uint64_t csum_seed, const void *blk);
uint32_t kfs_dir_hash(const uint64_t hash_seed[2], uint32_t dir_seed,
		      const char *name, size_t len);

/*
 * Little-endian bitops and on-disk geometry helpers.
 */
static inline bool kfs_bit_test(const uint8_t *bm, size_t bit)
{
	return (bm[bit >> 3] & (uint8_t)(1U << (bit & 7U))) != 0;
}

static inline void kfs_bit_set(uint8_t *bm, size_t bit)
{
	bm[bit >> 3] |= (uint8_t)(1U << (bit & 7U));
}

static inline void kfs_bit_clear(uint8_t *bm, size_t bit)
{
	bm[bit >> 3] &= (uint8_t)~(1U << (bit & 7U));
}

static inline uint64_t kfs_div_round_up(uint64_t n, uint64_t d)
{
	return (n + d - 1ULL) / d;
}

static inline uint32_t kfs_sit_blocks_per_slot(const struct kfs_super_block *sb)
{
	return (kfs_le32_to_cpu(sb->segment_count_sit) / 2U) *
	       KFS_BLOCKS_PER_SEG;
}

static inline uint32_t kfs_nit_blocks_per_slot(const struct kfs_super_block *sb)
{
	return (kfs_le32_to_cpu(sb->segment_count_nit) / 2U) *
	       KFS_BLOCKS_PER_SEG;
}

static inline uint64_t kfs_cp_pack_blkaddr(const struct kfs_super_block *sb,
					   int pack_idx)
{
	uint64_t base = kfs_le64_to_cpu(sb->cp_blkaddr);
	uint64_t half_blks =
		(uint64_t)(kfs_le32_to_cpu(sb->segment_count_cp) / 2U) *
		KFS_BLOCKS_PER_SEG;
	return base + ((pack_idx & 1) ? half_blks : 0ULL);
}

static inline uint64_t kfs_sit_blkaddr(const struct kfs_super_block *sb,
				       uint32_t sit_blk_idx, int slot)
{
	return kfs_le64_to_cpu(sb->sit_blkaddr) +
	       (slot ? (uint64_t)kfs_sit_blocks_per_slot(sb) : 0ULL) +
	       sit_blk_idx;
}

static inline uint64_t kfs_nit_blkaddr(const struct kfs_super_block *sb,
				       uint32_t nit_blk_idx, int slot)
{
	return kfs_le64_to_cpu(sb->nit_blkaddr) +
	       (slot ? (uint64_t)kfs_nit_blocks_per_slot(sb) : 0ULL) +
	       nit_blk_idx;
}

static inline uint64_t kfs_seg_to_blkaddr(const struct kfs_super_block *sb,
					  uint64_t segno)
{
	return kfs_le64_to_cpu(sb->main_blkaddr) +
	       (segno << KFS_BLOCKS_PER_SEG_SHIFT);
}

static inline uint64_t kfs_blkaddr_to_seg(const struct kfs_super_block *sb,
					  uint64_t blkaddr)
{
	return (blkaddr - kfs_le64_to_cpu(sb->main_blkaddr)) >>
	       KFS_BLOCKS_PER_SEG_SHIFT;
}

static inline uint16_t kfs_blkaddr_to_off(const struct kfs_super_block *sb,
					  uint64_t blkaddr)
{
	return (uint16_t)((blkaddr - kfs_le64_to_cpu(sb->main_blkaddr)) &
			  (KFS_BLOCKS_PER_SEG - 1U));
}

static inline bool kfs_is_valid_main_blk(const struct kfs_super_block *sb,
					 uint64_t blkaddr)
{
	uint64_t start = kfs_le64_to_cpu(sb->main_blkaddr);
	uint64_t end = start + (kfs_le64_to_cpu(sb->segment_count_main) <<
				KFS_BLOCKS_PER_SEG_SHIFT);
	return blkaddr >= start && blkaddr < end;
}

static inline bool kfs_curseg_is_active(uint32_t active_heads, uint32_t h)
{
	if (h >= KFS_MAX_CURSEGS)
		return false;
	if (active_heads >= 6U)
		return true;
	if (active_heads == 4U)
		return h == CURSEG_HOT_DATA || h == CURSEG_WARM_DATA ||
		       h == CURSEG_HOT_NODE || h == CURSEG_WARM_NODE;
	if (active_heads == 2U)
		return h == CURSEG_HOT_DATA || h == CURSEG_HOT_NODE;
	return false;
}

static inline uint64_t kfs_dir_level_blk(uint32_t level, uint32_t hash,
					 uint32_t probe)
{
	uint64_t nbuckets = 1ULL << level;
	return (nbuckets - 1ULL) + (((uint64_t)hash + probe) & (nbuckets - 1ULL));
}

static inline uint16_t kfs_name_slots(size_t name_len)
{
	return (uint16_t)((name_len + KFS_DIR_SLOT_LEN - 1U) / KFS_DIR_SLOT_LEN);
}

static inline uint32_t kfs_inline_front_cap(const struct kfs_inode *inode)
{
	uint32_t xlen = kfs_le32_to_cpu(inode->inline_xattr_len);
	if (xlen > KFS_INODE_PAYLOAD_SIZE)
		return 0;
	return KFS_INODE_PAYLOAD_SIZE - xlen;
}

/*
 * Block device and image file I/O abstraction (io.c).
 * Supports single conventional devices/images and 1+1 companion meta devices.
 */
struct kfs_dev {
	int      data_fd;
	int      meta_fd;	/* -1 if metadata shares data_fd */
	uint64_t data_bytes;
	uint64_t meta_bytes;
	bool     is_blkdev;
	bool     meta_is_blkdev;
	bool     is_zoned;
	uint64_t zone_size_bytes;
	uint32_t nr_zones;
	uint32_t nr_conv_zones;
	bool     read_only;
};

int kfs_dev_open(struct kfs_dev *dev, const char *data_path,
		 const char *meta_path, bool read_only);
int kfs_dev_open_create(struct kfs_dev *dev, const char *data_path,
			const char *meta_path, uint64_t create_bytes);
void kfs_dev_close(struct kfs_dev *dev);

int kfs_dev_pread(const struct kfs_dev *dev, bool is_meta,
		  void *buf, size_t len, uint64_t off);
int kfs_dev_pwrite(const struct kfs_dev *dev, bool is_meta,
		   const void *buf, size_t len, uint64_t off);
int kfs_dev_read_blk(const struct kfs_dev *dev, bool is_meta,
		     uint64_t blkaddr, void *buf);
int kfs_dev_write_blk(const struct kfs_dev *dev, bool is_meta,
		      uint64_t blkaddr, const void *buf);
int kfs_dev_sync(const struct kfs_dev *dev);
int kfs_dev_discard(const struct kfs_dev *dev, bool is_meta,
		    uint64_t start_bytes, uint64_t len_bytes);

int kfs_sb_read_slot(const struct kfs_dev *dev, int slot,
		     struct kfs_super_block *sb_out);
int kfs_sb_read_best(const struct kfs_dev *dev, struct kfs_super_block *sb_out,
		     int *slot_used);
int kfs_sb_write_all(const struct kfs_dev *dev,
		     const struct kfs_super_block *sb);

int kfs_pread_all(int fd, void *buf, size_t len, uint64_t off);
int kfs_pwrite_all(int fd, const void *buf, size_t len, uint64_t off);
int kfs_read_blk(int fd, uint64_t blkaddr, void *buf);
int kfs_write_blk(int fd, uint64_t blkaddr, const void *buf);
int kfs_dev_size(int fd, uint64_t *bytes_out);

bool kfs_sb_validate_geometry(const struct kfs_super_block *sb,
			      uint64_t dev_bytes, char *errbuf, size_t errlen);
bool kfs_sb_has_tail_mirror(const struct kfs_super_block *sb);
uint64_t kfs_sb2_blkaddr(const struct kfs_super_block *sb);
int kfs_sb_write_mirror(int fd, const struct kfs_super_block *sb, int mirror);

bool kfs_valid_utf8_name(const uint8_t *s, size_t len);
uint8_t kfs_mode_to_ftype(uint32_t mode);

int kfs_uuid_generate(uint8_t uuid[16]);
void kfs_uuid_format(const uint8_t uuid[16], char out[37]);
int kfs_uuid_parse(const char *str, uint8_t uuid[16]);
int kfs_random_bytes(void *buf, size_t len);

/*
 * Portable read-only volume, directory, file, and xattr reader (reader.c).
 */
struct kfs_vol {
	struct kfs_dev         dev;
	bool                   owns_dev;
	struct kfs_super_block sb;
	int                    sb_slot;
	struct kfs_checkpoint  cp;
	struct kfs_cp_ftr      cp_ftr;
	int                    active_cp_pack;
	uint64_t               csum_seed;
	uint64_t               hash_seed[2];
	uint8_t               *sit_ver_bitmap;
	uint8_t               *nit_ver_bitmap;
	uint32_t               sit_ver_bitmap_bytes;
	uint32_t               nit_ver_bitmap_bytes;
	struct kfs_ssa_entry  *active_ssa[KFS_MAX_CURSEGS];
	uint64_t              *orphans;
	uint32_t               orphan_count;
};

int kfs_vol_open(struct kfs_vol *vol, const char *data_path,
		 const char *meta_path);
int kfs_vol_open_dev(struct kfs_vol *vol, const struct kfs_dev *dev);
void kfs_vol_close(struct kfs_vol *vol);

int kfs_vol_read_cp_pack(const struct kfs_dev *dev,
			 const struct kfs_super_block *sb,
			 int pack_idx,
			 struct kfs_checkpoint *cp_out,
			 struct kfs_cp_ftr *ftr_out,
			 struct kfs_ssa_entry *ssa_out,
			 uint8_t **sit_bm_out,
			 uint8_t **nit_bm_out,
			 uint64_t **orphans_out,
			 uint32_t *orphan_cnt_out);

int kfs_vol_read_nit(const struct kfs_vol *vol, uint64_t nid,
		     struct kfs_nit_entry *out);
int kfs_vol_read_sit(const struct kfs_vol *vol, uint64_t segno,
		     struct kfs_sit_entry *out);
int kfs_vol_read_ssa(const struct kfs_vol *vol, uint64_t segno,
		     struct kfs_ssa_entry entries[KFS_SSA_ENTRIES_PER_SEG],
		     bool *from_cp_out);
int kfs_vol_read_inode(const struct kfs_vol *vol, uint64_t ino,
		       struct kfs_inode *out);

int kfs_vol_ext_lookup(const struct kfs_vol *vol,
		       const struct kfs_inode *inode,
		       uint64_t logical_blk,
		       struct kfs_extent *out,
		       bool *found);
int kfs_vol_read_data_block(const struct kfs_vol *vol,
			    const struct kfs_inode *inode,
			    uint64_t logical_blk,
			    void *buf,
			    bool verify_csum);
ssize_t kfs_vol_read_file(const struct kfs_vol *vol,
			  const struct kfs_inode *inode,
			  void *buf, size_t len, uint64_t offset,
			  bool verify_csum);
int kfs_vol_read_symlink(const struct kfs_vol *vol,
			 const struct kfs_inode *inode,
			 char *buf, size_t bufsz, size_t *out_len);

typedef int (*kfs_dirent_cb)(const char *name, uint16_t name_len,
			     uint64_t ino, uint8_t file_type, void *ctx);

int kfs_vol_readdir(const struct kfs_vol *vol, const struct kfs_inode *dir,
		    kfs_dirent_cb cb, void *ctx);
int kfs_vol_lookup(const struct kfs_vol *vol, const struct kfs_inode *dir,
		   const char *name, size_t name_len,
		   uint64_t *ino_out, uint8_t *ftype_out);
int kfs_vol_resolve_path(const struct kfs_vol *vol, const char *path,
			 uint64_t *ino_out);

typedef int (*kfs_xattr_cb)(uint8_t name_index, const char *name,
			    uint8_t name_len, const void *val,
			    uint16_t val_len, void *ctx);

int kfs_vol_iter_xattrs(const struct kfs_vol *vol,
			const struct kfs_inode *inode,
			kfs_xattr_cb cb, void *ctx);
int kfs_vol_get_xattr(const struct kfs_vol *vol,
		      const struct kfs_inode *inode,
		      uint8_t name_index, const char *name,
		      void *buf, size_t bufsz, size_t *val_len_out);

const char *kfs_blk_type_name(uint16_t blk_type);
const char *kfs_seg_state_name(uint8_t state);
const char *kfs_curseg_name(uint8_t type);
const char *kfs_file_type_name(uint8_t ftype);
const char *kfs_xattr_prefix(uint8_t name_index);

#ifdef __cplusplus
}
#endif

#endif /* _LIBKESTREL_H */
