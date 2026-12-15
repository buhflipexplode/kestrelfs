.. SPDX-License-Identifier: 0BSD

=================================
KestrelFS Design Notes & ABI Audit
=================================

This document records byte-exact ABI refinements made against the v1.1
architecture blueprint, deterministic hash and checksum derivations shared
between the Linux kernel driver and userspace tools, and the Linux 6.12 LTS
through 7.3+ VFS and locking contract enforced by kernel/kfs.h and
kernel/kfs_compat.h.


On-Disk ABI Fixes & Clarifications
==================================

All multi-byte integers in include/kfs_format.h are little-endian (__le16,
__le32, __le64), every on-disk structure is explicitly packed, and every size
is checked at compile time via KFS_STATIC_ASSERT.

struct kfs_checkpoint Inline Bitmap Sizing
------------------------------------------

In the draft specification text, fields [0..255] of struct kfs_checkpoint
occupy 256 bytes (64B header, nine 8B counters, six 4B pack counts, and six
16B curseg records), while inline_bitmaps was listed as 3,760 bytes
(256 + 3760 = 4016, 80 bytes short of a 4 KiB block).

Resolution: keep offsets [0..255] byte-identical to the specification and set
KFS_CP_INLINE_BITMAP_BYTES to 3840 (256 + 3840 = 4096). This eliminates
implicit padding, preserves offsetof(kfs_checkpoint, inline_bitmaps) == 256,
and matches the 256B header / 3840B payload split of struct kfs_inode.

Headerless struct kfs_ssa_block (2 Blocks Per Segment)
------------------------------------------------------

A 2 MiB segment contains 512 blocks, each requiring a 16-byte kfs_ssa_entry
(512 * 16 = 8192 bytes, or exactly two 4 KiB blocks). Placing a 64-byte
kfs_meta_hdr inside each SSA block would shrink capacity to 252 entries per
block (504 < 512), breaking both Region 4 geometry (2 blocks per Main Area
segment) and the Checkpoint Pack contract (active_ssa_blocks = 2 * active_heads,
up to 12 blocks).

Resolution: struct kfs_ssa_block is a raw array of 256 kfs_ssa_entry records
(4,096 bytes) carrying no per-block header:

- SEALED segments (Region 4): integrity of the contiguous 2-block (8,192B)
  SSA pair is protected by kfs_sit_entry.ssa_csum = xxh64(csum_seed, ssa_2blks,
  8192), recorded atomically when transitioning ACTIVE to SEALED.
- ACTIVE segments (Checkpoint Pack): integrity of all active_ssa_blocks raw
  SSA blocks is protected by kfs_cp_ftr.pack_csum, which streams XXH64 across
  all preceding (pack_blocks - 1) raw 4 KiB blocks in the pack.
- Because KFS_BLK_CP_SSA (type 3) is headerless, kfs_meta_verify() explicitly
  rejects blk_type == KFS_BLK_CP_SSA under wildcard verification.

Completed Block Definitions
---------------------------

The following 4 KiB blocks and record structures are defined with zero
implicit padding in include/kfs_format.h:

- kfs_cp_ftr (4096B): mirrors cp_ver, pack_blocks, ckpt_flags, and
  orphan_blocks, records bitmap_blocks, and stores pack_csum.
- kfs_cp_orphan (4096B): 64B header, 16B counters, and 502 x 8B inode numbers.
- kfs_cp_bitmap (4096B): 64B header, 16B descriptor, and 4016B bitmap slice
  for volumes above 2 TiB whose SIT/NIT version bitmaps exceed inline_bitmaps.
- kfs_dir_slot (16B): naturally aligned layout (ino, hash_code, name_len,
  file_type, reserved).
- kfs_dir_block (4096B): 64B header, 24B valid_bitmap, 8B free counters,
  166 x 16B slots, 166 x 8B filename units, and 16B pad.
- kfs_inline_dir_hdr (32B): 8B counters and 24B valid_bitmap at offset 0 of
  kfs_inode.payload when KFS_INODE_INLINE_DENTRY is set.
- kfs_xattr_hdr (16B), kfs_xattr_entry (8B plus 4B-aligned name and value),
  and kfs_xattr_block (4096B: 64B header, 16B xhdr, 4016B body).

Inode Payload & Directory Conventions
-------------------------------------

- Tail inline_xattr_len bytes (0..1024 in multiples of 32) of
  kfs_inode.payload[3840] hold inline xattrs when KFS_INODE_INLINE_XATTR is
  set. Inline data, inline directory entries, and inline extent roots occupy
  only the front (3840 - inline_xattr_len) bytes and never clobber the tail.
- Directories never store dot (.) or dot-dot (..) slots on disk; readdir
  synthesizes them from ino and parent_ino.
- Non-inline MLHT directories (dir_depth >= 1) map KFS_BLK_DIR blocks through
  the directory inode's extent tree. Level d (0 <= d < dir_depth) has (1 << d)
  hash buckets addressed at logical block::

    ((1ULL << d) - 1) + ((hash + probe) & ((1U << d) - 1))

  probing probe in {0, 1} before increasing dir_depth.


Deterministic Checksum & Hash Parity
====================================

libkestrel, kestrel-progs, and kernel/csum.c must compute bit-identical
digests across all targets:

.. list-table:: Kernel and Userspace Digest Specification
   :header-rows: 1
   :widths: 22 18 28 32

   * - Target
     - Algorithm
     - Seed / Key
     - Covered Bytes
   * - sb.csum_seed
     - XXH64
     - 0
     - sb.uuid[0..15] (16B)
   * - sb.csum
     - XXH64
     - sb.csum_seed
     - sb[0..3063] (3064B)
   * - meta_hdr.csum
     - XXH64 (streaming)
     - sb.csum_seed
     - blk[0..39] || blk[48..4095]
   * - sit.ssa_csum
     - XXH64
     - sb.csum_seed
     - 2 contiguous kfs_ssa_blocks (8192B)
   * - cp_ftr.pack_csum
     - XXH64 (streaming)
     - sb.csum_seed
     - CP pack blocks [0 .. pack_blocks - 2]
   * - csum_block.csums[i]
     - CRC32C (raw Castagnoli)
     - (u32)csum_seed ^ (u32)(csum_seed >> 32)
     - 4 KiB file data block
   * - dir_slot.hash_code
     - SipHash-2-4 (low 32b)
     - {hash_seed[0] ^ dir_seed, hash_seed[1] ^ ((u64)dir_seed << 32)}
     - Raw UTF-8 filename bytes

Note on CRC32C convention: Linux libcrc32c (crc32c()) applies raw reflected
Castagnoli polynomial 0x82F63B78 directly to the supplied initial crc without
performing an implicit initial or final bitwise inversion. Userspace
implementations must match this convention verbatim.


Linux 6.12 LTS Through 7.3+ Kernel Interface Decisions
======================================================

- Compatibility layer (kernel/kfs_compat.h): small inline wrappers isolate
  upstream kernel changes across Linux 6.12 LTS, 6.18, and 7.3+ (removed
  pagevec.h and fs_types.h headers, folio_pgoff(), inode_state_read_once(),
  struct iomap_folio_ops to struct iomap_write_ops, iomap_writeback_ops
  writeback_range/writeback_submit with IOMAP_IOEND_SHARED/UNWRITTEN flags,
  iomap_bio_read_folio/readahead, inode_operations create/mkdir signatures,
  and fs_bdev_file_open_by_path()/fs_bdev_file_release()).
- fs_context mount API: super.c implements init_fs_context and
  fs_context_operations (parse_param, get_tree, reconfigure, free) using
  get_tree_bdev(). Legacy mount callbacks are omitted.
- Companion metadata device: opened via kfs_bdev_file_open() (wrapping
  bdev_file_open_by_path() on 6.12-7.2 and fs_bdev_file_open_by_path() on
  7.3+), storing the returned struct file pointer in sbi->meta_bdev_file.
  Regions 0-4 route to kfs_meta_bdev() while Region 5 (Main Area, including
  Main Area metadata nodes) routes to kfs_data_bdev().
- iomap with iomap_valid: buffered I/O, writeback, fiemap, and direct I/O use
  iomap_ops, iomap_writeback_ops, and iomap_dio_ops. Every extent split,
  truncation, delalloc resolution, or GC relocation increments
  ki->ext_seq (atomic64_t). iomap_begin() stamps iomap->validity_cookie from
  ki->ext_seq so iomap_valid() triggers a clean remap if GC or truncate raced
  while the data folio lock was dropped.
- Heap sbi allocation and Lockdep keys: struct kfs_sb_info embeds six active
  8 KiB SSA arrays (over 49 KiB total) and must be allocated with kvzalloc().
  Because meta_i_lock_key and node_i_lock_key reside in heap memory, super.c
  calls lockdep_register_key() before lockdep_set_class() on mount and
  lockdep_unregister_key() strictly after iput() on unmount or error unwind.
- Inode numbers and timestamps: timestamps use inode_get_*time_*() and
  inode_set_*time() helpers; inode->i_ino is cast to u64 for logging across
  unsigned long (6.12-6.18) and u64 (7.0+) definitions.


Strict 11-Level Lockdep Hierarchy
=================================

Every kernel execution path acquires locks strictly in ascending rank order
(outer to inner)::

   1. sb_start_write() / freeze protection
   2. sb->s_vfs_rename_mutex                (VFS cross-directory rename)
   3. sbi->gc_mutex                         (serializes FG/BG GC passes)
   4. inode_lock(dir) -> inode_lock(child)  (VFS I_MUTEX_* ordering)
   5. folio_lock(data_folio)                (strictly BEFORE cp_rwsem)
   6. sbi->cp_rwsem                         (read: ops/RFR; write: CP Phase 2)
   7. ki->ext_rwsem                         (per-inode extent tree & ext_seq)
   8. folio_lock(node_folio)                (meta/node_inode, distinct class)
   9. sbi->nit_rwsem -> sbi->sit_rwsem      (never acquire NIT under SIT)
  10. curseg->alloc_mutex                   (ascending enum kfs_curseg_type)
  11. leaf spinlocks (free_seg_lock, orphan_lock, dirty_inode_lock,
      discard_lock)                         (never nested with any lock)

Key ordering invariants:

- Rank 5 precedes Rank 6: buffered writeback and fsync() hold data folio locks
  while allocating blocks or updating extents under cp_rwsem read. Checkpoint
  Phase 1 therefore drains dirty data folios before acquiring cp_rwsem for
  write in Phase 2, eliminating folio_lock <-> cp_rwsem AB-BA deadlocks.
- Rank 3 precedes Rank 4: kfs_gc_foreground() takes sbi->gc_mutex and must
  never be invoked by callers holding inode_lock, folio_lock, or cp_rwsem.
