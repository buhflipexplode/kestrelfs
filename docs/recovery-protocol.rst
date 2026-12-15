.. SPDX-License-Identifier: 0BSD

==========================================
KestrelFS Crash-Consistency & RFR Protocol
==========================================

KestrelFS assumes 4 KiB filesystem block writes are not atomic on storage
hardware. A sudden power loss may tear any in-flight 4 KiB write at 512-byte
sector boundaries, and volatile drive write caches may reorder any writes not
separated by explicit flush or FUA barriers. Crash determinism relies solely
on shadow paging, alternating checkpoint packs, explicit FLUSH/FUA ordering,
and UUID-seeded full-block checksums.


Two-Phase Atomic Checkpoint Protocol
====================================

Checkpoints commit atomic filesystem snapshots without double-write data
journaling while keeping data folio locks strictly outside cp_rwsem.

Phase 1 -- Unlocked Data Drain (cp_rwsem NOT held)
--------------------------------------------------

1. Advance sbi->cp_epoch and snapshot the list of dirty inodes requiring
   ordered data writeback.
2. Call filemap_write_and_wait() on each tagged inode's data mapping. Because
   cp_rwsem is not held, acquiring data folio locks obeys Rank 5 before Rank 6
   and cannot invert against concurrent buffered writers or fsync().

Phase 2 -- Metadata Freeze & Atomic Pack Commit
-----------------------------------------------

1. Acquire down_write(&sbi->cp_rwsem). New metadata mutations and RFR commits
   block while readers proceed under shared locks.
2. Sync dirty inodes and flush all dirty non-inode folios in sbi->node_inode
   (Rank 8, inner to Rank 6 cp_rwsem). Deferred iput() calls run after
   releasing cp_rwsem.
3. Seal full segments: for any active segment that reached 512 blocks (or is
   being closed on unmount), write its two raw kfs_ssa_blocks once to Region 4,
   compute sit.ssa_csum via kfs_ssa_pair_csum(), and transition the segment to
   KFS_SEG_SEALED (or KFS_SEG_PREFREE if valid_blocks == 0) with seal_cp_ver
   set to the new checkpoint generation.
4. Shadow-write dirty SIT and NIT blocks to their inactive shadow slots
   (slot ^ 1), leaving the active slot unmodified on disk until the new CP
   footer commits.
5. Barrier 1: issue blkdev_issue_flush() on the data device (and companion
   meta_bdev when KFS_FEAT_INCOMPAT_COMPDEV is set). All new data blocks,
   metadata nodes, sealed Region 4 SSA pairs, and inactive-slot SIT/NIT blocks
   are now durable before any checkpoint pack references them.
6. Build and write the inactive checkpoint pack at slot (cp_ver + 1) & 1
   after flipping active slot bits in sit_ver_bitmap and nit_ver_bitmap::

     [0]                            KFS_BLK_CP_HDR (struct kfs_checkpoint)
     [1 .. active_ssa_blocks]       Raw kfs_ssa_block snapshots (2 per head)
     [+bitmap_blocks]               Overflow KFS_BLK_CP_BITMAP blocks (> 2 TiB)
     [+orphan_blocks]               KFS_BLK_CP_ORPHAN blocks
     [pack_blocks - 1]              KFS_BLK_CP_FTR (struct kfs_cp_ftr)

   Stream every block [0 .. pack_blocks - 2] into pack_csum.
7. Barrier 2 (Commit Point): submit KFS_BLK_CP_FTR mirroring cp_ver,
   pack_blocks, ckpt_flags, orphan_blocks, and pack_csum with
   REQ_PREFLUSH | REQ_FUA. Before this write lands durably, the prior pack
   (cp_ver) remains intact and authoritative; once durable, cp_ver + 1 is
   authoritative.
8. Post-commit reclamation: promote eligible PREFREE segments to FREE and
   enqueue asynchronous discard or ZNS zone reset; recycle eligible
   prefree_nids (incrementing gen).
9. Release up_write(&sbi->cp_rwsem).


The PREFREE CP N+1 Golden Invariant
===================================

A Main Area segment whose valid_blocks reaches zero during epoch N (between
Checkpoint N and Checkpoint N+1) enters KFS_SEG_PREFREE with
prefree_cp_ver = N. It must never be discarded (BLKDISCARD), zone-reset
(REQ_OP_ZONE_RESET), or reallocated until Checkpoint N+1
(committed_cp_ver > prefree_cp_ver) is durable on media.

Why this invariant is mandatory:

- Suppose block B in sealed segment S is live under Checkpoint N (or an RFR
  chain anchored on N), and truncate(), unlink(), or GC invalidates the final
  live block in S during epoch N.
- If S were trimmed, reset, or reused before Checkpoint N+1 commits its
  CP_FTR, a sudden power failure rolls back to Checkpoint N, whose NIT,
  extents, and Region 4 SSA still expect B and S to be intact.
- Deferring discard, zone reset, and reallocation until after CP N+1 commits
  guarantees that every block reachable from CP N remains untouched on media
  until CP N+1 atomically supersedes CP N.

On Hybrid Zoned volumes (KFS_SBI_ZONED), an emptied section remains in
KFS_SEG_PREFREE until REQ_OP_ZONE_RESET completes asynchronously, preventing
a subsequent checkpoint from marking an un-reset FULL sequential zone FREE.

The identical epoch barrier governs logical Node IDs (prefree_nids): a freed
NID records free_cp_ver = N and is only returned to the allocator after
CP N+1 commits, incrementing its 16-bit generation tag so stale (nid, gen)
references can never alias a recycled node.


Transaction-ID (tx_id) Isolated Roll-Forward Recovery
=====================================================

fsync(), fdatasync(), and atomic rename() commit without a full checkpoint by
appending self-describing transaction chains to CURSEG_HOT_NODE and
CURSEG_WARM_NODE.

Write Path
----------

1. For file fsync() or fdatasync(): call filemap_write_and_wait_range() before
   acquiring cp_rwsem (Rank 5 before Rank 6; guarantees data-before-metadata
   ordering).
2. Acquire down_read(&sbi->cp_rwsem) (parallel across independent files;
   serialized only against Checkpoint Phase 2).
3. Allocate a strictly monotonic tx_id via atomic64_inc_return(&sbi->next_tx_id).
4. Append dirty metadata blocks for the transaction (KFS_BLK_CSUM,
   KFS_BLK_EXT_NODE, KFS_BLK_DIR, KFS_BLK_INODE, and KFS_BLK_TX_DENTRY as
   applicable), stamping each kfs_meta_hdr with cp_ver = sbi->cp_ver,
   blk_addr = self physical address, next_blkaddr = next physical node-log
   address (chaining transparently to block 0 of a pre-reserved FREE segment
   when the active segment fills), tx_id, and 0-based tx_seq.
5. Set KFS_META_TX_COMMIT in hdr.flags and hdr.tx_total = k on the final block
   (tx_seq == k - 1), compute hdr.csum, and submit with REQ_PREFLUSH | REQ_FUA.
6. Wait for completion and release up_read(&sbi->cp_rwsem). If any I/O fails
   before TX_COMMIT lands, uncommitted blocks are ignored on mount and fsync()
   returns -EIO.

Because concurrent threads may interleave writes onto CURSEG_HOT_NODE and
CURSEG_WARM_NODE, tagging each block with (tx_id, tx_seq, tx_total) isolates
every transaction from incomplete sibling threads.

Mount-Time Idempotent Replay Algorithm
--------------------------------------

1. Select authoritative checkpoint: validate CP Pack 0 and CP Pack 1. A pack
   is valid only when CP_HDR and CP_FTR pass kfs_meta_verify(), mirrored
   header/footer fields match, and streaming pack_csum over blocks
   [0 .. pack_blocks - 2] equals cp_ftr.pack_csum. Pick the valid pack with
   the higher cp_ver and restore active curseg SSA entries from CP_SSA.
2. Walk node log chains: starting from cp.curseg[CURSEG_HOT_NODE] and
   cp.curseg[CURSEG_WARM_NODE], follow hdr.next_blkaddr. Stop a chain at the
   first block failing kfs_meta_verify() (which rejects corrupt magic, bad
   checksum, mismatched blk_addr, and headerless KFS_BLK_CP_SSA), at
   hdr.cp_ver != cp.hdr.cp_ver, at an out-of-range next_blkaddr, or on a cycle
   (address already visited during this walk). Valid blocks with
   hdr.tx_id == 0 (non-RFR node writes) or hdr.tx_id <= cp.last_tx_id are
   skipped for replay without terminating the walk, because subsequent
   committed fsync() transactions may follow them in the same node log.
3. Group verified blocks by tx_id, rejecting malformed duplicate tx_seq or
   zero tx_total entries.
4. Filter complete transactions: discard any tx_id lacking a
   KFS_META_TX_COMMIT block or missing any sequence index in
   [0 .. tx_total - 1].
5. Apply committed tx_id groups in strictly ascending tx_id order, updating
   in-memory NIT, SIT, active SSA, and replaying KFS_BLK_TX_DENTRY records
   (CREATE, UNLINK, LINK, RENAME, RENAME_EXCHANGE) idempotently.
6. Reclaim orphans listed in CP_ORPHAN (and any nlink == 0 inodes surfaced by
   RFR), then commit a fresh clean Checkpoint before completing mount().


Formal Model Verification
=========================

tests/model/protocol_model_check.c implements an exhaustive C11 bounded
state-space checker verifying dual-CP Phase 1/2 atomicity, shadow SIT/NIT
slots, Region 4 sealed SSA immutability, the PREFREE CP N+1 segment and NID
reuse barriers, GC migration safety, interleaved tx_id RFR recovery (including
tx_id == 0 traversal, segment hops, cycle guard, and idempotent replay), and
IPU exclusion under KFS_INODE_DATA_CSUM, metadata, and zoned profiles, along
with negative mutation tests confirming each invariant detects injected bugs.
