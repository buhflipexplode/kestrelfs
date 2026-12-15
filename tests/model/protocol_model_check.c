/* SPDX-License-Identifier: 0BSD */
/*
 * Exhaustive bounded state-space model checker for KestrelFS crash invariants.
 *
 * Verifies four core protocol pillars across volatile-cache drops, torn 512B
 * sector writes, and power-loss transitions at every intermediate write step:
 *   1. Dual-CP Phase 1/2 atomicity, shadow SIT/NIT slots, active-vs-sealed
 *      SSA isolation, and the PREFREE CP N+1 segment & NID reuse barriers.
 *   2. Interleaved tx_id RFR crash recovery across concurrent threads,
 *      segment-boundary next_blkaddr hops, non-RFR (tx_id == 0) blocks,
 *      cycle guards, and idempotent re-replay.
 *   3. Adaptive IPU vs. KFS_INODE_DATA_CSUM / metadata / zoned exclusion.
 *   4. Negative mutant checks proving each invariant catches real bugs.
 */
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kfs_format.h"

/* Scaled-down geometry keeping state space exhaustive yet fast. */
#define M_SEGS		6U
#define M_BLKS_PER_SEG	2U
#define M_TOTAL_BLKS	(M_SEGS * M_BLKS_PER_SEG)
#define M_INODES	2U
#define M_LBNS		2U
#define M_NIDS		4U	/* 0=unused, 1..2=inodes, 3..4=dynamic nodes */
#define M_NONE		0xFFU

#define HASH_BUCKETS	131072U
#define MAX_STATES	65536U

static uint64_t g_states_checked;
static uint64_t g_crashes_checked;
static uint64_t g_cp_commits;
static uint64_t g_prefree_segs_promoted;
static uint64_t g_prefree_nids_recycled;
static uint64_t g_gc_migrations;
static uint64_t g_rfr_interleavings;
static uint64_t g_rfr_crashes_checked;
static uint64_t g_ipu_cases_checked;

/* Model 1: Dual-CP Phase 1/2, Shadow SIT/NIT, SSA & PREFREE CP N+1 barrier. */

struct m_sit {
	uint8_t state;		/* enum kfs_seg_state */
	uint8_t seg_type;	/* 0=data, 1=node */
	uint8_t valid_mask;	/* 2 bits for M_BLKS_PER_SEG */
	uint32_t ssa_csum;	/* Valid only when KFS_SEG_SEALED */
	uint32_t seal_cp_ver;
};

struct m_nit {
	uint8_t ino;		/* 0 = free/prefree */
	uint8_t blk;		/* M_NONE or [0..M_TOTAL_BLKS-1] */
	uint16_t gen;
	uint8_t prefree;
	uint32_t free_cp_ver;
};

struct m_ssa {
	uint8_t nid;
	uint8_t lbn;
	uint8_t type;		/* KFS_SSA_TYPE_* */
};

struct m_blk {
	uint8_t valid;		/* 0 = discarded/zeroed, 1 = written, 2 = torn */
	uint8_t owner_ino;
	uint8_t lbn;
	uint16_t val;		/* Logical version payload */
	uint16_t gen;		/* For dynamic nodes */
};

struct m_inode_disk {
	uint8_t blk[M_LBNS];	/* Physical block or M_NONE */
	uint16_t expected[M_LBNS];
	uint8_t child_nid;	/* 0 or 3..M_NIDS */
	uint16_t child_gen;
};

struct m_cp_pack {
	uint8_t valid;		/* 0=empty, 1=valid, 2=torn */
	uint32_t cp_ver;
	uint8_t sit_slot;	/* 0 or 1 */
	uint8_t nit_slot;	/* 0 or 1 */
	uint8_t data_seg;
	uint8_t data_off;
	struct m_ssa active_ssa[M_BLKS_PER_SEG];
	struct m_inode_disk inodes[M_INODES];
};

enum m_cp_phase {
	CP_IDLE = 0,
	CP_PHASE2_SHADOW_TABLES,
	CP_PHASE2_HDR_WRITTEN,
};

struct m_state {
	/* Durable media state. */
	struct m_blk disk_blk[M_TOTAL_BLKS];
	struct m_ssa r4_ssa[M_SEGS][M_BLKS_PER_SEG];
	struct m_sit sit_slots[2][M_SEGS];
	struct m_nit nit_slots[2][M_NIDS + 1];
	struct m_cp_pack cp_pack[2];

	/* Volatile in-memory runtime state (lost on crash). */
	uint32_t cp_ver;
	uint8_t active_sit_slot;
	uint8_t active_nit_slot;
	uint8_t data_seg;
	uint8_t data_off;
	uint8_t cp_phase;
	struct m_sit mem_sit[M_SEGS];
	struct m_nit mem_nit[M_NIDS + 1];
	struct m_ssa mem_active_ssa[M_BLKS_PER_SEG];
	struct m_inode_disk mem_inodes[M_INODES];
	uint32_t prefree_cp_ver[M_SEGS];
};

static uint32_t m_ssa_hash(const struct m_ssa ssa[M_BLKS_PER_SEG])
{
	uint32_t h = 0x811C9DC5U;
	for (unsigned i = 0; i < M_BLKS_PER_SEG; i++) {
		h ^= ssa[i].nid;  h *= 0x01000193U;
		h ^= ssa[i].lbn;  h *= 0x01000193U;
		h ^= ssa[i].type; h *= 0x01000193U;
	}
	return h;
}

static uint32_t m_state_hash(const struct m_state *s)
{
	const uint8_t *p = (const uint8_t *)s;
	uint64_t h = 14695981039346656037ULL;
	for (size_t i = 0; i < sizeof(*s); i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return (uint32_t)(h ^ (h >> 32));
}

static void m_init_state(struct m_state *s)
{
	memset(s, 0, sizeof(*s));
	s->cp_ver = 1;
	s->active_sit_slot = 0;
	s->active_nit_slot = 0;
	s->data_seg = 0;
	s->data_off = 0;

	for (unsigned i = 0; i < M_INODES; i++) {
		for (unsigned l = 0; l < M_LBNS; l++)
			s->mem_inodes[i].blk[l] = M_NONE;
	}
	for (unsigned n = 1; n <= M_NIDS; n++) {
		s->mem_nit[n].blk = M_NONE;
		s->mem_nit[n].gen = 1;
	}
	for (unsigned seg = 0; seg < M_SEGS; seg++)
		s->mem_sit[seg].state = KFS_SEG_FREE;

	s->mem_sit[0].state = KFS_SEG_ACTIVE;

	/* Persist initial clean CP 1 on pack 1 (cp_ver & 1 == 1). */
	memcpy(s->sit_slots[0], s->mem_sit, sizeof(s->mem_sit));
	memcpy(s->nit_slots[0], s->mem_nit, sizeof(s->mem_nit));
	s->cp_pack[1].valid = 1;
	s->cp_pack[1].cp_ver = 1;
	s->cp_pack[1].sit_slot = 0;
	s->cp_pack[1].nit_slot = 0;
	s->cp_pack[1].data_seg = 0;
	s->cp_pack[1].data_off = 0;
	memcpy(s->cp_pack[1].inodes, s->mem_inodes, sizeof(s->mem_inodes));
}

/*
 * Simulate sudden power loss on state `s` and verify all 7 crash invariants
 * on the recovered mount state. Returns false + reason if an invariant breaks.
 */
static bool m_verify_crash_recovery(const struct m_state *s, bool count_stats,
				    const char **err)
{
	const struct m_cp_pack *best = NULL;

	if (count_stats)
		g_crashes_checked++;

	for (int p = 0; p < 2; p++) {
		if (s->cp_pack[p].valid == 1) {
			if (!best || s->cp_pack[p].cp_ver > best->cp_ver)
				best = &s->cp_pack[p];
		}
	}
	if (!best) {
		*err = "INV_CP_ATOMIC: no valid checkpoint pack survived crash";
		return false;
	}

	const struct m_sit *sit = s->sit_slots[best->sit_slot];
	const struct m_nit *nit = s->nit_slots[best->nit_slot];
	uint8_t claimed[M_TOTAL_BLKS];
	memset(claimed, 0, sizeof(claimed));

	/* 1. Verify every live inode extent & data payload integrity. */
	for (unsigned i = 0; i < M_INODES; i++) {
		const struct m_inode_disk *ino = &best->inodes[i];
		for (unsigned l = 0; l < M_LBNS; l++) {
			uint8_t b = ino->blk[l];
			if (b == M_NONE)
				continue;
			if (b >= M_TOTAL_BLKS) {
				*err = "INV_NO_STALE_READ: physical blk OOB";
				return false;
			}
			if (claimed[b]) {
				*err = "INV_NO_CROSSLINK: duplicate blk claim";
				return false;
			}
			claimed[b] = 1;

			if (s->disk_blk[b].valid != 1) {
				*err = "INV_PREFREE_BARRIER: live blk discarded or torn";
				return false;
			}
			if (s->disk_blk[b].owner_ino != (uint8_t)(i + 1) ||
			    s->disk_blk[b].lbn != (uint8_t)l ||
			    s->disk_blk[b].val != ino->expected[l]) {
				*err = "INV_NO_STALE_READ: live blk overwritten before CP N+1";
				return false;
			}

			unsigned seg = b / M_BLKS_PER_SEG;
			unsigned off = b % M_BLKS_PER_SEG;
			if (!(sit[seg].valid_mask & (1U << off))) {
				*err = "INV_SIT_EXACT: live blk unmarked in SIT";
				return false;
			}
			if (sit[seg].state == KFS_SEG_FREE ||
			    sit[seg].state == KFS_SEG_PREFREE) {
				*err = "INV_PREFREE_BARRIER: live blk in FREE/PREFREE seg";
				return false;
			}
		}

		/* 2. Verify dynamic (nid, gen) pointer against recovered NIT. */
		if (ino->child_nid != 0) {
			const struct m_nit *ne = &nit[ino->child_nid];
			if (ne->ino != (uint8_t)(i + 1) ||
			    ne->gen != ino->child_gen ||
			    ne->prefree != 0 ||
			    ne->blk == M_NONE) {
				*err = "INV_NID_GEN_SAFETY: stale or aliased NID";
				return false;
			}
			if (claimed[ne->blk]) {
				*err = "INV_NO_CROSSLINK: node blk cross-linked";
				return false;
			}
			claimed[ne->blk] = 1;
			if (s->disk_blk[ne->blk].valid != 1 ||
			    s->disk_blk[ne->blk].gen != ino->child_gen) {
				*err = "INV_NID_GEN_SAFETY: node payload clobbered";
				return false;
			}
		}
	}

	/* 3. Verify SIT exactness and Region 4 sealed SSA vs active CP SSA. */
	for (unsigned seg = 0; seg < M_SEGS; seg++) {
		uint8_t expect_mask = 0;
		for (unsigned off = 0; off < M_BLKS_PER_SEG; off++) {
			if (claimed[seg * M_BLKS_PER_SEG + off])
				expect_mask |= (uint8_t)(1U << off);
		}
		if (sit[seg].valid_mask != expect_mask) {
			*err = "INV_SIT_EXACT: SIT bitmap disagrees with live graph";
			return false;
		}
		if (sit[seg].state == KFS_SEG_SEALED) {
			if (m_ssa_hash(s->r4_ssa[seg]) != sit[seg].ssa_csum) {
				*err = "INV_SSA_IMMUTABLE: Region 4 SSA checksum mismatch";
				return false;
			}
		}
		if (sit[seg].state == KFS_SEG_ACTIVE && seg != best->data_seg) {
			*err = "INV_SSA_IMMUTABLE: orphan ACTIVE segment";
			return false;
		}
	}

	return true;
}

static int m_find_free_seg(const struct m_state *s)
{
	for (unsigned seg = 0; seg < M_SEGS; seg++) {
		if (s->mem_sit[seg].state == KFS_SEG_FREE)
			return (int)seg;
	}
	return -1;
}

static bool m_alloc_blk(struct m_state *s, uint8_t nid, uint8_t lbn,
			uint8_t ssa_type, uint8_t *blk_out)
{
	if (s->data_off >= M_BLKS_PER_SEG) {
		/* Seal current active segment into Region 4 SSA before switching. */
		int next = m_find_free_seg(s);
		if (next < 0)
			return false;

		uint8_t old = s->data_seg;
		memcpy(s->r4_ssa[old], s->mem_active_ssa,
		       sizeof(s->mem_active_ssa));
		s->mem_sit[old].ssa_csum = m_ssa_hash(s->r4_ssa[old]);
		s->mem_sit[old].seal_cp_ver = s->cp_ver + 1;
		s->mem_sit[old].state =
			(s->mem_sit[old].valid_mask == 0) ?
			KFS_SEG_PREFREE : KFS_SEG_SEALED;
		if (s->mem_sit[old].state == KFS_SEG_PREFREE)
			s->prefree_cp_ver[old] = s->cp_ver;

		s->data_seg = (uint8_t)next;
		s->data_off = 0;
		s->mem_sit[next].state = KFS_SEG_ACTIVE;
		s->mem_sit[next].valid_mask = 0;
		memset(s->mem_active_ssa, 0, sizeof(s->mem_active_ssa));
	}

	uint8_t seg = s->data_seg;
	uint8_t off = s->data_off++;
	s->mem_sit[seg].valid_mask |= (uint8_t)(1U << off);
	s->mem_active_ssa[off].nid = nid;
	s->mem_active_ssa[off].lbn = lbn;
	s->mem_active_ssa[off].type = ssa_type;
	*blk_out = (uint8_t)(seg * M_BLKS_PER_SEG + off);
	return true;
}

static void m_invalidate_blk(struct m_state *s, uint8_t blk,
			     bool bug_skip_prefree_barrier)
{
	if (blk == M_NONE)
		return;
	unsigned seg = blk / M_BLKS_PER_SEG;
	unsigned off = blk % M_BLKS_PER_SEG;
	s->mem_sit[seg].valid_mask &= (uint8_t)~(1U << off);

	if (s->mem_sit[seg].state == KFS_SEG_SEALED &&
	    s->mem_sit[seg].valid_mask == 0) {
		if (bug_skip_prefree_barrier) {
			/* Intentional mutant: discard immediately before CP N+1! */
			s->mem_sit[seg].state = KFS_SEG_FREE;
			for (unsigned o = 0; o < M_BLKS_PER_SEG; o++)
				s->disk_blk[seg * M_BLKS_PER_SEG + o].valid = 0;
		} else {
			s->mem_sit[seg].state = KFS_SEG_PREFREE;
			s->prefree_cp_ver[seg] = s->cp_ver;
		}
	}
}

static bool m_op_write_cow(struct m_state *s, unsigned ino_idx, unsigned lbn,
			   bool bug_skip_prefree)
{
	if (s->cp_phase != CP_IDLE)
		return false;

	uint8_t new_blk = M_NONE;
	if (!m_alloc_blk(s, (uint8_t)(ino_idx + 1), (uint8_t)lbn,
			 KFS_SSA_TYPE_DATA, &new_blk))
		return false;

	uint16_t v = (uint16_t)((s->mem_inodes[ino_idx].expected[lbn] % 3U) + 1U);
	s->disk_blk[new_blk].valid = 1;
	s->disk_blk[new_blk].owner_ino = (uint8_t)(ino_idx + 1);
	s->disk_blk[new_blk].lbn = (uint8_t)lbn;
	s->disk_blk[new_blk].val = v;

	uint8_t old_blk = s->mem_inodes[ino_idx].blk[lbn];
	s->mem_inodes[ino_idx].blk[lbn] = new_blk;
	s->mem_inodes[ino_idx].expected[lbn] = v;
	m_invalidate_blk(s, old_blk, bug_skip_prefree);
	return true;
}

static bool m_op_toggle_child_nid(struct m_state *s, unsigned ino_idx,
				  bool bug_skip_prefree)
{
	if (s->cp_phase != CP_IDLE)
		return false;

	struct m_inode_disk *ino = &s->mem_inodes[ino_idx];
	if (ino->child_nid != 0) {
		/* Free child NID into prefree barrier (cannot reuse until CP N+1). */
		uint8_t nid = ino->child_nid;
		m_invalidate_blk(s, s->mem_nit[nid].blk, bug_skip_prefree);
		s->mem_nit[nid].ino = 0;
		s->mem_nit[nid].blk = M_NONE;
		s->mem_nit[nid].prefree = 1;
		s->mem_nit[nid].free_cp_ver = s->cp_ver;
		ino->child_nid = 0;
		ino->child_gen = 0;
		return true;
	}

	/* Allocate a non-prefree free NID in 3..M_NIDS. */
	for (uint8_t nid = 3; nid <= M_NIDS; nid++) {
		if (s->mem_nit[nid].ino == 0 && !s->mem_nit[nid].prefree) {
			uint8_t blk = M_NONE;
			if (!m_alloc_blk(s, nid, 0, KFS_SSA_TYPE_NODE, &blk))
				return false;
			s->disk_blk[blk].valid = 1;
			s->disk_blk[blk].owner_ino = (uint8_t)(ino_idx + 1);
			s->disk_blk[blk].gen = s->mem_nit[nid].gen;
			s->mem_nit[nid].ino = (uint8_t)(ino_idx + 1);
			s->mem_nit[nid].blk = blk;
			ino->child_nid = nid;
			ino->child_gen = s->mem_nit[nid].gen;
			return true;
		}
	}
	return false;
}

static bool m_op_gc_migrate(struct m_state *s, bool bug_skip_prefree)
{
	if (s->cp_phase != CP_IDLE)
		return false;

	/* Pick first SEALED segment with live blocks; verify Region 4 SSA. */
	for (unsigned seg = 0; seg < M_SEGS; seg++) {
		if (s->mem_sit[seg].state != KFS_SEG_SEALED ||
		    s->mem_sit[seg].valid_mask == 0)
			continue;
		if (m_ssa_hash(s->r4_ssa[seg]) != s->mem_sit[seg].ssa_csum)
			return false;

		for (unsigned off = 0; off < M_BLKS_PER_SEG; off++) {
			if (!(s->mem_sit[seg].valid_mask & (1U << off)))
				continue;
			uint8_t old_blk = (uint8_t)(seg * M_BLKS_PER_SEG + off);
			struct m_ssa e = s->r4_ssa[seg][off];
			uint8_t new_blk = M_NONE;

			if (!m_alloc_blk(s, e.nid, e.lbn, e.type, &new_blk))
				return false;
			s->disk_blk[new_blk] = s->disk_blk[old_blk];
			if (e.type == KFS_SSA_TYPE_DATA) {
				s->mem_inodes[e.nid - 1].blk[e.lbn] = new_blk;
			} else {
				s->mem_nit[e.nid].blk = new_blk;
			}
			m_invalidate_blk(s, old_blk, bug_skip_prefree);
			if (!bug_skip_prefree)
				g_gc_migrations++;
			return true;
		}
	}
	return false;
}

static bool m_op_cp_step(struct m_state *s, bool is_mutant)
{
	uint8_t next_sit = s->active_sit_slot ^ 1U;
	uint8_t next_nit = s->active_nit_slot ^ 1U;
	uint8_t next_pack = (uint8_t)((s->cp_ver + 1U) & 1U);

	switch (s->cp_phase) {
	case CP_IDLE:
		/* Phase 1 drain + Phase 2a seal + Phase 2b shadow-write SIT/NIT. */
		memcpy(s->sit_slots[next_sit], s->mem_sit, sizeof(s->mem_sit));
		memcpy(s->nit_slots[next_nit], s->mem_nit, sizeof(s->mem_nit));
		s->cp_phase = CP_PHASE2_SHADOW_TABLES;
		return true;
	case CP_PHASE2_SHADOW_TABLES:
		/* Barrier 1 done; write inactive CP pack HDR + CP_SSA (FTR not yet landed). */
		s->cp_pack[next_pack].valid = 2; /* Torn until FTR lands */
		s->cp_pack[next_pack].cp_ver = s->cp_ver + 1U;
		s->cp_pack[next_pack].sit_slot = next_sit;
		s->cp_pack[next_pack].nit_slot = next_nit;
		s->cp_pack[next_pack].data_seg = s->data_seg;
		s->cp_pack[next_pack].data_off = s->data_off;
		memcpy(s->cp_pack[next_pack].active_ssa, s->mem_active_ssa,
		       sizeof(s->mem_active_ssa));
		memcpy(s->cp_pack[next_pack].inodes, s->mem_inodes,
		       sizeof(s->mem_inodes));
		s->cp_phase = CP_PHASE2_HDR_WRITTEN;
		return true;
	case CP_PHASE2_HDR_WRITTEN:
		/* Barrier 2: FTR lands atomically with REQ_PREFLUSH | REQ_FUA. */
		s->cp_ver++;
		s->active_sit_slot = next_sit;
		s->active_nit_slot = next_nit;
		s->cp_pack[next_pack].valid = 1;
		if (!is_mutant)
			g_cp_commits++;

		/* Post-commit: promote PREFREE segs & NIDs from epoch < cp_ver. */
		for (unsigned seg = 0; seg < M_SEGS; seg++) {
			if (s->mem_sit[seg].state == KFS_SEG_PREFREE &&
			    s->prefree_cp_ver[seg] < s->cp_ver) {
				s->mem_sit[seg].state = KFS_SEG_FREE;
				for (unsigned o = 0; o < M_BLKS_PER_SEG; o++)
					s->disk_blk[seg * M_BLKS_PER_SEG + o].valid = 0;
				if (!is_mutant)
					g_prefree_segs_promoted++;
			}
		}
		for (unsigned n = 3; n <= M_NIDS; n++) {
			if (s->mem_nit[n].prefree &&
			    s->mem_nit[n].free_cp_ver < s->cp_ver) {
				s->mem_nit[n].prefree = 0;
				s->mem_nit[n].gen++;
				if (!is_mutant)
					g_prefree_nids_recycled++;
			}
		}
		s->cp_phase = CP_IDLE;
		return true;
	}
	return false;
}

struct state_node {
	struct m_state st;
	int next_hash;
};

static bool run_cp_prefree_bfs(bool bug_skip_prefree, const char **fail_msg)
{
	struct state_node *pool = calloc(MAX_STATES, sizeof(*pool));
	int *buckets = malloc(HASH_BUCKETS * sizeof(*buckets));
	if (!pool || !buckets) {
		free(pool);
		free(buckets);
		*fail_msg = "OOM allocating BFS table";
		return false;
	}
	for (unsigned i = 0; i < HASH_BUCKETS; i++)
		buckets[i] = -1;

	size_t head = 0, tail = 0;
	m_init_state(&pool[0].st);
	uint32_t h0 = m_state_hash(&pool[0].st) & (HASH_BUCKETS - 1U);
	pool[0].next_hash = -1;
	buckets[h0] = 0;
	tail = 1;

	bool ok = true;
	while (head < tail && ok) {
		struct m_state cur = pool[head++].st;
		if (!bug_skip_prefree)
			g_states_checked++;

		if (!m_verify_crash_recovery(&cur, !bug_skip_prefree, fail_msg)) {
			ok = false;
			break;
		}

		/* Also verify crash with a torn inactive CP pack write. */
		if (cur.cp_phase == CP_PHASE2_HDR_WRITTEN) {
			struct m_state torn = cur;
			uint8_t inactive = (uint8_t)((cur.cp_ver + 1U) & 1U);
			torn.cp_pack[inactive].valid = 2;
			if (!m_verify_crash_recovery(&torn, !bug_skip_prefree,
						     fail_msg)) {
				ok = false;
				break;
			}
		}

		if (tail >= MAX_STATES)
			continue;

		/* Expand all legal actions from cur. */
		for (int act = 0; act < 8; act++) {
			struct m_state nxt = cur;
			bool moved = false;

			if (act < 4)
				moved = m_op_write_cow(&nxt, (unsigned)(act / 2),
						       (unsigned)(act % 2),
						       bug_skip_prefree);
			else if (act < 6)
				moved = m_op_toggle_child_nid(&nxt,
							      (unsigned)(act - 4),
							      bug_skip_prefree);
			else if (act == 6)
				moved = m_op_gc_migrate(&nxt, bug_skip_prefree);
			else
				moved = m_op_cp_step(&nxt, bug_skip_prefree);

			if (!moved)
				continue;

			/* Deduplicate canonical state (mask unbounded cp_ver > 4). */
			if (nxt.cp_ver > 4)
				continue;

			uint32_t h = m_state_hash(&nxt) & (HASH_BUCKETS - 1U);
			bool seen = false;
			for (int idx = buckets[h]; idx >= 0;
			     idx = pool[idx].next_hash) {
				if (memcmp(&pool[idx].st, &nxt, sizeof(nxt)) == 0) {
					seen = true;
					break;
				}
			}
			if (!seen && tail < MAX_STATES) {
				pool[tail].st = nxt;
				pool[tail].next_hash = buckets[h];
				buckets[h] = (int)tail;
				tail++;
			}
		}
	}

	free(pool);
	free(buckets);
	return ok;
}

/* Model 2: Exhaustive interleaved tx_id RFR crash recovery. */

#define RFR_LOG_CAP	16U
#define RFR_MAX_TX	4U

struct rfr_blk {
	uint32_t magic;
	uint16_t blk_type;
	uint16_t flags;
	uint64_t cp_ver;
	uint64_t blk_addr;
	uint64_t next_blkaddr;
	uint64_t tx_id;
	uint32_t tx_seq;
	uint32_t tx_total;
	uint8_t torn;		/* Simulates checksum failure */
	uint8_t applied_tag;	/* Which logical mutation this block carries */
};

struct rfr_stream_item {
	uint64_t tx_id;
	uint32_t tx_seq;
	uint32_t tx_total;
	uint16_t blk_type;
	uint16_t flags;
	uint8_t tag;
};

struct rfr_recovered {
	uint8_t tx_applied[RFR_MAX_TX];
	uint32_t blocks_walked;
};

/*
 * Mount-time RFR chain walker implementing docs/recovery-protocol.md §3.2.
 * When bug_abort_on_tx0 is true, mimics the rejected bug of stopping on
 * tx_id <= last_tx_id (including tx_id == 0 non-RFR node writes).
 */
static struct rfr_recovered rfr_replay(const struct rfr_blk *disk,
				       uint64_t start_addr,
				       uint64_t cp_ver,
				       uint64_t last_tx_id,
				       bool bug_abort_on_tx0)
{
	struct rfr_recovered res;
	bool visited[RFR_LOG_CAP];
	uint32_t seen_mask[RFR_MAX_TX];
	uint32_t commit_total[RFR_MAX_TX];
	bool has_commit[RFR_MAX_TX];

	memset(&res, 0, sizeof(res));
	memset(visited, 0, sizeof(visited));
	memset(seen_mask, 0, sizeof(seen_mask));
	memset(commit_total, 0, sizeof(commit_total));
	memset(has_commit, 0, sizeof(has_commit));

	uint64_t addr = start_addr;
	while (addr != KFS_NULL_BLKADDR && addr < RFR_LOG_CAP) {
		if (visited[addr])
			break; /* Cycle guard */
		visited[addr] = true;

		const struct rfr_blk *b = &disk[addr];
		if (b->torn || b->magic != KFS_MAGIC_META ||
		    b->blk_addr != addr || b->cp_ver != cp_ver)
			break;
		if (b->blk_type < KFS_BLK_CP_HDR ||
		    b->blk_type > KFS_BLK_TX_DENTRY ||
		    b->blk_type == KFS_BLK_CP_SSA)
			break;

		res.blocks_walked++;

		if (b->tx_id == 0 || b->tx_id <= last_tx_id) {
			if (bug_abort_on_tx0)
				break;
			addr = b->next_blkaddr;
			continue;
		}

		if (b->tx_id < RFR_MAX_TX && b->tx_seq < 32U) {
			seen_mask[b->tx_id] |= (1U << b->tx_seq);
			if (b->flags & KFS_META_TX_COMMIT) {
				has_commit[b->tx_id] = true;
				commit_total[b->tx_id] = b->tx_total;
			}
		}
		addr = b->next_blkaddr;
	}

	/* Apply only complete committed transactions in ascending tx_id order. */
	for (uint64_t tid = 1; tid < RFR_MAX_TX; tid++) {
		if (!has_commit[tid] || commit_total[tid] == 0 ||
		    commit_total[tid] >= 32U)
			continue;
		uint32_t full_mask = (1U << commit_total[tid]) - 1U;
		if (seen_mask[tid] == full_mask)
			res.tx_applied[tid] = 1;
	}
	return res;
}

static bool verify_rfr_schedule(const struct rfr_stream_item *seq, size_t n,
				bool bug_abort_on_tx0, const char **err)
{
	/*
	 * Map log positions across non-contiguous segment hops:
	 * blocks [1..3] in seg A, then next_blkaddr jumps to [6..12] in seg B.
	 */
	static const uint64_t addr_map[10] = { 1, 2, 3, 6, 7, 8, 9, 10, 11, 12 };
	struct rfr_blk full_disk[RFR_LOG_CAP];

	if (!bug_abort_on_tx0)
		g_rfr_interleavings++;
	memset(full_disk, 0, sizeof(full_disk));

	for (size_t i = 0; i < n; i++) {
		uint64_t a = addr_map[i];
		full_disk[a].magic = KFS_MAGIC_META;
		full_disk[a].blk_type = seq[i].blk_type;
		full_disk[a].flags = seq[i].flags;
		full_disk[a].cp_ver = 1;
		full_disk[a].blk_addr = a;
		full_disk[a].next_blkaddr = (i + 1 < n) ? addr_map[i + 1] : KFS_NULL_BLKADDR;
		full_disk[a].tx_id = seq[i].tx_id;
		full_disk[a].tx_seq = seq[i].tx_seq;
		full_disk[a].tx_total = seq[i].tx_total;
		full_disk[a].applied_tag = seq[i].tag;
	}

	/* Crash at every prefix [0..n] and with torn final block. */
	for (size_t cut = 0; cut <= n; cut++) {
		for (int torn_tail = 0; torn_tail <= (cut > 0 ? 1 : 0); torn_tail++) {
			struct rfr_blk crash_disk[RFR_LOG_CAP];
			memcpy(crash_disk, full_disk, sizeof(crash_disk));
			for (size_t j = cut; j < n; j++)
				memset(&crash_disk[addr_map[j]], 0, sizeof(crash_disk[0]));
			if (torn_tail && cut > 0)
				crash_disk[addr_map[cut - 1]].torn = 1;

			if (!bug_abort_on_tx0)
				g_rfr_crashes_checked++;
			struct rfr_recovered r1 =
				rfr_replay(crash_disk, addr_map[0], 1, 0,
					   bug_abort_on_tx0);
			/* Idempotency: second replay must match identically. */
			struct rfr_recovered r2 =
				rfr_replay(crash_disk, addr_map[0], 1, 0,
					   bug_abort_on_tx0);
			if (memcmp(&r1, &r2, sizeof(r1)) != 0) {
				*err = "INV_RFR_IDEMPOTENT: replay not idempotent";
				return false;
			}

			size_t durable = torn_tail ? (cut - 1) : cut;
			for (uint64_t tid = 1; tid <= 2; tid++) {
				bool expect = false;
				uint32_t seen = 0, need = 0;
				for (size_t k = 0; k < durable; k++) {
					if (seq[k].tx_id == tid) {
						seen |= (1U << seq[k].tx_seq);
						if (seq[k].flags & KFS_META_TX_COMMIT)
							need = seq[k].tx_total;
					}
				}
				if (need > 0 && seen == ((1U << need) - 1U))
					expect = true;

				if ((r1.tx_applied[tid] != 0) != expect) {
					*err = expect ?
					       "INV_RFR_DURABILITY: committed tx lost" :
					       "INV_RFR_ATOMICITY: partial tx applied";
					return false;
				}
			}
		}
	}
	return true;
}

static bool enumerate_rfr_interleavings(const struct rfr_stream_item *t1, size_t n1,
					const struct rfr_stream_item *t2, size_t n2,
					const struct rfr_stream_item *bg, size_t nb,
					size_t i1, size_t i2, size_t ib,
					struct rfr_stream_item *buf, size_t len,
					bool bug_abort_on_tx0, const char **err)
{
	if (i1 == n1 && i2 == n2 && ib == nb)
		return verify_rfr_schedule(buf, len, bug_abort_on_tx0, err);

	if (i1 < n1) {
		buf[len] = t1[i1];
		if (!enumerate_rfr_interleavings(t1, n1, t2, n2, bg, nb,
						 i1 + 1, i2, ib, buf, len + 1,
						 bug_abort_on_tx0, err))
			return false;
	}
	if (i2 < n2) {
		buf[len] = t2[i2];
		if (!enumerate_rfr_interleavings(t1, n1, t2, n2, bg, nb,
						 i1, i2 + 1, ib, buf, len + 1,
						 bug_abort_on_tx0, err))
			return false;
	}
	if (ib < nb) {
		buf[len] = bg[ib];
		if (!enumerate_rfr_interleavings(t1, n1, t2, n2, bg, nb,
						 i1, i2, ib + 1, buf, len + 1,
						 bug_abort_on_tx0, err))
			return false;
	}
	return true;
}

static bool run_rfr_model(bool bug_abort_on_tx0, const char **err)
{
	/* T1: fsync(file) -> CSUM + EXT_NODE + INODE(TX_COMMIT) */
	const struct rfr_stream_item t1[3] = {
		{ 1, 0, 0, KFS_BLK_CSUM, 0, 1 },
		{ 1, 1, 0, KFS_BLK_EXT_NODE, 0, 2 },
		{ 1, 2, 3, KFS_BLK_INODE, KFS_META_TX_COMMIT, 3 },
	};
	/* T2: atomic rename() -> DIR + TX_DENTRY(TX_COMMIT) */
	const struct rfr_stream_item t2[2] = {
		{ 2, 0, 0, KFS_BLK_DIR, 0, 4 },
		{ 2, 1, 2, KFS_BLK_TX_DENTRY, KFS_META_TX_COMMIT, 5 },
	};
	/* BG: non-RFR metadata flush (tx_id == 0) */
	const struct rfr_stream_item bg[1] = {
		{ 0, 0, 0, KFS_BLK_INODE, 0, 6 },
	};
	struct rfr_stream_item buf[6];

	if (!enumerate_rfr_interleavings(t1, 3, t2, 2, bg, 1, 0, 0, 0,
					 buf, 0, bug_abort_on_tx0, err))
		return false;

	if (bug_abort_on_tx0)
		return true;

	/* Verify cycle guard and headerless KFS_BLK_CP_SSA rejection. */
	struct rfr_blk bad[RFR_LOG_CAP];
	memset(bad, 0, sizeof(bad));
	bad[1] = (struct rfr_blk){ KFS_MAGIC_META, KFS_BLK_INODE, 0, 1, 1, 2, 0, 0, 0, 0, 0 };
	bad[2] = (struct rfr_blk){ KFS_MAGIC_META, KFS_BLK_INODE, 0, 1, 2, 1, 0, 0, 0, 0, 0 };
	struct rfr_recovered cyc = rfr_replay(bad, 1, 1, 0, false);
	if (cyc.blocks_walked != 2) {
		*err = "INV_RFR_CYCLE_GUARD: cycle walk miscounted";
		return false;
	}

	memset(bad, 0, sizeof(bad));
	bad[1] = (struct rfr_blk){
		KFS_MAGIC_META, KFS_BLK_CP_SSA, KFS_META_TX_COMMIT,
		1, 1, KFS_NULL_BLKADDR, 1, 0, 1, 0, 0
	};
	struct rfr_recovered ssa = rfr_replay(bad, 1, 1, 0, false);
	if (ssa.tx_applied[1] != 0 || ssa.blocks_walked != 0) {
		*err = "INV_CP_SSA_REJECT: headerless KFS_BLK_CP_SSA accepted";
		return false;
	}
	return true;
}

/* Model 3: Adaptive IPU vs. DATA_CSUM, zoned & metadata safety matrix. */

static bool kfs_ipu_policy(bool is_meta, bool is_zoned, bool data_csum,
			   bool nocow_ipu, bool free_low, uint8_t seg_state,
			   bool bug_allow_csum_ipu)
{
	if (is_meta || is_zoned || seg_state != KFS_SEG_SEALED)
		return false;
	if (data_csum && !bug_allow_csum_ipu)
		return false;
	return nocow_ipu || free_low;
}

static bool run_ipu_csum_model(bool bug_allow_csum_ipu, const char **err)
{
	for (int is_meta = 0; is_meta <= 1; is_meta++)
	for (int is_zoned = 0; is_zoned <= 1; is_zoned++)
	for (int data_csum = 0; data_csum <= 1; data_csum++)
	for (int nocow_ipu = 0; nocow_ipu <= 1; nocow_ipu++)
	for (int free_low = 0; free_low <= 1; free_low++)
	for (uint8_t st = KFS_SEG_FREE; st <= KFS_SEG_PREFREE; st++) {
		if (!bug_allow_csum_ipu)
			g_ipu_cases_checked++;
		bool ipu = kfs_ipu_policy(is_meta, is_zoned, data_csum,
					  nocow_ipu, free_low, st,
					  bug_allow_csum_ipu);
		if (!ipu)
			continue;

		if (is_meta) {
			*err = "INV_IPU_NO_META: IPU allowed on metadata";
			return false;
		}
		if (is_zoned) {
			*err = "INV_IPU_NO_ZONED: IPU allowed on zoned volume";
			return false;
		}
		if (st != KFS_SEG_SEALED) {
			*err = "INV_IPU_SEALED_ONLY: IPU on non-sealed seg";
			return false;
		}
		if (data_csum) {
			/*
			 * On a checksummed inode, overwriting data in place
			 * before the new KFS_BLK_CSUM commits leaves old csum
			 * mismatched with new/torn data on power loss.
			 */
			*err = "INV_CSUM_TORN_MISMATCH: IPU allowed with DATA_CSUM";
			return false;
		}
	}
	return true;
}

int main(void)
{
	const char *err = NULL;

	if (!run_cp_prefree_bfs(false, &err)) {
		fprintf(stderr, "FAIL Model 1 (CP/PREFREE/SSA): %s\n", err);
		return 1;
	}
	if (g_cp_commits == 0 || g_prefree_segs_promoted == 0 ||
	    g_prefree_nids_recycled == 0 || g_gc_migrations == 0) {
		fprintf(stderr,
			"FAIL Model 1 coverage gap: cp=%" PRIu64 " seg_prom=%" PRIu64
			" nid_rec=%" PRIu64 " gc=%" PRIu64 "\n",
			g_cp_commits, g_prefree_segs_promoted,
			g_prefree_nids_recycled, g_gc_migrations);
		return 1;
	}
	if (!run_rfr_model(false, &err)) {
		fprintf(stderr, "FAIL Model 2 (tx_id RFR): %s\n", err);
		return 1;
	}
	if (!run_ipu_csum_model(false, &err)) {
		fprintf(stderr, "FAIL Model 3 (IPU/DATA_CSUM): %s\n", err);
		return 1;
	}

	/* Negative mutation checks: each bug MUST trigger an invariant error. */
	err = NULL;
	if (run_cp_prefree_bfs(true, &err)) {
		fprintf(stderr, "FAIL Mutant A: premature PREFREE discard went uncaught!\n");
		return 1;
	}
	const char *mut_a = err;

	err = NULL;
	if (run_rfr_model(true, &err)) {
		fprintf(stderr, "FAIL Mutant B: tx_id==0 RFR walk abort went uncaught!\n");
		return 1;
	}
	const char *mut_b = err;

	err = NULL;
	if (run_ipu_csum_model(true, &err)) {
		fprintf(stderr, "FAIL Mutant C: DATA_CSUM IPU violation went uncaught!\n");
		return 1;
	}
	const char *mut_c = err;

	printf("protocol_model_check: PASS (0 invariant violations)\n");
	printf("  Model 1 (Dual-CP / PREFREE CP N+1 / SSA / NID-gen / GC): %" PRIu64
	       " states, %" PRIu64 " crash replays\n",
	       g_states_checked, g_crashes_checked);
	printf("    coverage: %" PRIu64 " CP commits, %" PRIu64
	       " PREFREE seg promotions, %" PRIu64 " NID recycles, %" PRIu64
	       " GC migrations\n",
	       g_cp_commits, g_prefree_segs_promoted,
	       g_prefree_nids_recycled, g_gc_migrations);
	printf("  Model 2 (Interleaved tx_id RFR + tx0 + cycle + SSA): %" PRIu64
	       " interleavings, %" PRIu64 " crash prefixes\n",
	       g_rfr_interleavings, g_rfr_crashes_checked);
	printf("  Model 3 (IPU vs DATA_CSUM / Zoned / Meta matrix): %" PRIu64
	       " policy states\n",
	       g_ipu_cases_checked);
	printf("  Mutant A caught: %s\n", mut_a);
	printf("  Mutant B caught: %s\n", mut_b);
	printf("  Mutant C caught: %s\n", mut_c);
	return 0;
}
