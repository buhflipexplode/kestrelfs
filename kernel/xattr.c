// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS extended attributes (inline inode payload tail + external block).
 *
 * Inline attributes reside in the tail of kfs_inode.payload at
 * [KFS_INODE_PAYLOAD_SIZE - i_inline_xattr_len .. KFS_INODE_PAYLOAD_SIZE - 1],
 * growing in 32-byte increments up to KFS_INLINE_XATTR_MAX whenever the front
 * payload (inline data, inline directory, or extent root) permits. Overflow
 * attributes spill into a single checksummed 4 KiB KFS_BLK_XATTR node cached
 * in sbi->node_inode and referenced via ki->i_xattr_nid_gen.
 *
 * Lockdep discipline: never hold two sbi->node_inode folios locked at once
 * (both KFS_BLK_INODE and KFS_BLK_XATTR share node_i_lock_key at Rank 8).
 */

#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/xattr.h>
#include <linux/xxhash.h>

#include "kfs.h"

static inline size_t kfs_xattr_entry_size(size_t name_len, size_t val_len)
{
	return ALIGN(sizeof(struct kfs_xattr_entry) + name_len + val_len, 4);
}

static inline u32 kfs_xattr_name_hash(int name_index, const char *name,
				      size_t name_len)
{
	return (u32)xxh64(name, name_len, (u64)(u32)name_index);
}

static const char *kfs_xattr_prefix_for_index(int name_index, size_t *len_out)
{
	const char *prefix;

	switch (name_index) {
	case KFS_XATTR_IDX_USER:
		prefix = XATTR_USER_PREFIX;
		break;
	case KFS_XATTR_IDX_TRUSTED:
		prefix = XATTR_TRUSTED_PREFIX;
		break;
	case KFS_XATTR_IDX_SECURITY:
		prefix = XATTR_SECURITY_PREFIX;
		break;
	case KFS_XATTR_IDX_POSIX_ACL_ACCESS:
		prefix = XATTR_NAME_POSIX_ACL_ACCESS;
		break;
	case KFS_XATTR_IDX_POSIX_ACL_DEFAULT:
		prefix = XATTR_NAME_POSIX_ACL_DEFAULT;
		break;
	default:
		return NULL;
	}

	if (len_out)
		*len_out = strlen(prefix);
	return prefix;
}

static bool kfs_xattr_index_listable(struct inode *inode, int name_index)
{
	switch (name_index) {
	case KFS_XATTR_IDX_USER:
	case KFS_XATTR_IDX_SECURITY:
		return true;
	case KFS_XATTR_IDX_TRUSTED:
		return capable(CAP_SYS_ADMIN);
	case KFS_XATTR_IDX_POSIX_ACL_ACCESS:
	case KFS_XATTR_IDX_POSIX_ACL_DEFAULT:
		return IS_POSIXACL(inode);
	default:
		return false;
	}
}

/*
 * Compute bytes currently occupied by the front portion of kfs_inode.payload
 * so growing i_inline_xattr_len can never overlap inline data, inline dir
 * slots, or extent root entries.
 */
static size_t kfs_inode_front_used(struct inode *inode,
				   const struct kfs_inode_info *ki,
				   const struct kfs_inode *raw)
{
	if (ki->i_flags & KFS_INODE_INLINE_DATA) {
		loff_t isize = i_size_read(inode);
		size_t used = isize > 0 ? (size_t)isize : 0;

		if (S_ISLNK(inode->i_mode) && used < KFS_INODE_PAYLOAD_SIZE)
			used++;
		return min_t(size_t, used, KFS_INODE_PAYLOAD_SIZE);
	}

	if (ki->i_flags & KFS_INODE_INLINE_DENTRY) {
		const struct kfs_inline_dir_hdr *dhdr =
			(const struct kfs_inline_dir_hdr *)raw->payload;
		u16 nr_slots = le16_to_cpu(dhdr->nr_slots);
		size_t used = sizeof(*dhdr) +
			      (size_t)nr_slots * (sizeof(struct kfs_dir_slot) +
						  KFS_DIR_SLOT_LEN);
		return min_t(size_t, used, KFS_INODE_PAYLOAD_SIZE);
	}

	if (ki->i_ext_depth == 0)
		return min_t(size_t,
			     (size_t)ki->i_ext_count * sizeof(struct kfs_extent),
			     KFS_INODE_PAYLOAD_SIZE);

	return min_t(size_t,
		     (size_t)ki->i_ext_count * sizeof(struct kfs_ext_idx),
		     KFS_INODE_PAYLOAD_SIZE);
}

static bool kfs_xattr_inline_present(const struct kfs_inode_info *ki)
{
	u32 xlen = ki->i_inline_xattr_len;

	if (!(ki->i_flags & KFS_INODE_INLINE_XATTR))
		return false;
	if (xlen < sizeof(struct kfs_xattr_hdr) || xlen > KFS_INLINE_XATTR_MAX)
		return false;
	if (xlen & (KFS_INLINE_XATTR_ALIGN - 1))
		return false;
	return true;
}

static int kfs_xattr_validate_hdr(struct kfs_sb_info *sbi, struct inode *inode,
				  const struct kfs_xattr_hdr *xhdr,
				  size_t body_cap)
{
	if (le32_to_cpu(xhdr->magic) != KFS_MAGIC_XATTR ||
	    le16_to_cpu(xhdr->used_bytes) > body_cap) {
		kfs_handle_error(sbi,
				 "corrupt xattr header on ino %llu (magic=%#x used=%u cap=%zu)",
				 (u64)inode->i_ino, le32_to_cpu(xhdr->magic),
				 le16_to_cpu(xhdr->used_bytes), body_cap);
		return -EUCLEAN;
	}
	return 0;
}

static int kfs_xattr_find_in_body(const u8 *body, size_t used_bytes,
				  int name_index, const char *name,
				  size_t name_len, u32 hash,
				  size_t *off_out, size_t *rec_len_out,
				  size_t *val_len_out)
{
	size_t off = 0;

	while (off + sizeof(struct kfs_xattr_entry) <= used_bytes) {
		const struct kfs_xattr_entry *e =
			(const struct kfs_xattr_entry *)(body + off);
		u16 val_len;
		size_t rec_len;

		if (e->name_index == 0)
			break;

		val_len = le16_to_cpu(e->val_len);
		rec_len = kfs_xattr_entry_size(e->name_len, val_len);
		if (off + rec_len > used_bytes)
			return -EUCLEAN;

		if (e->name_index == (u8)name_index &&
		    e->name_len == (u8)name_len) {
			u32 stored_hash = le32_to_cpu(e->name_hash);

			if ((stored_hash == 0 || stored_hash == hash) &&
			    (name_len == 0 ||
			     memcmp(body + off + sizeof(*e), name, name_len) == 0)) {
				if (off_out)
					*off_out = off;
				if (rec_len_out)
					*rec_len_out = rec_len;
				if (val_len_out)
					*val_len_out = val_len;
				return 0;
			}
		}

		off += rec_len;
	}

	return -ENODATA;
}

static void kfs_xattr_remove_at(struct kfs_xattr_hdr *xhdr, u8 *body,
				size_t body_cap, size_t off, size_t rec_len)
{
	u16 used = le16_to_cpu(xhdr->used_bytes);
	u16 cnt = le16_to_cpu(xhdr->entry_count);
	size_t tail = used - (off + rec_len);

	if (tail > 0)
		memmove(body + off, body + off + rec_len, tail);

	used -= rec_len;
	memset(body + used, 0, body_cap - used);
	xhdr->used_bytes = cpu_to_le16(used);
	if (cnt > 0)
		xhdr->entry_count = cpu_to_le16(cnt - 1);
}

static int kfs_xattr_write_entry(struct kfs_xattr_hdr *xhdr, u8 *body,
				 size_t body_cap, bool found, size_t old_off,
				 size_t old_rec_len, int name_index,
				 const char *name, size_t name_len, u32 hash,
				 const void *value, size_t val_len)
{
	u16 used = le16_to_cpu(xhdr->used_bytes);
	size_t need = kfs_xattr_entry_size(name_len, val_len);
	size_t base_used = found ? (used - old_rec_len) : used;
	struct kfs_xattr_entry *e;

	if (base_used + need > body_cap)
		return -ENOSPC;

	if (found)
		kfs_xattr_remove_at(xhdr, body, body_cap, old_off, old_rec_len);

	used = le16_to_cpu(xhdr->used_bytes);
	memset(body + used, 0, need);

	e = (struct kfs_xattr_entry *)(body + used);
	e->name_index = (u8)name_index;
	e->name_len = (u8)name_len;
	e->val_len = cpu_to_le16(val_len);
	e->name_hash = cpu_to_le32(hash);

	if (name_len > 0)
		memcpy(body + used + sizeof(*e), name, name_len);
	if (val_len > 0)
		memcpy(body + used + sizeof(*e) + name_len, value, val_len);

	xhdr->used_bytes = cpu_to_le16(used + need);
	xhdr->entry_count = cpu_to_le16(le16_to_cpu(xhdr->entry_count) + 1);
	return 0;
}

/*
 * Verify 48-bit NID + 16-bit generation tag against NIT and return the locked
 * external KFS_BLK_XATTR folio.
 */
static struct folio *kfs_xattr_get_ext_folio(struct inode *inode)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_nit_cache_entry ne;
	struct folio *folio;
	struct kfs_xattr_block *xblk;
	u64 nid = kfs_nid_gen_nid(ki->i_xattr_nid_gen);
	u16 gen = kfs_nid_gen_gen(ki->i_xattr_nid_gen);
	int err;

	if (nid == KFS_INVALID_NID)
		return ERR_PTR(-EUCLEAN);

	err = kfs_nit_lookup(sbi, nid, &ne);
	if (err)
		return ERR_PTR(err);

	if (ne.ino != inode->i_ino || (ne.gen & KFS_NID_GEN_MASK) != gen) {
		kfs_handle_error(sbi,
				 "xattr nid %llu gen/owner mismatch on ino %llu (got ino=%llu gen=%u want gen=%u)",
				 nid, (u64)inode->i_ino, ne.ino,
				 ne.gen & KFS_NID_GEN_MASK, gen);
		return ERR_PTR(-EUCLEAN);
	}

	folio = kfs_node_folio_get(sbi, nid, KFS_BLK_XATTR);
	if (IS_ERR(folio))
		return folio;

	xblk = folio_address(folio);
	err = kfs_xattr_validate_hdr(sbi, inode, &xblk->xhdr,
				     KFS_XATTR_BLOCK_BODY_SIZE);
	if (err) {
		kfs_node_folio_put(folio, false);
		return ERR_PTR(err);
	}

	return folio;
}

static int kfs_xattr_free_ext_locked(struct inode *inode)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_nit_cache_entry ne;
	u64 nid;
	int err;

	if (ki->i_xattr_nid_gen == 0)
		return 0;

	nid = kfs_nid_gen_nid(ki->i_xattr_nid_gen);
	ki->i_xattr_nid_gen = 0;

	if (nid == KFS_INVALID_NID)
		return 0;

	err = kfs_nit_lookup(sbi, nid, &ne);
	if (!err && ne.blk_addr != KFS_NULL_BLKADDR)
		kfs_invalidate_block(sbi, ne.blk_addr);

	truncate_inode_pages_range(sbi->node_inode->i_mapping,
				   (loff_t)nid << PAGE_SHIFT,
				   (((loff_t)nid + 1) << PAGE_SHIFT) - 1);

	kfs_mark_inode_need_cp(sbi, inode);
	return kfs_nid_free(sbi, nid);
}

int kfs_xattr_free_block(struct inode *inode)
{
	return kfs_xattr_free_ext_locked(inode);
}

static int kfs_xattr_copy_out(const u8 *body, size_t off, size_t name_len,
			      size_t val_len, void *buffer, size_t size)
{
	if (!buffer || size == 0)
		return (int)val_len;
	if (size < val_len)
		return -ERANGE;
	if (val_len > 0)
		memcpy(buffer, body + off + sizeof(struct kfs_xattr_entry) + name_len,
		       val_len);
	return (int)val_len;
}

int kfs_xattr_get(struct inode *inode, int name_index, const char *name,
		  void *buffer, size_t size)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	size_t name_len, off = 0, rec_len = 0, val_len = 0;
	u32 hash;
	int ret = -ENODATA;

	if (!name)
		return -EINVAL;

	name_len = strlen(name);
	if (name_len > KFS_NAME_LEN)
		return -ERANGE;

	hash = kfs_xattr_name_hash(name_index, name, name_len);

	down_read(&ki->ext_rwsem);

	/* 1. Probe inline tail inside KFS_BLK_INODE. */
	if (kfs_xattr_inline_present(ki)) {
		struct folio *folio;

		folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio)) {
			ret = PTR_ERR(folio);
			goto out_unlock;
		}

		{
			const struct kfs_inode *raw = folio_address(folio);
			size_t xlen = ki->i_inline_xattr_len;
			size_t body_cap = xlen - sizeof(struct kfs_xattr_hdr);
			const struct kfs_xattr_hdr *xhdr =
				(const struct kfs_xattr_hdr *)
				(raw->payload + KFS_INODE_PAYLOAD_SIZE - xlen);
			const u8 *body = (const u8 *)(xhdr + 1);

			ret = kfs_xattr_validate_hdr(sbi, inode, xhdr, body_cap);
			if (!ret) {
				ret = kfs_xattr_find_in_body(body,
							     le16_to_cpu(xhdr->used_bytes),
							     name_index, name,
							     name_len, hash,
							     &off, &rec_len,
							     &val_len);
				if (!ret)
					ret = kfs_xattr_copy_out(body, off,
								 name_len,
								 val_len,
								 buffer, size);
			}
		}

		kfs_node_folio_put(folio, false);
		if (ret != -ENODATA)
			goto out_unlock;
	}

	/* 2. Probe external KFS_BLK_XATTR node if present. */
	if (ki->i_xattr_nid_gen != 0) {
		struct folio *folio = kfs_xattr_get_ext_folio(inode);

		if (IS_ERR(folio)) {
			ret = PTR_ERR(folio);
			goto out_unlock;
		}

		{
			const struct kfs_xattr_block *xblk = folio_address(folio);

			ret = kfs_xattr_find_in_body(xblk->body,
						     le16_to_cpu(xblk->xhdr.used_bytes),
						     name_index, name,
						     name_len, hash,
						     &off, &rec_len, &val_len);
			if (!ret)
				ret = kfs_xattr_copy_out(xblk->body, off,
							 name_len, val_len,
							 buffer, size);
		}

		kfs_node_folio_put(folio, false);
	}

out_unlock:
	up_read(&ki->ext_rwsem);
	return ret;
}

static int kfs_xattr_list_region(struct inode *inode,
				 const struct kfs_xattr_hdr *xhdr,
				 const u8 *body, size_t body_cap,
				 char *buffer, size_t size, size_t *pos)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	size_t used_bytes, off = 0;
	int err;

	err = kfs_xattr_validate_hdr(sbi, inode, xhdr, body_cap);
	if (err)
		return err;

	used_bytes = le16_to_cpu(xhdr->used_bytes);
	while (off + sizeof(struct kfs_xattr_entry) <= used_bytes) {
		const struct kfs_xattr_entry *e =
			(const struct kfs_xattr_entry *)(body + off);
		const char *prefix;
		size_t prefix_len = 0, full_len, rec_len;

		if (e->name_index == 0)
			break;

		rec_len = kfs_xattr_entry_size(e->name_len,
					       le16_to_cpu(e->val_len));
		if (off + rec_len > used_bytes)
			return -EUCLEAN;

		if (kfs_xattr_index_listable(inode, e->name_index)) {
			prefix = kfs_xattr_prefix_for_index(e->name_index,
							    &prefix_len);
			if (prefix) {
				full_len = prefix_len + e->name_len + 1;
				if (buffer && size > 0) {
					if (*pos + full_len > size)
						return -ERANGE;
					memcpy(buffer + *pos, prefix, prefix_len);
					if (e->name_len > 0)
						memcpy(buffer + *pos + prefix_len,
						       body + off + sizeof(*e),
						       e->name_len);
					buffer[*pos + prefix_len + e->name_len] = '\0';
				}
				*pos += full_len;
			}
		}

		off += rec_len;
	}

	return 0;
}

ssize_t kfs_listxattr(struct dentry *dentry, char *buffer, size_t size)
{
	struct inode *inode = d_inode(dentry);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	size_t pos = 0;
	int err = 0;

	down_read(&ki->ext_rwsem);

	if (kfs_xattr_inline_present(ki)) {
		struct folio *folio;

		folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio)) {
			err = PTR_ERR(folio);
			goto out_unlock;
		}

		{
			const struct kfs_inode *raw = folio_address(folio);
			size_t xlen = ki->i_inline_xattr_len;
			const struct kfs_xattr_hdr *xhdr =
				(const struct kfs_xattr_hdr *)
				(raw->payload + KFS_INODE_PAYLOAD_SIZE - xlen);

			err = kfs_xattr_list_region(inode, xhdr,
						    (const u8 *)(xhdr + 1),
						    xlen - sizeof(*xhdr),
						    buffer, size, &pos);
		}

		kfs_node_folio_put(folio, false);
		if (err)
			goto out_unlock;
	}

	if (ki->i_xattr_nid_gen != 0) {
		struct folio *folio = kfs_xattr_get_ext_folio(inode);

		if (IS_ERR(folio)) {
			err = PTR_ERR(folio);
			goto out_unlock;
		}

		{
			const struct kfs_xattr_block *xblk = folio_address(folio);

			err = kfs_xattr_list_region(inode, &xblk->xhdr,
						    xblk->body,
						    KFS_XATTR_BLOCK_BODY_SIZE,
						    buffer, size, &pos);
		}

		kfs_node_folio_put(folio, false);
	}

out_unlock:
	up_read(&ki->ext_rwsem);
	return err ? err : (ssize_t)pos;
}

struct kfs_xattr_probe {
	bool	found_inline;
	size_t	inline_off;
	size_t	inline_rec_len;
	size_t	inline_used;
	size_t	front_used;

	bool	found_ext;
	size_t	ext_off;
	size_t	ext_rec_len;
	size_t	ext_used;
};

static int kfs_xattr_probe_all(struct inode *inode, int name_index,
			       const char *name, size_t name_len, u32 hash,
			       struct kfs_xattr_probe *p)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct folio *folio;
	int err = 0;

	memset(p, 0, sizeof(*p));

	/* Inspect KFS_BLK_INODE first and release before touching KFS_BLK_XATTR. */
	folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	{
		const struct kfs_inode *raw = folio_address(folio);

		p->front_used = kfs_inode_front_used(inode, ki, raw);
		if (kfs_xattr_inline_present(ki)) {
			size_t xlen = ki->i_inline_xattr_len;
			size_t body_cap = xlen - sizeof(struct kfs_xattr_hdr);
			const struct kfs_xattr_hdr *xhdr =
				(const struct kfs_xattr_hdr *)
				(raw->payload + KFS_INODE_PAYLOAD_SIZE - xlen);

			err = kfs_xattr_validate_hdr(sbi, inode, xhdr, body_cap);
			if (!err) {
				p->inline_used = le16_to_cpu(xhdr->used_bytes);
				err = kfs_xattr_find_in_body((const u8 *)(xhdr + 1),
							     p->inline_used,
							     name_index, name,
							     name_len, hash,
							     &p->inline_off,
							     &p->inline_rec_len,
							     NULL);
				if (err == 0)
					p->found_inline = true;
				else if (err == -ENODATA)
					err = 0;
			}
		}
	}

	kfs_node_folio_put(folio, false);
	if (err)
		return err;

	if (ki->i_xattr_nid_gen != 0) {
		folio = kfs_xattr_get_ext_folio(inode);
		if (IS_ERR(folio))
			return PTR_ERR(folio);

		{
			const struct kfs_xattr_block *xblk = folio_address(folio);

			p->ext_used = le16_to_cpu(xblk->xhdr.used_bytes);
			err = kfs_xattr_find_in_body(xblk->body, p->ext_used,
						     name_index, name, name_len,
						     hash, &p->ext_off,
						     &p->ext_rec_len, NULL);
			if (err == 0)
				p->found_ext = true;
			else if (err == -ENODATA)
				err = 0;
		}

		kfs_node_folio_put(folio, false);
	}

	return err;
}

static int kfs_xattr_delete_inline(struct inode *inode, size_t off,
				   size_t rec_len)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct folio *folio;
	struct kfs_inode *raw;
	struct kfs_xattr_hdr *xhdr;
	size_t xlen = ki->i_inline_xattr_len;

	folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	raw = folio_address(folio);
	xhdr = (struct kfs_xattr_hdr *)(raw->payload +
					KFS_INODE_PAYLOAD_SIZE - xlen);
	kfs_xattr_remove_at(xhdr, (u8 *)(xhdr + 1), xlen - sizeof(*xhdr),
			    off, rec_len);
	kfs_node_folio_put(folio, true);
	return 0;
}

static int kfs_xattr_delete_ext(struct inode *inode, size_t off, size_t rec_len)
{
	struct folio *folio;
	struct kfs_xattr_block *xblk;
	bool empty;

	folio = kfs_xattr_get_ext_folio(inode);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	xblk = folio_address(folio);
	kfs_xattr_remove_at(&xblk->xhdr, xblk->body, KFS_XATTR_BLOCK_BODY_SIZE,
			    off, rec_len);
	empty = (le16_to_cpu(xblk->xhdr.entry_count) == 0);
	kfs_node_folio_put(folio, !empty);

	if (empty)
		return kfs_xattr_free_ext_locked(inode);
	return 0;
}

/*
 * Grow or initialize the inline xattr tail inside kfs_inode.payload, shifting
 * any existing header+entries left to [KFS_INODE_PAYLOAD_SIZE - new_len] so
 * xhdr always starts at the tail boundary.
 */
static int kfs_xattr_set_inline(struct inode *inode, size_t new_xlen,
				bool found, size_t old_off, size_t old_rec_len,
				int name_index, const char *name,
				size_t name_len, u32 hash,
				const void *value, size_t val_len)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct folio *folio;
	struct kfs_inode *raw;
	struct kfs_xattr_hdr *xhdr;
	size_t old_xlen = kfs_xattr_inline_present(ki) ? ki->i_inline_xattr_len : 0;
	int err;

	folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	raw = folio_address(folio);

	if (old_xlen == 0) {
		u8 *dst = raw->payload + KFS_INODE_PAYLOAD_SIZE - new_xlen;

		memset(dst, 0, new_xlen);
		xhdr = (struct kfs_xattr_hdr *)dst;
		xhdr->magic = cpu_to_le32(KFS_MAGIC_XATTR);
		xhdr->entry_count = 0;
		xhdr->used_bytes = 0;
		xhdr->reserved = 0;
		ki->i_flags |= KFS_INODE_INLINE_XATTR;
		ki->i_inline_xattr_len = (u32)new_xlen;
	} else if (new_xlen > old_xlen) {
		u8 *old_base = raw->payload + KFS_INODE_PAYLOAD_SIZE - old_xlen;
		u8 *new_base = raw->payload + KFS_INODE_PAYLOAD_SIZE - new_xlen;

		memmove(new_base, old_base, old_xlen);
		memset(new_base + old_xlen, 0, new_xlen - old_xlen);
		ki->i_inline_xattr_len = (u32)new_xlen;
		xhdr = (struct kfs_xattr_hdr *)new_base;
	} else {
		xhdr = (struct kfs_xattr_hdr *)
			(raw->payload + KFS_INODE_PAYLOAD_SIZE - old_xlen);
		new_xlen = old_xlen;
	}

	err = kfs_xattr_write_entry(xhdr, (u8 *)(xhdr + 1),
				    new_xlen - sizeof(*xhdr), found, old_off,
				    old_rec_len, name_index, name, name_len,
				    hash, value, val_len);
	kfs_node_folio_put(folio, err == 0);
	return err;
}

static int kfs_xattr_set_ext(struct inode *inode, bool found, size_t old_off,
			     size_t old_rec_len, int name_index,
			     const char *name, size_t name_len, u32 hash,
			     const void *value, size_t val_len)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct folio *folio;
	struct kfs_xattr_block *xblk;
	u64 new_nid = KFS_INVALID_NID;
	u16 new_gen = 0;
	bool alloc_new = (ki->i_xattr_nid_gen == 0);
	int err;

	if (alloc_new) {
		err = kfs_nid_alloc(sbi, inode->i_ino, &new_nid, &new_gen);
		if (err)
			return err;

		folio = kfs_node_folio_get(sbi, new_nid, KFS_BLK_XATTR);
		if (IS_ERR(folio)) {
			kfs_nid_free(sbi, new_nid);
			return PTR_ERR(folio);
		}

		xblk = folio_address(folio);
		xblk->xhdr.magic = cpu_to_le32(KFS_MAGIC_XATTR);
		xblk->xhdr.entry_count = 0;
		xblk->xhdr.used_bytes = 0;
		xblk->xhdr.reserved = 0;
		memset(xblk->body, 0, KFS_XATTR_BLOCK_BODY_SIZE);
	} else {
		folio = kfs_xattr_get_ext_folio(inode);
		if (IS_ERR(folio))
			return PTR_ERR(folio);
		xblk = folio_address(folio);
	}

	err = kfs_xattr_write_entry(&xblk->xhdr, xblk->body,
				    KFS_XATTR_BLOCK_BODY_SIZE, found, old_off,
				    old_rec_len, name_index, name, name_len,
				    hash, value, val_len);
	kfs_node_folio_put(folio, err == 0);

	if (err) {
		if (alloc_new) {
			truncate_inode_pages_range(sbi->node_inode->i_mapping,
						   (loff_t)new_nid << PAGE_SHIFT,
						   (((loff_t)new_nid + 1) << PAGE_SHIFT) - 1);
			kfs_nid_free(sbi, new_nid);
		}
		return err;
	}

	if (alloc_new)
		ki->i_xattr_nid_gen = kfs_nid_gen_pack(new_nid, new_gen);

	return 0;
}

int kfs_xattr_set(struct inode *inode, int name_index, const char *name,
		  const void *value, size_t size, int flags)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_xattr_probe probe;
	size_t name_len, need, max_inline, target_xlen = 0;
	bool exists, can_fit_inline = false;
	u32 hash;
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (!name || !kfs_xattr_prefix_for_index(name_index, NULL))
		return -EINVAL;
	if (flags & ~(XATTR_CREATE | XATTR_REPLACE))
		return -EINVAL;

	name_len = strlen(name);
	if (name_len > KFS_NAME_LEN)
		return -ERANGE;

	if (value) {
		if (size > KFS_XATTR_BLOCK_BODY_SIZE)
			return -ENOSPC;
		need = kfs_xattr_entry_size(name_len, size);
		if (need > KFS_XATTR_BLOCK_BODY_SIZE)
			return -ENOSPC;
	} else {
		need = 0;
	}

	hash = kfs_xattr_name_hash(name_index, name, name_len);

	/* Rank 6 (cp_rwsem) -> Rank 7 (ext_rwsem) -> Rank 8 (single node folio). */
	down_read(&sbi->cp_rwsem);
	down_write(&ki->ext_rwsem);

	err = kfs_xattr_probe_all(inode, name_index, name, name_len, hash,
				  &probe);
	if (err)
		goto out_unlock;

	exists = probe.found_inline || probe.found_ext;

	if (!value) {
		if (!exists) {
			err = -ENODATA;
			goto out_unlock;
		}
		if (probe.found_inline)
			err = kfs_xattr_delete_inline(inode, probe.inline_off,
						      probe.inline_rec_len);
		else
			err = kfs_xattr_delete_ext(inode, probe.ext_off,
						   probe.ext_rec_len);
		if (!err) {
			inode_set_ctime_current(inode);
			kfs_mark_inode_dirty_meta(inode);
		}
		goto out_unlock;
	}

	if ((flags & XATTR_CREATE) && exists) {
		err = -EEXIST;
		goto out_unlock;
	}
	if ((flags & XATTR_REPLACE) && !exists) {
		err = -ENODATA;
		goto out_unlock;
	}

	/* Determine whether the attribute fits in the inline tail (possibly growing it). */
	{
		size_t avail = probe.front_used < KFS_INODE_PAYLOAD_SIZE ?
			       KFS_INODE_PAYLOAD_SIZE - probe.front_used : 0;
		size_t cur_xlen = kfs_xattr_inline_present(ki) ?
				  ki->i_inline_xattr_len : 0;
		size_t new_body_used = (probe.found_inline ?
					probe.inline_used - probe.inline_rec_len :
					probe.inline_used) + need;

		max_inline = round_down(min_t(size_t, avail, KFS_INLINE_XATTR_MAX),
					KFS_INLINE_XATTR_ALIGN);
		if (max_inline < cur_xlen)
			max_inline = cur_xlen;

		if (sizeof(struct kfs_xattr_hdr) + new_body_used <= max_inline) {
			target_xlen = round_up(sizeof(struct kfs_xattr_hdr) +
					       new_body_used,
					       KFS_INLINE_XATTR_ALIGN);
			if (cur_xlen == 0 &&
			    target_xlen < KFS_INLINE_XATTR_DEFAULT &&
			    KFS_INLINE_XATTR_DEFAULT <= max_inline)
				target_xlen = KFS_INLINE_XATTR_DEFAULT;
			if (target_xlen < cur_xlen)
				target_xlen = cur_xlen;
			can_fit_inline = true;
		}
	}

	if (can_fit_inline) {
		err = kfs_xattr_set_inline(inode, target_xlen,
					   probe.found_inline, probe.inline_off,
					   probe.inline_rec_len, name_index,
					   name, name_len, hash, value, size);
		if (!err && probe.found_ext)
			err = kfs_xattr_delete_ext(inode, probe.ext_off,
						   probe.ext_rec_len);
	} else {
		size_t new_ext_used = (probe.found_ext ?
				       probe.ext_used - probe.ext_rec_len :
				       probe.ext_used) + need;

		if (new_ext_used > KFS_XATTR_BLOCK_BODY_SIZE) {
			err = -ENOSPC;
			goto out_unlock;
		}

		err = kfs_xattr_set_ext(inode, probe.found_ext, probe.ext_off,
					probe.ext_rec_len, name_index, name,
					name_len, hash, value, size);
		if (!err && probe.found_inline)
			err = kfs_xattr_delete_inline(inode, probe.inline_off,
						      probe.inline_rec_len);
	}

	if (!err) {
		inode_set_ctime_current(inode);
		kfs_mark_inode_dirty_meta(inode);
	}

out_unlock:
	up_write(&ki->ext_rwsem);
	up_read(&sbi->cp_rwsem);
	return err;
}

static int kfs_xattr_handler_get(const struct xattr_handler *handler,
				 struct dentry *dentry, struct inode *inode,
				 const char *name, void *buffer, size_t size)
{
	return kfs_xattr_get(inode, handler->flags, name, buffer, size);
}

static int kfs_xattr_handler_set(const struct xattr_handler *handler,
				 struct mnt_idmap *idmap,
				 struct dentry *dentry, struct inode *inode,
				 const char *name, const void *value,
				 size_t size, int flags)
{
	return kfs_xattr_set(inode, handler->flags, name, value, size, flags);
}

static bool kfs_xattr_trusted_list(struct dentry *dentry)
{
	return capable(CAP_SYS_ADMIN);
}

static const struct xattr_handler kfs_xattr_user_handler = {
	.prefix	= XATTR_USER_PREFIX,
	.flags	= KFS_XATTR_IDX_USER,
	.get	= kfs_xattr_handler_get,
	.set	= kfs_xattr_handler_set,
};

static const struct xattr_handler kfs_xattr_trusted_handler = {
	.prefix	= XATTR_TRUSTED_PREFIX,
	.flags	= KFS_XATTR_IDX_TRUSTED,
	.list	= kfs_xattr_trusted_list,
	.get	= kfs_xattr_handler_get,
	.set	= kfs_xattr_handler_set,
};

static const struct xattr_handler kfs_xattr_security_handler = {
	.prefix	= XATTR_SECURITY_PREFIX,
	.flags	= KFS_XATTR_IDX_SECURITY,
	.get	= kfs_xattr_handler_get,
	.set	= kfs_xattr_handler_set,
};

const struct xattr_handler * const kfs_xattr_handlers[] = {
	&kfs_xattr_user_handler,
	&kfs_xattr_trusted_handler,
	&kfs_xattr_security_handler,
	NULL,
};
