/* SPDX-License-Identifier: GPL-2.0 OR 0BSD */
/*
 * Linux kernel API compatibility wrappers (Linux 6.12 LTS through 7.3+).
 *
 * Isolates upstream VFS, folio, block-holder, and iomap signature changes
 * behind small inline helpers so the driver sources stay readable across
 * supported kernel releases.
 */
#ifndef _KFS_COMPAT_H
#define _KFS_COMPAT_H

#include <linux/blkdev.h>
#include <linux/fs.h>
#include <linux/iomap.h>
#include <linux/pagemap.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 15, 0)
#include <linux/pagevec.h>
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 16, 0)
#include <linux/fs_types.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
#include <linux/fs/super.h>
#endif

/* Companion block device open/release using superblock holder ops. */
static inline struct file *kfs_bdev_file_open(const char *path,
					      blk_mode_t mode,
					      struct super_block *sb)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
	return fs_bdev_file_open_by_path(path, mode, sb, sb);
#else
	return bdev_file_open_by_path(path, mode, sb, &fs_holder_ops);
#endif
}

static inline void kfs_bdev_file_release(struct file *bdev_file,
					 struct super_block *sb)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
	fs_bdev_file_release(bdev_file, sb);
#else
	fput(bdev_file);
#endif
}

/* Lockless/locked read of inode->i_state across struct inode_state_flags. */
static inline unsigned int kfs_inode_state_read_once(struct inode *inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	return inode_state_read_once(inode);
#else
	return READ_ONCE(inode->i_state);
#endif
}

/* Folio page index (folio_index() was removed in 6.16; folio_pgoff() is universal). */
static inline pgoff_t kfs_folio_index(struct folio *folio)
{
	return folio_pgoff(folio);
}

/*
 * Linux 6.16 moved CoW and unwritten markers onto iomap_ioend->io_flags
 * (IOMAP_IOEND_SHARED / IOMAP_IOEND_UNWRITTEN) and added the void *private
 * argument to iomap_truncate_page(), iomap_zero_range(), and
 * iomap_page_mkwrite().
 *
 * Linux 6.17 renamed struct iomap_folio_ops -> struct iomap_write_ops, moved it
 * out of struct iomap into explicit buffered-write arguments, and switched
 * iomap_writeback_ops to writeback_range/writeback_submit.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
#define KFS_IOMAP_WB_COW_FLAG		IOMAP_F_SHARED

static inline bool kfs_ioend_is_cow(const struct iomap_ioend *ioend)
{
	return (ioend->io_flags & IOMAP_IOEND_SHARED) != 0;
}

static inline bool kfs_ioend_is_unwritten(const struct iomap_ioend *ioend)
{
	return (ioend->io_flags & IOMAP_IOEND_UNWRITTEN) != 0;
}
#else
#define KFS_IOMAP_WB_COW_FLAG		IOMAP_F_PRIVATE

static inline bool kfs_ioend_is_cow(const struct iomap_ioend *ioend)
{
	return (ioend->io_flags & IOMAP_F_PRIVATE) != 0;
}

static inline bool kfs_ioend_is_unwritten(const struct iomap_ioend *ioend)
{
	return ioend->io_type == IOMAP_UNWRITTEN;
}
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
#define KFS_IOMAP_WRITE_OPS		struct iomap_write_ops
#define KFS_IOMAP_NEW_WRITEBACK		1

static inline void kfs_iomap_set_folio_ops(struct iomap *iomap,
					   const KFS_IOMAP_WRITE_OPS *ops)
{
}

static inline ssize_t
kfs_iomap_file_buffered_write(struct kiocb *iocb, struct iov_iter *from,
			      const struct iomap_ops *ops,
			      const KFS_IOMAP_WRITE_OPS *write_ops,
			      void *private)
{
	return iomap_file_buffered_write(iocb, from, ops, write_ops, private);
}

static inline int
kfs_iomap_truncate_page(struct inode *inode, loff_t pos, bool *did_zero,
			const struct iomap_ops *ops,
			const KFS_IOMAP_WRITE_OPS *write_ops, void *private)
{
	return iomap_truncate_page(inode, pos, did_zero, ops, write_ops,
				   private);
}

static inline int
kfs_iomap_zero_range(struct inode *inode, loff_t pos, loff_t len,
		     bool *did_zero, const struct iomap_ops *ops,
		     const KFS_IOMAP_WRITE_OPS *write_ops, void *private)
{
	return iomap_zero_range(inode, pos, len, did_zero, ops, write_ops,
				private);
}

static inline vm_fault_t
kfs_iomap_page_mkwrite(struct vm_fault *vmf, const struct iomap_ops *ops,
		       void *private)
{
	return iomap_page_mkwrite(vmf, ops, private);
}
#else
#define KFS_IOMAP_WRITE_OPS		struct iomap_folio_ops
#define KFS_IOMAP_NEW_WRITEBACK		0

static inline void kfs_iomap_set_folio_ops(struct iomap *iomap,
					   const KFS_IOMAP_WRITE_OPS *ops)
{
	iomap->folio_ops = ops;
}

static inline ssize_t
kfs_iomap_file_buffered_write(struct kiocb *iocb, struct iov_iter *from,
			      const struct iomap_ops *ops,
			      const KFS_IOMAP_WRITE_OPS *write_ops,
			      void *private)
{
	return iomap_file_buffered_write(iocb, from, ops, private);
}

static inline int
kfs_iomap_truncate_page(struct inode *inode, loff_t pos, bool *did_zero,
			const struct iomap_ops *ops,
			const KFS_IOMAP_WRITE_OPS *write_ops, void *private)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	return iomap_truncate_page(inode, pos, did_zero, ops, private);
#else
	return iomap_truncate_page(inode, pos, did_zero, ops);
#endif
}

static inline int
kfs_iomap_zero_range(struct inode *inode, loff_t pos, loff_t len,
		     bool *did_zero, const struct iomap_ops *ops,
		     const KFS_IOMAP_WRITE_OPS *write_ops, void *private)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	return iomap_zero_range(inode, pos, len, did_zero, ops, private);
#else
	return iomap_zero_range(inode, pos, len, did_zero, ops);
#endif
}

static inline vm_fault_t
kfs_iomap_page_mkwrite(struct vm_fault *vmf, const struct iomap_ops *ops,
		       void *private)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	return iomap_page_mkwrite(vmf, ops, private);
#else
	return iomap_page_mkwrite(vmf, ops);
#endif
}
#endif /* LINUX_VERSION_CODE >= 6.17 */

/* Linux 6.19 introduced iomap_bio_read_folio() / iomap_bio_readahead(). */
static inline int kfs_iomap_read_folio(struct folio *folio,
				       const struct iomap_ops *ops)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	iomap_bio_read_folio(folio, ops);
	return 0;
#else
	return iomap_read_folio(folio, ops);
#endif
}

static inline void kfs_iomap_readahead(struct readahead_control *rac,
				       const struct iomap_ops *ops)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	iomap_bio_readahead(rac, ops);
#else
	iomap_readahead(rac, ops);
#endif
}

/*
 * Linux 6.15 changed inode_operations->mkdir() return type from int to
 * struct dentry * (NULL on success, ERR_PTR(err) on failure).
 * Linux 7.3 dropped the unused bool excl parameter from ->create().
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
#define KFS_MKDIR_RET			struct dentry *
#define KFS_MKDIR_RETURN(err)		((err) ? ERR_PTR(err) : NULL)
#else
#define KFS_MKDIR_RET			int
#define KFS_MKDIR_RETURN(err)		(err)
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
#define KFS_CREATE_HAS_EXCL		0
#else
#define KFS_CREATE_HAS_EXCL		1
#endif

#endif /* _KFS_COMPAT_H */
