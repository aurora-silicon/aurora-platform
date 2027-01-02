/* SPDX-License-Identifier: MIT */
/*
 * Filesystem-safe direct swapfile creation (Btrfs NOCOW non-snapshotted
 * subvolume, ext4/xfs contiguous allocation), native SWAPSPACE2 formatting,
 * block-layer encryption detection (LUKS2 / dm-crypt / dm-inlinecrypt), and
 * fallback zram activation when disk swap is unavailable or unencrypted.
 */
#define _GNU_SOURCE
#include "pager.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/dm-ioctl.h>
#include <linux/fs.h>
#include <linux/loop.h>
#include <linux/magic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/swap.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#ifndef BTRFS_SUPER_MAGIC
#define BTRFS_SUPER_MAGIC 0x9123683EU
#endif
#ifndef EXT4_SUPER_MAGIC
#define EXT4_SUPER_MAGIC 0xEF53U
#endif
#ifndef XFS_SUPER_MAGIC
#define XFS_SUPER_MAGIC 0x58465342U
#endif
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994U
#endif
#ifndef RAMFS_MAGIC
#define RAMFS_MAGIC 0x858458f6U
#endif
#ifndef OVERLAYFS_SUPER_MAGIC
#define OVERLAYFS_SUPER_MAGIC 0x794c7630U
#endif

#ifndef FS_COMPR_FL
#define FS_COMPR_FL 0x00000004U
#endif
#ifndef FS_NOCOMP_FL
#define FS_NOCOMP_FL 0x00000400U
#endif
#ifndef FS_NOCOW_FL
#define FS_NOCOW_FL 0x00800000U
#endif

#ifndef SWAP_FLAG_DISCARD
#define SWAP_FLAG_DISCARD 0x10000
#endif
#ifndef SWAP_FLAG_DISCARD_ONCE
#define SWAP_FLAG_DISCARD_ONCE 0x20000
#endif

#ifndef BTRFS_FIRST_FREE_OBJECTID
#define BTRFS_FIRST_FREE_OBJECTID 256ULL
#endif

#ifndef BTRFS_IOCTL_MAGIC
#define BTRFS_IOCTL_MAGIC 0x94
#endif
#ifndef BTRFS_VOL_NAME_MAX
#define BTRFS_VOL_NAME_MAX 255
#endif
#ifndef BTRFS_PATH_NAME_MAX
#define BTRFS_PATH_NAME_MAX 4087
#endif

#ifndef DM_SECURE_DATA_FLAG
#define DM_SECURE_DATA_FLAG (1U << 16)
#endif

static void pager_secure_zero(void *ptr, size_t len)
{
	volatile unsigned char *p = (volatile unsigned char *)ptr;
	while (len--)
		*p++ = 0;
}

static bool swap_dir_st_is_secure(const struct stat *st, bool require_root)
{
	if (!st || !S_ISDIR(st->st_mode))
		return false;
	uid_t req_uid = (require_root || geteuid() == 0) ? (uid_t)0 : geteuid();
	if (st->st_uid != req_uid)
		return false;
	if ((st->st_mode & (S_IWGRP | S_IWOTH)) != 0)
		return false;
	return true;
}

static bool swap_dir_fd_is_secure(const struct pager_paths *paths,
				  int dirfd,
				  const char *resolved_dir)
{
	bool live = (!paths || strcmp(paths->sys_root, "/sys") == 0);
	struct stat st;
	if (fstat(dirfd, &st) < 0 || !swap_dir_st_is_secure(&st, live))
		return false;

	if (live && resolved_dir && resolved_dir[0] == '/') {
		char cur[PAGER_PATH_MAX];
		snprintf(cur, sizeof(cur), "%s", resolved_dir);
		size_t len = strlen(cur);
		while (len > 1 && cur[len - 1] == '/')
			cur[--len] = '\0';

		for (;;) {
			struct stat ast;
			if (lstat(cur, &ast) < 0 || !swap_dir_st_is_secure(&ast, true))
				return false;
			if (strcmp(cur, "/") == 0)
				break;
			char *slash = strrchr(cur, '/');
			if (!slash)
				break;
			if (slash == cur)
				cur[1] = '\0';
			else
				*slash = '\0';
		}
	}
	return true;
}

static int read_sys_line(const char *path, char *buf, size_t bufsz);
static bool parse_sys_block_majmin(const struct pager_paths *paths,
				   const char *dev_path,
				   unsigned int *maj_out,
				   unsigned int *min_out);
static bool dev_has_loop_ancestry(const struct pager_paths *paths,
				  unsigned int maj, unsigned int min,
				  int depth);

bool pager_file_has_swap_header_fd(int fd, int expected_index)
{
	if (fd < 0 || expected_index < 0 || expected_index >= PAGER_MAX_SWAPFILES)
		return false;

	struct stat st;
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 4096)
		return false;

	size_t want = (st.st_size < 65536) ? (size_t)st.st_size : 65536;
	unsigned char hdr[65536];
	size_t got = 0;
	while (got < want) {
		ssize_t r = pread(fd, hdr + got, want - got, (off_t)got);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return false;
		}
		if (r == 0)
			break;
		got += (size_t)r;
	}
	if (got < 4096)
		return false;

	uint32_t version = 0;
	memcpy(&version, hdr + 1024, sizeof(version));
	if (version != 1U)
		return false;

	char expected_label[16];
	int elen = snprintf(expected_label, sizeof(expected_label),
			    "aurora-swap%d", expected_index);
	if (elen <= 0 || elen >= (int)sizeof(expected_label))
		return false;
	if (memcmp(hdr + 1052, expected_label, (size_t)elen) != 0)
		return false;
	if (hdr[1052 + elen] != '\0')
		return false;

	static const size_t page_sizes[] = { 4096, 16384, 65536 };
	for (size_t i = 0; i < sizeof(page_sizes) / sizeof(page_sizes[0]); i++) {
		size_t ps = page_sizes[i];
		if (ps <= got && memcmp(hdr + ps - 10, "SWAPSPACE2", 10) == 0)
			return true;
	}
	return false;
}

bool pager_file_has_swap_header_path(const char *path, int expected_index)
{
	if (!path || path[0] == '\0')
		return false;
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return false;
	bool ok = pager_file_has_swap_header_fd(fd, expected_index);
	close(fd);
	return ok;
}

static bool is_loop_block_name(const char *name)
{
	if (!name || strncmp(name, "loop", 4) != 0 || !isdigit((unsigned char)name[4]))
		return false;
	for (const char *p = name + 4; *p != '\0'; p++) {
		if (!isdigit((unsigned char)*p))
			return false;
	}
	return true;
}

/*
 * Check whether (dev, ino) is currently attached as the backing file of any
 * kernel loop device. Fails closed (returns true) on unexpected inspection
 * errors so an in-use loop backing file is never unlinked.
 */
static bool file_used_by_any_loop(const struct pager_paths *paths,
				  dev_t dev,
				  ino_t ino,
				  char *loop_out,
				  size_t loop_sz)
{
	if (loop_out && loop_sz > 0)
		loop_out[0] = '\0';
	if (!paths)
		return false;

	char block_dir[PAGER_PATH_MAX + 32];
	snprintf(block_dir, sizeof(block_dir), "%s/block", paths->sys_root);
	DIR *dir = opendir(block_dir);
	if (!dir)
		return (errno != ENOENT);

	bool in_use = false;
	bool live = (strcmp(paths->dev_root, "/dev") == 0);
	struct dirent *de;
	for (;;) {
		errno = 0;
		de = readdir(dir);
		if (!de) {
			if (errno != 0)
				in_use = true;
			break;
		}
		if (!is_loop_block_name(de->d_name))
			continue;

		bool ioctl_checked = false;
		if (live) {
			char ldev[PAGER_PATH_MAX + 280];
			snprintf(ldev, sizeof(ldev), "%s/%s",
				 paths->dev_root, de->d_name);
			int lfd = open(ldev, O_RDONLY | O_CLOEXEC);
			if (lfd >= 0) {
				struct loop_info64 lo64;
				memset(&lo64, 0, sizeof(lo64));
				int irc = ioctl(lfd, LOOP_GET_STATUS64, &lo64);
				int saved = errno;
				close(lfd);
				if (irc == 0) {
					ioctl_checked = true;
					if (lo64.lo_inode != 0 &&
					    lo64.lo_device == (uint64_t)dev &&
					    lo64.lo_inode == (uint64_t)ino) {
						if (loop_out && loop_sz > 0)
							snprintf(loop_out, loop_sz, "%.32s",
								 de->d_name);
						in_use = true;
						break;
					}
				} else if (saved == ENXIO || saved == ENOENT) {
					ioctl_checked = true;
				}
			} else if (errno == ENOENT || errno == ENXIO) {
				ioctl_checked = true;
			}
		}

		if (ioctl_checked)
			continue;

		char bf_path[PAGER_PATH_MAX + 320];
		char bf_val[PAGER_PATH_MAX];
		snprintf(bf_path, sizeof(bf_path), "%s/%s/loop/backing_file",
			 block_dir, de->d_name);
		int brc = read_sys_line(bf_path, bf_val, sizeof(bf_val));
		if (brc == 0 && bf_val[0] != '\0') {
			struct stat bst;
			if (stat(bf_val, &bst) == 0 &&
			    bst.st_dev == dev && bst.st_ino == ino) {
				if (loop_out && loop_sz > 0)
					snprintf(loop_out, loop_sz, "%.32s", de->d_name);
				in_use = true;
				break;
			}
		} else if (brc < 0 && brc != -ENOENT) {
			if (loop_out && loop_sz > 0)
				snprintf(loop_out, loop_sz, "%.32s", de->d_name);
			in_use = true;
			break;
		}
	}
	closedir(dir);
	return in_use;
}

bool pager_swaps_have_legacy_loop(const struct pager_paths *paths,
				  const struct pager_swaps_snapshot *swaps)
{
	if (!paths || !swaps || swaps->read_failed)
		return false;

	for (size_t i = 0; i < swaps->count; i++) {
		const struct pager_swap_entry *e = &swaps->entries[i];
		if (e->is_zram || strcmp(e->type, "file") == 0)
			continue;
		unsigned int maj = 0, min = 0;
		if (parse_sys_block_majmin(paths, e->path, &maj, &min) &&
		    dev_has_loop_ancestry(paths, maj, min, 0))
			return true;
	}
	return false;
}

struct pager_btrfs_vol_args {
	int64_t fd;
	char name[BTRFS_PATH_NAME_MAX + 1];
};

#define PAGER_BTRFS_IOC_SUBVOL_CREATE \
	_IOW(BTRFS_IOCTL_MAGIC, 14, struct pager_btrfs_vol_args)

struct pager_btrfs_fs_info_args {
	uint64_t max_id;
	uint64_t num_devices;
	uint8_t fsid[16];
	uint32_t nodesize;
	uint32_t sectorsize;
	uint32_t clone_alignment;
	uint16_t csum_type;
	uint16_t csum_size;
	uint64_t flags;
	uint64_t generation;
	uint8_t metadata_uuid[16];
	uint8_t reserved[944];
};

_Static_assert(sizeof(struct pager_btrfs_fs_info_args) == 1024,
	       "btrfs_ioctl_fs_info_args size must be 1024 bytes");

#define PAGER_BTRFS_IOC_FS_INFO \
	_IOR(BTRFS_IOCTL_MAGIC, 31, struct pager_btrfs_fs_info_args)

enum pager_fs_kind pager_classify_fs_magic(unsigned long magic)
{
	switch (magic) {
	case BTRFS_SUPER_MAGIC:
		return FS_KIND_BTRFS;
	case EXT4_SUPER_MAGIC:
		return FS_KIND_EXT4;
	case XFS_SUPER_MAGIC:
		return FS_KIND_XFS;
	case TMPFS_MAGIC:
		return FS_KIND_TMPFS;
	case RAMFS_MAGIC:
		return FS_KIND_RAMFS;
	case OVERLAYFS_SUPER_MAGIC:
		return FS_KIND_OVERLAY;
	default:
		return FS_KIND_OTHER;
	}
}

static int run_cmd_quiet(const char *const argv[])
{
	pid_t pid = fork();
	if (pid < 0)
		return -errno;
	if (pid == 0) {
		int nullfd = open("/dev/null", O_RDWR);
		if (nullfd >= 0) {
			dup2(nullfd, STDIN_FILENO);
			dup2(nullfd, STDOUT_FILENO);
			dup2(nullfd, STDERR_FILENO);
			if (nullfd > 2)
				close(nullfd);
		}
		execvp(argv[0], (char *const *)argv);
		_exit(127);
	}
	int status = 0;
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -errno;
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		return 0;
	return -EIO;
}

static int default_swapon(void *ctx, const char *path, int flags)
{
	(void)ctx;
	if (swapon(path, flags) == 0)
		return 0;
	int err = errno;
	/* Retry once without discard flags if the filesystem/bdev rejects them. */
	if (err == EINVAL && (flags & (SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_ONCE))) {
		int plain = flags & ~(SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_ONCE);
		if (swapon(path, plain) == 0)
			return 0;
		err = errno;
	}
	return -err;
}

static int default_swapoff(void *ctx, const char *path)
{
	(void)ctx;
	if (swapoff(path) == 0)
		return 0;
	return -errno;
}

/*
 * Btrfs rejects setting FS_NOCOW_FL in the same ioctl while FS_COMPR_FL or
 * FS_NOCOMP_FL is set (fs/btrfs/ioctl.c:check_flags). Clear compression flags
 * and any btrfs.compression xattr first, then set FS_NOCOW_FL on the 0-byte
 * inode before allocating extents.
 */
static int default_set_nocow(void *ctx, int fd)
{
	(void)ctx;
	unsigned int flags = 0;

	if (fremovexattr(fd, "btrfs.compression") < 0 &&
	    errno != ENODATA && errno != EOPNOTSUPP && errno != ENOTSUP) {
		/* Non-fatal if xattrs are unsupported; FS_NOCOW_FL check enforces. */
	}

	if (ioctl(fd, FS_IOC_GETFLAGS, &flags) < 0)
		return -errno;

	if (flags & (FS_COMPR_FL | FS_NOCOMP_FL)) {
		flags &= ~(FS_COMPR_FL | FS_NOCOMP_FL);
		if (ioctl(fd, FS_IOC_SETFLAGS, &flags) < 0)
			return -errno;
	}

	if (!(flags & FS_NOCOW_FL)) {
		flags |= FS_NOCOW_FL;
		if (ioctl(fd, FS_IOC_SETFLAGS, &flags) < 0)
			return -errno;
	}

	/* Verify the flag actually stuck on the inode. */
	flags = 0;
	if (ioctl(fd, FS_IOC_GETFLAGS, &flags) < 0)
		return -errno;
	if (!(flags & FS_NOCOW_FL))
		return -EOPNOTSUPP;
	return 0;
}

static int default_create_subvol(void *ctx, const char *path)
{
	(void)ctx;
	char parent[PAGER_PATH_MAX];
	char name[PAGER_PATH_MAX];

	const char *slash = strrchr(path, '/');
	if (!slash || slash == path || slash[1] == '\0')
		return -EINVAL;

	size_t plen = (size_t)(slash - path);
	if (plen >= sizeof(parent))
		return -ENAMETOOLONG;
	memcpy(parent, path, plen);
	parent[plen] = '\0';
	snprintf(name, sizeof(name), "%s", slash + 1);

	int pfd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (pfd < 0)
		return -errno;

	struct pager_btrfs_vol_args args;
	memset(&args, 0, sizeof(args));
	if (strlen(name) >= sizeof(args.name)) {
		close(pfd);
		return -ENAMETOOLONG;
	}
	snprintf(args.name, sizeof(args.name), "%s", name);

	int rc = 0;
	if (ioctl(pfd, PAGER_BTRFS_IOC_SUBVOL_CREATE, &args) < 0)
		rc = -errno;
	close(pfd);

	if (rc == 0 || rc == -EEXIST)
		return 0;

	/* Fallback to btrfs-progs if ioctl failed for an unusual reason. */
	const char *argv[] = { "btrfs", "subvolume", "create", path, NULL };
	return run_cmd_quiet(argv);
}

static int default_statfs_kind(void *ctx, const char *path,
			       enum pager_fs_kind *kind_out)
{
	(void)ctx;
	struct statfs sfs;
	if (statfs(path, &sfs) < 0)
		return -errno;
	if (kind_out)
		*kind_out = pager_classify_fs_magic((unsigned long)sfs.f_type);
	return 0;
}

static int ops_statfs_kind(const struct pager_fs_ops *ops, const char *path,
			   enum pager_fs_kind *kind_out)
{
	if (ops && ops->do_statfs_kind)
		return ops->do_statfs_kind(ops->ctx, path, kind_out);
	return default_statfs_kind(NULL, path, kind_out);
}

void pager_fs_ops_default(struct pager_fs_ops *ops)
{
	memset(ops, 0, sizeof(*ops));
	ops->do_swapon = default_swapon;
	ops->do_swapoff = default_swapoff;
	ops->do_set_nocow = default_set_nocow;
	ops->do_create_subvol = default_create_subvol;
	ops->do_statfs_kind = default_statfs_kind;
}

static int mkdir_p(const char *path, mode_t mode)
{
	char tmp[PAGER_PATH_MAX];
	snprintf(tmp, sizeof(tmp), "%s", path);
	size_t len = strlen(tmp);
	while (len > 1 && tmp[len - 1] == '/')
		tmp[--len] = '\0';

	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
				return -errno;
			*p = '/';
		}
	}
	if (mkdir(tmp, mode) < 0 && errno != EEXIST)
		return -errno;
	return 0;
}

int pager_ensure_swap_dir(const struct pager_fs_ops *ops,
			  const char *swap_dir,
			  enum pager_fs_kind *fs_kind_out)
{
	if (!swap_dir || swap_dir[0] != '/')
		return -EINVAL;

	/* Canonicalize symlinks in swap_dir or its ancestors before creation. */
	char target[PAGER_PATH_MAX];
	if (!pager_resolve_swap_dir(swap_dir, target, sizeof(target)))
		snprintf(target, sizeof(target), "%s", swap_dir);
	if (strcmp(target, "/") == 0)
		return -EINVAL;

	/* Ensure parent directory exists first. */
	char parent[PAGER_PATH_MAX];
	snprintf(parent, sizeof(parent), "%s", target);
	size_t len = strlen(parent);
	while (len > 1 && parent[len - 1] == '/')
		parent[--len] = '\0';
	char *slash = strrchr(parent, '/');
	if (slash && slash != parent) {
		*slash = '\0';
		int prc = mkdir_p(parent, 0755);
		if (prc < 0)
			return prc;
	} else {
		snprintf(parent, sizeof(parent), "/");
	}

	enum pager_fs_kind kind = FS_KIND_OTHER;
	int sfs_rc = ops_statfs_kind(ops, parent, &kind);
	if (sfs_rc < 0)
		return sfs_rc;
	if (fs_kind_out)
		*fs_kind_out = kind;
	if (pager_fs_is_unsupported(kind))
		return -EOPNOTSUPP;

	struct stat st;
	if (stat(target, &st) == 0) {
		if (!S_ISDIR(st.st_mode))
			return -ENOTDIR;
		if (!swap_dir_st_is_secure(&st, false))
			return -EPERM;
		if (kind == FS_KIND_BTRFS && st.st_ino != BTRFS_FIRST_FREE_OBJECTID) {
			/*
			 * Existing ordinary directory inside a Btrfs subvolume:
			 * warn clearly; caller can still operate on NOCOW files
			 * if the user deliberately pointed swap_dir there, or
			 * fail if snapshots would conflict. Default path
			 * /var/swap/aurora-pager is created as a subvolume below.
			 */
			fprintf(stderr,
				"aurora-pagerd: warning: %s is on Btrfs but is not a dedicated subvolume (ino=%llu)\n",
				target, (unsigned long long)st.st_ino);
		}
	} else if (errno == ENOENT) {
		/* Reject dangling symlinks rather than colliding in mkdir(). */
		struct stat lst;
		if (lstat(target, &lst) == 0)
			return -ENOTDIR;
		if (kind == FS_KIND_BTRFS) {
			if (!ops->do_create_subvol)
				return -EOPNOTSUPP;
			int rc = ops->do_create_subvol(ops->ctx, target);
			if (rc < 0)
				return rc;
		} else {
			if (mkdir(target, 0700) < 0 && errno != EEXIST)
				return -errno;
		}
		if (chmod(target, 0700) < 0 && errno != EPERM)
			return -errno;
	} else {
		return -errno;
	}

	if (ops_statfs_kind(ops, target, &kind) == 0) {
		if (fs_kind_out)
			*fs_kind_out = kind;
		if (pager_fs_is_unsupported(kind))
			return -EOPNOTSUPP;
	}

	if (kind == FS_KIND_BTRFS && ops->do_set_nocow) {
		int dfd = open(target, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (dfd >= 0) {
			(void)ops->do_set_nocow(ops->ctx, dfd);
			close(dfd);
		}
	}
	return 0;
}

/*
 * Write a valid Linux SWAPSPACE2 header matching runtime page_size (4K/16K/64K).
 * Layout verified against linux/include/linux/swap.h (union swap_header) and
 * linux/mm/swapfile.c.
 */
int pager_write_swap_header(int fd, uint64_t size_bytes, uint64_t page_size,
			    const char *label)
{
	if (page_size < 4096 || page_size > 65536 || (page_size & (page_size - 1)) != 0)
		return -EINVAL;

	uint64_t nr_pages = size_bytes / page_size;
	if (nr_pages < 10)
		return -EINVAL;

	uint64_t last_page = nr_pages - 1;
	if (last_page > UINT32_MAX)
		last_page = UINT32_MAX;

	/* Fixed stack buffer up to 64 KiB page size — zero heap allocation. */
	unsigned char page[65536];
	memset(page, 0, page_size);

	uint32_t version = 1;
	uint32_t last_page32 = (uint32_t)last_page;
	uint32_t nr_badpages = 0;

	memcpy(page + 1024, &version, sizeof(version));
	memcpy(page + 1028, &last_page32, sizeof(last_page32));
	memcpy(page + 1032, &nr_badpages, sizeof(nr_badpages));

	unsigned char uuid[16];
	ssize_t rn = getrandom(uuid, sizeof(uuid), 0);
	if (rn != (ssize_t)sizeof(uuid)) {
		/* Deterministic fallback only if getrandom unavailable */
		for (size_t i = 0; i < sizeof(uuid); i++)
			uuid[i] = (unsigned char)(0xA5U ^ (i * 17U));
	}
	/* RFC 4122 v4 UUID */
	uuid[6] = (unsigned char)((uuid[6] & 0x0FU) | 0x40U);
	uuid[8] = (unsigned char)((uuid[8] & 0x3FU) | 0x80U);
	memcpy(page + 1036, uuid, 16);

	if (label && label[0] != '\0') {
		size_t llen = strlen(label);
		if (llen > 15)
			llen = 15;
		memcpy(page + 1052, label, llen);
	}

	memcpy(page + page_size - 10, "SWAPSPACE2", 10);

	size_t off = 0;
	while (off < page_size) {
		ssize_t w = pwrite(fd, page + off, page_size - off, (off_t)off);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		off += (size_t)w;
	}
	return 0;
}

int pager_swapon_priority(int file_index, int base_priority)
{
	int prio = base_priority - file_index;
	if (prio < 1)
		prio = 1;
	if (prio > 32767)
		prio = 32767;
	return prio;
}

int pager_create_and_activate_swapfile(const struct pager_paths *paths,
				       const struct pager_fs_ops *ops,
				       const struct pager_config *cfg,
				       const struct pager_enc_info *enc,
				       enum pager_fs_kind fs_kind,
				       int file_index,
				       uint64_t size_bytes,
				       uint64_t page_size,
				       int64_t now_sec,
				       struct pager_managed_file *out)
{
	if (!paths || !ops || !ops->do_swapon || !cfg || !out || file_index < 0 ||
	    file_index >= PAGER_MAX_SWAPFILES)
		return -EINVAL;
	if (page_size == 0)
		page_size = 4096;

	size_bytes = (size_bytes / page_size) * page_size;
	if (size_bytes < 10 * page_size)
		return -EINVAL;

	char resolved_dir[PAGER_PATH_MAX];
	if (!pager_resolve_swap_dir(cfg->swap_dir, resolved_dir, sizeof(resolved_dir)))
		snprintf(resolved_dir, sizeof(resolved_dir), "%s", cfg->swap_dir);

	/* Never place swapfiles onto RAM-backed or overlay filesystems. */
	enum pager_fs_kind effective_fs = fs_kind;
	if (effective_fs == FS_KIND_UNKNOWN) {
		enum pager_fs_kind probed = FS_KIND_UNKNOWN;
		if (ops_statfs_kind(ops, resolved_dir, &probed) == 0)
			effective_fs = probed;
	}
	if (pager_fs_is_unsupported(effective_fs))
		return -EOPNOTSUPP;

	/*
	 * Fail-closed encryption check: only activate direct swapfiles when
	 * the backing filesystem is verified block-layer encrypted (never
	 * plaintext and never over loop).
	 */
	if (!pager_disk_swap_allowed(cfg, enc))
		return -EOPNOTSUPP;

	int dirfd = open(resolved_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dirfd < 0)
		return -errno;

	struct stat dir_st;
	if (fstat(dirfd, &dir_st) < 0) {
		int saved = errno;
		close(dirfd);
		return -saved;
	}
	if (!S_ISDIR(dir_st.st_mode)) {
		close(dirfd);
		return -ENOTDIR;
	}
	if (!swap_dir_fd_is_secure(paths, dirfd, resolved_dir)) {
		close(dirfd);
		return -EPERM;
	}

	/* Verify backing encryption directly on dirfd before creating any file. */
	struct pager_enc_info fd_enc;
	int vrc = pager_verify_fd_encrypted(paths, dirfd, ops, resolved_dir, &fd_enc);
	if (vrc < 0 || !pager_disk_swap_allowed(cfg, &fd_enc)) {
		close(dirfd);
		return -EOPNOTSUPP;
	}

	memset(out, 0, sizeof(*out));
	out->index = file_index;
	out->size_bytes = size_bytes;
	out->priority = pager_swapon_priority(file_index, cfg->base_priority);
	out->created_at_sec = now_sec;

	char fname[32];
	snprintf(fname, sizeof(fname), "swapfile%d", file_index);
	int bn = snprintf(out->backing_path, sizeof(out->backing_path),
			  "%s/%s", resolved_dir, fname);
	if (bn < 0 || (size_t)bn >= sizeof(out->backing_path)) {
		close(dirfd);
		return -ENAMETOOLONG;
	}

	/*
	 * Only remove a leftover regular file at this slot if it carries our
	 * own SWAPSPACE2 + aurora-swap<N> header and is not attached to any
	 * loop device; refuse to unlink foreign files, symlinks, or loop files.
	 */
	struct stat existing_st;
	if (fstatat(dirfd, fname, &existing_st, AT_SYMLINK_NOFOLLOW) == 0) {
		if (!S_ISREG(existing_st.st_mode)) {
			close(dirfd);
			return -EEXIST;
		}
		int efd = openat(dirfd, fname, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (efd < 0) {
			int saved = errno;
			close(dirfd);
			return (saved == ELOOP) ? -EEXIST : -saved;
		}
		struct stat efd_st;
		bool owned_swap = (fstat(efd, &efd_st) == 0 &&
				   S_ISREG(efd_st.st_mode) &&
				   pager_file_has_swap_header_fd(efd, file_index) &&
				   !file_used_by_any_loop(paths, efd_st.st_dev,
							  efd_st.st_ino, NULL, 0));
		close(efd);
		if (!owned_swap) {
			close(dirfd);
			return -EEXIST;
		}
		struct stat re_st;
		if (fstatat(dirfd, fname, &re_st, AT_SYMLINK_NOFOLLOW) != 0 ||
		    !S_ISREG(re_st.st_mode) ||
		    re_st.st_dev != efd_st.st_dev ||
		    re_st.st_ino != efd_st.st_ino) {
			close(dirfd);
			return -EEXIST;
		}
		if (unlinkat(dirfd, fname, 0) < 0 && errno != ENOENT) {
			int saved = errno;
			close(dirfd);
			return -saved;
		}
	} else if (errno != ENOENT) {
		int saved = errno;
		close(dirfd);
		return -saved;
	}

	int fd = openat(dirfd, fname,
			O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR | O_CLOEXEC, 0600);
	if (fd < 0) {
		int saved = errno;
		close(dirfd);
		return -saved;
	}

	int rc = 0;
	struct stat file_st;
	if (fstat(fd, &file_st) < 0) {
		rc = -errno;
		goto fail_fd;
	}
	if (!S_ISREG(file_st.st_mode) || file_st.st_dev != dir_st.st_dev) {
		rc = -EOPNOTSUPP;
		goto fail_fd;
	}

	/*
	 * Bind the encryption and filesystem verification directly to the
	 * opened swapfile FD to eliminate path-based TOCTOU races.
	 */
	if (strcmp(paths->sys_root, "/sys") == 0) {
		struct statfs fsfs;
		if (fstatfs(fd, &fsfs) < 0) {
			rc = -errno;
			goto fail_fd;
		}
		enum pager_fs_kind fd_fs =
			pager_classify_fs_magic((unsigned long)fsfs.f_type);
		if (pager_fs_is_unsupported(fd_fs)) {
			rc = -EOPNOTSUPP;
			goto fail_fd;
		}
		if (fd_fs == FS_KIND_BTRFS)
			effective_fs = FS_KIND_BTRFS;
	}

	vrc = pager_verify_fd_encrypted(paths, fd, ops, out->backing_path, &fd_enc);
	if (vrc < 0 || !pager_disk_swap_allowed(cfg, &fd_enc)) {
		rc = -EOPNOTSUPP;
		goto fail_fd;
	}

	if (fchmod(fd, 0600) < 0) {
		rc = -errno;
		goto fail_fd;
	}

	if (effective_fs == FS_KIND_BTRFS) {
		if (!ops->do_set_nocow) {
			rc = -EOPNOTSUPP;
			goto fail_fd;
		}
		rc = ops->do_set_nocow(ops->ctx, fd);
		if (rc < 0)
			goto fail_fd;
	}

	/* Allocate contiguous non-sparse extents (zero holes). */
	if (fallocate(fd, 0, 0, (off_t)size_bytes) < 0) {
		rc = -errno;
		goto fail_fd;
	}

	char label[16];
	snprintf(label, sizeof(label), "aurora-swap%d", file_index);

	rc = pager_write_swap_header(fd, size_bytes, page_size, label);
	if (rc == 0 && fsync(fd) < 0)
		rc = -errno;
	if (rc < 0)
		goto fail_fd;

	/* Verify directory entry still points to the exact verified inode. */
	struct stat post_st;
	if (fstatat(dirfd, fname, &post_st, AT_SYMLINK_NOFOLLOW) < 0 ||
	    !S_ISREG(post_st.st_mode) ||
	    post_st.st_dev != file_st.st_dev ||
	    post_st.st_ino != file_st.st_ino ||
	    post_st.st_nlink != 1) {
		rc = -EOPNOTSUPP;
		goto fail_no_unlink;
	}

	out->backing_dev = (uint64_t)file_st.st_dev;
	out->backing_ino = (uint64_t)file_st.st_ino;
	snprintf(out->active_path, sizeof(out->active_path), "%s",
		 out->backing_path);

	int flags = SWAP_FLAG_PREFER |
		    ((out->priority << SWAP_FLAG_PRIO_SHIFT) & SWAP_FLAG_PRIO_MASK);
	if (cfg->discard)
		flags |= SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_ONCE;

	/*
	 * Activate through /proc/self/fd/<fd> while holding the verified inode
	 * open so swapon() cannot be redirected by a path swap.
	 */
	char fd_path[64];
	snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", fd);
	rc = ops->do_swapon(ops->ctx, fd_path, flags);
	close(fd);
	fd = -1;
	if (rc < 0)
		goto fail_unlink;
	close(dirfd);
	return 0;

fail_fd:
	if (fd >= 0)
		close(fd);
fail_unlink:
	{
		struct stat cur_st;
		if (fstatat(dirfd, fname, &cur_st, AT_SYMLINK_NOFOLLOW) == 0 &&
		    S_ISREG(cur_st.st_mode) &&
		    cur_st.st_dev == file_st.st_dev &&
		    cur_st.st_ino == file_st.st_ino)
			(void)unlinkat(dirfd, fname, 0);
	}
	close(dirfd);
	return rc;

fail_no_unlink:
	if (fd >= 0)
		close(fd);
	close(dirfd);
	return rc;
}

static int unlink_if_owned(const char *path,
			   uint64_t expected_dev,
			   uint64_t expected_ino)
{
	if (!path || path[0] == '\0' || expected_ino == 0)
		return 0;

	struct stat st;
	if (lstat(path, &st) < 0)
		return (errno == ENOENT) ? 0 : -errno;
	if (!S_ISREG(st.st_mode))
		return 0;
	if ((uint64_t)st.st_dev != expected_dev ||
	    (uint64_t)st.st_ino != expected_ino)
		return 0;
	if (unlink(path) < 0 && errno != ENOENT)
		return -errno;
	return 0;
}

int pager_deactivate_and_remove_swapfile(const struct pager_fs_ops *ops,
					 const struct pager_managed_file *f)
{
	if (!ops || !ops->do_swapoff || !f)
		return -EINVAL;

	int rc = ops->do_swapoff(ops->ctx, f->active_path);
	if (rc < 0)
		return rc;

	return unlink_if_owned(f->backing_path, f->backing_dev, f->backing_ino);
}

static bool swap_is_active(const struct pager_swaps_snapshot *swaps,
			   const char *path,
			   const struct stat *candidate_st,
			   int index)
{
	for (size_t i = 0; i < swaps->count; i++) {
		if (candidate_st && swaps->entries[i].ino != 0 &&
		    swaps->entries[i].dev == (uint64_t)candidate_st->st_dev &&
		    swaps->entries[i].ino == (uint64_t)candidate_st->st_ino)
			return true;
		if (strcmp(swaps->entries[i].path, path) == 0)
			return true;
		if (swaps->entries[i].is_managed &&
		    swaps->entries[i].managed_index == index)
			return true;
		if (candidate_st && swaps->entries[i].path[0] == '/') {
			struct stat est;
			if (stat(swaps->entries[i].path, &est) == 0 &&
			    est.st_dev == candidate_st->st_dev &&
			    est.st_ino == candidate_st->st_ino)
				return true;
		}
	}
	return false;
}

int pager_cleanup_orphan_swapfiles(const struct pager_paths *paths,
				   const char *swap_dir,
				   const struct pager_swaps_snapshot *swaps)
{
	int removed = 0;

	if (!swaps || swaps->read_failed)
		return 0;

	char resolved_dir[PAGER_PATH_MAX];
	if (!pager_resolve_swap_dir(swap_dir, resolved_dir, sizeof(resolved_dir)))
		snprintf(resolved_dir, sizeof(resolved_dir), "%s", swap_dir);

	int dirfd = open(resolved_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dirfd < 0) {
		if (errno == ENOENT)
			return 0;
		return -errno;
	}
	if (!swap_dir_fd_is_secure(paths, dirfd, resolved_dir)) {
		close(dirfd);
		return -EPERM;
	}

	DIR *dir = fdopendir(dirfd);
	if (!dir) {
		int saved = errno;
		close(dirfd);
		return -saved;
	}

	struct dirent *de;
	while ((de = readdir(dir)) != NULL) {
		if (strncmp(de->d_name, "swapfile", 8) != 0 ||
		    !isdigit((unsigned char)de->d_name[8]))
			continue;
		if (de->d_name[8] == '0' && de->d_name[9] != '\0')
			continue;
		char *end = NULL;
		long idx = strtol(de->d_name + 8, &end, 10);
		if (!end || *end != '\0' || idx < 0 || idx >= PAGER_MAX_SWAPFILES)
			continue;

		int cfd = openat(dirfd, de->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (cfd < 0)
			continue;
		struct stat fst;
		bool is_swap = (fstat(cfd, &fst) == 0 &&
				S_ISREG(fst.st_mode) &&
				pager_file_has_swap_header_fd(cfd, (int)idx));
		close(cfd);
		if (!is_swap)
			continue;

		char full[PAGER_PATH_MAX + 280];
		snprintf(full, sizeof(full), "%s/%s", resolved_dir, de->d_name);
		if (swap_is_active(swaps, full, &fst, (int)idx))
			continue;

		char loop_name[64];
		if (file_used_by_any_loop(paths, fst.st_dev, fst.st_ino,
					  loop_name, sizeof(loop_name))) {
			fprintf(stderr,
				"aurora-pagerd: keeping %s (still attached to %s; "
				"space and loop-reclaim hang risk remain until swapoff or reboot)\n",
				full, loop_name[0] ? loop_name : "a loop device");
			continue;
		}

		struct stat re_st;
		if (fstatat(dirfd, de->d_name, &re_st, AT_SYMLINK_NOFOLLOW) != 0 ||
		    !S_ISREG(re_st.st_mode) ||
		    re_st.st_dev != fst.st_dev ||
		    re_st.st_ino != fst.st_ino)
			continue;

		if (unlinkat(dirfd, de->d_name, 0) == 0)
			removed++;
	}
	closedir(dir);
	return removed;
}

size_t pager_adopt_active_swapfiles(const char *swap_dir,
				    const struct pager_swaps_snapshot *swaps,
				    int64_t now_sec,
				    struct pager_managed_file *files,
				    size_t max_files)
{
	(void)swap_dir;

	size_t count = 0;
	for (size_t i = 0; i < swaps->count && count < max_files; i++) {
		const struct pager_swap_entry *e = &swaps->entries[i];
		if (!e->is_managed || e->managed_index < 0)
			continue;

		struct pager_managed_file *f = &files[count++];
		memset(f, 0, sizeof(*f));
		f->index = e->managed_index;
		f->size_bytes = e->size_bytes;
		f->used_bytes = e->used_bytes;
		f->priority = e->priority;
		f->created_at_sec = now_sec;
		snprintf(f->active_path, sizeof(f->active_path), "%s", e->path);
		snprintf(f->backing_path, sizeof(f->backing_path), "%s", e->path);
		if (e->ino != 0) {
			f->backing_dev = e->dev;
			f->backing_ino = e->ino;
		} else {
			struct stat st;
			if (lstat(e->path, &st) == 0 && S_ISREG(st.st_mode)) {
				f->backing_dev = (uint64_t)st.st_dev;
				f->backing_ino = (uint64_t)st.st_ino;
			}
		}
	}

	/* Sort ascending by index so files[count - 1] is always top of stack (LIFO). */
	for (size_t i = 1; i < count; i++) {
		struct pager_managed_file key = files[i];
		size_t j = i;
		while (j > 0 && files[j - 1].index > key.index) {
			files[j] = files[j - 1];
			j--;
		}
		files[j] = key;
	}
	return count;
}

void pager_sync_managed_files(struct pager_managed_file *files,
			      size_t *file_count,
			      const struct pager_swaps_snapshot *swaps,
			      int shrinking_index,
			      bool dry_run)
{
	if (!files || !file_count || !swaps || swaps->read_failed)
		return;

	size_t i = 0;
	while (i < *file_count) {
		if (shrinking_index >= 0 && files[i].index == shrinking_index) {
			i++;
			continue;
		}
		bool found = false;
		for (size_t j = 0; j < swaps->count; j++) {
			bool inode_match = (files[i].backing_ino != 0 &&
					    swaps->entries[j].ino != 0 &&
					    swaps->entries[j].dev == files[i].backing_dev &&
					    swaps->entries[j].ino == files[i].backing_ino);
			if (inode_match ||
			    strcmp(swaps->entries[j].path, files[i].active_path) == 0 ||
			    (swaps->entries[j].is_managed &&
			     swaps->entries[j].managed_index == files[i].index)) {
				files[i].used_bytes = swaps->entries[j].used_bytes;
				if (swaps->entries[j].size_bytes > 0)
					files[i].size_bytes = swaps->entries[j].size_bytes;
				found = true;
				break;
			}
		}
		if (!found && !dry_run) {
			/*
			 * Swapfile was externally deactivated (e.g. `swapoff -a`):
			 * unlink only if device+inode still match our swapfile.
			 */
			(void)unlink_if_owned(files[i].backing_path,
					      files[i].backing_dev,
					      files[i].backing_ino);

			memmove(&files[i], &files[i + 1],
				(*file_count - i - 1) * sizeof(files[0]));
			(*file_count)--;
			continue;
		}
		i++;
	}
}

int pager_ensure_baseline_swapfile(const struct pager_paths *paths,
				   const struct pager_fs_ops *ops,
				   const struct pager_config *cfg,
				   const struct pager_enc_info *enc,
				   const struct pager_metrics *m,
				   enum pager_fs_kind *fs_kind_inout,
				   bool zram_fallback_active,
				   int64_t now_sec,
				   struct pager_managed_file *files,
				   size_t *file_count)
{
	if (!paths || !ops || !cfg || !m || !files || !file_count)
		return -EINVAL;
	if (zram_fallback_active || !pager_needs_baseline_swapfile(cfg, m, *file_count))
		return 0;

	uint64_t want = pager_compute_initial_swapfile_bytes(cfg, m);
	if (want == 0)
		return 0;

	enum pager_fs_kind fs_kind = fs_kind_inout ? *fs_kind_inout : m->disk.fs_kind;
	int drc = pager_ensure_swap_dir(ops, cfg->swap_dir, &fs_kind);
	if (fs_kind_inout)
		*fs_kind_inout = fs_kind;
	if (drc < 0)
		return drc;
	if (pager_fs_is_unsupported(fs_kind))
		return -EOPNOTSUPP;

	struct pager_managed_file created;
	int crc = pager_create_and_activate_swapfile(paths, ops, cfg, enc, fs_kind, 0,
						     want, m->page_size,
						     now_sec, &created);
	if (crc < 0)
		return crc;
	if (*file_count < PAGER_MAX_SWAPFILES)
		files[(*file_count)++] = created;
	return 1;
}

static int write_sys_str_fs(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
	if (fd < 0 && errno == EINVAL)
		fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	size_t len = strlen(val);
	ssize_t n = write(fd, val, len);
	int saved = errno;
	close(fd);
	if (n < 0)
		return -saved;
	if ((size_t)n != len)
		return -EIO;
	return 0;
}

/* --- Block-layer encryption detection (LUKS2 / dm-crypt / dm-inlinecrypt) --- */

static int read_sys_line(const char *path, char *buf, size_t bufsz)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ssize_t n = read(fd, buf, bufsz - 1);
	int saved = errno;
	close(fd);
	if (n < 0)
		return -saved;
	buf[n] = '\0';
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
		buf[--n] = '\0';
	return 0;
}

#define PAGER_LOOP_MAJOR 7U

static uint64_t pager_huge_encode_dev(unsigned int maj, unsigned int min)
{
	return ((uint64_t)(min) & 0xffULL) |
	       (((uint64_t)(maj) & 0xfffULL) << 8) |
	       (((uint64_t)(min) & ~0xffULL) << 12);
}

static bool is_loop_dev_node(const struct pager_paths *paths,
			     unsigned int maj, unsigned int min)
{
	if (maj == PAGER_LOOP_MAJOR)
		return true;

	char p[PAGER_PATH_MAX + 128];
	struct stat st;
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/loop", paths->sys_root, maj, min);
	if (stat(p, &st) == 0 || errno != ENOENT)
		return true;

	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/uevent", paths->sys_root, maj, min);
	FILE *fp = fopen(p, "re");
	if (!fp)
		return (errno != ENOENT);
	char line[256];
	while (fgets(line, sizeof(line), fp)) {
		if (strncmp(line, "DEVNAME=loop", 12) == 0) {
			fclose(fp);
			return true;
		}
	}
	bool err = (ferror(fp) != 0);
	fclose(fp);
	return err;
}

static bool dev_has_loop_ancestry(const struct pager_paths *paths,
				  unsigned int maj, unsigned int min,
				  int depth)
{
	if (depth > 16)
		return true;
	if (is_loop_dev_node(paths, maj, min))
		return true;

	char p[PAGER_PATH_MAX + 128];
	char val[128];
	struct stat st;

	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/partition", paths->sys_root, maj, min);
	if (stat(p, &st) == 0) {
		snprintf(p, sizeof(p), "%s/dev/block/%u:%u/../dev", paths->sys_root, maj, min);
		if (read_sys_line(p, val, sizeof(val)) != 0)
			return true;
		unsigned int pmaj = 0, pmin = 0;
		if (sscanf(val, "%u:%u", &pmaj, &pmin) != 2)
			return true;
		if (pmaj != maj || pmin != min) {
			if (dev_has_loop_ancestry(paths, pmaj, pmin, depth + 1))
				return true;
		}
	} else if (errno != ENOENT) {
		return true;
	}

	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/slaves", paths->sys_root, maj, min);
	DIR *dir = opendir(p);
	if (!dir)
		return (errno != ENOENT);

	bool has_loop = false;
	struct dirent *de;
	for (;;) {
		errno = 0;
		de = readdir(dir);
		if (!de) {
			if (errno != 0)
				has_loop = true;
			break;
		}
		if (de->d_name[0] == '.')
			continue;
		if (strncmp(de->d_name, "loop", 4) == 0 &&
		    isdigit((unsigned char)de->d_name[4])) {
			has_loop = true;
			break;
		}
		char devfile[PAGER_PATH_MAX + 400];
		snprintf(devfile, sizeof(devfile), "%s/%s/dev", p, de->d_name);
		if (read_sys_line(devfile, val, sizeof(val)) != 0) {
			has_loop = true;
			break;
		}
		unsigned int smaj = 0, smin = 0;
		if (sscanf(val, "%u:%u", &smaj, &smin) != 2) {
			has_loop = true;
			break;
		}
		if (dev_has_loop_ancestry(paths, smaj, smin, depth + 1)) {
			has_loop = true;
			break;
		}
	}
	closedir(dir);
	return has_loop;
}

static bool token_eq_ci(const char *s, size_t len, const char *lit)
{
	return strlen(lit) == len && strncasecmp(s, lit, len) == 0;
}

static bool capi_block_cipher_is_allowed(const char *s, size_t len)
{
	return token_eq_ci(s, len, "aes") ||
	       token_eq_ci(s, len, "serpent") ||
	       token_eq_ci(s, len, "twofish") ||
	       token_eq_ci(s, len, "camellia") ||
	       token_eq_ci(s, len, "aria") ||
	       token_eq_ci(s, len, "sm4");
}

static bool capi_stream_cipher_is_allowed(const char *s, size_t len)
{
	return token_eq_ci(s, len, "xchacha12") ||
	       token_eq_ci(s, len, "xchacha20") ||
	       token_eq_ci(s, len, "chacha20");
}

static bool capi_hash_is_allowed(const char *s, size_t len)
{
	return token_eq_ci(s, len, "sha256") ||
	       token_eq_ci(s, len, "sha384") ||
	       token_eq_ci(s, len, "sha512") ||
	       token_eq_ci(s, len, "sha3-256") ||
	       token_eq_ci(s, len, "sha3-384") ||
	       token_eq_ci(s, len, "sha3-512") ||
	       token_eq_ci(s, len, "blake2b-256") ||
	       token_eq_ci(s, len, "blake2b-512") ||
	       token_eq_ci(s, len, "blake2s-256") ||
	       token_eq_ci(s, len, "nhpoly1305") ||
	       token_eq_ci(s, len, "sm3") ||
	       token_eq_ci(s, len, "streebog256") ||
	       token_eq_ci(s, len, "streebog512") ||
	       token_eq_ci(s, len, "whirlpool") ||
	       token_eq_ci(s, len, "rmd160") ||
	       token_eq_ci(s, len, "sha1");
}

/* Split top-level comma-separated arguments (respecting nested parentheses). */
static int capi_split_args(const char *s, size_t len,
			   const char *arg_ptrs[4], size_t arg_lens[4])
{
	if (len == 0)
		return -1;
	int count = 0;
	int depth = 0;
	size_t start = 0;
	for (size_t i = 0; i < len; i++) {
		if (s[i] == '(') {
			depth++;
		} else if (s[i] == ')') {
			if (depth == 0)
				return -1;
			depth--;
		} else if (s[i] == ',' && depth == 0) {
			if (count >= 3 || i == start)
				return -1;
			arg_ptrs[count] = s + start;
			arg_lens[count] = i - start;
			count++;
			start = i + 1;
		}
	}
	if (depth != 0 || start >= len || count >= 4)
		return -1;
	arg_ptrs[count] = s + start;
	arg_lens[count] = len - start;
	return count + 1;
}

static bool capi_parse_call(const char *s, size_t len,
			    const char **name_out, size_t *name_len_out,
			    const char **inner_out, size_t *inner_len_out)
{
	const char *openp = memchr(s, '(', len);
	if (!openp || openp == s || s[len - 1] != ')')
		return false;
	*name_out = s;
	*name_len_out = (size_t)(openp - s);
	*inner_out = openp + 1;
	*inner_len_out = (size_t)((s + len - 1) - (openp + 1));
	return (*inner_len_out > 0);
}

static bool capi_mac_is_allowed(const char *s, size_t len)
{
	if (token_eq_ci(s, len, "poly1305"))
		return true;
	const char *name = NULL, *inner = NULL;
	size_t nlen = 0, ilen = 0;
	if (!capi_parse_call(s, len, &name, &nlen, &inner, &ilen))
		return false;
	const char *args[4];
	size_t alens[4];
	if (capi_split_args(inner, ilen, args, alens) != 1)
		return false;
	if (token_eq_ci(name, nlen, "hmac"))
		return capi_hash_is_allowed(args[0], alens[0]);
	if (token_eq_ci(name, nlen, "cmac") ||
	    token_eq_ci(name, nlen, "cbcmac") ||
	    token_eq_ci(name, nlen, "xcbc"))
		return capi_block_cipher_is_allowed(args[0], alens[0]);
	return false;
}

static bool capi_tfm_is_allowed(const char *s, size_t len, int depth)
{
	if (!s || len == 0 || depth > 4)
		return false;
	if (token_eq_ci(s, len, "aegis128") ||
	    token_eq_ci(s, len, "aegis128l") ||
	    token_eq_ci(s, len, "aegis256"))
		return true;

	const char *name = NULL, *inner = NULL;
	size_t nlen = 0, ilen = 0;
	if (!capi_parse_call(s, len, &name, &nlen, &inner, &ilen))
		return false;

	const char *args[4];
	size_t alens[4];
	int argc = capi_split_args(inner, ilen, args, alens);
	if (argc <= 0)
		return false;

	if (token_eq_ci(name, nlen, "xts") ||
	    token_eq_ci(name, nlen, "cbc") ||
	    token_eq_ci(name, nlen, "ctr") ||
	    token_eq_ci(name, nlen, "lrw") ||
	    token_eq_ci(name, nlen, "gcm") ||
	    token_eq_ci(name, nlen, "ccm"))
		return (argc == 1) && capi_block_cipher_is_allowed(args[0], alens[0]);

	if (token_eq_ci(name, nlen, "adiantum")) {
		if (argc == 2)
			return capi_stream_cipher_is_allowed(args[0], alens[0]) &&
			       capi_block_cipher_is_allowed(args[1], alens[1]);
		if (argc == 3)
			return capi_stream_cipher_is_allowed(args[0], alens[0]) &&
			       capi_block_cipher_is_allowed(args[1], alens[1]) &&
			       capi_hash_is_allowed(args[2], alens[2]);
		return false;
	}

	if (token_eq_ci(name, nlen, "rfc7539"))
		return (argc == 2) &&
		       token_eq_ci(args[0], alens[0], "chacha20") &&
		       token_eq_ci(args[1], alens[1], "poly1305");

	if (token_eq_ci(name, nlen, "rfc4106") && argc == 1) {
		const char *in_name = NULL, *in_inner = NULL;
		size_t in_nlen = 0, in_ilen = 0;
		const char *in_args[4];
		size_t in_alens[4];
		return capi_parse_call(args[0], alens[0], &in_name, &in_nlen,
				       &in_inner, &in_ilen) &&
		       token_eq_ci(in_name, in_nlen, "gcm") &&
		       capi_split_args(in_inner, in_ilen, in_args, in_alens) == 1 &&
		       capi_block_cipher_is_allowed(in_args[0], in_alens[0]);
	}

	if (token_eq_ci(name, nlen, "rfc4309") && argc == 1) {
		const char *in_name = NULL, *in_inner = NULL;
		size_t in_nlen = 0, in_ilen = 0;
		const char *in_args[4];
		size_t in_alens[4];
		return capi_parse_call(args[0], alens[0], &in_name, &in_nlen,
				       &in_inner, &in_ilen) &&
		       token_eq_ci(in_name, in_nlen, "ccm") &&
		       capi_split_args(in_inner, in_ilen, in_args, in_alens) == 1 &&
		       capi_block_cipher_is_allowed(in_args[0], in_alens[0]);
	}

	if (token_eq_ci(name, nlen, "essiv"))
		return (argc == 2) &&
		       capi_tfm_is_allowed(args[0], alens[0], depth + 1) &&
		       capi_hash_is_allowed(args[1], alens[1]);

	if (token_eq_ci(name, nlen, "authenc"))
		return (argc == 2) &&
		       capi_mac_is_allowed(args[0], alens[0]) &&
		       capi_tfm_is_allowed(args[1], alens[1], depth + 1);

	return false;
}

static bool iv_token_is_valid(const char *iv, size_t len)
{
	if (!iv || len == 0)
		return false;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)iv[i];
		if (!(isalnum(c) || c == '_' || c == ':' || c == '.' ||
		      c == '-' || c == '+'))
			return false;
	}
	return true;
}

/*
 * Strict allowlist for dm-crypt cipher specifications.
 * Accepts verified non-ECB block/stream/AEAD ciphers in both classic
 * (<alg>-<mode>[-<iv>]) and crypto-API (capi:<tfm>-<iv>) forms; rejects
 * cipher_null, null, ECB, and unrecognized/nested null compositions.
 */
bool pager_dm_cipher_is_allowed(const char *cipher)
{
	if (!cipher || cipher[0] == '\0')
		return false;

	if (strncasecmp(cipher, "capi:", 5) == 0) {
		const char *spec = cipher + 5;
		const char *dash = strrchr(spec, '-');
		if (!dash || dash == spec || dash[1] == '\0')
			return false;
		size_t tfm_len = (size_t)(dash - spec);
		const char *iv = dash + 1;
		if (!iv_token_is_valid(iv, strlen(iv)))
			return false;
		return capi_tfm_is_allowed(spec, tfm_len, 0);
	}

	const char *d1 = strchr(cipher, '-');
	if (!d1 || d1 == cipher || d1[1] == '\0')
		return false;
	size_t alg_len = (size_t)(d1 - cipher);
	const char *rest = d1 + 1;
	const char *d2 = strchr(rest, '-');
	size_t mode_len = d2 ? (size_t)(d2 - rest) : strlen(rest);
	if (mode_len == 0)
		return false;
	if (d2 && !iv_token_is_valid(d2 + 1, strlen(d2 + 1)))
		return false;

	if (token_eq_ci(cipher, alg_len, "xchacha12,aes") ||
	    token_eq_ci(cipher, alg_len, "xchacha20,aes")) {
		return token_eq_ci(rest, mode_len, "adiantum") ||
		       token_eq_ci(rest, mode_len, "adiantum:nhpoly1305");
	}

	if (!capi_block_cipher_is_allowed(cipher, alg_len))
		return false;

	return token_eq_ci(rest, mode_len, "xts") ||
	       token_eq_ci(rest, mode_len, "cbc") ||
	       token_eq_ci(rest, mode_len, "lrw") ||
	       token_eq_ci(rest, mode_len, "ctr") ||
	       token_eq_ci(rest, mode_len, "gcm") ||
	       token_eq_ci(rest, mode_len, "ccm");
}

static bool dm_target_is_active_crypt(const char *target_type,
				      const char *params,
				      bool *saw_inline_inout)
{
	if (!target_type)
		return false;
	if (strcmp(target_type, "inlinecrypt") == 0) {
		if (saw_inline_inout)
			*saw_inline_inout = true;
		return true;
	}
	if (strcmp(target_type, "crypt") != 0)
		return false;

	if (!params)
		return false;
	while (*params && isspace((unsigned char)*params))
		params++;
	if (*params == '\0')
		return false;

	char cipher[128];
	size_t clen = 0;
	while (params[clen] && !isspace((unsigned char)params[clen])) {
		if (clen + 1 >= sizeof(cipher))
			return false;
		cipher[clen] = params[clen];
		clen++;
	}
	cipher[clen] = '\0';
	return pager_dm_cipher_is_allowed(cipher);
}

static bool dm_is_suspended(const struct pager_paths *paths,
			    unsigned int maj, unsigned int min)
{
	char p[PAGER_PATH_MAX + 128];
	char val[32];
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/dm/suspended",
		 paths->sys_root, maj, min);
	int rc = read_sys_line(p, val, sizeof(val));
	if (rc == -ENOENT)
		return false;
	if (rc < 0)
		return true;
	return strcmp(val, "0") != 0;
}

static bool read_dev_sectors(const struct pager_paths *paths,
			     unsigned int maj, unsigned int min,
			     uint64_t *sectors_out)
{
	char p[PAGER_PATH_MAX + 128];
	char val[64];
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/size", paths->sys_root, maj, min);
	if (read_sys_line(p, val, sizeof(val)) != 0 || val[0] == '\0')
		return false;
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(val, &end, 10);
	if (errno != 0 || !end || end == val || *end != '\0')
		return false;
	*sectors_out = (uint64_t)v;
	return true;
}

static void refine_dm_enc_kind(const struct pager_paths *paths,
			       unsigned int maj, unsigned int min,
			       bool saw_inline,
			       enum pager_enc_kind *kind_out)
{
	if (!kind_out)
		return;
	if (saw_inline) {
		*kind_out = ENC_DM_INLINECRYPT;
		return;
	}
	char p[PAGER_PATH_MAX + 128];
	char uuid[256];
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/dm/uuid", paths->sys_root, maj, min);
	if (read_sys_line(p, uuid, sizeof(uuid)) == 0 &&
	    strncasecmp(uuid, "CRYPT-LUKS2-", 12) == 0) {
		*kind_out = ENC_LUKS2;
		return;
	}
	*kind_out = ENC_DM_CRYPT;
}

/*
 * Test-harness DM table parser (ONLY used when --root overrides dev_root away
 * from /dev). Enforces the exact same full-coverage, active crypt/inlinecrypt,
 * non-null-cipher rules as the live DM_TABLE_STATUS ioctl path.
 */
static bool mock_dm_table_is_encrypted(const struct pager_paths *paths,
				       unsigned int maj, unsigned int min,
				       bool have_dev_sectors,
				       uint64_t dev_sectors,
				       enum pager_enc_kind *kind_out)
{
	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/dm/table",
		 paths->sys_root, maj, min);
	FILE *fp = fopen(p, "re");
	if (!fp)
		return false;

	uint64_t expected_sector = 0;
	uint32_t target_count = 0;
	bool saw_inline = false;
	char line[1024];

	while (fgets(line, sizeof(line), fp)) {
		char *s = line;
		while (*s && isspace((unsigned char)*s))
			s++;
		if (*s == '\0' || *s == '#')
			continue;

		unsigned long long start = 0, len = 0;
		char ttype[DM_MAX_TYPE_NAME];
		int consumed = 0;
		if (sscanf(s, "%llu %llu %15s%n", &start, &len, ttype, &consumed) != 3) {
			fclose(fp);
			return false;
		}
		if (len == 0 || (uint64_t)start != expected_sector ||
		    (uint64_t)len > UINT64_MAX - expected_sector) {
			fclose(fp);
			return false;
		}
		const char *params = s + consumed;
		if (!dm_target_is_active_crypt(ttype, params, &saw_inline)) {
			fclose(fp);
			return false;
		}
		expected_sector += (uint64_t)len;
		target_count++;
	}
	fclose(fp);

	if (target_count == 0 || expected_sector == 0)
		return false;
	if (!have_dev_sectors || dev_sectors == 0 || expected_sector != dev_sectors)
		return false;

	refine_dm_enc_kind(paths, maj, min, saw_inline, kind_out);
	return true;
}

static bool dm_table_is_encrypted(const struct pager_paths *paths,
				  unsigned int maj, unsigned int min,
				  enum pager_enc_kind *kind_out)
{
	uint64_t dev_sectors = 0;
	bool have_dev_sectors = read_dev_sectors(paths, maj, min, &dev_sectors);
	if (!have_dev_sectors || dev_sectors == 0)
		return false;
	if (dm_is_suspended(paths, maj, min))
		return false;

	if (strcmp(paths->dev_root, "/dev") != 0) {
		return mock_dm_table_is_encrypted(paths, maj, min,
						  have_dev_sectors, dev_sectors,
						  kind_out);
	}

	char ctl_path[PAGER_PATH_MAX + 32];
	snprintf(ctl_path, sizeof(ctl_path), "%s/mapper/control", paths->dev_root);

	int fd = open(ctl_path, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return false;

	bool ok = false;
	uint64_t expected_dev = pager_huge_encode_dev(maj, min);
	unsigned char buf[16384];
	memset(buf, 0, sizeof(buf));
	struct dm_ioctl *dmi = (struct dm_ioctl *)buf;
	dmi->version[0] = DM_VERSION_MAJOR;
	dmi->version[1] = 0;
	dmi->version[2] = 0;
	dmi->data_size = sizeof(buf);
	dmi->data_start = sizeof(*dmi);
	dmi->flags = DM_STATUS_TABLE_FLAG | DM_SECURE_DATA_FLAG;
	dmi->dev = expected_dev;

	int rc = ioctl(fd, DM_TABLE_STATUS, dmi);
	if (rc < 0) {
		/* Fallback lookup by dm/name, then verify returned dmi->dev matches maj:min. */
		char np[PAGER_PATH_MAX + 128];
		char dm_name[DM_NAME_LEN];
		snprintf(np, sizeof(np), "%s/dev/block/%u:%u/dm/name",
			 paths->sys_root, maj, min);
		if (read_sys_line(np, dm_name, sizeof(dm_name)) == 0 &&
		    dm_name[0] != '\0') {
			pager_secure_zero(buf, sizeof(buf));
			dmi->version[0] = DM_VERSION_MAJOR;
			dmi->data_size = sizeof(buf);
			dmi->data_start = sizeof(*dmi);
			dmi->flags = DM_STATUS_TABLE_FLAG | DM_SECURE_DATA_FLAG;
			snprintf(dmi->name, sizeof(dmi->name), "%s", dm_name);
			rc = ioctl(fd, DM_TABLE_STATUS, dmi);
		}
	}
	close(fd);
	if (rc < 0 || dmi->target_count == 0 ||
	    !(dmi->flags & DM_ACTIVE_PRESENT_FLAG) ||
	    (dmi->flags & DM_SUSPEND_FLAG) ||
	    (dmi->flags & DM_BUFFER_FULL_FLAG) ||
	    dmi->dev != expected_dev)
		goto out;

	uint32_t limit = (dmi->data_size <= sizeof(buf)) ?
			 dmi->data_size : (uint32_t)sizeof(buf);
	uint32_t offset = dmi->data_start;
	uint64_t expected_sector = 0;
	bool saw_inline = false;

	for (uint32_t i = 0; i < dmi->target_count; i++) {
		if (offset < dmi->data_start ||
		    offset + sizeof(struct dm_target_spec) > limit)
			goto out;
		const struct dm_target_spec *spec =
			(const struct dm_target_spec *)(buf + offset);
		if (spec->length == 0 ||
		    spec->sector_start != expected_sector ||
		    spec->length > UINT64_MAX - expected_sector)
			goto out;

		uint32_t param_start = offset + (uint32_t)sizeof(struct dm_target_spec);
		uint32_t param_end = limit;
		if (i + 1 < dmi->target_count) {
			if (spec->next == 0 || spec->next > limit - dmi->data_start)
				goto out;
			uint32_t next_off = dmi->data_start + spec->next;
			if (next_off <= param_start || next_off > limit)
				goto out;
			param_end = next_off;
		}
		const char *params = (const char *)(buf + param_start);
		if (!memchr(params, '\0', param_end - param_start))
			goto out;

		if (!dm_target_is_active_crypt(spec->target_type, params, &saw_inline))
			goto out;
		expected_sector += spec->length;

		if (i + 1 < dmi->target_count)
			offset = dmi->data_start + spec->next;
	}

	if (expected_sector == 0 || expected_sector != dev_sectors)
		goto out;

	refine_dm_enc_kind(paths, maj, min, saw_inline, kind_out);
	ok = true;

out:
	pager_secure_zero(buf, sizeof(buf));
	return ok;
}

static bool dev_majmin_is_encrypted(const struct pager_paths *paths,
				    unsigned int maj, unsigned int min,
				    int depth,
				    enum pager_enc_kind *kind_out)
{
	if (depth > 16)
		return false;

	/* Reject any block stack with loop ancestry (prevents OOM reclaim deadlocks). */
	if (dev_has_loop_ancestry(paths, maj, min, 0))
		return false;

	char p[PAGER_PATH_MAX + 128];
	char val[256];

	/*
	 * 1. Inspect the active DM table directly (DM_TABLE_STATUS). Never
	 * trust dm/uuid labels alone without verifying active crypt/inlinecrypt
	 * target coverage across the full device.
	 */
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/dm/name", paths->sys_root, maj, min);
	struct stat st;
	if (stat(p, &st) == 0) {
		enum pager_enc_kind dm_kind = ENC_UNKNOWN;
		if (dm_table_is_encrypted(paths, maj, min, &dm_kind)) {
			*kind_out = dm_kind;
			return true;
		}
	} else if (errno != ENOENT) {
		return false;
	}

	/* 2. If it's a partition, verify its parent block device. */
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/partition", paths->sys_root, maj, min);
	if (stat(p, &st) == 0) {
		snprintf(p, sizeof(p), "%s/dev/block/%u:%u/../dev", paths->sys_root, maj, min);
		if (read_sys_line(p, val, sizeof(val)) == 0) {
			unsigned int pmaj = 0, pmin = 0;
			if (sscanf(val, "%u:%u", &pmaj, &pmin) == 2 &&
			    (pmaj != maj || pmin != min)) {
				if (dev_majmin_is_encrypted(paths, pmaj, pmin,
							    depth + 1, kind_out))
					return true;
			}
		}
	} else if (errno != ENOENT) {
		return false;
	}

	/* 3. Check slaves/ entries — encrypted iff >=1 slave and EVERY slave is encrypted. */
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/slaves", paths->sys_root, maj, min);
	DIR *dir = opendir(p);
	if (!dir)
		return false;

	int slave_count = 0;
	bool all_enc = true;
	enum pager_enc_kind first_kind = ENC_UNKNOWN;

	struct dirent *de;
	for (;;) {
		errno = 0;
		de = readdir(dir);
		if (!de) {
			if (errno != 0)
				all_enc = false;
			break;
		}
		if (de->d_name[0] == '.')
			continue;
		char devfile[PAGER_PATH_MAX + 400];
		snprintf(devfile, sizeof(devfile), "%s/%s/dev", p, de->d_name);
		if (read_sys_line(devfile, val, sizeof(val)) != 0) {
			all_enc = false;
			break;
		}
		unsigned int smaj = 0, smin = 0;
		if (sscanf(val, "%u:%u", &smaj, &smin) != 2) {
			all_enc = false;
			break;
		}
		slave_count++;
		enum pager_enc_kind sk = ENC_UNKNOWN;
		if (!dev_majmin_is_encrypted(paths, smaj, smin, depth + 1, &sk)) {
			all_enc = false;
			break;
		}
		if (first_kind == ENC_UNKNOWN)
			first_kind = sk;
	}
	closedir(dir);

	if (slave_count > 0 && all_enc) {
		*kind_out = first_kind;
		return true;
	}
	return false;
}

static bool fstype_is_unsupported(const char *fstype)
{
	if (!fstype || fstype[0] == '\0')
		return true;
	if (strcmp(fstype, "overlay") == 0 ||
	    strcmp(fstype, "overlayfs") == 0 ||
	    strcmp(fstype, "tmpfs") == 0 ||
	    strcmp(fstype, "ramfs") == 0 ||
	    strcmp(fstype, "nfs") == 0 ||
	    strcmp(fstype, "nfs4") == 0 ||
	    strcmp(fstype, "cifs") == 0 ||
	    strcmp(fstype, "smb3") == 0 ||
	    strcmp(fstype, "9p") == 0 ||
	    strcmp(fstype, "virtiofs") == 0 ||
	    strcmp(fstype, "ecryptfs") == 0 ||
	    strcmp(fstype, "squashfs") == 0 ||
	    strcmp(fstype, "fuse") == 0 ||
	    strncmp(fstype, "fuse.", 5) == 0)
		return true;
	return false;
}

static bool lookup_mount_source(const struct pager_paths *paths,
				const char *target_path,
				char *source_out, size_t source_sz,
				char *fstype_out, size_t fstype_sz,
				unsigned int *maj_out, unsigned int *min_out)
{
	char mi_path[PAGER_PATH_MAX + 32];
	snprintf(mi_path, sizeof(mi_path), "%s/self/mountinfo", paths->proc_root);

	FILE *fp = fopen(mi_path, "re");
	if (!fp)
		return false;

	char resolved[PATH_MAX];
	if (!realpath(target_path, resolved)) {
		/* Walk upward if target_path doesn't exist yet. */
		snprintf(resolved, sizeof(resolved), "%s", target_path);
		while (strlen(resolved) > 1) {
			char *s = strrchr(resolved, '/');
			if (!s || s == resolved) {
				snprintf(resolved, sizeof(resolved), "/");
				break;
			}
			*s = '\0';
			char tmp[PATH_MAX];
			if (realpath(resolved, tmp)) {
				snprintf(resolved, sizeof(resolved), "%s", tmp);
				break;
			}
		}
	}

	size_t best_len = 0;
	bool found = false;
	char best_mp[PAGER_PATH_MAX];
	best_mp[0] = '\0';
	unsigned int best_maj = 0, best_min = 0;
	char line[2048];
	while (fgets(line, sizeof(line), fp)) {
		unsigned int mid = 0, pid = 0, maj = 0, min = 0;
		char root[PAGER_PATH_MAX], mp[PAGER_PATH_MAX];
		if (sscanf(line, "%u %u %u:%u %511s %511s",
			   &mid, &pid, &maj, &min, root, mp) != 6)
			continue;
		pager_unescape_proc_path(mp);

		size_t mlen = strlen(mp);
		bool match = false;
		if (strcmp(mp, "/") == 0) {
			match = (resolved[0] == '/');
		} else if (strncmp(resolved, mp, mlen) == 0 &&
			   (resolved[mlen] == '\0' || resolved[mlen] == '/')) {
			match = true;
		}
		if (!match || mlen < best_len)
			continue;

		char *sep = strstr(line, " - ");
		if (!sep)
			continue;
		char fstype[64], src[PAGER_PATH_MAX];
		if (sscanf(sep + 3, "%63s %511s", fstype, src) != 2)
			continue;
		pager_unescape_proc_path(src);

		best_len = mlen;
		found = true;
		snprintf(best_mp, sizeof(best_mp), "%s", mp);
		best_maj = maj;
		best_min = min;
		snprintf(source_out, source_sz, "%s", src);
		snprintf(fstype_out, fstype_sz, "%s", fstype);
		*maj_out = maj;
		*min_out = min;
	}

	fclose(fp);
	if (found && strcmp(paths->proc_root, "/proc") == 0) {
		struct stat rst;
		if (stat(resolved, &rst) == 0) {
			if (best_maj != 0 || strcmp(fstype_out, "btrfs") != 0) {
				if (major(rst.st_dev) != best_maj ||
				    minor(rst.st_dev) != best_min)
					return false;
			} else {
				struct statfs sfs_res;
				if (major(rst.st_dev) != 0 ||
				    statfs(resolved, &sfs_res) != 0 ||
				    sfs_res.f_type != BTRFS_SUPER_MAGIC)
					return false;
				/*
				 * Btrfs mixes the subvolume id into statfs().f_fsid;
				 * compare the invariant filesystem UUID via
				 * BTRFS_IOC_FS_INFO so subvolumes under an
				 * encrypted Btrfs mount still match cleanly.
				 */
				int fd_res = open(resolved, O_RDONLY | O_CLOEXEC);
				int fd_mp = open(best_mp, O_RDONLY | O_CLOEXEC);
				if (fd_res < 0 || fd_mp < 0) {
					if (fd_res >= 0)
						close(fd_res);
					if (fd_mp >= 0)
						close(fd_mp);
					return false;
				}
				struct pager_btrfs_fs_info_args fi_res, fi_mp;
				memset(&fi_res, 0, sizeof(fi_res));
				memset(&fi_mp, 0, sizeof(fi_mp));
				int rc_res = ioctl(fd_res, PAGER_BTRFS_IOC_FS_INFO, &fi_res);
				int rc_mp = ioctl(fd_mp, PAGER_BTRFS_IOC_FS_INFO, &fi_mp);
				close(fd_res);
				close(fd_mp);
				if (rc_res != 0 || rc_mp != 0 ||
				    memcmp(fi_res.fsid, fi_mp.fsid,
					   sizeof(fi_res.fsid)) != 0)
					return false;
			}
		}
	}
	return found;
}

static bool parse_sys_block_majmin(const struct pager_paths *paths,
				   const char *dev_path,
				   unsigned int *maj_out,
				   unsigned int *min_out)
{
	/*
	 * Resolve /dev/... through paths->dev_root so --root fixtures remain
	 * isolated from the live host's /dev block devices.
	 */
	char stat_path[PAGER_PATH_MAX * 2 + 16];
	if (strncmp(dev_path, "/dev/", 5) == 0 &&
	    strcmp(paths->dev_root, "/dev") != 0) {
		snprintf(stat_path, sizeof(stat_path), "%s/%s",
			 paths->dev_root, dev_path + 5);
	} else {
		snprintf(stat_path, sizeof(stat_path), "%s", dev_path);
	}

	/* Try real block device stat() first (works on live host). */
	struct stat st;
	if (stat(stat_path, &st) == 0 && S_ISBLK(st.st_mode)) {
		*maj_out = major(st.st_rdev);
		*min_out = minor(st.st_rdev);
		return true;
	}

	/*
	 * Fallback for mock /sys + /dev test fixtures: look up
	 * <sys_root>/class/block/<basename>/dev or <sys_root>/block/<basename>/dev
	 * or <dev_root>/mapper/<basename> symlink -> dm-N.
	 */
	const char *base = strrchr(dev_path, '/');
	base = base ? base + 1 : dev_path;

	char p[PAGER_PATH_MAX * 2 + 64];
	char val[64];
	snprintf(p, sizeof(p), "%s/class/block/%s/dev", paths->sys_root, base);
	if (read_sys_line(p, val, sizeof(val)) == 0 &&
	    sscanf(val, "%u:%u", maj_out, min_out) == 2)
		return true;

	/* Match /dev/mapper/<name> against /sys/dev/block/<maj>:<min>/dm/name */
	snprintf(p, sizeof(p), "%s/dev/block", paths->sys_root);
	DIR *dir = opendir(p);
	if (!dir)
		return false;
	struct dirent *de;
	bool found = false;
	while ((de = readdir(dir)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		unsigned int maj = 0, min = 0;
		if (sscanf(de->d_name, "%u:%u", &maj, &min) != 2)
			continue;
		char namep[PAGER_PATH_MAX * 2 + 340];
		snprintf(namep, sizeof(namep), "%s/%s/dm/name", p, de->d_name);
		if (read_sys_line(namep, val, sizeof(val)) == 0 &&
		    strcmp(val, base) == 0) {
			*maj_out = maj;
			*min_out = min;
			found = true;
			break;
		}
	}
	closedir(dir);
	return found;
}

static void format_uuid_lower(const uint8_t u[16], char out[40])
{
	snprintf(out, 40,
		 "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
		 "%02x%02x%02x%02x%02x%02x",
		 u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
		 u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

static bool read_btrfs_member_majmin(const struct pager_paths *paths,
				     const char *devices_dir,
				     const char *entry,
				     unsigned int *maj_out,
				     unsigned int *min_out)
{
	char p[PAGER_PATH_MAX + 640];
	char val[64];

	snprintf(p, sizeof(p), "%s/%s/dev", devices_dir, entry);
	if (read_sys_line(p, val, sizeof(val)) == 0 &&
	    sscanf(val, "%u:%u", maj_out, min_out) == 2)
		return true;

	snprintf(p, sizeof(p), "%s/class/block/%s/dev", paths->sys_root, entry);
	if (read_sys_line(p, val, sizeof(val)) == 0 &&
	    sscanf(val, "%u:%u", maj_out, min_out) == 2)
		return true;

	return false;
}

static int verify_btrfs_devices_dir(const struct pager_paths *paths,
				    const char *devices_dir,
				    uint64_t expected_devices,
				    enum pager_enc_kind *kind_out,
				    char *detail_out,
				    size_t detail_sz)
{
	DIR *dir = opendir(devices_dir);
	if (!dir) {
		snprintf(detail_out, detail_sz,
			 "btrfs sysfs devices unreadable");
		return -1;
	}

	uint64_t member_count = 0;
	enum pager_enc_kind first_kind = ENC_UNKNOWN;
	struct dirent *de;
	for (;;) {
		errno = 0;
		de = readdir(dir);
		if (!de) {
			if (errno != 0) {
				snprintf(detail_out, detail_sz,
					 "btrfs sysfs devices read error");
				closedir(dir);
				return -1;
			}
			break;
		}
		if (de->d_name[0] == '.')
			continue;
		unsigned int dmaj = 0, dmin = 0;
		if (!read_btrfs_member_majmin(paths, devices_dir, de->d_name,
					      &dmaj, &dmin)) {
			snprintf(detail_out, detail_sz,
				 "btrfs member %.48s device number unreadable",
				 de->d_name);
			closedir(dir);
			return -1;
		}
		member_count++;
		if (dev_has_loop_ancestry(paths, dmaj, dmin, 0)) {
			snprintf(detail_out, detail_sz,
				 "btrfs member %.48s (%u:%u) has loop ancestry",
				 de->d_name, dmaj, dmin);
			closedir(dir);
			return 0;
		}
		enum pager_enc_kind mk = ENC_UNKNOWN;
		if (!dev_majmin_is_encrypted(paths, dmaj, dmin, 0, &mk)) {
			snprintf(detail_out, detail_sz,
				 "btrfs member %.48s (%u:%u) unencrypted",
				 de->d_name, dmaj, dmin);
			closedir(dir);
			return 0;
		}
		if (first_kind == ENC_UNKNOWN)
			first_kind = mk;
	}
	closedir(dir);

	if (member_count == 0 ||
	    (expected_devices > 0 && member_count < expected_devices)) {
		snprintf(detail_out, detail_sz,
			 "btrfs device count mismatch (%llu/%llu verified)",
			 (unsigned long long)member_count,
			 (unsigned long long)expected_devices);
		return -1;
	}

	if (kind_out)
		*kind_out = first_kind;
	snprintf(detail_out, detail_sz,
		 "btrfs (%llu device%s) backed by %s",
		 (unsigned long long)member_count,
		 (member_count == 1) ? "" : "s",
		 pager_enc_kind_str(first_kind));
	return 1;
}

/*
 * Check every backing block device of a Btrfs filesystem via
 * <sys_root>/fs/btrfs/<uuid>/devices/.  Returns:
 *   1 if every member device is encrypted (*kind_out set),
 *   0 if at least one member device is unencrypted or loop-backed (detail_out populated),
 *  -1 if Btrfs device membership could not be verified (caller must fail closed
 *     on live systems).
 */
static int check_btrfs_devices_encrypted(const struct pager_paths *paths,
					 const char *swap_dir,
					 unsigned int mount_blk_maj,
					 unsigned int mount_blk_min,
					 bool have_mount_blk,
					 enum pager_enc_kind *kind_out,
					 char *detail_out,
					 size_t detail_sz,
					 bool *mock_no_sysfs_out)
{
	if (mock_no_sysfs_out)
		*mock_no_sysfs_out = false;

	char uuid[40];
	uuid[0] = '\0';
	uint64_t expected_devices = 0;

	/*
	 * Query BTRFS_IOC_FS_INFO only on live hosts. Under --root mock
	 * fixtures (including when TMPDIR itself sits on a Btrfs filesystem),
	 * match the mock fs under <sys_root>/fs/btrfs/<uuid>/devices by mount
	 * source maj:min instead of inspecting the host filesystem's UUID.
	 */
	if (strcmp(paths->sys_root, "/sys") == 0) {
		char probe[PAGER_PATH_MAX];
		if (!pager_resolve_swap_dir(swap_dir, probe, sizeof(probe)))
			snprintf(probe, sizeof(probe), "%s", swap_dir);
		while (strlen(probe) > 1) {
			struct stat st;
			if (stat(probe, &st) == 0 && S_ISDIR(st.st_mode))
				break;
			char *slash = strrchr(probe, '/');
			if (!slash || slash == probe) {
				snprintf(probe, sizeof(probe), "/");
				break;
			}
			*slash = '\0';
		}

		int dfd = open(probe, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (dfd >= 0) {
			struct pager_btrfs_fs_info_args fi;
			memset(&fi, 0, sizeof(fi));
			if (ioctl(dfd, PAGER_BTRFS_IOC_FS_INFO, &fi) == 0) {
				format_uuid_lower(fi.fsid, uuid);
				expected_devices = fi.num_devices;
			}
			close(dfd);
		}
	}

	char devices_dir[PAGER_PATH_MAX + 320];
	devices_dir[0] = '\0';

	if (uuid[0] != '\0') {
		snprintf(devices_dir, sizeof(devices_dir),
			 "%s/fs/btrfs/%s/devices", paths->sys_root, uuid);
	} else if (strcmp(paths->sys_root, "/sys") != 0 && have_mount_blk) {
		/*
		 * Mock --root fixtures run on non-Btrfs host directories where
		 * BTRFS_IOC_FS_INFO returns ENOTTY. Match the mock fs under
		 * <sys_root>/fs/btrfs/<uuid>/devices by mount source maj:min.
		 */
		char btrfs_root[PAGER_PATH_MAX + 32];
		snprintf(btrfs_root, sizeof(btrfs_root), "%s/fs/btrfs",
			 paths->sys_root);
		DIR *bdir = opendir(btrfs_root);
		if (!bdir) {
			if (errno == ENOENT && mock_no_sysfs_out)
				*mock_no_sysfs_out = true;
			return -1;
		}
		struct dirent *bde;
		while ((bde = readdir(bdir)) != NULL && devices_dir[0] == '\0') {
			if (bde->d_name[0] == '.')
				continue;
			char cand_dir[PAGER_PATH_MAX + 320];
			snprintf(cand_dir, sizeof(cand_dir), "%s/%s/devices",
				 btrfs_root, bde->d_name);
			DIR *ddir = opendir(cand_dir);
			if (!ddir)
				continue;
			struct dirent *dde;
			while ((dde = readdir(ddir)) != NULL) {
				if (dde->d_name[0] == '.')
					continue;
				unsigned int dmaj = 0, dmin = 0;
				if (read_btrfs_member_majmin(paths, cand_dir,
							     dde->d_name,
							     &dmaj, &dmin) &&
				    dmaj == mount_blk_maj &&
				    dmin == mount_blk_min) {
					snprintf(devices_dir, sizeof(devices_dir),
						 "%s", cand_dir);
					break;
				}
			}
			closedir(ddir);
		}
		closedir(bdir);
	}

	if (devices_dir[0] == '\0') {
		snprintf(detail_out, detail_sz,
			 "btrfs device membership unavailable");
		return -1;
	}

	return verify_btrfs_devices_dir(paths, devices_dir, expected_devices,
					kind_out, detail_out, detail_sz);
}

int pager_verify_fd_encrypted(const struct pager_paths *paths,
			      int fd,
			      const struct pager_fs_ops *ops,
			      const char *path_hint,
			      struct pager_enc_info *out)
{
	if (!paths || fd < 0 || !out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	out->kind = ENC_UNKNOWN;

	struct stat st;
	if (fstat(fd, &st) < 0) {
		snprintf(out->detail, sizeof(out->detail), "fstat failed");
		return -errno;
	}

	struct statfs sfs;
	if (fstatfs(fd, &sfs) < 0) {
		snprintf(out->detail, sizeof(out->detail), "fstatfs failed");
		return -errno;
	}

	/*
	 * Mock --root harness: host filesystem is tmpfs/ext4 rather than the
	 * simulated mount, so validate via mock statfs + mock mountinfo/sysfs.
	 */
	if (strcmp(paths->sys_root, "/sys") != 0) {
		if (ops && path_hint) {
			enum pager_fs_kind mk = FS_KIND_UNKNOWN;
			if (ops_statfs_kind(ops, path_hint, &mk) == 0 &&
			    pager_fs_is_unsupported(mk)) {
				out->kind = ENC_NONE;
				out->encrypted = false;
				snprintf(out->detail, sizeof(out->detail),
					 "unsupported filesystem %s",
					 pager_fs_kind_str(mk));
				return 0;
			}
		}
		if (!path_hint)
			return -EINVAL;
		return pager_detect_encryption(paths, path_hint, out);
	}

	enum pager_fs_kind fs_kind = pager_classify_fs_magic((unsigned long)sfs.f_type);
	if (pager_fs_is_unsupported(fs_kind)) {
		out->kind = ENC_NONE;
		out->encrypted = false;
		snprintf(out->detail, sizeof(out->detail),
			 "unsupported filesystem %s", pager_fs_kind_str(fs_kind));
		return 0;
	}

	if (fs_kind == FS_KIND_BTRFS) {
		struct pager_btrfs_fs_info_args fi;
		memset(&fi, 0, sizeof(fi));
		if (ioctl(fd, PAGER_BTRFS_IOC_FS_INFO, &fi) < 0) {
			snprintf(out->detail, sizeof(out->detail),
				 "btrfs fs info ioctl failed");
			return -errno;
		}
		char uuid[40];
		format_uuid_lower(fi.fsid, uuid);
		char devices_dir[PAGER_PATH_MAX + 96];
		snprintf(devices_dir, sizeof(devices_dir),
			 "%s/fs/btrfs/%s/devices", paths->sys_root, uuid);

		enum pager_enc_kind btrfs_kind = ENC_UNKNOWN;
		char btrfs_detail[128];
		btrfs_detail[0] = '\0';
		int brc = verify_btrfs_devices_dir(paths, devices_dir,
						   fi.num_devices, &btrfs_kind,
						   btrfs_detail,
						   sizeof(btrfs_detail));
		if (brc == 1) {
			out->kind = btrfs_kind;
			out->encrypted = true;
			snprintf(out->detail, sizeof(out->detail), "%s", btrfs_detail);
			return 0;
		}
		if (brc == 0) {
			out->kind = ENC_NONE;
			out->encrypted = false;
			snprintf(out->detail, sizeof(out->detail), "%s", btrfs_detail);
			return 0;
		}
		out->kind = ENC_UNKNOWN;
		out->encrypted = false;
		snprintf(out->detail, sizeof(out->detail), "%s",
			 btrfs_detail[0] ? btrfs_detail :
			 "btrfs backing devices unverifiable");
		return -EIO;
	}

	unsigned int maj = major(st.st_dev);
	unsigned int min = minor(st.st_dev);
	if (maj == 0) {
		out->kind = ENC_NONE;
		out->encrypted = false;
		snprintf(out->detail, sizeof(out->detail),
			 "non-block filesystem (dev %u:%u)", maj, min);
		return 0;
	}

	snprintf(out->mount_source, sizeof(out->mount_source), "block:%u:%u", maj, min);
	if (dev_has_loop_ancestry(paths, maj, min, 0)) {
		out->kind = ENC_NONE;
		out->encrypted = false;
		snprintf(out->detail, sizeof(out->detail),
			 "block device %u:%u has loop ancestry", maj, min);
		return 0;
	}

	enum pager_enc_kind kind = ENC_UNKNOWN;
	if (dev_majmin_is_encrypted(paths, maj, min, 0, &kind)) {
		out->kind = kind;
		out->encrypted = true;
		snprintf(out->detail, sizeof(out->detail),
			 "block device %u:%u backed by %s", maj, min,
			 pager_enc_kind_str(kind));
	} else {
		out->kind = ENC_NONE;
		out->encrypted = false;
		snprintf(out->detail, sizeof(out->detail),
			 "block device %u:%u unencrypted", maj, min);
	}
	return 0;
}

int pager_detect_encryption(const struct pager_paths *paths,
			    const char *swap_dir,
			    struct pager_enc_info *out)
{
	memset(out, 0, sizeof(*out));
	out->kind = ENC_UNKNOWN;

	char src[PAGER_PATH_MAX];
	char fstype[64];
	unsigned int mount_maj = 0, mount_min = 0;
	bool have_mount = lookup_mount_source(paths, swap_dir, src, sizeof(src),
					      fstype, sizeof(fstype),
					      &mount_maj, &mount_min);

	if (strcmp(paths->sys_root, "/sys") == 0) {
		/*
		 * Live host: bind encryption verification directly to an opened
		 * directory FD of swap_dir (or its deepest existing ancestor).
		 */
		char probe[PAGER_PATH_MAX];
		if (!pager_resolve_swap_dir(swap_dir, probe, sizeof(probe)))
			snprintf(probe, sizeof(probe), "%s", swap_dir);
		while (strlen(probe) > 1) {
			struct stat st;
			if (stat(probe, &st) == 0 && S_ISDIR(st.st_mode))
				break;
			char *slash = strrchr(probe, '/');
			if (!slash || slash == probe) {
				snprintf(probe, sizeof(probe), "/");
				break;
			}
			*slash = '\0';
		}
		int dfd = open(probe, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (dfd < 0) {
			snprintf(out->detail, sizeof(out->detail),
				 "cannot open swap directory ancestor");
			return -errno;
		}
		int vrc = pager_verify_fd_encrypted(paths, dfd, NULL, probe, out);
		close(dfd);
		if (have_mount) {
			if (fstype_is_unsupported(fstype)) {
				out->kind = ENC_NONE;
				out->encrypted = false;
				snprintf(out->mount_source, sizeof(out->mount_source),
					 "%s", src);
				snprintf(out->detail, sizeof(out->detail),
					 "unsupported filesystem %.24s", fstype);
				return 0;
			}
			if (src[0] != '\0')
				snprintf(out->mount_source, sizeof(out->mount_source),
					 "%s", src);
		}
		return vrc;
	}

	if (!have_mount) {
		snprintf(out->detail, sizeof(out->detail), "mountinfo lookup failed");
		return -ENOENT;
	}

	snprintf(out->mount_source, sizeof(out->mount_source), "%s", src);

	if (fstype_is_unsupported(fstype)) {
		out->kind = ENC_NONE;
		out->encrypted = false;
		snprintf(out->detail, sizeof(out->detail),
			 "unsupported filesystem %.24s", fstype);
		return 0;
	}

	unsigned int blk_maj = mount_maj;
	unsigned int blk_min = mount_min;
	bool have_blk = (blk_maj != 0);

	/*
	 * Btrfs reports anonymous major 0 in mountinfo; resolve the backing
	 * block device from the mount source path (e.g. /dev/mapper/root).
	 */
	if (src[0] == '/') {
		unsigned int smaj = 0, smin = 0;
		if (parse_sys_block_majmin(paths, src, &smaj, &smin)) {
			blk_maj = smaj;
			blk_min = smin;
			have_blk = true;
		}
	}

	if (strcmp(fstype, "btrfs") == 0) {
		enum pager_enc_kind btrfs_kind = ENC_UNKNOWN;
		char btrfs_detail[128];
		btrfs_detail[0] = '\0';
		bool mock_no_sysfs = false;
		int brc = check_btrfs_devices_encrypted(paths, swap_dir,
							blk_maj, blk_min,
							have_blk, &btrfs_kind,
							btrfs_detail,
							sizeof(btrfs_detail),
							&mock_no_sysfs);
		if (brc == 1) {
			out->kind = btrfs_kind;
			out->encrypted = true;
			snprintf(out->detail, sizeof(out->detail), "%s",
				 btrfs_detail);
			return 0;
		}
		if (brc == 0) {
			out->kind = ENC_NONE;
			out->encrypted = false;
			snprintf(out->detail, sizeof(out->detail), "%s",
				 btrfs_detail);
			return 0;
		}
		if (!mock_no_sysfs) {
			out->kind = ENC_UNKNOWN;
			out->encrypted = false;
			snprintf(out->detail, sizeof(out->detail), "%s",
				 btrfs_detail[0] ? btrfs_detail :
				 "btrfs backing devices unverifiable");
			return -EIO;
		}
	}

	if (!have_blk) {
		out->kind = ENC_NONE;
		out->encrypted = false;
		snprintf(out->detail, sizeof(out->detail),
			 "non-block mount source %.64s (%.24s)", src, fstype);
		return 0;
	}

	if (dev_has_loop_ancestry(paths, blk_maj, blk_min, 0)) {
		out->kind = ENC_NONE;
		out->encrypted = false;
		snprintf(out->detail, sizeof(out->detail),
			 "%.64s (%u:%u) has loop ancestry", src, blk_maj, blk_min);
		return 0;
	}

	enum pager_enc_kind kind = ENC_UNKNOWN;
	if (dev_majmin_is_encrypted(paths, blk_maj, blk_min, 0, &kind)) {
		out->kind = kind;
		out->encrypted = true;
		snprintf(out->detail, sizeof(out->detail),
			 "%.64s (%u:%u) backed by %s", src, blk_maj, blk_min,
			 pager_enc_kind_str(kind));
	} else {
		out->kind = ENC_NONE;
		out->encrypted = false;
		snprintf(out->detail, sizeof(out->detail),
			 "%.64s (%u:%u) unencrypted", src, blk_maj, blk_min);
	}
	return 0;
}

int pager_refresh_swap_target(const struct pager_paths *paths,
			      struct pager_config *cfg,
			      struct pager_enc_info *enc_out)
{
	if (!paths || !cfg || !enc_out)
		return -EINVAL;
	(void)pager_resolve_swap_dir(cfg->swap_dir, cfg->swap_dir,
				     sizeof(cfg->swap_dir));
	memset(enc_out, 0, sizeof(*enc_out));
	enc_out->kind = ENC_UNKNOWN;
	return pager_detect_encryption(paths, cfg->swap_dir, enc_out);
}

static bool zram_candidate_is_unused(const struct pager_paths *paths, int cand)
{
	char p[PAGER_PATH_MAX + 96];
	char val[128];

	snprintf(p, sizeof(p), "%s/block/zram%d/disksize", paths->sys_root, cand);
	if (read_sys_line(p, val, sizeof(val)) != 0 || strcmp(val, "0") != 0)
		return false;

	/* Never touch a user-configured zram device with initstate != 0 or unreadable. */
	snprintf(p, sizeof(p), "%s/block/zram%d/initstate", paths->sys_root, cand);
	int irc = read_sys_line(p, val, sizeof(val));
	if (irc != -ENOENT &&
	    (irc < 0 || (val[0] != '\0' && strcmp(val, "0") != 0)))
		return false;

	/* Never touch a zram device bound to a disk backing_dev or unreadable. */
	snprintf(p, sizeof(p), "%s/block/zram%d/backing_dev", paths->sys_root, cand);
	int brc = read_sys_line(p, val, sizeof(val));
	if (brc != -ENOENT &&
	    (brc < 0 || (val[0] != '\0' && strcmp(val, "none") != 0)))
		return false;

	return true;
}

static int disable_and_verify_zswap(const struct pager_paths *paths)
{
	char zp[PAGER_PATH_MAX + 96];
	char val[32];
	snprintf(zp, sizeof(zp), "%s/module/zswap/parameters/enabled",
		 paths->sys_root);

	struct stat st;
	if (stat(zp, &st) < 0)
		return (errno == ENOENT) ? 0 : -errno;

	int wrc = write_sys_str_fs(zp, "N");
	int rrc = read_sys_line(zp, val, sizeof(val));
	if (rrc < 0)
		return (wrc < 0) ? wrc : rrc;

	if (val[0] == 'N' || val[0] == 'n' || val[0] == '0')
		return 0;

	return (wrc < 0) ? wrc : -EIO;
}

int pager_setup_zram_fallback(const struct pager_paths *paths,
			      const struct pager_fs_ops *ops,
			      uint64_t size_bytes,
			      uint64_t page_size,
			      char *dev_out,
			      size_t dev_sz)
{
	if (!paths || !ops || !ops->do_swapon)
		return -EINVAL;
	if (page_size == 0)
		page_size = 4096ULL;
	size_bytes = (size_bytes / page_size) * page_size;
	if (size_bytes < 10ULL * page_size)
		return -EINVAL;

	/*
	 * Always allocate or reuse an unused, RAM-only non-zero zram device
	 * (/dev/zram1+) so fallback activation never touches user-owned zram0
	 * or synthesizes dev-zram0.swap.
	 */
	int zram_id = -1;
	char p[PAGER_PATH_MAX + 96];
	char val[64];

	for (int cand = 1; cand <= 7; cand++) {
		if (zram_candidate_is_unused(paths, cand)) {
			zram_id = cand;
			break;
		}
	}

	if (zram_id < 0) {
		snprintf(p, sizeof(p), "%s/class/zram-control/hot_add",
			 paths->sys_root);
		for (int attempt = 0; attempt < 2; attempt++) {
			if (read_sys_line(p, val, sizeof(val)) != 0)
				return -ENOENT;
			char *end = NULL;
			long id = strtol(val, &end, 10);
			if (!end || *end != '\0' || id < 0 || id > 64)
				return -EIO;
			if (id >= 1) {
				zram_id = (int)id;
				break;
			}
		}
	}

	if (zram_id < 1)
		return -ENOSPC;

	char ds_path[PAGER_PATH_MAX + 96];
	char reset_path[PAGER_PATH_MAX + 96];
	char comp_path[PAGER_PATH_MAX + 96];
	snprintf(ds_path, sizeof(ds_path), "%s/block/zram%d/disksize",
		 paths->sys_root, zram_id);
	snprintf(reset_path, sizeof(reset_path), "%s/block/zram%d/reset",
		 paths->sys_root, zram_id);
	snprintf(comp_path, sizeof(comp_path), "%s/block/zram%d/comp_algorithm",
		 paths->sys_root, zram_id);

	/* Never clobber an already-configured or writeback-backed zram device. */
	if (!zram_candidate_is_unused(paths, zram_id))
		return -EBUSY;

	static const char *const algos[] = { "zstd", "lzo-rle", "lz4" };
	for (size_t i = 0; i < sizeof(algos) / sizeof(algos[0]); i++) {
		if (write_sys_str_fs(comp_path, algos[i]) == 0)
			break;
	}

	char size_str[32];
	snprintf(size_str, sizeof(size_str), "%llu",
		 (unsigned long long)size_bytes);
	int rc = write_sys_str_fs(ds_path, size_str);
	if (rc < 0)
		return rc;

	char dev_path[PAGER_PATH_MAX + 32];
	snprintf(dev_path, sizeof(dev_path), "%s/zram%d",
		 paths->dev_root, zram_id);

	int fd = -1;
	int saved = 0;
	for (int tries = 0; tries < 50; tries++) {
		fd = open(dev_path, O_RDWR | O_CLOEXEC);
		if (fd >= 0)
			break;
		saved = errno;
		if (saved != ENOENT)
			break;
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };
		nanosleep(&ts, NULL);
	}
	if (fd < 0) {
		(void)write_sys_str_fs(reset_path, "1");
		return -saved;
	}

	rc = pager_write_swap_header(fd, size_bytes, page_size, "aurora-zram");
	if (rc == 0 && fsync(fd) < 0)
		rc = -errno;
	close(fd);
	if (rc < 0) {
		(void)write_sys_str_fs(reset_path, "1");
		return rc;
	}

	int flags = SWAP_FLAG_PREFER |
		    ((100 << SWAP_FLAG_PRIO_SHIFT) & SWAP_FLAG_PRIO_MASK);
	rc = ops->do_swapon(ops->ctx, dev_path, flags);
	if (rc < 0) {
		(void)write_sys_str_fs(reset_path, "1");
		return rc;
	}

	if (dev_out && dev_sz > 0)
		snprintf(dev_out, dev_sz, "%s", dev_path);
	return 0;
}

int pager_activate_zram_fallback(const struct pager_paths *paths,
				 const struct pager_fs_ops *ops,
				 const struct pager_metrics *m,
				 uint64_t size_bytes,
				 char *dev_out,
				 size_t dev_sz)
{
	if (dev_out && dev_sz > 0)
		dev_out[0] = '\0';
	if (!paths || !ops || !m)
		return -EINVAL;

	/*
	 * Disable zswap and verify it is actually off before activating or
	 * accepting zram fallback so we never stack zswap over zram.
	 */
	int zrc = disable_and_verify_zswap(paths);
	if (zrc < 0)
		return zrc;

	/*
	 * Only treat an already-active zram as satisfying fallback when it is
	 * RAM-only (no disk backing_dev writeback). Never mutate or swapoff a
	 * user-owned zram device.
	 */
	if (m->swaps.has_ram_only_zram) {
		struct pager_swaps_snapshot live_swaps;
		struct pager_zswap_metrics live_zswap;
		if (pager_read_swaps(paths, "", &live_swaps) < 0 ||
		    !live_swaps.has_ram_only_zram)
			return -EIO;
		(void)pager_read_zswap(paths, &live_zswap);
		if (live_zswap.sysfs_present && live_zswap.enabled)
			return -EIO;
		return 0;
	}

	uint64_t ps = m->page_size ? m->page_size : 4096ULL;
	if (size_bytes == 0)
		size_bytes = pager_compute_zram_baseline_bytes(m->mem.mem_total_bytes, ps);
	if (size_bytes == 0)
		return -EINVAL;

	char created_dev[PAGER_PATH_MAX + 32];
	created_dev[0] = '\0';
	int rc = pager_setup_zram_fallback(paths, ops, size_bytes, ps,
					   created_dev, sizeof(created_dev));
	if (rc < 0)
		return rc;

	/*
	 * Verify BOTH /proc/swaps (confirming an active RAM-only zram device)
	 * and zswap disabled state before reporting fallback healthy.
	 */
	struct pager_swaps_snapshot post_swaps;
	struct pager_zswap_metrics post_zswap;
	int s_rc = pager_read_swaps(paths, "", &post_swaps);
	(void)pager_read_zswap(paths, &post_zswap);
	if (s_rc < 0 || !post_swaps.has_ram_only_zram ||
	    (post_zswap.sysfs_present && post_zswap.enabled)) {
		/*
		 * Only reset the device if it did not become active in
		 * /proc/swaps; never force swapoff under memory pressure.
		 */
		if (s_rc == 0 && !post_swaps.has_zram) {
			const char *base = strrchr(created_dev, '/');
			base = base ? base + 1 : created_dev;
			if (strncmp(base, "zram", 4) == 0 &&
			    isdigit((unsigned char)base[4])) {
				char reset_path[PAGER_PATH_MAX + 96];
				snprintf(reset_path, sizeof(reset_path),
					 "%s/block/%.32s/reset", paths->sys_root, base);
				(void)write_sys_str_fs(reset_path, "1");
			}
		}
		return -EIO;
	}

	if (dev_out && dev_sz > 0)
		snprintf(dev_out, dev_sz, "%s", created_dev);
	return 0;
}

int pager_ensure_baseline_or_zram_fallback(const struct pager_paths *paths,
					   const struct pager_fs_ops *ops,
					   const struct pager_config *cfg,
					   const struct pager_enc_info *enc,
					   const struct pager_metrics *m,
					   enum pager_fs_kind *fs_kind_inout,
					   bool *zram_fallback_active_inout,
					   int64_t now_sec,
					   struct pager_managed_file *files,
					   size_t *file_count,
					   char *zram_dev_out,
					   size_t zram_dev_sz,
					   int *baseline_err_out)
{
	if (zram_dev_out && zram_dev_sz > 0)
		zram_dev_out[0] = '\0';
	if (baseline_err_out)
		*baseline_err_out = 0;
	if (!paths || !ops || !cfg || !m || !files || !file_count)
		return -EINVAL;

	bool fallback_active = zram_fallback_active_inout ?
			       *zram_fallback_active_inout : false;
	if (fallback_active || !pager_needs_baseline_swapfile(cfg, m, *file_count))
		return 0;

	int brc = pager_ensure_baseline_swapfile(paths, ops, cfg, enc, m, fs_kind_inout,
						 fallback_active, now_sec,
						 files, file_count);
	if (brc == 1)
		return 1;

	int err = (brc < 0) ? brc : -ENOSPC;
	if (baseline_err_out)
		*baseline_err_out = err;

	/*
	 * Baseline swapfile creation failed (for example, unencrypted backing
	 * filesystem, unwritable swap_dir, or exhausted headroom). Attempt
	 * fallback RAM-only zram with zswap disabled; if that also fails,
	 * return the error so the daemon surfaces an explicit degraded state.
	 */
	int zrc = pager_activate_zram_fallback(paths, ops, m, 0,
					       zram_dev_out, zram_dev_sz);
	if (zrc == 0) {
		if (zram_fallback_active_inout)
			*zram_fallback_active_inout = true;
		return 2;
	}
	return err;
}
