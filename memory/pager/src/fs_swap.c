/* SPDX-License-Identifier: MIT */
/*
 * Filesystem-safe swapfile creation (Btrfs NOCOW non-snapshotted subvolume,
 * ext4/xfs contiguous allocation), native SWAPSPACE2 formatting, block-layer
 * encryption detection (LUKS2 / dm-crypt / dm-inlinecrypt), and optional
 * ephemeral random-key dm-crypt wrapping for unencrypted filesystems.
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

struct pager_btrfs_vol_args {
	int64_t fd;
	char name[BTRFS_PATH_NAME_MAX + 1];
};

#define PAGER_BTRFS_IOC_SUBVOL_CREATE \
	_IOW(BTRFS_IOCTL_MAGIC, 14, struct pager_btrfs_vol_args)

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

static int default_wrap_dmcrypt(void *ctx, const char *backing_path, int index,
				char *dm_name_out, size_t dm_name_sz,
				char *loop_out, size_t loop_sz,
				char *active_out, size_t active_sz)
{
	(void)ctx;
	int ctl = open("/dev/loop-control", O_RDWR | O_CLOEXEC);
	if (ctl < 0)
		return -errno;
	int loop_nr = ioctl(ctl, LOOP_CTL_GET_FREE);
	int saved = errno;
	close(ctl);
	if (loop_nr < 0)
		return -saved;

	snprintf(loop_out, loop_sz, "/dev/loop%d", loop_nr);
	int lfd = open(loop_out, O_RDWR | O_CLOEXEC);
	if (lfd < 0)
		return -errno;

	int bfd = open(backing_path, O_RDWR | O_CLOEXEC);
	if (bfd < 0) {
		saved = errno;
		close(lfd);
		return -saved;
	}

	if (ioctl(lfd, LOOP_SET_FD, bfd) < 0) {
		saved = errno;
		close(bfd);
		close(lfd);
		return -saved;
	}
	close(bfd);

	struct loop_info64 li;
	memset(&li, 0, sizeof(li));
	li.lo_flags = LO_FLAGS_AUTOCLEAR | LO_FLAGS_DIRECT_IO;
	if (ioctl(lfd, LOOP_SET_STATUS64, &li) < 0) {
		/* Retry without DIRECT_IO if the underlying fs rejects it. */
		li.lo_flags = LO_FLAGS_AUTOCLEAR;
		(void)ioctl(lfd, LOOP_SET_STATUS64, &li);
	}

	snprintf(dm_name_out, dm_name_sz, "aurora-swap%d", index);
	snprintf(active_out, active_sz, "/dev/mapper/%s", dm_name_out);

	/*
	 * Do not pass --allow-discards: forwarding BLKDISCARD through dm-crypt
	 * and loop triggers FALLOC_FL_PUNCH_HOLE on the fallocate()'d backing
	 * file. Ephemeral swapfile blocks are freed via unlink() on swapoff.
	 */
	const char *argv[] = {
		"cryptsetup", "open", "--batch-mode",
		"--type", "plain",
		"--cipher", "aes-xts-plain64",
		"--key-size", "256",
		"--key-file", "/dev/urandom",
		loop_out, dm_name_out,
		NULL,
	};
	int rc = run_cmd_quiet(argv);
	/*
	 * Once dm-crypt holds the loop device open, closing lfd lets
	 * LO_FLAGS_AUTOCLEAR detach the loop device automatically when
	 * cryptsetup closes the mapping.
	 */
	if (rc < 0)
		(void)ioctl(lfd, LOOP_CLR_FD, 0);
	close(lfd);
	return rc;
}

static int default_unwrap_dmcrypt(void *ctx, const char *dm_name,
				  const char *loop_path)
{
	(void)ctx;
	int rc = 0;
	if (dm_name && dm_name[0] != '\0') {
		const char *argv[] = { "cryptsetup", "close", "--batch-mode", dm_name, NULL };
		rc = run_cmd_quiet(argv);
	}
	if (loop_path && loop_path[0] != '\0') {
		int lfd = open(loop_path, O_RDWR | O_CLOEXEC);
		if (lfd >= 0) {
			(void)ioctl(lfd, LOOP_CLR_FD, 0);
			close(lfd);
		}
	}
	return rc;
}

static const char *ops_dev_root(const struct pager_fs_ops *ops)
{
	return (ops && ops->dev_root && ops->dev_root[0] != '\0') ?
	       ops->dev_root : "/dev";
}

void pager_fs_ops_default(struct pager_fs_ops *ops)
{
	memset(ops, 0, sizeof(*ops));
	ops->dev_root = "/dev";
	ops->do_swapon = default_swapon;
	ops->do_swapoff = default_swapoff;
	ops->do_set_nocow = default_set_nocow;
	ops->do_create_subvol = default_create_subvol;
	ops->do_wrap_dmcrypt = default_wrap_dmcrypt;
	ops->do_unwrap_dmcrypt = default_unwrap_dmcrypt;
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

	/* Ensure parent directory exists first. */
	char parent[PAGER_PATH_MAX];
	snprintf(parent, sizeof(parent), "%s", swap_dir);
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

	struct statfs sfs;
	if (statfs(parent, &sfs) < 0)
		return -errno;

	enum pager_fs_kind kind = pager_classify_fs_magic((unsigned long)sfs.f_type);
	if (fs_kind_out)
		*fs_kind_out = kind;

	struct stat st;
	if (stat(swap_dir, &st) == 0) {
		if (!S_ISDIR(st.st_mode))
			return -ENOTDIR;
		if (chmod(swap_dir, 0700) < 0 && errno != EPERM)
			return -errno;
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
				swap_dir, (unsigned long long)st.st_ino);
		}
	} else if (errno == ENOENT) {
		if (kind == FS_KIND_BTRFS) {
			if (!ops->do_create_subvol)
				return -EOPNOTSUPP;
			int rc = ops->do_create_subvol(ops->ctx, swap_dir);
			if (rc < 0)
				return rc;
		} else {
			if (mkdir(swap_dir, 0700) < 0 && errno != EEXIST)
				return -errno;
		}
		if (chmod(swap_dir, 0700) < 0 && errno != EPERM)
			return -errno;
	} else {
		return -errno;
	}

	if (statfs(swap_dir, &sfs) == 0) {
		kind = pager_classify_fs_magic((unsigned long)sfs.f_type);
		if (fs_kind_out)
			*fs_kind_out = kind;
	}

	if (kind == FS_KIND_BTRFS && ops->do_set_nocow) {
		int dfd = open(swap_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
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

int pager_create_and_activate_swapfile(const struct pager_fs_ops *ops,
				       const struct pager_config *cfg,
				       const struct pager_enc_info *enc,
				       enum pager_fs_kind fs_kind,
				       int file_index,
				       uint64_t size_bytes,
				       uint64_t page_size,
				       int64_t now_sec,
				       struct pager_managed_file *out)
{
	if (!ops || !ops->do_swapon || !cfg || !out || file_index < 0 ||
	    file_index >= PAGER_MAX_SWAPFILES)
		return -EINVAL;
	if (page_size == 0)
		page_size = 4096;

	size_bytes = (size_bytes / page_size) * page_size;
	if (size_bytes < 10 * page_size)
		return -EINVAL;

	/* Never place swapfiles onto RAM-backed filesystems (tmpfs/ramfs). */
	enum pager_fs_kind effective_fs = fs_kind;
	if (effective_fs == FS_KIND_UNKNOWN) {
		struct statfs sfs;
		if (statfs(cfg->swap_dir, &sfs) == 0)
			effective_fs = pager_classify_fs_magic((unsigned long)sfs.f_type);
	}
	if (pager_fs_is_ram_backed(effective_fs))
		return -EOPNOTSUPP;

	memset(out, 0, sizeof(*out));
	out->index = file_index;
	out->size_bytes = size_bytes;
	out->priority = pager_swapon_priority(file_index, cfg->base_priority);
	out->created_at_sec = now_sec;

	int bn = snprintf(out->backing_path, sizeof(out->backing_path),
			  "%s/swapfile%d", cfg->swap_dir, file_index);
	if (bn < 0 || (size_t)bn >= sizeof(out->backing_path))
		return -ENAMETOOLONG;

	/*
	 * Close any stale ephemeral dm-crypt mapping left behind at this slot
	 * (e.g. after external `swapoff -a`) before unlinking and recreating.
	 */
	{
		char stale_dm[PAGER_PATH_MAX + 64];
		snprintf(stale_dm, sizeof(stale_dm), "%s/mapper/aurora-swap%d",
			 ops_dev_root(ops), file_index);
		struct stat dm_st;
		if (stat(stale_dm, &dm_st) == 0 && ops->do_unwrap_dmcrypt) {
			char stale_name[PAGER_NAME_MAX];
			snprintf(stale_name, sizeof(stale_name), "aurora-swap%d",
				 file_index);
			(void)ops->do_unwrap_dmcrypt(ops->ctx, stale_name, NULL);
		}
	}

	/* Ensure no leftover file at this slot before O_EXCL creation. */
	(void)unlink(out->backing_path);

	int fd = open(out->backing_path,
		      O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;

	int rc = 0;
	if (fchmod(fd, 0600) < 0) {
		rc = -errno;
		goto fail_fd;
	}

	if (fs_kind == FS_KIND_BTRFS) {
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

	bool need_wrap = (!enc || !enc->encrypted) &&
			 cfg->encrypt_unencrypted != ENCRYPT_MODE_NEVER;
	if (need_wrap && !ops->do_wrap_dmcrypt &&
	    cfg->encrypt_unencrypted == ENCRYPT_MODE_REQUIRE) {
		rc = -EOPNOTSUPP;
		goto fail_fd;
	}

	char label[16];
	snprintf(label, sizeof(label), "aurora-swap%d", file_index);

	if (need_wrap && ops->do_wrap_dmcrypt) {
		if (fsync(fd) < 0) {
			rc = -errno;
			goto fail_fd;
		}
		close(fd);
		fd = -1;

		rc = ops->do_wrap_dmcrypt(ops->ctx, out->backing_path, file_index,
					  out->dm_name, sizeof(out->dm_name),
					  out->loop_path, sizeof(out->loop_path),
					  out->active_path, sizeof(out->active_path));
		if (rc == 0) {
			out->encrypted_ephemeral = true;
			int dmfd = open(out->active_path, O_RDWR | O_CLOEXEC);
			if (dmfd < 0) {
				rc = -errno;
				goto fail_dm;
			}
			rc = pager_write_swap_header(dmfd, size_bytes, page_size, label);
			if (rc == 0 && fsync(dmfd) < 0)
				rc = -errno;
			close(dmfd);
			if (rc < 0)
				goto fail_dm;
		} else if (cfg->encrypt_unencrypted == ENCRYPT_MODE_REQUIRE) {
			goto fail_unlink;
		} else {
			/* Auto fallback when cryptsetup/loop unavailable. */
			fprintf(stderr,
				"aurora-pagerd: warning: ephemeral dm-crypt unavailable (%s); using direct swapfile\n",
				strerror(-rc));
			out->dm_name[0] = '\0';
			out->loop_path[0] = '\0';
			fd = open(out->backing_path, O_RDWR | O_CLOEXEC);
			if (fd < 0) {
				rc = -errno;
				goto fail_unlink;
			}
			rc = pager_write_swap_header(fd, size_bytes, page_size, label);
			if (rc == 0 && fsync(fd) < 0)
				rc = -errno;
			close(fd);
			fd = -1;
			if (rc < 0)
				goto fail_unlink;
			snprintf(out->active_path, sizeof(out->active_path), "%s",
				 out->backing_path);
		}
	} else {
		rc = pager_write_swap_header(fd, size_bytes, page_size, label);
		if (rc == 0 && fsync(fd) < 0)
			rc = -errno;
		close(fd);
		fd = -1;
		if (rc < 0)
			goto fail_unlink;
		snprintf(out->active_path, sizeof(out->active_path), "%s",
			 out->backing_path);
	}

	int flags = SWAP_FLAG_PREFER |
		    ((out->priority << SWAP_FLAG_PRIO_SHIFT) & SWAP_FLAG_PRIO_MASK);
	/*
	 * Ephemeral plain dm-crypt swapfiles over loop must not enable swapon
	 * discard: BLKDISCARD translates into FALLOC_FL_PUNCH_HOLE on the
	 * fallocate()'d backing file, collapsing its allocated size to 0 and
	 * skewing policy disk free-space accounting. Blocks are reclaimed via
	 * unlink() on swapoff.
	 */
	if (cfg->discard && !out->encrypted_ephemeral)
		flags |= SWAP_FLAG_DISCARD | SWAP_FLAG_DISCARD_ONCE;

	rc = ops->do_swapon(ops->ctx, out->active_path, flags);
	if (rc < 0) {
		if (out->encrypted_ephemeral)
			goto fail_dm;
		goto fail_unlink;
	}
	return 0;

fail_dm:
	if (ops->do_unwrap_dmcrypt)
		(void)ops->do_unwrap_dmcrypt(ops->ctx, out->dm_name, out->loop_path);
fail_fd:
	if (fd >= 0)
		close(fd);
fail_unlink:
	(void)unlink(out->backing_path);
	return rc;
}

int pager_deactivate_and_remove_swapfile(const struct pager_fs_ops *ops,
					 const struct pager_managed_file *f)
{
	if (!ops || !ops->do_swapoff || !f)
		return -EINVAL;

	int rc = ops->do_swapoff(ops->ctx, f->active_path);
	if (rc < 0)
		return rc;

	if (f->encrypted_ephemeral && ops->do_unwrap_dmcrypt)
		(void)ops->do_unwrap_dmcrypt(ops->ctx, f->dm_name, f->loop_path);

	if (f->backing_path[0] != '\0') {
		if (unlink(f->backing_path) < 0 && errno != ENOENT)
			return -errno;
	}
	return 0;
}

static bool swap_is_active(const struct pager_swaps_snapshot *swaps,
			   const char *path, int index)
{
	for (size_t i = 0; i < swaps->count; i++) {
		if (strcmp(swaps->entries[i].path, path) == 0)
			return true;
		if (swaps->entries[i].is_managed &&
		    swaps->entries[i].managed_index == index)
			return true;
	}
	return false;
}

int pager_cleanup_orphan_swapfiles(const struct pager_fs_ops *ops,
				   const char *swap_dir,
				   const struct pager_swaps_snapshot *swaps)
{
	int removed = 0;
	bool closed_dm[PAGER_MAX_SWAPFILES] = {false};
	const char *dev_root = ops_dev_root(ops);

	DIR *dir = opendir(swap_dir);
	if (!dir && errno != ENOENT)
		return -errno;

	if (dir) {
		struct dirent *de;
		while ((de = readdir(dir)) != NULL) {
			if (strncmp(de->d_name, "swapfile", 8) != 0 ||
			    !isdigit((unsigned char)de->d_name[8]))
				continue;
			char *end = NULL;
			long idx = strtol(de->d_name + 8, &end, 10);
			if (!end || *end != '\0' || idx < 0 || idx >= PAGER_MAX_SWAPFILES)
				continue;

			char full[PAGER_PATH_MAX + 280];
			snprintf(full, sizeof(full), "%s/%s", swap_dir, de->d_name);
			if (swap_is_active(swaps, full, (int)idx))
				continue;

			/* If a stale ephemeral dm-crypt node exists for this slot, close it. */
			char dm_dev[PAGER_PATH_MAX + 64];
			snprintf(dm_dev, sizeof(dm_dev), "%s/mapper/aurora-swap%ld",
				 dev_root, idx);
			struct stat st;
			if (stat(dm_dev, &st) == 0 && ops && ops->do_unwrap_dmcrypt) {
				char dm_name[PAGER_NAME_MAX];
				snprintf(dm_name, sizeof(dm_name), "aurora-swap%ld", idx);
				(void)ops->do_unwrap_dmcrypt(ops->ctx, dm_name, NULL);
				closed_dm[idx] = true;
			}

			if (unlink(full) == 0)
				removed++;
		}
		closedir(dir);
	}

	/*
	 * Sweep any stale ephemeral dm-crypt mappings whose backing swapfile
	 * was already removed (e.g. after external `swapoff -a` + restart).
	 */
	for (int idx = 0; idx < PAGER_MAX_SWAPFILES; idx++) {
		if (closed_dm[idx] || swap_is_active(swaps, "", idx))
			continue;
		char dm_dev[PAGER_PATH_MAX + 64];
		snprintf(dm_dev, sizeof(dm_dev), "%s/mapper/aurora-swap%d",
			 dev_root, idx);
		struct stat st;
		if (stat(dm_dev, &st) == 0 && ops && ops->do_unwrap_dmcrypt) {
			char dm_name[PAGER_NAME_MAX];
			snprintf(dm_name, sizeof(dm_name), "aurora-swap%d", idx);
			(void)ops->do_unwrap_dmcrypt(ops->ctx, dm_name, NULL);
			removed++;
		}
	}
	return removed;
}

size_t pager_adopt_active_swapfiles(const char *swap_dir,
				    const struct pager_swaps_snapshot *swaps,
				    int64_t now_sec,
				    struct pager_managed_file *files,
				    size_t max_files)
{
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
		snprintf(f->backing_path, sizeof(f->backing_path),
			 "%s/swapfile%d", swap_dir, e->managed_index);
		if (strncmp(e->path, "/dev/mapper/aurora-swap", 23) == 0) {
			f->encrypted_ephemeral = true;
			snprintf(f->dm_name, sizeof(f->dm_name),
				 "aurora-swap%d", e->managed_index);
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

void pager_sync_managed_files(const struct pager_fs_ops *ops,
			      struct pager_managed_file *files,
			      size_t *file_count,
			      const struct pager_swaps_snapshot *swaps,
			      bool dry_run)
{
	size_t i = 0;
	while (i < *file_count) {
		bool found = false;
		for (size_t j = 0; j < swaps->count; j++) {
			if (strcmp(swaps->entries[j].path, files[i].active_path) == 0 ||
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
			 * Swapfile was externally deactivated (e.g. `swapoff -a`): close
			 * any ephemeral dm-crypt mapping and unlink the backing file so
			 * the slot can be recreated cleanly under future pressure.
			 */
			if (files[i].encrypted_ephemeral && ops && ops->do_unwrap_dmcrypt) {
				const char *dm = files[i].dm_name;
				char fallback_dm[PAGER_NAME_MAX];
				if (!dm || dm[0] == '\0') {
					snprintf(fallback_dm, sizeof(fallback_dm),
						 "aurora-swap%d", files[i].index);
					dm = fallback_dm;
				}
				(void)ops->do_unwrap_dmcrypt(ops->ctx, dm,
							     files[i].loop_path);
			}
			if (files[i].backing_path[0] != '\0')
				(void)unlink(files[i].backing_path);

			memmove(&files[i], &files[i + 1],
				(*file_count - i - 1) * sizeof(files[0]));
			(*file_count)--;
			continue;
		}
		i++;
	}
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

static bool dm_table_is_encrypted(const struct pager_paths *paths,
				  const char *dm_name,
				  enum pager_enc_kind *kind_out)
{
	char ctl_path[PAGER_PATH_MAX + 32];
	snprintf(ctl_path, sizeof(ctl_path), "%s/mapper/control", paths->dev_root);

	int fd = open(ctl_path, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return false;

	unsigned char buf[16384];
	memset(buf, 0, sizeof(buf));
	struct dm_ioctl *dmi = (struct dm_ioctl *)buf;
	dmi->version[0] = DM_VERSION_MAJOR;
	dmi->version[1] = 0;
	dmi->version[2] = 0;
	dmi->data_size = sizeof(buf);
	dmi->data_start = sizeof(*dmi);
	if (strlen(dm_name) >= sizeof(dmi->name)) {
		close(fd);
		return false;
	}
	memcpy(dmi->name, dm_name, strlen(dm_name) + 1);

	int rc = ioctl(fd, DM_TABLE_STATUS, dmi);
	close(fd);
	if (rc < 0 || dmi->target_count == 0)
		return false;

	uint32_t offset = dmi->data_start;
	bool saw_inline = false;
	for (uint32_t i = 0; i < dmi->target_count; i++) {
		if (offset + sizeof(struct dm_target_spec) > sizeof(buf))
			return false;
		const struct dm_target_spec *spec =
			(const struct dm_target_spec *)(buf + offset);
		if (strcmp(spec->target_type, "inlinecrypt") == 0) {
			saw_inline = true;
		} else if (strcmp(spec->target_type, "crypt") != 0) {
			return false;
		}
		if (spec->next == 0)
			break;
		offset += spec->next;
	}
	if (kind_out)
		*kind_out = saw_inline ? ENC_DM_INLINECRYPT : ENC_DM_CRYPT;
	return true;
}

static bool dev_majmin_is_encrypted(const struct pager_paths *paths,
				    unsigned int maj, unsigned int min,
				    int depth,
				    enum pager_enc_kind *kind_out)
{
	if (depth > 16)
		return false;

	char p[PAGER_PATH_MAX + 128];
	char val[256];

	/* 1. Check /sys/dev/block/<maj>:<min>/dm/uuid */
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/dm/uuid", paths->sys_root, maj, min);
	if (read_sys_line(p, val, sizeof(val)) == 0 && val[0] != '\0') {
		if (strncasecmp(val, "CRYPT-LUKS2-", 12) == 0) {
			*kind_out = ENC_LUKS2;
			return true;
		}
		if (strncasecmp(val, "CRYPT-", 6) == 0) {
			*kind_out = ENC_DM_CRYPT;
			return true;
		}
		if (strncasecmp(val, "INLINECRYPT-", 12) == 0 ||
		    strcasestr(val, "inlinecrypt") != NULL) {
			*kind_out = ENC_DM_INLINECRYPT;
			return true;
		}
	}

	/* 2. Check /sys/dev/block/<maj>:<min>/dm/name via DM_TABLE_STATUS ioctl */
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/dm/name", paths->sys_root, maj, min);
	if (read_sys_line(p, val, sizeof(val)) == 0 && val[0] != '\0') {
		enum pager_enc_kind dm_kind = ENC_UNKNOWN;
		if (dm_table_is_encrypted(paths, val, &dm_kind)) {
			*kind_out = dm_kind;
			return true;
		}
	}

	/* 3. If it's a partition, check its parent block device. */
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/partition", paths->sys_root, maj, min);
	struct stat st;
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
	}

	/* 4. Check slaves/ entries — encrypted iff >=1 slave and EVERY slave is encrypted. */
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/slaves", paths->sys_root, maj, min);
	DIR *dir = opendir(p);
	if (!dir)
		return false;

	int slave_count = 0;
	bool all_enc = true;
	enum pager_enc_kind first_kind = ENC_UNKNOWN;

	struct dirent *de;
	while ((de = readdir(dir)) != NULL) {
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
	char line[2048];
	while (fgets(line, sizeof(line), fp)) {
		unsigned int mid = 0, pid = 0, maj = 0, min = 0;
		char root[PAGER_PATH_MAX], mp[PAGER_PATH_MAX];
		if (sscanf(line, "%u %u %u:%u %511s %511s",
			   &mid, &pid, &maj, &min, root, mp) != 6)
			continue;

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

		best_len = mlen;
		found = true;
		snprintf(source_out, source_sz, "%s", src);
		snprintf(fstype_out, fstype_sz, "%s", fstype);
		*maj_out = maj;
		*min_out = min;
	}

	fclose(fp);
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

int pager_detect_encryption(const struct pager_paths *paths,
			    const char *swap_dir,
			    struct pager_enc_info *out)
{
	memset(out, 0, sizeof(*out));
	out->kind = ENC_UNKNOWN;

	char src[PAGER_PATH_MAX];
	char fstype[64];
	unsigned int mount_maj = 0, mount_min = 0;

	if (!lookup_mount_source(paths, swap_dir, src, sizeof(src),
				 fstype, sizeof(fstype),
				 &mount_maj, &mount_min)) {
		snprintf(out->detail, sizeof(out->detail), "mountinfo lookup failed");
		return -ENOENT;
	}

	snprintf(out->mount_source, sizeof(out->mount_source), "%s", src);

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

	if (!have_blk) {
		out->kind = ENC_NONE;
		out->encrypted = false;
		snprintf(out->detail, sizeof(out->detail),
			 "non-block mount source %.64s (%.24s)", src, fstype);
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
	 * Always allocate or reuse a non-zero zram device (/dev/zram1+) so
	 * activating fallback swap never synthesizes dev-zram0.swap and
	 * triggers Conflicts=dev-zram0.swap in aurora-pagerd.service.
	 */
	int zram_id = -1;
	char p[PAGER_PATH_MAX + 96];
	char val[64];

	for (int cand = 1; cand <= 7; cand++) {
		snprintf(p, sizeof(p), "%s/block/zram%d/disksize",
			 paths->sys_root, cand);
		if (read_sys_line(p, val, sizeof(val)) == 0 &&
		    strcmp(val, "0") == 0) {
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

	/* Never clobber an already-configured zram device. */
	if (read_sys_line(ds_path, val, sizeof(val)) != 0 ||
	    strcmp(val, "0") != 0)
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
