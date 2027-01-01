/* SPDX-License-Identifier: MIT */
/*
 * Linux memory, PSI, zswap, /proc/swaps, and disk-space telemetry readers.
 */
#define _GNU_SOURCE
#include "pager.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <unistd.h>

static int read_small_file(const char *path, char *buf, size_t bufsz)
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
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
			 buf[n - 1] == ' ' || buf[n - 1] == '\t'))
		buf[--n] = '\0';
	return 0;
}

static bool read_u64_file(const char *path, uint64_t *out)
{
	char buf[128];
	if (read_small_file(path, buf, sizeof(buf)) < 0)
		return false;
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(buf, &end, 10);
	if (errno != 0 || end == buf)
		return false;
	*out = (uint64_t)v;
	return true;
}

static bool read_bool_file(const char *path, bool *out)
{
	char buf[32];
	if (read_small_file(path, buf, sizeof(buf)) < 0)
		return false;
	if (buf[0] == 'Y' || buf[0] == 'y' || buf[0] == '1') {
		*out = true;
		return true;
	}
	if (buf[0] == 'N' || buf[0] == 'n' || buf[0] == '0') {
		*out = false;
		return true;
	}
	return false;
}

int pager_read_meminfo(const struct pager_paths *paths,
		       struct pager_mem_metrics *out)
{
	char path[PAGER_PATH_MAX + 32];
	snprintf(path, sizeof(path), "%s/meminfo", paths->proc_root);

	FILE *fp = fopen(path, "re");
	if (!fp)
		return -errno;

	memset(out, 0, sizeof(*out));
	char line[256];
	while (fgets(line, sizeof(line), fp)) {
		char key[64];
		unsigned long long kib = 0;
		if (sscanf(line, "%63[^:]: %llu", key, &kib) != 2)
			continue;
		uint64_t bytes = (uint64_t)kib * PAGER_KIB;
		if (strcmp(key, "MemTotal") == 0)
			out->mem_total_bytes = bytes;
		else if (strcmp(key, "MemFree") == 0)
			out->mem_free_bytes = bytes;
		else if (strcmp(key, "MemAvailable") == 0)
			out->mem_available_bytes = bytes;
		else if (strcmp(key, "SwapTotal") == 0)
			out->swap_total_bytes = bytes;
		else if (strcmp(key, "SwapFree") == 0)
			out->swap_free_bytes = bytes;
		else if (strcmp(key, "Zswap") == 0)
			out->zswap_bytes = bytes;
		else if (strcmp(key, "Zswapped") == 0)
			out->zswapped_bytes = bytes;
	}

	fclose(fp);
	return 0;
}

int pager_read_psi(const struct pager_paths *paths,
		   struct pager_psi_metrics *out)
{
	char path[PAGER_PATH_MAX + 32];
	snprintf(path, sizeof(path), "%s/pressure/memory", paths->proc_root);

	memset(out, 0, sizeof(*out));
	FILE *fp = fopen(path, "re");
	if (!fp)
		return -errno;

	char line[256];
	while (fgets(line, sizeof(line), fp)) {
		double a10 = 0.0, a60 = 0.0, a300 = 0.0;
		unsigned long long total = 0;
		if (sscanf(line, "some avg10=%lf avg60=%lf avg300=%lf total=%llu",
			   &a10, &a60, &a300, &total) == 4) {
			out->some_avg10 = a10;
			out->some_avg60 = a60;
			out->some_avg300 = a300;
			out->some_total_us = (uint64_t)total;
			out->available = true;
		} else if (sscanf(line, "full avg10=%lf avg60=%lf avg300=%lf total=%llu",
				  &a10, &a60, &a300, &total) == 4) {
			out->full_avg10 = a10;
			out->full_avg60 = a60;
			out->full_avg300 = a300;
			out->full_total_us = (uint64_t)total;
			out->available = true;
		}
	}

	fclose(fp);
	return out->available ? 0 : -ENODATA;
}

int pager_read_zswap(const struct pager_paths *paths,
		     struct pager_zswap_metrics *out)
{
	char p[PAGER_PATH_MAX + 96];
	memset(out, 0, sizeof(*out));

	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths->sys_root);
	if (read_bool_file(p, &out->enabled)) {
		out->sysfs_present = true;

		uint64_t u = 0;
		snprintf(p, sizeof(p), "%s/module/zswap/parameters/max_pool_percent",
			 paths->sys_root);
		if (read_u64_file(p, &u))
			out->max_pool_percent = (unsigned int)u;

		snprintf(p, sizeof(p), "%s/module/zswap/parameters/shrinker_enabled",
			 paths->sys_root);
		read_bool_file(p, &out->shrinker_enabled);

		snprintf(p, sizeof(p), "%s/module/zswap/parameters/compressor",
			 paths->sys_root);
		read_small_file(p, out->compressor, sizeof(out->compressor));

		snprintf(p, sizeof(p), "%s/module/zswap/parameters/fallback_compressor",
			 paths->sys_root);
		read_small_file(p, out->fallback_compressor,
				sizeof(out->fallback_compressor));

		/* Probe backingless zswap parameter names when exposed by the kernel. */
		static const char *const backingless_params[] = {
			"backingless",
			"virtual_swap",
			"standalone",
			"no_backing",
		};
		for (size_t i = 0; i < sizeof(backingless_params) / sizeof(backingless_params[0]); i++) {
			bool flag = false;
			snprintf(p, sizeof(p), "%s/module/zswap/parameters/%s",
				 paths->sys_root, backingless_params[i]);
			if (read_bool_file(p, &flag) && flag) {
				out->backingless = true;
				break;
			}
		}
	}

	snprintf(p, sizeof(p), "%s/kernel/debug/zswap/pool_total_size", paths->sys_root);
	if (read_u64_file(p, &out->pool_total_size)) {
		out->debugfs_present = true;

		snprintf(p, sizeof(p), "%s/kernel/debug/zswap/stored_pages", paths->sys_root);
		read_u64_file(p, &out->stored_pages);

		snprintf(p, sizeof(p), "%s/kernel/debug/zswap/stored_incompressible_pages",
			 paths->sys_root);
		read_u64_file(p, &out->stored_incompressible_pages);

		snprintf(p, sizeof(p), "%s/kernel/debug/zswap/pool_limit_hit", paths->sys_root);
		read_u64_file(p, &out->pool_limit_hit);

		snprintf(p, sizeof(p), "%s/kernel/debug/zswap/written_back_pages", paths->sys_root);
		read_u64_file(p, &out->written_back_pages);

		snprintf(p, sizeof(p), "%s/kernel/debug/zswap/reject_reclaim_fail", paths->sys_root);
		read_u64_file(p, &out->reject_reclaim_fail);

		snprintf(p, sizeof(p), "%s/kernel/debug/zswap/reject_compress_fail", paths->sys_root);
		read_u64_file(p, &out->reject_compress_fail);

		snprintf(p, sizeof(p), "%s/kernel/debug/zswap/reject_compress_poor", paths->sys_root);
		read_u64_file(p, &out->reject_compress_poor);

		snprintf(p, sizeof(p), "%s/kernel/debug/zswap/reject_alloc_fail", paths->sys_root);
		read_u64_file(p, &out->reject_alloc_fail);

		snprintf(p, sizeof(p), "%s/kernel/debug/zswap/reject_kmemcache_fail", paths->sys_root);
		read_u64_file(p, &out->reject_kmemcache_fail);
	}

	return (out->sysfs_present || out->debugfs_present) ? 0 : -ENOENT;
}

static bool parse_managed_index_in_dir(const char *path, const char *dir, int *idx_out)
{
	if (!dir || dir[0] == '\0')
		return false;
	size_t dlen = strlen(dir);
	while (dlen > 1 && dir[dlen - 1] == '/')
		dlen--;
	if (strncmp(path, dir, dlen) == 0 && path[dlen] == '/') {
		const char *base = path + dlen + 1;
		if (strncmp(base, "swapfile", 8) == 0 &&
		    isdigit((unsigned char)base[8]) &&
		    !(base[8] == '0' && base[9] != '\0')) {
			char *end = NULL;
			long v = strtol(base + 8, &end, 10);
			if (end && *end == '\0' && v >= 0 && v < PAGER_MAX_SWAPFILES) {
				*idx_out = (int)v;
				return true;
			}
		}
	}
	return false;
}

static bool parse_managed_index(const char *path, const char *swap_dir, int *idx_out)
{
	if (swap_dir && swap_dir[0] != '\0') {
		if (parse_managed_index_in_dir(path, swap_dir, idx_out))
			return true;
		char resolved[PAGER_PATH_MAX];
		if (pager_resolve_swap_dir(swap_dir, resolved, sizeof(resolved)) &&
		    strcmp(resolved, swap_dir) != 0 &&
		    parse_managed_index_in_dir(path, resolved, idx_out))
			return true;
	}
	return false;
}

static bool find_swap_dir_mountpoint(const struct pager_paths *paths,
				     const char *swap_dir,
				     char *mp_out,
				     size_t mp_sz)
{
	if (!paths || !swap_dir || swap_dir[0] != '/')
		return false;

	char mi_path[PAGER_PATH_MAX + 32];
	snprintf(mi_path, sizeof(mi_path), "%s/self/mountinfo", paths->proc_root);
	FILE *fp = fopen(mi_path, "re");
	if (fp) {
		char resolved[PATH_MAX];
		bool have_resolved = (realpath(swap_dir, resolved) != NULL);
		size_t best_len = 0;
		bool found = false;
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
				match = true;
			} else {
				if (strncmp(swap_dir, mp, mlen) == 0 &&
				    (swap_dir[mlen] == '\0' || swap_dir[mlen] == '/'))
					match = true;
				else if (have_resolved &&
					 strncmp(resolved, mp, mlen) == 0 &&
					 (resolved[mlen] == '\0' || resolved[mlen] == '/'))
					match = true;
			}
			if (!match || mlen < best_len)
				continue;
			best_len = mlen;
			found = true;
			snprintf(mp_out, mp_sz, "%s", mp);
		}
		fclose(fp);
		if (found)
			return strcmp(mp_out, "/") != 0;
	}

	/* Fallback: walk up parents until st_dev changes. */
	char cur[PAGER_PATH_MAX];
	snprintf(cur, sizeof(cur), "%s", swap_dir);
	struct stat cur_st;
	while (stat(cur, &cur_st) != 0) {
		char *slash = strrchr(cur, '/');
		if (!slash || slash == cur)
			return false;
		*slash = '\0';
	}
	while (strcmp(cur, "/") != 0) {
		char parent[PAGER_PATH_MAX];
		snprintf(parent, sizeof(parent), "%s", cur);
		char *slash = strrchr(parent, '/');
		if (!slash)
			break;
		if (slash == parent)
			parent[1] = '\0';
		else
			*slash = '\0';
		struct stat par_st;
		if (stat(parent, &par_st) != 0)
			break;
		if (par_st.st_dev != cur_st.st_dev) {
			snprintf(mp_out, mp_sz, "%s", cur);
			return true;
		}
		snprintf(cur, sizeof(cur), "%s", parent);
		cur_st = par_st;
	}
	return false;
}

/*
 * When swap_dir sits on a separate mount (e.g. a dedicated /var mount) and
 * aurora-pagerd restarts inside a systemd mount namespace, the previous PID's
 * vfsmount is detached so /proc/swaps strips the mountpoint prefix (showing
 * /swap/aurora-pager/swapfile0 instead of /var/swap/aurora-pager/swapfile0).
 * Reattach the swap_dir mountpoint prefix when the reconstructed path matches
 * a managed swapfile name and exists on disk, either because the un-prefixed
 * path does not exist, points to the same inode, or is a non-swap decoy while
 * the reconstructed path holds a valid aurora-swap<N> SWAPSPACE2 header.
 */
static void resolve_detached_swapfile_path(const struct pager_paths *paths,
					   const char *swap_dir,
					   const char *type,
					   char *fname,
					   size_t fname_sz)
{
	int cand_idx = -1;
	if (!type || strcmp(type, "file") != 0 || !fname || fname[0] != '/')
		return;
	if (parse_managed_index(fname, swap_dir, &cand_idx))
		return;

	char mp[PAGER_PATH_MAX];
	if (!find_swap_dir_mountpoint(paths, swap_dir, mp, sizeof(mp)))
		return;
	size_t mlen = strlen(mp);
	while (mlen > 1 && mp[mlen - 1] == '/')
		mp[--mlen] = '\0';

	char candidate[PAGER_PATH_MAX * 2 + 2];
	int n = snprintf(candidate, sizeof(candidate), "%s%s", mp, fname);
	if (n < 0 || (size_t)n >= sizeof(candidate) || (size_t)n >= fname_sz)
		return;

	if (!parse_managed_index(candidate, swap_dir, &cand_idx))
		return;

	struct stat cand_st;
	if (lstat(candidate, &cand_st) != 0 || !S_ISREG(cand_st.st_mode))
		return;

	struct stat raw_st;
	if (lstat(fname, &raw_st) == 0) {
		bool same_inode = (raw_st.st_dev == cand_st.st_dev &&
				   raw_st.st_ino == cand_st.st_ino);
		if (!same_inode &&
		    !(pager_file_has_swap_header_path(candidate, cand_idx) &&
		      !pager_file_has_swap_header_path(fname, cand_idx)))
			return;
	}

	memcpy(fname, candidate, (size_t)n + 1);
}

/*
 * When aurora-pagerd activates a fallback /dev/zram<N> inside its systemd
 * mount namespace (PrivateTmp/ProtectHome/etc.) and later restarts, the old
 * PID's /dev vfsmount is detached so /proc/swaps lists the active partition
 * as /zram<N> without the /dev prefix.  Normalize detached /zram<N> partition
 * entries back to /dev/zram<N> so zram detection and zswap mutual exclusion
 * remain intact across service restarts.
 */
static void resolve_detached_zram_path(const char *type,
				       char *fname,
				       size_t fname_sz)
{
	if (!type || strcmp(type, "partition") != 0 || !fname)
		return;
	if (strncmp(fname, "/zram", 5) != 0 || !isdigit((unsigned char)fname[5]))
		return;
	for (const char *p = fname + 5; *p != '\0'; p++) {
		if (!isdigit((unsigned char)*p))
			return;
	}
	char normalized[PAGER_PATH_MAX];
	int n = snprintf(normalized, sizeof(normalized), "/dev%s", fname);
	if (n < 0 || (size_t)n >= sizeof(normalized) || (size_t)n >= fname_sz)
		return;
	memcpy(fname, normalized, (size_t)n + 1);
}

int pager_read_swaps(const struct pager_paths *paths,
		     const char *swap_dir,
		     struct pager_swaps_snapshot *out)
{
	char path[PAGER_PATH_MAX + 32];
	snprintf(path, sizeof(path), "%s/swaps", paths->proc_root);

	memset(out, 0, sizeof(*out));
	FILE *fp = fopen(path, "re");
	if (!fp) {
		out->read_failed = true;
		return -errno;
	}

	char line[1024];
	/* Skip header line */
	if (!fgets(line, sizeof(line), fp)) {
		fclose(fp);
		return 0;
	}

	while (fgets(line, sizeof(line), fp) &&
	       out->count < sizeof(out->entries) / sizeof(out->entries[0])) {
		char fname[PAGER_PATH_MAX];
		char type[32];
		unsigned long long size_kib = 0, used_kib = 0;
		int prio = 0;
		if (sscanf(line, "%511s %31s %llu %llu %d",
			   fname, type, &size_kib, &used_kib, &prio) != 5)
			continue;
		pager_unescape_proc_path(fname);
		resolve_detached_zram_path(type, fname, sizeof(fname));
		resolve_detached_swapfile_path(paths, swap_dir, type,
					       fname, sizeof(fname));

		struct pager_swap_entry *e = &out->entries[out->count++];
		snprintf(e->path, sizeof(e->path), "%s", fname);
		snprintf(e->type, sizeof(e->type), "%s", type);
		e->size_bytes = (uint64_t)size_kib * PAGER_KIB;
		e->used_bytes = (uint64_t)used_kib * PAGER_KIB;
		e->priority = prio;
		e->managed_index = -1;
		if (strcmp(type, "file") == 0 && fname[0] == '/') {
			struct stat est;
			if (lstat(fname, &est) == 0 && S_ISREG(est.st_mode)) {
				e->dev = (uint64_t)est.st_dev;
				e->ino = (uint64_t)est.st_ino;
			}
		}

		bool is_zram_dev = false;
		if (strncmp(fname, "/dev/zram", 9) == 0 &&
		    isdigit((unsigned char)fname[9])) {
			is_zram_dev = true;
			for (const char *zp = fname + 9; *zp != '\0'; zp++) {
				if (!isdigit((unsigned char)*zp)) {
					is_zram_dev = false;
					break;
				}
			}
		}
		if (is_zram_dev) {
			e->is_zram = true;
			out->has_zram = true;
			out->zram_total_bytes += e->size_bytes;
			out->zram_used_bytes += e->used_bytes;

			/*
			 * Inspect /sys/block/<zramN>/backing_dev to detect
			 * disk-writeback zram devices. Only RAM-only zram
			 * devices (backing_dev absent with ENOENT, empty, or
			 * "none") qualify as safe fallback swap on unencrypted
			 * hosts; non-ENOENT read errors fail closed.
			 */
			const char *zname = fname + 5; /* "zram<N>" */
			char bd_path[PAGER_PATH_MAX + 96];
			char bd_val[128];
			snprintf(bd_path, sizeof(bd_path), "%s/block/%.32s/backing_dev",
				 paths->sys_root, zname);
			int bd_rc = read_small_file(bd_path, bd_val, sizeof(bd_val));
			if (bd_rc == -ENOENT ||
			    (bd_rc == 0 &&
			     (bd_val[0] == '\0' || strcmp(bd_val, "none") == 0))) {
				out->has_ram_only_zram = true;
				out->ram_only_zram_total_bytes += e->size_bytes;
			} else {
				e->zram_has_backing_dev = true;
				out->has_zram_writeback = true;
			}
		}
		if (parse_managed_index(fname, swap_dir, &e->managed_index)) {
			e->is_managed = true;
		} else {
			if (e->size_bytes > e->used_bytes)
				out->external_swap_free_bytes +=
					(e->size_bytes - e->used_bytes);
		}
	}

	fclose(fp);
	return 0;
}

int pager_read_disk(const char *path, struct pager_disk_metrics *out)
{
	memset(out, 0, sizeof(*out));

	char probe[PAGER_PATH_MAX];
	snprintf(probe, sizeof(probe), "%s", path);

	struct statvfs vfs;
	struct statfs sfs;
	while (statvfs(probe, &vfs) != 0) {
		if (errno != ENOENT)
			return -errno;
		char *slash = strrchr(probe, '/');
		if (!slash || slash == probe) {
			snprintf(probe, sizeof(probe), "/");
			if (statvfs(probe, &vfs) != 0)
				return -errno;
			break;
		}
		*slash = '\0';
	}

	if (statfs(probe, &sfs) == 0)
		out->fs_kind = pager_classify_fs_magic((unsigned long)sfs.f_type);

	uint64_t bsize = vfs.f_frsize ? (uint64_t)vfs.f_frsize : (uint64_t)vfs.f_bsize;
	out->total_bytes = (uint64_t)vfs.f_blocks * bsize;
	out->free_bytes = (uint64_t)vfs.f_bfree * bsize;
	out->avail_bytes = (uint64_t)vfs.f_bavail * bsize;
	out->read_only = ((vfs.f_flag & ST_RDONLY) != 0);
	out->available = true;
	return 0;
}

int pager_collect_metrics(const struct pager_paths *paths,
			  const struct pager_config *cfg,
			  int64_t now_sec,
			  bool psi_some_trig,
			  bool psi_full_trig,
			  struct pager_metrics *out)
{
	memset(out, 0, sizeof(*out));
	out->monotonic_sec = now_sec;
	long ps = sysconf(_SC_PAGESIZE);
	out->page_size = (ps > 0) ? (uint64_t)ps : 4096ULL;
	out->psi_some_triggered = psi_some_trig;
	out->psi_full_triggered = psi_full_trig;

	int rc = pager_read_meminfo(paths, &out->mem);
	if (rc < 0)
		return rc;

	(void)pager_read_kernel_release(paths, out->kernel_release,
					sizeof(out->kernel_release));
	out->kernel_zswap_safe = pager_kernel_supports_zswap(out->kernel_release);

	(void)pager_read_psi(paths, &out->psi);
	(void)pager_read_zswap(paths, &out->zswap);
	(void)pager_read_swaps(paths, cfg->swap_dir, &out->swaps);
	(void)pager_read_disk(cfg->swap_dir, &out->disk);

	/*
	 * Fallback: if debugfs is restricted (e.g. unprivileged mode) but
	 * /proc/meminfo reports Zswap:, populate pool_total_size from it.
	 */
	if (!out->zswap.debugfs_present && out->mem.zswap_bytes > 0)
		out->zswap.pool_total_size = out->mem.zswap_bytes;
	if (!out->zswap.debugfs_present && out->mem.zswapped_bytes > 0 &&
	    out->page_size > 0)
		out->zswap.stored_pages = out->mem.zswapped_bytes / out->page_size;
	if (!out->zswap.backingless && out->zswap.stored_pages > 0 &&
	    out->mem.swap_total_bytes == 0)
		out->zswap.backingless = true;

	return 0;
}

int pager_read_self_mem(const struct pager_paths *paths,
			uint64_t *rss_bytes,
			uint64_t *locked_bytes)
{
	char path[PAGER_PATH_MAX + 32];
	snprintf(path, sizeof(path), "%s/self/status", paths->proc_root);

	*rss_bytes = 0;
	*locked_bytes = 0;

	FILE *fp = fopen(path, "re");
	if (!fp)
		return -errno;

	char line[256];
	while (fgets(line, sizeof(line), fp)) {
		unsigned long long kib = 0;
		if (sscanf(line, "VmRSS: %llu kB", &kib) == 1)
			*rss_bytes = (uint64_t)kib * PAGER_KIB;
		else if (sscanf(line, "VmLck: %llu kB", &kib) == 1)
			*locked_bytes = (uint64_t)kib * PAGER_KIB;
	}
	fclose(fp);
	return 0;
}

int pager_read_kernel_release(const struct pager_paths *paths,
			      char *out, size_t out_sz)
{
	if (!out || out_sz == 0)
		return -EINVAL;
	out[0] = '\0';
	if (!paths)
		return -EINVAL;

	char path[PAGER_PATH_MAX + 64];
	snprintf(path, sizeof(path), "%s/sys/kernel/osrelease", paths->proc_root);
	int rc = read_small_file(path, out, out_sz);
	if (rc == 0 && out[0] != '\0')
		return 0;

	if (strcmp(paths->proc_root, "/proc") == 0) {
		struct utsname u;
		if (uname(&u) == 0 && u.release[0] != '\0') {
			snprintf(out, out_sz, "%s", u.release);
			return 0;
		}
		return -errno;
	}

	out[0] = '\0';
	return (rc < 0) ? rc : -ENODATA;
}

bool pager_kernel_supports_zswap(const char *release)
{
	if (!release || !isdigit((unsigned char)release[0]))
		return false;

	const char *p = release;
	char *end = NULL;
	errno = 0;
	unsigned long major = strtoul(p, &end, 10);
	if (errno != 0 || end == p || *end != '.')
		return false;

	p = end + 1;
	if (!isdigit((unsigned char)*p))
		return false;
	errno = 0;
	unsigned long minor = strtoul(p, &end, 10);
	if (errno != 0 || end == p)
		return false;

	unsigned long patch = 0;
	p = end;
	if (*p == '.') {
		p++;
		if (!isdigit((unsigned char)*p))
			return false;
		errno = 0;
		patch = strtoul(p, &end, 10);
		if (errno != 0 || end == p)
			return false;
		p = end;
	}

	if (major > PAGER_ZSWAP_MIN_KERNEL_MAJOR)
		return true;
	if (major < PAGER_ZSWAP_MIN_KERNEL_MAJOR)
		return false;
	if (minor > PAGER_ZSWAP_MIN_KERNEL_MINOR)
		return true;
	if (minor < PAGER_ZSWAP_MIN_KERNEL_MINOR)
		return false;

	/*
	 * Kernel 7.4.x: require an Aurora build carrying bf48a9b4fc64
	 * (7.4.0-aurora30+ or a later 7.4.<patch>-aurora<N> series).
	 */
	if (strncmp(p, "-aurora", 7) != 0)
		return false;
	p += 7;
	if (!isdigit((unsigned char)*p))
		return false;
	errno = 0;
	unsigned long rel = strtoul(p, &end, 10);
	if (errno != 0 || end == p)
		return false;
	if (*end != '\0' && *end != '.' && *end != '-' && *end != '+')
		return false;

	if (patch == 0)
		return rel >= PAGER_ZSWAP_MIN_AURORA_7_4_REL;
	return rel >= 1;
}

bool pager_crypto_has_alg(const struct pager_paths *paths, const char *alg)
{
	char path[PAGER_PATH_MAX + 32];
	snprintf(path, sizeof(path), "%s/crypto", paths->proc_root);

	FILE *fp = fopen(path, "re");
	if (!fp)
		return false;

	char line[256];
	bool name_match = false;
	bool found = false;

	while (fgets(line, sizeof(line), fp)) {
		if (line[0] == '\n' || line[0] == '\r') {
			name_match = false;
			continue;
		}
		char *colon = strchr(line, ':');
		if (!colon)
			continue;
		*colon = '\0';
		char *k = line;
		while (*k && isspace((unsigned char)*k))
			k++;
		char *kend = colon - 1;
		while (kend >= k && isspace((unsigned char)*kend))
			*kend-- = '\0';

		char *v = colon + 1;
		while (*v && isspace((unsigned char)*v))
			v++;
		size_t vlen = strlen(v);
		while (vlen > 0 && isspace((unsigned char)v[vlen - 1]))
			v[--vlen] = '\0';

		if (strcmp(k, "name") == 0) {
			name_match = (strcmp(v, alg) == 0);
		} else if (name_match && strcmp(k, "type") == 0) {
			if (strcmp(v, "compression") == 0 ||
			    strcmp(v, "scomp") == 0 ||
			    strcmp(v, "acomp") == 0) {
				found = true;
				break;
			}
		}
	}

	fclose(fp);
	return found;
}
