/* SPDX-License-Identifier: MIT */
/*
 * Linux memory, PSI, zswap, /proc/swaps, and disk-space telemetry readers.
 */
#define _GNU_SOURCE
#include "pager.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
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

static bool parse_managed_index(const char *path, const char *swap_dir, int *idx_out)
{
	if (swap_dir && swap_dir[0] != '\0') {
		size_t dlen = strlen(swap_dir);
		while (dlen > 1 && swap_dir[dlen - 1] == '/')
			dlen--;
		if (strncmp(path, swap_dir, dlen) == 0 && path[dlen] == '/') {
			const char *base = path + dlen + 1;
			if (strncmp(base, "swapfile", 8) == 0 &&
			    isdigit((unsigned char)base[8])) {
				char *end = NULL;
				long v = strtol(base + 8, &end, 10);
				if (end && *end == '\0' && v >= 0 && v < PAGER_MAX_SWAPFILES) {
					*idx_out = (int)v;
					return true;
				}
			}
		}
	}

	/* Ephemeral dm-crypt managed swap device: /dev/mapper/aurora-swap<N> */
	const char *dm_prefix = "/dev/mapper/aurora-swap";
	size_t plen = strlen(dm_prefix);
	if (strncmp(path, dm_prefix, plen) == 0 && isdigit((unsigned char)path[plen])) {
		char *end = NULL;
		long v = strtol(path + plen, &end, 10);
		if (end && *end == '\0' && v >= 0 && v < PAGER_MAX_SWAPFILES) {
			*idx_out = (int)v;
			return true;
		}
	}
	return false;
}

/*
 * /dev/mapper/<name> is a symlink to /dev/dm-<K>, and /proc/swaps shows the
 * target.  When aurora-pagerd runs inside a systemd mount namespace
 * (PrivateTmp/ProtectHome/etc.), stopping the old PID detaches its /dev
 * vfsmount so the kernel formats the active swap path as /dm-<K> instead of
 * /dev/dm-<K>.  Put the mapper name back for the pager's own mappings.  The
 * daemon deactivates and unlinks what matches, so only its exact names do.
 */
static void resolve_managed_dm_path(const struct pager_paths *paths,
				    char *path, size_t path_sz)
{
	char p[2 * PAGER_PATH_MAX + 32], name[PAGER_NAME_MAX], own[PAGER_NAME_MAX];
	const char *dev = NULL;

	if (strncmp(path, "/dev/dm-", 8) == 0)
		dev = path + strlen("/dev/");
	else if (strncmp(path, "/dm-", 4) == 0)
		dev = path + 1;
	if (!dev || !isdigit((unsigned char)dev[3]) || strchr(dev, '/'))
		return;
	snprintf(p, sizeof(p), "%s/class/block/%s/dm/name", paths->sys_root, dev);
	/* Not read_small_file(): it trims spaces, which a mapping name may have. */
	FILE *fp = fopen(p, "re");
	if (!fp)
		return;
	size_t len = fread(name, 1, sizeof(name) - 1, fp);
	fclose(fp);
	name[len] = '\0';

	for (int i = 0; i < PAGER_MAX_SWAPFILES; i++) {
		snprintf(own, sizeof(own), "aurora-swap%d\n", i);
		if (strcmp(name, own) == 0) {
			snprintf(path, path_sz, "/dev/mapper/aurora-swap%d", i);
			return;
		}
	}
}

int pager_read_swaps(const struct pager_paths *paths,
		     const char *swap_dir,
		     struct pager_swaps_snapshot *out)
{
	char path[PAGER_PATH_MAX + 32];
	snprintf(path, sizeof(path), "%s/swaps", paths->proc_root);

	memset(out, 0, sizeof(*out));
	FILE *fp = fopen(path, "re");
	if (!fp)
		return -errno;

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
		resolve_managed_dm_path(paths, fname, sizeof(fname));

		struct pager_swap_entry *e = &out->entries[out->count++];
		snprintf(e->path, sizeof(e->path), "%s", fname);
		snprintf(e->type, sizeof(e->type), "%s", type);
		e->size_bytes = (uint64_t)size_kib * PAGER_KIB;
		e->used_bytes = (uint64_t)used_kib * PAGER_KIB;
		e->priority = prio;
		e->managed_index = -1;

		if (strncmp(fname, "/dev/zram", 9) == 0) {
			e->is_zram = true;
			out->has_zram = true;
			out->zram_total_bytes += e->size_bytes;
			out->zram_used_bytes += e->used_bytes;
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
