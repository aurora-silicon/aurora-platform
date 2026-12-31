/* SPDX-License-Identifier: MIT */
/*
 * Capability-driven zswap (WKdm / zstd / shrinker / backingless) and
 * 16K Apple Silicon VM / MGLRU sysctl tuning.
 *
 * No chip, board, or model gating: every knob is selected strictly from
 * live kernel capabilities (/proc/crypto, /sys/module/zswap, /sys/kernel/mm,
 * /sys/kernel/apple_gl2_ptmon/mode, /proc/swaps, and MemTotal).
 */
#define _GNU_SOURCE
#include "pager.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_sysfs_str(const char *path, const char *val)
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

static bool path_exists(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0;
}

bool pager_read_ptmon_full(int fd, ssize_t (*read_fn)(int, void *, size_t))
{
	char mode[32];

	/* Require EOF before accepting "full". A short read may hide a suffix. */
	size_t len = 0;
	while (len < sizeof(mode)) {
		ssize_t r = read_fn(fd, mode + len, sizeof(mode) - len);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return false;
		if (r == 0)
			break;
		len += (size_t)r;
	}
	if (len == sizeof(mode))
		return false;
	while (len > 0 && (mode[len - 1] == '\n' || mode[len - 1] == '\r' ||
			   mode[len - 1] == ' ' || mode[len - 1] == '\t'))
		len--;
	return len == 4 && !memcmp(mode, "full", 4);
}

/*
 * With full GL2 page-table mediation, MGLRU's bulk aging walks can issue
 * a monitor call for each PTE update. Keep the core LRU enabled without
 * requesting these walks. Other modes retain the kernel's usual selection.
 */
static const char *mglru_enable_value(const struct pager_paths *paths)
{
	char path[PAGER_PATH_MAX + 96];

	int n = snprintf(path, sizeof(path), "%s/kernel/apple_gl2_ptmon/mode", paths->sys_root);
	if (n < 0 || (size_t)n >= sizeof(path))
		return "y";
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		return "y";

	bool full = pager_read_ptmon_full(fd, read);
	close(fd);
	return full ? "1" : "y";
}

static unsigned int choose_max_pool_pct(const struct pager_config *cfg,
					uint64_t mem_total_bytes,
					bool high_density_zswap)
{
	if (cfg->zswap_max_pool_pct > 0)
		return cfg->zswap_max_pool_pct;
	/*
	 * On <= 10 GiB systems (e.g. 8 GB laptops), allow 55% of RAM when
	 * backingless zswap or adaptive wkdm+zstd fallback is available, or
	 * 50% otherwise, matching macOS's aggressive compressed-memory pool
	 * budget before spilling to NVMe. Larger systems use 40% / 35%.
	 */
	if (mem_total_bytes > 0 && mem_total_bytes <= 10ULL * PAGER_GIB)
		return high_density_zswap ? 55 : 50;
	return high_density_zswap ? 40 : 35;
}

int pager_apply_tuning(const struct pager_paths *paths,
		       const struct pager_config *cfg,
		       const struct pager_metrics *metrics,
		       struct pager_tuning_report *report)
{
	char p[PAGER_PATH_MAX + 96];
	char numbuf[32];

	memset(report, 0, sizeof(*report));

	report->wkdm_available = pager_crypto_has_alg(paths, "wkdm");
	report->zstd_available = pager_crypto_has_alg(paths, "zstd");

	/* Probe backingless zswap parameter existence when exposed by the kernel. */
	static const char *const backingless_params[] = {
		"backingless",
		"virtual_swap",
		"standalone",
		"no_backing",
	};
	const char *backingless_param = NULL;
	for (size_t i = 0; i < sizeof(backingless_params) / sizeof(backingless_params[0]); i++) {
		snprintf(p, sizeof(p), "%s/module/zswap/parameters/%s",
			 paths->sys_root, backingless_params[i]);
		if (path_exists(p)) {
			backingless_param = backingless_params[i];
			break;
		}
	}

	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths->sys_root);
	bool zswap_present = path_exists(p);

	bool want_zswap = false;
	if (zswap_present) {
		if (cfg->zswap_mode == ZSWAP_MODE_ENABLE) {
			want_zswap = true;
		} else if (cfg->zswap_mode == ZSWAP_MODE_AUTO) {
			if (metrics->swaps.has_zram) {
				/*
				 * Never enable zswap while /dev/zram* is active
				 * (even when backingless zswap is supported):
				 * Linux routes swap-out to zram0 by priority and
				 * zswap writeback/eviction into zram0 causes
				 * double-compression and swap-device write errors.
				 */
				report->zswap_skipped_for_zram = true;
				want_zswap = false;
			} else {
				want_zswap = true;
			}
		}
	}

	if (want_zswap) {
		const char *primary = NULL;
		if (report->wkdm_available)
			primary = "wkdm";
		else if (report->zstd_available)
			primary = "zstd";

		if (primary) {
			snprintf(p, sizeof(p), "%s/module/zswap/parameters/compressor",
				 paths->sys_root);
			if (write_sysfs_str(p, primary) == 0)
				snprintf(report->active_compressor,
					 sizeof(report->active_compressor), "%s", primary);
		}

		/* Adaptive fallback compressor (wkdm -> zstd) when exposed by zswap. */
		snprintf(p, sizeof(p), "%s/module/zswap/parameters/fallback_compressor",
			 paths->sys_root);
		if (path_exists(p) && report->zstd_available) {
			if (write_sysfs_str(p, "zstd") == 0) {
				report->zswap_fallback_set = true;
				snprintf(report->active_fallback,
					 sizeof(report->active_fallback), "zstd");
			}
		}

		snprintf(p, sizeof(p), "%s/module/zswap/parameters/shrinker_enabled",
			 paths->sys_root);
		if (path_exists(p))
			(void)write_sysfs_str(p, "Y");

		bool high_density = (backingless_param != NULL) ||
				    (report->wkdm_available && report->zswap_fallback_set);
		unsigned int max_pool = choose_max_pool_pct(cfg, metrics->mem.mem_total_bytes,
							    high_density);
		snprintf(p, sizeof(p), "%s/module/zswap/parameters/max_pool_percent",
			 paths->sys_root);
		snprintf(numbuf, sizeof(numbuf), "%u", max_pool);
		if (write_sysfs_str(p, numbuf) == 0)
			report->active_max_pool_pct = max_pool;

		snprintf(p, sizeof(p), "%s/module/zswap/parameters/accept_threshold_percent",
			 paths->sys_root);
		if (path_exists(p))
			(void)write_sysfs_str(p, "90");

		if (backingless_param) {
			snprintf(p, sizeof(p), "%s/module/zswap/parameters/%s",
				 paths->sys_root, backingless_param);
			if (write_sysfs_str(p, "Y") == 0)
				report->zswap_backingless = true;
		}

		snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled",
			 paths->sys_root);
		if (write_sysfs_str(p, "Y") == 0)
			report->zswap_configured = true;
	}

	if (cfg->apply_vm_tuning) {
		bool tuned_any = false;

		/*
		 * Disable multi-page swap readahead: on 16 KiB pages with
		 * compressed swap or NVMe, page-cluster=3 reads 128 KiB per
		 * minor swap fault.
		 */
		snprintf(p, sizeof(p), "%s/sys/vm/page-cluster", paths->proc_root);
		if (write_sysfs_str(p, "0") == 0)
			tuned_any = true;

		/*
		 * Prevent premature compaction/watermark boost spikes that
		 * cause interactive frame drops on memory-constrained systems.
		 */
		snprintf(p, sizeof(p), "%s/sys/vm/watermark_boost_factor", paths->proc_root);
		if (write_sysfs_str(p, "0") == 0)
			tuned_any = true;

		/*
		 * Give kswapd proactive reclaim runway (~146 MiB on 8 GB with
		 * watermark_scale_factor=200 instead of stock ~7.5 MiB cliff).
		 */
		if (cfg->vm_watermark_scale > 0) {
			snprintf(p, sizeof(p), "%s/sys/vm/watermark_scale_factor",
				 paths->proc_root);
			snprintf(numbuf, sizeof(numbuf), "%u", cfg->vm_watermark_scale);
			if (write_sysfs_str(p, numbuf) == 0) {
				report->active_watermark_scale = cfg->vm_watermark_scale;
				tuned_any = true;
			}
		}

		/*
		 * Compensate for MGLRU's file-first bias when fast compressed
		 * swap (wkdm / zswap / zram) is active: swappiness=180 favors
		 * fast in-RAM anon compression over evicting hot file pages.
		 */
		int swappiness = cfg->vm_swappiness;
		if (swappiness < 0) {
			bool fast_comp = report->zswap_configured || metrics->swaps.has_zram;
			swappiness = fast_comp ? 180 : 100;
		}
		snprintf(p, sizeof(p), "%s/sys/vm/swappiness", paths->proc_root);
		snprintf(numbuf, sizeof(numbuf), "%d", swappiness);
		if (write_sysfs_str(p, numbuf) == 0) {
			report->active_swappiness = swappiness;
			tuned_any = true;
		}

		/*
		 * Enable MGLRU and explicitly write min_ttl_ms (default 0).
		 * A non-zero min_ttl_ms can cause MGLRU kswapd to invoke
		 * out_of_memory() directly during rapid allocation bursts even
		 * while free disk swap and reclaimable inactive anon remain.
		 */
		snprintf(p, sizeof(p), "%s/kernel/mm/lru_gen/enabled", paths->sys_root);
		if (path_exists(p) && write_sysfs_str(p, mglru_enable_value(paths)) == 0) {
			report->mglru_enabled = true;
			tuned_any = true;

			snprintf(p, sizeof(p), "%s/kernel/mm/lru_gen/min_ttl_ms",
				 paths->sys_root);
			if (path_exists(p)) {
				snprintf(numbuf, sizeof(numbuf), "%u",
					 cfg->lru_gen_min_ttl_ms);
				if (write_sysfs_str(p, numbuf) == 0)
					report->active_min_ttl_ms = cfg->lru_gen_min_ttl_ms;
			}
		}

		report->vm_tuned = tuned_any;
	}

	return 0;
}
