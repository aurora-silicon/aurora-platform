/* SPDX-License-Identifier: MIT */
/*
 * Configuration parsing and RAM/disk-relative sizing calculations.
 */
#define _GNU_SOURCE
#include "pager.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *pager_pressure_str(enum pager_pressure p)
{
	switch (p) {
	case PRESSURE_NORMAL:
		return "normal";
	case PRESSURE_WARN:
		return "warn";
	case PRESSURE_CRITICAL:
		return "critical";
	default:
		return "unknown";
	}
}

const char *pager_fs_kind_str(enum pager_fs_kind k)
{
	switch (k) {
	case FS_KIND_BTRFS:
		return "btrfs";
	case FS_KIND_EXT4:
		return "ext4";
	case FS_KIND_XFS:
		return "xfs";
	case FS_KIND_TMPFS:
		return "tmpfs";
	case FS_KIND_RAMFS:
		return "ramfs";
	case FS_KIND_OVERLAY:
		return "overlay";
	case FS_KIND_OTHER:
		return "other";
	default:
		return "unknown";
	}
}

bool pager_fs_is_ram_backed(enum pager_fs_kind k)
{
	return k == FS_KIND_TMPFS || k == FS_KIND_RAMFS;
}

bool pager_fs_is_unsupported(enum pager_fs_kind k)
{
	return pager_fs_is_ram_backed(k) || k == FS_KIND_OVERLAY;
}

const char *pager_enc_kind_str(enum pager_enc_kind k)
{
	switch (k) {
	case ENC_NONE:
		return "none";
	case ENC_LUKS2:
		return "luks2";
	case ENC_DM_CRYPT:
		return "dm-crypt";
	case ENC_DM_INLINECRYPT:
		return "dm-inlinecrypt";
	default:
		return "unknown";
	}
}

void pager_paths_init(struct pager_paths *paths, const char *root_override)
{
	memset(paths, 0, sizeof(*paths));
	if (root_override && root_override[0] != '\0' &&
	    strcmp(root_override, "/") != 0) {
		size_t len = strlen(root_override);
		while (len > 1 && root_override[len - 1] == '/')
			len--;
		snprintf(paths->proc_root, sizeof(paths->proc_root),
			 "%.*s/proc", (int)len, root_override);
		snprintf(paths->sys_root, sizeof(paths->sys_root),
			 "%.*s/sys", (int)len, root_override);
		snprintf(paths->dev_root, sizeof(paths->dev_root),
			 "%.*s/dev", (int)len, root_override);
		snprintf(paths->run_dir, sizeof(paths->run_dir),
			 "%.*s%s", (int)len, root_override,
			 PAGER_DEFAULT_RUN_DIR);
		snprintf(paths->swap_dir, sizeof(paths->swap_dir),
			 "%.*s%s", (int)len, root_override,
			 PAGER_DEFAULT_SWAP_DIR);
		snprintf(paths->conf_path, sizeof(paths->conf_path),
			 "%.*s%s", (int)len, root_override,
			 PAGER_DEFAULT_CONF_PATH);
	} else {
		snprintf(paths->proc_root, sizeof(paths->proc_root), "/proc");
		snprintf(paths->sys_root, sizeof(paths->sys_root), "/sys");
		snprintf(paths->dev_root, sizeof(paths->dev_root), "/dev");
		snprintf(paths->run_dir, sizeof(paths->run_dir), "%s",
			 PAGER_DEFAULT_RUN_DIR);
		snprintf(paths->swap_dir, sizeof(paths->swap_dir), "%s",
			 PAGER_DEFAULT_SWAP_DIR);
		snprintf(paths->conf_path, sizeof(paths->conf_path), "%s",
			 PAGER_DEFAULT_CONF_PATH);
	}
}

void pager_config_defaults(struct pager_config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	snprintf(cfg->swap_dir, sizeof(cfg->swap_dir), "%s",
		 PAGER_DEFAULT_SWAP_DIR);
	snprintf(cfg->run_dir, sizeof(cfg->run_dir), "%s",
		 PAGER_DEFAULT_RUN_DIR);

	cfg->initial_chunk_mib = 1024;
	cfg->max_chunk_mib = 4096;
	cfg->min_chunk_mib = 256;
	cfg->step_double = true;
	cfg->max_files = PAGER_MAX_SWAPFILES;
	cfg->max_swap_ram_ratio = 2.0;
	cfg->max_swap_cap_mib = 32768;
	cfg->base_priority = 50;
	cfg->discard = true;

	cfg->min_free_mib = 2048;
	cfg->min_free_percent = 10;

	cfg->warn_psi_some_pct = 10.0;
	cfg->crit_psi_some_pct = 35.0;
	cfg->crit_psi_full_pct = 5.0;
	cfg->warn_avail_pct = 15;
	cfg->crit_avail_pct = 6;
	cfg->zswap_warn_pct = 75;
	cfg->zswap_crit_pct = 90;
	cfg->zswap_reject_burst = 256;
	cfg->swap_warn_pct = 70;
	cfg->swap_grow_pct = 75;

	cfg->psi_some_stall_us = 150000;
	cfg->psi_some_window_us = 1000000;
	cfg->psi_full_stall_us = 100000;
	cfg->psi_full_window_us = 1000000;

	cfg->shrink_hysteresis_sec = 180;
	cfg->shrink_cooldown_sec = 30;
	cfg->grow_cooldown_sec = 1;
	cfg->shrink_swap_pct = 40;
	cfg->swapoff_headroom_pct = 15;
	cfg->swapoff_min_headroom_mib = 512;

	cfg->encrypt_unencrypted = ENCRYPT_MODE_REQUIRE;
	cfg->zswap_mode = ZSWAP_MODE_AUTO;
	cfg->apply_vm_tuning = true;
	cfg->zswap_max_pool_pct = 0; /* auto */
	cfg->vm_swappiness = -1;     /* auto */
	cfg->vm_watermark_scale = 200;
	cfg->lru_gen_min_ttl_ms = 0;
	cfg->mlock_daemon = true;
}

static char *trim_ws(char *s)
{
	while (*s && isspace((unsigned char)*s))
		s++;
	size_t len = strlen(s);
	while (len > 0 && isspace((unsigned char)s[len - 1]))
		s[--len] = '\0';
	return s;
}

static bool parse_bool(const char *val, bool *out)
{
	if (strcasecmp(val, "1") == 0 || strcasecmp(val, "true") == 0 ||
	    strcasecmp(val, "yes") == 0 || strcasecmp(val, "on") == 0) {
		*out = true;
		return true;
	}
	if (strcasecmp(val, "0") == 0 || strcasecmp(val, "false") == 0 ||
	    strcasecmp(val, "no") == 0 || strcasecmp(val, "off") == 0) {
		*out = false;
		return true;
	}
	return false;
}

static bool parse_u64(const char *val, uint64_t *out)
{
	char *end = NULL;
	if (!val || *val == '\0' || *val == '-')
		return false;
	errno = 0;
	unsigned long long v = strtoull(val, &end, 10);
	if (errno != 0 || end == val || *end != '\0')
		return false;
	*out = (uint64_t)v;
	return true;
}

static bool parse_double(const char *val, double *out)
{
	char *end = NULL;
	if (!val || *val == '\0')
		return false;
	errno = 0;
	double v = strtod(val, &end);
	if (errno != 0 || end == val || *end != '\0')
		return false;
	*out = v;
	return true;
}

int pager_config_load(struct pager_config *cfg, const char *path)
{
	FILE *fp = fopen(path, "re");
	if (!fp) {
		if (errno == ENOENT)
			return 0;
		return -errno;
	}

	char line[1024];
	int lineno = 0;
	while (fgets(line, sizeof(line), fp)) {
		lineno++;
		/* Strip inline comments starting with # */
		char *hash = strchr(line, '#');
		if (hash)
			*hash = '\0';
		char *s = trim_ws(line);
		if (*s == '\0' || *s == '[')
			continue;

		char *eq = strchr(s, '=');
		if (!eq)
			continue;
		*eq = '\0';
		char *key = trim_ws(s);
		char *val = trim_ws(eq + 1);
		if (*key == '\0')
			continue;

		uint64_t u = 0;
		double d = 0.0;
		bool b = false;

		if (strcmp(key, "swap_dir") == 0 && val[0] == '/') {
			snprintf(cfg->swap_dir, sizeof(cfg->swap_dir), "%s", val);
		} else if (strcmp(key, "run_dir") == 0 && val[0] == '/') {
			snprintf(cfg->run_dir, sizeof(cfg->run_dir), "%s", val);
		} else if (strcmp(key, "initial_chunk_mib") == 0 && parse_u64(val, &u) && u >= 16) {
			cfg->initial_chunk_mib = u;
		} else if (strcmp(key, "max_chunk_mib") == 0 && parse_u64(val, &u) && u >= 16) {
			cfg->max_chunk_mib = u;
		} else if (strcmp(key, "min_chunk_mib") == 0 && parse_u64(val, &u) && u >= 16) {
			cfg->min_chunk_mib = u;
		} else if (strcmp(key, "step_double") == 0 && parse_bool(val, &b)) {
			cfg->step_double = b;
		} else if (strcmp(key, "max_files") == 0 && parse_u64(val, &u) &&
			   u >= 1 && u <= PAGER_MAX_SWAPFILES) {
			cfg->max_files = (unsigned int)u;
		} else if (strcmp(key, "max_swap_ram_ratio") == 0 && parse_double(val, &d) &&
			   d > 0.0 && d <= 16.0) {
			cfg->max_swap_ram_ratio = d;
		} else if (strcmp(key, "max_swap_cap_mib") == 0 && parse_u64(val, &u) && u >= 256) {
			cfg->max_swap_cap_mib = u;
		} else if (strcmp(key, "base_priority") == 0 && parse_u64(val, &u) && u <= 32767) {
			cfg->base_priority = (int)u;
		} else if (strcmp(key, "discard") == 0 && parse_bool(val, &b)) {
			cfg->discard = b;
		} else if (strcmp(key, "min_free_mib") == 0 && parse_u64(val, &u)) {
			cfg->min_free_mib = u;
		} else if (strcmp(key, "min_free_percent") == 0 && parse_u64(val, &u) && u <= 90) {
			cfg->min_free_percent = (unsigned int)u;
		} else if (strcmp(key, "warn_psi_some_pct") == 0 && parse_double(val, &d) && d > 0.0 && d <= 100.0) {
			cfg->warn_psi_some_pct = d;
		} else if (strcmp(key, "crit_psi_some_pct") == 0 && parse_double(val, &d) && d > 0.0 && d <= 100.0) {
			cfg->crit_psi_some_pct = d;
		} else if (strcmp(key, "crit_psi_full_pct") == 0 && parse_double(val, &d) && d > 0.0 && d <= 100.0) {
			cfg->crit_psi_full_pct = d;
		} else if (strcmp(key, "warn_avail_pct") == 0 && parse_u64(val, &u) && u <= 80) {
			cfg->warn_avail_pct = (unsigned int)u;
		} else if (strcmp(key, "crit_avail_pct") == 0 && parse_u64(val, &u) && u <= 80) {
			cfg->crit_avail_pct = (unsigned int)u;
		} else if (strcmp(key, "zswap_warn_pct") == 0 && parse_u64(val, &u) && u <= 100) {
			cfg->zswap_warn_pct = (unsigned int)u;
		} else if (strcmp(key, "zswap_crit_pct") == 0 && parse_u64(val, &u) && u <= 100) {
			cfg->zswap_crit_pct = (unsigned int)u;
		} else if (strcmp(key, "zswap_reject_burst") == 0 && parse_u64(val, &u)) {
			cfg->zswap_reject_burst = u;
		} else if (strcmp(key, "swap_warn_pct") == 0 && parse_u64(val, &u) && u <= 100) {
			cfg->swap_warn_pct = (unsigned int)u;
		} else if (strcmp(key, "swap_grow_pct") == 0 && parse_u64(val, &u) && u <= 100) {
			cfg->swap_grow_pct = (unsigned int)u;
		} else if (strcmp(key, "psi_some_stall_us") == 0 && parse_u64(val, &u) && u >= 10000) {
			cfg->psi_some_stall_us = (uint32_t)u;
		} else if (strcmp(key, "psi_some_window_us") == 0 && parse_u64(val, &u) &&
			   u >= 500000 && u <= 10000000) {
			cfg->psi_some_window_us = (uint32_t)u;
		} else if (strcmp(key, "psi_full_stall_us") == 0 && parse_u64(val, &u) && u >= 10000) {
			cfg->psi_full_stall_us = (uint32_t)u;
		} else if (strcmp(key, "psi_full_window_us") == 0 && parse_u64(val, &u) &&
			   u >= 500000 && u <= 10000000) {
			cfg->psi_full_window_us = (uint32_t)u;
		} else if (strcmp(key, "shrink_hysteresis_sec") == 0 && parse_u64(val, &u)) {
			cfg->shrink_hysteresis_sec = (uint32_t)u;
		} else if (strcmp(key, "shrink_cooldown_sec") == 0 && parse_u64(val, &u)) {
			cfg->shrink_cooldown_sec = (uint32_t)u;
		} else if (strcmp(key, "grow_cooldown_sec") == 0 && parse_u64(val, &u)) {
			cfg->grow_cooldown_sec = (uint32_t)u;
		} else if (strcmp(key, "shrink_swap_pct") == 0 && parse_u64(val, &u) && u <= 100) {
			cfg->shrink_swap_pct = (unsigned int)u;
		} else if (strcmp(key, "swapoff_headroom_pct") == 0 && parse_u64(val, &u) && u <= 80) {
			cfg->swapoff_headroom_pct = (unsigned int)u;
		} else if (strcmp(key, "swapoff_min_headroom_mib") == 0 && parse_u64(val, &u)) {
			cfg->swapoff_min_headroom_mib = u;
		} else if (strcmp(key, "encrypt_unencrypted") == 0) {
			if (strcasecmp(val, "require") == 0 || strcasecmp(val, "always") == 0) {
				cfg->encrypt_unencrypted = ENCRYPT_MODE_REQUIRE;
			} else if (strcasecmp(val, "auto") == 0) {
				fprintf(stderr,
					"aurora-pagerd: %s:%d: 'encrypt_unencrypted = auto' is deprecated; "
					"enforcing 'require' (unencrypted disks use zram fallback)\n",
					path, lineno);
				cfg->encrypt_unencrypted = ENCRYPT_MODE_REQUIRE;
			} else if (strcasecmp(val, "never") == 0 || strcasecmp(val, "off") == 0) {
				fprintf(stderr,
					"aurora-pagerd: %s:%d: rejecting unsafe 'encrypt_unencrypted = %s'; "
					"enforcing 'require' (plaintext disk swapfiles are disallowed)\n",
					path, lineno, val);
				cfg->encrypt_unencrypted = ENCRYPT_MODE_REQUIRE;
			} else {
				fprintf(stderr,
					"aurora-pagerd: %s:%d: invalid 'encrypt_unencrypted = %s'; "
					"enforcing 'require'\n",
					path, lineno, val);
				cfg->encrypt_unencrypted = ENCRYPT_MODE_REQUIRE;
			}
		} else if (strcmp(key, "zswap_mode") == 0) {
			if (strcasecmp(val, "auto") == 0)
				cfg->zswap_mode = ZSWAP_MODE_AUTO;
			else if (strcasecmp(val, "enable") == 0 || strcasecmp(val, "on") == 0)
				cfg->zswap_mode = ZSWAP_MODE_ENABLE;
			else if (strcasecmp(val, "disable") == 0 || strcasecmp(val, "off") == 0)
				cfg->zswap_mode = ZSWAP_MODE_DISABLE;
		} else if (strcmp(key, "apply_vm_tuning") == 0 && parse_bool(val, &b)) {
			cfg->apply_vm_tuning = b;
		} else if (strcmp(key, "zswap_max_pool_pct") == 0) {
			if (strcasecmp(val, "auto") == 0)
				cfg->zswap_max_pool_pct = 0;
			else if (parse_u64(val, &u) && u <= 80)
				cfg->zswap_max_pool_pct = (unsigned int)u;
		} else if (strcmp(key, "vm_swappiness") == 0) {
			if (strcasecmp(val, "auto") == 0)
				cfg->vm_swappiness = -1;
			else if (parse_u64(val, &u) && u <= 200)
				cfg->vm_swappiness = (int)u;
		} else if (strcmp(key, "vm_watermark_scale_factor") == 0 &&
			   parse_u64(val, &u) && u <= 1000) {
			cfg->vm_watermark_scale = (unsigned int)u;
		} else if (strcmp(key, "lru_gen_min_ttl_ms") == 0 &&
			   parse_u64(val, &u) && u <= 60000) {
			cfg->lru_gen_min_ttl_ms = (unsigned int)u;
		} else if (strcmp(key, "mlock_daemon") == 0 && parse_bool(val, &b)) {
			cfg->mlock_daemon = b;
		} else {
			fprintf(stderr, "aurora-pagerd: %s:%d: ignoring '%s'\n",
				path, lineno, key);
		}
	}

	fclose(fp);

	if (cfg->max_chunk_mib < cfg->initial_chunk_mib)
		cfg->max_chunk_mib = cfg->initial_chunk_mib;
	if (cfg->min_chunk_mib > cfg->initial_chunk_mib)
		cfg->min_chunk_mib = cfg->initial_chunk_mib;
	if (cfg->crit_avail_pct > cfg->warn_avail_pct)
		cfg->crit_avail_pct = cfg->warn_avail_pct;
	if (cfg->psi_some_stall_us > cfg->psi_some_window_us)
		cfg->psi_some_stall_us = cfg->psi_some_window_us;
	if (cfg->psi_full_stall_us > cfg->psi_full_window_us)
		cfg->psi_full_stall_us = cfg->psi_full_window_us;

	return 0;
}

void pager_unescape_proc_path(char *s)
{
	if (!s)
		return;
	char *dst = s;
	for (const char *src = s; *src != '\0'; ) {
		if (src[0] == '\\' &&
		    src[1] >= '0' && src[1] <= '7' &&
		    src[2] >= '0' && src[2] <= '7' &&
		    src[3] >= '0' && src[3] <= '7') {
			unsigned int val = (unsigned int)((src[1] - '0') * 64 +
							  (src[2] - '0') * 8 +
							  (src[3] - '0'));
			if (val > 0 && val <= 0xFF) {
				*dst++ = (char)val;
				src += 4;
				continue;
			}
		}
		*dst++ = *src++;
	}
	*dst = '\0';
}

bool pager_resolve_swap_dir(const char *swap_dir, char *out, size_t out_sz)
{
	if (!swap_dir || swap_dir[0] != '/' || !out || out_sz < 2)
		return false;

	char in[PAGER_PATH_MAX];
	size_t in_len = strlen(swap_dir);
	if (in_len >= sizeof(in))
		return false;
	memcpy(in, swap_dir, in_len + 1);
	while (in_len > 1 && in[in_len - 1] == '/')
		in[--in_len] = '\0';

	char resolved[PATH_MAX];
	if (realpath(in, resolved)) {
		size_t rlen = strlen(resolved);
		if (rlen >= out_sz)
			return false;
		memcpy(out, resolved, rlen + 1);
		return true;
	}

	/*
	 * If swap_dir does not exist yet, resolve the deepest existing ancestor
	 * and append the remaining path suffix so symlinks anywhere above
	 * swap_dir canonicalize consistently before directory creation.
	 */
	char probe[PAGER_PATH_MAX];
	memcpy(probe, in, in_len + 1);
	while (strlen(probe) > 1) {
		char *slash = strrchr(probe, '/');
		if (!slash)
			break;
		size_t prefix_len = (slash == probe) ? 1 : (size_t)(slash - probe);
		probe[prefix_len] = '\0';
		if (realpath(probe, resolved)) {
			const char *suffix = in + ((prefix_len == 1) ? 0 : prefix_len);
			size_t rlen = strlen(resolved);
			while (rlen > 1 && resolved[rlen - 1] == '/')
				resolved[--rlen] = '\0';
			if (rlen == 1 && resolved[0] == '/' && suffix[0] == '/')
				suffix++;
			size_t slen = strlen(suffix);
			if (rlen + slen >= out_sz)
				return false;
			memcpy(out, resolved, rlen);
			memcpy(out + rlen, suffix, slen + 1);
			return true;
		}
		if (prefix_len == 1)
			break;
	}

	if (in_len >= out_sz)
		return false;
	memcpy(out, in, in_len + 1);
	return false;
}

bool pager_disk_swap_allowed(const struct pager_config *cfg,
			     const struct pager_enc_info *enc)
{
	/*
	 * Fail-closed encryption invariant: direct disk swapfiles are only
	 * permitted on verified block-layer encrypted storage. Plaintext disk
	 * swapfiles are disallowed regardless of legacy encrypt_unencrypted
	 * settings.
	 */
	if (!cfg || !enc)
		return false;
	return enc->encrypted && enc->kind != ENC_UNKNOWN;
}

bool pager_kernel_blocks_zswap(const struct pager_config *cfg,
			       const struct pager_metrics *m)
{
	if (!cfg || !m)
		return false;
	if (cfg->zswap_mode == ZSWAP_MODE_DISABLE)
		return false;
	return !m->kernel_zswap_safe;
}

uint64_t pager_compute_max_swap_bytes(const struct pager_config *cfg,
				      uint64_t mem_total_bytes)
{
	uint64_t cap = cfg->max_swap_cap_mib * PAGER_MIB;
	if (mem_total_bytes == 0)
		return cap;
	double by_ram_d = (double)mem_total_bytes * cfg->max_swap_ram_ratio;
	uint64_t by_ram = (by_ram_d >= (double)cap) ? cap : (uint64_t)by_ram_d;
	uint64_t min_bytes = cfg->initial_chunk_mib * PAGER_MIB;
	if (by_ram < min_bytes)
		by_ram = min_bytes;
	return (by_ram < cap) ? by_ram : cap;
}

uint64_t pager_compute_disk_floor_bytes(const struct pager_config *cfg,
					uint64_t fs_total_bytes)
{
	uint64_t abs_floor = cfg->min_free_mib * PAGER_MIB;
	uint64_t pct_floor = (fs_total_bytes / 100ULL) * (uint64_t)cfg->min_free_percent;
	return (pct_floor > abs_floor) ? pct_floor : abs_floor;
}

uint64_t pager_compute_chunk_bytes(const struct pager_config *cfg,
				   unsigned int file_index,
				   uint64_t page_size)
{
	uint64_t mib = cfg->initial_chunk_mib;
	if (cfg->step_double) {
		unsigned int shift = file_index;
		if (shift > 10)
			shift = 10;
		while (shift > 0 && mib < cfg->max_chunk_mib) {
			if (mib > cfg->max_chunk_mib / 2) {
				mib = cfg->max_chunk_mib;
				break;
			}
			mib *= 2;
			shift--;
		}
	}
	if (mib > cfg->max_chunk_mib)
		mib = cfg->max_chunk_mib;
	uint64_t bytes = mib * PAGER_MIB;
	if (page_size > 0)
		bytes = (bytes / page_size) * page_size;
	return bytes;
}

uint64_t pager_compute_zram_baseline_bytes(uint64_t mem_total_bytes,
					   uint64_t page_size)
{
	if (mem_total_bytes == 0)
		return 0;
	if (page_size == 0)
		page_size = 4096ULL;
	/* Match default systemd zram-generator sizing: min(ram, 8 GiB). */
	uint64_t cap = 8ULL * PAGER_GIB;
	uint64_t target = (mem_total_bytes < cap) ? mem_total_bytes : cap;
	target = (target / page_size) * page_size;
	if (target < 10ULL * page_size)
		return 0;
	return target;
}

uint64_t pager_compute_disk_swap_budget_bytes(const struct pager_config *cfg,
					      const struct pager_metrics *m,
					      uint64_t managed_total_bytes)
{
	if (!cfg || !m)
		return 0;
	uint64_t max_swap = pager_compute_max_swap_bytes(cfg, m->mem.mem_total_bytes);
	if (!m->disk.available)
		return m->disk.encryption_blocked ? 0 : max_swap;
	if (pager_fs_is_unsupported(m->disk.fs_kind) || m->disk.read_only ||
	    m->disk.encryption_blocked)
		return 0;

	uint64_t floor_bytes = pager_compute_disk_floor_bytes(cfg, m->disk.total_bytes);
	uint64_t free_above = (m->disk.avail_bytes > floor_bytes) ?
			      (m->disk.avail_bytes - floor_bytes) : 0;
	uint64_t min_chunk = cfg->min_chunk_mib * PAGER_MIB;
	uint64_t usable_free = (free_above >= min_chunk) ? free_above : 0;
	uint64_t total = (managed_total_bytes > UINT64_MAX - usable_free) ?
			 UINT64_MAX : (managed_total_bytes + usable_free);
	return (total < max_swap) ? total : max_swap;
}

bool pager_needs_zram_fallback(const struct pager_config *cfg,
			       const struct pager_metrics *m,
			       uint64_t managed_total_bytes,
			       uint64_t *zram_size_out)
{
	if (zram_size_out)
		*zram_size_out = 0;
	if (!cfg || !m)
		return false;
	/* Only accept an active RAM-only zram (without disk backing_dev writeback). */
	if (m->swaps.has_ram_only_zram)
		return false;

	uint64_t ps = m->page_size ? m->page_size : 4096ULL;
	uint64_t baseline = pager_compute_zram_baseline_bytes(m->mem.mem_total_bytes, ps);
	if (baseline == 0)
		return false;

	/*
	 * When the running kernel lacks the zswap zero-folio fix, keep zswap
	 * disabled and stay on RAM-only zram rather than switching into
	 * zswap + disk-swapfile mode.
	 */
	if (pager_kernel_blocks_zswap(cfg, m)) {
		if (zram_size_out)
			*zram_size_out = baseline;
		return true;
	}

	if (!m->disk.available && !m->disk.encryption_blocked)
		return false;

	uint64_t disk_budget = pager_compute_disk_swap_budget_bytes(cfg, m,
								    managed_total_bytes);
	uint64_t writeback_zram = (m->swaps.zram_total_bytes > m->swaps.ram_only_zram_total_bytes) ?
				  (m->swaps.zram_total_bytes - m->swaps.ram_only_zram_total_bytes) : 0;
	uint64_t non_writeback_swap = (m->mem.swap_total_bytes > writeback_zram) ?
				      (m->mem.swap_total_bytes - writeback_zram) : 0;
	uint64_t external_swap = (non_writeback_swap > managed_total_bytes) ?
				 (non_writeback_swap - managed_total_bytes) : 0;
	uint64_t effective = (external_swap > UINT64_MAX - disk_budget) ?
			     UINT64_MAX : (external_swap + disk_budget);
	if (effective >= baseline)
		return false;

	if (zram_size_out)
		*zram_size_out = baseline;
	return true;
}

size_t pager_min_managed_files(const struct pager_metrics *m)
{
	if (!m)
		return 1;
	if (m->swaps.has_ram_only_zram || m->swaps.external_swap_free_bytes > 0)
		return 0;
	if (m->zswap.enabled && m->zswap.backingless)
		return 0;
	return 1;
}

bool pager_needs_baseline_swapfile(const struct pager_config *cfg,
				   const struct pager_metrics *m,
				   size_t file_count)
{
	if (!cfg || !m || file_count > 0 || cfg->max_files == 0)
		return false;
	if (pager_kernel_blocks_zswap(cfg, m))
		return false;
	if (m->swaps.has_zram || m->mem.swap_total_bytes > 0)
		return false;
	if (m->zswap.enabled && m->zswap.backingless)
		return false;
	if (m->disk.encryption_blocked)
		return false;
	if (m->disk.available &&
	    (pager_fs_is_unsupported(m->disk.fs_kind) || m->disk.read_only))
		return false;
	return true;
}

uint64_t pager_compute_initial_swapfile_bytes(const struct pager_config *cfg,
					      const struct pager_metrics *m)
{
	if (!cfg || !m || cfg->max_files == 0)
		return 0;
	if (m->disk.encryption_blocked)
		return 0;
	if (m->disk.available &&
	    (pager_fs_is_unsupported(m->disk.fs_kind) || m->disk.read_only))
		return 0;

	uint64_t ps = m->page_size ? m->page_size : 4096ULL;
	uint64_t max_swap = pager_compute_max_swap_bytes(cfg, m->mem.mem_total_bytes);
	uint64_t chunk0 = pager_compute_chunk_bytes(cfg, 0, ps);
	/*
	 * Size baseline swapfile0 to match stock zram capacity (min(RAM, 8 GiB),
	 * or initial_chunk_mib if configured larger), clamped by max_swap and
	 * disk headroom above the free-space reserve so rapid allocations do
	 * not outrun a small 1 GiB file before swapfile1 can be created.
	 */
	uint64_t ram_target = pager_compute_zram_baseline_bytes(
		m->mem.mem_total_bytes, ps);
	uint64_t want = (ram_target > chunk0) ? ram_target : chunk0;
	if (want > max_swap)
		want = max_swap;

	uint64_t min_chunk = cfg->min_chunk_mib * PAGER_MIB;
	if (m->disk.available) {
		uint64_t floor_bytes = pager_compute_disk_floor_bytes(cfg, m->disk.total_bytes);
		uint64_t budget = (m->disk.avail_bytes > floor_bytes) ?
				  (m->disk.avail_bytes - floor_bytes) : 0;
		if (want > budget)
			want = budget;
	}
	want = (want / ps) * ps;
	if (want < min_chunk)
		return 0;
	return want;
}
