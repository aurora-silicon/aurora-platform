/* SPDX-License-Identifier: MIT */
/*
 * aurora-pagerd CLI entrypoint.
 */
#define _GNU_SOURCE
#include "pager.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void print_usage(FILE *fp)
{
	fprintf(fp,
		"Usage: aurora-pagerd [COMMAND] [OPTIONS]\n"
		"\n"
		"Commands:\n"
		"  daemon          Run the dynamic swapfile and memory pressure daemon (default)\n"
		"  status          Show current memory pressure and managed swapfile status\n"
		"  check           Inspect host capabilities, disk guardrails, and encryption (read-only)\n"
		"  apply-tuning    Apply capability-based zswap and VM sysctl tuning once\n"
		"  ensure-fallback Activate fallback zram if daemon is not running and no swap is active\n"
		"\n"
		"Options:\n"
		"  --config PATH   Configuration file (default: %s)\n"
		"  --root DIR      Alternate proc/sys/dev/run/var root (for testing)\n"
		"  --run-dir DIR   Override runtime status directory (default: %s)\n"
		"  --json          Emit JSON output (for status / check)\n"
		"  --once          Run one evaluation cycle and exit (daemon)\n"
		"  --dry-run       Do not modify swapfiles or sysctls (daemon)\n"
		"  --version       Print version and exit\n"
		"  --help          Show this help message\n",
		PAGER_DEFAULT_CONF_PATH, PAGER_DEFAULT_RUN_DIR);
}

static int run_check_cmd(const struct pager_paths *paths,
			 const struct pager_config *cfg_in,
			 bool json_mode)
{
	struct pager_config resolved_cfg = *cfg_in;
	const struct pager_config *cfg = &resolved_cfg;
	struct pager_enc_info enc;
	(void)pager_refresh_swap_target(paths, &resolved_cfg, &enc);

	struct pager_metrics m;
	int rc = pager_collect_metrics(paths, cfg, 0, false, false, &m);
	if (rc < 0) {
		fprintf(stderr, "aurora-pagerd: failed to read metrics: %s\n",
			strerror(-rc));
		return 1;
	}
	m.disk.encryption_blocked = !pager_disk_swap_allowed(cfg, &enc);

	struct pager_tuning_report tuning;
	memset(&tuning, 0, sizeof(tuning));
	tuning.wkdm_available = pager_crypto_has_alg(paths, "wkdm");
	tuning.zstd_available = pager_crypto_has_alg(paths, "zstd");
	tuning.zswap_backingless = m.zswap.backingless;
	tuning.zswap_skipped_for_kernel = pager_kernel_blocks_zswap(cfg, &m);

	struct pager_managed_file files[PAGER_MAX_SWAPFILES];
	size_t file_count = pager_adopt_active_swapfiles(cfg->swap_dir,
							 &m.swaps, 0, files,
							 PAGER_MAX_SWAPFILES);

	struct pager_policy_state pol;
	pager_policy_init(&pol);
	struct pager_action act;
	pager_policy_evaluate(&pol, cfg, &m, files, file_count, false, &act);

	struct pager_runtime_status st;
	memset(&st, 0, sizeof(st));
	st.pressure = pol.pressure;
	snprintf(st.reason, sizeof(st.reason), "%s", pol.reason);
	st.page_size = m.page_size;
	(void)pager_read_self_mem(paths, &st.rss_bytes, &st.locked_bytes);
	st.enc = enc;
	st.tuning = tuning;
	st.metrics = m;
	st.file_count = file_count;
	for (size_t i = 0; i < file_count; i++) {
		st.files[i] = files[i];
		st.managed_total_bytes += files[i].size_bytes;
		st.managed_used_bytes += files[i].used_bytes;
	}
	if (m.disk.available) {
		st.disk_floor_bytes = pager_compute_disk_floor_bytes(cfg, m.disk.total_bytes);
		st.disk_swap_budget_bytes = pager_compute_disk_swap_budget_bytes(
			cfg, &m, st.managed_total_bytes);
	}
	st.zram_baseline_bytes = pager_compute_zram_baseline_bytes(
		m.mem.mem_total_bytes, m.page_size);
	st.zram_fallback_needed = pager_needs_zram_fallback(
		cfg, &m, st.managed_total_bytes, NULL);
	st.legacy_unencrypted_swap_active = (file_count > 0 && m.disk.encryption_blocked);
	st.legacy_loop_swap_active = pager_swaps_have_legacy_loop(paths, &m.swaps);
	st.degraded_no_swap = (m.mem.swap_total_bytes == 0 &&
			       !m.swaps.has_ram_only_zram &&
			       file_count == 0 &&
			       !(m.zswap.enabled && m.zswap.backingless) &&
			       (m.disk.encryption_blocked || m.disk.read_only ||
				pager_fs_is_unsupported(m.disk.fs_kind) ||
				pager_kernel_blocks_zswap(cfg, &m) ||
				st.zram_fallback_needed));

	if (json_mode) {
		char json[8192];
		if (pager_format_status_json(&st, json, sizeof(json)) < 0)
			return 1;
		fputs(json, stdout);
		return 0;
	}

	uint64_t max_swap = pager_compute_max_swap_bytes(cfg, m.mem.mem_total_bytes);
	printf("aurora-pagerd %s check\n", PAGER_VERSION);
	printf("  Kernel          : %s (zswap %s; requires >= %s)\n",
	       m.kernel_release[0] ? m.kernel_release : "unknown",
	       m.kernel_zswap_safe ? "supported" : "disabled",
	       PAGER_ZSWAP_MIN_KERNEL_STR);
	printf("  Page size       : %llu bytes\n", (unsigned long long)m.page_size);
	printf("  Pressure        : %s (%s)\n", pager_pressure_str(pol.pressure), pol.reason);
	printf("  RAM             : %llu MiB avail / %llu MiB total (max managed swap: %llu MiB)\n",
	       (unsigned long long)(m.mem.mem_available_bytes / PAGER_MIB),
	       (unsigned long long)(m.mem.mem_total_bytes / PAGER_MIB),
	       (unsigned long long)(max_swap / PAGER_MIB));
	printf("  Swap dir        : %s (fs=%s, free=%llu MiB, floor=%llu MiB, budget=%llu MiB)\n",
	       cfg->swap_dir, pager_fs_kind_str(m.disk.fs_kind),
	       (unsigned long long)(m.disk.avail_bytes / PAGER_MIB),
	       (unsigned long long)(st.disk_floor_bytes / PAGER_MIB),
	       (unsigned long long)(st.disk_swap_budget_bytes / PAGER_MIB));
	if (st.zram_fallback_needed) {
		printf("  Fallback zram   : required (%llu MiB; %s)\n",
		       (unsigned long long)(st.zram_baseline_bytes / PAGER_MIB),
		       pager_kernel_blocks_zswap(cfg, &m) ? "kernel lacks zswap fix" :
		       (m.disk.encryption_blocked ? "backing filesystem unencrypted" :
		       "disk swap budget below baseline"));
	}
	if (st.degraded_no_swap) {
		printf("  Degraded state  : no active swap (disk swap unavailable and fallback zram inactive)\n");
	}
	if (st.legacy_unencrypted_swap_active) {
		printf("  Legacy warning  : active swapfile(s) on unencrypted backing remain until swapoff or reboot\n");
	}
	if (st.legacy_loop_swap_active) {
		printf("  Legacy warning  : active loop-backed swap remains (space/reclaim risk until swapoff or reboot)\n");
	}
	printf("  Encryption      : %s (%s)\n",
	       enc.encrypted ? pager_enc_kind_str(enc.kind) : "unencrypted",
	       enc.detail);
	printf("  Capabilities    : wkdm=%s zstd=%s zswap=%s backingless=%s zram=%s psi=%s\n",
	       tuning.wkdm_available ? "yes" : "no",
	       tuning.zstd_available ? "yes" : "no",
	       m.zswap.sysfs_present ? (m.zswap.enabled ? "enabled" : "present") : "absent",
	       m.zswap.backingless ? "yes" : "no",
	       m.swaps.has_zram ? "active" : "no",
	       m.psi.available ? "yes" : "no");
	return 0;
}

static int run_apply_tuning_cmd(const struct pager_paths *paths,
				const struct pager_config *cfg)
{
	struct pager_metrics m;
	int rc = pager_collect_metrics(paths, cfg, 0, false, false, &m);
	if (rc < 0) {
		fprintf(stderr, "aurora-pagerd: failed to read metrics: %s\n",
			strerror(-rc));
		return 1;
	}
	struct pager_tuning_report rep;
	(void)pager_apply_tuning(paths, cfg, &m, &rep);
	printf("zswap_configured=%s compressor=%s fallback=%s max_pool_pct=%u backingless=%s skipped_for_zram=%s skipped_for_kernel=%s mglru=%s min_ttl_ms=%u watermark_scale=%u swappiness=%d\n",
	       rep.zswap_configured ? "yes" : "no",
	       rep.active_compressor[0] ? rep.active_compressor : "unchanged",
	       rep.active_fallback[0] ? rep.active_fallback : "none",
	       rep.active_max_pool_pct,
	       rep.zswap_backingless ? "yes" : "no",
	       rep.zswap_skipped_for_zram ? "yes" : "no",
	       rep.zswap_skipped_for_kernel ? "yes" : "no",
	       rep.mglru_enabled ? "yes" : "no",
	       rep.active_min_ttl_ms,
	       rep.active_watermark_scale,
	       rep.active_swappiness);
	return 0;
}

static int run_ensure_fallback_cmd(const struct pager_paths *paths,
				   const struct pager_config *cfg,
				   bool dry_run)
{
	int lock_fd = pager_acquire_instance_lock(cfg->run_dir);
	if (lock_fd == -EAGAIN) {
		/* Active daemon owns swap management; nothing to do. */
		return 0;
	}

	struct pager_metrics m;
	int rc = pager_collect_metrics(paths, cfg, 0, false, false, &m);
	if (rc < 0) {
		fprintf(stderr, "aurora-pagerd: failed to read metrics: %s\n",
			strerror(-rc));
		if (lock_fd >= 0)
			close(lock_fd);
		return 1;
	}

	if (m.swaps.has_ram_only_zram ||
	    (m.mem.swap_total_bytes > 0 && !m.swaps.has_zram_writeback) ||
	    (m.zswap.enabled && m.zswap.backingless)) {
		if (lock_fd >= 0)
			close(lock_fd);
		return 0;
	}

	if (dry_run) {
		uint64_t sz = pager_compute_zram_baseline_bytes(m.mem.mem_total_bytes,
								m.page_size);
		printf("fallback_zram_needed=yes size_mib=%llu\n",
		       (unsigned long long)(sz / PAGER_MIB));
		if (lock_fd >= 0)
			close(lock_fd);
		return 0;
	}

	struct pager_fs_ops fs_ops;
	pager_fs_ops_default(&fs_ops);

	char zdev[PAGER_PATH_MAX + 32];
	int zrc = pager_activate_zram_fallback(paths, &fs_ops, &m, 0,
					       zdev, sizeof(zdev));
	if (zrc < 0) {
		fprintf(stderr,
			"aurora-pagerd: degraded: fallback zram activation failed (%s); host remains without pager-managed swap\n",
			strerror(-zrc));
		if (lock_fd >= 0)
			close(lock_fd);
		return 1;
	}

	fprintf(stderr,
		"aurora-pagerd: daemon inactive with zero swap; activated fallback %s and disabled zswap\n",
		zdev[0] ? zdev : "zram");
	if (lock_fd >= 0)
		close(lock_fd);
	return 0;
}

int main(int argc, char **argv)
{
	const char *cmd = "daemon";
	const char *conf_override = NULL;
	const char *root_override = NULL;
	const char *run_dir_override = NULL;
	bool json_mode = false;
	bool run_once = false;
	bool dry_run = false;

	int i = 1;
	if (i < argc && argv[i][0] != '-') {
		cmd = argv[i++];
	}

	for (; i < argc; i++) {
		if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
			print_usage(stdout);
			return 0;
		} else if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
			printf("aurora-pagerd %s\n", PAGER_VERSION);
			return 0;
		} else if (strcmp(argv[i], "--status") == 0) {
			cmd = "status";
		} else if (strcmp(argv[i], "--json") == 0) {
			json_mode = true;
		} else if (strcmp(argv[i], "--once") == 0) {
			run_once = true;
		} else if (strcmp(argv[i], "--dry-run") == 0) {
			dry_run = true;
		} else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
			conf_override = argv[++i];
		} else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
			root_override = argv[++i];
		} else if (strcmp(argv[i], "--run-dir") == 0 && i + 1 < argc) {
			run_dir_override = argv[++i];
		} else {
			fprintf(stderr, "aurora-pagerd: unknown argument '%s'\n", argv[i]);
			print_usage(stderr);
			return 2;
		}
	}

	struct pager_paths paths;
	pager_paths_init(&paths, root_override);

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", paths.swap_dir);
	snprintf(cfg.run_dir, sizeof(cfg.run_dir), "%s", paths.run_dir);

	const char *conf_path = conf_override ? conf_override : paths.conf_path;
	if (conf_override)
		snprintf(paths.conf_path, sizeof(paths.conf_path), "%s", conf_override);

	int lrc = pager_config_load(&cfg, conf_path);
	if (lrc < 0 && conf_override) {
		fprintf(stderr, "aurora-pagerd: cannot load config %s: %s\n",
			conf_path, strerror(-lrc));
		return 1;
	}

	if (run_dir_override)
		snprintf(cfg.run_dir, sizeof(cfg.run_dir), "%s", run_dir_override);

	if (strcmp(cmd, "status") == 0)
		return pager_print_status_cli(cfg.run_dir, json_mode);
	if (strcmp(cmd, "check") == 0)
		return run_check_cmd(&paths, &cfg, json_mode);
	if (strcmp(cmd, "apply-tuning") == 0)
		return run_apply_tuning_cmd(&paths, &cfg);
	if (strcmp(cmd, "ensure-fallback") == 0)
		return run_ensure_fallback_cmd(&paths, &cfg, dry_run);
	if (strcmp(cmd, "daemon") == 0)
		return pager_daemon_run(&paths, &cfg, run_once, dry_run);

	fprintf(stderr, "aurora-pagerd: unknown command '%s'\n", cmd);
	print_usage(stderr);
	return 2;
}
