/* SPDX-License-Identifier: MIT */
/*
 * aurora-pagerd: dynamic swapfile manager and macOS-style memory pressure
 * controller for Aurora Linux on Apple silicon.
 */
#ifndef AURORA_PAGER_H
#define AURORA_PAGER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define PAGER_VERSION "0.1.0"

#define PAGER_MAX_SWAPFILES 16
#define PAGER_PATH_MAX 512
#define PAGER_NAME_MAX 64

#define PAGER_KIB (1024ULL)
#define PAGER_MIB (1024ULL * 1024ULL)
#define PAGER_GIB (1024ULL * 1024ULL * 1024ULL)

#define PAGER_DEFAULT_CONF_PATH "/etc/aurora/pager.conf"
#define PAGER_DEFAULT_SWAP_DIR "/var/swap/aurora-pager"
#define PAGER_DEFAULT_RUN_DIR "/run/aurora-pagerd"

/*
 * Minimum kernel release carrying upstream commit bf48a9b4fc64
 * ("mm/zswap: drop the stale zswap entry of a zero folio").
 * Kernels below this threshold keep zswap disabled and stay on zram.
 */
#define PAGER_ZSWAP_MIN_KERNEL_MAJOR 7U
#define PAGER_ZSWAP_MIN_KERNEL_MINOR 4U
#define PAGER_ZSWAP_MIN_AURORA_7_4_REL 30U
#define PAGER_ZSWAP_MIN_KERNEL_STR "7.4.0-aurora30"

enum pager_pressure {
	PRESSURE_NORMAL = 0,
	PRESSURE_WARN = 1,
	PRESSURE_CRITICAL = 2,
};

enum pager_zswap_mode {
	ZSWAP_MODE_AUTO = 0,
	ZSWAP_MODE_ENABLE = 1,
	ZSWAP_MODE_DISABLE = 2,
};

enum pager_encrypt_mode {
	ENCRYPT_MODE_AUTO = 0,
	ENCRYPT_MODE_REQUIRE = 1,
	ENCRYPT_MODE_NEVER = 2,
};

enum pager_fs_kind {
	FS_KIND_UNKNOWN = 0,
	FS_KIND_BTRFS = 1,
	FS_KIND_EXT4 = 2,
	FS_KIND_XFS = 3,
	FS_KIND_TMPFS = 4,
	FS_KIND_OTHER = 5,
	FS_KIND_RAMFS = 6,
	FS_KIND_OVERLAY = 7,
};

enum pager_enc_kind {
	ENC_UNKNOWN = 0,
	ENC_NONE = 1,
	ENC_LUKS2 = 2,
	ENC_DM_CRYPT = 3,
	ENC_DM_INLINECRYPT = 4,
};

enum pager_action_kind {
	ACTION_NONE = 0,
	ACTION_GROW = 1,
	ACTION_SHRINK = 2,
};

struct pager_paths {
	char proc_root[PAGER_PATH_MAX];    /* default: /proc */
	char sys_root[PAGER_PATH_MAX];     /* default: /sys */
	char dev_root[PAGER_PATH_MAX];     /* default: /dev */
	char run_dir[PAGER_PATH_MAX];      /* default: /run/aurora-pagerd */
	char swap_dir[PAGER_PATH_MAX];     /* default: /var/swap/aurora-pager */
	char conf_path[PAGER_PATH_MAX];    /* default: /etc/aurora/pager.conf */
};

struct pager_config {
	char swap_dir[PAGER_PATH_MAX];
	char run_dir[PAGER_PATH_MAX];

	/* Stepped swapfile sizing */
	uint64_t initial_chunk_mib;        /* default: 1024 (1 GiB) */
	uint64_t max_chunk_mib;            /* default: 4096 (4 GiB) */
	uint64_t min_chunk_mib;            /* default: 256 (256 MiB) */
	bool step_double;                  /* default: true (1, 2, 4, 4...) */
	unsigned int max_files;            /* default: 16 */
	double max_swap_ram_ratio;         /* default: 2.0 (16 GiB on 8 GB) */
	uint64_t max_swap_cap_mib;         /* default: 32768 (32 GiB) */
	int base_priority;                 /* default: 50 (below zram0's 100) */
	bool discard;                      /* default: true */

	/* Disk free-space guardrails */
	uint64_t min_free_mib;             /* default: 2048 (2 GiB) */
	unsigned int min_free_percent;     /* default: 10 (%) */

	/* Pressure thresholds */
	double warn_psi_some_pct;          /* default: 10.0 */
	double crit_psi_some_pct;          /* default: 35.0 */
	double crit_psi_full_pct;          /* default: 5.0 */
	unsigned int warn_avail_pct;       /* default: 15 (%) */
	unsigned int crit_avail_pct;       /* default: 6 (%) */
	unsigned int zswap_warn_pct;       /* default: 75 (% of max_pool) */
	unsigned int zswap_crit_pct;       /* default: 90 (% of max_pool) */
	uint64_t zswap_reject_burst;       /* default: 256 pages/interval */
	unsigned int swap_warn_pct;        /* default: 70 (%) */
	unsigned int swap_grow_pct;        /* default: 75 (%) */

	/* PSI trigger parameters (microseconds) */
	uint32_t psi_some_stall_us;        /* default: 150000 (150ms) */
	uint32_t psi_some_window_us;       /* default: 1000000 (1s) */
	uint32_t psi_full_stall_us;        /* default: 100000 (100ms) */
	uint32_t psi_full_window_us;       /* default: 1000000 (1s) */

	/* Shrink hysteresis & OOM safety */
	uint32_t shrink_hysteresis_sec;    /* default: 180 */
	uint32_t shrink_cooldown_sec;      /* default: 30 */
	uint32_t grow_cooldown_sec;        /* default: 1 (bypassed on critical / zswap reject burst) */
	unsigned int shrink_swap_pct;      /* default: 40 (%) */
	unsigned int swapoff_headroom_pct; /* default: 15 (% of RAM) */
	uint64_t swapoff_min_headroom_mib; /* default: 512 (512 MiB) */

	/* Security */
	enum pager_encrypt_mode encrypt_unencrypted;

	/* Tuning */
	enum pager_zswap_mode zswap_mode;
	bool apply_vm_tuning;              /* default: true */
	unsigned int zswap_max_pool_pct;   /* 0 = auto (55 backingless/wkdm+zstd, 50 <=10GiB, 35-40 >10GiB) */
	int vm_swappiness;                 /* -1 = auto (180 compressed, 100 disk) */
	unsigned int vm_watermark_scale;   /* default: 200 (~146 MiB kswapd runway on 8 GB) */
	unsigned int lru_gen_min_ttl_ms;   /* default: 0 (avoid MGLRU kswapd premature OOM) */
	bool mlock_daemon;                 /* default: true */
};

struct pager_psi_metrics {
	bool available;
	double some_avg10;
	double some_avg60;
	double some_avg300;
	uint64_t some_total_us;
	double full_avg10;
	double full_avg60;
	double full_avg300;
	uint64_t full_total_us;
};

struct pager_mem_metrics {
	uint64_t mem_total_bytes;
	uint64_t mem_free_bytes;
	uint64_t mem_available_bytes;
	uint64_t swap_total_bytes;
	uint64_t swap_free_bytes;
	uint64_t zswap_bytes;              /* Meminfo Zswap: (if present) */
	uint64_t zswapped_bytes;           /* Meminfo Zswapped: (if present) */
};

struct pager_zswap_metrics {
	bool sysfs_present;
	bool debugfs_present;
	bool enabled;
	bool backingless;
	bool shrinker_enabled;
	unsigned int max_pool_percent;
	char compressor[PAGER_NAME_MAX];
	char fallback_compressor[PAGER_NAME_MAX];

	uint64_t pool_total_size;
	uint64_t stored_pages;
	uint64_t stored_incompressible_pages;
	uint64_t pool_limit_hit;
	uint64_t written_back_pages;
	uint64_t reject_reclaim_fail;
	uint64_t reject_compress_fail;
	uint64_t reject_compress_poor;
	uint64_t reject_alloc_fail;
	uint64_t reject_kmemcache_fail;
};

struct pager_swap_entry {
	char path[PAGER_PATH_MAX];
	char type[32];
	uint64_t dev;
	uint64_t ino;
	uint64_t size_bytes;
	uint64_t used_bytes;
	int priority;
	bool is_zram;
	bool zram_has_backing_dev;
	bool is_managed;
	int managed_index;
};

struct pager_swaps_snapshot {
	struct pager_swap_entry entries[32];
	size_t count;
	bool read_failed;
	bool has_zram;
	bool has_ram_only_zram;
	bool has_zram_writeback;
	uint64_t zram_total_bytes;
	uint64_t zram_used_bytes;
	uint64_t ram_only_zram_total_bytes;
	uint64_t external_swap_free_bytes;
};

struct pager_disk_metrics {
	bool available;
	bool read_only;
	bool encryption_blocked;
	enum pager_fs_kind fs_kind;
	uint64_t total_bytes;
	uint64_t free_bytes;
	uint64_t avail_bytes;
};

struct pager_metrics {
	int64_t monotonic_sec;
	uint64_t page_size;
	char kernel_release[128];
	bool kernel_zswap_safe;
	struct pager_mem_metrics mem;
	struct pager_psi_metrics psi;
	struct pager_zswap_metrics zswap;
	struct pager_swaps_snapshot swaps;
	struct pager_disk_metrics disk;
	bool psi_some_triggered;
	bool psi_full_triggered;
};

struct pager_managed_file {
	int index;
	char backing_path[PAGER_PATH_MAX];
	char active_path[PAGER_PATH_MAX];
	uint64_t backing_dev;
	uint64_t backing_ino;
	uint64_t size_bytes;
	uint64_t used_bytes;
	int priority;
	int64_t created_at_sec;
};

struct pager_tuning_report {
	bool wkdm_available;
	bool zstd_available;
	bool zswap_configured;
	bool zswap_skipped_for_zram;
	bool zswap_skipped_for_kernel;
	bool zswap_backingless;
	bool zswap_fallback_set;
	bool mglru_enabled;
	bool vm_tuned;
	char active_compressor[PAGER_NAME_MAX];
	char active_fallback[PAGER_NAME_MAX];
	unsigned int active_max_pool_pct;
	int active_swappiness;
	unsigned int active_watermark_scale;
	unsigned int active_min_ttl_ms;
};

struct pager_enc_info {
	enum pager_enc_kind kind;
	char mount_source[PAGER_PATH_MAX];
	char detail[128];
	bool encrypted;
};

struct pager_policy_state {
	enum pager_pressure pressure;
	int64_t normal_since_sec;          /* -1 when not in normal state */
	int64_t last_grow_sec;
	int64_t last_grow_fail_sec;
	int64_t last_shrink_sec;

	/* Previous zswap counters for delta detection */
	bool has_prev_zswap;
	uint64_t prev_rejects;
	uint64_t prev_pool_limit_hit;
	uint64_t prev_written_back;

	/* Computed deltas & diagnostics */
	uint64_t last_reject_delta;
	uint64_t last_written_back_delta;
	double zswap_pool_fill_pct;
	double swap_used_pct;
	bool disk_guardrail_hit;
	bool swapoff_blocked_oom;
	char reason[128];
};

struct pager_action {
	enum pager_action_kind kind;
	uint64_t size_bytes;               /* for ACTION_GROW */
	int target_index;                  /* for ACTION_GROW / ACTION_SHRINK */
	char reason[128];
};

struct pager_runtime_status {
	enum pager_pressure pressure;
	char reason[128];
	int64_t uptime_sec;
	int64_t normal_duration_sec;
	uint64_t page_size;
	uint64_t rss_bytes;
	uint64_t locked_bytes;
	bool mlocked;
	bool shrink_in_progress;
	bool disk_guardrail_hit;
	bool swapoff_blocked_oom;
	bool zram_fallback_needed;
	bool zram_fallback_active;
	bool zram_fallback_failed;
	bool degraded_no_swap;
	bool legacy_unencrypted_swap_active;
	bool legacy_loop_swap_active;
	struct pager_enc_info enc;
	struct pager_tuning_report tuning;
	struct pager_metrics metrics;
	struct pager_managed_file files[PAGER_MAX_SWAPFILES];
	size_t file_count;
	uint64_t managed_total_bytes;
	uint64_t managed_used_bytes;
	uint64_t disk_floor_bytes;
	uint64_t disk_swap_budget_bytes;
	uint64_t zram_baseline_bytes;
	uint64_t total_grows;
	uint64_t total_shrinks;
};

/* Injectable filesystem/swap operations for unit & integration testing. */
struct pager_fs_ops {
	void *ctx;
	int (*do_swapon)(void *ctx, const char *path, int flags);
	int (*do_swapoff)(void *ctx, const char *path);
	int (*do_set_nocow)(void *ctx, int fd);
	int (*do_create_subvol)(void *ctx, const char *path);
	int (*do_statfs_kind)(void *ctx, const char *path,
			      enum pager_fs_kind *kind_out);
};

/* String helpers */
const char *pager_pressure_str(enum pager_pressure p);
const char *pager_fs_kind_str(enum pager_fs_kind k);
bool pager_fs_is_ram_backed(enum pager_fs_kind k);
bool pager_fs_is_unsupported(enum pager_fs_kind k);
const char *pager_enc_kind_str(enum pager_enc_kind k);

/* config.c */
void pager_paths_init(struct pager_paths *paths, const char *root_override);
void pager_config_defaults(struct pager_config *cfg);
int pager_config_load(struct pager_config *cfg, const char *path);
void pager_unescape_proc_path(char *s);
bool pager_resolve_swap_dir(const char *swap_dir, char *out, size_t out_sz);
bool pager_disk_swap_allowed(const struct pager_config *cfg,
			     const struct pager_enc_info *enc);
bool pager_kernel_blocks_zswap(const struct pager_config *cfg,
			       const struct pager_metrics *m);
uint64_t pager_compute_max_swap_bytes(const struct pager_config *cfg,
				      uint64_t mem_total_bytes);
uint64_t pager_compute_disk_floor_bytes(const struct pager_config *cfg,
					uint64_t fs_total_bytes);
uint64_t pager_compute_chunk_bytes(const struct pager_config *cfg,
				   unsigned int file_index,
				   uint64_t page_size);
uint64_t pager_compute_zram_baseline_bytes(uint64_t mem_total_bytes,
					   uint64_t page_size);
uint64_t pager_compute_disk_swap_budget_bytes(const struct pager_config *cfg,
					      const struct pager_metrics *m,
					      uint64_t managed_total_bytes);
bool pager_needs_zram_fallback(const struct pager_config *cfg,
			       const struct pager_metrics *m,
			       uint64_t managed_total_bytes,
			       uint64_t *zram_size_out);
bool pager_needs_baseline_swapfile(const struct pager_config *cfg,
				   const struct pager_metrics *m,
				   size_t file_count);
uint64_t pager_compute_initial_swapfile_bytes(const struct pager_config *cfg,
					      const struct pager_metrics *m);
size_t pager_min_managed_files(const struct pager_metrics *m);

/* metrics.c */
int pager_read_meminfo(const struct pager_paths *paths,
		       struct pager_mem_metrics *out);
int pager_read_psi(const struct pager_paths *paths,
		   struct pager_psi_metrics *out);
int pager_read_zswap(const struct pager_paths *paths,
		     struct pager_zswap_metrics *out);
int pager_read_swaps(const struct pager_paths *paths,
		     const char *swap_dir,
		     struct pager_swaps_snapshot *out);
int pager_read_disk(const char *path, struct pager_disk_metrics *out);
int pager_collect_metrics(const struct pager_paths *paths,
			  const struct pager_config *cfg,
			  int64_t now_sec,
			  bool psi_some_trig,
			  bool psi_full_trig,
			  struct pager_metrics *out);
int pager_read_self_mem(const struct pager_paths *paths,
			uint64_t *rss_bytes,
			uint64_t *locked_bytes);
int pager_read_kernel_release(const struct pager_paths *paths,
			      char *out, size_t out_sz);
bool pager_kernel_supports_zswap(const char *release);
bool pager_crypto_has_alg(const struct pager_paths *paths, const char *alg);

/* tuning.c */
int pager_apply_tuning(const struct pager_paths *paths,
		       const struct pager_config *cfg,
		       const struct pager_metrics *metrics,
		       struct pager_tuning_report *report);

/* fs_swap.c */
void pager_fs_ops_default(struct pager_fs_ops *ops);
enum pager_fs_kind pager_classify_fs_magic(unsigned long magic);
int pager_ensure_swap_dir(const struct pager_fs_ops *ops,
			  const char *swap_dir,
			  enum pager_fs_kind *fs_kind_out);
int pager_detect_encryption(const struct pager_paths *paths,
			    const char *swap_dir,
			    struct pager_enc_info *out);
int pager_verify_fd_encrypted(const struct pager_paths *paths,
			      int fd,
			      const struct pager_fs_ops *ops,
			      const char *path_hint,
			      struct pager_enc_info *out);
int pager_refresh_swap_target(const struct pager_paths *paths,
			      struct pager_config *cfg,
			      struct pager_enc_info *enc_out);
int pager_write_swap_header(int fd, uint64_t size_bytes, uint64_t page_size,
			    const char *label);
int pager_swapon_priority(int file_index, int base_priority);
int pager_create_and_activate_swapfile(const struct pager_paths *paths,
				       const struct pager_fs_ops *ops,
				       const struct pager_config *cfg,
				       const struct pager_enc_info *enc,
				       enum pager_fs_kind fs_kind,
				       int file_index,
				       uint64_t size_bytes,
				       uint64_t page_size,
				       int64_t now_sec,
				       struct pager_managed_file *out);
bool pager_file_has_swap_header_fd(int fd, int expected_index);
bool pager_file_has_swap_header_path(const char *path, int expected_index);
bool pager_dm_cipher_is_allowed(const char *cipher);
bool pager_swaps_have_legacy_loop(const struct pager_paths *paths,
				  const struct pager_swaps_snapshot *swaps);
int pager_deactivate_and_remove_swapfile(const struct pager_fs_ops *ops,
					 const struct pager_managed_file *f);
int pager_cleanup_orphan_swapfiles(const struct pager_paths *paths,
				   const char *swap_dir,
				   const struct pager_swaps_snapshot *swaps);
size_t pager_adopt_active_swapfiles(const char *swap_dir,
				    const struct pager_swaps_snapshot *swaps,
				    int64_t now_sec,
				    struct pager_managed_file *files,
				    size_t max_files);
void pager_sync_managed_files(struct pager_managed_file *files,
			      size_t *file_count,
			      const struct pager_swaps_snapshot *swaps,
			      int shrinking_index,
			      bool dry_run);
int pager_ensure_baseline_swapfile(const struct pager_paths *paths,
				   const struct pager_fs_ops *ops,
				   const struct pager_config *cfg,
				   const struct pager_enc_info *enc,
				   const struct pager_metrics *m,
				   enum pager_fs_kind *fs_kind_inout,
				   bool zram_fallback_active,
				   int64_t now_sec,
				   struct pager_managed_file *files,
				   size_t *file_count);
int pager_setup_zram_fallback(const struct pager_paths *paths,
			      const struct pager_fs_ops *ops,
			      uint64_t size_bytes,
			      uint64_t page_size,
			      char *dev_out,
			      size_t dev_sz);
int pager_activate_zram_fallback(const struct pager_paths *paths,
				 const struct pager_fs_ops *ops,
				 const struct pager_metrics *m,
				 uint64_t size_bytes,
				 char *dev_out,
				 size_t dev_sz);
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
					   int *baseline_err_out);

/* policy.c */
void pager_policy_init(struct pager_policy_state *st);
bool pager_can_swapoff_safely(const struct pager_config *cfg,
			      const struct pager_metrics *m,
			      const struct pager_managed_file *top_file,
			      uint64_t total_managed_bytes);
void pager_policy_evaluate(struct pager_policy_state *st,
			   const struct pager_config *cfg,
			   const struct pager_metrics *m,
			   const struct pager_managed_file *files,
			   size_t file_count,
			   bool shrink_in_progress,
			   struct pager_action *action);

/* status.c */
int pager_acquire_instance_lock(const char *run_dir);
int pager_format_status_json(const struct pager_runtime_status *st,
			     char *buf, size_t bufsz);
int pager_write_status_file(const char *run_dir,
			    const struct pager_runtime_status *st);
int pager_open_status_socket(const char *run_dir);
void pager_serve_status_client(int listen_fd, const char *json, size_t len);
int pager_query_status_socket(const char *run_dir, char *buf, size_t bufsz);
int pager_print_status_cli(const char *run_dir, bool json_mode);

/* daemon.c */
int pager_daemon_run(const struct pager_paths *paths,
		     const struct pager_config *cfg,
		     bool run_once,
		     bool dry_run);

#endif /* AURORA_PAGER_H */
