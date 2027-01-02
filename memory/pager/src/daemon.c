/* SPDX-License-Identifier: MIT */
/*
 * Event-driven daemon loop: epoll() over /proc/pressure/memory (some + full
 * EPOLLPRI triggers), adaptive timerfd, signalfd, AF_UNIX status socket, and
 * bounded-stack async swapoff worker.
 */
#define _GNU_SOURCE
#include "pager.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum epoll_tag {
	TAG_PSI_SOME = 1,
	TAG_PSI_FULL = 2,
	TAG_TIMER = 3,
	TAG_SIGNAL = 4,
	TAG_STATUS_SOCK = 5,
	TAG_SHRINK_DONE = 6,
	TAG_SWAPS_WATCH = 7,
};

struct shrink_job {
	struct pager_fs_ops ops;
	struct pager_managed_file file;
	int evfd;
	int result;
	bool active;
	pthread_t tid;
};

static int64_t monotonic_now_sec(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (int64_t)ts.tv_sec;
}

static void sd_notify_send(const char *msg)
{
	const char *sock = getenv("NOTIFY_SOCKET");
	if (!sock || sock[0] == '\0' || !msg)
		return;
	if (sock[0] != '/' && sock[0] != '@')
		return;

	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return;

	struct sockaddr_un sun;
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	size_t slen = strlen(sock);
	if (slen >= sizeof(sun.sun_path)) {
		close(fd);
		return;
	}
	memcpy(sun.sun_path, sock, slen);
	socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen);
	if (sun.sun_path[0] == '@') {
		sun.sun_path[0] = '\0';
	} else {
		alen++;
	}

	(void)sendto(fd, msg, strlen(msg), MSG_NOSIGNAL,
		     (const struct sockaddr *)&sun, alen);
	close(fd);
}

static uint64_t get_watchdog_half_sec(void)
{
	const char *env = getenv("WATCHDOG_USEC");
	if (!env || env[0] == '\0')
		return 0;
	char *end = NULL;
	unsigned long long us = strtoull(env, &end, 10);
	if (!end || *end != '\0' || us < 2000000ULL)
		return 0;
	uint64_t half = (uint64_t)(us / 2000000ULL);
	return (half < 1) ? 1 : half;
}

#ifndef MCL_ONFAULT
#define MCL_ONFAULT 4
#endif

static void protect_self_oom_and_mlock(const struct pager_paths *paths,
				       bool want_mlock,
				       bool *mlocked_out)
{
	*mlocked_out = false;

	char oom_path[PAGER_PATH_MAX + 32];
	snprintf(oom_path, sizeof(oom_path), "%s/self/oom_score_adj", paths->proc_root);
	int fd = open(oom_path, O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		ssize_t w = write(fd, "-1000\n", 6);
		(void)w;
		close(fd);
	}

	if (want_mlock) {
		/* Pre-fault a small stack cushion before locking current+future pages. */
		volatile unsigned char stack_cushion[16384];
		for (size_t i = 0; i < sizeof(stack_cushion); i += 4096)
			stack_cushion[i] = 0;

		/*
		 * Prefer MCL_ONFAULT so every active page of aurora-pagerd and
		 * any future page faulted in is permanently locked in RAM without
		 * forcing cold unused libc.so pages into RSS on 8 GB systems.
		 */
		int mrc = mlockall(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT);
		if (mrc < 0 && errno == EINVAL)
			mrc = mlockall(MCL_CURRENT | MCL_FUTURE);

		if (mrc == 0) {
			*mlocked_out = true;
		} else {
			fprintf(stderr,
				"aurora-pagerd: note: mlockall unavailable (%s); continuing unlocked\n",
				strerror(errno));
		}
	}
}

static int open_psi_trigger(const struct pager_paths *paths,
			    const char *kind,
			    uint32_t stall_us,
			    uint32_t window_us)
{
	char path[PAGER_PATH_MAX + 32];
	snprintf(path, sizeof(path), "%s/pressure/memory", paths->proc_root);

	int fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return -1;

	/* Regular files (e.g. mock test fixtures) cannot host kernel PSI triggers. */
	struct stat st;
	if (fstat(fd, &st) == 0 && st.st_size > 0) {
		close(fd);
		return -1;
	}

	char trig[64];
	int n = snprintf(trig, sizeof(trig), "%s %u %u", kind, stall_us, window_us);
	if (n <= 0 || (size_t)n >= sizeof(trig)) {
		close(fd);
		return -1;
	}

	if (write(fd, trig, (size_t)n + 1) < 0) {
		/*
		 * Unprivileged PSI monitors require window to be a multiple of
		 * 2 seconds (2000000 us). Retry once with 2s window if EPERM.
		 */
		if (errno == EPERM || errno == EACCES || errno == EINVAL) {
			uint32_t w2 = ((window_us + 1999999U) / 2000000U) * 2000000U;
			if (w2 < 2000000U)
				w2 = 2000000U;
			if (w2 > 10000000U)
				w2 = 10000000U;
			uint32_t s2 = (window_us > 0) ?
				      (uint32_t)(((uint64_t)stall_us * w2) / window_us) :
				      stall_us;
			if (s2 > w2)
				s2 = w2 / 2;
			n = snprintf(trig, sizeof(trig), "%s %u %u", kind, s2, w2);
			if (n > 0 && write(fd, trig, (size_t)n + 1) >= 0)
				return fd;
		}
		close(fd);
		return -1;
	}
	return fd;
}

static void arm_timer_sec(int tfd, uint64_t interval_sec)
{
	if (tfd < 0)
		return;
	if (interval_sec < 1)
		interval_sec = 1;
	struct itimerspec its;
	memset(&its, 0, sizeof(its));
	its.it_value.tv_sec = (time_t)interval_sec;
	its.it_interval.tv_sec = (time_t)interval_sec;
	(void)timerfd_settime(tfd, 0, &its, NULL);
}

static uint64_t choose_timer_interval(enum pager_pressure p,
				      size_t file_count,
				      bool has_zram,
				      bool needs_baseline,
				      uint64_t watchdog_half_sec)
{
	uint64_t sec = 15;
	if (p == PRESSURE_WARN || p == PRESSURE_CRITICAL || needs_baseline)
		sec = 1;
	else if (file_count > 1 || (file_count == 1 && has_zram))
		sec = 5;

	if (watchdog_half_sec > 0 && sec > watchdog_half_sec)
		sec = watchdog_half_sec;
	return sec;
}

static void *shrink_worker_main(void *arg)
{
	struct shrink_job *job = (struct shrink_job *)arg;
	job->result = pager_deactivate_and_remove_swapfile(&job->ops, &job->file);
	uint64_t one = 1;
	ssize_t w = write(job->evfd, &one, sizeof(one));
	(void)w;
	return NULL;
}

static int start_shrink_worker(struct shrink_job *job,
			       const struct pager_fs_ops *ops,
			       const struct pager_managed_file *target,
			       int evfd)
{
	job->ops = *ops;
	job->file = *target;
	job->evfd = evfd;
	job->result = 0;

	pthread_attr_t attr;
	if (pthread_attr_init(&attr) != 0)
		return -ENOMEM;

	/*
	 * Explicit small stack (64 KiB) so mlockall(MCL_FUTURE) does not lock
	 * glibc's default 8 MiB thread stack in RAM.
	 */
	size_t stack_sz = 65536;
#ifdef PTHREAD_STACK_MIN
	if (stack_sz < (size_t)PTHREAD_STACK_MIN)
		stack_sz = (size_t)PTHREAD_STACK_MIN;
#endif
	long ps = sysconf(_SC_PAGESIZE);
	if (ps > 0 && stack_sz < (size_t)ps * 4)
		stack_sz = (size_t)ps * 4;
	(void)pthread_attr_setstacksize(&attr, stack_sz);

	int rc = pthread_create(&job->tid, &attr, shrink_worker_main, job);
	pthread_attr_destroy(&attr);
	if (rc != 0)
		return -rc;
	job->active = true;
	return 0;
}

static void build_runtime_status(struct pager_runtime_status *st,
				 const struct pager_paths *paths,
				 const struct pager_config *cfg,
				 const struct pager_policy_state *pol,
				 const struct pager_enc_info *enc,
				 const struct pager_tuning_report *tuning,
				 const struct pager_metrics *m,
				 const struct pager_managed_file *files,
				 size_t file_count,
				 int64_t start_sec,
				 bool mlocked,
				 bool shrink_in_progress,
				 bool zram_fallback_active,
				 bool zram_fallback_failed,
				 uint64_t total_grows,
				 uint64_t total_shrinks)
{
	memset(st, 0, sizeof(*st));
	st->pressure = pol->pressure;
	snprintf(st->reason, sizeof(st->reason), "%s", pol->reason);
	st->uptime_sec = (m->monotonic_sec >= start_sec) ?
			 (m->monotonic_sec - start_sec) : 0;
	st->normal_duration_sec = (pol->normal_since_sec >= 0 &&
				   m->monotonic_sec >= pol->normal_since_sec) ?
				  (m->monotonic_sec - pol->normal_since_sec) : 0;
	st->page_size = m->page_size;
	(void)pager_read_self_mem(paths, &st->rss_bytes, &st->locked_bytes);
	st->mlocked = mlocked;
	st->shrink_in_progress = shrink_in_progress;
	st->disk_guardrail_hit = pol->disk_guardrail_hit;
	st->swapoff_blocked_oom = pol->swapoff_blocked_oom;
	st->enc = *enc;
	st->tuning = *tuning;
	st->metrics = *m;
	st->file_count = file_count;
	st->total_grows = total_grows;
	st->total_shrinks = total_shrinks;
	for (size_t i = 0; i < file_count && i < PAGER_MAX_SWAPFILES; i++) {
		st->files[i] = files[i];
		st->managed_total_bytes += files[i].size_bytes;
		st->managed_used_bytes += files[i].used_bytes;
	}
	if (m->disk.available) {
		st->disk_floor_bytes = pager_compute_disk_floor_bytes(cfg, m->disk.total_bytes);
		st->disk_swap_budget_bytes = pager_compute_disk_swap_budget_bytes(
			cfg, m, st->managed_total_bytes);
	}
	st->zram_baseline_bytes = pager_compute_zram_baseline_bytes(
		m->mem.mem_total_bytes, m->page_size);
	st->zram_fallback_needed = pager_needs_zram_fallback(
		cfg, m, st->managed_total_bytes, NULL);
	st->zram_fallback_active = zram_fallback_active;
	st->zram_fallback_failed = zram_fallback_failed;
	st->legacy_unencrypted_swap_active = (file_count > 0 && m->disk.encryption_blocked);
	st->legacy_loop_swap_active = pager_swaps_have_legacy_loop(paths, &m->swaps);

	bool has_effective_swap =
		(m->mem.swap_total_bytes > 0) ||
		m->swaps.has_ram_only_zram ||
		(file_count > 0) ||
		(m->zswap.enabled && (m->zswap.backingless || tuning->zswap_backingless));
	st->degraded_no_swap = !has_effective_swap &&
		(m->disk.encryption_blocked || m->disk.read_only ||
		 pager_fs_is_unsupported(m->disk.fs_kind) ||
		 pager_kernel_blocks_zswap(cfg, m) ||
		 pol->disk_guardrail_hit || zram_fallback_failed ||
		 st->zram_fallback_needed);
	if (st->degraded_no_swap) {
		if (pager_kernel_blocks_zswap(cfg, m)) {
			snprintf(st->reason, sizeof(st->reason),
				 "degraded: no active swap (kernel lacks zswap fix; fallback zram unavailable)");
		} else if (m->disk.encryption_blocked) {
			snprintf(st->reason, sizeof(st->reason),
				 "degraded: no active swap (backing filesystem unencrypted; fallback zram unavailable)");
		} else if (m->disk.read_only || pager_fs_is_unsupported(m->disk.fs_kind)) {
			snprintf(st->reason, sizeof(st->reason),
				 "degraded: no active swap (backing filesystem unsupported; fallback zram unavailable)");
		} else {
			snprintf(st->reason, sizeof(st->reason),
				 "degraded: no active swap (disk swap unavailable; fallback zram unavailable)");
		}
	}
}

int pager_daemon_run(const struct pager_paths *paths,
		     const struct pager_config *cfg_in,
		     bool run_once,
		     bool dry_run)
{
	struct pager_config cfg = *cfg_in;
	struct pager_fs_ops fs_ops;
	pager_fs_ops_default(&fs_ops);

	/*
	 * Acquire a single-instance flock before orphan cleanup, swapfile
	 * management, or status socket binding so a second daemon cannot run
	 * side by side with an active instance.
	 */
	int lock_fd = -1;
	if (!run_once) {
		lock_fd = pager_acquire_instance_lock(cfg.run_dir);
		if (lock_fd < 0) {
			if (lock_fd == -EAGAIN) {
				fprintf(stderr,
					"aurora-pagerd: another instance is already running (lock held in %s)\n",
					cfg.run_dir);
			} else {
				fprintf(stderr,
					"aurora-pagerd: failed to acquire instance lock in %s: %s\n",
					cfg.run_dir, strerror(-lock_fd));
			}
			return 1;
		}
	}

	/* Canonicalize swap_dir and inspect backing encryption before metrics/adoption. */
	struct pager_enc_info enc;
	(void)pager_refresh_swap_target(paths, &cfg, &enc);

	bool mlocked = false;
	if (!run_once)
		protect_self_oom_and_mlock(paths, cfg.mlock_daemon, &mlocked);

	int64_t start_sec = monotonic_now_sec();
	struct pager_metrics metrics;
	int rc = pager_collect_metrics(paths, &cfg, start_sec, false, false, &metrics);
	if (rc < 0) {
		fprintf(stderr, "aurora-pagerd: failed to read initial memory metrics: %s\n",
			strerror(-rc));
		if (lock_fd >= 0)
			close(lock_fd);
		return 1;
	}
	metrics.disk.encryption_blocked = !pager_disk_swap_allowed(&cfg, &enc);

	enum pager_fs_kind fs_kind = metrics.disk.fs_kind;
	if (!dry_run) {
		/* Sweep orphaned unmounted swapfile* from prior boots or external `swapoff -a`. */
		int swept = pager_cleanup_orphan_swapfiles(paths, cfg.swap_dir, &metrics.swaps);
		if (swept > 0) {
			fprintf(stderr,
				"aurora-pagerd: reclaimed %d orphaned swapfile(s) from %s\n",
				swept, cfg.swap_dir);
			/* Refresh disk free space before fallback/baseline sizing. */
			(void)pager_read_disk(cfg.swap_dir, &metrics.disk);
			metrics.disk.encryption_blocked = !pager_disk_swap_allowed(&cfg, &enc);
		}
	}

	struct pager_managed_file files[PAGER_MAX_SWAPFILES];
	size_t file_count = pager_adopt_active_swapfiles(cfg.swap_dir,
							 &metrics.swaps,
							 start_sec, files,
							 PAGER_MAX_SWAPFILES);
	uint64_t init_managed_total = 0;
	for (size_t i = 0; i < file_count; i++)
		init_managed_total += files[i].size_bytes;

	if (file_count > 0 && metrics.disk.encryption_blocked) {
		fprintf(stderr,
			"aurora-pagerd: warning: adopted %zu active swapfile(s) on unencrypted "
			"backing filesystem (%s); no new disk swapfiles will be created, and "
			"existing unencrypted swap remains active until swapoff or reboot\n",
			file_count,
			enc.detail[0] ? enc.detail : pager_enc_kind_str(enc.kind));
	}
	if (pager_swaps_have_legacy_loop(paths, &metrics.swaps)) {
		fprintf(stderr,
			"aurora-pagerd: warning: active legacy loop-backed swap detected; "
			"its space and loop-reclaim hang risk remain until swapoff or reboot\n");
	}

	/*
	 * If disk swap is disallowed (older kernel without zswap fix, or
	 * unencrypted/read-only/unsupported swap_dir) or disk headroom above
	 * the free-space reserve cannot match baseline zram capacity, activate
	 * a fallback RAM-only non-zram0 device before tuning and keep zswap
	 * disabled. If fallback activation fails, surface an explicit degraded
	 * no-swap state rather than writing plaintext swap.
	 */
	bool zram_fallback_active = false;
	bool zram_fallback_failed = false;
	uint64_t zram_fallback_bytes = 0;
	if (!dry_run &&
	    pager_needs_zram_fallback(&cfg, &metrics, init_managed_total,
				      &zram_fallback_bytes)) {
		char zdev[PAGER_PATH_MAX + 32];
		int zrc = pager_activate_zram_fallback(paths, &fs_ops, &metrics,
						       zram_fallback_bytes,
						       zdev, sizeof(zdev));
		if (zrc == 0) {
			zram_fallback_active = true;
			zram_fallback_failed = false;
			if (pager_kernel_blocks_zswap(&cfg, &metrics)) {
				fprintf(stderr,
					"aurora-pagerd: kernel '%s' is below %s (zswap fix required); "
					"activated fallback %s and keeping zswap disabled\n",
					metrics.kernel_release[0] ? metrics.kernel_release : "unknown",
					PAGER_ZSWAP_MIN_KERNEL_STR,
					zdev[0] ? zdev : "zram");
			} else if (metrics.disk.encryption_blocked) {
				fprintf(stderr,
					"aurora-pagerd: backing filesystem is unencrypted (%s); "
					"activated fallback %s and keeping zswap disabled\n",
					enc.detail[0] ? enc.detail : pager_enc_kind_str(enc.kind),
					zdev[0] ? zdev : "zram");
			} else {
				uint64_t budget_mib =
					pager_compute_disk_swap_budget_bytes(&cfg, &metrics,
									     init_managed_total) /
					PAGER_MIB;
				fprintf(stderr,
					"aurora-pagerd: disk swap headroom (%llu MiB, fs=%s) below "
					"zram baseline (%llu MiB); activated fallback %s and keeping zswap disabled\n",
					(unsigned long long)budget_mib,
					pager_fs_kind_str(metrics.disk.fs_kind),
					(unsigned long long)(zram_fallback_bytes / PAGER_MIB),
					zdev[0] ? zdev : "zram");
			}
			(void)pager_collect_metrics(paths, &cfg, start_sec,
						    false, false, &metrics);
			metrics.disk.encryption_blocked = !pager_disk_swap_allowed(&cfg, &enc);
		} else {
			zram_fallback_failed = true;
			fprintf(stderr,
				"aurora-pagerd: degraded: disk swap unavailable (%s) and fallback zram "
				"activation (%llu MiB) failed (%s); running without pager-managed swap\n",
				pager_kernel_blocks_zswap(&cfg, &metrics) ? "kernel lacks zswap fix" :
				(metrics.disk.encryption_blocked ? "unencrypted filesystem" : "insufficient headroom"),
				(unsigned long long)(zram_fallback_bytes / PAGER_MIB),
				strerror(-zrc));
		}
	}

	/* Apply capability-based WKdm/zswap/MGLRU/16K VM tuning. */
	struct pager_tuning_report tuning;
	memset(&tuning, 0, sizeof(tuning));
	if (!dry_run) {
		(void)pager_apply_tuning(paths, &cfg, &metrics, &tuning);
		if (tuning.zswap_skipped_for_kernel && !zram_fallback_active) {
			fprintf(stderr,
				"aurora-pagerd: kernel '%s' is below %s (zswap fix required); "
				"keeping zswap disabled and staying on zram\n",
				metrics.kernel_release[0] ? metrics.kernel_release : "unknown",
				PAGER_ZSWAP_MIN_KERNEL_STR);
		} else if (tuning.zswap_skipped_for_zram && !zram_fallback_active) {
			fprintf(stderr,
				"aurora-pagerd: note: skipping zswap because /dev/zram* is active; "
				"stop dev-zram0.swap and systemd-zram-setup@zram0.service to use zswap\n");
		}
	} else {
		tuning.wkdm_available = pager_crypto_has_alg(paths, "wkdm");
		tuning.zstd_available = pager_crypto_has_alg(paths, "zstd");
		tuning.zswap_skipped_for_kernel = pager_kernel_blocks_zswap(&cfg, &metrics);
	}

	/* Refresh metrics after applying tuning so status reflects live state. */
	(void)pager_collect_metrics(paths, &cfg, start_sec, false, false, &metrics);
	metrics.disk.encryption_blocked = !pager_disk_swap_allowed(&cfg, &enc);

	struct pager_policy_state policy;
	pager_policy_init(&policy);

	uint64_t total_grows = 0;
	uint64_t total_shrinks = 0;

	/*
	 * In disk-swap mode, pre-create and activate the baseline swapfile0 at
	 * startup so rapid memory allocations never hit a zero-swap OOM cliff
	 * before PSI triggers fire (and non-backingless zswap has a swap slot
	 * immediately). Skipped when zram fallback or other swap is active.
	 */
	if (!dry_run && !run_once && !zram_fallback_active) {
		/* Re-resolve swap_dir and re-check backing encryption immediately before creation. */
		(void)pager_refresh_swap_target(paths, &cfg, &enc);
		metrics.disk.encryption_blocked = !pager_disk_swap_allowed(&cfg, &enc);
		char zdev[PAGER_PATH_MAX + 32];
		int base_err = 0;
		int brc = pager_ensure_baseline_or_zram_fallback(
			paths, &fs_ops, &cfg, &enc, &metrics, &fs_kind,
			&zram_fallback_active, start_sec, files, &file_count,
			zdev, sizeof(zdev), &base_err);
		if (brc == 1 && file_count > 0) {
			(void)pager_refresh_swap_target(paths, &cfg, &enc);
			const struct pager_managed_file *f0 = &files[file_count - 1];
			policy.last_grow_sec = start_sec;
			total_grows++;
			fprintf(stderr,
				"aurora-pagerd: activated baseline swapfile%d (%llu MiB, prio=%d)\n",
				f0->index,
				(unsigned long long)(f0->size_bytes / PAGER_MIB),
				f0->priority);
			if (pager_collect_metrics(paths, &cfg, start_sec,
						  false, false, &metrics) == 0) {
				metrics.disk.encryption_blocked =
					!pager_disk_swap_allowed(&cfg, &enc);
				pager_sync_managed_files(files, &file_count,
							 &metrics.swaps, -1, dry_run);
			}
		} else if (brc == 2) {
			zram_fallback_failed = false;
			fprintf(stderr,
				"aurora-pagerd: baseline swapfile0 failed (%s); activated fallback %s and disabled zswap\n",
				strerror(-base_err), zdev[0] ? zdev : "zram");
			(void)pager_collect_metrics(paths, &cfg, start_sec,
						    false, false, &metrics);
			(void)pager_apply_tuning(paths, &cfg, &metrics, &tuning);
			(void)pager_collect_metrics(paths, &cfg, start_sec,
						    false, false, &metrics);
			metrics.disk.encryption_blocked = !pager_disk_swap_allowed(&cfg, &enc);
		} else if (brc < 0) {
			zram_fallback_failed = true;
			policy.last_grow_fail_sec = start_sec;
			fprintf(stderr,
				"aurora-pagerd: degraded: failed to activate baseline swapfile0 (%s) and fallback zram\n",
				strerror(-brc));
		}
	}

	struct pager_runtime_status rstatus;
	char status_json[8192];
	int status_json_len = 0;

	/* Evaluate initial state once. */
	struct pager_action init_act;
	pager_policy_evaluate(&policy, &cfg, &metrics, files, file_count, false, &init_act);
	build_runtime_status(&rstatus, paths, &cfg, &policy, &enc, &tuning,
			     &metrics, files, file_count, start_sec,
			     mlocked, false, zram_fallback_active,
			     zram_fallback_failed,
			     total_grows, total_shrinks);
	status_json_len = pager_format_status_json(&rstatus, status_json, sizeof(status_json));
	(void)pager_write_status_file(cfg.run_dir, &rstatus);

	if (run_once) {
		if (status_json_len > 0)
			fputs(status_json, stdout);
		return 0;
	}

	/* Set up epoll event loop (PSI triggers + timerfd + signalfd + socket + eventfd). */
	int epfd = epoll_create1(EPOLL_CLOEXEC);
	if (epfd < 0) {
		fprintf(stderr, "aurora-pagerd: epoll_create1: %s\n", strerror(errno));
		if (lock_fd >= 0)
			close(lock_fd);
		return 1;
	}

	sigset_t sigmask;
	sigemptyset(&sigmask);
	sigaddset(&sigmask, SIGTERM);
	sigaddset(&sigmask, SIGINT);
	sigaddset(&sigmask, SIGHUP);
	sigaddset(&sigmask, SIGUSR1);
	sigprocmask(SIG_BLOCK, &sigmask, NULL);

	int sigfd = signalfd(-1, &sigmask, SFD_NONBLOCK | SFD_CLOEXEC);
	int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
	int evfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int sockfd = pager_open_status_socket(cfg.run_dir);
	int psi_some_fd = open_psi_trigger(paths, "some",
					   cfg.psi_some_stall_us,
					   cfg.psi_some_window_us);
	int psi_full_fd = open_psi_trigger(paths, "full",
					   cfg.psi_full_stall_us,
					   cfg.psi_full_window_us);
	char swaps_watch_path[PAGER_PATH_MAX + 32];
	snprintf(swaps_watch_path, sizeof(swaps_watch_path), "%s/swaps",
		 paths->proc_root);
	int swaps_fd = open(swaps_watch_path, O_RDONLY | O_CLOEXEC);

	struct epoll_event ev;
	if (sigfd >= 0) {
		ev.events = EPOLLIN;
		ev.data.u32 = TAG_SIGNAL;
		(void)epoll_ctl(epfd, EPOLL_CTL_ADD, sigfd, &ev);
	}
	if (tfd >= 0) {
		ev.events = EPOLLIN;
		ev.data.u32 = TAG_TIMER;
		(void)epoll_ctl(epfd, EPOLL_CTL_ADD, tfd, &ev);
	}
	if (evfd >= 0) {
		ev.events = EPOLLIN;
		ev.data.u32 = TAG_SHRINK_DONE;
		(void)epoll_ctl(epfd, EPOLL_CTL_ADD, evfd, &ev);
	}
	if (sockfd >= 0) {
		ev.events = EPOLLIN;
		ev.data.u32 = TAG_STATUS_SOCK;
		(void)epoll_ctl(epfd, EPOLL_CTL_ADD, sockfd, &ev);
	}
	if (psi_some_fd >= 0) {
		ev.events = EPOLLPRI;
		ev.data.u32 = TAG_PSI_SOME;
		if (epoll_ctl(epfd, EPOLL_CTL_ADD, psi_some_fd, &ev) < 0) {
			close(psi_some_fd);
			psi_some_fd = -1;
		}
	}
	if (psi_full_fd >= 0) {
		ev.events = EPOLLPRI;
		ev.data.u32 = TAG_PSI_FULL;
		if (epoll_ctl(epfd, EPOLL_CTL_ADD, psi_full_fd, &ev) < 0) {
			close(psi_full_fd);
			psi_full_fd = -1;
		}
	}
	if (swaps_fd >= 0) {
		ev.events = EPOLLPRI;
		ev.data.u32 = TAG_SWAPS_WATCH;
		if (epoll_ctl(epfd, EPOLL_CTL_ADD, swaps_fd, &ev) < 0) {
			close(swaps_fd);
			swaps_fd = -1;
		}
	}

	uint64_t wd_half = get_watchdog_half_sec();
	bool needs_baseline = pager_needs_baseline_swapfile(&cfg, &metrics, file_count);
	uint64_t cur_interval = choose_timer_interval(policy.pressure, file_count,
						      metrics.swaps.has_zram,
						      needs_baseline, wd_half);
	arm_timer_sec(tfd, cur_interval);

	char ready_msg[256];
	if (rstatus.degraded_no_swap) {
		snprintf(ready_msg, sizeof(ready_msg),
			 "READY=1\nSTATUS=%s", rstatus.reason);
	} else if (zram_fallback_active) {
		snprintf(ready_msg, sizeof(ready_msg),
			 "READY=1\nSTATUS=%s (zram fallback active, %llu MiB)",
			 pager_pressure_str(policy.pressure),
			 (unsigned long long)(metrics.swaps.ram_only_zram_total_bytes / PAGER_MIB));
	} else {
		snprintf(ready_msg, sizeof(ready_msg),
			 "READY=1\nSTATUS=%s (%zu swapfiles, %llu MiB)",
			 pager_pressure_str(policy.pressure), file_count,
			 (unsigned long long)(rstatus.managed_total_bytes / PAGER_MIB));
	}
	sd_notify_send(ready_msg);

	struct shrink_job shrink;
	memset(&shrink, 0, sizeof(shrink));

	bool running = true;
	struct epoll_event events[16];

	while (running) {
		int nfds = epoll_wait(epfd, events, 16, -1);
		if (nfds < 0) {
			if (errno == EINTR)
				continue;
			break;
		}

		bool psi_some_trig = false;
		bool psi_full_trig = false;
		bool need_eval = false;
		bool reload_cfg = false;

		for (int i = 0; i < nfds; i++) {
			uint32_t tag = events[i].data.u32;
			uint32_t mask = events[i].events;

			if (tag == TAG_STATUS_SOCK) {
				if (status_json_len > 0)
					pager_serve_status_client(sockfd, status_json,
								  (size_t)status_json_len);
			} else if (tag == TAG_PSI_SOME) {
				if (mask & (EPOLLERR | EPOLLHUP)) {
					epoll_ctl(epfd, EPOLL_CTL_DEL, psi_some_fd, NULL);
					close(psi_some_fd);
					psi_some_fd = -1;
				} else if (mask & EPOLLPRI) {
					psi_some_trig = true;
					need_eval = true;
				}
			} else if (tag == TAG_PSI_FULL) {
				if (mask & (EPOLLERR | EPOLLHUP)) {
					epoll_ctl(epfd, EPOLL_CTL_DEL, psi_full_fd, NULL);
					close(psi_full_fd);
					psi_full_fd = -1;
				} else if (mask & EPOLLPRI) {
					psi_full_trig = true;
					need_eval = true;
				}
			} else if (tag == TAG_SWAPS_WATCH) {
				if (mask & EPOLLHUP) {
					epoll_ctl(epfd, EPOLL_CTL_DEL, swaps_fd, NULL);
					close(swaps_fd);
					swaps_fd = -1;
				} else if (mask & (EPOLLPRI | EPOLLERR)) {
					need_eval = true;
				}
			} else if (tag == TAG_TIMER) {
				uint64_t exp = 0;
				ssize_t r = read(tfd, &exp, sizeof(exp));
				(void)r;
				need_eval = true;
				if (wd_half > 0)
					sd_notify_send("WATCHDOG=1");
			} else if (tag == TAG_SHRINK_DONE) {
				uint64_t val = 0;
				ssize_t r = read(evfd, &val, sizeof(val));
				(void)r;
				if (shrink.active) {
					pthread_join(shrink.tid, NULL);
					shrink.active = false;
					int64_t now = monotonic_now_sec();
					policy.last_shrink_sec = now;
					if (shrink.result == 0) {
						/* Remove matching managed entry. */
						for (size_t k = 0; k < file_count; k++) {
							if (files[k].index == shrink.file.index) {
								memmove(&files[k], &files[k + 1],
									(file_count - k - 1) * sizeof(files[0]));
								file_count--;
								break;
							}
						}
						total_shrinks++;
						fprintf(stderr,
							"aurora-pagerd: reclaimed swapfile%d (%llu MiB)\n",
							shrink.file.index,
							(unsigned long long)(shrink.file.size_bytes / PAGER_MIB));
					} else {
						fprintf(stderr,
							"aurora-pagerd: swapoff swapfile%d failed (%s); keeping active\n",
							shrink.file.index,
							strerror(-shrink.result));
					}
					need_eval = true;
				}
			} else if (tag == TAG_SIGNAL) {
				struct signalfd_siginfo si;
				while (read(sigfd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
					if (si.ssi_signo == SIGTERM || si.ssi_signo == SIGINT) {
						running = false;
					} else if (si.ssi_signo == SIGHUP) {
						reload_cfg = true;
						need_eval = true;
					} else if (si.ssi_signo == SIGUSR1) {
						need_eval = true;
					}
				}
			}
		}

		if (!running)
			break;

		if (reload_cfg) {
			struct pager_config fresh;
			pager_config_defaults(&fresh);
			snprintf(fresh.swap_dir, sizeof(fresh.swap_dir), "%s", cfg.swap_dir);
			snprintf(fresh.run_dir, sizeof(fresh.run_dir), "%s", cfg.run_dir);
			if (pager_config_load(&fresh, paths->conf_path) == 0)
				cfg = fresh;
			(void)pager_refresh_swap_target(paths, &cfg, &enc);
			if (!dry_run)
				(void)pager_apply_tuning(paths, &cfg, &metrics, &tuning);
		}

		if (!need_eval)
			continue;

		int64_t now = monotonic_now_sec();
		if (pager_collect_metrics(paths, &cfg, now, psi_some_trig,
					  psi_full_trig, &metrics) < 0)
			continue;
		metrics.disk.encryption_blocked = !pager_disk_swap_allowed(&cfg, &enc);

		size_t prev_file_count = file_count;
		pager_sync_managed_files(files, &file_count, &metrics.swaps,
					 shrink.active ? shrink.file.index : -1,
					 dry_run);
		if (file_count < prev_file_count) {
			(void)pager_read_disk(cfg.swap_dir, &metrics.disk);
			metrics.disk.encryption_blocked = !pager_disk_swap_allowed(&cfg, &enc);
		}
		if (zram_fallback_active && !metrics.swaps.has_ram_only_zram)
			zram_fallback_active = false;

		enum pager_pressure prev_p = policy.pressure;
		struct pager_action act;
		pager_policy_evaluate(&policy, &cfg, &metrics, files, file_count,
				      shrink.active, &act);

		if (act.kind == ACTION_GROW && !dry_run) {
			int grow_err = 0;
			/*
			 * Re-resolve canonical swap_dir and re-detect backing
			 * encryption right before preparing or creating the
			 * swapfile so runtime config or mount changes never
			 * touch an unencrypted filesystem.
			 */
			(void)pager_refresh_swap_target(paths, &cfg, &enc);
			metrics.disk.encryption_blocked = !pager_disk_swap_allowed(&cfg, &enc);
			if (metrics.disk.encryption_blocked) {
				grow_err = -EOPNOTSUPP;
				policy.last_grow_fail_sec = now;
				fprintf(stderr,
					"aurora-pagerd: refusing disk swapfile on unencrypted filesystem (%s)\n",
					enc.detail[0] ? enc.detail : pager_enc_kind_str(enc.kind));
			} else {
				int drc = pager_ensure_swap_dir(&fs_ops, cfg.swap_dir, &fs_kind);
				if (drc == 0) {
					struct pager_managed_file created;
					int crc = pager_create_and_activate_swapfile(
						paths, &fs_ops, &cfg, &enc, fs_kind,
						act.target_index, act.size_bytes,
						metrics.page_size, now, &created);
					if (crc == 0 && file_count < PAGER_MAX_SWAPFILES) {
						files[file_count++] = created;
						policy.last_grow_sec = now;
						total_grows++;
						fprintf(stderr,
							"aurora-pagerd: activated swapfile%d (%llu MiB, prio=%d): %s\n",
							created.index,
							(unsigned long long)(created.size_bytes / PAGER_MIB),
							created.priority,
							act.reason);
						if (pager_collect_metrics(paths, &cfg, now,
									  false, false, &metrics) == 0) {
							metrics.disk.encryption_blocked =
								!pager_disk_swap_allowed(&cfg, &enc);
							pager_sync_managed_files(files, &file_count,
										 &metrics.swaps, -1, dry_run);
						}
					} else {
						grow_err = (crc < 0) ? crc : -ENOSPC;
						policy.last_grow_fail_sec = now;
						fprintf(stderr,
							"aurora-pagerd: failed to create swapfile%d (%llu MiB): %s\n",
							act.target_index,
							(unsigned long long)(act.size_bytes / PAGER_MIB),
							strerror(-grow_err));
					}
				} else {
					grow_err = drc;
					policy.last_grow_fail_sec = now;
					fprintf(stderr,
						"aurora-pagerd: failed to prepare %s: %s\n",
						cfg.swap_dir, strerror(-drc));
				}
			}

			/*
			 * If creating the first swapfile failed while the system has
			 * zero active swap, attempt fallback RAM-only zram with
			 * zswap disabled; surface degraded state if that fails.
			 */
			if (grow_err < 0 && file_count == 0 && !metrics.swaps.has_ram_only_zram &&
			    metrics.mem.swap_total_bytes == 0) {
				char zdev[PAGER_PATH_MAX + 32];
				if (pager_activate_zram_fallback(paths, &fs_ops, &metrics, 0,
								 zdev, sizeof(zdev)) == 0) {
					zram_fallback_active = true;
					zram_fallback_failed = false;
					fprintf(stderr,
						"aurora-pagerd: swapfile%d failed (%s) with zero active swap; "
						"activated fallback %s and disabled zswap\n",
						act.target_index, strerror(-grow_err),
						zdev[0] ? zdev : "zram");
					(void)pager_collect_metrics(paths, &cfg, now,
								    false, false, &metrics);
					(void)pager_apply_tuning(paths, &cfg, &metrics, &tuning);
					(void)pager_collect_metrics(paths, &cfg, now,
								    false, false, &metrics);
					metrics.disk.encryption_blocked =
						!pager_disk_swap_allowed(&cfg, &enc);
				} else {
					zram_fallback_failed = true;
				}
			}
		} else if (act.kind == ACTION_SHRINK && !dry_run && !shrink.active &&
			   file_count > 0) {
			const struct pager_managed_file *top = &files[file_count - 1];
			int src = start_shrink_worker(&shrink, &fs_ops, top, evfd);
			if (src == 0) {
				fprintf(stderr,
					"aurora-pagerd: shrinking swapfile%d (%llu MiB): %s\n",
					top->index,
					(unsigned long long)(top->size_bytes / PAGER_MIB),
					act.reason);
			} else {
				policy.last_shrink_sec = now;
				fprintf(stderr,
					"aurora-pagerd: failed to spawn shrink worker: %s\n",
					strerror(-src));
			}
		} else if (!dry_run && !zram_fallback_active && file_count == 0 &&
			   !metrics.swaps.has_ram_only_zram && metrics.mem.swap_total_bytes == 0 &&
			   !(metrics.zswap.enabled && metrics.zswap.backingless) &&
			   (policy.disk_guardrail_hit ||
			    pager_needs_zram_fallback(&cfg, &metrics, 0, NULL)) &&
			   (policy.last_grow_fail_sec < 0 ||
			    now - policy.last_grow_fail_sec >= (int64_t)cfg.grow_cooldown_sec)) {
			char zdev[PAGER_PATH_MAX + 32];
			int zrc = pager_activate_zram_fallback(paths, &fs_ops, &metrics, 0,
							       zdev, sizeof(zdev));
			if (zrc == 0) {
				zram_fallback_active = true;
				zram_fallback_failed = false;
				fprintf(stderr,
					"aurora-pagerd: swapfile unavailable (%s) with zero active swap; "
					"activated fallback %s and disabled zswap\n",
					pager_kernel_blocks_zswap(&cfg, &metrics) ? "kernel lacks zswap fix" :
					(metrics.disk.encryption_blocked ? "unencrypted filesystem" :
					(metrics.disk.read_only ? "read-only filesystem" : "disk guardrail")),
					zdev[0] ? zdev : "zram");
				(void)pager_collect_metrics(paths, &cfg, now,
							    false, false, &metrics);
				(void)pager_apply_tuning(paths, &cfg, &metrics, &tuning);
				(void)pager_collect_metrics(paths, &cfg, now,
							    false, false, &metrics);
				metrics.disk.encryption_blocked = !pager_disk_swap_allowed(&cfg, &enc);
			} else {
				zram_fallback_failed = true;
				policy.last_grow_fail_sec = now;
			}
		}

		bool prev_degraded = rstatus.degraded_no_swap;
		build_runtime_status(&rstatus, paths, &cfg, &policy, &enc, &tuning,
				     &metrics, files, file_count, start_sec,
				     mlocked, shrink.active, zram_fallback_active,
				     zram_fallback_failed,
				     total_grows, total_shrinks);
		status_json_len = pager_format_status_json(&rstatus, status_json,
							   sizeof(status_json));
		(void)pager_write_status_file(cfg.run_dir, &rstatus);

		bool next_needs_baseline =
			pager_needs_baseline_swapfile(&cfg, &metrics, file_count);
		uint64_t next_interval = choose_timer_interval(policy.pressure,
							       file_count,
							       metrics.swaps.has_ram_only_zram,
							       next_needs_baseline,
							       wd_half);
		if (next_interval != cur_interval) {
			cur_interval = next_interval;
			arm_timer_sec(tfd, cur_interval);
		}

		if (policy.pressure != prev_p || act.kind != ACTION_NONE ||
		    rstatus.degraded_no_swap != prev_degraded) {
			if (rstatus.degraded_no_swap) {
				snprintf(ready_msg, sizeof(ready_msg),
					 "STATUS=%s", rstatus.reason);
			} else if (zram_fallback_active) {
				snprintf(ready_msg, sizeof(ready_msg),
					 "STATUS=%s (zram fallback active, %llu MiB)",
					 pager_pressure_str(policy.pressure),
					 (unsigned long long)(metrics.swaps.ram_only_zram_total_bytes / PAGER_MIB));
			} else {
				snprintf(ready_msg, sizeof(ready_msg),
					 "STATUS=%s (%zu swapfiles, %llu MiB)",
					 pager_pressure_str(policy.pressure), file_count,
					 (unsigned long long)(rstatus.managed_total_bytes / PAGER_MIB));
			}
			sd_notify_send(ready_msg);
		}
	}

	sd_notify_send("STOPPING=1");

	if (shrink.active) {
		pthread_join(shrink.tid, NULL);
		shrink.active = false;
	}

	if (sockfd >= 0) {
		close(sockfd);
		char sock_path[PAGER_PATH_MAX + 32];
		snprintf(sock_path, sizeof(sock_path), "%s/status.sock", cfg.run_dir);
		(void)unlink(sock_path);
	}
	if (psi_some_fd >= 0)
		close(psi_some_fd);
	if (psi_full_fd >= 0)
		close(psi_full_fd);
	if (swaps_fd >= 0)
		close(swaps_fd);
	if (evfd >= 0)
		close(evfd);
	if (tfd >= 0)
		close(tfd);
	if (sigfd >= 0)
		close(sigfd);
	close(epfd);
	if (lock_fd >= 0)
		close(lock_fd);
	return 0;
}
