/* SPDX-License-Identifier: MIT */
/*
 * macOS-style memory pressure state machine, stepped dynamic swapfile growth,
 * strict disk free-space guardrails, and OOM-safe hysteresis shrink policy.
 *
 * Pure deterministic logic with no direct I/O so every transition and edge
 * case is exhaustively unit-testable.
 */
#define _GNU_SOURCE
#include "pager.h"

#include <stdio.h>
#include <string.h>

void pager_policy_init(struct pager_policy_state *st)
{
	memset(st, 0, sizeof(*st));
	st->pressure = PRESSURE_NORMAL;
	st->normal_since_sec = -1;
	st->last_grow_sec = -1000000;
	st->last_grow_fail_sec = -1000000;
	st->last_shrink_sec = -1000000;
	snprintf(st->reason, sizeof(st->reason), "startup");
}

static uint64_t zswap_total_rejects(const struct pager_zswap_metrics *z)
{
	return z->reject_reclaim_fail +
	       z->reject_compress_fail +
	       z->reject_compress_poor +
	       z->reject_alloc_fail +
	       z->reject_kmemcache_fail;
}

static uint64_t zswap_max_pool_bytes(const struct pager_metrics *m)
{
	if (!m->zswap.enabled || m->mem.mem_total_bytes == 0)
		return 0;
	unsigned int pct = m->zswap.max_pool_percent;
	if (pct == 0)
		pct = 20;
	return (m->mem.mem_total_bytes / 100ULL) * (uint64_t)pct;
}

/*
 * Verify that calling swapoff() on top_file cannot drive the system into OOM.
 * Linux's try_to_unuse() brings every swapped-out page on top_file back into
 * RAM before releasing the swap area, so MemAvailable MUST exceed top_file's
 * used bytes plus a strict RAM headroom margin.
 */
bool pager_can_swapoff_safely(const struct pager_config *cfg,
			      const struct pager_metrics *m,
			      const struct pager_managed_file *top_file,
			      uint64_t total_managed_bytes)
{
	if (!cfg || !m || !top_file)
		return false;

	/* Never initiate swapoff while active memory stalls are occurring. */
	if (m->psi.available &&
	    (m->psi.some_avg10 >= 2.0 || m->psi.full_avg10 >= 0.5))
		return false;

	uint64_t used = top_file->used_bytes;

	uint64_t pct_headroom = (m->mem.mem_total_bytes / 100ULL) *
				(uint64_t)cfg->swapoff_headroom_pct;
	uint64_t min_headroom = cfg->swapoff_min_headroom_mib * PAGER_MIB;
	uint64_t ram_headroom = (pct_headroom > min_headroom) ?
				pct_headroom : min_headroom;

	/* Even when a swapfile is completely empty, require half headroom. */
	if (used == 0)
		return m->mem.mem_available_bytes >= (ram_headroom / 2);

	/*
	 * Strict OOM guard: MemAvailable must comfortably absorb every page
	 * swapped out on this file with ram_headroom left over.
	 */
	if (m->mem.mem_available_bytes < used + ram_headroom)
		return false;

	/*
	 * Also verify that remaining swap (or total swap usage ratio) stays
	 * comfortably below shrink_swap_pct after removing this file.
	 */
	uint64_t total_swap = m->mem.swap_total_bytes;
	uint64_t swap_used = (total_swap > m->mem.swap_free_bytes) ?
			     (total_swap - m->mem.swap_free_bytes) : 0;

	if (total_swap > 0) {
		double used_pct = ((double)swap_used * 100.0) / (double)total_swap;
		if (used_pct > (double)cfg->shrink_swap_pct)
			return false;
	}

	/*
	 * If zswap is active and holding compressed pages backed by disk swap
	 * (non-backingless), ensure removing the last managed swapfile doesn't
	 * force more zswap-stored pages back into RAM than MemAvailable can hold.
	 */
	if (m->zswap.enabled && !m->zswap.backingless &&
	    total_managed_bytes <= top_file->size_bytes &&
	    m->swaps.external_swap_free_bytes == 0) {
		uint64_t zswap_uncomp = m->zswap.stored_pages * m->page_size;
		uint64_t worst_case = (zswap_uncomp > used) ? zswap_uncomp : used;
		if (m->mem.mem_available_bytes < worst_case + ram_headroom)
			return false;
	}

	return true;
}

void pager_policy_evaluate(struct pager_policy_state *st,
			   const struct pager_config *cfg,
			   const struct pager_metrics *m,
			   const struct pager_managed_file *files,
			   size_t file_count,
			   bool shrink_in_progress,
			   struct pager_action *action)
{
	memset(action, 0, sizeof(*action));
	action->kind = ACTION_NONE;
	action->target_index = -1;

	st->disk_guardrail_hit = false;
	st->swapoff_blocked_oom = false;

	/* 1. Compute zswap deltas & fullness. */
	uint64_t cur_rejects = zswap_total_rejects(&m->zswap);
	uint64_t reject_delta = 0;
	uint64_t limit_delta = 0;
	uint64_t wb_delta = 0;

	if (st->has_prev_zswap && m->zswap.debugfs_present) {
		if (cur_rejects >= st->prev_rejects)
			reject_delta = cur_rejects - st->prev_rejects;
		if (m->zswap.pool_limit_hit >= st->prev_pool_limit_hit)
			limit_delta = m->zswap.pool_limit_hit - st->prev_pool_limit_hit;
		if (m->zswap.written_back_pages >= st->prev_written_back)
			wb_delta = m->zswap.written_back_pages - st->prev_written_back;
	}
	if (m->zswap.debugfs_present) {
		st->has_prev_zswap = true;
		st->prev_rejects = cur_rejects;
		st->prev_pool_limit_hit = m->zswap.pool_limit_hit;
		st->prev_written_back = m->zswap.written_back_pages;
	}
	st->last_reject_delta = reject_delta;
	st->last_written_back_delta = wb_delta;

	uint64_t zswap_max = zswap_max_pool_bytes(m);
	double zswap_fill_pct = 0.0;
	if (zswap_max > 0 && m->zswap.pool_total_size > 0) {
		zswap_fill_pct = ((double)m->zswap.pool_total_size * 100.0) /
				 (double)zswap_max;
	}
	st->zswap_pool_fill_pct = zswap_fill_pct;

	double avail_pct = 100.0;
	if (m->mem.mem_total_bytes > 0) {
		avail_pct = ((double)m->mem.mem_available_bytes * 100.0) /
			    (double)m->mem.mem_total_bytes;
	}

	uint64_t swap_total = m->mem.swap_total_bytes;
	uint64_t swap_free = m->mem.swap_free_bytes;
	uint64_t swap_used = (swap_total > swap_free) ? (swap_total - swap_free) : 0;
	double swap_used_pct = 0.0;
	if (swap_total > 0)
		swap_used_pct = ((double)swap_used * 100.0) / (double)swap_total;
	st->swap_used_pct = swap_used_pct;

	/* 2. Classify macOS-style memory pressure state with de-escalation hysteresis. */
	bool crit = false;
	bool warn = false;
	const char *why = "steady";

	if (m->psi_full_triggered) {
		crit = true;
		why = "psi full trigger";
	} else if (m->psi.available && m->psi.full_avg10 >= cfg->crit_psi_full_pct) {
		crit = true;
		why = "psi full avg10 high";
	} else if (m->psi.available && m->psi.some_avg10 >= cfg->crit_psi_some_pct) {
		crit = true;
		why = "psi some avg10 critical";
	} else if (avail_pct <= (double)cfg->crit_avail_pct) {
		crit = true;
		why = "MemAvailable critical";
	} else if (zswap_fill_pct >= (double)cfg->zswap_crit_pct &&
		   swap_free < 256ULL * PAGER_MIB) {
		crit = true;
		why = "zswap pool full with low swap free";
	} else if (swap_total > 0 && swap_used_pct >= 90.0 &&
		   swap_free < 256ULL * PAGER_MIB) {
		crit = true;
		why = "swap nearly exhausted";
	}

	if (!crit) {
		if (m->psi_some_triggered) {
			warn = true;
			why = "psi some trigger";
		} else if (m->psi.available && m->psi.some_avg10 >= cfg->warn_psi_some_pct) {
			warn = true;
			why = "psi some avg10 elevated";
		} else if (avail_pct <= (double)cfg->warn_avail_pct) {
			warn = true;
			why = "MemAvailable low";
		} else if (zswap_fill_pct >= (double)cfg->zswap_warn_pct) {
			warn = true;
			why = "zswap pool nearing max_pool_percent";
		} else if (limit_delta > 0) {
			warn = true;
			why = "zswap pool_limit_hit rising";
		} else if (cfg->zswap_reject_burst > 0 &&
			   reject_delta >= cfg->zswap_reject_burst) {
			warn = true;
			why = "zswap incompressible rejects rising";
		} else if (wb_delta >= cfg->zswap_reject_burst &&
			   cfg->zswap_reject_burst > 0) {
			warn = true;
			why = "zswap writeback rising";
		} else if (swap_total > 0 && swap_used_pct >= (double)cfg->swap_warn_pct) {
			warn = true;
			why = "swap usage elevated";
		}
	}

	enum pager_pressure next_p = PRESSURE_NORMAL;
	if (crit) {
		next_p = PRESSURE_CRITICAL;
	} else if (warn) {
		next_p = PRESSURE_WARN;
	} else {
		/* Hysteresis band to avoid rapid state oscillation. */
		if (st->pressure == PRESSURE_CRITICAL) {
			bool still_high = (m->psi.available &&
					   (m->psi.some_avg10 >= cfg->crit_psi_some_pct * 0.7 ||
					    m->psi.full_avg10 >= cfg->crit_psi_full_pct * 0.4)) ||
					  avail_pct < (double)cfg->crit_avail_pct + 3.0;
			next_p = still_high ? PRESSURE_CRITICAL : PRESSURE_WARN;
			if (next_p == PRESSURE_WARN)
				why = "recovering from critical";
		} else if (st->pressure == PRESSURE_WARN) {
			bool still_warm = (m->psi.available &&
					   (m->psi.some_avg10 >= cfg->warn_psi_some_pct * 0.5 ||
					    m->psi.full_avg10 >= 1.0)) ||
					  avail_pct < (double)cfg->warn_avail_pct + 5.0 ||
					  zswap_fill_pct >= (double)cfg->zswap_warn_pct * 0.8 ||
					  (swap_total > 0 &&
					   swap_used_pct >= (double)cfg->swap_warn_pct * 0.8);
			next_p = still_warm ? PRESSURE_WARN : PRESSURE_NORMAL;
			why = still_warm ? "warn hysteresis hold" : "returned to normal";
		} else {
			next_p = PRESSURE_NORMAL;
			why = "normal";
		}
	}

	st->pressure = next_p;
	snprintf(st->reason, sizeof(st->reason), "%s", why);

	if (next_p == PRESSURE_NORMAL) {
		if (st->normal_since_sec < 0)
			st->normal_since_sec = m->monotonic_sec;
	} else {
		st->normal_since_sec = -1;
	}

	/* Sum currently managed swapfile capacity. */
	uint64_t managed_total = 0;
	int next_index = 0;
	for (size_t i = 0; i < file_count; i++) {
		managed_total += files[i].size_bytes;
		if (files[i].index >= next_index)
			next_index = files[i].index + 1;
	}

	/* 3. Decide whether to GROW backing swap on demand. */
	if (next_p == PRESSURE_WARN || next_p == PRESSURE_CRITICAL) {
		bool need_grow = false;
		const char *grow_why = why;

		bool zswap_reject_burst =
			(cfg->zswap_reject_burst > 0 &&
			 reject_delta >= cfg->zswap_reject_burst);

		bool zswap_needs_backing =
			m->zswap.enabled &&
			(zswap_fill_pct >= (double)cfg->zswap_warn_pct ||
			 limit_delta > 0 ||
			 zswap_reject_burst ||
			 (cfg->zswap_reject_burst > 0 && wb_delta >= cfg->zswap_reject_burst));

		if (file_count == 0) {
			bool only_zram = (swap_total > 0 &&
					  m->swaps.has_zram &&
					  swap_total <= m->swaps.zram_total_bytes);
			if (swap_total == 0) {
				need_grow = true;
				grow_why = "no active swap under memory pressure";
			} else if (zswap_needs_backing) {
				need_grow = true;
				grow_why = "zswap pool pressure requires disk backing";
			} else if (swap_used_pct >= (double)cfg->swap_grow_pct) {
				need_grow = true;
				grow_why = "existing swap nearing capacity";
			} else if (next_p == PRESSURE_CRITICAL &&
				   (only_zram || swap_used_pct >= 50.0 ||
				    swap_free < 512ULL * PAGER_MIB)) {
				need_grow = true;
				grow_why = "critical memory pressure";
			}
		} else {
			uint64_t next_chunk = pager_compute_chunk_bytes(cfg,
									(unsigned int)file_count,
									m->page_size);
			uint64_t min_headroom = next_chunk / 4;
			if (min_headroom < 512ULL * PAGER_MIB)
				min_headroom = 512ULL * PAGER_MIB;

			if (swap_used_pct >= (double)cfg->swap_grow_pct ||
			    swap_free < min_headroom ||
			    (next_p == PRESSURE_CRITICAL && swap_used_pct >= 60.0) ||
			    (zswap_needs_backing && swap_free < min_headroom)) {
				need_grow = true;
				grow_why = "swap headroom exhausted under pressure";
			}
		}

		/*
		 * Bypass grow_cooldown_sec immediately under critical memory
		 * pressure (critical PSI, emergency low MemAvailable, or nearly
		 * exhausted swap) or a zswap incompressible reject burst so
		 * rapid floods cannot lose a sub-second OOM race waiting to
		 * activate the next swapfile. Retain a short failure backoff
		 * (capped at 1s under bypass) to prevent tight retry loops on
		 * ENOSPC/I/O failures.
		 */
		bool bypass_cooldown = (next_p == PRESSURE_CRITICAL) ||
				       zswap_reject_burst ||
				       (file_count == 0 && swap_total == 0);
		int64_t cooldown = bypass_cooldown ? 0 : (int64_t)cfg->grow_cooldown_sec;
		int64_t fail_cooldown = (int64_t)cfg->grow_cooldown_sec;
		if (bypass_cooldown && fail_cooldown > 1)
			fail_cooldown = 1;
		bool cooled = (m->monotonic_sec - st->last_grow_sec >= cooldown) &&
			      (m->monotonic_sec - st->last_grow_fail_sec >= fail_cooldown);

		if (need_grow && cooled && !shrink_in_progress &&
		    file_count < cfg->max_files &&
		    next_index < PAGER_MAX_SWAPFILES) {
			if (pager_kernel_blocks_zswap(cfg, m)) {
				snprintf(st->reason, sizeof(st->reason),
					 "%.56s (kernel lacks zswap fix; staying on zram)",
					 grow_why);
				return;
			}
			if (m->disk.encryption_blocked) {
				st->disk_guardrail_hit = true;
				snprintf(st->reason, sizeof(st->reason),
					 "%.64s (backing filesystem is unencrypted; zram fallback)",
					 grow_why);
				return;
			}
			if (m->disk.available &&
			    (pager_fs_is_unsupported(m->disk.fs_kind) || m->disk.read_only)) {
				st->disk_guardrail_hit = true;
				snprintf(st->reason, sizeof(st->reason),
					 "%.64s (backing filesystem %s is %s)",
					 grow_why, pager_fs_kind_str(m->disk.fs_kind),
					 m->disk.read_only ? "read-only" :
					 (pager_fs_is_ram_backed(m->disk.fs_kind) ?
					  "RAM-backed" : "unsupported"));
				return;
			}
			uint64_t max_swap = pager_compute_max_swap_bytes(cfg, m->mem.mem_total_bytes);
			if (managed_total < max_swap) {
				uint64_t want = pager_compute_chunk_bytes(cfg,
									  (unsigned int)file_count,
									  m->page_size);
				uint64_t rem_cap = max_swap - managed_total;
				if (want > rem_cap)
					want = rem_cap;

				/* Strict disk free-space guardrail: max(min_free_mib, min_free_percent%). */
				uint64_t min_chunk = cfg->min_chunk_mib * PAGER_MIB;
				if (m->disk.available) {
					uint64_t floor_bytes =
						pager_compute_disk_floor_bytes(cfg, m->disk.total_bytes);
					uint64_t budget = (m->disk.avail_bytes > floor_bytes) ?
							  (m->disk.avail_bytes - floor_bytes) : 0;
					if (want > budget) {
						want = budget;
						st->disk_guardrail_hit = true;
					}
				}

				if (m->page_size > 0)
					want = (want / m->page_size) * m->page_size;

				if (want >= min_chunk) {
					action->kind = ACTION_GROW;
					action->size_bytes = want;
					action->target_index = next_index;
					snprintf(action->reason, sizeof(action->reason),
						 "%s", grow_why);
					return;
				}
				if (st->disk_guardrail_hit) {
					snprintf(st->reason, sizeof(st->reason),
						 "%s (disk free-space guardrail)", grow_why);
				}
			}
		}
		return;
	}

	/*
	 * 3b. Even at PRESSURE_NORMAL, maintain at least one baseline swapfile
	 * in disk-swap mode when no other swap is active (e.g. after external
	 * `swapoff -a`) so rapid allocations cannot hit a zero-swap OOM cliff
	 * before PSI triggers fire.
	 */
	if (pager_needs_baseline_swapfile(cfg, m, file_count) && !shrink_in_progress &&
	    next_index < PAGER_MAX_SWAPFILES) {
		int64_t cooldown = (int64_t)cfg->grow_cooldown_sec;
		/*
		 * Only throttle after a failed grow attempt so external
		 * `swapoff -a` right after startup recovers swapfile0
		 * immediately without waiting for grow_cooldown_sec.
		 */
		bool fail_cooled = (st->last_grow_fail_sec < 0) ||
				   (m->monotonic_sec - st->last_grow_fail_sec >= cooldown);
		if (fail_cooled) {
			uint64_t want = pager_compute_initial_swapfile_bytes(cfg, m);
			if (want > 0) {
				action->kind = ACTION_GROW;
				action->size_bytes = want;
				action->target_index = next_index;
				snprintf(action->reason, sizeof(action->reason),
					 "baseline swapfile required (no active swap)");
				return;
			}
			if (m->disk.available) {
				st->disk_guardrail_hit = true;
				snprintf(st->reason, sizeof(st->reason),
					 "normal (baseline swapfile blocked by disk guardrail)");
			}
		}
		return;
	}

	/* 4. Pressure is NORMAL: check hysteresis window & OOM safety to SHRINK. */
	size_t min_files = pager_min_managed_files(m);
	if (file_count <= min_files || shrink_in_progress)
		return;

	int64_t normal_elapsed = (st->normal_since_sec >= 0) ?
				 (m->monotonic_sec - st->normal_since_sec) : 0;

	/*
	 * If disk free space dropped below the guardrail floor while pressure is
	 * normal, shrink after a shortened 30s stability window to return SSD space.
	 */
	uint32_t required_hysteresis = cfg->shrink_hysteresis_sec;
	if (m->disk.available) {
		uint64_t floor_bytes = pager_compute_disk_floor_bytes(cfg, m->disk.total_bytes);
		if (m->disk.avail_bytes < floor_bytes && required_hysteresis > 30)
			required_hysteresis = 30;
	}

	if (normal_elapsed < (int64_t)required_hysteresis)
		return;
	if (m->monotonic_sec - st->last_shrink_sec < (int64_t)cfg->shrink_cooldown_sec)
		return;

	const struct pager_managed_file *top = &files[file_count - 1];
	if (!pager_can_swapoff_safely(cfg, m, top, managed_total)) {
		st->swapoff_blocked_oom = true;
		snprintf(st->reason, sizeof(st->reason),
			 "normal (swapoff deferred: insufficient RAM headroom)");
		return;
	}

	action->kind = ACTION_SHRINK;
	action->target_index = top->index;
	action->size_bytes = top->size_bytes;
	snprintf(action->reason, sizeof(action->reason),
		 "normal for %llds; reclaiming swapfile%d",
		 (long long)normal_elapsed, top->index);
}
