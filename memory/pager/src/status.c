/* SPDX-License-Identifier: MIT */
/*
 * Runtime status publication (atomic JSON state file + non-blocking AF_UNIX
 * stream socket) and lightweight CLI status query client.
 */
#define _GNU_SOURCE
#include "pager.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static void json_escape(const char *in, char *out, size_t outsz)
{
	size_t j = 0;
	for (size_t i = 0; in && in[i] && j + 2 < outsz; i++) {
		unsigned char c = (unsigned char)in[i];
		if (c == '"' || c == '\\') {
			out[j++] = '\\';
			out[j++] = (char)c;
		} else if (c >= 0x20) {
			out[j++] = (char)c;
		}
	}
	out[j] = '\0';
}

int pager_format_status_json(const struct pager_runtime_status *st,
			     char *buf, size_t bufsz)
{
	char esc_reason[256];
	char esc_krel[160];
	char esc_enc_src[PAGER_PATH_MAX + 64];
	char esc_enc_det[256];
	char esc_comp[128];
	char esc_fb[128];

	json_escape(st->reason, esc_reason, sizeof(esc_reason));
	json_escape(st->metrics.kernel_release, esc_krel, sizeof(esc_krel));
	json_escape(st->enc.mount_source, esc_enc_src, sizeof(esc_enc_src));
	json_escape(st->enc.detail, esc_enc_det, sizeof(esc_enc_det));
	json_escape(st->metrics.zswap.compressor[0] ?
		    st->metrics.zswap.compressor : st->tuning.active_compressor,
		    esc_comp, sizeof(esc_comp));
	json_escape(st->metrics.zswap.fallback_compressor[0] ?
		    st->metrics.zswap.fallback_compressor : st->tuning.active_fallback,
		    esc_fb, sizeof(esc_fb));

	int n = snprintf(buf, bufsz,
		"{\n"
		"  \"version\": \"%s\",\n"
		"  \"pressure\": \"%s\",\n"
		"  \"reason\": \"%s\",\n"
		"  \"uptime_sec\": %lld,\n"
		"  \"normal_duration_sec\": %lld,\n"
		"  \"page_size\": %llu,\n"
		"  \"daemon\": {\n"
		"    \"rss_bytes\": %llu,\n"
		"    \"locked_bytes\": %llu,\n"
		"    \"mlocked\": %s,\n"
		"    \"shrink_in_progress\": %s,\n"
		"    \"total_grows\": %llu,\n"
		"    \"total_shrinks\": %llu\n"
		"  },\n"
		"  \"memory\": {\n"
		"    \"total_bytes\": %llu,\n"
		"    \"available_bytes\": %llu,\n"
		"    \"swap_total_bytes\": %llu,\n"
		"    \"swap_free_bytes\": %llu,\n"
		"    \"has_zram\": %s,\n"
		"    \"has_ram_only_zram\": %s,\n"
		"    \"zram_has_writeback\": %s,\n"
		"    \"zram_baseline_bytes\": %llu,\n"
		"    \"zram_fallback_needed\": %s,\n"
		"    \"zram_fallback_active\": %s,\n"
		"    \"zram_fallback_failed\": %s,\n"
		"    \"degraded_no_swap\": %s\n"
		"  },\n"
		"  \"psi\": {\n"
		"    \"available\": %s,\n"
		"    \"some_avg10\": %.2f,\n"
		"    \"some_avg60\": %.2f,\n"
		"    \"full_avg10\": %.2f,\n"
		"    \"full_avg60\": %.2f\n"
		"  },\n"
		"  \"zswap\": {\n"
		"    \"enabled\": %s,\n"
		"    \"kernel_release\": \"%s\",\n"
		"    \"min_kernel_release\": \"%s\",\n"
		"    \"kernel_supported\": %s,\n"
		"    \"skipped_for_kernel\": %s,\n"
		"    \"skipped_for_zram\": %s,\n"
		"    \"backingless\": %s,\n"
		"    \"shrinker_enabled\": %s,\n"
		"    \"wkdm_available\": %s,\n"
		"    \"compressor\": \"%s\",\n"
		"    \"fallback_compressor\": \"%s\",\n"
		"    \"max_pool_percent\": %u,\n"
		"    \"pool_total_size\": %llu,\n"
		"    \"stored_pages\": %llu,\n"
		"    \"written_back_pages\": %llu,\n"
		"    \"pool_limit_hit\": %llu,\n"
		"    \"reject_compress_poor\": %llu\n"
		"  },\n"
		"  \"disk\": {\n"
		"    \"filesystem\": \"%s\",\n"
		"    \"total_bytes\": %llu,\n"
		"    \"avail_bytes\": %llu,\n"
		"    \"floor_bytes\": %llu,\n"
		"    \"swap_budget_bytes\": %llu,\n"
		"    \"guardrail_hit\": %s,\n"
		"    \"encryption_blocked\": %s,\n"
		"    \"encryption\": \"%s\",\n"
		"    \"encrypted\": %s,\n"
		"    \"mount_source\": \"%s\",\n"
		"    \"encryption_detail\": \"%s\"\n"
		"  },\n"
		"  \"managed_swap\": {\n"
		"    \"count\": %zu,\n"
		"    \"total_bytes\": %llu,\n"
		"    \"used_bytes\": %llu,\n"
		"    \"swapoff_blocked_oom\": %s,\n"
		"    \"legacy_unencrypted_swap_active\": %s,\n"
		"    \"legacy_loop_swap_active\": %s,\n"
		"    \"files\": [",
		PAGER_VERSION,
		pager_pressure_str(st->pressure),
		esc_reason,
		(long long)st->uptime_sec,
		(long long)st->normal_duration_sec,
		(unsigned long long)st->page_size,
		(unsigned long long)st->rss_bytes,
		(unsigned long long)st->locked_bytes,
		st->mlocked ? "true" : "false",
		st->shrink_in_progress ? "true" : "false",
		(unsigned long long)st->total_grows,
		(unsigned long long)st->total_shrinks,
		(unsigned long long)st->metrics.mem.mem_total_bytes,
		(unsigned long long)st->metrics.mem.mem_available_bytes,
		(unsigned long long)st->metrics.mem.swap_total_bytes,
		(unsigned long long)st->metrics.mem.swap_free_bytes,
		st->metrics.swaps.has_zram ? "true" : "false",
		st->metrics.swaps.has_ram_only_zram ? "true" : "false",
		st->metrics.swaps.has_zram_writeback ? "true" : "false",
		(unsigned long long)st->zram_baseline_bytes,
		st->zram_fallback_needed ? "true" : "false",
		st->zram_fallback_active ? "true" : "false",
		st->zram_fallback_failed ? "true" : "false",
		st->degraded_no_swap ? "true" : "false",
		st->metrics.psi.available ? "true" : "false",
		st->metrics.psi.some_avg10,
		st->metrics.psi.some_avg60,
		st->metrics.psi.full_avg10,
		st->metrics.psi.full_avg60,
		st->metrics.zswap.enabled ? "true" : "false",
		esc_krel,
		PAGER_ZSWAP_MIN_KERNEL_STR,
		st->metrics.kernel_zswap_safe ? "true" : "false",
		st->tuning.zswap_skipped_for_kernel ? "true" : "false",
		st->tuning.zswap_skipped_for_zram ? "true" : "false",
		(st->metrics.zswap.backingless || st->tuning.zswap_backingless) ? "true" : "false",
		st->metrics.zswap.shrinker_enabled ? "true" : "false",
		st->tuning.wkdm_available ? "true" : "false",
		esc_comp,
		esc_fb,
		st->metrics.zswap.max_pool_percent,
		(unsigned long long)st->metrics.zswap.pool_total_size,
		(unsigned long long)st->metrics.zswap.stored_pages,
		(unsigned long long)st->metrics.zswap.written_back_pages,
		(unsigned long long)st->metrics.zswap.pool_limit_hit,
		(unsigned long long)st->metrics.zswap.reject_compress_poor,
		pager_fs_kind_str(st->metrics.disk.fs_kind),
		(unsigned long long)st->metrics.disk.total_bytes,
		(unsigned long long)st->metrics.disk.avail_bytes,
		(unsigned long long)st->disk_floor_bytes,
		(unsigned long long)st->disk_swap_budget_bytes,
		st->disk_guardrail_hit ? "true" : "false",
		st->metrics.disk.encryption_blocked ? "true" : "false",
		pager_enc_kind_str(st->enc.kind),
		st->enc.encrypted ? "true" : "false",
		esc_enc_src,
		esc_enc_det,
		st->file_count,
		(unsigned long long)st->managed_total_bytes,
		(unsigned long long)st->managed_used_bytes,
		st->swapoff_blocked_oom ? "true" : "false",
		st->legacy_unencrypted_swap_active ? "true" : "false",
		st->legacy_loop_swap_active ? "true" : "false");

	if (n < 0 || (size_t)n >= bufsz)
		return -ENOSPC;
	size_t off = (size_t)n;

	for (size_t i = 0; i < st->file_count; i++) {
		const struct pager_managed_file *f = &st->files[i];
		char esc_path[PAGER_PATH_MAX + 64];
		json_escape(f->active_path, esc_path, sizeof(esc_path));
		int m = snprintf(buf + off, bufsz - off,
			"%s\n      {\"index\": %d, \"path\": \"%s\", \"size_bytes\": %llu, "
			"\"used_bytes\": %llu, \"priority\": %d}",
			(i == 0) ? "" : ",",
			f->index,
			esc_path,
			(unsigned long long)f->size_bytes,
			(unsigned long long)f->used_bytes,
			f->priority);
		if (m < 0 || (size_t)m >= bufsz - off)
			return -ENOSPC;
		off += (size_t)m;
	}

	int tail = snprintf(buf + off, bufsz - off, "%s]\n  }\n}\n",
			    st->file_count > 0 ? "\n    " : "");
	if (tail < 0 || (size_t)tail >= bufsz - off)
		return -ENOSPC;
	off += (size_t)tail;
	return (int)off;
}

static int ensure_run_dir(const char *run_dir)
{
	if (mkdir(run_dir, 0755) < 0 && errno != EEXIST)
		return -errno;
	(void)chmod(run_dir, 0755);
	return 0;
}

int pager_acquire_instance_lock(const char *run_dir)
{
	if (!run_dir || run_dir[0] == '\0')
		return -EINVAL;
	int rc = ensure_run_dir(run_dir);
	if (rc < 0)
		return rc;

	char lock_path[PAGER_PATH_MAX + 32];
	int n = snprintf(lock_path, sizeof(lock_path), "%s/daemon.lock", run_dir);
	if (n < 0 || (size_t)n >= sizeof(lock_path))
		return -ENAMETOOLONG;

	int fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;

	if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
		int saved = errno;
		close(fd);
		if (saved == EWOULDBLOCK)
			saved = EAGAIN;
		return -saved;
	}

	if (ftruncate(fd, 0) == 0) {
		char pid_buf[32];
		int pn = snprintf(pid_buf, sizeof(pid_buf), "%ld\n", (long)getpid());
		if (pn > 0) {
			ssize_t w = pwrite(fd, pid_buf, (size_t)pn, 0);
			(void)w;
		}
	}
	return fd;
}

int pager_write_status_file(const char *run_dir,
			    const struct pager_runtime_status *st)
{
	int rc = ensure_run_dir(run_dir);
	if (rc < 0)
		return rc;

	char json[8192];
	int len = pager_format_status_json(st, json, sizeof(json));
	if (len < 0)
		return len;

	char tmp_path[PAGER_PATH_MAX + 32];
	char final_path[PAGER_PATH_MAX + 32];
	snprintf(tmp_path, sizeof(tmp_path), "%s/status.json.tmp", run_dir);
	snprintf(final_path, sizeof(final_path), "%s/status.json", run_dir);

	int fd = open(tmp_path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
	if (fd < 0)
		return -errno;

	size_t off = 0;
	while (off < (size_t)len) {
		ssize_t w = write(fd, json + off, (size_t)len - off);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			int saved = errno;
			close(fd);
			unlink(tmp_path);
			return -saved;
		}
		off += (size_t)w;
	}
	(void)fchmod(fd, 0644);
	close(fd);

	if (rename(tmp_path, final_path) < 0) {
		int saved = errno;
		unlink(tmp_path);
		return -saved;
	}
	return 0;
}

int pager_open_status_socket(const char *run_dir)
{
	int rc = ensure_run_dir(run_dir);
	if (rc < 0)
		return rc;

	struct sockaddr_un sun;
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	int n = snprintf(sun.sun_path, sizeof(sun.sun_path),
			 "%s/status.sock", run_dir);
	if (n < 0 || (size_t)n >= sizeof(sun.sun_path))
		return -ENAMETOOLONG;

	(void)unlink(sun.sun_path);

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
		int saved = errno;
		close(fd);
		return -saved;
	}
	(void)chmod(sun.sun_path, 0666);

	if (listen(fd, 8) < 0) {
		int saved = errno;
		close(fd);
		unlink(sun.sun_path);
		return -saved;
	}
	return fd;
}

void pager_serve_status_client(int listen_fd, const char *json, size_t len)
{
	for (int i = 0; i < 8; i++) {
		int cfd = accept4(listen_fd, NULL, NULL,
				  SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (cfd < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			continue;
		}
		/* Best-effort single non-blocking write so slow clients never block daemon. */
		ssize_t w = send(cfd, json, len, MSG_NOSIGNAL | MSG_DONTWAIT);
		(void)w;
		close(cfd);
	}
}

int pager_query_status_socket(const char *run_dir, char *buf, size_t bufsz)
{
	struct sockaddr_un sun;
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	int n = snprintf(sun.sun_path, sizeof(sun.sun_path),
			 "%s/status.sock", run_dir);
	if (n < 0 || (size_t)n >= sizeof(sun.sun_path))
		return -ENAMETOOLONG;

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0 &&
	    errno != EINPROGRESS) {
		int saved = errno;
		close(fd);
		return -saved;
	}

	size_t off = 0;
	while (off + 1 < bufsz) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int pr = poll(&pfd, 1, 1000);
		if (pr <= 0)
			break;
		ssize_t r = read(fd, buf + off, bufsz - 1 - off);
		if (r <= 0)
			break;
		off += (size_t)r;
	}
	close(fd);
	if (off == 0)
		return -ENODATA;
	buf[off] = '\0';
	return (int)off;
}

static bool extract_json_str(const char *json, const char *key,
			     char *out, size_t outsz)
{
	char pat[96];
	snprintf(pat, sizeof(pat), "\"%s\": \"", key);
	const char *p = strstr(json, pat);
	if (!p)
		return false;
	p += strlen(pat);
	size_t i = 0;
	while (*p && *p != '"' && i + 1 < outsz) {
		if (*p == '\\' && p[1])
			p++;
		out[i++] = *p++;
	}
	out[i] = '\0';
	return true;
}

static bool extract_json_u64(const char *json, const char *key, uint64_t *out)
{
	char pat[96];
	snprintf(pat, sizeof(pat), "\"%s\": ", key);
	const char *p = strstr(json, pat);
	if (!p)
		return false;
	p += strlen(pat);
	char *end = NULL;
	unsigned long long v = strtoull(p, &end, 10);
	if (end == p)
		return false;
	*out = (uint64_t)v;
	return true;
}

int pager_print_status_cli(const char *run_dir, bool json_mode)
{
	char buf[8192];
	int len = pager_query_status_socket(run_dir, buf, sizeof(buf));
	if (len < 0) {
		/* Fallback to persisted status.json if socket unavailable. */
		char path[PAGER_PATH_MAX + 32];
		snprintf(path, sizeof(path), "%s/status.json", run_dir);
		int fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			fprintf(stderr, "aurora-pagerd: status unavailable (%s)\n",
				strerror(errno));
			return 1;
		}
		ssize_t r = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (r <= 0) {
			fprintf(stderr, "aurora-pagerd: empty status file\n");
			return 1;
		}
		buf[r] = '\0';
	}

	if (json_mode) {
		fputs(buf, stdout);
		return 0;
	}

	char pressure[32] = "unknown";
	char reason[128] = "";
	char comp[64] = "";
	char enc[32] = "unknown";
	char fs[32] = "unknown";
	uint64_t mem_tot = 0, mem_avail = 0, swp_tot = 0, swp_free = 0;
	uint64_t managed_cnt = 0, managed_tot = 0, managed_used = 0;
	uint64_t zswap_pool = 0, disk_avail = 0, disk_floor = 0, rss = 0;

	extract_json_str(buf, "pressure", pressure, sizeof(pressure));
	extract_json_str(buf, "reason", reason, sizeof(reason));
	extract_json_str(buf, "compressor", comp, sizeof(comp));
	extract_json_str(buf, "encryption", enc, sizeof(enc));
	extract_json_str(buf, "filesystem", fs, sizeof(fs));
	extract_json_u64(buf, "total_bytes", &mem_tot);
	extract_json_u64(buf, "available_bytes", &mem_avail);
	extract_json_u64(buf, "swap_total_bytes", &swp_tot);
	extract_json_u64(buf, "swap_free_bytes", &swp_free);
	extract_json_u64(buf, "count", &managed_cnt);
	extract_json_u64(buf, "pool_total_size", &zswap_pool);
	extract_json_u64(buf, "avail_bytes", &disk_avail);
	extract_json_u64(buf, "floor_bytes", &disk_floor);
	extract_json_u64(buf, "rss_bytes", &rss);

	const char *ms = strstr(buf, "\"managed_swap\"");
	if (ms) {
		extract_json_u64(ms, "total_bytes", &managed_tot);
		extract_json_u64(ms, "used_bytes", &managed_used);
	}

	printf("Memory pressure : %s (%s)\n", pressure, reason);
	if (strstr(buf, "\"degraded_no_swap\": true") != NULL)
		printf("Degraded state  : NO ACTIVE SWAP (disk swap unavailable and fallback zram inactive)\n");
	if (strstr(buf, "\"skipped_for_kernel\": true") != NULL ||
	    strstr(buf, "\"kernel_supported\": false") != NULL) {
		char krel[128] = "unknown";
		extract_json_str(buf, "kernel_release", krel, sizeof(krel));
		printf("zswap gate      : disabled on kernel %s (requires >= %s; staying on zram)\n",
		       krel[0] ? krel : "unknown", PAGER_ZSWAP_MIN_KERNEL_STR);
	}
	if (strstr(buf, "\"legacy_unencrypted_swap_active\": true") != NULL)
		printf("Legacy warning  : active swapfile(s) on unencrypted backing remain until swapoff or reboot\n");
	if (strstr(buf, "\"legacy_loop_swap_active\": true") != NULL)
		printf("Legacy warning  : active loop-backed swap remains (space/reclaim risk until swapoff or reboot)\n");
	printf("RAM             : %llu MiB available / %llu MiB total\n",
	       (unsigned long long)(mem_avail / PAGER_MIB),
	       (unsigned long long)(mem_tot / PAGER_MIB));
	printf("Swap            : %llu MiB used / %llu MiB total\n",
	       (unsigned long long)((swp_tot > swp_free ? swp_tot - swp_free : 0) / PAGER_MIB),
	       (unsigned long long)(swp_tot / PAGER_MIB));
	printf("Managed files   : %llu (%llu MiB used / %llu MiB allocated)\n",
	       (unsigned long long)managed_cnt,
	       (unsigned long long)(managed_used / PAGER_MIB),
	       (unsigned long long)(managed_tot / PAGER_MIB));
	printf("zswap           : pool %llu MiB%s%s\n",
	       (unsigned long long)(zswap_pool / PAGER_MIB),
	       comp[0] ? ", compressor=" : "",
	       comp[0] ? comp : "");
	printf("Backing disk    : %s (%s), %llu MiB free (floor %llu MiB)\n",
	       fs, enc,
	       (unsigned long long)(disk_avail / PAGER_MIB),
	       (unsigned long long)(disk_floor / PAGER_MIB));
	printf("Daemon RSS      : %llu KiB\n", (unsigned long long)(rss / PAGER_KIB));
	return 0;
}
