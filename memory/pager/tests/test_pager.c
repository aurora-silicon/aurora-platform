/* SPDX-License-Identifier: MIT */
/*
 * Unit and mock-integration test suite for aurora-pagerd.
 */
#define _GNU_SOURCE
#include "pager.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/swap.h>
#include <unistd.h>

#ifndef SWAP_FLAG_DISCARD
#define SWAP_FLAG_DISCARD 0x10000
#endif
#ifndef SWAP_FLAG_DISCARD_ONCE
#define SWAP_FLAG_DISCARD_ONCE 0x20000
#endif

static int tests_run = 0;

#define RUN_TEST(fn) do { \
	printf("  [RUN ] %s\n", #fn); \
	fn(); \
	tests_run++; \
	printf("  [PASS] %s\n", #fn); \
} while (0)

static void write_file_str(const char *path, const char *content)
{
	int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
	assert(fd >= 0);
	size_t len = strlen(content);
	ssize_t w = write(fd, content, len);
	assert(w == (ssize_t)len);
	close(fd);
}

static void read_file_str(const char *path, char *buf, size_t sz)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	assert(fd >= 0);
	ssize_t r = read(fd, buf, sz - 1);
	assert(r >= 0);
	buf[r] = '\0';
	while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == '\r'))
		buf[--r] = '\0';
	close(fd);
}

static void mkdir_tree(const char *path)
{
	char tmp[PAGER_PATH_MAX];
	snprintf(tmp, sizeof(tmp), "%s", path);
	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(tmp, 0755);
			*p = '/';
		}
	}
	(void)mkdir(tmp, 0755);
}

static void make_temp_dir(char *buf, size_t sz)
{
	snprintf(buf, sz, "/tmp/aurora-pager-test-XXXXXX");
	char *r = mkdtemp(buf);
	assert(r != NULL);
}

static void rm_rf_temp(const char *path)
{
	/* Only allow deleting under /tmp/aurora-pager-test- */
	assert(strncmp(path, "/tmp/aurora-pager-test-", 23) == 0);
	char cmd[PAGER_PATH_MAX + 32];
	snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
	int rc = system(cmd);
	(void)rc;
}

/* --- Mock fs_ops --- */

struct mock_fs_ctx {
	int swapon_calls;
	int swapoff_calls;
	int nocow_calls;
	int subvol_calls;
	int wrap_calls;
	int unwrap_calls;
	int last_swapon_flags;
	char last_swapon_path[PAGER_PATH_MAX];
	char last_swapoff_path[PAGER_PATH_MAX];
	char last_unwrap_dm[PAGER_NAME_MAX];
	char mock_dm_dir[PAGER_PATH_MAX];
	int fail_nocow;
	int fail_swapon;
	int fail_wrap;
};

static int mock_swapon(void *vctx, const char *path, int flags)
{
	struct mock_fs_ctx *c = (struct mock_fs_ctx *)vctx;
	c->swapon_calls++;
	c->last_swapon_flags = flags;
	snprintf(c->last_swapon_path, sizeof(c->last_swapon_path), "%s", path);
	return c->fail_swapon ? -EINVAL : 0;
}

static int mock_swapoff(void *vctx, const char *path)
{
	struct mock_fs_ctx *c = (struct mock_fs_ctx *)vctx;
	c->swapoff_calls++;
	snprintf(c->last_swapoff_path, sizeof(c->last_swapoff_path), "%s", path);
	return 0;
}

static int mock_set_nocow(void *vctx, int fd)
{
	struct mock_fs_ctx *c = (struct mock_fs_ctx *)vctx;
	(void)fd;
	c->nocow_calls++;
	return c->fail_nocow ? -EOPNOTSUPP : 0;
}

static int mock_create_subvol(void *vctx, const char *path)
{
	struct mock_fs_ctx *c = (struct mock_fs_ctx *)vctx;
	c->subvol_calls++;
	return mkdir(path, 0700) == 0 ? 0 : -errno;
}

static int mock_wrap_dmcrypt(void *vctx, const char *backing_path, int index,
			     char *dm_name_out, size_t dm_name_sz,
			     char *loop_out, size_t loop_sz,
			     char *active_out, size_t active_sz)
{
	struct mock_fs_ctx *c = (struct mock_fs_ctx *)vctx;
	c->wrap_calls++;
	if (c->fail_wrap)
		return -ENOENT;
	struct stat st;
	assert(stat(backing_path, &st) == 0);
	snprintf(dm_name_out, dm_name_sz, "aurora-swap%d", index);
	snprintf(loop_out, loop_sz, "/dev/loop99");
	snprintf(active_out, active_sz, "%s/dm-aurora-swap%d",
		 c->mock_dm_dir, index);
	/* Create a regular file representing the mapped dm-crypt device. */
	int fd = open(active_out, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
	assert(fd >= 0);
	assert(ftruncate(fd, st.st_size) == 0);
	close(fd);
	return 0;
}

static int mock_unwrap_dmcrypt(void *vctx, const char *dm_name,
			       const char *loop_path)
{
	struct mock_fs_ctx *c = (struct mock_fs_ctx *)vctx;
	(void)loop_path;
	c->unwrap_calls++;
	snprintf(c->last_unwrap_dm, sizeof(c->last_unwrap_dm), "%s", dm_name);
	return 0;
}

static void init_mock_ops(struct pager_fs_ops *ops, struct mock_fs_ctx *ctx,
			  const char *dm_dir)
{
	memset(ctx, 0, sizeof(*ctx));
	if (dm_dir)
		snprintf(ctx->mock_dm_dir, sizeof(ctx->mock_dm_dir), "%s", dm_dir);
	memset(ops, 0, sizeof(*ops));
	ops->ctx = ctx;
	ops->do_swapon = mock_swapon;
	ops->do_swapoff = mock_swapoff;
	ops->do_set_nocow = mock_set_nocow;
	ops->do_create_subvol = mock_create_subvol;
	ops->do_wrap_dmcrypt = mock_wrap_dmcrypt;
	ops->do_unwrap_dmcrypt = mock_unwrap_dmcrypt;
}

/* --- Tests --- */

static void test_config_defaults_and_loading(void)
{
	struct pager_config cfg;
	pager_config_defaults(&cfg);

	assert(cfg.initial_chunk_mib == 1024);
	assert(cfg.max_chunk_mib == 4096);
	assert(cfg.min_chunk_mib == 256);
	assert(cfg.step_double == true);
	assert(cfg.min_free_mib == 2048);
	assert(cfg.min_free_percent == 10);
	assert(cfg.shrink_hysteresis_sec == 180);
	assert(cfg.grow_cooldown_sec == 1);
	assert(cfg.encrypt_unencrypted == ENCRYPT_MODE_REQUIRE);
	assert(cfg.zswap_mode == ZSWAP_MODE_AUTO);
	assert(cfg.vm_watermark_scale == 200);
	assert(cfg.lru_gen_min_ttl_ms == 0);
	assert(cfg.mlock_daemon == true);

	char tmp[PAGER_PATH_MAX];
	make_temp_dir(tmp, sizeof(tmp));
	char conf[PAGER_PATH_MAX + 32];
	snprintf(conf, sizeof(conf), "%s/pager.conf", tmp);
	write_file_str(conf,
		"# comment line\n"
		"initial_chunk_mib = 512 # inline comment\n"
		"max_chunk_mib = 2048\n"
		"min_free_mib = 4096\n"
		"min_free_percent = 15\n"
		"shrink_hysteresis_sec = 240\n"
		"grow_cooldown_sec = 4\n"
		"encrypt_unencrypted = auto\n"
		"zswap_mode = enable\n"
		"vm_swappiness = 180\n"
		"vm_watermark_scale_factor = 250\n"
		"lru_gen_min_ttl_ms = 1500\n"
		"mlock_daemon = false\n");

	assert(pager_config_load(&cfg, conf) == 0);
	assert(cfg.initial_chunk_mib == 512);
	assert(cfg.max_chunk_mib == 2048);
	assert(cfg.min_free_mib == 4096);
	assert(cfg.min_free_percent == 15);
	assert(cfg.shrink_hysteresis_sec == 240);
	assert(cfg.grow_cooldown_sec == 4);
	assert(cfg.encrypt_unencrypted == ENCRYPT_MODE_AUTO);
	assert(cfg.zswap_mode == ZSWAP_MODE_ENABLE);
	assert(cfg.vm_swappiness == 180);
	assert(cfg.vm_watermark_scale == 250);
	assert(cfg.lru_gen_min_ttl_ms == 1500);
	assert(cfg.mlock_daemon == false);

	/* Explicit 0 overrides are accepted for grow_cooldown_sec and lru_gen_min_ttl_ms. */
	write_file_str(conf,
		"grow_cooldown_sec = 0\n"
		"lru_gen_min_ttl_ms = 0\n");
	assert(pager_config_load(&cfg, conf) == 0);
	assert(cfg.grow_cooldown_sec == 0);
	assert(cfg.lru_gen_min_ttl_ms == 0);

	/* Missing config is non-fatal (returns 0, keeps defaults). */
	assert(pager_config_load(&cfg, "/tmp/does-not-exist-aurora-pager.conf") == 0);
	rm_rf_temp(tmp);
}

static void test_sizing_and_disk_guardrails(void)
{
	struct pager_config cfg;
	pager_config_defaults(&cfg);

	/* Stepped growth: 1 GiB, 2 GiB, 4 GiB, 4 GiB aligned to 16 KiB pages */
	assert(pager_compute_chunk_bytes(&cfg, 0, 16384) == 1ULL * PAGER_GIB);
	assert(pager_compute_chunk_bytes(&cfg, 1, 16384) == 2ULL * PAGER_GIB);
	assert(pager_compute_chunk_bytes(&cfg, 2, 16384) == 4ULL * PAGER_GIB);
	assert(pager_compute_chunk_bytes(&cfg, 3, 16384) == 4ULL * PAGER_GIB);

	/* RAM-relative caps */
	assert(pager_compute_max_swap_bytes(&cfg, 8ULL * PAGER_GIB) == 16ULL * PAGER_GIB);
	assert(pager_compute_max_swap_bytes(&cfg, 24ULL * PAGER_GIB) == 32ULL * PAGER_GIB);

	/* Disk free-space floor: max(2 GiB, 10% total) */
	uint64_t neo_53g = 53ULL * PAGER_GIB;
	uint64_t neo_floor = pager_compute_disk_floor_bytes(&cfg, neo_53g);
	assert(neo_floor == (neo_53g / 100ULL) * 10ULL);
	assert(neo_floor > 5ULL * PAGER_GIB);

	uint64_t small_10g = 10ULL * PAGER_GIB;
	assert(pager_compute_disk_floor_bytes(&cfg, small_10g) == 2ULL * PAGER_GIB);

	/* Policy enforcement of disk guardrail on a 53 GiB root filesystem */
	struct pager_policy_state st;
	pager_policy_init(&st);
	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.monotonic_sec = 100;
	m.page_size = 16384;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 600ULL * PAGER_MIB; /* < 15% -> WARN */
	m.mem.swap_total_bytes = 0;
	m.disk.available = true;
	m.disk.total_bytes = neo_53g;
	/* Only 100 MiB above the 5.3 GiB floor (< 256 MiB min_chunk) -> refuse */
	m.disk.avail_bytes = neo_floor + 100ULL * PAGER_MIB;

	struct pager_action act;
	pager_policy_evaluate(&st, &cfg, &m, NULL, 0, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(st.disk_guardrail_hit == true);
	assert(act.kind == ACTION_NONE);

	/* With 600 MiB above floor -> clamps 1 GiB down to 600 MiB (page aligned) */
	m.disk.avail_bytes = neo_floor + 600ULL * PAGER_MIB;
	m.monotonic_sec = 110;
	pager_policy_evaluate(&st, &cfg, &m, NULL, 0, false, &act);
	assert(act.kind == ACTION_GROW);
	assert(act.size_bytes == 600ULL * PAGER_MIB);
	assert(act.size_bytes % 16384 == 0);
	assert(st.disk_guardrail_hit == true);
}

static void verify_swap_header_at_pagesize(uint64_t page_size)
{
	char tmp[PAGER_PATH_MAX];
	make_temp_dir(tmp, sizeof(tmp));
	char path[PAGER_PATH_MAX + 32];
	snprintf(path, sizeof(path), "%s/swaptest", tmp);

	uint64_t total_size = 64ULL * page_size;
	int fd = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
	assert(fd >= 0);
	assert(ftruncate(fd, (off_t)total_size) == 0);
	assert(pager_write_swap_header(fd, total_size, page_size, "aurora-swap0") == 0);

	unsigned char buf[65536];
	assert(pread(fd, buf, page_size, 0) == (ssize_t)page_size);

	uint32_t version = 0, last_page = 0, nr_bad = 0;
	memcpy(&version, buf + 1024, 4);
	memcpy(&last_page, buf + 1028, 4);
	memcpy(&nr_bad, buf + 1032, 4);
	assert(version == 1);
	assert(last_page == 63);
	assert(nr_bad == 0);
	assert((buf[1036 + 6] & 0xF0U) == 0x40U);
	assert((buf[1036 + 8] & 0xC0U) == 0x80U);
	assert(memcmp(buf + 1052, "aurora-swap0", 12) == 0);
	assert(memcmp(buf + page_size - 10, "SWAPSPACE2", 10) == 0);

	/* Reject undersized or non-power-of-two page sizes */
	assert(pager_write_swap_header(fd, 4 * page_size, page_size, "bad") < 0);
	assert(pager_write_swap_header(fd, total_size, 3000, "bad") < 0);

	close(fd);
	rm_rf_temp(tmp);
}

static void test_swap_header_4k_and_16k(void)
{
	verify_swap_header_at_pagesize(4096);
	verify_swap_header_at_pagesize(16384);
}

static void test_btrfs_and_ext4_swapfile_creation(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));
	char swap_dir[256];
	char dm_dir[256];
	snprintf(swap_dir, sizeof(swap_dir), "%s/swap", tmp);
	snprintf(dm_dir, sizeof(dm_dir), "%s/dm", tmp);
	mkdir_tree(swap_dir);
	mkdir_tree(dm_dir);

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", swap_dir);

	struct pager_enc_info enc_yes;
	memset(&enc_yes, 0, sizeof(enc_yes));
	enc_yes.encrypted = true;
	enc_yes.kind = ENC_LUKS2;

	struct pager_enc_info enc_no;
	memset(&enc_no, 0, sizeof(enc_no));
	enc_no.encrypted = false;
	enc_no.kind = ENC_NONE;

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx, dm_dir);

	/* 1. Btrfs + encrypted root: sets NOCOW, 0600, 16K header, descending prio */
	struct pager_managed_file f0;
	uint64_t sz = 1ULL * PAGER_MIB;
	assert(pager_create_and_activate_swapfile(&ops, &cfg, &enc_yes,
						  FS_KIND_BTRFS, 0, sz, 16384,
						  100, &f0) == 0);
	assert(ctx.nocow_calls == 1);
	assert(ctx.wrap_calls == 0);
	assert(ctx.swapon_calls == 1);
	assert(f0.priority == 50);
	assert(f0.encrypted_ephemeral == false);
	assert(ctx.last_swapon_flags & SWAP_FLAG_DISCARD);
	assert(ctx.last_swapon_flags & SWAP_FLAG_DISCARD_ONCE);
	struct stat st;
	assert(stat(f0.backing_path, &st) == 0);
	assert((st.st_mode & 0777) == 0600);
	assert((uint64_t)st.st_size == sz);

	/* Verify SWAPSPACE2 magic at 16K - 10 */
	int fd = open(f0.backing_path, O_RDONLY);
	assert(fd >= 0);
	char magic[10];
	assert(pread(fd, magic, 10, 16384 - 10) == 10);
	assert(memcmp(magic, "SWAPSPACE2", 10) == 0);
	close(fd);

	/* Deactivate & unlink */
	assert(pager_deactivate_and_remove_swapfile(&ops, &f0) == 0);
	assert(ctx.swapoff_calls == 1);
	assert(stat(f0.backing_path, &st) < 0 && errno == ENOENT);

	/* 2. Btrfs NOCOW failure cleans up file (no orphan leaked) */
	ctx.fail_nocow = 1;
	struct pager_managed_file f_fail;
	assert(pager_create_and_activate_swapfile(&ops, &cfg, &enc_yes,
						  FS_KIND_BTRFS, 1, sz, 16384,
						  105, &f_fail) < 0);
	assert(stat(f_fail.backing_path, &st) < 0 && errno == ENOENT);
	ctx.fail_nocow = 0;

	/* 3. ext4 + encrypted root: skips NOCOW, succeeds */
	int prev_nocow = ctx.nocow_calls;
	struct pager_managed_file f1;
	assert(pager_create_and_activate_swapfile(&ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 1, sz, 4096,
						  110, &f1) == 0);
	assert(ctx.nocow_calls == prev_nocow);
	assert(f1.priority == 49);
	assert(pager_deactivate_and_remove_swapfile(&ops, &f1) == 0);

	/* 4. ext4 + unencrypted root: wraps in ephemeral dm-crypt & unwraps on shrink */
	struct pager_managed_file f2;
	assert(pager_create_and_activate_swapfile(&ops, &cfg, &enc_no,
						  FS_KIND_EXT4, 2, sz, 16384,
						  120, &f2) == 0);
	assert(ctx.wrap_calls == 1);
	assert(f2.encrypted_ephemeral == true);
	assert(strcmp(f2.dm_name, "aurora-swap2") == 0);
	assert(strcmp(ctx.last_swapon_path, f2.active_path) == 0);
	assert(!(ctx.last_swapon_flags & SWAP_FLAG_DISCARD));
	assert(!(ctx.last_swapon_flags & SWAP_FLAG_DISCARD_ONCE));
	/* Header written to active dm device, not raw backing file */
	fd = open(f2.active_path, O_RDONLY);
	assert(fd >= 0);
	assert(pread(fd, magic, 10, 16384 - 10) == 10);
	assert(memcmp(magic, "SWAPSPACE2", 10) == 0);
	close(fd);

	assert(pager_deactivate_and_remove_swapfile(&ops, &f2) == 0);
	assert(ctx.unwrap_calls == 1);
	assert(strcmp(ctx.last_unwrap_dm, "aurora-swap2") == 0);
	assert(stat(f2.backing_path, &st) < 0 && errno == ENOENT);

	/* 5. ENCRYPT_MODE_REQUIRE fails cleanly if dm-crypt unavailable */
	ctx.fail_wrap = 1;
	struct pager_managed_file f3;
	assert(pager_create_and_activate_swapfile(&ops, &cfg, &enc_no,
						  FS_KIND_EXT4, 3, sz, 16384,
						  130, &f3) < 0);
	assert(stat(f3.backing_path, &st) < 0 && errno == ENOENT);

	/* Unknown backing and a missing wrapper cannot allow plain swap. */
	ops.do_wrap_dmcrypt = NULL;
	assert(pager_create_and_activate_swapfile(&ops, &cfg, NULL,
						  FS_KIND_EXT4, 3, sz, 16384,
						  130, &f3) == -EOPNOTSUPP);
	assert(stat(f3.backing_path, &st) < 0 && errno == ENOENT);

	rm_rf_temp(tmp);
}

static void test_encryption_detection(void)
{
	char tmp[PAGER_PATH_MAX];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	char p[PAGER_PATH_MAX + 128];

	snprintf(p, sizeof(p), "%s/self", paths.proc_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/var/swap/aurora-pager", tmp);
	mkdir_tree(p);

	/* Case 1: Btrfs on LUKS2 (synthetic dm path, anonymous 0:26 in mountinfo) */
	snprintf(p, sizeof(p), "%s/dev/block/254:0/dm", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/dev/block/254:0/dm/name", paths.sys_root);
	write_file_str(p, "aurora-test-root\n");
	snprintf(p, sizeof(p), "%s/dev/block/254:0/dm/uuid", paths.sys_root);
	write_file_str(p, "CRYPT-LUKS2-0123456789abcdef0123456789abcdef-root\n");

	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	char mi[1024];
	snprintf(mi, sizeof(mi),
		 "29 1 0:26 / %s rw,relatime - btrfs /dev/mapper/aurora-test-root rw,compress=zstd:1\n",
		 tmp);
	write_file_str(p, mi);

	struct pager_enc_info enc;
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == true);
	assert(enc.kind == ENC_LUKS2);

	/*
	 * Verify --root isolation even if mountinfo names a device path that
	 * exists on the live host (such as /dev/mapper/root on LUKS2 systems).
	 */
	snprintf(p, sizeof(p), "%s/dev/block/254:0/dm/name", paths.sys_root);
	write_file_str(p, "root\n");
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 0:26 / %s rw,relatime - btrfs /dev/mapper/root rw,compress=zstd:1\n",
		 tmp);
	write_file_str(p, mi);
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == true);
	assert(enc.kind == ENC_LUKS2);

	/* Restore synthetic name for remaining cases. */
	snprintf(p, sizeof(p), "%s/dev/block/254:0/dm/name", paths.sys_root);
	write_file_str(p, "aurora-test-root\n");
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 0:26 / %s rw,relatime - btrfs /dev/mapper/aurora-test-root rw,compress=zstd:1\n",
		 tmp);
	write_file_str(p, mi);

	/* Case 2: dm-inlinecrypt */
	snprintf(p, sizeof(p), "%s/dev/block/254:0/dm/uuid", paths.sys_root);
	write_file_str(p, "INLINECRYPT-aurora-root\n");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == true);
	assert(enc.kind == ENC_DM_INLINECRYPT);

	/* Case 3: LVM linear volume backed by LUKS2 slave */
	snprintf(p, sizeof(p), "%s/dev/block/254:0/dm/uuid", paths.sys_root);
	write_file_str(p, "CRYPT-LUKS2-aaaa-cryptroot\n");
	snprintf(p, sizeof(p), "%s/dev/block/254:1/dm", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/dev/block/254:1/dm/name", paths.sys_root);
	write_file_str(p, "aurora-test-vg0-root\n");
	snprintf(p, sizeof(p), "%s/dev/block/254:1/dm/uuid", paths.sys_root);
	write_file_str(p, "LVM-abcdef123456\n");
	snprintf(p, sizeof(p), "%s/dev/block/254:1/slaves/dm-0", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/dev/block/254:1/slaves/dm-0/dev", paths.sys_root);
	write_file_str(p, "254:0\n");

	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 254:1 / %s rw,relatime - ext4 /dev/mapper/aurora-test-vg0-root rw\n",
		 tmp);
	write_file_str(p, mi);
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == true);
	assert(enc.kind == ENC_LUKS2);

	/* Case 4: Mixed LVM (one encrypted slave + one plaintext slave) -> unencrypted! */
	snprintf(p, sizeof(p), "%s/dev/block/259:2", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/dev/block/254:1/slaves/aurora-test-nvme0n1p2", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/dev/block/254:1/slaves/aurora-test-nvme0n1p2/dev", paths.sys_root);
	write_file_str(p, "259:2\n");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);
	assert(enc.kind == ENC_NONE);

	/* Case 5: Plain unencrypted NVMe partition */
	snprintf(p, sizeof(p), "%s/class/block/aurora-test-nvme0n1p2", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/class/block/aurora-test-nvme0n1p2/dev", paths.sys_root);
	write_file_str(p, "259:2\n");
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 259:2 / %s rw,relatime - ext4 /dev/aurora-test-nvme0n1p2 rw\n",
		 tmp);
	write_file_str(p, mi);
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);
	assert(enc.kind == ENC_NONE);

	rm_rf_temp(tmp);
}

static void test_policy_growth_and_psi_zswap(void)
{
	struct pager_config cfg;
	pager_config_defaults(&cfg);

	struct pager_policy_state st;
	pager_policy_init(&st);

	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 5ULL * PAGER_GIB;
	m.psi.available = true;
	m.zswap.sysfs_present = true;
	m.zswap.debugfs_present = true;
	m.zswap.enabled = true;
	m.zswap.backingless = true;
	m.zswap.max_pool_percent = 50; /* 4 GiB pool on 8 GiB system */
	m.disk.available = true;
	m.disk.total_bytes = 53ULL * PAGER_GIB;
	m.disk.avail_bytes = 30ULL * PAGER_GIB;

	struct pager_managed_file files[PAGER_MAX_SWAPFILES] = {0};
	size_t file_count = 0;
	struct pager_action act;

	/* 1. Idle normal boot: zero swapfiles created */
	m.monotonic_sec = 10;
	pager_policy_evaluate(&st, &cfg, &m, files, file_count, false, &act);
	assert(st.pressure == PRESSURE_NORMAL);
	assert(act.kind == ACTION_NONE);

	/* 2. Backingless zswap pool nears 80% (3.2 GiB / 4 GiB) -> WARN + GROW 1 GiB */
	m.monotonic_sec = 20;
	m.zswap.pool_total_size = (uint64_t)(3.2 * (double)PAGER_GIB);
	pager_policy_evaluate(&st, &cfg, &m, files, file_count, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(act.kind == ACTION_GROW);
	assert(act.target_index == 0);
	assert(act.size_bytes == 1ULL * PAGER_GIB);

	/* Activate swapfile0 (1 GiB) */
	memset(&files[0], 0, sizeof(files[0]));
	files[0].index = 0;
	files[0].size_bytes = act.size_bytes;
	files[0].priority = 50;
	file_count = 1;
	st.last_grow_sec = m.monotonic_sec;

	/* 3. swapfile0 fills to 85% and PSI some fires -> GROW swapfile1 (2 GiB) */
	m.monotonic_sec = 30;
	m.mem.swap_total_bytes = 1ULL * PAGER_GIB;
	m.mem.swap_free_bytes = 150ULL * PAGER_MIB;
	files[0].used_bytes = 874ULL * PAGER_MIB;
	m.psi_some_triggered = true;
	pager_policy_evaluate(&st, &cfg, &m, files, file_count, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(act.kind == ACTION_GROW);
	assert(act.target_index == 1);
	assert(act.size_bytes == 2ULL * PAGER_GIB);

	/* Activate swapfile1 (2 GiB) */
	memset(&files[1], 0, sizeof(files[1]));
	files[1].index = 1;
	files[1].size_bytes = act.size_bytes;
	files[1].priority = 49;
	file_count = 2;
	st.last_grow_sec = m.monotonic_sec;

	/* 4. PSI full trigger fires with low swap free -> CRITICAL + GROW swapfile2 (4 GiB) */
	m.monotonic_sec = 35;
	m.psi_some_triggered = false;
	m.psi_full_triggered = true;
	m.mem.swap_total_bytes = 3ULL * PAGER_GIB;
	m.mem.swap_free_bytes = 200ULL * PAGER_MIB;
	pager_policy_evaluate(&st, &cfg, &m, files, file_count, false, &act);
	assert(st.pressure == PRESSURE_CRITICAL);
	assert(act.kind == ACTION_GROW);
	assert(act.target_index == 2);
	assert(act.size_bytes == 4ULL * PAGER_GIB);

	/* 5. Incompressible zswap reject burst alone triggers WARN + GROW */
	pager_policy_init(&st);
	memset(&m, 0, sizeof(m));
	m.monotonic_sec = 50;
	m.page_size = 16384;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 4ULL * PAGER_GIB;
	m.zswap.enabled = true;
	m.zswap.debugfs_present = true;
	m.zswap.max_pool_percent = 50;
	m.zswap.reject_compress_poor = 100;
	m.disk.available = true;
	m.disk.total_bytes = 53ULL * PAGER_GIB;
	m.disk.avail_bytes = 30ULL * PAGER_GIB;

	pager_policy_evaluate(&st, &cfg, &m, NULL, 0, false, &act);
	assert(st.pressure == PRESSURE_NORMAL);

	m.monotonic_sec = 55;
	m.zswap.reject_compress_poor = 500; /* +400 >= 256 burst */
	pager_policy_evaluate(&st, &cfg, &m, NULL, 0, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(act.kind == ACTION_GROW);

	/*
	 * 6. Transient CRITICAL PSI with abundant free external disk swap (12% used)
	 *    reports CRITICAL pressure without creating a redundant swapfile.
	 */
	pager_policy_init(&st);
	memset(&m, 0, sizeof(m));
	m.monotonic_sec = 70;
	m.page_size = 4096;
	m.mem.mem_total_bytes = 32ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 16ULL * PAGER_GIB;
	m.mem.swap_total_bytes = 32ULL * PAGER_GIB;
	m.mem.swap_free_bytes = 28ULL * PAGER_GIB;
	m.psi.available = true;
	m.psi_full_triggered = true;
	m.disk.available = true;
	m.disk.total_bytes = 500ULL * PAGER_GIB;
	m.disk.avail_bytes = 200ULL * PAGER_GIB;

	pager_policy_evaluate(&st, &cfg, &m, NULL, 0, false, &act);
	assert(st.pressure == PRESSURE_CRITICAL);
	assert(act.kind == ACTION_NONE);

	/*
	 * 7. Same CRITICAL PSI when existing swap is zram-only (no disk backing)
	 *    MUST grow swapfile0 to spill beyond RAM.
	 */
	m.monotonic_sec = 80;
	m.mem.swap_total_bytes = 4ULL * PAGER_GIB;
	m.mem.swap_free_bytes = 3ULL * PAGER_GIB;
	m.swaps.has_zram = true;
	m.swaps.zram_total_bytes = 4ULL * PAGER_GIB;
	pager_policy_evaluate(&st, &cfg, &m, NULL, 0, false, &act);
	assert(st.pressure == PRESSURE_CRITICAL);
	assert(act.kind == ACTION_GROW);
}

static void test_policy_grow_cooldown_and_critical_bypass(void)
{
	struct pager_config cfg;
	pager_config_defaults(&cfg);
	assert(cfg.grow_cooldown_sec == 1);

	struct pager_managed_file files[1];
	memset(files, 0, sizeof(files));
	files[0].index = 0;
	files[0].size_bytes = 1ULL * PAGER_GIB;
	files[0].used_bytes = 850ULL * PAGER_MIB;
	files[0].priority = 50;

	struct pager_metrics m;
	struct pager_policy_state st;
	struct pager_action act;

	/*
	 * 1. Default grow_cooldown_sec = 1: non-critical WARN holds at dt=0
	 *    and grows immediately at dt=1.
	 */
	pager_policy_init(&st);
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 1000ULL * PAGER_MIB; /* ~12.2% -> WARN */
	m.mem.swap_total_bytes = 1ULL * PAGER_GIB;
	m.mem.swap_free_bytes = 174ULL * PAGER_MIB;      /* ~83% used */
	m.psi.available = true;
	m.disk.available = true;
	m.disk.total_bytes = 53ULL * PAGER_GIB;
	m.disk.avail_bytes = 30ULL * PAGER_GIB;

	st.last_grow_sec = 100;
	m.monotonic_sec = 100; /* dt=0 < 1 */
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(act.kind == ACTION_NONE);

	m.monotonic_sec = 101; /* dt=1 >= 1 */
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(act.kind == ACTION_GROW);
	assert(act.target_index == 1);
	assert(act.size_bytes == 2ULL * PAGER_GIB);

	/*
	 * 2. Even with a longer configured grow_cooldown_sec = 5, critical PSI
	 *    (psi_full_triggered) bypasses the cooldown immediately at dt=0.
	 */
	cfg.grow_cooldown_sec = 5;
	pager_policy_init(&st);
	st.last_grow_sec = 200;
	m.monotonic_sec = 202; /* dt=2 < 5, WARN only */
	m.psi_some_triggered = true;
	m.psi_full_triggered = false;
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(act.kind == ACTION_NONE);

	st.last_grow_sec = 202;
	m.monotonic_sec = 202; /* dt=0, CRITICAL PSI full trigger */
	m.psi_some_triggered = false;
	m.psi_full_triggered = true;
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(st.pressure == PRESSURE_CRITICAL);
	assert(act.kind == ACTION_GROW);
	assert(act.target_index == 1);
	assert(act.size_bytes == 2ULL * PAGER_GIB);

	/*
	 * 3. Emergency low RAM (MemAvailable <= crit_avail_pct = 6%) bypasses
	 *    grow_cooldown_sec immediately at dt=0 without PSI triggers.
	 */
	pager_policy_init(&st);
	st.last_grow_sec = 300;
	m.monotonic_sec = 300; /* dt=0 */
	m.psi_some_triggered = false;
	m.psi_full_triggered = false;
	m.mem.mem_available_bytes = 400ULL * PAGER_MIB; /* ~4.9% <= 6% -> CRITICAL */
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(st.pressure == PRESSURE_CRITICAL);
	assert(act.kind == ACTION_GROW);
	assert(act.target_index == 1);
	assert(act.size_bytes == 2ULL * PAGER_GIB);

	/*
	 * 4. zswap_reject_burst (e.g. cold 85%-PRNG incompressible flood)
	 *    bypasses grow_cooldown_sec immediately at dt=0 even while pressure
	 *    is only WARN (healthy RAM, no critical PSI yet).
	 */
	pager_policy_init(&st);
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 3ULL * PAGER_GIB;    /* healthy 37.5% */
	m.mem.swap_total_bytes = 1ULL * PAGER_GIB;
	m.mem.swap_free_bytes = 200ULL * PAGER_MIB;      /* < 512 MiB min headroom */
	m.zswap.enabled = true;
	m.zswap.debugfs_present = true;
	m.zswap.max_pool_percent = 55;
	m.zswap.reject_compress_poor = 1000;
	m.disk.available = true;
	m.disk.total_bytes = 53ULL * PAGER_GIB;
	m.disk.avail_bytes = 30ULL * PAGER_GIB;

	/* Seed baseline reject counter while swapfile0 was just activated. */
	m.monotonic_sec = 400;
	st.last_grow_sec = 400;
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(act.kind == ACTION_NONE); /* held by grow_cooldown_sec=5, reject_delta=0 */

	/* Burst of +400 incompressible rejects in the same second (dt=0) -> bypass! */
	m.zswap.reject_compress_poor = 1400;
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(st.last_reject_delta == 400);
	assert(act.kind == ACTION_GROW);
	assert(act.target_index == 1);
	assert(act.size_bytes == 2ULL * PAGER_GIB);

	/*
	 * 5. Failed grow backoff still prevents same-second hot loops even under
	 *    CRITICAL pressure, but caps retry backoff to 1s.
	 */
	pager_policy_init(&st);
	st.last_grow_fail_sec = 500;
	m.monotonic_sec = 500; /* dt=0 after failure */
	m.psi.available = true;
	m.psi_full_triggered = true;
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(st.pressure == PRESSURE_CRITICAL);
	assert(act.kind == ACTION_NONE);

	m.monotonic_sec = 501; /* dt=1 >= 1s capped fail backoff */
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(st.pressure == PRESSURE_CRITICAL);
	assert(act.kind == ACTION_GROW);
	assert(act.target_index == 1);
}

static void test_policy_hysteresis_and_oom_safe_swapoff(void)
{
	struct pager_config cfg;
	pager_config_defaults(&cfg);

	struct pager_policy_state st;
	pager_policy_init(&st);

	struct pager_managed_file files[2];
	memset(files, 0, sizeof(files));
	files[0].index = 0;
	files[0].size_bytes = 1ULL * PAGER_GIB;
	files[0].used_bytes = 100ULL * PAGER_MIB;
	files[0].priority = 50;
	files[1].index = 1;
	files[1].size_bytes = 2ULL * PAGER_GIB;
	files[1].used_bytes = 1500ULL * PAGER_MIB;
	files[1].priority = 49;

	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 2ULL * PAGER_GIB;
	m.mem.swap_total_bytes = 3ULL * PAGER_GIB;
	m.mem.swap_free_bytes = 1472ULL * PAGER_MIB; /* ~52% used */
	m.psi.available = true;
	m.disk.available = true;
	m.disk.total_bytes = 53ULL * PAGER_GIB;
	m.disk.avail_bytes = 30ULL * PAGER_GIB;

	struct pager_action act;

	/* Start normal at t=100 */
	m.monotonic_sec = 100;
	pager_policy_evaluate(&st, &cfg, &m, files, 2, false, &act);
	assert(st.pressure == PRESSURE_NORMAL);
	assert(st.normal_since_sec == 100);
	assert(act.kind == ACTION_NONE);

	/* At t=220 (120s < 180s): still waiting for hysteresis */
	m.monotonic_sec = 220;
	pager_policy_evaluate(&st, &cfg, &m, files, 2, false, &act);
	assert(act.kind == ACTION_NONE);

	/* Brief WARN blip at t=230 resets normal_since_sec */
	m.monotonic_sec = 230;
	m.psi_some_triggered = true;
	pager_policy_evaluate(&st, &cfg, &m, files, 2, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(st.normal_since_sec == -1);

	/* Return to normal at t=240 (clears warn hysteresis since avail=25% > 20%) */
	m.monotonic_sec = 240;
	m.psi_some_triggered = false;
	pager_policy_evaluate(&st, &cfg, &m, files, 2, false, &act);
	assert(st.pressure == PRESSURE_NORMAL);
	assert(st.normal_since_sec == 240);

	/*
	 * At t=430 (190s >= 180s): OOM guard MUST block swapoff because
	 * files[1].used_bytes (1.5 GiB) + 15% headroom (1.2 GiB) = 2.7 GiB > 2.0 GiB avail!
	 */
	m.monotonic_sec = 430;
	pager_policy_evaluate(&st, &cfg, &m, files, 2, false, &act);
	assert(act.kind == ACTION_NONE);
	assert(st.swapoff_blocked_oom == true);

	/*
	 * Now RAM frees up to 4.5 GiB and swapfile1 drains to 200 MiB (total used 300 MiB < 40%).
	 * Active PSI stall (some_avg10 = 3.0) STILL blocks swapoff.
	 */
	files[1].used_bytes = 200ULL * PAGER_MIB;
	m.mem.mem_available_bytes = 4500ULL * PAGER_MIB;
	m.mem.swap_free_bytes = 3ULL * PAGER_GIB - 300ULL * PAGER_MIB;
	m.psi.some_avg10 = 3.0;
	m.monotonic_sec = 440;
	pager_policy_evaluate(&st, &cfg, &m, files, 2, false, &act);
	assert(act.kind == ACTION_NONE);
	assert(st.swapoff_blocked_oom == true);

	/* Clear PSI stall -> safe LIFO shrink of swapfile1! */
	m.psi.some_avg10 = 0.0;
	m.monotonic_sec = 445;
	pager_policy_evaluate(&st, &cfg, &m, files, 2, false, &act);
	assert(act.kind == ACTION_SHRINK);
	assert(act.target_index == 1);
	assert(st.swapoff_blocked_oom == false);

	/* While a shrink worker is active, do not emit duplicate shrinks */
	pager_policy_evaluate(&st, &cfg, &m, files, 2, true, &act);
	assert(act.kind == ACTION_NONE);
}

static void test_tuning_wkdm_fallback_zram_and_mglru(void)
{
	char tmp[PAGER_PATH_MAX];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);

	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/sys/vm", paths.proc_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/kernel/mm/lru_gen", paths.sys_root);
	mkdir_tree(p);

	/* Create mock sysfs/sysctl writable files */
	const char *zparams[] = {
		"enabled", "compressor", "fallback_compressor",
		"shrinker_enabled", "max_pool_percent",
		"accept_threshold_percent", "backingless"
	};
	for (size_t i = 0; i < sizeof(zparams) / sizeof(zparams[0]); i++) {
		snprintf(p, sizeof(p), "%s/module/zswap/parameters/%s",
			 paths.sys_root, zparams[i]);
		write_file_str(p, "N\n");
	}
	snprintf(p, sizeof(p), "%s/sys/vm/page-cluster", paths.proc_root);
	write_file_str(p, "3\n");
	snprintf(p, sizeof(p), "%s/sys/vm/watermark_boost_factor", paths.proc_root);
	write_file_str(p, "15000\n");
	snprintf(p, sizeof(p), "%s/sys/vm/watermark_scale_factor", paths.proc_root);
	write_file_str(p, "10\n");
	snprintf(p, sizeof(p), "%s/sys/vm/swappiness", paths.proc_root);
	write_file_str(p, "60\n");
	snprintf(p, sizeof(p), "%s/kernel/mm/lru_gen/enabled", paths.sys_root);
	write_file_str(p, "0x0000\n");
	snprintf(p, sizeof(p), "%s/kernel/mm/lru_gen/min_ttl_ms", paths.sys_root);
	write_file_str(p, "1000\n");

	snprintf(p, sizeof(p), "%s/crypto", paths.proc_root);
	write_file_str(p,
		"name         : wkdm\n"
		"driver       : wkdm-apple\n"
		"type         : acomp\n"
		"\n"
		"name         : zstd\n"
		"driver       : zstd-generic\n"
		"type         : scomp\n");

	struct pager_config cfg;
	pager_config_defaults(&cfg);

	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;

	struct pager_tuning_report rep;
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.wkdm_available == true);
	assert(rep.zstd_available == true);
	assert(rep.zswap_configured == true);
	assert(rep.zswap_backingless == true);
	assert(rep.zswap_fallback_set == true);
	assert(rep.mglru_enabled == true);
	assert(rep.active_swappiness == 180);
	assert(rep.active_max_pool_pct == 55);
	assert(rep.active_watermark_scale == 200);
	assert(rep.active_min_ttl_ms == 0);

	char val[64];
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/compressor", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "wkdm") == 0);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/fallback_compressor", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "zstd") == 0);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/max_pool_percent", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "55") == 0);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/backingless", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "Y") == 0);
	snprintf(p, sizeof(p), "%s/sys/vm/page-cluster", paths.proc_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "0") == 0);
	snprintf(p, sizeof(p), "%s/sys/vm/watermark_boost_factor", paths.proc_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "0") == 0);
	snprintf(p, sizeof(p), "%s/sys/vm/watermark_scale_factor", paths.proc_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "200") == 0);
	snprintf(p, sizeof(p), "%s/sys/vm/swappiness", paths.proc_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "180") == 0);
	snprintf(p, sizeof(p), "%s/kernel/mm/lru_gen/enabled", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "y") == 0);
	snprintf(p, sizeof(p), "%s/kernel/mm/lru_gen/min_ttl_ms", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "0") == 0);

	/* Explicit non-zero lru_gen_min_ttl_ms override still writes through. */
	cfg.lru_gen_min_ttl_ms = 500;
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.active_min_ttl_ms == 500);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "500") == 0);
	cfg.lru_gen_min_ttl_ms = 0;
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.active_min_ttl_ms == 0);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "0") == 0);

	/*
	 * Active zram0 MUST skip zswap even when backingless zswap is supported
	 * (prevents zswap -> zram0 double-compression and swap-device write errors).
	 */
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
	write_file_str(p, "N\n");
	m.swaps.has_zram = true;

	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.zswap_skipped_for_zram == true);
	assert(rep.zswap_configured == false);
	assert(rep.active_swappiness == 180);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "N") == 0);

	/* Stock kernel with zram0 active and NO backingless zswap: still skip zswap */
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/backingless", paths.sys_root);
	unlink(p);
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.zswap_skipped_for_zram == true);
	assert(rep.zswap_configured == false);
	assert(rep.active_swappiness == 180);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "N") == 0);

	/* Stock kernel with zstd and lz4 on 8 GiB RAM, no backingless mode. */
	m.swaps.has_zram = false;
	/* An exposed fallback knob must not make zstd its own fallback. */
	snprintf(p, sizeof(p), "%s/crypto", paths.proc_root);
	write_file_str(p, "name : zstd\ntype : scomp\n\nname : lz4\ntype : scomp\n");

	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.wkdm_available == false);
	assert(rep.zswap_configured == true);
	assert(rep.zswap_fallback_set == false);
	assert(rep.active_max_pool_pct == 50);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/max_pool_percent", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "50") == 0);

	/* Stock kernel without WKdm or a fallback knob, 16 GiB RAM: 35% */
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/fallback_compressor", paths.sys_root);
	unlink(p);
	m.mem.mem_total_bytes = 16ULL * PAGER_GIB;
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.wkdm_available == false);
	assert(rep.zswap_configured == true);
	assert(rep.zswap_fallback_set == false);
	assert(rep.active_max_pool_pct == 35);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/compressor", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "zstd") == 0);

	char crypto[PAGER_PATH_MAX + 32];
	snprintf(crypto, sizeof(crypto), "%s/crypto", paths.proc_root);
	write_file_str(crypto, "name : lz4\ntype : acomp\n");
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(strcmp(rep.active_compressor, "lz4") == 0);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "lz4") == 0);

	/* No registered compressor we can use: preserve the kernel choice. */
	write_file_str(crypto, "name : lz4\ntype : shash\n");
	write_file_str(p, "lzo");
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(!rep.active_compressor[0]);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "lzo") == 0);

	/* Do not claim WKdm or program its fallback if selection failed. */
	unlink(p);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/fallback_compressor", paths.sys_root);
	write_file_str(p, "none");
	write_file_str(crypto, "name : wkdm\ntype : acomp\n\nname : zstd\ntype : scomp\n");
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(!rep.active_compressor[0]);
	assert(!rep.zswap_fallback_set);
	assert(rep.active_max_pool_pct == 35);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "none") == 0);

	rm_rf_temp(tmp);
}

static void test_orphan_cleanup_and_adoption(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));
	char swap_dir[256];
	snprintf(swap_dir, sizeof(swap_dir), "%s/swap", tmp);
	mkdir_tree(swap_dir);

	char f0[384], f1[384], userf[384];
	snprintf(f0, sizeof(f0), "%s/swapfile0", swap_dir);
	snprintf(f1, sizeof(f1), "%s/swapfile1", swap_dir);
	snprintf(userf, sizeof(userf), "%s/user-keep", swap_dir);
	write_file_str(f0, "active");
	write_file_str(f1, "orphan");
	write_file_str(userf, "keep");

	struct pager_swaps_snapshot swaps;
	memset(&swaps, 0, sizeof(swaps));
	swaps.count = 1;
	snprintf(swaps.entries[0].path, sizeof(swaps.entries[0].path), "%s", f0);
	swaps.entries[0].size_bytes = 1ULL * PAGER_GIB;
	swaps.entries[0].used_bytes = 64ULL * PAGER_MIB;
	swaps.entries[0].priority = 50;
	swaps.entries[0].is_managed = true;
	swaps.entries[0].managed_index = 0;

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx, NULL);

	int removed = pager_cleanup_orphan_swapfiles(&ops, swap_dir, &swaps);
	assert(removed == 1);

	struct stat st;
	assert(stat(f0, &st) == 0);
	assert(stat(f1, &st) < 0 && errno == ENOENT);
	assert(stat(userf, &st) == 0);

	struct pager_managed_file adopted[PAGER_MAX_SWAPFILES];
	size_t n = pager_adopt_active_swapfiles(swap_dir, &swaps, 500,
						adopted, PAGER_MAX_SWAPFILES);
	assert(n == 1);
	assert(adopted[0].index == 0);
	assert(adopted[0].size_bytes == 1ULL * PAGER_GIB);
	assert(adopted[0].used_bytes == 64ULL * PAGER_MIB);
	assert(adopted[0].priority == 50);

	rm_rf_temp(tmp);
}

/*
 * swapon("/dev/mapper/aurora-swap<N>") follows the udev symlink, so the kernel
 * lists the mapping as /dev/dm-<K> in /proc/swaps.
 */
static void test_encrypted_swap_listed_as_dm_node(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.proc_root);
	mkdir_tree(paths.swap_dir);

	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/swaps", paths.proc_root);
	write_file_str(p,
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		"/dev/dm-3                               partition\t1048576\t\t65536\t\t50\n"
		"/dev/dm-4                               partition\t2097152\t\t0\t\t-2\n");
	snprintf(p, sizeof(p), "%s/class/block/dm-3/dm", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/class/block/dm-3/dm/name", paths.sys_root);
	write_file_str(p, "aurora-swap0\n");
	snprintf(p, sizeof(p), "%s/class/block/dm-4/dm", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/class/block/dm-4/dm/name", paths.sys_root);
	write_file_str(p, "vg0-swap\n");

	struct pager_swaps_snapshot swaps;
	assert(pager_read_swaps(&paths, paths.swap_dir, &swaps) == 0);
	assert(swaps.count == 2);
	assert(swaps.entries[0].is_managed == true);
	assert(swaps.entries[0].managed_index == 0);
	/* Somebody else's mapping stays external. */
	assert(swaps.entries[1].is_managed == false);
	assert(strcmp(swaps.entries[1].path, "/dev/dm-4") == 0);
	assert(swaps.external_swap_free_bytes == 2ULL * PAGER_GIB);

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx, NULL);

	/* A restarted daemon keeps the live backing file ... */
	char f0[PAGER_PATH_MAX + 32];
	snprintf(f0, sizeof(f0), "%s/swapfile0", paths.swap_dir);
	write_file_str(f0, "live");
	assert(pager_cleanup_orphan_swapfiles(&ops, paths.swap_dir, &swaps) == 0);
	struct stat st;
	assert(stat(f0, &st) == 0);

	/* ... and closes the mapping when it shrinks. */
	struct pager_managed_file adopted[PAGER_MAX_SWAPFILES];
	assert(pager_adopt_active_swapfiles(paths.swap_dir, &swaps, 500,
					    adopted, PAGER_MAX_SWAPFILES) == 1);
	assert(adopted[0].encrypted_ephemeral == true);
	assert(strcmp(adopted[0].dm_name, "aurora-swap0") == 0);
	assert(pager_deactivate_and_remove_swapfile(&ops, &adopted[0]) == 0);
	assert(strcmp(ctx.last_unwrap_dm, "aurora-swap0") == 0);
	assert(stat(f0, &st) < 0 && errno == ENOENT);

	rm_rf_temp(tmp);
}

/*
 * After a service restart inside a systemd mount namespace (PrivateTmp etc.),
 * the previous PID's /dev vfsmount is detached, so /proc/swaps lists the still
 * active mapping as /dm-<K> rather than /dev/dm-<K>.  The restarted daemon must
 * still adopt it instead of unlinking its backing file as an orphan.
 */
static void test_detached_dm_swap_adopted_after_service_restart(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.proc_root);
	mkdir_tree(paths.swap_dir);

	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/swaps", paths.proc_root);
	write_file_str(p,
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		"/dm-0                                   partition\t1048576\t\t1212\t\t50\n"
		"/dm-1                                   partition\t2097152\t\t0\t\t-2\n");
	snprintf(p, sizeof(p), "%s/class/block/dm-0/dm", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/class/block/dm-0/dm/name", paths.sys_root);
	write_file_str(p, "aurora-swap0\n");
	snprintf(p, sizeof(p), "%s/class/block/dm-1/dm", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/class/block/dm-1/dm/name", paths.sys_root);
	write_file_str(p, "vg0-swap\n");

	struct pager_swaps_snapshot swaps;
	assert(pager_read_swaps(&paths, paths.swap_dir, &swaps) == 0);
	assert(swaps.count == 2);
	assert(swaps.entries[0].is_managed == true);
	assert(swaps.entries[0].managed_index == 0);
	assert(strcmp(swaps.entries[0].path, "/dev/mapper/aurora-swap0") == 0);
	assert(swaps.entries[1].is_managed == false);
	assert(strcmp(swaps.entries[1].path, "/dm-1") == 0);

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx, NULL);

	char f0[PAGER_PATH_MAX + 32];
	snprintf(f0, sizeof(f0), "%s/swapfile0", paths.swap_dir);
	write_file_str(f0, "live");
	assert(pager_cleanup_orphan_swapfiles(&ops, paths.swap_dir, &swaps) == 0);
	struct stat st;
	assert(stat(f0, &st) == 0);

	struct pager_managed_file adopted[PAGER_MAX_SWAPFILES];
	assert(pager_adopt_active_swapfiles(paths.swap_dir, &swaps, 500,
					    adopted, PAGER_MAX_SWAPFILES) == 1);
	assert(adopted[0].encrypted_ephemeral == true);
	assert(strcmp(adopted[0].dm_name, "aurora-swap0") == 0);
	assert(pager_deactivate_and_remove_swapfile(&ops, &adopted[0]) == 0);
	assert(strcmp(ctx.last_unwrap_dm, "aurora-swap0") == 0);
	assert(stat(f0, &st) < 0 && errno == ENOENT);

	rm_rf_temp(tmp);
}

/* The daemon deactivates and unlinks what it takes for its own. */
static void test_similar_dm_swaps_stay_external(void)
{
	static const struct {
		const char *listed, *node, *name;
	} cases[] = {
		{ "/dev/dm-3", "dm-3", "aurora-swap0 \n" },
		{ "/dev/dm-3", "dm-3", "aurora-swap0\t\n" },
		{ "/dev/dm-3", "dm-3", "aurora-swap00\n" },
		/* 63 bytes of it are "aurora-swap0" and spaces */
		{ "/dev/dm-3", "dm-3",
		  "aurora-swap0                                                   x\n" },
		{ "/dev/dm-3\\040(deleted)", "dm-3", "aurora-swap0\n" },
		{ "/dev/dm-3p1", "dm-3", "aurora-swap0\n" },
		{ "/dev/dm-03", "dm-3", "aurora-swap0\n" },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		char tmp[128], p[PAGER_PATH_MAX + 128], line[256];
		make_temp_dir(tmp, sizeof(tmp));
		struct pager_paths paths;
		pager_paths_init(&paths, tmp);
		mkdir_tree(paths.proc_root);
		snprintf(p, sizeof(p), "%s/class/block/%s/dm", paths.sys_root, cases[i].node);
		mkdir_tree(p);
		snprintf(p, sizeof(p), "%s/class/block/%s/dm/name", paths.sys_root, cases[i].node);
		write_file_str(p, cases[i].name);
		snprintf(p, sizeof(p), "%s/swaps", paths.proc_root);
		snprintf(line, sizeof(line),
			 "Filename\tType\tSize\tUsed\tPriority\n%s partition\t1048576\t0\t-2\n",
			 cases[i].listed);
		write_file_str(p, line);

		struct pager_swaps_snapshot swaps;
		assert(pager_read_swaps(&paths, paths.swap_dir, &swaps) == 0);
		assert(swaps.count == 1);
		if (swaps.entries[0].is_managed)
			fprintf(stderr, "case %zu: %s taken for the pager's own\n", i, cases[i].listed);
		assert(swaps.entries[0].is_managed == false);
		assert(strcmp(swaps.entries[0].path, cases[i].listed) == 0);
		rm_rf_temp(tmp);
	}
}

static void test_status_json_file_and_socket(void)
{
	char tmp[PAGER_PATH_MAX];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_runtime_status st;
	memset(&st, 0, sizeof(st));
	st.pressure = PRESSURE_WARN;
	snprintf(st.reason, sizeof(st.reason), "zswap pool nearing max_pool_percent");
	st.uptime_sec = 42;
	st.page_size = 16384;
	st.mlocked = true;
	st.rss_bytes = 1800 * PAGER_KIB;
	st.enc.encrypted = true;
	st.enc.kind = ENC_LUKS2;
	snprintf(st.enc.mount_source, sizeof(st.enc.mount_source), "/dev/mapper/root");
	st.metrics.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	st.metrics.mem.mem_available_bytes = 1ULL * PAGER_GIB;
	st.metrics.disk.fs_kind = FS_KIND_BTRFS;
	st.metrics.disk.total_bytes = 53ULL * PAGER_GIB;
	st.metrics.disk.avail_bytes = 28ULL * PAGER_GIB;
	st.disk_floor_bytes = 5300ULL * PAGER_MIB;

	assert(pager_write_status_file(tmp, &st) == 0);

	char json[8192];
	int len = pager_format_status_json(&st, json, sizeof(json));
	assert(len > 0);
	assert(strstr(json, "\"pressure\": \"warn\"") != NULL);
	assert(strstr(json, "\"encryption\": \"luks2\"") != NULL);
	assert(strstr(json, "\"page_size\": 16384") != NULL);

	int lfd = pager_open_status_socket(tmp);
	assert(lfd >= 0);

	/* Spawn a child to serve one request while parent queries socket */
	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		usleep(20000);
		pager_serve_status_client(lfd, json, (size_t)len);
		close(lfd);
		_exit(0);
	}

	char reply[8192];
	int rlen = pager_query_status_socket(tmp, reply, sizeof(reply));
	assert(rlen == len);
	assert(strcmp(reply, json) == 0);

	close(lfd);
	rm_rf_temp(tmp);
}

static void test_metrics_parsers_and_swap_dir(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);

	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/pressure", paths.proc_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/kernel/debug/zswap", paths.sys_root);
	mkdir_tree(p);

	snprintf(p, sizeof(p), "%s/meminfo", paths.proc_root);
	write_file_str(p,
		"MemTotal:        8388608 kB\n"
		"MemFree:         1048576 kB\n"
		"MemAvailable:    2097152 kB\n"
		"SwapTotal:       4194304 kB\n"
		"SwapFree:        3145728 kB\n"
		"Zswap:            524288 kB\n"
		"Zswapped:        1572864 kB\n");

	snprintf(p, sizeof(p), "%s/pressure/memory", paths.proc_root);
	write_file_str(p,
		"some avg10=12.50 avg60=6.25 avg300=2.10 total=987654\n"
		"full avg10=1.25 avg60=0.50 avg300=0.10 total=12345\n");

	snprintf(p, sizeof(p), "%s/swaps", paths.proc_root);
	char swaps_txt[1024];
	snprintf(swaps_txt, sizeof(swaps_txt),
		 "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		 "/dev/zram0                              partition\t4194304\t\t1048576\t\t100\n"
		 "%s/swapfile0                            file\t\t1048576\t\t65536\t\t50\n",
		 paths.swap_dir);
	write_file_str(p, swaps_txt);

	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
	write_file_str(p, "Y\n");
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/compressor", paths.sys_root);
	write_file_str(p, "wkdm\n");
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/fallback_compressor", paths.sys_root);
	write_file_str(p, "zstd\n");
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/max_pool_percent", paths.sys_root);
	write_file_str(p, "50\n");
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/shrinker_enabled", paths.sys_root);
	write_file_str(p, "Y\n");
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/backingless", paths.sys_root);
	write_file_str(p, "Y\n");

	snprintf(p, sizeof(p), "%s/kernel/debug/zswap/pool_total_size", paths.sys_root);
	write_file_str(p, "536870912\n");
	snprintf(p, sizeof(p), "%s/kernel/debug/zswap/stored_pages", paths.sys_root);
	write_file_str(p, "98304\n");
	snprintf(p, sizeof(p), "%s/kernel/debug/zswap/reject_compress_poor", paths.sys_root);
	write_file_str(p, "42\n");
	snprintf(p, sizeof(p), "%s/kernel/debug/zswap/written_back_pages", paths.sys_root);
	write_file_str(p, "17\n");

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", paths.swap_dir);

	struct pager_metrics m;
	assert(pager_collect_metrics(&paths, &cfg, 77, false, false, &m) == 0);
	assert(m.mem.mem_total_bytes == 8ULL * PAGER_GIB);
	assert(m.mem.mem_available_bytes == 2ULL * PAGER_GIB);
	assert(m.psi.available == true);
	assert(m.psi.some_avg10 > 12.4 && m.psi.some_avg10 < 12.6);
	assert(m.psi.full_avg10 > 1.2 && m.psi.full_avg10 < 1.3);
	assert(m.zswap.enabled == true);
	assert(m.zswap.backingless == true);
	assert(m.zswap.shrinker_enabled == true);
	assert(m.zswap.max_pool_percent == 50);
	assert(strcmp(m.zswap.compressor, "wkdm") == 0);
	assert(strcmp(m.zswap.fallback_compressor, "zstd") == 0);
	assert(m.zswap.pool_total_size == 536870912ULL);
	assert(m.zswap.stored_pages == 98304ULL);
	assert(m.zswap.reject_compress_poor == 42ULL);
	assert(m.zswap.written_back_pages == 17ULL);
	assert(m.swaps.count == 2);
	assert(m.swaps.has_zram == true);
	assert(m.swaps.entries[1].is_managed == true);
	assert(m.swaps.entries[1].managed_index == 0);
	assert(m.swaps.entries[1].used_bytes == 64ULL * PAGER_MIB);

	/* Verify pager_ensure_swap_dir creates 0700 directory cleanly */
	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx, NULL);
	enum pager_fs_kind fk = FS_KIND_UNKNOWN;
	assert(pager_ensure_swap_dir(&ops, paths.swap_dir, &fk) == 0);
	struct stat st;
	assert(stat(paths.swap_dir, &st) == 0);
	assert(S_ISDIR(st.st_mode));
	assert((st.st_mode & 0777) == 0700);

	rm_rf_temp(tmp);
}

int main(void)
{
	printf("Running aurora-pagerd C unit & integration tests:\n");
	RUN_TEST(test_config_defaults_and_loading);
	RUN_TEST(test_sizing_and_disk_guardrails);
	RUN_TEST(test_swap_header_4k_and_16k);
	RUN_TEST(test_btrfs_and_ext4_swapfile_creation);
	RUN_TEST(test_encryption_detection);
	RUN_TEST(test_policy_growth_and_psi_zswap);
	RUN_TEST(test_policy_grow_cooldown_and_critical_bypass);
	RUN_TEST(test_policy_hysteresis_and_oom_safe_swapoff);
	RUN_TEST(test_tuning_wkdm_fallback_zram_and_mglru);
	RUN_TEST(test_orphan_cleanup_and_adoption);
	RUN_TEST(test_encrypted_swap_listed_as_dm_node);
	RUN_TEST(test_detached_dm_swap_adopted_after_service_restart);
	RUN_TEST(test_similar_dm_swaps_stay_external);
	RUN_TEST(test_status_json_file_and_socket);
	RUN_TEST(test_metrics_parsers_and_swap_dir);
	printf("All %d C tests passed.\n", tests_run);
	return 0;
}
