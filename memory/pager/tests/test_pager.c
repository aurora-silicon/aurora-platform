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
#include <linux/magic.h>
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

static void write_test_swapfile(const char *path, int idx, uint64_t page_size)
{
	int fd = open(path, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
	assert(fd >= 0);
	uint64_t sz = 16ULL * page_size;
	assert(ftruncate(fd, (off_t)sz) == 0);
	char label[16];
	snprintf(label, sizeof(label), "aurora-swap%d", idx);
	assert(pager_write_swap_header(fd, sz, page_size, label) == 0);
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

static const char *test_tmp_root(void)
{
	const char *env = getenv("TMPDIR");
	if (env && env[0] == '/' && strlen(env) < 64)
		return env;
	return "/tmp";
}

static void make_temp_dir(char *buf, size_t sz)
{
	snprintf(buf, sz, "%s/aurora-pager-test-XXXXXX", test_tmp_root());
	char *r = mkdtemp(buf);
	assert(r != NULL);
}

static void rm_rf_temp(const char *path)
{
	/* Only allow deleting <tmp_root>/aurora-pager-test-* */
	char prefix[128];
	snprintf(prefix, sizeof(prefix), "%s/aurora-pager-test-", test_tmp_root());
	assert(strncmp(path, prefix, strlen(prefix)) == 0);
	assert(strchr(path, '\'') == NULL);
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
	int last_swapon_flags;
	char last_swapon_path[PAGER_PATH_MAX];
	char last_swapoff_path[PAGER_PATH_MAX];
	char mock_swaps_file[PAGER_PATH_MAX + 64];
	int fail_nocow;
	int fail_swapon;
	enum pager_fs_kind mock_fs_kind;
};

static int mock_swapon(void *vctx, const char *path, int flags)
{
	struct mock_fs_ctx *c = (struct mock_fs_ctx *)vctx;
	c->swapon_calls++;
	c->last_swapon_flags = flags;
	snprintf(c->last_swapon_path, sizeof(c->last_swapon_path), "%s", path);
	if (c->fail_swapon)
		return -EINVAL;
	if (c->mock_swaps_file[0] != '\0') {
		char resolved[PAGER_PATH_MAX];
		const char *effective = path;
		if (strncmp(path, "/proc/self/fd/", 14) == 0) {
			ssize_t rl = readlink(path, resolved, sizeof(resolved) - 1);
			if (rl > 0) {
				resolved[rl] = '\0';
				effective = resolved;
			}
		}
		const char *base = strrchr(effective, '/');
		base = base ? base + 1 : effective;
		char listed[PAGER_PATH_MAX + 16];
		const char *type = "file";
		if (strncmp(base, "zram", 4) == 0) {
			snprintf(listed, sizeof(listed), "/dev/%.64s", base);
			type = "partition";
		} else {
			snprintf(listed, sizeof(listed), "%s", effective);
		}
		int prio = (flags & SWAP_FLAG_PRIO_MASK) >> SWAP_FLAG_PRIO_SHIFT;
		FILE *fp = fopen(c->mock_swaps_file, "ae");
		assert(fp != NULL);
		fprintf(fp, "%s\t%s\t1024\t0\t%d\n", listed, type, prio);
		fclose(fp);
	}
	return 0;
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

static int mock_statfs_kind(void *vctx, const char *path,
			    enum pager_fs_kind *kind_out)
{
	struct mock_fs_ctx *c = (struct mock_fs_ctx *)vctx;
	(void)path;
	if (kind_out)
		*kind_out = c->mock_fs_kind;
	return 0;
}

static void init_mock_ops(struct pager_fs_ops *ops, struct mock_fs_ctx *ctx)
{
	memset(ctx, 0, sizeof(*ctx));
	ctx->mock_fs_kind = FS_KIND_EXT4;
	memset(ops, 0, sizeof(*ops));
	ops->ctx = ctx;
	ops->do_swapon = mock_swapon;
	ops->do_swapoff = mock_swapoff;
	ops->do_set_nocow = mock_set_nocow;
	ops->do_create_subvol = mock_create_subvol;
	ops->do_statfs_kind = mock_statfs_kind;
}

static void create_mock_dm_dev(const char *sys_root,
			       unsigned int maj, unsigned int min,
			       const char *dm_name,
			       const char *dm_uuid,
			       const char *dm_table,
			       const char *size_sectors)
{
	char p[PAGER_PATH_MAX + 160];
	char line[PAGER_PATH_MAX + 64];
	snprintf(p, sizeof(p), "%s/dev/block/%u:%u/dm", sys_root, maj, min);
	mkdir_tree(p);
	if (dm_name) {
		snprintf(p, sizeof(p), "%s/dev/block/%u:%u/dm/name", sys_root, maj, min);
		snprintf(line, sizeof(line), "%s\n", dm_name);
		write_file_str(p, line);
	}
	if (dm_uuid) {
		snprintf(p, sizeof(p), "%s/dev/block/%u:%u/dm/uuid", sys_root, maj, min);
		snprintf(line, sizeof(line), "%s\n", dm_uuid);
		write_file_str(p, line);
	}
	if (dm_table) {
		snprintf(p, sizeof(p), "%s/dev/block/%u:%u/dm/table", sys_root, maj, min);
		write_file_str(p, dm_table);
	}
	if (size_sectors) {
		snprintf(p, sizeof(p), "%s/dev/block/%u:%u/size", sys_root, maj, min);
		snprintf(line, sizeof(line), "%s\n", size_sectors);
		write_file_str(p, line);
	}
}

static void setup_mock_luks2_mount(const struct pager_paths *paths,
				   const char *mount_point,
				   const char *fstype)
{
	char p[PAGER_PATH_MAX + 160];
	snprintf(p, sizeof(p), "%s/self", paths->proc_root);
	mkdir_tree(p);
	create_mock_dm_dev(paths->sys_root, 254, 0, "aurora-test-root",
			   "CRYPT-LUKS2-0123456789abcdef0123456789abcdef-root",
			   "0 2097152 crypt aes-xts-plain64 00000000 0 259:2 32768\n",
			   "2097152");
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths->proc_root);
	char mi[1024];
	snprintf(mi, sizeof(mi),
		 "29 1 254:0 / %s rw,relatime - %s /dev/mapper/aurora-test-root rw\n",
		 mount_point, fstype);
	write_file_str(p, mi);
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
	/* Legacy encrypt_unencrypted=auto is migrated/enforced as REQUIRE. */
	assert(cfg.encrypt_unencrypted == ENCRYPT_MODE_REQUIRE);
	assert(cfg.zswap_mode == ZSWAP_MODE_ENABLE);
	assert(cfg.vm_swappiness == 180);
	assert(cfg.vm_watermark_scale == 250);
	assert(cfg.lru_gen_min_ttl_ms == 1500);
	assert(cfg.mlock_daemon == false);

	/* Unsafe encrypt_unencrypted=never/off is rejected and enforced as REQUIRE. */
	write_file_str(conf, "encrypt_unencrypted = never\n");
	assert(pager_config_load(&cfg, conf) == 0);
	assert(cfg.encrypt_unencrypted == ENCRYPT_MODE_REQUIRE);

	struct pager_enc_info enc_no;
	memset(&enc_no, 0, sizeof(enc_no));
	enc_no.encrypted = false;
	enc_no.kind = ENC_NONE;
	cfg.encrypt_unencrypted = ENCRYPT_MODE_NEVER;
	assert(pager_disk_swap_allowed(&cfg, &enc_no) == false);
	cfg.encrypt_unencrypted = ENCRYPT_MODE_AUTO;
	assert(pager_disk_swap_allowed(&cfg, &enc_no) == false);
	cfg.encrypt_unencrypted = ENCRYPT_MODE_REQUIRE;
	assert(pager_disk_swap_allowed(&cfg, &enc_no) == false);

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
	m.kernel_zswap_safe = true;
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

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	char swap_dir[256];
	snprintf(swap_dir, sizeof(swap_dir), "%s/swap", tmp);
	mkdir_tree(swap_dir);
	setup_mock_luks2_mount(&paths, tmp, "btrfs");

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
	init_mock_ops(&ops, &ctx);

	/* 1. Btrfs + encrypted root: sets NOCOW, 0600, 16K header, descending prio */
	struct pager_managed_file f0;
	uint64_t sz = 1ULL * PAGER_MIB;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_BTRFS, 0, sz, 16384,
						  100, &f0) == 0);
	assert(ctx.nocow_calls == 1);
	assert(ctx.swapon_calls == 1);
	assert(f0.priority == 50);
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
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_BTRFS, 1, sz, 16384,
						  105, &f_fail) < 0);
	assert(stat(f_fail.backing_path, &st) < 0 && errno == ENOENT);
	ctx.fail_nocow = 0;

	/* 3. ext4 + encrypted root: skips NOCOW, succeeds */
	setup_mock_luks2_mount(&paths, tmp, "ext4");
	int prev_nocow = ctx.nocow_calls;
	struct pager_managed_file f1;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 1, sz, 4096,
						  110, &f1) == 0);
	assert(ctx.nocow_calls == prev_nocow);
	assert(f1.priority == 49);
	assert(pager_deactivate_and_remove_swapfile(&ops, &f1) == 0);

	/* 4. Unencrypted or unknown root MUST be refused (zero file created, zero loop). */
	struct pager_managed_file f2;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_no,
						  FS_KIND_EXT4, 2, sz, 16384,
						  120, &f2) == -EOPNOTSUPP);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, NULL,
						  FS_KIND_EXT4, 2, sz, 16384,
						  120, &f2) == -EOPNOTSUPP);
	char f2path[384];
	snprintf(f2path, sizeof(f2path), "%s/swapfile2", swap_dir);
	assert(stat(f2path, &st) < 0 && errno == ENOENT);

	/*
	 * 5. FD-bound re-verification: even if caller passes stale enc_yes,
	 *    switching the underlying mount to unencrypted or overlay MUST
	 *    fail closed and leave no swapfile behind.
	 */
	char mi_path[PAGER_PATH_MAX + 32];
	char mi[512];
	snprintf(mi_path, sizeof(mi_path), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 259:2 / %s rw,relatime - ext4 /dev/nvme0n1p2 rw\n", tmp);
	write_file_str(mi_path, mi);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 3, sz, 16384,
						  130, &f2) == -EOPNOTSUPP);
	char f3path[384];
	snprintf(f3path, sizeof(f3path), "%s/swapfile3", swap_dir);
	assert(stat(f3path, &st) < 0 && errno == ENOENT);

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

	/* Case 1: Btrfs on LUKS2 (verified active DM crypt table, anonymous 0:26 mountinfo) */
	create_mock_dm_dev(paths.sys_root, 254, 0, "aurora-test-root",
			   "CRYPT-LUKS2-0123456789abcdef0123456789abcdef-root",
			   "0 2097152 crypt aes-xts-plain64 00000000 0 259:2 32768\n",
			   "2097152");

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

	/* Verify --root isolation even if mountinfo names /dev/mapper/root. */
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

	/* Case 2: dm-inlinecrypt (verified active inlinecrypt target) */
	create_mock_dm_dev(paths.sys_root, 254, 0, "aurora-test-root",
			   "INLINECRYPT-aurora-root",
			   "0 2097152 inlinecrypt 259:2 0\n",
			   "2097152");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == true);
	assert(enc.kind == ENC_DM_INLINECRYPT);

	/* Case 3: LVM linear volume backed by verified LUKS2 slave */
	create_mock_dm_dev(paths.sys_root, 254, 0, "aurora-test-root",
			   "CRYPT-LUKS2-aaaa-cryptroot",
			   "0 2097152 crypt aes-xts-plain64 00000000 0 259:2 32768\n",
			   "2097152");
	create_mock_dm_dev(paths.sys_root, 254, 1, "aurora-test-vg0-root",
			   "LVM-abcdef123456",
			   "0 2097152 linear 254:0 0\n",
			   "2097152");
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

	/*
	 * Case 6: DM UUID labels MUST NOT bypass active DM table verification:
	 *  - CRYPT-LUKS2- UUID on a linear table -> REJECTED!
	 *  - CRYPT-LUKS2- UUID with missing table -> REJECTED!
	 *  - Partial table (crypt + linear) -> REJECTED!
	 *  - Incomplete sector coverage (table < size) -> REJECTED!
	 *  - cipher_null crypt target -> REJECTED!
	 *  - Non-encrypting integrity/verity targets -> fall through to slaves.
	 */
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 254:2 / %s rw,relatime - ext4 /dev/mapper/aurora-test-dm2 rw\n",
		 tmp);
	write_file_str(p, mi);

	/* 6a: Spoofed CRYPT-LUKS2- UUID on a linear DM target -> REJECTED. */
	create_mock_dm_dev(paths.sys_root, 254, 2, "aurora-test-dm2",
			   "CRYPT-LUKS2-spoofed-linear",
			   "0 2097152 linear 259:2 0\n", "2097152");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);
	assert(enc.kind == ENC_NONE);

	/* 6b: Partial coverage (crypt + linear) -> REJECTED. */
	create_mock_dm_dev(paths.sys_root, 254, 2, "aurora-test-dm2",
			   "CRYPT-LUKS2-partial",
			   "0 1048576 crypt aes-xts-plain64 0000 0 259:2 0\n"
			   "1048576 1048576 linear 259:2 1048576\n",
			   "2097152");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);

	/* 6c: Incomplete sector coverage -> REJECTED. */
	create_mock_dm_dev(paths.sys_root, 254, 2, "aurora-test-dm2",
			   "CRYPT-LUKS2-short",
			   "0 1048576 crypt aes-xts-plain64 0000 0 259:2 0\n",
			   "2097152");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);

	/* 6d: Null cipher -> REJECTED. */
	create_mock_dm_dev(paths.sys_root, 254, 2, "aurora-test-dm2",
			   "CRYPT-PLAIN-null",
			   "0 2097152 crypt cipher_null-ecb - 0 259:2 0\n",
			   "2097152");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);

	/* 6e: Valid full-coverage crypt table -> ENC_DM_CRYPT (or ENC_LUKS2). */
	create_mock_dm_dev(paths.sys_root, 254, 2, "aurora-test-dm2",
			   "CRYPT-PLAIN-real",
			   "0 2097152 crypt aes-xts-plain64 0000 0 259:2 0\n",
			   "2097152");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == true);
	assert(enc.kind == ENC_DM_CRYPT);

	/* 6f: integrity/verity target over unencrypted slave -> REJECTED; over LUKS2 slave -> LUKS2. */
	create_mock_dm_dev(paths.sys_root, 254, 2, "aurora-test-dm2",
			   "CRYPT-INTEGRITY-1234-data",
			   "0 2097152 integrity 259:2 0 4 J\n",
			   "2097152");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);

	snprintf(p, sizeof(p), "%s/dev/block/254:2/slaves/dm-0", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/dev/block/254:2/slaves/dm-0/dev", paths.sys_root);
	write_file_str(p, "254:0\n");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == true);
	assert(enc.kind == ENC_LUKS2);

	/*
	 * Case 7: Any loop ancestry MUST be rejected (even beneath dm-crypt!).
	 */
	create_mock_dm_dev(paths.sys_root, 254, 3, "aurora-test-dm-loop",
			   "CRYPT-LUKS2-over-loop",
			   "0 2097152 crypt aes-xts-plain64 0000 0 7:0 0\n",
			   "2097152");
	snprintf(p, sizeof(p), "%s/dev/block/7:0/loop", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/dev/block/254:3/slaves/loop0", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/dev/block/254:3/slaves/loop0/dev", paths.sys_root);
	write_file_str(p, "7:0\n");
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 254:3 / %s rw,relatime - ext4 /dev/mapper/aurora-test-dm-loop rw\n",
		 tmp);
	write_file_str(p, mi);
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);
	assert(enc.kind == ENC_NONE);

	/*
	 * Case 8: overlay filesystem MUST be rejected regardless of mount source.
	 */
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 0:42 / %s rw,relatime - overlay /dev/mapper/aurora-test-root rw\n",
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
	m.kernel_zswap_safe = true;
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
	m.kernel_zswap_safe = true;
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
	m.kernel_zswap_safe = true;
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
	m.kernel_zswap_safe = true;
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
	m.kernel_zswap_safe = true;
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
	m.kernel_zswap_safe = true;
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
	m.kernel_zswap_safe = true;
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
	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.sys_root);
	char swap_dir[256];
	snprintf(swap_dir, sizeof(swap_dir), "%s/swap", tmp);
	mkdir_tree(swap_dir);

	char f0[384], f1[384], userf[384];
	snprintf(f0, sizeof(f0), "%s/swapfile0", swap_dir);
	snprintf(f1, sizeof(f1), "%s/swapfile1", swap_dir);
	snprintf(userf, sizeof(userf), "%s/user-keep", swap_dir);
	write_test_swapfile(f0, 0, 16384);
	write_test_swapfile(f1, 1, 16384);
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

	int removed = pager_cleanup_orphan_swapfiles(&paths, swap_dir, &swaps);
	assert(removed == 1);

	struct stat st, f0_st;
	assert(stat(f0, &f0_st) == 0);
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
	assert(adopted[0].backing_dev == (uint64_t)f0_st.st_dev);
	assert(adopted[0].backing_ino == (uint64_t)f0_st.st_ino);

	/*
	 * Device+inode ownership guard: if an unrelated file replaces the path
	 * (different inode), deactivate_and_remove MUST NOT unlink it.
	 */
	char replacement[384];
	snprintf(replacement, sizeof(replacement), "%s/foreign-tmp", swap_dir);
	write_file_str(replacement, "user-precious-data");
	assert(rename(replacement, f0) == 0);

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);
	assert(pager_deactivate_and_remove_swapfile(&ops, &adopted[0]) == 0);
	assert(stat(f0, &st) == 0);
	char content[64];
	read_file_str(f0, content, sizeof(content));
	assert(strcmp(content, "user-precious-data") == 0);

	rm_rf_temp(tmp);
}

/*
 * Device-mapper swaps (/dev/dm-*, /dm-*, /dev/mapper/aurora-swap*) must ALWAYS
 * stay strictly external: the pager never adopts, closes, or unlinks them.
 */
static void test_dm_swaps_stay_strictly_external(void)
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
		"/dm-0                                   partition\t1048576\t\t1212\t\t49\n"
		"/dev/mapper/aurora-swap1                partition\t2097152\t\t0\t\t-2\n");

	snprintf(p, sizeof(p), "%s/class/block/dm-3/dm", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/class/block/dm-3/dm/name", paths.sys_root);
	write_file_str(p, "aurora-swap0\n");
	snprintf(p, sizeof(p), "%s/class/block/dm-0/dm", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/class/block/dm-0/dm/name", paths.sys_root);
	write_file_str(p, "aurora-swap0\n");

	struct pager_swaps_snapshot swaps;
	assert(pager_read_swaps(&paths, paths.swap_dir, &swaps) == 0);
	assert(swaps.count == 3);
	for (size_t i = 0; i < swaps.count; i++) {
		assert(swaps.entries[i].is_managed == false);
		assert(swaps.entries[i].managed_index == -1);
	}

	struct pager_managed_file adopted[PAGER_MAX_SWAPFILES];
	assert(pager_adopt_active_swapfiles(paths.swap_dir, &swaps, 500,
					    adopted, PAGER_MAX_SWAPFILES) == 0);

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
		char expected_path[PAGER_PATH_MAX];
		snprintf(expected_path, sizeof(expected_path), "%s", cases[i].listed);
		pager_unescape_proc_path(expected_path);
		assert(strcmp(swaps.entries[0].path, expected_path) == 0);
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
	st.zram_fallback_failed = true;
	st.degraded_no_swap = true;

	assert(pager_write_status_file(tmp, &st) == 0);

	char json[8192];
	int len = pager_format_status_json(&st, json, sizeof(json));
	assert(len > 0);
	assert(strstr(json, "\"pressure\": \"warn\"") != NULL);
	assert(strstr(json, "\"encryption\": \"luks2\"") != NULL);
	assert(strstr(json, "\"page_size\": 16384") != NULL);
	assert(strstr(json, "\"zram_fallback_failed\": true") != NULL);
	assert(strstr(json, "\"degraded_no_swap\": true") != NULL);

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
	assert(m.swaps.has_ram_only_zram == true);
	assert(m.swaps.has_zram_writeback == false);
	assert(m.swaps.entries[1].is_managed == true);
	assert(m.swaps.entries[1].managed_index == 0);
	assert(m.swaps.entries[1].used_bytes == 64ULL * PAGER_MIB);

	/* A zram device bound to a disk backing_dev is flagged as writeback, not RAM-only. */
	snprintf(p, sizeof(p), "%s/block/zram0", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/block/zram0/backing_dev", paths.sys_root);
	write_file_str(p, "/dev/nvme0n1p9\n");
	struct pager_swaps_snapshot wb_swaps;
	assert(pager_read_swaps(&paths, paths.swap_dir, &wb_swaps) == 0);
	assert(wb_swaps.has_zram == true);
	assert(wb_swaps.has_zram_writeback == true);
	assert(wb_swaps.has_ram_only_zram == false);
	assert(wb_swaps.entries[0].zram_has_backing_dev == true);

	/* Verify pager_ensure_swap_dir creates 0700 directory cleanly */
	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);
	enum pager_fs_kind fk = FS_KIND_UNKNOWN;
	assert(pager_ensure_swap_dir(&ops, paths.swap_dir, &fk) == 0);
	struct stat st;
	assert(stat(paths.swap_dir, &st) == 0);
	assert(S_ISDIR(st.st_mode));
	assert((st.st_mode & 0777) == 0700);

	rm_rf_temp(tmp);
}


static void test_ram_backed_fs_rejected(void)
{
	assert(pager_classify_fs_magic(TMPFS_MAGIC) == FS_KIND_TMPFS);
	assert(pager_classify_fs_magic(0x858458f6UL) == FS_KIND_RAMFS);
	assert(pager_classify_fs_magic(0x794c7630UL) == FS_KIND_OVERLAY);
	assert(pager_fs_is_ram_backed(FS_KIND_TMPFS) == true);
	assert(pager_fs_is_ram_backed(FS_KIND_RAMFS) == true);
	assert(pager_fs_is_ram_backed(FS_KIND_OVERLAY) == false);
	assert(pager_fs_is_unsupported(FS_KIND_TMPFS) == true);
	assert(pager_fs_is_unsupported(FS_KIND_RAMFS) == true);
	assert(pager_fs_is_unsupported(FS_KIND_OVERLAY) == true);
	assert(pager_fs_is_unsupported(FS_KIND_BTRFS) == false);
	assert(pager_fs_is_unsupported(FS_KIND_EXT4) == false);
	assert(strcmp(pager_fs_kind_str(FS_KIND_RAMFS), "ramfs") == 0);
	assert(strcmp(pager_fs_kind_str(FS_KIND_OVERLAY), "overlay") == 0);

	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));
	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	char swap_dir[256];
	snprintf(swap_dir, sizeof(swap_dir), "%s/swap", tmp);
	mkdir_tree(swap_dir);
	setup_mock_luks2_mount(&paths, tmp, "ext4");

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", swap_dir);

	struct pager_enc_info enc_yes;
	memset(&enc_yes, 0, sizeof(enc_yes));
	enc_yes.encrypted = true;
	enc_yes.kind = ENC_LUKS2;

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	struct pager_managed_file f;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_TMPFS, 0,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == -EOPNOTSUPP);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_RAMFS, 0,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == -EOPNOTSUPP);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_OVERLAY, 0,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == -EOPNOTSUPP);
	assert(ctx.swapon_calls == 0);

	/* pager_ensure_swap_dir() must also reject tmpfs/ramfs/overlay directly. */
	enum pager_fs_kind detected = FS_KIND_OTHER;
	ctx.mock_fs_kind = FS_KIND_TMPFS;
	assert(pager_ensure_swap_dir(&ops, swap_dir, &detected) == -EOPNOTSUPP);
	assert(detected == FS_KIND_TMPFS);
	ctx.mock_fs_kind = FS_KIND_RAMFS;
	assert(pager_ensure_swap_dir(&ops, swap_dir, &detected) == -EOPNOTSUPP);
	assert(detected == FS_KIND_RAMFS);
	ctx.mock_fs_kind = FS_KIND_OVERLAY;
	assert(pager_ensure_swap_dir(&ops, swap_dir, &detected) == -EOPNOTSUPP);
	assert(detected == FS_KIND_OVERLAY);
	ctx.mock_fs_kind = FS_KIND_EXT4;

	char f0[384];
	snprintf(f0, sizeof(f0), "%s/swapfile0", swap_dir);
	struct stat st;
	assert(stat(f0, &st) < 0 && errno == ENOENT);

	/* Policy must also refuse ACTION_GROW on tmpfs, ramfs, and overlay. */
	struct pager_policy_state pol;
	struct pager_metrics m;
	struct pager_action act;
	enum pager_fs_kind bad_kinds[3] = {
		FS_KIND_TMPFS, FS_KIND_RAMFS, FS_KIND_OVERLAY
	};
	for (size_t i = 0; i < 3; i++) {
		pager_policy_init(&pol);
		memset(&m, 0, sizeof(m));
		m.monotonic_sec = 50;
		m.page_size = 16384;
		m.kernel_zswap_safe = true;
		m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
		m.mem.mem_available_bytes = 300ULL * PAGER_MIB; /* CRITICAL */
		m.disk.available = true;
		m.disk.fs_kind = bad_kinds[i];
		m.disk.total_bytes = 32ULL * PAGER_GIB;
		m.disk.avail_bytes = 30ULL * PAGER_GIB;

		pager_policy_evaluate(&pol, &cfg, &m, NULL, 0, false, &act);
		assert(pol.pressure == PRESSURE_CRITICAL);
		assert(pol.disk_guardrail_hit == true);
		assert(act.kind == ACTION_NONE);
	}

	rm_rf_temp(tmp);
}

static void test_swapoff_external_direct_recovery_and_inode_guard(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.swap_dir);
	setup_mock_luks2_mount(&paths, tmp, "ext4");

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", paths.swap_dir);

	struct pager_enc_info enc_yes;
	assert(pager_detect_encryption(&paths, cfg.swap_dir, &enc_yes) == 0);
	assert(enc_yes.encrypted == true);

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	/* 1. Create direct swapfile0 on an encrypted disk. */
	struct pager_managed_file files[PAGER_MAX_SWAPFILES];
	size_t file_count = 0;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 0,
						  1ULL * PAGER_MIB, 16384,
						  100, &files[0]) == 0);
	file_count = 1;
	struct stat st;
	assert(stat(files[0].backing_path, &st) == 0);
	assert(files[0].backing_ino == (uint64_t)st.st_ino);

	/*
	 * 2. Simulate external `swapoff -a`: /proc/swaps is now empty.
	 *    pager_sync_managed_files must unlink our owned swapfile0 cleanly.
	 */
	struct pager_swaps_snapshot empty_swaps;
	memset(&empty_swaps, 0, sizeof(empty_swaps));
	pager_sync_managed_files(files, &file_count, &empty_swaps, -1, false);
	assert(file_count == 0);
	assert(stat(files[0].backing_path, &st) < 0 && errno == ENOENT);

	/*
	 * 3. Recreate slot 0 cleanly after external swapoff.
	 */
	struct pager_managed_file recreated;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 0,
						  1ULL * PAGER_MIB, 16384,
						  200, &recreated) == 0);
	assert(ctx.swapon_calls == 2);
	assert(pager_deactivate_and_remove_swapfile(&ops, &recreated) == 0);

	rm_rf_temp(tmp);
}

static void test_detached_separate_var_mount_adoption_after_restart(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/self", paths.proc_root);
	mkdir_tree(p);
	mkdir_tree(paths.swap_dir);

	char f0[PAGER_PATH_MAX + 32];
	snprintf(f0, sizeof(f0), "%s/swapfile0", paths.swap_dir);
	write_file_str(f0, "live");

	/* Case 1: /var is a separate mount; /proc/swaps strips /var after restart. */
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	char mi[1024];
	snprintf(mi, sizeof(mi),
		 "29 1 254:0 / / rw,relatime - ext4 /dev/mapper/root rw\n"
		 "45 29 254:1 / %s/var rw,relatime - ext4 /dev/mapper/var rw\n",
		 tmp);
	write_file_str(p, mi);

	snprintf(p, sizeof(p), "%s/swaps", paths.proc_root);
	write_file_str(p,
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		"/swap/aurora-pager/swapfile0            file\t\t1048576\t\t32768\t\t50\n"
		"/swap/aurora-pager/swapfile0\\040(deleted) file\t\t1048576\t\t0\t\t49\n"
		"/swap/aurora-pager/swapfile5            file\t\t1048576\t\t0\t\t48\n");

	struct pager_swaps_snapshot swaps;
	assert(pager_read_swaps(&paths, paths.swap_dir, &swaps) == 0);
	assert(swaps.count == 3);
	assert(swaps.entries[0].is_managed == true);
	assert(swaps.entries[0].managed_index == 0);
	assert(strcmp(swaps.entries[0].path, f0) == 0);
	/* Deleted and non-existent entries stay external. */
	assert(swaps.entries[1].is_managed == false);
	assert(swaps.entries[2].is_managed == false);

	/* Orphan cleanup keeps active swapfile0; adoption picks it up cleanly. */
	assert(pager_cleanup_orphan_swapfiles(&paths, paths.swap_dir, &swaps) == 0);
	struct stat st;
	assert(stat(f0, &st) == 0);

	struct pager_managed_file adopted[PAGER_MAX_SWAPFILES];
	assert(pager_adopt_active_swapfiles(paths.swap_dir, &swaps, 500,
					    adopted, PAGER_MAX_SWAPFILES) == 1);
	assert(adopted[0].index == 0);
	assert(strcmp(adopted[0].active_path, f0) == 0);
	assert(strcmp(adopted[0].backing_path, f0) == 0);
	assert(adopted[0].backing_dev == (uint64_t)st.st_dev);
	assert(adopted[0].backing_ino == (uint64_t)st.st_ino);

	/* Case 2: swap_dir itself is a separate mount; /proc/swaps lists /swapfile0. */
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 254:0 / / rw,relatime - ext4 /dev/mapper/root rw\n"
		 "52 29 0:30 /swap %s rw,relatime - btrfs /dev/mapper/root rw\n",
		 paths.swap_dir);
	write_file_str(p, mi);
	snprintf(p, sizeof(p), "%s/swaps", paths.proc_root);
	write_file_str(p,
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		"/swapfile0                              file\t\t1048576\t\t4096\t\t50\n");

	assert(pager_read_swaps(&paths, paths.swap_dir, &swaps) == 0);
	assert(swaps.count == 1);
	assert(swaps.entries[0].is_managed == true);
	assert(swaps.entries[0].managed_index == 0);
	assert(strcmp(swaps.entries[0].path, f0) == 0);

	rm_rf_temp(tmp);
}

static void test_tight_disk_zram_fallback_policy(void)
{
	struct pager_config cfg;
	pager_config_defaults(&cfg);

	/* Baseline matches min(RAM, 8 GiB). */
	uint64_t ram_m2 = 7577ULL * PAGER_MIB; /* ~7.4 GiB usable on 8 GB Mac */
	assert(pager_compute_zram_baseline_bytes(ram_m2, 16384) == ram_m2);
	assert(pager_compute_zram_baseline_bytes(32ULL * PAGER_GIB, 16384) ==
	       8ULL * PAGER_GIB);

	struct pager_metrics m;
	uint64_t zram_sz = 0;

	/* 1. Healthy 8 GB Mac: plenty of free disk -> no zram fallback needed. */
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.kernel_zswap_safe = true;
	m.mem.mem_total_bytes = ram_m2;
	m.disk.available = true;
	m.disk.fs_kind = FS_KIND_BTRFS;
	m.disk.total_bytes = 53ULL * PAGER_GIB;
	m.disk.avail_bytes = 25ULL * PAGER_GIB;
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == false);
	assert(zram_sz == 0);

	/*
	 * 2. Nearly-full 250 GiB SSD on 8 GB M2 mini: 10% floor = 25 GiB,
	 *    28.6 GiB free -> only ~3.6 GiB disk budget (< 7.4 GiB zram).
	 *    Must trigger fallback zram at full 7.4 GiB baseline!
	 */
	m.disk.total_bytes = 250ULL * PAGER_GIB;
	m.disk.avail_bytes = 25ULL * PAGER_GIB + 3686ULL * PAGER_MIB;
	assert(pager_compute_disk_swap_budget_bytes(&cfg, &m, 0) == 3686ULL * PAGER_MIB);
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == true);
	assert(zram_sz == ram_m2);

	/* 3. Almost zero free space above floor (< 256 MiB min_chunk -> 0 budget). */
	m.disk.avail_bytes = 25ULL * PAGER_GIB + 100ULL * PAGER_MIB;
	assert(pager_compute_disk_swap_budget_bytes(&cfg, &m, 0) == 0);
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == true);
	assert(zram_sz == ram_m2);

	/* 4. RAM-backed / overlay / unencrypted swap_dir: budget is 0 even if 30 GiB free. */
	m.disk.fs_kind = FS_KIND_TMPFS;
	m.disk.total_bytes = 32ULL * PAGER_GIB;
	m.disk.avail_bytes = 30ULL * PAGER_GIB;
	assert(pager_compute_disk_swap_budget_bytes(&cfg, &m, 0) == 0);
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == true);
	assert(zram_sz == ram_m2);
	m.disk.fs_kind = FS_KIND_RAMFS;
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == true);
	m.disk.fs_kind = FS_KIND_OVERLAY;
	assert(pager_compute_disk_swap_budget_bytes(&cfg, &m, 0) == 0);
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == true);
	m.disk.fs_kind = FS_KIND_EXT4;
	m.disk.encryption_blocked = true;
	assert(pager_compute_disk_swap_budget_bytes(&cfg, &m, 0) == 0);
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == true);
	assert(zram_sz == ram_m2);

	/* 5a. Writeback-backed zram does NOT satisfy RAM-only fallback requirement. */
	m.swaps.has_zram = true;
	m.swaps.has_zram_writeback = true;
	m.swaps.has_ram_only_zram = false;
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == true);

	/* 5b. Already active RAM-only zram (e.g. after service restart) -> idempotent false. */
	m.swaps.has_ram_only_zram = true;
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == false);

	/* 6. External swap partition >= baseline -> no fallback needed. */
	m.disk.encryption_blocked = false;
	m.swaps.has_zram = false;
	m.swaps.has_zram_writeback = false;
	m.swaps.has_ram_only_zram = false;
	m.mem.swap_total_bytes = 8ULL * PAGER_GIB;
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == false);

	/* 7. 32 GiB Mac with tight disk (5 GiB budget < 8 GiB cap) -> 8 GiB zram. */
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.kernel_zswap_safe = true;
	m.mem.mem_total_bytes = 32ULL * PAGER_GIB;
	m.disk.available = true;
	m.disk.fs_kind = FS_KIND_EXT4;
	m.disk.total_bytes = 100ULL * PAGER_GIB;
	m.disk.avail_bytes = 15ULL * PAGER_GIB; /* 10 GiB floor -> 5 GiB budget */
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == true);
	assert(zram_sz == 8ULL * PAGER_GIB);

	/* 8. 32 GiB Mac with 12 GiB disk budget (>= 8 GiB cap) -> false. */
	m.disk.avail_bytes = 22ULL * PAGER_GIB;
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == false);
}

static void test_zram_fallback_setup_skips_zram0_and_disables_zswap(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);

	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/block/zram0", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/block/zram0/disksize", paths.sys_root);
	write_file_str(p, "0\n");

	snprintf(p, sizeof(p), "%s/block/zram1", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/block/zram1/disksize", paths.sys_root);
	write_file_str(p, "0\n");
	snprintf(p, sizeof(p), "%s/block/zram1/comp_algorithm", paths.sys_root);
	write_file_str(p, "[lzo-rle] zstd lz4\n");
	snprintf(p, sizeof(p), "%s/block/zram1/reset", paths.sys_root);
	write_file_str(p, "0\n");

	mkdir_tree(paths.dev_root);
	char dev1[PAGER_PATH_MAX + 32];
	snprintf(dev1, sizeof(dev1), "%s/zram1", paths.dev_root);
	int fd = open(dev1, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
	assert(fd >= 0);
	uint64_t sz = 1ULL * PAGER_MIB;
	assert(ftruncate(fd, (off_t)sz) == 0);
	close(fd);

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	char dev_out[PAGER_PATH_MAX + 32];
	assert(pager_setup_zram_fallback(&paths, &ops, sz, 16384,
					 dev_out, sizeof(dev_out)) == 0);
	assert(strcmp(dev_out, dev1) == 0);
	assert(ctx.swapon_calls == 1);
	assert(strcmp(ctx.last_swapon_path, dev1) == 0);
	assert(((ctx.last_swapon_flags & SWAP_FLAG_PRIO_MASK) >>
		SWAP_FLAG_PRIO_SHIFT) == 100);

	char val[64];
	/* zram0 must remain completely untouched. */
	snprintf(p, sizeof(p), "%s/block/zram0/disksize", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "0") == 0);

	snprintf(p, sizeof(p), "%s/block/zram1/comp_algorithm", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "zstd") == 0);

	snprintf(p, sizeof(p), "%s/block/zram1/disksize", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "1048576") == 0);

	/* Verify 16 KiB SWAPSPACE2 header + label written to zram1. */
	fd = open(dev1, O_RDONLY);
	assert(fd >= 0);
	char magic[10];
	char label[11];
	assert(pread(fd, magic, 10, 16384 - 10) == 10);
	assert(memcmp(magic, "SWAPSPACE2", 10) == 0);
	assert(pread(fd, label, 11, 1052) == 11);
	assert(memcmp(label, "aurora-zram", 11) == 0);
	close(fd);

	/* Failed swapon must reset zram1 cleanly. */
	snprintf(p, sizeof(p), "%s/block/zram1/disksize", paths.sys_root);
	write_file_str(p, "0\n");
	ctx.fail_swapon = 1;
	assert(pager_setup_zram_fallback(&paths, &ops, sz, 16384,
					 dev_out, sizeof(dev_out)) == -EINVAL);
	snprintf(p, sizeof(p), "%s/block/zram1/reset", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "1") == 0);

	/* Active zram must disable pre-enabled zswap in tuning. */
	snprintf(p, sizeof(p), "%s/module/zswap/parameters", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
	write_file_str(p, "Y\n");
	struct pager_config cfg;
	pager_config_defaults(&cfg);
	cfg.apply_vm_tuning = false;
	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.kernel_zswap_safe = true;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.swaps.has_zram = true;
	m.zswap.enabled = true;
	struct pager_tuning_report rep;
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.zswap_skipped_for_zram == true);
	assert(rep.zswap_configured == false);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "N") == 0);

	rm_rf_temp(tmp);
}

static void test_startup_baseline_swapfile_precreation(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	setup_mock_luks2_mount(&paths, tmp, "ext4");

	/*
	 * 0. Baseline sizing matches stock zram capacity (min(RAM, 8 GiB)),
	 *    bounded by max_swap and disk headroom above the free-space floor.
	 */
	struct pager_config def_cfg;
	pager_config_defaults(&def_cfg);
	struct pager_metrics sm;
	memset(&sm, 0, sizeof(sm));
	sm.page_size = 16384;
	sm.disk.available = true;
	sm.disk.fs_kind = FS_KIND_EXT4;
	sm.disk.total_bytes = 250ULL * PAGER_GIB;
	sm.disk.avail_bytes = 120ULL * PAGER_GIB;

	/* 2 GiB VM -> ~2 GiB baseline (matches zram0, survives 680 MiB bursts) */
	sm.mem.mem_total_bytes = 2ULL * PAGER_GIB;
	assert(pager_compute_initial_swapfile_bytes(&def_cfg, &sm) == 2ULL * PAGER_GIB);
	/* 8 GiB Neo/M2 (7.4 GiB MemTotal) -> 7.4 GiB baseline */
	uint64_t ram_8g = (7580ULL * PAGER_MIB / 16384ULL) * 16384ULL;
	sm.mem.mem_total_bytes = ram_8g;
	assert(pager_compute_initial_swapfile_bytes(&def_cfg, &sm) == ram_8g);
	/* 16 GiB and 64 GiB Macs -> capped cleanly at 8 GiB */
	sm.mem.mem_total_bytes = 16ULL * PAGER_GIB;
	assert(pager_compute_initial_swapfile_bytes(&def_cfg, &sm) == 8ULL * PAGER_GIB);
	sm.mem.mem_total_bytes = 64ULL * PAGER_GIB;
	assert(pager_compute_initial_swapfile_bytes(&def_cfg, &sm) == 8ULL * PAGER_GIB);
	/* Disk headroom clamp (28 GiB avail on 250 GiB disk -> 3 GiB budget) */
	sm.disk.avail_bytes = 28ULL * PAGER_GIB;
	assert(pager_compute_initial_swapfile_bytes(&def_cfg, &sm) == 3ULL * PAGER_GIB);
	/* Explicit max_swap_cap_mib clamp */
	def_cfg.max_swap_cap_mib = 4096;
	sm.disk.avail_bytes = 120ULL * PAGER_GIB;
	assert(pager_compute_initial_swapfile_bytes(&def_cfg, &sm) == 4ULL * PAGER_GIB);

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", paths.swap_dir);
	cfg.initial_chunk_mib = 1;
	cfg.min_chunk_mib = 1;
	cfg.max_swap_cap_mib = 1;

	struct pager_enc_info enc_yes;
	memset(&enc_yes, 0, sizeof(enc_yes));
	enc_yes.encrypted = true;
	enc_yes.kind = ENC_LUKS2;

	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.monotonic_sec = 100;
	m.page_size = 16384;
	m.kernel_zswap_safe = true;
	m.mem.mem_total_bytes = 2ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 1500ULL * PAGER_MIB;
	m.zswap.enabled = true;
	m.zswap.backingless = false;
	m.disk.available = true;
	m.disk.fs_kind = FS_KIND_EXT4;
	m.disk.total_bytes = 40ULL * PAGER_GIB;
	m.disk.avail_bytes = 20ULL * PAGER_GIB;

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	/* 1. Disk-swap mode at startup pre-creates and activates swapfile0. */
	struct pager_managed_file files[PAGER_MAX_SWAPFILES];
	size_t file_count = 0;
	enum pager_fs_kind fs_kind = FS_KIND_EXT4;
	assert(pager_needs_baseline_swapfile(&cfg, &m, file_count) == true);
	assert(pager_ensure_baseline_swapfile(&paths, &ops, &cfg, &enc_yes, &m,
					      &fs_kind, false, 100,
					      files, &file_count) == 1);
	assert(file_count == 1);
	assert(files[0].index == 0);
	assert(files[0].size_bytes == 1ULL * PAGER_MIB);
	assert(ctx.swapon_calls == 1);

	/* 2. Calling again with file_count == 1 is a clean no-op. */
	assert(pager_ensure_baseline_swapfile(&paths, &ops, &cfg, &enc_yes, &m,
					      &fs_kind, false, 101,
					      files, &file_count) == 0);
	assert(file_count == 1);
	assert(ctx.swapon_calls == 1);

	/* 3. Tight-disk zram fallback active or active RAM-only zram skips baseline swapfile. */
	size_t zero_count = 0;
	assert(pager_ensure_baseline_swapfile(&paths, &ops, &cfg, &enc_yes, &m,
					      &fs_kind, true, 102,
					      files, &zero_count) == 0);
	assert(zero_count == 0);
	m.swaps.has_zram = true;
	m.swaps.has_ram_only_zram = true;
	assert(pager_needs_baseline_swapfile(&cfg, &m, 0) == false);
	assert(pager_ensure_baseline_swapfile(&paths, &ops, &cfg, &enc_yes, &m,
					      &fs_kind, false, 103,
					      files, &zero_count) == 0);
	assert(zero_count == 0);

	/* 4. Unencrypted or RAM-backed swap_dir never creates a baseline swapfile. */
	m.swaps.has_zram = false;
	m.swaps.has_ram_only_zram = false;
	m.disk.encryption_blocked = true;
	assert(pager_needs_baseline_swapfile(&cfg, &m, 0) == false);
	assert(pager_compute_initial_swapfile_bytes(&cfg, &m) == 0);
	m.disk.encryption_blocked = false;
	m.disk.fs_kind = FS_KIND_TMPFS;
	assert(pager_needs_baseline_swapfile(&cfg, &m, 0) == false);
	assert(pager_compute_initial_swapfile_bytes(&cfg, &m) == 0);

	/*
	 * 5. Policy recovers baseline swapfile0 immediately at both
	 *    PRESSURE_NORMAL and PRESSURE_WARN within grow_cooldown_sec of
	 *    startup if file_count == 0 and swap_total == 0 (e.g. external
	 *    `swapoff -a`), while still honoring last_grow_fail_sec backoff.
	 */
	m.disk.fs_kind = FS_KIND_EXT4;
	struct pager_policy_state st;
	pager_policy_init(&st);
	st.last_grow_sec = m.monotonic_sec; /* same second as startup */
	struct pager_action act;
	pager_policy_evaluate(&st, &cfg, &m, NULL, 0, false, &act);
	assert(st.pressure == PRESSURE_NORMAL);
	assert(act.kind == ACTION_GROW);
	assert(act.target_index == 0);
	assert(act.size_bytes == 1ULL * PAGER_MIB);

	cfg.grow_cooldown_sec = 5;
	m.psi_some_triggered = true;
	pager_policy_evaluate(&st, &cfg, &m, NULL, 0, false, &act);
	assert(st.pressure == PRESSURE_WARN);
	assert(act.kind == ACTION_GROW);
	assert(act.target_index == 0);
	m.psi_some_triggered = false;

	st.last_grow_fail_sec = m.monotonic_sec;
	pager_policy_evaluate(&st, &cfg, &m, NULL, 0, false, &act);
	assert(act.kind == ACTION_NONE);

	rm_rf_temp(tmp);
}

static void test_shrink_floor_keeps_last_swapfile(void)
{
	struct pager_config cfg;
	pager_config_defaults(&cfg);

	struct pager_policy_state st;
	pager_policy_init(&st);

	struct pager_managed_file files[2];
	memset(files, 0, sizeof(files));
	files[0].index = 0;
	files[0].size_bytes = 1ULL * PAGER_GIB;
	files[0].used_bytes = 0;
	files[0].priority = 50;
	files[1].index = 1;
	files[1].size_bytes = 2ULL * PAGER_GIB;
	files[1].used_bytes = 0;
	files[1].priority = 49;

	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.kernel_zswap_safe = true;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 6ULL * PAGER_GIB;
	m.mem.swap_total_bytes = 3ULL * PAGER_GIB;
	m.mem.swap_free_bytes = 3ULL * PAGER_GIB;
	m.psi.available = true;
	m.zswap.enabled = true;
	m.zswap.backingless = false;
	m.disk.available = true;
	m.disk.fs_kind = FS_KIND_BTRFS;
	m.disk.total_bytes = 53ULL * PAGER_GIB;
	m.disk.avail_bytes = 30ULL * PAGER_GIB;

	struct pager_action act;

	/* Establish normal state at t=100, then pass hysteresis at t=300. */
	m.monotonic_sec = 100;
	pager_policy_evaluate(&st, &cfg, &m, files, 2, false, &act);
	assert(act.kind == ACTION_NONE);

	/* With file_count == 2, top swapfile1 shrinks cleanly. */
	m.monotonic_sec = 300;
	pager_policy_evaluate(&st, &cfg, &m, files, 2, false, &act);
	assert(act.kind == ACTION_SHRINK);
	assert(act.target_index == 1);
	st.last_shrink_sec = 300;

	/*
	 * With file_count == 1 in disk-swap mode, ACTION_SHRINK MUST be refused
	 * even well past hysteresis & cooldown with 100% free swap and ample RAM.
	 */
	m.mem.swap_total_bytes = 1ULL * PAGER_GIB;
	m.mem.swap_free_bytes = 1ULL * PAGER_GIB;
	m.monotonic_sec = 600;
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(st.pressure == PRESSURE_NORMAL);
	assert(act.kind == ACTION_NONE);

	/*
	 * When fallback zram is active (has_ram_only_zram == true), an overflow
	 * swapfile0 CAN still shrink back to 0 because zram keeps swap active.
	 */
	m.swaps.has_zram = true;
	m.swaps.has_ram_only_zram = true;
	m.swaps.zram_total_bytes = 8ULL * PAGER_GIB;
	m.swaps.ram_only_zram_total_bytes = 8ULL * PAGER_GIB;
	m.monotonic_sec = 605;
	pager_policy_evaluate(&st, &cfg, &m, files, 1, false, &act);
	assert(act.kind == ACTION_SHRINK);
	assert(act.target_index == 0);
}

static void test_deletion_safety_read_failed_shrink_race_and_inode_guard(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.swap_dir);
	setup_mock_luks2_mount(&paths, tmp, "ext4");

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", paths.swap_dir);

	struct pager_enc_info enc_yes;
	assert(pager_detect_encryption(&paths, cfg.swap_dir, &enc_yes) == 0);
	assert(enc_yes.encrypted == true);

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	struct pager_managed_file files[2];
	size_t file_count = 0;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 0,
						  1ULL * PAGER_MIB, 16384,
						  100, &files[0]) == 0);
	file_count = 1;

	struct stat st;
	struct pager_swaps_snapshot empty_swaps;
	memset(&empty_swaps, 0, sizeof(empty_swaps));

	/* 1. Failed /proc/swaps read must NEVER unlink live swapfiles. */
	struct pager_swaps_snapshot failed_swaps;
	memset(&failed_swaps, 0, sizeof(failed_swaps));
	failed_swaps.read_failed = true;
	pager_sync_managed_files(files, &file_count, &failed_swaps, -1, false);
	assert(file_count == 1);
	assert(stat(files[0].backing_path, &st) == 0);
	assert(pager_cleanup_orphan_swapfiles(&paths, paths.swap_dir, &failed_swaps) == 0);
	assert(stat(files[0].backing_path, &st) == 0);

	/* 2. Active shrink worker slot (shrinking_index == 0) is skipped by sync. */
	pager_sync_managed_files(files, &file_count, &empty_swaps, 0, false);
	assert(file_count == 1);
	assert(stat(files[0].backing_path, &st) == 0);

	/* 3. Replaced inode at backing_path is NOT unlinked by sync. */
	char foreign[PAGER_PATH_MAX + 64];
	snprintf(foreign, sizeof(foreign), "%s/foreign-new", paths.swap_dir);
	write_file_str(foreign, "do-not-delete");
	assert(rename(foreign, files[0].backing_path) == 0);
	pager_sync_managed_files(files, &file_count, &empty_swaps, -1, false);
	assert(file_count == 0);
	assert(stat(files[0].backing_path, &st) == 0);

	rm_rf_temp(tmp);
}

/*
 * After a service restart inside a systemd mount namespace (PrivateTmp /
 * ProtectHome), a fallback /dev/zram1 activated by the prior PID appears in
 * /proc/swaps without the /dev prefix as /zram1. The restarted daemon must
 * still recognize it as zram and keep zswap disabled (no double compression).
 */
static void test_detached_zram_recognized_after_service_restart(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.proc_root);
	mkdir_tree(paths.sys_root);
	mkdir_tree(paths.swap_dir);

	char p[PAGER_PATH_MAX + 96];
	snprintf(p, sizeof(p), "%s/swaps", paths.proc_root);
	write_file_str(p,
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		"/zram1                                  partition\t4194304\t\t65536\t\t100\n"
		"/zram1                                  file\t\t1024\t\t0\t\t-2\n"
		"/zramfoo                                partition\t1024\t\t0\t\t-3\n");

	struct pager_swaps_snapshot swaps;
	assert(pager_read_swaps(&paths, paths.swap_dir, &swaps) == 0);
	assert(swaps.count == 3);
	assert(swaps.has_zram == true);
	assert(swaps.zram_total_bytes == 4194304ULL * PAGER_KIB);
	assert(swaps.zram_used_bytes == 65536ULL * PAGER_KIB);
	assert(swaps.entries[0].is_zram == true);
	assert(strcmp(swaps.entries[0].path, "/dev/zram1") == 0);
	/* Non-partition /zram1 and non-numeric /zramfoo must NOT be treated as zram. */
	assert(swaps.entries[1].is_zram == false);
	assert(strcmp(swaps.entries[1].path, "/zram1") == 0);
	assert(swaps.entries[2].is_zram == false);
	assert(strcmp(swaps.entries[2].path, "/zramfoo") == 0);

	/* Tuning must skip and keep zswap disabled when detached /zram1 is active. */
	snprintf(p, sizeof(p), "%s/crypto", paths.proc_root);
	write_file_str(p, "name         : wkdm\ndriver       : wkdm-apple\n");
	snprintf(p, sizeof(p), "%s/module/zswap/parameters", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
	write_file_str(p, "N\n");

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	cfg.apply_vm_tuning = false;
	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.kernel_zswap_safe = true;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.mem.swap_total_bytes = swaps.zram_total_bytes;
	m.disk.available = true;
	m.disk.total_bytes = 250ULL * PAGER_GIB;
	m.disk.avail_bytes = 719ULL * PAGER_MIB;
	m.disk.fs_kind = FS_KIND_EXT4;
	m.swaps = swaps;

	struct pager_tuning_report rep;
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.zswap_skipped_for_zram == true);
	assert(rep.zswap_configured == false);
	char buf[16];
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
	read_file_str(p, buf, sizeof(buf));
	assert(strcmp(buf, "N") == 0);

	/* Even if zswap was pre-enabled, detached /zram1 must switch it off. */
	write_file_str(p, "Y\n");
	m.zswap.enabled = true;
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.zswap_skipped_for_zram == true);
	read_file_str(p, buf, sizeof(buf));
	assert(strcmp(buf, "N") == 0);

	/* Restarted daemon must neither create a duplicate zram2 nor swapfile0. */
	uint64_t zsz = 0;
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zsz) == false);
	assert(pager_needs_baseline_swapfile(&cfg, &m, 0) == false);

	rm_rf_temp(tmp);
}

/*
 * When baseline swapfile0 creation fails (for example, unencrypted disk or
 * swap_dir creation failure), startup must activate fallback RAM-only
 * /dev/zram1+ and verify both /proc/swaps and zswap=N; if fallback zram is
 * also unavailable, return an error cleanly so degraded_no_swap is surfaced.
 */
static void test_baseline_failure_activates_zram_fallback(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.proc_root);
	mkdir_tree(paths.sys_root);
	mkdir_tree(paths.dev_root);

	char swaps_file[PAGER_PATH_MAX + 64];
	snprintf(swaps_file, sizeof(swaps_file), "%s/swaps", paths.proc_root);
	write_file_str(swaps_file,
		       "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");

	char p[PAGER_PATH_MAX + 96];
	snprintf(p, sizeof(p), "%s/block/zram1", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/block/zram1/disksize", paths.sys_root);
	write_file_str(p, "0\n");
	snprintf(p, sizeof(p), "%s/block/zram1/comp_algorithm", paths.sys_root);
	write_file_str(p, "lzo-rle [zstd] lz4\n");
	snprintf(p, sizeof(p), "%s/block/zram1/reset", paths.sys_root);
	write_file_str(p, "0\n");

	char zdev1[PAGER_PATH_MAX + 64];
	snprintf(zdev1, sizeof(zdev1), "%s/zram1", paths.dev_root);
	int zfd = open(zdev1, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
	assert(zfd >= 0);
	assert(ftruncate(zfd, (off_t)(2ULL * PAGER_MIB)) == 0);
	close(zfd);

	snprintf(p, sizeof(p), "%s/module/zswap/parameters", paths.sys_root);
	mkdir_tree(p);
	char zswap_en[PAGER_PATH_MAX + 96];
	snprintf(zswap_en, sizeof(zswap_en), "%s/module/zswap/parameters/enabled",
		 paths.sys_root);
	write_file_str(zswap_en, "Y\n");

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", paths.swap_dir);
	cfg.initial_chunk_mib = 1;
	cfg.min_chunk_mib = 1;
	cfg.max_swap_cap_mib = 1;

	struct pager_enc_info enc_no;
	memset(&enc_no, 0, sizeof(enc_no));
	enc_no.encrypted = false;
	enc_no.kind = ENC_NONE;

	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.monotonic_sec = 100;
	m.page_size = 16384;
	m.kernel_zswap_safe = true;
	m.mem.mem_total_bytes = 2ULL * PAGER_MIB;
	m.mem.mem_available_bytes = 1ULL * PAGER_MIB;
	m.zswap.enabled = true;
	m.disk.available = true;
	m.disk.fs_kind = FS_KIND_EXT4;
	m.disk.total_bytes = 40ULL * PAGER_GIB;
	m.disk.avail_bytes = 20ULL * PAGER_GIB;

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);
	snprintf(ctx.mock_swaps_file, sizeof(ctx.mock_swaps_file), "%s", swaps_file);

	/* 1. Unencrypted disk fails closed (-EOPNOTSUPP) and triggers zram1 + zswap=N */
	struct pager_managed_file files[PAGER_MAX_SWAPFILES];
	size_t file_count = 0;
	enum pager_fs_kind fs_kind = FS_KIND_EXT4;
	bool zram_active = false;
	char zdev_out[PAGER_PATH_MAX + 32];
	int base_err = 0;

	assert(pager_ensure_baseline_or_zram_fallback(
		&paths, &ops, &cfg, &enc_no, &m, &fs_kind, &zram_active,
		100, files, &file_count, zdev_out, sizeof(zdev_out),
		&base_err) == 2);
	assert(zram_active == true);
	assert(file_count == 0);
	assert(base_err == -EOPNOTSUPP);
	assert(strcmp(zdev_out, zdev1) == 0);
	assert(ctx.swapon_calls == 1);
	assert(strcmp(ctx.last_swapon_path, zdev1) == 0);
	char val[32];
	read_file_str(zswap_en, val, sizeof(val));
	assert(strcmp(val, "N") == 0);

	/* 2. swap_dir creation failure (-ENOTDIR) also triggers zram1 + zswap=N */
	write_file_str(swaps_file,
		       "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");
	snprintf(p, sizeof(p), "%s/block/zram1/disksize", paths.sys_root);
	write_file_str(p, "0\n");
	write_file_str(zswap_en, "Y\n");
	char blocker[256];
	snprintf(blocker, sizeof(blocker), "%s/not-a-dir", tmp);
	write_file_str(blocker, "file\n");
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s/sub", blocker);
	zram_active = false;
	base_err = 0;

	struct pager_enc_info enc_yes;
	memset(&enc_yes, 0, sizeof(enc_yes));
	enc_yes.encrypted = true;
	enc_yes.kind = ENC_LUKS2;

	assert(pager_ensure_baseline_or_zram_fallback(
		&paths, &ops, &cfg, &enc_yes, &m, &fs_kind, &zram_active,
		101, files, &file_count, zdev_out, sizeof(zdev_out),
		&base_err) == 2);
	assert(zram_active == true);
	assert(base_err == -ENOTDIR);
	assert(ctx.swapon_calls == 2);
	read_file_str(zswap_en, val, sizeof(val));
	assert(strcmp(val, "N") == 0);

	/* 3. Idempotent when RAM-only zram is already active (no duplicate zram2). */
	m.swaps.has_zram = true;
	m.swaps.has_ram_only_zram = true;
	zram_active = false;
	assert(pager_ensure_baseline_or_zram_fallback(
		&paths, &ops, &cfg, &enc_yes, &m, &fs_kind, &zram_active,
		102, files, &file_count, zdev_out, sizeof(zdev_out),
		&base_err) == 0);
	assert(ctx.swapon_calls == 2);
	assert(pager_activate_zram_fallback(&paths, &ops, &m, 0,
					    zdev_out, sizeof(zdev_out)) == 0);
	assert(ctx.swapon_calls == 2);

	rm_rf_temp(tmp);
}

static void test_zram_fallback_strict_guards(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.proc_root);
	mkdir_tree(paths.sys_root);
	mkdir_tree(paths.dev_root);

	char swaps_file[PAGER_PATH_MAX + 64];
	snprintf(swaps_file, sizeof(swaps_file), "%s/swaps", paths.proc_root);
	write_file_str(swaps_file,
		       "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");

	char p[PAGER_PATH_MAX + 96];
	snprintf(p, sizeof(p), "%s/module/zswap/parameters", paths.sys_root);
	mkdir_tree(p);
	char zswap_en[PAGER_PATH_MAX + 96];
	snprintf(zswap_en, sizeof(zswap_en), "%s/module/zswap/parameters/enabled",
		 paths.sys_root);
	write_file_str(zswap_en, "Y\n");

	/* zram1 is user-initialized (initstate=1); zram2 has backing_dev; zram3 is clean. */
	snprintf(p, sizeof(p), "%s/block/zram1", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/block/zram1/disksize", paths.sys_root);
	write_file_str(p, "0\n");
	snprintf(p, sizeof(p), "%s/block/zram1/initstate", paths.sys_root);
	write_file_str(p, "1\n");

	snprintf(p, sizeof(p), "%s/block/zram2", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/block/zram2/disksize", paths.sys_root);
	write_file_str(p, "0\n");
	snprintf(p, sizeof(p), "%s/block/zram2/backing_dev", paths.sys_root);
	write_file_str(p, "/dev/nvme0n1p9\n");

	snprintf(p, sizeof(p), "%s/block/zram3", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/block/zram3/disksize", paths.sys_root);
	write_file_str(p, "0\n");
	snprintf(p, sizeof(p), "%s/block/zram3/initstate", paths.sys_root);
	write_file_str(p, "0\n");
	snprintf(p, sizeof(p), "%s/block/zram3/backing_dev", paths.sys_root);
	write_file_str(p, "none\n");
	snprintf(p, sizeof(p), "%s/block/zram3/comp_algorithm", paths.sys_root);
	write_file_str(p, "lzo-rle [zstd]\n");
	snprintf(p, sizeof(p), "%s/block/zram3/reset", paths.sys_root);
	write_file_str(p, "0\n");

	char zdev3[PAGER_PATH_MAX + 64];
	snprintf(zdev3, sizeof(zdev3), "%s/zram3", paths.dev_root);
	int zfd = open(zdev3, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
	assert(zfd >= 0);
	assert(ftruncate(zfd, (off_t)(2ULL * PAGER_MIB)) == 0);
	close(zfd);

	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.mem.mem_total_bytes = 2ULL * PAGER_MIB;

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	/* 1. If zswap cannot be disabled (read-only enabled=Y), fallback fails cleanly. */
	assert(chmod(zswap_en, 0444) == 0);
	char zdev_out[PAGER_PATH_MAX + 32];
	if (geteuid() != 0) {
		assert(pager_activate_zram_fallback(&paths, &ops, &m, 0,
						    zdev_out, sizeof(zdev_out)) < 0);
		assert(ctx.swapon_calls == 0);
	}
	assert(chmod(zswap_en, 0644) == 0);

	/*
	 * 2. If swapon returns 0 but /proc/swaps does NOT show active RAM-only
	 *    zram, pager_activate_zram_fallback MUST fail (-EIO), reset the
	 *    inactive device, and NEVER invoke swapoff.
	 */
	assert(pager_activate_zram_fallback(&paths, &ops, &m, 0,
					    zdev_out, sizeof(zdev_out)) == -EIO);
	assert(ctx.swapon_calls == 1);
	assert(strcmp(ctx.last_swapon_path, zdev3) == 0);
	assert(ctx.swapoff_calls == 0);
	char val[32];
	snprintf(p, sizeof(p), "%s/block/zram3/reset", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "1") == 0);

	/* zram1 (initstate=1) and zram2 (backing_dev) were completely untouched. */
	snprintf(p, sizeof(p), "%s/block/zram1/disksize", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "0") == 0);
	snprintf(p, sizeof(p), "%s/block/zram2/disksize", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "0") == 0);

	/* 3. Once mock_swaps_file records zram3, activation succeeds cleanly. */
	snprintf(p, sizeof(p), "%s/block/zram3/disksize", paths.sys_root);
	write_file_str(p, "0\n");
	snprintf(ctx.mock_swaps_file, sizeof(ctx.mock_swaps_file), "%s", swaps_file);
	assert(pager_activate_zram_fallback(&paths, &ops, &m, 0,
					    zdev_out, sizeof(zdev_out)) == 0);
	assert(strcmp(zdev_out, zdev3) == 0);

	rm_rf_temp(tmp);
}

static void test_symlinked_swap_dir_tracking_and_ramfs_check(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.proc_root);

	char real_parent[256], real_dir[320], link_parent[256], link_dir[320];
	snprintf(real_parent, sizeof(real_parent), "%s/real-storage", tmp);
	snprintf(real_dir, sizeof(real_dir), "%s/aurora-pager", real_parent);
	mkdir_tree(real_parent);

	snprintf(link_parent, sizeof(link_parent), "%s/var-link", tmp);
	assert(symlink(real_parent, link_parent) == 0);
	snprintf(link_dir, sizeof(link_dir), "%s/aurora-pager", link_parent);

	/* 1. Resolve symlinked ancestor before leaf swap_dir exists. */
	char resolved[PAGER_PATH_MAX];
	assert(pager_resolve_swap_dir(link_dir, resolved, sizeof(resolved)) == true);
	assert(strcmp(resolved, real_dir) == 0);

	/* 2. Reject RAM-backed target through symlinked swap_dir. */
	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);
	enum pager_fs_kind kind = FS_KIND_OTHER;
	ctx.mock_fs_kind = FS_KIND_TMPFS;
	assert(pager_ensure_swap_dir(&ops, link_dir, &kind) == -EOPNOTSUPP);
	assert(kind == FS_KIND_TMPFS);

	/* 3. Create swap_dir through symlinked path on ext4; reject dangling symlink. */
	ctx.mock_fs_kind = FS_KIND_EXT4;
	assert(pager_ensure_swap_dir(&ops, link_dir, &kind) == 0);
	assert(kind == FS_KIND_EXT4);

	char dangling[256];
	snprintf(dangling, sizeof(dangling), "%s/dangling-swapdir", tmp);
	assert(symlink("/nonexistent/aurora-target-dir", dangling) == 0);
	assert(pager_ensure_swap_dir(&ops, dangling, &kind) == -ENOTDIR);

	/*
	 * 4. Kernel reports canonical real_dir/swapfile0 in /proc/swaps while
	 *    caller passes symlinked link_dir: adoption, orphan sweep, and
	 *    sync must all track it without deleting or losing it.
	 */
	char live_file[384], orphan_file[384];
	snprintf(live_file, sizeof(live_file), "%s/swapfile0", real_dir);
	snprintf(orphan_file, sizeof(orphan_file), "%s/swapfile1", real_dir);
	write_test_swapfile(live_file, 0, 16384);
	write_test_swapfile(orphan_file, 1, 16384);

	char swaps_path[PAGER_PATH_MAX + 32];
	char swaps_body[1024];
	snprintf(swaps_path, sizeof(swaps_path), "%s/swaps", paths.proc_root);
	snprintf(swaps_body, sizeof(swaps_body),
		 "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		 "%s\tfile\t\t2097152\t\t1024\t\t50\n",
		 live_file);
	write_file_str(swaps_path, swaps_body);

	struct pager_swaps_snapshot swaps;
	assert(pager_read_swaps(&paths, link_dir, &swaps) == 0);
	assert(swaps.count == 1);
	assert(swaps.entries[0].is_managed == true);
	assert(swaps.entries[0].managed_index == 0);

	/* Orphan sweep must delete swapfile1 only and preserve active swapfile0. */
	assert(pager_cleanup_orphan_swapfiles(&paths, link_dir, &swaps) == 1);
	struct stat st;
	assert(stat(live_file, &st) == 0);
	assert(stat(orphan_file, &st) < 0 && errno == ENOENT);

	struct pager_managed_file files[PAGER_MAX_SWAPFILES];
	size_t file_count = pager_adopt_active_swapfiles(link_dir, &swaps, 100,
							 files, PAGER_MAX_SWAPFILES);
	assert(file_count == 1);
	assert(files[0].index == 0);
	assert(strcmp(files[0].backing_path, live_file) == 0);

	pager_sync_managed_files(files, &file_count, &swaps, -1, false);
	assert(file_count == 1);
	assert(stat(live_file, &st) == 0);

	rm_rf_temp(tmp);
}

static void test_create_swapfile_preserves_non_regular_entries(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.swap_dir);
	setup_mock_luks2_mount(&paths, tmp, "ext4");

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", paths.swap_dir);

	struct pager_enc_info enc_yes;
	memset(&enc_yes, 0, sizeof(enc_yes));
	enc_yes.encrypted = true;
	enc_yes.kind = ENC_LUKS2;

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	char target_file[256];
	char sym0[PAGER_PATH_MAX + 32], sym1[PAGER_PATH_MAX + 32];
	char dir2[PAGER_PATH_MAX + 32], reg3[PAGER_PATH_MAX + 32];
	snprintf(target_file, sizeof(target_file), "%s/keep-me.txt", tmp);
	write_file_str(target_file, "important-data");
	snprintf(sym0, sizeof(sym0), "%s/swapfile0", paths.swap_dir);
	snprintf(sym1, sizeof(sym1), "%s/swapfile1", paths.swap_dir);
	snprintf(dir2, sizeof(dir2), "%s/swapfile2", paths.swap_dir);
	snprintf(reg3, sizeof(reg3), "%s/swapfile3", paths.swap_dir);
	assert(symlink(target_file, sym0) == 0);
	assert(symlink("/nonexistent/dangling-entry", sym1) == 0);
	assert(mkdir(dir2, 0700) == 0);
	write_file_str(reg3, "stale-regular-file");

	struct pager_managed_file out;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 0,
						  1ULL * PAGER_MIB, 16384,
						  100, &out) == -EEXIST);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 1,
						  1ULL * PAGER_MIB, 16384,
						  100, &out) == -EEXIST);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 2,
						  1ULL * PAGER_MIB, 16384,
						  100, &out) == -EEXIST);
	assert(ctx.swapon_calls == 0);

	/* Pre-existing symlinks, target file, and directory must remain intact. */
	struct stat lst;
	assert(lstat(sym0, &lst) == 0 && S_ISLNK(lst.st_mode));
	assert(lstat(sym1, &lst) == 0 && S_ISLNK(lst.st_mode));
	assert(lstat(dir2, &lst) == 0 && S_ISDIR(lst.st_mode));
	char buf[64];
	read_file_str(target_file, buf, sizeof(buf));
	assert(strcmp(buf, "important-data") == 0);

	/* Foreign regular file at slot 3 MUST be refused (-EEXIST) and preserved! */
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 3,
						  1ULL * PAGER_MIB, 16384,
						  100, &out) == -EEXIST);
	read_file_str(reg3, buf, sizeof(buf));
	assert(strcmp(buf, "stale-regular-file") == 0);

	/* Genuine stale aurora-swap3 SWAPSPACE2 regular file is replaced cleanly. */
	write_test_swapfile(reg3, 3, 16384);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 3,
						  1ULL * PAGER_MIB, 16384,
						  100, &out) == 0);
	assert(ctx.swapon_calls == 1);
	assert(strncmp(ctx.last_swapon_path, "/proc/self/fd/", 14) == 0);
	assert(pager_deactivate_and_remove_swapfile(&ops, &out) == 0);

	rm_rf_temp(tmp);
}

static void test_swap_target_refresh_updates_encryption_state(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	char p[PAGER_PATH_MAX + 96];
	snprintf(p, sizeof(p), "%s/self", paths.proc_root);
	mkdir_tree(p);
	create_mock_dm_dev(paths.sys_root, 254, 0, "luks-root",
			   "CRYPT-LUKS2-1234567890abcdef-root",
			   "0 2097152 crypt aes-xts-plain64 00000000 0 259:2 32768\n",
			   "2097152");
	snprintf(p, sizeof(p), "%s/dev/block/259:1", paths.sys_root);
	mkdir_tree(p);

	char enc_mnt[256], plain_mnt[256], enc_dir[320], plain_dir[320];
	snprintf(enc_mnt, sizeof(enc_mnt), "%s/enc_mnt", tmp);
	snprintf(plain_mnt, sizeof(plain_mnt), "%s/plain_mnt", tmp);
	snprintf(enc_dir, sizeof(enc_dir), "%s/pager", enc_mnt);
	snprintf(plain_dir, sizeof(plain_dir), "%s/pager", plain_mnt);
	mkdir_tree(enc_dir);
	mkdir_tree(plain_dir);

	char mi[1024];
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "10 1 254:0 / %s rw,relatime - ext4 /dev/mapper/luks-root rw\n"
		 "11 1 259:1 / %s rw,relatime - ext4 /dev/nvme0n1p9 rw\n",
		 enc_mnt, plain_mnt);
	write_file_str(p, mi);

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", enc_dir);

	/* 1. Encrypted mount detected cleanly. */
	struct pager_enc_info enc;
	assert(pager_refresh_swap_target(&paths, &cfg, &enc) == 0);
	assert(enc.encrypted == true);
	assert(enc.kind == ENC_LUKS2);

	/* 2. Switching swap_dir to unencrypted mount updates enc and refuses disk swap. */
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", plain_dir);
	assert(pager_refresh_swap_target(&paths, &cfg, &enc) == 0);
	assert(enc.encrypted == false);
	assert(enc.kind == ENC_NONE);

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	struct pager_managed_file f;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc,
						  FS_KIND_EXT4, 0,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == -EOPNOTSUPP);
	assert(ctx.swapon_calls == 0);

	/* Even with a stale enc.encrypted=true hint, FD verification fails closed. */
	struct pager_enc_info stale_enc;
	memset(&stale_enc, 0, sizeof(stale_enc));
	stale_enc.encrypted = true;
	stale_enc.kind = ENC_LUKS2;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &stale_enc,
						  FS_KIND_EXT4, 0,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == -EOPNOTSUPP);
	assert(ctx.swapon_calls == 0);

	/* 3. Uncertain/failed mountinfo detection resets enc to fail-closed. */
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", enc_dir);
	assert(pager_refresh_swap_target(&paths, &cfg, &enc) == 0);
	assert(enc.encrypted == true);
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	assert(unlink(p) == 0);
	assert(pager_refresh_swap_target(&paths, &cfg, &enc) < 0);
	assert(enc.encrypted == false);
	assert(enc.kind == ENC_UNKNOWN);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc,
						  FS_KIND_EXT4, 0,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == -EOPNOTSUPP);

	rm_rf_temp(tmp);
}

static void test_escaped_mountpoint_and_swaps_paths(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/self", paths.proc_root);
	mkdir_tree(p);
	create_mock_dm_dev(paths.sys_root, 254, 0, "luks-root",
			   "CRYPT-LUKS2-1234567890abcdef-root",
			   "0 2097152 crypt aes-xts-plain64 00000000 0 259:2 32768\n",
			   "2097152");
	snprintf(p, sizeof(p), "%s/dev/block/259:2", paths.sys_root);
	mkdir_tree(p);

	char enc_mnt[256], child_mnt[256], child_dir[320];
	snprintf(enc_mnt, sizeof(enc_mnt), "%s/enc", tmp);
	snprintf(child_mnt, sizeof(child_mnt), "%s/enc/My Disk", tmp);
	snprintf(child_dir, sizeof(child_dir), "%s/pager", child_mnt);
	mkdir_tree(child_dir);

	char mi[1024];
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "10 1 254:0 / %s rw,relatime - ext4 /dev/mapper/luks-root rw\n"
		 "11 10 259:2 / %s/enc/My\\040Disk rw,relatime - ext4 /dev/nvme0n1p9 rw\n",
		 enc_mnt, tmp);
	write_file_str(p, mi);

	struct pager_enc_info enc;
	assert(pager_detect_encryption(&paths, child_dir, &enc) == 0);
	assert(enc.encrypted == false);
	assert(enc.kind == ENC_NONE);

	/* /proc/swaps also octal-escapes spaces in active swapfile paths. */
	snprintf(p, sizeof(p), "%s/swaps", paths.proc_root);
	char sw_body[1024];
	snprintf(sw_body, sizeof(sw_body),
		 "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		 "%s/enc/My\\040Disk/pager/swapfile0\tfile\t\t1048576\t\t1024\t\t50\n",
		 tmp);
	write_file_str(p, sw_body);

	struct pager_swaps_snapshot swaps;
	assert(pager_read_swaps(&paths, child_dir, &swaps) == 0);
	assert(swaps.count == 1);
	assert(swaps.entries[0].is_managed == true);
	assert(swaps.entries[0].managed_index == 0);

	char expected[384];
	snprintf(expected, sizeof(expected), "%s/swapfile0", child_dir);
	assert(strcmp(swaps.entries[0].path, expected) == 0);

	rm_rf_temp(tmp);
}

static void test_multidevice_btrfs_encryption_detection(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	char p[PAGER_PATH_MAX + 160];
	snprintf(p, sizeof(p), "%s/self", paths.proc_root);
	mkdir_tree(p);

	/* Member 1: dm-0 (253:0), LUKS2 encrypted. */
	create_mock_dm_dev(paths.sys_root, 253, 0, "luks-root",
			   "CRYPT-LUKS2-1111111111111111-root",
			   "0 2097152 crypt aes-xts-plain64 00000000 0 259:2 32768\n",
			   "2097152");

	/* Member 2: dm-1 (253:1), LUKS2 encrypted. */
	create_mock_dm_dev(paths.sys_root, 253, 1, "luks-extra",
			   "CRYPT-LUKS2-2222222222222222-extra",
			   "0 2097152 crypt aes-xts-plain64 00000000 0 259:3 32768\n",
			   "2097152");

	/* Member 3: vda2 (252:2), unencrypted. */
	snprintf(p, sizeof(p), "%s/dev/block/252:2", paths.sys_root);
	mkdir_tree(p);

	/* Member 4: dm-2 (253:2), dm-crypt backed by loop0 (7:0) -> rejected. */
	create_mock_dm_dev(paths.sys_root, 253, 2, "luks-loop",
			   "CRYPT-LUKS2-3333333333333333-loop",
			   "0 2097152 crypt aes-xts-plain64 00000000 0 7:0 32768\n",
			   "2097152");
	snprintf(p, sizeof(p), "%s/dev/block/253:2/slaves/loop0", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/dev/block/253:2/slaves/loop0/dev", paths.sys_root);
	write_file_str(p, "7:0\n");

	char btrfs_mnt[256], swap_dir[320];
	snprintf(btrfs_mnt, sizeof(btrfs_mnt), "%s/btrfs_mnt", tmp);
	snprintf(swap_dir, sizeof(swap_dir), "%s/pager", btrfs_mnt);
	mkdir_tree(swap_dir);

	char mi[1024];
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "22 1 0:31 / %s rw,relatime - btrfs /dev/mapper/luks-root rw\n",
		 btrfs_mnt);
	write_file_str(p, mi);

	/* 1. All-encrypted 2-device Btrfs -> detected as encrypted (LUKS2). */
	const char *uuid = "11111111-2222-3333-4444-555555555555";
	snprintf(p, sizeof(p), "%s/fs/btrfs/%s/devices/dm-0", paths.sys_root, uuid);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/fs/btrfs/%s/devices/dm-0/dev", paths.sys_root, uuid);
	write_file_str(p, "253:0\n");
	snprintf(p, sizeof(p), "%s/fs/btrfs/%s/devices/dm-1", paths.sys_root, uuid);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/fs/btrfs/%s/devices/dm-1/dev", paths.sys_root, uuid);
	write_file_str(p, "253:1\n");

	struct pager_enc_info enc;
	assert(pager_detect_encryption(&paths, swap_dir, &enc) == 0);
	assert(enc.encrypted == true);
	assert(enc.kind == ENC_LUKS2);

	/* 2. Adding a loop-backed dm-crypt member flips Btrfs to rejected. */
	snprintf(p, sizeof(p), "%s/fs/btrfs/%s/devices/dm-2", paths.sys_root, uuid);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/fs/btrfs/%s/devices/dm-2/dev", paths.sys_root, uuid);
	write_file_str(p, "253:2\n");
	assert(pager_detect_encryption(&paths, swap_dir, &enc) == 0);
	assert(enc.encrypted == false);
	assert(enc.kind == ENC_NONE);
	snprintf(p, sizeof(p), "%s/fs/btrfs/%s/devices/dm-2/dev", paths.sys_root, uuid);
	assert(unlink(p) == 0);
	snprintf(p, sizeof(p), "%s/fs/btrfs/%s/devices/dm-2", paths.sys_root, uuid);
	assert(rmdir(p) == 0);

	/* 3. Adding an unencrypted member (vda2) flips Btrfs to unencrypted. */
	snprintf(p, sizeof(p), "%s/fs/btrfs/%s/devices/vda2", paths.sys_root, uuid);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/fs/btrfs/%s/devices/vda2/dev", paths.sys_root, uuid);
	write_file_str(p, "252:2\n");

	assert(pager_detect_encryption(&paths, swap_dir, &enc) == 0);
	assert(enc.encrypted == false);
	assert(enc.kind == ENC_NONE);

	rm_rf_temp(tmp);
}

static void test_preserve_dir_mode_and_foreign_dm_untouched(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.proc_root);

	char new_dir[256];
	snprintf(new_dir, sizeof(new_dir), "%s/new-swap", tmp);
	mkdir_tree(new_dir);

	/* Pre-existing directory permissions must not be modified by ensure_swap_dir. */
	assert(chmod(new_dir, 0755) == 0);
	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	enum pager_fs_kind kind = FS_KIND_UNKNOWN;
	assert(pager_ensure_swap_dir(&ops, new_dir, &kind) == 0);
	struct stat st;
	assert(stat(new_dir, &st) == 0);
	assert((st.st_mode & 0777) == 0755);
	assert(pager_ensure_swap_dir(&ops, "/", &kind) == -EINVAL);

	/* Newly created directory gets 0700. */
	char fresh_dir[256];
	snprintf(fresh_dir, sizeof(fresh_dir), "%s/fresh-swap", tmp);
	assert(pager_ensure_swap_dir(&ops, fresh_dir, &kind) == 0);
	assert(stat(fresh_dir, &st) == 0);
	assert((st.st_mode & 0777) == 0700);

	/* Foreign /dev/dm-0 named aurora-swap0 is NEVER adopted or modified. */
	char p[PAGER_PATH_MAX + 64];
	snprintf(p, sizeof(p), "%s/class/block/dm-0/dm", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/class/block/dm-0/dm/name", paths.sys_root);
	write_file_str(p, "aurora-swap0\n");
	snprintf(p, sizeof(p), "%s/swaps", paths.proc_root);
	write_file_str(p,
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		"/dev/dm-0\tpartition\t1048576\t\t0\t\t50\n");

	struct pager_swaps_snapshot swaps;
	assert(pager_read_swaps(&paths, new_dir, &swaps) == 0);
	assert(swaps.count == 1 && !swaps.entries[0].is_managed);

	struct pager_managed_file adopted[PAGER_MAX_SWAPFILES];
	assert(pager_adopt_active_swapfiles(new_dir, &swaps, 100,
					    adopted, PAGER_MAX_SWAPFILES) == 0);

	rm_rf_temp(tmp);
}

static void test_readonly_disk_and_disk_full_zram_fallback(void)
{
	struct pager_config cfg;
	pager_config_defaults(&cfg);

	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.kernel_zswap_safe = true;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 4ULL * PAGER_GIB;
	m.disk.available = true;
	m.disk.read_only = true;
	m.disk.fs_kind = FS_KIND_EXT4;
	m.disk.total_bytes = 100ULL * PAGER_GIB;
	m.disk.avail_bytes = 50ULL * PAGER_GIB;

	uint64_t zram_sz = 0;
	assert(pager_compute_disk_swap_budget_bytes(&cfg, &m, 0) == 0);
	assert(pager_needs_baseline_swapfile(&cfg, &m, 0) == false);
	assert(pager_compute_initial_swapfile_bytes(&cfg, &m) == 0);
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == true);
	assert(zram_sz == 8ULL * PAGER_GIB);

	struct pager_policy_state pol;
	pager_policy_init(&pol);
	struct pager_action act;
	m.mem.mem_available_bytes = 256ULL * PAGER_MIB;
	m.monotonic_sec = 50;
	pager_policy_evaluate(&pol, &cfg, &m, NULL, 0, false, &act);
	assert(act.kind == ACTION_NONE);
	assert(pol.disk_guardrail_hit == true);
}

static void test_instance_lock_prevents_concurrent_daemon(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	char run_dir[256];
	snprintf(run_dir, sizeof(run_dir), "%s/run", tmp);

	int fd1 = pager_acquire_instance_lock(run_dir);
	assert(fd1 >= 0);
	assert(pager_acquire_instance_lock(run_dir) == -EAGAIN);
	close(fd1);

	int fd2 = pager_acquire_instance_lock(run_dir);
	assert(fd2 >= 0);
	close(fd2);

	rm_rf_temp(tmp);
}

static void test_probed_btrfs_sets_nocow_and_swapon_failure_cleans_up(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.swap_dir);
	setup_mock_luks2_mount(&paths, tmp, "btrfs");

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", paths.swap_dir);

	struct pager_enc_info enc_yes;
	assert(pager_detect_encryption(&paths, cfg.swap_dir, &enc_yes) == 0);
	assert(enc_yes.encrypted == true);

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	/* 1. Probed Btrfs (fs_kind=UNKNOWN) must invoke do_set_nocow. */
	ctx.mock_fs_kind = FS_KIND_BTRFS;
	struct pager_managed_file f;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_UNKNOWN, 0,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == 0);
	assert(ctx.nocow_calls == 1);
	assert(pager_deactivate_and_remove_swapfile(&ops, &f) == 0);

	/* 2. Failed swapon removes the newly created swapfile cleanly. */
	ctx.mock_fs_kind = FS_KIND_EXT4;
	ctx.fail_swapon = 1;
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 1,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == -EINVAL);
	struct stat st;
	assert(stat(f.backing_path, &st) < 0 && errno == ENOENT);

	rm_rf_temp(tmp);
}

static void test_kernel_zswap_version_gate_and_fallback(void)
{
	/* Strict version gate matrix for bf48a9b4fc64 (>= 7.4.0-aurora30 or >= 7.5). */
	assert(pager_kernel_supports_zswap(NULL) == false);
	assert(pager_kernel_supports_zswap("") == false);
	assert(pager_kernel_supports_zswap("not-a-kernel") == false);
	assert(pager_kernel_supports_zswap("6.19.0-aurora99") == false);
	assert(pager_kernel_supports_zswap("7.3.11-aurora50") == false);
	assert(pager_kernel_supports_zswap("7.4.0") == false);
	assert(pager_kernel_supports_zswap("7.4.0-rc7") == false);
	assert(pager_kernel_supports_zswap("7.4.0-aurora0") == false);
	assert(pager_kernel_supports_zswap("7.4.0-aurora29") == false);
	assert(pager_kernel_supports_zswap("7.4.0-aurora29.fc44.aarch64") == false);
	assert(pager_kernel_supports_zswap("7.4.0-aurora30foo") == false);
	assert(pager_kernel_supports_zswap("7.4.0-aurora-nightly") == false);
	assert(pager_kernel_supports_zswap("7.4.1") == false);

	assert(pager_kernel_supports_zswap("7.4.0-aurora30") == true);
	assert(pager_kernel_supports_zswap("7.4.0-aurora30.fc44.aarch64") == true);
	assert(pager_kernel_supports_zswap("7.4.0-aurora30-1-ARCH") == true);
	assert(pager_kernel_supports_zswap("7.4.0-aurora31+dirty") == true);
	assert(pager_kernel_supports_zswap("7.4.1-aurora1") == true);
	assert(pager_kernel_supports_zswap("7.5.0") == true);
	assert(pager_kernel_supports_zswap("7.5.0-rc1") == true);
	assert(pager_kernel_supports_zswap("8.0.0") == true);

	/* Mock root without osrelease fails closed; old osrelease keeps zswap off. */
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));
	struct pager_paths paths;
	pager_paths_init(&paths, tmp);

	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/sys/kernel", paths.proc_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
	write_file_str(p, "Y\n");
	snprintf(p, sizeof(p), "%s/crypto", paths.proc_root);
	write_file_str(p, "name : wkdm\ntype : acomp\n");

	char rel[128];
	assert(pager_read_kernel_release(&paths, rel, sizeof(rel)) < 0);

	snprintf(p, sizeof(p), "%s/sys/kernel/osrelease", paths.proc_root);
	write_file_str(p, "7.4.0-aurora29\n");
	assert(pager_read_kernel_release(&paths, rel, sizeof(rel)) == 0);
	assert(strcmp(rel, "7.4.0-aurora29") == 0);
	assert(pager_kernel_supports_zswap(rel) == false);

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	cfg.apply_vm_tuning = false;

	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.page_size = 16384;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.mem.mem_available_bytes = 256ULL * PAGER_MIB;
	m.disk.available = true;
	m.disk.fs_kind = FS_KIND_EXT4;
	m.disk.total_bytes = 100ULL * PAGER_GIB;
	m.disk.avail_bytes = 60ULL * PAGER_GIB;
	m.zswap.sysfs_present = true;
	m.zswap.enabled = true;
	snprintf(m.kernel_release, sizeof(m.kernel_release), "%s", rel);
	m.kernel_zswap_safe = false;

	/* Both ZSWAP_MODE_AUTO and ZSWAP_MODE_ENABLE must refuse zswap on old kernel. */
	struct pager_tuning_report rep;
	for (int mode = 0; mode < 2; mode++) {
		cfg.zswap_mode = (mode == 0) ? ZSWAP_MODE_AUTO : ZSWAP_MODE_ENABLE;
		snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
		write_file_str(p, "Y\n");
		assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
		assert(rep.zswap_skipped_for_kernel == true);
		assert(rep.zswap_configured == false);
		char val[16];
		read_file_str(p, val, sizeof(val));
		assert(strcmp(val, "N") == 0);
	}

	/* Old kernel stays on RAM-only zram and does not create disk swapfiles. */
	cfg.zswap_mode = ZSWAP_MODE_AUTO;
	uint64_t zram_sz = 0;
	assert(pager_kernel_blocks_zswap(&cfg, &m) == true);
	assert(pager_needs_zram_fallback(&cfg, &m, 0, &zram_sz) == true);
	assert(zram_sz == 8ULL * PAGER_GIB);
	assert(pager_needs_baseline_swapfile(&cfg, &m, 0) == false);

	struct pager_policy_state pol;
	pager_policy_init(&pol);
	struct pager_action act;
	m.monotonic_sec = 50;
	pager_policy_evaluate(&pol, &cfg, &m, NULL, 0, false, &act);
	assert(act.kind == ACTION_NONE);

	/* Fixed kernel 7.4.0-aurora30 enables zswap cleanly. */
	snprintf(p, sizeof(p), "%s/sys/kernel/osrelease", paths.proc_root);
	write_file_str(p, "7.4.0-aurora30\n");
	assert(pager_read_kernel_release(&paths, rel, sizeof(rel)) == 0);
	assert(pager_kernel_supports_zswap(rel) == true);
	m.kernel_zswap_safe = true;
	m.zswap.enabled = false;
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.zswap_skipped_for_kernel == false);
	assert(rep.zswap_configured == true);
	char val[16];
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "Y") == 0);

	rm_rf_temp(tmp);
}

static void test_zswap_enable_mode_still_respects_zram(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));
	struct pager_paths paths;
	pager_paths_init(&paths, tmp);

	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/module/zswap/parameters", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
	write_file_str(p, "Y\n");
	snprintf(p, sizeof(p), "%s/crypto", paths.proc_root);
	mkdir_tree(paths.proc_root);
	write_file_str(p, "name : wkdm\ntype : acomp\n");

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	cfg.zswap_mode = ZSWAP_MODE_ENABLE;
	cfg.apply_vm_tuning = false;

	struct pager_metrics m;
	memset(&m, 0, sizeof(m));
	m.kernel_zswap_safe = true;
	m.mem.mem_total_bytes = 8ULL * PAGER_GIB;
	m.swaps.has_zram = true;
	m.zswap.enabled = true;

	struct pager_tuning_report rep;
	assert(pager_apply_tuning(&paths, &cfg, &m, &rep) == 0);
	assert(rep.zswap_skipped_for_zram == true);
	assert(rep.zswap_configured == false);
	char val[16];
	snprintf(p, sizeof(p), "%s/module/zswap/parameters/enabled", paths.sys_root);
	read_file_str(p, val, sizeof(val));
	assert(strcmp(val, "N") == 0);

	rm_rf_temp(tmp);
}

static void test_dm_cipher_allowlist(void)
{
	/* Accepted classic ciphers */
	assert(pager_dm_cipher_is_allowed("aes-xts-plain64") == true);
	assert(pager_dm_cipher_is_allowed("aes-cbc-essiv:sha256") == true);
	assert(pager_dm_cipher_is_allowed("serpent-xts-plain64") == true);
	assert(pager_dm_cipher_is_allowed("twofish-xts-plain64") == true);
	assert(pager_dm_cipher_is_allowed("camellia-xts-plain64") == true);
	assert(pager_dm_cipher_is_allowed("sm4-xts-plain64") == true);
	assert(pager_dm_cipher_is_allowed("xchacha12,aes-adiantum-plain64") == true);
	assert(pager_dm_cipher_is_allowed("xchacha20,aes-adiantum-plain64") == true);

	/* Accepted crypto-API (capi:) ciphers */
	assert(pager_dm_cipher_is_allowed("capi:xts(aes)-plain64") == true);
	assert(pager_dm_cipher_is_allowed("capi:cbc(aes)-essiv:sha256") == true);
	assert(pager_dm_cipher_is_allowed("capi:adiantum(xchacha12,aes)-plain64") == true);
	assert(pager_dm_cipher_is_allowed("capi:adiantum(xchacha20,aes,nhpoly1305)-plain64") == true);
	assert(pager_dm_cipher_is_allowed("capi:gcm(aes)-random") == true);
	assert(pager_dm_cipher_is_allowed("capi:rfc7539(chacha20,poly1305)-random") == true);
	assert(pager_dm_cipher_is_allowed("capi:rfc4106(gcm(aes))-random") == true);
	assert(pager_dm_cipher_is_allowed("capi:essiv(cbc(aes),sha256)-plain64") == true);
	assert(pager_dm_cipher_is_allowed("capi:authenc(hmac(sha256),xts(aes))-random") == true);
	assert(pager_dm_cipher_is_allowed("capi:authenc(hmac(sha256),cbc(aes))-random") == true);
	assert(pager_dm_cipher_is_allowed("capi:aegis128-random") == true);

	/* Rejected null, ECB, nested null, and unknown ciphers */
	assert(pager_dm_cipher_is_allowed(NULL) == false);
	assert(pager_dm_cipher_is_allowed("") == false);
	assert(pager_dm_cipher_is_allowed("cipher_null") == false);
	assert(pager_dm_cipher_is_allowed("cipher_null-ecb") == false);
	assert(pager_dm_cipher_is_allowed("null") == false);
	assert(pager_dm_cipher_is_allowed("null-xts-plain64") == false);
	assert(pager_dm_cipher_is_allowed("aes-ecb-plain64") == false);
	assert(pager_dm_cipher_is_allowed("capi:ecb(cipher_null)-plain64") == false);
	assert(pager_dm_cipher_is_allowed("capi:xts(cipher_null)-plain64") == false);
	assert(pager_dm_cipher_is_allowed("capi:cbc(null)-plain64") == false);
	assert(pager_dm_cipher_is_allowed("capi:ecb(aes)-plain64") == false);
	assert(pager_dm_cipher_is_allowed("capi:authenc(hmac(sha256),ecb(cipher_null))-random") == false);
	assert(pager_dm_cipher_is_allowed("capi:authenc(hmac(sha256),xts(cipher_null))-random") == false);
	assert(pager_dm_cipher_is_allowed("capi:essiv(ecb(cipher_null),sha256)-plain64") == false);
	assert(pager_dm_cipher_is_allowed("capi:xts(aes)-") == false);
	assert(pager_dm_cipher_is_allowed("unknown-xts-plain64") == false);
}

static void test_unlink_if_owned_zero_ino_and_dir_permissions(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.swap_dir);
	setup_mock_luks2_mount(&paths, tmp, "ext4");

	struct pager_config cfg;
	pager_config_defaults(&cfg);
	snprintf(cfg.swap_dir, sizeof(cfg.swap_dir), "%s", paths.swap_dir);

	struct pager_enc_info enc_yes;
	assert(pager_detect_encryption(&paths, cfg.swap_dir, &enc_yes) == 0);
	assert(enc_yes.encrypted == true);

	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);

	/* 1. unlink_if_owned via deactivate/sync with backing_ino == 0 must preserve file. */
	char target[PAGER_PATH_MAX];
	int tn = snprintf(target, sizeof(target), "%s/swapfile0", paths.swap_dir);
	assert(tn > 0 && (size_t)tn < sizeof(target));
	write_file_str(target, "preserve-when-ino-zero");

	struct pager_managed_file f;
	memset(&f, 0, sizeof(f));
	f.index = 0;
	snprintf(f.active_path, sizeof(f.active_path), "%s", target);
	snprintf(f.backing_path, sizeof(f.backing_path), "%s", target);
	f.backing_dev = 0;
	f.backing_ino = 0;

	assert(pager_deactivate_and_remove_swapfile(&ops, &f) == 0);
	struct stat st;
	assert(stat(target, &st) == 0);

	/* 2. Group-writable or world-writable swap_dir MUST be refused (-EPERM). */
	assert(chmod(paths.swap_dir, 0770) == 0);
	enum pager_fs_kind fk = FS_KIND_EXT4;
	assert(pager_ensure_swap_dir(&ops, paths.swap_dir, &fk) == -EPERM);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 1,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == -EPERM);
	struct pager_swaps_snapshot empty_swaps;
	memset(&empty_swaps, 0, sizeof(empty_swaps));
	assert(pager_cleanup_orphan_swapfiles(&paths, paths.swap_dir, &empty_swaps) == -EPERM);

	assert(chmod(paths.swap_dir, 0707) == 0);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 1,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == -EPERM);

	/* 3. Tightened 0700 swap_dir succeeds and activates via /proc/self/fd/<n>. */
	assert(chmod(paths.swap_dir, 0700) == 0);
	assert(pager_create_and_activate_swapfile(&paths, &ops, &cfg, &enc_yes,
						  FS_KIND_EXT4, 1,
						  1ULL * PAGER_MIB, 16384,
						  100, &f) == 0);
	assert(strncmp(ctx.last_swapon_path, "/proc/self/fd/", 14) == 0);
	assert(pager_deactivate_and_remove_swapfile(&ops, &f) == 0);

	rm_rf_temp(tmp);
}

static void test_orphan_sweep_header_and_loop_protection(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.swap_dir);
	mkdir_tree(paths.sys_root);

	/* swapfile0: ordinary non-swap file -> MUST be preserved. */
	char f0[PAGER_PATH_MAX + 32];
	snprintf(f0, sizeof(f0), "%s/swapfile0", paths.swap_dir);
	write_file_str(f0, "not-a-swapfile-user-data");

	/* swapfile1: genuine SWAPSPACE2 with wrong index label -> MUST be preserved. */
	char f1[PAGER_PATH_MAX + 32];
	snprintf(f1, sizeof(f1), "%s/swapfile1", paths.swap_dir);
	write_test_swapfile(f1, 2, 16384);

	/* swapfile2: genuine orphan aurora-swap2 -> MUST be removed. */
	char f2[PAGER_PATH_MAX + 32];
	snprintf(f2, sizeof(f2), "%s/swapfile2", paths.swap_dir);
	write_test_swapfile(f2, 2, 16384);

	/* swapfile3: genuine aurora-swap3 attached to loop0 -> MUST be preserved! */
	char f3[PAGER_PATH_MAX + 32];
	snprintf(f3, sizeof(f3), "%s/swapfile3", paths.swap_dir);
	write_test_swapfile(f3, 3, 16384);
	char lp[PAGER_PATH_MAX + 128];
	snprintf(lp, sizeof(lp), "%s/block/loop0/loop", paths.sys_root);
	mkdir_tree(lp);
	snprintf(lp, sizeof(lp), "%s/block/loop0/loop/backing_file", paths.sys_root);
	write_file_str(lp, f3);

	struct pager_swaps_snapshot empty_swaps;
	memset(&empty_swaps, 0, sizeof(empty_swaps));

	assert(pager_cleanup_orphan_swapfiles(&paths, paths.swap_dir, &empty_swaps) == 1);

	struct stat st;
	assert(stat(f0, &st) == 0);
	assert(stat(f1, &st) == 0);
	assert(stat(f2, &st) < 0 && errno == ENOENT);
	assert(stat(f3, &st) == 0);

	/* Also verify pager_swaps_have_legacy_loop detects dm-crypt over loop0. */
	create_mock_dm_dev(paths.sys_root, 254, 9, "legacy-loop-crypt",
			   "CRYPT-PLAIN-legacy",
			   "0 2097152 crypt aes-xts-plain64 0000 0 7:0 0\n",
			   "2097152");
	snprintf(lp, sizeof(lp), "%s/dev/block/7:0/loop", paths.sys_root);
	mkdir_tree(lp);
	snprintf(lp, sizeof(lp), "%s/dev/block/254:9/slaves/loop0", paths.sys_root);
	mkdir_tree(lp);
	snprintf(lp, sizeof(lp), "%s/dev/block/254:9/slaves/loop0/dev", paths.sys_root);
	write_file_str(lp, "7:0\n");

	struct pager_swaps_snapshot legacy_swaps;
	memset(&legacy_swaps, 0, sizeof(legacy_swaps));
	legacy_swaps.count = 1;
	snprintf(legacy_swaps.entries[0].path, sizeof(legacy_swaps.entries[0].path),
		 "/dev/mapper/legacy-loop-crypt");
	snprintf(legacy_swaps.entries[0].type, sizeof(legacy_swaps.entries[0].type),
		 "partition");
	assert(pager_swaps_have_legacy_loop(&paths, &legacy_swaps) == true);

	rm_rf_temp(tmp);
}

static void test_dm_fail_closed_size_suspended_and_unreadable_slaves(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.swap_dir);
	char p[PAGER_PATH_MAX + 160];
	snprintf(p, sizeof(p), "%s/self", paths.proc_root);
	mkdir_tree(p);

	char mi[1024];
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 254:5 / %s rw,relatime - ext4 /dev/mapper/aurora-dm5 rw\n",
		 tmp);
	write_file_str(p, mi);

	/* 1. Missing size file MUST fail closed. */
	create_mock_dm_dev(paths.sys_root, 254, 5, "aurora-dm5",
			   "CRYPT-LUKS2-nosize",
			   "0 2097152 crypt aes-xts-plain64 0000 0 259:2 0\n",
			   NULL);
	struct pager_enc_info enc;
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);

	/* 2. Zero size file MUST fail closed. */
	create_mock_dm_dev(paths.sys_root, 254, 5, "aurora-dm5",
			   "CRYPT-LUKS2-zerosize",
			   "0 2097152 crypt aes-xts-plain64 0000 0 259:2 0\n",
			   "0");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);

	/* 3. Valid size passes when dm/suspended is 0. */
	create_mock_dm_dev(paths.sys_root, 254, 5, "aurora-dm5",
			   "CRYPT-LUKS2-valid",
			   "0 2097152 crypt aes-xts-plain64 0000 0 259:2 0\n",
			   "2097152");
	snprintf(p, sizeof(p), "%s/dev/block/254:5/dm/suspended", paths.sys_root);
	write_file_str(p, "0\n");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == true);

	/* 4. dm/suspended == 1 MUST fail closed. */
	write_file_str(p, "1\n");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);
	write_file_str(p, "0\n");

	/* 5. capi:ecb(cipher_null)-plain64 MUST fail closed. */
	create_mock_dm_dev(paths.sys_root, 254, 5, "aurora-dm5",
			   "CRYPT-LUKS2-nullcapi",
			   "0 2097152 crypt capi:ecb(cipher_null)-plain64 0000 0 259:2 0\n",
			   "2097152");
	assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
	assert(enc.encrypted == false);

	/* 6. Unreadable slaves/ directory (EACCES) MUST fail closed (non-root test). */
	if (geteuid() != 0) {
		create_mock_dm_dev(paths.sys_root, 254, 5, "aurora-dm5",
				   "CRYPT-LUKS2-valid2",
				   "0 2097152 crypt aes-xts-plain64 0000 0 259:2 0\n",
				   "2097152");
		snprintf(p, sizeof(p), "%s/dev/block/254:5/slaves", paths.sys_root);
		mkdir_tree(p);
		assert(chmod(p, 0000) == 0);
		assert(pager_detect_encryption(&paths, paths.swap_dir, &enc) == 0);
		assert(enc.encrypted == false);
		assert(chmod(p, 0755) == 0);
	}

	rm_rf_temp(tmp);
}

static void test_zram_unreadable_backing_dev_fails_closed(void)
{
	if (geteuid() == 0)
		return;

	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	mkdir_tree(paths.proc_root);
	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/block/zram1", paths.sys_root);
	mkdir_tree(p);
	snprintf(p, sizeof(p), "%s/block/zram1/disksize", paths.sys_root);
	write_file_str(p, "0\n");
	snprintf(p, sizeof(p), "%s/block/zram1/backing_dev", paths.sys_root);
	write_file_str(p, "none\n");
	assert(chmod(p, 0000) == 0);

	/* 1. pager_read_swaps must NOT treat zram1 with unreadable backing_dev as RAM-only. */
	char sw[PAGER_PATH_MAX + 32];
	snprintf(sw, sizeof(sw), "%s/swaps", paths.proc_root);
	write_file_str(sw,
		"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		"/dev/zram1\tpartition\t4194304\t\t0\t\t100\n");
	struct pager_swaps_snapshot swaps;
	assert(pager_read_swaps(&paths, paths.swap_dir, &swaps) == 0);
	assert(swaps.has_zram == true);
	assert(swaps.has_zram_writeback == true);
	assert(swaps.has_ram_only_zram == false);

	/* 2. pager_setup_zram_fallback must NOT claim zram1 when backing_dev is unreadable. */
	struct pager_fs_ops ops;
	struct mock_fs_ctx ctx;
	init_mock_ops(&ops, &ctx);
	char dev_out[PAGER_PATH_MAX + 32];
	assert(pager_setup_zram_fallback(&paths, &ops, 2ULL * PAGER_MIB, 16384,
					 dev_out, sizeof(dev_out)) == -ENOENT);

	assert(chmod(p, 0644) == 0);
	rm_rf_temp(tmp);
}

static void test_detached_var_decoy_collision_resolution(void)
{
	char tmp[128];
	make_temp_dir(tmp, sizeof(tmp));

	struct pager_paths paths;
	pager_paths_init(&paths, tmp);
	char p[PAGER_PATH_MAX + 128];
	snprintf(p, sizeof(p), "%s/self", paths.proc_root);
	mkdir_tree(p);

	/* Separate mountpoint <tmp>/mnt_var with swap_dir <tmp>/mnt_var/swap/aurora-pager */
	char mnt_var[256], swap_dir[320], real_f0[384];
	snprintf(mnt_var, sizeof(mnt_var), "%s/mnt_var", tmp);
	snprintf(swap_dir, sizeof(swap_dir), "%s/swap/aurora-pager", mnt_var);
	mkdir_tree(swap_dir);
	snprintf(real_f0, sizeof(real_f0), "%s/swapfile0", swap_dir);
	write_test_swapfile(real_f0, 0, 16384);

	/* Create a non-swap decoy at the shortened relative path <tmp>/decoy_root/... */
	char decoy_dir[320], decoy_f0[384];
	snprintf(decoy_dir, sizeof(decoy_dir), "%s/decoy/swap/aurora-pager", tmp);
	mkdir_tree(decoy_dir);
	snprintf(decoy_f0, sizeof(decoy_f0), "%s/swapfile0", decoy_dir);
	write_file_str(decoy_f0, "foreign-decoy-not-swap");

	/* Mountinfo mounts mnt_var at <tmp>/mnt_var while /proc/swaps lists decoy_f0?
	 * Better: use a nested mountpoint where stripped path equals decoy_f0:
	 * mountpoint = <tmp>/mnt_var, stripped path = <decoy_f0> is outside; instead
	 * test mountpoint = <tmp>/var and stripped path = /swap/aurora-pager/swapfile0
	 * when only real_f0 exists vs when candidate has swap header and decoy exists at
	 * candidate's stripped path under a subdirectory mount.
	 */
	char sub_mnt[192], sub_swap[544], sub_real[576];
	snprintf(sub_mnt, sizeof(sub_mnt), "%s/prefix", tmp);
	snprintf(sub_swap, sizeof(sub_swap), "%s%s", sub_mnt, decoy_dir);
	mkdir_tree(sub_swap);
	snprintf(sub_real, sizeof(sub_real), "%s/swapfile0", sub_swap);
	write_test_swapfile(sub_real, 0, 16384);

	char mi[1024];
	snprintf(p, sizeof(p), "%s/self/mountinfo", paths.proc_root);
	snprintf(mi, sizeof(mi),
		 "29 1 254:0 / / rw,relatime - ext4 /dev/mapper/root rw\n"
		 "45 29 254:1 / %s rw,relatime - ext4 /dev/mapper/var rw\n",
		 sub_mnt);
	write_file_str(p, mi);

	char sw[1024];
	snprintf(p, sizeof(p), "%s/swaps", paths.proc_root);
	snprintf(sw, sizeof(sw),
		 "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
		 "%s\tfile\t\t1048576\t\t32768\t\t50\n",
		 decoy_f0);
	write_file_str(p, sw);

	/* Even though decoy_f0 exists, real swapfile at sub_real has SWAPSPACE2 header! */
	struct pager_swaps_snapshot swaps;
	assert(pager_read_swaps(&paths, sub_swap, &swaps) == 0);
	assert(swaps.count == 1);
	assert(swaps.entries[0].is_managed == true);
	assert(swaps.entries[0].managed_index == 0);
	assert(strcmp(swaps.entries[0].path, sub_real) == 0);

	struct stat real_st;
	assert(stat(sub_real, &real_st) == 0);
	assert(swaps.entries[0].dev == (uint64_t)real_st.st_dev);
	assert(swaps.entries[0].ino == (uint64_t)real_st.st_ino);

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
	RUN_TEST(test_dm_swaps_stay_strictly_external);
	RUN_TEST(test_similar_dm_swaps_stay_external);
	RUN_TEST(test_status_json_file_and_socket);
	RUN_TEST(test_metrics_parsers_and_swap_dir);
	RUN_TEST(test_ram_backed_fs_rejected);
	RUN_TEST(test_swapoff_external_direct_recovery_and_inode_guard);
	RUN_TEST(test_detached_separate_var_mount_adoption_after_restart);
	RUN_TEST(test_tight_disk_zram_fallback_policy);
	RUN_TEST(test_zram_fallback_setup_skips_zram0_and_disables_zswap);
	RUN_TEST(test_startup_baseline_swapfile_precreation);
	RUN_TEST(test_shrink_floor_keeps_last_swapfile);
	RUN_TEST(test_deletion_safety_read_failed_shrink_race_and_inode_guard);
	RUN_TEST(test_detached_zram_recognized_after_service_restart);
	RUN_TEST(test_baseline_failure_activates_zram_fallback);
	RUN_TEST(test_zram_fallback_strict_guards);
	RUN_TEST(test_symlinked_swap_dir_tracking_and_ramfs_check);
	RUN_TEST(test_create_swapfile_preserves_non_regular_entries);
	RUN_TEST(test_swap_target_refresh_updates_encryption_state);
	RUN_TEST(test_escaped_mountpoint_and_swaps_paths);
	RUN_TEST(test_multidevice_btrfs_encryption_detection);
	RUN_TEST(test_preserve_dir_mode_and_foreign_dm_untouched);
	RUN_TEST(test_readonly_disk_and_disk_full_zram_fallback);
	RUN_TEST(test_instance_lock_prevents_concurrent_daemon);
	RUN_TEST(test_probed_btrfs_sets_nocow_and_swapon_failure_cleans_up);
	RUN_TEST(test_kernel_zswap_version_gate_and_fallback);
	RUN_TEST(test_zswap_enable_mode_still_respects_zram);
	RUN_TEST(test_dm_cipher_allowlist);
	RUN_TEST(test_unlink_if_owned_zero_ino_and_dir_permissions);
	RUN_TEST(test_orphan_sweep_header_and_loop_protection);
	RUN_TEST(test_dm_fail_closed_size_suspended_and_unreadable_slaves);
	RUN_TEST(test_zram_unreadable_backing_dev_fails_closed);
	RUN_TEST(test_detached_var_decoy_collision_resolution);
	printf("All %d C tests passed.\n", tests_run);
	return 0;
}
