// SPDX-License-Identifier: MIT
/*
 * Sample the pixels on screen while plymouthd shows the boot splash.
 *
 * Reads the framebuffer each CRTC scans out (GETFB2 needs CAP_SYS_ADMIN, not
 * DRM master) and writes one line per sample to the output file:
 *   <monotonic ms> <card> <crtc> <fb id> <width>x<height> <hash> <blank 0|1>
 * The hash covers the middle quarter of the width and the lower half of the
 * height, where the themes draw the spinner. It survives switch-root: /proc and
 * /dev are reached through directory descriptors opened in the initramfs.
 */
#include <ctype.h>
#include <dirent.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define PERIOD_MS 150
#define LIMIT_MS 120000
#define GONE_MS 5000
#define MAX_CARDS 8

static long now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}

static int find_plymouthd(int proc)
{
	int fd = openat(proc, ".", O_RDONLY | O_DIRECTORY);
	DIR *d = fd < 0 ? NULL : fdopendir(fd);
	struct dirent *e;
	int pid = 0;

	while (d && !pid && (e = readdir(d))) {
		char path[300], comm[32] = "";
		int c;

		if (!isdigit((unsigned char)e->d_name[0]))
			continue;
		snprintf(path, sizeof(path), "%s/comm", e->d_name);
		c = openat(proc, path, O_RDONLY);
		if (c < 0)
			continue;
		if (read(c, comm, sizeof(comm) - 1) > 0 && !strncmp(comm, "plymouthd", 9))
			pid = atoi(e->d_name);
		close(c);
	}
	if (d)
		closedir(d);
	return pid;
}

/* Bitmask of the /dev/dri/cardN nodes the process has open. */
static unsigned int open_cards(int proc, int pid)
{
	char path[300], link[128];
	unsigned int mask = 0;
	struct dirent *e;
	DIR *d;
	int fd;

	snprintf(path, sizeof(path), "%d/fd", pid);
	fd = openat(proc, path, O_RDONLY | O_DIRECTORY);
	d = fd < 0 ? NULL : fdopendir(fd);
	while (d && (e = readdir(d))) {
		ssize_t n = readlinkat(dirfd(d), e->d_name, link, sizeof(link) - 1);
		char *p;

		if (n <= 0)
			continue;
		link[n] = 0;
		p = strstr(link, "dri/card");
		if (p && !strstr(link, "(deleted)") && atoi(p + 8) < MAX_CARDS)
			mask |= 1u << atoi(p + 8);
	}
	if (d)
		closedir(d);
	return mask;
}

static void sample_crtc(int fd, int card, uint32_t crtc_id, long t, FILE *out)
{
	struct drm_mode_crtc crtc = { .crtc_id = crtc_id };
	struct drm_mode_map_dumb map = { 0 };
	struct drm_mode_fb_cmd2 fb = { 0 };
	struct drm_gem_close gc = { 0 };
	uint64_t hash = 1469598103934665603ULL;
	uint32_t first = 0, x0, x1, y, x;
	int i, blank = 1, seen = 0;
	size_t len;
	void *p;

	if (ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &crtc) || !crtc.fb_id)
		return;
	fb.fb_id = crtc.fb_id;
	if (ioctl(fd, DRM_IOCTL_MODE_GETFB2, &fb)) {
		fprintf(out, "# %ld card%d crtc%u getfb2: %s\n", t, card, crtc_id, strerror(errno));
		return;
	}
	map.handle = fb.handles[0];
	len = (size_t)fb.pitches[0] * fb.height + fb.offsets[0];
	if (!map.handle || fb.pitches[0] < fb.width * 4 || ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &map)) {
		fprintf(out, "# %ld card%d crtc%u fb%u not mappable: %s\n", t, card, crtc_id, fb.fb_id, strerror(errno));
		goto close;
	}
	p = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, map.offset);
	if (p == MAP_FAILED) {
		fprintf(out, "# %ld card%d crtc%u mmap: %s\n", t, card, crtc_id, strerror(errno));
		goto close;
	}
	x0 = fb.width * 3 / 8;
	x1 = fb.width * 5 / 8;
	for (y = fb.height / 2; y < fb.height; y++) {
		const uint32_t *row = (const void *)((const char *)p + fb.offsets[0] + (size_t)y * fb.pitches[0]);

		for (x = x0; x < x1; x++) {
			uint32_t v = row[x];

			if (!seen) {
				first = v;
				seen = 1;
			}
			blank &= v == first;
			hash = (hash ^ v) * 1099511628211ULL;
		}
	}
	munmap(p, len);
	fprintf(out, "%ld card%d %u %u %ux%u %016llx %d\n", t, card, crtc_id, fb.fb_id, fb.width, fb.height,
		(unsigned long long)hash, blank);
close:
	for (i = 0; i < 4; i++) {
		int j, dup = 0;

		for (j = 0; j < i; j++)
			dup |= fb.handles[j] == fb.handles[i];
		gc.handle = fb.handles[i];
		if (gc.handle && !dup)
			ioctl(fd, DRM_IOCTL_GEM_CLOSE, &gc);
	}
}

static void sample_card(int fd, int card, long t, FILE *out)
{
	uint32_t crtcs[32], conns[64], encs[64];
	struct drm_mode_card_res res = {
		.crtc_id_ptr = (uintptr_t)crtcs, .count_crtcs = 32,
		.connector_id_ptr = (uintptr_t)conns, .count_connectors = 64,
		.encoder_id_ptr = (uintptr_t)encs, .count_encoders = 64,
	};
	uint32_t i;

	if (ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) || res.count_crtcs > 32)
		return;
	for (i = 0; i < res.count_crtcs; i++)
		sample_crtc(fd, card, crtcs[i], t, out);
}

int main(int argc, char **argv)
{
	int proc = open("/proc", O_RDONLY | O_DIRECTORY), dev = open("/dev", O_RDONLY | O_DIRECTORY);
	int fds[MAX_CARDS], i, pid = 0;
	long start = now_ms(), last_seen = 0;
	FILE *out = argc > 1 ? fopen(argv[1], "w") : NULL;

	if (!out || proc < 0 || dev < 0)
		return 1;
	setvbuf(out, NULL, _IOLBF, 0);
	fprintf(out, "# aurora-qa spinner samples, period %d ms\n", PERIOD_MS);
	for (i = 0; i < MAX_CARDS; i++)
		fds[i] = -1;
	for (;;) {
		long t = now_ms(), spent;
		unsigned int mask;

		if (t - start > LIMIT_MS || (last_seen && t - last_seen > GONE_MS))
			break;
		pid = find_plymouthd(proc);
		mask = pid ? open_cards(proc, pid) : 0;
		if (pid)
			last_seen = t;
		for (i = 0; i < MAX_CARDS; i++) {
			if (!(mask & 1u << i)) {
				if (fds[i] >= 0)
					close(fds[i]);
				fds[i] = -1;
				continue;
			}
			if (fds[i] < 0) {
				char name[32];

				/* plymouthd already has it open; never stay master if it is not. */
				snprintf(name, sizeof(name), "dri/card%d", i);
				fds[i] = openat(dev, name, O_RDWR | O_CLOEXEC);
				if (fds[i] >= 0)
					ioctl(fds[i], DRM_IOCTL_DROP_MASTER, 0);
			}
			if (fds[i] >= 0)
				sample_card(fds[i], i, t, out);
		}
		spent = now_ms() - t;
		if (spent < PERIOD_MS)
			usleep((PERIOD_MS - spent) * 1000);
	}
	fprintf(out, "# done\n");
	fclose(out);
	return 0;
}
