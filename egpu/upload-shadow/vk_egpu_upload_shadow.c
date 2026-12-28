#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/userfaultfd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>
#if defined(__has_include)
#if __has_include(<vulkan/vk_icd.h>)
#include <vulkan/vk_icd.h>
#endif
#endif

#ifndef VK_VERSION_1_4
typedef VkMemoryMapInfoKHR VkMemoryMapInfo;
typedef VkMemoryUnmapInfoKHR VkMemoryUnmapInfo;
typedef PFN_vkMapMemory2KHR PFN_vkMapMemory2;
typedef PFN_vkUnmapMemory2KHR PFN_vkUnmapMemory2;
#endif

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#ifndef UFFD_USER_MODE_ONLY
#define UFFD_USER_MODE_ONLY 1
#endif
#ifndef UFFD_FEATURE_WP_ASYNC
#define UFFD_FEATURE_WP_ASYNC (1ULL << 15)
#endif

VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vk_icdGetInstanceProcAddr(VkInstance, const char *);

static void *real_lib = NULL;
static PFN_vkGetInstanceProcAddr real_gipa = NULL;
static PFN_vkGetInstanceProcAddr real_gpdpa = NULL;
static VkResult (*real_negotiate)(uint32_t *) = NULL;
static pthread_once_t init_once = PTHREAD_ONCE_INIT;

static size_t g_page_size = 16384;
static size_t g_min_promote_size = 64 * 1024;
static int g_debug = 0;
static int g_stats = 0;

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void ensure_init(void) {
    const char *path = getenv("EGPU_SHADOW_REAL_ICD");
    static const char *const paths[] = {
        "libGLX_nvidia.so.0",
        "/usr/lib64/libGLX_nvidia.so.0",
        "/usr/lib/aarch64-linux-gnu/libGLX_nvidia.so.0",
        "/usr/lib/libGLX_nvidia.so.0",
        "/opt/nvidia-620/lib/libGLX_nvidia.so.0",
    };
    if (path && *path) {
        real_lib = dlopen(path, RTLD_LAZY | RTLD_LOCAL);
    } else {
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            path = paths[i];
            real_lib = dlopen(path, RTLD_LAZY | RTLD_LOCAL);
            if (real_lib) break;
        }
    }
    const char *ms = getenv("EGPU_SHADOW_MIN_SIZE");
    if (ms && *ms) g_min_promote_size = strtoull(ms, NULL, 0);
    const char *dbg = getenv("EGPU_SHADOW_DEBUG");
    if (dbg && *dbg) g_debug = atoi(dbg);
    const char *st = getenv("EGPU_SHADOW_STATS");
    if (st && *st) g_stats = atoi(st);

    g_page_size = (size_t)sysconf(_SC_PAGESIZE);
    if (!real_lib) {
        if (g_debug) fprintf(stderr, "[egpu-shadow] dlopen(%s) failed: %s\n", path, dlerror());
        return;
    }
    real_gipa = (PFN_vkGetInstanceProcAddr)dlsym(real_lib, "vk_icdGetInstanceProcAddr");
    if (!real_gipa || real_gipa == vk_icdGetInstanceProcAddr) {
        real_gipa = NULL;
        dlclose(real_lib);
        real_lib = NULL;
        return;
    }
    real_gpdpa = (PFN_vkGetInstanceProcAddr)dlsym(real_lib, "vk_icdGetPhysicalDeviceProcAddr");
    real_negotiate = dlsym(real_lib, "vk_icdNegotiateLoaderICDInterfaceVersion");
    if (g_debug || g_stats)
        fprintf(stderr, "[egpu-shadow] v9 loaded %s (page=%zu min_size=%zu stats=%d)\n",
                path, g_page_size, g_min_promote_size, g_stats);
}

#define MAX_SHADOWS 2048
#define STAGING_RING_SIZE (32u << 20)
#define MAX_COPIES 4096
#define BUFFER_BUCKETS 256
#define RING_SIZE 256
#define MAX_SCAN_REGIONS 2048
#define COPY_COALESCE_GAP 512

/* 4 GiB contiguous virtual shadow arena (PROT_NONE, zero physical RAM) */
#define ARENA_GRAN_SHIFT 16
#define ARENA_GRAN (1ULL << ARENA_GRAN_SHIFT) /* 64 KiB */
#define ARENA_SIZE (4ULL << 30)               /* 4 GiB */
#define ARENA_CHUNKS (ARENA_SIZE >> ARENA_GRAN_SHIFT) /* 65536 */
#define MAX_ARENA_SPANS (MAX_SHADOWS + 32)

typedef struct {
    size_t offset;
    size_t len;
} ArenaSpan;

typedef struct BufferInfo {
    VkBuffer buffer;
    uint64_t usage;
    struct BufferInfo *next;
} BufferInfo;

typedef struct {
    VkDeviceMemory real_mem;
    VkBuffer real_buf;
    uint8_t *host_ptr;
    uint8_t *shadow_ptr;
    bool needs_readback;
    bool needs_init;
    bool gpu_pending;
    uint64_t *dirty;
    size_t dirty_first, dirty_end;
    uint64_t *page_inited;
    size_t alloc_size;
    size_t map_size;
    size_t arena_off;
    size_t arena_len;
    _Atomic bool in_use;
    bool reserved;
    bool in_arena;
    bool is_mapped;
    bool needs_final_scan;
} ShadowAlloc;

typedef struct {
    ShadowAlloc *sa;
    VkBufferCopy region;
    bool fill;
} PendingCopy;

typedef struct {
    VkQueue queue;
    VkFence fence;
    VkSemaphore semaphore;
    uint64_t value;
    bool pending;
} QueueState;

typedef struct DeviceState {
    VkDevice device;
    VkPhysicalDevice phys_dev;
    PFN_vkGetDeviceProcAddr gdpa;
    PFN_vkDestroyDevice DestroyDevice;
    PFN_vkGetDeviceQueue GetDeviceQueue;
    PFN_vkGetDeviceQueue2 GetDeviceQueue2;
    PFN_vkAllocateMemory AllocateMemory;
    PFN_vkFreeMemory FreeMemory;
    PFN_vkMapMemory MapMemory;
    PFN_vkMapMemory2 MapMemory2;
    PFN_vkUnmapMemory UnmapMemory;
    PFN_vkUnmapMemory2 UnmapMemory2;
    PFN_vkFlushMappedMemoryRanges FlushMappedMemoryRanges;
    PFN_vkInvalidateMappedMemoryRanges InvalidateMappedMemoryRanges;
    PFN_vkQueueSubmit QueueSubmit;
    PFN_vkQueueSubmit2 QueueSubmit2;
    PFN_vkCreateBuffer CreateBuffer;
    PFN_vkDestroyBuffer DestroyBuffer;
    PFN_vkBindBufferMemory BindBufferMemory;
    PFN_vkBindBufferMemory2 BindBufferMemory2;
    PFN_vkBindImageMemory BindImageMemory;
    PFN_vkBindImageMemory2 BindImageMemory2;
    PFN_vkWaitForFences WaitForFences;
    PFN_vkGetFenceStatus GetFenceStatus;
    PFN_vkGetBufferMemoryRequirements GetBufferMemoryRequirements;
    BufferInfo *buffers[BUFFER_BUCKETS];
    bool assume_ro_storage;
    bool assume_ro_upload;
    PFN_vkCreateCommandPool CreateCommandPool;
    PFN_vkDestroyCommandPool DestroyCommandPool;
    PFN_vkAllocateCommandBuffers AllocateCommandBuffers;
    PFN_vkBeginCommandBuffer BeginCommandBuffer;
    PFN_vkEndCommandBuffer EndCommandBuffer;
    PFN_vkResetCommandBuffer ResetCommandBuffer;
    PFN_vkCmdCopyBuffer CmdCopyBuffer;
    PFN_vkCmdFillBuffer CmdFillBuffer;
    PFN_vkCmdPipelineBarrier CmdPipelineBarrier;
    PFN_vkCreateSemaphore CreateSemaphore;
    PFN_vkDestroySemaphore DestroySemaphore;
    PFN_vkWaitSemaphores WaitSemaphores;
    PFN_vkGetSemaphoreCounterValue GetSemaphoreCounterValue;
    PFN_vkDeviceWaitIdle DeviceWaitIdle;
    PFN_vkQueueWaitIdle QueueWaitIdle;

    int vram_mtype;
    int upload_mtype;
    int sys_cached_mtype;

    int uffd;
    int pagemap_fd;
    bool uffd_ok;

    /* Contiguous virtual arena so all shadow allocs coalesce into 1 PAGEMAP_SCAN ioctl */
    void *arena_base;
    void *arena_raw;
    size_t arena_raw_size;
    size_t arena_gran;
    _Atomic int16_t *arena_slot; /* ARENA_CHUNKS entries -> ShadowAlloc index or -1 */
    ArenaSpan free_spans[MAX_ARENA_SPANS];
    int free_span_count;

    /* Dedicated private DMA queue (zero app waitSemaphores -> deadlock-free!) */
    VkQueue dma_queue;
    uint32_t dma_family;
    bool dma_ready;
    VkCommandPool dma_pool;
    VkCommandBuffer dma_cmds[RING_SIZE];
    uint64_t dma_slot_val[RING_SIZE];
    VkSemaphore dma_tl_sem;
    uint64_t dma_tl_val;
    _Atomic uint64_t dma_completed_tl;
    uint32_t dma_ring_idx;

    /* Logical offsets increase monotonically. Only successful submits own bytes. */
    VkDeviceMemory staging_ring_mem;
    VkBuffer staging_ring_buf;
    uint8_t *staging_ring_ptr;
    uint64_t ring_head, ring_tail;
    uint64_t dma_slot_ring_end[RING_SIZE];
    uint64_t retired_val;
    struct page_region scratch_regions[MAX_SCAN_REGIONS];
    PendingCopy scratch_copies[MAX_COPIES];
    VkBufferCopy scratch_regs[MAX_COPIES];

    pthread_mutex_t lock;
    pthread_mutex_t submit_lock;
    ShadowAlloc shadows[MAX_SHADOWS];
    int shadow_count;
    QueueState *known_queues;
    _Atomic size_t queue_count;
    size_t queue_cap;

    uint64_t total_promoted_bytes;
    uint64_t total_dma_bytes;
    uint64_t total_scanned_bytes;
    uint64_t total_dma_submits;
    uint64_t total_dma_regions;

    /* Stats counters (only sampled when EGPU_SHADOW_STATS=1, guarded by submit_lock) */
    uint64_t st_last_print_ns;
    uint64_t st_submits;
    uint64_t st_dirty_submits;
    uint64_t st_ioctls;
    uint64_t st_scan_ns;
    uint64_t st_diff_ns;
    uint64_t st_dma_submit_ns;
    uint64_t st_app_submit_ns;
    uint64_t st_max_flush_ns;
    uint64_t st_scan_bytes;
    uint64_t st_dma_bytes;
    uint64_t st_wp_ioctls;
    uint64_t st_ring_waits;
    uint64_t st_tl_queries;

    struct DeviceState *next;
} DeviceState;

static pthread_mutex_t g_dev_lock = PTHREAD_MUTEX_INITIALIZER;
static DeviceState *g_devs = NULL;
static DeviceState *find_dev(VkDevice dev) {
    pthread_mutex_lock(&g_dev_lock);
    for (DeviceState *d = g_devs; d; d = d->next) {
        if (d->device == dev) {
            pthread_mutex_unlock(&g_dev_lock);
            return d;
        }
    }
    pthread_mutex_unlock(&g_dev_lock);
    return NULL;
}

static inline DeviceState *find_dev_by_queue(VkQueue q) {
    pthread_mutex_lock(&g_dev_lock);
    for (DeviceState *d = g_devs; d; d = d->next) {
        for (size_t i = 0; i < d->queue_count; i++) {
            if (d->known_queues[i].queue == q) {
                pthread_mutex_unlock(&g_dev_lock);
                return d;
            }
        }
    }
    pthread_mutex_unlock(&g_dev_lock);
    return NULL;
}

static void init_arena(DeviceState *ds) {
    size_t gran = (g_page_size > ARENA_GRAN) ? g_page_size : ARENA_GRAN;
    size_t base_align = (2ULL << 20);
    if (gran > base_align) base_align = gran;
    ds->arena_gran = gran;
    ds->arena_raw_size = ARENA_SIZE + base_align;
    void *raw = mmap(NULL, ds->arena_raw_size, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (raw == MAP_FAILED) return;
    uintptr_t aligned = ((uintptr_t)raw + base_align - 1) & ~(base_align - 1);
    _Atomic int16_t *slots = malloc(ARENA_CHUNKS * sizeof(_Atomic int16_t));
    if (!slots) {
        munmap(raw, ds->arena_raw_size);
        return;
    }
    for (size_t i = 0; i < ARENA_CHUNKS; i++)
        atomic_init(&slots[i], (int16_t)-1);
    ds->arena_raw = raw;
    ds->arena_base = (void *)aligned;
    ds->arena_slot = slots;
    ds->free_spans[0] = (ArenaSpan){ .offset = 0, .len = ARENA_SIZE };
    ds->free_span_count = 1;
}

static void destroy_arena(DeviceState *ds) {
    if (ds->arena_raw) {
        munmap(ds->arena_raw, ds->arena_raw_size);
        ds->arena_raw = NULL;
        ds->arena_base = NULL;
    }
    free(ds->arena_slot);
    ds->arena_slot = NULL;
}

static bool arena_alloc_locked(DeviceState *ds, size_t len, size_t *out_off) {
    if (!ds->arena_base || len == 0 || len > ARENA_SIZE) return false;
    size_t align = (len >= (2ULL << 20)) ? (2ULL << 20) : ds->arena_gran;
    for (int i = 0; i < ds->free_span_count; i++) {
        size_t s_off = ds->free_spans[i].offset;
        size_t s_len = ds->free_spans[i].len;
        size_t a_off = (s_off + align - 1) & ~(align - 1);
        size_t pad = a_off - s_off;
        if (pad <= s_len && s_len - pad >= len) {
            size_t tail_off = a_off + len;
            size_t tail_len = (s_off + s_len) - tail_off;
            if (pad > 0 && tail_len > 0) {
                if (ds->free_span_count >= MAX_ARENA_SPANS) continue;
                ds->free_spans[i].len = pad;
                memmove(&ds->free_spans[i + 2], &ds->free_spans[i + 1],
                        (size_t)(ds->free_span_count - i - 1) * sizeof(ArenaSpan));
                ds->free_spans[i + 1] = (ArenaSpan){ .offset = tail_off, .len = tail_len };
                ds->free_span_count++;
            } else if (pad > 0) {
                ds->free_spans[i].len = pad;
            } else if (tail_len > 0) {
                ds->free_spans[i].offset = tail_off;
                ds->free_spans[i].len = tail_len;
            } else {
                memmove(&ds->free_spans[i], &ds->free_spans[i + 1],
                        (size_t)(ds->free_span_count - i - 1) * sizeof(ArenaSpan));
                ds->free_span_count--;
            }
            *out_off = a_off;
            return true;
        }
    }
    for (int i = 0; i < ds->free_span_count; i++) {
        if (ds->free_spans[i].len >= len) {
            *out_off = ds->free_spans[i].offset;
            ds->free_spans[i].offset += len;
            ds->free_spans[i].len -= len;
            if (ds->free_spans[i].len == 0) {
                memmove(&ds->free_spans[i], &ds->free_spans[i + 1],
                        (size_t)(ds->free_span_count - i - 1) * sizeof(ArenaSpan));
                ds->free_span_count--;
            }
            return true;
        }
    }
    return false;
}

static void arena_free_locked(DeviceState *ds, size_t off, size_t len) {
    if (!ds->arena_base || len == 0) return;
    int pos = 0;
    while (pos < ds->free_span_count && ds->free_spans[pos].offset < off) pos++;
    if (ds->free_span_count < MAX_ARENA_SPANS) {
        memmove(&ds->free_spans[pos + 1], &ds->free_spans[pos],
                (size_t)(ds->free_span_count - pos) * sizeof(ArenaSpan));
        ds->free_spans[pos] = (ArenaSpan){ .offset = off, .len = len };
        ds->free_span_count++;
    }
    /* Coalesce with next */
    if (pos + 1 < ds->free_span_count &&
        ds->free_spans[pos].offset + ds->free_spans[pos].len == ds->free_spans[pos + 1].offset) {
        ds->free_spans[pos].len += ds->free_spans[pos + 1].len;
        memmove(&ds->free_spans[pos + 1], &ds->free_spans[pos + 2],
                (size_t)(ds->free_span_count - pos - 2) * sizeof(ArenaSpan));
        ds->free_span_count--;
    }
    /* Coalesce with prev */
    if (pos > 0 &&
        ds->free_spans[pos - 1].offset + ds->free_spans[pos - 1].len == ds->free_spans[pos].offset) {
        ds->free_spans[pos - 1].len += ds->free_spans[pos].len;
        memmove(&ds->free_spans[pos], &ds->free_spans[pos + 1],
                (size_t)(ds->free_span_count - pos - 1) * sizeof(ArenaSpan));
        ds->free_span_count--;
    }
}

static int scan_pages(int fd, struct pm_scan_arg *arg) {
    int n;
    do {
        n = ioctl(fd, PAGEMAP_SCAN, arg);
    } while (n < 0 && errno == EINTR);
    return n;
}

static bool probe_scan(int uffd, int pm) {
    uint8_t *page = mmap(NULL, g_page_size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return false;
    struct uffdio_register reg = {
        .range = { (uintptr_t)page, g_page_size }, .mode = UFFDIO_REGISTER_MODE_WP,
    };
    struct page_region region;
    struct pm_scan_arg arg = {
        .size = sizeof(arg), .flags = PM_SCAN_WP_MATCHING | PM_SCAN_CHECK_WPASYNC,
        .start = (uintptr_t)page, .end = (uintptr_t)page + g_page_size,
        .vec = (uintptr_t)&region, .vec_len = 1,
        .category_mask = PAGE_IS_WRITTEN, .return_mask = PAGE_IS_WRITTEN,
    };
    bool ok = ioctl(uffd, UFFDIO_REGISTER, &reg) == 0;
    if (ok) {
        page[0] = 1;
        ok = scan_pages(pm, &arg) == 1 && region.start == arg.start &&
             region.end == arg.end && scan_pages(pm, &arg) == 0;
    }
    munmap(page, g_page_size);
    return ok;
}

static void init_uffd(DeviceState *ds) {
    ds->uffd = -1;
    ds->pagemap_fd = -1;
    ds->uffd_ok = false;

    int uffd = (int)syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
    if (uffd < 0) return;
    struct uffdio_api api = { .api = UFFD_API, .features = UFFD_FEATURE_WP_ASYNC };
    if (ioctl(uffd, UFFDIO_API, &api) < 0 || !(api.features & UFFD_FEATURE_WP_ASYNC)) {
        close(uffd);
        return;
    }
    int pm = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    if (pm < 0 || !probe_scan(uffd, pm)) {
        if (pm >= 0) close(pm);
        close(uffd);
        return;
    }
    ds->uffd = uffd;
    ds->pagemap_fd = pm;
    ds->uffd_ok = true;
}

static inline bool chunk64_equal(const uint8_t *a, const uint8_t *b) {
#if defined(__aarch64__)
    uint8x16_t d0 = veorq_u8(vld1q_u8(a + 0),  vld1q_u8(b + 0));
    uint8x16_t d1 = veorq_u8(vld1q_u8(a + 16), vld1q_u8(b + 16));
    uint8x16_t d2 = veorq_u8(vld1q_u8(a + 32), vld1q_u8(b + 32));
    uint8x16_t d3 = veorq_u8(vld1q_u8(a + 48), vld1q_u8(b + 48));
    uint8x16_t acc = vorrq_u8(vorrq_u8(d0, d1), vorrq_u8(d2, d3));
    return vmaxvq_u32(vreinterpretq_u32_u8(acc)) == 0;
#else
    uint64_t acc = 0;
    for (size_t i = 0; i < 64; i += 8) {
        uint64_t va, vb;
        memcpy(&va, a + i, 8);
        memcpy(&vb, b + i, 8);
        acc |= (va ^ vb);
    }
    return acc == 0;
#endif
}

static inline void update_dma_completed(DeviceState *ds, uint64_t val) {
    uint64_t cur = atomic_load_explicit(&ds->dma_completed_tl, memory_order_relaxed);
    while (val > cur &&
           !atomic_compare_exchange_weak_explicit(&ds->dma_completed_tl, &cur, val,
                                                  memory_order_release, memory_order_relaxed)) {
    }
}

static inline uint64_t query_dma_completed(DeviceState *ds, bool count_stats) {
    uint64_t cur = atomic_load_explicit(&ds->dma_completed_tl, memory_order_acquire);
    if (!ds->GetSemaphoreCounterValue) return cur;
    uint64_t live = 0;
    if (count_stats && g_stats) ds->st_tl_queries++;
    if (ds->GetSemaphoreCounterValue(ds->device, ds->dma_tl_sem, &live) == VK_SUCCESS && live > cur) {
        update_dma_completed(ds, live);
        return live;
    }
    return cur;
}

/*
 * Wait for DMA timeline semaphore to reach `need`, avoiding vkWaitSemaphores
 * (which spins in clock_gettime inside libnvidia-eglcore.so) whenever the
 * cached completed counter or a single vkGetSemaphoreCounterValue confirms completion.
 */
static VkResult wait_dma_tl(DeviceState *ds, uint64_t need, bool count_ring_wait, bool count_stats) {
    if (need == 0) return VK_SUCCESS;
    if (need <= atomic_load_explicit(&ds->dma_completed_tl, memory_order_acquire))
        return VK_SUCCESS;

    if (need <= query_dma_completed(ds, count_stats))
        return VK_SUCCESS;

    if (count_ring_wait && count_stats && g_stats) ds->st_ring_waits++;
    VkSemaphoreWaitInfo wi = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO,
        .semaphoreCount = 1,
        .pSemaphores = &ds->dma_tl_sem,
        .pValues = &need,
    };
    VkResult r = ds->WaitSemaphores(ds->device, &wi, UINT64_MAX);
    if (r == VK_SUCCESS) update_dma_completed(ds, need);
    return r;
}

static void maybe_print_stats_locked(DeviceState *ds, uint64_t now) {
    if (!g_stats) return;
    if (ds->st_last_print_ns == 0) {
        ds->st_last_print_ns = now;
        return;
    }
    uint64_t elapsed = now - ds->st_last_print_ns;
    if (elapsed < 2000000000ULL) return;
    double sec = (double)elapsed * 1e-9;
    double sub_s = ds->st_submits / sec;
    double avg_scan_us = ds->st_submits ? (ds->st_scan_ns / 1000.0) / ds->st_submits : 0.0;
    double avg_diff_us = ds->st_submits ? (ds->st_diff_ns / 1000.0) / ds->st_submits : 0.0;
    double avg_dma_us = ds->st_dirty_submits ? (ds->st_dma_submit_ns / 1000.0) / ds->st_dirty_submits : 0.0;
    double avg_app_us = ds->st_submits ? (ds->st_app_submit_ns / 1000.0) / ds->st_submits : 0.0;
    double ioctls_per_sub = ds->st_submits ? (double)ds->st_ioctls / ds->st_submits : 0.0;
    fprintf(stderr,
            "[egpu-shadow-v9 stats] %.0f sub/s (dirty %llu/%llu) ioctls/sub=%.2f wp_ioctls=%llu "
            "avg_us[scan=%.1f diff=%.1f dma=%.1f app=%.1f] "
            "max_flush=%.0fus scan=%.1fMB/s dma=%.1fMB/s ring_waits=%llu tl_q=%llu\n",
            sub_s,
            (unsigned long long)ds->st_dirty_submits,
            (unsigned long long)ds->st_submits,
            ioctls_per_sub, (unsigned long long)ds->st_wp_ioctls,
            avg_scan_us, avg_diff_us, avg_dma_us, avg_app_us,
            ds->st_max_flush_ns / 1000.0,
            (ds->st_scan_bytes / (1024.0 * 1024.0)) / sec,
            (ds->st_dma_bytes / (1024.0 * 1024.0)) / sec,
            (unsigned long long)ds->st_ring_waits,
            (unsigned long long)ds->st_tl_queries);

    ds->st_last_print_ns = now;
    ds->st_submits = 0;
    ds->st_dirty_submits = 0;
    ds->st_ioctls = 0;
    ds->st_scan_ns = 0;
    ds->st_diff_ns = 0;
    ds->st_dma_submit_ns = 0;
    ds->st_app_submit_ns = 0;
    ds->st_max_flush_ns = 0;
    ds->st_scan_bytes = 0;
    ds->st_dma_bytes = 0;
    ds->st_wp_ioctls = 0;
    ds->st_ring_waits = 0;
    ds->st_tl_queries = 0;
}

/* One private queue, one timeline signal per command buffer. Retire command
 * slots and their byte ranges together, including when the byte ring fills first. */
static VkResult reserve_ring(DeviceState *ds, uint64_t end) {
    while (end - ds->ring_tail > STAGING_RING_SIZE ||
           ds->dma_tl_val - ds->retired_val == RING_SIZE) {
        VkResult r = wait_dma_tl(ds, ds->retired_val + 1, true, true);
        if (r != VK_SUCCESS) return r;
        uint64_t done = atomic_load(&ds->dma_completed_tl);
        while (ds->retired_val < done) {
            uint32_t slot = ds->retired_val % RING_SIZE;
            ds->ring_tail = ds->dma_slot_ring_end[slot];
            ds->retired_val = ds->dma_slot_val[slot];
        }
    }
    return VK_SUCCESS;
}

static VkResult submit_dma(DeviceState *ds, size_t count, uint64_t end, bool reverse) {
    uint32_t idx = ds->dma_ring_idx;
    VkCommandBuffer cb = ds->dma_cmds[idx];
    VkResult r = ds->ResetCommandBuffer(cb, 0);
    if (r != VK_SUCCESS) return r;
    VkCommandBufferBeginInfo bi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    r = ds->BeginCommandBuffer(cb, &bi);
    if (r != VK_SUCCESS) return r;

    PendingCopy *copies = ds->scratch_copies;
    for (size_t i = 0; i < count;) {
        VkBuffer buf = copies[i].sa->real_buf;
        if (copies[i].fill) {
            VkBufferCopy c = copies[i++].region;
            ds->CmdFillBuffer(cb, buf, c.dstOffset, c.size, 0);
            continue;
        }
        uint32_t n = 0;
        do {
            ds->scratch_regs[n++] = copies[i++].region;
        } while (i < count && !copies[i].fill && copies[i].sa->real_buf == buf);
        ds->CmdCopyBuffer(cb, reverse ? buf : ds->staging_ring_buf,
                          reverse ? ds->staging_ring_buf : buf, n, ds->scratch_regs);
    }
    VkMemoryBarrier barrier = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
        .dstAccessMask = reverse ? VK_ACCESS_HOST_READ_BIT :
                         VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT,
    };
    ds->CmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT,
                           reverse ? VK_PIPELINE_STAGE_HOST_BIT : VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                           0, 1, &barrier, 0, NULL, 0, NULL);
    r = ds->EndCommandBuffer(cb);
    if (r != VK_SUCCESS) return r;

    uint64_t next_val = ds->dma_tl_val + 1;
    VkCommandBufferSubmitInfo cmd = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_SUBMIT_INFO, .commandBuffer = cb,
    };
    VkSemaphoreSubmitInfo signal = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO,
        .semaphore = ds->dma_tl_sem, .value = next_val,
        .stageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
    };
    VkSubmitInfo2 submit = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2,
        .commandBufferInfoCount = 1, .pCommandBufferInfos = &cmd,
        .signalSemaphoreInfoCount = 1, .pSignalSemaphoreInfos = &signal,
    };
    r = ds->QueueSubmit2(ds->dma_queue, 1, &submit, VK_NULL_HANDLE);
    if (r != VK_SUCCESS) return r;

    ds->dma_tl_val = ds->dma_slot_val[idx] = next_val;
    ds->ring_head = ds->dma_slot_ring_end[idx] = end;
    ds->dma_ring_idx = (idx + 1) % RING_SIZE;
    if (!reverse) {
        /* Commit exactly the snapshot the GPU sees, even with concurrent writers. */
        for (size_t i = 0; i < count; i++) {
            if (copies[i].fill) continue;
            VkBufferCopy c = copies[i].region;
            memcpy(copies[i].sa->shadow_ptr + c.dstOffset,
                   ds->staging_ring_ptr + c.srcOffset, c.size);
        }
    }
    ds->total_dma_submits++;
    ds->total_dma_regions += count;
    return VK_SUCCESS;
}

typedef struct {
    size_t count;
    uint64_t end;
} UploadBatch;

static VkResult flush_batch(DeviceState *ds, UploadBatch *batch) {
    if (!batch->count) return VK_SUCCESS;
    uint64_t start = g_stats ? now_ns() : 0;
    uint64_t bytes = batch->end - ds->ring_head;
    VkResult r = submit_dma(ds, batch->count, batch->end, false);
    if (r != VK_SUCCESS) return r;
    ds->total_dma_bytes += bytes;
    if (g_stats) {
        ds->st_dma_submit_ns += now_ns() - start;
        ds->st_dma_bytes += bytes;
    }
    batch->count = 0;
    return VK_SUCCESS;
}

/* batch->end is tentative. Never wait for an unsubmitted range, even when
 * one dirty allocation spans several complete turns of the ring. */
static VkResult stage_bytes(DeviceState *ds, UploadBatch *batch, ShadowAlloc *sa,
                            size_t off, size_t len) {
    while (len) {
        size_t pos = batch->end % STAGING_RING_SIZE;
        size_t room = STAGING_RING_SIZE / 2 - (batch->end - ds->ring_head);
        if (!room || batch->count == MAX_COPIES) {
            VkResult r = flush_batch(ds, batch);
            if (r != VK_SUCCESS) return r;
            continue;
        }
        if (room > STAGING_RING_SIZE - pos) room = STAGING_RING_SIZE - pos;
        PendingCopy *prev = batch->count ? &ds->scratch_copies[batch->count - 1] : NULL;
        bool merge = false;
        if (prev && !prev->fill && prev->sa == sa && pos) {
            size_t last = prev->region.dstOffset + prev->region.size;
            size_t gap = off - last;
            if (off >= last && gap <= (sa->needs_readback ? 0 : COPY_COALESCE_GAP) &&
                gap < room) {
                off = last;
                len += gap;
                merge = true;
            }
        }
        size_t n = len < room ? len : room;
        VkResult r = reserve_ring(ds, batch->end + n);
        if (r != VK_SUCCESS) return r;
        memcpy(ds->staging_ring_ptr + pos, sa->host_ptr + off, n);
        if (merge)
            prev->region.size += n;
        else
            ds->scratch_copies[batch->count++] = (PendingCopy){ sa, { pos, off, n }, false };
        batch->end += n;
        off += n;
        len -= n;
    }
    return VK_SUCCESS;
}

/* Before a writable binding can run, match untouched VRAM to the anonymous
 * zero baseline. Dirty first touches already have a full upload in this batch.
 * Keep the bitmap unchanged until every DMA submit succeeds. */
static VkResult stage_zero_runs(DeviceState *ds, UploadBatch *batch, ShadowAlloc *sa) {
    size_t pages = sa->map_size / g_page_size;
    size_t first = 0;
    for (size_t p = 0; p <= pages; p++) {
        if (p < pages && !((sa->page_inited[p / 64] | sa->dirty[p / 64]) & (1ULL << (p % 64))))
            continue;
        if (p > first) {
            if (batch->count == MAX_COPIES) {
                VkResult r = flush_batch(ds, batch);
                if (r != VK_SUCCESS) return r;
            }
            /* Even a fill-only batch needs a free command buffer slot. */
            VkResult r = reserve_ring(ds, batch->end);
            if (r != VK_SUCCESS) return r;
            size_t off = first * g_page_size;
            size_t end = p == pages ? (sa->alloc_size + 3) & ~(size_t)3 : p * g_page_size;
            ds->scratch_copies[batch->count++] = (PendingCopy){ sa, { 0, off, end - off }, true };
        }
        first = p + 1;
    }
    return VK_SUCCESS;
}

static VkResult diff_and_stage_page(DeviceState *ds, UploadBatch *batch,
                                     ShadowAlloc *sa, size_t page) {
    size_t off = page * g_page_size;
    size_t len = sa->alloc_size - off;
    if (len > g_page_size) len = g_page_size;
    ds->total_scanned_bytes += len;
    if (g_stats) ds->st_scan_bytes += len;
    if (!(sa->page_inited[page / 64] & (1ULL << (page % 64))))
        return stage_bytes(ds, batch, sa, off, len);

    const uint8_t *src = sa->host_ptr + off;
    const uint8_t *dst = sa->shadow_ptr + off;
    size_t pos = 0;
    while (pos < len) {
        while (pos + 64 <= len && chunk64_equal(src + pos, dst + pos))
            pos += 64;
        while (pos < len && src[pos] == dst[pos]) pos++;
        if (pos == len) break;
        size_t first = pos;
        if (sa->needs_readback) {
            /* Do not widen into adjacent device-written bytes. */
            while (pos < len && src[pos] != dst[pos]) pos++;
        } else {
            pos = (pos + 64) & ~(size_t)63;
            while (pos + 64 <= len && !chunk64_equal(src + pos, dst + pos))
                pos += 64;
            if (pos > len) pos = len;
            while (pos > first && src[pos - 1] == dst[pos - 1]) pos--;
            first &= ~(size_t)3;
            pos = (pos + 3) & ~(size_t)3;
            if (pos > len) pos = len;
        }
        if (pos == first) { pos++; continue; }
        VkResult r = stage_bytes(ds, batch, sa, off + first, pos - first);
        if (r != VK_SUCCESS) return r;
    }
    return VK_SUCCESS;
}

/* PAGEMAP_SCAN rearms WP before returning. Retain the pages until all DMA
 * submissions succeed so a failed submit can be retried without a new fault. */
static void mark_dirty(ShadowAlloc *sa, size_t start, size_t end) {
    size_t first = start / g_page_size;
    size_t limit = (end + g_page_size - 1) / g_page_size;
    if (!sa->dirty_end || first < sa->dirty_first) sa->dirty_first = first;
    if (limit > sa->dirty_end) sa->dirty_end = limit;
    for (size_t p = first; p < limit; p++)
        sa->dirty[p / 64] |= 1ULL << (p % 64);
}

static VkResult scan_range(DeviceState *ds, ShadowAlloc *standalone, uintptr_t cur, uintptr_t end) {
    while (cur < end) {
        struct pm_scan_arg arg = {
            .size = sizeof(arg), .flags = PM_SCAN_WP_MATCHING,
            .start = cur, .end = end, .vec = (uintptr_t)ds->scratch_regions,
            .vec_len = MAX_SCAN_REGIONS, .category_mask = PAGE_IS_WRITTEN,
            .return_mask = PAGE_IS_WRITTEN,
        };
        int n = scan_pages(ds->pagemap_fd, &arg);
        if (g_stats) ds->st_ioctls++;
        if (n < 0 || arg.walk_end <= cur) return VK_ERROR_UNKNOWN;
        for (int i = 0; i < n; i++) {
            uintptr_t addr = ds->scratch_regions[i].start;
            uintptr_t stop = ds->scratch_regions[i].end;
            while (addr < stop) {
                ShadowAlloc *sa = standalone;
                if (!sa) {
                    uintptr_t arena = (uintptr_t)ds->arena_base;
                    size_t chunk = (addr - arena) >> ARENA_GRAN_SHIFT;
                    int slot = atomic_load(&ds->arena_slot[chunk]);
                    if (slot < 0) {
                        addr = arena + ((chunk + 1) << ARENA_GRAN_SHIFT);
                        continue;
                    }
                    sa = &ds->shadows[slot];
                }
                uintptr_t base = (uintptr_t)sa->host_ptr;
                uintptr_t next = base + sa->map_size;
                if (next > stop) next = stop;
                mark_dirty(sa, addr - base, next - base);
                addr = next;
            }
        }
        cur = arg.walk_end;
    }
    return VK_SUCCESS;
}

static VkResult flush_dirty_on_dma_queue_locked(DeviceState *ds, uint64_t *wait_val) {
    uint64_t start = g_stats ? now_ns() : 0;
    uintptr_t low = UINTPTR_MAX, high = 0;
    ShadowAlloc *active[MAX_SHADOWS];
    size_t count = 0;
    pthread_mutex_lock(&ds->lock);
    for (int i = 0; i < ds->shadow_count; i++) {
        ShadowAlloc *sa = &ds->shadows[i];
        if (!sa->in_use || (!sa->is_mapped && !sa->needs_final_scan &&
                            !sa->dirty_end && !sa->needs_init)) continue;
        active[count++] = sa;
        if (!sa->in_arena) continue;
        uintptr_t base = (uintptr_t)sa->host_ptr;
        if (base < low) low = base;
        if (base + sa->map_size > high) high = base + sa->map_size;
    }
    pthread_mutex_unlock(&ds->lock);
    VkResult r = scan_range(ds, NULL, low, high);
    if (r != VK_SUCCESS) return r;
    for (size_t i = 0; i < count; i++) {
        ShadowAlloc *sa = active[i];
        if (!sa->in_arena) {
            uintptr_t base = (uintptr_t)sa->host_ptr;
            r = scan_range(ds, sa, base, base + sa->map_size);
            if (r != VK_SUCCESS) return r;
        }
        sa->needs_final_scan = false;
    }
    uint64_t diff_start = g_stats ? now_ns() : 0;
    UploadBatch batch = { .end = ds->ring_head };
    for (size_t i = 0; i < count; i++) {
        ShadowAlloc *sa = active[i];
        for (size_t w = sa->dirty_first / 64; w * 64 < sa->dirty_end; w++) {
            for (uint64_t bits = sa->dirty[w]; bits; bits &= bits - 1) {
                r = diff_and_stage_page(ds, &batch, sa, w * 64 + __builtin_ctzll(bits));
                if (r != VK_SUCCESS) return r;
            }
        }
        if (sa->needs_init) {
            r = stage_zero_runs(ds, &batch, sa);
            if (r != VK_SUCCESS) return r;
        }
    }
    bool uploaded = batch.count != 0;
    r = flush_batch(ds, &batch);
    if (r != VK_SUCCESS) return r;
    for (size_t i = 0; i < count; i++) {
        ShadowAlloc *sa = active[i];
        for (size_t w = sa->dirty_first / 64; w * 64 < sa->dirty_end; w++) {
            sa->page_inited[w] |= sa->dirty[w];
            sa->dirty[w] = 0;
        }
        sa->dirty_end = 0;
        if (sa->needs_init) {
            size_t words = (sa->map_size / g_page_size + 63) / 64;
            memset(sa->page_inited, 0xff, words * sizeof(*sa->page_inited));
            sa->needs_init = false;
        }
    }
    if (g_stats) {
        uint64_t now = now_ns();
        ds->st_scan_ns += diff_start - start;
        ds->st_diff_ns += now - diff_start;
        ds->st_dirty_submits += uploaded;
        if (now - start > ds->st_max_flush_ns) ds->st_max_flush_ns = now - start;
    }
    *wait_val = ds->dma_tl_val;
    if (!uploaded && (*wait_val <= atomic_load(&ds->dma_completed_tl) ||
                      *wait_val <= query_dma_completed(ds, true)))
        *wait_val = 0;
    return VK_SUCCESS;
}

static void track_queue_locked(DeviceState *ds, VkQueue q) {
    if (!q) return;
    for (size_t i = 0; i < ds->queue_count; i++)
        if (ds->known_queues[i].queue == q) return;
    size_t n = ds->queue_count;
    if (n < ds->queue_cap) {
        ds->known_queues[n].queue = q;
        ds->queue_count = n + 1;
    }
}

static VKAPI_ATTR void VKAPI_CALL wrap_GetDeviceQueue(VkDevice dev, uint32_t family, uint32_t idx, VkQueue *pQ) {
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->GetDeviceQueue) { *pQ = VK_NULL_HANDLE; return; }
    ds->GetDeviceQueue(dev, family, idx, pQ);
    pthread_mutex_lock(&g_dev_lock);
    track_queue_locked(ds, *pQ);
    pthread_mutex_unlock(&g_dev_lock);
}

static VKAPI_ATTR void VKAPI_CALL wrap_GetDeviceQueue2(VkDevice dev, const VkDeviceQueueInfo2 *info, VkQueue *pQ) {
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->GetDeviceQueue2) { *pQ = VK_NULL_HANDLE; return; }
    ds->GetDeviceQueue2(dev, info, pQ);
    pthread_mutex_lock(&g_dev_lock);
    track_queue_locked(ds, *pQ);
    pthread_mutex_unlock(&g_dev_lock);
}

static bool has_disqualifying_pnext(const void *pNext) {
    for (const VkBaseInStructure *s = pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO) {
            const VkMemoryDedicatedAllocateInfo *d = (const VkMemoryDedicatedAllocateInfo *)s;
            if (d->image || d->buffer) return true;
        } else if (s->sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO ||
                   s->sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR ||
                   s->sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT) {
            return true;
        }
    }
    return false;
}

/* Check the requirements of each private transfer buffer before allocating. */
static VkResult create_transfer_buffer(DeviceState *ds, VkDeviceSize size,
                                       const VkMemoryAllocateInfo *info,
                                       const VkAllocationCallbacks *alloc,
                                       VkBuffer *buf, VkDeviceMemory *mem) {
    VkBufferCreateInfo ci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = size,
        .usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    VkDevice dev = ds->device;
    VkResult r = ds->CreateBuffer(dev, &ci, NULL, buf);
    if (r != VK_SUCCESS) return r;
    VkMemoryRequirements req;
    ds->GetBufferMemoryRequirements(dev, *buf, &req);
    VkMemoryAllocateInfo ai = *info;
    if (!(req.memoryTypeBits & (1u << ai.memoryTypeIndex)) || !req.alignment ||
        req.size > UINT64_MAX - (req.alignment - 1) || req.size < size) {
        r = VK_ERROR_FEATURE_NOT_PRESENT;
    } else {
        ai.allocationSize = (req.size + req.alignment - 1) & ~(req.alignment - 1);
        r = ds->AllocateMemory(dev, &ai, alloc, mem);
        if (r == VK_SUCCESS) {
            r = ds->BindBufferMemory(dev, *buf, *mem, 0);
            if (r != VK_SUCCESS) ds->FreeMemory(dev, *mem, alloc);
        }
    }
    if (r != VK_SUCCESS) ds->DestroyBuffer(dev, *buf, NULL);
    return r;
}

static bool init_ring(DeviceState *ds) {
    VkMemoryAllocateInfo ai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .memoryTypeIndex = (uint32_t)ds->sys_cached_mtype,
    };
    VkBuffer buf;
    VkDeviceMemory mem;
    if (create_transfer_buffer(ds, STAGING_RING_SIZE, &ai, NULL, &buf, &mem) != VK_SUCCESS)
        return false;
    void *ptr;
    if (ds->MapMemory(ds->device, mem, 0, STAGING_RING_SIZE, 0, &ptr) != VK_SUCCESS) {
        ds->DestroyBuffer(ds->device, buf, NULL);
        ds->FreeMemory(ds->device, mem, NULL);
        return false;
    }
    ds->staging_ring_buf = buf;
    ds->staging_ring_mem = mem;
    ds->staging_ring_ptr = ptr;
    return true;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_AllocateMemory(
    VkDevice dev, const VkMemoryAllocateInfo *info,
    const VkAllocationCallbacks *alloc, VkDeviceMemory *pMem)
{
    DeviceState *ds = find_dev(dev);
    if (!ds) return VK_ERROR_INITIALIZATION_FAILED;
    if (info->allocationSize > SIZE_MAX - ARENA_GRAN * 2 || !ds->uffd_ok || !ds->dma_ready || ds->vram_mtype < 0 || ds->sys_cached_mtype < 0 ||
        (int)info->memoryTypeIndex != ds->upload_mtype ||
        info->allocationSize < g_min_promote_size ||
        has_disqualifying_pnext(info->pNext)) {
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    VkMemoryAllocateInfo vram_info = *info;
    vram_info.memoryTypeIndex = (uint32_t)ds->vram_mtype;
    VkDeviceMemory real_mem = VK_NULL_HANDLE;
    VkBuffer real_buf;
    /* A final vkCmdFillBuffer must include the last partial word. */
    VkDeviceSize transfer_size = (info->allocationSize + 3) & ~(VkDeviceSize)3;
    VkResult r = create_transfer_buffer(ds, transfer_size, &vram_info, alloc,
                                        &real_buf, &real_mem);
    if (r != VK_SUCCESS)
        return ds->AllocateMemory(dev, info, alloc, pMem);

    size_t map_size = (info->allocationSize + g_page_size - 1) & ~(g_page_size - 1);
    size_t num_pages = map_size / g_page_size;
    size_t bitmap_words = (num_pages + 63) / 64;
    if (bitmap_words == 0) bitmap_words = 1;
    uint64_t *page_inited = calloc(bitmap_words, 2 * sizeof(uint64_t));
    if (!page_inited) {
        ds->DestroyBuffer(dev, real_buf, NULL);
        ds->FreeMemory(dev, real_mem, alloc);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }

    /* Reserve a slot + contiguous arena range under ds->lock (thread-safe via `reserved`) */
    size_t arena_len = (map_size + ds->arena_gran - 1) & ~(ds->arena_gran - 1);
    size_t arena_off = 0;
    bool in_arena = false;
    int slot = -1;

    pthread_mutex_lock(&ds->lock);
    for (int i = 0; i < ds->shadow_count; i++) {
        if (!atomic_load_explicit(&ds->shadows[i].in_use, memory_order_relaxed) &&
            !ds->shadows[i].reserved) {
            slot = i;
            break;
        }
    }
    if (slot < 0 && ds->shadow_count < MAX_SHADOWS) slot = ds->shadow_count++;
    if (slot >= 0) {
        ds->shadows[slot].reserved = true;
        in_arena = arena_alloc_locked(ds, arena_len, &arena_off);
    }
    pthread_mutex_unlock(&ds->lock);

    if (slot < 0) {
        free(page_inited);
        ds->DestroyBuffer(dev, real_buf, NULL);
        ds->FreeMemory(dev, real_mem, alloc);
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    /* Lazy anonymous mmap: zero physical data pages faulted and zero eager memset */
    void *host_ptr = NULL;
    if (in_arena) {
        void *target = (uint8_t *)ds->arena_base + arena_off;
        host_ptr = mmap(target, map_size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    } else {
        host_ptr = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }

    if (host_ptr != MAP_FAILED && map_size >= (2ULL << 20))
        madvise(host_ptr, map_size, MADV_HUGEPAGE);

    if (host_ptr == MAP_FAILED) {
        pthread_mutex_lock(&ds->lock);
        if (in_arena) arena_free_locked(ds, arena_off, arena_len);
        ds->shadows[slot].reserved = false;
        pthread_mutex_unlock(&ds->lock);
        free(page_inited);
        ds->DestroyBuffer(dev, real_buf, NULL);
        ds->FreeMemory(dev, real_mem, alloc);
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    struct uffdio_register reg = {
        .range = { .start = (uint64_t)(uintptr_t)host_ptr, .len = map_size },
        .mode = UFFDIO_REGISTER_MODE_WP,
    };
    struct uffdio_writeprotect wp = {
        .range = { .start = (uint64_t)(uintptr_t)host_ptr, .len = map_size },
        .mode = UFFDIO_WRITEPROTECT_MODE_WP,
    };
    void *baseline = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (baseline == MAP_FAILED || ioctl(ds->uffd, UFFDIO_REGISTER, &reg) < 0 ||
        ioctl(ds->uffd, UFFDIO_WRITEPROTECT, &wp) < 0) {
        if (baseline != MAP_FAILED) munmap(baseline, map_size);
        if (in_arena) {
            mmap(host_ptr, map_size, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
        } else {
            munmap(host_ptr, map_size);
        }
        pthread_mutex_lock(&ds->lock);
        if (in_arena) arena_free_locked(ds, arena_off, arena_len);
        ds->shadows[slot].reserved = false;
        pthread_mutex_unlock(&ds->lock);
        free(page_inited);
        ds->DestroyBuffer(dev, real_buf, NULL);
        ds->FreeMemory(dev, real_mem, alloc);
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = &ds->shadows[slot];
    sa->real_mem = real_mem;
    sa->real_buf = real_buf;
    sa->host_ptr = host_ptr;
    sa->shadow_ptr = baseline;
    sa->dirty = page_inited + bitmap_words;
    sa->dirty_first = sa->dirty_end = 0;
    sa->needs_readback = sa->needs_init = sa->gpu_pending = false;
    sa->page_inited = page_inited;
    sa->alloc_size = info->allocationSize;
    sa->map_size = map_size;
    sa->arena_off = arena_off;
    sa->arena_len = in_arena ? arena_len : 0;
    sa->in_arena = in_arena;
    sa->is_mapped = false;
    sa->needs_final_scan = false;
    sa->reserved = false;
    atomic_store_explicit(&sa->in_use, true, memory_order_release);
    if (in_arena) {
        size_t first_chunk = arena_off >> ARENA_GRAN_SHIFT;
        size_t num_chunks = arena_len >> ARENA_GRAN_SHIFT;
        for (size_t c = 0; c < num_chunks; c++)
            atomic_store_explicit(&ds->arena_slot[first_chunk + c], (int16_t)slot, memory_order_release);
    }
    ds->total_promoted_bytes += info->allocationSize;
    uint64_t tot_mb = ds->total_promoted_bytes / (1024 * 1024);
    pthread_mutex_unlock(&ds->lock);

    if (g_debug)
        fprintf(stderr, "[egpu-shadow] v9 promoted mtype %u -> VRAM %d: %llu KB (arena=%d total %llu MB)\n",
                info->memoryTypeIndex, ds->vram_mtype,
                (unsigned long long)(info->allocationSize / 1024),
                in_arena ? 1 : 0,
                (unsigned long long)tot_mb);

    *pMem = real_mem;
    return VK_SUCCESS;
}

static ShadowAlloc *find_shadow_locked(DeviceState *ds, VkDeviceMemory mem) {
    for (int i = 0; i < ds->shadow_count; i++) {
        if (atomic_load_explicit(&ds->shadows[i].in_use, memory_order_relaxed) &&
            ds->shadows[i].real_mem == mem)
            return &ds->shadows[i];
    }
    return NULL;
}

static VKAPI_ATTR void VKAPI_CALL wrap_FreeMemory(
    VkDevice dev, VkDeviceMemory mem, const VkAllocationCallbacks *alloc)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || mem == VK_NULL_HANDLE) {
        if (ds) ds->FreeMemory(dev, mem, alloc);
        return;
    }

    /* Fast path: non-shadow allocations never contend on submit_lock */
    pthread_mutex_lock(&ds->lock);
    bool is_shadow = (find_shadow_locked(ds, mem) != NULL);
    pthread_mutex_unlock(&ds->lock);
    if (!is_shadow) {
        ds->FreeMemory(dev, mem, alloc);
        return;
    }

    ShadowAlloc copy = {0};
    bool found = false;
    uint64_t wait_tl = 0;

    pthread_mutex_lock(&ds->submit_lock);
    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = find_shadow_locked(ds, mem);
    if (sa) {
        copy = *sa;
        atomic_store_explicit(&sa->in_use, false, memory_order_release);
        if (copy.in_arena) {
            size_t first_chunk = copy.arena_off >> ARENA_GRAN_SHIFT;
            size_t num_chunks = copy.arena_len >> ARENA_GRAN_SHIFT;
            for (size_t c = 0; c < num_chunks; c++)
                atomic_store_explicit(&ds->arena_slot[first_chunk + c], (int16_t)-1, memory_order_release);
        }
        wait_tl = ds->dma_tl_val;
        found = true;
    }
    pthread_mutex_unlock(&ds->lock);
    pthread_mutex_unlock(&ds->submit_lock);

    if (found) {
        /* Unregister & unmap shadow VA outside submit_lock; return arena span only after PROT_NONE */
        struct uffdio_range unreg = { .start = (uint64_t)(uintptr_t)copy.host_ptr, .len = copy.map_size };
        ioctl(ds->uffd, UFFDIO_UNREGISTER, &unreg);
        if (copy.in_arena) {
            mmap(copy.host_ptr, copy.map_size, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
            pthread_mutex_lock(&ds->lock);
            arena_free_locked(ds, copy.arena_off, copy.arena_len);
            pthread_mutex_unlock(&ds->lock);
        } else {
            munmap(copy.host_ptr, copy.map_size);
        }

        /* Ensure any prior DMA referencing real_buf has finished before destroying them */
        if (ds->dma_ready && wait_tl > 0)
            wait_dma_tl(ds, wait_tl, false, false);

        free(copy.page_inited);
        munmap(copy.shadow_ptr, copy.map_size);
        ds->DestroyBuffer(dev, copy.real_buf, NULL);
    }
    ds->FreeMemory(dev, mem, alloc);
}

/* submit_lock serializes uploads, readback, mapping and binding. A CPU edit
 * made since the previous submit wins over a stale byte in the GPU snapshot.
 * Recheck the whole page after rearming WP, including partial invalidations. */
static VkResult readback(DeviceState *ds, ShadowAlloc *sa, size_t off, size_t len) {
    size_t begin = off, limit = off + len;
    while (len) {
        size_t pos = ds->ring_head % STAGING_RING_SIZE;
        size_t n = STAGING_RING_SIZE - pos;
        if (n > len) n = len;
        VkResult r = reserve_ring(ds, ds->ring_head + n);
        if (r != VK_SUCCESS) return r;
        ds->scratch_copies[0] = (PendingCopy){ sa, { off, pos, n }, false };
        r = submit_dma(ds, 1, ds->ring_head + n, true);
        if (r != VK_SUCCESS) return r;
        /* Establish host visibility before touching the mapped DMA destination. */
        VkSemaphoreWaitInfo wi = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, .semaphoreCount = 1,
            .pSemaphores = &ds->dma_tl_sem, .pValues = &ds->dma_tl_val,
        };
        r = ds->WaitSemaphores(ds->device, &wi, UINT64_MAX);
        if (r != VK_SUCCESS) return r;
        update_dma_completed(ds, ds->dma_tl_val);

        uint8_t *host = sa->host_ptr + off;
        uint8_t *baseline = sa->shadow_ptr + off;
        const uint8_t *gpu = ds->staging_ring_ptr + pos;
        /* Most upload heaps are unchanged. Avoid making lazy pages resident
         * or issuing write-protection ioctls for identical snapshots. */
        size_t start = off & ~(g_page_size - 1);
        size_t end = (off + n + g_page_size - 1) & ~(g_page_size - 1);
        if (!memcmp(baseline, gpu, n)) {
            off += n;
            len -= n;
            continue;
        }
        for (size_t i = 0; i < n; i++) {
            uint8_t old = baseline[i];
            if (gpu[i] != old)
                __atomic_compare_exchange_n(host + i, &old, gpu[i], false,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED);
        }
        memcpy(baseline, gpu, n);
        struct uffdio_writeprotect wp = {
            .range = { (uintptr_t)sa->host_ptr + start, end - start },
            .mode = UFFDIO_WRITEPROTECT_MODE_WP,
        };
        int rc;
        do {
            rc = ioctl(ds->uffd, UFFDIO_WRITEPROTECT, &wp);
            if (g_stats) ds->st_wp_ioctls++;
        } while (rc < 0 && errno == EINTR);
        for (size_t at = start; at < end; at += g_page_size) {
            size_t p = at / g_page_size;
            /* Preserve partial data read before the first writable submit.
             * A later zero fill must not erase a nonzero partial baseline. */
            bool partial = at < begin || (at + g_page_size > limit && limit < sa->alloc_size);
            if ((partial && !(sa->page_inited[p / 64] & (1ULL << (p % 64)))) ||
                memcmp(sa->host_ptr + at, sa->shadow_ptr + at, g_page_size))
                mark_dirty(sa, at, at + g_page_size);
        }
        if (rc < 0) return VK_ERROR_MEMORY_MAP_FAILED;
        off += n;
        len -= n;
    }
    /* Count full in-bounds pages across ring splits, including an odd tail. */
    size_t pages = limit == sa->alloc_size ? sa->map_size / g_page_size : limit / g_page_size;
    for (size_t p = (begin + g_page_size - 1) / g_page_size; p < pages; p++)
        sa->page_inited[p / 64] |= 1ULL << (p % 64);
    return VK_SUCCESS;
}

static BufferInfo **buffer_entry(DeviceState *ds, VkBuffer buf) {
    BufferInfo **link = &ds->buffers[((uintptr_t)buf >> 4) % BUFFER_BUCKETS];
    while (*link && (*link)->buffer != buf) link = &(*link)->next;
    return link;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_CreateBuffer(
    VkDevice dev, const VkBufferCreateInfo *ci, const VkAllocationCallbacks *alloc, VkBuffer *buf)
{
    DeviceState *ds = find_dev(dev);
    if (!ds) return VK_ERROR_INITIALIZATION_FAILED;
    if (!ds->dma_ready) return ds->CreateBuffer(dev, ci, alloc, buf);
    BufferInfo *entry = malloc(sizeof(*entry));
    if (!entry) return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkResult r = ds->CreateBuffer(dev, ci, alloc, buf);
    if (r != VK_SUCCESS) {
        free(entry);
        return r;
    }
    entry->usage = ci->usage;
#ifdef VK_KHR_maintenance5
    for (const VkBaseInStructure *s = ci->pNext; s; s = s->pNext)
        if (s->sType == VK_STRUCTURE_TYPE_BUFFER_USAGE_FLAGS_2_CREATE_INFO_KHR)
            entry->usage = ((const VkBufferUsageFlags2CreateInfoKHR *)s)->usage;
#endif
    entry->buffer = *buf;
    pthread_mutex_lock(&ds->lock);
    BufferInfo **link = buffer_entry(ds, *buf);
    entry->next = *link;
    *link = entry;
    pthread_mutex_unlock(&ds->lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL wrap_DestroyBuffer(
    VkDevice dev, VkBuffer buf, const VkAllocationCallbacks *alloc)
{
    DeviceState *ds = find_dev(dev);
    if (!ds) return;
    pthread_mutex_lock(&ds->lock);
    BufferInfo **link = buffer_entry(ds, buf);
    BufferInfo *entry = *link;
    if (entry) *link = entry->next;
    pthread_mutex_unlock(&ds->lock);
    free(entry);
    ds->DestroyBuffer(dev, buf, alloc);
}

/* Treat unknown bindings, including images, as writable. Keep the flag sticky
 * because destroying a buffer does not discard writes to its backing memory. */
static void track_binding(DeviceState *ds, VkDeviceMemory mem, VkBuffer buf) {
    if (!ds->dma_ready || ds->assume_ro_upload) return;
    uint64_t writes = VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_STORAGE_TEXEL_BUFFER_BIT |
                      VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT |
                      VK_BUFFER_USAGE_TRANSFORM_FEEDBACK_BUFFER_BIT_EXT |
                      VK_BUFFER_USAGE_TRANSFORM_FEEDBACK_COUNTER_BUFFER_BIT_EXT |
                      VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_STORAGE_BIT_KHR |
                      VK_BUFFER_USAGE_VIDEO_DECODE_DST_BIT_KHR | VK_BUFFER_USAGE_VIDEO_ENCODE_DST_BIT_KHR;
    if (!ds->assume_ro_storage) writes |= VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
    pthread_mutex_lock(&ds->submit_lock);
    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = find_shadow_locked(ds, mem);
    BufferInfo *entry = buf ? *buffer_entry(ds, buf) : NULL;
    if (sa && !sa->needs_readback && (!entry || (entry->usage & writes)))
        sa->needs_readback = sa->needs_init = true;
    pthread_mutex_unlock(&ds->lock);
    pthread_mutex_unlock(&ds->submit_lock);
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_BindBufferMemory(
    VkDevice dev, VkBuffer buf, VkDeviceMemory mem, VkDeviceSize off)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->BindBufferMemory) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r = ds->BindBufferMemory(dev, buf, mem, off);
    if (r == VK_SUCCESS) track_binding(ds, mem, buf);
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_BindBufferMemory2(
    VkDevice dev, uint32_t count, const VkBindBufferMemoryInfo *infos)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->BindBufferMemory2) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r = ds->BindBufferMemory2(dev, count, infos);
    if (r == VK_SUCCESS)
        for (uint32_t i = 0; i < count; i++) track_binding(ds, infos[i].memory, infos[i].buffer);
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_BindImageMemory(
    VkDevice dev, VkImage image, VkDeviceMemory mem, VkDeviceSize off)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->BindImageMemory) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r = ds->BindImageMemory(dev, image, mem, off);
    if (r == VK_SUCCESS) track_binding(ds, mem, VK_NULL_HANDLE);
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_BindImageMemory2(
    VkDevice dev, uint32_t count, const VkBindImageMemoryInfo *infos)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->BindImageMemory2) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r = ds->BindImageMemory2(dev, count, infos);
    if (r == VK_SUCCESS)
        for (uint32_t i = 0; i < count; i++) track_binding(ds, infos[i].memory, VK_NULL_HANDLE);
    return r;
}

/* A successful wait can cover an older submit or only one of several queues.
 * Refresh the CPU view at each wait but keep it pending until all possible
 * producers are covered. An unknown signal chain is retired by queue idle. */
typedef struct {
    VkQueue queue;
    const VkFence *fences;
    uint32_t fence_count;
    const VkSemaphoreWaitInfo *semaphores;
    bool device_idle;
} Completion;

static bool covers_queue(const Completion *done, QueueState *q) {
    if (done->device_idle || done->queue == q->queue) return true;
    for (uint32_t i = 0; i < done->fence_count; i++)
        if (q->fence && done->fences[i] == q->fence) return true;
    const VkSemaphoreWaitInfo *wi = done->semaphores;
    if (wi && (!(wi->flags & VK_SEMAPHORE_WAIT_ANY_BIT) || wi->semaphoreCount == 1))
        for (uint32_t i = 0; i < wi->semaphoreCount; i++)
            if (q->semaphore && wi->pSemaphores[i] == q->semaphore && wi->pValues[i] >= q->value)
                return true;
    return false;
}

/* Caller holds submit_lock. A mapping or invalidation retires no queues. */
static bool queues_pending(DeviceState *ds) {
    for (size_t i = 0; i < ds->queue_count; i++)
        if (ds->known_queues[i].pending) return true;
    return false;
}

static VkResult sync_pending(DeviceState *ds, VkResult wait_result, Completion done) {
    if (wait_result != VK_SUCCESS || !ds->dma_ready) return wait_result;
    pthread_mutex_lock(&ds->submit_lock);
    for (size_t i = 0; i < ds->queue_count; i++) {
        QueueState *q = &ds->known_queues[i];
        if (q->pending && covers_queue(&done, q)) q->pending = false;
    }
    bool pending = queues_pending(ds);
    pthread_mutex_lock(&ds->lock);
    for (int i = 0; i < ds->shadow_count; i++) {
        ShadowAlloc *sa = &ds->shadows[i];
        if (!sa->in_use || !sa->gpu_pending || !sa->is_mapped) continue;
        pthread_mutex_unlock(&ds->lock);
        wait_result = readback(ds, sa, 0, sa->alloc_size);
        pthread_mutex_lock(&ds->lock);
        if (wait_result != VK_SUCCESS) break;
        sa->gpu_pending = pending;
    }
    pthread_mutex_unlock(&ds->lock);
    pthread_mutex_unlock(&ds->submit_lock);
    return wait_result;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_GetFenceStatus(VkDevice dev, VkFence fence) {
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->GetFenceStatus) return VK_ERROR_INITIALIZATION_FAILED;
    return sync_pending(ds, ds->GetFenceStatus(dev, fence),
                        (Completion){ .fences = &fence, .fence_count = 1 });
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_GetSemaphoreCounterValue(
    VkDevice dev, VkSemaphore sem, uint64_t *value)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->GetSemaphoreCounterValue) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r = ds->GetSemaphoreCounterValue(dev, sem, value);
    VkSemaphoreWaitInfo observed = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, .semaphoreCount = 1,
        .pSemaphores = &sem, .pValues = value,
    };
    /* Refresh even for older or untracked signals, but only retire queues
     * whose last tracked signal is covered by the observed counter. */
    return sync_pending(ds, r, (Completion){ .semaphores = &observed });
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_WaitForFences(
    VkDevice dev, uint32_t count, const VkFence *fences, VkBool32 all, uint64_t timeout)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->WaitForFences) return VK_ERROR_INITIALIZATION_FAILED;
    return sync_pending(ds, ds->WaitForFences(dev, count, fences, all, timeout),
                        (Completion){ .fences = fences, .fence_count = all || count == 1 ? count : 0 });
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_WaitSemaphores(
    VkDevice dev, const VkSemaphoreWaitInfo *info, uint64_t timeout)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->WaitSemaphores) return VK_ERROR_INITIALIZATION_FAILED;
    return sync_pending(ds, ds->WaitSemaphores(dev, info, timeout),
                        (Completion){ .semaphores = info });
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_QueueWaitIdle(VkQueue queue) {
    DeviceState *ds = find_dev_by_queue(queue);
    if (!ds || !ds->QueueWaitIdle) return VK_ERROR_INITIALIZATION_FAILED;
    return sync_pending(ds, ds->QueueWaitIdle(queue), (Completion){ .queue = queue });
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_DeviceWaitIdle(VkDevice dev) {
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->DeviceWaitIdle) return VK_ERROR_INITIALIZATION_FAILED;
    return sync_pending(ds, ds->DeviceWaitIdle(dev), (Completion){ .device_idle = true });
}

static VkResult map_shadow(DeviceState *ds, const VkMemoryMapInfo *info, void **data, bool map2) {
    pthread_mutex_lock(&ds->submit_lock);
    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = find_shadow_locked(ds, info->memory);
    pthread_mutex_unlock(&ds->lock);
    if (!sa) {
        pthread_mutex_unlock(&ds->submit_lock);
        if (map2) return ds->MapMemory2(ds->device, info, data);
        return ds->MapMemory(ds->device, info->memory, info->offset, info->size, info->flags, data);
    }
    VkResult r = VK_SUCCESS;
#ifdef VK_EXT_map_memory_placed
    if (info->flags & VK_MEMORY_MAP_PLACED_BIT_EXT) r = VK_ERROR_MEMORY_MAP_FAILED;
    for (const VkBaseInStructure *s = info->pNext; s; s = s->pNext)
        if (s->sType == VK_STRUCTURE_TYPE_MEMORY_MAP_PLACED_INFO_EXT)
            r = VK_ERROR_MEMORY_MAP_FAILED;
#endif
    if (r == VK_SUCCESS && sa->gpu_pending) {
        r = readback(ds, sa, 0, sa->alloc_size);
        if (r == VK_SUCCESS) sa->gpu_pending = queues_pending(ds);
    }
    if (r == VK_SUCCESS) {
        sa->is_mapped = true;
        *data = sa->host_ptr + info->offset;
    }
    pthread_mutex_unlock(&ds->submit_lock);
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_MapMemory(
    VkDevice dev, VkDeviceMemory mem, VkDeviceSize offset,
    VkDeviceSize size, VkMemoryMapFlags flags, void **ppData)
{
    DeviceState *ds = find_dev(dev);
    if (!ds) return VK_ERROR_INITIALIZATION_FAILED;
    VkMemoryMapInfo info = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_MAP_INFO_KHR,
        .memory = mem, .offset = offset, .size = size, .flags = flags,
    };
    return map_shadow(ds, &info, ppData, false);
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_MapMemory2(
    VkDevice dev, const VkMemoryMapInfo *info, void **ppData)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->MapMemory2) return VK_ERROR_INITIALIZATION_FAILED;
    return map_shadow(ds, info, ppData, true);
}

static bool unmap_shadow(DeviceState *ds, VkDeviceMemory mem) {
    pthread_mutex_lock(&ds->submit_lock);
    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = find_shadow_locked(ds, mem);
    if (sa) {
        sa->is_mapped = false;
        sa->needs_final_scan = true;
    }
    pthread_mutex_unlock(&ds->lock);
    pthread_mutex_unlock(&ds->submit_lock);
    return sa != NULL;
}

static VKAPI_ATTR void VKAPI_CALL wrap_UnmapMemory(VkDevice dev, VkDeviceMemory mem) {
    DeviceState *ds = find_dev(dev);
    if (ds && !unmap_shadow(ds, mem)) ds->UnmapMemory(dev, mem);
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_UnmapMemory2(VkDevice dev, const VkMemoryUnmapInfo *info) {
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->UnmapMemory2) return VK_ERROR_INITIALIZATION_FAILED;
    if (unmap_shadow(ds, info->memory)) return VK_SUCCESS;
    return ds->UnmapMemory2(dev, info);
}

static VkResult mapped_ranges(DeviceState *ds, uint32_t count,
                              const VkMappedMemoryRange *ranges, bool invalidate) {
    if (!ds) return VK_ERROR_INITIALIZATION_FAILED;
    VkMappedMemoryRange stack[64];
    VkMappedMemoryRange *pass = count <= 64 ? stack : calloc(count, sizeof(*pass));
    if (!pass) return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkResult r = VK_SUCCESS;
    uint32_t n = 0;
    pthread_mutex_lock(&ds->submit_lock);
    for (uint32_t i = 0; i < count; i++) {
        pthread_mutex_lock(&ds->lock);
        ShadowAlloc *sa = find_shadow_locked(ds, ranges[i].memory);
        pthread_mutex_unlock(&ds->lock);
        if (!sa) {
            pass[n++] = ranges[i];
        } else if (invalidate) {
            size_t off = ranges[i].offset;
            size_t len = ranges[i].size;
            if (off >= sa->alloc_size) { r = VK_ERROR_MEMORY_MAP_FAILED; break; }
            if (len == VK_WHOLE_SIZE || len > sa->alloc_size - off) len = sa->alloc_size - off;
            r = readback(ds, sa, off, len);
            if (r != VK_SUCCESS) break;
            if (sa->gpu_pending && !off && len == sa->alloc_size)
                sa->gpu_pending = queues_pending(ds);
        }
    }
    pthread_mutex_unlock(&ds->submit_lock);
    if (r == VK_SUCCESS && n)
        r = invalidate ? ds->InvalidateMappedMemoryRanges(ds->device, n, pass)
                       : ds->FlushMappedMemoryRanges(ds->device, n, pass);
    if (pass != stack) free(pass);
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_FlushMappedMemoryRanges(
    VkDevice dev, uint32_t count, const VkMappedMemoryRange *ranges)
{
    return mapped_ranges(find_dev(dev), count, ranges, false);
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_InvalidateMappedMemoryRanges(
    VkDevice dev, uint32_t count, const VkMappedMemoryRange *ranges)
{
    return mapped_ranges(find_dev(dev), count, ranges, true);
}

static void finish_submit(DeviceState *ds, VkResult r, uint64_t start, VkQueue queue,
                          VkFence fence, VkSemaphore signal, uint64_t value) {
    if (r == VK_SUCCESS) {
        bool writable = false;
        pthread_mutex_lock(&ds->lock);
        for (int i = 0; i < ds->shadow_count; i++) {
            ShadowAlloc *sa = &ds->shadows[i];
            if (sa->in_use && sa->needs_readback) sa->gpu_pending = writable = true;
        }
        pthread_mutex_unlock(&ds->lock);
        if (writable) {
            for (size_t i = 0; i < ds->queue_count; i++) {
                QueueState *q = &ds->known_queues[i];
                if (q->queue != queue) continue;
                q->pending = true;
                q->fence = fence;
                q->semaphore = signal;
                q->value = value;
                break;
            }
        }
        if (g_stats) {
            uint64_t now = now_ns();
            ds->st_submits++;
            ds->st_app_submit_ns += now - start;
            maybe_print_stats_locked(ds, now);
        }
    }
    pthread_mutex_unlock(&ds->submit_lock);
}

typedef struct {
    VkTimelineSemaphoreSubmitInfo timeline;
    VkSemaphore *sems;
    VkPipelineStageFlags *stages;
    uint64_t *values;
} LegacyWait;

static VkResult legacy_submit(DeviceState *ds, VkQueue queue, uint32_t count,
                              const VkSubmitInfo *input, VkFence fence, uint64_t value) {
    if (!value) return ds->QueueSubmit(queue, count, input, fence);
    /* A buried timeline or a parallel extension array cannot be amended
     * without rewriting the caller's extension chain. Drain before all batches. */
    for (uint32_t i = 0; i < count; i++) {
        for (const VkBaseInStructure *s = input[i].pNext; s; s = s->pNext) {
            if ((s->sType == VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO && s != input[i].pNext) ||
                s->sType == VK_STRUCTURE_TYPE_DEVICE_GROUP_SUBMIT_INFO ||
                s->sType == VK_STRUCTURE_TYPE_D3D12_FENCE_SUBMIT_INFO_KHR) {
                VkResult r = wait_dma_tl(ds, value, false, true);
                return r == VK_SUCCESS ? ds->QueueSubmit(queue, count, input, fence) : r;
            }
        }
    }
    VkSubmitInfo *subs = calloc(count, sizeof(*subs));
    LegacyWait *extra = calloc(count, sizeof(*extra));
    VkResult r = VK_ERROR_OUT_OF_HOST_MEMORY;
    if (!subs || !extra) goto out;
    for (uint32_t i = 0; i < count; i++) {
        VkSubmitInfo *sub = &subs[i];
        *sub = input[i];
        if (!sub->commandBufferCount) continue;
        LegacyWait *w = &extra[i];
        size_t n = sub->waitSemaphoreCount;
        if (n == UINT32_MAX) goto out;
        w->sems = calloc(n + 1, sizeof(*w->sems));
        w->stages = calloc(n + 1, sizeof(*w->stages));
        w->values = calloc(n + 1, sizeof(*w->values));
        if (!w->sems || !w->stages || !w->values) goto out;
        w->timeline.sType = VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO;
        w->timeline.pNext = sub->pNext;
        const VkBaseInStructure *head = sub->pNext;
        if (head && head->sType == w->timeline.sType) {
            w->timeline = *(const VkTimelineSemaphoreSubmitInfo *)head;
            if (n && w->timeline.waitSemaphoreValueCount == n)
                memcpy(w->values, w->timeline.pWaitSemaphoreValues, n * sizeof(*w->values));
        }
        if (n) {
            memcpy(w->sems, sub->pWaitSemaphores, n * sizeof(*w->sems));
            memcpy(w->stages, sub->pWaitDstStageMask, n * sizeof(*w->stages));
        }
        w->sems[n] = ds->dma_tl_sem;
        w->values[n] = value;
        w->stages[n] = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
        w->timeline.waitSemaphoreValueCount = n + 1;
        w->timeline.pWaitSemaphoreValues = w->values;
        sub->pNext = &w->timeline;
        sub->waitSemaphoreCount = n + 1;
        sub->pWaitSemaphores = w->sems;
        sub->pWaitDstStageMask = w->stages;
    }
    r = ds->QueueSubmit(queue, count, subs, fence);
out:
    if (extra) {
        for (uint32_t i = 0; i < count; i++) {
            free(extra[i].sems);
            free(extra[i].stages);
            free(extra[i].values);
        }
    }
    free(extra);
    free(subs);
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_QueueSubmit(
    VkQueue queue, uint32_t count, const VkSubmitInfo *input, VkFence fence)
{
    DeviceState *ds = find_dev_by_queue(queue);
    if (!ds || !ds->QueueSubmit) return VK_ERROR_INITIALIZATION_FAILED;
    bool commands = false;
    for (uint32_t i = 0; i < count; i++) commands |= input[i].commandBufferCount != 0;
    if (!ds->dma_ready || !commands) return ds->QueueSubmit(queue, count, input, fence);

    pthread_mutex_lock(&ds->submit_lock);
    uint64_t value;
    VkResult r = flush_dirty_on_dma_queue_locked(ds, &value);
    uint64_t start = g_stats ? now_ns() : 0;
    if (r == VK_SUCCESS) r = legacy_submit(ds, queue, count, input, fence, value);
    finish_submit(ds, r, start, queue, fence, VK_NULL_HANDLE, 0);
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_QueueSubmit2(
    VkQueue queue, uint32_t count, const VkSubmitInfo2 *input, VkFence fence)
{
    DeviceState *ds = find_dev_by_queue(queue);
    if (!ds || !ds->QueueSubmit2) return VK_ERROR_INITIALIZATION_FAILED;
    size_t total = 0;
    for (uint32_t i = 0; i < count; i++) {
        if (!input[i].commandBufferInfoCount) continue;
        if (input[i].waitSemaphoreInfoCount == UINT32_MAX) return VK_ERROR_OUT_OF_HOST_MEMORY;
        total += (size_t)input[i].waitSemaphoreInfoCount + 1;
    }
    if (!ds->dma_ready || !total) return ds->QueueSubmit2(queue, count, input, fence);

    pthread_mutex_lock(&ds->submit_lock);
    uint64_t value;
    VkResult r = flush_dirty_on_dma_queue_locked(ds, &value);
    uint64_t start = g_stats ? now_ns() : 0;
    if (r == VK_SUCCESS && value) {
        VkSubmitInfo2 local_subs[8];
        VkSemaphoreSubmitInfo local_waits[16];
        VkSubmitInfo2 *subs = count <= 8 ? local_subs : calloc(count, sizeof(*subs));
        VkSemaphoreSubmitInfo *waits = total <= 16 ? local_waits : calloc(total, sizeof(*waits));
        if (!subs || !waits) {
            r = VK_ERROR_OUT_OF_HOST_MEMORY;
        } else {
            size_t at = 0;
            for (uint32_t i = 0; i < count; i++) {
                subs[i] = input[i];
                if (!subs[i].commandBufferInfoCount) continue;
                size_t n = subs[i].waitSemaphoreInfoCount;
                if (n) memcpy(waits + at, subs[i].pWaitSemaphoreInfos, n * sizeof(*waits));
                subs[i].pWaitSemaphoreInfos = waits + at;
                subs[i].waitSemaphoreInfoCount++;
                at += n;
                waits[at++] = (VkSemaphoreSubmitInfo){
                    .sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO,
                    .semaphore = ds->dma_tl_sem, .value = value,
                    .stageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
                };
            }
            r = ds->QueueSubmit2(queue, count, subs, fence);
        }
        if (waits != local_waits) free(waits);
        if (subs != local_subs) free(subs);
    } else if (r == VK_SUCCESS) {
        r = ds->QueueSubmit2(queue, count, input, fence);
    }
    const VkSubmitInfo2 *last = &input[count - 1];
    const VkSemaphoreSubmitInfo *sig = last->signalSemaphoreInfoCount ? last->pSignalSemaphoreInfos : NULL;
    if (sig && !(sig->stageMask & VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT)) sig = NULL;
    finish_submit(ds, r, start, queue, fence, sig ? sig->semaphore : VK_NULL_HANDLE,
                  sig ? sig->value : 0);
    return r;
}

static VKAPI_ATTR void VKAPI_CALL wrap_DestroyDevice(VkDevice dev, const VkAllocationCallbacks *alloc) {
    pthread_mutex_lock(&g_dev_lock);
    DeviceState **pp = &g_devs, *ds = NULL;
    while (*pp) {
        if ((*pp)->device == dev) {
            ds = *pp;
            *pp = ds->next;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_dev_lock);

    if (ds) {
        if (ds->DeviceWaitIdle) ds->DeviceWaitIdle(dev);
        for (int i = 0; i < ds->shadow_count; i++) {
            if (atomic_load_explicit(&ds->shadows[i].in_use, memory_order_relaxed)) {
                free(ds->shadows[i].page_inited);
                munmap(ds->shadows[i].shadow_ptr, ds->shadows[i].map_size);
                if (!ds->shadows[i].in_arena)
                    munmap(ds->shadows[i].host_ptr, ds->shadows[i].map_size);
                ds->DestroyBuffer(dev, ds->shadows[i].real_buf, NULL);
            }
        }
        if (ds->dma_tl_sem) ds->DestroySemaphore(dev, ds->dma_tl_sem, NULL);
        if (ds->dma_pool) ds->DestroyCommandPool(dev, ds->dma_pool, NULL);
        if (ds->uffd >= 0) close(ds->uffd);
        if (ds->pagemap_fd >= 0) close(ds->pagemap_fd);
        destroy_arena(ds);
        if (ds->staging_ring_mem) {
            ds->UnmapMemory(dev, ds->staging_ring_mem);
            ds->DestroyBuffer(dev, ds->staging_ring_buf, NULL);
            ds->FreeMemory(dev, ds->staging_ring_mem, NULL);
        }
        for (size_t i = 0; i < BUFFER_BUCKETS; i++) {
            while (ds->buffers[i]) {
                BufferInfo *entry = ds->buffers[i];
                ds->buffers[i] = entry->next;
                free(entry);
            }
        }
        free(ds->known_queues);
        pthread_mutex_destroy(&ds->submit_lock);
        pthread_mutex_destroy(&ds->lock);
        PFN_vkDestroyDevice real_destroy = ds->DestroyDevice;
        free(ds);
        real_destroy(dev, alloc);
    }
}

static PFN_vkVoidFunction device_wrapper(const char *name) {
#define WRAP(fn) if (!strcmp(name, "vk" #fn)) return (PFN_vkVoidFunction)wrap_##fn
#define WRAP_KHR(fn) WRAP(fn); if (!strcmp(name, "vk" #fn "KHR")) return (PFN_vkVoidFunction)wrap_##fn
    WRAP(DestroyDevice);
    WRAP(GetDeviceQueue);
    WRAP(GetDeviceQueue2);
    WRAP(AllocateMemory);
    WRAP(FreeMemory);
    WRAP(MapMemory);
    WRAP_KHR(MapMemory2);
    WRAP(UnmapMemory);
    WRAP_KHR(UnmapMemory2);
    WRAP(FlushMappedMemoryRanges);
    WRAP(InvalidateMappedMemoryRanges);
    WRAP(QueueSubmit);
    WRAP_KHR(QueueSubmit2);
    WRAP(CreateBuffer);
    WRAP(DestroyBuffer);
    WRAP(BindBufferMemory);
    WRAP_KHR(BindBufferMemory2);
    WRAP(BindImageMemory);
    WRAP_KHR(BindImageMemory2);
    WRAP(GetFenceStatus);
    WRAP_KHR(GetSemaphoreCounterValue);
    WRAP(WaitForFences);
    WRAP_KHR(WaitSemaphores);
    WRAP(QueueWaitIdle);
    WRAP(DeviceWaitIdle);
#undef WRAP_KHR
#undef WRAP
    return NULL;
}

static VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL wrap_GetDeviceProcAddr(VkDevice dev, const char *name) {
    DeviceState *ds = find_dev(dev);
    if (!ds || !name) return NULL;
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (PFN_vkVoidFunction)wrap_GetDeviceProcAddr;
    PFN_vkVoidFunction real = ds->gdpa(dev, name);
    PFN_vkVoidFunction wrapper = device_wrapper(name);
    return real && wrapper ? wrapper : real;
}

typedef struct PhysicalDeviceEntry {
    VkPhysicalDevice phys;
    VkInstance inst;
    unsigned users;
    struct PhysicalDeviceEntry *next;
} PhysicalDeviceEntry;

static pthread_mutex_t instance_lock = PTHREAD_MUTEX_INITIALIZER;
static PhysicalDeviceEntry *physical_devices;
static pthread_cond_t instance_idle = PTHREAD_COND_INITIALIZER;

static VkResult remember_physical(VkInstance inst, VkPhysicalDevice phys) {
    pthread_mutex_lock(&instance_lock);
    PhysicalDeviceEntry *entry = physical_devices;
    while (entry && (entry->phys != phys || entry->inst != inst)) entry = entry->next;
    if (!entry) {
        entry = malloc(sizeof(*entry));
        if (entry) {
            *entry = (PhysicalDeviceEntry){ .phys = phys, .inst = inst, .next = physical_devices };
            physical_devices = entry;
        }
    }
    pthread_mutex_unlock(&instance_lock);
    return entry ? VK_SUCCESS : VK_ERROR_OUT_OF_HOST_MEMORY;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_EnumeratePhysicalDevices(
    VkInstance inst, uint32_t *count, VkPhysicalDevice *devices)
{
    PFN_vkEnumeratePhysicalDevices fn =
        (PFN_vkEnumeratePhysicalDevices)real_gipa(inst, "vkEnumeratePhysicalDevices");
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r = fn(inst, count, devices);
    if (devices && (r == VK_SUCCESS || r == VK_INCOMPLETE)) {
        for (uint32_t i = 0; i < *count; i++)
            if (remember_physical(inst, devices[i]) != VK_SUCCESS) return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_EnumeratePhysicalDeviceGroups(
    VkInstance inst, uint32_t *count, VkPhysicalDeviceGroupProperties *groups)
{
    PFN_vkEnumeratePhysicalDeviceGroups fn =
        (PFN_vkEnumeratePhysicalDeviceGroups)real_gipa(inst, "vkEnumeratePhysicalDeviceGroups");
    if (!fn) fn = (PFN_vkEnumeratePhysicalDeviceGroups)real_gipa(inst, "vkEnumeratePhysicalDeviceGroupsKHR");
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r = fn(inst, count, groups);
    if (groups && (r == VK_SUCCESS || r == VK_INCOMPLETE)) {
        for (uint32_t i = 0; i < *count; i++)
            for (uint32_t j = 0; j < groups[i].physicalDeviceCount; j++)
                if (remember_physical(inst, groups[i].physicalDevices[j]) != VK_SUCCESS)
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    return r;
}

static VKAPI_ATTR void VKAPI_CALL wrap_DestroyInstance(VkInstance inst, const VkAllocationCallbacks *alloc) {
    if (!inst) return;
    pthread_mutex_lock(&instance_lock);
    PhysicalDeviceEntry *removed = NULL;
    PhysicalDeviceEntry **link = &physical_devices;
    while (*link) {
        PhysicalDeviceEntry *entry = *link;
        if (entry->inst == inst) {
            *link = entry->next;
            entry->next = removed;
            removed = entry;
        } else {
            link = &entry->next;
        }
    }
    while (removed) {
        PhysicalDeviceEntry *entry = removed;
        removed = entry->next;
        while (entry->users) pthread_cond_wait(&instance_idle, &instance_lock);
        free(entry);
    }
    pthread_mutex_unlock(&instance_lock);
    PFN_vkDestroyInstance fn = (PFN_vkDestroyInstance)real_gipa(inst, "vkDestroyInstance");
    if (fn) fn(inst, alloc);
}

static bool has_extension(const VkDeviceCreateInfo *ci, const char *name) {
    for (uint32_t i = 0; i < ci->enabledExtensionCount; i++)
        if (!strcmp(ci->ppEnabledExtensionNames[i], name)) return true;
    return false;
}

static bool enable_dma_features(VkInstance inst, VkPhysicalDevice phys, VkDeviceCreateInfo *ci,
                                VkPhysicalDeviceTimelineSemaphoreFeatures *timeline,
                                VkPhysicalDeviceSynchronization2Features *sync) {
    PFN_vkGetPhysicalDeviceFeatures2 features =
        (PFN_vkGetPhysicalDeviceFeatures2)real_gipa(inst, "vkGetPhysicalDeviceFeatures2");
    if (!features) features = (PFN_vkGetPhysicalDeviceFeatures2)real_gipa(inst, "vkGetPhysicalDeviceFeatures2KHR");
    PFN_vkGetPhysicalDeviceProperties properties =
        (PFN_vkGetPhysicalDeviceProperties)real_gipa(inst, "vkGetPhysicalDeviceProperties");
    if (!features || !properties) return false;
    VkPhysicalDeviceProperties props;
    properties(phys, &props);
    if ((props.apiVersion < VK_API_VERSION_1_2 && !has_extension(ci, VK_KHR_TIMELINE_SEMAPHORE_EXTENSION_NAME)) ||
        (props.apiVersion < VK_API_VERSION_1_3 && !has_extension(ci, VK_KHR_SYNCHRONIZATION_2_EXTENSION_NAME)))
        return false;
    *sync = (VkPhysicalDeviceSynchronization2Features){
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES,
    };
    *timeline = (VkPhysicalDeviceTimelineSemaphoreFeatures){
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES, .pNext = sync,
    };
    VkPhysicalDeviceFeatures2 query = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, .pNext = timeline,
    };
    features(phys, &query);
    if (!timeline->timelineSemaphore || !sync->synchronization2) return false;

    bool have_timeline = false, have_sync = false;
    for (const VkBaseInStructure *s = ci->pNext; s; s = s->pNext) {
        switch (s->sType) {
        case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES:
            if (!((const VkPhysicalDeviceTimelineSemaphoreFeatures *)s)->timelineSemaphore) return false;
            have_timeline = true;
            break;
        case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES:
            if (!((const VkPhysicalDeviceVulkan12Features *)s)->timelineSemaphore) return false;
            have_timeline = true;
            break;
        case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES:
            if (!((const VkPhysicalDeviceSynchronization2Features *)s)->synchronization2) return false;
            have_sync = true;
            break;
        case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES:
            if (!((const VkPhysicalDeviceVulkan13Features *)s)->synchronization2) return false;
            have_sync = true;
            break;
        default: break;
        }
    }
    if (!have_timeline) {
        timeline->pNext = (void *)ci->pNext;
        ci->pNext = timeline;
    }
    if (!have_sync) {
        sync->pNext = (void *)ci->pNext;
        ci->pNext = sync;
    }
    return true;
}

static VkResult create_device(VkInstance inst, VkPhysicalDevice phys,
                              const VkDeviceCreateInfo *ci, const VkAllocationCallbacks *alloc,
                              VkDevice *pDev) {
    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)real_gipa(inst, "vkGetDeviceProcAddr");
    PFN_vkGetPhysicalDeviceMemoryProperties get_mp =
        (PFN_vkGetPhysicalDeviceMemoryProperties)real_gipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    PFN_vkCreateDevice real_cd = (PFN_vkCreateDevice)real_gipa(inst, "vkCreateDevice");
    PFN_vkGetPhysicalDeviceQueueFamilyProperties get_qfp =
        (PFN_vkGetPhysicalDeviceQueueFamilyProperties)real_gipa(inst, "vkGetPhysicalDeviceQueueFamilyProperties");

    if (!real_cd || !get_qfp || !get_mp || !gdpa) return VK_ERROR_INITIALIZATION_FAILED;
    VkDeviceCreateInfo mod_ci = *ci;
    VkPhysicalDeviceTimelineSemaphoreFeatures timeline;
    VkPhysicalDeviceSynchronization2Features sync;
    bool features_ok = enable_dma_features(inst, phys, &mod_ci, &timeline, &sync);
    uint32_t qfc = 16;
    VkQueueFamilyProperties qfp[16];
    get_qfp(phys, &qfc, qfp);

    int dma_qf = -1;
    uint32_t dma_qidx = 0;
    int existing_idx = -1;

    for (int pass = 0; features_ok && pass < 2 && dma_qf < 0; pass++) {
        for (uint32_t f = 0; f < qfc; f++) {
            bool is_xfer_only = (qfp[f].queueFlags & VK_QUEUE_TRANSFER_BIT) &&
                                !(qfp[f].queueFlags & (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT));
            bool is_gfx = (qfp[f].queueFlags & VK_QUEUE_GRAPHICS_BIT) != 0;
            if ((pass == 0 && !is_xfer_only) || (pass == 1 && !is_gfx)) continue;

            uint32_t req = 0;
            int found_i = -1;
            for (uint32_t i = 0; i < ci->queueCreateInfoCount; i++) {
                if (ci->pQueueCreateInfos[i].queueFamilyIndex == f) {
                    if (ci->pQueueCreateInfos[i].flags & VK_DEVICE_QUEUE_CREATE_PROTECTED_BIT) {
                        req = qfp[f].queueCount;
                        break;
                    }
                    req = ci->pQueueCreateInfos[i].queueCount;
                    found_i = (int)i;
                }
            }
            if (req < qfp[f].queueCount) {
                dma_qf = (int)f;
                dma_qidx = req;
                existing_idx = found_i;
                break;
            }
        }
    }

    if (dma_qf < 0) mod_ci = *ci;
    VkDeviceQueueCreateInfo *mod_qci = NULL;
    float *mod_prios = NULL;
    float one_prio = 1.0f;

    if (dma_qf >= 0) {
        if (existing_idx >= 0) {
            mod_qci = malloc(ci->queueCreateInfoCount * sizeof(VkDeviceQueueCreateInfo));
            if (!mod_qci) return VK_ERROR_OUT_OF_HOST_MEMORY;
            memcpy(mod_qci, ci->pQueueCreateInfos, ci->queueCreateInfoCount * sizeof(VkDeviceQueueCreateInfo));
            uint32_t old_cnt = mod_qci[existing_idx].queueCount;
            mod_prios = malloc((old_cnt + 1) * sizeof(float));
            if (!mod_prios) { free(mod_qci); return VK_ERROR_OUT_OF_HOST_MEMORY; }
            memcpy(mod_prios, mod_qci[existing_idx].pQueuePriorities, old_cnt * sizeof(float));
            mod_prios[old_cnt] = 1.0f;
            mod_qci[existing_idx].queueCount = old_cnt + 1;
            mod_qci[existing_idx].pQueuePriorities = mod_prios;
            mod_ci.pQueueCreateInfos = mod_qci;
        } else {
            mod_qci = malloc((ci->queueCreateInfoCount + 1) * sizeof(VkDeviceQueueCreateInfo));
            if (!mod_qci) return VK_ERROR_OUT_OF_HOST_MEMORY;
            memcpy(mod_qci, ci->pQueueCreateInfos, ci->queueCreateInfoCount * sizeof(VkDeviceQueueCreateInfo));
            mod_qci[ci->queueCreateInfoCount] = (VkDeviceQueueCreateInfo){
                .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                .queueFamilyIndex = (uint32_t)dma_qf,
                .queueCount = 1,
                .pQueuePriorities = &one_prio,
            };
            mod_ci.queueCreateInfoCount = ci->queueCreateInfoCount + 1;
            mod_ci.pQueueCreateInfos = mod_qci;
        }
    }

    size_t queue_cap = 0;
    for (uint32_t i = 0; i < ci->queueCreateInfoCount; i++)
        queue_cap += ci->pQueueCreateInfos[i].queueCount;
    DeviceState *ds = calloc(1, sizeof(*ds));
    if (ds) ds->known_queues = calloc(queue_cap ? queue_cap : 1, sizeof(*ds->known_queues));
    if (!ds || !ds->known_queues) {
        free(ds);
        free(mod_prios);
        free(mod_qci);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    ds->queue_cap = queue_cap;
    VkResult r = real_cd(phys, &mod_ci, alloc, pDev);
    free(mod_prios);
    free(mod_qci);
    if (r != VK_SUCCESS && dma_qf >= 0) {
        dma_qf = -1;
        r = real_cd(phys, ci, alloc, pDev);
    }
    if (r != VK_SUCCESS) {
        free(ds->known_queues);
        free(ds);
        return r;
    }
    const char *ro = getenv("EGPU_SHADOW_ASSUME_RO_STORAGE");
    ds->assume_ro_storage = ro && !strcmp(ro, "1");
    const char *rou = getenv("EGPU_SHADOW_ASSUME_RO_UPLOAD");
    ds->assume_ro_upload = rou && !strcmp(rou, "1");
    ds->uffd = ds->pagemap_fd = -1;
    ds->device = *pDev;
    ds->phys_dev = phys;
    atomic_init(&ds->dma_completed_tl, 0);
    pthread_mutex_init(&ds->lock, NULL);
    pthread_mutex_init(&ds->submit_lock, NULL);
    ds->gdpa = gdpa;

#define LOAD(fn) ds->fn = (PFN_vk##fn)ds->gdpa(*pDev, "vk" #fn)
    LOAD(DestroyDevice); LOAD(GetDeviceQueue); LOAD(GetDeviceQueue2);
    LOAD(AllocateMemory); LOAD(FreeMemory); LOAD(MapMemory); LOAD(UnmapMemory);
    LOAD(FlushMappedMemoryRanges); LOAD(InvalidateMappedMemoryRanges);
    LOAD(QueueSubmit);
    LOAD(CreateBuffer); LOAD(DestroyBuffer); LOAD(BindBufferMemory);
    LOAD(GetBufferMemoryRequirements); LOAD(BindImageMemory); LOAD(WaitForFences); LOAD(GetFenceStatus);
    LOAD(BindBufferMemory2); LOAD(BindImageMemory2);
    if (!ds->BindBufferMemory2)
        ds->BindBufferMemory2 = (PFN_vkBindBufferMemory2)gdpa(*pDev, "vkBindBufferMemory2KHR");
    if (!ds->BindImageMemory2)
        ds->BindImageMemory2 = (PFN_vkBindImageMemory2)gdpa(*pDev, "vkBindImageMemory2KHR");
    LOAD(CreateCommandPool); LOAD(DestroyCommandPool); LOAD(AllocateCommandBuffers);
    LOAD(BeginCommandBuffer); LOAD(EndCommandBuffer); LOAD(ResetCommandBuffer);
    LOAD(CmdCopyBuffer); LOAD(CmdFillBuffer); LOAD(CmdPipelineBarrier);
    LOAD(CreateSemaphore); LOAD(DestroySemaphore);
    LOAD(DeviceWaitIdle); LOAD(QueueWaitIdle);
#undef LOAD
    ds->WaitSemaphores = (PFN_vkWaitSemaphores)ds->gdpa(*pDev, "vkWaitSemaphores");
    if (!ds->WaitSemaphores) ds->WaitSemaphores = (PFN_vkWaitSemaphores)ds->gdpa(*pDev, "vkWaitSemaphoresKHR");
    ds->GetSemaphoreCounterValue = (PFN_vkGetSemaphoreCounterValue)ds->gdpa(*pDev, "vkGetSemaphoreCounterValue");
    if (!ds->GetSemaphoreCounterValue)
        ds->GetSemaphoreCounterValue = (PFN_vkGetSemaphoreCounterValue)ds->gdpa(*pDev, "vkGetSemaphoreCounterValueKHR");
    ds->MapMemory2 = (PFN_vkMapMemory2)ds->gdpa(*pDev, "vkMapMemory2");
    if (!ds->MapMemory2) ds->MapMemory2 = (PFN_vkMapMemory2)ds->gdpa(*pDev, "vkMapMemory2KHR");
    ds->UnmapMemory2 = (PFN_vkUnmapMemory2)ds->gdpa(*pDev, "vkUnmapMemory2");
    if (!ds->UnmapMemory2) ds->UnmapMemory2 = (PFN_vkUnmapMemory2)ds->gdpa(*pDev, "vkUnmapMemory2KHR");
    ds->QueueSubmit2 = (PFN_vkQueueSubmit2)ds->gdpa(*pDev, "vkQueueSubmit2");
    if (!ds->QueueSubmit2) ds->QueueSubmit2 = (PFN_vkQueueSubmit2)ds->gdpa(*pDev, "vkQueueSubmit2KHR");

    VkPhysicalDeviceMemoryProperties mp;
    get_mp(phys, &mp);

    ds->vram_mtype = -1;
    ds->upload_mtype = -1;
    ds->sys_cached_mtype = -1;
    for (uint32_t i = 0; i < mp.memoryTypeCount; i++) {
        VkMemoryPropertyFlags f = mp.memoryTypes[i].propertyFlags;
        if (ds->vram_mtype < 0 &&
            (f & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) &&
            !(f & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT))
            ds->vram_mtype = (int)i;
        if (ds->upload_mtype < 0 &&
            (f & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) &&
            (f & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) &&
            !(f & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) &&
            !(f & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT))
            ds->upload_mtype = (int)i;
        if (ds->sys_cached_mtype < 0 &&
            (f & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) &&
            (f & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) &&
            (f & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) &&
            !(f & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT))
            ds->sys_cached_mtype = (int)i;
    }

    if (dma_qf >= 0 && ds->upload_mtype >= 0 && ds->sys_cached_mtype >= 0 && ds->vram_mtype >= 0 &&
        ds->QueueSubmit2 && ds->WaitSemaphores && ds->GetDeviceQueue && ds->GetBufferMemoryRequirements &&
        ds->CreateBuffer && ds->DestroyBuffer && ds->BindBufferMemory && ds->AllocateMemory &&
        ds->FreeMemory && ds->MapMemory && ds->UnmapMemory && ds->CreateCommandPool &&
        ds->DestroyCommandPool && ds->AllocateCommandBuffers && ds->CreateSemaphore &&
        ds->DestroySemaphore && ds->BeginCommandBuffer && ds->EndCommandBuffer &&
        ds->ResetCommandBuffer && ds->CmdCopyBuffer && ds->CmdFillBuffer && ds->CmdPipelineBarrier)
        init_uffd(ds);
    if (ds->uffd_ok) {
        init_arena(ds);
        ds->dma_family = (uint32_t)dma_qf;
        ds->GetDeviceQueue(*pDev, ds->dma_family, dma_qidx, &ds->dma_queue);
        VkCommandPoolCreateInfo pci = {
            .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
            .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
            .queueFamilyIndex = ds->dma_family,
        };
        VkSemaphoreTypeCreateInfo stci = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO,
            .semaphoreType = VK_SEMAPHORE_TYPE_TIMELINE,
            .initialValue = 0,
        };
        VkSemaphoreCreateInfo sci = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO,
            .pNext = &stci,
        };
        if (ds->dma_queue &&
            ds->CreateCommandPool(*pDev, &pci, NULL, &ds->dma_pool) == VK_SUCCESS &&
            ds->CreateSemaphore(*pDev, &sci, NULL, &ds->dma_tl_sem) == VK_SUCCESS) {
            VkCommandBufferAllocateInfo cai = {
                .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
                .commandPool = ds->dma_pool,
                .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
                .commandBufferCount = RING_SIZE,
            };
            if (ds->AllocateCommandBuffers(*pDev, &cai, ds->dma_cmds) == VK_SUCCESS && init_ring(ds))
                ds->dma_ready = true;
        }
    }

    if (g_debug || g_stats)
        fprintf(stderr, "[egpu-shadow] v9 device created: vram=%d upload=%d sys_cached=%d uffd=%d arena=%d dma_ready=%d (qf=%d idx=%u ring=%d tl_query=%d)\n",
                ds->vram_mtype, ds->upload_mtype, ds->sys_cached_mtype, ds->uffd_ok,
                ds->arena_base != NULL, ds->dma_ready, dma_qf, dma_qidx, RING_SIZE,
                ds->GetSemaphoreCounterValue != NULL);

    pthread_mutex_lock(&g_dev_lock);
    ds->next = g_devs;
    g_devs = ds;
    pthread_mutex_unlock(&g_dev_lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_CreateDevice(
    VkPhysicalDevice phys, const VkDeviceCreateInfo *ci,
    const VkAllocationCallbacks *alloc, VkDevice *pDev)
{
    /* Pin this entry across driver calls without holding the global mutex. */
    pthread_mutex_lock(&instance_lock);
    PhysicalDeviceEntry *entry = physical_devices;
    while (entry && entry->phys != phys) entry = entry->next;
    if (entry) entry->users++;
    pthread_mutex_unlock(&instance_lock);
    if (!entry) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r = create_device(entry->inst, phys, ci, alloc, pDev);
    pthread_mutex_lock(&instance_lock);
    if (!--entry->users) pthread_cond_broadcast(&instance_idle);
    pthread_mutex_unlock(&instance_lock);
    return r;
}

__attribute__((visibility("default")))
VKAPI_ATTR VkResult VKAPI_CALL vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *pSupportedVersion) {
    pthread_once(&init_once, ensure_init);
    if (!real_gipa) return VK_ERROR_INITIALIZATION_FAILED;
    return real_negotiate ? real_negotiate(pSupportedVersion) : VK_SUCCESS;
}

__attribute__((visibility("default")))
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vk_icdGetInstanceProcAddr(VkInstance inst, const char *name) {
    pthread_once(&init_once, ensure_init);
    if (!real_gipa || !name) return NULL;
    if (!strcmp(name, "vkGetInstanceProcAddr")) return (PFN_vkVoidFunction)vk_icdGetInstanceProcAddr;
    PFN_vkVoidFunction real = real_gipa(inst, name);
    if (!real) return NULL;
    if (!strcmp(name, "vkDestroyInstance")) return (PFN_vkVoidFunction)wrap_DestroyInstance;
    if (!strcmp(name, "vkEnumeratePhysicalDevices")) return (PFN_vkVoidFunction)wrap_EnumeratePhysicalDevices;
    if (!strcmp(name, "vkEnumeratePhysicalDeviceGroups") || !strcmp(name, "vkEnumeratePhysicalDeviceGroupsKHR"))
        return (PFN_vkVoidFunction)wrap_EnumeratePhysicalDeviceGroups;
    if (!strcmp(name, "vkCreateDevice")) return (PFN_vkVoidFunction)wrap_CreateDevice;
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (PFN_vkVoidFunction)wrap_GetDeviceProcAddr;
    PFN_vkVoidFunction wrapper = device_wrapper(name);
    return wrapper ? wrapper : real;
}

__attribute__((visibility("default")))
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vk_icdGetPhysicalDeviceProcAddr(VkInstance inst, const char *name) {
    pthread_once(&init_once, ensure_init);
    if (name && (!strcmp(name, "vkCreateDevice") || !strcmp(name, "vkEnumeratePhysicalDevices") ||
                 !strcmp(name, "vkEnumeratePhysicalDeviceGroups") || !strcmp(name, "vkEnumeratePhysicalDeviceGroupsKHR")))
        return vk_icdGetInstanceProcAddr(inst, name);
    return real_gpdpa ? real_gpdpa(inst, name) : NULL;
}
