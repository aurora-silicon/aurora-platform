/* Exercise the shim's internal failure paths without interposing on the real
 * driver or relying on a particular kernel's userfaultfd policy. */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <linux/fs.h>
#include <linux/userfaultfd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

static int fail_at, scan_errno, scans, path_index;

static void *test_malloc(size_t size) {
    if (fail_at && !--fail_at) return NULL;
    return malloc(size);
}

static void *test_calloc(size_t count, size_t size) {
    if (fail_at && !--fail_at) return NULL;
    return calloc(count, size);
}

static int test_ioctl(int fd, unsigned long op, void *data) {
    (void)fd;
    if (op == UFFDIO_REGISTER) return 0;
    assert(op == PAGEMAP_SCAN);
    struct pm_scan_arg *arg = data;
    scans++;
    if (scan_errno) {
        errno = scan_errno;
        scan_errno = 0;
        return -1;
    }
    arg->walk_end = arg->end;
    return 0;
}

static void *test_dlopen(const char *name, int flags) {
    (void)flags;
    static const char *const expected[] = {
        "libGLX_nvidia.so.0",
        "/usr/lib64/libGLX_nvidia.so.0",
        "/usr/lib/aarch64-linux-gnu/libGLX_nvidia.so.0",
        "/usr/lib/libGLX_nvidia.so.0",
        "/opt/nvidia-620/lib/libGLX_nvidia.so.0",
    };
    assert(path_index < 5 && !strcmp(name, expected[path_index]));
    path_index++;
    return NULL;
}

#define malloc test_malloc
#define calloc test_calloc
#define ioctl test_ioctl
#define dlopen test_dlopen
#include "vk_egpu_upload_shadow.c"
#undef dlopen
#undef ioctl
#undef calloc
#undef malloc

int main(int argc, char **argv) {
    assert(argc == 2);
    unsetenv("EGPU_SHADOW_REAL_ICD");
    ensure_init();
    assert(path_index == 5);
    scan_errno = ENOTTY;
    assert(!probe_scan(-1, -1) && scans == 1);

    static DeviceState state;
    assert(!pthread_mutex_init(&state.lock, NULL));
    state.shadow_count = 1;
    ShadowAlloc *sa = state.shadows;
    sa->in_use = true;
    sa->map_size = g_page_size;
    sa->needs_final_scan = true;
    uint64_t value;
    scan_errno = EIO;
    assert(flush_dirty_on_dma_queue_locked(&state, &value) == VK_ERROR_UNKNOWN);
    assert(sa->needs_final_scan && scans == 2);
    scan_errno = EINTR;
    assert(flush_dirty_on_dma_queue_locked(&state, &value) == VK_SUCCESS);
    assert(!sa->needs_final_scan && scans == 4);
    pthread_mutex_destroy(&state.lock);

    void *mock = dlopen(argv[1], RTLD_LOCAL | RTLD_NOW);
    assert(mock);
    real_gipa = (PFN_vkGetInstanceProcAddr)dlsym(mock, "vk_icdGetInstanceProcAddr");
    assert(real_gipa);
    VkPhysicalDevice phys = (VkPhysicalDevice)(uintptr_t)1;
    VkInstance inst = (VkInstance)(uintptr_t)2;
    fail_at = 1;
    assert(remember_physical(inst, phys) == VK_ERROR_OUT_OF_HOST_MEMORY);
    assert(remember_physical(inst, phys) == VK_SUCCESS);
    float priority = 1;
    VkDeviceQueueCreateInfo qci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueCount = 1, .queueFamilyIndex = 1, .pQueuePriorities = &priority,
    };
    VkDeviceCreateInfo ci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .queueCreateInfoCount = 1, .pQueueCreateInfos = &qci,
    };
    VkDevice device;
    for (int i = 1; i <= 4; i++) {
        fail_at = i;
        assert(wrap_CreateDevice(phys, &ci, NULL, &device) == VK_ERROR_OUT_OF_HOST_MEMORY);
        assert(!g_devs && !fail_at);
    }
    qci.queueFamilyIndex = 0;
    fail_at = 1;
    assert(wrap_CreateDevice(phys, &ci, NULL, &device) == VK_ERROR_OUT_OF_HOST_MEMORY);
    wrap_DestroyInstance(inst, NULL);
    assert(!physical_devices);
    dlclose(mock);
    puts("PASS: loader_order_scan_probe_eintr_final_scan_and_oom");
    return 0;
}
