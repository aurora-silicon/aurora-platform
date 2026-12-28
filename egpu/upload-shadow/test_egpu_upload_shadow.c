#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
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

#ifndef UFFD_USER_MODE_ONLY
#define UFFD_USER_MODE_ONLY 1
#endif
#ifndef UFFD_FEATURE_WP_ASYNC
#define UFFD_FEATURE_WP_ASYNC (1ULL << 15)
#endif

/* Shared state between the mock Vulkan ICD DSO and the test runner. */
#define MOCK_MAX_ALLOCS 512
#define MOCK_MAX_LAST_REGS 64

typedef struct {
    bool in_use;
    uint32_t mtype;
    size_t size;
    uint8_t *data;
    bool mmap_backed;
} MockAlloc;

typedef struct {
    pthread_mutex_t lock;
    bool poison_vram;
    bool defer, fail_dma, no_sync, no_timeline, no_queue2;
    bool saw_sync, saw_timeline;
    uint32_t req_bits, req_calls, dma_family, pending_count, queue_total;
    uint32_t legacy_waits, barrier_calls;
    uint64_t last_signal, failed_signal, failed_offset;
    VkInstance device_instance;
    VkResult fence_result;
    uint64_t app_counter;
    uint32_t zero_fills;
    uint32_t negotiate_calls;
    uint32_t alloc_calls_by_mtype[4];
    uint32_t free_calls;
    uint32_t flush_pass_calls;
    uint32_t invalidate_pass_calls;
    uint32_t dma_submits;
    uint32_t app_submits;
    uint32_t app_waits_injected;
    uint32_t wait_semaphores_calls;
    uint32_t get_counter_calls;
    uint64_t total_dma_regions;
    uint64_t total_dma_bytes;
    uint32_t last_submit_regions;
    uint64_t last_submit_bytes;
    VkBufferCopy last_regions[MOCK_MAX_LAST_REGS];
    bool timeline_wait_violated;
    MockAlloc allocs[MOCK_MAX_ALLOCS];
} MockIcdState;

#ifdef MOCK_ICD_BUILD

typedef struct {
    uint32_t magic;
    uint32_t family;
    uint32_t index;
} MockQueue;

typedef struct {
    uint32_t magic;
    int alloc_idx;
    size_t size;
    VkDeviceSize bind_offset;
} MockBuffer;

typedef struct {
    VkBuffer src;
    VkBuffer dst;
    VkBufferCopy region;
} MockCopyCmd;

typedef struct {
    uint32_t magic;
    MockCopyCmd *cmds;
    size_t count;
    size_t cap;
} MockCmdBuf;

typedef struct {
    uint32_t magic;
    _Atomic uint64_t counter;
} MockSemaphore;

static MockIcdState g_mock = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .poison_vram = true,
    .req_bits = 0xf,
};

static int instances[2], physical[2];
static bool live[2];
static int g_mock_dev_obj = 3;
typedef struct {
    MockCmdBuf *cbs[256];
    size_t count;
} MockPool;
static MockQueue g_queues[2][2] = {
    { { 0x51554555, 0, 0 }, { 0x51554555, 0, 1 } },
    { { 0x51554555, 1, 0 }, { 0x51554555, 1, 1 } },
};

__attribute__((visibility("default")))
MockIcdState *mock_icd_get_state(void) {
    return &g_mock;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateInstance(
    const VkInstanceCreateInfo *ci, const VkAllocationCallbacks *alloc, VkInstance *pInst)
{
    (void)ci;
    (void)alloc;
    int i = live[0] ? 1 : 0;
    assert(!live[i]);
    live[i] = true;
    *pInst = (VkInstance)&instances[i];
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_DestroyInstance(
    VkInstance inst, const VkAllocationCallbacks *alloc)
{
    live[inst == (VkInstance)&instances[1]] = false;
    (void)alloc;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_EnumeratePhysicalDevices(
    VkInstance inst, uint32_t *pCount, VkPhysicalDevice *pDevs)
{
    (void)inst;
    if (!pDevs) {
        *pCount = 1;
        return VK_SUCCESS;
    }
    if (*pCount >= 1) {
        pDevs[0] = (VkPhysicalDevice)&physical[inst == (VkInstance)&instances[1]];
        *pCount = 1;
        return VK_SUCCESS;
    }
    *pCount = 0;
    return VK_INCOMPLETE;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_EnumeratePhysicalDeviceGroups(
    VkInstance inst, uint32_t *count, VkPhysicalDeviceGroupProperties *groups)
{
    if (!groups) { *count = 1; return VK_SUCCESS; }
    groups->physicalDeviceCount = 1;
    return mock_EnumeratePhysicalDevices(inst, count, groups->physicalDevices);
}

static VKAPI_ATTR void VKAPI_CALL mock_GetPhysicalDeviceProperties(
    VkPhysicalDevice phys, VkPhysicalDeviceProperties *props)
{
    (void)phys;
    props->apiVersion = VK_API_VERSION_1_3;
}

static VKAPI_ATTR void VKAPI_CALL mock_GetPhysicalDeviceFeatures2(
    VkPhysicalDevice phys, VkPhysicalDeviceFeatures2 *features)
{
    (void)phys;
    for (VkBaseOutStructure *p = features->pNext; p; p = p->pNext) {
        if (p->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES)
            ((VkPhysicalDeviceTimelineSemaphoreFeatures *)p)->timelineSemaphore = !g_mock.no_timeline;
        if (p->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES)
            ((VkPhysicalDeviceSynchronization2Features *)p)->synchronization2 = !g_mock.no_sync;
    }
}

static VKAPI_ATTR void VKAPI_CALL mock_GetPhysicalDeviceQueueFamilyProperties(
    VkPhysicalDevice phys, uint32_t *pCount, VkQueueFamilyProperties *pProps)
{
    (void)phys;
    static const VkQueueFamilyProperties props[2] = {
        {
            .queueFlags = VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT | VK_QUEUE_TRANSFER_BIT,
            .queueCount = 100,
            .timestampValidBits = 64,
            .minImageTransferGranularity = { 1, 1, 1 },
        },
        {
            .queueFlags = VK_QUEUE_TRANSFER_BIT,
            .queueCount = 2,
            .timestampValidBits = 64,
            .minImageTransferGranularity = { 1, 1, 1 },
        },
    };
    if (!pProps) {
        *pCount = 2;
        return;
    }
    uint32_t n = (*pCount < 2) ? *pCount : 2;
    memcpy(pProps, props, n * sizeof(VkQueueFamilyProperties));
    *pCount = n;
}

static VKAPI_ATTR void VKAPI_CALL mock_GetPhysicalDeviceMemoryProperties(
    VkPhysicalDevice phys, VkPhysicalDeviceMemoryProperties *pProps)
{
    (void)phys;
    memset(pProps, 0, sizeof(*pProps));
    pProps->memoryHeapCount = 2;
    pProps->memoryHeaps[0].size = 12ULL << 30;
    pProps->memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
    pProps->memoryHeaps[1].size = 16ULL << 30;
    pProps->memoryHeaps[1].flags = 0;

    pProps->memoryTypeCount = 4;
    /* mtype 0: DEVICE_LOCAL VRAM */
    pProps->memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    pProps->memoryTypes[0].heapIndex = 0;
    /* mtype 1: HOST_VISIBLE | HOST_COHERENT upload heap */
    pProps->memoryTypes[1].propertyFlags =
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    pProps->memoryTypes[1].heapIndex = 1;
    /* mtype 2: HOST_VISIBLE | HOST_COHERENT | HOST_CACHED system memory */
    pProps->memoryTypes[2].propertyFlags =
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
        VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
    pProps->memoryTypes[2].heapIndex = 1;
    /* mtype 3: DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT (BAR1/ReBAR) */
    pProps->memoryTypes[3].propertyFlags =
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
        VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    pProps->memoryTypes[3].heapIndex = 0;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateDevice(
    VkPhysicalDevice phys, const VkDeviceCreateInfo *ci,
    const VkAllocationCallbacks *alloc, VkDevice *pDev)
{
    (void)phys;
    g_mock.saw_sync = g_mock.saw_timeline = false;
    g_mock.queue_total = 0;
    for (uint32_t i = 0; i < ci->queueCreateInfoCount; i++)
        g_mock.queue_total += ci->pQueueCreateInfos[i].queueCount;
    for (const VkBaseInStructure *p = ci->pNext; p; p = p->pNext) {
        if (p->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES)
            g_mock.saw_timeline = ((const VkPhysicalDeviceTimelineSemaphoreFeatures *)p)->timelineSemaphore;
        if (p->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES)
            g_mock.saw_sync = ((const VkPhysicalDeviceSynchronization2Features *)p)->synchronization2;
    }
    (void)alloc;
    *pDev = (VkDevice)(uintptr_t)&g_mock_dev_obj;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_DestroyDevice(
    VkDevice dev, const VkAllocationCallbacks *alloc)
{
    (void)dev;
    (void)alloc;
}

static VKAPI_ATTR void VKAPI_CALL mock_GetDeviceQueue(
    VkDevice dev, uint32_t family, uint32_t index, VkQueue *pQ)
{
    (void)dev;
    static MockQueue extra[100];
    if (family == 0 && index >= 2 && index < 100) {
        *pQ = (VkQueue)&extra[index];
        return;
    }
    if (family < 2 && index < 2)
        *pQ = (VkQueue)(uintptr_t)&g_queues[family][index];
    else
        *pQ = VK_NULL_HANDLE;
}

static VKAPI_ATTR void VKAPI_CALL mock_GetDeviceQueue2(
    VkDevice dev, const VkDeviceQueueInfo2 *info, VkQueue *pQ)
{
    mock_GetDeviceQueue(dev, info->queueFamilyIndex, info->queueIndex, pQ);
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_AllocateMemory(
    VkDevice dev, const VkMemoryAllocateInfo *info,
    const VkAllocationCallbacks *alloc, VkDeviceMemory *pMem)
{
    (void)dev;
    (void)alloc;
    if (info->memoryTypeIndex >= 4) return VK_ERROR_OUT_OF_DEVICE_MEMORY;

    pthread_mutex_lock(&g_mock.lock);
    int idx = -1;
    for (int i = 0; i < MOCK_MAX_ALLOCS; i++) {
        if (!g_mock.allocs[i].in_use) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        pthread_mutex_unlock(&g_mock.lock);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }

    size_t sz = (size_t)info->allocationSize;
    bool use_mmap = (sz >= (4 * 1024 * 1024));
    uint8_t *data = NULL;
    if (use_mmap) {
        void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            pthread_mutex_unlock(&g_mock.lock);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        data = (uint8_t *)p;
    } else {
        data = calloc(1, sz ? sz : 1);
        if (!data) {
            pthread_mutex_unlock(&g_mock.lock);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }

    if (info->memoryTypeIndex == 0 && g_mock.poison_vram && !use_mmap)
        memset(data, 0xA5, sz);

    g_mock.allocs[idx] = (MockAlloc){
        .in_use = true,
        .mtype = info->memoryTypeIndex,
        .size = sz,
        .data = data,
        .mmap_backed = use_mmap,
    };
    g_mock.alloc_calls_by_mtype[info->memoryTypeIndex]++;
    pthread_mutex_unlock(&g_mock.lock);

    *pMem = (VkDeviceMemory)(uintptr_t)(idx + 1);
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_FreeMemory(
    VkDevice dev, VkDeviceMemory mem, const VkAllocationCallbacks *alloc)
{
    (void)dev;
    (void)alloc;
    if (mem == VK_NULL_HANDLE) return;
    int idx = (int)((uintptr_t)mem - 1);
    pthread_mutex_lock(&g_mock.lock);
    if (idx >= 0 && idx < MOCK_MAX_ALLOCS && g_mock.allocs[idx].in_use) {
        if (g_mock.allocs[idx].mmap_backed)
            munmap(g_mock.allocs[idx].data, g_mock.allocs[idx].size);
        else
            free(g_mock.allocs[idx].data);
        g_mock.allocs[idx].in_use = false;
        g_mock.allocs[idx].data = NULL;
        g_mock.free_calls++;
    }
    pthread_mutex_unlock(&g_mock.lock);
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_MapMemory(
    VkDevice dev, VkDeviceMemory mem, VkDeviceSize offset,
    VkDeviceSize size, VkMemoryMapFlags flags, void **ppData)
{
    (void)dev;
    (void)size;
    (void)flags;
    int idx = (int)((uintptr_t)mem - 1);
    pthread_mutex_lock(&g_mock.lock);
    if (idx < 0 || idx >= MOCK_MAX_ALLOCS || !g_mock.allocs[idx].in_use) {
        pthread_mutex_unlock(&g_mock.lock);
        return VK_ERROR_MEMORY_MAP_FAILED;
    }
    *ppData = g_mock.allocs[idx].data + offset;
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_MapMemory2(
    VkDevice dev, const VkMemoryMapInfo *info, void **ppData)
{
    return mock_MapMemory(dev, info->memory, info->offset, info->size, info->flags, ppData);
}

static VKAPI_ATTR void VKAPI_CALL mock_UnmapMemory(VkDevice dev, VkDeviceMemory mem) {
    (void)dev;
    (void)mem;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_UnmapMemory2(
    VkDevice dev, const VkMemoryUnmapInfo *info)
{
    (void)dev;
    (void)info;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_FlushMappedMemoryRanges(
    VkDevice dev, uint32_t count, const VkMappedMemoryRange *ranges)
{
    (void)dev;
    (void)ranges;
    pthread_mutex_lock(&g_mock.lock);
    g_mock.flush_pass_calls += count;
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_InvalidateMappedMemoryRanges(
    VkDevice dev, uint32_t count, const VkMappedMemoryRange *ranges)
{
    (void)dev;
    (void)ranges;
    pthread_mutex_lock(&g_mock.lock);
    g_mock.invalidate_pass_calls += count;
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateBuffer(
    VkDevice dev, const VkBufferCreateInfo *ci,
    const VkAllocationCallbacks *alloc, VkBuffer *pBuf)
{
    (void)dev;
    (void)alloc;
    MockBuffer *b = calloc(1, sizeof(*b));
    if (!b) return VK_ERROR_OUT_OF_HOST_MEMORY;
    b->magic = 0x42554646;
    b->alloc_idx = -1;
    b->size = (size_t)ci->size;
    *pBuf = (VkBuffer)(uintptr_t)b;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_DestroyBuffer(
    VkDevice dev, VkBuffer buf, const VkAllocationCallbacks *alloc)
{
    (void)dev;
    (void)alloc;
    free((MockBuffer *)(uintptr_t)buf);
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_BindBufferMemory(
    VkDevice dev, VkBuffer buf, VkDeviceMemory mem, VkDeviceSize offset)
{
    (void)dev;
    MockBuffer *b = (MockBuffer *)(uintptr_t)buf;
    b->alloc_idx = (int)((uintptr_t)mem - 1);
    b->bind_offset = offset;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_GetBufferMemoryRequirements(
    VkDevice dev, VkBuffer buf, VkMemoryRequirements *req)
{
    (void)dev;
    g_mock.req_calls++;
    req->alignment = 4096;
    req->size = (((MockBuffer *)buf)->size + 4095) & ~(size_t)4095;
    req->memoryTypeBits = g_mock.req_bits;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_BindBufferMemory2(
    VkDevice dev, uint32_t n, const VkBindBufferMemoryInfo *info)
{
    for (uint32_t i = 0; i < n; i++)
        mock_BindBufferMemory(dev, info[i].buffer, info[i].memory, info[i].memoryOffset);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_BindImageMemory(
    VkDevice dev, VkImage image, VkDeviceMemory mem, VkDeviceSize off)
{
    (void)dev; (void)image; (void)mem; (void)off;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_BindImageMemory2(
    VkDevice dev, uint32_t n, const VkBindImageMemoryInfo *info)
{
    (void)dev; (void)n; (void)info;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_GetFenceStatus(VkDevice dev, VkFence fence) {
    (void)dev; (void)fence;
    return g_mock.fence_result;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_WaitForFences(
    VkDevice dev, uint32_t count, const VkFence *fences, VkBool32 all, uint64_t timeout)
{
    (void)dev; (void)count; (void)fences; (void)all; (void)timeout;
    return g_mock.fence_result;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateCommandPool(
    VkDevice dev, const VkCommandPoolCreateInfo *ci,
    const VkAllocationCallbacks *alloc, VkCommandPool *pPool)
{
    (void)dev;
    (void)ci;
    (void)alloc;
    *pPool = (VkCommandPool)calloc(1, sizeof(MockPool));
    if (!*pPool) return VK_ERROR_OUT_OF_HOST_MEMORY;
    g_mock.dma_family = ci->queueFamilyIndex;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_DestroyCommandPool(
    VkDevice dev, VkCommandPool pool, const VkAllocationCallbacks *alloc)
{
    (void)dev;
    MockPool *p = (MockPool *)pool;
    for (size_t i = 0; i < p->count; i++) {
        free(p->cbs[i]->cmds);
        free(p->cbs[i]);
    }
    free(p);
    (void)alloc;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_AllocateCommandBuffers(
    VkDevice dev, const VkCommandBufferAllocateInfo *ai, VkCommandBuffer *pCbs)
{
    (void)dev;
    for (uint32_t i = 0; i < ai->commandBufferCount; i++) {
        MockCmdBuf *cb = calloc(1, sizeof(*cb));
        if (!cb) return VK_ERROR_OUT_OF_HOST_MEMORY;
        MockPool *p = (MockPool *)ai->commandPool;
        assert(p->count < 256);
        p->cbs[p->count++] = cb;
        cb->magic = 0x434D4442;
        pCbs[i] = (VkCommandBuffer)(uintptr_t)cb;
    }
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_ResetCommandBuffer(
    VkCommandBuffer cmd, VkCommandBufferResetFlags flags)
{
    (void)flags;
    MockCmdBuf *cb = (MockCmdBuf *)(uintptr_t)cmd;
    cb->count = 0;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_BeginCommandBuffer(
    VkCommandBuffer cmd, const VkCommandBufferBeginInfo *bi)
{
    (void)bi;
    MockCmdBuf *cb = (MockCmdBuf *)(uintptr_t)cmd;
    cb->count = 0;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_EndCommandBuffer(VkCommandBuffer cmd) {
    (void)cmd;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_CmdCopyBuffer(
    VkCommandBuffer cmd, VkBuffer src, VkBuffer dst,
    uint32_t regionCount, const VkBufferCopy *pRegions)
{
    MockCmdBuf *cb = (MockCmdBuf *)(uintptr_t)cmd;
    if (cb->count + regionCount > cb->cap) {
        size_t ncap = cb->cap ? cb->cap * 2 : 64;
        while (ncap < cb->count + regionCount) ncap *= 2;
        MockCopyCmd *nc = realloc(cb->cmds, ncap * sizeof(MockCopyCmd));
        assert(nc);
        cb->cmds = nc;
        cb->cap = ncap;
    }
    for (uint32_t i = 0; i < regionCount; i++) {
        cb->cmds[cb->count++] = (MockCopyCmd){
            .src = src,
            .dst = dst,
            .region = pRegions[i],
        };
    }
}

static VKAPI_ATTR void VKAPI_CALL mock_CmdFillBuffer(
    VkCommandBuffer cmd, VkBuffer dst, VkDeviceSize off, VkDeviceSize size, uint32_t data)
{
    assert(!data && !(off % 4) && size && !(size % 4));
    assert(off + size <= ((MockBuffer *)dst)->size);
    /* A null source records a zero fill, executed only on successful submit. */
    VkBufferCopy region = { 0, off, size };
    mock_CmdCopyBuffer(cmd, VK_NULL_HANDLE, dst, 1, &region);
}

static VKAPI_ATTR void VKAPI_CALL mock_CmdPipelineBarrier(
    VkCommandBuffer cmd, VkPipelineStageFlags srcStage, VkPipelineStageFlags dstStage,
    VkDependencyFlags dep, uint32_t mbCnt, const VkMemoryBarrier *mbs,
    uint32_t bmbCnt, const VkBufferMemoryBarrier *bmbs,
    uint32_t imbCnt, const VkImageMemoryBarrier *imbs)
{
    (void)cmd;
    (void)srcStage;
    for (uint32_t i = 0; i < mbCnt; i++)
        assert(dstStage != VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT || !mbs[i].dstAccessMask);
    g_mock.barrier_calls++;
    (void)dep;
    (void)mbCnt;
    (void)mbs;
    (void)bmbCnt;
    (void)bmbs;
    (void)imbCnt;
    (void)imbs;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateSemaphore(
    VkDevice dev, const VkSemaphoreCreateInfo *ci,
    const VkAllocationCallbacks *alloc, VkSemaphore *pSem)
{
    (void)dev;
    (void)alloc;
    MockSemaphore *s = calloc(1, sizeof(*s));
    if (!s) return VK_ERROR_OUT_OF_HOST_MEMORY;
    s->magic = 0x53454D41;
    uint64_t init_val = 0;
    for (const VkBaseInStructure *n = ci->pNext; n; n = n->pNext) {
        if (n->sType == VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO) {
            const VkSemaphoreTypeCreateInfo *t = (const VkSemaphoreTypeCreateInfo *)n;
            init_val = t->initialValue;
        }
    }
    atomic_init(&s->counter, init_val);
    *pSem = (VkSemaphore)(uintptr_t)s;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_DestroySemaphore(
    VkDevice dev, VkSemaphore sem, const VkAllocationCallbacks *alloc)
{
    (void)dev;
    (void)alloc;
    free((MockSemaphore *)(uintptr_t)sem);
}

static void step_locked(void);
static MockSemaphore *private_sem;

static VKAPI_ATTR VkResult VKAPI_CALL mock_WaitSemaphores(
    VkDevice dev, const VkSemaphoreWaitInfo *wi, uint64_t timeout)
{
    (void)dev;
    (void)wi;
    (void)timeout;
    pthread_mutex_lock(&g_mock.lock);
    g_mock.wait_semaphores_calls++;
    if (wi->semaphoreCount && (MockSemaphore *)wi->pSemaphores[0] == private_sem) {
        while (atomic_load(&private_sem->counter) < wi->pValues[0]) {
            assert(g_mock.pending_count && "wait on a signal never submitted");
            step_locked();
        }
    }
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_GetSemaphoreCounterValue(
    VkDevice dev, VkSemaphore sem, uint64_t *pVal)
{
    (void)dev;
    MockSemaphore *s = (MockSemaphore *)(uintptr_t)sem;
    *pVal = sem == (VkSemaphore)(uintptr_t)42 ? g_mock.app_counter :
            atomic_load_explicit(&s->counter, memory_order_acquire);
    pthread_mutex_lock(&g_mock.lock);
    g_mock.get_counter_calls++;
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static void execute_cmd_buf_locked(MockCmdBuf *cb) {
    if (!cb) return;
    for (size_t i = 0; i < cb->count; i++) {
        MockCopyCmd *c = &cb->cmds[i];
        MockBuffer *sb = (MockBuffer *)(uintptr_t)c->src;
        MockBuffer *db = (MockBuffer *)(uintptr_t)c->dst;
        if (!sb) {
            assert(db && db->alloc_idx >= 0);
            MockAlloc *dst = &g_mock.allocs[db->alloc_idx];
            assert(dst->in_use && db->bind_offset + c->region.dstOffset + c->region.size <= dst->size);
            memset(dst->data + db->bind_offset + c->region.dstOffset, 0, c->region.size);
            g_mock.zero_fills++;
            continue;
        }
        if (!db || sb->alloc_idx < 0 || db->alloc_idx < 0) continue;
        MockAlloc *sa = &g_mock.allocs[sb->alloc_idx];
        MockAlloc *da = &g_mock.allocs[db->alloc_idx];
        if (!sa->in_use || !da->in_use) continue;
        size_t soff = (size_t)(sb->bind_offset + c->region.srcOffset);
        size_t doff = (size_t)(db->bind_offset + c->region.dstOffset);
        size_t sz = (size_t)c->region.size;
        assert(soff + sz <= sa->size && doff + sz <= da->size);
        memcpy(da->data + doff, sa->data + soff, sz);
        if (g_mock.last_submit_regions < MOCK_MAX_LAST_REGS)
            g_mock.last_regions[g_mock.last_submit_regions] = c->region;
        g_mock.last_submit_regions++;
        g_mock.last_submit_bytes += sz;
        g_mock.total_dma_regions++;
        g_mock.total_dma_bytes += sz;
    }
}

/* Retain command buffers, not the data they reference. A premature reset or
 * CPU overwrite must be observable when execution is explicitly stepped. */
typedef struct {
    MockCmdBuf *cb;
    uint64_t signal;
} Deferred;
static Deferred pending[256];

static void step_locked(void) {
    assert(g_mock.pending_count);
    g_mock.last_submit_regions = 0;
    g_mock.last_submit_bytes = 0;
    execute_cmd_buf_locked(pending[0].cb);
    atomic_store(&private_sem->counter, pending[0].signal);
    g_mock.pending_count--;
    memmove(pending, pending + 1, g_mock.pending_count * sizeof(*pending));
}

void mock_step(void) {
    pthread_mutex_lock(&g_mock.lock);
    step_locked();
    pthread_mutex_unlock(&g_mock.lock);
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_QueueSubmit(
    VkQueue queue, uint32_t submitCount, const VkSubmitInfo *pSubmits, VkFence fence)
{
    (void)fence;
    MockQueue *q = (MockQueue *)(uintptr_t)queue;
    pthread_mutex_lock(&g_mock.lock);
    if (q->family == 1) {
        g_mock.dma_submits++;
        g_mock.last_submit_regions = 0;
        g_mock.last_submit_bytes = 0;
        for (uint32_t i = 0; i < submitCount; i++) {
            for (uint32_t j = 0; j < pSubmits[i].commandBufferCount; j++)
                execute_cmd_buf_locked((MockCmdBuf *)(uintptr_t)pSubmits[i].pCommandBuffers[j]);
        }
    } else {
        g_mock.app_submits++;
        for (uint32_t i = 0; i < submitCount; i++) {
            const VkSubmitInfo *sub = &pSubmits[i];
            if (!sub->waitSemaphoreCount) continue;
            uint32_t last = sub->waitSemaphoreCount - 1;
            const VkTimelineSemaphoreSubmitInfo *tl = sub->pNext;
            assert(tl && tl->sType == VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO);
            assert(tl->waitSemaphoreValueCount == sub->waitSemaphoreCount);
            assert(tl->pWaitSemaphoreValues[last] == g_mock.last_signal);
            assert(sub->pWaitSemaphores[last] == (VkSemaphore)private_sem);
            assert(sub->pWaitDstStageMask[last] == VK_PIPELINE_STAGE_ALL_COMMANDS_BIT);
            if (last) assert(tl->pWaitSemaphoreValues[0] == 17);
            g_mock.legacy_waits++;
        }
    }
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_QueueSubmit2(
    VkQueue queue, uint32_t submitCount, const VkSubmitInfo2 *pSubmits, VkFence fence)
{
    (void)fence;
    MockQueue *q = (MockQueue *)(uintptr_t)queue;
    pthread_mutex_lock(&g_mock.lock);
    if (q->family == 1) {
        assert(submitCount == 1 && pSubmits->commandBufferInfoCount == 1);
        assert(pSubmits->signalSemaphoreInfoCount == 1);
        MockCmdBuf *cb = (MockCmdBuf *)pSubmits->pCommandBufferInfos[0].commandBuffer;
        const VkSemaphoreSubmitInfo *sig = pSubmits->pSignalSemaphoreInfos;
        private_sem = (MockSemaphore *)sig->semaphore;
        if (g_mock.fail_dma) {
            g_mock.failed_signal = sig->value;
            g_mock.failed_offset = cb->cmds[0].region.srcOffset;
            pthread_mutex_unlock(&g_mock.lock);
            return VK_ERROR_DEVICE_LOST;
        }
        g_mock.last_signal = sig->value;
        g_mock.dma_submits++;
        assert(g_mock.pending_count < 256);
        pending[g_mock.pending_count++] = (Deferred){ cb, sig->value };
        if (!g_mock.defer) step_locked();
    } else {
        g_mock.app_submits++;
        for (uint32_t i = 0; i < submitCount; i++) {
            if (pSubmits[i].waitSemaphoreInfoCount > 0) {
                g_mock.app_waits_injected++;
                uint32_t last = pSubmits[i].waitSemaphoreInfoCount - 1;
                const VkSemaphoreSubmitInfo *wait = &pSubmits[i].pWaitSemaphoreInfos[last];
                assert((MockSemaphore *)wait->semaphore == private_sem);
                assert(wait->stageMask == VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT);
                if (last) assert(pSubmits[i].pWaitSemaphoreInfos[0].value == 17);
                if (wait->value != g_mock.last_signal) g_mock.timeline_wait_violated = true;
            }
        }
    }
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_DeviceWaitIdle(VkDevice dev) {
    (void)dev;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_QueueWaitIdle(VkQueue queue) {
    (void)queue;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateCuModuleNVX(void) {
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_CmdCuLaunchKernelNVX(void) {
}

static VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL mock_GetDeviceProcAddr(VkDevice dev, const char *name) {
    (void)dev;
    if (!name) return NULL;
    if (strcmp(name, "vkGetDeviceProcAddr") == 0) return (PFN_vkVoidFunction)mock_GetDeviceProcAddr;
    if (strcmp(name, "vkDestroyDevice") == 0) return (PFN_vkVoidFunction)mock_DestroyDevice;
    if (strcmp(name, "vkGetDeviceQueue") == 0) return (PFN_vkVoidFunction)mock_GetDeviceQueue;
    if (strcmp(name, "vkGetDeviceQueue2") == 0)
        return g_mock.no_queue2 ? NULL : (PFN_vkVoidFunction)mock_GetDeviceQueue2;
    if (!strcmp(name, "vkGetBufferMemoryRequirements")) return (PFN_vkVoidFunction)mock_GetBufferMemoryRequirements;
    if (!strcmp(name, "vkBindBufferMemory2") || !strcmp(name, "vkBindBufferMemory2KHR"))
        return (PFN_vkVoidFunction)mock_BindBufferMemory2;
    if (!strcmp(name, "vkBindImageMemory")) return (PFN_vkVoidFunction)mock_BindImageMemory;
    if (!strcmp(name, "vkBindImageMemory2") || !strcmp(name, "vkBindImageMemory2KHR"))
        return (PFN_vkVoidFunction)mock_BindImageMemory2;
    if (!strcmp(name, "vkWaitForFences")) return (PFN_vkVoidFunction)mock_WaitForFences;
    if (!strcmp(name, "vkGetFenceStatus")) return (PFN_vkVoidFunction)mock_GetFenceStatus;
    if (strcmp(name, "vkAllocateMemory") == 0) return (PFN_vkVoidFunction)mock_AllocateMemory;
    if (strcmp(name, "vkFreeMemory") == 0) return (PFN_vkVoidFunction)mock_FreeMemory;
    if (strcmp(name, "vkMapMemory") == 0) return (PFN_vkVoidFunction)mock_MapMemory;
    if (strcmp(name, "vkMapMemory2") == 0 || strcmp(name, "vkMapMemory2KHR") == 0)
        return (PFN_vkVoidFunction)mock_MapMemory2;
    if (strcmp(name, "vkUnmapMemory") == 0) return (PFN_vkVoidFunction)mock_UnmapMemory;
    if (strcmp(name, "vkUnmapMemory2") == 0 || strcmp(name, "vkUnmapMemory2KHR") == 0)
        return (PFN_vkVoidFunction)mock_UnmapMemory2;
    if (strcmp(name, "vkFlushMappedMemoryRanges") == 0) return (PFN_vkVoidFunction)mock_FlushMappedMemoryRanges;
    if (strcmp(name, "vkInvalidateMappedMemoryRanges") == 0) return (PFN_vkVoidFunction)mock_InvalidateMappedMemoryRanges;
    if (strcmp(name, "vkCreateBuffer") == 0) return (PFN_vkVoidFunction)mock_CreateBuffer;
    if (strcmp(name, "vkDestroyBuffer") == 0) return (PFN_vkVoidFunction)mock_DestroyBuffer;
    if (strcmp(name, "vkBindBufferMemory") == 0) return (PFN_vkVoidFunction)mock_BindBufferMemory;
    if (strcmp(name, "vkCreateCommandPool") == 0) return (PFN_vkVoidFunction)mock_CreateCommandPool;
    if (strcmp(name, "vkDestroyCommandPool") == 0) return (PFN_vkVoidFunction)mock_DestroyCommandPool;
    if (strcmp(name, "vkAllocateCommandBuffers") == 0) return (PFN_vkVoidFunction)mock_AllocateCommandBuffers;
    if (strcmp(name, "vkResetCommandBuffer") == 0) return (PFN_vkVoidFunction)mock_ResetCommandBuffer;
    if (strcmp(name, "vkBeginCommandBuffer") == 0) return (PFN_vkVoidFunction)mock_BeginCommandBuffer;
    if (strcmp(name, "vkEndCommandBuffer") == 0) return (PFN_vkVoidFunction)mock_EndCommandBuffer;
    if (strcmp(name, "vkCmdCopyBuffer") == 0) return (PFN_vkVoidFunction)mock_CmdCopyBuffer;
    if (strcmp(name, "vkCmdFillBuffer") == 0) return (PFN_vkVoidFunction)mock_CmdFillBuffer;
    if (strcmp(name, "vkCmdPipelineBarrier") == 0) return (PFN_vkVoidFunction)mock_CmdPipelineBarrier;
    if (strcmp(name, "vkCreateSemaphore") == 0) return (PFN_vkVoidFunction)mock_CreateSemaphore;
    if (strcmp(name, "vkDestroySemaphore") == 0) return (PFN_vkVoidFunction)mock_DestroySemaphore;
    if (strcmp(name, "vkWaitSemaphores") == 0 || strcmp(name, "vkWaitSemaphoresKHR") == 0)
        return (PFN_vkVoidFunction)mock_WaitSemaphores;
    if (strcmp(name, "vkGetSemaphoreCounterValue") == 0 || strcmp(name, "vkGetSemaphoreCounterValueKHR") == 0)
        return (PFN_vkVoidFunction)mock_GetSemaphoreCounterValue;
    if (strcmp(name, "vkQueueSubmit") == 0) return (PFN_vkVoidFunction)mock_QueueSubmit;
    if (strcmp(name, "vkQueueSubmit2") == 0 || strcmp(name, "vkQueueSubmit2KHR") == 0)
        return (PFN_vkVoidFunction)mock_QueueSubmit2;
    if (strcmp(name, "vkDeviceWaitIdle") == 0) return (PFN_vkVoidFunction)mock_DeviceWaitIdle;
    if (strcmp(name, "vkQueueWaitIdle") == 0) return (PFN_vkVoidFunction)mock_QueueWaitIdle;
    /* NGX / DLSS extension entry points */
    if (strcmp(name, "vkCreateCuModuleNVX") == 0) return (PFN_vkVoidFunction)mock_CreateCuModuleNVX;
    if (strcmp(name, "vkCmdCuLaunchKernelNVX") == 0) return (PFN_vkVoidFunction)mock_CmdCuLaunchKernelNVX;
    return NULL;
}

__attribute__((visibility("default")))
VKAPI_ATTR VkResult VKAPI_CALL vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *pVersion) {
    pthread_mutex_lock(&g_mock.lock);
    g_mock.negotiate_calls++;
    pthread_mutex_unlock(&g_mock.lock);
    if (pVersion && *pVersion > 6) *pVersion = 6;
    return VK_SUCCESS;
}

__attribute__((visibility("default")))
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vk_icdGetInstanceProcAddr(VkInstance inst, const char *name) {
    (void)inst;
    if (!name) return NULL;
    if (!strcmp(name, "vkEnumeratePhysicalDeviceGroups") || !strcmp(name, "vkEnumeratePhysicalDeviceGroupsKHR"))
        return (PFN_vkVoidFunction)mock_EnumeratePhysicalDeviceGroups;
    if (!strcmp(name, "vkGetPhysicalDeviceProperties")) return (PFN_vkVoidFunction)mock_GetPhysicalDeviceProperties;
    if (!strcmp(name, "vkGetPhysicalDeviceFeatures2")) return (PFN_vkVoidFunction)mock_GetPhysicalDeviceFeatures2;
    if (!strcmp(name, "vkCreateDevice")) g_mock.device_instance = inst;
    if (strcmp(name, "vkCreateInstance") == 0) return (PFN_vkVoidFunction)mock_CreateInstance;
    if (strcmp(name, "vkDestroyInstance") == 0) return (PFN_vkVoidFunction)mock_DestroyInstance;
    if (strcmp(name, "vkEnumeratePhysicalDevices") == 0) return (PFN_vkVoidFunction)mock_EnumeratePhysicalDevices;
    if (strcmp(name, "vkGetPhysicalDeviceQueueFamilyProperties") == 0)
        return (PFN_vkVoidFunction)mock_GetPhysicalDeviceQueueFamilyProperties;
    if (strcmp(name, "vkGetPhysicalDeviceMemoryProperties") == 0)
        return (PFN_vkVoidFunction)mock_GetPhysicalDeviceMemoryProperties;
    if (strcmp(name, "vkCreateDevice") == 0) return (PFN_vkVoidFunction)mock_CreateDevice;
    return mock_GetDeviceProcAddr(VK_NULL_HANDLE, name);
}

__attribute__((visibility("default")))
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vk_icdGetPhysicalDeviceProcAddr(VkInstance inst, const char *name) {
    (void)inst;
    if (!name) return NULL;
    if (strcmp(name, "vkGetPhysicalDeviceMemoryProperties") == 0)
        return (PFN_vkVoidFunction)mock_GetPhysicalDeviceMemoryProperties;
    return NULL;
}

#else /* Test runner executable */

#define CHECK(cond, fmt, ...)                                                   \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,      \
                    ##__VA_ARGS__);                                             \
            return 1;                                                           \
        }                                                                       \
    } while (0)

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static bool uffd_wp_async_available(int *out_errno) {
    int fd = (int)syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
    if (fd < 0) {
        if (out_errno) *out_errno = errno;
        return false;
    }
    struct uffdio_api api = { .api = UFFD_API, .features = UFFD_FEATURE_WP_ASYNC };
    if (ioctl(fd, UFFDIO_API, &api) < 0 || !(api.features & UFFD_FEATURE_WP_ASYNC)) {
        if (out_errno) *out_errno = errno ? errno : ENOTSUP;
        close(fd);
        return false;
    }
    close(fd);
    return true;
}

static MockAlloc *get_mock_alloc(MockIcdState *ms, VkDeviceMemory mem) {
    int idx = (int)((uintptr_t)mem - 1);
    if (idx < 0 || idx >= MOCK_MAX_ALLOCS || !ms->allocs[idx].in_use) return NULL;
    return &ms->allocs[idx];
}

typedef struct {
    uint8_t *base;
    size_t page_size;
    int tid;
    int iterations;
    _Atomic bool *stop;
} WriterArg;

static void *writer_thread(void *arg) {
    WriterArg *wa = (WriterArg *)arg;
    for (int iter = 1; iter <= wa->iterations; iter++) {
        for (int p = 0; p < 8; p++) {
            size_t page_idx = (size_t)(wa->tid * 8 + p);
            uint8_t *page = wa->base + page_idx * wa->page_size;
            uint64_t val = ((uint64_t)wa->tid << 48) | ((uint64_t)p << 32) | (uint64_t)iter;
            memcpy(page + 64, &val, sizeof(val));
            memcpy(page + wa->page_size - 64, &val, sizeof(val));
        }
        /* Also write into a shared page at thread-private 128-byte stripes */
        uint8_t *shared = wa->base + 32 * wa->page_size;
        uint64_t sval = 0xAA00000000000000ULL | ((uint64_t)wa->tid << 32) | (uint64_t)iter;
        memcpy(shared + (size_t)wa->tid * 128, &sval, sizeof(sval));
        if ((iter & 7) == 0) sched_yield();
    }
    return NULL;
}

typedef struct {
    VkDevice dev;
    PFN_vkAllocateMemory alloc_mem;
    PFN_vkMapMemory map_mem;
    PFN_vkUnmapMemory unmap_mem;
    PFN_vkFreeMemory free_mem;
    _Atomic bool *stop;
    _Atomic int failures;
} ChurnArg;

static void *alloc_churn_thread(void *arg) {
    ChurnArg *ca = (ChurnArg *)arg;
    for (int i = 0; i < 40 && !atomic_load(ca->stop); i++) {
        VkMemoryAllocateInfo mai = {
            .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
            .allocationSize = 128 * 1024,
            .memoryTypeIndex = 1,
        };
        VkDeviceMemory m = VK_NULL_HANDLE;
        if (ca->alloc_mem(ca->dev, &mai, NULL, &m) != VK_SUCCESS) {
            atomic_fetch_add(&ca->failures, 1);
            break;
        }
        void *p = NULL;
        if (ca->map_mem(ca->dev, m, 0, mai.allocationSize, 0, &p) != VK_SUCCESS || !p) {
            atomic_fetch_add(&ca->failures, 1);
            ca->free_mem(ca->dev, m, NULL);
            break;
        }
        memset(p, (i & 0x7f) + 1, 256);
        ca->unmap_mem(ca->dev, m);
        ca->free_mem(ca->dev, m, NULL);
    }
    return NULL;
}

static VkResult submit_app_q2(PFN_vkQueueSubmit2 fn, VkQueue q, VkCommandBuffer dummy_cb) {
    VkCommandBufferSubmitInfo cbsi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_SUBMIT_INFO,
        .commandBuffer = dummy_cb,
    };
    VkSubmitInfo2 si2 = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2,
        .commandBufferInfoCount = 1,
        .pCommandBufferInfos = &cbsi,
    };
    return fn(q, 1, &si2, VK_NULL_HANDLE);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <libvk_egpu_upload_shadow.so> <libmock_vk_icd.so>\n", argv[0]);
        return 2;
    }

    const char *shim_path = argv[1];
    const char *mock_path = argv[2];
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);

    unsetenv("EGPU_SHADOW_ASSUME_RO_STORAGE");
    setenv("EGPU_SHADOW_REAL_ICD", mock_path, 1);
    setenv("EGPU_SHADOW_MIN_SIZE", "65536", 1);
    setenv("EGPU_SHADOW_STATS", "1", 1);

    void *mock_h = dlopen(mock_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(mock_h != NULL, "dlopen mock failed: %s", dlerror());
    MockIcdState *(*get_state)(void) = NULL;
    *(void **)&get_state = dlsym(mock_h, "mock_icd_get_state");
    CHECK(get_state != NULL, "dlsym mock_icd_get_state failed");
    MockIcdState *ms = get_state();

    void *shim_h = dlopen(shim_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(shim_h != NULL, "dlopen shim failed: %s", dlerror());

    PFN_vk_icdNegotiateLoaderICDInterfaceVersion negotiate = NULL;
    PFN_vk_icdGetInstanceProcAddr gipa = NULL;
    PFN_vk_icdGetPhysicalDeviceProcAddr gpdpa = NULL;
    *(void **)&negotiate = dlsym(shim_h, "vk_icdNegotiateLoaderICDInterfaceVersion");
    *(void **)&gipa = dlsym(shim_h, "vk_icdGetInstanceProcAddr");
    *(void **)&gpdpa = dlsym(shim_h, "vk_icdGetPhysicalDeviceProcAddr");
    CHECK(negotiate != NULL, "missing vk_icdNegotiateLoaderICDInterfaceVersion");
    CHECK(gipa != NULL, "missing vk_icdGetInstanceProcAddr");
    CHECK(gpdpa != NULL, "missing vk_icdGetPhysicalDeviceProcAddr");

    /* Exercise loader recursion in a fresh copy of pthread_once state. */
    pid_t child = fork();
    CHECK(child >= 0, "fork");
    if (!child) {
        setenv("EGPU_SHADOW_REAL_ICD", shim_path, 1);
        uint32_t version = 6;
        _exit(!gipa(NULL, "vkCreateInstance") &&
              negotiate(&version) == VK_ERROR_INITIALIZATION_FAILED ? 0 : 1);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0, "recursive ICD path accepted");
    CHECK((PFN_vk_icdGetInstanceProcAddr)gipa(NULL, "vkGetInstanceProcAddr") == gipa,
          "GIPA bypasses the shim");
    void (*step)(void) = (void (*)(void))dlsym(mock_h, "mock_step");
    CHECK(step, "mock_step");

    /* 1. Negotiate ICD interface & create instance/device */
    uint32_t ver = 7;
    CHECK(negotiate(&ver) == VK_SUCCESS, "negotiate failed");
    CHECK(ver == 6 && ms->negotiate_calls == 1, "negotiate forwarding mismatch: ver=%u calls=%u",
          ver, ms->negotiate_calls);

    PFN_vkCreateInstance pCreateInstance = (PFN_vkCreateInstance)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    CHECK(pCreateInstance != NULL, "missing vkCreateInstance");
    VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO };
    VkInstance inst = VK_NULL_HANDLE;
    CHECK(pCreateInstance(&ici, NULL, &inst) == VK_SUCCESS, "vkCreateInstance failed");

    CHECK(gpdpa(inst, "vkGetPhysicalDeviceMemoryProperties") != NULL,
          "vk_icdGetPhysicalDeviceProcAddr passthrough failed");

    PFN_vkEnumeratePhysicalDevices pEnumPhys =
        (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    uint32_t pcnt = 1;
    VkPhysicalDevice phys = VK_NULL_HANDLE;
    CHECK(pEnumPhys(inst, &pcnt, &phys) == VK_SUCCESS && pcnt == 1, "EnumeratePhysicalDevices failed");

    PFN_vkCreateDevice pCreateDevice = (PFN_vkCreateDevice)gipa(inst, "vkCreateDevice");
    float prio[] = { 1.0f, 1.0f };
    VkDeviceQueueCreateInfo qci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = 0,
        .queueCount = 2,
        .pQueuePriorities = prio,
    };
    VkDeviceCreateInfo dci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .queueCreateInfoCount = 1,
        .pQueueCreateInfos = &qci,
    };
    VkDevice dev = VK_NULL_HANDLE;
    PFN_vkDestroyInstance destroy_inst = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    VkInstance probe;
    CHECK(pCreateInstance(&ici, NULL, &probe) == VK_SUCCESS && probe != inst, "second instance");
    PFN_vkEnumeratePhysicalDeviceGroups groups =
        (PFN_vkEnumeratePhysicalDeviceGroups)gipa(probe, "vkEnumeratePhysicalDeviceGroupsKHR");
    VkPhysicalDeviceGroupProperties group = { .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GROUP_PROPERTIES };
    CHECK(groups(probe, &pcnt, &group) == VK_SUCCESS, "enumerate probe group");
    destroy_inst(probe, NULL);
    CHECK(pCreateDevice(group.physicalDevices[0], &dci, NULL, &dev) == VK_ERROR_INITIALIZATION_FAILED,
          "destroyed instance retained");
    CHECK(pCreateDevice(phys, &dci, NULL, &dev) == VK_SUCCESS, "vkCreateDevice failed");
    CHECK(ms->device_instance == inst && ms->saw_sync && ms->saw_timeline && !dci.pNext,
          "lost instance or failed to enable missing features");
    printf("PASS: instance_lifetime_features_and_loader_dispatch\n");

    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");
    CHECK(gdpa != NULL, "missing vkGetDeviceProcAddr");

    PFN_vkDestroyDevice pDestroyDevice = (PFN_vkDestroyDevice)gdpa(dev, "vkDestroyDevice");
    PFN_vkGetDeviceQueue pGetQueue = (PFN_vkGetDeviceQueue)gdpa(dev, "vkGetDeviceQueue");
    PFN_vkAllocateMemory pAlloc = (PFN_vkAllocateMemory)gdpa(dev, "vkAllocateMemory");
    PFN_vkFreeMemory pFree = (PFN_vkFreeMemory)gdpa(dev, "vkFreeMemory");
    PFN_vkMapMemory pMap = (PFN_vkMapMemory)gdpa(dev, "vkMapMemory");
    PFN_vkMapMemory2 pMap2 = (PFN_vkMapMemory2)gdpa(dev, "vkMapMemory2");
    PFN_vkUnmapMemory pUnmap = (PFN_vkUnmapMemory)gdpa(dev, "vkUnmapMemory");
    PFN_vkUnmapMemory2 pUnmap2 = (PFN_vkUnmapMemory2)gdpa(dev, "vkUnmapMemory2");
    PFN_vkFlushMappedMemoryRanges pFlush = (PFN_vkFlushMappedMemoryRanges)gdpa(dev, "vkFlushMappedMemoryRanges");
    PFN_vkInvalidateMappedMemoryRanges pInval =
        (PFN_vkInvalidateMappedMemoryRanges)gdpa(dev, "vkInvalidateMappedMemoryRanges");
    PFN_vkQueueSubmit pSubmit = (PFN_vkQueueSubmit)gdpa(dev, "vkQueueSubmit");
    PFN_vkQueueSubmit2 pSubmit2 = (PFN_vkQueueSubmit2)gdpa(dev, "vkQueueSubmit2");
    PFN_vkCreateCommandPool pCreatePool = (PFN_vkCreateCommandPool)gdpa(dev, "vkCreateCommandPool");
    PFN_vkAllocateCommandBuffers pAllocCbs = (PFN_vkAllocateCommandBuffers)gdpa(dev, "vkAllocateCommandBuffers");

    VkQueue app_q = VK_NULL_HANDLE;
    pGetQueue(dev, 0, 0, &app_q);
    CHECK(app_q != VK_NULL_HANDLE, "GetDeviceQueue failed");

    VkCommandPoolCreateInfo pci = { .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO };
    VkCommandPool app_pool = VK_NULL_HANDLE;
    CHECK(pCreatePool(dev, &pci, NULL, &app_pool) == VK_SUCCESS, "CreateCommandPool failed");
    VkCommandBufferAllocateInfo cbai = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = app_pool,
        .commandBufferCount = 1,
    };
    VkCommandBuffer dummy_cb = VK_NULL_HANDLE;
    CHECK(pAllocCbs(dev, &cbai, &dummy_cb) == VK_SUCCESS, "AllocateCommandBuffers failed");

    CHECK(pSubmit(NULL, 0, NULL, NULL) == VK_ERROR_INITIALIZATION_FAILED &&
          pSubmit2(NULL, 0, NULL, NULL) == VK_ERROR_INITIALIZATION_FAILED &&
          pAlloc(NULL, NULL, NULL, NULL) == VK_ERROR_INITIALIZATION_FAILED,
          "unknown device/queue dereference");

    /* 2. NGX/DLSS passthrough + DEVICE_LOCAL isolation (always runs) */
    CHECK(gdpa(dev, "vkCreateCuModuleNVX") != NULL, "NGX vkCreateCuModuleNVX passthrough failed");
    CHECK(gdpa(dev, "vkCmdCuLaunchKernelNVX") != NULL, "NGX vkCmdCuLaunchKernelNVX passthrough failed");

    /* Pure DEVICE_LOCAL VRAM must never be promoted or modified by upload-shadow */
    VkMemoryAllocateInfo vram_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = 256 * 1024,
        .memoryTypeIndex = 0,
    };
    VkDeviceMemory vram_isolated = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &vram_mai, NULL, &vram_isolated) == VK_SUCCESS, "DEVICE_LOCAL alloc failed");
    MockAlloc *vram_a = get_mock_alloc(ms, vram_isolated);
    CHECK(vram_a != NULL && vram_a->mtype == 0, "DEVICE_LOCAL alloc mtype wrong");
    for (size_t i = 0; i < vram_a->size; i += 4096)
        CHECK(vram_a->data[i] == 0xA5, "DEVICE_LOCAL VRAM poison altered unexpectedly");

    /* DEVICE_LOCAL | HOST_VISIBLE (BAR1/mtype 3) must pass through untouched */
    VkMemoryAllocateInfo bar1_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = 256 * 1024,
        .memoryTypeIndex = 3,
    };
    VkDeviceMemory bar1_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &bar1_mai, NULL, &bar1_mem) == VK_SUCCESS, "BAR1 alloc failed");
    MockAlloc *bar1_a = get_mock_alloc(ms, bar1_mem);
    CHECK(bar1_a != NULL && bar1_a->mtype == 3, "BAR1 mtype must stay 3");
    void *bar1_ptr = NULL;
    CHECK(pMap(dev, bar1_mem, 0, bar1_mai.allocationSize, 0, &bar1_ptr) == VK_SUCCESS, "BAR1 map failed");
    CHECK(bar1_ptr == bar1_a->data, "BAR1 mapping must point directly to real ICD memory");
    VkMappedMemoryRange bar1_rng = {
        .sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE,
        .memory = bar1_mem,
        .offset = 0,
        .size = VK_WHOLE_SIZE,
    };
    CHECK(pFlush(dev, 1, &bar1_rng) == VK_SUCCESS && ms->flush_pass_calls == 1,
          "non-shadow FlushMappedMemoryRanges must pass through");
    CHECK(pInval(dev, 1, &bar1_rng) == VK_SUCCESS && ms->invalidate_pass_calls == 1,
          "non-shadow InvalidateMappedMemoryRanges must pass through");
    pUnmap(dev, bar1_mem);
    pFree(dev, bar1_mem, NULL);

    /* Disqualifying pNext chains (NGX export, dedicated image, import fd/hostptr) & small alloc */
    VkMemoryAllocateInfo small_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = 16 * 1024,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory small_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &small_mai, NULL, &small_mem) == VK_SUCCESS, "small alloc failed");
    CHECK(get_mock_alloc(ms, small_mem)->mtype == 1, "small alloc (<64KB) must not be promoted");
    pFree(dev, small_mem, NULL);

    VkMemoryDedicatedAllocateInfo ded_img = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
        .image = (VkImage)(uintptr_t)0x1234,
    };
    VkMemoryAllocateInfo ded_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .pNext = &ded_img,
        .allocationSize = 256 * 1024,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory ded_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &ded_mai, NULL, &ded_mem) == VK_SUCCESS, "dedicated image alloc failed");
    CHECK(get_mock_alloc(ms, ded_mem)->mtype == 1, "dedicated image alloc must not be promoted");
    pFree(dev, ded_mem, NULL);

    ded_img.image = VK_NULL_HANDLE;
    ded_img.buffer = (VkBuffer)(uintptr_t)0x5678;
    CHECK(pAlloc(dev, &ded_mai, NULL, &ded_mem) == VK_SUCCESS &&
          get_mock_alloc(ms, ded_mem)->mtype == 1, "dedicated buffer promoted");
    pFree(dev, ded_mem, NULL);
    ded_mai.pNext = NULL;
    ded_mai.memoryTypeIndex = 2;
    CHECK(pAlloc(dev, &ded_mai, NULL, &ded_mem) == VK_SUCCESS &&
          get_mock_alloc(ms, ded_mem)->mtype == 2, "cached heap promoted");
    pFree(dev, ded_mem, NULL);

    VkExportMemoryAllocateInfo exp_info = {
        .sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO,
        .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT,
    };
    VkMemoryAllocateInfo exp_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .pNext = &exp_info,
        .allocationSize = 256 * 1024,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory exp_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &exp_mai, NULL, &exp_mem) == VK_SUCCESS, "export alloc failed");
    CHECK(get_mock_alloc(ms, exp_mem)->mtype == 1, "NGX/external export alloc must not be promoted");
    pFree(dev, exp_mem, NULL);

    printf("PASS: icd_negotiate_ngx_passthrough_and_device_local_isolation\n");

    PFN_vkDestroyCommandPool destroy_pool = (PFN_vkDestroyCommandPool)gdpa(dev, "vkDestroyCommandPool");
    int uffd_err = 0;
    if (!uffd_wp_async_available(&uffd_err)) {
        printf("SKIP: userfaultfd_subtests (errno=%d: %s)\n", uffd_err, strerror(uffd_err));
        pFree(dev, vram_isolated, NULL);
        destroy_pool(dev, app_pool, NULL);
        pDestroyDevice(dev, NULL);
        destroy_inst(inst, NULL);
        dlclose(shim_h);
        dlclose(mock_h);
        return 0;
    }

    CHECK(ms->req_calls == 1, "ring requirements not queried exactly once");
    ded_mai.memoryTypeIndex = 1;
    ded_mai.allocationSize = 65536 + 137;
    CHECK(pAlloc(dev, &ded_mai, NULL, &ded_mem) == VK_SUCCESS &&
          get_mock_alloc(ms, ded_mem)->size == 65536 + 4096 &&
          get_mock_alloc(ms, ded_mem)->mtype == 0, "unaligned private buffer");
    pFree(dev, ded_mem, NULL);
    ms->req_bits = 1 << 2;
    CHECK(pAlloc(dev, &ded_mai, NULL, &ded_mem) == VK_SUCCESS &&
          get_mock_alloc(ms, ded_mem)->mtype == 1, "incompatible VRAM type bound");
    pFree(dev, ded_mem, NULL);
    ms->req_bits = 15;
    printf("PASS: dedicated_cached_and_buffer_requirements\n");

    /* 3. First-touch full-page overwrite of 0xA5-poisoned VRAM */
    size_t buf_sz = (ps < 16384) ? (256 * 1024) : (16 * ps);
    VkMemoryAllocateInfo up_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = buf_sz,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory up_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &up_mai, NULL, &up_mem) == VK_SUCCESS, "upload alloc failed");
    MockAlloc *up_vram = get_mock_alloc(ms, up_mem);
    CHECK(up_vram != NULL && up_vram->mtype == 0,
          "eligible upload alloc must be promoted to VRAM mtype 0 (got %u)",
          up_vram ? up_vram->mtype : 99);
    CHECK(up_vram->data[0] == 0xA5 && up_vram->data[ps * 3 + 7] == 0xA5,
          "mock VRAM must start poisoned with 0xA5");

    uint8_t *up_ptr = NULL;
    CHECK(pMap(dev, up_mem, 0, buf_sz, 0, (void **)&up_ptr) == VK_SUCCESS && up_ptr != NULL,
          "upload map failed");
    CHECK(up_ptr != up_vram->data, "shadow pointer must be separate from VRAM");

    /* Shadow ranges must never be forwarded to the real ICD. */
    VkMappedMemoryRange sh_rng = {
        .sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE,
        .memory = up_mem,
        .offset = 0,
        .size = VK_WHOLE_SIZE,
    };
    uint32_t fl_before = ms->flush_pass_calls;
    uint32_t iv_before = ms->invalidate_pass_calls;
    CHECK(pFlush(dev, 1, &sh_rng) == VK_SUCCESS && ms->flush_pass_calls == fl_before,
          "shadow FlushMappedMemoryRanges should not forward");
    uint64_t m1 = 0x1122334455667788ULL;
    uint64_t m2 = 0xDEADBEEFCAFEBABEULL;
    memcpy(up_ptr + 16, &m1, sizeof(m1));
    memcpy(up_ptr + ps * 3 + 128, &m2, sizeof(m2));

    submit_app_q2(pSubmit2, app_q, dummy_cb);

    CHECK(ms->dma_submits == 1, "expected 1 DMA submit, got %u", ms->dma_submits);
    CHECK(ms->last_submit_bytes == 2 * ps,
          "first-touch must upload exactly 2 full pages (%zu B), got %llu B",
          2 * ps, (unsigned long long)ms->last_submit_bytes);
    CHECK(ms->app_waits_injected == 1, "expected timeline semaphore wait injected into QueueSubmit2");
    CHECK(!ms->timeline_wait_violated, "timeline semaphore ordering violated");

    /* Verify every single byte of touched pages 0 and 3 has ZERO 0xA5 poison left */
    for (size_t i = 0; i < ps; i++) {
        uint8_t expect = (i >= 16 && i < 24) ? ((const uint8_t *)&m1)[i - 16] : 0x00;
        CHECK(up_vram->data[i] == expect,
              "page 0 byte %zu mismatch: got 0x%02x expected 0x%02x", i, up_vram->data[i], expect);
    }
    for (size_t i = 0; i < ps; i++) {
        uint8_t expect = (i >= 128 && i < 136) ? ((const uint8_t *)&m2)[i - 128] : 0x00;
        CHECK(up_vram->data[ps * 3 + i] == expect,
              "page 3 byte %zu mismatch: got 0x%02x expected 0x%02x",
              i, up_vram->data[ps * 3 + i], expect);
    }
    /* Untouched page 1 remains untouched */
    CHECK(up_vram->data[ps + 42] == 0xA5, "untouched page 1 should not have been copied");
    /* Isolated DEVICE_LOCAL VRAM remains untouched */
    CHECK(vram_a->data[0] == 0xA5 && vram_a->data[ps] == 0xA5, "DEVICE_LOCAL alloc was corrupted");

    printf("PASS: first_touch_full_page_overwrite_of_0xA5_vram\n");

    /* 4. Sparse sub-page diff + coalescing (COPY_COALESCE_GAP=512) */
    uint64_t m3 = 0xFEEDFACE12345678ULL;
    memcpy(up_ptr + 256, &m3, sizeof(m3));
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->dma_submits == 2, "expected 2 DMA submits, got %u", ms->dma_submits);
    CHECK(ms->last_submit_regions == 1 && ms->last_submit_bytes == 8,
          "sparse 8B diff expected 1 region / 8B, got %u regions / %llu B",
          ms->last_submit_regions, (unsigned long long)ms->last_submit_bytes);
    CHECK(memcmp(up_vram->data + 256, &m3, sizeof(m3)) == 0, "sparse 8B update not in VRAM");

    /* Coalesce two writes separated by 248 bytes (<= 512B gap) into 1 copy */
    uint64_t c1 = 0xCAFEBABE00000001ULL;
    uint64_t c2 = 0xCAFEBABE00000002ULL;
    memcpy(up_ptr + 1024, &c1, sizeof(c1));
    memcpy(up_ptr + 1024 + 256, &c2, sizeof(c2));
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->last_submit_regions == 1,
          "writes 248B apart should coalesce into 1 region, got %u", ms->last_submit_regions);
    CHECK(ms->last_regions[0].dstOffset == 1024 && ms->last_regions[0].size == 264,
          "coalesced region expected off=1024 size=264, got off=%llu size=%llu",
          (unsigned long long)ms->last_regions[0].dstOffset,
          (unsigned long long)ms->last_regions[0].size);
    CHECK(memcmp(up_vram->data + 1024, &c1, sizeof(c1)) == 0 &&
          memcmp(up_vram->data + 1024 + 256, &c2, sizeof(c2)) == 0,
          "coalesced writes missing in VRAM");

    /* Two writes separated by > 512B gap stay separate sparse regions */
    uint64_t s1 = 0x0102030405060708ULL;
    uint64_t s2 = 0x1112131415161718ULL;
    memcpy(up_ptr + 64, &s1, sizeof(s1));
    memcpy(up_ptr + 2048, &s2, sizeof(s2));
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->last_submit_regions == 2 && ms->last_submit_bytes == 16,
          "disjoint sparse writes expected 2 regions / 16B, got %u / %llu B",
          ms->last_submit_regions, (unsigned long long)ms->last_submit_bytes);
    CHECK(memcmp(up_vram->data + 64, &s1, sizeof(s1)) == 0 &&
          memcmp(up_vram->data + 2048, &s2, sizeof(s2)) == 0,
          "disjoint sparse writes missing in VRAM");

    /* Clean submit: zero DMA work */
    uint32_t subs_before = ms->dma_submits;
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->dma_submits == subs_before, "clean submit should trigger 0 DMA submits");

    /* Unmap final scan + MapMemory2/UnmapMemory2 + legacy QueueSubmit */
    uint64_t u1 = 0x9988776655443322ULL;
    memcpy(up_ptr + 512, &u1, sizeof(u1));
    pUnmap(dev, up_mem);
    VkSubmitInfo leg_si = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1,
        .pCommandBuffers = &dummy_cb,
    };
    CHECK(pSubmit(app_q, 1, &leg_si, VK_NULL_HANDLE) == VK_SUCCESS, "legacy QueueSubmit failed");
    CHECK(memcmp(up_vram->data + 512, &u1, sizeof(u1)) == 0,
          "unmap final scan + legacy QueueSubmit missed update");

    VkMemoryMapInfo mmi = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_MAP_INFO,
        .memory = up_mem,
        .offset = 0,
        .size = buf_sz,
    };
    void *up_ptr2 = NULL;
#ifdef VK_EXT_map_memory_placed
    VkMemoryMapPlacedInfoEXT placed = { .sType = VK_STRUCTURE_TYPE_MEMORY_MAP_PLACED_INFO_EXT };
    mmi.flags = VK_MEMORY_MAP_PLACED_BIT_EXT;
    CHECK(pMap2(dev, &mmi, &up_ptr2) == VK_ERROR_MEMORY_MAP_FAILED, "placed flag ignored");
    mmi.flags = 0;
    mmi.pNext = &placed;
    CHECK(pMap2(dev, &mmi, &up_ptr2) == VK_ERROR_MEMORY_MAP_FAILED, "placed address ignored");
    mmi.pNext = NULL;
#endif
    CHECK(pMap2(dev, &mmi, &up_ptr2) == VK_SUCCESS && up_ptr2 == up_ptr, "MapMemory2 failed");
    uint64_t u2 = 0x5566778899AABBCCULL;
    memcpy((uint8_t *)up_ptr2 + 520, &u2, sizeof(u2));
    VkMemoryUnmapInfo mui = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_UNMAP_INFO,
        .memory = up_mem,
    };
    CHECK(pUnmap2(dev, &mui) == VK_SUCCESS, "UnmapMemory2 failed");
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(memcmp(up_vram->data + 520, &u2, sizeof(u2)) == 0, "MapMemory2/UnmapMemory2 missed update");

    printf("PASS: sparse_subpage_diff_and_coalescing\n");

    /* 5. RING_SIZE=256 wraparound with ring_waits=0 and wp_ioctls=0 */
    CHECK(pMap(dev, up_mem, 0, buf_sz, 0, (void **)&up_ptr) == VK_SUCCESS, "remap failed");
    for (uint32_t i = 0; i < 320; i++) {
        uint64_t v = 0x4200000000000000ULL | (uint64_t)i;
        memcpy(up_ptr + 384, &v, sizeof(v));
        submit_app_q2(pSubmit2, app_q, dummy_cb);
    }
    CHECK(ms->wait_semaphores_calls == 0,
          "expected ring_waits=0 (0 vkWaitSemaphores calls), got %u", ms->wait_semaphores_calls);
    CHECK(ms->get_counter_calls > 0, "expected vkGetSemaphoreCounterValue fast path to run");
    uint64_t last_ring_v = 0;
    memcpy(&last_ring_v, up_vram->data + 384, sizeof(last_ring_v));
    CHECK(last_ring_v == (0x4200000000000000ULL | 319ULL), "ring wraparound final data mismatch");
    /* Capture the ordinary upload interval before intentional readbacks and pressure. */
    if (getenv("EGPU_SHADOW_TEST_WAIT_STATS")) {
        struct timespec ts = { .tv_sec = 2, .tv_nsec = 50000000L };
        nanosleep(&ts, NULL);
        CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_SUCCESS, "stats submit");
    }

    /* Deliberately keep two DMA readers live on the same source page. */
    ms->defer = true;
    memset(up_ptr, 0x36, ps);
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_SUCCESS, "defer first");
    memset(up_ptr, 0xc9, ps);
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_SUCCESS, "defer second");
    CHECK(ms->pending_count == 2, "unexpected synchronous DMA");
    step();
    for (size_t i = 0; i < ps; i++)
        CHECK(up_vram->data[i] == 0x36, "in-flight snapshot overwritten at %zu", i);
    step();
    CHECK(!memcmp(up_vram->data, up_ptr, ps), "second snapshot mismatch");
    ms->defer = false;
    printf("PASS: deferred_dma_snapshot_isolation\n");

    VkCommandBufferSubmitInfo cmd = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_SUBMIT_INFO, .commandBuffer = dummy_cb,
    };
    VkSemaphoreSubmitInfo old_wait = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, .value = 17,
        .semaphore = (VkSemaphore)(uintptr_t)42, .stageMask = VK_PIPELINE_STAGE_2_COPY_BIT,
    };
    VkSubmitInfo2 multi[3];
    VkSubmitInfo legacy[3];
    VkPipelineStageFlags old_stage = VK_PIPELINE_STAGE_TRANSFER_BIT;
    VkTimelineSemaphoreSubmitInfo timeline = {
        .sType = VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO,
        .waitSemaphoreValueCount = 1, .pWaitSemaphoreValues = &old_wait.value,
    };
    for (int i = 0; i < 3; i++) {
        multi[i] = (VkSubmitInfo2){
            .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2, .commandBufferInfoCount = 1,
            .pCommandBufferInfos = &cmd, .waitSemaphoreInfoCount = 1, .pWaitSemaphoreInfos = &old_wait,
        };
        legacy[i] = leg_si;
        legacy[i].pNext = &timeline;
        legacy[i].waitSemaphoreCount = 1;
        legacy[i].pWaitSemaphores = &old_wait.semaphore;
        legacy[i].pWaitDstStageMask = &old_stage;
    }
    uint32_t before = ms->app_waits_injected;
    up_ptr[0]++;
    CHECK(pSubmit2(app_q, 3, multi, NULL) == VK_SUCCESS &&
          ms->app_waits_injected == before + 3 && !ms->timeline_wait_violated &&
          multi[1].waitSemaphoreInfoCount == 1, "multi-batch QueueSubmit2");
    before = ms->legacy_waits;
    up_ptr[0]++;
    CHECK(pSubmit(app_q, 3, legacy, NULL) == VK_SUCCESS && ms->legacy_waits == before + 3 &&
          timeline.waitSemaphoreValueCount == 1 && ms->barrier_calls, "multi-batch QueueSubmit");
    printf("PASS: multi_batch_waits_and_barriers\n");

    /* A partial invalidation on a fresh page must not consume an adjacent CPU edit. */
    sh_rng.offset = ps + 128;
    sh_rng.size = 64;
    up_vram->data[ps + 144] = 0x44;
    up_ptr[ps + 400] = 0x87;
    CHECK(pInval(dev, 1, &sh_rng) == VK_SUCCESS && ms->invalidate_pass_calls == iv_before &&
          up_ptr[ps + 144] == 0x44 && up_ptr[ps + 400] == 0x87 && !up_ptr[ps + 64],
          "partial reverse DMA");
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(up_vram->data[ps + 400] == 0x87 && up_vram->data[ps + 144] == 0x44,
          "partial invalidation lost dirty bytes");
    CHECK(ms->last_submit_bytes == ps && !up_vram->data[ps + 64],
          "changed partial readback suppressed first full upload");
    /* Exercise the identical-baseline shortcut with poison outside the range. */
    sh_rng.offset = 2 * ps + 128;
    memset(up_vram->data + sh_rng.offset, 0, sh_rng.size);
    CHECK(pInval(dev, 1, &sh_rng) == VK_SUCCESS, "unchanged partial readback");
    up_ptr[2 * ps + 400] = 0x17;
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_SUCCESS &&
          ms->last_submit_bytes == ps && !up_vram->data[2 * ps + 64] &&
          up_vram->data[2 * ps + 400] == 0x17, "partial readback marked unread bytes initialized");
    printf("PASS: partial_invalidate_preserves_first_touch\n");
    sh_rng.offset = 0;
    sh_rng.size = VK_WHOLE_SIZE;
    up_vram->data[92] = 0x53;
    CHECK(pInval(dev, 1, &sh_rng) == VK_SUCCESS && up_ptr[92] == 0x53, "full reverse DMA");
    before = ms->dma_submits;
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->dma_submits == before, "readback falsely uploaded");
    printf("PASS: invalidate_partial_and_full_readback\n");

    PFN_vkCreateBuffer create_buf = (PFN_vkCreateBuffer)gdpa(dev, "vkCreateBuffer");
    PFN_vkDestroyBuffer destroy_buf = (PFN_vkDestroyBuffer)gdpa(dev, "vkDestroyBuffer");
    PFN_vkBindBufferMemory bind_buf = (PFN_vkBindBufferMemory)gdpa(dev, "vkBindBufferMemory");
    PFN_vkBindBufferMemory2 bind_buf2 = (PFN_vkBindBufferMemory2)gdpa(dev, "vkBindBufferMemory2KHR");
    PFN_vkBindImageMemory bind_img = (PFN_vkBindImageMemory)gdpa(dev, "vkBindImageMemory");
    PFN_vkBindImageMemory2 bind_img2 = (PFN_vkBindImageMemory2)gdpa(dev, "vkBindImageMemory2KHR");
    PFN_vkQueueWaitIdle queue_idle = (PFN_vkQueueWaitIdle)gdpa(dev, "vkQueueWaitIdle");
    PFN_vkDeviceWaitIdle device_idle = (PFN_vkDeviceWaitIdle)gdpa(dev, "vkDeviceWaitIdle");
    PFN_vkWaitForFences wait_fences = (PFN_vkWaitForFences)gdpa(dev, "vkWaitForFences");
    PFN_vkWaitSemaphores wait_sems = (PFN_vkWaitSemaphores)gdpa(dev, "vkWaitSemaphoresKHR");
    const VkBufferUsageFlags usages[] = {
        VK_BUFFER_USAGE_TRANSFER_DST_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
        VK_BUFFER_USAGE_STORAGE_TEXEL_BUFFER_BIT, VK_BUFFER_USAGE_TRANSFORM_FEEDBACK_BUFFER_BIT_EXT,
        VK_BUFFER_USAGE_TRANSFORM_FEEDBACK_COUNTER_BUFFER_BIT_EXT,
        VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_STORAGE_BIT_KHR,
        VK_BUFFER_USAGE_VIDEO_DECODE_DST_BIT_KHR, VK_BUFFER_USAGE_VIDEO_ENCODE_DST_BIT_KHR,
        0, 0, VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT, VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
    };
    for (size_t i = 0; i < sizeof(usages) / sizeof(usages[0]); i++) {
        VkDeviceMemory mem;
        uint8_t *host;
        CHECK(pAlloc(dev, &up_mai, NULL, &mem) == VK_SUCCESS &&
              pMap(dev, mem, 0, buf_sz, 0, (void **)&host) == VK_SUCCESS, "readback map");
        uint8_t *gpu = get_mock_alloc(ms, mem)->data;
        VkBuffer buf = NULL;
        if (usages[i]) {
            VkBufferCreateInfo bci = {
                .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = buf_sz, .usage = usages[i],
            };
            CHECK(create_buf(dev, &bci, NULL, &buf) == VK_SUCCESS, "create buffer");
            VkBindBufferMemoryInfo bi = {
                .sType = VK_STRUCTURE_TYPE_BIND_BUFFER_MEMORY_INFO, .buffer = buf, .memory = mem,
            };
            CHECK((i % 2 ? bind_buf2(dev, 1, &bi) : bind_buf(dev, buf, mem, 0)) == VK_SUCCESS,
                  "bind buffer");
        } else {
            VkBindImageMemoryInfo bi = {
                .sType = VK_STRUCTURE_TYPE_BIND_IMAGE_MEMORY_INFO,
                .image = (VkImage)(uintptr_t)1, .memory = mem,
            };
            CHECK((i % 2 ? bind_img2(dev, 1, &bi) : bind_img(dev, bi.image, mem, 0)) == VK_SUCCESS,
                  "bind image");
        }
        host[8] = 7;
        VkFence fence = (VkFence)(uintptr_t)1;
        VkSemaphoreSubmitInfo signal = old_wait;
        signal.stageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT;
        VkSubmitInfo2 work = {
            .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2, .commandBufferInfoCount = 1,
            .pCommandBufferInfos = &cmd, .signalSemaphoreInfoCount = 1,
            .pSignalSemaphoreInfos = &signal,
        };
        CHECK(pSubmit2(app_q, 1, &work, fence) == VK_SUCCESS, "submit before readback");
        if (i == 1) {
            VkFence older = (VkFence)(uintptr_t)2;
            CHECK(wait_fences(dev, 1, &older, VK_TRUE, UINT64_MAX) == VK_SUCCESS, "older fence");
        }
        gpu[9] = 32;
        host[10] = 33;
        VkSemaphoreWaitInfo wi = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, .semaphoreCount = 1,
            .pSemaphores = &old_wait.semaphore, .pValues = &old_wait.value,
        };
        ms->fence_result = VK_TIMEOUT;
        CHECK(wait_fences(dev, 1, &fence, VK_TRUE, 0) == VK_TIMEOUT && !host[9], "premature readback");
        ms->fence_result = VK_SUCCESS;
        VkResult waited;
        switch (i % 4) {
        case 0: waited = queue_idle(app_q); break;
        case 1: waited = wait_fences(dev, 1, &fence, VK_TRUE, UINT64_MAX); break;
        case 2: waited = device_idle(dev); break;
        default: waited = wait_sems(dev, &wi, UINT64_MAX); break;
        }
        CHECK(waited == VK_SUCCESS && host[10] == 33, "wait lost pending CPU edit");
        if (usages[i] == VK_BUFFER_USAGE_TRANSFER_SRC_BIT) {
            CHECK(host[9] == 0, "read-only binding read back");
        } else {
            CHECK(host[9] == 32, "missing coherent readback case %zu", i);
            before = ms->dma_submits;
            CHECK(device_idle(dev) == VK_SUCCESS && ms->dma_submits == before, "redundant readback");
            host[11] = 34;
            CHECK(pSubmit(app_q, 1, &leg_si, NULL) == VK_SUCCESS &&
                  gpu[9] == 32 && gpu[10] == 33 && gpu[11] == 34, "same-page GPU byte lost");
            pUnmap(dev, mem);
            gpu[45] = 123;
            before = ms->dma_submits;
            CHECK(queue_idle(app_q) == VK_SUCCESS && ms->dma_submits == before, "unmapped readback");
            CHECK(pMap(dev, mem, 0, buf_sz, 0, (void **)&host) == VK_SUCCESS &&
                  host[45] == 123, "remap missed GPU data");
        }
        if (buf) destroy_buf(dev, buf, NULL);
        pUnmap(dev, mem);
        pFree(dev, mem, NULL);
    }
    printf("PASS: coherent_binding_waits_and_remap\n");

    /* Exercise initialization before a first GPU write, without a host wait
     * between that write and the first CPU edit on the same page. */
    VkMemoryAllocateInfo odd = up_mai;
    odd.allocationSize += 137;
    VkDeviceMemory writable;
    CHECK(pAlloc(dev, &odd, NULL, &writable) == VK_SUCCESS, "writable allocation");
    uint8_t *gpu = get_mock_alloc(ms, writable)->data, *host;
    VkBufferCreateInfo bda_ci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = buf_sz,
        .usage = VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
    };
    VkBuffer bda;
    CHECK(create_buf(dev, &bda_ci, NULL, &bda) == VK_SUCCESS &&
          bind_buf(dev, bda, writable, 0) == VK_SUCCESS, "device address bind");
    CHECK(pMap(dev, writable, 0, VK_WHOLE_SIZE, 0, (void **)&host) == VK_SUCCESS, "writable map");
    before = ms->zero_fills;
    ms->fail_dma = true;
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_ERROR_DEVICE_LOST &&
          gpu[0] == 0xa5, "failed initialization committed");
    ms->fail_dma = false;
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_SUCCESS &&
          ms->zero_fills == before + 1 && !gpu[0] && !gpu[odd.allocationSize - 1],
          "allocation did not retry one contiguous fill");
    memset(gpu, 0x91, ps / 2);
    memset(host + ps / 2, 0x37, ps / 2);
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_SUCCESS &&
          ms->last_submit_bytes == ps / 2, "writable first edit widened");
    for (size_t i = 0; i < ps; i++)
        CHECK(gpu[i] == (i < ps / 2 ? 0x91 : 0x37), "shared page lost byte %zu", i);
    CHECK(queue_idle(app_q) == VK_SUCCESS && !memcmp(host, gpu, ps), "BDA readback");
    printf("PASS: writable_zero_fill_and_device_address_readback\n");

    VkQueue second_q;
    pGetQueue(dev, 0, 1, &second_q);
    VkMappedMemoryRange whole = {
        .sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, .memory = writable, .size = VK_WHOLE_SIZE,
    };
    for (int remap = 0; remap < 2; remap++) {
        CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_SUCCESS &&
              submit_app_q2(pSubmit2, second_q, dummy_cb) == VK_SUCCESS, "two queue submit");
        gpu[0] = 50 + remap;
        CHECK(queue_idle(app_q) == VK_SUCCESS && host[0] == gpu[0], "first queue wait");
        if (remap) {
            pUnmap(dev, writable);
            CHECK(pMap(dev, writable, 0, VK_WHOLE_SIZE, 0, (void **)&host) == VK_SUCCESS, "remap");
        } else {
            CHECK(pInval(dev, 1, &whole) == VK_SUCCESS, "whole invalidate");
        }
        gpu[1] = 60 + remap;
        CHECK(queue_idle(second_q) == VK_SUCCESS && host[1] == gpu[1],
              "second queue forgotten after %s", remap ? "remap" : "invalidate");
    }
    printf("PASS: pending_queue_survives_invalidate_and_remap\n");

    PFN_vkGetFenceStatus status_fn = (PFN_vkGetFenceStatus)gdpa(dev, "vkGetFenceStatus");
    VkFence polled = (VkFence)(uintptr_t)8;
    CHECK(status_fn && pSubmit(app_q, 1, &leg_si, polled) == VK_SUCCESS, "poll submit");
    gpu[2] = 62;
    ms->fence_result = VK_NOT_READY;
    before = ms->dma_submits;
    CHECK(status_fn(dev, polled) == VK_NOT_READY && ms->dma_submits == before &&
          host[2] != gpu[2], "not-ready fence read back");
    ms->fence_result = VK_SUCCESS;
    CHECK(status_fn(dev, polled) == VK_SUCCESS && host[2] == gpu[2], "fence poll missed write");

    VkSemaphoreSubmitInfo sig = old_wait;
    sig.stageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT;
    VkSubmitInfo2 work = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2, .commandBufferInfoCount = 1,
        .pCommandBufferInfos = &cmd, .signalSemaphoreInfoCount = 1, .pSignalSemaphoreInfos = &sig,
    };
    const char *poll_names[] = { "vkGetSemaphoreCounterValue", "vkGetSemaphoreCounterValueKHR" };
    for (size_t i = 0; i < 2; i++) {
        PFN_vkGetSemaphoreCounterValue poll = (PFN_vkGetSemaphoreCounterValue)gdpa(dev, poll_names[i]);
        sig.value += 3;
        CHECK(poll && pSubmit2(app_q, 1, &work, NULL) == VK_SUCCESS, "timeline submit");
        uint64_t observed = 0;
        ms->app_counter = sig.value - 1;
        CHECK(poll(dev, sig.semaphore, &observed) == VK_SUCCESS &&
              observed == ms->app_counter, "lower counter poll");
        gpu[3] = 70 + i;
        ms->app_counter = sig.value + i;
        CHECK(poll(dev, sig.semaphore, &observed) == VK_SUCCESS && observed == ms->app_counter &&
              host[3] == gpu[3], "%s missed write", poll_names[i]);
        before = ms->dma_submits;
        CHECK(poll(dev, sig.semaphore, &observed) == VK_SUCCESS &&
              ms->dma_submits == before, "completed poll did not retire queue");
    }
    printf("PASS: fence_and_timeline_poll_readback\n");
    destroy_buf(dev, bda, NULL);
    pUnmap(dev, writable);
    pFree(dev, writable, NULL);

    up_ptr[11]++;
    ms->fail_dma = true;
    before = ms->app_submits;
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_ERROR_DEVICE_LOST &&
          ms->app_submits == before, "failed DMA not propagated");
    uint64_t failed = ms->failed_signal, failed_off = ms->failed_offset;
    CHECK(pSubmit(app_q, 1, &leg_si, NULL) == VK_ERROR_DEVICE_LOST &&
          ms->failed_signal == failed && ms->failed_offset == failed_off, "failure advanced slot");
    ms->fail_dma = false;
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_SUCCESS && ms->last_signal == failed &&
          ms->last_regions[0].srcOffset == failed_off && up_ptr[11] == up_vram->data[11],
          "retry lost snapshot");
    ms->fail_dma = true;
    up_ptr[18]++;
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_ERROR_DEVICE_LOST, "cleanup failure");
    ms->fail_dma = false;
    before = ms->wait_semaphores_calls;
    pUnmap(dev, up_mem);
    pFree(dev, up_mem, NULL);
    CHECK(ms->wait_semaphores_calls == before, "cleanup waited for failed submit");
    printf("PASS: dma_failure_rollback_and_cleanup\n");

    printf("PASS: ring_wraparound_ring_waits_0\n");

    /* 6. Concurrent writer stress + concurrent alloc/free churn */
    size_t stress_sz = 40 * ps;
    if (stress_sz < 512 * 1024) stress_sz = 512 * 1024;
    VkMemoryAllocateInfo st_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = stress_sz,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory st_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &st_mai, NULL, &st_mem) == VK_SUCCESS, "stress alloc failed");
    MockAlloc *st_vram = get_mock_alloc(ms, st_mem);
    CHECK(st_vram != NULL && st_vram->mtype == 0, "stress alloc not promoted");
    uint8_t *st_ptr = NULL;
    CHECK(pMap(dev, st_mem, 0, stress_sz, 0, (void **)&st_ptr) == VK_SUCCESS, "stress map failed");

    _Atomic bool stop_flag = false;
    pthread_t writers[4];
    WriterArg wargs[4];
    for (int t = 0; t < 4; t++) {
        wargs[t] = (WriterArg){
            .base = st_ptr,
            .page_size = ps,
            .tid = t,
            .iterations = 400,
            .stop = &stop_flag,
        };
        CHECK(pthread_create(&writers[t], NULL, writer_thread, &wargs[t]) == 0,
              "pthread_create writer %d failed", t);
    }

    pthread_t churn_thr;
    ChurnArg carg = {
        .dev = dev,
        .alloc_mem = pAlloc,
        .map_mem = pMap,
        .unmap_mem = pUnmap,
        .free_mem = pFree,
        .stop = &stop_flag,
        .failures = 0,
    };
    CHECK(pthread_create(&churn_thr, NULL, alloc_churn_thread, &carg) == 0,
          "pthread_create churn failed");

    for (int s = 0; s < 200; s++) {
        submit_app_q2(pSubmit2, app_q, dummy_cb);
        usleep(100);
    }
    for (int t = 0; t < 4; t++) pthread_join(writers[t], NULL);
    atomic_store(&stop_flag, true);
    pthread_join(churn_thr, NULL);
    CHECK(atomic_load(&carg.failures) == 0, "concurrent alloc/free churn had failures");

    /* Final drain submit after writers quiesce must capture 100% of final state */
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    for (int t = 0; t < 4; t++) {
        for (int p = 0; p < 8; p++) {
            size_t page_idx = (size_t)(t * 8 + p);
            uint64_t expect = ((uint64_t)t << 48) | ((uint64_t)p << 32) | 400ULL;
            uint64_t got_a = 0, got_b = 0;
            memcpy(&got_a, st_vram->data + page_idx * ps + 64, sizeof(got_a));
            memcpy(&got_b, st_vram->data + page_idx * ps + ps - 64, sizeof(got_b));
            CHECK(got_a == expect && got_b == expect,
                  "concurrent stress lost write on t=%d p=%d: got %llx/%llx want %llx",
                  t, p, (unsigned long long)got_a, (unsigned long long)got_b,
                  (unsigned long long)expect);
        }
        uint64_t sexpect = 0xAA00000000000000ULL | ((uint64_t)t << 32) | 400ULL;
        uint64_t sgot = 0;
        memcpy(&sgot, st_vram->data + 32 * ps + (size_t)t * 128, sizeof(sgot));
        CHECK(sgot == sexpect, "concurrent shared-page stripe t=%d mismatch: got %llx want %llx",
              t, (unsigned long long)sgot, (unsigned long long)sexpect);
    }
    pUnmap(dev, st_mem);
    pFree(dev, st_mem, NULL);

    printf("PASS: concurrent_writer_stress\n");

    /* 7. 64 MiB lazy allocation latency < 5 ms */
    ms->poison_vram = false;
    const size_t BIG_SZ = 64 * 1024 * 1024;
    VkMemoryAllocateInfo big_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = BIG_SZ,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory big_mem = VK_NULL_HANDLE;
    uint8_t *big_ptr = NULL;

    double t0 = now_ms();
    CHECK(pAlloc(dev, &big_mai, NULL, &big_mem) == VK_SUCCESS, "64MiB alloc failed");
    CHECK(pMap(dev, big_mem, 0, BIG_SZ, 0, (void **)&big_ptr) == VK_SUCCESS && big_ptr != NULL,
          "64MiB map failed");
    double alloc_ms = now_ms() - t0;

    MockAlloc *big_vram = get_mock_alloc(ms, big_mem);
    CHECK(big_vram != NULL && big_vram->mtype == 0, "64MiB alloc not promoted");
    CHECK(alloc_ms < 5.0, "64MiB lazy alloc+map took %.3f ms (limit < 5.0 ms)", alloc_ms);

    /* Touch 1 single page in the middle of 64 MiB; only 1 page should be copied */
    size_t mid_off = 32 * 1024 * 1024;
    uint64_t big_magic = 0x13579BDF2468ACE0ULL;
    memcpy(big_ptr + mid_off + 32, &big_magic, sizeof(big_magic));
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->last_submit_bytes == ps,
          "64MiB single-page touch copied %llu B, expected %zu B",
          (unsigned long long)ms->last_submit_bytes, ps);
    CHECK(memcmp(big_vram->data + mid_off + 32, &big_magic, sizeof(big_magic)) == 0,
          "64MiB single-page data mismatch in VRAM");

    /* More bytes than the staging ring, with the oldest copies still live. */
    before = ms->wait_semaphores_calls;
    ms->defer = true;
    for (size_t i = 0; i < BIG_SZ; i += ps) memset(big_ptr + i, (int)(i / ps + 1), ps);
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_SUCCESS, "large upload failed");
    CHECK(ms->wait_semaphores_calls > before && ms->pending_count, "no ring pressure");
    while (ms->pending_count) step();
    ms->defer = false;
    CHECK(!memcmp(big_ptr, big_vram->data, BIG_SZ), "ring wrap corrupted upload");
    big_vram->data[0] ^= 1;
    big_vram->data[BIG_SZ - 1] ^= 1;
    sh_rng.memory = big_mem;
    CHECK(pInval(dev, 1, &sh_rng) == VK_SUCCESS && !memcmp(big_ptr, big_vram->data, BIG_SZ),
          "chunked reverse DMA");
    before = ms->dma_submits;
    CHECK(submit_app_q2(pSubmit2, app_q, dummy_cb) == VK_SUCCESS &&
          ms->dma_submits == before, "large readback redirtied");
    printf("PASS: ring_pressure_and_chunked_readback\n");

    pUnmap(dev, big_mem);
    pFree(dev, big_mem, NULL);
    ms->poison_vram = true;

    printf("PASS: lazy_64mib_alloc_latency (%.3f ms < 5.0 ms)\n", alloc_ms);

    /* Final DEVICE_LOCAL isolation check */
    CHECK(vram_a->data[0] == 0xA5 && vram_a->data[vram_a->size - 1] == 0xA5,
          "DEVICE_LOCAL VRAM isolation broken at end of suite");
    pFree(dev, vram_isolated, NULL);
    destroy_pool(dev, app_pool, NULL);
    pDestroyDevice(dev, NULL);

    qci.queueCount = 1;
    VkPhysicalDeviceVulkan13Features v13 = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES,
    };
    VkPhysicalDeviceVulkan12Features v12 = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES, .pNext = &v13,
        .timelineSemaphore = VK_TRUE,
    };
    for (int i = 0; i < 4; i++) {
        ms->no_queue2 = ms->no_sync = i == 0;
        ms->no_timeline = i == 1;
        dci.pNext = i == 2 ? &v12 : NULL;
        ms->req_bits = i == 3 ? 1 : 15;
        CHECK(pCreateDevice(phys, &dci, NULL, &dev) == VK_SUCCESS, "feature fallback device");
        CHECK(i == 3 || ms->queue_total == 1, "private queue reserved without features");
        CHECK(pAlloc(dev, &up_mai, NULL, &up_mem) == VK_SUCCESS &&
              get_mock_alloc(ms, up_mem)->mtype == 1, "unsafe promotion case %d", i);
        if (ms->no_queue2) {
            CHECK(!gdpa(dev, "vkGetDeviceQueue2"), "missing GetDeviceQueue2 exposed");
            ms->no_queue2 = false;
            PFN_vkGetDeviceQueue2 queue2 = (PFN_vkGetDeviceQueue2)gipa(inst, "vkGetDeviceQueue2");
            queue2(dev, NULL, &app_q);
            CHECK(!app_q, "missing GetDeviceQueue2 not guarded");
        }
        pFree(dev, up_mem, NULL);
        pDestroyDevice(dev, NULL);
    }
    v13.synchronization2 = VK_TRUE;
    dci.pNext = &v12;
    ms->req_bits = 15;
    qci.queueFamilyIndex = 1;
    qci.flags = VK_DEVICE_QUEUE_CREATE_PROTECTED_BIT;
    CHECK(pCreateDevice(phys, &dci, NULL, &dev) == VK_SUCCESS && ms->dma_family == 0 &&
          !ms->saw_timeline && !ms->saw_sync, "protected queue selected or duplicate features");
    pDestroyDevice(dev, NULL);
    printf("PASS: unsupported_features_protected_queue_and_optional_dispatch\n");

    setenv("EGPU_SHADOW_ASSUME_RO_STORAGE", "1", 1);
    qci.queueFamilyIndex = 0;
    qci.flags = 0;
    float priorities[100] = {0};
    qci.queueCount = 100;
    qci.pQueuePriorities = priorities;
    CHECK(pCreateDevice(phys, &dci, NULL, &dev) == VK_SUCCESS, "RO storage device");
    for (uint32_t i = 0; i < 100; i++) {
        pGetQueue(dev, 0, i, &app_q);
        CHECK(pSubmit2(app_q, 0, NULL, NULL) == VK_SUCCESS, "untracked queue %u", i);
    }
    CHECK(pAlloc(dev, &up_mai, NULL, &up_mem) == VK_SUCCESS &&
          pMap(dev, up_mem, 0, buf_sz, 0, (void **)&up_ptr) == VK_SUCCESS, "RO storage memory");
    VkBufferCreateInfo ro_ci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = buf_sz,
        .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
    };
    VkBuffer ro_buf;
    CHECK(create_buf(dev, &ro_ci, NULL, &ro_buf) == VK_SUCCESS &&
          bind_buf(dev, ro_buf, up_mem, 0) == VK_SUCCESS, "RO storage bind");
    before = ms->dma_submits;
    CHECK(submit_app_q2(pSubmit2, app_q, (VkCommandBuffer)(uintptr_t)1) == VK_SUCCESS &&
          device_idle(dev) == VK_SUCCESS && ms->dma_submits == before, "RO storage read back");
    destroy_buf(dev, ro_buf, NULL);
#ifdef VK_KHR_maintenance5
    VkBufferUsageFlags2CreateInfoKHR flags2 = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_USAGE_FLAGS_2_CREATE_INFO_KHR,
        .usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
    };
    ro_ci.pNext = &flags2;
    CHECK(create_buf(dev, &ro_ci, NULL, &ro_buf) == VK_SUCCESS &&
          bind_buf(dev, ro_buf, up_mem, 0) == VK_SUCCESS, "usage2 bind");
    CHECK(submit_app_q2(pSubmit2, app_q, (VkCommandBuffer)(uintptr_t)1) == VK_SUCCESS,
          "usage2 submit");
    get_mock_alloc(ms, up_mem)->data[89] = 19;
    CHECK(device_idle(dev) == VK_SUCCESS && up_ptr[89] == 19, "usage2 write flag ignored");
    destroy_buf(dev, ro_buf, NULL);
#endif
    pUnmap(dev, up_mem);
    pFree(dev, up_mem, NULL);

    /* The storage opt-out must not hide device-address writes. Bind after
     * an upload, leaving two disjoint holes around the initialized page. */
    CHECK(pAlloc(dev, &up_mai, NULL, &writable) == VK_SUCCESS &&
          pMap(dev, writable, 0, buf_sz, 0, (void **)&host) == VK_SUCCESS, "late binding map");
    gpu = get_mock_alloc(ms, writable)->data;
    host[ps] = 0x67;
    pUnmap(dev, writable);
    CHECK(submit_app_q2(pSubmit2, app_q, (VkCommandBuffer)(uintptr_t)1) == VK_SUCCESS &&
          gpu[ps] == 0x67 && gpu[0] == 0xa5, "upload before writable binding");
    bda_ci.usage |= VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
    before = ms->zero_fills;
    CHECK(create_buf(dev, &bda_ci, NULL, &bda) == VK_SUCCESS &&
          bind_buf(dev, bda, writable, 0) == VK_SUCCESS &&
          submit_app_q2(pSubmit2, app_q, (VkCommandBuffer)(uintptr_t)1) == VK_SUCCESS &&
          ms->zero_fills == before + 2 && !gpu[0] && gpu[ps] == 0x67 && !gpu[2 * ps],
          "unmapped writable initialization missed holes or erased upload");
    gpu[0] = 0x56;
    CHECK(device_idle(dev) == VK_SUCCESS &&
          pMap(dev, writable, 0, buf_sz, 0, (void **)&host) == VK_SUCCESS &&
          host[0] == 0x56, "storage opt-out suppressed BDA readback");
    destroy_buf(dev, bda, NULL);
    pUnmap(dev, writable);
    pFree(dev, writable, NULL);
    pDestroyDevice(dev, NULL);

    /* EGPU_SHADOW_ASSUME_RO_UPLOAD=1: skip readback for STORAGE_BUFFER and
     * SHADER_DEVICE_ADDRESS upload heaps, while still reading back TRANSFER_DST. */
    {
        unsetenv("EGPU_SHADOW_ASSUME_RO_STORAGE");
        setenv("EGPU_SHADOW_ASSUME_RO_UPLOAD", "1", 1);
        qci.queueCount = 1;
        CHECK(pCreateDevice(phys, &dci, NULL, &dev) == VK_SUCCESS, "RO upload device");
        pGetQueue(dev, 0, 0, &app_q);
        CHECK(pAlloc(dev, &up_mai, NULL, &up_mem) == VK_SUCCESS &&
              pMap(dev, up_mem, 0, buf_sz, 0, (void **)&up_ptr) == VK_SUCCESS, "RO upload memory");
        VkBufferCreateInfo ro_up_ci = {
            .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = buf_sz,
            .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
        };
        CHECK(create_buf(dev, &ro_up_ci, NULL, &ro_buf) == VK_SUCCESS &&
              bind_buf(dev, ro_buf, up_mem, 0) == VK_SUCCESS, "RO upload BDA+SSBO bind");
        before = ms->dma_submits;
        CHECK(submit_app_q2(pSubmit2, app_q, (VkCommandBuffer)(uintptr_t)1) == VK_SUCCESS &&
              device_idle(dev) == VK_SUCCESS && ms->dma_submits == before,
              "RO upload unexpectedly triggered readback on BDA+SSBO");
        destroy_buf(dev, ro_buf, NULL);

        /* TRANSFER_DST also skips readback under ASSUME_RO_UPLOAD=1 (vkd3d-proton
         * sets TRANSFER_DST on D3D12_HEAP_TYPE_UPLOAD buffers). */
        VkBufferCreateInfo xfer_dst_ci = {
            .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = buf_sz,
            .usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_STORAGE_TEXEL_BUFFER_BIT,
        };
        CHECK(create_buf(dev, &xfer_dst_ci, NULL, &ro_buf) == VK_SUCCESS &&
              bind_buf(dev, ro_buf, up_mem, 0) == VK_SUCCESS,
              "RO upload TRANSFER_DST bind");
        before = ms->dma_submits;
        CHECK(submit_app_q2(pSubmit2, app_q, (VkCommandBuffer)(uintptr_t)1) == VK_SUCCESS &&
              device_idle(dev) == VK_SUCCESS && ms->dma_submits == before,
              "RO upload unexpectedly triggered readback on TRANSFER_DST");
        destroy_buf(dev, ro_buf, NULL);
        pUnmap(dev, up_mem);
        pFree(dev, up_mem, NULL);

        /* 2 MiB THP alignment after a small unaligned allocation (forces middle span split). */
        VkDeviceMemory thp_small = VK_NULL_HANDLE, thp_big = VK_NULL_HANDLE;
        uint8_t *thp_ptr = NULL;
        VkMemoryAllocateInfo thp_mai = {
            .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
            .allocationSize = 4ULL << 20,
            .memoryTypeIndex = 1,
        };
        CHECK(pAlloc(dev, &up_mai, NULL, &thp_small) == VK_SUCCESS &&
              pAlloc(dev, &thp_mai, NULL, &thp_big) == VK_SUCCESS &&
              pMap(dev, thp_big, 0, thp_mai.allocationSize, 0, (void **)&thp_ptr) == VK_SUCCESS,
              "2 MiB arena split alloc");
        CHECK((((uintptr_t)thp_ptr) & ((2ULL << 20) - 1)) == 0,
              "2 MiB allocation not 2 MiB aligned: %p", (void *)thp_ptr);

        /* >512 disjoint dirty ranges fit in a single DMA submit now that MAX_COPIES=4096. */
        thp_ptr[0] = 0x11;
        CHECK(submit_app_q2(pSubmit2, app_q, (VkCommandBuffer)(uintptr_t)1) == VK_SUCCESS,
              "prime thp_big first touch");
        for (size_t k = 0; k < 600; k++) {
            size_t off = k * 1024 + 7;
            if (off < thp_mai.allocationSize) thp_ptr[off] = (uint8_t)(k ^ 0x5a);
        }
        before = ms->dma_submits;
        CHECK(submit_app_q2(pSubmit2, app_q, (VkCommandBuffer)(uintptr_t)1) == VK_SUCCESS,
              "submit 600 disjoint copies");
        CHECK(ms->dma_submits == before + 1,
              "expected 1 DMA submit for 600 disjoint copies, got %u",
              (unsigned)(ms->dma_submits - before));
        uint8_t *thp_gpu = get_mock_alloc(ms, thp_big)->data;
        for (size_t k = 0; k < 600; k++) {
            size_t off = k * 1024 + 7;
            CHECK(thp_gpu[off] == (uint8_t)(k ^ 0x5a), "thp_big mismatch at %zu", off);
        }
        pUnmap(dev, thp_big);
        pFree(dev, thp_big, NULL);
        pFree(dev, thp_small, NULL);
        unsetenv("EGPU_SHADOW_ASSUME_RO_UPLOAD");
        printf("PASS: assume_ro_upload_thp_align_and_max_copies\n");
    }

    pDestroyDevice(dev, NULL);
    destroy_inst(inst, NULL);
    for (int i = 0; i < MOCK_MAX_ALLOCS; i++)
        CHECK(!ms->allocs[i].in_use, "leaked allocation %d", i);
    dlclose(shim_h);
    dlclose(mock_h);

    printf("ALL_TESTS_PASSED\n");
    return 0;
}
#endif
