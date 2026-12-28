# Aurora eGPU Vulkan Upload-Shadow Shim

Vulkan ICD shim (`libvk_egpu_upload_shadow.so`) for discrete NVIDIA eGPUs
attached over Thunderbolt / USB4.

## Why

On Thunderbolt / USB4 eGPUs, uncached CPU writes to `HOST_VISIBLE` upload
buffers and repeated GPU reads of host-resident upload heaps across the PCIe
tunnel add substantial latency and throttle GPU utilization.

This shim transparently promotes eligible `HOST_VISIBLE | HOST_COHERENT`
(non-cached, non-`DEVICE_LOCAL`) allocations of at least `EGPU_SHADOW_MIN_SIZE`
bytes into `DEVICE_LOCAL` VRAM. Each promoted allocation has a lazy CPU mapping
and a separate anonymous diff baseline. The baseline is never a DMA source.

- A live one-page probe checks `UFFD_FEATURE_WP_ASYNC` and `PAGEMAP_SCAN`.
  The kernel reports dirty pages and rearms write protection in one scan over
  the active part of a 4 GiB arena. Ordinary uploads need no separate
  `UFFDIO_WRITEPROTECT` call.
- On upload-only heaps the first CPU write uploads a full page. Subsequent
  scans compare 64-byte blocks with ARM64 NEON or 64-bit words and can bridge
  gaps up to 512 bytes. Before the first submit with a writable binding, the
  private queue zero-fills runs of untouched pages. Later uploads use exact
  byte ranges to preserve adjacent GPU writes.
- A device owns one persistently mapped 32 MiB coherent, cached staging ring.
  A private transfer queue uses 256 command buffers and a timeline semaphore.
  Each upload batch reserves at most 16 MiB. Its bytes stay immutable until
  the corresponding timeline signal completes.
- Each command-bearing batch in either submit API waits for the upload.
  Legacy extension chains that cannot safely accept another semaphore use
  one host wait before the entire submission.

Dedicated buffer and image allocations, external/import/export memory,
cached readback heaps and `DEVICE_LOCAL` allocations (including NGX/DLSS)
pass through. The shim checks the private buffers' memory requirements.
Promotion stays off when the scan probe fails, a private unprotected queue
is unavailable, or timeline semaphores or synchronization2 cannot be enabled.
Missing supported features are added to a private copy of the create chain.
Explicitly disabled features are respected.

## Coherent readback

Strict readback is on by default. Images and potentially GPU-writable buffers
mark their backing allocation for readback. This includes transfer destinations,
buffers with shader device addresses, storage buffers and texel buffers,
transform feedback, acceleration structure storage and video destinations.
Successful fence, semaphore, queue-idle and device-idle waits refresh mapped
allocations with synchronous reverse DMA. Successful `vkGetFenceStatus` and
`vkGetSemaphoreCounterValue` (including KHR) polls also refresh pending writes.
A queue stays pending until its tracked completion is covered. Unmapped
allocations refresh on remap. An explicit
`vkInvalidateMappedMemoryRanges` refreshes just the requested bytes.
The shim merges pending CPU edits, refreshes the diff baseline and rearms
write protection. Placed maps of promoted allocations fail with
`VK_ERROR_MEMORY_MAP_FAILED`.

Tracking is conservative at allocation granularity. Applications must still
synchronize access to the same bytes. Wait for completion or check the
polled fence or timeline value before reading GPU results. Large writable
heaps can make waits and polls expensive. Only use
`EGPU_SHADOW_ASSUME_RO_STORAGE=1` for verified read-only storage bindings,
such as SRV-only upload buffers. Check the actual Vulkan usage flags first.
Transfer destinations and shader device addresses always enable readback.
[vkd3d-proton's common buffer usage mask](https://github.com/HansKristian-Work/vkd3d-proton/blob/master/libs/vkd3d/resource.c#L169-L220)
also requests transfer destination and storage texel usage, which still
require readback with this setting.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `EGPU_SHADOW_REAL_ICD` | Auto-detected `libGLX_nvidia.so.0` | Path to the real NVIDIA Vulkan ICD library to wrap. Tries the loader search path, `/usr/lib64`, `/usr/lib/aarch64-linux-gnu`, `/usr/lib`, then `/opt/nvidia-620/lib`. |
| `EGPU_SHADOW_ASSUME_RO_STORAGE` | `0` | Set to `1` to ignore only `STORAGE_BUFFER` when deciding whether a binding can receive GPU writes. |
| `EGPU_SHADOW_ASSUME_RO_UPLOAD` | `0` | Set to `1` for D3D12/`vkd3d-proton` workloads where all promoted `DEVICE_LOCAL | HOST_VISIBLE` upload-heap allocations are CPU-write / GPU-read only (skips writable-binding tracking and reverse readback even when translation layers set `TRANSFER_DST`, `STORAGE_BUFFER`, or `SHADER_DEVICE_ADDRESS`, preserving 64B coalescing). |
| `EGPU_SHADOW_MIN_SIZE` | `65536` (64 KiB) | Minimum allocation size in bytes eligible for upload-shadow promotion (accepts decimal or `0x` hex). |
| `EGPU_SHADOW_DEBUG` | `0` | Set to `1` to log ICD load, device setup, and promotions to `stderr`. |
| `EGPU_SHADOW_STATS` | `0` | Set to `1` to print 2-second latency and throughput statistics (`sub/s`, `ioctls/sub`, `wp_ioctls`, `scan`/`diff`/`dma`/`app` timings, `ring_waits`, `tl_q`) to `stderr`. |

## Build and Install

Requires a C compiler, Vulkan headers (`vulkan-headers` / `libvulkan-dev`), and
at runtime Linux >= 6.7 (`PAGEMAP_SCAN` and `UFFD_FEATURE_WP_ASYNC`) plus the
NVIDIA Vulkan ICD.

```sh
make -C egpu/upload-shadow
```

Cross-compilation example:

```sh
make -C egpu/upload-shadow CC=aarch64-linux-gnu-gcc
```

Install from the repository root (opt-in target, intentionally separate from
default `make install` and pure-script `make install-egpu` so `arch=any`
packages such as `aurora-nvidia-egpu` remain architecture-independent):

```sh
make install-egpu-upload-shadow DESTDIR=/path/to/stage PREFIX=/usr LIBDIR=/usr/lib
```

This installs:

- `$(LIBDIR)/libvk_egpu_upload_shadow.so` (`0755`)
- `$(PREFIX)/share/aurora-egpu-upload-shadow/nvidia_egpu_shadow_icd.json` (`0644`)
- `$(PREFIX)/share/doc/aurora-egpu-upload-shadow/README.md` (`0644`)

## Usage

The manifest is outside the Vulkan loader's automatic search directories.
Select it for an application with `VK_DRIVER_FILES` (shown for `PREFIX=/usr`).

```sh
VK_DRIVER_FILES=/usr/share/aurora-egpu-upload-shadow/nvidia_egpu_shadow_icd.json <application>
```

To inspect live upload-shadow statistics:

```sh
EGPU_SHADOW_STATS=1 \
VK_DRIVER_FILES=/usr/share/aurora-egpu-upload-shadow/nvidia_egpu_shadow_icd.json <application>
```
