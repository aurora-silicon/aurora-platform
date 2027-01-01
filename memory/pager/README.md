# Dynamic swapfile manager and memory pressure controller (`aurora-pagerd`)

`aurora-pagerd` brings macOS-style dynamic paging (`dynamic_pager`) and memory
pressure management to Aurora Linux:

- **Baseline swapfile ready at startup in encrypted disk-swap mode.** Pre-creates
  and activates one baseline swapfile (`swapfile0`, sized to `min(RAM, 8 GiB)`
  up to `max_swap` and available disk headroom) at startup when the backing
  filesystem is verified block-layer encrypted so rapid allocations do not hit a
  zero-swap OOM cliff before PSI triggers fire (and non-backingless `zswap`
  immediately has a backing swap slot). Watches `/proc/swaps` (`EPOLLPRI`) to
  recover immediately if external `swapoff -a` removes it; if baseline creation
  fails (for example, an unencrypted or unwritable swap directory), attempts
  RAM-only fallback `/dev/zram1+` with `zswap` disabled and reports an explicit
  degraded no-swap state if fallback `zram` cannot be activated. Additional
  stepped swapfiles (`swapfile1+`) grow under pressure and are reclaimed
  automatically back down to `swapfile0` once pressure stays normal.
- **Event-driven PSI monitoring (`epoll()`).** Registers kernel `some` and
  `full` triggers on `/proc/pressure/memory` (`EPOLLPRI`) alongside `/proc/meminfo`,
  `/proc/swaps`, and `/sys/kernel/debug/zswap/*` with zero busy-loop polling.
- **Stepped swapfiles with strict SSD guardrails.** Allocates stepped chunks
  (`1 GiB`, `2 GiB`, `4 GiB`, ...) in `/var/swap/aurora-pager/swapfile*` up to
  a RAM-relative cap (`2x` RAM, capped at `32 GiB` by default), never allowing
  the backing filesystem to drop below `max(2 GiB, 10% free)`. Uses a `1 s`
  default `grow_cooldown_sec` that is bypassed immediately under critical
  memory pressure (critical PSI, emergency low `MemAvailable`, or nearly
  exhausted swap) or a `zswap_reject_burst`.
- **Btrfs-safe and ext4/xfs-safe.** On Btrfs, creates `/var/swap/aurora-pager`
  as a dedicated non-snapshotted subvolume (`BTRFS_IOC_SUBVOL_CREATE`), clears
  any inherited compression flags/xattrs, sets `FS_NOCOW_FL`, allocates
  contiguous non-sparse extents with `fallocate()`, and writes a native
  `SWAPSPACE2` header matching the running kernel page size (16 KiB on Apple
  silicon, 4 KiB on x86_64) without spawning external tools in the allocation
  hot path.
- **Fail-closed block-layer encryption verification (zero `loop` swap).**
  Verifies active encryption coverage directly against the opened directory and
  swapfile file descriptors (`fstat` / `fstatfs` / `BTRFS_IOC_FS_INFO` +
  `DM_TABLE_STATUS` active `crypt`/`inlinecrypt` target inspection with
  non-null cipher and full sector coverage across every backing slave and every
  Btrfs member device). Explicitly rejects `loop` ancestry, `overlay` /
  RAM-backed / non-block filesystems, non-encrypting DM targets without
  encrypted slaves, and mixed/unverified multi-device Btrfs. Direct disk
  swapfiles are ONLY activated on verified block-layer encrypted storage;
  legacy `encrypt_unencrypted = auto|never` settings are rejected and enforced
  as `require`. On unencrypted filesystems, `aurora-pagerd` never creates
  plaintext swapfiles and never swaps through `loop` devices — it activates a
  RAM-only `/dev/zram1+` fallback (verified in `/proc/swaps` with `zswap`
  verified disabled, never mutating user-owned or writeback-backed zram
  devices), or surfaces an explicit `degraded_no_swap` state if fallback zram
  is unavailable.
- **OOM-safe automatic shrink.** After pressure remains `normal` for the
  hysteresis window (`180 s` default), checks live per-file usage in `/proc/swaps`
  and guarantees `MemAvailable >= file_used + max(512 MiB, 15% RAM)` before
  running `swapoff()` asynchronously (in a 64 KiB stack-bounded worker thread)
  and unlinking the highest-index swapfile (LIFO priority order) to return SSD
  space, keeping the last active swapfile (`swapfile0`) in disk-swap mode when
  no external swap or RAM-only zram is active. Never forces `swapoff()` under
  memory pressure.
- **Progressive enhancement across kernels.**
  - **Minimum fixed kernel gate for `zswap`.** Requires a kernel carrying
    upstream commit `bf48a9b4fc64` (`mm/zswap: drop the stale zswap entry of a
    zero folio` — `>= 7.4.0-aurora30` or `>= 7.5`). On older kernels (or when
    the release cannot be verified), `aurora-pagerd` keeps `zswap` disabled and
    stays on RAM-only `zram` rather than switching into `zswap` + disk-swapfile
    mode.
  - The service requests the optional `apple-wkdm`, `zstd`, `lz4`, and `zram`
    modules before probing `/proc/crypto`. It tries registered compressors in
    order (`wkdm`, `zstd`, `lz4`) until zswap accepts one (otherwise the kernel
    keeps its current compressor). Current kernels run a single active zswap
    compressor; `fallback_compressor` and backingless parameters are only
    written if a future kernel exposes them.
  - Configures `/sys/module/zswap/parameters/*` (`compressor=wkdm`/`zstd`/`lz4`,
    `shrinker_enabled=Y`, RAM-adaptive `max_pool_percent` — `50%` on `<= 10 GiB`,
    `35%` on larger systems).
  - **Unencrypted, tight-disk, read-only, and unsupported-filesystem safety.**
    Refuses to create swapfiles on unencrypted, `overlay`, RAM-backed
    (`tmpfs`/`ramfs`), or read-only filesystems. When disk swap is unavailable
    or headroom above the free-space reserve cannot match baseline zram
    capacity (`min(RAM, 8 GiB)`), `aurora-pagerd` activates a RAM-only fallback
    non-`zram0` device (`/dev/zram1+`, verifying `/proc/swaps` and `zswap=N`)
    without mutating existing user zram devices. If fallback zram cannot be
    activated or verified, `aurora-pagerd` reports `degraded_no_swap: true` in
    `status.json`, `sd_notify`, and CLI output rather than writing plaintext
    disk swap.
  - Prevents `zswap -> zram0` double-compression and `Write-error on swap-device`
    both at boot and at runtime: installs
    `/usr/lib/systemd/zram-generator.conf.d/90-aurora-pagerd.conf`
    (`host-memory-limit = 0`, `zram-size = 0`) so `zram-generator` does not
    generate `dev-zram0.swap` on Fedora/Asahi/Arch (note that this drop-in also
    overrides a user's own `/etc/systemd/zram-generator.conf`; mask it via
    `ln -s /dev/null /etc/systemd/zram-generator.conf.d/90-aurora-pagerd.conf`
    to restore `zram-generator`), sets
    `Conflicts=dev-zram0.swap systemd-zram-setup@zram0.service` and
    `OnFailure=aurora-pagerd-zram-fallback.service` in `aurora-pagerd.service`,
    ships `aurora-pagerd-zram-fallback.service` so disabling the pager or a
    startup failure attempts RAM-only fallback zram with `zswap` off on the
    next boot, and skips enabling `zswap` (in both `zswap_mode = auto` and
    `zswap_mode = enable`) whenever any `/dev/zram*` swap is still active.
  - Tunes VM knobs for 16 KiB compressed-memory workloads (`vm.page-cluster=0`,
    `vm.watermark_boost_factor=0`, `vm.watermark_scale_factor=200` for proactive
    `kswapd` headroom, MGLRU `/sys/kernel/mm/lru_gen/enabled=y` with
    `min_ttl_ms=0` to prevent premature MGLRU `kswapd` OOM while swap and
    reclaimable anon remain, and `vm.swappiness=180` when compressed swap is
    active).
- **Self-protected and tiny.** Single pure-C11 binary linked only against libc
  and libpthread, protected with `mlockall(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)`
  and `OOMScoreAdjust=-1000` (`< 3 MiB` RSS).

## Commands

```sh
aurora-pagerd daemon [--config /etc/aurora/pager.conf] [--dry-run] [--once]
aurora-pagerd status [--json]
aurora-pagerd check [--json]
aurora-pagerd apply-tuning
aurora-pagerd ensure-fallback [--dry-run]
```

Runtime status is published atomically at `/run/aurora-pagerd/status.json` and
served immediately to unprivileged clients over `/run/aurora-pagerd/status.sock`.

## Building, testing, and distro packaging

```sh
make -C memory/pager
make -C memory/pager check
make install-memory-pager DESTDIR=/tmp/stage PREFIX=/usr
```

`install-memory-pager` is an arch-specific target kept separate from the
`noarch` `install-memory` target so existing `BuildArch: noarch` packages
(`aurora-firstboot`) remain unaffected. Distributions can ship a dedicated
arch-specific `aurora-memory-pager` package invoking `make install-memory-pager`
and enabling `aurora-pagerd.service` via `90-aurora-pagerd.preset`.
