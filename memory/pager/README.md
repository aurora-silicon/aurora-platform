# Dynamic swapfile manager and memory pressure controller (`aurora-pagerd`)

`aurora-pagerd` brings macOS-style dynamic paging (`dynamic_pager`) and memory
pressure management to Aurora Linux:

- **Zero disk swapfiles at idle or normal boot.** Swapfiles are created only
  when compressed RAM or available memory actually approaches pressure limits,
  and are reclaimed automatically once pressure stays normal.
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
- **Encryption-aware.** Inspects `/proc/self/mountinfo` and `/sys/dev/block`
  (`dm/uuid`, `DM_TABLE_STATUS` ioctl, recursive slave graphs) to detect LUKS2,
  `dm-crypt`, and `dm-inlinecrypt` roots (including Btrfs anonymous `0:N`
  device mounts). On unencrypted filesystems, wraps dynamically created
  swapfiles in an ephemeral random-key plain `dm-crypt` mapping (`aes-xts-plain64`)
  by default. Without `cryptsetup` or a loop device the pager refuses to
  activate unencrypted swap. Existing configurations with an explicit
  `encrypt_unencrypted = auto` still allow direct swap if wrapping fails.
- **OOM-safe automatic shrink.** After pressure remains `normal` for the
  hysteresis window (`180 s` default), checks live per-file usage in `/proc/swaps`
  and guarantees `MemAvailable >= file_used + max(512 MiB, 15% RAM)` before
  running `swapoff()` asynchronously (in a 64 KiB stack-bounded worker thread)
  and unlinking the highest-index swapfile (LIFO priority order) to return SSD
  space.
- **Progressive enhancement across kernels.**
  - The service requests the optional `apple-wkdm`, `zstd`, `lz4`, `loop`, and
    `zram` modules before probing `/proc/crypto`. It tries registered
    compressors in order (`wkdm`, `zstd`, `lz4`) until zswap accepts one
    (otherwise the kernel keeps its current compressor). Current kernels run a
    single active zswap compressor; `fallback_compressor` and backingless
    parameters are only written if a future kernel exposes them.
  - Configures `/sys/module/zswap/parameters/*` (`compressor=wkdm`/`zstd`/`lz4`,
    `shrinker_enabled=Y`, RAM-adaptive `max_pool_percent` — `50%` on `<= 10 GiB`,
    `35%` on larger systems).
  - **Tight-disk and RAM-backed safety.** Refuses to create swapfiles on
    RAM-backed filesystems (`tmpfs`/`ramfs`). When disk headroom above the
    free-space reserve (or a RAM-backed `swap_dir`) cannot match baseline zram
    capacity (`min(RAM, 8 GiB)`), `aurora-pagerd` activates a fallback
    non-`zram0` device (`/dev/zram1+`) and keeps `zswap` disabled so opting in
    never reduces total swap below stock zram or to zero.
  - Prevents `zswap -> zram0` double-compression and `Write-error on swap-device`
    both at boot and at runtime: installs
    `/usr/lib/systemd/zram-generator.conf.d/90-aurora-pagerd.conf`
    (`host-memory-limit = 0`, `zram-size = 0`) so `zram-generator` does not
    generate `dev-zram0.swap` on Fedora/Asahi/Arch, sets
    `Conflicts=dev-zram0.swap systemd-zram-setup@zram0.service` in
    `aurora-pagerd.service` so `systemd-zram-setup@zram0.service` cannot
    silently reactivate `/dev/zram0` at runtime, and skips enabling `zswap`
    in `zswap_mode = auto` whenever any `/dev/zram*` swap is still active.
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
