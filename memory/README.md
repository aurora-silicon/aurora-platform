# Compressed swap on Macs with 8 GB of memory

Fedora, Ubuntu and NixOS make compressed swap (zram) as large as memory, at most 8 GB. On a Mac with
8 GB that swap is full while memory could hold more compressed pages, and systemd-oomd ends the
browser. Here such a Mac gets swap of 1.5 times its memory, compressed with zstd. Larger Macs keep
the distribution's size.

`aurora-zram-8gb.service` runs before `zram0` is set up. With at most 9 GiB of memory it copies
`/usr/lib/aurora/zram-8gb.conf` to `/run/systemd/zram-generator.conf`, which zram-generator reads
in place of the distribution's file.

These keep the last word:

- The owner's `zram-generator.conf` in `/etc/systemd`, `/usr/local/lib/systemd` or `/run/systemd`: the
  unit does nothing when one exists. An empty one still turns compressed swap off. A new one counts
  from the next start; to use it at once, first delete the unit's copy in `/run/systemd`.
- Any `zram-generator.conf.d` drop-in, such as Omarchy's.

`systemctl mask aurora-zram-8gb.service` goes back to the distribution's size at the next start.

NixOS writes `/etc/systemd/zram-generator.conf` itself, so it sets the size in its module instead.

## Low-RAM defaults on Macs with 8 GB of memory

On Macs with at most 9 GiB of RAM (`ConditionMemory=<=9G`), four additional defaults cut idle and
desktop memory waste while leaving 16+ GB Macs untouched:

- **2 MiB `contpte` mTHP in `madvise` mode + `khugepaged/max_ptes_none=0`**: `aurora-mem-8gb.service`
  copies `/usr/lib/aurora/mthp-8gb.conf` to `/run/tmpfiles.d/99-aurora-mthp-2m.conf` before
  `systemd-tmpfiles-setup.service`. Explicit `MADV_HUGEPAGE` callers (FEX, games, JVMs) still get
  2 MiB hugepages without inflating small desktop heaps and glibc thread arenas.
- **glibc malloc arena and THP diet**: `/usr/lib/systemd/{system,user}-environment-generators/50-aurora-mem-8gb`
  sets `GLIBC_TUNABLES=glibc.malloc.hugetlb=0:glibc.malloc.arena_max=2:glibc.malloc.trim_threshold=65536`,
  `MALLOC_ARENA_MAX=2`, and `MALLOC_TRIM_THRESHOLD_=65536` when `MemTotal <= 9 GiB`, yielding to any
  variable already set in `/etc/environment`, `/etc/environment.d/`, or `~/.config/environment.d/`.
- **Volatile journald cap**: `aurora-mem-8gb.service` installs `/run/systemd/journald.conf.d/50-aurora-mem-8gb.conf`
  before `systemd-journald.service` (`RuntimeMaxUse=32M`, `RuntimeMaxFileSize=8M`).
- **Background content indexers gated to `> 9 GiB`**: user unit drop-ins for `kde-baloo.service`,
  `localsearch-3.service`, and `tracker-miner-fs-3.service` skip heavy background content indexing
  on `<= 9 GiB` Macs while keeping file-manager filename search working.

Creating `/etc/aurora/no-mem-8gb` opts out of all four low-RAM overrides from the next start, and
individual `/etc/tmpfiles.d/`, `/etc/systemd/journald.conf.d/`, `environment.d/`, or user unit
drop-in overrides always take precedence.

## Dynamic swapfile manager and memory pressure daemon

See [`pager/README.md`](pager/README.md) for `aurora-pagerd` (`make install-memory-pager`),
the event-driven dynamic swapfile manager and PSI memory pressure controller.
