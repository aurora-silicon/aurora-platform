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

## Dynamic swapfile manager and memory pressure daemon

See [`pager/README.md`](pager/README.md) for `aurora-pagerd` (`make install-memory-pager`),
the event-driven dynamic swapfile manager and PSI memory pressure controller.
