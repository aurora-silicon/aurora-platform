# aurora-verified-root

`aurora-verified-root` provides an installable verified read-only root (`dm-verity` A/B slots) paired with an
authenticated writable LUKS2 state volume (`/var` and `/var/home`, with `/home -> var/home`) and owner-signed
Unified Kernel Images (UKIs) managed by `aurora-secboot`.

It promotes the verified boot, whole-device verity precheck, LUKS2-UUID binding, and one-shot A/B trial rollback
design from [tests/owner-boot/](../../tests/owner-boot/README.md) into a Fedora dracut module, CLI helper,
systemd preset, and boot-confirmation service.

## Architecture

### Storage layout

1. **Read-only A/B root slots (`A` and `B`)**:
   - Each slot holds a read-only filesystem image (`ext4` or `erofs`) and a SHA-256 `dm-verity` hash tree
     (4096-byte data blocks, 4096-byte hash blocks, standard verity superblock).
   - Following the Discoverable Partitions Specification, each slot's 32-byte `roothash` splits into two GPT
     partition UUIDs:
     - `data_partuuid` (first 16 bytes, GPT type `B921B045-1DF0-41C3-AF44-4C6F280D3FAE`, Linux ARM64 root)
     - `hash_partuuid` (last 16 bytes, GPT type `DF3300CE-D69F-4C92-978C-9BFB0F38D820`, Linux ARM64 verity)
   - Only hashes embedded inside the owner-signed UKI's initramfs are trusted.

2. **Authenticated writable state (`/var` and `/var/home`)**:
   - `/var` is backed by a dedicated LUKS2 volume (optionally formatted with `--integrity hmac-sha256`,
     pairing `dm-crypt` `aes-xts-plain64` with `dm-integrity` `hmac(sha256)`).
   - `/home` on the read-only root is a relative symlink to `var/home`.
   - The expected LUKS2 volume UUID (`state.uuid`) is signed inside the initramfs policy and verified via
     `blkid`, `cryptsetup isLuks --type luks2`, and the active device-mapper UUID
     (`CRYPT-LUKS2-<uuid_hex_no_dashes>-*`), preventing accidental or malicious attachment of a wrong volume
     even if it shares unlock credentials or was pre-opened before the hook runs.
   - Interactive unlock uses `/usr/lib/systemd/systemd-cryptsetup` (supporting Plymouth/console prompts and
     kernel keyring password caching via `KeyringMode=shared`).
   - When authenticated state (`require-authenticated-state`) is enabled, **both** interactive
     (`systemd-cryptsetup`) and key-file unlock paths run a non-merging `dm-snapshot` preflight scan backed by
     a `brd` RAM disk (`modprobe brd rd_nr=1 rd_size=...`, with strict sysfs capacity verification) so the
     lower `dm-integrity` journal is never mutated on disk before full-volume verification passes, and
     pre-opened unverified `/dev/mapper/persistent` mappings are rejected fail-closed.

3. **One-shot A/B trial record (`trial-v1`)**:
   - An unencrypted 4096-byte raw record device or partition (`PARTLABEL=aurora-trial`, default
     `/dev/disk/by-partlabel/aurora-trial`) stores availability state only (`armed`, `spent`, `good`).
   - Duplicate `PARTLABEL=aurora-trial` partitions or `aurora-trial` serial devices are rejected fail-closed
     and force fallback.
   - Three exact 4096-byte templates bound to a fresh `generation` UUID, `(candidate_roothash, fallback_roothash)`,
     and `state_uuid` are embedded inside the signed UKI initramfs under `/etc/aurora/verified-root/trial/`.
   - The record device can never supply a root hash, partition UUID, kernel, or state UUID.

### Expected Kernel Command Line

The signed UKI command line must mount the verified device-mapper root read-only and enforce kernel boot
lockdown:

```text
root=/dev/mapper/root ro lockdown=integrity module.sig_enforce=1 sysctl.kernel.kexec_load_disabled=1 iommu.passthrough=0
```

- `aurora-secboot uki build` appends and enforces `lockdown=integrity` (or `lockdown=confidentiality`),
  `module.sig_enforce=1`, `sysctl.kernel.kexec_load_disabled=1`, and `iommu.passthrough=0` automatically.
- Linux parses `sysctl.kernel.kexec_load_disabled=1` directly in the kernel before PID 1 starts, so
  `/proc/sys/kernel/kexec_load_disabled` is already latched to `1` when initramfs runs.
- In single-root `precheck` mode (without A/B dual-slot selection), the signed command line also includes
  exactly one `roothash=<64-hex>` token matching `/etc/aurora/verified-root/expected-root`; duplicate
  `roothash=` arguments are rejected.

## Boot & Verification Flow

1. **Boot chain preconditions (`aurora-verified-root-verity`)**:
   - Requires systemd PID 1 in initramfs (`/etc/initrd-release`), EFI Secure Boot enabled (`SecureBoot=1`),
     kernel lockdown (`integrity` or `confidentiality`), `module.sig_enforce=1`, and
     `/proc/sys/kernel/kexec_load_disabled` equal to `1`.
2. **A/B selection (`aurora-verified-root-select`)**:
   - Ordered after `systemd-udevd.service`, `systemd-udev-trigger.service`, and `systemd-udev-settle.service`,
     and **before** `dracut-initqueue.service` and `initrd-root-device.target` so `/dev/mapper/root` is
     created without deadlocking `dracut-initqueue`.
   - After `udevadm settle`, waits in a bounded loop (up to 60s for the expected `/dev/disk/by-partuuid/*`
     links of both slots, plus a short bounded grace window for `PARTLABEL=aurora-trial`) so late-enumerating
     internal disks do not fail selection prematurely.
   - Persists the signed initramfs policy, slot expectations, `state.uuid`, `require-authenticated-state`,
     and `trial/spent` into root-owned tmpfs under `/run/aurora-verified-root/` (`0700` directory, `0600`
     files) so post-switch-root tools never trust `/etc/aurora/verified-root/` on the root filesystem.
   - Reads the 4096-byte trial record against the signed templates:
     - `good`: selects the confirmed candidate slot.
     - `armed`: atomically writes, `fsync`s, and reads back `spent` (using direct I/O on block devices)
       **before** touching the candidate slot, records `/run/aurora-verified-root/trial-device`, and installs a
       runtime systemd drop-in setting `FailureAction=reboot-force` on `aurora-verified-root-commit.service`.
     - Any other state (`spent`, torn, missing, duplicate, wrong size, read-only, or stale generation):
       selects the fallback slot.
3. **Whole-device dm-verity precheck & activation**:
   - Runs `veritysetup verify` across the entire data partition **before** exposing `/dev/mapper/root` so udev
     never probes an unverified filesystem.
   - Note: full-image verification adds proportional read time during early boot; real boot-time measurements
     on Mac hardware are still pending the first live A/B boot.
   - Explicit integrity or root-hash errors (`Verification failed at position ...` or `Verification of root hash failed.`)
     on the candidate slot trigger automatic recovery to the fallback slot in the same boot; confirmed candidates
     are retired (`spent` written and verified) prior to fallback activation.
   - Operational errors or a damaged fallback slot halt the boot immediately without touching `/var`.
   - After `systemd-veritysetup attach`, verifies `/dev/mapper/root` is read-only (`ro=1`), matches exact sector
     geometry, reports a single `dmsetup status` line `0 <sectors> verity V`, and matches the full anchored
     `dmsetup table root` format (rejecting `ignore_corruption`, `ignore_zero_blocks`, `check_at_most_once`,
     and any unknown optional parameters).
4. **LUKS2 state verification (`aurora-verified-root-state`)**:
   - Reads both `state.uuid` and `require-authenticated-state` strictly from the signed initramfs policy,
     rejects duplicate `UUID=<state.uuid>` block devices, verifies `blkid` `TYPE=crypto_LUKS`,
     `UUID == state.uuid`, and `cryptsetup isLuks --type luks2` before unlock, runs the `dm-snapshot`
     authenticated-state preflight when required (reclaiming scratch `brd` RAM afterwards), verifies the
     active DM UUID matches `CRYPT-LUKS2-<expected_uuid_hex>-*`, and verifies before
     `initrd-switch-root.service` that `/sysroot` is a single non-overmounted read-only mount from the
     verified `root` DM device (`ro=1`) and `/sysroot/var` is a single non-overmounted `rw,nosuid,nodev`
     mount from `persistent` with a real directory `/sysroot/var/home` and `/sysroot/home -> var/home`.
5. **Health-gated confirmation (`aurora-verified-root-commit.service`)**:
   - The preset leaves the service disabled. Only a successfully attached trial gets the runtime
     `multi-user.target.wants` link and a drop-in that pulls in both boot checks with `Wants=`.
     The checks run before confirmation. Even if a check fails, the service can still run its
     `ExecStartPre` checks and trigger fallback. Standard boots pull in neither check through this unit.
   - Rebuild the trial initramfs and signed UKI when upgrading from an earlier prototype so the
     trial boot uses the matching drop-in.
   - `ExecStartPre` checks that both `systemd-boot-check-no-failures.service` and `boot-complete.target` are
     active before running `aurora-verified-root commit`; any failure puts `aurora-verified-root-commit.service`
     into the `failed` state so `FailureAction=reboot-force` fires and reboots into the fallback slot via `spent`.
   - `aurora-verified-root commit` reads its expected policy, candidate roothash, state UUID, and `spent`/`good`
     templates exclusively from `/run/aurora-verified-root/`, re-verifies the dm-verity table, LUKS2 DM UUID,
     `/var` mount, and `/home -> var/home` symlink, and promotes `spent` to `good`.

## Enrollment & Upgrade Flow

### Preparing updates on a read-only verity root

When running on a read-only `dm-verity` root filesystem, `/etc` and `/boot` on the root image are immutable,
while `/var` and the EFI system partition (`/boot/efi`) remain writable. Prepare the next update by passing
`--etc-dir /var/lib/aurora/verified-root/etc` to `aurora-verified-root seal`, `stage`, and `status`, and
`AURORA_VERIFIED_ROOT_ETC=/var/lib/aurora/verified-root/etc` to `dracut` (writing the temporary initramfs to
`/var/tmp/`). This keeps `/var/lib/aurora/verified-root/slots`, `/var/lib/aurora/secboot/keys`,
`/usr/lib/modules`, `/boot/efi`, and `/dev/disk/by-partlabel/aurora-trial` on the live host while staging the
policy and trial templates on writable `/var`:

```sh
ETC_STAGE=/var/lib/aurora/verified-root/etc
```

(`--root DIR` is reserved for complete offline/chroot sysroots and tests where `/var`, `/usr`, `/boot/efi`,
and `/etc` all reside inside `DIR`.)

### 1. Seal a slot image and deploy it to the inactive partition

```sh
sudo aurora-verified-root seal /var/tmp/rootfs-B.img --slot B \
    --etc-dir "$ETC_STAGE" \
    --tree /var/lib/aurora/verified-root/B.tree \
    --state-uuid "$(cryptsetup luksUUID /dev/nvme0n1pX)"
```

`seal` runs `veritysetup format` and `veritysetup verify`, derives `data_partuuid` / `hash_partuuid`, and
records the slot manifest under `/var/lib/aurora/verified-root/slots/B.json`. Pass `--gpt PATH` to assemble a
self-contained Discoverable Partitions GPT image, and `--require-authenticated-state` when `/var` uses
`luks2` + `hmac-sha256`.

Deploy the sealed image and hash tree onto the inactive slot's root and verity partitions (for example
`/dev/nvme0n1p3` and `/dev/nvme0n1p4`), then set their GPT partition UUIDs to the `data_partuuid` and
`hash_partuuid` printed by `seal` so `systemd-veritysetup` and `aurora-verified-root-verity` discover them
by `/dev/disk/by-partuuid/`:

```sh
sudo dd if=/var/tmp/rootfs-B.img of=/dev/nvme0n1p3 bs=4M conv=fsync status=progress
sudo dd if=/var/lib/aurora/verified-root/B.tree of=/dev/nvme0n1p4 bs=4M conv=fsync status=progress
sudo sfdisk --part-uuid /dev/nvme0n1 3 "$DATA_PARTUUID_B"
sudo sfdisk --part-uuid /dev/nvme0n1 4 "$HASH_PARTUUID_B"
```

### 2. Verify sealed images

```sh
sudo aurora-verified-root verify --all --uki /boot/efi/EFI/BOOT/BOOTAA64.EFI
```

### 3. Stage an A/B update, build the initramfs and owner-signed UKI, and arm the trial

```sh
sudo aurora-verified-root stage --candidate B --fallback A \
    --etc-dir "$ETC_STAGE" \
    --kver "$(uname -r)" --no-uki --no-arm

sudo AURORA_VERIFIED_ROOT_ETC="$ETC_STAGE" \
    dracut -f --add aurora-verified-root "/var/tmp/initramfs-$(uname -r).img" "$(uname -r)"

sudo aurora-verified-root stage --candidate B --fallback A \
    --etc-dir "$ETC_STAGE" \
    --kver "$(uname -r)" \
    --reuse-generation \
    --initrd "/var/tmp/initramfs-$(uname -r).img" \
    --trial-dev /dev/disk/by-partlabel/aurora-trial
```

`stage` writes the signed-policy bundle into `--etc-dir`, builds and signs the UKI via
`aurora-secboot uki build`, verifies the UKI, and writes the `armed` trial record to `--trial-dev` (after
verifying the trial device is exactly 4096 bytes and flushing/verifying readback). Pass `--reuse-generation`
on the final `stage` invocation so the `armed` record written to `--trial-dev` keeps the exact generation UUID
embedded in the initramfs. Inspect staged state at any time with `aurora-verified-root status --etc-dir "$ETC_STAGE"`.

### 4. Boot, confirm, or roll back

- On a healthy candidate boot, `aurora-verified-root-commit.service` confirms `systemd-boot-check-no-failures.service`
  and `boot-complete.target` are active, then promotes `spent` -> `good`.
- On an integrity failure or failed health check, the system reboots into the fallback slot because `spent`
  was persisted before trying the candidate.
- To manually retire a candidate and select the fallback on the next boot (reading the verified `spent`
  template from `/run/aurora-verified-root/`):

```sh
sudo aurora-verified-root rollback --trial-dev /dev/disk/by-partlabel/aurora-trial
```

## Installation

```sh
sudo make install-verified-root
```

This installs `/usr/bin/aurora-verified-root`, `/usr/lib/systemd/system/aurora-verified-root-commit.service`,
`/usr/lib/systemd/system-preset/90-aurora-verified-root.preset`,
`/usr/lib/dracut/modules.d/95aurora-verified-root/`, and `/usr/share/doc/aurora-verified-root/README.md`.
