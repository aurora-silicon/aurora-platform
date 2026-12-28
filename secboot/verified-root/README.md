# aurora-verified-root

`aurora-verified-root` provides an installable verified read-only root (`dm-verity` A/B slots) paired with an
authenticated writable LUKS2 state volume (`/var` and `/var/home`, with `/home -> var/home`) and owner-signed
Unified Kernel Images (UKIs) managed by `aurora-secboot`.

It promotes the verified boot, whole-device verity precheck, LUKS2-UUID binding, and one-shot A/B trial rollback
design from [tests/owner-boot/](../../tests/owner-boot/README.md) into a Fedora dracut module, CLI helper,
and systemd boot-confirmation service.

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
   - The expected LUKS2 volume UUID (`state.uuid`) is signed inside the initramfs policy and verified via `blkid`
     before any unlock attempt, preventing accidental or malicious attachment of a wrong volume even if it shares
     unlock credentials.
   - When authenticated state (`require_authenticated_state`) is enabled, the key-file unlock path
     (`AURORA_VR_KEY_FILE`) runs a non-merging `dm-snapshot` preflight scan backed by scratch RAM
     (`/dev/ram0`) so the lower `dm-integrity` journal is never mutated during verification, while the
     interactive unlock path validates the LUKS2 UUID before unlock and verifies the active `hmac(sha256)` /
     `aes-xts-plain64` profile before mounting `/dev/mapper/persistent` read-write at `/var` (`rw,nosuid,nodev`).

3. **One-shot A/B trial record (`trial-v1`)**:
   - An unencrypted 4096-byte raw record device or partition (`AURORA_VERIFIED_ROOT_TRIAL_DEV`, default
     `/dev/disk/by-partlabel/aurora-trial`) stores availability state only (`armed`, `spent`, `good`).
   - Three exact 4096-byte templates bound to a fresh `generation` UUID, `(candidate_roothash, fallback_roothash)`,
     and `state_uuid` are embedded inside the signed UKI initramfs under `/etc/aurora/verified-root/trial/`.
   - The record device can never supply a root hash, partition UUID, kernel, or state UUID.

## Boot & Verification Flow

1. **Boot chain preconditions (`aurora-verified-root-verity`)**:
   - Requires systemd PID 1 in initramfs (`/etc/initrd-release`), EFI Secure Boot enabled (`SecureBoot=1`),
     kernel lockdown (`integrity` or `confidentiality`), `module.sig_enforce=1`, and `kexec_load_disabled=1`.
2. **A/B selection (`aurora-verified-root-select`)**:
   - Reads the 4096-byte trial record against the signed templates:
     - `good`: selects the confirmed candidate slot.
     - `armed`: atomically writes, `fsync`s, and reads back `spent` **before** touching the candidate slot,
       records `/run/aurora-verified-root/trial-device`, and installs a runtime systemd drop-in setting
       `FailureAction=reboot-force` on `aurora-verified-root-commit.service`.
     - Any other state (`spent`, torn, missing, read-only, or stale generation): selects the fallback slot.
3. **Whole-device dm-verity precheck & activation**:
   - Runs `veritysetup verify` across the entire data partition **before** exposing `/dev/mapper/root` so udev
     never probes an unverified filesystem.
   - Explicit integrity or root-hash errors (`Verification failed at position ...` or `Verification of root hash failed.`)
     on the candidate slot trigger automatic recovery to the fallback slot in the same boot; confirmed candidates
     are retired (`spent` written and verified) prior to fallback activation.
   - Operational errors or a damaged fallback slot halt the boot immediately without touching `/var`.
   - After `systemd-veritysetup attach`, verifies `/dev/mapper/root` is read-only (`ro=1`), matches exact sector
     geometry, and reports `dmsetup status` `verity V`.
4. **LUKS2 state verification (`aurora-verified-root-state`)**:
   - Verifies `blkid` `TYPE=crypto_LUKS` and `UUID == state.uuid` before unlock, optionally runs the `dm-snapshot`
     authenticated-state preflight, and verifies `/sysroot/var` mount device and `rw,nosuid,nodev` options before
     `initrd-switch-root.service`.
5. **Health-gated confirmation (`aurora-verified-root-commit.service`)**:
   - Ordered after `boot-complete.target` (which requires `systemd-boot-check-no-failures.service` via
     `50-aurora-secboot.conf`), runs `aurora-verified-root commit`.
   - Re-verifies read-only dm-verity root, LUKS2 `/var` mount, and `/var/home` readiness, then promotes the
     `spent` trial record to `good`. Any failure reboots into the fallback slot via `spent`.

## Enrollment & Upgrade Flow

### 1. Seal a slot image

```sh
sudo aurora-verified-root seal /path/to/rootfs-A.img --slot A \
    --tree /var/lib/aurora/verified-root/A.tree \
    --state-uuid "$(cryptsetup luksUUID /dev/nvme0n1pX)"
```

`seal` runs `veritysetup format` and `veritysetup verify`, derives `data_partuuid` / `hash_partuuid`, and
records the slot manifest under `/var/lib/aurora/verified-root/slots/A.json`. Pass `--gpt PATH` to assemble a
Discoverable Partitions GPT image, and `--require-authenticated-state` when `/var` uses `luks2` + `hmac-sha256`.

### 2. Verify sealed images

```sh
sudo aurora-verified-root verify --all --uki /boot/efi/EFI/BOOT/BOOTAA64.EFI
```

### 3. Stage an A/B update and build the owner-signed UKI

```sh
sudo aurora-verified-root seal /path/to/rootfs-B.img --slot B \
    --tree /var/lib/aurora/verified-root/B.tree \
    --state-uuid "$(cryptsetup luksUUID /dev/nvme0n1pX)"

sudo aurora-verified-root stage --candidate B --fallback A \
    --kver "$(uname -r)" --no-uki --no-arm

sudo dracut -f --add aurora-verified-root "/boot/initramfs-$(uname -r).img" "$(uname -r)"

sudo aurora-verified-root stage --candidate B --fallback A \
    --kver "$(uname -r)" \
    --reuse-generation \
    --initrd "/boot/initramfs-$(uname -r).img" \
    --trial-dev /dev/disk/by-partlabel/aurora-trial
```

`stage` writes the signed-policy bundle (`/etc/aurora/verified-root/`), builds and signs the UKI via
`aurora-secboot uki build`, verifies the UKI, and writes the `armed` trial record to `--trial-dev`.
Rebuild the initramfs after writing the policy bundle so the `95aurora-verified-root` dracut module
embeds the latest `policy.json`, `expected-*`, `candidate-slot`, `fallback-slot`, and trial templates
inside the signed UKI, then pass `--reuse-generation` on the final `stage` invocation so the `armed`
record written to `--trial-dev` keeps the exact generation UUID baked into the initramfs.

### 4. Boot, confirm, or roll back

- On a healthy candidate boot, `aurora-verified-root-commit.service` promotes `spent` -> `good` after
  `boot-complete.target`.
- On an integrity failure or failed health check, the guest automatically boots the fallback slot on the same
  or next start because `spent` was persisted before trying the candidate.
- To manually retire a candidate and select the fallback on the next boot:

```sh
sudo aurora-verified-root rollback --trial-dev /dev/disk/by-partlabel/aurora-trial
```

## Installation

```sh
sudo make install-verified-root
```

This installs `/usr/bin/aurora-verified-root`, `/usr/lib/systemd/system/aurora-verified-root-commit.service`,
`/usr/lib/dracut/modules.d/95aurora-verified-root/`, and `/usr/share/doc/aurora-verified-root/README.md`.
