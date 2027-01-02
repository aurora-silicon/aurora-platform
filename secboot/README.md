# aurora-secboot

`aurora-secboot` builds, signs and installs unified kernel images (UKIs) for the secure boot path, and reports how far the
boot chain is verified. It is shared by Fedora, ALARM and NixOS. Python 3 standard library only; it calls `ukify`
(systemd-ukify), `sbsign` and `sbverify` (sbsigntools) and `openssl`.

The default boot path does not change: U-Boot starts `EFI/BOOT/BOOTAA64.EFI`, which is shim (Fedora) or GRUB, and GRUB
starts the kernel. On the secure path `EFI/BOOT/BOOTAA64.EFI` is a signed UKI instead: kernel, initramfs and command line in
one PE file, signed with the db key that U-Boot's Secure Boot variables trust. GRUB's configuration, the initramfs and the
command line are then covered by the signature too. The command line inside the UKI always ends in `lockdown=integrity` (or
`lockdown=confidentiality`) followed by `module.sig_enforce=1 sysctl.kernel.kexec_load_disabled=1 iommu.passthrough=0`:
only signed modules load, kexec stays off for the whole boot, and every DMA goes through the IOMMU. Boot integrity checks
such as Easy Anti-Cheat Linux v2 ask for each of these explicitly.

Nothing refuses to boot because of this tool. It builds and signs UKIs and reports verdicts; enforcement comes from Stage 1
and from U-Boot: under an enforcing Stage 1, U-Boot boots only `EFI/BOOT/BOOTAA64.EFI` and only when UEFI Secure Boot
verifies it with the keys in its built-in seed, which `stage2 sign` and `stage2 hook` fill (below).

Short guide for owners who chose their own keys at install: [own-keys.md](own-keys.md).

## Configuration

`/etc/aurora/secboot.conf`, shell `KEY=value` lines, `#` comments:

| key | values | meaning |
|---|---|---|
| `KEY_OWNER` | `aurora` (default), `owner`, `both` | Who signs. Under `aurora` the machine holds no private key: Aurora signs what it ships, local UKIs stay unsigned and `enable` is refused. Under `both` a UKI verifies with the owner's db key or with one of Aurora's UKI keys in `AURORA_DB`, and the U-Boot seed's db holds all of them. |
| `SECURE_PATH` | `no` (default), `yes` | `yes`: the newest verified UKI is `EFI/BOOT/BOOTAA64.EFI`. Set by `enable` and `disable`. |
| `LOCKDOWN` | `integrity` (default), `confidentiality` | The `lockdown=` value in every UKI. |
| `KEY_DIR` | `/var/lib/aurora/secboot/keys` | Owner keys. |
| `ESP` | empty | Empty: the ESP named by the device tree's `/chosen/aurora,efi-system-partition` (or, from aura builds before the rename, `asahi,efi-system-partition`), else `/boot/efi`. |
| `UKI_STORE` | `esp` (default), `root` | Keep versioned UKIs in `ESP/EFI/Linux` or `/var/lib/aurora/ukis`. |
| `UKI_BUILD` | `auto` (default), `yes`, `no` | When the distribution hooks build a UKI: `auto` when `db.key` exists or the secure path is on. |
| `STAGE2_SIGN` | `auto` (default), `yes`, `no` | Whether `stage2 hook` signs the Stage 2 the updater wrote: `auto` when `stage2.key` exists and `KEY_OWNER` is `owner` or `both`. `yes` fails the update when it cannot sign. |
| `STAGE2_SECVER` | `1` | Security version in Stage 2 signatures. Stage 1 refuses one below its floor. |
| `AURORA_DB` | `/usr/share/aurora/secboot/aurora-db` | Directory of Aurora's UKI signing certificates (PEM, `*.crt`) that `KEY_OWNER=both` trusts. Empty until Aurora signs UKIs; until then `both` verifies only what the owner signs. |
| `ENFORCE` | `off` (default), `on` | Mirrored from `aurora/secboot/policy` on the ESP. Explicit opt-in only; syncing it never enables `SECURE_PATH=yes` on its own. Measured boot and SEP attestation are always on (no toggle). |

## Keys

`KEY_DIR` is root-only (`0700 root:root`). Private key files are `0600` (or `0400`), and public or metadata files are `0644`
(never group- or world-writable). `aurora-secboot` checks file type, ownership and permissions before using keys: symlinks,
non-root ownership, or overly permissive modes are refused with a `chown`/`chmod` fix command, while benign parent-directory
or group differences during updates print a warning and fix command.

| file | what |
|---|---|
| `db.key`, `db.crt` | RSA-2048 UEFI db key and self-signed certificate (PEM). Signs UKIs. |
| `KEK.key`, `KEK.crt`, `PK.key`, `PK.crt` | RSA-2048 UEFI KEK and PK. Only used to build the U-Boot seed. |
| `owner.guid` | The signature owner GUID written into the seed's signature lists. |
| `stage2.key`, `stage2.pub` | Ed25519 Stage 2 key: 32-byte raw seed and 32-byte raw public key, the format of aura's `tools/secboot_sign.py keygen`. Stage 1's key block holds the public half. |

A private key on the machine means root can sign with it. `status` says so whenever one is present. On Fedora the
`aurora_secboot` SELinux module labels `/var/lib/aurora/secboot` as a security file type, so confined services cannot read the
keys.

When the owner chose their own keys at install, the installer writes `aurora/secboot/stage2.key`, `stage2.pub` and `owner`
(`KEY_OWNER=owner` or `both`) unencrypted on the ESP. At first boot `aurora-secboot-adopt.service` runs
`aurora-secboot keys adopt`: it checks that the public key belongs to the seed, moves the key into `KEY_DIR` on the encrypted
root, records `KEY_OWNER`, overwrites and unlinks the ESP copies, and warns that deletion on flash storage does not guarantee
prior copies are removed. To replace that key before creating UEFI keys or enforcing Stage 1, follow [own-keys.md](own-keys.md);
replacing it once UEFI keys exist or Stage 1 is enforcing is not supported yet.

Measured boot and SEP attestation are always on with no opt-out: they only record and attest the boot chain and never block
booting. Enforcing secure boot is opt-in. The installer may write `aurora/secboot/policy` (`ENFORCE=off|on`) on the ESP.
Unlike the Stage 2 key files, `aurora/secboot/policy` stays on the ESP so macOS Recovery and Stage 1 updates can inspect or
change enforcing mode; `aurora-secboot keys adopt` mirrors `ENFORCE` into `/etc/aurora/secboot.conf` on boot without wiping
the ESP file and without flipping `SECURE_PATH=yes`. An absent `policy` file means `ENFORCE=off`, and any legacy
`MEASURED_BOOT=` line is ignored.

## Commands

Exit status 0 on success, 1 when a request is refused (one sentence on stderr), 2 on usage errors. `--root DIR` puts every
path, including the ones given on the command line, under `DIR`. `--config PATH` (before the command) reads `PATH` instead
of `/etc/aurora/secboot.conf`. When the configuration file is a symlink or not writable (NixOS generates it), `enable`,
`disable` and `keys adopt` leave it alone and say that the setting comes from the system configuration.

- `status [--json]`: configuration, keys, the boot security record (`/sys/firmware/aurora/boot_security`), the EFI
  `SecureBoot`, `SetupMode`, `AuditMode` and `DeployedMode` variables, kernel lockdown, each UKI under `ESP/EFI/Linux/` and
  `EFI/BOOT/BOOTAA64.EFI` with its verdict against `db.crt` (`verified`, `unsigned` or `other-key`), and the first gap in the
  chain.
- `keys create [--force]`: make the UEFI PK, KEK and db keys, `owner.guid`, and the Stage 2 key if there is none. Refused under
  `KEY_OWNER=aurora`, while first-boot disk encryption is unfinished (finish setup so the temporary disk key is retired first),
  when `stage2.key` exists without `stage2.pub` (even with `--force`; restore the matching `stage2.pub` from backup or remove
  the unverified `stage2.key` first), and when UEFI keys exist unless `--force` is given. An existing Stage 2 key pair or an
  offline `stage2.pub` is never replaced: Stage 1 trusts its public half.
- `keys adopt [--from PATH]`: see above. `PATH` is the directory or the `stage2.key` file; the default is
  `ESP/aurora/secboot/stage2.key`. Running it again does nothing (or finishes an interrupted first adoption if the matching
  ESP pair is still present). A key that does not match its public half, a `stage2.key` in `KEY_DIR` missing `stage2.pub`
  without a matching ESP pair, or a key that differs from the one already in `KEY_DIR` is refused and left where it is.
- `cmdline [--lab]`: the secure-path command line. It starts from `/etc/kernel/cmdline`; when that file is absent
  (Arch/ALARM, Omarchy, Debian, Ubuntu), it derives the installed command line from `/etc/fstab` (`/`) and
  `/etc/default/grub` + `/etc/default/grub.d/*.cfg`, falling back to `/proc/cmdline` (without `BOOT_IMAGE=` and
  `initrd=`) only when neither exists. When `--cmdline-file` is not given, it refuses a missing `root=`, a
  `root=UUID=` (or resolved device) that disagrees with the installed `/etc/fstab` root `UUID=`, or the stale
  `image_root_uuid` from `ESP/Aurora/install-ids` (non-UUID `root=` forms such as `/dev/mapper/root`, `PARTUUID=`
  or `LABEL=` warn instead of refusing when the devices cannot be resolved). It removes the tokens below with one
  warning each, and adds `aurora.vendorfw=` and
  `lockdown=<LOCKDOWN>`.
  Without an SELinux setup (`/etc/selinux/config`) it also adds `security=apparmor`, unless the line already has `security=`
  or `lsm=`. The shared kernel would otherwise start SELinux without a policy.
  dm-verity hashes (`usrhash=`, `roothash=`) pass, but `systemd.verity=` / `rd.systemd.verity=` set off and
  `*verity_*_options=` with `ignore-corruption` or `ignore-zero-blocks` are removed.
  `aurora.vendorfw=` binds this Mac's vendor firmware archive (`ESP/vendorfw/firmware.cpio`), which stays on the ESP and
  outside the UKI's signature: `sha256:<digest>` of the archive, or `none` without one. The initrd then uses only an
  archive with that digest. The first UKI built pins that value in `KEY_DIR/vendorfw.sha256`, `none` included; later
  UKIs keep the pinned value, so an archive that is changed, or that appears where `none` was pinned, is refused at
  boot (with a warning when the UKI is built) until the owner removes that file and builds the UKI again. The first
  build trusts whatever archive the ESP holds at that moment: nothing earlier recorded one to check it against.
  `cmdline` only reports the binding; `uki build` pins it, and only once the UKI is built and signed, just before
  it is put in place: a build that fails pins nothing. Under a lock in `KEY_DIR` the build reads the pin again and
  creates a first pin exclusively, so of two first builds one pin wins and the other build installs nothing and
  fails. Only a missing archive or pin counts as absent: one that cannot be read, a symlink, anything but a regular
  file, or a pin that holds anything but `none` or `sha256:<64 hex>` stops `cmdline` and `uki build` and is left as
  it is. The pin is the only source of the binding: an `aurora.vendorfw` token already on the command line it starts
  from (`/etc/kernel/cmdline`, `/proc/cmdline` or `--cmdline-file`; bare or quoted too) is removed, with a warning
  unless it names the pinned value. A tool that rewrites the archive on
  purpose (a firmware refresh) re-pins it from files it has checked and builds the UKIs again.
- `uki build KVER [--image P] [--initrd P]... [--cmdline-file P] [--init P] [--stub P] [--os-release P] [--lab] [--output P] [--no-sign]`:
  `ukify build` with the stub (`--stub`, else `$AURORA_SECBOOT_STUB`, else
  `/usr/lib/systemd/boot/efi/linuxaa64.efi.stub`), `--uname KVER` and the os-release file (`--os-release P`, else `/etc/os-release`, else `/usr/lib/os-release`; with none, a minimal one naming KVER, so a build sandbox works). `--init P` adds `init=P` after
  the command line filter (NixOS names its generation's init this way); `P` must be absolute, without spaces or quotes. No devicetree goes in the UKI: U-Boot
  passes the one it booted with. It signs with `db.key` when it exists, else leaves the UKI unsigned with a warning. The
  default output is `ESP/EFI/Linux/aurora-<machine-id>-<KVER>.efi`; it is written to a temporary file in the same directory,
  synced and renamed. When signing locally, allow space for one additional UKI on the destination and one unsigned
  image in the system temporary directory. Set `TMPDIR` to a writable directory outside the ESP with enough free space
  if the default temporary filesystem is too small. The defaults for the image are `/usr/lib/modules/KVER/vmlinuz` and `/boot/vmlinuz-KVER`, and for the
  initramfs `/boot/initramfs-KVER.img`.
- `uki remove KVER`: remove that kernel's UKI.
- `uki verify [PATH...]`: `sbverify --cert db.crt` on each UKI (default: all of this machine's). Exit 1 if any fails or a signed EFI executable lacks a kernel section.
- `enable [--uki P]`: refused under `KEY_OWNER=aurora` and when neither the running nor the newest kernel has a verified UKI
  (with `--uki`: when `P` is not a UKI that verifies). When `EFI/BOOT/BOOTAA64.EFI` is a boot loader rather than a UKI, it
  is copied to `EFI/BOOT/BOOTAA64.EFI.aurora-shim`, replacing an older copy, so a loader a package update just wrote is the
  one `disable` puts back. Then the UKI (`P`, else the newest verified one) is copied to `BOOTAA64.EFI` and
  `SECURE_PATH=yes` is set. Running it again refreshes `BOOTAA64.EFI`.
- `disable`: puts the saved loader back and sets `SECURE_PATH=no`. When `BOOTAA64.EFI` is already a boot loader, it is kept
  and the stale saved copy is removed. Refused when an enforcing Stage 2 on the ESP carries U-Boot Secure Boot keys that
  do not verify the loader being restored or left at `EFI/BOOT/BOOTAA64.EFI`: leaving an unsigned or wrongly-signed
  `BOOTAA64.EFI` under a committed enforcing Stage 2 causes U-Boot to refuse it and reboot every ~10 s with no OS
  fallback; restore an unseeded Stage 2 first, or install a signed UKI (`aurora-secboot enable`).
- `seed -o FILE`: the U-Boot variable seed (`CONFIG_EFI_VAR_SEED_FILE` with `CONFIG_EFI_VARIABLES_PRESEED`) holding PK, KEK
  and db from `KEY_DIR` and an empty dbx (under `KEY_OWNER=both`, db also holds every certificate in `AURORA_DB`). Certificates from Microsoft's UEFI and Windows CAs are refused: they would admit
  every boot loader Microsoft has signed. Signing Stage 2 puts the same seed in Stage 2's U-Boot; this file is for a
  U-Boot built by hand.

- `stage1 build --audit|--enforce [--stage1-image P] [--stock-image P] [--rollback P]... [--aura-dir D] [--output-dir D] [--min-secver N] [--esp-partuuid U] [--volume NAME] [--allow-dev-flavour] [--sign-stage2-by-hand]`:
  a Stage 1 Mach-O object for this install that trusts `stage2.pub`, ready to enrol from 1TR. User steps:
  [stage1-existing-install.md](stage1-existing-install.md). It reads the chip from the device tree root
  `compatible` (T8132, T6040 and later get the object padded for the execute window and load
  `m1n1/boot-ctxr.bin`, the others load `m1n1/boot.bin`), and the ESP from `/chosen/aurora,efi-system-partition` (`asahi,` from aura builds before the rename).
  It fills the image's configuration and key blocks (floor `--min-secver`, default 1; `--enforce` sets the
  enforce flag) and wraps it with aura's tools from `D/tools` (`--aura-dir`, else `$AURORA_SECBOOT_AURA_DIR`,
  else `/usr/share/aura`). The default image is `D/stage1/aura-secure-raw.bin`; a `dev`-flavour image is
  refused unless `--allow-dev-flavour`. Next to it go a rollback object (`--rollback`, copied next to it;
  else for enforce the earlier audit object; else a stock Stage 1 for the same install made from
  `D/stage1/aura-raw.bin`), `enroll-stage1.sh` and `ENROLL-<mode>.txt` with the MD5s and the 1TR commands.
  Default output `ESP/aurora/stage1/`; a JSON record goes to `/var/lib/aurora/secboot/stage1/`. Refused:
  `KEY_OWNER=aurora`, no `stage2.pub`, no Apple chip in the device tree, the Stage 2 file missing on the ESP,
  a signature security version below the floor, too little space. `--enforce` is also refused unless this
  boot's record shows the Stage 1 next-stage entry `audit` (or `enforce`) and `verified` with this key, the
  ESP Stage 2 (and a staged `.next`) verifies with this key at or above the floor, no `aura-try` trial is
  armed, and each Stage 2 has a U-Boot seed whose keys verify the installed UKI. Stage 2 signing must be on,
  and the updater must sign (`/usr/share/aurora/stage2-sign-hook` or
  `/etc/aurora/stage2-sign-hook`) or `--sign-stage2-by-hand` is given.
- `stage2 sign [--path P]`: sign the Stage 2 Stage 1 loads (and a staged `.next`) with `stage2.key`, through
  aura's `secboot_sign.py sign-image`; an existing trailer is replaced. Refused when Stage 2 signing is off.
  Before signing it puts the `seed` of `KEY_DIR`'s PK, KEK and db in Stage 2's U-Boot (aurora-silicon/u-boot `aurora-wip`): the
  fixed 16 KiB region of its built-in variable seed that ends in `AURORA-UEFI-SEED`, raw or inside the gzip member
  update-aura writes. The signature then covers the keys, so Stage 1 checks them with the rest. Signing is refused
  unless the Stage 2 holds exactly one such region, well formed; without UEFI keys the region is left empty, with a
  warning, only while Stage 1 is not enforcing.
  Every file (Stage 2 and a staged `.next`) is checked before any is written. Also refused (and `stage2 hook` leaves Stage 2 unsigned, or fails under `STAGE2_SIGN=yes`) when this Mac's Stage 1
  (`aurora,aura-stage1-version`, or `asahi,m1n1-stage1-version` from aura builds before the rename) is older than aura 1.0.0b11 and the Stage 2 does not step over an image trailer
  (aura#710; it looks for the line aura#711 logs, or #710's own): such a Stage 1 appends its ESP, NVMe and trial lines after the trailer, and an older Stage 2 stops there.
- `stage2 verify [--path P]`: each file's verdict against `stage2.pub` and what its U-Boot seed holds (`owner keys`,
  `empty`, `none` or `unreadable`); exit 1 unless all verify.
- `stage2 hook IN OUT`: for updaters (update-aura's `bootchain.py`): write `IN` to `OUT`, signed when Stage 2
  signing is on, unchanged otherwise (also when the configuration is absent, or when the Stage 2's aura is
  older than 1.0.0b11 and cannot skip a trailer, unless `STAGE2_SIGN=yes`). Signing is deterministic, so the
  same input gives the same output. Exit 1 fails the update and the updater keeps the last Stage 2.

For a secure ESP Stage 2 with an enforcing owner descriptor (aura#990), the
updater must request `stage2 hook IN OUT --require-payloads` and then
`stage2 verify --path OUT --require-payloads`. The input must be a fresh
composition of the provisioned executable, device trees, U-Boot and options.
The hook requires a measured Stage 1 audit or enforcing boot with the same
verified key, a compatible security version and a seed that verifies the
installed UKI. It fills the U-Boot seed first. Aura's `secboot_sign.py`
then signs those final payloads and the complete image at the same version.
The hook checks both signatures before publishing the output.

A marked executable always requires both signatures when verified. Plain
`stage2 sign` and a hook without the option refuse to sign it. An explicit
payload request also fails with a legacy executable, missing keys or older
Aura tools. Existing unmarked images use the ordinary commands. This
interface does not provision a template, enroll a key or change boot policy.

When the running Stage 1 records an enforcing policy, both `stage2 sign` and `stage2 hook` require
the signing key ID verified at boot and a U-Boot seed that verifies the installed
`EFI/BOOT/BOOTAA64.EFI` UKI. The hook refuses unsigned fallback even if the configuration disappears.
Check the mounted ESP and restore the enrolled keys if an update fails these checks. An installer
preference of `ENFORCE=on` alone leaves the audit and key setup steps available.

For an enforcing Stage 1, keep `STAGE2_SECVER`
at least as high as the Stage 2 security version verified at boot, even when signing a fresh
package composition. The boot record reports the version that ran. Stage 1 may enforce a lower
minimum. This check leaves existing fallback images and the enrolled minimum unchanged.

`status` also prints what this boot's Stage 1 recorded about Stage 2 and the verdict of the Stage 2 on the ESP.

Command line tokens the secure path removes (names compare with `-` and `_` alike):
`systemd.debug_shell*`, `rd.systemd.debug_shell*`, `init=`, `rdinit=`, `rd.break*`, `rd.shell*`, `systemd.unit=`,
`rd.systemd.unit=`, `lockdown=`, `module.sig_enforce=`, `sysctl.kernel.kexec_load_disabled=`, `iommu.passthrough=`, `efi=`,
`panic=`, `systemd.watchdog_sec=`, and the bare words
`single`, `emergency`, `rescue`, `s`, `S`, `1`, `-s` and `-b`. `--lab` keeps `panic=` and `systemd.watchdog_sec=` for test
machines; a UKI built with it must not ship.

## Distribution hooks

- `/usr/lib/kernel/install.d/92-aurora-secboot.install` (kernel-install, Fedora): on `add` it builds the kernel's UKI after the
  initramfs exists (from kernel-install's arguments, its staging area or `/boot/initramfs-KVER.img`) and, with
  `SECURE_PATH=yes`, refreshes `BOOTAA64.EFI`. On `remove` it removes the UKI.
- `/usr/lib/initcpio/post/aurora-secboot` (mkinitcpio, ALARM): the same as `add` for the image mkinitcpio made. The fallback
  image and images written outside `/boot` are skipped.
- NixOS writes the configuration from its module and runs `uki build` for each generation.

Both hooks do nothing until `/etc/aurora/secboot.conf` exists. With `UKI_BUILD=auto` and no owner key they build nothing. A
failed build only fails the hook while the secure path is on, so the default path never blocks a kernel update. Both call
`aurora-secboot hook add|remove`, which is meant for these hooks only.

### Keeping versioned images off the ESP

For a new owner or dual-key installation with a small ESP, set `UKI_STORE=root` before the first
build. Allow space under `/var/lib/aurora/ukis` for the retained images and build files. The
directory is created with mode 0700. Each image contains a copy of the initramfs.
Build, verify, enable and remove use only the selected store for automatic selection. Explicit
paths still work. Changing the setting leaves existing images in place. To switch back, disable
the secure path, select `esp`, rebuild and verify the images there before enabling it again.

The firmware still loads `EFI/BOOT/BOOTAA64.EFI` on the ESP. Budget space for the saved loader,
the current UKI and a complete replacement during an update. An interrupted or failed copy before
rename leaves the current loader in place. The updater keeps the previous loader open while
it renames and syncs the replacement, then syncs the directory. Restoring the saved loader
uses the same sequence. If a sync fails, the new name may already be visible. Check the ESP
and verify the loader before rebooting. FAT can retain temporary files or lose free space
after an interruption. Keep an independent recovery path available.

With the secure path active, the root store requires a signed and verified build. Removal
installs a verified alternative first and refuses to delete the last image. These checks cover
file publication only. A valid signature alone cannot prove that a kernel will boot.

## DMA and IOMMU isolation audit

`aurora-dma-audit [--root DIR] [--json] [--allow-dma-fq] [--no-direct-regions] [--max-direct-bytes N]`
audits runtime DMA isolation directly from sysfs, `/proc/cmdline` and the device tree with no chip or board tables
and no per-machine identifiers (ECID, serial number, UDID or hostname) in its output.

Exit status 0 when every invariant holds (`verdict: PASS`), 1 when any gap is found (`verdict: FAIL`), and 2 on
usage or unreadable sysfs errors. It verifies:

- `/proc/cmdline` does not set `iommu.passthrough=1`, `iommu=pt`, `iommu=off` or `iommu.strict=0`.
- Every `/sys/kernel/iommu_groups/*` entry uses strict `DMA` (or `blocked`), failing closed on `identity` bypass
  groups and (unless `--allow-dma-fq` is passed) deferred flush-queue (`DMA-FQ`) groups, while reporting every
  `direct` / `direct-relaxable` reserved region and its exact byte size.
- Every non-bridge PCIe endpoint has an attached `DMA` IOMMU group (untrusted external endpoints always require
  strict `DMA`).
- Non-DART bound platform devices are classified from hardware properties (`inherited-iommu`, `sart-filtered` with
  bound SART supplier, `dedicated-mmu`, `bus-bridge`, `dma-engine-client`), failing if a device declares DT `iommus`
  without an attached group, declares DT `apple,sart` without a bound `supplier:*.sart` link, or advertises DMA
  capability without an isolation domain.

## Tests

`python3 -m unittest discover -s tests` runs `tests/test_secboot.py` with fake `ukify`, `sbsign`, `sbverify` and `openssl` on
`PATH`. The Stage 1 and Stage 2 tests use aura's real tools from an aura checkout (`../aura`, or `AURORA_TEST_AURA`) and are
skipped without one. Where the real tools exist (a Fedora container or VM), `tests/secboot-roundtrip` makes keys, builds and signs a real
UKI from the installed kernel, verifies it with `sbverify` and checks that a UKI signed with another key fails.

For a guest-only test of automatic recovery after a signed UKI starts but its verified
system partition fails, see [Boot counting with two verified system images](counted-uki.md).
The installed hook still publishes a single default loader.
