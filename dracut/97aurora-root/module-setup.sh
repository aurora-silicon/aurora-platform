#!/bin/bash
# SPDX-License-Identifier: MIT
check() { [[ -f /etc/aurora/image-layout ]] || return 1; return 0; }
depends() { echo 'systemd crypt btrfs'; }
install() {
  local binary unit keyctl layout=${AURORA_IMAGE_LAYOUT:-/etc/aurora/image-layout}
  for binary in bash cryptsetup btrfs blkid lsblk awk findmnt mount umount readlink stat modprobe \
    mkdir rmdir mktemp chmod dd date cat cp mv sync install grep sed kill sleep tr; do
    inst_binary "$(command -v "$binary")" || return 1
  done
  # Per-install IDs on the first boot (aurora-initrd-root). Without them the
  # image is not offered fresh IDs (finalize-image checks the inventory).
  for binary in tune2fs e2fsck btrfstune find rm losetup; do
    if command -v "$binary" >/dev/null; then
      inst_binary "$(command -v "$binary")" || return 1
    else
      dwarn "aurora-root: $binary unavailable; this image cannot give an installation its own IDs"
    fi
  done
  local mount_apfs=''
  for mount_apfs in "$(command -v mount.apfs 2>/dev/null || true)" /sbin/mount.apfs /usr/sbin/mount.apfs /usr/bin/mount.apfs; do
    if [[ -n $mount_apfs && -x ${dracutsysrootdir:-}$mount_apfs ]]; then
      inst_binary "$mount_apfs" || return 1
      break
    fi
  done
  if ! keyctl=$(command -v keyctl) || ! inst_binary "$keyctl"; then
    dwarn 'aurora-root: keyctl unavailable; the desktop password cache is disabled'
  fi
  inst_binary /usr/bin/systemd-ask-password
  # A root sealed by the Secure Enclave opens through systemd-cryptsetup, which
  # runs the aurora-sep token plugin (installed by aurora-sep-luks's module).
  local tool
  for tool in /usr/lib/systemd/systemd-cryptsetup /lib/systemd/systemd-cryptsetup; do
    [[ -x $dracutsysrootdir$tool ]] && { inst_binary "$tool"; break; }
  done
  # The unlock prompt uses the keymap the i18n module copies from vconsole.conf.
  dracut_module_included i18n || dwarn 'aurora-root: without the i18n module the disk password prompt uses the US keymap'
  inst_simple "$layout" /etc/aurora/image-layout
  inst_script /usr/lib/aurora/aurora-initrd-root
  inst_simple /usr/lib/aurora/vendor/omarchy-mac-encrypt
  inst_simple /usr/lib/aurora/initrd/aurora-initrd-root.service "$systemdsystemunitdir/aurora-initrd-root.service"
  inst_simple /usr/lib/aurora/initrd/aurora-apfs-stage-cleanup.service "$systemdsystemunitdir/aurora-apfs-stage-cleanup.service"
  mkdir -p "$initdir$systemdsystemunitdir/initrd.target.wants" "$initdir$systemdsystemunitdir/sysroot.mount.d" "$initdir$systemdsystemunitdir/dev-mapper-root.device.d"
  ln_r "$systemdsystemunitdir/aurora-initrd-root.service" "$systemdsystemunitdir/initrd.target.wants/aurora-initrd-root.service"
  ln_r "$systemdsystemunitdir/aurora-apfs-stage-cleanup.service" "$systemdsystemunitdir/initrd.target.wants/aurora-apfs-stage-cleanup.service"
  inst_simple /usr/lib/aurora/initrd/aurora-root-sysroot.conf "$systemdsystemunitdir/sysroot.mount.d/aurora-root.conf"
  inst_simple /usr/lib/aurora/initrd/aurora-root-mapper.conf "$systemdsystemunitdir/dev-mapper-root.device.d/aurora-root.conf"
  # root= names the Btrfs filesystem or APFS partition. Waiting for it must
  # outlast the first-boot preparation or passphrase prompt instead of failing
  # after 90 seconds.
  while IFS= read -r unit; do
    mkdir -p "$initdir$systemdsystemunitdir/$unit.d"
    inst_simple /usr/lib/aurora/initrd/aurora-root-mapper.conf "$systemdsystemunitdir/$unit.d/aurora-root.conf"
  done < <("${AURORA_INITRD_ROOT:-/usr/lib/aurora/aurora-initrd-root}" --root-device-units "$layout")
}
installkernel() { instmods apple_wdt dm-crypt btrfs vfat ext4 apfs loop apple_sep xts aes; }
