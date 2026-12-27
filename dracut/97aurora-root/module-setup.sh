#!/bin/bash
# SPDX-License-Identifier: MIT
check() { [[ -f /etc/aurora/image-layout ]] || return 1; return 0; }
depends() { echo 'systemd crypt btrfs'; }

# dracut continues after a nonzero return from install(). Stop the build
# here so an incomplete initrd cannot replace the working one.
aurora_root_require() {
  "$@" || {
    dfatal "aurora-root: failed to run $*"
    exit 1
  }
}

install() {
  local binary path unit units keyctl layout=${AURORA_IMAGE_LAYOUT:-/etc/aurora/image-layout}
  # Require both device names before installing either timeout override.
  if ! units=$("${AURORA_INITRD_ROOT:-/usr/lib/aurora/aurora-initrd-root}" --root-device-units "$layout") ||
     [[ $units != *.device$'\n'*.device ]]; then
    dfatal 'aurora-root: cannot determine root device units'
    exit 1
  fi
  for binary in bash cryptsetup btrfs blkid lsblk awk findmnt mount umount readlink stat modprobe \
    mkdir rmdir mktemp chmod dd date cat cp mv sync install grep sed kill sleep tr; do
    path=$(command -v "$binary") || {
      dfatal "aurora-root: cannot find $binary"
      exit 1
    }
    aurora_root_require inst_binary "$path"
  done
  # Per-install IDs on the first boot (aurora-initrd-root). Without them the
  # image is not offered fresh IDs (finalize-image checks the inventory).
  for binary in tune2fs e2fsck btrfstune find rm; do
    if path=$(command -v "$binary"); then
      aurora_root_require inst_binary "$path"
    else
      dwarn "aurora-root: $binary unavailable; this image cannot give an installation its own IDs"
    fi
  done
  if ! keyctl=$(command -v keyctl) || ! inst_binary "$keyctl"; then
    dwarn 'aurora-root: keyctl unavailable; the desktop password cache is disabled'
  fi
  aurora_root_require inst_binary /usr/bin/systemd-ask-password
  # A root sealed by the Secure Enclave opens through systemd-cryptsetup, which
  # runs the aurora-sep token plugin (installed by aurora-sep-luks's module).
  local tool
  for tool in /usr/lib/systemd/systemd-cryptsetup /lib/systemd/systemd-cryptsetup; do
    [[ -x $dracutsysrootdir$tool ]] && { aurora_root_require inst_binary "$tool"; break; }
  done
  # The unlock prompt uses the keymap the i18n module copies from vconsole.conf.
  dracut_module_included i18n || dwarn 'aurora-root: without the i18n module the disk password prompt uses the US keymap'
  aurora_root_require inst_simple "$layout" /etc/aurora/image-layout
  aurora_root_require inst_script /usr/lib/aurora/aurora-initrd-root
  aurora_root_require inst_simple /usr/lib/aurora/vendor/omarchy-mac-encrypt
  aurora_root_require inst_simple /usr/lib/aurora/initrd/aurora-initrd-root.service "$systemdsystemunitdir/aurora-initrd-root.service"
  aurora_root_require mkdir -p "$initdir$systemdsystemunitdir/initrd.target.wants" "$initdir$systemdsystemunitdir/sysroot.mount.d" "$initdir$systemdsystemunitdir/dev-mapper-root.device.d"
  aurora_root_require ln_r "$systemdsystemunitdir/aurora-initrd-root.service" "$systemdsystemunitdir/initrd.target.wants/aurora-initrd-root.service"
  aurora_root_require inst_simple /usr/lib/aurora/initrd/aurora-root-sysroot.conf "$systemdsystemunitdir/sysroot.mount.d/aurora-root.conf"
  aurora_root_require inst_simple /usr/lib/aurora/initrd/aurora-root-mapper.conf "$systemdsystemunitdir/dev-mapper-root.device.d/aurora-root.conf"
  # root= names the Btrfs filesystem. Once the root is encrypted that device
  # appears only after aurora-initrd-root has unlocked it, so waiting for it
  # must outlast the passphrase prompt instead of failing after 90 seconds.
  while IFS= read -r unit; do
    if ! mkdir -p "$initdir$systemdsystemunitdir/$unit.d" ||
       ! inst_simple /usr/lib/aurora/initrd/aurora-root-mapper.conf "$systemdsystemunitdir/$unit.d/aurora-root.conf"; then
      dfatal "aurora-root: cannot install root device timeout for $unit"
      exit 1
    fi
  done <<< "$units"
}
installkernel() { instmods apple_wdt dm-crypt btrfs vfat ext4; }
