#!/bin/bash
# SPDX-License-Identifier: MIT
# Build a disposable ext4 file and detached dm-verity tree. No block devices.
set -euo pipefail
export PATH=/usr/bin:/usr/sbin:/bin:/sbin LC_ALL=C
[[ $EUID != 0 && $# == 4 && $TMPDIR == /tmp/aurora-offline-* ]] || exit 2
cd "$TMPDIR"
[[ "$PWD" == "$TMPDIR" && "$1" == "$PWD/guest-initrd" ]] || exit 2
payload=$1
veritysetup=$2
install_tool=/usr/lib/dracut/dracut-install
kver=$3
module_root=$4
[[ "$kver" != */* && "$kver" != .* && -n "$kver" && "$module_root" == /* ]]
modules=${module_root%/}/usr/lib/modules/$kver
args=(--kerneldir "$modules")
if [[ $module_root != / ]]; then
    args+=(-r "$module_root")
fi
# The image has a real host-independent PID 1. Its bytes are read through
# dm-verity after the initramfs has checked the entire guest data device.
mkdir system
mkdir -p system/{dev,proc,sys,run,etc,tmp,usr/{bin,sbin,lib,lib64}}
for name in bin sbin lib lib64; do
    ln -s "usr/$name" "system/$name"
done
"$install_tool" -D "$PWD/system" -l -a bash uname systemctl grep
cat > system/usr/sbin/init <<'INIT'
#!/bin/bash
set -eu
[[ $$ == 1 ]]
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
grep -qw aurora_efi_guest=1 /proc/cmdline
grep -Eq ' / ext4 ro[, ]' /proc/mounts
grep -qx 'aurora-guest-root' /sys/block/dm-0/dm/name
echo "PASS verity root $(uname -r) read-only ext4 reached PID 1"
systemctl --force --force poweroff
INIT
chmod 755 system/usr/sbin/init
for file in system.img system.verity system.hash interrupted.img; do
    [[ ! -e $file && ! -L $file ]]
done
mkfs.ext4 -q -b 4096 -d system -O ^has_journal -E lazy_itable_init=0 -F system.img 12288
options=(--no-superblock --hash=sha256 --salt=- --data-block-size=4096 --hash-block-size=4096 --root-hash-file=system.hash)
"$veritysetup" format "${options[@]}" system.img system.verity
"$veritysetup" verify "${options[@]}" system.img system.verity
# The second read-only guest receives an incomplete copy of the same size.
# The unchanged UKI still carries the digest of the complete filesystem.
truncate -s 48M interrupted.img
dd if=system.img of=interrupted.img bs=4096 count=4 conv=notrunc status=none
if "$veritysetup" verify "${options[@]}" interrupted.img system.verity >/dev/null 2>&1; then
    echo "Unexpectedly verified an incomplete root" >&2
    exit 1
fi
mkdir "$payload/sysroot"
"$install_tool" -D "$payload" -l -a dmsetup modprobe dd switch_root
"$install_tool" -D "$payload" "${args[@]}" -m virtio_pci dm_verity
cp "$modules"/modules.{order,builtin,builtin.modinfo} "$payload/usr/lib/modules/$kver/"
depmod -b "$payload" "$kver"
