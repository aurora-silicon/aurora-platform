#!/bin/sh
# SPDX-License-Identifier: MIT
# Only on the disposable root. Never write a record on a host boot.
set -eu
# NixOS exposes util-linux and coreutils through the activated system closure.
export PATH=/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin
chosen=/proc/device-tree/chosen
read_dt() { tr -d '\000' < "$chosen/$1"; }
record_kernel() {
    # Never replace partial output, even if dmesg also returns an error.
    rc=0
    ring=$(dmesg) || rc=$?
    if [ -n "$ring" ]; then
        printf '%s\n' '--- dmesg' "$ring"
        return "$rc"
    fi
    # Only kernel records from this boot can supply missing evidence.
    compact=$(printf '%s' "$1" | tr -d '-')
    printf '%s\n' "$compact" | grep -Eq '^[0-9a-f]{32}$' || return 1
    printf '%s\n' "--- kernel journal $compact"
    journalctl --no-pager --quiet --output=cat "_BOOT_ID=$compact" _TRANSPORT=kernel
}
# The preflight hashes files at rest. Also collect what each loader measured.
read_hex() {
    raw=$(od -An -v -tx1 "$1") || return 1
    printf '%s' "$raw" | tr -d '[:space:]'
}
record_loaders() {
    set -- "$1"/measurement@*
    # The host checks the exact count against the signed ESP layout.
    [ "$#" = 6 ] || [ "$#" = 7 ] || return 1
    i=0
    for node do
        [ "${node##*/}" = "measurement@$i" ] || return 1
        [ "$(read_hex "$node/reg")" = "$(printf '%08x' "$i")" ] || return 1
        stage=$(tr -d '\000' < "$node/stage") || return 1
        component=$(tr -d '\000' < "$node/component") || return 1
        digest=$(read_hex "$node/sha256") || return 1
        [ "${#digest}" = 64 ] || return 1
        printf 'measurement%d=%s/%s/%s\n' "$i" "$stage" "$component" "$digest" || return 1
        i=$((i+1))
    done
}
cleanup() {
    status=$?
    trap - 0
    # A failed read can leave useful partial evidence. Attempt both operations
    # before the unit requests a reboot, even if the log could not be opened.
    failed=0
    cd / || failed=1
    sync -f /run/first-start || failed=1
    umount /run/first-start || failed=1
    [ "$status" -eq 0 ] || exit "$status"
    [ "$failed" -eq 0 ] || exit "$failed"
}
check_receipt() {
    [ ! -e "$receipt" ]
    [ ! -L "$receipt" ]
    [ -f "$pending" ]
    canonical=$(readlink -e "$pending")
    [ "$canonical" = "$pending" ]
    attributes=$(stat -c '%u:%g:%a:%h:%s' "$pending")
    [ "$attributes" = 0:0:600:1:0 ]
    location=$(findmnt -nro TARGET,FSTYPE,FSROOT -T "$pending")
    [ "$location" = '/ btrfs /root' ]
    options=$(findmnt -nro OPTIONS -T "$pending")
    case ",$options," in
        *,ro,*) return 1 ;;
        *,rw,*) return 0 ;;
        *) return 1 ;;
    esac
}
field() {
    name=$1
    shift
    value=$("$@") || return 1
    [ -n "$value" ] || return 1
    printf '%s=%s\n' "$name" "$value"
}
trial=$(read_dt aurora,trial)
printf '%s\n' "$trial" | grep -Eq '^m1n1/fs-[a-f0-9]{16}\.bin$'
root=$(findmnt -nreo SOURCE /)
root=${root%%\[*}
esp=$(read_dt aurora,efi-system-partition)
printf '%s\n' "$esp" | grep -Eq '^[a-f0-9]{8}-([a-f0-9]{4}-){3}[a-f0-9]{12}$'
# Coldplug may still be populating the root label when the ESP link appears.
udevadm wait --timeout=20 "$root" /dev/disk/by-partuuid/"$esp"
rootdev=$(readlink -f "$root")
device=$(readlink -f /dev/disk/by-partuuid/"$esp")
root_label=$(lsblk -ndo PARTLABEL "$rootdev")
esp_label=$(lsblk -ndo PARTLABEL "$device")
[ "$root_label" = QA-FIRSTSTART-ROOT ]
[ "$esp_label" = QA-FIRSTSTART-ESP ]
for partition in "$device" "$rootdev"; do
    parent=$(lsblk -ndo PKNAME "$partition")
    [ "$parent" = nvme0n1 ]
done
[ -d /sys/firmware/efi ]
receipt=/etc/aurora-firststart/esp-clean
pending=$receipt.pending
check_receipt
mkdir -p /run/first-start
mount -t vfat -o nosuid,nodev,noexec "$device" /run/first-start
trap cleanup 0
cd /run/first-start
[ ! -e first-start.log ]
set -C
{
    sh /etc/aurora-firststart/firmware "$chosen"
    # Keep the kernel log even if a measurement is missing.
    measured=yes
    record_loaders "$chosen/aurora,boot-security" || {
        measured=no
        echo "measurement_error=incomplete"
    }
    # Keep the original NUL-terminated value in the private guest log.
    field bootargs_hex read_hex "$chosen/bootargs"
    echo "trial=$trial"
    echo "esp=$esp"
    field root lsblk -ndo PARTUUID "$rootdev"
    field root_uuid lsblk -ndo UUID "$rootdev"
    field root_type findmnt -nro FSTYPE /
    field root_path findmnt -nro FSROOT /
    compatible=$(tr '\000' ' ' < /proc/device-tree/compatible)
    [ -n "$compatible" ]
    echo "board=${compatible%% *}"
    boot_id=$(cat /proc/sys/kernel/random/boot_id)
    [ -n "$boot_id" ]
    echo "boot_id=$boot_id"
    field stage1 read_dt aurora,aura-stage1-version
    field stage2 read_dt aurora,aura-stage2-version
    field kernel uname -r
    efi=$(sha256sum EFI/BOOT/BOOTAA64.EFI)
    echo "efi=${efi%% *}"
    record_kernel "$boot_id"
    [ "$measured" = yes ]
} > first-start.log
sync -f first-start.log
echo '--- complete' >> first-start.log
sum=$(sha256sum first-start.log)
digest=${sum%% *}
[ "${#digest}" = 64 ]
case "$digest" in *[!0-9a-f]*) exit 1 ;; esac
cleanup
# A complete ESP log alone cannot show whether the last sync and unmount
# succeeded. Leave that evidence on the disposable root only on success.
check_receipt
printf 'esp-clean-v1 %s %s %s\n' "$trial" "$boot_id" "$digest" >> "$pending"
sync -f "$pending"
mv -nT -- "$pending" "$receipt"
# Some mv versions report success when no-clobber skipped the rename.
[ ! -e "$pending" ]
[ ! -L "$pending" ]
[ -f "$receipt" ]
[ ! -L "$receipt" ]
sync -f "${receipt%/*}"
