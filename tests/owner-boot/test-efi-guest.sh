#!/bin/bash
# SPDX-License-Identifier: MIT
# Boot a test UKI under the QEMU variable service with disposable keys.
# Invoke via verify-efi-guest.py, never with the live ESP.
set -euo pipefail
export PATH=/usr/bin:/usr/sbin:/bin:/sbin LC_ALL=C
[[ $EUID != 0 && ( $# == 2 || $# == 3 ) ]] || exit 2
root=$(realpath "$1")
[[ $root == /tmp/aurora-offline-*/roundtrip/root && "$root" == "$TMPDIR/roundtrip/root" ]] || exit 2
fw=/usr/share/edk2/aarch64/QEMU_EFI-qemuvars-pflash.raw
keys=$root/var/lib/aurora/secboot/keys
cd "$TMPDIR"
[[ -s system.hash ]] || exit 2
owner=2c66dc84-2cd9-4a23-8454-c38a6d92f6f6
if [[ $# == 2 ]]; then
    provision=virt-fw-vars
else
    provision=$3/usr/bin/virt-fw-vars
    python_version=$(python3 -I -c 'import sys; print("python%d.%d" % sys.version_info[:2])')
    export PYTHONPATH="$3/usr/lib/$python_version/site-packages"
fi
"$provision" --set-pk "$owner" "$keys/PK.crt" --add-kek "$owner" "$keys/KEK.crt" \
    --add-db "$owner" "$keys/db.crt" --secure-boot --output-json initial.json
unset PYTHONPATH
boot_guest() {
    local image=$1 name=$2 duration=$3 rc=0
    local -a disks=()
    local data=system.img
    if [[ $name == interrupted ]]; then data=interrupted.img; fi
    disks=(-drive "if=none,id=data,format=raw,readonly=on,file=$data"
           -device 'virtio-blk-pci,drive=data,serial=aurora-data'
           -drive 'if=none,id=hash,format=raw,readonly=on,file=system.verity'
           -device 'virtio-blk-pci,drive=hash,serial=aurora-hash')
    cp initial.json "$name.json"
    mkfs.fat -C -F 32 "$name-esp.img" 196608 >/dev/null
    mmd -i "$name-esp.img" ::/EFI ::/EFI/BOOT
    mcopy -i "$name-esp.img" "$image" ::/EFI/BOOT/BOOTAA64.EFI
    timeout --kill-after=5s "$duration" qemu-system-aarch64 \
        -machine virt,acpi=off,gic-version=3 -cpu max -accel tcg -smp 2 -m 1536 \
        -no-user-config -nodefaults -no-reboot -display none -nic none -serial stdio -monitor none \
        -drive if=pflash,unit=0,format=raw,readonly=on,file="$fw" \
        -device virtio-rng-pci -device uefi-vars-sysbus,jsonfile="$name.json" \
        -drive if=none,id=esp,format=raw,snapshot=on,file="$name-esp.img" \
        -device virtio-blk-pci,drive=esp,bootindex=1 "${disks[@]}" > "$name.log" 2>&1 || rc=$?
    tail -c 2500 "$name.log"
    if [[ $name == owner ]]; then
        [[ $rc == 0 ]]
        grep -Fq "PASS EFI guest owner $release" "$name.log"
        grep -Fq "PASS verity root $release read-only ext4 reached PID 1" "$name.log"
    elif [[ $name == interrupted ]]; then
        [[ $rc == 0 ]]
        grep -Fq "PASS EFI guest owner $release" "$name.log"
        grep -Fq 'REFUSED incomplete guest root before mount' "$name.log"
        if grep -q 'PASS verity root' "$name.log"; then return 1; fi
    else
        [[ $rc == 124 || $rc == 0 ]]
        grep -Eqi 'Security Violation|Access Denied -- rejected probably by Secure Boot' "$name.log"
        if grep -Eq 'PASS EFI guest|Run /init as init process' "$name.log"; then
            echo 'Unexpected kernel boot for a different signer' >&2
            return 1
        fi
    fi
}
release=$2
boot_guest "$root/boot/efi/EFI/BOOT/BOOTAA64.EFI" owner 180s
boot_guest "$root/boot/efi/EFI/BOOT/BOOTAA64.EFI" interrupted 180s
echo 'PASS signed UKI verified the complete filesystem and refused the interrupted copy'
boot_guest "$root/stranger.efi" stranger 35s
echo 'PASS enforcing UEFI guest accepted the owner UKI and refused the other signer'
