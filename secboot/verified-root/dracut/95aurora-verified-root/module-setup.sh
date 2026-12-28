#!/bin/bash
# SPDX-License-Identifier: MIT
# Fedora dracut module for Aurora verified read-only A/B dm-verity root
# and authenticated writable LUKS2 /var & /var/home state.

check() {
    local etc=${AURORA_VERIFIED_ROOT_ETC:-/etc/aurora/verified-root}
    [[ -f $dracutsysrootdir$etc/policy.json || -f $dracutsysrootdir$etc/expected-root ]] || return 1
    return 0
}

depends() {
    echo 'systemd systemd-veritysetup dm crypt'
}

install() {
    local etc=${AURORA_VERIFIED_ROOT_ETC:-/etc/aurora/verified-root}
    local binary path

    for binary in bash awk veritysetup dmsetup cryptsetup blkid cmp cp dd head od grep readlink cat mkdir rm sync systemctl mountpoint; do
        if path=$(command -v "$binary"); then
            inst_binary "$path" || return 1
        else
            dwarn "aurora-verified-root: $binary not found on host"
            return 1
        fi
    done

    local vs_tool
    for vs_tool in /usr/lib/systemd/systemd-veritysetup /lib/systemd/systemd-veritysetup; do
        [[ -x $dracutsysrootdir$vs_tool ]] && { inst_binary "$vs_tool"; break; }
    done

    local script
    for script in aurora-verified-root-select aurora-verified-root-verity aurora-verified-root-state; do
        inst_script "$moddir/$script" "/usr/libexec/aurora/$script" || return 1
    done

    # Embed the signed policy and slot expectations inside the initramfs.
    local rel
    for rel in policy.json expected-root expected-A expected-B candidate-slot fallback-slot \
               expected-kernel state.uuid require-authenticated-state \
               trial/armed trial/spent trial/good; do
        if [[ -f $dracutsysrootdir$etc/$rel && ! -L $dracutsysrootdir$etc/$rel ]]; then
            inst_simple "$dracutsysrootdir$etc/$rel" "/etc/aurora/verified-root/$rel"
        fi
    done

    # Single-root generator precheck + post-attach mapping verification.
    mkdir -p "$initdir$systemdsystemunitdir/systemd-veritysetup@root.service.d" \
             "$initdir$systemdsystemunitdir/sysroot.mount.d" \
             "$initdir$systemdsystemunitdir/initrd-parse-etc.service.d" \
             "$initdir$systemdsystemunitdir/initrd-switch-root.service.d" \
             "$initdir$systemdsystemunitdir/initrd-root-device.target.wants"

    inst_simple "$moddir/aurora-precheck.conf" \
        "$systemdsystemunitdir/systemd-veritysetup@root.service.d/aurora-precheck.conf"
    inst_simple "$moddir/aurora-verified-root-verify.service" \
        "$systemdsystemunitdir/aurora-verified-root-verify.service"
    inst_simple "$moddir/aurora-sysroot.conf" \
        "$systemdsystemunitdir/sysroot.mount.d/aurora-verified-root.conf"
    inst_simple "$moddir/aurora-unlock.conf" \
        "$systemdsystemunitdir/initrd-parse-etc.service.d/aurora-verified-root-unlock.conf"
    inst_simple "$moddir/aurora-mounted.conf" \
        "$systemdsystemunitdir/initrd-switch-root.service.d/aurora-verified-root-check.conf"

    # When A/B dual-slot trial policy is staged, install the A/B selector service.
    if [[ -f $dracutsysrootdir$etc/expected-A && -f $dracutsysrootdir$etc/expected-B ]]; then
        inst_simple "$moddir/aurora-verified-root-select.service" \
            "$systemdsystemunitdir/aurora-verified-root-select.service"
        ln_r "$systemdsystemunitdir/aurora-verified-root-select.service" \
            "$systemdsystemunitdir/initrd-root-device.target.wants/aurora-verified-root-select.service"
    fi
}

installkernel() {
    instmods dm_verity dm_crypt dm_integrity dm_snapshot authenc brd ext4 erofs
}
