#!/bin/bash
# SPDX-License-Identifier: MIT
# Fedora dracut module for Aurora verified read-only A/B dm-verity root
# and authenticated writable LUKS2 /var & /var/home state.
# shellcheck disable=SC2154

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

    for binary in bash awk veritysetup dmsetup cryptsetup blkid modprobe udevadm chmod cmp cp dd head ln od grep readlink cat mkdir rm sleep sync systemctl mountpoint; do
        if path=$(command -v "$binary"); then
            inst_binary "$path" || return 1
        else
            dwarn "aurora-verified-root: $binary not found on host"
            return 1
        fi
    done

    local tool found
    found=0
    for tool in /usr/lib/systemd/systemd-veritysetup /lib/systemd/systemd-veritysetup; do
        if [[ -x $dracutsysrootdir$tool ]]; then
            inst_binary "$tool" || return 1
            found=1
            break
        fi
    done
    if [[ $found -ne 1 ]]; then
        dwarn "aurora-verified-root: systemd-veritysetup not found on host"
        return 1
    fi

    found=0
    for tool in /usr/lib/systemd/systemd-cryptsetup /lib/systemd/systemd-cryptsetup /usr/bin/systemd-cryptsetup; do
        if [[ -x $dracutsysrootdir$tool ]]; then
            inst_binary "$tool" || return 1
            found=1
            break
        fi
    done
    if [[ $found -ne 1 ]]; then
        dwarn "aurora-verified-root: systemd-cryptsetup not found on host"
        return 1
    fi

    local script
    for script in aurora-verified-root-select aurora-verified-root-verity aurora-verified-root-state; do
        inst_script "$moddir/$script" "/usr/libexec/aurora/$script" || return 1
    done

    # Embed the signed policy and slot expectations inside the initramfs.
    # Fail explicitly if required files for the selected mode are missing or symlinks.
    local ab_mode=0
    if [[ -e $dracutsysrootdir$etc/policy.json || -e $dracutsysrootdir$etc/expected-A || -e $dracutsysrootdir$etc/expected-B ]]; then
        ab_mode=1
    fi

    local -a required_files=() optional_files=()
    if [[ $ab_mode -eq 1 ]]; then
        required_files=(policy.json expected-A expected-B candidate-slot fallback-slot state.uuid \
                        trial/armed trial/spent trial/good)
        optional_files=(expected-root expected-kernel require-authenticated-state)
    else
        required_files=(expected-root state.uuid)
        optional_files=(expected-kernel require-authenticated-state)
    fi

    local rel src
    for rel in "${required_files[@]}"; do
        src="$dracutsysrootdir$etc/$rel"
        if [[ -L $src || ! -f $src ]]; then
            derror "aurora-verified-root: required policy file missing or symlink: $etc/$rel"
            return 1
        fi
        inst_simple "$src" "/etc/aurora/verified-root/$rel" || return 1
    done
    for rel in "${optional_files[@]}"; do
        src="$dracutsysrootdir$etc/$rel"
        if [[ -L $src ]]; then
            derror "aurora-verified-root: refusing symlink for policy file: $etc/$rel"
            return 1
        fi
        if [[ -f $src ]]; then
            inst_simple "$src" "/etc/aurora/verified-root/$rel" || return 1
        fi
    done

    # Single-root generator precheck + post-attach mapping verification.
    mkdir -p "$initdir$systemdsystemunitdir/systemd-veritysetup@root.service.d" \
             "$initdir$systemdsystemunitdir/sysroot.mount.d" \
             "$initdir$systemdsystemunitdir/initrd-parse-etc.service.d" \
             "$initdir$systemdsystemunitdir/initrd-switch-root.service.d" \
             "$initdir$systemdsystemunitdir/initrd-root-device.target.wants" || return 1

    inst_simple "$moddir/aurora-precheck.conf" \
        "$systemdsystemunitdir/systemd-veritysetup@root.service.d/aurora-precheck.conf" || return 1
    inst_simple "$moddir/aurora-verified-root-verify.service" \
        "$systemdsystemunitdir/aurora-verified-root-verify.service" || return 1
    inst_simple "$moddir/aurora-sysroot.conf" \
        "$systemdsystemunitdir/sysroot.mount.d/aurora-verified-root.conf" || return 1
    inst_simple "$moddir/aurora-unlock.conf" \
        "$systemdsystemunitdir/initrd-parse-etc.service.d/aurora-verified-root-unlock.conf" || return 1
    inst_simple "$moddir/aurora-mounted.conf" \
        "$systemdsystemunitdir/initrd-switch-root.service.d/aurora-verified-root-check.conf" || return 1

    if [[ -f $dracutsysrootdir$systemdsystemunitdir/systemd-udev-settle.service ]]; then
        inst_simple "$dracutsysrootdir$systemdsystemunitdir/systemd-udev-settle.service" \
            "$systemdsystemunitdir/systemd-udev-settle.service" || return 1
    fi

    # When A/B dual-slot trial policy is staged, install the A/B selector service.
    if [[ $ab_mode -eq 1 ]]; then
        inst_simple "$moddir/aurora-verified-root-select.service" \
            "$systemdsystemunitdir/aurora-verified-root-select.service" || return 1
        ln_r "$systemdsystemunitdir/aurora-verified-root-select.service" \
            "$systemdsystemunitdir/initrd-root-device.target.wants/aurora-verified-root-select.service" || return 1
    fi
}

installkernel() {
    instmods dm_verity dm_crypt dm_integrity dm_snapshot authenc brd ext4 erofs
}
