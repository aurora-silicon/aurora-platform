# SPDX-License-Identifier: MIT
"""Real-Mac one-shot first-boot QA runner (zero writes to installed OS)."""

from __future__ import annotations

from collections.abc import Callable
import json
import os
from pathlib import Path
import shlex
import subprocess
import time

from .assertions import count_plymouth_redraws, evaluate_boot_report, evaluate_spinner
from .overlay import build_partition_lock, build_qa_overlay_cpio, build_spinner_sampler, concat_initrd
from .payload import (
    BootArtifacts,
    PayloadInfo,
    TestDisk,
    build_test_disk,
    extract_boot_artifacts,
    extract_hw_helpers,
    run_cmd,
)
from .stage2_dt import check_payload as check_stage2_device_trees

# BOOT-SAFETY safe one-shot (traces/boot/20261220-boot-safety/README.md):
# 1. only the Mac's default stub, never an NVRAM one-shot to another stub;
# 2. arm aura-try on the Mac's own ESP with a copy of the committed Stage 2, so
#    Stage 1's trial watchdog resets a hung QA boot back to the saved default;
# 3. a GRUB one-shot (next_entry) with PID 1 off the watchdog and the kernel feeding it only
#    until watchdog.open_timeout, so a userspace hang also resets. A dracut
#    initrd that fails must reboot, not power off: with rd.shell=0 and no
#    rd.emergency=, dracut runs 'poweroff -f', and macsmc-reboot then turns the
#    Mac off for real (K114s 2026-12-20 23:40), so no watchdog can bring it back;
# 4. pacing: one trial at a time, cool down after an abnormal return, at most
#    two abnormal returns per Mac per hour (iBoot panic medic).
TRIAL_IMAGE = "m1n1/edgetry.bin"
STAGE2_SLOTS = ("aura/stage2.bin", "aurora/stage2.bin", "m1n1/boot.bin", "m1n1/boot-ctxr.bin")
# v2-watchdog SoCs: Linux apple_wdt keeps the trial watchdog on WD2 with the
# simple-reconfig route (T6050, T8132, T8140), or stops it and adopts only the
# SMC deadline (T6041). T8132 is proven: J713 came back from a restart, a
# watchdog expiry, a panic and a hung startup (2026-12-22).
V2_WATCHDOG_SOCS = frozenset({"t6040", "t6041", "t8140", "t6050", "t6051", "t8142"})
# A startup that hangs with a live kernel is never reset here (aura#991): the
# Mac stays off the network until someone reboots it over the USB-C cable.
HUNG_STARTUP_SOCS = frozenset({"t6040", "t6041"})
# No trial watchdog at all (aura 1.0.0b14.1 known issue): never eligible.
NO_TRIAL_WATCHDOG_SOCS = frozenset({"t8142"})
# On a real Mac the device tree names the Mac's own system ESP, so a QA guest's
# tools that write it would write another install's partition. Mask them in
# the guest unless a fix verification asks for them explicitly.
HOST_ESP_WRITERS = ("aurora-wifi-firmware.service",)
# A QA boot must come back by itself. dracut's failure path (dracut-emergency,
# dracut-lib emergency_shell) opens a shell when rd.shell is on, and otherwise
# runs rd.emergency=, which defaults to poweroff. Say reboot explicitly.
QA_INITRD_FAILURE_ACTION = ("rd.shell=0", "rd.emergency=reboot")
# Base cmdline tokens the QA boot sets itself; any copy in the base is dropped.
QA_OWNED_CMDLINE_PREFIXES = (
    "aurora.qa",
    "systemd.watchdog_sec=",
    "watchdog.open_timeout=",
    "panic=",
    "rd.shell",
    "rdshell",
    "rd.emergency=",
    "rd.break",
    "rdbreak",
    "ftrace",
)
COOLDOWN_SECONDS = 15 * 60
# GRUB on the Mac's installed system. Fedora: grub2-* tools and BLS entries.
# Debian and Ubuntu: grub-* tools; the one-shot entry goes in custom.cfg, which
# grub.cfg sources and update-grub never writes. There the default is often a
# menu position (GRUB_DEFAULT=0), so saved_entry can be empty.
GRUB_HOST = r"""qa_boot=${QA_BOOT:-/boot}
if command -v grub2-editenv >/dev/null 2>&1; then
  qa_editenv() { grub2-editenv "$@"; }
  qa_reboot_once() { grub2-reboot "$1"; }
  qa_custom=""
else
  qa_editenv() { grub-editenv "$@"; }
  qa_reboot_once() { grub-reboot "$1"; }
  qa_custom=$qa_boot/grub/custom.cfg
fi
qa_env() { qa_editenv list 2>/dev/null | sed -n "s/^$1=//p"; }
qa_saved() {
  local v; v=$(qa_env saved_entry)
  [ -n "$v" ] || [ -z "$qa_custom" ] || v=$(sed -n 's/^ *set default="\([^"$]*\)".*/grub.cfg default \1/p' "$qa_boot/grub/grub.cfg" 2>/dev/null | head -n 1)
  printf '%s\n' "$v"
}
qa_remove_entries() {
  rm -f "$qa_boot"/loader/entries/zzz-firstboot-qa-"$1"*.conf
  if [ -n "$qa_custom" ] && head -n 1 "$qa_custom" 2>/dev/null | grep -q "^# zzz-firstboot-qa-$1"; then rm -f "$qa_custom"; fi
}
"""
# The one-shot must clear itself: GRUB can write its environment block only on
# a plain file system, and next_entry that stays set would boot the test image
# again and again.
GRUB_HOST_CHECK = r"""if [ -n "$qa_custom" ]; then
  cfg=$qa_boot/grub/grub.cfg
  grep -q 'save_env.* next_entry' "$cfg" && grep -q 'source .*/custom\.cfg' "$cfg" || { echo "ERR: grub.cfg has no self-clearing next_entry or does not read custom.cfg"; exit 7; }
  [ ! -e "$qa_custom" ] || { echo "ERR: $qa_custom exists"; exit 7; }
  case $(findmnt -no FSTYPE -T "$qa_boot/grub") in ext2|ext3|ext4|vfat) ;; *) echo "ERR: GRUB cannot clear next_entry on this /boot file system"; exit 7;; esac
fi
"""
MAX_ABNORMAL_PER_HOUR = 2


class BootSafetyRefusal(RuntimeError):
    """The Mac is not eligible for a safe one-shot QA boot right now."""


def _state_dir() -> Path:
    import os

    return Path(os.environ.get("AURORA_QA_STATE_DIR", Path.home() / ".cache" / "aurora-firstboot-qa"))


def _abnormal_log(host: str) -> Path:
    return _state_dir() / f"abnormal-{host}.json"


def _load_abnormal(host: str) -> list[float]:
    path = _abnormal_log(host)
    try:
        data = json.loads(path.read_text())
        return [float(t) for t in data if isinstance(t, (int, float))]
    except (OSError, ValueError):
        return []


def record_abnormal_return(host: str, now: float | None = None) -> None:
    now = time.time() if now is None else now
    stamps = [t for t in _load_abnormal(host) if now - t < 3600] + [now]
    path = _abnormal_log(host)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(stamps))


def check_pacing(host: str, now: float | None = None) -> None:
    """Refuse while the Mac cools down after an abnormal return (BOOT-SAFETY step 4)."""
    now = time.time() if now is None else now
    recent = [t for t in _load_abnormal(host) if now - t < 3600]
    if recent and now - max(recent) < COOLDOWN_SECONDS:
        wait = int(COOLDOWN_SECONDS - (now - max(recent)))
        raise BootSafetyRefusal(f"{host}: cooling down after an abnormal return ({wait}s left)")
    if len(recent) >= MAX_ABNORMAL_PER_HOUR:
        raise BootSafetyRefusal(f"{host}: {len(recent)} abnormal returns in the last hour (max {MAX_ABNORMAL_PER_HOUR})")


# B13 (12-22, linux#7370): on M4 Pro/Max and M5 Pro a burst of warm restarts
# makes Apple's boot code refuse the Aurora volume ("The version of macOS on
# the selected disk needs to be reinstalled"). ORCH5 rule: at most 3 restarts
# in 10 minutes there. A row restarts twice per QA boot: this runner into the
# boot, then the guest back to the installed system about a minute later. So
# this runner's own restarts on these SoCs are at least RESTART_SPACING_SECONDS
# apart, across rows too, which keeps any 10 minutes to 3 restarts.
RESTART_SPACED_SOCS = frozenset({"t6040", "t6041", "t6050", "t6051"})
RESTART_SPACING_SECONDS = 630


def restart_spacing_for(soc: str) -> int:
    raw = os.environ.get("AURORA_QA_RESTART_SPACING")
    if raw is not None:
        return max(0, int(raw))
    return RESTART_SPACING_SECONDS if soc in RESTART_SPACED_SOCS else 0


def _restart_log(host: str) -> Path:
    return _state_dir() / f"last-restart-{host}.json"


def restart_wait_seconds(host: str, spacing: int, now: float | None = None) -> float:
    """Seconds to wait before this runner may restart host again."""
    if spacing <= 0:
        return 0.0
    now = time.time() if now is None else now
    try:
        last = float(json.loads(_restart_log(host).read_text()))
    except (OSError, ValueError, TypeError):
        return 0.0
    return max(0.0, min(float(spacing), last + spacing - now))


def record_restart(host: str, now: float | None = None) -> None:
    now = time.time() if now is None else now
    path = _restart_log(host)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(now))


def check_soc_eligible(compatible: str, *, allow_v2_watchdog: bool = False, cable_reboot_ready: bool = False) -> str:
    """Return the SoC name, or refuse a Mac the safe one-shot is not proven on (step 5)."""
    socs = [c.split(",", 1)[1] for c in compatible.split() if c.startswith("apple,t")]
    soc = socs[0] if socs else ""
    if not soc:
        raise BootSafetyRefusal(f"unknown SoC (compatible={compatible!r})")
    if soc in NO_TRIAL_WATCHDOG_SOCS:
        raise BootSafetyRefusal(f"{soc}: Stage 1 has no trial watchdog on this SoC")
    if soc in V2_WATCHDOG_SOCS and not allow_v2_watchdog:
        raise BootSafetyRefusal(
            f"{soc}: v2-watchdog SoC; the safe one-shot is not proven on it yet (--allow-v2-watchdog)"
        )
    if soc in HUNG_STARTUP_SOCS and not cable_reboot_ready:
        raise BootSafetyRefusal(
            f"{soc}: does not come back from a hung startup (aura#991); pass --cable-reboot-ready only "
            "with a neighbour Mac that can reboot this one over USB-C"
        )
    return soc


def _ssh(host: str, remote_cmd: str, *, timeout: int = 60, check: bool = True, sudo: bool = True) -> subprocess.CompletedProcess[str]:
    cmd = [
        "ssh",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "BatchMode=yes",
        "-o",
        "ServerAliveInterval=10",
        "-o",
        "ServerAliveCountMax=3",
        host,
        "sudo -n bash -s" if sudo else "bash -s",
    ]
    return subprocess.run(
        cmd,
        input=('export PATH="/usr/sbin:/sbin:$PATH"\n' + remote_cmd) if sudo else remote_cmd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
        timeout=timeout,
    )


def _copy_stream(sender: str, receiver: str, what: str, timeout: int) -> None:
    proc = subprocess.run(
        ["bash", "-o", "pipefail", "-c", f"{sender} | {receiver}"],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"{what} failed ({proc.returncode}): {proc.stderr.strip()}")


def _ssh_pipe(host: str, remote_cmd: str) -> str:
    return f"ssh -o ConnectTimeout=10 -o BatchMode=yes {shlex.quote(host)} {shlex.quote(remote_cmd)}"


def _scp_to(local: Path, host: str, remote: str, *, timeout: int = 600) -> None:
    """Copy one file to the Mac. Sparse tar + zstd: holes never cross the wire, and
    every distro has both tools (Ubuntu installs no rsync)."""
    remote_path = Path(remote)
    remote_dir = shlex.quote(str(remote_path.parent))
    local_name = shlex.quote(local.name)
    remote_cmd = f"sudo -n mkdir -p {remote_dir} && zstd -d -q | sudo -n tar -C {remote_dir} -xS"
    if local.name != remote_path.name:
        remote_cmd += f" && sudo -n mv -f {remote_dir}/{local_name} {remote_dir}/{shlex.quote(remote_path.name)}"
    _copy_stream(
        f"tar -C {shlex.quote(str(local.parent))} -cS {local_name} | zstd -3 -T4 -q",
        _ssh_pipe(host, f"bash -o pipefail -c {shlex.quote(remote_cmd)}"),
        f"transfer to {host}:{remote}", timeout,
    )


def _scp_from(host: str, remote_dir: str, local_dir: Path, *, timeout: int = 120) -> None:
    """Copy the contents of a directory on the Mac into local_dir."""
    local_dir.mkdir(parents=True, exist_ok=True)
    remote_cmd = f"sudo -n tar -C {shlex.quote(remote_dir)} -cS . | zstd -3 -q"
    _copy_stream(
        _ssh_pipe(host, f"bash -o pipefail -c {shlex.quote(remote_cmd)}"),
        f"zstd -d -q | tar -C {shlex.quote(str(local_dir))} -xS --no-same-owner",
        f"transfer from {host}:{remote_dir}", timeout,
    )


def _preflight_mac(host: str) -> dict:
    script = GRUB_HOST + r"""set -euo pipefail
for tool in rpm dnf dnf5 dpkg apt-get update-grub kernel-install dracut; do
  pgrep -x "$tool" >/dev/null 2>&1 && { echo "ERR: package install running"; exit 2; } || true
done
boot_avail=$(df -m --output=avail /boot | tail -n 1 | tr -dc '0-9')
efi_avail=$(df -m --output=avail /boot/efi | tail -n 1 | tr -dc '0-9')
[ "${boot_avail:-0}" -ge 300 ] || { echo "ERR: /boot has ${boot_avail}M < 300M"; exit 3; }
[ "${efi_avail:-0}" -ge 100 ] || { echo "ERR: /boot/efi has ${efi_avail}M < 100M"; exit 4; }
saved=$(qa_saved || true)
next=$(qa_env next_entry || true)
[ -n "$saved" ] || { echo "ERR: saved_entry empty"; exit 5; }
[ -z "$next" ] || { echo "ERR: next_entry already set ($next)"; exit 6; }
""" + GRUB_HOST_CHECK + r"""# BOOT-SAFETY step 1: the Mac's default stub only, no leftover trial marker.
[ ! -e /boot/efi/aura-try ] || { echo "ERR: /boot/efi/aura-try exists"; exit 8; }
[ ! -e /boot/efi/m1n1/edgetry.bin ] || { echo "ERR: /boot/efi/m1n1/edgetry.bin exists"; exit 8; }
if command -v aurora-bless >/dev/null 2>&1; then
  cur=$(aurora-bless --get-boot 2>/dev/null || true)
  nxt=$(aurora-bless --next --get-boot 2>/dev/null || true)
  [ "$cur" = "$nxt" ] || { echo "ERR: NVRAM next boot ($nxt) differs from the default ($cur)"; exit 9; }
fi
# The committed Stage 2: the slot whose image holds the running Stage 2 version.
s2ver=$(tr -d '\0' < /proc/device-tree/chosen/aurora,aura-stage2-version 2>/dev/null || true)
[ -n "$s2ver" ] || { echo "ERR: no aurora,aura-stage2-version in the device tree"; exit 10; }
slot=""; slot_sha=""
for cand in __SLOTS__; do
  if [ -f "/boot/efi/$cand" ] && grep -q -a -F "$s2ver" "/boot/efi/$cand"; then
    sha=$(sha256sum "/boot/efi/$cand" | cut -d' ' -f1)
    if [ -z "$slot" ]; then
      slot=$cand; slot_sha=$sha
    elif [ "$sha" != "$slot_sha" ]; then
      echo "ERR: two different Stage 2 slots hold the running version $s2ver ($slot, $cand)"; exit 10
    fi
  fi
done
[ -n "$slot" ] || { echo "ERR: no Stage 2 slot holds the running version $s2ver"; exit 10; }
compatible=$(tr '\0' ' ' < /proc/device-tree/compatible)
boot_id=$(cat /proc/sys/kernel/random/boot_id)
uname_r=$(uname -r)
selinux=$(getenforce 2>/dev/null || echo none)
stage2=$(tr -d '\0' < /proc/device-tree/chosen/asahi,m1n1-stage2-version 2>/dev/null || echo unknown)
mem_mb=$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo)
printf 'boot_id=%s\nuname=%s\nsaved_entry=%s\nselinux=%s\nstage2=%s\nmem_mb=%s\nboot_avail_mb=%s\nefi_avail_mb=%s\n' \
  "$boot_id" "$uname_r" "$saved" "$selinux" "$stage2" "$mem_mb" "$boot_avail" "$efi_avail"
printf 'displays=%s\n' "$(cat /sys/class/drm/*/status 2>/dev/null | grep -cx connected || true)"
printf 'stage2_version=%s\nstage2_slot=%s\nstage2_sha=%s\ncompatible=%s\n' "$s2ver" "$slot" "$slot_sha" "$compatible"
""".replace("__SLOTS__", " ".join(STAGE2_SLOTS))
    proc = _ssh(host, script, timeout=60, check=False)
    if proc.returncode != 0:
        raise BootSafetyRefusal(f"{host} preflight refused: {(proc.stdout + proc.stderr).strip()}")
    info: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k.strip()] = v.strip()
    return info


def _sweep_leftovers(host: str) -> dict:
    """Remove this harness's own leftovers from an earlier run that never came back
    (its cleanup could not reach the Mac): QA BLS entries, staged kernels, backing
    disks, and a spent aura-try marker that names the QA trial image. A marker
    that is still armed, or names another image, is left for preflight to refuse."""
    script = GRUB_HOST + f"""set -uo pipefail
qa_env next_entry | grep -q '^zzz-firstboot-qa-' && qa_editenv - unset next_entry
removed=$(ls -d /boot/loader/entries/zzz-firstboot-qa-*.conf /boot/firstboot-qa-* /var/lib/aurora-qa/* 2>/dev/null | wc -l)
qa_remove_entries ""
rm -rf /boot/firstboot-qa-* /var/lib/aurora-qa/* 2>/dev/null
marker=$(head -n 1 /boot/efi/aura-try 2>/dev/null || echo absent)
target=$(sed -n 2p /boot/efi/aura-try 2>/dev/null || true)
if [ "$marker" = spent ] && [ "$target" = {shlex.quote(TRIAL_IMAGE)} ]; then
  rm -f /boot/efi/aura-try /boot/efi/{TRIAL_IMAGE}
  removed=$((removed+1))
fi
sync
printf 'removed=%s\\nmarker=%s\\n' "$removed" "$marker"
"""
    proc = _ssh(host, script, timeout=60, check=False)
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _select_backing(host: str, run_id: str, *, prefer_scratch: bool = False) -> dict:
    """Choose an isolated backing directory (NVMe /var/lib/aurora-qa by default, or SD scratch)."""
    prefer_flag = "1" if prefer_scratch else "0"
    script = f"""set -euo pipefail
RUN_ID={shlex.quote(run_id)}
PREFER_SCRATCH={prefer_flag}
# Only use SD scratch when requested (some distro initrds omit sdhci/mmc_block).
if [ "$PREFER_SCRATCH" = "1" ]; then
  scratch_dev=""
  for dev in /dev/mmcblk0p1; do
    if [ -b "$dev" ]; then
      fstype=$(blkid -s TYPE -o value "$dev" 2>/dev/null || true)
      if [ "$fstype" = "ext4" ] || [ "$fstype" = "btrfs" ]; then
        scratch_dev="$dev"
        break
      fi
    fi
  done
  if [ -n "$scratch_dev" ]; then
    mkdir -p /run/aurora-qa-scratch
    mountpoint -q /run/aurora-qa-scratch || mount "$scratch_dev" /run/aurora-qa-scratch
    avail=$(df -BG --output=avail /run/aurora-qa-scratch | tail -n 1 | tr -dc '0-9')
    if [ "${{avail:-0}}" -ge 25 ]; then
      mkdir -p "/run/aurora-qa-scratch/aurora-qa/$RUN_ID"
      uuid=$(blkid -s UUID -o value "$scratch_dev")
      printf 'dir=/run/aurora-qa-scratch/aurora-qa/%s\nuuid=%s\nopts=\nrelpath=aurora-qa/%s/disk.img\nscratch_mount=/run/aurora-qa-scratch\n' \
        "$RUN_ID" "$uuid" "$RUN_ID"
      exit 0
    fi
  fi
fi
# Isolated directory under /var/lib/aurora-qa (never touches any other OS partition;
# NVMe driver is guaranteed present in every Apple Silicon distro initrd).
avail=$(df -BG --output=avail /var/lib | tail -n 1 | tr -dc '0-9')
[ "${{avail:-0}}" -ge 12 ] || {{ echo "ERR: /var/lib has ${{avail}}G < 12G"; exit 7; }}
mkdir -p "/var/lib/aurora-qa/$RUN_ID"
uuid=$(findmnt -n -o UUID /)
opts=$(findmnt -n -o OPTIONS / | tr ',' '\n' | grep '^subvol=' | head -n 1 || true)
opts="${{opts#subvol=/}}"
[ -n "$opts" ] && opts="subvol=$opts" || true
printf 'dir=/var/lib/aurora-qa/%s\nuuid=%s\nopts=%s\nrelpath=var/lib/aurora-qa/%s/disk.img\nscratch_mount=\n' \
  "$RUN_ID" "$uuid" "$opts" "$RUN_ID"
"""
    proc = _ssh(host, script, timeout=30)
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _wait_return_to_production(host: str, prev_boot_id: str, expect_uname: str, *, timeout_sec: int = 420,
                               before_poll: Callable[[], None] | None = None) -> dict:
    """Wait for the Mac to reboot into the one-shot QA guest and return to production OS."""
    deadline = time.monotonic() + timeout_sec
    saw_down = False
    while time.monotonic() < deadline:
        if before_poll is not None:
            before_poll()
        try:
            proc = _ssh(
                host,
                GRUB_HOST + "printf 'boot_id=%s\\nuname=%s\\nsaved=%s\\nnext=%s\\nselinux=%s\\nfailed=%s\\n' "
                '"$(cat /proc/sys/kernel/random/boot_id)" "$(uname -r)" '
                '"$(qa_saved)" "$(qa_env next_entry)" '
                '"$(getenforce 2>/dev/null || echo none)" '
                '"$(systemctl --failed --no-legend --plain 2>/dev/null | wc -l)"',
                timeout=15,
                check=False,
            )
        except subprocess.TimeoutExpired:
            saw_down = True
            time.sleep(5)
            continue
        if proc.returncode != 0:
            saw_down = True
            time.sleep(5)
            continue
        state: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                state[k.strip()] = v.strip()
        if state.get("boot_id") and state["boot_id"] != prev_boot_id:
            if state.get("uname") == expect_uname:
                return state
        time.sleep(5)
    raise TimeoutError(
        f"{host} did not return to production ({expect_uname}) within {timeout_sec}s (saw_down={saw_down})"
    )


def _build_hw_cmdline(
    base_cmdline: str,
    disk: TestDisk,
    backing: dict,
    *,
    boot_num: int,
    budget: int,
    ram_copy: bool = False,
    allow_host_esp_writers: bool = False,
) -> str:
    tokens = [
        t
        for t in base_cmdline.split()
        if not t.startswith(QA_OWNED_CMDLINE_PREFIXES)
    ]
    if not any(t.startswith("root=") for t in tokens):
        target_uuid = disk.image_root_uuid if boot_num == 1 else disk.root_uuid
        tokens.insert(0, f"root=UUID={target_uuid}")
    extra = [
        "aurora.qa=1",
        f"aurora.qa.boot_num={boot_num}",
        f"aurora.qa.budget={budget}",
        "aurora.qa.action=reboot",
        f"aurora.qa.backing_uuid={backing['uuid']}",
        f"aurora.qa.backing_path={backing['relpath']}",
        f"aurora.qa.ram_copy={'1' if ram_copy else '0'}",
        f"aurora.qa.expect_root={disk.root_uuid}",
        f"aurora.qa.expect_boot={disk.boot_uuid}",
        f"aurora.qa.expect_esp={disk.esp_serial}",
        f"aurora.qa.orig_root_bytes={disk.orig_root_bytes}",
        f"aurora.qa.install_ids={1 if getattr(disk, 'install_ids', True) else 0}",
        # BOOT-SAFETY step 3: PID 1 never takes over the adopted trial watchdog;
        # the kernel feeds it only until open_timeout, so a userspace hang resets.
        "panic=10",
        "systemd.watchdog_sec=off",
        f"watchdog.open_timeout={budget + 60}",
        # A failed dracut initrd reboots to the saved default at once: no
        # emergency shell that waits for the watchdog, and never dracut's
        # rd.shell=0 default of 'poweroff -f', which leaves the Mac off.
        *QA_INITRD_FAILURE_ACTION,
        "systemd.gpt_auto=0",
        # Record plymouthd's DIRTYFB calls (information only).
        "ftrace=function",
        "ftrace_filter=drm_mode_dirtyfb_ioctl",
    ]
    if not allow_host_esp_writers:
        extra.extend(f"systemd.mask={unit}" for unit in HOST_ESP_WRITERS)
    if backing.get("opts"):
        extra.append(f"aurora.qa.backing_opts={backing['opts']}")
    return " ".join(tokens + extra)


def _entry_script(run_id: str, boot_num: int, cmdline: str) -> str:
    """Shell that writes the one-shot GRUB entry the way the Mac's installed system reads it."""
    entry_id = f"zzz-firstboot-qa-{run_id}-b{boot_num}"
    title = f"Aurora First-Boot QA ({run_id} boot {boot_num})"
    if "'" in cmdline or "\n" in cmdline:
        raise ValueError(f"kernel command line cannot be quoted for GRUB: {cmdline!r}")
    bls_text = (
        f"title {title}\n"
        f"version firstboot-qa-{run_id}-b{boot_num}\n"
        f"linux /firstboot-qa-{run_id}/vmlinuz\n"
        f"initrd /firstboot-qa-{run_id}/initrd.img\n"
        f"options {cmdline}\n"
        f"grub_arg --unrestricted\n"
    )
    # /boot may be its own file system or a directory of /: ask GRUB for the path.
    quoted = " ".join(f"'{token}'" for token in cmdline.split())
    menu_text = (
        f"# {entry_id}\n"
        f"menuentry '{title}' --id '{entry_id}' --unrestricted {{\n"
        f"  search --no-floppy --fs-uuid --set=root @UUID@\n"
        f"  linux @PREFIX@/firstboot-qa-{run_id}/vmlinuz {quoted}\n"
        f"  initrd @PREFIX@/firstboot-qa-{run_id}/initrd.img\n"
        f"}}\n"
    )
    return GRUB_HOST + f"""set -euo pipefail
if [ -z "$qa_custom" ]; then
cat > "$qa_boot"/loader/entries/{entry_id}.conf <<'EOF'
{bls_text}EOF
else
  qa_remove_entries {shlex.quote(run_id)}
  [ ! -e "$qa_custom" ] || {{ echo "ERR: $qa_custom exists"; exit 13; }}
  uuid=$(findmnt -no UUID -T "$qa_boot/firstboot-qa-{run_id}")
  prefix=$(grub-mkrelpath "$qa_boot"); prefix=${{prefix%/}}
  [ -n "$uuid" ] || {{ echo "ERR: no file system UUID for $qa_boot"; exit 13; }}
sed -e "s#@UUID@#$uuid#" -e "s#@PREFIX@#$prefix#" > "$qa_custom" <<'EOF'
{menu_text}EOF
  grub-script-check "$qa_custom" || {{ rm -f "$qa_custom"; echo "ERR: GRUB cannot read the one-shot entry"; exit 13; }}
fi
"""


def _check_unchanged_after_wait(host: str, prev_boot_id: str) -> None:
    """Refuse a restart if, during the wait, the Mac restarted or a package tool started."""
    out = _ssh(host, """echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
for tool in rpm dnf dnf5 dpkg apt-get update-grub kernel-install dracut; do
  if pgrep -x "$tool" >/dev/null; then echo "busy=$tool"; fi
done
""", timeout=20).stdout.split()
    if f"boot_id={prev_boot_id}" not in out:
        raise BootSafetyRefusal(f"{host} was restarted during the wait; nothing was armed")
    busy = [x.split("=", 1)[1] for x in out if x.startswith("busy=")]
    if busy:
        raise BootSafetyRefusal(f"{host}: {', '.join(busy)} started during the wait; nothing was armed")


def _stage_and_oneshot_boot(
    *,
    host: str,
    run_id: str,
    boot_num: int,
    kernel_local: Path,
    initrd_local: Path,
    cmdline: str,
    prev_boot_id: str,
    expect_uname: str,
    budget: int,
    stage2_slot: str,
    stage2_sha: str,
    restart_spacing: int = 0,
) -> tuple[dict, float]:
    """Stage kernel+initrd+one-shot GRUB entry, reboot Mac, and await production return."""
    boot_dir_remote = f"/boot/firstboot-qa-{run_id}"
    entry_id = f"zzz-firstboot-qa-{run_id}-b{boot_num}"

    _ssh(host, f"mkdir -p {shlex.quote(boot_dir_remote)}", timeout=20)
    _scp_to(kernel_local, host, f"{boot_dir_remote}/vmlinuz", timeout=180)
    _scp_to(initrd_local, host, f"{boot_dir_remote}/initrd.img", timeout=300)

    arm_script = _entry_script(run_id, boot_num, cmdline) + f"""
# BOOT-SAFETY step 2: arm Stage 1's trial watchdog on this Mac's own ESP with
# an exact copy of the committed Stage 2.
SLOT=/boot/efi/{shlex.quote(stage2_slot)}
TRY=/boot/efi/{TRIAL_IMAGE}
[ "$(sha256sum "$SLOT" | cut -d' ' -f1)" = {shlex.quote(stage2_sha)} ] || {{ echo "ERR: Stage 2 slot changed"; exit 12; }}
cp -f "$SLOT" "$TRY"
sync
[ "$(sha256sum "$TRY" | cut -d' ' -f1)" = {shlex.quote(stage2_sha)} ] || {{ rm -f "$TRY"; echo "ERR: trial copy mismatch"; exit 12; }}
printf 'armed\\n%s\\n' {shlex.quote(TRIAL_IMAGE)} > /boot/efi/aura-try
sync
qa_reboot_once {shlex.quote(entry_id)}
next=$(qa_env next_entry)
[ "$next" = {shlex.quote(entry_id)} ] || {{ echo "ERR: next_entry mismatch ($next)"; exit 11; }}
sync
"""
    wait = restart_wait_seconds(host, restart_spacing)
    if wait > 0:
        print(f"[firstboot-qa] {host}: waiting {int(wait)}s so restarts stay at most 3 in 10 min (B13)",
              flush=True)
        time.sleep(wait)
        _check_unchanged_after_wait(host, prev_boot_id)
    _ssh(host, arm_script, timeout=30)

    record_restart(host)
    t0 = time.monotonic()
    # Reboot in background so SSH exits cleanly.
    _ssh(host, "nohup sh -c 'sleep 1; systemctl reboot' >/dev/null 2>&1 &", timeout=20, check=False)
    try:
        prod_state = _wait_return_to_production(host, prev_boot_id, expect_uname, timeout_sec=budget + 240)
    except TimeoutError:
        # Did not come back by itself: count it, so the next trial waits (step 4).
        record_abnormal_return(host)
        raise
    elapsed = round(time.monotonic() - t0, 2)
    prod_state["trial"] = _disarm_trial(host, stage2_slot, stage2_sha)
    return prod_state, elapsed


def _disarm_trial(host: str, stage2_slot: str, stage2_sha: str) -> dict:
    """Read back and remove the aura-try marker and trial image; check the slot is untouched."""
    script = f"""set -uo pipefail
marker=$(head -n 1 /boot/efi/aura-try 2>/dev/null || echo absent)
rm -f /boot/efi/aura-try /boot/efi/{TRIAL_IMAGE}
sync
slot_sha=$(sha256sum /boot/efi/{shlex.quote(stage2_slot)} 2>/dev/null | cut -d' ' -f1)
printf 'marker=%s\\nslot_unchanged=%s\\n' "$marker" "$([ "$slot_sha" = {shlex.quote(stage2_sha)} ] && echo yes || echo no)"
"""
    proc = _ssh(host, script, timeout=30, check=False)
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _shows_spinner(profile: str) -> bool:
    """Minimal images and Omarchy's text setup boot without the Plymouth splash by design."""
    return not profile.endswith("-minimal") and not profile.startswith("omarchy-")


def _display_connected(pre: dict, out_dir: Path) -> bool | None:
    """Did the test boot drive a display? None when the Mac had none itself, or the guest recorded nothing."""
    try:
        status = (out_dir / "drm-connectors.txt").read_text(errors="replace").split()
    except OSError:
        return None
    return "connected" in status if status and int(pre.get("displays") or 0) else None


def _abnormal(state: dict, report: dict | None, wall: float, budget: int, boot_num: int | None = None) -> str | None:
    """Why a QA boot did not come back through a clean reboot (BOOT-SAFETY step 4), or None."""
    if report is None or (boot_num is not None and str(report.get("boot_num", boot_num)) != str(boot_num)):
        return "no qa-report (hang reset by the trial watchdog or panic)"
    if wall > budget + 120:
        return f"wall time {wall:.0f}s over budget {budget}s"
    if state.get("trial", {}).get("marker") not in ("spent", "absent"):
        return f"aura-try marker not spent ({state.get('trial', {}).get('marker')})"
    return None


def _remote_extract_qa_out_and_boot2(
    host: str,
    backing: dict,
    local_out_dir: Path,
    local_boot2_dir: Path,
) -> tuple[dict | None, str]:
    """Mount p4 (AURORA_QA_OUT) and p2 (Boot) of the disposable disk on the Mac."""
    remote_out = f"{backing['dir']}/extracted-out"
    remote_boot2 = f"{backing['dir']}/extracted-boot2"
    disk_remote = f"{backing['dir']}/disk.img"
    scratch_mount = backing.get("scratch_mount", "")
    script = f"""set -euo pipefail
SCRATCH_MNT={shlex.quote(scratch_mount)}
if [ -n "$SCRATCH_MNT" ] && ! mountpoint -q "$SCRATCH_MNT"; then
  mkdir -p "$SCRATCH_MNT"
  mount /dev/mmcblk0p1 "$SCRATCH_MNT"
fi
DISK={shlex.quote(disk_remote)}
OUT={shlex.quote(remote_out)}
B2={shlex.quote(remote_boot2)}
rm -rf "${{OUT:?}}" "${{B2:?}}"
mkdir -p "$OUT" "$B2" /run/aurora-qa-inspect-out /run/aurora-qa-inspect-boot /run/aurora-qa-inspect-esp
loop=$(losetup --find --show --partscan --sector-size 4096 "$DISK")
trap 'umount /run/aurora-qa-inspect-out /run/aurora-qa-inspect-root /run/aurora-qa-inspect-boot /run/aurora-qa-inspect-esp 2>/dev/null || true; losetup -d "$loop" 2>/dev/null || true' EXIT
udevadm settle --timeout=15 || true
if mount -o ro "${{loop}}p4" /run/aurora-qa-inspect-out 2>/dev/null; then
  cp -a /run/aurora-qa-inspect-out/. "$OUT/" || true
  umount /run/aurora-qa-inspect-out
fi
# Keep the guest's own journal: a boot that hung wrote no report.
mkdir -p /run/aurora-qa-inspect-root
if mount -o ro,subvol=root "${{loop}}p3" /run/aurora-qa-inspect-root 2>/dev/null; then
  cp -a /run/aurora-qa-inspect-root/var/log/journal "$OUT/guest-journal" 2>/dev/null || true
  umount /run/aurora-qa-inspect-root || true
fi
mount -o ro "${{loop}}p2" /run/aurora-qa-inspect-boot
mount -o ro "${{loop}}p1" /run/aurora-qa-inspect-esp
# Copy boot config + newest kernel/initrd for Boot 2 inspection.
cp -a /run/aurora-qa-inspect-boot/. "$B2/" 2>/dev/null || true
mkdir -p "$B2/esp"
cp -a /run/aurora-qa-inspect-esp/limine.conf "$B2/esp/" 2>/dev/null || true
cp -a /run/aurora-qa-inspect-esp/EFI "$B2/esp/" 2>/dev/null || true
cp -a /run/aurora-qa-inspect-esp/Aurora "$B2/esp/" 2>/dev/null || true
blkid -c /dev/null -s UUID -o value "${{loop}}p3" > "$OUT/host-seen-root-uuid.txt" || true
blkid -c /dev/null -s UUID -o value "${{loop}}p2" > "$OUT/host-seen-boot-uuid.txt" || true
[ -f "$(dirname "$DISK")/attach-error.log" ] && cp -f "$(dirname "$DISK")/attach-error.log" "$OUT/" || true
[ -f "$(dirname "$DISK")/initrd-watchdog.log" ] && cp -f "$(dirname "$DISK")/initrd-watchdog.log" "$OUT/" || true
chmod -R a+rX "$OUT" "$B2" || true
"""
    _ssh(host, script, timeout=120)
    local_out_dir.mkdir(parents=True, exist_ok=True)
    _scp_from(host, f"{remote_out}/", local_out_dir, timeout=120)
    local_boot2_dir.mkdir(parents=True, exist_ok=True)
    _scp_from(host, f"{remote_boot2}/", local_boot2_dir, timeout=300)

    report_file = local_out_dir / "qa-report.json"
    report = json.loads(report_file.read_text()) if report_file.is_file() else None
    host_root_uuid = ""
    f_ru = local_out_dir / "host-seen-root-uuid.txt"
    if f_ru.is_file():
        host_root_uuid = f_ru.read_text().strip()
    return report, host_root_uuid


def _cleanup_mac(host: str, run_id: str, backing: dict) -> dict:
    """Remove all QA staging files and GRUB entries, and verify saved default restored."""
    boot_dir = f"/boot/firstboot-qa-{run_id}"
    backing_dir = backing.get("dir", "")
    scratch_mount = backing.get("scratch_mount", "")
    script = GRUB_HOST + f"""set -euo pipefail
BOOT_DIR={shlex.quote(boot_dir)}
BACKING_DIR={shlex.quote(backing_dir)}
SCRATCH_MNT={shlex.quote(scratch_mount)}
RUN_ID={shlex.quote(run_id)}
if [ -n "$SCRATCH_MNT" ] && ! mountpoint -q "$SCRATCH_MNT"; then
  mount /dev/mmcblk0p1 "$SCRATCH_MNT" 2>/dev/null || true
fi
rm -rf "${{BOOT_DIR:?}}"
qa_remove_entries "${{RUN_ID:?}}"
rm -f /boot/efi/aura-try /boot/efi/{TRIAL_IMAGE}
if [ -n "$BACKING_DIR" ]; then
  rm -rf "${{BACKING_DIR:?}}"
fi
if [ -n "$SCRATCH_MNT" ] && mountpoint -q "$SCRATCH_MNT"; then
  umount "$SCRATCH_MNT" 2>/dev/null || true
fi
qa_editenv - unset next_entry 2>/dev/null || true
sync
printf 'uname=%s\\nsaved=%s\\nnext=%s\\nselinux=%s\\nfailed=%s\\nboot_avail_mb=%s\\n' \
  "$(uname -r)" \
  "$(qa_saved)" \
  "$(qa_env next_entry)" \
  "$(getenforce 2>/dev/null || echo none)" \
  "$(systemctl --failed --no-legend --plain 2>/dev/null | wc -l)" \
  "$(df -m --output=avail /boot | tail -n 1 | tr -dc '0-9')"
"""
    proc = _ssh(host, script, timeout=60, check=False)
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def run_hw_qa(
    host: str,
    info: PayloadInfo,
    work_dir: Path,
    *,
    budget: int = 240,
    encrypt: bool = False,
    ram_copy: bool = False,
    run_boot2: bool = True,
    inject_initrd_root: Path | None = None,
    initrd_files: list[tuple[str, Path]] | None = None,
    allow_v2_watchdog: bool = False,
    cable_reboot_ready: bool = False,
    root_files: list[tuple[str, Path]] | None = None,
    allow_host_esp_writers: bool = False,
) -> dict:
    """Run real-Mac one-shot first-boot QA on host without touching its installed OS."""
    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    run_id = f"{info.profile}-{int(time.time())}"

    check_pacing(host)
    swept = _sweep_leftovers(host)
    pre = _preflight_mac(host)
    soc = check_soc_eligible(pre.get("compatible", ""), allow_v2_watchdog=allow_v2_watchdog,
                             cable_reboot_ready=cable_reboot_ready)
    backing = _select_backing(host, run_id)

    loop_mod, losetup_bin = extract_hw_helpers(info.root_img, work_dir / "hw-modules")
    spinner_bin = build_spinner_sampler(work_dir / "hw-modules" / "aurora-qa-spinner")
    lock_bin = build_partition_lock(work_dir / "hw-modules" / "aurora-qa-lock-part")
    overlay_cpio = build_qa_overlay_cpio(
        work_dir / "qa-overlay-hw.cpio",
        hw_mode=True,
        inject_initrd_root=inject_initrd_root,
        extra_files=initrd_files,
        extra_modules=[loop_mod] if loop_mod else None,
        extra_bins=[b for b in (losetup_bin, spinner_bin, lock_bin) if b],
    )
    boot1_artifacts = extract_boot_artifacts(
        info.boot_img,
        work_dir / "boot1-artifacts",
        esp_dir=info.esp_dir,
        fallback_root_uuid=info.image_root_uuid,
    )
    boot1_initrd = concat_initrd(boot1_artifacts.initrd, overlay_cpio, work_dir / "initrd-b1.img")

    local_disk = work_dir / "hw-disk.raw"
    disk = build_test_disk(info, local_disk, grow_mib=2048, encrypt=encrypt, root_files=root_files)

    summary: dict = {
        "schema": 1,
        "mode": "hw",
        "host": host,
        "run_id": run_id,
        "profile": info.profile,
        "repo": info.repo,
        "release_tag": info.release_tag,
        "pre_state": pre,
        "soc": soc,
        "swept_leftovers": swept,
        "boot_safety": {"trial_image": TRIAL_IMAGE, "stage2_slot": pre["stage2_slot"],
                        "stage2_sha": pre["stage2_sha"]},
        "backing": backing,
        "ram_copy": ram_copy,
        "inject_initrd_root": str(inject_initrd_root) if inject_initrd_root else None,
        "initrd_files": {dest: str(src) for dest, src in initrd_files or []},
        "root_files": {dest: str(src) for dest, src in root_files or []},
        "host_esp_writers_masked": [] if allow_host_esp_writers else list(HOST_ESP_WRITERS),
        "ids": {
            "image_esp_serial": disk.image_esp_serial,
            "image_boot_uuid": disk.image_boot_uuid,
            "image_root_uuid": disk.image_root_uuid,
            "install_ids": disk.install_ids,
            "new_esp_serial": disk.esp_serial,
            "new_boot_uuid": disk.boot_uuid,
            "new_root_uuid": disk.root_uuid,
        },
        "phases": {"stage2_device_trees": check_stage2_device_trees(info.esp_dir)},
        "passed": False,
    }

    try:
        # Transfer sparse disposable disk image to Mac's isolated backing dir.
        _scp_to(local_disk, host, f"{backing['dir']}/disk.img", timeout=int(os.environ.get("AURORA_QA_COPY_TIMEOUT", "4000")))
        local_disk.unlink(missing_ok=True)

        # Boot 1: Fresh first-boot one-shot!
        b1_cmdline = _build_hw_cmdline(
            boot1_artifacts.cmdline,
            disk,
            backing,
            boot_num=1,
            budget=budget,
            ram_copy=ram_copy,
            allow_host_esp_writers=allow_host_esp_writers,
        )
        prod_after_b1, b1_wall = _stage_and_oneshot_boot(
            host=host,
            run_id=run_id,
            boot_num=1,
            kernel_local=boot1_artifacts.kernel,
            initrd_local=boot1_initrd,
            cmdline=b1_cmdline,
            prev_boot_id=pre["boot_id"],
            expect_uname=pre["uname"],
            budget=budget,
            stage2_slot=pre["stage2_slot"],
            stage2_sha=pre["stage2_sha"],
            restart_spacing=restart_spacing_for(soc),
        )
        b1_out_dir = work_dir / "boot1-out"
        b2_stage_dir = work_dir / "boot2-from-mac"
        b1_report, host_seen_root = _remote_extract_qa_out_and_boot2(host, backing, b1_out_dir, b2_stage_dir)
        b1_spinner = evaluate_spinner(b1_out_dir / "spinner.txt")
        b1_redraws = count_plymouth_redraws(b1_out_dir / "ftrace.txt")
        b1_assert = evaluate_boot_report(
            b1_report,
            require_ids_applied=disk.install_ids,
            expect_root_uuid=disk.root_uuid,
            expect_boot_uuid=disk.boot_uuid,
            expect_esp_serial=disk.esp_serial,
            boot_num=1,
            budget_seconds=budget,
            require_grow=True,
            require_16k=True,
            require_graphical=not info.profile.endswith("-minimal"),
            require_topbar="gnome" in info.profile,
            require_plymouth_animation=_shows_spinner(info.profile),
            spinner=b1_spinner,
            display_connected=_display_connected(pre, b1_out_dir),
            screen_attached=int(pre.get("displays") or 0) > 0,
        )
        summary["phases"]["boot1"] = {
            "wall_seconds": b1_wall,
            "host_seen_root_uuid": host_seen_root,
            "prod_return": prod_after_b1,
            "report": b1_report,
            "plymouth_redraws": b1_redraws,
            "spinner": b1_spinner,
            "passed": b1_assert.passed,
            "failures": b1_assert.failures,
            "warnings": b1_assert.warnings,
            "not_tested": b1_assert.not_tested,
        }

        b1_abnormal = _abnormal(prod_after_b1, b1_report, b1_wall, budget, 1)
        summary["phases"]["boot1"]["abnormal"] = b1_abnormal
        if b1_abnormal:
            # BOOT-SAFETY step 4: no boot 2 and no retry; cool down before the next trial.
            record_abnormal_return(host)
            summary["phases"]["boot1"]["passed"] = False
            summary["phases"]["boot1"]["failures"] = list(b1_assert.failures) + [f"abnormal return: {b1_abnormal}"]

        # Boot 2: Idempotency using the rebuilt initrd & rewritten boot config from Boot 1!
        if run_boot2 and not ram_copy and not b1_abnormal:
            from .payload import extract_boot_artifacts_from_mounts

            b2_esp = b2_stage_dir / "esp"
            b2_esp.mkdir(exist_ok=True)
            b2_artifacts = extract_boot_artifacts_from_mounts(
                b2_stage_dir,
                b2_esp,
                work_dir / "boot2-artifacts",
                fallback_root_uuid=disk.root_uuid,
            )
            b2_initrd = concat_initrd(b2_artifacts.initrd, overlay_cpio, work_dir / "initrd-b2.img")
            b2_cmdline = _build_hw_cmdline(
                b2_artifacts.cmdline,
                disk,
                backing,
                boot_num=2,
                budget=budget,
                ram_copy=False,
                allow_host_esp_writers=allow_host_esp_writers,
            )
            prod_after_b2, b2_wall = _stage_and_oneshot_boot(
                host=host,
                run_id=run_id,
                boot_num=2,
                kernel_local=b2_artifacts.kernel,
                initrd_local=b2_initrd,
                cmdline=b2_cmdline,
                prev_boot_id=prod_after_b1["boot_id"],
                expect_uname=pre["uname"],
                budget=budget,
                stage2_slot=pre["stage2_slot"],
                stage2_sha=pre["stage2_sha"],
                restart_spacing=restart_spacing_for(soc),
            )
            b2_out_dir = work_dir / "boot2-out"
            b2_report, _ = _remote_extract_qa_out_and_boot2(
                host, backing, b2_out_dir, work_dir / "boot2-post-ignore"
            )
            b2_abnormal = _abnormal(prod_after_b2, b2_report, b2_wall, budget, 2)
            if b2_abnormal:
                record_abnormal_return(host)
            b2_spinner = evaluate_spinner(b2_out_dir / "spinner.txt")
            b2_redraws = count_plymouth_redraws(b2_out_dir / "ftrace.txt")
            b2_assert = evaluate_boot_report(
                b2_report,
                require_ids_applied=disk.install_ids,
                expect_root_uuid=disk.root_uuid,
                expect_boot_uuid=disk.boot_uuid,
                expect_esp_serial=disk.esp_serial,
                boot_num=2,
                budget_seconds=budget,
                require_grow=False,
                require_16k=True,
                require_graphical=not info.profile.endswith("-minimal"),
                require_topbar="gnome" in info.profile,
                require_plymouth_animation=_shows_spinner(info.profile),
                spinner=b2_spinner,
                display_connected=_display_connected(pre, b2_out_dir),
                screen_attached=int(pre.get("displays") or 0) > 0,
            )
            summary["phases"]["boot2"] = {
                "wall_seconds": b2_wall,
                "boot2_cmdline": b2_artifacts.cmdline,
                "prod_return": prod_after_b2,
                "report": b2_report,
                "plymouth_redraws": b2_redraws,
                "spinner": b2_spinner,
                "abnormal": b2_abnormal,
                "passed": b2_assert.passed and not b2_abnormal,
                "failures": list(b2_assert.failures) + ([f"abnormal return: {b2_abnormal}"] if b2_abnormal else []),
                "warnings": b2_assert.warnings,
                "not_tested": b2_assert.not_tested,
            }
    finally:
        local_disk.unlink(missing_ok=True)
        summary["post_cleanup"] = _cleanup_mac(host, run_id, backing)

    summary["passed"] = all(p.get("passed") for p in summary["phases"].values())
    (work_dir / "hw-qa-result.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary
