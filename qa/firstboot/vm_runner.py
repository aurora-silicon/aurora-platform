# SPDX-License-Identifier: MIT
"""QEMU aarch64 (16K-page payload kernel) first-boot QA runner."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import subprocess
import time

from .assertions import evaluate_boot_report, is_ppm_nonblank
from .overlay import build_qa_overlay_cpio, concat_initrd
from .payload import (
    BootArtifacts,
    PayloadInfo,
    TestDisk,
    build_test_disk,
    extract_boot_artifacts,
    inject_btrfs_changing_fsid_v2,
    inspect_disk_post_boot,
    read_qa_out_partition,
    run_cmd,
)
from .stage2_dt import check_payload as check_stage2_device_trees

class _SkipPhase(Exception):
    """A phase that does not apply to this payload."""


CHOSEN_ESP_PROPERTIES = (
    "aurora,efi-system-partition",
    "asahi,efi-system-partition",
)


def _qmp_call(sock_path: Path, command: str, arguments: dict | None = None, timeout: float = 5.0) -> dict | None:
    if not sock_path.exists():
        return None
    try:
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(timeout)
            conn.connect(str(sock_path))
            stream = conn.makefile("rwb", buffering=0)
            stream.readline()  # greeting
            for name, params in (("qmp_capabilities", {}), (command, arguments or {})):
                stream.write(json.dumps({"execute": name, "arguments": params}).encode() + b"\n")
                while True:
                    line = stream.readline()
                    if not line:
                        return None
                    msg = json.loads(line)
                    if "error" in msg:
                        return None
                    if "return" in msg:
                        res = msg["return"]
                        break
            return res
    except OSError:
        return None


def _dump_and_patch_dtb(qemu_base: list[str], dtb_path: Path, esp_partuuid: str) -> Path:
    dump_cmd = list(qemu_base)
    for idx, tok in enumerate(dump_cmd):
        if tok.startswith("virt"):
            dump_cmd[idx] = f"{tok},dumpdtb={dtb_path}"
            break
    run_cmd(dump_cmd, capture=True, timeout=30)
    for prop in CHOSEN_ESP_PROPERTIES:
        run_cmd(["fdtput", "-t", "s", str(dtb_path), "/chosen", prop, esp_partuuid], capture=True, timeout=15)
    return dtb_path


def _extract_serial_report(serial_text: str) -> dict | None:
    m = re.search(
        r"===AURORA_QA_REPORT_BEGIN===\s*(\{.*?\})\s*===AURORA_QA_REPORT_END===",
        serial_text,
        re.DOTALL,
    )
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except json.JSONDecodeError:
        return None


def _build_vm_cmdline(
    base_cmdline: str,
    disk: TestDisk,
    *,
    boot_num: int,
    budget: int,
    powercut: str = "",
    extra_cmdline: str = "",
) -> str:
    # Keep the payload's real root=, rootflags=, splash, plymouth.ignore-serial-consoles,
    # and add PL011 serial console + QA telemetry flags.
    tokens = [
        t
        for t in base_cmdline.split()
        if not t.startswith("aurora.qa") and t != "console=ttyAMA0,115200"
    ]
    if not any(t.startswith("root=") for t in tokens):
        target_uuid = disk.image_root_uuid if boot_num == 1 else disk.root_uuid
        tokens.insert(0, f"root=UUID={target_uuid}")
    extra = [
        "console=ttyAMA0,115200",
        "aurora.qa=1",
        f"aurora.qa.boot_num={boot_num}",
        f"aurora.qa.budget={budget}",
        "aurora.qa.action=poweroff",
        f"aurora.qa.expect_root={disk.root_uuid}",
        f"aurora.qa.expect_boot={disk.boot_uuid}",
        f"aurora.qa.expect_esp={disk.esp_serial}",
        f"aurora.qa.orig_root_bytes={disk.orig_root_bytes}",
        f"aurora.qa.install_ids={1 if getattr(disk, 'install_ids', True) else 0}",
        # TCG on a loaded build host can delay udev coldplug past the default
        # 90 s device timeout (seen 12-21 at load ~200). The lab-Mac leg keeps the
        # real default, so this only removes host-load noise from the VM leg.
        "systemd.default_device_timeout_sec=300",
    ]
    if powercut:
        extra.append(f"aurora.qa.powercut={powercut}")
    # Harness-only arguments (e.g. a longer device timeout under slow TCG); never the payload's.
    extra.extend(extra_cmdline.split())
    return " ".join(tokens + extra)


def _boot_vm_once(
    *,
    disk_path: Path,
    disk_meta: TestDisk,
    artifacts: BootArtifacts,
    overlay_cpio: Path,
    work_dir: Path,
    boot_num: int,
    budget: int,
    smp: int = 4,
    memory_mb: int = 4096,
    powercut: str = "",
    kill_on_serial_regex: str = "",
    capture_frames: bool = True,
    extra_cmdline: str = "",
) -> dict:
    """Boot a single QEMU aarch64 session and collect serial, frames, and QA report."""
    work_dir.mkdir(parents=True, exist_ok=True)
    combined_initrd = work_dir / f"initrd-boot{boot_num}.img"
    concat_initrd(artifacts.initrd, overlay_cpio, combined_initrd)

    kvm = os.uname().machine == "aarch64" and os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm else "tcg"
    cpu = "host" if kvm else "max"

    qemu_base = [
        "qemu-system-aarch64",
        "-machine",
        "virt,gic-version=3",
        "-cpu",
        cpu,
        "-accel",
        # Multi-threaded TCG: one host thread per vCPU. Single-threaded TCG ran a
        # NixOS KDE boot so slowly that systemd's device timeouts fired in stage 2.
        accel if kvm else "tcg,thread=multi",
        "-m",
        str(memory_mb),
        "-smp",
        str(smp),
        "-drive",
        f"if=none,id=os,format=raw,cache=writeback,file={disk_path}",
        "-device",
        "nvme,serial=auroraqa,drive=os,logical_block_size=4096,physical_block_size=4096",
        "-device",
        "virtio-net-pci,romfile=,netdev=net",
        "-netdev",
        "user,id=net",
        "-device",
        "virtio-gpu-pci,xres=1280,yres=800",
        "-display",
        "none",
        "-no-reboot",
    ]

    dtb_path = work_dir / f"machine-boot{boot_num}.dtb"
    _dump_and_patch_dtb(qemu_base, dtb_path, disk_meta.esp_partuuid)

    qmp_sock = work_dir / f"qmp-boot{boot_num}.sock"
    qmp_sock.unlink(missing_ok=True)
    cmdline = _build_vm_cmdline(
        artifacts.cmdline,
        disk_meta,
        boot_num=boot_num,
        budget=budget,
        powercut=powercut,
        extra_cmdline=extra_cmdline,
    )

    nice_prefix = ["nice", "-n", "15", "ionice", "-c3"] if not kvm else []
    full_cmd = (
        nice_prefix
        + qemu_base
        + [
            "-dtb",
            str(dtb_path),
            "-kernel",
            str(artifacts.kernel),
            "-initrd",
            str(combined_initrd),
            "-append",
            cmdline,
            "-chardev",
            "stdio,id=console,signal=off",
            "-serial",
            "chardev:console",
            "-monitor",
            "none",
            "-qmp",
            f"unix:{qmp_sock},server=on,wait=off",
        ]
    )

    serial_log_path = work_dir / f"serial-boot{boot_num}.log"
    frames_dir = work_dir / f"frames-boot{boot_num}"
    frames_dir.mkdir(parents=True, exist_ok=True)

    wall_start = time.monotonic()
    hard_deadline = wall_start + budget + 150
    kill_pattern = re.compile(kill_on_serial_regex) if kill_on_serial_regex else None
    killed_for_fault = False
    unique_frame_hashes: list[str] = []
    saved_frames: list[str] = []
    serial_chunks: list[bytes] = []
    wizard_stage = 0

    proc = subprocess.Popen(
        full_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    assert proc.stdout is not None
    assert proc.stdin is not None
    os.set_blocking(proc.stdout.fileno(), False)

    next_frame_ts = wall_start + 2.0
    try:
        with serial_log_path.open("wb") as slog:
            while True:
                now = time.monotonic()
                if now >= hard_deadline:
                    os.killpg(proc.pid, signal.SIGKILL)
                    break

                rlist, _, _ = select.select([proc.stdout], [], [], 0.25)
                if rlist:
                    try:
                        chunk = os.read(proc.stdout.fileno(), 65536)
                    except BlockingIOError:
                        chunk = b""
                    if chunk:
                        slog.write(chunk)
                        slog.flush()
                        serial_chunks.append(chunk)
                        tail = b"".join(serial_chunks[-8:]).decode("utf-8", errors="replace")

                        if kill_pattern is not None and kill_pattern.search(tail):
                            # Real abrupt power-cut injection: SIGKILL QEMU immediately!
                            os.killpg(proc.pid, signal.SIGKILL)
                            killed_for_fault = True
                            break

                        # Handle interactive text wizard automatically (e.g. Omarchy / minimal).
                        if wizard_stage == 0 and "Linux username:" in tail:
                            proc.stdin.write(b"auroraqa\n")
                            proc.stdin.flush()
                            wizard_stage = 1
                        elif wizard_stage == 1 and re.search(r"Computer name.*:", tail):
                            proc.stdin.write(b"aurora-qa-vm\n")
                            proc.stdin.flush()
                            wizard_stage = 2
                        elif wizard_stage == 2 and "Linux password" in tail:
                            proc.stdin.write(b"AuroraQa1234!\n")
                            proc.stdin.flush()
                            wizard_stage = 3
                        elif wizard_stage == 3 and "Retype password:" in tail:
                            proc.stdin.write(b"AuroraQa1234!\n")
                            proc.stdin.flush()
                            wizard_stage = 4
                        elif wizard_stage == 4 and "Press Enter once you have written it down." in tail:
                            proc.stdin.write(b"\n")
                            proc.stdin.flush()
                            wizard_stage = 5

                if capture_frames and now >= next_frame_ts and proc.poll() is None:
                    next_frame_ts = now + 2.0
                    ppm = frames_dir / "probe.ppm"
                    if _qmp_call(qmp_sock, "screendump", {"filename": str(ppm)}, timeout=2.0) is not None:
                        if ppm.is_file() and ppm.stat().st_size > 32:
                            nonblank, digest = is_ppm_nonblank(ppm.read_bytes())
                            if nonblank and digest not in unique_frame_hashes:
                                unique_frame_hashes.append(digest)
                                if len(saved_frames) < 6:
                                    idx = len(saved_frames)
                                    dest_ppm = frames_dir / f"frame-{idx:02d}-{int(now - wall_start)}s.ppm"
                                    shutil.copy2(ppm, dest_ppm)
                                    saved_frames.append(str(dest_ppm))
                            ppm.unlink(missing_ok=True)

                if proc.poll() is not None:
                    # Drain remaining stdout
                    while True:
                        try:
                            rem = os.read(proc.stdout.fileno(), 65536)
                        except BlockingIOError:
                            break
                        if not rem:
                            break
                        slog.write(rem)
                        serial_chunks.append(rem)
                    break
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        proc.wait(timeout=15)
        qmp_sock.unlink(missing_ok=True)
        combined_initrd.unlink(missing_ok=True)

    wall_elapsed = round(time.monotonic() - wall_start, 2)
    serial_text = b"".join(serial_chunks).decode("utf-8", errors="replace")

    qa_out_dir = work_dir / f"qa-out-boot{boot_num}"
    report = None
    if not killed_for_fault and not powercut:
        try:
            report = read_qa_out_partition(disk_path, qa_out_dir)
        except Exception:
            report = None
        if report is None:
            report = _extract_serial_report(serial_text)

    return {
        "boot_num": boot_num,
        "acceleration": accel,
        "wall_seconds": wall_elapsed,
        "exit_code": proc.returncode,
        "killed_for_fault": killed_for_fault,
        "unique_nonblank_frames": len(unique_frame_hashes),
        "saved_frames": saved_frames,
        "serial_log": str(serial_log_path),
        "qa_out_dir": str(qa_out_dir),
        "report": report,
    }


def evaluate_update(log: Path, esp_dir: Path) -> dict:
    """Result phase for the package update at the end of boot 1 and the Stage 2 it left."""
    lines = log.read_text(errors="replace").splitlines() if log.is_file() else []
    status = lines[-1] if lines else ""
    failures = [] if status == "exit=0" else [f"package update: {status or 'did not finish'}"]
    stage2 = check_stage2_device_trees(esp_dir)
    failures += [f"Stage 2 after the update: {f}" for f in stage2["failures"]]
    return {"passed": not failures, "failures": failures}


def run_vm_qa(
    info: PayloadInfo,
    work_dir: Path,
    *,
    budget: int = 420,
    smp: int = 4,
    memory_mb: int = 4096,
    encrypt: bool = False,
    run_powercut: bool = True,
    inject_initrd_root: Path | None = None,
    initrd_files: list[tuple[str, Path]] | None = None,
    root_files: list[tuple[str, Path]] | None = None,
    keep_disks: bool = False,
    extra_cmdline: str = "",
    plymouth_animation: bool = True,
    update: bool = False,
) -> dict:
    """Run the full VM first-boot QA suite for one distro payload."""
    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    if update:
        extra_cmdline += f" aurora.qa.upgrade=1 aurora.qa.epoch={int(time.time())}"

    overlay_cpio = build_qa_overlay_cpio(
        work_dir / "qa-overlay.cpio",
        hw_mode=False,
        inject_initrd_root=inject_initrd_root,
        extra_files=initrd_files,
    )

    boot1_artifacts = extract_boot_artifacts(
        info.boot_img,
        work_dir / "boot1-artifacts",
        esp_dir=info.esp_dir,
        fallback_root_uuid=info.image_root_uuid,
    )

    summary: dict = {
        "schema": 1,
        "mode": "vm",
        "profile": info.profile,
        "repo": info.repo,
        "release_tag": info.release_tag,
        "bootloader": boot1_artifacts.bootloader,
        "inject_initrd_root": str(inject_initrd_root) if inject_initrd_root else None,
        "initrd_files": {dest: str(src) for dest, src in initrd_files or []},
        "root_files": {dest: str(src) for dest, src in root_files or []},
        "encrypt": encrypt,
        "extra_cmdline": extra_cmdline,
        "plymouth_animation_required": plymouth_animation,
        "phases": {"stage2_device_trees": check_stage2_device_trees(info.esp_dir)},
        "passed": False,
    }

    main_disk_path = work_dir / "main-disk.raw"
    disk = build_test_disk(info, main_disk_path, grow_mib=2048, encrypt=encrypt, root_files=root_files)
    summary["ids"] = {
        "image_esp_serial": disk.image_esp_serial,
        "image_boot_uuid": disk.image_boot_uuid,
        "image_root_uuid": disk.image_root_uuid,
        "install_ids": disk.install_ids,
        "new_esp_serial": disk.esp_serial,
        "new_boot_uuid": disk.boot_uuid,
        "new_root_uuid": disk.root_uuid,
    }

    try:
        # Phase 1: Fresh first boot (ID change, grow, plymouth, aurora-firstboot, DM).
        b1 = _boot_vm_once(
            extra_cmdline=extra_cmdline,
            disk_path=main_disk_path,
            disk_meta=disk,
            artifacts=boot1_artifacts,
            overlay_cpio=overlay_cpio,
            work_dir=work_dir / "phase1-boot1",
            boot_num=1,
            budget=budget,
            smp=smp,
            memory_mb=memory_mb,
            capture_frames=True,
        )
        b1_assert = evaluate_boot_report(
            b1["report"],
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
            require_plymouth_animation=plymouth_animation and not info.profile.endswith("-minimal"),
            plymouth_unique_frames=b1["unique_nonblank_frames"],
            require_network=True,
        )
        if not plymouth_animation and not info.profile.endswith("-minimal") and b1["unique_nonblank_frames"] < 2:
            b1_assert.warnings.append(
                f"boot 1: plymouth spinner animation not captured (unique non-blank frames="
                f"{b1['unique_nonblank_frames']}); not required for this run"
            )
        summary["phases"]["boot1"] = {
            **b1,
            "passed": b1_assert.passed,
            "failures": b1_assert.failures,
            "warnings": b1_assert.warnings,
        }

        # Phase 2: Second boot (idempotency using the rebuilt initrd & rewritten boot config from p2).
        post_b1_state, boot2_artifacts = inspect_disk_post_boot(
            main_disk_path, work_dir / "boot2-artifacts"
        )
        summary["post_boot1_disk"] = post_b1_state
        if update:
            summary["phases"]["update"] = evaluate_update(
                Path(b1["qa_out_dir"]) / "upgrade.log", work_dir / "boot2-artifacts/esp"
            )
        b2_failures_extra: list[str] = []
        if disk.install_ids and disk.image_root_uuid in boot2_artifacts.cmdline:
            b2_failures_extra.append(
                f"boot 2 cmdline still references image root UUID {disk.image_root_uuid}"
            )
        # A cmdline that names Root by fstab (NixOS root=fstab) carries no UUID to check.
        names_root_by_uuid = "root=UUID=" in boot2_artifacts.cmdline or "root=PARTUUID=" in boot2_artifacts.cmdline
        if names_root_by_uuid and disk.root_uuid not in boot2_artifacts.cmdline:
            b2_failures_extra.append(
                f"boot 2 cmdline missing new root UUID {disk.root_uuid}: {boot2_artifacts.cmdline}"
            )

        b2 = _boot_vm_once(
            extra_cmdline=extra_cmdline,
            disk_path=main_disk_path,
            disk_meta=disk,
            artifacts=boot2_artifacts,
            overlay_cpio=overlay_cpio,
            work_dir=work_dir / "phase2-boot2",
            boot_num=2,
            budget=budget,
            smp=smp,
            memory_mb=memory_mb,
            capture_frames=False,
        )
        b2_assert = evaluate_boot_report(
            b2["report"],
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
            require_plymouth_animation=False,
            require_network=True,
        )
        all_b2_failures = b2_failures_extra + b2_assert.failures
        summary["phases"]["boot2"] = {
            **b2,
            "boot2_cmdline": boot2_artifacts.cmdline,
            "passed": len(all_b2_failures) == 0,
            "failures": all_b2_failures,
            "warnings": b2_assert.warnings,
        }
    finally:
        if not keep_disks:
            main_disk_path.unlink(missing_ok=True)

    # Phase 3: Power-cut recovery tests!
    if run_powercut:
        # 3a: Interrupted btrfstune -M (CHANGING_FSID_V2 left on Root superblock) -> recover on next boot.
        # Only a payload whose first boot gives the install its own IDs changes the
        # Root FSID; one without aurora_install_ids keeps the image's (as the
        # installer does), so an interrupted FSID change cannot happen there.
        pc1_disk_path = work_dir / "powercut-fsid-disk.raw"
        if not info.has_install_ids:
            summary["phases"]["powercut_changing_fsid_v2"] = {
                "passed": True,
                "not_applicable": "payload has no aurora_install_ids: its first boot never changes the Root FSID",
                "failures": [],
                "warnings": [],
            }
        pc1_disk = (
            build_test_disk(info, pc1_disk_path, grow_mib=2048, encrypt=encrypt, root_files=root_files)
            if info.has_install_ids
            else None
        )
        try:
            if pc1_disk is None:
                raise _SkipPhase
            inject_btrfs_changing_fsid_v2(pc1_disk_path)
            pc1 = _boot_vm_once(
                extra_cmdline=extra_cmdline,
                disk_path=pc1_disk_path,
                disk_meta=pc1_disk,
                artifacts=boot1_artifacts,
                overlay_cpio=overlay_cpio,
                work_dir=work_dir / "phase3a-changing-fsid-v2",
                boot_num=1,
                budget=budget,
                smp=smp,
                memory_mb=memory_mb,
                capture_frames=False,
            )
            pc1_assert = evaluate_boot_report(
                pc1["report"],
                require_ids_applied=disk.install_ids,
                expect_root_uuid=pc1_disk.root_uuid,
                expect_boot_uuid=pc1_disk.boot_uuid,
                expect_esp_serial=pc1_disk.esp_serial,
                boot_num=1,
                budget_seconds=budget,
                require_grow=True,
                require_16k=True,
                require_graphical=not info.profile.endswith("-minimal"),
                require_topbar="gnome" in info.profile,
                require_plymouth_animation=False,
            )
            summary["phases"]["powercut_changing_fsid_v2"] = {
                **pc1,
                "passed": pc1_assert.passed,
                "failures": pc1_assert.failures,
                "warnings": pc1_assert.warnings,
            }
        except _SkipPhase:
            pass
        finally:
            if not keep_disks:
                pc1_disk_path.unlink(missing_ok=True)

        # 3b: Hard abrupt power cut right after initrd-root (mid-firstboot / post-initrd) -> recover on next boot.
        pc2_disk_path = work_dir / "powercut-midfb-disk.raw"
        pc2_disk = build_test_disk(info, pc2_disk_path, grow_mib=2048, encrypt=encrypt, root_files=root_files)
        try:
            cut = _boot_vm_once(
                extra_cmdline=extra_cmdline,
                disk_path=pc2_disk_path,
                disk_meta=pc2_disk,
                artifacts=boot1_artifacts,
                overlay_cpio=overlay_cpio,
                work_dir=work_dir / "phase3b-cut",
                boot_num=1,
                budget=budget,
                smp=smp,
                memory_mb=memory_mb,
                powercut="mid-firstboot",
                capture_frames=False,
            )
            _, rec_artifacts = inspect_disk_post_boot(pc2_disk_path, work_dir / "phase3b-artifacts")
            rec = _boot_vm_once(
                extra_cmdline=extra_cmdline,
                disk_path=pc2_disk_path,
                disk_meta=pc2_disk,
                artifacts=rec_artifacts,
                overlay_cpio=overlay_cpio,
                work_dir=work_dir / "phase3b-recover",
                boot_num=1,
                budget=budget,
                smp=smp,
                memory_mb=memory_mb,
                capture_frames=False,
            )
            rec_assert = evaluate_boot_report(
                rec["report"],
                require_ids_applied=disk.install_ids,
                expect_root_uuid=pc2_disk.root_uuid,
                expect_boot_uuid=pc2_disk.boot_uuid,
                expect_esp_serial=pc2_disk.esp_serial,
                boot_num=1,
                budget_seconds=budget,
                require_grow=True,
                require_16k=True,
                require_graphical=not info.profile.endswith("-minimal"),
                require_topbar="gnome" in info.profile,
                require_plymouth_animation=False,
            )
            summary["phases"]["powercut_mid_firstboot"] = {
                "cut_exit_code": cut["exit_code"],
                "cut_wall_seconds": cut["wall_seconds"],
                **rec,
                "passed": rec_assert.passed,
                "failures": rec_assert.failures,
                "warnings": rec_assert.warnings,
            }
        finally:
            if not keep_disks:
                pc2_disk_path.unlink(missing_ok=True)

    summary["passed"] = all(p.get("passed") for p in summary["phases"].values())
    (work_dir / "vm-qa-result.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary
