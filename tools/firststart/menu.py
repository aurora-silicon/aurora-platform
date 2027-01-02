#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Boot a payload's unchanged EFI menu on QEMU virt, stopping at early printk.

Run with --payload pointing at a firstboot QA extracted directory. Requires
sfdisk with --sector-size and --no-tell-kernel, dosfstools, mtools, AAVMF
and qemu-system-aarch64.
The private output directory must be new. Allow 5 GiB there for scratch.

This component test runs neither Stage 2 nor U-Boot and uses QEMU's DT.
It cannot certify hardware, ADT coverage, the root filesystem or a release.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import os
import shutil
from pathlib import Path
import re
import subprocess
import tempfile
import time
from uuid import UUID


MIB = 1024 * 1024
ESP_START = 256
ESP_BLOCKS = 131072
RAM = 1536 * MIB
EFI = "EFI/BOOT/BOOTAA64.EFI"
CPU = b"Booting Linux on physical CPU 0x0000000000 [0x414fd0b1]"
MODEL = b"Machine model: linux,dummy-virt"


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def first_messages(memory: mmap.mmap | bytes) -> list[str]:
    """Read only the early formatted printk record prefixes of our A76 VM.

    Console output is often disabled. Search for the rendered boot CPU/MIDR
    followed by the version in the next printk data block, with consecutive
    64-bit block IDs. Require the virt model and a populated kernel command
    line nearby. Neither kernel format strings nor a static banner suffice.
    """
    start = memory.rfind(CPU)
    if start < 8:
        return []
    window = memory[start - 8:start + 16384]
    block = int.from_bytes(window[:8], "little")
    banner = re.search(rb"Linux version ([a-zA-Z0-9_.+~-]+) \(", window[:160])
    if not banner or int.from_bytes(window[banner.start() - 8:banner.start()], "little") != block + 1:
        return []
    model = window.find(MODEL, banner.end())
    if model < 0 or not re.search(rb"Kernel command line: [!-~]", window[model:]):
        return []
    return [CPU.decode(), f"Linux version {banner[1].decode()}", MODEL.decode()]


def validate_start(messages: list[str], release: str, serial: bytes) -> None:
    # A menu can continue after a timeout despite an earlier GRUB failure.
    plain = re.sub(rb"\x1b\[[0-9;=?]*[A-Za-z]", b"", serial)
    if re.search(rb"(?i)\b(?:error:|panic:|press any key to continue)", plain):
        raise ValueError("menu error on serial console")
    if len(messages) != 3 or messages[1] != f"Linux version {release}":
        raise ValueError("kernel release mismatch")


def esp_length(blocks):
    """Keep the modeled FAT32 partition within the ordinary-file scratch budget."""
    if type(blocks) is not int or not 65536 < blocks <= (2 << 30) // 4096:
        raise ValueError("unsupported FAT32 ESP length")
    return blocks


def fat_options(serial):
    if serial is None:
        return []
    if not re.fullmatch(r"[0-9A-F]{4}-[0-9A-F]{4}", serial) or serial == "0000-0000":
        raise ValueError("invalid ESP serial")
    return ["-i", serial.replace("-", "")]


def check_fat_serial(disk, start, serial):
    """Read the FAT32 volume ID from the completed 4K-sector image."""
    with disk.open("rb") as stream:
        stream.seek(start * 4096 + 67)
        if stream.read(4) != int(serial.replace("-", ""), 16).to_bytes(4, "little"):
            raise ValueError("ESP serial readback mismatch")


def build_disk(payload: Path, scratch: Path, *, esp_partuuid: str | None = None,
               host_partuuid: str | None = None, esp_blocks: int = ESP_BLOCKS, staged=None,
               esp_serial: str | None = None) -> dict:
    """Make a private 4K GPT image from the ESP files and intact boot.img."""
    esp, boot = payload / "esp", payload / "boot.img"
    if staged is not None:
        if host_partuuid is None or staged.partuuid != esp_partuuid:
            raise ValueError("different or missing staged trial ESP")
        esp = staged.path
    if not esp.is_dir() or not boot.is_file() or esp.is_symlink() or boot.is_symlink():
        raise ValueError("expected extracted esp/ and boot.img")
    files = {}
    for source in sorted(esp.rglob("*")):
        rel = source.relative_to(esp)
        if staged is None and rel.parts[0].lower() == "m1n1":
            continue
        if source.is_symlink() or not (source.is_dir() or source.is_file()):
            raise ValueError(f"unexpected ESP input {rel}")
        if source.is_file():
            files[rel.as_posix()] = sha256(source)
    if staged is not None and files != staged.files:
        raise ValueError("trial ESP differs from the staged installation")
    if EFI not in files:
        raise ValueError(f"missing {EFI}")
    if any(name.lower().endswith("limine.conf") for name in files):
        menu = "limine"
    elif any(name.lower().endswith("grub.cfg") for name in files):
        menu = "grub"
    else:
        raise ValueError("no supported EFI menu configuration")
    boot_size = boot.stat().st_size
    if not 0 < boot_size <= 2 * 1024 * MIB or boot_size % 4096:
        raise ValueError("unexpected boot.img size")

    def run(*args, stdin=None):
        return subprocess.run(args, cwd=scratch, input=stdin, check=True,
                              stdout=subprocess.PIPE, timeout=90).stdout

    # Use only ordinary files. Avoid mounts, loop devices and privileges.
    disk = scratch / "disk"
    # Keep the host ESP visible when U-Boot chooses the EFI application,
    # even when both menus have identical bytes.
    table = "label: gpt\n"
    esp_start = ESP_START
    if host_partuuid is not None:
        if not esp_partuuid or UUID(host_partuuid) == UUID(esp_partuuid):
            raise ValueError("two distinct ESP identities required")
        table += f"start={ESP_START}, size={ESP_BLOCKS}, type=U, uuid={UUID(host_partuuid)}\n"
        esp_start += ESP_BLOCKS
    boot_start = esp_start + esp_length(esp_blocks)
    with disk.open("xb") as output:
        output.truncate(boot_start * 4096 + boot_size + MIB)
    part = f", uuid={UUID(esp_partuuid)}" if esp_partuuid else ""
    boot_part = f", uuid={UUID(staged.boot_partuuid)}" if staged and staged.boot_partuuid else ""
    table += (f"start={esp_start}, size={esp_blocks}, type=U{part}\n"
              f"start={boot_start}, size={boot_size // 4096}, type=L{boot_part}\n")
    # Scratch files have no kernel partition mappings to refresh.
    run("sfdisk", "--no-tell-kernel", "--sector-size", "4096", "disk", stdin=table.encode())
    if staged and esp_serial is not None and staged.serial != esp_serial:
        raise ValueError("conflicting ESP serials")
    # Do not round FAT down to a whole track. At 2 GiB mkfs.fat
    # changes its default geometry and drops 32 sectors from a 512 MiB ESP.
    serial = fat_options(staged.serial if staged else esp_serial)
    run("mkfs.fat", "-a", "-F32", "-S4096", "-s1", *serial, "-C", "esp.fat", str(esp_blocks * 4))
    if host_partuuid is not None:
        host = f"disk@@{ESP_START * 4096}"
        run("mkfs.fat", "-a", "-F32", "-S4096", "-s1", "--offset", str(ESP_START), "disk", str(ESP_BLOCKS * 4))
        run("mmd", "-i", host, "::/EFI", "::/EFI/BOOT")
        run("mcopy", "-i", host, str(esp / EFI), f"::/{EFI}")
        if hashlib.sha256(run("mcopy", "-i", host, f"::/{EFI}", "-")).hexdigest() != files[EFI]:
            raise ValueError("host EFI readback mismatch")
    # Aurora and aurora are distinct source directories merged on FAT.
    directories = set()
    for name in files:
        for parent in reversed(Path(name).parents):
            if parent != Path(".") and str(parent).lower() not in directories:
                run("mmd", "-i", "esp.fat", f"::/{parent}")
                directories.add(str(parent).lower())
        run("mcopy", "-i", "esp.fat", str(esp / name), f"::/{name}")
        if hashlib.sha256(run("mcopy", "-i", "esp.fat", f"::/{name}", "-")).hexdigest() != files[name]:
            raise ValueError(f"FAT readback mismatch for {name}")
    with disk.open("r+b") as output:
        for offset, source in [(esp_start * 4096, scratch / "esp.fat"), (boot_start * 4096, boot)]:
            output.seek(offset)
            digest = hashlib.sha256()
            with source.open("rb") as stream:
                while chunk := stream.read(4 * MIB):
                    digest.update(chunk)
                    if chunk.count(0) == len(chunk):
                        output.seek(len(chunk), os.SEEK_CUR)
                    else:
                        output.write(chunk)
            if source == boot and output.tell() != offset + boot_size:
                raise ValueError("boot.img changed size")
    result = {"menu": menu, "menu_sha256": files[EFI], "esp_files_sha256": files,
              "boot_img_sha256": digest.hexdigest(), "boot_size": boot_size,
              "esp_first_lba": esp_start, "boot_first_lba": boot_start}
    if esp_serial is not None:
        check_fat_serial(disk, esp_start, esp_serial)
        result["esp_serial"] = esp_serial
    if esp_blocks != ESP_BLOCKS:
        result["esp_blocks"] = esp_blocks
    if host_partuuid is not None:
        result["host_esp"] = host_partuuid
    return result


def emulate(scratch: Path, firmware: Path, log: Path, timeout: int) -> list[str]:
    cmd = [
        "qemu-system-aarch64", "-machine", "virt,acpi=off,memory-backend=ram",
        "-object", "memory-backend-file,id=ram,size=1536M,mem-path=ram,share=on",
        "-m", "1536M", "-cpu", "cortex-a76", "-bios", str(firmware),
        "-nographic", "-monitor", "none", "-nic", "none", "-no-reboot",
        # GRUB can save state. Only the disposable guest copy is writable.
        "-drive", "file=disk,if=none,format=raw,id=disk",
        "-device", "virtio-blk-pci,drive=disk,logical_block_size=4096,physical_block_size=4096",
        "-device", "virtio-gpu-pci",
    ]
    with (scratch / "ram").open("x+b") as ram, log.open("xb") as serial:
        ram.truncate(RAM)
        with mmap.mmap(ram.fileno(), RAM, access=mmap.ACCESS_READ) as memory:
            proc = subprocess.Popen(cmd, cwd=scratch, stdin=subprocess.DEVNULL,
                                    stdout=serial, stderr=subprocess.STDOUT)
            try:
                end = time.monotonic() + timeout
                while True:
                    time.sleep(min(2, max(0, end - time.monotonic())))
                    messages = first_messages(memory)
                    if messages:
                        return messages
                    if proc.poll() is not None or time.monotonic() >= end:
                        raise RuntimeError("no formatted kernel messages before QEMU exit or timeout")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--kernel-release", required=True)
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--firmware", type=Path, default=Path("/usr/share/AAVMF/AAVMF_CODE.fd"))
    args = parser.parse_args()
    if not 1 <= args.timeout <= 300:
        parser.error("timeout must be 1 to 300 seconds")
    payload, out = args.payload.resolve(), args.out.resolve()
    if out.is_relative_to(payload):
        parser.error("keep results outside the payload")
    if out.exists():
        parser.error("use a fresh output directory")
    out.mkdir(mode=0o700, parents=True)
    log = out / "serial.log"
    result = {"scope": "qemu-virt-efi-only", "status": "FAIL",
              "kernel_release": args.kernel_release}
    try:
        if shutil.disk_usage(out).free < 5 * 1024 * MIB:
            raise ValueError("need 5 GiB of scratch space")
        firmware = args.firmware.resolve(strict=True)
        result["firmware_sha256"] = sha256(firmware)
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            scratch = Path(tmp)
            result.update(build_disk(payload, scratch))
            messages = emulate(scratch, firmware, log, args.timeout)
            result["printk"] = messages
            validate_start(messages, args.kernel_release, log.read_bytes())
            result["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        result["error"] = str(exc)
    if log.exists():
        result["log_sha256"] = sha256(log)
    (out / "menu.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
