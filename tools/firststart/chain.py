#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Resume each verified image handoff against that ZIP's EFI and boot partition.

Consumes a matrix.py run with --esp-partuuid. The lab receipt must be collected
separately. No diagnostic from QEMU virt can turn this run into a pass.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from uuid import UUID
from zlib import crc32
import zipfile

if __package__:
    from . import matrix, menu, stage2, uboot
else:
    import matrix
    import menu
    import stage2
    import uboot

HERE = Path(__file__).resolve().parent
if not __package__:
    sys.path.insert(0, str(HERE.parents[1]))
from qa.firstboot import delivery, payload, stage2_dt

STAGES = ["stage2", "u-boot", "menu", "kernel"]


def check_disk_layout(disk, partuuid, host_partuuid, esp_blocks, boot_size):
    """Check the primary GPT and FAT32 geometry of menu.build_disk's 4K guest."""
    if type(boot_size) is not int or boot_size <= 0 or boot_size % 4096:
        raise ValueError("unaligned BOOT size")
    esps = [(partuuid, menu.esp_length(esp_blocks))]
    if host_partuuid is not None:
        esps.insert(0, (host_partuuid, menu.ESP_BLOCKS))

    def read(lba, size):
        disk.seek(lba * 4096)
        data = disk.read(size)
        if len(data) != size:
            raise ValueError("short guest header")
        return data

    header = read(1, 92)
    if (header[:8] != b"EFI PART" or struct.unpack_from("<II", header, 8) != (65536, 92)
            or struct.unpack_from("<Q", header, 24)[0] != 1
            or struct.unpack_from("<QII", header, 72) != (2, 128, 128)):
        raise ValueError("unexpected guest GPT format")
    table = read(2, 128 * 128)
    if (crc32(header[:16] + bytes(4) + header[20:]) != struct.unpack_from("<I", header, 16)[0]
            or crc32(table) != struct.unpack_from("<I", header, 88)[0]):
        raise ValueError("guest GPT checksum mismatch")

    first = menu.ESP_START
    esp = UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
    linux = UUID("0fc63daf-8483-4772-8e79-3d69d8477de4")
    for i, (guid, size) in enumerate(esps + [(None, boot_size // 4096)]):
        kind, uuid, start, last = struct.unpack_from("<16s16sQQ", table, 128 * i)
        if (start, last) != (first, first + size - 1):
            raise ValueError(f"wrong guest GPT range for partition {i + 1}")
        if i == len(esps):
            if kind != linux.bytes_le:
                raise ValueError("wrong GPT BOOT type")
            break
        if kind != esp.bytes_le or UUID(bytes_le=uuid) != UUID(guid):
            raise ValueError("wrong GPT ESP partition identity")
        bpb = read(first, 512)
        if (bpb[510:] != b"\x55\xaa" or bpb[82:90] != b"FAT32   "
                or struct.unpack_from("<HB", bpb, 11) != (4096, 1)
                or bpb[17:21] != bytes(4) or bpb[22:24] != bytes(2)
                or struct.unpack_from("<I", bpb, 32)[0] != size):
            raise ValueError(f"wrong FAT32 geometry for ESP {i + 1}")
        first += size
    if any(table[128 * (len(esps) + 1):]):
        raise ValueError("unexpected GPT entries after BOOT")
    if disk.seek(0, 2) != first * 4096 + boot_size + menu.MIB:
        raise ValueError("unexpected guest length")


def limine_files(files):
    """The startup subset shared by the direct ESP and the disposable installation."""
    return {name: digest for name, digest in files.items()
            if name.lower() == "limine.conf" or name.lower().startswith(("efi/", "aurora/limine/"))}


def unified_kernel(files):
    paths = [name for name in files if name.lower().startswith(("efi/linux/", "aurora/limine/"))
             and name.lower().endswith(".efi")]
    if (not paths or len({files[name] for name in paths}) != 1
            or files[paths[0]] == files.get(menu.EFI)):
        raise ValueError("missing or ambiguous Limine unified kernel")
    return files[paths[0]]


def measure_uki(esp, work, meta):
    # Arch has a separate, non-UKI fallback. Isolate only the first boot entry
    # so reordered keys (cmdline/module_path before path) in later entries never bleed in.
    config = (esp / "limine.conf").read_text()
    sections = re.split(r"(?m)^(?=/[^\n])", config)
    entry_blocks = [section for section in sections if section.startswith("/")]
    if entry_blocks:
        first_entry = entry_blocks[0]
    else:
        entries = re.split(r"(?m)^\s*(?:kernel_path|path):", config, maxsplit=2)
        if len(entries) < 2:
            raise ValueError("missing Limine path")
        first_entry = "path:" + entries[1]
    name, module, options = payload.parse_limine_conf(first_entry)
    files = meta["esp_files_sha256"]
    expected = unified_kernel(files)
    if (module or name not in files or files[name] != expected
            or not name.lower().startswith(("efi/linux/", "aurora/limine/"))):
        raise ValueError("Limine did not select the delivered unified kernel")
    path = esp / name
    with tempfile.TemporaryDirectory(dir=work) as scratch:
        _, _, embedded = payload.extract_uki(path, Path(scratch))
    if not embedded or (options and options != embedded):
        raise ValueError("Limine and unified kernel command lines differ")
    image = path.read_bytes()
    if uboot.sha(image) != expected:
        raise ValueError("changed unified kernel")
    meta["uki_rva"], _ = uboot.menu_entry(image)
    meta["uki_bytes"] = len(image)
    meta["uki_command_sha256"] = uboot.sha(embedded.encode() + b"\0")
    # Verify the file is contiguous on the chosen FAT before tracking reads.
    start, end = meta["esp_first_lba"] * 4096, meta["boot_first_lba"] * 4096
    with (work / "disk").open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as disk:
        offset = disk.find(image[:4096], start, end)
        if (offset < start or offset % 4096 or offset + len(image) > end
                or uboot.sha(memoryview(disk)[offset:offset + len(image)]) != expected):
            raise ValueError("missing contiguous unified kernel in the selected ESP")
        meta["uki_first_lba"] = offset // 4096


def disk_from_archive(archive, work, partuuid, *, host_partuuid=None, esp_blocks=menu.ESP_BLOCKS, staged=None,
                      esp_serial=None):
    """Materialize only boot inputs. Read back every file from the guest FAT."""
    extracted = work / "payload"
    hashes = {}
    with archive.open("rb") as stream:
        payload_hash = hashlib.file_digest(stream, "sha256").hexdigest()
        with zipfile.ZipFile(stream) as z:
            names = z.namelist()
            if len(set(names)) != len(names) or not {"root.img", "boot.img"} <= set(names):
                raise ValueError("expected a complete image ZIP with unique members")
            root_uuid = delivery.filesystem_uuid(z, "root.img")
            for name in names:
                if name != "boot.img" and not name.startswith("esp/"):
                    continue
                if name.endswith("/"):
                    continue
                if ".." in Path(name).parts or Path(name).as_posix() != name:
                    raise ValueError("unexpected ZIP member")
                target = extracted / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(name) as src, target.open("xb") as dest:
                    shutil.copyfileobj(src, dest, 4 << 20)
                if target.parent == extracted / "esp/m1n1" and target.name.startswith("boot-"):
                    hashes[target.name] = matrix.digest(target)
    version = matrix.loader_version((extracted / "esp/aurora/stage1.bin").read_bytes())
    meta = menu.build_disk(extracted, work, esp_partuuid=partuuid, host_partuuid=host_partuuid,
                           esp_blocks=esp_blocks, staged=staged, esp_serial=esp_serial)
    image = (extracted / "esp" / menu.EFI).read_bytes()
    meta["menu_rva"], _ = uboot.menu_entry(image)
    meta["menu_bytes"] = len(image)
    if meta["menu"] == "limine":
        measure_uki(extracted / "esp", work, meta)
    if uboot.shim_grub(meta["esp_files_sha256"]):
        image = (extracted / "esp/EFI/BOOT/grubaa64.efi").read_bytes()
        meta["grub_rva"], _ = uboot.menu_entry(image)
        meta["grub_bytes"] = len(image)
    with (work / "disk").open("rb") as disk:
        check_disk_layout(disk, partuuid, host_partuuid, esp_blocks, meta["boot_size"])
    meta.update(root_uuid=root_uuid, payload_sha256=payload_hash, esp_partuuid=partuuid, board_files=hashes,
                stage1_version=version)
    return meta


def grub_args(meta):
    digest = uboot.shim_grub(meta.get("esp_files_sha256", {}))
    if digest:
        return ["--grub-sha256", digest]
    if "uki_bytes" in meta:
        return ["--uki-sha256", unified_kernel(meta["esp_files_sha256"]),
                "--uki-bytes", str(meta["uki_bytes"]), "--uki-first-lba", str(meta["uki_first_lba"])]
    return ["--require-initrd"] if meta.get("menu") == "grub" else []


def check_handoff(folder, case, meta, row, log):
    """Bind the machine to both the ZIP and its produced CPU/FDT handoff."""
    board = case["board"]
    name = f"boot-{board}.bin"
    if (row.get("scope") != "fwabi-uboot-entry" or row.get("outcome") != "U-Boot entered"
            or not row.get("first_branch") or row.get("esp_partuuid") != meta["esp_partuuid"]
            or row.get("stage1_version") != meta["stage1_version"]
            or row.get("case") != matrix.key_for(case) or row.get("variant") != matrix.profile(case)
            or any(row.get(k) != v for k, v in case.items())):
        raise ValueError("missing or mismatched image Stage 2 execution")
    if row["boot_sha256"] != meta["board_files"][name] or matrix.digest(log) != row["log_sha256"]:
        raise ValueError("different board payload")
    if "stage1_run" in row:
        if __package__:
            from . import direct
        else:
            import direct
        direct.check_capture(log.parent, row, meta, esp=folder / "payload/esp")
    image = (folder / "payload/esp/m1n1" / name).read_bytes()
    trees, uboot = stage2.payload(image, board)
    if (stage2.sha(image) != row["boot_sha256"]
            or row["dtb_sha256"] != stage2.measured_tree(trees, log.read_text(errors="replace"))
            or row["uboot_sha256"] != stage2.sha(uboot)):
        raise ValueError("handoff does not match embedded U-Boot and DTB")


def saved_nodes(tree):
    """Read the retained FDT without depending on the private emulator."""
    if next(stage2_dt.device_trees(tree), None) != tree:
        raise ValueError("invalid retained device tree")
    try:
        items = stage2_dt.nodes(tree)
    except (IndexError, ValueError, struct.error) as exc:
        raise ValueError("invalid retained device tree") from exc
    nodes = dict(items)
    if len(nodes) != len(items) or "/chosen" not in nodes or "/" not in nodes:
        raise ValueError("missing /chosen or duplicate retained node")
    return nodes


def saved_chosen(tree):
    return saved_nodes(tree)["/chosen"]


def device_states(nodes, board):
    """Record DART devices, IOMMU consumer routes and their ancestors' status."""
    devices = {b"apple,mesa-fingerprint", b"apple,t8140-ave"} if board == "j700" else set()
    selected = {}
    for path, props in nodes.items():
        compatible = props.get("compatible", b"").split(b"\0")
        # Check even an unreferenced DART. A device can probe before any
        # consumer uses it. Include SoC-specific names and DART-SMMU nodes.
        dart = any(c.startswith(b"apple,") and b"dart" in c[6:].split(b"-") for c in compatible)
        if dart or not devices.isdisjoint(compatible):
            state = props
        else:
            iommu_keys = ("iommus", "iommu-map", "iommu-map-mask")
            if not any(k in props for k in iommu_keys):
                continue
            state = {k: props[k] for k in (*iommu_keys, "apple,dma-range", "apple,dma-offset",
                                           "dma-ranges", "compatible") if k in props}
        status = []
        current = path
        while current:
            status.append(nodes[current].get("status"))
            current = current.rpartition("/")[0]
        selected[path] = (status, state)
    return selected


def check_retained_handoff(before, after, first, last, menu, *, nested, shim):
    """Recompute the loader measurements and CPU topology at receipt export."""
    uboot.check_chosen(before["/chosen"], after["/chosen"], nested=nested)
    compatible = before["/"].get("compatible", b"")
    if (b"apple," + first["board"].encode() not in compatible.split(b"\0")
            or after["/"].get("compatible") != compatible):
        raise ValueError("retained FDT board differs from the handoff")
    observed = uboot.linux_measurements(after, first, menu, shim=shim)
    if observed != last["measurements"]:
        raise ValueError("retained Linux measurements differ from the report")
    count = uboot.linux_cpu_count(after)
    uboot.check_cpu_count(count, first)
    if "linux_cpu_count" in last and last["linux_cpu_count"] != count:
        raise ValueError("retained Linux CPU count differs from the report")

    def cpus(nodes):
        return {k: v for k, v in nodes.items() if k == "/cpus" or k.startswith("/cpus/")}

    if cpus(before) != cpus(after):
        raise ValueError("CPU topology changed before Linux")
    if device_states(before, first["board"]) != device_states(after, first["board"]):
        raise ValueError("DART, IOMMU routing or J700 device state changed before Linux")


def check_root(chosen, meta, profile=None):
    """Validate the original root and fingerprint the menu's kernel command."""
    identity = meta.get("root_uuid")
    parsed = UUID(identity) if isinstance(identity, str) else None
    if parsed is None or not parsed.int or str(parsed) != identity:
        raise ValueError("missing or invalid image root UUID")
    raw = chosen.get("bootargs", b"")
    if not isinstance(raw, bytes) or not re.fullmatch(rb"[ -~]+\0", raw):
        raise ValueError("missing or malformed Linux boot arguments")
    words = raw[:-1].decode("ascii").split()
    # The recovery entry can select exactly the same kernel, UUID and subvolume.
    if any(word in {"single", "s", "S", "1", "rescue", "emergency", "rd.break"}
           or word.startswith("rd.break=")
           or word in {"systemd.unit=rescue.target", "systemd.unit=emergency.target",
                       "rd.systemd.unit=rescue.target", "rd.systemd.unit=emergency.target"} for word in words):
        raise ValueError("unexpected recovery boot arguments")
    if "--" in words:
        words = words[:words.index("--")]
    if any(word.startswith("aurora.qa") for word in words):
        raise ValueError("unexpected QA override in image boot arguments")
    roots = [word for word in words if word.startswith("root=")]
    options = [word[10:] for word in words if word.startswith("rootflags=")]
    if len(options) > 1:
        raise ValueError("ambiguous Linux rootflags")
    flags = options[0].split(",") if options else []
    # NixOS resolves the root from fstab. Its init path identifies this layout
    # in standalone trials. Receipt export also has the installation profile.
    if roots == ["root=fstab"]:
        init = [word for word in words if word.startswith("init=")]
        if (meta["menu"] != "grub" or (profile is not None and not profile.startswith("nixos-"))
                or flags or len(init) != 1 or not re.fullmatch(r"init=/nix/store/[^/]+/init", init[0])):
            raise ValueError("unexpected fstab root or NixOS init")
    elif (roots != ["root=UUID=" + identity] or (profile or "").startswith("nixos-")
          or [flag for flag in flags if flag.startswith(("subvol=", "subvolid="))] != ["subvol=root"]):
        raise ValueError("Linux did not select the image root UUID and subvolume")

    # GRUB can prefix BOOT_IMAGE with a GPT location. Inserting the trial
    # ESP moves Boot to a different partition. Preserve the drive, path and
    # all other bytes, including the final NUL.
    command = re.sub(rb"^(BOOT_IMAGE=\(hd[0-9]+,gpt)[1-9][0-9]*(?=\)/)", rb"\1", raw)
    return hashlib.sha256(command).hexdigest()


def check_linux(folder, last, first, meta, *, nested=False, handoff=None, profile=None,
                include_command=False):
    """Recheck the final EFI measurements and the retained guest FDT."""
    if "linux_cpu_count" in last:
        uboot.check_cpu_count(last["linux_cpu_count"], first)
    values = last.get("measurements")
    grub = uboot.shim_grub(meta.get("esp_files_sha256", {}))
    count = 2 if nested else int("stage1_run" in first)
    expected = [first["dtb_sha256"], first["uboot_sha256"], meta["menu_sha256"]]
    if grub:
        # U-Boot measures shim twice. Its second digest does not identify GRUB.
        expected.append(meta["menu_sha256"])
    linux = (folder / "linux.dtb").read_bytes()
    if (not isinstance(values, list) or len(values) != count + len(expected) + 1
            or any(not isinstance(v, str) or not re.fullmatch("[a-f0-9]{64}", v) or v == "0" * 64
                   for v in values)
            or values[count:-1] != expected or (count and values[count - 1] != first["boot_sha256"])
            or values[-1] in values[:-1] or values[-1] == grub
            or uboot.sha(linux) != last.get("linux_fdt_sha256")):
        raise ValueError("missing or changed Linux handoff measurements")
    # Older diagnostic captures lack root identity. They cannot be exported.
    check_selector = "root_uuid" in meta or profile is not None
    if handoff is not None or check_selector or include_command or "uki_bytes" in meta:
        final = saved_nodes(linux)
        chosen = final["/chosen"]
    if handoff is not None:
        source = handoff.read_bytes()
        if uboot.sha(source) != first["handoff_sha256"]:
            raise ValueError("changed Stage 2 handoff tree")
        check_retained_handoff(saved_nodes(source), final, first, last, meta["menu_sha256"],
                               nested=nested, shim=bool(grub))
    if check_selector or include_command:
        command = check_root(chosen, meta, profile)
    if meta["menu"] == "limine":
        kernels = {digest for name, digest in meta["esp_files_sha256"].items()
                   if name.lower().startswith(("efi/linux/", "aurora/limine/")) and name.lower().endswith(".efi")}
        if kernels != {values[-1]}:
            raise ValueError("Linux received a different unified kernel")
        if "uki_bytes" in meta and (last.get("uki_sha256") != values[-1]
                                    or uboot.sha(chosen["bootargs"]) != meta.get("uki_command_sha256")):
            raise ValueError("unified kernel or its original command line changed")
    images = (values[count + 1], values[count + 2], *([grub] if grub else []), values[-1])
    return (*images, command) if include_command else images


def check_transfers(last, meta, *, shim):
    """Validate complete EFI reads and the disposable disk's write footprint."""
    start = menu.ESP_START + (menu.ESP_BLOCKS if "host_esp" in meta else 0)
    end = start + menu.esp_length(meta.get("esp_blocks", menu.ESP_BLOCKS))
    boot = meta.get("boot_size")
    if (meta.get("esp_first_lba") != start or meta.get("boot_first_lba") != end
            or type(boot) is not int or not 0 < boot <= 2**31 or boot % 4096):
        raise ValueError("inconsistent EFI disk layout")
    spans = []
    applications = ["menu", "grub"] if shim else ["menu"]
    if "uki_bytes" in meta:
        applications.append("uki")
    for name in applications:
        size = last.get(name + "_bytes")
        first, final = last.get(name + "_first_lba"), last.get(name + "_last_lba")
        if (type(size) is not int or size <= 0 or size != meta.get(name + "_bytes")
                or type(first) is not int or type(final) is not int or not start <= first <= final < end
                or final - first + 1 != (size + 4095) // 4096
                or any(first <= b and final >= a for a, b in spans)):
            raise ValueError(f"inconsistent {name} EFI transfer")
        spans.append((first, final))
    # Storage.transfer models an NVMe maximum of 16 blocks per command.
    reads = last.get("nvme_reads")
    if type(reads) is not int or reads * 16 < sum(b - a + 1 for a, b in spans):
        raise ValueError("insufficient NVMe reads for the EFI applications")
    # Permit boot filesystem updates such as GRUB's saved environment.
    writes = last.get("written_lbas")
    if (not isinstance(writes, list)
            or any(type(n) is not int or not start <= n < end + boot // 4096
                   or any(a <= n <= b for a, b in spans) for n in writes)
            or writes != sorted(set(writes))):
        raise ValueError("unexpected EFI or boot partition writes")


def check_continuation(last, first, meta, release, log):
    # Private reports may also include captures made before Linux CPU counting.
    if "linux_cpu_count" in last:
        uboot.check_cpu_count(last["linux_cpu_count"], first)
    messages = last.get("printk", [])
    pc, rva = last.get("menu_entry"), last.get("menu_rva")
    if (type(pc) is not int or type(rva) is not int or not 0 < rva < pc < 1 << 63
            or rva % 4 or (pc - rva) % 4096 or rva != meta.get("menu_rva")):
        raise ValueError("missing or mismatched EFI menu entry")
    grub = uboot.shim_grub(meta.get("esp_files_sha256", {}))
    if grub:
        entry, offset = last.get("grub_entry"), last.get("grub_rva")
        if (last.get("grub_sha256") != grub or last["menu_sha256"] != meta["esp_files_sha256"][menu.EFI]
                or type(entry) is not int or type(offset) is not int or not 0 < offset < entry < 1 << 63
                or offset % 4 or (entry - offset) % 4096 or entry == pc or offset != meta.get("grub_rva")):
            raise ValueError("missing or mismatched GRUB entry after shim")
    elif any(field.startswith("grub_") for field in last):
        raise ValueError("unexpected GRUB evidence")
    if "uki_bytes" in meta:
        entry, offset = last.get("uki_entry"), last.get("uki_rva")
        if (meta["menu"] != "limine" or grub or type(entry) is not int or type(offset) is not int
                or not 0 < offset < entry < 1 << 63 or offset % 4 or (entry - offset) % 4096
                or entry == pc or offset != meta.get("uki_rva")
                or last.get("uki_first_lba") != meta.get("uki_first_lba")
                or last.get("uki_sha256") != unified_kernel(meta["esp_files_sha256"])):
            raise ValueError("missing or mismatched unified kernel entry after Limine")
    elif any(field.startswith("uki_") for field in last):
        raise ValueError("unexpected unified kernel evidence")
    if (last["scope"] != "unicorn-uboot-to-printk" or last["status"] != "PASS"
            or last["kernel_release"] != release or last["menu_seen"] is not True
            or last["nvme_reads"] <= 0 or last["menu_sha256"] != meta["menu_sha256"]
            or any(last[k] != first[k] for k in ("entry", "x0", "board", "uboot_sha256", "handoff_sha256"))
            or len(messages) != 4 or not messages[0].startswith("Booting Linux on physical CPU ")
            or messages[1] != f"Linux version {release}" or not messages[2].startswith("Machine model: ")
            or not messages[3].endswith(" by Das U-Boot") or last["log_sha256"] != matrix.digest(log)):
        raise ValueError("inconsistent or incomplete U-Boot evidence")
    # UART availability varies by board. The emulator always appends the
    # four formatted records read from guest memory, even without a UART.
    suffix = ("\n--- guest printk ---\n" + "\n".join(messages) + "\n").encode()
    transcript = log.read_bytes()
    if not transcript.endswith(suffix):
        raise ValueError("guest printk does not match U-Boot transcript")
    # Older diagnostic captures predate transfer lengths. Export requires them.
    if "measurements" in last or "menu_bytes" in meta:
        uboot.check_serial(transcript, last.get("measurements"), shim=bool(grub))
    if any(key in source for source in (meta, last) for key in ("menu_bytes", "grub_bytes")):
        check_transfers(last, meta, shim=bool(grub))


def resume(args, scratch, meta, case, expected):
    board = case["board"]
    variant, key = matrix.profile(case), matrix.key_for(case)
    folder, out = args.matrix / key, args.out / key
    row = dict(board=board, variant=variant, cpu_variant=case["cpu_variant"], payload_sha256=meta["payload_sha256"],
               status="fail", stages=[], menu=meta["menu"], menu_sha256=meta["menu_sha256"])
    try:
        first = json.loads((args.matrix / f"{key}.json").read_bytes())
        if first != expected:
            raise ValueError("Stage 2 record changed since matrix execution")
        check_handoff(scratch, case, meta, first, folder / "stage2.log")
        for k in ("boot_sha256", "adt_sha256", "handoff_sha256", "uboot_sha256", "regressions"):
            row[k] = first[k]
        row["stages"] = STAGES[:2]
        if (matrix.digest(folder / "handoff.dtb") != row["handoff_sha256"]
                or matrix.digest(folder / "u-boot.bin") != row["uboot_sha256"]):
            raise ValueError("changed handoff files")
        command = [sys.executable, "-B", HERE / "uboot.py", "--disk", scratch / "disk",
                   "--handoff", folder, "--out", out, "--kernel-release", args.kernel_release,
                   "--fwabi", args.fwabi, "--menu-sha256", meta["menu_sha256"], *grub_args(meta),
                   "--timeout", "210"]
        proc = subprocess.run(command, capture_output=True, timeout=240)
        if proc.returncode:
            (args.out / f"{key}.err").write_bytes(proc.stdout + proc.stderr)
            raise ValueError(f"U-Boot continuation exited {proc.returncode}")
        last = json.loads((out / "uboot.json").read_bytes())
        check_continuation(last, first, meta, args.kernel_release, out / "uboot.log")
        check_linux(out, last, first, meta, handoff=folder / "handoff.dtb")
        row.update(stages=STAGES, kernel_release=last["kernel_release"],
                   linux_cpu_count=last["linux_cpu_count"])
        if "stage1_run" in first:
            row["stage1_template_sha256"] = first["stage1_run"]["template_sha256"]
        # Hash both console transcripts and the handoff record, which also
        # identifies the emulated machine when two console logs are identical.
        hashes = [matrix.digest(path) for path in
                  (args.matrix / f"{key}.json", folder / "stage2.log", out / "uboot.log", out / "uboot.json")]
        row["log_sha256"] = hashlib.sha256("".join(hashes).encode()).hexdigest()
        if first["status"] != "PASS" or first["regressions"] != []:
            raise ValueError("Stage 2 regression despite reaching Linux")
        row["status"] = "pass"
    except (OSError, KeyError, ValueError, AttributeError, TypeError, subprocess.SubprocessError) as exc:
        row["error"] = str(exc)
    (args.out / f"{key}.json").write_text(json.dumps(row, indent=2) + "\n")
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("fwabi", "models", "archive", "matrix", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--esp-serial")
    parser.add_argument("--esp-blocks", type=int, default=menu.ESP_BLOCKS)
    parser.add_argument("--kernel-release", required=True)
    parser.add_argument("--jobs", type=int, choices=range(1, 13), default=4)
    parser.add_argument("--batch", type=int, nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.umask(0o077)
    args.out.mkdir(mode=0o700, parents=True, exist_ok=bool(args.batch and args.batch[0]))
    report = dict(scope="image-first-start", status="fail", emulation=[])
    try:
        if not (HERE / "uboot.py").is_file():
            raise ValueError("missing U-Boot continuation")
        if shutil.disk_usage(args.out).free < 7 * (1 << 30):
            raise ValueError("need 7 GiB scratch")
        models = args.models.read_bytes()
        os.environ.pop("VARIANTS", None)
        sys.path.insert(0, str(args.fwabi / "tool"))
        import fill
        cases = list(matrix.expand(matrix.cases(json.loads(models)), fill.variants))
        run = json.loads((args.matrix / "matrix.json").read_bytes())
        records = {r["case"]: r for r in run["rows"]}
        if (run["models_sha256"] != hashlib.sha256(models).hexdigest()
                or set(records) != {matrix.key_for(case) for case in cases}
                or len(run["rows"]) != len(cases) or run["scope"] != "fwabi-uboot-entry"):
            raise ValueError("different or incomplete Stage 2 matrix")
        if run["status"] == "PASS":
            matrix.check_trees(run["rows"])
        identifiers = {r["esp_partuuid"] for r in run["rows"] if r.get("esp_partuuid")}
        if len(identifiers) != 1:
            raise ValueError("one ESP partition UUID required, run matrix.py with --esp-partuuid")
        with tempfile.TemporaryDirectory(dir=args.out) as tmp:
            scratch = Path(tmp)
            meta = disk_from_archive(args.archive, scratch, identifiers.pop(), esp_blocks=args.esp_blocks,
                                     esp_serial=args.esp_serial)
            report.update(payload_sha256=meta["payload_sha256"], kernel_release=args.kernel_release)
            for board in {case["board"] for case in cases}:
                matrix.boot_file(scratch / "payload/esp", board, matrix.needs_ctxr(fill.IDS[board][0]))
                adt = args.fwabi.parent / "tmp/rawall" / f"{board}ap.bin"
                digest = matrix.digest(adt.resolve(strict=True))
                for r in run["rows"]:
                    if r["board"] == board and r.get("outcome") == "U-Boot entered" and r["raw_adt_sha256"] != digest:
                        raise ValueError(f"{board}: ADT changed since matrix execution")
            window, more = matrix.batch_window(args, cases, report["emulation"])
            disk = args.out / "disk.json"
            if report["emulation"]:
                if json.loads(disk.read_bytes()) != meta:
                    raise ValueError("different image or partition layout across batches")
            else:
                disk.write_text(json.dumps(meta, indent=2) + "\n")
            with ThreadPoolExecutor(args.jobs) as pool:
                futures = [pool.submit(resume, args, scratch, meta, case, records[matrix.key_for(case)])
                           for case in cases[window]]
                for f in as_completed(futures):
                    row = f.result()
                    report["emulation"].append(row)
                    print(row["board"], row["cpu_variant"], row["variant"], row["status"], row.get("error", ""), flush=True)
            if more:
                return 3
            report["emulation"].sort(key=lambda r: (r["board"], r["cpu_variant"], r["variant"]))
            if (run["status"] == "PASS" and len(report["emulation"]) == len(cases)
                    and all(row["status"] == "pass" for row in report["emulation"])):
                report["status"] = "pass"
    except (OSError, ImportError, KeyError, ValueError, TypeError, AttributeError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        report["error"] = str(exc)
        print(str(exc), file=sys.stderr)
    (args.out / "chain.json").write_text(json.dumps(report, indent=2) + "\n")
    return int(report["status"] != "pass")


if __name__ == "__main__":
    sys.exit(main())
