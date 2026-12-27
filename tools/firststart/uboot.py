#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Replay a Stage 2 handoff in Unicorn with the payload's EFI menu and 4K disk.

Use the FWABI virtualenv. Keep inputs and results private. The modeled CPU
starts over at the recorded U-Boot entry and x0. The only storage is the
disposable disk produced by menu.py. Guest writes live in a private overlay.
The boundary is the kernel's first printk records, before device probing.
This cannot validate DARTs, physical SSDs, firmware or hardware timing.
"""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
from uuid import UUID


def sha(data):
    return hashlib.sha256(data).hexdigest()


def shim_grub(files):
    """Recognize the Fedora ESP by the matching shim and GRUB file pairs."""
    shim = files.get("EFI/BOOT/BOOTAA64.EFI")
    grub = files.get("EFI/BOOT/grubaa64.efi")
    if (not all(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest)
                for digest in (shim, grub)) or shim == grub
            or shim != files.get("EFI/fedora/shim.efi")
            or shim != files.get("EFI/fedora/shimaa64.efi")
            or grub != files.get("EFI/fedora/grubaa64.efi")):
        return None
    return grub


def handoff(folder):
    row = json.loads(folder.with_name(folder.name + ".json").read_bytes())
    uboot = (folder / "u-boot.bin").read_bytes()
    tree = (folder / "handoff.dtb").read_bytes()
    if (row["outcome"] != "U-Boot entered" or sha(uboot) != row["uboot_sha256"]
            or sha(tree) != row["handoff_sha256"] or uboot[56:60] != b"ARMd"
            or tree[:4] != b"\xd0\r\xfe\xed"):
        raise ValueError("missing or mismatched Stage 2 handoff")
    entry, x0 = row["entry"], row["x0"]
    if (entry <= 0 or entry % (2 << 20) or x0 <= 0 or x0 % 8
            or not entry < row["first_branch"] < entry + len(uboot)
            or (x0 < entry + len(uboot) and entry < x0 + len(tree))):
        raise ValueError("invalid handoff addresses")
    return row, uboot, tree


def printk(data, model):
    """Require adjacent CPU and version records, the board and actual EFI vendor."""
    start = re.search(rb"Booting Linux on physical CPU 0x[0-9a-f]{10} \[0x[0-9a-f]{8}\]", data)
    if not start or start.start() < 8:
        return []
    first = int.from_bytes(data[start.start() - 8:start.start()], "little")
    rest = data[start.end():start.end() + 4096]
    banner = re.search(rb"Linux version ([a-zA-Z0-9_.+~-]+) \(", rest[:96])
    if not banner or int.from_bytes(rest[banner.start() - 8:banner.start()], "little") != first + 1:
        return []
    machine = b"Machine model: " + model
    offset = rest.find(machine, banner.end())
    if offset < 0:
        return []
    vendor = re.search(rb"efi: EFI v[0-9.]+ by Das U-Boot", rest[offset + len(machine):])
    if vendor:
        return [start[0].decode(), "Linux version " + banner[1].decode(),
                machine.decode(), vendor[0].decode()]
    return []


def soc_addr(addr, ranges):
    """Map an SoC bus address through the die's 64-bit DT ranges."""
    if not ranges:
        return addr
    for child, parent, size in struct.iter_unpack(">QQQ", ranges):
        if child <= addr < child + size:
            return parent + (addr - child)
    raise ValueError("MMIO register outside SoC bus ranges")


def terminal_error(log):
    """Recognize terminal guest failures without waiting for the CPU timeout."""
    if log.endswith(b"### ERROR ### Please RESET the board ###"):
        if b"Unsupported SoC" in log:
            return "U-Boot halted: Unsupported SoC"
        return "U-Boot halted and requested reset"
    if log.endswith(b"AURORA_UBOOT_BOOT_FAIL:"):
        return "U-Boot could not start the installation's EFI loader"
    return None


def menu_entry(image):
    """Locate the ARM64 EFI entry instructions in the transferred PE file."""
    if len(image) < 64 or image[:2] != b"MZ":
        raise ValueError("missing EFI DOS header")
    pe, = struct.unpack_from("<I", image, 60)
    if pe + 24 > len(image) or image[pe:pe + 4] != b"PE\0\0":
        raise ValueError("missing PE header")
    arch, count, size = struct.unpack_from("<HH12xH", image, pe + 4)
    optional = pe + 24
    sections = optional + size
    if (arch != 0xaa64 or size < 70 or sections + count * 40 > len(image)
            or image[optional:optional + 2] != b"\x0b\x02"
            or image[optional + 68:optional + 70] != b"\x0a\x00"):
        raise ValueError("expected an ARM64 PE32+ EFI application")
    entry, = struct.unpack_from("<I", image, optional + 16)
    # GRUB relocates literal addresses directly after the first six instructions.
    for pos in range(sections, sections + count * 40, 40):
        length, rva, raw_size, raw, flags = struct.unpack_from("<IIII12xI", image, pos + 8)
        delta = entry - rva
        if (flags & 0x20000000 and entry % 4 == 0 and 0 <= delta
                and delta + 24 <= min(length, raw_size) and raw + raw_size <= len(image)):
            return entry, image[raw + delta:raw + delta + 24]
    raise ValueError("EFI entry is outside executable file data")


def watch_menu(cpu, image, report, *, component="menu"):
    """Observe U-Boot actually branching into the measured EFI application."""
    import unicorn as un
    from unicorn import arm64_const as arm

    rva, prefix = menu_entry(image)

    def branch(cpu, current, previous, unused):
        pc = current.pc
        # U-Boot places EFI applications on page boundaries. Ignore ordinary
        # execution until a branch lands at the right offset and instructions.
        if (pc < rva or (pc - rva) % 4096 or pc >= 1 << 63
                or cpu.mem_read(pc, len(prefix)) != prefix):
            return
        table = cpu.reg_read(arm.UC_ARM64_REG_X1)
        if (cpu.reg_read(arm.UC_ARM64_REG_PC) != pc or not cpu.reg_read(arm.UC_ARM64_REG_X0)
                or not table or cpu.mem_read(table, 8) != b"IBI SYST"):
            raise ValueError("wrong EFI menu entry arguments")
        if component != "menu" and "menu_entry" not in report:
            raise ValueError("GRUB reached before shim" if component == "grub"
                             else "unified kernel reached before Limine")
        report[component + "_entry"] = pc
        report[component + "_rva"] = rva
        cpu.hook_del(hook)

    hook = cpu.hook_add(un.UC_HOOK_EDGE_GENERATED, branch)


def _pe_image_size(header):
    """Best-effort PE file length (including optional authenticode certificate table)."""
    if len(header) < 64 or header[:2] != b"MZ":
        return None
    pe, = struct.unpack_from("<I", header, 60)
    if pe + 24 > len(header) or header[pe:pe + 4] != b"PE\0\0":
        return None
    sections, = struct.unpack_from("<H", header, pe + 6)
    opt_size, = struct.unpack_from("<H", header, pe + 20)
    table_end = pe + 24 + opt_size + sections * 40
    if table_end > len(header) or not sections:
        return None
    end = 0
    for idx in range(sections):
        off = pe + 24 + opt_size + idx * 40
        _, _, _, raw_size, raw_ptr = struct.unpack_from("<8sIIII", header, off)
        if raw_size:
            end = max(end, raw_ptr + raw_size)
    # PE32+ (magic 0x20b) security directory (index 4) holds raw file offset + size.
    if opt_size >= 152 and struct.unpack_from("<H", header, pe + 24)[0] == 0x20b:
        num_rvas, = struct.unpack_from("<I", header, pe + 24 + 108)
        if num_rvas > 4:
            sec_off, sec_size = struct.unpack_from("<II", header, pe + 24 + 112 + 4 * 8)
            if sec_off and sec_size:
                end = max(end, sec_off + sec_size)
    return end if 0 < end <= (16 << 20) else None


class Transfer:
    """Watch for a complete EFI application on a run of consecutive LBAs."""

    def __init__(self):
        self.seen = False
        self.next = None
        self.expected = None
        self.data = bytearray()
        self.ready = None
        self._candidates = []

    def observe(self, lba, data):
        # menu.build_disk writes contiguous EFI files to an empty FAT volume.
        # Match the full source digest on bytes actually transferred to the
        # guest, tracking adjacent MZ starts independently and checking both
        # exact PE file lengths and 8-byte aligned boundaries.
        for offset in range(0, len(data), 4096):
            if self.seen:
                return
            block = lba + offset // 4096
            chunk = data[offset:offset + 4096]
            active = []
            waiting = []
            for cand in self._candidates:
                if len(cand["data"]) >= (16 << 20):
                    continue
                if cand["next"] == block:
                    active.append(cand)
                else:
                    waiting.append(cand)
            if chunk[:2] == b"MZ":
                active.append(dict(next=block, hash=hashlib.sha256(), data=bytearray(),
                                   pe_size=_pe_image_size(chunk)))
            updated = []
            for cand in active:
                cand["next"] = block + 1
                base_len = len(cand["data"])
                pe_size = cand["pe_size"]
                if pe_size is not None and base_len < pe_size <= base_len + 4096:
                    tail = pe_size - base_len
                    exact = cand["hash"].copy()
                    exact.update(chunk[:tail])
                    if exact.hexdigest() == self.expected:
                        self.seen = True
                        self.next = block + 1
                        cand["data"].extend(chunk[:tail])
                        self.data = cand["data"]
                        self._candidates = []
                        if self.ready:
                            self.ready(bytes(self.data))
                        return
                for pos in range(0, 4096, 8):
                    cand["hash"].update(chunk[pos:pos + 8])
                    if cand["hash"].hexdigest() == self.expected:
                        self.seen = True
                        self.next = block + 1
                        cand["data"].extend(chunk[:pos + 8])
                        self.data = cand["data"]
                        self._candidates = []
                        if self.ready:
                            self.ready(bytes(self.data))
                        return
                cand["data"].extend(chunk)
                updated.append(cand)
            self._candidates = (waiting + updated)[-16:]

    def record(self, report, name):
        if not self.seen or name + "_entry" not in report:
            raise ValueError(f"missing complete read or EFI entry for {name}")
        report[name + "_bytes"] = len(self.data)
        report[name + "_last_lba"] = self.next - 1
        report[name + "_first_lba"] = self.next - (len(self.data) + 4095) // 4096


class UnifiedKernel:
    """Track the exact UKI extent, including partial and repeated EFI reads."""

    def __init__(self, disk, start, size, expected, ready):
        if start < 1 or not 0 < size <= 512 << 20:
            raise ValueError("invalid unified kernel extent")
        disk.seek(start * 4096)
        self.image = disk.read(size)
        if len(self.image) != size or sha(self.image) != expected:
            raise ValueError("unified kernel differs from the selected ESP file")
        self.start = start
        self.end = start + (size + 4095) // 4096
        self.pending = set(range(start, self.end))
        self.ready = ready
        self.expected = expected

    def observe(self, lba, data):
        first = max(self.start, lba)
        end = min(self.end, lba + len(data) // 4096)
        if first >= end:
            return
        source = (first - self.start) * 4096
        offset = (first - lba) * 4096
        size = min((end - first) * 4096, len(self.image) - source)
        if data[offset:offset + size] != self.image[source:source + size]:
            raise ValueError("changed unified kernel during EFI read")
        if self.pending:
            self.pending.difference_update(range(first, end))
            if not self.pending:
                self.ready(self.image)

    def record(self, report):
        if self.pending or "uki_entry" not in report:
            raise ValueError("missing complete read or EFI entry for the unified kernel")
        report.update(uki_bytes=len(self.image), uki_first_lba=self.start,
                      uki_last_lba=self.end - 1, uki_sha256=self.expected)


class Storage:
    """Synchronous 4K namespace, modeled from U-Boot's nvme_apple.c.

    The guest builds submission queues, PRP lists and completion queues and
    parses GPT and FAT. A minimal mailbox negotiates an empty endpoint map.
    No physical controller, firmware, DMA translation or timing is involved.
    """

    def __init__(self, props, mbox, disk, cpu, ram, ranges=b""):
        # The ANS and NVMMU banks trade places on some t8132 handoffs.
        names = props["reg-names"].rstrip(b"\0").split(b"\0")
        addresses = (soc_addr(a, ranges) for a, _ in struct.iter_unpack(">QQ", props["reg"]))
        windows = dict(zip(names, addresses, strict=True))
        self.base, self.asc = windows[b"nvme"], windows[b"ans"]
        self.lsq = windows[b"nvmmu"] if b"t6041-nvme" in props["compatible"] else self.base
        self.counted = b"t8152-nvme" in props["compatible"]
        self.shift = 0x4000 if self.counted else 0
        self.mbox = mbox
        self.requests = []
        self.power = 0
        self.reg = bytearray(0x60000)
        self.depth = [2, 2]
        self.done = [0, 0]
        self.cpu, self.ram = cpu, ram
        self.disk = disk
        self.blocks = disk.seek(0, 2) // 4096
        self.shadow = {}
        self.count = Counter()
        self.menu = Transfer()
        self.grub = None
        self.uki = None
        # CAP: depth 64, NVM command set, 4K pages. ANS reports booted.
        struct.pack_into("<Q", self.reg, 0, 63 | (1 << 24) | (1 << 37))
        struct.pack_into("<I", self.reg, 0x1300, 0xde71ce55)

    def read(self, addr, size):
        if addr == self.asc + 0x44:
            return 16
        offset = addr - self.mbox
        if self.counted and offset == 0x20:
            return 0x100 | bool(self.requests)
        if not self.counted and offset == 0x114:
            return 0 if self.requests else 1 << 17
        delta = offset - (0 if self.counted else 0x830)
        if 0 <= delta < 16 and self.requests:
            value = self.requests[0]
            if delta >= 8:
                self.requests.pop(0)
            return (value >> (8 * delta)) & ((1 << (8 * size)) - 1)
        if addr == self.lsq + 0x24908:
            return 1
        offset = addr - self.base
        if offset == 0x1c:
            return (self.reg[20] & 1) | (8 if self.reg[21] & 64 else 0)
        if 0 <= offset < len(self.reg):
            return int.from_bytes(self.reg[offset:offset + size], "little")
        return 0

    def write(self, addr, size, value):
        delta = addr - self.mbox - (0x10 if self.counted else 0x800)
        if delta in (0, 4):
            if delta == 0:
                self.power = value & 0xffff
            msg = (value >> (52 - 8 * delta)) & 255
            if msg == 6:
                self.requests.append((1 << 52) | 0x000c000b if self.power == 0x220
                                     else (7 << 52) | self.power)
            elif msg == 2:
                self.requests.append((8 << 52) | (1 << 51) | 1)
            elif msg == 8:
                self.requests.append((7 << 52) | 0x20)
            elif msg == 11:
                self.requests.append((11 << 52) | self.power)
        offset = addr - self.base
        if 0 <= offset < len(self.reg):
            self.reg[offset:offset + size] = value.to_bytes(size, "little")
            if offset == 0x24 + self.shift:
                self.depth[0] = (value & 0xffff) + 1
        if addr in (self.lsq + 0x2490c, self.lsq + 0x24910):
            self.submit(int(addr == self.lsq + 0x24910), value)

    def submit(self, queue, slot):
        depth = self.depth[queue]
        if not 1 <= depth <= 64 or slot != self.done[queue] % depth:
            raise ValueError("unexpected submission queue slot")
        position = self.shift + (0x1200 if queue else 0x28)
        sq, cq = struct.unpack_from("<QQ", self.reg, position)
        cmd = self.cpu.mem_read(sq + slot * 64, 64)
        op, cid, nsid, ptr, prp2, lba, length = struct.unpack_from("<BxHI16xQQQH", cmd)
        self.count[queue, op] += 1
        if not queue and op == 6:  # Identify
            data = bytearray(4096)
            if lba & 1:
                struct.pack_into("<I", data, 516, 1)
                data[77] = 4  # MDTS 64 KiB
            else:
                struct.pack_into("<QQQ", data, 0, self.blocks, self.blocks, self.blocks)
                data[130] = 12
            self.cpu.mem_write(ptr, bytes(data))
        elif not queue and op in (1, 5):  # Create SQ/CQ
            self.depth[1] = ((lba >> 16) & 0xffff) + 1
            struct.pack_into("<Q", self.reg, self.shift + (0x1208 if op == 5 else 0x1200), ptr)
        elif queue and op in (1, 2) and nsid == 1:
            self.transfer(op, lba, length + 1, ptr, prp2)
        elif op not in ((0,) if queue else (0, 4, 9)):  # Flush, delete SQ/CQ, set features
            raise ValueError(f"unmodeled NVMe command {queue}/{op}")
        phase = 1 - self.done[queue] // depth % 2
        self.cpu.mem_write(cq + 16 * slot, struct.pack("<IIHHHH", 0, 0, 0, queue, cid, phase))
        self.done[queue] += 1

    def transfer(self, op, lba, blocks, ptr, prp2):
        if not 1 <= blocks <= 16 or lba < 0 or lba + blocks > self.blocks:
            raise ValueError("NVMe transfer exceeds disk or MDTS")
        size = blocks * 4096
        extra = (size + ptr % 4096 - 1) // 4096
        pages = [ptr]
        if extra == 1:
            pages.append(prp2)
        elif extra > 1:
            pages.extend(struct.unpack("<" + "Q" * extra, self.cpu.mem_read(prp2, extra * 8)))
        self.disk.seek(lba * 4096)
        data = bytearray(self.disk.read(size))
        if len(data) != size:
            raise ValueError("short NVMe read")
        for i in range(blocks):
            if lba + i in self.shadow:
                data[i * 4096:(i + 1) * 4096] = self.shadow[lba + i]
        if op == 2:
            self.menu.observe(lba, data)
            if self.grub is not None:
                self.grub.observe(lba, data)
            if self.uki is not None:
                self.uki.observe(lba, data)
        offset = 0
        for addr in pages:
            chunk = min(4096 - addr % 4096, size - offset)
            self.ram(addr, chunk)
            if op == 2:
                self.cpu.mem_write(addr, bytes(data[offset:offset + chunk]))
            else:
                data[offset:offset + chunk] = self.cpu.mem_read(addr, chunk)
            offset += chunk
        if offset != size:
            raise ValueError("incomplete PRP list")
        if op == 1:
            for i in range(blocks):
                self.shadow[lba + i] = bytes(data[i * 4096:(i + 1) * 4096])


def translate_high(cpu, virtual):
    """Walk the guest's linear and kernel mappings, with 16 KiB granules."""
    tcr = cpu.cpr_read(3, 0, 2, 0, 2)
    table = cpu.cpr_read(3, 0, 2, 0, 1) & 0xfffffffffffe
    bits = 64 - ((tcr >> 16) & 63)
    if ((tcr >> 30) & 3) != 1 or not 36 <= bits <= 48:
        raise ValueError("expected 16 KiB kernel translations")
    for shift in reversed(range(14, bits, 11)):
        index = (virtual >> shift) & ((1 << min(bits - shift, 11)) - 1)
        desc = int.from_bytes(cpu.mem_read(table + 8 * index, 8), "little")
        if not desc & 1:
            raise ValueError("unmapped kernel address")
        table = desc & 0xffffffffc000
        if not desc & 2 or shift == 14:
            mask = (1 << shift) - 1
            return (table & ~mask) | (virtual & mask)
    raise ValueError("bad kernel translation")


def check_cpu_count(count, row):
    """Matrix rows name the bin separately. Standalone and trial handoffs use variant."""
    if type(count) is not int or count <= 0:
        raise ValueError("invalid Linux CPU count")
    variant = row.get("cpu_variant", row.get("variant"))
    if variant is None and "cpu_variant" not in row:
        return  # A standalone diagnostic may leave the machine unbinned.
    match = re.fullmatch(r"([1-9][0-9]*)c-[1-9][0-9]*g", variant) if isinstance(variant, str) else None
    if not match or int(match[1]) != count:
        raise ValueError(f"Linux CPU count {count} disagrees with variant {variant}")


def linux_cpu_count(nodes):
    """Count CPUs in Linux's tree and check the map independently of cluster layout."""
    def enabled(path):
        while path:
            if path not in nodes or nodes[path].get("status") not in (None, b"okay\0", b"ok\0"):
                return False
            path = path.rpartition("/")[0]
        return True

    cells = nodes.get("/cpus", {}).get("#address-cells", struct.pack(">I", 2))
    if cells not in (struct.pack(">I", 1), struct.pack(">I", 2)):
        raise ValueError("invalid CPU address cells")
    width = 4 * int.from_bytes(cells, "big")
    regs, handles, refs = set(), set(), []
    for path, props in nodes.items():
        if path.rpartition("/")[0] == "/cpus" and props.get("device_type") == b"cpu\0" and enabled(path):
            reg = props.get("reg", b"")
            handle = props.get("phandle", props.get("linux,phandle", b""))
            if len(reg) != width or reg in regs:
                raise ValueError("invalid or duplicate Linux CPU reg")
            if (len(handle) != 4 or handle in (bytes(4), b"\xff" * 4) or handle in handles
                    or props.get("linux,phandle", handle) != handle):
                raise ValueError("invalid or duplicate Linux CPU phandle")
            regs.add(reg)
            handles.add(handle)
        elif path.startswith("/cpus/cpu-map/") and "cpu" in props and enabled(path):
            refs.append(props["cpu"])
    if not handles or len(refs) != len(handles) or set(refs) != handles:
        raise ValueError("Linux cpu-map must reference each enabled CPU exactly once")
    return len(handles)


def check_j700_handoff(diagnostics, row):
    """The EFI path must preserve the measured reader and encoder state."""
    keys = ("reader_enabled", "encoder_enabled", "active_encoder_darts",
            "encoder_dart_tunables", "regressions")
    if (not isinstance(diagnostics, dict)
            or any(k not in diagnostics or diagnostics[k] != row.get(k) for k in keys)):
        raise ValueError("J700 reader or encoder handoff changed before Linux")


def check_chosen(before, after, *, nested):
    """EFI may add boot arguments and tables, but must retain the loader identity."""
    for name in ("efi-system-partition", "system-fw-version", "os-fw-version",
                 "iboot1-version", "iboot2-version", "aura-stage1-version", "aura-stage2-version"):
        current = "aurora," + name
        legacy = "asahi," + name.replace("aura-stage", "m1n1-stage")
        value = before.get(current, b"")
        if (not re.fullmatch(rb"[^\0]+\0", value) or before.get(legacy) != value
                or after.get(current) != value or after.get(legacy) != value):
            raise ValueError(f"missing or inconsistent /chosen {name} aliases at Linux")
    trial = before.get("aurora,trial")
    if (nested != (trial is not None) or trial != after.get("aurora,trial")
            or (nested and not re.fullmatch(rb"[^\0]+\0", trial))):
        raise ValueError("unexpected or changed trial path at Linux")


def linux_measurements(nodes, row, menu, *, shim=False):
    """Read the loader measurements from the tree actually passed to Linux."""
    chosen = nodes["/chosen"]
    if not chosen.get("linux,uefi-system-table") or not chosen.get("linux,uefi-mmap-start"):
        raise ValueError("missing Linux EFI handoff")
    esp = row["esp_partuuid"].encode() + b"\0"
    if chosen.get("aurora,efi-system-partition") != esp:
        raise ValueError("wrong Linux ESP")
    prefix = "/chosen/aurora,boot-security/measurement@"
    entries = {p[len(prefix):]: v for p, v in nodes.items() if p.startswith(prefix)}
    nested = "aurora,trial" in chosen
    if nested and "stage1_run" in row:
        raise ValueError("unexpected trial on a direct boot")
    count = 2 if nested else int("stage1_run" in row)
    roles = [("stage1", "next-stage")] * count
    roles += [("stage2", "dtb"), ("stage2", "kernel")]
    roles += [("u-boot", "efi-image")] * (3 if shim else 2)
    if set(entries) != {str(i) for i in range(len(roles))}:
        raise ValueError("missing or extra boot measurements")
    hashes = []
    for i, (stage, component) in enumerate(roles):
        entry = entries[str(i)]
        if (entry.get("reg") != i.to_bytes(4, "big") or entry.get("stage") != stage.encode() + b"\0"
                or entry.get("component") != component.encode() + b"\0"
                or len(entry.get("sha256", b"")) != 32 or not any(entry["sha256"])):
            raise ValueError(f"invalid boot measurement {i}")
        hashes.append(entry["sha256"].hex())
    expected = [row["dtb_sha256"], row["uboot_sha256"], menu] + ([menu] if shim else [])
    if (hashes[count:-1] != expected or hashes[-1] in hashes[:-1]
            or (count and hashes[count - 1] != row["boot_sha256"])):
        raise ValueError("Linux boot measurements differ from image handoff")
    return hashes


# Linux include/linux/efi.h, LINUX_EFI_INITRD_MEDIA_GUID.
INITRD_MEDIA = UUID("5568e427-68fc-4f3d-ac74-ca555231cc68").bytes_le


def linux_initrd(read, mapped, chosen):
    """Hash the initrd from the arm64 Linux EFI handoff in stopped guest RAM."""
    def ram(address, size):
        end = address + size
        if (not 0 < address < end <= 1 << 64
                or any(p not in mapped for p in range(address >> 21, ((end - 1) >> 21) + 1))):
            raise ValueError("EFI initrd reference outside mapped RAM")
        data = read(address, size)
        if len(data) != size:
            raise ValueError("short EFI initrd read")
        return data

    raw = chosen.get("linux,uefi-system-table")
    if not isinstance(raw, bytes) or len(raw) != 8 or int.from_bytes(raw, "big") % 8:
        raise ValueError("invalid Linux EFI table pointer")
    header = ram(int.from_bytes(raw, "big"), 120)
    if header[:8] != b"IBI SYST" or struct.unpack_from("<I", header, 12)[0] < 120:
        raise ValueError("invalid arm64 EFI system header")
    count, pointer = struct.unpack_from("<QQ", header, 104)
    if not 1 <= count <= 4096 or pointer % 8:
        raise ValueError("invalid EFI configuration table")
    configs = struct.iter_unpack("<16sQ", ram(pointer, count * 24))
    matches = [p for guid, p in configs if guid == INITRD_MEDIA]
    if len(matches) != 1 or matches[0] % 8:
        raise ValueError("expected one Linux EFI initrd")
    base, size = struct.unpack("<QQ", ram(matches[0], 16))
    if not 1 <= size <= 512 << 20:
        raise ValueError("invalid EFI initrd size")
    digest = hashlib.sha256()
    for offset in range(0, size, 1 << 20):
        digest.update(ram(base + offset, min(size - offset, 1 << 20)))
    return dict(initrd_size=size, initrd_sha256=digest.hexdigest())


def check_serial(log, measurements, *, shim):
    """On boards with UART output, compare every printed EFI digest in order."""
    marker = b"aurora: EFI image "
    if marker not in log:
        return
    count = 3 if shim else 2
    printed = re.findall(rb"aurora: EFI image ([0-9]+) sha256 ([0-9a-f]{8})\.\.\. measured", log)
    if (log.count(marker) != count or not isinstance(measurements, list) or len(measurements) < count
            or printed != [(str(i).encode(), value[:8].encode())
                           for i, value in enumerate(measurements[-count:])]):
        raise ValueError("EFI serial measurements differ from the Linux handoff")


def execute(args, report, log, disk):
    import unicorn as un
    from unicorn import arm64_const as arm

    sys.path.insert(0, str(args.fwabi / "tool"))
    import fdt

    row, uboot, tree = handoff(args.handoff)
    report.update({k: row[k] for k in ("entry", "x0", "board", "uboot_sha256", "handoff_sha256")})
    root = fdt.load(tree)
    model = root["p"]["model"].rstrip(b"\0")
    if b"apple," + row["board"].encode() not in root["p"]["compatible"].split(b"\0"):
        raise ValueError("handoff board mismatch")
    nodes = {path: n for path, n, enabled in fdt.walk(root) if enabled}

    def ranges(path):
        parent = nodes[path.rsplit("/", 1)[0] or "/"]["p"]
        return parent.get("ranges", b"")

    def first_reg(path):
        return soc_addr(int.from_bytes(nodes[path]["p"]["reg"][:8], "big"), ranges(path))

    # Some memory@0 nodes carry a high translated DRAM base in reg.
    dram = min(int.from_bytes(n["p"]["reg"][:8], "big") for n in nodes.values()
               if n["name"].startswith("memory@")) & ~((1 << 30) - 1)
    power = set()
    ready, transmit = {}, set()
    for path, node in nodes.items():
        name, props = node["name"], node["p"]
        if name.startswith("power-management@"):
            base = first_reg(path)
            for c in node["k"]:
                if c["name"].startswith("power-controller@"):
                    power.add(base + int.from_bytes(c["p"]["reg"][:4], "big"))
        if name.startswith("serial@"):
            base = first_reg(path)
            if b"dockchannel-uart" in props.get("compatible", b""):
                ready[base + 0x14] = 16
                transmit.add(base + 4)
            elif b"s5l-uart" in props.get("compatible", b""):
                ready[base + 0x10] = 6
                transmit.add(base + 0x20)

    cpu = un.Uc(un.UC_ARCH_ARM64, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    cpu.ctl_set_tlb_mode(un.UC_TLB_VIRTUAL)
    mapped = set()

    def ram(addr, size):
        if not (dram <= addr < addr + size <= dram + (1 << 42)):
            raise ValueError("outside modeled DRAM")
        for page in range(addr >> 21, ((addr + size - 1) >> 21) + 1):
            if page not in mapped:
                if len(mapped) >= 600:
                    raise ValueError("guest memory budget exceeded")
                cpu.mem_map(page << 21, 1 << 21)
                mapped.add(page)

    nvme = next(p for p, n in nodes.items() if n["name"].startswith("nvme@"))
    props = nodes[nvme]["p"]
    mailbox = next(p for p, n in nodes.items() if n["p"].get("phandle") == props["mboxes"][:4])
    storage = Storage(props, first_reg(mailbox), disk, cpu, ram, ranges(nvme))

    storage.menu.expected = args.menu_sha256
    storage.menu.ready = lambda image: watch_menu(cpu, image, report)
    grub = getattr(args, "grub_sha256", None)
    if grub:
        storage.grub = Transfer()
        storage.grub.expected = grub
        storage.grub.ready = lambda image: watch_menu(cpu, image, report, component="grub")
    if getattr(args, "uki_sha256", None):
        storage.uki = UnifiedKernel(disk, args.uki_first_lba, args.uki_bytes, args.uki_sha256,
                                    lambda image: watch_menu(cpu, image, report, component="uki"))

    def read(cpu, offset, size, base):
        addr = base + offset
        if addr in power:
            return ready.get(addr, 0xff)
        if addr in ready:
            return ready[addr]
        return storage.read(addr, size)

    def write(cpu, offset, size, value, base):
        addr = base + offset
        if addr in power:
            ready[addr] = (value & ~0xf0) | ((value & 15) << 4)
        elif addr in transmit:
            if len(log) >= 4 << 20:
                raise ValueError("guest serial overflow")
            log.append(value & 255)
            if terminal_error(log):
                cpu.emu_stop()
        else:
            storage.write(addr, size, value)

    def unmapped(cpu, access, addr, size, value, unused):
        if addr >= dram:
            ram(addr, size)
        elif 1 << 32 <= addr < dram:
            base = addr & ~0xffff
            cpu.mmio_map(base, 65536, read, base, write, base)
        else:
            return False
        return True

    ticks = 0

    def register(cpu, target, cp, unused):
        nonlocal ticks
        key = (cp.op0, cp.op1, cp.crn, cp.crm, cp.op2)
        if key == (3, 0, 0, 7, 0):
            # Advertise the 16 KiB granule implemented by translate_high.
            cpu.reg_write(target, cpu.cpr_read(*key) | (1 << 20))
            return True
        if key in ((3, 3, 14, 0, 1), (3, 3, 14, 0, 2)):
            ticks += 100000
            cpu.reg_write(target, ticks)
            return True
        return False

    touched = set()

    def translate(cpu, virtual, access, entry, unused):
        # The loader uses identity mappings. Permissions and TLB timing are
        # outside this component test. Linux supplies its own TTBR1 tables.
        entry.perms = un.UC_PROT_ALL
        entry.paddr = virtual
        if virtual < 1 << 63:
            return True
        # The arm64 primary_entry path preserves x0 (physical FDT) in x21
        # until start_kernel. Capture it on the first high kernel fetch.
        if access == un.UC_MEM_FETCH and "linux_fdt" not in report:
            report["linux_fdt"] = cpu.reg_read(arm.UC_ARM64_REG_X21)
        entry.paddr = translate_high(cpu, virtual)
        if access == un.UC_MEM_WRITE:
            touched.add(entry.paddr & ~0x3fff)
        for page in touched:
            if (page >> 21) not in mapped:
                continue
            data = bytes(cpu.mem_read(page, 16384))
            if b"Booting Linux on physical CPU 0x" not in data:
                continue
            if ((page + 16384) >> 21) in mapped:
                data += bytes(cpu.mem_read(page + 16384, 16384))
            records = printk(data, model)
            if records:
                report["printk"] = records
                cpu.emu_stop()
                break
        return True

    def interrupt(cpu, number, unused):
        report["interrupt"] = number
        cpu.emu_stop()

    for addr, data in ((row["entry"], uboot), (row["x0"], tree)):
        ram(addr, len(data))
        cpu.mem_write(addr, data)
    cpu.reg_write(arm.UC_ARM64_REG_X0, row["x0"])
    cpu.reg_write(arm.UC_ARM64_REG_CPACR_EL1, 3 << 20)
    cpu.hook_add(un.UC_HOOK_MEM_UNMAPPED, unmapped)
    cpu.hook_add(un.UC_HOOK_INTR, interrupt)
    cpu.hook_add(un.UC_HOOK_INSN, register, None, 1, 0, arm.UC_ARM64_INS_MRS)
    cpu.hook_add(un.UC_HOOK_TLB_FILL, translate)
    try:
        cpu.emu_start(row["entry"], 0, timeout=args.timeout * 1000000)
    finally:
        report.update(pc=cpu.reg_read(arm.UC_ARM64_REG_PC), nvme_reads=storage.count[1, 2],
                      nvme_writes=storage.count[1, 1], menu_seen=storage.menu.seen)
    if not report.get("printk"):
        raise ValueError(terminal_error(log) or "no formatted kernel messages before stop or timeout")
    if report["printk"][1] != "Linux version " + args.kernel_release:
        raise ValueError("kernel release mismatch")
    storage.menu.record(report, "menu")
    if grub:
        storage.grub.record(report, "grub")
        report["grub_sha256"] = grub
    if storage.uki:
        storage.uki.record(report)
    report["written_lbas"] = sorted(storage.shadow)
    ptr = report.get("linux_fdt", 0)
    if not ptr or ptr % 8 or ptr >> 21 not in mapped:
        raise ValueError("missing Linux FDT pointer")
    magic, size = struct.unpack(">II", cpu.mem_read(ptr, 8))
    if (magic != 0xd00dfeed or not 40 <= size <= 2 << 20
            or (ptr + size - 1) >> 21 not in mapped):
        raise ValueError("invalid Linux FDT header")
    blob = bytes(cpu.mem_read(ptr, size))
    report["linux_fdt_sha256"] = sha(blob)
    (args.out / "linux.dtb").write_bytes(blob)
    linux = fdt.load(blob)
    if row["board"] == "j700" and row.get("raw_adt_sha256"):
        import adt
        import fill
        if __package__:
            from . import stage2
        else:
            import stage2
        raw = (args.fwabi.parent / "tmp/rawall/j700ap.bin").read_bytes()
        if sha(raw) != row["raw_adt_sha256"]:
            raise ValueError("different J700 model for the Linux handoff")
        source = adt.parse(raw)
        address = fill.regs(source, source.path("/arm-io/" + row["encoder"]))[0][0]
        report["linux_j700"] = stage2.j700_diagnostics(
            fdt.walk(linux), address, row["reader"], row["encoder"], stage2.j700_banks(source, fill.regs))
        check_j700_handoff(report["linux_j700"], row)
    final = {p: n["p"] for p, n, _ in fdt.walk(linux)}
    chosen = nodes["/chosen"]["p"]
    check_chosen(chosen, final["/chosen"], nested="aurora,trial" in chosen)
    report["linux_cpu_count"] = linux_cpu_count(final)
    check_cpu_count(report["linux_cpu_count"], row)
    report["measurements"] = linux_measurements(final, row, args.menu_sha256, shim=bool(grub))
    check_serial(log, report["measurements"], shim=bool(grub))
    if grub or getattr(args, "require_initrd", False):
        # Measure the initramfs selected by GRUB at the Linux EFI handoff.
        report.update(linux_initrd(cpu.mem_read, mapped, final["/chosen"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("handoff", "disk", "out", "fwabi"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--kernel-release", required=True)
    parser.add_argument("--menu-sha256", required=True)
    parser.add_argument("--require-initrd", action="store_true", help="Measure the EFI initrd with standalone GRUB")
    parser.add_argument("--grub-sha256", help="Expected GRUB application loaded by shim")
    parser.add_argument("--uki-sha256", help="Expected unified kernel loaded by Limine")
    parser.add_argument("--uki-first-lba", type=int)
    parser.add_argument("--uki-bytes", type=int)
    parser.add_argument("--timeout", type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.timeout <= 480 or not re.fullmatch(r"[a-f0-9]{64}", args.menu_sha256):
        parser.error("expected timeout 1..480 and lowercase menu SHA-256")
    if args.grub_sha256 is not None and (not re.fullmatch(r"[a-f0-9]{64}", args.grub_sha256)
                                        or args.grub_sha256 == args.menu_sha256):
        parser.error("expected a distinct lowercase GRUB SHA-256")
    if any(v is not None for v in (args.uki_sha256, args.uki_first_lba, args.uki_bytes)):
        if (not re.fullmatch(r"[a-f0-9]{64}", args.uki_sha256 or "") or args.uki_sha256 == args.menu_sha256
                or not args.uki_first_lba or not args.uki_bytes or args.grub_sha256 or args.require_initrd):
            parser.error("expected a distinct UKI digest and extent with Limine")
    os.umask(0o077)
    args.out.mkdir(parents=True, mode=0o700)
    report = dict(scope="unicorn-uboot-to-printk", status="FAIL",
                  menu_sha256=args.menu_sha256, kernel_release=args.kernel_release)
    log = bytearray()
    try:
        if not args.disk.is_file() or args.disk.is_symlink():
            raise ValueError("expected an ordinary QA disk file")
        with args.disk.open("rb") as disk:
            execute(args, report, log, disk)
        report["status"] = "PASS"
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
    if report.get("printk"):
        log.extend(("\n--- guest printk ---\n" + "\n".join(report["printk"]) + "\n").encode())
    (args.out / "uboot.log").write_bytes(log)
    report["log_sha256"] = sha(log)
    text = json.dumps(report, sort_keys=True)
    (args.out / "uboot.json").write_text(text + "\n")
    print(text)
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
