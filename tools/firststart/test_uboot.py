# SPDX-License-Identifier: MIT
"""Offline model tests. No Unicorn, firmware or real disk required."""

import io
import json
from pathlib import Path
import struct
import tempfile
import unittest

if __package__:
    from . import uboot
else:
    import uboot


class UnifiedKernelTests(unittest.TestCase):
    def setUp(self):
        self.image = b"a" * 4096 + b"b" * 4096 + b"last"
        self.disk = bytes(3 * 4096) + self.image + bytes(8192)
        self.complete = []
        self.uki = uboot.UnifiedKernel(io.BytesIO(self.disk), 3, len(self.image),
                                       uboot.sha(self.image), self.complete.append)

    def test_overlap_and_repeated_reads_do_not_replace_the_missing_middle(self):
        for block in (0, 2, 5, 2):
            self.uki.observe(block, self.disk[block * 4096:(block + 2) * 4096])
        self.assertEqual(self.complete, [])
        with self.assertRaisesRegex(ValueError, "complete read"):
            self.uki.record({"uki_entry": 0x81000})
        for _ in range(2):
            self.uki.observe(3, self.disk[3 * 4096:6 * 4096])
        self.assertEqual(self.complete, [self.image])
        with self.assertRaisesRegex(ValueError, "EFI entry"):
            self.uki.record({})
        result = {"uki_entry": 0x81000}
        self.uki.record(result)
        self.assertEqual(result, dict(uki_entry=0x81000, uki_bytes=len(self.image),
                                     uki_first_lba=3, uki_last_lba=5, uki_sha256=uboot.sha(self.image)))

    def test_changed_or_truncated_file_and_changed_read(self):
        for disk in (self.disk[:5 * 4096], self.disk.replace(b"last", b"late")):
            with self.assertRaisesRegex(ValueError, "differs"):
                uboot.UnifiedKernel(io.BytesIO(disk), 3, len(self.image), uboot.sha(self.image),
                                    self.complete.append)
        self.uki.observe(5, b"last" + b"x" * 4092)
        with self.assertRaisesRegex(ValueError, "changed"):
            self.uki.observe(5, b"late" + bytes(4092))


class Memory:
    def __init__(self):
        self.data = bytearray(16384)

    def mem_read(self, addr, size):
        return self.data[addr:addr + size]

    def mem_write(self, addr, value):
        self.data[addr:addr + len(value)] = value


class LinuxHandoffTests(unittest.TestCase):
    def test_j700_efi_changes_must_be_detected_even_if_linux_prints(self):
        state = dict(reader_enabled=True, encoder_enabled=False, active_encoder_darts=0,
                     encoder_dart_tunables=[], regressions=[])
        uboot.check_j700_handoff(state, state)
        for key, value in (("reader_enabled", False), ("encoder_enabled", True),
                           ("active_encoder_darts", 1), ("encoder_dart_tunables", [1]),
                           ("regressions", ["absent-encoder-dart-enabled"])):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "changed before Linux"):
                uboot.check_j700_handoff(dict(state, **{key: value}), state)
        for missing in (None, {}, {"regressions": []}):
            with self.assertRaises(ValueError):
                uboot.check_j700_handoff(missing, state)


class LinuxCPUMapTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = struct.pack(">I", 1), struct.pack(">I", 2)
        self.nodes = {
            "/cpus": {"#address-cells": self.b},
            "/cpus/cpu@0": {"device_type": b"cpu\0", "reg": bytes(8), "phandle": self.a},
            "/cpus/cpu@101": {"device_type": b"cpu\0", "reg": struct.pack(">Q", 0x101),
                              "linux,phandle": self.b, "status": b"ok\0"},
            "/cpus/cpu@102": {"device_type": b"cpu\0", "status": b"disabled\0"},
            "/cpus/idle-states": {},
            "/cpus/cpu-map": {},
            "/cpus/cpu-map/cluster0": {},
            "/cpus/cpu-map/cluster0/core0": {"cpu": self.a},
            "/cpus/cpu-map/cluster1": {},
            "/cpus/cpu-map/cluster1/core0": {"cpu": self.b},
        }

    def test_enabled_cpus_and_bin_formats(self):
        self.assertEqual(uboot.linux_cpu_count(self.nodes), 2)
        self.nodes["/cpus"]["#address-cells"] = self.a
        for key in ("/cpus/cpu@0", "/cpus/cpu@101"):
            self.nodes[key]["reg"] = self.nodes[key]["reg"][4:]
        self.assertEqual(uboot.linux_cpu_count(self.nodes), 2)
        for row in (dict(cpu_variant="2c-4g", variant="reader-ave"), dict(variant="2c-3g"),
                    dict(variant=None)):
            uboot.check_cpu_count(2, row)
        for row in (dict(cpu_variant="3c-4g", variant="2c-4g"), dict(variant="2c"),
                    dict(cpu_variant=None), dict(variant="default")):
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "CPU count"):
                uboot.check_cpu_count(2, row)
        for count in (None, False, 0, -1, "2", 2.0):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "CPU count"):
                uboot.check_cpu_count(count, dict(variant=None))

    def test_duplicate_or_invalid_cpu_identities(self):
        path = "/cpus/cpu@0"
        for key, bad in (("reg", self.a), ("reg", struct.pack(">Q", 0x101)),
                         ("phandle", self.b), ("phandle", bytes(4)), ("phandle", b"\xff"*4),
                         ("phandle", b""), ("linux,phandle", self.b)):
            with self.subTest(key=key, value=bad), self.assertRaises(ValueError):
                uboot.linux_cpu_count({**self.nodes, path: {**self.nodes[path], key: bad}})

    def test_map_requires_a_bijection_among_enabled_nodes(self):
        core = "/cpus/cpu-map/cluster1/core0"
        for path, props in ((core, {}), (core, {"cpu": self.a}), (core, {"cpu": bytes(4)}),
                            (core + "/thread0", {"cpu": self.b}),
                            ("/cpus/cpu-map/cluster1", {"status": b"disabled\0"}),
                            ("/cpus/cpu@101", {"device_type": b"cpu\0", "status": b"disabled\0"})):
            with self.subTest(path=path, props=props), self.assertRaisesRegex(ValueError, "cpu-map"):
                uboot.linux_cpu_count({**self.nodes, path: props})


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.model = b"Test board"
        self.memory = Memory()
        self.disk = io.BytesIO(b"A" * 4096 + b"B" * 4096)
        self.storage = uboot.Storage(
            {"reg": struct.pack(">QQQQ", 0, 0x40000, 0x80000, 0x4000),
             "compatible": b"test", "reg-names": b"nvme\0ans\0"},
            0x88000, self.disk, self.memory, lambda addr, length: None)

    def test_named_registers_and_second_die(self):
        ranges = struct.pack(">QQQQQQ", 0x10000, 0x10000, 0x1000,
                             0x200000, 0x1200000, 0x200000)
        props = {"compatible": b"test", "reg-names": b"nvme\0nvmmu\0ans\0",
                 "reg": struct.pack(">QQQQQQ", 0x200000, 0x40000, 0x280000, 0x60000,
                                    0x300000, 0x4000)}
        ctrl = uboot.Storage(props, 0x1308000, self.disk, self.memory, None, ranges)
        self.assertEqual(ctrl.base, 0x1200000)
        self.assertEqual(ctrl.read(0x1300044, 4), 16)
        self.assertEqual(ctrl.read(0x1280044, 4), 0)
        self.assertEqual(uboot.soc_addr(0x10004, ranges), 0x10004)
        with self.assertRaisesRegex(ValueError, "outside"):
            uboot.soc_addr(0x400000, ranges)

    def test_conclusive_halt(self):
        self.assertIsNone(uboot.terminal_error(b"Loading Environment from FAT..."))
        self.assertIsNone(uboot.terminal_error(b"USB probe failed"))
        log = b"Unsupported SoC\r\nresetting ...\r\n### ERROR ### Please RESET the board ###"
        self.assertIn("Unsupported SoC", uboot.terminal_error(log))
        self.assertIn("EFI loader", uboot.terminal_error(b"AURORA_UBOOT_BOOT_FAIL:"))

    def test_printk_requires_record_order_model_and_vendor(self):
        data = ((20).to_bytes(8, "little") + b"Booting Linux on physical CPU 0x0000000000 [0x000f0510]"
                + (21).to_bytes(8, "little") + b"Linux version 7.4-test (builder)"
                + b"Machine model: Test board\0efi: EFI v2.11 by Das U-Boot")
        self.assertEqual(uboot.printk(data, self.model)[1], "Linux version 7.4-test")
        self.assertFalse(uboot.printk(data, b"Another board"))
        for old, new in [(b"Das U-Boot", b"EDK II"), (b"0000000000", b"%010lx"),
                         ((21).to_bytes(8, "little"), (22).to_bytes(8, "little"))]:
            self.assertFalse(uboot.printk(data.replace(old, new), self.model))

    def test_menu_needs_all_bytes(self):
        first, last = b"MZ" + bytes(4094), b"B" * 264
        self.storage.menu.expected = uboot.sha(first + last)
        self.storage.menu.observe(3, first)
        self.storage.menu.observe(7, last.ljust(4096, b"\0"))
        self.assertFalse(self.storage.menu.seen)
        self.storage.menu.observe(4, last.ljust(4096, b"\0"))
        self.assertTrue(self.storage.menu.seen)

    def test_transfer_matches_adjacent_pe_files_and_unaligned_pe_length(self):
        # First PE occupies LBA 10, second PE starts immediately at LBA 11.
        pe1 = b"MZ" + bytes(4094)
        # Minimal PE32+ header declaring 1 section ending at unaligned offset 4101.
        hdr = bytearray(4096)
        hdr[0:2] = b"MZ"
        struct.pack_into("<I", hdr, 60, 0x80)
        hdr[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<H", hdr, 0x80 + 6, 1)    # NumberOfSections
        struct.pack_into("<H", hdr, 0x80 + 20, 0xF0)  # SizeOfOptionalHeader
        struct.pack_into("<H", hdr, 0x80 + 24, 0x20B)  # PE32+
        sec = 0x80 + 24 + 0xF0
        struct.pack_into("<8sIIII", hdr, sec, b".text\0\0\0", 5, 0x1000, 5, 4096)
        pe2_tail = b"12345"  # total length 4101 (not 8-byte aligned)
        pe2 = bytes(hdr) + pe2_tail
        transfer = uboot.Transfer()
        transfer.expected = uboot.sha(pe2)
        transfer.observe(10, pe1 + bytes(hdr) + pe2_tail.ljust(4096, b"\0"))
        self.assertTrue(transfer.seen)
        self.assertEqual(bytes(transfer.data), pe2)

    def test_unaligned_read_and_isolated_write(self):
        self.storage.transfer(2, 1, 1, 1024, 8192)
        self.assertEqual(self.memory.mem_read(1024, 3072), b"B" * 3072)
        self.assertEqual(self.memory.mem_read(8192, 1024), b"B" * 1024)
        self.storage.transfer(1, 0, 1, 1024, 8192)
        self.assertEqual(self.storage.shadow[0], b"B" * 4096)
        self.assertEqual(self.disk.getvalue()[:4096], b"A" * 4096)
        with self.assertRaises(ValueError):
            self.storage.transfer(2, 1, 2, 1024, 8192)

    def test_efi_measurements_must_come_from_linux_and_match_the_loader(self):
        prefix = "/chosen/aurora,boot-security/measurement@"
        row = dict(esp_partuuid="uuid", dtb_sha256="03"*32, uboot_sha256="04"*32, boot_sha256="02"*32)
        menu = "05"*32
        for count, shim in ((n, s) for n in range(3) for s in (False, True)):
            nested = count == 2
            image = dict(row, stage1_run={}) if count == 1 else row
            chosen = {"linux,uefi-system-table": b"address", "linux,uefi-mmap-start": b"map",
                      "aurora,efi-system-partition": b"uuid\0"}
            if nested:
                chosen["aurora,trial"] = b"trial\0"
            nodes = {"/chosen": chosen}
            roles = [("stage1", "next-stage")] * count
            roles += [("stage2", "dtb"), ("stage2", "kernel")] + [("u-boot", "efi-image")] * 2
            hashes = [bytes([i])*32 for i in range(7-len(roles), 7)]
            if shim:
                roles.append(("u-boot", "efi-image"))
                hashes.insert(-1, hashes[-2])
            for i, (stage, component) in enumerate(roles):
                nodes[prefix+str(i)] = {"reg": struct.pack(">I", i), "stage": stage.encode()+b"\0",
                                        "component": component.encode()+b"\0", "sha256": hashes[i]}
            self.assertEqual(uboot.linux_measurements(nodes, image, menu, shim=shim), [v.hex() for v in hashes])
            with self.assertRaises(ValueError):
                uboot.linux_measurements(nodes, image, menu, shim=not shim)
            if count:
                with self.assertRaises(ValueError):
                    uboot.linux_measurements(nodes, dict(image, boot_sha256="bad"), menu, shim=shim)
            if nested:
                with self.assertRaises(ValueError):
                    uboot.linux_measurements(nodes, dict(image, stage1_run={}), menu, shim=shim)
            for path, key, value in [("/chosen", "aurora,efi-system-partition", b"host\0"),
                                     ("/chosen", "linux,uefi-mmap-start", b""),
                                     (prefix+"0", "reg", b"\0\0\0\1"),
                                     (prefix+"0", "component", b"wrong\0"),
                                     (prefix+str(len(roles)-2), "sha256", bytes([9])*32),
                                     (prefix+str(len(roles)-1), "sha256", hashes[-2])]:
                bad = {**nodes, path: {**nodes[path], key: value}}
                with self.subTest(nested=nested, path=path, key=key), self.assertRaises(ValueError):
                    uboot.linux_measurements(bad, image, menu, shim=shim)
            del nodes[prefix+"0"]
            with self.assertRaisesRegex(ValueError, "missing or extra"):
                uboot.linux_measurements(nodes, image, menu, shim=shim)

    def test_handoff_binds_code_and_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "j000"
            folder.mkdir()
            image, tree = bytes(56) + b"ARMd" + bytes(64), b"\xd0\r\xfe\xed"
            (folder / "u-boot.bin").write_bytes(image)
            (folder / "handoff.dtb").write_bytes(tree)
            record = dict(entry=0x200000, x0=0x400000, first_branch=0x200060,
                          outcome="U-Boot entered", uboot_sha256=uboot.sha(image),
                          handoff_sha256=uboot.sha(tree))
            folder.with_suffix(".json").write_text(json.dumps(record))
            self.assertEqual(uboot.handoff(folder), (record, image, tree))
            (folder / "handoff.dtb").write_bytes(tree + b"changed")
            with self.assertRaisesRegex(ValueError, "mismatched"):
                uboot.handoff(folder)


if __name__ == "__main__":
    unittest.main()
