# SPDX-License-Identifier: MIT
"""Synthetic EFI entry and encoder-DART checks without Unicorn or hardware."""

import struct
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

if __package__:
    from . import stage2, uboot
    from .test_stage2 import cell, j700
else:
    import stage2
    import uboot
    from test_stage2 import cell, j700


def efi_image():
    """A nonzero entry offset with distinct file and mapped section addresses."""
    image = bytearray(0x1200)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 64)
    struct.pack_into("<4sHH12xH", image, 64, b"PE\0\0", 0xaa64, 1, 240)
    struct.pack_into("<H14xI48xH", image, 88, 0x20b, 0x4040, 10)
    struct.pack_into("<8sIIII12xI", image, 328, b".text", 0x200, 0x4000,
                     0x200, 0x1000, 0x60000020)
    image[0x1040:0x1058] = bytes(range(24))
    return image


class MenuExecution(unittest.TestCase):
    def test_entry_must_be_file_backed_executable_arm64_code(self):
        valid = efi_image()
        self.assertEqual(uboot.menu_entry(valid), (0x4040, bytes(range(24))))
        for offset in (0, 60, 64, 68, 70, 84, 88, 156, 367):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                bad = valid.copy()
                bad[offset:offset + 2] = bytes(2)
                uboot.menu_entry(bad)
        for bad in (valid[:60], valid[:80], valid[:-1]):
            with self.assertRaises(ValueError):
                uboot.menu_entry(bad)

    def test_only_the_full_measured_image_arms_the_hook(self):
        image = efi_image()
        props = {"reg-names": b"nvme\0ans\0", "reg": bytes(32), "compatible": b"test"}
        storage = uboot.Storage(props, 0, Mock(seek=lambda *args: 0), None, None)
        storage.menu.expected = uboot.sha(image)
        storage.menu.ready = Mock()
        storage.menu.observe(100, image[:4096])
        storage.menu.observe(105, image[4096:].ljust(4096, b"\0"))
        storage.menu.ready.assert_not_called()
        storage.menu.observe(101, image[4096:].ljust(4096, b"\0"))
        storage.menu.ready.assert_called_once_with(bytes(image))
        with self.assertRaisesRegex(ValueError, "EFI entry"):
            storage.menu.record({}, "menu")
        report = {"menu_entry": 0x4040}
        storage.menu.record(report, "menu")
        self.assertEqual(report["menu_bytes"], len(image))
        self.assertEqual((report["menu_first_lba"], report["menu_last_lba"]), (100, 101))

    def test_uart_if_present_must_agree_with_the_full_efi_sequence(self):
        menu, kernel = "1" * 64, "2" * 64
        for shim in (False, True):
            images = [menu, menu, kernel] if shim else [menu, kernel]
            lines = [f"aurora: EFI image {i} sha256 {v[:8]}... measured\r\n".encode()
                     for i, v in enumerate(images)]
            serial = b"".join(lines)
            uboot.check_serial(b"", images, shim=shim)
            uboot.check_serial(serial, ["3" * 64, *images], shim=shim)
            for bad in (serial + lines[-1], serial.replace(lines[-1], b""), serial.replace(b"2222", b"4444"),
                        b"".join(reversed(lines)), serial.replace(b"image 0", b"image 9")):
                with self.subTest(shim=shim, bad=bad), self.assertRaisesRegex(ValueError, "EFI serial"):
                    uboot.check_serial(bad, images, shim=shim)

    def test_reading_the_file_does_not_prove_execution(self):
        un = SimpleNamespace(UC_HOOK_EDGE_GENERATED=1, arm64_const=SimpleNamespace(
            UC_ARM64_REG_PC="pc", UC_ARM64_REG_X0="handle", UC_ARM64_REG_X1="table"))
        cpu, report = Mock(), {}
        entry = 0x1234040
        registers = {"pc": entry, "handle": 42, "table": 0x22000}
        memory = {entry: bytes(range(24)), registers["table"]: b"IBI SYST"}
        cpu.mem_read.side_effect = lambda address, size: memory.get(address, bytes(size))[:size]
        cpu.reg_read.side_effect = registers.get
        with patch.dict("sys.modules", unicorn=un):
            uboot.watch_menu(cpu, efi_image(), report)
        branch = cpu.hook_add.call_args.args[1]
        for wrong in (entry + 4, entry + 4096, 1 << 63):
            branch(cpu, SimpleNamespace(pc=wrong), None, None)
        for key, value in (("handle", 0), ("pc", entry + 4), ("table", 0x11000)):
            with patch.dict(registers, {key: value}), self.assertRaisesRegex(ValueError, "arguments"):
                branch(cpu, SimpleNamespace(pc=entry), None, None)
        self.assertEqual(report, {})
        cpu.hook_del.assert_not_called()
        branch(cpu, SimpleNamespace(pc=entry), None, None)
        self.assertEqual(report, {"menu_entry": entry, "menu_rva": 0x4040})
        cpu.hook_del.assert_called_once_with(cpu.hook_add.return_value)
        second = {}
        with patch.dict("sys.modules", unicorn=un):
            uboot.watch_menu(cpu, efi_image(), second, component="grub")
        grub = cpu.hook_add.call_args.args[1]
        with self.assertRaisesRegex(ValueError, "before shim"):
            grub(cpu, SimpleNamespace(pc=entry), None, None)
        second["menu_entry"] = 0x81000
        grub(cpu, SimpleNamespace(pc=entry), None, None)
        self.assertEqual(second["grub_entry"], entry)
        uki = {}
        with patch.dict("sys.modules", unicorn=un):
            uboot.watch_menu(cpu, efi_image(), uki, component="uki")
        branch = cpu.hook_add.call_args.args[1]
        with self.assertRaisesRegex(ValueError, "before Limine"):
            branch(cpu, SimpleNamespace(pc=entry), None, None)
        uki["menu_entry"] = 0x81000
        branch(cpu, SimpleNamespace(pc=entry), None, None)
        self.assertEqual(uki["uki_entry"], entry)


class LinuxInitrd(unittest.TestCase):
    """Synthetic arm64 EFI tables with every reference crossing a mapped page."""

    def setUp(self):
        # Addresses above 4 GiB exercise 64-bit pointers. The FDT is big-endian,
        # but the EFI fields and the first three GUID fields are little-endian.
        page = 2 << 20
        start = 1 << 32
        self.system = start + page - 56
        self.config = start + 3 * page - 24
        self.media = start + 5 * page - 8
        self.base = start + 7 * page - 64
        self.mapped = set(range(start // page, start // page + 8))
        self.chosen = {"linux,uefi-system-table": struct.pack(">Q", self.system)}
        self.header = struct.pack("<8sII88xQQ", b"IBI SYST", 0x2000b, 120, 2, self.config)
        self.guid = bytes.fromhex("27e46855fc683d4fac74ca555231cc68")
        self.entry = struct.pack("<16sQ", self.guid, self.media)
        tail = b"second chunk"
        self.payload = b"A" * (1 << 20) + tail
        self.memory = {self.system: self.header, self.config: bytes(24) + self.entry,
                       self.media: struct.pack("<QQ", self.base, len(self.payload)),
                       self.base: self.payload, self.base + (1 << 20): tail}
        self.reads = []

    def read(self, address, size):
        self.reads.append((address, size))
        return self.memory[address][:size]

    def test_hashes_all_chunks_including_the_short_tail(self):
        result = uboot.linux_initrd(self.read, self.mapped, self.chosen)
        self.assertEqual(result, dict(initrd_size=len(self.payload), initrd_sha256=uboot.sha(self.payload)))
        self.assertEqual(self.reads[-2:], [(self.base, 1 << 20), (self.base + (1 << 20), 12)])

    def test_end_at_page_boundary_does_not_require_the_next_page(self):
        self.memory[self.media] = struct.pack("<QQ", self.base, 64)
        result = uboot.linux_initrd(self.read, self.mapped - {(self.base >> 21) + 1}, self.chosen)
        self.assertEqual(result, dict(initrd_size=64, initrd_sha256=uboot.sha(self.payload[:64])))

    def test_payload_cannot_cross_the_64_bit_address_limit(self):
        # Advertise both pages so rejection cannot depend on missing mappings.
        start = (1 << 64) - 16
        self.memory[self.media] = struct.pack("<QQ", start, 17)
        mapped = self.mapped | {start >> 21, (start + 16) >> 21}
        with self.assertRaisesRegex(ValueError, "outside mapped RAM"):
            uboot.linux_initrd(self.read, mapped, self.chosen)
        self.assertEqual(self.reads[-1], (self.media, 16))

    def test_every_page_must_be_mapped_before_reading(self):
        for address in (self.system, self.config, self.media, self.base):
            for page in (address >> 21, (address >> 21) + 1):
                with self.subTest(address=address, page=page):
                    self.reads.clear()
                    with self.assertRaisesRegex(ValueError, "outside mapped RAM"):
                        uboot.linux_initrd(self.read, self.mapped - {page}, self.chosen)
                    self.assertNotIn(address, [start for start, _ in self.reads])

    def test_short_table_and_payload_reads_are_rejected(self):
        for address, content in self.memory.items():
            short = content[:(1 << 20) - 1] if address == self.base else content[:-1]
            with self.subTest(address=address), patch.dict(self.memory, {address: short}):
                with self.assertRaisesRegex(ValueError, "short EFI initrd read"):
                    uboot.linux_initrd(self.read, self.mapped, self.chosen)

    def test_bad_fdt_pointer_never_reads_memory(self):
        for raw in (None, "text", bytes(4), bytes(8), struct.pack(">Q", self.system + 1)):
            chosen = {} if raw is None else {"linux,uefi-system-table": raw}
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                uboot.linux_initrd(self.read, self.mapped, chosen)
        self.assertEqual(self.reads, [])

    def test_requires_one_usable_linux_initrd_table(self):
        cases = [
            (self.system, bytes(8) + self.header[8:], "system header"),
            (self.system, self.header[:12] + struct.pack("<I", 119) + self.header[16:], "system header"),
            (self.config, bytes(48), "one Linux EFI initrd"),
            (self.config, self.entry * 2, "one Linux EFI initrd"),
            (self.config, bytes(24) + self.guid + struct.pack("<Q", self.media + 1), "one Linux EFI initrd"),
        ]
        for count, pointer in ((0, self.config), (4097, self.config), (2, self.config + 1)):
            bad = self.header[:104] + struct.pack("<QQ", count, pointer)
            cases.append((self.system, bad, "configuration"))
        for size in (0, (512 << 20) + 1):
            cases.append((self.media, struct.pack("<QQ", self.base, size), "initrd size"))
        for address, content, error in cases:
            with self.subTest(error=error, content=content), patch.dict(self.memory, {address: content}):
                with self.assertRaisesRegex(ValueError, error):
                    uboot.linux_initrd(self.read, self.mapped, self.chosen)


class EncoderBanks(unittest.TestCase):
    def setUp(self):
        self.banks = {"ave": {1, 2}, "ave1": {3, 4}}
        self.nodes = list(j700(True, False))
        for bank, (_, node, _) in enumerate(self.nodes[-2:], 1):
            node["p"].update(compatible=b"apple,t8140-dart\0", reg=bank.to_bytes(8, "big"))

    def issues(self):
        return stage2.j700_diagnostics(self.nodes, 0, "noreader", "ave", self.banks)["regressions"]

    def test_unreferenced_dart_can_still_probe(self):
        self.assertEqual(self.issues(), [])
        orphan = dict(compatible=b"apple,t8140-dart\0", reg=(3).to_bytes(8, "big"))
        self.nodes.append(("orphan", {"p": orphan}, True))
        self.assertIn("absent-encoder-dart-enabled", self.issues())

    def test_two_enabled_providers_must_be_the_expected_pair(self):
        self.nodes[-1][1]["p"]["reg"] = (8).to_bytes(8, "big")
        self.assertIn("wrong-encoder-dart-banks", self.issues())
        self.nodes[-1][1]["p"]["reg"] = (1).to_bytes(8, "big")
        self.assertIn("duplicate-dart-bank", self.issues())

    def test_malformed_mapping_is_reported_as_a_regression(self):
        self.nodes[-1][1]["p"]["phandle"] = cell(1)
        self.assertIn("invalid-or-duplicate-phandle", self.issues())
        self.nodes[0][1]["p"]["iommus"] += b"\0"
        self.assertIn("malformed-encoder-iommus", self.issues())


if __name__ == "__main__":
    unittest.main()
