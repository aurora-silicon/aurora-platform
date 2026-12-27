# SPDX-License-Identifier: MIT
"""Offline model assertions, with ordinary bytes instead of a guest or hardware."""
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import mock_open, patch

if __package__:
    from . import trial
else:
    import trial


class Stage1TrialTests(unittest.TestCase):
    def setUp(self):
        self.trial = "m1n1/fs-0000000000000000.bin"
        self.host = b"chosen.aurora,efi-system-partition=host\n"
        self.guest = b"chosen.aurora,efi-system-partition=guest\n"
        self.marker = b"chosen.aurora,trial=" + self.trial.encode() + b"\n"
        self.version = b"chosen.aurora,aura-stage1-version=v1\n"
        self.stub = b"chosen.aurora,measure-0=stage1;off;next-stage;unsigned;0;0;stub\n"
        self.board = b"chosen.aurora,measure-1=stage1;off;next-stage;unsigned;0;0;board\n"
        self.outer = self.version + self.host + self.marker + self.stub
        self.inner = self.version + self.outer + self.guest + self.board
        self.model = SimpleNamespace(expected=bytes(9000), variables=self.inner,
                                     history=[("write", 256), ("flush", None), ("read", 256)])
        self.row = dict(step="inner", trial=True, esp_reads=[0, 3], source_sha256="stub", target_sha256="board")

    def check(self, row):
        trial.check(self.model, row, "host", "guest", self.trial, "v1")

    def test_multi_block_reads_split_at_partition_boundaries(self):
        for first, expected in ((trial.START - 1, [1, 0]), (trial.START, [2, 0]),
                                (trial.START + trial.SIZE - 1, [1, 1]),
                                (trial.START + trial.SIZE, [0, 2]),
                                (trial.START + 2 * trial.SIZE - 1, [0, 1])):
            with self.subTest(first=first):
                self.assertEqual([trial.esp_blocks(first, 2, i) for i in (0, 1)], expected)

    def test_read_counts_end_at_the_500_mib_esp(self):
        for sizes, first, expected in (((131072, 128000), 131327, [1, 1]),
                                       ((131072, 128000), 259327, [0, 1]),
                                       ((131072, 128000), 259328, [0, 0]),
                                       ((128000, 0), 128255, [1, 0]),
                                       ((128000, 0), 128256, [0, 0])):
            with self.subTest(sizes=sizes, first=first):
                self.assertEqual([trial.esp_blocks(first, 2, i, sizes) for i in (0, 1)], expected)

    def test_trial_disk_keeps_host_512_mib_when_guest_is_500_mib(self):
        with (patch.object(Path, "open", mock_open()) as opened,
              patch.object(trial, "run") as run, patch.object(trial, "populate")):
            trial.disk(Path("work"), ("host", "guest"), "m1n1/boot.bin", b"board",
                       self.trial, b"stub", guest_blocks=128000)
        opened.return_value.truncate.assert_called_once_with((259328 + 256) * 4096)
        table, host, guest = run.call_args_list
        self.assertEqual(table.args, ("sfdisk", "--no-tell-kernel", "--sector-size", "4096", Path("work/disk")))
        self.assertIn(b"start=256, size=131072, type=U, uuid=host", table.kwargs["stdin"])
        self.assertIn(b"start=131328, size=128000, type=U, uuid=guest", table.kwargs["stdin"])
        self.assertIn("-a", host.args)
        self.assertIn("-a", guest.args)
        self.assertEqual(host.args[-3:], ("256", Path("work/disk"), "524288"))
        self.assertEqual(guest.args[-3:], ("131328", Path("work/disk"), "512000"))

    def test_trial_menu_and_writes_follow_the_smaller_guest(self):
        disk = dict(esp_blocks=128000, esp_first_lba=131328, boot_first_lba=259328)
        good = dict(menu_first_lba=259326, menu_last_lba=259327, written_lbas=[259328],
                    measurements=["stub", "board", "dtb", "u-boot", "menu", "kernel"])
        trial.check_menu(good, disk, "stub", "board", boot_size=4096)
        for change in (dict(esp_blocks=131072), dict(boot_first_lba=262400),
                       dict(esp_first_lba=128256, boot_first_lba=256256)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                trial.check_menu(good, disk | change, "stub", "board", boot_size=4096)
        for change in (dict(menu_last_lba=259328), dict(written_lbas=[259329]), dict(written_lbas=[131327])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                trial.check_menu(good | change, disk, "stub", "board", boot_size=4096)

    def test_firmware_must_survive_both_stubs_stage2_and_return(self):
        report = {}
        firmware = dict(iboot1="mBoot-1", iboot2="mBoot-2", system_label="1", os_label="2")
        trial.check_firmware(report, firmware)
        trial.check_firmware(report, dict(firmware))
        for name in firmware:
            with self.subTest(name=name), self.assertRaises(ValueError):
                trial.check_firmware(report, dict(firmware, **{name: "other"}))

    def test_outer_must_measure_the_trial_stub(self):
        row = dict(step="outer", trial=True, esp_reads=[3, 0], target_sha256="stub")
        self.model.variables = self.outer
        self.check(row)
        with self.assertRaises(ValueError):
            self.check(dict(row, target_sha256="board"))

    def test_inner_must_keep_the_ordered_stub_and_board_measurements(self):
        for variables in (self.inner.replace(self.stub, b""), self.inner + self.board,
                          self.inner.replace(b"measure-1=", b"measure-0="),
                          self.inner.replace(b"next-stage", b"other", 1),
                          self.inner.replace(b";board", b";stub"), self.inner.replace(b";stub", b";board"),
                          self.inner.replace(b"v1", b"v2", 1)):
            self.model.variables = variables
            with self.subTest(variables=variables), self.assertRaises(ValueError):
                self.check(self.row)

    def test_target_must_arrive_intact_except_run_base(self):
        payload = bytearray(4096)
        payload[0x808:0x810] = b"AURALOAD"
        actual = payload.copy()
        actual[0x822] = 8
        trial.check_bytes(actual, payload)
        for byte in (0, 0x800, 0x819, 0x828, len(actual) - 1):
            bad = actual.copy()
            bad[byte] ^= 1
            with self.subTest(byte=byte), self.assertRaises(ValueError):
                trial.check_bytes(bad, payload)

    def test_trial_must_read_the_selected_partition(self):
        self.check(self.row)
        for reads in ([1, 3], [0, 2], [3, 0]):
            with self.subTest(reads=reads), self.assertRaises(ValueError):
                self.check(dict(self.row, esp_reads=reads))

    def test_wrong_trial_target_or_stale_marker_is_refused(self):
        for variables in (self.inner.replace(self.marker, b""), self.inner + self.marker,
                          self.inner.replace(self.host, self.guest), self.inner.replace(self.host, b""),
                          self.inner.replace(self.guest, self.host), self.inner + self.guest,
                          self.inner.replace(self.trial.encode(), b"other")):
            self.model.variables = variables
            with self.subTest(variables=variables), self.assertRaises(ValueError):
                self.check(self.row)

    def test_only_one_write_flush_and_same_sector_readback(self):
        good = self.model.history
        for history in ([], good[:2], good * 2, good[:2] + [("read", 257)], good[::-1]):
            self.model.history = history
            with self.subTest(history=history), self.assertRaises(ValueError):
                self.check(self.row)

    def test_identical_menu_on_host_cannot_prove_trial_or_write_host(self):
        start = trial.START + trial.SIZE
        disk = dict(esp_first_lba=start, boot_first_lba=start + trial.SIZE)
        images = ["stub", "board", "dtb", "u-boot", "menu", "kernel"]
        good = dict(menu_first_lba=start + 5, menu_last_lba=start + 7, written_lbas=[start + 1],
                    measurements=images)
        trial.check_menu(good, disk, "stub", "board")
        size = trial.BLOCK * 2
        boundary = disk["boot_first_lba"]
        trial.check_menu(dict(good, written_lbas=[boundary + 1]), disk, "stub", "board", boot_size=size)
        for length in (size, 0, size + 1):
            with self.assertRaises(ValueError):
                trial.check_menu(dict(good, written_lbas=[boundary + 2]), disk, "stub", "board", boot_size=length)
        for change in (dict(menu_first_lba=trial.START, menu_last_lba=trial.START + 2),
                       dict(menu_first_lba=start - 1), dict(menu_last_lba=start + trial.SIZE),
                       dict(menu_last_lba=start + 4), dict(written_lbas=[trial.START, start]),
                       dict(measurements=images[2:]), dict(measurements=["host", *images[1:]])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                trial.check_menu({**good, **change}, disk, "stub", "board")

    def test_grub_after_shim_must_also_come_from_trial_esp(self):
        start = trial.START + trial.SIZE
        shim, grub = "a"*64, "b"*64
        files = {"EFI/BOOT/BOOTAA64.EFI": shim, "EFI/fedora/shim.efi": shim,
                 "EFI/fedora/shimaa64.efi": shim, "EFI/BOOT/grubaa64.efi": grub, "EFI/fedora/grubaa64.efi": grub}
        disk = dict(esp_first_lba=start, boot_first_lba=start + trial.SIZE, esp_files_sha256=files)
        good = dict(menu_first_lba=start + 1, menu_last_lba=start + 2, written_lbas=[],
                    grub_first_lba=start + 3, grub_last_lba=start + 4,
                    measurements=["stub", "board", "dtb", "u-boot", shim, shim, "kernel"])
        trial.check_menu(good, disk, "stub", "board")
        for change in (dict(grub_first_lba=start - 1), dict(grub_last_lba=start + trial.SIZE),
                       dict(grub_last_lba=start), dict(measurements=good["measurements"][:-1])):
            with self.assertRaises(ValueError):
                trial.check_menu({**good, **change}, disk, "stub", "board")

    def test_next_boot_requires_original_esp_and_no_trial(self):
        row = dict(step="return", trial=False, esp_reads=[3, 0], target_sha256="board")
        valid = self.version + self.host + self.board.replace(b"measure-1=", b"measure-0=")
        self.model.variables = valid
        self.check(row)
        for variables in (valid + self.marker, self.guest + valid, valid + self.board,
                          valid.replace(self.host, self.guest), valid.replace(b";board", b";stub")):
            self.model.variables = variables
            with self.subTest(variables=variables), self.assertRaises(ValueError):
                self.check(row)
