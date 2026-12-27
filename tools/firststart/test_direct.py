# SPDX-License-Identifier: MIT
"""Offline checks for the unarmed, image-supplied raw loader."""
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import mock_open, patch

if __package__:
    from . import direct, lab, matrix, stage2, trial
else:
    import direct
    import lab
    import matrix
    import stage2
    import trial


class Memory:
    def __init__(self, model):
        self.data = bytearray(0x480)
        struct.pack_into("<HHIQQQ", self.data, 0, 3, 2, 0, 0, model["phys"], model["end"] - model["phys"])

    def mem_read(self, address, size):
        return self.data[address:address + size]

    def mem_write(self, address, data):
        self.data[address:address + len(data)] = data


class DirectTests(unittest.TestCase):
    def test_only_fill_missing_revision_3_dram(self):
        base = 1 << 40
        model = dict(dram=base, mem=8 << 30, phys=base + 4096, end=base + (7 << 30))
        cpu = Memory(model)
        prefix = bytes(cpu.data[:0x478])
        self.assertEqual(direct.set_dram(cpu, 0, model), model["mem"])
        self.assertEqual(cpu.data[:0x478], prefix)
        self.assertEqual(cpu.data[0x478:], struct.pack("<Q", model["mem"]))
        direct.set_dram(cpu, 0, model)
        for key in ("phys", "mem", "end"):
            with self.assertRaises(ValueError):
                direct.set_dram(cpu, 0, dict(model, **{key: 1}))
        for offset in (0, 2, 16, 24, 0x478):
            cpu.data[offset] ^= 1
            with self.assertRaises(ValueError):
                direct.set_dram(cpu, 0, model)
            cpu.data[offset] ^= 1

    def setUp(self):
        self.digest = "a" * 64
        self.variables = (b"chosen.aurora,efi-system-partition=uuid\n"
                          b"chosen.aurora,aura-stage1-version=v1\n"
                          b"chosen.aurora,measure-0=stage1;off;next-stage;unsigned;0;0;" +
                          self.digest.encode() + b"\n")
        self.row = dict(step="direct", trial=False, marker_history=[], entry=16384 + trial.ENTRY,
                        esp_reads=[2, 0], target_size=4097, target_sha256=self.digest,
                        variables_sha256=lab.sha(self.variables))

    def test_direct_disk_uses_one_500_mib_esp(self):
        with (patch.object(Path, "open", mock_open()) as opened,
              patch.object(trial, "run", return_value=b"board") as run):
            direct.disk(Path("work"), "guest", "m1n1/boot.bin", b"board", blocks=128000)
        opened.return_value.truncate.assert_called_once_with((128256 + 256) * 4096)
        table, fat = run.call_args_list[:2]
        self.assertEqual(table.args, ("sfdisk", "--no-tell-kernel", "--sector-size", "4096", Path("work/disk")))
        self.assertEqual(table.kwargs["stdin"], b"label: gpt\nstart=256, size=128000, type=U, uuid=guest\n")
        self.assertEqual(fat.args[-3:], ("256", Path("work/disk"), "512000"))

    def test_unarmed_selection_binds_target_variables_and_partition(self):
        def check(row, variables):
            direct.check(row, variables, "uuid", "v1", self.digest)
        check(self.row, self.variables)
        for change in (dict(trial=True), dict(marker_history=["write"]), dict(entry=7), dict(target_size=0),
                       dict(esp_reads=[3, 1]), dict(esp_reads=[1, 0]), dict(esp_reads=[2]),
                       dict(esp_reads=[2, False]), dict(entry=trial.ENTRY), dict(target_sha256="b"*64)):
            with self.assertRaises(ValueError):
                check({**self.row, **change}, self.variables)
        for bad in (self.variables*2, self.variables + b"chosen.aurora,trial=bad\n",
                    self.variables.replace(b"uuid", b"other"), self.variables.replace(b"v1", b"v2"),
                    self.variables.replace(b"next-stage", b"other"), self.variables.replace(b"a"*64, b"b"*64)):
            with self.assertRaises(ValueError):
                check(dict(self.row, variables_sha256=lab.sha(bad)), bad)

    def test_capture_binds_command_template_and_model(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        log = folder / "direct.log"
        log.write_text("OS FW version: 27.2 (mBoot-1.2.3)\nSystem FW version: 27.2 (mBoot-1.2.3)\n")
        (folder / "direct.vars").write_bytes(self.variables)
        (folder / "direct.cmdline").write_bytes(b"")
        stub = dict(self.row, target="m1n1/boot.bin", adt_sha256="tree", log_sha256=matrix.digest(log),
                    template_sha256="template", command_sha256=lab.sha(b""), elf_sha256="c"*64,
                    source_sha256="d"*64)
        stage = dict(board="j999", adt_sha256="tree", firmware=stage2.firmware_pair(log.read_text()),
                     boot_sha256=self.digest, stage1_run=stub)
        meta = dict(esp_partuuid="uuid", stage1_version="v1", board_files={},
                    esp_files_sha256={"aurora/stage1.bin": "template"})
        direct.check_capture(folder, stage, meta)
        fixed = dict(stage, stage1_run=dict(stub, esp_serial="1234-5678"))
        direct.check_capture(folder, fixed, dict(meta, esp_serial="1234-5678"))
        for serial in (None, "AAAA-1111"):
            with self.assertRaisesRegex(ValueError, "serial"):
                direct.check_capture(folder, fixed, dict(meta, esp_serial=serial))
        custom = dict(stage, stage1_run=dict(stub, esp_blocks=128000))
        smaller = dict(meta, esp_blocks=128000)
        direct.check_capture(folder, custom, smaller)
        for record, disk in ((stage, smaller), (custom, meta), (custom, dict(meta, esp_blocks=128001))):
            with self.assertRaisesRegex(ValueError, "ESP size"):
                direct.check_capture(folder, record, disk)
        for key in ("adt_sha256", "target", "template_sha256", "log_sha256", "variables_sha256", "command_sha256"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                direct.check_capture(folder, dict(stage, stage1_run={**stub, key: "different"}), meta)
        (folder / "direct.cmdline").write_bytes(b"aura-trial")
        with self.assertRaises(ValueError):
            direct.check_capture(folder, stage, meta)
