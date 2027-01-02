# SPDX-License-Identifier: MIT
"""Offline tests. All logs, board data and payloads here are synthetic."""
import gzip
import json
import struct
from uuid import UUID
from zlib import crc32
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

if __package__:
    from . import chain, matrix, stage2
    from .test_stage2 import image_parts
else:
    import chain
    import matrix
    import stage2
    from test_stage2 import image_parts

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from qa.firstboot.receipt import attach_first_start
from qa.firstboot import firststart
from tools.firststart.test_audit import chosen_tree
from tools.firststart.test_execution import efi_image
from types import SimpleNamespace
from unittest.mock import patch


class WrapperTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        archive = self.work / "image.zip"
        with zipfile.ZipFile(archive, "w") as z:
            for member in ["root.img", "boot.img", "esp/aurora/stage1.bin", "esp/m1n1/boot.bin",
                           "esp/m1n1/boot-j999.bin", "esp/m1n1/boot-ctxr-j999.bin",
                           "esp/m1n1/boot/../../escape.bin"]:
                z.writestr(member, member)
        self.args = SimpleNamespace(archive=archive, out=self.work / "run", models=self.work / "models",
                                    jobs=2, symbols=None, fwabi=self.work, payload_sha256=matrix.digest(archive),
                                    kernel_release="test")

    def test_only_stage_loaders_and_relative_service_link(self):
        base = self.work / "staged"
        firststart.stage_loaders(self.args.archive, base)
        self.assertEqual(sorted(str(p.relative_to(base)) for p in base.rglob("*") if p.is_file()),
                         ["aurora/stage1.bin", "m1n1/boot-ctxr-j999.bin", "m1n1/boot-j999.bin", "m1n1/boot.bin"])
        overlay = self.work / "overlay"
        firststart.observer_overlay(overlay, self.args.payload_sha256)
        self.assertEqual((overlay / "etc/aurora-firststart/payload.sha256").read_text().strip(),
                         self.args.payload_sha256)
        self.assertEqual((overlay / "usr/local/lib/systemd/system/sysinit.target.wants/lab-guest.service").readlink(),
                         Path("../lab-guest.service"))
        with self.assertRaises(FileExistsError):
            firststart.observer_overlay(overlay, self.args.payload_sha256)

    def test_changed_zip_never_starts_a_process(self):
        self.args.payload_sha256 = "0" * 64
        with patch.object(firststart.subprocess, "run") as proc, patch.object(
                firststart.shutil, "disk_usage", return_value=SimpleNamespace(free=20 << 30)):
            with self.assertRaisesRegex(ValueError, "catalog"):
                firststart.run(self.args)
            proc.assert_not_called()

    def test_missing_disk_tool_stops_before_matrix(self):
        with patch.object(firststart.shutil, "which", side_effect=lambda n: n if n != "mmd" else None), \
                patch.object(firststart.shutil, "disk_usage", return_value=SimpleNamespace(free=20 << 30)), \
                patch.object(firststart.subprocess, "run") as proc:
            with self.assertRaisesRegex(ValueError, "mmd"):
                firststart.run(self.args)
            proc.assert_not_called()

    @patch.object(firststart.shutil, "which", return_value="/fixture")
    def test_continue_after_handoff_regression_but_never_issue_overlay(self, which):
        self.args.stage1_symbols = self.work / "stub"

        def fake(cmd):
            folder = cmd[cmd.index("--out") + 1]
            folder.mkdir()
            (folder / (folder.name + ".json")).write_text(json.dumps({"status": "pass"}))
            return SimpleNamespace(returncode=int(folder.name == "matrix"))

        with patch.object(firststart.subprocess, "run", side_effect=fake) as proc, patch.object(
                firststart.shutil, "disk_usage", return_value=SimpleNamespace(free=20 << 30)):
            self.assertEqual(firststart.run(self.args), 1)
            self.assertEqual(proc.call_count, 2)
            matrix_cmd, chain_cmd = [call.args[0] for call in proc.call_args_list]
            self.assertEqual(matrix_cmd[matrix_cmd.index("--stage1-symbols") + 1], self.args.stage1_symbols)
            self.assertNotIn("--stage1-symbols", chain_cmd)
            self.assertFalse((self.args.out / "guest-overlay").exists())

    def start_batches(self):
        self.args.batch_size = 2
        self.args.models.write_text(json.dumps(dict(schema_version=1, supported=["apple,j473"])))
        self.args.fwabi = self.work / "private/proof"
        self.symbols = self.args.fwabi / "aura-b23.2/build/aura-raw.elf"
        self.adt = self.args.fwabi.parent / "tmp/rawall/j473ap.bin"
        self.model = self.args.fwabi / "tool/fill.py"
        for path in (self.symbols, self.symbols.with_name("aura.bin"), self.adt, self.model):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture")
        self.args.stage1_symbols = self.work / "stub"
        stub = self.args.stage1_symbols / "build/aura-raw.elf"
        stub.parent.mkdir(parents=True)
        stub.write_text("symbols")
        self.enterContext(patch.object(firststart.shutil, "disk_usage", return_value=SimpleNamespace(free=20 << 30)))
        self.enterContext(patch.object(firststart, "require_disk_tools"))
        self.enterContext(patch.object(firststart, "sys"))
        self.proc = self.enterContext(patch.object(firststart.subprocess, "run"))
        self.proc.side_effect = self.emulate
        self.matrix_pass = self.chain_pass = True
        self.partition = None
        self.handoff = True
        self.overlay = self.args.out / "guest-overlay"
        self.checkpoint = self.args.out / "progress.json"
        return stub

    def emulate(self, cmd):
        target = cmd[cmd.index("--out") + 1]
        phase = target.name
        i = cmd.index("--batch") + 1
        start, count = map(int, cmd[i:i + 2])
        target.mkdir(exist_ok=bool(start))
        if phase == "matrix":
            part = cmd[cmd.index("--esp-partuuid") + 1]
            self.partition = self.partition or part
            self.assertEqual(self.partition, part)
        for n in range(start, min(3, start + count)):
            (target / f"case{n}.json").write_text(str(n))
        if start + count < 3:
            return SimpleNamespace(returncode=3)
        if phase == "matrix":
            ok = self.matrix_pass
            row = {"outcome": "U-Boot entered"} if self.handoff else {"outcome": "proxy"}
            result = dict(status="PASS" if ok else "FAIL", rows=[{}, {}, row])
        else:
            ok = self.chain_pass
            result = dict(status="pass" if ok else "fail", payload_sha256=self.args.payload_sha256)
        (target / f"{phase}.json").write_text(json.dumps(result))
        return SimpleNamespace(returncode=int(not ok))

    def test_batch_progress_and_overlay_only_at_full_success(self):
        self.start_batches()
        for phase, offset in [("matrix", 2), ("chain", 0), ("chain", 1)]:
            self.assertEqual(firststart.run(self.args), 3)
            self.assertFalse(self.overlay.exists())
            state = json.loads(self.checkpoint.read_bytes())
            self.assertEqual((state["phase"], state["offset"], state["partition"]), (phase, offset, self.partition))
            self.args.batch_size = 1
            self.args.jobs = 1
        self.args.batch_size = 9
        self.assertEqual(firststart.run(self.args), 0)
        self.assertTrue(self.overlay.is_dir())
        with self.assertRaisesRegex(ValueError, "completed"):
            firststart.run(self.args)
        self.assertEqual(self.proc.call_count, 4)

    def test_batch_failure_is_sticky_across_phases(self):
        self.start_batches()
        for self.matrix_pass, self.chain_pass in [(False, True), (True, False)]:
            self.args.out = self.work / f"trial-{self.matrix_pass}"
            self.partition = None
            self.assertEqual([firststart.run(self.args) for _ in range(4)], [3, 3, 3, 1])
            self.assertFalse((self.args.out / "guest-overlay").exists())

    def test_no_handoff_stops_without_scheduling_a_continuation(self):
        self.start_batches()
        self.handoff = self.matrix_pass = False
        self.assertEqual(firststart.run(self.args), 3)
        self.assertEqual(firststart.run(self.args), 1)
        self.assertFalse((self.args.out / "chain").exists())
        self.assertEqual(json.loads(self.checkpoint.read_bytes())["phase"], "finished")
        self.assertFalse(self.overlay.exists())

    def test_batch_reject_changes_before_running_more_cases(self):
        stub = self.start_batches()
        self.assertEqual(firststart.run(self.args), 3)
        for path in [self.args.models, self.args.archive, stub, self.args.out / "matrix/case0.json",
                     self.adt, self.model, self.symbols, self.symbols.with_name("aura.bin")]:
            data = path.read_bytes()
            path.write_bytes(data + b"changed")
            with self.subTest(path=path), self.assertRaises(ValueError):
                firststart.run(self.args)
            path.write_bytes(data)
        with patch.object(self.args, "kernel_release", "different"), self.assertRaises(ValueError):
            firststart.run(self.args)
        (self.args.out / "matrix/unfinished").touch()
        with self.assertRaises(ValueError):
            firststart.run(self.args)
        self.assertEqual(self.proc.call_count, 1)
        self.assertFalse(self.overlay.exists())

    def test_batch_rejects_mixed_runner_sources_and_older_checkpoints(self):
        self.start_batches()
        self.assertEqual(firststart.run(self.args), 3)
        state = json.loads(self.checkpoint.read_bytes())
        sources = state["inputs"].pop("runner")
        for name in ("firststart/direct.py", "firststart/uboot.py", "firststart/lab-observer.sh",
                     "firststart/lab-guest.service", "firstboot/firststart.py", "firstboot/delivery.py"):
            self.assertIn(name, sources)
            with self.subTest(name=name), patch.object(firststart, "runner_sources",
                                                      return_value={**sources, name: "changed"}):
                with self.assertRaisesRegex(ValueError, "changed"):
                    firststart.run(self.args)
        self.checkpoint.write_text(json.dumps(state))
        with self.assertRaisesRegex(ValueError, "changed"):
            firststart.run(self.args)
        self.assertEqual(self.proc.call_count, 1)

    def test_source_change_during_matrix_or_final_chain_cannot_pass(self):
        self.start_batches()
        sources = firststart.runner_sources()
        for final in (False, True):
            if final:
                self.args.out = self.work / "again"
                self.args.batch_size = 4
                self.partition = None
                self.assertEqual(firststart.run(self.args), 3)
            with patch.object(firststart, "runner_sources", side_effect=[sources, {}]):
                with self.assertRaisesRegex(ValueError, "during the batch"):
                    firststart.run(self.args)
            self.assertFalse((self.args.out / "guest-overlay").exists())
            with self.assertRaises(ValueError):
                firststart.run(self.args)

    def test_batches_reject_zero_busy_and_interrupted_output(self):
        self.start_batches()
        with patch.object(self.args, "batch_size", 0), self.assertRaisesRegex(ValueError, "positive"):
            firststart.run(self.args)
        self.args.out.mkdir()
        with self.checkpoint.open("w") as stream:
            firststart.fcntl.flock(stream, firststart.fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                firststart.run(self.args)
        (self.args.out / "matrix").mkdir()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            firststart.run(self.args)
        self.proc.assert_not_called()

    def test_worker_requires_exact_prefix_and_preserves_failed_row(self):
        args = SimpleNamespace(batch=[1, 2], out=self.work)
        cases = [dict(board="j700", encoder="ave1", reader=r, cpu_variant="6c-5g")
                 for r in ("reader", "noreader")]
        first = cases[0]
        row = dict(first, variant=matrix.profile(first), status="FAIL")
        path = self.work / (matrix.key_for(first) + ".json")
        with self.assertRaisesRegex(ValueError, "offset"):
            matrix.batch_window(args, cases, [])
        path.write_text(json.dumps(row))
        rows = []
        window, more = matrix.batch_window(args, cases, rows)
        self.assertEqual((rows, cases[window], more), ([row], cases[1:], False))
        path.write_text(json.dumps(dict(row, variant=matrix.profile(cases[1]))))
        with self.assertRaisesRegex(ValueError, "variant"):
            matrix.batch_window(args, cases, [])
        for args.batch in ([0, 1], [-1, 1], [1, 0], [2, 1]):
            with self.subTest(batch=args.batch), self.assertRaises(ValueError):
                matrix.batch_window(args, cases, [])


class LayoutTests(unittest.TestCase):
    def test_check_installer_gpt_and_fat_geometry(self):
        # Construct just the headers, leaving all payload sectors sparse.
        guest, host = UUID(int=1), UUID(int=2)
        for esps in ([(guest, 128000)], [(host, 131072), (guest, 128000)]):
            table = bytearray(16384)
            start = 256
            with tempfile.TemporaryFile() as f:
                for i, (guid, blocks) in enumerate(esps):
                    struct.pack_into("<16s16sQQ", table, i * 128,
                                     UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").bytes_le,
                                     guid.bytes_le, start, start + blocks - 1)
                    bpb = bytearray(512)
                    struct.pack_into("<HB", bpb, 11, 4096, 1)
                    struct.pack_into("<I", bpb, 32, blocks)
                    bpb[82:90], bpb[510:] = b"FAT32   ", bytes.fromhex("55aa")
                    f.seek(start * 4096)
                    f.write(bpb)
                    start += blocks
                struct.pack_into("<16s16sQQ", table, 128 * len(esps),
                                 UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le,
                                 UUID(int=3).bytes_le, start, start + 1)
                header = bytearray(92)
                struct.pack_into("<8sII", header, 0, b"EFI PART", 65536, len(header))
                struct.pack_into("<Q", header, 24, 1)
                struct.pack_into("<QIII", header, 72, 2, 128, 128, crc32(table))
                struct.pack_into("<I", header, 16, crc32(header))
                f.seek(4096)
                f.write(header)
                f.seek(8192)
                f.write(table)
                f.truncate((start + 258) * 4096)
                ids = (str(guest), str(host) if len(esps) == 2 else None)
                chain.check_disk_layout(f, *ids, 128000, 8192)
                for blocks, size in ((131072, 8192), (128000, 4096)):
                    with self.assertRaisesRegex(ValueError, "GPT range"):
                        chain.check_disk_layout(f, *ids, blocks, size)
                f.seek((start - 128000) * 4096 + 32)
                f.write(struct.pack("<I", 127999))
                with self.assertRaisesRegex(ValueError, "FAT32 geometry"):
                    chain.check_disk_layout(f, *ids, 128000, 8192)
                f.seek(8192)
                f.write(bytes(16))
                with self.assertRaisesRegex(ValueError, "checksum"):
                    chain.check_disk_layout(f, *ids, 128000, 8192)


class CoverageTests(unittest.TestCase):
    def test_every_variant_gets_its_own_case(self):
        models = {"schema_version": 1, "supported": ["apple,j999", "apple,j700"]}
        variants = {"j999": ["10c-8g", "10c-10g", "8c-8g"], "j700": ["6c-5g"]}
        rows = list(matrix.expand(matrix.cases(models), variants.get))
        self.assertEqual(len(rows), 7)
        self.assertEqual(len({matrix.key_for(r) for r in rows}), len(rows))
        self.assertIn("j700-noreader-ave1-6c-5g", {matrix.key_for(r) for r in rows})
        for bad in ([], ["10c-8g"] * 2, ["-2c-8g"], ["../x"]):
            with self.assertRaises(ValueError):
                list(matrix.expand(matrix.cases(models), lambda _: bad))

    def test_identical_tree_only_permitted_across_gpu_only_changes(self):
        row = dict(board="j999", variant="default", adt_sha256="tree", cpu_variant="10c-10g",
                   raw_adt_sha256="6" * 64)
        matrix.check_trees([row, dict(row, cpu_variant="10c-8g")])
        for change in (dict(cpu_variant="8c-8g"), dict(board="j111", raw_adt_sha256="7" * 64),
                       dict(variant="reader-ave")):
            with self.assertRaises(ValueError):
                matrix.check_trees([row, dict(row, **change)])

    def test_raw_adt_is_unique_per_board_and_shared_across_its_variants(self):
        row = dict(board="j999", variant="default", adt_sha256="tree", cpu_variant="10c-10g",
                   raw_adt_sha256="6" * 64)
        other = dict(row, cpu_variant="8c-8g", adt_sha256="other")
        matrix.check_trees([row, other])
        matrix.check_trees([row, dict(other, board="j111", raw_adt_sha256="7" * 64)])
        for change in (dict(board="j111"), dict(raw_adt_sha256="7" * 64),
                       dict(raw_adt_sha256=None), dict(raw_adt_sha256="")):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "raw ADT"):
                matrix.check_trees([row, dict(other, **change)])


ROOT_UUID = "01234567-89ab-cdef-0123-456789abcdef"
UUID_ARGS = f"root=UUID={ROOT_UUID} rw rootflags=subvol=root quiet".encode()


class RootSelectorTests(unittest.TestCase):
    NIX_ARGS = b"init=/nix/store/example-nixos-system/init quiet root=fstab"

    def test_root_uuid_and_subvolume_belong_to_the_unmodified_image(self):
        for menu in ("grub", "limine"):
            meta = dict(menu=menu, root_uuid=ROOT_UUID)
            good = UUID_ARGS
            chain.check_root({"bootargs": good + b"\0"}, meta)
            options = good.replace(b"subvol=root", b"subvol=root,compress=zstd")
            chain.check_root({"bootargs": options + b"\0"}, meta)
            for bad in (good + b" rootflags=compress=zstd",
                        good.replace(ROOT_UUID.encode(), b"11234567-89ab-cdef-0123-456789abcdef"),
                        good.replace(b"root=UUID=", b"root=PARTUUID="), good + b" root=UUID=" + ROOT_UUID.encode(),
                        good.replace(b"rootflags=subvol=root", b""), good.replace(b"subvol=root", b"subvol=home"),
                        good + b" rootflags=subvol=root", good.replace(b"subvol=root", b"subvol=root,subvol=home"),
                        good.replace(b"subvol=root", b"subvol=root,subvolid=5"),
                        b"-- " + good, good + b" aurora.qa=1", good + b" aurora.qa.install_ids=0"):
                with self.subTest(menu=menu, bad=bad), self.assertRaises(ValueError):
                    chain.check_root({"bootargs": bad + b"\0"}, meta)

    def test_only_the_grub_partition_number_can_move_for_the_lab_trial(self):
        meta = dict(menu="grub", root_uuid=ROOT_UUID)
        direct = b"BOOT_IMAGE=(hd0,gpt2)//kernels/test " + UUID_ARGS + b"\0"

        def command(raw):
            return chain.check_root({"bootargs": raw}, meta)

        self.assertEqual(command(direct), command(direct.replace(b"gpt2", b"gpt12")))
        for changed in (direct.replace(b"test", b"other"), direct.replace(b"hd0", b"hd1"),
                        direct.replace(b"quiet", b"verbose"), direct.replace(b"gpt2", b"gpt0"),
                        direct[:-1] + b" arg=(hd0,gpt2)/other\0"):
            self.assertNotEqual(command(direct), command(changed))

    def test_recovery_cannot_count_as_normal_even_with_the_same_kernel_and_root(self):
        meta = dict(menu="grub", root_uuid=ROOT_UUID)
        for arg in (b"single", b"1", b"-- single", b"systemd.unit=rescue.target",
                    b"rd.systemd.unit=emergency.target", b"rd.break", b"rd.break=mount"):
            with self.subTest(arg=arg), self.assertRaisesRegex(ValueError, "recovery"):
                chain.check_root({"bootargs": UUID_ARGS + b" " + arg + b"\0"}, meta, "debian-minimal")
        chain.check_root({"bootargs": UUID_ARGS + b" systemd.unit=multi-user.target\0"}, meta)

    def test_archive_uuid_must_be_valid_even_when_the_selector_matches_it(self):
        for bad in ("00000000-0000-0000-0000-000000000000", "malformed", ""):
            args = UUID_ARGS.replace(ROOT_UUID.encode(), bad.encode())
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                chain.check_root({"bootargs": args + b"\0"}, dict(menu="grub", root_uuid=bad))
        with self.assertRaises(ValueError):
            chain.check_root({"bootargs": UUID_ARGS + b"\0"}, dict(menu="grub"))

    def test_fstab_requires_a_nixos_grub_boot(self):
        meta = dict(menu="grub", root_uuid=ROOT_UUID)
        good = self.NIX_ARGS
        for profile in (None, "nixos-minimal"):
            chain.check_root({"bootargs": good + b"\0"}, meta, profile=profile)
        for bad in (b"root=fstab", good.replace(b"/nix/store/", b"/usr/"),
                    good.replace(b"/init ", b"/bin/sh "), good + b" init=/bin/sh",
                    good + b" root=fstab", good + b" rootflags=subvol=root", good + b" aurora.qa=1"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                chain.check_root({"bootargs": bad + b"\0"}, meta)
        with self.assertRaises(ValueError):
            chain.check_root({"bootargs": good + b"\0"}, dict(meta, menu="limine"))

    def test_requires_one_terminated_command_line(self):
        meta = dict(menu="limine", root_uuid=ROOT_UUID)
        for chosen in ({}, {"bootargs": UUID_ARGS}, {"bootargs": UUID_ARGS + b"\0other\0"},
                       {"bootargs": UUID_ARGS + b"\n\0"}):
            with self.subTest(chosen=chosen), self.assertRaises(ValueError):
                chain.check_root(chosen, meta)

    def test_saved_linux_tree_supplies_root_and_profile(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = folder / "handoff.dtb"
        source.write_bytes(chosen_tree())
        kernel = "3" * 64
        first = dict(board="j473", esp_partuuid="esp", dtb_sha256="1" * 64, uboot_sha256="2" * 64,
                     handoff_sha256=matrix.digest(source))
        meta = dict(menu="limine", menu_sha256="4" * 64, esp_files_sha256={"EFI/Linux/sample.efi": kernel},
                    root_uuid=ROOT_UUID)
        values = [first["dtb_sha256"], first["uboot_sha256"], meta["menu_sha256"], kernel]

        def verify(args, profile):
            tree = folder / "linux.dtb"
            tree.write_bytes(chosen_tree(bootargs=args + b"\0", measured=values, stages=0))
            row = dict(measurements=values, linux_fdt_sha256=matrix.digest(tree))
            chain.check_linux(folder, row, first, meta, handoff=source, profile=profile)

        verify(UUID_ARGS, "omarchy-hyprland")
        with self.assertRaises(ValueError):
            verify(UUID_ARGS.replace(b"subvol=root", b"subvol=home"), "omarchy-hyprland")
        meta["menu"] = "grub"
        with self.assertRaises(ValueError):
            verify(UUID_ARGS, "nixos-minimal")
        verify(self.NIX_ARGS, "nixos-minimal")
        with self.assertRaises(ValueError):
            verify(self.NIX_ARGS, "fedora-minimal")
        del meta["root_uuid"]
        with self.assertRaises(ValueError):
            verify(self.NIX_ARGS, "nixos-minimal")


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.case = dict(board="j999", cpu_variant="10c-8g")
        self.log = self.work / "stage2.log"
        tree, uboot = image_parts(b"j999")
        image = tree + gzip.compress(uboot)
        self.log.write_text(f"secboot: dtb measured {len(tree):#x} bytes sha256 {stage2.sha(tree)[:16]}...")
        boot = self.work / "payload/esp/m1n1/boot-j999.bin"
        boot.parent.mkdir(parents=True)
        boot.write_bytes(image)
        self.meta = dict(esp_partuuid="uuid", stage1_version="s1", menu_sha256="efi", menu_rva=0x1000,
                         board_files={boot.name: stage2.sha(image)})
        self.first = dict(self.case, case=matrix.key_for(self.case), variant="default",
                          esp_partuuid="uuid", scope="fwabi-uboot-entry", outcome="U-Boot entered",
                          entry=2, x0=8, first_branch=10, stage1_version="s1", handoff_sha256="dt",
                          log_sha256=matrix.digest(self.log), boot_sha256=stage2.sha(image),
                          dtb_sha256=stage2.sha(tree), uboot_sha256=stage2.sha(uboot))

    def test_archive_must_be_complete(self):
        archive = self.work / "image.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("boot.img", b"boot")
        with self.assertRaisesRegex(ValueError, "complete image"):
            chain.disk_from_archive(archive, self.work, "ignored")

    def test_reject_substituted_machine_loader_or_log(self):
        def verify(row):
            chain.check_handoff(self.work, self.case, self.meta, row, self.log)
        verify(self.first)
        for field in ("case", "board", "scope", "variant", "cpu_variant", "outcome",
                      "esp_partuuid", "stage1_version", "boot_sha256", "dtb_sha256", "uboot_sha256"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify(dict(self.first, **{field: "changed"}))
        self.log.write_text("unmeasured")
        with self.assertRaises(ValueError):
            verify(self.first)

    def test_continuation_needs_the_same_cpu_and_real_menu_and_printk(self):
        last = dict(self.first, status="PASS", scope="unicorn-uboot-to-printk",
                    kernel_release="test", menu_sha256="efi", menu_seen=True, nvme_reads=42,
                    menu_entry=0x81000, menu_rva=0x1000,
                    printk=["Booting Linux on physical CPU 0x0", "Linux version test",
                            "Machine model: Sample", "efi: EFI v2.11 by Das U-Boot"])

        transcript = "\n--- guest printk ---\n" + "\n".join(last["printk"]) + "\n"
        self.log.write_text(transcript)
        last["log_sha256"] = matrix.digest(self.log)

        def verify(row):
            chain.check_continuation(row, self.first, self.meta, "test", self.log)
        verify(last)
        verify(dict(last, linux_cpu_count=10))
        for key, value in dict(scope="component", board="wrong", status="FAIL", entry=0, x0=0,
                               handoff_sha256="different", uboot_sha256="different", menu_seen=False,
                               menu_entry=0x81004, menu_rva=0x2000, linux_cpu_count=12,
                               nvme_reads=0, menu_sha256="different", log_sha256="changed",
                               kernel_release="other", printk=last["printk"][:-1]).items():
            with self.subTest(field=key), self.assertRaises(ValueError):
                verify(dict(last, **{key: value}))
        with self.assertRaisesRegex(ValueError, "unexpected GRUB"):
            verify(dict(last, grub_sha256="a"*64))
        self.log.write_text(transcript.replace("Sample", "Other machine"))
        with self.assertRaisesRegex(ValueError, "printk"):
            verify(dict(last, log_sha256=matrix.digest(self.log)))
        for missing in ("menu_entry", "menu_rva"):
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "menu entry"):
                verify({k: v for k, v in last.items() if k != missing})


    def test_limine_measures_selected_uki_and_embedded_options(self):
        esp = self.work / "esp"
        rel = "EFI/Linux/test.efi"
        (esp / rel).parent.mkdir(parents=True)
        image = bytes(efi_image())
        (esp / rel).write_bytes(image)
        meta = dict(esp_first_lba=2, boot_first_lba=10, menu="limine",
                    esp_files_sha256={rel: stage2.sha(image)})
        disk = self.work / "disk"
        disk.write_bytes(bytes(4 * 4096) + image + bytes(4096))
        selector = esp / "limine.conf"
        entry = f"path: boot():/{rel}\ncmdline: quiet\n"
        selector.write_text(entry + "path: boot():/fallback\nmodule_path: boot():/initrd\n")
        with patch.object(chain.payload, "extract_uki", return_value=(None, None, "quiet")):
            chain.measure_uki(esp, self.work, meta)
            self.assertEqual(meta["uki_rva"], 0x4040)
            self.assertEqual(meta["uki_command_sha256"], stage2.sha(b"quiet\0"))
            self.assertEqual(chain.grub_args(meta), ["--uki-sha256", stage2.sha(image),
                             "--uki-bytes", str(len(image)), "--uki-first-lba", "4"])
            for invalid in (entry.replace("quiet", "debug"), entry.replace(rel, "EFI/BOOT/other.efi"),
                            entry + "module_path: boot():/initrd\n"):
                selector.write_text(invalid)
                with self.assertRaises(ValueError):
                    chain.measure_uki(esp, self.work, meta)
            selector.write_text(entry)
            disk.write_bytes(bytes(4 * 4096) + image[:4096] + bytes(4096) + image[4096:])
            with self.assertRaisesRegex(ValueError, "contiguous"):
                chain.measure_uki(esp, self.work, meta)

    def test_limine_entry_range_and_linux_command(self):
        kernel = "c" * 64
        meta = dict(self.meta, menu="limine", menu_sha256="b" * 64, esp_first_lba=256,
                    boot_first_lba=131328, boot_size=8192, menu_bytes=4096,
                    uki_bytes=4100, uki_rva=0x4040, uki_first_lba=300,
                    uki_command_sha256=stage2.sha(b"quiet\0"),
                    esp_files_sha256={"EFI/Linux/one.efi": kernel})
        messages = ["Booting Linux on physical CPU 0x0", "Linux version test",
                    "Machine model: Test", "efi: EFI v2.11 by Das U-Boot"]
        self.log.write_text("\n--- guest printk ---\n" + "\n".join(messages) + "\n")
        last = dict(self.first, status="PASS", scope="unicorn-uboot-to-printk",
                    kernel_release="test", menu_sha256=meta["menu_sha256"], menu_seen=True,
                    menu_entry=0x81000, menu_rva=0x1000, menu_bytes=4096, menu_first_lba=275,
                    menu_last_lba=275, uki_entry=0x984040, uki_rva=0x4040, uki_bytes=4100,
                    uki_first_lba=300, uki_last_lba=301, uki_sha256=kernel,
                    nvme_reads=45, written_lbas=[], printk=messages, log_sha256=matrix.digest(self.log))
        chain.check_continuation(last, self.first, meta, "test", self.log)
        for change in (dict(uki_entry=None), dict(uki_rva=0x40), dict(uki_sha256="d"*64),
                       dict(uki_first_lba=302, uki_last_lba=303), dict(uki_last_lba=300),
                       dict(uki_bytes=4099), dict(written_lbas=[301]),
                       dict(menu_first_lba=300, menu_last_lba=300)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                chain.check_continuation(last | change, self.first, meta, "test", self.log)
        last["measurements"] = [last["dtb_sha256"], last["uboot_sha256"], meta["menu_sha256"], kernel]
        tree = self.work / "linux.dtb"
        for command in (b"quiet\0", b"quiet", b"debug\0"):
            tree.write_bytes(chosen_tree(bootargs=command))
            last["linux_fdt_sha256"] = matrix.digest(tree)
            if command == b"quiet\0":
                self.assertEqual(chain.check_linux(self.work, last, self.first, meta)[-1], kernel)
            else:
                with self.assertRaisesRegex(ValueError, "command line"):
                    chain.check_linux(self.work, last, self.first, meta)

    def test_efi_reads_cover_both_images_in_the_right_esp(self):
        for nested, blocks in ((False, 131072), (True, 131072), (False, 128000), (True, 128000)):
            start = 131328 if nested else 256
            end = start + blocks
            disk = dict(esp_first_lba=start, boot_first_lba=end, boot_size=8192, menu_bytes=4096, grub_bytes=4104)
            if nested:
                disk["host_esp"] = "host"
            if blocks != 131072:
                disk["esp_blocks"] = blocks
            last = dict(menu_first_lba=start+5, menu_last_lba=start+5, menu_bytes=4096,
                        grub_first_lba=start+7, grub_last_lba=start+8, grub_bytes=4104,
                        nvme_reads=3, written_lbas=[start+1, end+1])
            chain.check_transfers(last, disk, shim=True)
            chain.check_transfers(dict(last, grub_first_lba=end-2, grub_last_lba=end-1), disk, shim=True)
            for change in (dict(boot_first_lba=end+1), dict(esp_first_lba=start-1),
                           dict(esp_blocks=blocks-1), dict(boot_first_lba=end-1)):
                with self.subTest(nested=nested, blocks=blocks, change=change), self.assertRaisesRegex(ValueError, "layout"):
                    chain.check_transfers(last, disk | change, shim=True)
            for change in (dict(grub_bytes=4097), dict(menu_bytes=True), dict(menu_first_lba=start-1),
                           dict(grub_last_lba=start+7), dict(grub_first_lba=end-1, grub_last_lba=end),
                           dict(grub_first_lba=start+5, grub_last_lba=start+6), dict(nvme_reads=False),
                           dict(written_lbas=[start+5]), dict(written_lbas=[start+8]),
                           dict(written_lbas=[end+2]), dict(written_lbas=[start-1])):
                with self.subTest(nested=nested, blocks=blocks, change=change), self.assertRaises(ValueError):
                    chain.check_transfers(last | change, disk, shim=True)
            with self.assertRaisesRegex(ValueError, "layout"):
                chain.check_transfers(last, dict(disk, boot_size=8191), shim=True)
            with self.assertRaisesRegex(ValueError, "NVMe"):
                chain.check_transfers(dict(last, grub_last_lba=start+22, grub_bytes=65536, nvme_reads=1),
                                      dict(disk, grub_bytes=65536), shim=True)

    def test_esp_length_requires_a_supported_number_of_whole_blocks(self):
        for blocks in (None, True, 128000.0, "128000", 65536, 524289):
            with self.subTest(blocks=blocks), self.assertRaises(ValueError):
                chain.menu.esp_length(blocks)
        for blocks in (128000, 131072, 524288):
            self.assertEqual(chain.menu.esp_length(blocks), blocks)

    def test_standalone_grub_also_measures_the_linux_initramfs(self):
        self.assertEqual(chain.grub_args({"menu": "grub"}), ["--require-initrd"])
        self.assertEqual(chain.grub_args({"menu": "limine"}), [])

    def test_fedora_needs_both_complete_images_and_distinct_entries(self):
        shim, grub, kernel = ("a"*64, "b"*64, "c"*64)
        files = {"EFI/BOOT/BOOTAA64.EFI": shim, "EFI/fedora/shim.efi": shim,
                 "EFI/fedora/shimaa64.efi": shim, "EFI/BOOT/grubaa64.efi": grub, "EFI/fedora/grubaa64.efi": grub}
        meta = dict(self.meta, esp_files_sha256=files, menu="grub", menu_sha256=shim, grub_rva=0x3000,
                    root_uuid=ROOT_UUID)
        self.assertEqual(chain.grub_args(meta), ["--grub-sha256", grub])
        for key in files:
            with self.subTest(key=key):
                self.assertEqual(chain.grub_args(dict(meta, esp_files_sha256={**files, key: kernel})),
                                 ["--require-initrd"])
        messages = ["Booting Linux on physical CPU 0x0", "Linux version test",
                    "Machine model: Sample", "efi: EFI v2.11 by Das U-Boot"]
        self.log.write_text("\n--- guest printk ---\n" + "\n".join(messages) + "\n")
        tree = self.work / "linux.dtb"
        tree.write_bytes(chosen_tree(bootargs=UUID_ARGS + b"\0"))
        first = dict(self.first, stage1_run={})
        values = [first[key] for key in ("boot_sha256", "dtb_sha256", "uboot_sha256")] + [shim, shim, kernel]
        last = dict(first, status="PASS", scope="unicorn-uboot-to-printk",
                    kernel_release="test", menu_sha256=shim, menu_seen=True, nvme_reads=42,
                    menu_entry=0x81000, menu_rva=0x1000, grub_entry=0x73000, grub_rva=0x3000,
                    grub_sha256=grub, printk=messages, log_sha256=matrix.digest(self.log),
                    linux_fdt_sha256=matrix.digest(tree), measurements=values)
        chain.check_continuation(last, first, meta, "test", self.log)
        for change in (dict(grub_entry=0), dict(grub_entry=last["menu_entry"]), dict(grub_entry=0x73001),
                       dict(grub_rva=0x2000), dict(grub_sha256=shim)):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "GRUB"):
                chain.check_continuation({**last, **change}, first, meta, "test", self.log)
        self.assertEqual(chain.check_linux(self.work, last, first, meta),
                         (first["uboot_sha256"], shim, grub, kernel))
        chain.check_linux(self.work, dict(last, linux_cpu_count=10), first, meta)
        for count in (12, None, "10", 10.0):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "CPU count"):
                chain.check_linux(self.work, dict(last, linux_cpu_count=count), first, meta)
        for measured in (values[1:], [kernel]+values[1:], values[:-2]+[kernel], values[:-2]+[grub, kernel],
                         values[:-1]+[grub]):
            with self.assertRaises(ValueError):
                chain.check_linux(self.work, dict(last, measurements=measured), first, meta)


class AttachmentTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("chain", "lab"):
            (self.directory / name).mkdir()
        self.inputs = [f"demo={self.directory}"]
        self.receipt = {"schema": 1, "profiles": {"demo": {}}}
        base = dict(board="j473", status="pass", stages=chain.STAGES, kernel_release="test",
                    stage1_template_sha256="d" * 64, payload_sha256="a" * 64, menu="grub",
                    menu_sha256="b" * 64, boot_sha256="c" * 64)
        self.lab = dict(base, lab="ryan-lab", internal_ssd=True, one_shot=True, watchdog=True, returned=True,
                        stage1_sha256="e" * 64, root_type="btrfs", root_path="/root",
                        system_firmware="27.3", stub_firmware="27.2", stage2="s2",
                        esp_clean_sha256="7" * 64, log_sha256="2" * 64, observed_at="2026-12-27T05:50:00+00:00")
        row = dict(base, cpu_variant="8c-10g", linux_cpu_count=8, log_sha256="1" * 64, regressions=[])
        self.chain = dict(scope="image-first-start", status="pass", emulation=[row],
                          payload_sha256="a" * 64, kernel_release="test")

    def test_lab_requires_an_esp_cleanup_digest(self):
        for invalid in (None, True, "0" * 63, "A" * 64):
            self.lab["esp_clean_sha256"] = invalid
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "ESP cleanup digest"):
                self.attach()

    def attach(self):
        (self.directory / "chain/chain.json").write_text(json.dumps(self.chain))
        (self.directory / "lab/lab.json").write_text(json.dumps(self.lab))
        attach_first_start(self.receipt, self.inputs, lab="ryan-lab")

    def test_matching_records_attached_for_release_validation(self):
        self.attach()
        self.assertEqual(self.receipt["profiles"]["demo"]["first_start"]["lab"], self.lab)

    def test_lab_must_use_same_raw_stage1_and_model_must_match_linux_cpus(self):
        for key, bad in (("stage1_template_sha256", "a" * 64), ("cpu_variant", "10c-10g"),
                         ("linux_cpu_count", None), ("linux_cpu_count", 8.0), ("linux_cpu_count", 10)):
            with self.subTest(key=key, bad=bad), patch.dict(self.chain["emulation"][0], {key: bad}):
                with self.assertRaisesRegex(ValueError, "Stage 1 template"):
                    self.attach()
        with patch.dict(self.lab), self.assertRaisesRegex(ValueError, "lab Stage 1 template"):
            del self.lab["stage1_template_sha256"]
            self.attach()

    def test_lab_needs_a_configured_stub_and_clean_observation(self):
        for change in (dict(stage1_sha256=self.lab["stage1_template_sha256"]), dict(stage1_sha256=None),
                       dict(regressions=["guest differed"]), dict(regressions=None)):
            with self.subTest(change=change), patch.dict(self.lab, change), self.assertRaises(ValueError):
                self.attach()

    def test_reject_mixed_untested_and_unrecovered_boot(self):
        for field, value in dict(kernel_release="old", returned=False, one_shot=1, watchdog=None,
                                 stages=chain.STAGES[:-1], lab="other", menu_sha256="unknown",
                                 board="wrong", payload_sha256="b" * 64).items():
            original = self.lab[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.lab[field] = value
                self.attach()
            self.lab[field] = original
        self.chain["emulation"][0]["regressions"] = ["unsafe"]
        with self.assertRaises(ValueError):
            self.attach()

    def test_reject_missing_or_malformed_lab_measurements(self):
        for key, invalid in (("system_firmware", "unknown"), ("stub_firmware", "bad-version"),
                             ("root_type", "ext4"), ("root_path", "/home"),
                             ("stage2", ""), ("observed_at", "2026-12-35T05:50:00+00:00")):
            with self.subTest(key=key, missing=True), patch.dict(self.lab):
                del self.lab[key]
                with self.assertRaises(ValueError):
                    self.attach()
            with self.subTest(key=key, missing=False), patch.dict(self.lab, {key: invalid}):
                with self.assertRaises(ValueError):
                    self.attach()

    def test_reject_missing_and_duplicate_inputs(self):
        for inputs in ([], self.inputs * 2, ["unknown=x"]):
            with self.assertRaises(ValueError):
                attach_first_start(self.receipt, inputs, lab="ryan-lab")

    def test_reject_reused_log_sha256_and_invalid_kernel_release(self):
        self.lab["log_sha256"] = self.chain["emulation"][0]["log_sha256"]
        with self.assertRaisesRegex(ValueError, "reused log_sha256"):
            self.attach()
        self.lab["log_sha256"] = "9" * 64
        self.chain["kernel_release"] = "bad release!"
        with self.assertRaisesRegex(ValueError, "missing full emulation"):
            self.attach()

    def test_limine_files_ignores_limine_conf_backup_and_device_states_tracks_dma_range(self):
        files = chain.limine_files({"limine.conf": "a", "limine.conf.bak": "b", "EFI/BOOT/BOOTAA64.EFI": "c"})
        self.assertEqual(set(files), {"limine.conf", "EFI/BOOT/BOOTAA64.EFI"})
        nodes = {
            "/": {},
            "/soc": {},
            "/soc/sep": {"compatible": b"apple,t6020-sep\0", "iommus": b"\x01",
                         "apple,dma-range": b"\x00\x01", "apple,dma-offset": b"\x00\x02"},
        }
        states = chain.device_states(nodes, "j414c")
        self.assertIn("apple,dma-range", states["/soc/sep"][1])
        self.assertIn("apple,dma-offset", states["/soc/sep"][1])
        self.assertIn("compatible", states["/soc/sep"][1])


if __name__ == "__main__":
    unittest.main()
