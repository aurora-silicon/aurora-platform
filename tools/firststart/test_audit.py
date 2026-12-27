# SPDX-License-Identifier: MIT
"""Re-check the raw evidence supplied with the release receipt."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.firststart import audit, chain, matrix, uboot


def write(path, data):
    path.write_text(json.dumps(data))


def chosen_tree(*, board="j473", cpus=8, measured=(), stages=1, **changes):
    """Synthetic version 17 FDT with the paired properties written by Stage 2."""
    props = {}
    for prefix, loader in (("aurora,", "aura"), ("asahi,", "m1n1")):
        for key, value in (("efi-system-partition", "esp"), ("system-fw-version", "1.2"),
                           ("os-fw-version", "1.1"), ("iboot1-version", "mBoot-1.2"),
                           ("iboot2-version", "mBoot-1.1"), (loader + "-stage1-version", "v1"),
                           (loader + "-stage2-version", "v2")):
            props[prefix + key] = value.encode() + b"\0"
    strings = bytearray()
    body = bytearray()

    def node(name, values):
        body.extend(struct.pack(">I", 1) + name.encode() + b"\0")
        body.extend(bytes(-len(body) % 4))
        for key, data in values.items():
            body.extend(struct.pack(">3I", 3, len(data), len(strings)) + data + bytes(-len(data) % 4))
            strings.extend(key.encode() + b"\0")

    def end():
        body.extend(struct.pack(">I", 2))

    node("", {"compatible": b"apple," + board.encode() + b"\0"})
    if measured:
        props.update({"linux,uefi-system-table": bytes(8), "linux,uefi-mmap-start": bytes(8)})
    node("chosen", props | changes)
    if measured:
        node("aurora,boot-security", {})
        roles = [(b"stage1", b"next-stage")] * stages + [(b"stage2", b"dtb"), (b"stage2", b"kernel")]
        for i, value in enumerate(measured):
            stage, component = roles[i] if i < len(roles) else (b"u-boot", b"efi-image")
            node(f"measurement@{i}", {"reg": struct.pack(">I", i), "sha256": bytes.fromhex(value),
                                      "stage": stage + b"\0", "component": component + b"\0"})
            end()
        end()
    end()
    node("cpus", {})
    for i in range(cpus):
        node(f"cpu@{i:x}", {"reg": struct.pack(">Q", i), "device_type": b"cpu\0",
                           "phandle": struct.pack(">I", i + 1)})
        end()
    node("cpu-map", {})
    for i in range(cpus):
        node(f"core{i}", {"cpu": struct.pack(">I", i + 1)})
        end()
    end()
    end()
    end()
    body.extend(struct.pack(">I", 9))
    offset = 56 + len(body)
    header = struct.pack(">10I", 0xd00dfeed, offset + len(strings), 56, offset, 40, 17, 16, 0,
                         len(strings), len(body))
    return header + bytes(16) + body + strings


class ContinuityTests(unittest.TestCase):
    def test_cpu_map_and_j700_devices_survive_efi(self):
        first = dict(board="j700", esp_partuuid="esp", cpu_variant="6c-5g", stage1_run={},
                     boot_sha256="1"*64, dtb_sha256="2"*64, uboot_sha256="3"*64)
        values = [str(n)*64 for n in range(1, 6)]
        last = dict(measurements=values, linux_cpu_count=6)
        before = chain.saved_nodes(chosen_tree(board="j700", cpus=6))
        after = chain.saved_nodes(chosen_tree(board="j700", cpus=6, measured=values))
        for tree in (before, after):
            tree["/soc"] = {}
            tree["/soc/dart"] = {"compatible": b"apple,t8140-dart\0"}

        def check(nodes, record=last):
            chain.check_retained_handoff(before, nodes, first, record, values[3], nested=False, shim=False)

        check(after)
        with self.assertRaisesRegex(ValueError, "count differs"):
            check(after, dict(last, linux_cpu_count=8))
        for path, props, error in (("/cpus/cpu@0", {"reg": struct.pack(">Q", 9)}, "topology"),
                                   ("/soc", {"status": b"disabled\0"}, "DART"),
                                   ("/soc/dart", {"status": b"disabled\0"}, "DART")):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, error):
                check(after | {path: after[path] | props})

    def test_all_boards_keep_darts_and_iommu_routes_across_efi(self):
        first = dict(board="j473", esp_partuuid="esp", cpu_variant="8c-10g", stage1_run={},
                     boot_sha256="1"*64, dtb_sha256="2"*64, uboot_sha256="3"*64)
        values = [str(n)*64 for n in range(1, 6)]
        last = dict(measurements=values, linux_cpu_count=8)
        before = chain.saved_nodes(chosen_tree(board="j473", cpus=8))
        after = chain.saved_nodes(chosen_tree(board="j473", cpus=8, measured=values))
        for tree in (before, after):
            tree["/soc"] = {}
            tree["/soc/dart"] = {"compatible": b"other\0apple,t8110-dart\0"}
            tree["/soc/unused"] = {"compatible": b"apple,dart-smmu\0", "status": b"disabled\0"}
            tree["/soc/bridge"] = {"iommu-map": bytes(16), "iommu-map-mask": bytes(4)}
            tree["/soc/bridge/device"] = {"iommus": bytes(8)}

        def check(nodes):
            chain.check_retained_handoff(before, nodes, first, last, values[3], nested=False, shim=False)

        check(after)
        check(after | {"/soc/bridge": after["/soc/bridge"] | {"unrelated": b"ok"}})
        for path, changes in (("/soc/dart", {"apple,tunable": bytes(12)}),
                              ("/soc/unused", {"status": b"okay\0"}),
                              ("/soc", {"status": b"disabled\0"}),
                              ("/soc/bridge", {"iommu-map": bytes(32)}),
                              ("/soc/bridge", {"iommu-map-mask": bytes(8)}),
                              ("/soc/bridge/device", {"iommus": bytes(16)}),
                              ("/soc/added", {"compatible": b"apple,test-dart-gen3\0"})):
            with self.subTest(path=path, change=list(changes)), self.assertRaisesRegex(ValueError, "DART"):
                check(after | {path: after.get(path, {}) | changes})
        with self.assertRaisesRegex(ValueError, "DART"):
            check({k: v for k, v in after.items() if k != "/soc/unused"})

    def test_aliases_must_agree_before_and_after_efi(self):
        source = chain.saved_chosen(chosen_tree())
        guest = chain.saved_chosen(chosen_tree(bootargs=b"native\0"))
        uboot.check_chosen(source, guest, nested=False)
        for key in source:
            missing = {k: v for k, v in source.items() if k != key}
            changed = {**guest, key: b"other\0"}
            for first, last in ((missing, guest), (source, missing), (source, changed), (changed, changed)):
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "aliases"):
                    uboot.check_chosen(first, last, nested=False)
        for value in (b"", b"\0", b"truncated", b"one\0two\0"):
            bad = {**source, "aurora,iboot1-version": value, "asahi,iboot1-version": value}
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "aliases"):
                uboot.check_chosen(bad, bad, nested=False)

    def test_trial_path_is_exact_and_only_for_nested_boot(self):
        direct = chain.saved_chosen(chosen_tree())
        nested = {**direct, "aurora,trial": b"m1n1/fs-1234567890abcdef.bin\0"}
        other = {**direct, "aurora,trial": b"m1n1/fs-0123456789abcdef.bin\0"}
        uboot.check_chosen(nested, nested, nested=True)
        for first, last, trial in ((nested, other, True), (nested, direct, True), (direct, nested, False),
                                   (nested, nested, False), (direct, direct, True)):
            with self.assertRaisesRegex(ValueError, "trial"):
                uboot.check_chosen(first, last, nested=trial)

    def test_retained_tree_must_be_complete_and_have_chosen(self):
        tree = chosen_tree()
        for bad in (b"garbage", tree[:-1], tree.replace(b"chosen\0", b"absent\0")):
            with self.assertRaises(ValueError):
                chain.saved_chosen(bad)


class InitrdTests(unittest.TestCase):
    def test_shim_initrd_identity_follows_the_selected_kernel(self):
        known = {}
        kernel = "1" * 64
        good = dict(initrd_sha256="2" * 64, initrd_size=8192)
        audit.check_initrd(good, kernel, known)
        audit.check_initrd(dict(good), kernel, known)
        for bad in ({}, {"initrd_size": True}, {"initrd_size": 0}, {"initrd_size": (512 << 20) + 1},
                    {"initrd_sha256": None}, {"initrd_sha256": kernel}, {"initrd_sha256": "0" * 64},
                    {"initrd_sha256": "invalid"}, {"initrd_size": 8193}, {"initrd_sha256": "3" * 64}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "initrd"):
                audit.check_initrd(dict(good, **bad) if bad else {}, kernel, known)
        audit.check_initrd(dict(good, initrd_size=8193), "4" * 64, known)
        self.assertEqual(len(known), 2)


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        key = "j473-8c-10g"
        source = self.root / "matrix" / key
        dest = self.root / "chain" / key
        source.mkdir(parents=True)
        dest.mkdir(parents=True)
        (source / "handoff.dtb").write_bytes(chosen_tree())
        (source / "u-boot.bin").write_text("u-boot.bin")
        (source / "stage2.log").write_text("System FW version: 1.2 (mBoot-1.2)\nOS FW version: 1.1 (mBoot-1.1)\n")
        messages = ["Booting Linux on physical CPU 0x0", "Linux version test",
                    "Machine model: Test", "efi: EFI v2.11 by Das U-Boot"]
        (dest / "uboot.log").write_text("\n--- guest printk ---\n" + "\n".join(messages) + "\n")
        first = dict(case=key, board="j473", variant="default", cpu_variant="8c-10g", status="PASS",
                     scope="fwabi-uboot-entry", entry=2, first_branch=6, x0=8, outcome="U-Boot entered", stage1_version="v1", esp_partuuid="esp",
                     log_sha256=matrix.digest(source / "stage2.log"), adt_sha256="adt", boot_sha256="7" * 64,
                     raw_adt_sha256="6" * 64,
                     handoff_sha256=matrix.digest(source / "handoff.dtb"),
                     uboot_sha256=matrix.digest(source / "u-boot.bin"), regressions=[])
        first["dtb_sha256"] = "1" * 64
        (source / "direct.log").write_bytes((source / "stage2.log").read_bytes())
        (source / "direct.cmdline").write_bytes(b"")
        (source / "direct.vars").write_bytes(
            b"chosen.aurora,efi-system-partition=esp\nchosen.aurora,aura-stage1-version=v1\n"
            b"chosen.aurora,measure-0=stage1;off;next-stage;unsigned;0;0;" + b"7" * 64 + b"\n")
        first["firmware"] = dict(system_label="1.2", os_label="1.1", iboot1="mBoot-1.2", iboot2="mBoot-1.1")
        first["stage1_run"] = dict(
            step="direct", target="m1n1/boot.bin", adt_sha256="adt", template_sha256="4"*64,
            elf_sha256="5"*64, source_sha256="6"*64, target_sha256="7" * 64,
            esp_reads=[1, 0], target_size=1024, trial=False, entry=audit.direct.trial.ENTRY + 16384,
            marker_history=[], log_sha256=matrix.digest(source / "direct.log"),
            variables_sha256=matrix.digest(source / "direct.vars"),
            command_sha256=matrix.digest(source / "direct.cmdline"))
        write(source.with_suffix(".json"), first)
        write(source.parent / "matrix.json", dict(status="PASS", rows=[first]))
        self.grub = {audit.lab.EFI: "2"*64, "EFI/BOOT/grub.cfg": "a"*64}
        self.grub_plan = dict(menu="grub", menu_sha256="2"*64, files=self.grub)
        disk = dict(payload_sha256="zip", root_uuid="00000000-0000-0000-0000-000000000009",
                    menu="grub", menu_sha256="2" * 64, menu_rva=0x1000, stage1_version="v1",
                    esp_first_lba=256, boot_first_lba=131328, menu_bytes=4096, boot_size=8192,
                    esp_partuuid="esp", board_files={"boot-j473.bin": "7" * 64},
                    esp_files_sha256={**self.grub, "aurora/stage1.bin": "4"*64})
        write(dest.parent / "disk.json", disk)
        last = dict(first, scope="unicorn-uboot-to-printk", kernel_release="test", menu_sha256="2" * 64,
                    menu_seen=True, menu_entry=0x81000, menu_rva=0x1000, nvme_reads=42,
                    initrd_size=8192, initrd_sha256="f"*64,
                    menu_bytes=4096, menu_first_lba=547, menu_last_lba=547, written_lbas=[],
                    log_sha256=matrix.digest(dest / "uboot.log"),
                    printk=messages)
        last.update(linux_cpu_count=8,
                    measurements=["7" * 64, "1" * 64, first["uboot_sha256"], "2" * 64, "3" * 64])
        (dest / "linux.dtb").write_bytes(chosen_tree(
            measured=last["measurements"], bootargs=f"root=UUID={disk['root_uuid']} rootflags=subvol=root\0".encode()))
        self.command = hashlib.sha256(chain.saved_chosen((dest / "linux.dtb").read_bytes())["bootargs"]).hexdigest()
        last["linux_fdt_sha256"] = matrix.digest(dest / "linux.dtb")
        write(dest / "uboot.json", last)
        self.files = [source.with_suffix(".json"), source / "stage2.log", dest / "uboot.log", dest / "uboot.json"]
        logs = "".join(matrix.digest(p) for p in self.files)
        self.row = dict(first, linux_cpu_count=8, stage1_template_sha256="4"*64, menu="grub", payload_sha256="zip", kernel_release="test", menu_sha256="2" * 64,
                        status="pass", stages=chain.STAGES, log_sha256=hashlib.sha256(logs.encode()).hexdigest())
        write(dest.with_suffix(".json"), self.row)
        write(dest.parent / "chain.json", dict(status="pass", payload_sha256="zip", kernel_release="test", emulation=[self.row]))
        self.files.extend([source / "handoff.dtb", source / "u-boot.bin", dest.with_suffix(".json")])

    def test_recheck_successes_in_held_matrix_keeps_the_failed_case(self):
        summary = self.root / "chain/chain.json"
        stages = self.root / "matrix/matrix.json"
        write(self.root / "delivery.json", dict(profile="test", payload_sha256="zip"))
        chain_run, first = audit.read(summary), audit.read(stages)
        chain_run.update(scope="image-first-start")
        write(summary, chain_run)
        with patch.object(audit, "check_coverage") as coverage:
            _, passed, total, ok = audit.report.verified(self.root)
            self.assertEqual((passed, total, ok), (1, 1, True))
            self.assertEqual(coverage.call_count, 2)
            other = dict(board="j998", cpu_variant="8c-8g", variant="default")
            first["rows"].append(dict(other, case="j998-8c-8g", outcome="reboot", status="FAIL",
                                      adt_sha256="other", raw_adt_sha256="b"*64))
            first["status"] = "FAIL"
            chain_run["emulation"].append(dict(other, stages=[], status="fail", payload_sha256="zip"))
            chain_run["status"] = "fail"
            write(stages, first)
            write(summary, chain_run)
            lines, passed, total, ok = audit.report.verified(self.root)
            self.assertEqual((passed, total, ok), (1, 2, False))
            self.assertIn("Stage 2 reboot", lines[-1])
            with self.assertRaisesRegex(ValueError, "no passing loader"):
                audit.check_emulation(self.root, chain_run["emulation"], "zip")
            linux = self.files[3].parent / "linux.dtb"
            linux.write_bytes(linux.read_bytes() + b"changed")
            self.assertEqual(len(list(audit.report.render(self.root, diagnose=True))), 3)
            with self.assertRaises(ValueError):
                audit.report.verified(self.root)

    def test_pass_verification_needs_complete_delivery(self):
        summary = self.root / "chain/chain.json"
        write(summary, dict(audit.read(summary), scope="image-first-start"))
        manifest = dict(profile="test", payload_sha256="zip")
        for change in (dict(payload_sha256="other"), dict(scope="diagnostic only"), dict(profile="")):
            write(self.root / "delivery.json", dict(manifest, **change))
            with self.assertRaisesRegex(ValueError, "direct delivery"):
                audit.report.verified(self.root)
        write(self.root / "delivery.json", manifest)
        with self.assertRaisesRegex(ValueError, "inventory"):
            audit.report.verified(self.root)

    def test_reject_changed_release_in_individual_pass(self):
        updated = dict(self.row, kernel_release="another")
        write(self.files[-1], updated)
        summary = self.root / "chain/chain.json"
        write(summary, dict(audit.read(summary), emulation=[updated]))
        with self.assertRaisesRegex(ValueError, "wrong kernel release"):
            audit.check_emulation(self.root, [updated], "zip")

    def test_match_reviewed_pairs_and_every_variant_once(self):
        rows = [dict(board="j700", cpu_variant="6c-5g", variant=variant) for variant in
                ("reader-ave", "reader-ave1", "noreader-ave", "noreader-ave1")]
        with self.assertRaisesRegex(ValueError, "inventory"):
            audit.check_coverage(rows)
        digest = hashlib.sha256(b'[["j700","6c-5g"]]').hexdigest()
        with patch.object(audit, "FWABI_PAIRS_SHA256", digest):
            audit.check_coverage(rows)
            for changed in (rows[:-1], rows + rows[:1], rows[:-1] + rows[:1]):
                with self.assertRaisesRegex(ValueError, "four J700"):
                    audit.check_coverage(changed)

    def test_export_requires_a_new_file(self):
        out = self.root / "receipt"
        with patch.object(audit, "check_sources", side_effect=ValueError("missing")):
            with self.assertRaisesRegex(ValueError, "missing"):
                audit.export(out, {}, [])
        self.assertFalse(out.exists())
        out.write_text("old")
        with self.assertRaisesRegex(ValueError, "already exists"):
            audit.export(out, {}, [])
        self.assertEqual(out.read_text(), "old")

    def test_export_rechecks_coverage_before_reading_sources(self):
        out = self.root / "receipt"
        receipt = {"profiles": {"one": {}, "two": {}}}
        for inputs in ([], ["one=a"], ["one=a", "one=b"], ["one=a", "other=b"], ["one=a", "two="]):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(ValueError, "first-start"):
                audit.export(out, receipt, inputs)
            self.assertFalse(out.exists())

    @patch.object(audit, "check_sources")
    def test_export_counts_compact_utf8_bytes_including_newline(self, check_sources):
        out = self.root / "receipt"
        receipt = {"notes": ["café", "a b"]}
        expected = '{"notes":["café","a b"]}\n'.encode("utf-8")
        with patch.object(audit, "MAX_RECEIPT_BYTES", len(expected) - 1):
            with self.assertRaisesRegex(ValueError, "release limit"):
                audit.export(out, receipt, [])
        self.assertFalse(out.exists())
        with patch.object(audit, "MAX_RECEIPT_BYTES", len(expected)):
            audit.export(out, receipt, [])
        self.assertEqual(out.read_bytes(), expected)
        self.assertEqual(audit.read(out), receipt)

    def test_standalone_grub_needs_a_measured_initrd(self):
        report = self.files[3]
        boot = audit.read(report)
        del boot["initrd_sha256"]
        write(report, boot)
        logs = "".join(matrix.digest(p) for p in self.files[:4])
        row = dict(self.row, log_sha256=hashlib.sha256(logs.encode()).hexdigest())
        write(self.files[-1], row)
        summary = report.parent.parent / "chain.json"
        write(summary, dict(audit.read(summary), emulation=[row]))
        with self.assertRaisesRegex(ValueError, "initrd"):
            audit.check_emulation(self.root, [row], "zip")

    def test_raw_record_changes_are_detected(self):
        audit.check_emulation(self.root, [self.row], "zip")
        for path in self.files:
            original = path.read_bytes()
            with self.subTest(path=path), self.assertRaises(ValueError):
                path.write_bytes(original + (b" " if path.name == "uboot.json" else b"x"))
                audit.check_emulation(self.root, [self.row], "zip")
            path.write_bytes(original)

    def test_matching_record_hashes_do_not_hide_efi_changing_both_aliases(self):
        report = self.files[3]
        linux = report.parent / "linux.dtb"
        linux.write_bytes(chosen_tree(**{"aurora,os-fw-version": b"2.3\0", "asahi,os-fw-version": b"2.3\0"}))
        write(report, dict(audit.read(report), linux_fdt_sha256=matrix.digest(linux)))
        logs = "".join(matrix.digest(p) for p in self.files[:4])
        row = dict(self.row, log_sha256=hashlib.sha256(logs.encode()).hexdigest())
        write(self.files[-1], row)
        summary = report.parent.parent / "chain.json"
        write(summary, dict(audit.read(summary), emulation=[row]))
        with self.assertRaisesRegex(ValueError, "os-fw-version"):
            audit.check_emulation(self.root, [row], "zip")

    def test_export_rechecks_raw_linux_measurements_and_cpus_with_updated_hashes(self):
        report = self.files[3]
        linux = report.parent / "linux.dtb"
        original = audit.read(report)
        args = chain.saved_chosen(linux.read_bytes())["bootargs"]
        values = original["measurements"]
        for changed, error in ((dict(cpus=6), "count 6"), (dict(board="j615"), "FDT board"),
                               (dict(measured=values[:-1]), "missing or extra"),
                               (dict(measured=values[:-1] + ["9"*64]), "measurements differ"),
                               (dict(bootargs=b"single " + args), "recovery")):
            with self.subTest(error=error):
                linux.write_bytes(chosen_tree(**(dict(measured=values, bootargs=args) | changed)))
                write(report, dict(original, linux_fdt_sha256=matrix.digest(linux)))
                logs = "".join(matrix.digest(p) for p in self.files[:4])
                row = dict(self.row, log_sha256=hashlib.sha256(logs.encode()).hexdigest())
                write(self.files[-1], row)
                summary = report.parent.parent / "chain.json"
                write(summary, dict(audit.read(summary), emulation=[row]))
                with self.assertRaisesRegex(ValueError, error):
                    audit.check_emulation(self.root, [row], "zip")

    def test_export_requires_a_direct_delivery_with_measured_efi_length(self):
        path = self.root / "chain/disk.json"
        disk = audit.read(path)
        for modified in (dict(disk, host_esp="another"), {k: v for k, v in disk.items() if k != "menu_bytes"}):
            write(path, modified)
            with self.assertRaisesRegex(ValueError, "direct EFI transfer"):
                audit.check_emulation(self.root, [self.row], "zip")

    def test_grub_export_matches_the_full_original_efi_directory(self):
        path = self.root / "chain/disk.json"
        disk = audit.read(path)
        folder = self.root / "lab"
        folder.mkdir()
        files = {**self.grub, "EFI/vendor/grub.cfg": "b"*64, "EFI/BOOT/grubaa64.efi": "c"*64}

        def check(original, staged):
            write(path, dict(disk, esp_files_sha256={**original, "aurora/stage1.bin": "4"*64}))
            write(folder / "before.json", dict(plan=dict(self.grub_plan, files={
                **staged, "m1n1/boot.bin": "7"*64})))
            audit.check_menu(self.root)

        check(files, files)
        for key in files:
            for changed in ({k: v for k, v in files.items() if k != key}, {**files, key: "d"*64}):
                for original, staged in ((changed, files), (files, changed)):
                    with self.subTest(key=key), self.assertRaisesRegex(ValueError, "GRUB configurations"):
                        check(original, staged)
        for missing in (None, [], ""):
            with self.assertRaisesRegex(ValueError, "missing GRUB file inventory"):
                audit.grub_files(missing)
        for invalid in ({**files, "EFI/BOOT/grub.cfg": "0"*64}, {audit.lab.EFI: "2"*64}, {**files, "efi/boot/GRUB.cfg": "a"*64},
                        {**files, "EFI/BOOT/grub.cfg": None}, {**files, audit.lab.EFI: "d"*64}):
            with self.assertRaisesRegex(ValueError, "GRUB configurations"):
                check(invalid, invalid)

    def test_limine_export_requires_uki_and_the_returned_selector(self):
        path = self.root / "chain/disk.json"
        disk = dict(audit.read(path), menu="limine")
        write(path, disk)
        with self.assertRaisesRegex(ValueError, "unified kernel EFI transfer"):
            audit.check_emulation(self.root, [self.row], "zip")
        lab = self.root / "lab"
        lab.mkdir()
        selector = b"path: boot():/EFI/Linux/test.efi\n"
        (lab / "limine.conf").write_bytes(selector)
        expected = hashlib.sha256(selector).hexdigest()
        files = {audit.lab.EFI: disk["menu_sha256"], "limine.conf": expected, "EFI/Linux/test.efi": "c"*64}
        write(path, dict(disk, esp_files_sha256=files))
        before = dict(ESP_uuid="AAAA-BBBB", BOOT_uuid="boot", ROOT_uuid="root")
        plan = dict(menu="limine", files=files, installed_limine_sha256=expected,
                    fixed_esp_serial=before["ESP_uuid"], boot_uuid="boot", root_uuid="root",
                    installed=dict(BOOT_uuid="boot", ROOT_uuid="root"))
        write(lab / "after.json", dict(installed_limine_sha256=expected))
        for change in ({}, dict(menu="grub"), dict(files={**files, "EFI/Linux/test.efi": "d"*64}),
                       dict(installed_limine_sha256="e"*64)):
            write(lab / "before.json", dict(plan=plan | change, before=before))
            if change:
                with self.assertRaises(ValueError):
                    audit.check_menu(self.root)
            else:
                audit.check_menu(self.root)
        write(lab / "before.json", dict(plan=plan, before=before))
        write(lab / "after.json", {})
        with self.assertRaisesRegex(ValueError, "after the lab trial"):
            audit.check_menu(self.root)

    def test_export_requires_the_image_uuid_and_native_root_selector(self):
        path = self.root / "chain/disk.json"
        disk = audit.read(path)
        _, identity = audit.check_emulation(self.root, [self.row], "zip", profile="arch-minimal")
        self.assertEqual(identity, disk.pop("root_uuid"))
        for bad in (disk, dict(disk, root_uuid=identity[:-1] + "8")):
            with self.subTest(disk=bad), self.assertRaisesRegex(ValueError, "root UUID"):
                write(path, bad)
                audit.check_emulation(self.root, [self.row], "zip", profile="arch-minimal")

    def test_final_tree_and_lab_must_report_the_same_loaded_images(self):
        row = self.row
        proof = dict(emulation=[row], payload_sha256="zip", lab={"board": "j473"})
        receipt = dict(profiles={"sample": dict(first_start=proof)})
        args = ["sample=" + str(self.root)]
        (self.root / "lab").mkdir()
        write(self.root / "lab/before.json", dict(plan=self.grub_plan))
        with patch.object(audit, "check_coverage"), patch.object(audit, "check_lab") as lab:
            lab.return_value = row["uboot_sha256"], "2" * 64, "3" * 64, self.command
            audit.check_sources(receipt, args)
            self.assertNotIn("metadata_sha256", proof)
            lab.assert_called_once_with(self.root / "lab", proof["lab"],
                                        image_root=audit.read(self.root / "chain/disk.json")["root_uuid"], model=self.root)
            for i in range(4):
                values = [row["uboot_sha256"], "2" * 64, "3" * 64, self.command]
                values[i] = "changed"
                lab.return_value = tuple(values)
                with self.subTest(index=i), self.assertRaisesRegex(ValueError, "lab and model"):
                    audit.check_sources(receipt, args)
        (self.files[3].parent / "linux.dtb").write_bytes(b"wrong guest FDT")
        with self.assertRaisesRegex(ValueError, "Linux handoff"):
            audit.check_emulation(self.root, [row], "zip")

    def test_prestart_matches_signed_and_digest_only_layouts(self):
        from tools.firststart import prestart
        layout = dict(esp_blocks=131072, metadata_sha256="a" * 64, catalog_sha256="b" * 64)
        disk = dict(boot_size=8192, boot_img_sha256="c" * 64, menu="grub", root_uuid="root",
                    payload_sha256="zip")
        write(self.root / "chain/disk.json", disk)
        write(self.root / "chain/chain.json", dict(emulation=[]))
        model = self.root / "delivery.json"
        model.unlink(missing_ok=True)
        # An empty chain means layout validation succeeded but there is no selection.
        plan = dict(disk, **layout)
        with self.assertRaisesRegex(ValueError, "no unique guest"):
            prestart.selection(self.root, plan, "test")
        write(model, dict(layout, payload_sha256="zip"))
        with self.assertRaisesRegex(ValueError, "missing signed installer"):
            prestart.selection(self.root, disk, "test")
        for key in (*layout, "root_uuid", "boot_size", "payload_sha256"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "different model|model and lab|prestart needs"):
                prestart.selection(self.root, dict(plan, **{key: "changed"}), "test")

    def test_signed_fixed_serial_matches_disk_and_trial(self):
        layout = dict(esp_blocks=131072, metadata_sha256="a" * 64, catalog_sha256="b" * 64)
        disk = dict(boot_size=8192, boot_img_sha256="c" * 64)
        before = dict(esp_bytes="536870912")
        folder = self.root / "lab"
        folder.mkdir()
        serial = "ABCD-1234"
        write(folder / "after.json", dict(after=before))
        plan = dict(layout, **disk, fixed_esp_serial=serial)
        write(folder / "before.json", dict(before=before, plan=plan))
        write(self.root / "chain/disk.json", dict(disk, esp_serial=serial))
        model = dict(layout, fixed_esp_serial=serial)
        self.assertEqual(audit.check_layout(self.root, model), plan["metadata_sha256"])
        with self.assertRaisesRegex(ValueError, "serial"):
            audit.check_layout(self.root, layout)
        write(self.root / "chain/disk.json", dict(disk, esp_serial="ABCD-5678"))
        with self.assertRaisesRegex(ValueError, "serial"):
            audit.check_layout(self.root, model)

    def test_signed_layout_matches_lab_plan_and_actual_esp_survives_return(self):
        layout = dict(esp_blocks=128000, metadata_sha256="a" * 64, catalog_sha256="b" * 64)
        disk = dict(esp_blocks=128000, boot_size=8192, boot_img_sha256="c" * 64)
        plan = {**layout, **disk}
        before = dict(esp_bytes="536870912")
        folder = self.root / "lab"
        folder.mkdir()
        write(self.root / "chain/disk.json", disk)
        write(folder / "before.json", dict(before=before, plan=plan))
        write(folder / "after.json", dict(after=before))
        self.assertEqual(audit.check_layout(self.root, layout), plan["metadata_sha256"])
        for bad in ("bad", "A" * 64, 1):
            write(folder / "before.json", dict(before=before, plan=dict(plan, metadata_sha256=bad)))
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "installer metadata digest"):
                audit.check_layout(self.root, dict(layout, metadata_sha256=bad))
        write(folder / "before.json", dict(before=before, plan=plan))
        for missing in layout:
            partial = {k: v for k, v in layout.items() if k != missing}
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "installer"):
                audit.check_layout(self.root, partial)
        for k in plan:
            write(folder / "before.json", dict(before=before, plan=dict(plan, **{k: None})))
            with self.subTest(k=k), self.assertRaisesRegex(ValueError, "installer"):
                audit.check_layout(self.root, layout)
        write(folder / "before.json", dict(before=before, plan=plan))
        for size in (None, "524288000", "unavailable"):
            write(folder / "after.json", dict(after=dict(esp_bytes=size)))
            with self.subTest(size=size), self.assertRaisesRegex(ValueError, "lab ESP size"):
                audit.check_layout(self.root, layout)

    def test_default_model_must_match_signed_trial_even_without_model_metadata(self):
        proof = dict(emulation=[self.row], payload_sha256="zip", lab={"board": "j473"})
        source = dict(profile="sample", repository="repo", tag="build", payload_sha256="zip")
        entry = dict(first_start=proof, repository="repo", tag="build")
        receipt = dict(profiles={"sample": entry})
        args = ["sample=" + str(self.root)]
        disk = audit.read(self.root / "chain/disk.json")
        disk["boot_img_sha256"] = "c" * 64
        write(self.root / "chain/disk.json", disk)
        plan = dict(self.grub_plan, catalog_sha256="b" * 64, metadata_sha256="a" * 64,
                    boot_size=disk["boot_size"], boot_img_sha256=disk["boot_img_sha256"])
        folder = self.root / "lab"
        folder.mkdir()
        capacity = dict(esp_bytes="536870912")
        write(folder / "after.json", dict(after=capacity))
        for catalog in (None, plan["catalog_sha256"]):
            if catalog:
                write(self.root / "delivery.json", dict(source, catalog_sha256=catalog))
            for old in (plan, dict(plan, esp_blocks=128000)):
                write(folder / "before.json", dict(plan=old, before=capacity))
                with self.subTest(catalog=catalog, plan=old), self.assertRaisesRegex(ValueError, "installer"):
                    audit.check_sources(receipt, args)
        write(folder / "before.json", dict(plan=dict(plan, esp_blocks=131072), before=capacity))
        with patch.object(audit, "check_coverage"), patch.object(audit, "check_lab") as lab:
            lab.return_value = self.row["uboot_sha256"], "2" * 64, "3" * 64, self.command
            audit.check_sources(receipt, args)
            out = self.root / "receipt.json"
            audit.export(out, receipt, args)
            exported = audit.read(out)["profiles"]["sample"]["first_start"]
            self.assertEqual(exported["metadata_sha256"], plan["metadata_sha256"])
            self.assertNotIn("catalog_sha256", exported)
        write(self.root / "delivery.json", dict(source, catalog_sha256="e" * 64))
        with self.assertRaisesRegex(ValueError, "installer"):
            audit.check_sources(receipt, args)

    def test_reviewed_export_needs_catalog_and_installer_evidence(self):
        args = ["sample=" + str(self.root)]
        proof = dict(emulation=[self.row], payload_sha256="zip", lab={"board": "j473"})
        entry = dict(first_start=proof, repository="repo", tag="build", testing_catalog_sha256="b"*64)
        receipt = dict(profiles={"sample": entry})
        manifest = dict(profile="sample", repository="repo", tag="build", payload_sha256="zip",
                        catalog_sha256="a"*64, models=1, parts=2)
        out = self.root / "out.json"
        source = self.root / "delivery.json"
        (self.root / "lab").mkdir()
        write(self.root / "lab/before.json", dict(plan=self.grub_plan))
        with self.assertRaisesRegex(ValueError, "delivery.json"):
            audit.export(out, receipt, args, reviewed=True)
        for changed in (dict(catalog_sha256="x"), dict(models=2), dict(models=True), dict(parts=0),
                        dict(parts=False), dict(tag="other"), dict(repository="other"),
                        dict(profile="other"), dict(payload_sha256="other"), dict(scope="diagnostic only")):
            with self.subTest(changed=changed):
                write(source, dict(manifest, **changed))
                with self.assertRaisesRegex(ValueError, "delivery|catalog"):
                    audit.export(out, receipt, args, reviewed=True)
                self.assertFalse(out.exists())
        write(source, manifest)
        self.assertEqual(audit.check_delivery(self.root, "sample", entry, reviewed=True), manifest)
        with self.assertRaisesRegex(ValueError, "installer trial"):
            audit.export(out, receipt, args, reviewed=True)
        self.assertFalse(out.exists())

    def test_only_signed_refresh_can_use_the_metadata_tag_for_the_same_zip(self):
        proof = dict(emulation=[self.row], payload_sha256="zip", lab={"board": "j473"})
        entry = dict(first_start=proof, repository="repo", tag="build-models65")
        receipt = dict(profiles={"sample": entry})
        source = dict(profile="sample", repository="repo", tag="build", payload_sha256="zip")
        args = ["sample=" + str(self.root)]
        (self.root / "lab").mkdir()
        write(self.root / "lab/before.json", dict(plan=self.grub_plan))
        with patch.object(audit, "check_coverage"), patch.object(audit, "check_lab") as lab:
            lab.return_value = self.row["uboot_sha256"], "2" * 64, "3" * 64, self.command
            for tag in (None, "other", "other-models65"):
                write(self.root / "delivery.json", dict(source, metadata_tag=tag))
                with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "signed delivery"):
                    audit.check_sources(receipt, args)
            write(self.root / "delivery.json", dict(source, metadata_tag="build-models65"))
            audit.check_sources(receipt, args)
            entry["tag"] = "build"
            audit.check_sources(receipt, args)

    def test_raw_firmware_lines_are_required_and_diagnostics_excluded(self):
        source, log = self.files[:2]
        first = audit.read(source)
        # Older Stage 2 records have only the raw log.
        first.pop("stage1_run")
        first.pop("firmware")
        valid = dict(system_label="1.2", os_label="1.1", iboot1="mBoot-1.2", iboot2="mBoot-1.1")
        raw = log.read_bytes()
        disk = audit.read(self.root / "chain/disk.json")
        for text, changes in (
            (raw, dict(firmware=valid)),
            (raw, dict(firmware=dict(valid, iboot1="mBoot-1.1"))),
            (raw, dict(system_iboot_override="mBoot-1.2")),
            (raw, dict(baseline_adt_sha256="adt")),
            (raw.splitlines()[0], {}),
        ):
            with self.subTest(changes=changes):
                log.write_bytes(text)
                stage = dict(first, log_sha256=matrix.digest(log), **changes)
                write(source, stage)
                logs = "".join(matrix.digest(p) for p in self.files[:4])
                row = dict(self.row, log_sha256=hashlib.sha256(logs.encode()).hexdigest())
                write(self.files[-1], row)
                if changes == dict(firmware=valid):
                    audit.check_record(self.root, stage, row, disk)
                else:
                    with self.assertRaisesRegex(ValueError, "firmware"):
                        audit.check_record(self.root, stage, row, disk)

    def test_export_compares_recorded_firmware_with_retained_handoff(self):
        source = self.files[0]
        tree = source.with_suffix("") / "handoff.dtb"
        tree.write_bytes(chosen_tree(**{"aurora,iboot1-version": b"mBoot-1.3\0",
                                        "asahi,iboot1-version": b"mBoot-1.3\0"}))
        stage = dict(audit.read(source), handoff_sha256=matrix.digest(tree))
        write(source, stage)
        logs = "".join(matrix.digest(p) for p in self.files[:4])
        row = dict(self.row, handoff_sha256=stage["handoff_sha256"],
                   log_sha256=hashlib.sha256(logs.encode()).hexdigest())
        write(self.files[-1], row)
        disk = audit.read(self.root / "chain/disk.json")
        with self.assertRaisesRegex(ValueError, "iboot1-version"):
            audit.check_record(self.root, stage, row, disk)

    def test_stage2_only_does_not_qualify_for_export(self):
        source = self.files[0]
        stage = audit.read(source)
        del stage["stage1_run"]
        write(source, stage)
        write(source.parent / "matrix.json", dict(status="PASS", rows=[stage]))
        logs = "".join(matrix.digest(p) for p in self.files[:4])
        row = dict(self.row, log_sha256=hashlib.sha256(logs.encode()).hexdigest())
        write(self.files[-1], row)
        write(self.root / "chain/chain.json", dict(status="pass", payload_sha256="zip",
                                                   kernel_release="test", emulation=[row]))
        with self.assertRaisesRegex(ValueError, "direct Stage 1"):
            audit.check_emulation(self.root, [row], "zip")

    def test_export_compares_model_summary_to_raw_measurements(self):
        for key, bad in (("stage1_template_sha256", None), ("stage1_template_sha256", "9"*64),
                         ("linux_cpu_count", 10), ("linux_cpu_count", 8.0), ("linux_cpu_count", None)):
            row = dict(self.row, **{key: bad})
            write(self.files[-1], row)
            write(self.root / "chain/chain.json", dict(status="pass", payload_sha256="zip",
                                                       kernel_release="test", emulation=[row]))
            with self.subTest(key=key, bad=bad), self.assertRaisesRegex(ValueError, "Stage 1|CPU count"):
                audit.check_emulation(self.root, [row], "zip")

    def test_changed_disk_or_summary_is_rejected(self):
        for path, changes in (
            ("chain/disk.json", dict(menu="limine")),
            ("chain/chain.json", dict(status="fail")),
            ("matrix/matrix.json", dict(status="FAIL")),
            ("chain/disk.json", dict(stage1_version="other")),
            ("chain/disk.json", dict(esp_partuuid="other")),
        ):
            source = self.root / path
            original = audit.read(source)
            with self.subTest(path=path, changes=changes), self.assertRaises(ValueError):
                write(source, {**original, **changes})
                audit.check_emulation(self.root, [self.row], "zip")
            write(source, original)

    def test_delivery_tag_must_match_the_original_qa_profile(self):
        write(self.root / "delivery.json", dict(profile="profile", repository="repo", tag="old", payload_sha256="zip"))
        receipt = dict(profiles={"profile": dict(repository="repo", tag="new", first_start=dict(payload_sha256="zip"))})
        with self.assertRaisesRegex(ValueError, "signed delivery"):
            audit.check_sources(receipt, ["profile=" + str(self.root)])


class ObserverAuditTests(unittest.TestCase):
    def test_require_esp_cleanup_for_this_trial_boot_and_log(self):
        from tools.firststart import test_lab

        fixture = test_lab.LabTests("test_only_a_completed_trial_earns_a_receipt")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        test_lab.lab.run(fixture.args)
        root = fixture.args.out
        row = audit.read(root / "lab.json")
        record = root / "esp-clean"
        original = record.read_bytes()
        audit.check_lab(root, row)
        for digest in (None, "1" * 64):
            with self.assertRaisesRegex(ValueError, "ESP cleanup digest"):
                audit.check_lab(root, dict(row, esp_clean_sha256=digest))
        record.unlink()
        with self.assertRaisesRegex(ValueError, "ESP cleanup"):
            audit.check_lab(root, row)
        copy = root / "other"
        copy.write_bytes(original)
        record.symlink_to(copy)
        with self.assertRaisesRegex(ValueError, "ESP cleanup"):
            audit.check_lab(root, row)
        record.unlink()
        for invalid in (b"", original[:-1], original + original, original[:-1] + b"\r\n",
                        *(original.replace(token, b"stale") for token in original.split())):
            record.write_bytes(invalid)
            with self.subTest(record=invalid), self.assertRaisesRegex(ValueError, "ESP cleanup"):
                audit.check_lab(root, row)

    def test_recheck_install_id_transition_from_the_private_journal(self):
        from tools.firststart import test_lab

        fixture = test_lab.LabTests("test_only_a_completed_trial_earns_a_receipt")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        test_lab.lab.run(fixture.args)
        root = fixture.args.out
        row = audit.read(root / "lab.json")
        saved = audit.read(root / "before.json")
        result = audit.read(root / "after.json")
        before = saved["before"]
        plan = saved["plan"]
        audit.check_lab(root, row)
        for uuid in (before["BOOT_uuid"], before["ROOT_uuid"], plan["installed"]["ROOT_uuid"], "unknown"):
            plan["installed"]["BOOT_uuid"] = result["after"]["BOOT_uuid"] = uuid
            write(root / "before.json", saved)
            write(root / "after.json", result)
            with self.subTest(uuid=uuid), self.assertRaisesRegex(ValueError, "fresh installer UUIDs"):
                audit.check_lab(root, row)

    def test_pair_against_original_uuid_before_install_ids_rotation(self):
        from tools.firststart import test_lab

        fixture = test_lab.LabTests("test_only_a_completed_trial_earns_a_receipt")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        test_lab.lab.run(fixture.args)
        root = fixture.args.out
        row = audit.read(root / "lab.json")
        plan = audit.read(root / "before.json")["plan"]
        self.assertNotEqual(plan["root_uuid"], plan["installed"]["ROOT_uuid"])
        audit.check_lab(root, row, image_root=plan["root_uuid"])
        for change in (dict(root_type="ext4"), dict(root_path="/home"), dict(root_path=None)):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "observed root mount"):
                audit.check_lab(root, row | change, image_root=plan["root_uuid"])
        for other in (plan["installed"]["ROOT_uuid"], plan["boot_uuid"]):
            with self.subTest(other=other), self.assertRaisesRegex(ValueError, "original root"):
                audit.check_lab(root, row, image_root=other)

    def test_controller_must_complete_this_board_and_nonce_without_recovery(self):
        from tools.firststart import test_lab

        fixture = test_lab.LabTests("test_only_a_completed_trial_earns_a_receipt")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        test_lab.lab.run(fixture.args)
        root = fixture.args.out
        row = audit.read(root / "lab.json")
        saved = audit.read(root / "before.json")
        returned = audit.read(root / "after.json")
        controller = returned["controller"]
        for changed in (None, dict(controller, sha256="a" * 64),
                        {k: v for k, v in controller.items() if k not in ("prepare", "launch")},
                        dict(controller, prepare="prepare j615 1234567890abcdef"),
                        dict(controller, launch="launch j473 ffffffffffffffff"),
                        dict(controller, completion="cancel j473 1234567890abcdef"),
                        dict(controller, completion="complete j615 1234567890abcdef"),
                        dict(controller, idle="idle j473 ffffffffffffffff")):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                write(root / "after.json", dict(returned, controller=changed))
                audit.check_lab(root, row)
        write(root / "after.json", returned)
        write(root / "before.json", dict(saved, controller_sha256=None))
        with self.assertRaisesRegex(ValueError, "controller"):
            audit.check_lab(root, row)
        write(root / "before.json", saved)
        write(root / "abnormal.json", {})
        with self.assertRaises(ValueError):
            audit.check_lab(root, row)

    def test_spent_boot_and_original_guest_log_required(self):
        from tools.firststart import test_lab

        fixture = test_lab.LabTests("test_only_a_completed_trial_earns_a_receipt")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        test_lab.lab.run(fixture.args)
        root = fixture.args.out
        row = audit.read(root / "lab.json")
        audit.check_lab(root, row)
        returned = audit.read(root / "after.json")
        changed = dict(returned["after"], boot_selection_sha256="a"*64)
        write(root / "after.json", dict(returned, after=changed))
        with self.assertRaisesRegex(ValueError, "saved host"):
            audit.check_lab(root, row)
        write(root / "after.json", dict(returned, marker="armed"))
        with self.assertRaisesRegex(ValueError, "saved host"):
            audit.check_lab(root, row)
        write(root / "after.json", returned)
        (root / "guest.log").write_text("replaced")
        with self.assertRaisesRegex(ValueError, "log changed"):
            audit.check_lab(root, row)
