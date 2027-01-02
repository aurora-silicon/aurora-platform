# SPDX-License-Identifier: MIT
"""Offline tests for the FWABI adapter, including synthetic J700 handoffs."""

import argparse
import gzip
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import matrix, stage2
else:
    import matrix
    import stage2


def image_parts(board):
    label = b"apple," + board + b"\0"
    tree = struct.pack(">IIII", 0xD00DFEED, 64 + len(label), 40, 56) + bytes(48) + label
    uboot = bytes(56) + b"ARMd" + bytes(4) + b"U-Boot 2026\0"
    return tree, uboot


def cell(n):
    return n.to_bytes(4, "big")


def j700(active, reader, tunables=True):
    def node(**props):
        return {"p": props}

    yield "codec", node(compatible=b"apple,t8140-ave\0", reg=bytes(8),
                        iommus=cell(1) + cell(0) + cell(2) + cell(0)), active
    yield "fingerprint", node(compatible=b"apple,mesa-fingerprint\0"), reader
    for ref in (1, 2):
        props = {"phandle": cell(ref), "#iommu-cells": cell(1)}
        if tunables:
            props["apple,tunable"] = bytes(12)
        yield "dart", node(**props), active


class Stage2Tests(unittest.TestCase):
    def test_loader_must_include_requested_tree_and_complete_uboot(self):
        tree, raw = image_parts(b"j999")
        payload = b"prefix" + tree + gzip.compress(raw)
        self.assertEqual(stage2.payload(payload, "j999"), ([tree], raw))
        for bad in (payload[:-1], payload.replace(b"j999", b"j111"), tree,
                    tree + gzip.compress(b"U-Boot 2026")):
            with self.assertRaises(ValueError):
                stage2.payload(bad, "j999")

    def test_profile_specific_tree_must_match_cpu_measurement(self):
        t, u = image_parts(b"j999")
        other = t + b"\0"
        trees, _ = stage2.payload(t + t + gzip.compress(u), "j999")
        self.assertEqual(trees, [t, t])
        line = f"secboot: dtb measured {len(t):#x} bytes sha256 {stage2.sha(t)[:16]}..."
        self.assertEqual(stage2.measured_tree([other, t], line), stage2.sha(t))
        for log in (line * 2, "", line.replace("dtb measured", "kernel measured")):
            with self.assertRaises(ValueError):
                stage2.measured_tree([other, t], log)
        with self.assertRaises(ValueError):
            stage2.measured_tree([other], line)

    def test_reader_is_independent_from_encoder(self):
        for reader in ("reader", "noreader"):
            for encoder in ("ave", "ave1"):
                row = stage2.j700_diagnostics(j700(True, reader == "reader"), 0, reader, encoder)
                self.assertEqual(row["active_encoder_darts"], 2)
                self.assertEqual(row["encoder_dart_tunables"], [1, 1])
                self.assertEqual(bool(row["regressions"]), encoder == "ave1")
        off = stage2.j700_diagnostics(j700(False, False), 0, "noreader", "ave1")
        self.assertEqual(off["active_encoder_darts"], 0)
        self.assertEqual(off["regressions"], [])
        still_on = stage2.j700_diagnostics(j700(True, False, False), 0, "noreader", "ave1")
        self.assertIn("j700-ave1-not-disabled", still_on["regressions"])
        both_off = stage2.j700_diagnostics(j700(False, True), 0, "reader", "ave")
        self.assertIn("j700-working-encoder-disabled", both_off["regressions"])

    def test_mismatched_and_missing_devices(self):
        nodes = list(j700(True, True))[:-1]
        row = stage2.j700_diagnostics(nodes, 0, "noreader", "ave")
        self.assertIn("reader-mismatch", row["regressions"])
        self.assertIn("unresolved-encoder-dart", row["regressions"])
        self.assertIn("encoder-dart-state-mismatch", row["regressions"])

    def test_stage1_variables_are_a_tail_only(self):
        self.assertEqual(stage2.Handoff(b"", {}).payload(), b"")
        value = {"aurora,aura-stage1-version": "test"}
        self.assertEqual(stage2.Handoff(b"", value).payload(), b"chosen.aurora,aura-stage1-version=test\n")

    def test_observer_requires_exact_uboot_and_execution_after_entry(self):
        captured, reasons, state = [], [], {}
        image = bytes(64) + b"U-Boot 2026"
        fdt = struct.pack(">II", 0xD00DFEED, 128)
        base = 2 << 20

        class CPU:
            blob = image

            def hook_add(self, hook, callback):
                captured.append(callback)

            def mem_read(self, addr, size):
                if addr == base:
                    return self.blob[:size]
                return fdt[addr:addr + size]

        cpu = CPU()
        handoff = stage2.Handoff(image, {})
        with patch.dict("sys.modules", unicorn=type("Hook", (), {"UC_HOOK_BLOCK": 1})):
            handoff.install(lambda name, start: start(), None, lambda _: 0, cpu,
                            None, {}, state, None, reasons.append)
        block = captured[0]
        cpu.blob = bytes(len(image))
        block(cpu, base, 4, None)
        self.assertEqual(reasons.pop(), "U-Boot differs at entry")
        cpu.blob = image
        block(cpu, base, 4, None)
        self.assertFalse(reasons)
        block(cpu, base + 4, 4, None)
        self.assertEqual(reasons, ["U-Boot entered"])

    def test_matrix_requires_unique_supported_boards(self):
        rows = matrix.cases({"schema_version": 1, "supported": ["apple,j999", "apple,j700"]})
        self.assertEqual(len(rows), 5)
        self.assertEqual(len({(r["reader"], r["encoder"]) for r in rows if "reader" in r}), 4)
        for supported in ([], ["apple,j700", "apple,j700"], ["apple,../wrong"]):
            with self.assertRaises(ValueError):
                matrix.cases({"schema_version": 1, "supported": supported})

    def test_empty_stage2_output_reports_input_error_without_copying_the_trace(self):
        for message, expected in [(b"wrong symbol map for test, supply matching --symbols", "symbol mismatch"),
                                  (b"other error", "no Stage 2 report, exit 1")]:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                case = dict(board="j999", cpu_variant="6c-5g")
                args = argparse.Namespace(out=out, fwabi=out, esp_partuuid=None, symbols=None)

                def failed(cmd, **kwargs):
                    kwargs["stderr"].write(b"private trace " * 300 + message)
                    return argparse.Namespace(returncode=1, stdout=b"")

                with patch.object(matrix.subprocess, "run", side_effect=failed):
                    result = matrix.run(args, case, out / "boot.bin", "boot", "raw")
                self.assertEqual(result["status"], "FAIL")
                self.assertIn(expected, result["error"])
                self.assertNotIn("private trace", result["error"])
                self.assertIn(matrix.key_for(case) + ".err", result["error"])

    def test_pre_uboot_stop_records_stage2_log_digest(self):
        for outcome in ("reboot", "proxy (no next stage)"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                case = dict(board="j999", cpu_variant="6c-5g")
                folder = out / matrix.key_for(case)
                folder.mkdir()
                (folder / "stage2.log").write_bytes(outcome.encode())
                args = argparse.Namespace(out=out, fwabi=out, esp_partuuid=None, symbols=None)
                with patch.object(matrix.subprocess, "run") as run:
                    run.return_value.returncode = 1
                    run.return_value.stdout = json.dumps({"outcome": outcome})
                    result = matrix.run(args, case, out / "boot.bin", "boot", "raw")
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["error"], "emulation did not reach U-Boot")
                self.assertEqual(result["log_sha256"], stage2.sha(outcome.encode()))
                self.assertEqual(json.loads(folder.with_suffix(".json").read_text()), result)

    def test_green_handoff_alone_cannot_hide_regression_or_wrong_identity(self):
        case = dict(board="j700", reader="reader", encoder="ave1", variant="6c-5g")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            folder = out / "j700-reader-ave1-6c-5g"
            folder.mkdir()
            for name in ("stage2.log", "u-boot.bin", "handoff.dtb"):
                (folder / name).write_bytes(name.encode())
            args = argparse.Namespace(out=out, fwabi=out, esp_partuuid=None, symbols=None)
            expected = stage2.sha(b"boot")
            raw = stage2.sha(b"raw")
            record = dict(case, boot_sha256=expected, raw_adt_sha256=raw,
                          scope="fwabi-uboot-entry", outcome="U-Boot entered",
                          uboot_sha256=stage2.sha(b"u-boot.bin"),
                          handoff_sha256=stage2.sha(b"handoff.dtb"),
                          adt_sha256=stage2.sha(b"adt"), first_branch=100,
                          entry=4, regressions=[])
            for change in ({}, {"regressions": ["unsafe"]}, {"raw_adt_sha256": expected},
                           {"boot_sha256": raw}, {"reader": "noreader"},
                           {"uboot_sha256": raw}, {"handoff_sha256": raw}):
                with self.subTest(change=change), patch.object(matrix.subprocess, "run") as run:
                    run.return_value.returncode = 0
                    run.return_value.stdout = json.dumps({**record, **change})
                    result = matrix.run(args, dict(board="j700", reader="reader", encoder="ave1",
                                                   cpu_variant="6c-5g"), out / "boot.bin", expected, raw)
                    self.assertEqual(result["status"], "FAIL" if change else "PASS")
                    self.assertEqual(result["variant"], "reader-ave1")
                    (out / "j700-reader-ave1-6c-5g.err").unlink()

    def test_missing_or_mismatched_ctxr_cannot_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            esp = Path(tmp)
            (esp / "m1n1").mkdir()
            with self.assertRaises(ValueError):
                matrix.boot_file(esp, "j999", False)
            path = esp / "m1n1/boot-j999.bin"
            path.write_bytes(b"plain")
            with self.assertRaises(ValueError):
                matrix.boot_file(esp, "j999", True)
            alias = esp / "m1n1/boot-ctxr-j999.bin"
            alias.write_bytes(b"different")
            with self.assertRaises(ValueError):
                matrix.boot_file(esp, "j999", False)
            alias.write_bytes(path.read_bytes())
            self.assertEqual(matrix.boot_file(esp, "j999", True), (path, stage2.sha(b"plain")))


class FirmwareTests(unittest.TestCase):
    def setUp(self):
        self.log = ("[  0.000390] OS FW version: 1.2 (mBoot-1.2.3)\n"
                    "[  0.000400] System FW version: unknown (iBoot-3.4.5)\n")
        self.props = {"aurora,system-fw-version": b"unknown\0", "aurora,os-fw-version": b"1.2\0",
                      "aurora,iboot1-version": b"iBoot-3.4.5\0", "aurora,iboot2-version": b"mBoot-1.2.3\0"}

    def test_unknown_system_label_retains_raw_version(self):
        expected = dict(system_label="unknown", os_label="1.2", iboot1="iBoot-3.4.5", iboot2="mBoot-1.2.3")
        self.assertEqual(stage2.firmware_pair(self.log, self.props), expected)
        self.assertEqual(stage2.firmware_pair(self.log), expected)
        legacy = {k.replace("aurora,", "asahi,"): v for k, v in self.props.items()}
        self.assertEqual(stage2.firmware_pair(self.log, legacy), expected)
        self.assertEqual(stage2.firmware_pair(self.log, {**self.props, **legacy}), expected)

    def test_missing_duplicate_and_disagreeing_measurements_fail(self):
        for log in ("", self.log.splitlines()[0], self.log * 2, self.log.replace("iBoot-3.4.5", "unknown")):
            with self.subTest(log=log), self.assertRaises(ValueError):
                stage2.firmware_pair(log, self.props)
        for key in self.props:
            with self.subTest(key=key), self.assertRaises(ValueError):
                stage2.firmware_pair(self.log, {k: v for k, v in self.props.items() if k != key})
            with self.subTest(key=key), self.assertRaises(ValueError):
                stage2.firmware_pair(self.log, {**self.props, key.replace("aurora,", "asahi,"): b"other\0"})

    def test_direct_version_diagnostic_requires_indexed_board_and_esp(self):
        opts = ["--board", "j999", "--boot", "boot.bin", "--fwabi", "proof", "--out", "case",
                "--system-iboot", "mBoot-3.4.5", "--stage1-symbols", "loader"]
        esp = ["--esp-partuuid", "12345678-0000-1111-2222-333344445555"]
        args = stage2.parse_args(opts + esp)
        self.assertEqual(args.system_iboot, "mBoot-3.4.5")
        self.assertEqual(args.stage1_symbols, Path("loader"))
        for extra in ([], esp + ["--adt", "other"]):
            with self.subTest(extra=extra), patch("sys.stderr"), self.assertRaises(SystemExit):
                stage2.parse_args(opts + extra)

    def test_diagnostic_changes_only_system_input_within_its_slot(self):
        props = {"firmware-version": b"mBoot-1.2.3\0", "system-firmware-version": b"mBoot-3.4.5\0"}
        for value in ("", "unknown", "1.2", "iBoot-3.4\n", "mBoot-3.4.567"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                stage2.set_system_version(props, value)
        stage2.set_system_version(props, "mBoot-4.5")
        self.assertEqual(props, {"firmware-version": b"mBoot-1.2.3\0", "system-firmware-version": b"mBoot-4.5\0\0\0"})


if __name__ == "__main__":
    unittest.main()
