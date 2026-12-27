# SPDX-License-Identifier: MIT
"""Offline report checks with synthetic failure records."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

if __package__:
    from . import report
else:
    import report


class StopReportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.key = "j999-8c-8g"
        self.case = dict(case=self.key, board="j999", cpu_variant="8c-8g", variant="default",
                         adt_sha256="tree", raw_adt_sha256="a" * 64)
        self.folder = self.root / "matrix" / self.key
        self.folder.mkdir(parents=True)
        self.chain = self.root / "chain" / self.key
        self.chain.mkdir(parents=True)

    def no_report(self):
        case = dict(board="j998", cpu_variant="4c-5g", variant="default")
        first = dict(case, case="j998-4c-5g", status="FAIL", error="private setup failure\n\tcontent")
        last = dict(case, status="fail", stages=[], menu="grub", menu_sha256="efi",
                    payload_sha256="zip", error="no image handoff")
        return first, last

    def write_two_cases(self, first, last, *, matrix_status="FAIL", chain_status="fail"):
        measured = dict(self.case, outcome="reboot", status="FAIL")
        stopped = dict(self.case, stages=[], status="fail", payload_sha256="zip")
        (self.folder.parent / "matrix.json").write_text(json.dumps(
            dict(status=matrix_status, rows=[first, measured])))
        (self.chain.parent / "chain.json").write_text(json.dumps(
            dict(status=chain_status, emulation=[last, stopped], payload_sha256="zip")))
        (self.chain.parent / "disk.json").write_text("{}")

    def test_missing_stage_report_does_not_claim_a_loader_stop(self):
        first, last = self.no_report()
        self.write_two_cases(first, last)
        for diagnose in (False, True):
            with self.subTest(diagnose=diagnose):
                _, missing, failed = report.render(self.root, diagnose=diagnose)
                self.assertEqual(missing, "j998\t1\t0\t0\t0\tFAIL\t4c-5g unmeasured (see j998-4c-5g.err)")
                self.assertIn("Stage 2 reboot", failed)

    def test_unmeasured_j700_preserves_variant_identity(self):
        first, last = self.no_report()
        first.update(board="j700", reader="noreader", encoder="ave1", variant="noreader-ave1",
                     case="j700-noreader-ave1-4c-5g")
        last.update(board="j700", variant=first["variant"])
        self.write_two_cases(first, last)
        self.assertIn("noreader-ave1-4c-5g unmeasured", list(report.render(self.root, diagnose=True))[1])
        first["variant"] = last["variant"] = "reader-ave"
        self.write_two_cases(first, last)
        with self.assertRaisesRegex(ValueError, "invalid unmeasured"):
            list(report.render(self.root, diagnose=True))

    def test_only_empty_failed_attempts_can_lack_a_stage_report(self):
        first, last = self.no_report()
        for a, b, status in [
                (dict(status="PASS"), {}, {}), ({}, dict(status="pass"), {}),
                ({}, {}, dict(matrix_status="PASS")), ({}, {}, dict(chain_status="pass")),
                (dict(error=""), {}, {}), ({}, dict(error=""), {}),
                (dict(raw_adt_sha256="a" * 64), {}, {}), (dict(adt_sha256="tree"), {}, {}),
                (dict(stage1_run={}), {}, {}), ({}, dict(kernel_release="abc"), {}),
                ({}, dict(stages=["stage2"]), {}), ({}, dict(stages=report.chain.STAGES), {}),
                (dict(board="j998\n", case="j998\n-4c-5g"), dict(board="j998\n"), {})]:
            with self.subTest(first=a, last=b, status=status):
                self.write_two_cases(dict(first, **a), dict(last, **b), **status)
                with self.assertRaisesRegex(ValueError, "invalid unmeasured"):
                    list(report.render(self.root, diagnose=True))

    def test_failed_setup_does_not_hide_a_missing_adt_on_another_case(self):
        del self.case["raw_adt_sha256"]
        self.write_two_cases(*self.no_report())
        with self.assertRaisesRegex(ValueError, "raw ADT"):
            list(report.render(self.root, diagnose=True))

    def test_report_explains_reboot_only_with_verified_log_and_io_counts(self):
        log = self.folder / "direct.log"
        log.write_bytes(b"private\nUnsupported T9999 CPU topology\n\n--- end: reboot, 1s")
        stub = dict(blocks_read=0, esp_reads=[0, 0], log_sha256=hashlib.sha256(log.read_bytes()).hexdigest())
        row = dict(self.case, stage1_run=stub, outcome="Stage 1 stopped (direct: reboot)", status="FAIL")
        last = dict(self.case, stages=[], status="fail", payload_sha256="zip")
        (self.folder.parent / "matrix.json").write_text(json.dumps(dict(rows=[row])))
        (self.chain.parent / "chain.json").write_text(json.dumps(dict(emulation=[last], payload_sha256="zip")))
        (self.chain.parent / "disk.json").write_text("{}")
        plain = list(report.render(self.root))[-1]
        detail = list(report.render(self.root, diagnose=True))[-1]
        self.assertNotIn("topology", plain)
        self.assertIn("FAIL", detail)
        self.assertNotIn("private", detail)
        self.assertIn("unsupported T9999 CPU topology", detail)
        self.assertIn("before ESP read", detail)
        stub["blocks_read"] = 1
        self.assertNotIn("before ESP", report.stop_detail(self.root, row, "reboot"))
        log.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed stop transcript"):
            list(report.render(self.root, diagnose=True))

    def test_fdt_diagnostic_requires_alias_then_failure_then_proxy(self):
        log = self.folder / "stage2.log"
        row = dict(self.case, outcome="proxy (no next stage)")
        alias = b"FDT: live RTKit: no node for alias dcpext2\n"
        failure = b"Failed to prepare FDT!\nRunning proxy...\n--- end: proxy (no next stage)"
        for data, expected in [(alias, False), (failure + alias, False), (alias + failure, True)]:
            with self.subTest(data=data):
                log.write_bytes(data)
                row["log_sha256"] = hashlib.sha256(data).hexdigest()
                self.assertEqual("missing dcpext2 alias" in report.stop_detail(self.root, row, "proxy"), expected)

    def test_halt_must_match_this_handoff_and_confirm_no_nvme_access(self):
        log = self.chain / "uboot.log"
        log.write_bytes(b"Unsupported SoC\r\nresetting ...\r\n### ERROR ### Please RESET the board ###")
        row = dict(self.case, outcome="U-Boot entered", entry=1, handoff_sha256="dt", uboot_sha256="ub")
        detail = dict(row, status="FAIL", nvme_reads=0, nvme_writes=0, menu_seen=False,
                      log_sha256=hashlib.sha256(log.read_bytes()).hexdigest())
        state = "ValueError: U-Boot halted: Unsupported SoC"
        for change in ({}, {"nvme_reads": 1}, {"nvme_writes": 1}, {"menu_seen": True}):
            with self.subTest(change=change):
                log.with_suffix(".json").write_text(json.dumps(dict(detail, **change)))
                self.assertEqual("before NVMe" in report.stop_detail(self.root, row, state), not change)
        with self.assertRaisesRegex(ValueError, "mismatched U-Boot stop"):
            report.stop_detail(self.root, dict(row, entry=2), state)
