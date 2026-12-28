import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "power") not in sys.path:
    sys.path.insert(0, str(ROOT / "power"))

from aurora_qos.conflict import check_conflict, detect_conflict


def _make_runner(active_rc: int, enabled_rc: int, enabled_out: str):
    def _run(cmd, **_kwargs):
        if "is-active" in cmd:
            return subprocess.CompletedProcess(cmd, active_rc, stdout="", stderr="")
        if "is-enabled" in cmd:
            return subprocess.CompletedProcess(cmd, enabled_rc, stdout=enabled_out + "\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    return _run


class ConflictTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.state_file = self.base / "omarchy-mac-focus-boost-state.json"
        self.proc = self.base / "proc"
        self.proc.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_active_service_is_conflict(self):
        rc = check_conflict(
            state_file=str(self.state_file),
            proc_root=str(self.proc),
            runner=_make_runner(active_rc=0, enabled_rc=1, enabled_out="disabled"),
            quiet=True,
        )
        self.assertEqual(rc, 1)

    def test_enabled_service_is_conflict(self):
        for state_text in ("enabled", "enabled-runtime"):
            rc = check_conflict(
                state_file=str(self.state_file),
                proc_root=str(self.proc),
                runner=_make_runner(active_rc=3, enabled_rc=0, enabled_out=state_text),
                quiet=True,
            )
            self.assertEqual(rc, 1, state_text)

    def test_disabled_masked_and_absent_are_clear(self):
        for state_text, rc_en in (("disabled", 1), ("masked", 1), ("masked-runtime", 1), ("not-found", 4), ("", 4)):
            rc = check_conflict(
                state_file=str(self.state_file),
                proc_root=str(self.proc),
                runner=_make_runner(active_rc=3, enabled_rc=rc_en, enabled_out=state_text),
                quiet=True,
            )
            self.assertEqual(rc, 0, state_text)

    def test_live_vs_stale_state_file_pid(self):
        # Live PID in /run/omarchy-mac-focus-boost-state.json -> conflict!
        (self.proc / "4321").mkdir()
        stat_fields = ["S"] + ["0"] * 18 + ["9000"] + ["0"] * 10
        (self.proc / "4321" / "stat").write_text("4321 (omarchy) " + " ".join(stat_fields) + "\n", encoding="utf-8")
        self.state_file.write_text(json.dumps({"pid": 4321, "starttime": 9000}), encoding="utf-8")

        report = detect_conflict(
            state_file=str(self.state_file),
            proc_root=str(self.proc),
            runner=_make_runner(active_rc=3, enabled_rc=1, enabled_out="disabled"),
        )
        self.assertTrue(report.has_conflict)

        # Mismatched starttime (PID reused) -> NOT a conflict!
        self.state_file.write_text(json.dumps({"pid": 4321, "starttime": 1111}), encoding="utf-8")
        report_reused = detect_conflict(
            state_file=str(self.state_file),
            proc_root=str(self.proc),
            runner=_make_runner(active_rc=3, enabled_rc=1, enabled_out="disabled"),
        )
        self.assertFalse(report_reused.has_conflict)

        # Dead PID -> NOT a conflict!
        self.state_file.write_text(json.dumps({"pid": 99999}), encoding="utf-8")
        report_dead = detect_conflict(
            state_file=str(self.state_file),
            proc_root=str(self.proc),
            runner=_make_runner(active_rc=3, enabled_rc=1, enabled_out="disabled"),
        )
        self.assertFalse(report_dead.has_conflict)


if __name__ == "__main__":
    unittest.main()
