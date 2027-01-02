# SPDX-License-Identifier: MIT
from pathlib import Path
from types import SimpleNamespace
import runpy
import unittest
from unittest.mock import patch

watch = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                           "power/aurora-lid-guard"))["watch"]


class LidGuard(unittest.TestCase):
    def simulate(self, changes=None, maximum=5200):
        now = 0
        calls = []

        def sleep(seconds):
            nonlocal now
            now += seconds
            self.assertLess(now, 300)

        def run(args, **kwargs):
            if args[0] == "systemctl":
                calls.append((now, args))
                return
            self.assertEqual(args[0], "busctl")
            values = ["b true", "b false", "b false", "b false"]
            if changes and now >= changes[0] and changes[1] < 4:
                values[changes[1]] = changes[2]
            return SimpleNamespace(stdout="\n".join(values))

        def read(path):
            if path.name == "fail":
                return str(100 + min(maximum, now // 15))
            return str(int(bool(changes and changes[1] == 4 and now >= changes[0])))

        with patch("subprocess.run", run), patch("time.sleep", sleep), \
                patch("time.monotonic", lambda: now), patch.object(Path, "read_text", read):
            watch()
        return calls

    def test_failure_storm(self):
        self.assertEqual(self.simulate(), [
            (135, ["systemctl", "--check-inhibitors=yes", "poweroff"])])

    def test_short_series(self):
        self.assertEqual(self.simulate(maximum=4), [])

    def test_cancellation(self):
        for when in [0, 30, 90, 135]:
            for prop, value in enumerate(["b false", "b true", "b true", "b true", None]):
                if prop == 4 and not when:
                    continue
                with self.subTest(when=when, prop=prop):
                    self.assertEqual(self.simulate((when, prop, value)), [])
        self.assertEqual(self.simulate((85, 0, "unknown")), [])


if __name__ == "__main__":
    unittest.main()
