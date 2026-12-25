"""Compressed swap on Macs with 8 GB of memory (memory/README.md)."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def settings(path):
    return [line for line in path.read_text().splitlines() if line and not line.startswith('#')]


class Zram8GBTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.stage = Path(temporary.name)
        subprocess.run(['make', '-s', 'install-memory', f'DESTDIR={cls.stage}'], cwd=ROOT, check=True)
        cls.units = cls.stage / 'usr/lib/systemd/system'
        cls.unit = settings(cls.units / 'aurora-zram-8gb.service')

    def test_only_small_memory_and_no_owner_config(self):
        self.assertIn('ConditionMemory=<=9G', self.unit)
        # The unit's copy in /run outranks the others, so it must step aside itself.
        for directory in ('/run', '/etc', '/usr/local/lib'):
            self.assertIn(f'ConditionPathExists=!{directory}/systemd/zram-generator.conf', self.unit)

    def test_runs_before_zram0_is_set_up_and_only_with_it(self):
        self.assertIn('DefaultDependencies=no', self.unit)
        self.assertIn('Before=systemd-zram-setup@zram0.service', self.unit)
        self.assertNotIn('[Install]', self.unit)
        dropin = self.units / 'systemd-zram-setup@zram0.service.d/50-aurora-zram-8gb.conf'
        self.assertEqual(settings(dropin), ['[Unit]', 'Wants=aurora-zram-8gb.service'])

    def test_copies_the_installed_configuration(self):
        command, = (line.removeprefix('ExecStart=').split() for line in self.unit if line.startswith('ExecStart='))
        self.assertEqual(command[-1], '/run/systemd/zram-generator.conf')
        installed = self.stage / command[-2].lstrip('/')
        self.assertEqual(settings(installed), ['[zram0]', 'zram-size = ram * 1.5', 'compression-algorithm = zstd'])

    @unittest.skipUnless(shutil.which('systemd-analyze'), 'needs systemd-analyze')
    def test_unit_verifies(self):
        result = subprocess.run(['systemd-analyze', 'verify', '--man=no', '--recursive-errors=no',
                                 self.units / 'aurora-zram-8gb.service'],
                                capture_output=True, text=True, env={**os.environ, 'LC_ALL': 'C'})
        self.assertEqual((result.returncode, result.stderr), (0, ''))


if __name__ == '__main__':
    unittest.main()
