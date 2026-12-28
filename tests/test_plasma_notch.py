"""Plasma Login starts on the notch-free picture, on Macs that have a notch."""
import os
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PlasmaNotch(unittest.TestCase):
    def run_hook(self, sysfs, saved='/nonexistent', square='0', saved_bottom='/nonexistent'):
        text = (ROOT / 'systemd/aurora-plasmalogin-notch.conf').read_text()
        command = re.search(r'^ExecStartPre=-\+(.*)$', text, re.M).group(1)
        self.assertNotIn('$$', command)
        command = command.replace('/sys/class/drm', str(sysfs))
        self.assertIn('/var/lib/aurora/control/notch', command)
        command = command.replace('/var/lib/aurora/control/notch', str(saved))
        command = command.replace('/var/lib/aurora/control/bottom', str(saved_bottom))
        return subprocess.run(shlex.split(command), capture_output=True, text=True,
                              env={**os.environ, 'AURORA_PLASMA_SQUARE_BOTTOM': square})

    def test_hides_only_the_built_in_notch(self):
        with tempfile.TemporaryDirectory() as directory:
            sysfs = Path(directory)
            for connector in ('card1-eDP-1', 'card1-HDMI-A-1'):
                (sysfs / connector).mkdir()
                (sysfs / connector / 'notch').write_text('shown\n')
            result = self.run_hook(sysfs)
            self.assertEqual((result.returncode, result.stderr), (0, ''))
            self.assertEqual((sysfs / 'card1-eDP-1/notch').read_text(), 'hidden\n')
            self.assertEqual((sysfs / 'card1-HDMI-A-1/notch').read_text(), 'shown\n')

    def test_a_saved_on_is_not_switched_off_first(self):
        with tempfile.TemporaryDirectory() as directory:
            sysfs, saved = Path(directory) / 'drm', Path(directory) / 'saved'
            (sysfs / 'card1-eDP-1').mkdir(parents=True)
            notch = sysfs / 'card1-eDP-1/notch'
            for choice, expected in (('shown\n', 'shown\n'), ('hidden\n', 'hidden\n'),
                                     ('rubbish\n', 'hidden\n'), ('', 'hidden\n')):
                notch.write_text('shown\n')
                saved.write_text(choice)
                result = self.run_hook(sysfs, saved)
                self.assertEqual((result.returncode, result.stderr), (0, ''))
                self.assertEqual(notch.read_text(), expected)

    def test_a_hidden_notch_is_not_written_again(self):
        with tempfile.TemporaryDirectory() as directory:
            sysfs = Path(directory)
            (sysfs / 'card1-eDP-1').mkdir()
            notch = sysfs / 'card1-eDP-1/notch'
            notch.write_text('hidden\n')
            os.utime(notch, (0, 0))
            result = self.run_hook(sysfs)
            self.assertEqual((result.returncode, result.stderr), (0, ''))
            self.assertEqual(notch.stat().st_mtime, 0)

    def test_the_bottom_corners_stay_unless_asked_for(self):
        text = (ROOT / 'systemd/aurora-plasmalogin-notch.conf').read_text()
        self.assertIn('\nEnvironment=AURORA_PLASMA_SQUARE_BOTTOM=0\n', text)
        with tempfile.TemporaryDirectory() as directory:
            sysfs, saved = Path(directory) / 'drm', Path(directory) / 'saved'
            (sysfs / 'card1-eDP-1').mkdir(parents=True)
            notch, bottom = (sysfs / 'card1-eDP-1' / name for name in ('notch', 'bottom_corners'))
            for square, choice, expected in (('0', '', 'shown'), ('', '', 'shown'), ('1', '', 'hidden'),
                                             ('1', 'shown', 'shown'), ('1', 'hidden', 'hidden')):
                notch.write_text('shown\n')
                bottom.write_text('shown\n')
                saved.write_text(choice + '\n')
                result = self.run_hook(sysfs, square=square, saved_bottom=saved)
                self.assertEqual((result.returncode, result.stderr), (0, ''))
                self.assertEqual((notch.read_text(), bottom.read_text()), ('hidden\n', expected + '\n'))

    def test_nothing_happens_without_a_notch(self):
        with tempfile.TemporaryDirectory() as directory:
            sysfs = Path(directory)
            (sysfs / 'card1-eDP-1').mkdir()
            result = self.run_hook(sysfs)
            self.assertEqual((result.returncode, result.stderr), (0, ''))
            self.assertEqual(list((sysfs / 'card1-eDP-1').iterdir()), [])


if __name__ == '__main__':
    unittest.main()
