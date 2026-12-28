# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the installed interface without root or physical input devices."""

from contextlib import redirect_stdout
import importlib.machinery
import importlib.util
import fcntl
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

SOURCE = Path(__file__).resolve().parents[1] / 'trackpad'


class TrackpadTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        self.root = root = Path(sandbox.name)
        loader = importlib.machinery.SourceFileLoader('click', str(SOURCE / 'aurora-trackpad-click'))
        self.app = app = importlib.util.module_from_spec(importlib.util.spec_from_loader('click', loader))
        loader.exec_module(app)
        app.DRIVERS = root / 'drivers'
        app.PARAMS = root / 'params'
        app.STATE = root / 'state'
        app.OPTIONS = root / 'modprobe.d/90-aurora-trackpad.conf'
        app.PARAMS.mkdir()
        (app.PARAMS.parent / "initstate").write_text("live")
        app.STATE.mkdir()
        app.OPTIONS.parent.mkdir()
        self.level = app.PARAMS / 'haptic_click_level'
        self.saved = app.STATE / 'level'
        self.level.write_text('medium\n')
        (app.PARAMS / 'haptic_press').write_text('Y\n')
        (app.PARAMS / 'haptic_deep_threshold').write_text('500\n')
        self.key = app.PARAMS / 'haptic_deep_keycode'
        self.key.write_text('358\n')
        self.key.chmod(0o444)
        for driver, node in [('magicmouse', 'pad:1'), ('hid-apple-mtp-haptic', 'actuator:1')]:
            path = root / 'transport' / node
            path.mkdir(parents=True)
            link = app.DRIVERS / driver / node
            link.parent.mkdir(parents=True)
            link.symlink_to(path)
        self.actuator = link
        self.caps = root / 'transport/pad:1/input/input4/capabilities'
        self.caps.mkdir(parents=True)
        (self.caps / 'abs').write_text('400000000000000\n')
        (self.caps / 'ff').write_text('8000 0\n')

    def run_cli(self, *args):
        with redirect_stdout(io.StringIO()) as output:
            self.app.main(list(args))
        return output.getvalue()

    def test_probe_is_read_only(self):
        self.assertEqual(self.run_cli(), 'medium\n')
        self.assertEqual(self.run_cli('--force'), 'info info\n')
        self.assertFalse(list(self.app.STATE.iterdir()))
        self.assertFalse(self.app.OPTIONS.exists())

    def test_the_lock_is_private_to_the_helper(self):
        # Everyone may open the state directory, so a lock on the directory
        # itself does not hold up the helper; its own lock file does.
        script = ('import fcntl, os, sys\n'
                  'fd = os.open(sys.argv[1], os.O_RDONLY)\n'
                  'try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n'
                  'except BlockingIOError: sys.exit(3)\n')
        directory = os.open(self.app.STATE, os.O_RDONLY)
        self.addCleanup(os.close, directory)
        fcntl.flock(directory, fcntl.LOCK_EX)
        blocking = self.app.fcntl.flock
        def flock(fd, operation):
            blocking(fd, operation | fcntl.LOCK_NB)
            held = subprocess.run([sys.executable, '-I', '-c', script, str(self.app.STATE / 'lock')])
            self.assertEqual(held.returncode, 3)
        with patch.object(self.app.fcntl, 'flock', flock):
            self.run_cli('firm')
        self.assertEqual(self.run_cli(), 'firm\n')
        self.assertEqual((self.app.STATE / 'lock').stat().st_mode & 0o777, 0o600)

    def test_presets_boot_and_rebind(self):
        self.run_cli('--restore')
        self.assertFalse(self.saved.exists())
        for name in ('firm', 'light', 'medium'):
            self.run_cli(name)
            self.assertEqual(self.run_cli(), name + '\n')
            self.assertEqual(self.saved.read_text(), f'.AURORA_CLICK_LEVEL={name}\n')
            self.assertEqual(self.saved.stat().st_mode & 0o777, 0o600)
            self.level.write_text('light\n' if name != 'light' else 'medium\n')
            self.run_cli('--restore')
            self.assertEqual(self.run_cli(), name + '\n')

    def test_no_untrusted_replay(self):
        for text in ('', 'firm', '.AURORA_CLICK_LEVEL=1\n',
                     '.AURORA_CLICK_LEVEL=firm\nOTHER=1\n'):
            self.saved.write_text(text)
            with self.assertRaises(ValueError):
                self.run_cli('--restore')
            self.assertEqual(self.run_cli(), 'medium\n')

    def test_unsupported_devices_and_firmware_ownership(self):
        self.saved.write_text('.AURORA_CLICK_LEVEL=firm\n')
        for path, invalid in [(self.app.PARAMS / 'haptic_press', 'N'), (self.caps / 'abs', '0'),
                              (self.caps / 'ff', '0'), (self.level, 'unknown')]:
            previous = path.read_text()
            path.write_text(invalid)
            for arg in ('firm', 'force-none', '--restore'):
                with self.assertRaises(OSError):
                    self.run_cli(arg)
            self.assertEqual(path.read_text(), invalid)
            path.write_text(previous)
        self.actuator.unlink()
        self.actuator.symlink_to(self.app.STATE)
        with self.assertRaises(OSError):
            self.run_cli('light')
        self.assertFalse(self.app.OPTIONS.exists())
        self.assertEqual(self.level.read_text(), 'medium\n')

    def test_no_raw_values_or_extra_args(self):
        for arg in ('', '1', 'Firm', 'firm\n', 'light\nOTHER=1', 'force-358',
                    'force-0', 'force-info\ninstall x', 'force-../', 'silent', 'Y'):
            with self.assertRaises(ValueError):
                self.run_cli(arg)
        with self.assertRaises(ValueError):
            self.run_cli('firm', '/tmp')
        self.assertFalse(list(self.app.STATE.iterdir()))
        self.assertFalse(self.app.OPTIONS.exists())

    def test_old_kernel(self):
        self.level.unlink()
        with self.assertRaises(FileNotFoundError):
            self.run_cli('light')
        self.assertFalse(self.level.exists())
        self.assertFalse(self.saved.exists())

    def test_failed_readback_or_save_restores_preset(self):
        self.run_cli('light')
        for failure in (patch.object(self.app, 'current', side_effect=['light', 'medium']),
                        patch.object(self.app, 'current', side_effect=['light', OSError]),
                        patch.object(self.app.os, 'replace', side_effect=OSError),
                        patch.object(self.app.os, 'fsync', side_effect=OSError),
                        patch.object(Path, 'write_text', side_effect=OSError)):
            with failure, self.assertRaises(OSError):
                self.run_cli('firm')
            self.assertEqual(self.run_cli(), 'light\n')
            self.assertEqual(set(self.app.STATE.iterdir()), {self.saved, self.app.STATE / 'lock'})
            self.assertEqual(self.saved.read_text(), '.AURORA_CLICK_LEVEL=light\n')

    def test_key_is_pending_until_module_load(self):
        live = 'info'
        for name, code in [('none', '0'), ('f13', '183'), ('info', '358')]:
            self.run_cli('force-' + name)
            self.assertEqual(self.run_cli('--force'), f'{live} {name}\n')
            self.assertEqual(self.app.OPTIONS.read_text(),
                             '# Managed by aurora-trackpad-click\n'
                             f'options hid_magicmouse haptic_deep_keycode={code}\n')
            self.assertEqual(self.app.OPTIONS.stat().st_mode & 0o777, 0o644)
            self.key.unlink()
            self.key.write_text(code + '\n')
            live = name
            self.assertEqual(self.run_cli('--force'), f'{name} {name}\n')
        self.assertFalse(self.saved.exists())

    def test_force_unavailable_leaves_level_usable(self):
        for path, value in [(self.key, '767'), (self.app.PARAMS / 'haptic_deep_threshold', '0'),
                            (self.root / 'initstate', None), (self.key, None)]:
            previous = path.read_text()
            path.unlink()
            if value is not None:
                path.write_text(value)
            for arg in ('--force', 'force-none'):
                with self.assertRaises(OSError):
                    self.run_cli(arg)
            self.run_cli('firm')
            self.assertFalse(self.app.OPTIONS.exists())
            path.write_text(previous)

    def test_force_refuses_foreign_config_and_symlinks(self):
        config = self.app.OPTIONS
        config.write_text('options hid_magicmouse haptic_press=N\n')
        with self.assertRaises(OSError):
            self.run_cli('force-f13')
        self.assertEqual(config.read_text(), 'options hid_magicmouse haptic_press=N\n')
        config.unlink()
        config.symlink_to(self.level)
        with self.assertRaises(OSError):
            self.run_cli('force-none')
        self.assertTrue(config.is_symlink())

    def test_failed_config_replace(self):
        self.run_cli('force-f13')
        with patch.object(self.app.os, 'replace', side_effect=OSError), self.assertRaises(OSError):
            self.run_cli('force-none')
        self.assertEqual(self.run_cli('--force'), 'info f13\n')
        self.assertEqual(list(self.app.OPTIONS.parent.iterdir()), [self.app.OPTIONS])

    def test_unsafe_state_directory(self):
        self.app.STATE.chmod(0o777)
        with self.assertRaises(OSError):
            self.run_cli('firm')
        self.app.STATE.rmdir()
        self.app.STATE.symlink_to(self.root)
        with self.assertRaises(OSError):
            self.run_cli('force-none')

    def test_install_and_authorization(self):
        subprocess.run(['make', '-sC', str(SOURCE), 'install', f'DESTDIR={self.root}'], check=True)
        policy = self.root / 'usr/share/polkit-1/actions/org.aurorasilicon.trackpad.policy'
        action = ET.parse(policy).find('action')
        self.assertEqual({node.tag: node.text for node in action.find('defaults')},
                         {'allow_any': 'no', 'allow_inactive': 'no', 'allow_active': 'yes'})
        helper = action.find("annotate[@key='org.freedesktop.policykit.exec.path']").text
        self.assertEqual(helper, '/usr/libexec/aurora-trackpad-click')
        self.assertEqual((self.root / helper[1:]).stat().st_mode & 0o777, 0o755)
        rules = self.root / 'usr/lib/udev/rules.d/65-aurora-trackpad-level.rules'
        self.assertIn(helper + ' --restore', rules.read_text())
        self.assertIn('ACTION=="add|bind"', rules.read_text())
        unit = self.root / 'usr/lib/systemd/system/multi-user.target.wants/aurora-trackpad-restore.service'
        self.assertIn('ExecStart=' + helper + ' --restore', unit.read_text())
