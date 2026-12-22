"""aurora-control against a fake sysfs tree and a fake pkexec."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CONTROL = ROOT / 'control'


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace('-', '_'), str(CONTROL / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    with mock.patch.object(sys, 'dont_write_bytecode', True):
        loader.exec_module(module)
    return module


class ControlTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.drm = self.root / 'drm'
        for connector in ('card1-eDP-1', 'card1-HDMI-A-1'):
            (self.drm / connector).mkdir(parents=True)
        self.notch = self.drm / 'card1-eDP-1/notch'
        self.notch.write_text('shown\n')
        self.saved = self.root / 'state/notch'
        self.cli = load('aurora-control')
        self.helper = load('aurora-control-helper')
        self.cli.NOTCH = self.helper.NOTCH = str(self.drm / 'card*-eDP-*/notch')
        self.helper.STATE = str(self.root / 'state')
        self.helper.RESTORE_WAIT = 0
        self.commands = []

    def run_main(self, module, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = module.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def control(self, *args, uid=1000, pkexec=None):
        """Run the command; pkexec is an exit code, or None to run the helper."""
        def run(command):
            self.commands.append(command)
            code = pkexec
            if code is None:
                code = self.helper.main(command[command.index(self.cli.HELPER) + 1:])
            return subprocess.CompletedProcess(command, code)
        with mock.patch.object(self.cli.subprocess, 'run', run), \
                mock.patch.object(self.cli.os, 'geteuid', return_value=uid):
            return self.run_main(self.cli, *args)

    def test_off_and_on(self):
        code, out, err = self.control('notch', 'off')
        self.assertEqual((code, err), (0, ''))
        self.assertIn('Notch: off', out)
        self.assertEqual(self.notch.read_text(), 'hidden\n')
        self.assertEqual(self.saved.read_text(), 'hidden\n')
        code, out, err = self.control('notch', 'on')
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(self.notch.read_text(), 'shown\n')
        self.assertEqual(self.saved.read_text(), 'shown\n')
        self.assertEqual(self.saved.stat().st_mode & 0o777, 0o644)
        self.assertEqual([p.name for p in self.saved.parent.iterdir()], ['notch'])

    def test_a_user_goes_through_polkit_and_root_does_not(self):
        self.control('notch', 'off')
        self.control('notch', 'off', uid=0)
        self.assertEqual(self.commands, [['pkexec', self.cli.HELPER, 'notch', 'off'],
                                         [self.cli.HELPER, 'notch', 'off']])

    def test_status_needs_no_rights(self):
        for state, text in (('shown', 'Notch: on.'), ('hidden', 'Notch: off.')):
            self.notch.write_text(state + '\n')
            code, out, _ = self.control('notch', 'status')
            self.assertEqual(code, 0)
            self.assertTrue(out.startswith(text), out)
        self.assertEqual(self.commands, [])
        self.assertFalse(self.saved.exists())

    def test_no_notch(self):
        self.notch.unlink()
        for value in ('on', 'off', 'status'):
            code, out, err = self.control('notch', value)
            self.assertEqual((code, out, err), (3, '', 'This Mac has no notch.\n'))
        self.assertEqual(self.commands, [])
        self.assertEqual(self.run_main(self.helper, 'notch', 'off')[0], 3)
        self.assertFalse(self.saved.exists())

    def test_no_rights(self):
        for refused in (126, 127):
            code, _, err = self.control('notch', 'off', pkexec=refused)
            self.assertEqual(code, 4)
            self.assertEqual(err, 'No permission. Try again with sudo.\n')
        self.assertEqual(self.notch.read_text(), 'shown\n')
        with mock.patch('builtins.open', side_effect=PermissionError(13, 'Permission denied')):
            self.assertEqual(self.run_main(self.helper, 'notch', 'off')[0], 4)
        self.assertFalse(self.saved.exists())

    def test_pkexec_is_missing(self):
        with mock.patch.object(self.cli.subprocess, 'run', side_effect=FileNotFoundError), \
                mock.patch.object(self.cli.os, 'geteuid', return_value=1000):
            code, _, err = self.run_main(self.cli, 'notch', 'off')
        self.assertEqual((code, err), (1, 'pkexec is not installed. Try again with sudo.\n'))

    def test_a_refused_change_is_not_saved(self):
        with mock.patch('builtins.open', side_effect=OSError(22, 'Invalid argument')):
            code, _, err = self.run_main(self.helper, 'notch', 'off')
        self.assertEqual(code, 1)
        self.assertIn('Invalid argument', err)
        self.assertFalse(self.saved.exists())

    def test_changed_but_not_saved_is_reported(self):
        (self.root / 'state').write_text('')
        code, _, err = self.run_main(self.helper, 'notch', 'off')
        self.assertEqual(code, 1)
        self.assertIn('not saved', err)

    def test_wrong_arguments(self):
        for args in ([], ['notch'], ['notch', 'maybe'], ['notch', 'shown'], ['notch', 'on', 'off'],
                     ['screen', 'on'], ['--nonsense']):
            code, out, err = self.control(*args)
            self.assertEqual((code, out), (2, ''), args)
            self.assertTrue(err)
        for args in ([], ['notch'], ['notch', 'shown'], ['notch', 'on', 'x'], ['restore', 'x'],
                     ['notch', '../x'], ['other', 'on']):
            self.assertEqual(self.run_main(self.helper, *args)[0], 2, args)
        self.assertEqual(self.commands, [])
        self.assertEqual(self.notch.read_text(), 'shown\n')

    def test_help_and_version(self):
        self.assertIn('notch on|off|status', self.control('--help')[1])
        self.assertEqual(self.control('--version')[:2], (0, f'aurora-control {self.cli.VERSION}\n'))

    def test_restore(self):
        self.assertEqual(self.run_main(self.helper, 'restore'), (0, '', ''))
        self.assertEqual(self.notch.read_text(), 'shown\n')
        self.saved.parent.mkdir()
        self.saved.write_text('hidden\n')
        self.assertEqual(self.run_main(self.helper, 'restore'), (0, '', ''))
        self.assertEqual(self.notch.read_text(), 'hidden\n')

    def test_restore_writes_only_a_change(self):
        self.saved.parent.mkdir()
        self.saved.write_text('hidden\n')
        with mock.patch.object(self.helper, 'apply_notch', return_value=0) as apply:
            self.notch.write_text('hidden\n')
            self.assertEqual(self.run_main(self.helper, 'restore'), (0, '', ''))
            apply.assert_not_called()
            self.notch.write_text('shown\n')
            self.assertEqual(self.run_main(self.helper, 'restore'), (0, '', ''))
            apply.assert_called_once_with('hidden')

    def test_restore_ignores_rubbish_and_other_macs(self):
        self.saved.parent.mkdir()
        for rubbish in (b'', b'on\n', b'hidden\nshown\n', b'\xff'):
            self.saved.write_bytes(rubbish)
            self.assertEqual(self.run_main(self.helper, 'restore')[0], 1)
            self.assertEqual(self.notch.read_text(), 'shown\n')
        self.saved.write_text('hidden\n')
        self.notch.unlink()
        self.assertEqual(self.run_main(self.helper, 'restore'), (0, '', ''))

    def test_external_screens_are_left_alone(self):
        other = self.drm / 'card1-HDMI-A-1/notch'
        other.write_text('shown\n')
        self.control('notch', 'off')
        self.assertEqual(other.read_text(), 'shown\n')


class InstallTest(unittest.TestCase):
    def install(self, prefix):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        subprocess.run(['make', '-s', '-C', str(ROOT), 'install-control', f'DESTDIR={directory.name}',
                        f'PREFIX={prefix}'], check=True)
        return Path(directory.name + prefix)

    def test_every_file_names_the_installed_helper(self):
        for prefix in ('/usr', '/opt/x'):
            root = self.install(prefix)
            helper = f'{prefix}/libexec/aurora/aurora-control-helper'
            self.assertTrue(os.access(root / 'libexec/aurora/aurora-control-helper', os.X_OK))
            units = root / 'lib/systemd/system'
            self.assertIn(f"HELPER = '{helper}'", (root / 'bin/aurora-control').read_text())
            self.assertIn(f'ExecStart={helper} restore', (units / 'aurora-control-restore.service').read_text())
            self.assertIn(f'ExecStartPre=-+{helper} restore',
                          (units / 'plasmalogin.service.d/zz-aurora-control.conf').read_text())
            self.assertTrue((units / 'graphical.target.wants/aurora-control-restore.service').is_file())
            policy = ET.parse(root / 'share/polkit-1/actions/org.aurorasilicon.control.policy')
            notes = {n.get('key').rsplit('.', 1)[1]: n.text for n in policy.iter('annotate')}
            self.assertEqual(notes, {'path': helper, 'argv1': 'notch'})

    def test_only_the_person_at_the_mac_needs_no_password(self):
        actions = ET.parse(CONTROL / 'org.aurorasilicon.control.policy').findall('action')
        self.assertEqual([a.get('id') for a in actions], ['org.aurorasilicon.control.notch'])
        self.assertEqual({d.tag: d.text for d in actions[0].find('defaults')},
                         {'allow_any': 'auth_admin', 'allow_inactive': 'auth_admin', 'allow_active': 'yes'})

    def test_the_plasma_drop_in_runs_after_the_one_that_hides_the_notch(self):
        root = self.install('/usr')
        subprocess.run(['make', '-s', '-C', str(ROOT), 'install-common', f'DESTDIR={root.parent}'], check=True)
        names = sorted(p.name for p in (root / 'lib/systemd/system/plasmalogin.service.d').iterdir())
        self.assertLess(names.index('aurora-notch.conf'), names.index('zz-aurora-control.conf'))


if __name__ == '__main__':
    unittest.main()
