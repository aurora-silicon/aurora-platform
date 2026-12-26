"""aurora-control against a fake sysfs tree and a fake pkexec."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import threading
import time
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


class FakeMac(unittest.TestCase):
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
        self.bottom = self.drm / 'card1-eDP-1/bottom_corners'
        self.cli = load('aurora-control')
        self.helper = load('aurora-control-helper')
        self.cli.NOTCH = self.helper.NOTCH = str(self.drm / 'card*-eDP-*/notch')
        self.cli.BOTTOM = self.helper.BOTTOM = str(self.drm / 'card*-eDP-*/bottom_corners')
        self.cli.CORNERS = str(self.drm / 'card*-eDP-*/corner_radius')
        self.session = self.root / 'gnome.desktop'
        self.session.touch()
        self.cli.DESKTOP = (str(self.root / '*.desktop'),)
        self.helper.STATE = str(self.root / 'state')
        self.helper.LOCK = str(self.root / 'lock')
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


class NotchTest(FakeMac):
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

    def test_without_a_desktop_the_text_is_about_the_console(self):
        self.assertIn('The desktop', self.control('notch', 'off')[1])
        self.session.unlink()
        for value, state in (('on', 'on, for a desktop'), ('off', 'off'), ('status', 'off')):
            code, out, _ = self.control('notch', value)
            self.assertEqual((code, out), (0, f'Notch: {state}. The text console always stays '
                                              'below the notch.\n'))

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
        with mock.patch.object(self.helper, 'apply_edge', return_value=0) as apply:
            self.notch.write_text('hidden\n')
            self.assertEqual(self.run_main(self.helper, 'restore'), (0, '', ''))
            apply.assert_not_called()
            self.notch.write_text('shown\n')
            self.assertEqual(self.run_main(self.helper, 'restore'), (0, '', ''))
            apply.assert_called_once_with([str(self.notch)], 'hidden')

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


class RectangleTest(FakeMac):
    """A Mac with a notch and rounded bottom corners."""

    def setUp(self):
        super().setUp()
        self.bottom.write_text('shown\n')
        self.saved_bottom = self.root / 'state/bottom'

    def states(self):
        return self.notch.read_text().strip(), self.bottom.read_text().strip()

    def test_every_combination(self):
        steps = ((('bottom', 'off'), ('shown', 'hidden'), 'Bottom: off.'),
                 (('notch', 'off'), ('hidden', 'hidden'), 'Notch: off.'),
                 (('bottom', 'on'), ('hidden', 'shown'), 'Bottom: on.'),
                 (('rectangle', 'on'), ('hidden', 'hidden'), 'Rectangle: on.'),
                 (('notch', 'on'), ('shown', 'hidden'), 'Notch: on.'),
                 (('rectangle', 'off'), ('shown', 'shown'), 'Rectangle: off.'))
        for args, states, text in steps:
            code, out, err = self.control(*args)
            self.assertEqual((code, err), (0, ''), args)
            self.assertTrue(out.startswith(text), out)
            self.assertEqual(self.states(), states, args)
            self.assertEqual(self.commands[-1], ['pkexec', self.cli.HELPER, *args])
            for saved, state in ((self.saved, states[0]), (self.saved_bottom, states[1])):
                if saved.exists():
                    self.assertEqual(saved.read_text().strip(), state)
        self.assertTrue(self.saved_bottom.exists())

    def test_restore_after_a_restart(self):
        for notch in (None, 'shown', 'hidden'):
            for bottom in (None, 'shown', 'hidden'):
                self.notch.write_text('shown\n')
                self.bottom.write_text('shown\n')
                self.saved.parent.mkdir(exist_ok=True)
                for file, state in ((self.saved, notch), (self.saved_bottom, bottom)):
                    file.unlink(missing_ok=True)
                    if state:
                        file.write_text(state + '\n')
                self.assertEqual(self.run_main(self.helper, 'restore'), (0, '', ''))
                self.assertEqual(self.states(), (notch or 'shown', bottom or 'shown'))

    def test_a_damaged_choice_does_not_stop_the_other(self):
        self.saved.parent.mkdir()
        self.saved.write_text('rubbish\n')
        self.saved_bottom.write_text('hidden\n')
        self.assertEqual(self.run_main(self.helper, 'restore')[0], 1)
        self.assertEqual(self.states(), ('shown', 'hidden'))

    def test_status_changes_nothing(self):
        self.bottom.write_text('hidden\n')
        code, out, _ = self.control('rectangle', 'status')
        self.assertEqual(code, 0)
        self.assertEqual([line.split('.')[0] for line in out.splitlines()], ['Notch: on', 'Bottom: off'])
        self.assertTrue(self.control('bottom', 'status')[1].startswith('Bottom: off.'))
        self.session.unlink()
        self.assertIn('text console', self.control('bottom', 'status')[1])
        self.assertEqual(self.commands, [])
        self.assertFalse(self.saved_bottom.exists())

    def test_square_bottom_corners(self):
        self.bottom.unlink()
        self.assertEqual(self.control('bottom', 'off'),
                         (3, '', 'The bottom corners of this screen are not rounded.\n'))
        self.assertEqual(self.run_main(self.helper, 'bottom', 'off')[0], 3)
        code, out, _ = self.control('rectangle', 'on')  # the notch is all there is to hide
        self.assertEqual((code, self.notch.read_text()), (0, 'hidden\n'))
        self.assertTrue(out.startswith('Rectangle: on.'))
        self.assertFalse(self.saved_bottom.exists())
        self.notch.unlink()
        self.assertEqual(self.control('rectangle', 'on')[0], 3)

    def test_a_kernel_that_cannot_do_it_yet(self):
        self.bottom.unlink()
        radius = self.drm / 'card1-eDP-1/corner_radius'
        radius.write_text('62 62 62 62\n')
        code, _, err = self.control('bottom', 'off')
        self.assertEqual(code, 3)
        self.assertIn('Install all updates', err)
        radius.write_text('39 39 0 0\n')
        self.assertIn('not rounded', self.control('bottom', 'off')[2])

    def test_no_rights(self):
        for setting in ('bottom', 'rectangle'):
            self.assertEqual(self.control(setting, 'on', pkexec=126)[0], 4)
        self.assertEqual(self.states(), ('shown', 'shown'))


class PrivacyTest(FakeMac):
    def setUp(self):
        super().setUp()
        self.kernel = self.root / 'parameters'
        self.kernel.mkdir()
        (self.kernel / 'mode').write_text('1\n')
        (self.kernel / 'style').write_text('auto\n')
        self.cli.PRIVACY = self.helper.PRIVACY = str(self.kernel)
        self.next_start = self.root / 'state/privacy'
        self.cli.NEXT_START = str(self.next_start)
        self.system = self.root / 'system'
        self.helper.ROOT = str(self.system)
        self.ran = []
        self.broken = []  # exit codes of the next commands that set the start option
        self.gone = self.system / 'nothing'  # disappears when a command fails

    def there(self, *paths):
        for path in paths:
            file = self.system / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.touch()

    def privacy(self, *args, **kwargs):
        def run(command, **options):
            self.ran.append(command)
            code = self.broken.pop(0) if self.broken else 0
            if code:
                self.gone.unlink(missing_ok=True)
                return subprocess.CompletedProcess(command, code, stderr='broken\n')
            return subprocess.CompletedProcess(command, 0, stderr='progress\n')
        # Both programs share the subprocess module: the command's fake wins inside control().
        real = self.helper.subprocess
        self.helper.subprocess = mock.Mock(run=run, PIPE=real.PIPE, CalledProcessError=real.CalledProcessError,
                                           DEVNULL=real.DEVNULL)
        self.addCleanup(setattr, self.helper, 'subprocess', real)
        return self.control('privacy', *args, **kwargs)

    def test_style(self):
        code, out, _ = self.privacy('style', 'dot')
        self.assertEqual((code, out), (0, 'Privacy indicator: on, style dot.\n'))
        self.assertEqual((self.kernel / 'style').read_text(), 'dot\n')
        self.assertEqual((self.root / 'state/privacy-style').read_text(), 'dot\n')
        self.assertIn('* dot', self.privacy('style', 'list')[1])
        self.assertEqual(self.privacy('style', 'none')[0], 2)
        self.assertEqual(self.privacy('style')[0], 2)

    def test_off_never_changes_the_running_kernel(self):
        self.there('usr/bin/grubby')
        code, out, _ = self.privacy('off')
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith(self.cli.PRIVACY_WARNING))
        self.assertIn('Takes effect after a restart.', out)
        self.assertIn('off after the next restart', out)
        self.assertEqual((self.kernel / 'mode').read_text(), '1\n')
        self.assertEqual(self.commands[0][2], 'privacy-off')
        self.assertEqual(self.ran, [['grubby', '--update-kernel=ALL', '--args=capture_privacy.mode=0']])
        self.assertEqual(self.privacy('on')[0], 0)
        self.assertEqual(self.ran[1], ['grubby', '--update-kernel=ALL', '--remove-args=capture_privacy.mode=0'])
        self.assertEqual(self.next_start.read_text(), 'on\n')

    def test_off_refused(self):
        self.there('usr/bin/grubby')
        self.assertEqual(self.privacy('off', pkexec=126)[0], 4)
        self.assertEqual(self.ran, [])
        self.assertFalse(self.next_start.exists())

    def test_grub_drop_in(self):
        self.there('etc/debian_version', 'etc/default/grub.d/x', 'usr/sbin/update-grub')
        drop_in = self.system / self.helper.GRUB_FILE.lstrip('/')
        self.assertEqual(self.privacy('off')[0], 0)
        shell = subprocess.run(['sh', '-c', f'GRUB_CMDLINE_LINUX=quiet; . {drop_in}; echo "$GRUB_CMDLINE_LINUX"'],
                               capture_output=True, text=True)
        self.assertEqual(shell.stdout, 'quiet capture_privacy.mode=0\n')
        self.assertEqual(self.privacy('on')[0], 0)
        self.assertFalse(drop_in.exists())
        self.assertEqual(self.ran, [['/usr/sbin/update-grub']] * 2)

    def test_kernel_that_starts_with_the_indicator_off(self):
        self.there('usr/bin/grubby')
        (self.kernel / 'mode').write_text('0\n')
        self.assertIn('Your desktop may show an icon of its own.', self.privacy('status')[1])
        code, out, _ = self.privacy('off')
        self.assertEqual(code, 0)
        self.assertNotIn('Takes effect after a restart.', out)
        self.assertEqual(self.privacy('on')[0], 0)
        self.assertEqual((self.kernel / 'mode').read_text(), '1\n')

    def test_failed_off_leaves_nothing_behind(self):
        self.there('etc/debian_version', 'etc/default/grub.d/x', 'usr/sbin/update-grub')
        drop_in = self.system / self.helper.GRUB_FILE.lstrip('/')
        self.broken = [1]
        code, out, err = self.privacy('off')
        self.assertEqual(code, 1)
        self.assertNotIn('restart', out)
        self.assertIn('Could not change the start options', err)
        self.assertEqual(self.ran, [['/usr/sbin/update-grub']] * 2)
        self.assertFalse(drop_in.exists())
        self.assertFalse(self.next_start.exists())

    def test_failed_off_when_the_boot_partition_went_away(self):
        state = 'boot/efi/Aurora/limine/state'
        self.there('etc/default/grub.d/x', 'usr/lib/aurora/aurora-limine-update', state)
        self.broken = [1, 1]
        self.gone = self.system / state
        self.assertEqual(self.privacy('off')[0], 1)
        self.assertFalse((self.system / self.helper.GRUB_FILE.lstrip('/')).exists())
        self.assertEqual(self.next_start.read_text(), 'off\n')  # so that 'on' tries again

    def test_failed_off_with_grubby(self):
        self.there('usr/bin/grubby')
        self.broken = [1]
        self.assertEqual(self.privacy('off')[0], 1)
        self.assertIn('--remove-args=capture_privacy.mode=0', self.ran[1])
        self.assertFalse(self.next_start.exists())

    def test_on_finishes_what_a_failed_off_could_not_undo(self):
        self.there('etc/debian_version', 'etc/default/grub.d/x', 'usr/sbin/update-grub')
        self.broken = [1, 1]
        code, _, err = self.privacy('off')
        self.assertEqual(code, 1)
        self.assertIn("'aurora-control privacy on' removes it", err)
        self.assertIn('off after the next restart', self.privacy('status')[1])
        self.broken = [1]
        self.assertEqual(self.privacy('on')[0], 1)
        self.assertEqual(self.next_start.read_text(), 'off\n')
        self.assertEqual(self.privacy('on')[0], 0)
        self.assertEqual(len(self.ran), 4)  # the last 'on' ran it again
        self.assertEqual(self.next_start.read_text(), 'on\n')

    def test_boot_commands_of_arch(self):
        # Arch's update-grub would replace Limine with GRUB.
        self.there('etc/default/grub.d/x', 'usr/sbin/update-grub', 'usr/lib/aurora/aurora-limine-update')
        self.assertIsNone(self.helper.boot_commands(True))  # Limine is not in use
        self.there('boot/efi/Aurora/limine/state')
        limine = ['/usr/lib/aurora/aurora-limine-update']
        self.assertEqual(self.helper.boot_commands(True), [limine])
        self.there('boot/grub/grub.cfg', 'usr/bin/grub-mkconfig')
        self.assertEqual(self.helper.boot_commands(True),
                         [limine, ['/usr/bin/grub-mkconfig', '-o', '/boot/grub/grub.cfg']])

    def test_boot_commands_of_omarchy(self):
        self.there('etc/default/grub.d/x', 'usr/sbin/update-grub', 'usr/lib/aurora/aurora-limine-update',
                   'usr/bin/limine-update', 'var/lib/omarchy/limine.enabled')
        self.assertIsNone(self.helper.boot_commands(True))  # nothing carries the option over to Limine
        self.there('usr/lib/omarchy-aurora/limine-cmdline')
        self.assertEqual(self.helper.boot_commands(True), [['/usr/bin/limine-update']])

    def test_boot_tool_output_only_after_a_failure(self):
        self.there('etc/debian_version', 'etc/default/grub.d/x', 'usr/sbin/update-grub')
        self.assertNotIn('progress', self.privacy('off')[2])
        self.broken = [1]
        self.assertIn('broken', self.privacy('off')[2])

    def test_steps_where_the_option_cannot_be_set(self):
        for marker in ('etc/NIXOS', 'etc/other'):
            self.there(marker)
            code, _, err = self.privacy('off')
            self.assertEqual(code, 1)
            self.assertIn("Add the kernel option 'capture_privacy.mode=0' yourself", err)
            self.assertFalse(self.next_start.exists())

    def test_on_raises_only(self):
        (self.kernel / 'mode').write_text('0\n')
        self.assertEqual(self.privacy('on')[:2], (0, 'Privacy indicator: on, style auto.\n'))
        self.assertEqual((self.kernel / 'mode').read_text(), '1\n')
        (self.kernel / 'mode').write_text('2\n')
        self.assertEqual(self.privacy('on')[0], 0)
        self.assertEqual((self.kernel / 'mode').read_text(), '2\n')

    def test_restored_at_start(self):
        self.saved.parent.mkdir()
        (self.kernel / 'mode').write_text('0\n')
        self.next_start.write_text('on\n')
        (self.root / 'state/privacy-style').write_text('outline\n')
        self.assertEqual(self.run_main(self.helper, 'restore'), (0, '', ''))
        self.assertEqual((self.kernel / 'mode').read_text(), '1\n')
        self.assertEqual((self.kernel / 'style').read_text(), 'outline\n')
        self.next_start.write_text('off\n')
        (self.root / 'state/privacy-style').write_text('/etc/passwd\n')
        self.assertEqual(self.run_main(self.helper, 'restore')[0], 0)
        self.assertEqual((self.kernel / 'mode').read_text(), '1\n')

    def test_a_damaged_choice_shows_the_indicator(self):
        self.saved.parent.mkdir()
        self.there('usr/bin/grubby')
        for rubbish in (b'', b'\n', b'of\n', b'\xff'):
            (self.kernel / 'mode').write_text('0\n')
            self.next_start.write_bytes(rubbish)
            code, _, err = self.run_main(self.helper, 'restore')
            self.assertEqual((code, err), (1, 'The saved privacy setting is not valid; the indicator is on.\n'))
            self.assertEqual((self.kernel / 'mode').read_text(), '1\n')
        self.assertEqual(self.privacy('on')[0], 0)  # it may have been 'off', so the option goes too
        self.assertIn('--remove-args=capture_privacy.mode=0', self.ran[0])
        self.assertEqual(self.next_start.read_text(), 'on\n')

    def test_overlapping_calls_wait_for_each_other(self):
        self.saved.parent.mkdir()
        (self.kernel / 'mode').write_text('0\n')
        self.next_start.write_text('off\n')
        held = self.helper.lock()
        self.assertEqual(os.stat(self.helper.LOCK).st_mode & 0o777, 0o600)  # nobody but root may hold it
        other = threading.Thread(target=self.helper.main, args=(['privacy-style', 'dot'],), daemon=True)
        other.start()
        other.join(0.3)
        self.assertTrue(other.is_alive())
        self.helper.LOCK_WAIT = 0.1
        code, _, err = self.run_main(self.helper, 'privacy-on')
        self.assertEqual((code, err), (1, 'Another change is still running. Try again later.\n'))
        self.assertEqual((self.kernel / 'mode').read_text(), '1\n')  # but the indicator is on already
        self.assertEqual(self.next_start.read_text(), 'off\n')
        self.assertEqual((self.kernel / 'style').read_text(), 'auto\n')
        os.close(held)
        other.join(10)
        self.assertFalse(other.is_alive())
        self.assertEqual((self.kernel / 'style').read_text(), 'dot\n')

    def test_the_helper_without_rights(self):
        with mock.patch.object(self.helper.os, 'open', side_effect=PermissionError(13, 'Permission denied')):
            code, _, err = self.run_main(self.helper, 'privacy-style', 'dot')
        self.assertEqual((code, err), (4, 'No permission. Try again with sudo.\n'))
        self.assertEqual((self.kernel / 'style').read_text(), 'auto\n')

    def helper_process(self, before, *args, **options):
        """The real program with the caller's settings in 'before'."""
        script = f"""
import importlib.machinery, importlib.util, os, resource, signal, sys
sys.dont_write_bytecode = True
loader = importlib.machinery.SourceFileLoader('helper', {str(CONTROL / 'aurora-control-helper')!r})
helper = importlib.util.module_from_spec(importlib.util.spec_from_loader('helper', loader))
loader.exec_module(helper)
helper.PRIVACY, helper.STATE, helper.ROOT = {str(self.kernel)!r}, {str(self.root / 'state')!r}, {str(self.system)!r}
helper.LOCK = {self.helper.LOCK!r}
{before}
sys.exit(helper.main({list(args)!r}))
"""
        return subprocess.Popen([sys.executable, '-c', script], stdout=subprocess.PIPE, text=True, **options)

    def test_limits_and_signals_of_the_caller_do_not_count(self):
        process = self.helper_process("""
resource.setrlimit(resource.RLIMIT_FSIZE, (0, resource.getrlimit(resource.RLIMIT_FSIZE)[1]))
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
helper.drop_what_the_caller_set()
for name in ('SIGINT', 'SIGHUP', 'SIGQUIT', 'SIGTSTP', 'SIGTTIN', 'SIGTTOU'):
    os.kill(os.getpid(), getattr(signal, name))
assert helper.subprocess.run(['false']).returncode == 1
""", 'privacy-on', stderr=subprocess.PIPE)
        _, err = process.communicate(timeout=30)
        self.assertEqual((process.returncode, err), (0, ''))
        self.assertEqual(self.next_start.read_text(), 'on\n')

    def test_a_caller_that_does_not_read_cannot_keep_the_lock(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        os.set_blocking(writer, False)
        with contextlib.suppress(BlockingIOError):
            while True:
                os.write(writer, b'x' * 4096)
        with contextlib.suppress(BlockingIOError):
            while True:
                os.write(writer, b'x')
        os.set_blocking(writer, True)
        process = self.helper_process("print('ready', flush=True)", 'privacy-style', 'nonsense', stderr=writer)
        os.close(writer)
        self.addCleanup(process.communicate)
        self.addCleanup(process.kill)
        self.assertEqual(process.stdout.readline(), 'ready\n')
        time.sleep(0.5)
        self.assertIsNone(process.poll())  # it still wants to print
        self.helper.LOCK_WAIT = 0
        self.assertEqual(self.run_main(self.helper, 'privacy-on')[0], 0)

    def test_no_indicator_in_this_kernel(self):
        self.cli.PRIVACY = self.helper.PRIVACY = str(self.root / 'absent')
        for args in (['status'], ['on'], ['off'], ['style', 'dot'], ['style', 'list']):
            self.assertEqual(self.privacy(*args)[0], 3, args)
        self.assertEqual(self.commands, [])
        self.assertEqual(self.run_main(self.helper, 'privacy-off')[0], 3)
        self.assertEqual(self.run_main(self.helper, 'privacy-on')[0], 3)
        self.saved.parent.mkdir(exist_ok=True)
        self.next_start.write_text('on\n')
        (self.root / 'state/privacy-style').write_text('dot\n')
        self.assertEqual(self.run_main(self.helper, 'restore'), (0, '', ''))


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
            self.assertTrue((units / 'multi-user.target.wants/aurora-control-restore.service').is_file())
            policy = ET.parse(root / 'share/polkit-1/actions/org.aurorasilicon.control.policy')
            for action in policy.iter('action'):
                notes = {n.get('key').rsplit('.', 1)[1]: n.text for n in action.iter('annotate')}
                self.assertEqual(notes, {'path': helper, 'argv1': action.get('id').rsplit('.', 1)[1]})

    def test_only_the_person_at_the_mac_needs_no_password(self):
        rights = {a.get('id').rsplit('.', 1)[1]: [d.text for d in a.find('defaults')]
                  for a in ET.parse(CONTROL / 'org.aurorasilicon.control.policy').findall('action')}
        free = ['auth_admin', 'auth_admin', 'yes']
        self.assertEqual(rights, {'notch': free, 'bottom': free, 'rectangle': free,
                                  'privacy-on': free, 'privacy-style': free,
                                  'privacy-off': ['auth_admin'] * 3})

    def test_the_plasma_drop_in_runs_after_the_one_that_hides_the_notch(self):
        root = self.install('/usr')
        subprocess.run(['make', '-s', '-C', str(ROOT), 'install-common', f'DESTDIR={root.parent}'], check=True)
        names = sorted(p.name for p in (root / 'lib/systemd/system/plasmalogin.service.d').iterdir())
        self.assertLess(names.index('aurora-notch.conf'), names.index('zz-aurora-control.conf'))


if __name__ == '__main__':
    unittest.main()
