import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
FIELDS = {'type', 'schema', 'report_id', 'distro', 'desktop', 'model', 'chip', 'stage1', 'stage2', 'uboot',
          'stub_firmware', 'system_firmware', 'channel', 'result', 'encrypted', 'failed_units',
          'setup_failures', 'seconds', 'step'}


def load():
    path = str(ROOT / 'libexec/aurora-install-report')
    loader = importlib.machinery.SourceFileLoader('install_report', path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader('install_report', loader))
    # CI runs a syntax check over libexec/*, so leave no __pycache__ there.
    with mock.patch.object(sys, 'dont_write_bytecode', True):
        loader.exec_module(module)
    return module


class ReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.r = load()
        self.r.SYSROOT = self.root / 'sys-root'
        self.r.STATE = self.root / 'state'
        self.r.HANDOFF = self.root / 'handoff'
        self.r.STATE.mkdir()
        dmi = self.r.SYSROOT / 'sys/class/dmi/id'
        chosen = self.r.SYSROOT / 'sys/firmware/devicetree/base/chosen'
        for directory in (dmi, chosen, self.r.SYSROOT / 'etc', self.r.SYSROOT / 'boot/omarchy',
                          self.r.SYSROOT / 'usr/share/wayland-sessions'):
            directory.mkdir(parents=True)
        (dmi / 'product_name').write_text('MacBook Air (13-inch, M2)\n')
        (dmi / 'product_sku').write_text('Mac14,2\n')
        (dmi / 'product_serial').write_text('SERIAL12345\n')
        (dmi / 'bios_version').write_text('aura 1.0.0b23 / U-Boot 2026.07-aurora-src.20261220091928-ge0389\n')
        (chosen / 'aurora,aura-stage1-version').write_bytes(b'1.0.0b20-179-gb8c198bd\0')
        (chosen / 'asahi,m1n1-stage2-version').write_bytes(b'1.0.0b23\0')
        (chosen / 'aurora,os-fw-version').write_bytes(b'27.2\0')
        (chosen / 'aurora,system-fw-version').write_bytes(b'27.2\0')
        (self.r.SYSROOT / 'etc/os-release').write_text('ID=fedora\nVARIANT_ID=aurora\n')
        (self.r.SYSROOT / 'usr/share/wayland-sessions/gnome.desktop').touch()
        (self.r.SYSROOT / 'boot/omarchy/encrypt.state').write_text('format=1\nphase=finished\n')
        self.sessions = [(1000, True)]
        self.units = {'default.target': {'Id': 'graphical.target', 'ActiveEnterTimestampMonotonic': '71000000'},
                      None: {'UserspaceTimestampMonotonic': '20000000'},
                      'aurora-firstboot.service': {'ExecMainStartTimestampMonotonic': '22000000',
                                                   'ExecMainExitTimestampMonotonic': '40000000'},
                      'display-manager.service': {'ActiveState': 'active'}}
        self.sent = []
        self.online = True
        self.r.properties = lambda unit, *names: self.units.get(unit, {})
        self.r.owner_sessions = lambda: self.sessions
        self.r.output = lambda *command: 'some-secret.service loaded failed failed x\n' if '--failed' in command else ''
        self.r.os.chown = mock.Mock()
        self.addCleanup(lambda: setattr(os, 'chown', os_chown))
        self.r.post = lambda report: self.online and (self.sent.append(report) or True)

    def arm(self, consent, **fields):
        self.r.save({'consent': consent, 'channel': 'rc', **fields})

    def step(self, uptime=60):
        return self.r.step(self.r.load(), uptime)

    def test_reports_the_first_desktop_once_and_disarms(self):
        self.arm('yes')
        self.assertTrue(self.step())
        [report] = self.sent
        self.assertLessEqual(set(report), FIELDS)
        self.assertEqual({key: report[key] for key in report if key != 'report_id'}, {
            'type': 'firstboot', 'schema': 1, 'distro': 'fedora', 'desktop': 'gnome', 'model': 'Mac14,2',
            'chip': 'M2', 'stage1': '1.0.0b20+179', 'stage2': '1.0.0b23', 'uboot': '2026.07-20261220',
            'stub_firmware': '27.2', 'system_firmware': '27.2', 'channel': 'rc', 'result': 'desktop',
            'encrypted': True, 'failed_units': 1, 'setup_failures': [], 'seconds': 30})
        self.assertNotRegex(json.dumps(report), 'SERIAL|secret|b8c198bd|e0389')
        self.assertEqual([path.name for path in self.r.STATE.iterdir()], ['install-report-done'])

    def test_apfs_filevault_counts_as_encrypted(self):
        (self.r.SYSROOT / 'boot/omarchy/encrypt.state').write_text(
            'format=2\nphase=apfs-filevault\npartition=55555555-5555-4555-8555-555555555555\n'
            'volume_uuid=66666666-6666-4666-8666-666666666666\n'
        )
        self.assertTrue(self.r.encrypted())

    def test_no_sends_and_asks_nothing(self):
        self.arm('no')
        self.assertTrue(self.step())
        self.assertEqual(self.sent, [])
        self.assertFalse(self.r.HANDOFF.exists())
        self.assertFalse(self.r.armed().exists())

    def test_the_question_appears_only_once_the_owner_can_read_it(self):
        # A session's path unit looks once, when the directory appears.
        seen = []
        self.r.os = types.SimpleNamespace(**{**vars(os), 'chown': lambda path, *_: seen.append(
            (Path(path) != self.r.HANDOFF, self.r.HANDOFF.exists(), (Path(path) / 'report').exists()))})
        self.r.offer({'consent': 'unknown'}, os.getuid())
        self.assertEqual(seen, [(True, False, True)])
        self.assertTrue((self.r.HANDOFF / 'report').exists())

    def test_without_an_answer_the_owner_is_asked_and_nothing_is_sent_first(self):
        self.arm('unknown')
        self.assertFalse(self.step())
        self.assertEqual(self.sent, [])
        self.assertIn('"model": "Mac14,2"', (self.r.HANDOFF / 'report').read_text())
        self.assertFalse(self.step())
        (self.r.HANDOFF / 'answer').write_text('no')
        self.assertTrue(self.step())
        self.assertEqual(self.sent, [])
        self.arm('unknown')
        self.step()
        (self.r.HANDOFF / 'answer').write_text('yes')
        self.assertTrue(self.step())
        self.assertEqual(len(self.sent), 1)

    def test_the_recovery_key_is_shown_first(self):
        self.arm('unknown')
        (self.r.STATE / 'recovery-key').touch()
        self.step()
        self.assertFalse(self.r.HANDOFF.exists())

    def test_only_a_plain_answer_in_a_regular_file_counts(self):
        self.r.HANDOFF.mkdir()
        answer = self.r.HANDOFF / 'answer'
        (self.root / 'elsewhere').write_text('yes')
        answer.symlink_to(self.root / 'elsewhere')
        self.assertIsNone(self.r.answered())
        answer.unlink()
        os.mkfifo(answer)
        self.assertIsNone(self.r.answered())
        answer.unlink()
        answer.write_text('yes, and consent=yes')
        self.assertIsNone(self.r.answered())

    def test_an_open_pipe_is_not_an_answer(self):
        self.r.HANDOFF.mkdir()
        answer = self.r.HANDOFF / 'answer'
        os.mkfifo(answer)
        other = os.open(answer, os.O_RDWR)
        self.addCleanup(os.close, other)
        self.assertIsNone(self.r.answered())
        os.write(other, b'yes')
        self.assertIsNone(self.r.answered())

    def test_a_failed_setup_step_is_reported_while_setup_is_stuck(self):
        self.arm('yes')
        (self.r.STATE / 'pending').touch()
        (self.r.STATE / 'setup-failures').write_text('disk\ndisk\n/dev/sam\n')
        self.assertFalse(self.step())
        self.assertFalse(self.step())
        self.assertEqual([(r['type'], r['step']) for r in self.sent], [('error', 'disk')])
        (self.r.STATE / 'pending').unlink()
        self.assertTrue(self.step())
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.sent[1]['setup_failures'], ['disk'])

    def test_a_desktop_that_does_not_start_is_a_failure(self):
        self.arm('yes')
        self.sessions = []
        self.assertFalse(self.step())
        self.units['display-manager.service'] = {'ActiveState': 'activating'}
        self.assertFalse(self.step(uptime=60))
        self.assertTrue(self.step(uptime=601))
        self.assertEqual([(r['type'], r.get('result'), r.get('step')) for r in self.sent],
                         [('error', None, 'desktop'), ('firstboot', 'failed', None)])
        self.assertNotIn('seconds', self.sent[1])

    def test_offline_reports_keep_their_id(self):
        self.arm('yes')
        self.online = False
        self.assertFalse(self.step())
        [queued] = json.loads(self.r.queue().read_text())
        self.assertFalse(self.step())
        self.online = True
        self.assertTrue(self.step())
        self.assertEqual(self.sent, [queued])

    def test_a_decline_while_sending_stops_everything_not_sent_yet(self):
        (self.r.STATE / 'setup-failures').write_text('disk\nsign_in\n')
        self.arm('yes')

        def decline_during_the_first(report):
            self.sent.append(report)
            self.r.answer('no')
            return True
        self.r.post = decline_during_the_first
        self.assertFalse(self.step())
        self.assertEqual([report.get('step') for report in self.sent], ['disk'])
        self.assertEqual(self.r.load()['consent'], 'no')
        self.assertTrue(self.step())
        self.assertEqual(len(self.sent), 1)
        self.assertEqual([path.name for path in self.r.STATE.iterdir()], ['install-report-done'])

    def test_a_decline_while_a_report_is_prepared_or_queued_wins(self):
        for moment in ('first_boot', 'enqueue'):
            self.r.queue().unlink(missing_ok=True)
            self.arm('yes')
            real = getattr(self.r, moment)

            def declined_meanwhile(*args, real=real):
                self.r.answer('no')
                return real(*args)
            with mock.patch.object(self.r, moment, declined_meanwhile):
                self.assertFalse(self.step(), moment)
            self.assertEqual((self.sent, self.r.load()['consent']), ([], 'no'), moment)
        # A resumed setup keeps the no, and nothing stays queued.
        (self.r.STATE / 'pending').touch()
        self.assertFalse(self.step())
        self.assertFalse(self.r.queue().exists())

    def test_a_dialog_or_a_new_start_never_undoes_a_decline(self):
        self.arm('unknown')
        stale = self.r.load()
        self.r.HANDOFF.mkdir()
        (self.r.HANDOFF / 'answer').write_text('yes')
        self.r.answer('no')
        self.assertTrue(self.r.step(stale, 60))
        self.assertEqual(self.sent, [])
        self.arm('yes')

        def declined_meanwhile(**changes):
            self.r.answer('no')
            return real(**changes)
        real = self.r.update
        with mock.patch.object(self.r, 'update', side_effect=lambda **changes: (
                declined_meanwhile if 'starts' in changes else real)(**changes)):
            self.r.run()
        self.assertEqual(self.sent, [])

    def test_gives_up_after_a_few_starts(self):
        self.arm('unknown', starts=5)
        self.r.run()
        self.assertIsNone(self.r.load())
        self.assertTrue((self.r.STATE / 'install-report-done').exists())

    def test_versions_never_carry_a_private_build(self):
        for text, expected in (('1.0.0b23', '1.0.0b23'), ('1.0.0', '1.0.0'), ('', 'unknown'),
                               ('1.0.0b20-179-gb8c198bd', '1.0.0b20+179'), ('dev-8785b07e4bf4', 'custom'),
                               ('1.0.0b23.1', '1.0.0b23.1'), ('1.0.0b23.1-1-g839d6986', '1.0.0b23.1+1'),
                               ('1.0.0b23.100', 'custom'), ('1.0.0b23.1-1-g839d6986-dirty', 'custom'),
                               ('1.0.0b20-179-gb8c198bd-dirty', 'custom'), ('sam', 'custom')):
            self.assertEqual(self.r.aura_version(text), expected)
        for text, expected in (('aura x / U-Boot 2026.07', '2026.07'), ('aura x', 'unknown'),
                               ('U-Boot 2026.07-aurora-src.20261220091928-ge0389abcdef0', '2026.07-20261220'),
                               ('U-Boot 2026.07-g5c0d5fe1a222', 'custom'), ('U-Boot 2026.07-sam', 'custom')):
            self.assertEqual(self.r.uboot_version(text), expected)

    def test_distributions_and_desktops(self):
        self.r.SYSROOT.joinpath('etc/os-release').write_text('ID="archarm"\n')
        self.assertEqual(self.r.distribution(), 'arch')
        (self.r.SYSROOT / 'usr/lib/omarchy-aurora').mkdir(parents=True)
        self.assertEqual(self.r.distribution(), 'omarchy')
        self.assertEqual(self.r.desktop(False), 'minimal')
        sessions = self.r.SYSROOT / 'usr/share/wayland-sessions'
        (sessions / 'gnome.desktop').unlink()
        for name, expected in (('ubuntu', 'gnome'), ('plasma', 'kde'), ('hyprland-uwsm', 'hyprland')):
            (sessions / f'{name}.desktop').touch()
            self.assertEqual(self.r.desktop(True), expected)

    def test_the_console_question_defaults_to_no(self):
        for typed, expected in (('\n', 'no'), ('', 'no'), ('y\n', 'yes'), ('YES\n', 'yes'), ('sure\n', 'no')):
            self.arm('unknown')
            read, write = os.pipe()
            os.write(write, typed.encode())
            os.close(write)
            with os.fdopen(read) as console, mock.patch.object(self.r.sys, 'stdin', console), \
                    contextlib.redirect_stdout(io.StringIO()) as shown:
                self.r.prompt()
            self.assertEqual(self.r.load()['consent'], expected, repr(typed))
            self.assertIn('"model": "Mac14,2"', shown.getvalue())

    def test_the_dialog_defaults_to_no_and_a_broken_one_is_no_answer(self):
        self.r.HANDOFF.mkdir()
        (self.r.HANDOFF / 'report').write_text('{}')
        answer = self.r.HANDOFF / 'answer'
        for code, expected in ((255, None), (1, 'no'), (0, 'yes')):
            with mock.patch.object(self.r.shutil, 'which', lambda name: name == 'zenity'), \
                    mock.patch.object(self.r.subprocess, 'run') as run:
                run.return_value.returncode = code
                self.r.ask()
            self.assertIn('--default-cancel', run.call_args.args[0])
            self.assertEqual(answer.read_text() if answer.exists() else None, expected)
            answer.unlink(missing_ok=True)

    def test_the_kde_dialog_shares_only_when_share_is_picked(self):
        self.r.HANDOFF.mkdir()
        (self.r.HANDOFF / 'report').write_text('{"a": 1} ' * 60)
        answer = self.r.HANDOFF / 'answer'
        # As kdialog 26.12 behaves: Enter prints "no", Esc and a lost display exit 1.
        for code, printed, expected in ((0, 'no\n', 'no'), (0, 'yes\n', 'yes'), (0, '', 'no'),
                                        (1, '', 'no'), (1, 'yes\n', 'no'), (-6, '', None)):
            with mock.patch.object(self.r.shutil, 'which', lambda name: name == 'kdialog'), \
                    mock.patch.object(self.r.subprocess, 'run') as run:
                run.return_value.returncode, run.return_value.stdout = code, printed
                self.r.ask()
            command = run.call_args.args[0]
            self.assertEqual(command[-6:], ['no', 'Don’t share', 'on', 'yes', 'Share', 'off'])
            self.assertLessEqual(max(map(len, command[4].splitlines())), 90)
            self.assertEqual(answer.read_text() if answer.exists() else None, expected, (code, printed))
            answer.unlink(missing_ok=True)

    def test_an_unanswered_question_slows_down(self):
        self.arm('unknown')
        now, waits = [0], []

        def sleep(seconds):
            waits.append(seconds)
            now[0] += seconds
            if now[0] > 2000:
                raise KeyboardInterrupt
        with mock.patch.object(self.r, 'step', return_value=False), \
                mock.patch.object(self.r.time, 'monotonic', lambda: now[0]), \
                mock.patch.object(self.r.time, 'sleep', sleep), self.assertRaises(KeyboardInterrupt):
            self.r.run()
        self.assertEqual((waits[0], waits[-1]), (10, 60))


class WiringTests(unittest.TestCase):
    def shell(self, body, state, conf=None):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        functions = '\n'.join(re.search(rf'(?ms)^{name}\(\) \{{.*?^\}}$', script).group(0)
                              for name in ('setting', 'note_failure', 'arm_install_report'))
        esp = Path(state) / 'esp'
        (esp / 'omarchy').mkdir(parents=True, exist_ok=True)
        if conf is not None:
            (esp / 'omarchy/install.conf').write_text(conf)
        return subprocess.run(['bash', '-c', f'''set -euo pipefail
            state={state}; esp_dir={esp}
            label() {{ :; }}; systemctl() {{ :; }}
            {functions}
            {body}'''], check=True, capture_output=True, text=True).stdout

    def test_the_installers_answer_is_carried_over(self):
        for conf, expected in (('format=1\nencrypt=1\nlane=rc\nstats=1\n', 'consent=yes\nchannel=rc\n'),
                               ('format=1\nencrypt=1\nlane=edge\nstats=0\n', 'consent=no\nchannel=edge\n'),
                               ('format=1\nencrypt=1\nlane=rc\n', 'consent=unknown\nchannel=rc\n'),
                               (None, 'consent=unknown\nchannel=\n')):
            with tempfile.TemporaryDirectory() as state:
                self.shell('arm_install_report', state, conf)
                self.assertEqual((Path(state) / 'install-report').read_text(), expected)
                # A resumed setup keeps an answer already given.
                (Path(state) / 'install-report').write_text('consent=no\n')
                self.shell('arm_install_report', state, conf)
                self.assertEqual((Path(state) / 'install-report').read_text(), 'consent=no\n')
                # Setup run again after the report is finished with doesn't arm it again.
                (Path(state) / 'install-report').rename(Path(state) / 'install-report-done')
                self.shell('arm_install_report', state, conf)
                self.assertFalse((Path(state) / 'install-report').exists())

    def test_a_failure_is_noted_by_step_name_only(self):
        steps = load().STEPS
        with tempfile.TemporaryDirectory() as state:
            noted = Path(state) / 'setup-failures'
            self.shell('note_failure', state)
            self.assertFalse(noted.exists())  # Not armed, nothing to report.
            (Path(state) / 'install-report').touch()
            self.shell('fail() { note_failure; }; protect_disk_for() { fail "bad /dev/x"; }; setup_text() { protect_disk_for; }; setup_text; '
                       'arm_password_hooks() { fail; }; arm_password_hooks; fail', state)
            self.assertEqual(noted.read_text().split(), ['disk', 'sign_in', 'other'])
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        for step in re.findall(r'\) step=(\w+)', script):
            self.assertIn(step, steps)

    def test_units_are_installed_and_only_run_on_a_fresh_installation(self):
        unit = (ROOT / 'systemd/aurora-install-report.service').read_text()
        self.assertIn('ConditionPathExists=/var/lib/aurora/firstboot/install-report\n', unit)
        with tempfile.TemporaryDirectory() as root:
            subprocess.run(['make', '-C', str(ROOT), 'install-common', f'DESTDIR={root}'],
                           check=True, capture_output=True)
            lib = Path(root) / 'usr/lib'
            self.assertTrue((lib / 'systemd/system/multi-user.target.wants/aurora-install-report.service').exists())
            self.assertTrue((lib / 'systemd/user/graphical-session.target.wants/aurora-install-report-ask.path').exists())
            self.assertTrue(os.access(lib / 'aurora/aurora-install-report', os.X_OK))

    def test_reports_go_only_to_the_statistics_service(self):
        text = (ROOT / 'libexec/aurora-install-report').read_text()
        self.assertEqual(set(re.findall(r"'(https?://[^/']+)", text)),
                         {'https://telemetry.aurorasilicon.org', 'https://aurorasilicon.org'})


os_chown = os.chown

if __name__ == '__main__':
    unittest.main()
