"""The Secure Enclave disk password at first boot: when it is used, and the
recovery key's form. The enclave itself is qualified on hardware; the LUKS2
side runs in tests/loop-rekey."""
from pathlib import Path
import os
import shutil
import signal
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIRSTBOOT = (ROOT / 'libexec/aurora-firstboot').read_text()
INITRD = (ROOT / 'libexec/aurora-initrd-root').read_text()
POLICY = 'xart_writes={w} provision_keybag=1 xart_guard={g} trusted_keys={t} filevault_api=1 xarm_trace=0 refkey_v2=1 identity_override=1\n'
PARM = 'keystore_only:Key-store-only attach (1); also per-user key bags (2) (int)'


def section(text, start, end):
    return text[text.index(start):text.index(end)]


class CapabilityTests(unittest.TestCase):
    def capable(self, keystore='open', w=1, g=0, t=1, parm=PARM, tool=True):
        functions = section(FIRSTBOOT, 'sep_fde=${AURORA_SEP_FDE', '# Count the disk')
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            diag = temporary / 'sys/1234.sep/diag'
            diag.mkdir(parents=True)
            (diag / 'keystore').write_text(keystore + '\n')
            (diag / 'policy').write_text(POLICY.format(w=w, g=g, t=t))
            fde = temporary / 'aurora-sep-fde'
            if tool:
                fde.write_text('#!/bin/sh\n')
                fde.chmod(0o755)
            return subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                log() {{ :; }}
                state={temporary}
                AURORA_SEP_FDE={fde} AURORA_SEP_DEVICES={temporary / 'sys'}
                {functions}
                sep_modinfo() {{ printf '%s\\n' '{parm}'; }}
                sep_root_capable"""]).returncode == 0

    def test_an_enclave_that_can_open_a_user_bag_in_the_initrd(self):
        self.assertTrue(self.capable())

    def test_every_missing_piece_keeps_the_passphrase(self):
        self.assertFalse(self.capable(g=1))           # xART guard (J616s, M2 today)
        self.assertFalse(self.capable(g=2))
        self.assertFalse(self.capable(w=0))           # enclave writes off
        self.assertFalse(self.capable(t=0))           # no trusted keys
        self.assertFalse(self.capable(keystore='closed'))
        self.assertFalse(self.capable(parm='keystore_only:Key-store-only attach (int)'))
        self.assertFalse(self.capable(tool=False))    # aurora-sep-luks not installed

    def keystore_state(self, path, timeout):
        function = section(FIRSTBOOT, 'sep_keystore_state() {', '# The enclave\'s own report')
        waiter = subprocess.Popen(['bash', '-c', function + 'sep_keystore_state "$1"', '-', str(path)],
                                  stdout=subprocess.PIPE, text=True, start_new_session=True)
        try:
            return waiter.communicate(timeout=timeout)[0].strip()
        except subprocess.TimeoutExpired:
            return None
        finally:
            if waiter.poll() is None:
                os.killpg(waiter.pid, signal.SIGKILL)
                waiter.wait()
            waiter.stdout.close()

    def test_an_undecided_key_store_is_waited_for_on_the_drivers_event(self):
        with tempfile.TemporaryDirectory() as temporary:
            keystore = Path(temporary) / 'keystore'
            for state in ('open', 'closed'):
                keystore.write_text(state + '\n')
                self.assertEqual(self.keystore_state(keystore, 10), state)
            # "unknown" until the driver notifies the attribute: still waiting.
            keystore.write_text('unknown\n')
            self.assertIsNone(self.keystore_state(keystore, 1.5))
            # A driver that is gone counts as a closed key store.
            self.assertEqual(self.keystore_state(Path(temporary) / 'missing', 10), 'gone')
        function = section(FIRSTBOOT, 'sep_keystore_state() {', '# The enclave\'s own report')
        self.assertIn('select.POLLPRI', function)
        self.assertNotIn('sleep', function)

    def test_no_tunable_waits_or_sizes(self):
        for text in (FIRSTBOOT, INITRD, (ROOT / 'libexec/aurora-recovery-key').read_text()):
            for knob in ('AURORA_SEP_KEYSTORE_WAIT', 'AURORA_SEP_WAIT', 'AURORA_LUKS2_METADATA_SIZE',
                         'AURORA_SYSTEMD_CRYPTSETUP'):
                self.assertNotIn(knob, text)

    def test_no_mac_model_decides_it(self):
        functions = section(FIRSTBOOT, '# ---- Secure Enclave disk password', '# Arch\'s sudoers')
        for model in ('j700', 'j616', 'j413', 't8112', 't6000', 'compatible'):
            self.assertNotIn(model, functions.lower())


class RecoveryKeyTests(unittest.TestCase):
    def test_the_key_has_aurora_sep_fdes_form(self):
        functions = section(FIRSTBOOT, 'recovery_alphabet=', 'add_recovery_key() {')
        keys = {subprocess.run(['bash', '-c', functions + 'new_recovery_key'], capture_output=True,
                               text=True, check=True).stdout for _ in range(5)}
        self.assertEqual(len(keys), 5)
        for key in keys:
            self.assertRegex(key, r'^([A-HJ-NP-Z2-9]{4}-){5}[A-HJ-NP-Z2-9]{4}$')

    def test_the_unlock_prompt_accepts_it_typed_loosely(self):
        function = section(INITRD, 'aurora_recovery_form() {', '# A root sealed by the Secure Enclave')

        def form(text):
            result = subprocess.run(['bash', '-c', function + 'aurora_recovery_form "$1" && printf %s "$AURORA_RECOVERY_FORM"',
                                     '-', text], capture_output=True, text=True)
            return result.stdout if result.returncode == 0 else None

        self.assertEqual(form('abcd efgh jkmn pqrs tuvw xyz2'), 'ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2')
        self.assertEqual(form('ABCDEFGHJKMNPQRSTUVWXYZ2'), 'ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2')
        self.assertIsNone(form('ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2'))   # already exact: tried as typed
        self.assertIsNone(form('a disk password'))
        self.assertIsNone(form('ABCDEFGHIJKMNPQRSTUVWXYZ'))      # I is not in the alphabet

    def test_it_is_shown_once_and_every_copy_goes(self):
        helper = (ROOT / 'libexec/aurora-recovery-key').read_text()
        self.assertIn('It is shown only once.', helper)
        retire = section(helper, 'retire() {', 'case ${1:-} in')
        for step in ('shred', 'rm -rf -- "$handoff"', '> "$shown"'):
            self.assertIn(step, retire)
        units = {name: (ROOT / 'systemd' / name).read_text() for name in (
            'aurora-recovery-key.service', 'aurora-recovery-key-done.path')}
        self.assertIn('ConditionPathExists=!/var/lib/aurora/firstboot/recovery-key-shown',
                      units['aurora-recovery-key.service'])
        self.assertIn('PathExists=/run/aurora-recovery-key/acknowledged', units['aurora-recovery-key-done.path'])

    def test_the_session_shows_it_when_it_is_handed_over_not_on_a_timer(self):
        helper = (ROOT / 'libexec/aurora-recovery-key').read_text()
        show = section(helper, '--show)', '*)')
        self.assertNotIn('sleep', show)
        self.assertNotIn('seq', show)
        publish = section(helper, '--publish)', '--acknowledged)')
        self.assertLess(publish.index('"$handoff/key.new"'), publish.index('mv -f -- "$handoff/key.new" "$handoff/key"'))
        path = (ROOT / 'systemd/user/aurora-recovery-key-show.path').read_text()
        service = (ROOT / 'systemd/user/aurora-recovery-key-show.service').read_text()
        self.assertIn('PathExists=/run/aurora-recovery-key/key', path)
        self.assertIn('WantedBy=graphical-session.target', path)
        self.assertIn('RemainAfterExit=yes', service)
        self.assertIn('ExecStart=/usr/lib/aurora/aurora-recovery-key --show', service)
        makefile = (ROOT / 'Makefile').read_text()
        self.assertIn('graphical-session.target.wants/aurora-recovery-key-show.path', makefile)
        self.assertFalse((ROOT / 'xdg/aurora-recovery-key.desktop').exists())


class ShowTests(unittest.TestCase):
    """--show keeps the key out of the dialog's command line, which any local
    user can read in /proc/<pid>/cmdline while the dialog is open."""
    KEY = 'ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2'

    def show(self, dialog, answer=0):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            handoff = temporary / 'handoff'
            handoff.mkdir(mode=0o700)
            (handoff / 'key').write_text(self.KEY)
            bin_dir = temporary / 'bin'
            bin_dir.mkdir()
            # Only the tools the helper uses, so no installed dialog is found.
            for tool in ('cat', 'mktemp', 'rm', 'touch', 'stat'):
                (bin_dir / tool).symlink_to(shutil.which(tool))
            record = temporary / 'record'
            # The stand-in records its argv, its stdin, and any file it is
            # given with that file's mode, as a dialog would read them.
            (bin_dir / dialog).write_text(f"""#!/bin/bash
printf '%s\\n' "$@" > {record}.argv
cat > {record}.stdin
for arg in "$@"; do
  [[ -f $arg ]] && {{ cat -- "$arg" > {record}.file; stat -c %a -- "$arg" > {record}.mode; }}
done
exit {answer}
""")
            (bin_dir / dialog).chmod(0o755)
            subprocess.run(['/bin/bash', str(ROOT / 'libexec/aurora-recovery-key'), '--show'], check=True,
                           stdin=subprocess.DEVNULL,
                           env={'PATH': str(bin_dir), 'AURORA_RECOVERY_HANDOFF': str(handoff),
                                'AURORA_FIRSTBOOT_STATE': str(temporary / 'state')})
            result = {name: (temporary / f'record.{name}').read_text()
                      for name in ('argv', 'stdin', 'file', 'mode') if (temporary / f'record.{name}').exists()}
            result['acknowledged'] = (handoff / 'acknowledged').exists()
            result['left'] = sorted(p.name for p in handoff.iterdir())
            return result

    def test_zenity_reads_the_key_from_a_pipe(self):
        seen = self.show('zenity')
        self.assertNotIn(self.KEY, seen['argv'])
        self.assertIn(self.KEY, seen['stdin'])
        self.assertIn('--text-info', seen['argv'])
        self.assertTrue(seen['acknowledged'])

    def test_kdialog_reads_the_key_from_an_owner_only_file_that_is_removed(self):
        seen = self.show('kdialog')
        self.assertNotIn(self.KEY, seen['argv'])
        self.assertIn(self.KEY, seen['file'])
        self.assertEqual(seen['mode'].strip(), '600')
        self.assertEqual(seen['left'], ['acknowledged', 'key'])

    def test_a_dismissed_dialog_confirms_nothing_and_leaves_no_copy(self):
        for dialog in ('zenity', 'kdialog'):
            seen = self.show(dialog, answer=1)
            self.assertFalse(seen['acknowledged'])
            self.assertEqual(seen['left'], ['key'])


class HeaderAndUnlockTests(unittest.TestCase):
    def test_conversion_formats_256k_metadata(self):
        self.assertIn('reencrypt --encrypt --luks2-metadata-size 256k', INITRD)

    def test_a_sealed_root_opens_through_systemd_cryptsetup_after_the_enclave_driver(self):
        self.assertLess(INITRD.index('if aurora_sep_sealed; then'), INITRD.index("'Unlock Aurora root:'"))
        self.assertIn('attach root "$ROOT_DEV" - luks,tries=0', INITRD)
        self.assertIn('After=aurora-sep-initrd.service', (ROOT / 'systemd/aurora-initrd-root.service').read_text())

    def test_the_seal_removes_the_temporary_key_last(self):
        seal = section(FIRSTBOOT, 'seal_disk() {', '# The owner\'s password protects the disk')
        self.assertLess(seal.index('enroll --user'), seal.index('recovery "${replace[@]}"'))
        self.assertLess(seal.index('recovery "${replace[@]}"'), seal.index('remove-passphrase'))
        self.assertLess(seal.index('remove-passphrase'), seal.index('retire_key_files'))


if __name__ == '__main__':
    unittest.main()
