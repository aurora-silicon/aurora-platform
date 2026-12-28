"""The Secure Enclave disk password at first boot: when it is used, and the
recovery key's form. The enclave itself is qualified on hardware; the LUKS2
side runs in tests/loop-rekey."""
from pathlib import Path
import os
import select
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIRSTBOOT = (ROOT / 'libexec/aurora-firstboot').read_text()
INITRD = (ROOT / 'libexec/aurora-initrd-root').read_text()
POLICY = 'xart_writes={w} provision_keybag=1 xart_guard={g} trusted_keys={t} filevault_api=1 xarm_trace=0 refkey_v2=1 identity_override=1\n'
PARM = 'keystore_only:Key-store-only attach (1); also per-user key bags (2) (int)'


def section(text, start, end):
    return text[text.index(start):text.index(end)]


class CapabilityTests(unittest.TestCase):
    def capable(self, keystore='open', w=1, g=0, t=1, parm=PARM, tool=True, nixos=False, nixos_sep=False):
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
            nixos_marker = temporary / 'NIXOS'
            if nixos:
                nixos_marker.write_text('')
            sep_initrd = temporary / 'sep-initrd'
            if nixos_sep:
                sep_initrd.write_text('enabled\n')
            return subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                log() {{ :; }}
                state={temporary}
                AURORA_SEP_FDE={fde} AURORA_SEP_DEVICES={temporary / 'sys'}
                AURORA_NIXOS_MARKER={nixos_marker} AURORA_DECLARED_SEP_INITRD={sep_initrd}
                {functions}
                sep_modinfo() {{ printf '%s\\n' '{parm}'; }}
                sep_root_capable"""]).returncode == 0

    def test_an_enclave_that_can_open_a_user_bag_in_the_initrd(self):
        self.assertTrue(self.capable())

    def test_nixos_refuses_sealing_unless_initrd_declares_sep_support(self):
        self.assertFalse(self.capable(nixos=True, nixos_sep=False))
        self.assertTrue(self.capable(nixos=True, nixos_sep=True))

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
        for step in ('shred', 'rm -rf -- "${handoff:?}"', '> "$shown"'):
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
        self.assertIn('install -T -m 0400 -o "$uid" -g "$gid" -- "$key" "$stage/key"', publish)
        self.assertLess(publish.index('chown -- "$uid:$gid" "$stage"'),
                        publish.index('mv -T -- "$stage" "$handoff"'))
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

    def show(self, dialog, answer=0, second_answer=None):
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
            count_file = temporary / 'count'
            count_file.write_text('0\n')
            rc2 = answer if second_answer is None else second_answer
            # The stand-in records each call's argv, stdin, and any file arg.
            (bin_dir / dialog).write_text(f"""#!/bin/bash
n=$(< {count_file})
n=$((n + 1))
printf '%s\\n' "$n" > {count_file}
printf '=== call %s ===\\n' "$n" >> {record}.argv
printf '%s\\n' "$@" >> {record}.argv
cat >> {record}.stdin
for arg in "$@"; do
  [[ -f $arg ]] && {{ cat -- "$arg" >> {record}.file; stat -c %a -- "$arg" >> {record}.mode; }}
done
if (( n == 1 )); then exit {answer}; else exit {rc2}; fi
""")
            (bin_dir / dialog).chmod(0o755)
            subprocess.run(['/bin/bash', str(ROOT / 'libexec/aurora-recovery-key'), '--show'], check=True,
                           stdin=subprocess.DEVNULL,
                           env={'PATH': str(bin_dir), 'AURORA_RECOVERY_HANDOFF': str(handoff),
                                'AURORA_FIRSTBOOT_STATE': str(temporary / 'state')})
            result = {name: (temporary / f'record.{name}').read_text()
                      for name in ('argv', 'stdin', 'file', 'mode') if (temporary / f'record.{name}').exists()}
            result['calls'] = int(count_file.read_text().strip())
            result['acknowledged'] = (handoff / 'acknowledged').exists()
            result['left'] = sorted(p.name for p in handoff.iterdir())
            return result

    def test_zenity_reads_the_key_from_a_pipe(self):
        seen = self.show('zenity')
        self.assertNotIn(self.KEY, seen['argv'])
        self.assertIn(self.KEY, seen['stdin'])
        self.assertIn('--text-info', seen['argv'])
        self.assertTrue(seen['acknowledged'])

    def test_kdialog_reads_the_key_from_stdin_and_confirms_with_later_option(self):
        seen = self.show('kdialog')
        self.assertNotIn(self.KEY, seen['argv'])
        self.assertIn(self.KEY, seen['stdin'])
        self.assertNotIn('file', seen)
        self.assertIn('--textbox\n-\n', seen['argv'])
        self.assertIn('--yesno\n', seen['argv'])
        self.assertIn('--no-label\nLater\n', seen['argv'])
        self.assertEqual(seen['calls'], 2)
        self.assertTrue(seen['acknowledged'])
        self.assertEqual(seen['left'], ['acknowledged', 'key'])

    def test_kdialog_later_button_does_not_acknowledge(self):
        seen = self.show('kdialog', answer=0, second_answer=1)
        self.assertEqual(seen['calls'], 2)
        self.assertFalse(seen['acknowledged'])
        self.assertEqual(seen['left'], ['key'])

    def test_a_dismissed_dialog_confirms_nothing_and_leaves_no_copy(self):
        for dialog in ('zenity', 'kdialog'):
            seen = self.show(dialog, answer=1)
            self.assertFalse(seen['acknowledged'])
            self.assertEqual(seen['left'], ['key'])


class SecurityAuditRegressionTests(unittest.TestCase):
    """Regression tests for the security and lockout audit findings."""
    KEY = 'ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2'

    def _seal_env(self, temporary, dracut_rc=0, enroll_rc=0, test_pw_rc=0,
                  existing_user_tokens=0, existing_recovery_tokens=0,
                  dracut_readonly=False, keep_keyfiles=True, pre_recovery_key=False,
                  sleep_in_fde=0):
        temporary = Path(temporary)
        state = temporary / 'state'
        boot = temporary / 'boot'
        (boot / 'omarchy').mkdir(parents=True)
        state.mkdir()
        run_dir = temporary / 'run'
        run_dir.mkdir()
        dracut_conf = temporary / 'dracut.conf.d'
        dracut_conf.mkdir()
        if keep_keyfiles:
            (state / 'luks-key').write_bytes(b'k' * 64)
            (boot / 'omarchy/luks-key').write_bytes(b'k' * 64)
        if pre_recovery_key:
            (state / 'recovery-key').write_text(self.KEY)
            (state / 'recovery-key-user').write_text('alice\n')
        (boot / 'omarchy/encrypt.state').write_text(
            'format=1\nphase=configured\npartition=11111111-1111-1111-1111-111111111111\n'
            'luks_uuid=22222222-2222-2222-2222-222222222222\n'
        )
        trace = temporary / 'trace'
        trace.write_text('')
        bin_dir = temporary / 'bin'
        bin_dir.mkdir()
        fde = bin_dir / 'aurora-sep-fde'
        fde.write_text(f"""#!/bin/bash
cmd=$1; shift
echo "fde $cmd" >> {trace}
if [[ $cmd == enroll ]]; then
  for ((i=1; i<=$#; i++)); do
    if [[ ${{!i}} == --password-file ]]; then
      j=$((i + 1))
      p=${{!j}}
      stat -c '%a' "$(dirname -- "$p")" > {temporary}/secret_dir_mode.tmp
      mv {temporary}/secret_dir_mode.tmp {temporary}/secret_dir_mode
      dirname -- "$p" > {temporary}/secret_dir_path.tmp
      mv {temporary}/secret_dir_path.tmp {temporary}/secret_dir_path
    fi
  done
  (( {sleep_in_fde} == 0 )) || sleep {sleep_in_fde}
  exit {enroll_rc}
elif [[ $cmd == test ]]; then
  for arg in "$@"; do
    [[ $arg == --password-file ]] && exit {test_pw_rc}
  done
  exit 0
elif [[ $cmd == recovery ]]; then
  while (( $# > 0 )); do
    if [[ $1 == --recovery-key-file ]]; then
      printf '%s' '{self.KEY}' > "$2"
      exit 0
    fi
    shift
  done
  exit 1
elif [[ $cmd == remove-passphrase ]]; then
  echo "removed" > {temporary}/slot_removed
  exit 0
fi
exit 0
""")
        fde.chmod(0o755)
        dracut = bin_dir / 'dracut'
        dracut.write_text(f"""#!/bin/bash
echo "dracut $*" >> {trace}
test -f {dracut_conf}/90-aurora-sep-root.conf && echo "dracut-saw-conf" >> {trace}
exit {dracut_rc}
""")
        dracut.chmod(0o755)
        if dracut_readonly:
            (dracut_conf / '90-aurora-sep-root.conf.new').mkdir()
        functions = section(FIRSTBOOT, '# Overwrite, then unlink', '# Arch\'s sudoers')
        preamble = f"""
set -euo pipefail
state={state}
boot_dir={boot}
journal=$boot_dir/omarchy/encrypt.state
boot_key=$boot_dir/omarchy/luks-key
header_backup=$boot_dir/omarchy/luks-header-before-recovery.bin
recovery_key=$state/recovery-key
recovery_shown=$state/recovery-key-shown
phase=configured
partition=11111111-1111-1111-1111-111111111111
uuid=22222222-2222-2222-2222-222222222222
device=/dev/null
run_dir={run_dir}
rekey_dir={temporary}/missing-rekey
AURORA_SEP_FDE={fde}
AURORA_DRACUT_CONF_DIR={dracut_conf}
AURORA_MKINITCPIO_CONF={temporary}/no-mkinitcpio
AURORA_NIXOS_MARKER={temporary}/no-nixos
AURORA_DECLARED_SEP_INITRD={temporary}/no-sep-initrd
PATH={bin_dir}:$PATH
log() {{ echo "log: $*" >> {trace}; }}
warn() {{ echo "warn: $*" >> {trace}; }}
say() {{ :; }}
label() {{ :; }}
fail() {{ echo "FAIL: $*" >> {trace}; exit 1; }}
{functions}
sep_tokens() {{
  if [[ $1 == user ]]; then echo {existing_user_tokens}
  else echo {existing_recovery_tokens}
  fi
}}
key_file_slot() {{ [[ ! -e {temporary}/slot_removed ]] && echo 0 || true; }}
"""
        return state, boot, run_dir, dracut_conf, trace, preamble

    def test_blocker1_initrd_rebuild_runs_under_lock_before_removing_temporary_key(self):
        # 1a. If dracut fails, temporary keyslot and keyfiles are kept intact.
        with tempfile.TemporaryDirectory() as temporary:
            state, boot, _, _, trace, preamble = self._seal_env(temporary, dracut_rc=1)
            res = subprocess.run(['bash', '-c', preamble + 'seal_disk alice secretpw'],
                                 capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            lines = trace.read_text().splitlines()
            self.assertIn('dracut --regenerate-all --force', lines)
            self.assertNotIn('fde remove-passphrase', lines)
            self.assertTrue((state / 'luks-key').exists())
            self.assertTrue((boot / 'omarchy/luks-key').exists())
            self.assertFalse((state / 'disk-sealed').exists())
            self.assertFalse((state / 'disk-rekeyed').exists())
            self.assertIn('phase=configured', (boot / 'omarchy/encrypt.state').read_text())

        # 1b. On success, dracut runs after writing conf and BEFORE remove-passphrase,
        #     and respects flock on $run_dir/aurora-initrd-keymap.lock.
        with tempfile.TemporaryDirectory() as temporary:
            state, _, run_dir, _, trace, preamble = self._seal_env(temporary, dracut_rc=0)
            lock_path = run_dir / 'aurora-initrd-keymap.lock'
            # Hold the lock briefly in another process; seal_disk must wait for it.
            holder = subprocess.Popen(['bash', '-c', f"""
                exec 8> {lock_path}
                flock 8
                echo "lock-acquired" > {temporary}/lock_ready
                sleep 0.4
                echo "lock-released" >> {trace}
            """])
            try:
                while not (Path(temporary) / 'lock_ready').exists():
                    pass
                res = subprocess.run(['bash', '-c', preamble + 'seal_disk alice secretpw'],
                                     capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
            finally:
                holder.wait()
            lines = trace.read_text().splitlines()
            self.assertLess(lines.index('lock-released'), lines.index('dracut --regenerate-all --force'))
            self.assertIn('dracut-saw-conf', lines)
            self.assertLess(lines.index('dracut --regenerate-all --force'), lines.index('fde remove-passphrase'))
            self.assertTrue((state / 'disk-sealed').exists())

    def test_blocker2_errexit_stays_active_inside_seal_disk_via_protect_disk_for(self):
        # Unwritable dracut conf dir must abort inside protect_disk_for instead of
        # silently continuing into remove-passphrase and retiring key files.
        with tempfile.TemporaryDirectory() as temporary:
            state, boot, _, dracut_conf, trace, preamble = self._seal_env(temporary, dracut_readonly=True)
            res = subprocess.run(['bash', '-c', preamble + """
                sep_root_capable() { return 0; }
                protect_disk() { echo "protect_disk" >> """ + str(trace) + """; }
                protect_disk_for alice secretpw
            """], capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            lines = trace.read_text().splitlines()
            self.assertNotIn('fde remove-passphrase', lines)
            self.assertNotIn('protect_disk', lines)
            self.assertTrue((state / 'luks-key').exists())
            self.assertTrue((boot / 'omarchy/luks-key').exists())
            self.assertFalse((state / 'disk-sealed').exists())

        # When enroll refuses, protect_disk_for cleanly falls back to protect_disk.
        with tempfile.TemporaryDirectory() as temporary:
            _, _, _, _, trace, preamble = self._seal_env(temporary, enroll_rc=1)
            res = subprocess.run(['bash', '-c', preamble + """
                sep_root_capable() { return 0; }
                prompt_follows_keyboard() { :; }
                protect_disk() { echo "protect_disk_called" >> """ + str(trace) + """; }
                protect_disk_for alice secretpw
            """], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            lines = trace.read_text().splitlines()
            self.assertIn('protect_disk_called', lines)
            self.assertNotIn('fde remove-passphrase', lines)

    def test_blocker3_publish_stages_safely_and_blocks_symlink_directory_drop(self):
        uid = os.getuid()
        gid = os.getgid()
        test_uid = uid if 1000 <= uid < 60000 else 1000
        test_gid = gid if 1000 <= uid < 60000 else 1000

        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            state = temporary / 'state'
            state.mkdir()
            (state / 'recovery-key').write_text(self.KEY)
            (state / 'recovery-key-user').write_text('alice\n')
            run_dir = temporary / 'run'
            run_dir.mkdir()
            handoff = run_dir / 'handoff'
            handoff.mkdir(mode=0o700)
            victim = temporary / 'victim'
            victim.mkdir()
            # Attacker pre-creates directory symlinks inside $handoff.
            (handoff / 'key.new').symlink_to(victim)
            (handoff / 'key').symlink_to(victim)

            bin_dir = temporary / 'bin'
            bin_dir.mkdir()
            for tool in ('cat', 'chmod', 'chown', 'dirname', 'flock', 'install', 'mktemp', 'mv', 'rm', 'stat'):
                (bin_dir / tool).symlink_to(shutil.which(tool))
            id_log = temporary / 'id.log'
            (bin_dir / 'id').write_text(f"""#!/bin/bash
printf '%s\\n' "$*" >> {id_log}
[[ $2 == -- ]] || exit 2
case $1:$3 in
  -u:alice) echo {test_uid} ;;
  -g:alice) echo {test_gid} ;;
  -u:root) echo 0 ;;
  -g:root) echo 0 ;;
  -u:sys) echo 999 ;;
  -g:sys) echo 999 ;;
  -u:hi) echo 60000 ;;
  -g:hi) echo 60000 ;;
  *) exit 1 ;;
esac
""")
            (bin_dir / 'id').chmod(0o755)

            env = {'PATH': str(bin_dir), 'AURORA_FIRSTBOOT_STATE': str(state),
                   'AURORA_RECOVERY_HANDOFF': str(handoff)}
            res = subprocess.run(['/bin/bash', str(ROOT / 'libexec/aurora-recovery-key'), '--publish'],
                                 env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            # Victim directory must stay completely untouched!
            self.assertEqual(list(victim.iterdir()), [])
            self.assertTrue((handoff / 'key').is_file() and not (handoff / 'key').is_symlink())
            self.assertEqual((handoff / 'key').read_text(), self.KEY)
            self.assertEqual((handoff / 'key').stat().st_mode & 0o777, 0o400)
            self.assertEqual(handoff.stat().st_mode & 0o777, 0o700)
            self.assertIn('-- alice', id_log.read_text())

            # System / out-of-range UIDs are rejected.
            for bad_user in ('root', 'sys', 'hi', '-u'):
                shutil.rmtree(handoff, ignore_errors=True)
                (state / 'recovery-key-user').write_text(bad_user + '\n')
                bad = subprocess.run(['/bin/bash', str(ROOT / 'libexec/aurora-recovery-key'), '--publish'],
                                     env=env, capture_output=True, text=True)
                self.assertNotEqual(bad.returncode, 0, bad_user)
                self.assertFalse(handoff.exists())

            # Symlinked or missing recovery-key-user publishes nothing.
            target_user = temporary / 'u'
            target_user.write_text('alice\n')
            (state / 'recovery-key-user').unlink()
            (state / 'recovery-key-user').symlink_to(target_user)
            sym = subprocess.run(['/bin/bash', str(ROOT / 'libexec/aurora-recovery-key'), '--publish'],
                                 env=env, capture_output=True, text=True)
            self.assertEqual(sym.returncode, 0)
            self.assertFalse(handoff.exists())

            (state / 'recovery-key-user').unlink()
            missing = subprocess.run(['/bin/bash', str(ROOT / 'libexec/aurora-recovery-key'), '--publish'],
                                     env=env, capture_output=True, text=True)
            self.assertEqual(missing.returncode, 0)
            self.assertFalse(handoff.exists())

    def test_blocker4_resume_after_retire_key_files_and_setup_text_sealed_resume(self):
        # 4a. seal_disk resumes cleanly when keyfiles are already retired and
        #     both user and recovery tokens already exist.
        with tempfile.TemporaryDirectory() as temporary:
            state, boot, _, _, _, preamble = self._seal_env(
                temporary, existing_user_tokens=1, existing_recovery_tokens=1,
                keep_keyfiles=False, pre_recovery_key=True,
            )
            res = subprocess.run(['bash', '-c', preamble + 'seal_disk alice secretpw && echo "$seal_result"'],
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), 'sealed')
            self.assertTrue((state / 'disk-sealed').exists())
            self.assertTrue((state / 'disk-rekeyed').exists())
            self.assertIn('phase=finished', (boot / 'omarchy/encrypt.state').read_text())

        # 4b. setup_text handles an already-sealed disk by verifying the password
        #     with aurora-sep-fde instead of falling into protect_disk.
        setup_text_body = section(FIRSTBOOT, 'setup_text() {', '# BEGIN authorized_key')
        self.assertIn('verify_sealed_password "$password"', setup_text_body)
        self.assertNotIn('seal_disk "$username" "$password" ||', setup_text_body)
        with tempfile.TemporaryDirectory() as temporary:
            state, _, _, _, trace, preamble = self._seal_env(
                temporary, test_pw_rc=0, keep_keyfiles=False,
            )
            (state / 'disk-sealed').write_text('sealed\n')
            res = subprocess.run(['bash', '-c', preamble + 'verify_sealed_password secretpw'],
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn('fde test', trace.read_text().splitlines())
            # Wrong password fails cleanly.
        with tempfile.TemporaryDirectory() as temporary:
            state, _, _, _, _, preamble = self._seal_env(
                temporary, test_pw_rc=1, keep_keyfiles=False,
            )
            res = subprocess.run(['bash', '-c', preamble + 'verify_sealed_password wrongpw'],
                                 capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)

    def test_blocker5_empty_or_symlink_recovery_key_new_is_never_enrolled(self):
        functions = section(FIRSTBOOT, 'recovery_alphabet=', '# Enroll the password in key slot 1')
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            state = temporary / 'state'
            state.mkdir()
            rk = state / 'recovery-key'
            # Simulate crash leaving a 0-byte recovery-key.new.
            (state / 'recovery-key.new').write_text('')
            enrolled = temporary / 'enrolled'
            res = subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                state={state}
                recovery_key={rk}
                recovery_shown={state}/recovery-key-shown
                device=/dev/null
                label() {{ :; }}
                fail() {{ echo "FAIL: $*" >&2; exit 1; }}
                cryptsetup() {{
                  if [[ $1 == open ]]; then
                    [[ -f {enrolled} ]] && cmp -s "$4" {enrolled}
                    return
                  elif [[ $1 == luksAddKey ]]; then
                    cat >/dev/null
                    cat -- "$5" > {enrolled}
                    return 0
                  fi
                  return 1
                }}
                b=outer
                {functions}
                add_recovery_key mypassword
                [[ $b == outer ]] || {{ echo "leaked b=$b" >&2; exit 1; }}
            """], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertRegex(enrolled.read_text(), r'^([A-HJ-NP-Z2-9]{4}-){5}[A-HJ-NP-Z2-9]{4}$')
            self.assertEqual(rk.read_text(), enrolled.read_text())

            # Symlinked recovery-key.new is replaced without touching the target.
            rk.unlink()
            enrolled.unlink()
            target = temporary / 'victim'
            target.write_text('untouched')
            (state / 'recovery-key.new').symlink_to(target)
            res2 = subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                state={state}
                recovery_key={rk}
                recovery_shown={state}/recovery-key-shown
                device=/dev/null
                label() {{ :; }}
                fail() {{ echo "FAIL: $*" >&2; exit 1; }}
                cryptsetup() {{
                  if [[ $1 == open ]]; then
                    [[ -f {enrolled} ]] && cmp -s "$4" {enrolled}
                    return
                  elif [[ $1 == luksAddKey ]]; then
                    cat >/dev/null
                    cat -- "$5" > {enrolled}
                    return 0
                  fi
                  return 1
                }}
                {functions}
                add_recovery_key mypassword
            """], capture_output=True, text=True)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual(target.read_text(), 'untouched')
            self.assertRegex(enrolled.read_text(), r'^([A-HJ-NP-Z2-9]{4}-){5}[A-HJ-NP-Z2-9]{4}$')

    def test_blocker6_secret_dir_is_0700_and_cleaned_on_sigterm_and_error(self):
        # 6a. Secret is created inside a 0700 dir and cleaned on SIGTERM.
        with tempfile.TemporaryDirectory() as temporary:
            _, _, run_dir, _, _, preamble = self._seal_env(temporary, sleep_in_fde=5)
            proc = subprocess.Popen(['bash', '-c', preamble + 'seal_disk alice secretpw'],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                    start_new_session=True)
            mode_file = Path(temporary) / 'secret_dir_mode'
            path_file = Path(temporary) / 'secret_dir_path'
            try:
                while not path_file.exists():
                    if proc.poll() is not None:
                        break
                self.assertEqual(mode_file.read_text().strip(), '700')
                secret_dir = Path(path_file.read_text().strip())
                self.assertEqual(secret_dir.parent, run_dir)
                self.assertTrue(secret_dir.exists())
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                proc.stdout.close()
                proc.stderr.close()
            self.assertFalse(secret_dir.exists())
            self.assertEqual(list(run_dir.glob('aurora-seal.*')), [])

        # 6a-2. Secret dir is cleaned up on error and never weakens an existing 0700 rekey_dir.
        with tempfile.TemporaryDirectory() as temporary:
            _, _, _, _, _, preamble = self._seal_env(temporary, test_pw_rc=1)
            rekey_dir = Path(temporary) / 'rekey-0700'
            rekey_dir.mkdir(mode=0o700)
            res = subprocess.run(['bash', '-c', preamble + f'rekey_dir={rekey_dir}\nseal_disk alice secretpw'],
                                 capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(rekey_dir.stat().st_mode & 0o777, 0o700)
            self.assertEqual(list(rekey_dir.glob('aurora-seal.*')), [])

        # 6b. setup_text and setup_desktop show recovery key before removing $state/pending.
        setup_text_body = section(FIRSTBOOT, 'setup_text() {', '# BEGIN authorized_key')
        self.assertLess(setup_text_body.index('aurora-recovery-key" --console'),
                        setup_text_body.index('rm -- "$state/pending"'))
        setup_desktop_body = section(FIRSTBOOT, 'setup_desktop() {', 'setup_text() {')
        self.assertLess(setup_desktop_body.index('aurora-recovery-key" --console'),
                        setup_desktop_body.index('rm -- "$state/pending"'))

        # 6c. setup_preprovisioned writes owner and enables/starts handoff after protect_disk.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / 'state'
            state.mkdir()
            (state / 'pending').write_text('')
            calls = root / 'calls'
            auth_block = section(FIRSTBOOT, '# BEGIN authorized_key', '# END authorized_key')
            owner_fn = section(FIRSTBOOT, 'write_recovery_owner() {', 'seal_secret_dir=')
            setup_fn = section(FIRSTBOOT, 'setup_preprovisioned() {', '# Each attempt runs as its own process')
            res = subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                state={state}
                recovery_key={state}/recovery-key
                nixos_marker={root}/no-nixos
                esp_dir={root}/esp
                log() {{ :; }}
                warn() {{ :; }}
                fail() {{ echo "FAIL: $*" >&2; exit 1; }}
                label() {{ :; }}
                prepare() {{ :; }}
                read_journal() {{ :; }}
                disk_needs_password() {{ return 0; }}
                wheel_owner() {{ echo alice; }}
                ask_disk_password() {{ password=pw; }}
                protect_disk() {{ printf '%s' '{self.KEY}' > "$recovery_key"; }}
                allow_wheel() {{ :; }}
                systemctl() {{ echo "systemctl $*" >> {calls}; }}
                {owner_fn}
                {auth_block}
                {setup_fn}
                setup_preprovisioned
            """], stdin=subprocess.DEVNULL, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual((state / 'recovery-key-user').read_text().strip(), 'alice')
            ran = calls.read_text().splitlines()
            self.assertIn('systemctl enable aurora-recovery-key.service aurora-recovery-key-done.path', ran)
            self.assertIn('systemctl start --no-block aurora-recovery-key-done.path aurora-recovery-key.service', ran)
            self.assertFalse((state / 'pending').exists())

    def test_hardening_notes_unset_form_atomic_user_and_readme_fallback(self):
        # Failed unlock in aurora-initrd-root unsets AURORA_RECOVERY_FORM.
        open_continue = section(INITRD, 'omarchy_mac_encrypt_open_continue() {', 'if [[ ${BASH_SOURCE[0]}')
        self.assertGreaterEqual(open_continue.count('unset AURORA_RECOVERY_FORM'), 2)
        # password_hook writes $rekey_dir/user atomically via user.new.
        pw_hook = section(FIRSTBOOT, 'password_hook() {', '# NixOS declares the hooks')
        self.assertIn('> "$rekey_dir/user.new"', pw_hook)
        self.assertIn('mv -f "$rekey_dir/user.new" "$rekey_dir/user"', pw_hook)
        # README documents verbatim offline systemd-cryptsetup fallback.
        readme = (ROOT / 'README.md').read_text()
        self.assertIn('systemd-cryptsetup', readme)
        self.assertIn('verbatim', readme)


class ReviewFixRegressionTests(unittest.TestCase):
    """Regression tests for the four review findings at fce9a7b8."""
    KEY = 'ABCD-EFGH-JKMN-PQRS-TUVW-XYZ2'

    def _run_finding1_interrupt(self, stop_point):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / 'state'
            boot = root / 'boot'
            (boot / 'omarchy').mkdir(parents=True)
            state.mkdir()
            run_dir = root / 'run'
            run_dir.mkdir()
            rekey_dir = root / 'rekey'
            pam_dir = root / 'pam.d'
            pam_dir.mkdir()
            dracut_conf = root / 'dracut.conf.d'
            dracut_conf.mkdir()
            bin_dir = root / 'bin'
            bin_dir.mkdir()

            (state / 'desktop').write_text('desktop\n')
            (state / 'luks-key').write_bytes(b'k' * 64)
            (boot / 'omarchy/luks-key').write_bytes(b'k' * 64)
            (boot / 'omarchy/encrypt.state').write_text(
                'format=1\nphase=configured\npartition=11111111-1111-1111-1111-111111111111\n'
                'luks_uuid=22222222-2222-2222-2222-222222222222\n'
            )
            (pam_dir / 'sddm').write_text(
                '#%PAM-1.0\n'
                '# aurora-firstboot: the owner password also becomes the disk password\n'
                'auth optional pam_exec.so quiet expose_authtok /usr/lib/aurora/aurora-password-hook\n'
                'auth substack password-auth\n'
            )

            calls = root / 'systemctl.calls'
            calls.write_text('')
            kill_flag = root / 'kill_once'
            kill_flag.write_text('1\n')
            user_tokens_file = root / 'user_tokens'
            user_tokens_file.write_text('0\n')
            rec_tokens_file = root / 'rec_tokens'
            rec_tokens_file.write_text('0\n')
            slot_removed = root / 'slot_removed'

            checker = bin_dir / 'unix_chkpwd'
            checker.write_text('#!/bin/bash\nIFS= read -r -d "" p; [[ $1 == alice && $p == secretpw ]]\n')
            checker.chmod(0o755)

            fde = bin_dir / 'aurora-sep-fde'
            fde.write_text(f"""#!/bin/bash
cmd=$1; shift
case $cmd in
  enroll) echo 1 > {user_tokens_file}; exit 0 ;;
  recovery)
    echo 1 > {rec_tokens_file}
    while (( $# > 0 )); do
      if [[ $1 == --recovery-key-file ]]; then printf '%s' '{self.KEY}' > "$2"; exit 0; fi
      shift
    done
    exit 1 ;;
  test) exit 0 ;;
  remove-passphrase) echo 1 > {slot_removed}; exit 0 ;;
esac
exit 0
""")
            fde.chmod(0o755)

            dracut = bin_dir / 'dracut'
            dracut.write_text('#!/bin/bash\nexit 0\n')
            dracut.chmod(0o755)

            sync_bin = shutil.which('sync')
            sync_wrap = bin_dir / 'sync'
            sync_wrap.write_text(f"""#!/bin/bash
{sync_bin} "$@"
if [[ {stop_point} == after_retire && $# -eq 2 && $1 == {state} && $2 == {boot}/omarchy && -f {kill_flag} ]]; then
  rm -f -- {kill_flag}
  kill -9 "$PPID"
fi
""")
            sync_wrap.chmod(0o755)

            systemctl = bin_dir / 'systemctl'
            systemctl.write_text(f"""#!/bin/bash
if [[ {stop_point} == before_handoff && $1 == enable && $2 == aurora-recovery-key.service && -f {kill_flag} ]]; then
  rm -f -- {kill_flag}
  kill -9 "$PPID"
  exit 137
fi
printf '%s\\n' "$*" >> {calls}
""")
            systemctl.chmod(0o755)

            functions = section(FIRSTBOOT, '# Read data, never source instructions', '# Ask twice for the disk password')
            # Allow running the fce9a7b8 negative control as non-root without touching /run.
            functions = functions.replace('/run/aurora-disk-rekey.lock', '"${run_dir}/aurora-disk-rekey.lock"')
            preamble = f"""
set -euo pipefail
state={state}
boot_dir={boot}
esp_dir={root}/esp
run_dir={run_dir}
AURORA_RUN_DIR={run_dir}
AURORA_REKEY_DIR={rekey_dir}
AURORA_PAM_DIR={pam_dir}
AURORA_PAM_VENDOR_DIR={root}/vendor
AURORA_DECLARED_HOOKS={root}/no-declared
AURORA_NIXOS_OWNER={root}/no-owner.nix
AURORA_NIXOS_MARKER={root}/no-nixos
AURORA_DECLARED_SEP_INITRD={root}/no-sep-initrd
AURORA_SEP_FDE={fde}
AURORA_DRACUT_CONF_DIR={dracut_conf}
AURORA_MKINITCPIO_CONF={root}/no-mkinitcpio
AURORA_VCONSOLE_CONF={root}/no-vconsole
AURORA_X11_KEYBOARD_CONF={root}/no-x11
AURORA_DECLARED_KEYBOARD={root}/no-kbd
AURORA_UNIX_CHKPWD={checker}
PATH={bin_dir}:$PATH
log() {{ :; }}
warn() {{ :; }}
say() {{ :; }}
label() {{ :; }}
fail() {{ echo "FAIL: $*" >&2; exit 1; }}
getent() {{ [[ $1 == passwd && $2 == alice ]] && echo 'alice:x:1000:1000::/home/alice:/bin/bash'; }}
cryptsetup() {{ [[ $1 == luksUUID ]] && echo '22222222-2222-2222-2222-222222222222'; }}
{functions}
read_journal() {{
  phase=$(sed -n 's/^phase=//p' "$journal")
  partition=11111111-1111-1111-1111-111111111111
  uuid=22222222-2222-2222-2222-222222222222
  device=/dev/null
}}
sep_root_capable() {{ return 0; }}
sep_tokens() {{
  if [[ $1 == user ]]; then cat {user_tokens_file}
  else cat {rec_tokens_file}
  fi
}}
key_file_slot() {{ [[ ! -e {slot_removed} ]] && echo 0 || true; }}
"""
            # 1. Initial PAM sign-in queues the owner password and triggers the worker.
            pam1 = subprocess.run(
                ['bash', '-c', preamble + 'PAM_USER=alice PAM_TYPE=auth password_hook'],
                input=b'secretpw\0', capture_output=True,
            )
            self.assertEqual(pam1.returncode, 0, pam1.stderr.decode())
            self.assertTrue((rekey_dir / 'password').exists())

            # 2. First worker run is killed at the chosen interval.
            worker1 = subprocess.run(
                ['bash', '-c', preamble + 'rekey_from_owner_password'],
                capture_output=True, text=True,
            )
            self.assertNotEqual(worker1.returncode, 0, 'Worker must be killed at the injected stop point')
            self.assertFalse((rekey_dir / 'password').exists(), 'Worker consumed queued password early')
            self.assertFalse((state / 'luks-key').exists(), 'Temporary key file already retired')
            self.assertTrue((state / 'recovery-key').exists())
            self.assertNotIn('enable aurora-recovery-key.service aurora-recovery-key-done.path',
                             calls.read_text().splitlines())

            # 3. Normal PAM retry gate MUST still gate autologin and re-queue the password!
            gate = subprocess.run(
                ['bash', '-c', preamble + 'PAM_USER=alice PAM_TYPE=auth password_hook --gate'],
                capture_output=True, text=True,
            )
            self.assertEqual(gate.returncode, 1,
                             f'{stop_point}: autologin gate must stay closed until seal and handoff finalize')

            before_starts = calls.read_text().splitlines().count('start --no-block aurora-disk-rekey.service')
            pam2 = subprocess.run(
                ['bash', '-c', preamble + 'PAM_USER=alice PAM_TYPE=auth password_hook'],
                input=b'secretpw\0', capture_output=True,
            )
            self.assertEqual(pam2.returncode, 0, pam2.stderr.decode())
            self.assertTrue((rekey_dir / 'password').exists(),
                            f'{stop_point}: normal PAM login must re-queue password to resume finalization')
            after_starts = calls.read_text().splitlines().count('start --no-block aurora-disk-rekey.service')
            self.assertEqual(after_starts, before_starts + 1)

            # 4. Second worker run completes finalization and recovery-key handoff.
            worker2 = subprocess.run(
                ['bash', '-c', preamble + 'rekey_from_owner_password'],
                capture_output=True, text=True,
            )
            self.assertEqual(worker2.returncode, 0, worker2.stderr)
            self.assertTrue((state / 'disk-sealed').exists())
            self.assertTrue((state / 'disk-rekeyed').exists())
            self.assertFalse((state / 'rekey-in-progress').exists())
            self.assertIn('phase=finished', (boot / 'omarchy/encrypt.state').read_text())
            ran = calls.read_text().splitlines()
            self.assertIn('enable aurora-recovery-key.service aurora-recovery-key-done.path', ran)
            self.assertIn('start --no-block aurora-recovery-key-done.path aurora-recovery-key.service', ran)
            self.assertNotIn('aurora-password-hook', (pam_dir / 'sddm').read_text())

            # 5. Once finalized, PAM gate opens and login does nothing.
            gate_after = subprocess.run(
                ['bash', '-c', preamble + 'PAM_USER=alice PAM_TYPE=auth password_hook --gate'],
                capture_output=True, text=True,
            )
            self.assertEqual(gate_after.returncode, 0)
            pam3 = subprocess.run(
                ['bash', '-c', preamble + 'PAM_USER=alice PAM_TYPE=auth password_hook'],
                input=b'secretpw\0', capture_output=True,
            )
            self.assertEqual(pam3.returncode, 0)
            self.assertFalse((rekey_dir / 'password').exists())

    def test_finding1_normal_desktop_rekey_resumes_through_pam_gate(self):
        for stop_point in ('after_retire', 'before_handoff'):
            with self.subTest(stop_point=stop_point):
                self._run_finding1_interrupt(stop_point)

    def test_finding2_text_setup_restart_after_seal_resumes_text_and_sets_password(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / 'state'
            boot = root / 'boot'
            (boot / 'omarchy').mkdir(parents=True)
            state.mkdir()
            run_dir = root / 'run'
            run_dir.mkdir()
            bin_dir = root / 'bin'
            bin_dir.mkdir()

            # Exact state left when setup_text stops right after seal_disk and before chpasswd:
            # alice already exists in wheel (locked account), owner journal is present,
            # pending is still set, disk journal is finished and sealed.
            (state / 'pending').write_text('')
            (state / 'owner').write_text('alice\naurora\n')
            (state / 'disk-sealed').write_text('sealed\n')
            (state / 'disk-rekeyed').write_text('rekeyed\n')
            (state / 'recovery-key').write_text(self.KEY)
            (boot / 'omarchy/encrypt.state').write_text(
                'format=1\nphase=finished\npartition=11111111-1111-1111-1111-111111111111\n'
                'luks_uuid=22222222-2222-2222-2222-222222222222\n'
            )

            mode_log = root / 'attempt_mode'
            chpasswd_log = root / 'chpasswd.log'
            for tool in ('awk', 'cat', 'chmod', 'cut', 'dirname', 'flock', 'grep', 'head', 'id',
                         'install', 'mktemp', 'mv', 'python3', 'rm', 'sed', 'shred', 'sync', 'tail', 'tr'):
                path = shutil.which(tool)
                if path:
                    (bin_dir / tool).symlink_to(path)
            (bin_dir / 'getent').write_text(
                '#!/bin/bash\n'
                'if [[ $1 == group && $2 == wheel ]]; then echo "wheel:x:10:alice"\n'
                'elif [[ $1 == passwd ]]; then echo "alice:x:1000:1000::/home/alice:/bin/bash"\n'
                'else exit 2; fi\n'
            )
            (bin_dir / 'systemctl').write_text(
                '#!/bin/bash\n'
                'if [[ $1 == show ]]; then echo multi-user.target; exit 0; fi\n'
                'exit 1\n'
            )
            (bin_dir / 'logger').write_text('#!/bin/bash\nexit 0\n')
            (bin_dir / 'busctl').write_text('#!/bin/bash\nexit 0\n')
            (bin_dir / 'plymouth').write_text('#!/bin/bash\nexit 1\n')
            (bin_dir / 'stty').write_text('#!/bin/bash\nexit 0\n')
            (bin_dir / 'kbd_mode').write_text('#!/bin/bash\nexit 0\n')
            (bin_dir / 'chvt').write_text('#!/bin/bash\nexit 0\n')
            for p in bin_dir.iterdir():
                if not p.is_symlink():
                    p.chmod(0o755)
            # Copy aurora-firstboot verbatim with a line-2 --attempt hook so the real main
            # dispatch runs unmodified and records the exact mode passed to --attempt.
            libexec = root / 'libexec'
            libexec.mkdir()
            attempt_handler = root / 'record-attempt.sh'
            attempt_handler.write_text(f"""#!/bin/bash
printf '%s\\n' "${{2:-}}" > {mode_log}
exit 0
""")
            attempt_handler.chmod(0o755)
            fb_lines = FIRSTBOOT.splitlines(keepends=True)
            (libexec / 'aurora-firstboot').write_text(
                fb_lines[0]
                + f'[[ ${{1:-}} != --attempt ]] || exec /bin/bash {attempt_handler} "$@"\n'
                + ''.join(fb_lines[1:])
            )
            (libexec / 'aurora-firstboot').chmod(0o755)
            (libexec / 'aurora-firstboot-handoff').write_text('#!/bin/bash\nexit 0\n')
            (libexec / 'aurora-firstboot-handoff').chmod(0o755)

            env = {
                'PATH': str(bin_dir),
                'AURORA_FIRSTBOOT_STATE': str(state),
                'AURORA_BOOT_DIR': str(boot),
                'AURORA_ESP_DIR': str(root / 'esp'),
                'AURORA_RUN_DIR': str(run_dir),
                'AURORA_FIRSTBOOT_TTY': str(root / 'no-tty'),
            }
            res = subprocess.run(
                ['/bin/bash', str(libexec / 'aurora-firstboot')],
                env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(mode_log.read_text().strip(), 'text',
                             'Restarting interrupted text setup must choose text, never preprovisioned')

            # Also verify the resumed setup_text path verifies the sealed password and runs chpasswd.
            fde = bin_dir / 'aurora-sep-fde'
            fde.write_text(
                '#!/bin/bash\n'
                '[[ $1 == test && $2 == --password-file ]] || exit 1\n'
                '[[ $(<"$3") == secretpw ]]\n'
            )
            fde.chmod(0o755)
            setup_text_fns = section(FIRSTBOOT, '# Read data, never source instructions', '# Arch\'s sudoers')
            setup_text_body = section(FIRSTBOOT, 'setup_text() {', '# Each attempt runs as its own process')
            # Avoid root-only /etc/hostname and /proc/sys/kernel/hostname writes in non-root test.
            setup_text_body = (
                setup_text_body
                .replace('/etc/hostname.aurora-new', f'{root}/hostname.new')
                .replace('/etc/hostname', f'{root}/hostname')
                .replace('/proc/sys/kernel/hostname', f'{root}/proc-hostname')
                .replace('/etc/NIXOS', f'{root}/no-nixos')
            )
            shutil.copy2(ROOT / 'libexec/aurora-recovery-key', libexec / 'aurora-recovery-key')
            (libexec / 'run_text.sh').write_text(f"""#!/bin/bash
set -euo pipefail
state={state}
boot_dir={boot}
esp_dir={root}/esp
run_dir={run_dir}
export AURORA_RUN_DIR={run_dir}
export AURORA_FIRSTBOOT_STATE={state}
export AURORA_RECOVERY_HANDOFF={run_dir}/handoff
export AURORA_SEP_FDE={fde}
export PATH={bin_dir}:$PATH
log() {{ :; }}
warn() {{ :; }}
say() {{ :; }}
label() {{ :; }}
fail() {{ echo "FAIL: $*" >&2; exit 1; }}
prepare() {{ :; }}
allow_wheel() {{ :; }}
sync() {{ :; }}
disk_rekeyed() {{ [[ -e $state/disk-rekeyed ]]; }}
id() {{ [[ $1 == -u ]] && echo 1000 || return 0; }}
usermod() {{ :; }}
chpasswd() {{ cat > {chpasswd_log}; }}
{setup_text_fns}
read_journal() {{
  phase=finished
  partition=11111111-1111-1111-1111-111111111111
  uuid=22222222-2222-2222-2222-222222222222
  device=/dev/null
}}
{setup_text_body}
setup_text
""")
            # Wrong password must fail before chpasswd and keep pending.
            wrong = subprocess.run(
                ['/bin/bash', str(libexec / 'run_text.sh')],
                input='wrongpw\nwrongpw\n', capture_output=True, text=True,
            )
            self.assertNotEqual(wrong.returncode, 0)
            self.assertFalse(chpasswd_log.exists())
            self.assertTrue((state / 'pending').exists())

            # Correct sealed password unlocks the account via chpasswd, shows recovery key, clears pending.
            right = subprocess.run(
                ['/bin/bash', str(libexec / 'run_text.sh')],
                input='secretpw\nsecretpw\n\n', capture_output=True, text=True,
            )
            self.assertEqual(right.returncode, 0, right.stderr)
            self.assertEqual(chpasswd_log.read_text(), 'alice:secretpw\n')
            self.assertIn(self.KEY, right.stdout)
            self.assertFalse((state / 'recovery-key').exists())
            self.assertTrue((state / 'recovery-key-shown').exists())
            self.assertFalse((state / 'pending').exists())

    def test_finding3_preprovisioned_console_resume_opens_tty_and_presents_recovery_key(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / 'state'
            boot = root / 'boot'
            (boot / 'omarchy').mkdir(parents=True)
            state.mkdir()
            run_dir = root / 'run'
            run_dir.mkdir()
            bin_dir = root / 'bin'
            bin_dir.mkdir()

            # Console-only preprovisioned install interrupted AFTER protect_disk finished:
            # disk journal is finished, temp keys are gone, recovery key is unshown, pending still set.
            (state / 'pending').write_text('')
            (state / 'recovery-key').write_text(self.KEY)
            (boot / 'omarchy/encrypt.state').write_text(
                'format=1\nphase=finished\npartition=11111111-1111-1111-1111-111111111111\n'
                'luks_uuid=22222222-2222-2222-2222-222222222222\n'
            )

            sys_calls = root / 'systemctl.calls'
            sys_calls.write_text('')
            log_file = root / 'firstboot.log'
            log_file.write_text('')

            for tool in ('awk', 'cat', 'chmod', 'cut', 'dirname', 'flock', 'grep', 'head', 'id',
                         'install', 'mktemp', 'mv', 'python3', 'rm', 'sed', 'shred', 'stty',
                         'sync', 'tail', 'tr'):
                path = shutil.which(tool)
                if path:
                    (bin_dir / tool).symlink_to(path)
            (bin_dir / 'getent').write_text(
                '#!/bin/bash\n'
                'if [[ $1 == group && $2 == wheel ]]; then echo "wheel:x:10:alice"\n'
                'elif [[ $1 == passwd ]]; then echo "alice:x:1000:1000::/home/alice:/bin/bash"\n'
                'else exit 2; fi\n'
            )
            (bin_dir / 'systemctl').write_text(f"""#!/bin/bash
printf '%s\\n' "$*" >> {sys_calls}
if [[ $1 == show ]]; then echo multi-user.target; exit 0; fi
if [[ $1 == cat ]]; then exit 1; fi
exit 0
""")
            (bin_dir / 'logger').write_text(f'#!/bin/bash\nprintf "%s\\n" "$*" >> {log_file}\n')
            (bin_dir / 'busctl').write_text('#!/bin/bash\nexit 0\n')
            (bin_dir / 'plymouth').write_text('#!/bin/bash\nexit 1\n')
            (bin_dir / 'cryptsetup').write_text(
                '#!/bin/bash\n'
                '[[ $1 == luksUUID ]] && echo 22222222-2222-2222-2222-222222222222\n'
            )
            for p in bin_dir.iterdir():
                if not p.is_symlink():
                    p.chmod(0o755)

            libexec = root / 'libexec'
            libexec.mkdir()
            shutil.copy2(ROOT / 'libexec/aurora-firstboot', libexec / 'aurora-firstboot')
            shutil.copy2(ROOT / 'libexec/aurora-recovery-key', libexec / 'aurora-recovery-key')
            (libexec / 'aurora-firstboot-handoff').write_text('#!/bin/bash\nexit 0\n')
            (libexec / 'aurora-firstboot-handoff').chmod(0o755)

            # On --attempt, run the real setup_preprovisioned inheriting the parent's stdin/stdout/stderr
            # so we verify whether the parent actually opened the console before invoking --attempt.
            attempt_script = root / 'attempt.sh'
            wheel_fn = section(FIRSTBOOT, 'wheel_owner() {', 'if [[ ${1:-} != --password-hook')
            journal_fns = section(FIRSTBOOT, '# Read data, never source instructions', '# Overwrite, then unlink')
            owner_fn = section(FIRSTBOOT, 'write_recovery_owner() {', 'seal_secret_dir=')
            auth_block = section(FIRSTBOOT, '# BEGIN authorized_key', '# END authorized_key')
            setup_pre_fn = section(FIRSTBOOT, 'setup_preprovisioned() {', '# Each attempt runs as its own process')
            attempt_script.write_text(f"""#!/bin/bash
set -euo pipefail
state={state}
boot_dir={boot}
esp_dir={root}/esp
nixos_marker={root}/no-nixos
log() {{ :; }}
warn() {{ :; }}
say() {{ :; }}
label() {{ :; }}
fail() {{ echo "FAIL: $*" >&2; exit 1; }}
prepare() {{ :; }}
allow_wheel() {{ :; }}
{wheel_fn}
{journal_fns}
{owner_fn}
{auth_block}
{setup_pre_fn}
BASH_SOURCE=({libexec}/aurora-firstboot)
setup_preprovisioned
""")
            (libexec / 'attempt-preprovisioned').write_text(
                attempt_script.read_text().replace(f'BASH_SOURCE=({libexec}/aurora-firstboot)\n', '')
            )
            (libexec / 'attempt-preprovisioned').chmod(0o755)
            fb_lines = FIRSTBOOT.splitlines(keepends=True)
            (libexec / 'aurora-firstboot').write_text(
                fb_lines[0]
                + f'[[ ${{1:-}} != --attempt ]] || exec /bin/bash {libexec}/attempt-preprovisioned "$@"\n'
                + ''.join(fb_lines[1:])
            )
            (libexec / 'aurora-firstboot').chmod(0o755)

            master_fd, slave_fd = os.openpty()
            tty_path = os.ttyname(slave_fd)
            pty_output = bytearray()
            stop_reader = threading.Event()
            responded = threading.Event()

            def read_pty():
                while not stop_reader.is_set():
                    ready, _, _ = select.select([master_fd], [], [], 0.1)
                    if not ready:
                        continue
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    pty_output.extend(chunk)
                    if not responded.is_set() and b'Press Enter once you have written it down.' in pty_output:
                        os.write(master_fd, b'\n')
                        responded.set()

            reader = threading.Thread(target=read_pty, daemon=True)
            reader.start()
            try:
                env = {
                    'PATH': str(bin_dir),
                    'AURORA_FIRSTBOOT_STATE': str(state),
                    'AURORA_BOOT_DIR': str(boot),
                    'AURORA_ESP_DIR': str(root / 'esp'),
                    'AURORA_RUN_DIR': str(run_dir),
                    'AURORA_RECOVERY_HANDOFF': str(run_dir / 'handoff'),
                    'AURORA_FIRSTBOOT_TTY': tty_path,
                }
                res = subprocess.run(
                    ['/bin/bash', str(libexec / 'aurora-firstboot')],
                    env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
                )
            finally:
                stop_reader.set()
                reader.join(timeout=2)
                os.close(slave_fd)
                os.close(master_fd)

            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn('first-boot mode: preprovisioned-disk', log_file.read_text())
            text = pty_output.decode('utf-8', errors='replace')
            self.assertIn('Your recovery key', text, 'Console resume must open the TTY and display the recovery key')
            self.assertIn(self.KEY, text)
            self.assertTrue(responded.is_set())
            self.assertFalse((state / 'recovery-key').exists(), 'Recovery key must be retired after console confirmation')
            self.assertTrue((state / 'recovery-key-shown').exists())
            self.assertFalse((state / 'pending').exists())
            self.assertNotIn('enable aurora-recovery-key.service aurora-recovery-key-done.path',
                             sys_calls.read_text().splitlines())

    def test_finding4_publish_and_console_acknowledgment_are_serialized(self):
        uid = os.getuid()
        gid = os.getgid()
        test_uid = uid if 1000 <= uid < 60000 else 1000
        test_gid = gid if 1000 <= uid < 60000 else 1000

        def make_env(root):
            state = root / 'state'
            state.mkdir()
            (state / 'recovery-key').write_text(self.KEY)
            (state / 'recovery-key-user').write_text('alice\n')
            run_dir = root / 'run'
            run_dir.mkdir()
            handoff = run_dir / 'handoff'
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            for tool in ('cat', 'chmod', 'dirname', 'flock', 'install', 'mktemp', 'mv', 'rm',
                         'seq', 'shred', 'sleep', 'stat', 'sync'):
                path = shutil.which(tool)
                if path:
                    (bin_dir / tool).symlink_to(path)
            (bin_dir / 'id').write_text(f"""#!/bin/bash
[[ $2 == -- && $3 == alice ]] || exit 1
case $1 in -u) echo {test_uid} ;; -g) echo {test_gid} ;; *) exit 1 ;; esac
""")
            (bin_dir / 'id').chmod(0o755)
            staged = root / 'publish_staged'
            release = root / 'release_publish'
            real_chown = shutil.which('chown')
            (bin_dir / 'chown').write_text(f"""#!/bin/bash
{real_chown} "$@"
: > {staged}
for _ in $(seq 1 60); do
  [[ -e {release} ]] && break
  sleep 0.05
done
""")
            (bin_dir / 'chown').chmod(0o755)
            env = {
                'PATH': str(bin_dir),
                'AURORA_FIRSTBOOT_STATE': str(state),
                'AURORA_RECOVERY_HANDOFF': str(handoff),
            }
            return state, run_dir, handoff, staged, release, env

        # 4a. --publish stages while --console confirms and retires: --publish must never leave
        #     a handoff copy behind after --console reports retirement.
        with tempfile.TemporaryDirectory() as temporary:
            state, run_dir, handoff, staged, release, env = make_env(Path(temporary))
            console = subprocess.Popen(
                ['/bin/bash', str(ROOT / 'libexec/aurora-recovery-key'), '--console'],
                env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            pub = None
            try:
                buf = bytearray()
                deadline = time.monotonic() + 5.0
                while b'It is shown only once.\n\n' not in buf and time.monotonic() < deadline:
                    ready, _, _ = select.select([console.stdout], [], [], 0.1)
                    if ready:
                        chunk = os.read(console.stdout.fileno(), 4096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                self.assertIn(b'It is shown only once.\n\n', buf)

                pub = subprocess.Popen(
                    ['/bin/bash', str(ROOT / 'libexec/aurora-recovery-key'), '--publish'],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                deadline = time.monotonic() + 5.0
                while not staged.exists() and time.monotonic() < deadline:
                    if pub.poll() is not None:
                        break
                    time.sleep(0.02)
                self.assertTrue(staged.exists(), f'--publish did not reach staging: {pub.stderr.read() if pub.poll() is not None else ""}')

                # User confirms on console while --publish is mid-flight before mv -T.
                console.stdin.write(b'\n')
                console.stdin.flush()
                console.stdin.close()
                console.stdin = None
                time.sleep(0.25)
                release.write_text('go\n')

                pub_out, pub_err = pub.communicate(timeout=5)
                con_out, con_err = console.communicate(timeout=5)
                self.assertEqual(pub.returncode, 0, pub_err)
                self.assertEqual(console.returncode, 0, con_err.decode())
            finally:
                if pub is not None and pub.poll() is None:
                    pub.kill()
                    pub.wait()
                if pub is not None:
                    pub.stdout.close()
                    pub.stderr.close()
                if console.poll() is None:
                    console.kill()
                    console.wait()
                if console.stdin and not console.stdin.closed:
                    console.stdin.close()
                console.stdout.close()
                console.stderr.close()

            self.assertTrue((state / 'recovery-key-shown').exists())
            self.assertFalse((state / 'recovery-key').exists())
            self.assertFalse(handoff.exists(), 'Handoff copy must NOT survive after console retirement')
            self.assertEqual(list(run_dir.glob('.aurora-recovery-key.*')),
                             [p for p in run_dir.glob('.aurora-recovery-key.*') if p.name == '.aurora-recovery-key.lock'])

        # 4b. --publish racing with --acknowledged must also leave zero handoff copies.
        with tempfile.TemporaryDirectory() as temporary:
            state, run_dir, handoff, staged, release, env = make_env(Path(temporary))
            handoff.mkdir(mode=0o700)
            (handoff / 'key').write_text(self.KEY)
            (handoff / 'acknowledged').write_text('')

            pub = subprocess.Popen(
                ['/bin/bash', str(ROOT / 'libexec/aurora-recovery-key'), '--publish'],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            ack = subprocess.Popen(
                ['/bin/bash', str(ROOT / 'libexec/aurora-recovery-key'), '--acknowledged'],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                time.sleep(0.25)
                release.write_text('go\n')
                _, pub_err = pub.communicate(timeout=5)
                _, ack_err = ack.communicate(timeout=5)
                self.assertEqual(pub.returncode, 0, pub_err)
                self.assertEqual(ack.returncode, 0, ack_err)
            finally:
                for p in (pub, ack):
                    if p.poll() is None:
                        p.kill()
                        p.wait()
                    p.stdout.close()
                    p.stderr.close()

            self.assertTrue((state / 'recovery-key-shown').exists())
            self.assertFalse((state / 'recovery-key').exists())
            self.assertFalse(handoff.exists(), 'Handoff copy must NOT survive after --acknowledged retirement')


class HeaderAndUnlockTests(unittest.TestCase):
    def test_conversion_formats_256k_metadata(self):
        self.assertIn('reencrypt --encrypt --luks2-metadata-size 256k', INITRD)

    def test_conversion_key_slot_uses_pbkdf2_only_for_the_random_key(self):
        self.assertIn('--pbkdf pbkdf2 --pbkdf-force-iterations 1000 "${@:3}"', INITRD)
        # Only the conversion's own reencrypt gets the cheap KDF; nothing that
        # adds a password or recovery keyslot does.
        self.assertEqual(INITRD.count('--pbkdf pbkdf2'), 1)
        self.assertNotIn('--pbkdf pbkdf2', FIRSTBOOT)

    def test_a_sealed_root_opens_through_systemd_cryptsetup_after_the_enclave_driver(self):
        self.assertLess(INITRD.index('if aurora_sep_sealed; then'), INITRD.index('systemd-ask-password --timeout=0'))
        self.assertIn('attach root "$ROOT_DEV" - luks,tries=0', INITRD)
        self.assertIn('After=aurora-sep-initrd.service', (ROOT / 'systemd/aurora-initrd-root.service').read_text())

    def test_the_seal_removes_the_temporary_key_last(self):
        seal = section(FIRSTBOOT, 'seal_disk() {', '# The owner\'s password protects the disk')
        self.assertLess(seal.index('enroll --user'), seal.index('recovery "${replace[@]}"'))
        self.assertLess(seal.index('recovery "${replace[@]}"'), seal.index('sep_initrd_config'))
        self.assertLess(seal.index('sep_initrd_config'), seal.index('sep_rebuild_initrd'))
        self.assertLess(seal.index('sep_rebuild_initrd'), seal.index('remove-passphrase'))
        self.assertLess(seal.index('remove-passphrase'), seal.index('retire_key_files'))

    def test_rekey_finalizes_disk_rekeyed_before_disarming_pam_hooks(self):
        rekey = section(FIRSTBOOT, 'rekey_from_owner_password() {', '# Ask twice for the disk password')
        self.assertLess(rekey.index('enable_recovery_key_handoff "$user"'), rekey.index('mv -f "$state/disk-rekeyed.new" "$state/disk-rekeyed"'))
        self.assertLess(rekey.index('mv -f "$state/disk-rekeyed.new" "$state/disk-rekeyed"'), rekey.index('rm -f -- "$state/rekey-in-progress"'))
        self.assertLess(rekey.index('rm -f -- "$state/rekey-in-progress"'), rekey.index('disarm_password_hooks'))
        self.assertLess(rekey.index('disarm_password_hooks'), rekey.index('retire_declared_hooks'))



class SepPipefailRegressionTests(unittest.TestCase):
    @staticmethod
    def _extract_fn(path: Path, name: str) -> str:
        lines = path.read_text().splitlines()
        out = []
        capturing = False
        for line in lines:
            if line.startswith(f'{name}()'):
                capturing = True
            if capturing:
                out.append(line)
                if line == '}':
                    break
        assert out, f'function {name} not found in {path}'
        return '\n'.join(out)

    def test_aurora_sep_sealed_handles_large_luks_dump_under_pipefail(self):
        # Exceed the 64 KiB Linux pipe buffer so a pipe into grep -Eq under
        # set -euo pipefail would risk SIGPIPE (exit 141) on an early match.
        fn = self._extract_fn(ROOT / 'libexec/aurora-initrd-root', 'aurora_sep_sealed')
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / 'cryptsetup'
            stub.write_text(
                '#!/bin/bash\n'
                'printf "Tokens:\n  0: aurora-sep\n"\n'
                'python3 -c "print(\'pad \' * 32768)"\n'
            )
            stub.chmod(0o755)
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}")
            run_script = f"set -euo pipefail\n{fn}\nROOT_DEV=/dev/fake-root\naurora_sep_sealed\n"
            res = subprocess.run(['bash', '-c', run_script], env=env, text=True, capture_output=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_sep_modinfo_check_handles_large_output_under_pipefail(self):
        fb = ROOT / 'libexec/aurora-firstboot'
        ks_fn = self._extract_fn(fb, 'sep_keystore_state')
        fn_name = None
        for line in fb.read_text().splitlines():
            if line.endswith('() {') and 'sep_' in line:
                fn_name = line.split('()', 1)[0]
            if 'sep_modinfo' in line and 'keystore_only' in line:
                break
        self.assertIsNotNone(fn_name)
        check_fn = self._extract_fn(fb, fn_name)
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp)
            sep_fde = base_dir / 'aurora-sep-fde'
            sep_fde.write_text('#!/bin/bash\nexit 0\n')
            sep_fde.chmod(0o755)
            diag = base_dir / 'sep' / '0000.sep' / 'diag'
            diag.mkdir(parents=True)
            (diag / 'keystore').write_text('open\n')
            (diag / 'policy').write_text('trusted_keys=1 xart_writes=1 xart_guard=0\n')
            script = (
                f"set -euo pipefail\n{ks_fn}\n{check_fn}\n"
                'log() { :; }\n'
                f'sep_fde="{sep_fde}"\n'
                f'sep_devices="{base_dir}/sep"\n'
                f'nixos_marker="{base_dir}/no-nixos"\n'
                f'declared_sep_initrd="{base_dir}/no-declared"\n'
                'sep_modinfo() {\n'
                '  printf "keystore_only:per-user key bags (bool)\n"\n'
                '  python3 -c "print(\'extra_parm: \' + \'x\' * 131072)"\n'
                '}\n'
                f'{fn_name}\n'
            )
            res = subprocess.run(['bash', '-c', script], text=True, capture_output=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)
