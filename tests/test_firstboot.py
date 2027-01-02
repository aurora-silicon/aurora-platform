import importlib.util
import os
from pathlib import Path
import re
import stat
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load_grub():
    spec = importlib.util.spec_from_file_location('harden_grub', ROOT / 'images/harden-grub.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BOOT = '0ba642d0-1111-4222-8333-444455556666'
EFI = '4866-D833'


class GrubTests(unittest.TestCase):
    def setUp(self):
        self.grub = load_grub()

    def assert_no_unhinted_search(self, text):
        for line in text.splitlines():
            if re.match(r'\s*search\b', line):
                self.assertIn('--hint=', line, line)
                self.assertIn('--no-floppy', line, line)

    def test_fedora_stub_locates_boot_before_any_search(self):
        stub = self.grub.fedora_stub(BOOT, '/grub2')
        self.assert_no_unhinted_search(stub)
        self.assertIn('set aurora_marker=/grub2/aurora-boot-' + BOOT, stub)
        locate = stub.index('test -f "($aurora_disk,gpt$aurora_number)$aurora_marker"')
        self.assertLess(locate, stub.index('set root="$aurora_boot"'))
        self.assertIn('export aurora_boot', stub)
        self.assertNotIn('--fs-uuid', stub)
        # A missing boot filesystem stops with a message; nothing else is probed.
        self.assertIn('Other disks are not searched', stub)
        self.assertNotIn('root-dev-only', stub)
        self.assertIn('"$fw_path"', stub)

    def test_duplicate_image_markers_never_select_the_first_copy(self):
        for generate, directory in ((self.grub.arch_stub, '/grub'), (self.grub.fedora_stub, '/grub2')):
            stub = generate(BOOT, directory)
            # Run the generated discovery loop with two GPT slots on one disk.
            loop = stub[stub.index('set aurora_boot='):stub.index('  set root=')]
            for slots, expected in (
                ('4 8', ''), ('8', 'hd0,gpt8'), ('4', 'hd0,gpt4'), ('', ''),
                ('4 33', ''), ('32 33', ''), ('4 128', ''), ('32 128', ''),
                ('33', 'hd0,gpt33'), ('128', 'hd0,gpt128'),
            ):
                script = """
                    aurora_disk=hd0 aurora_esp=hd0,gpt1
                    set() { export "$1"; }
                    test() {
                        for slot in $SLOTS; do
                            [[ $2 == "(hd0,gpt$slot)$MARKER" ]] && return 0
                        done
                        return 1
                    }
                """ + loop + '  :\nfi\nprintf "selected=%s" "$aurora_boot"'
                result = subprocess.run(['bash', '-ec', script], text=True, capture_output=True,
                                        env=dict(os.environ, SLOTS=slots, MARKER=f'{directory}/aurora-boot-{BOOT}'))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines()[-1], 'selected=' + expected)

    def test_arch_stub_compares_uuid_with_probe(self):
        stub = self.grub.arch_stub(BOOT.upper(), '/boot/grub')
        self.assert_no_unhinted_search(stub)
        self.assertIn('probe --set=aurora_uuid --fs-uuid', stub)
        self.assertIn(f'= "{BOOT}" ]', stub)

    def test_main_configuration_lookups_stay_on_startup_disk(self):
        main = ('insmod ext2\nsearch --no-floppy --fs-uuid --set=root ' + BOOT + '\n'
                'insmod fat\nsearch --no-floppy --fs-uuid --set=boot ' + EFI + '\n'
                'if [ x$feature_platform_search_hint = xy ]; then\n'
                '  search --no-floppy --fs-uuid --set=root --hint-bios=hd0,gpt2 --hint-efi=hd0,gpt2 ' + BOOT + '\n'
                'fi\n')
        hardened = self.grub.harden_main(main, EFI)
        self.assert_no_unhinted_search(hardened)
        self.assertNotIn('hint-efi=hd0', hardened)
        # The EFI partition is the one GRUB was loaded from; no UUID needed.
        self.assertIn('set boot="$aurora_esp"\nif [ -z "$boot" ]; then', hardened)
        self.assertTrue(hardened.startswith(self.grub.MARKER))
        self.assertEqual(self.grub.harden_main(hardened, EFI), hardened)
        upgraded = self.grub.harden_main(hardened, EFI, BOOT)
        self.assertEqual(upgraded.count('set root="$aurora_boot"'), 2)
        self.assertNotIn(BOOT, upgraded)
        self.assertEqual(upgraded.count(self.grub.MARKER), 1)

    def test_installed_fedora_tree_is_hardened_in_place(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for vendor in ('BOOT', 'fedora'):
                path = root / 'boot/efi/EFI' / vendor / 'grub.cfg'
                path.parent.mkdir(parents=True)
                path.write_text(f'search --fs-uuid --set=root {BOOT}\nset prefix=($root)/grub2\n'
                                'configfile ($root)/grub2/grub.cfg\n')
            main = root / 'boot/grub2/grub.cfg'
            main.parent.mkdir(parents=True)
            main.write_text(f'search --no-floppy --fs-uuid --set=boot {EFI}\n')
            changed = self.grub.harden(root, 'fedora', BOOT, EFI)
            self.assertIn(root / f'boot/grub2/aurora-boot-{BOOT}', changed)
            for vendor in ('BOOT', 'fedora'):
                self.assertEqual((root / 'boot/efi/EFI' / vendor / 'grub.cfg').read_text(),
                                 self.grub.fedora_stub(BOOT, '/grub2'))
            self.assertEqual(self.grub.harden(root, 'fedora', BOOT, EFI), [])

    def test_arch_core_is_replaced_only_when_it_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            core = root / 'boot/efi/EFI/BOOT/BOOTAA64.EFI'
            core.parent.mkdir(parents=True)
            core.write_bytes(b'grub-install core')
            main = root / 'boot/grub/grub.cfg'
            main.parent.mkdir(parents=True)
            main.write_text(f'search --no-floppy --fs-uuid --set=root {BOOT}\n')
            mkimage = root / 'grub-mkimage'
            mkimage.write_text('#!/bin/sh\nfor argument; do case $argument in\n'
                               '  --output=*) printf aurora-core > "${argument#--output=}";;\nesac; done\n')
            mkimage.chmod(0o755)
            changed = self.grub.harden(root, 'arch', BOOT, EFI, mkimage=str(mkimage), modules_dir=str(root))
            self.assertIn(core, changed)
            self.assertIn(root / f'boot/grub/aurora-boot-{BOOT}', changed)
            self.assertIn('set root="$aurora_boot"', main.read_text())
            self.assertNotIn('--fs-uuid', main.read_text())
            self.assertNotIn('--fs-uuid', core.with_name('grub.cfg').read_text())
            self.assertEqual(core.read_bytes(), b'aurora-core')
            # Run again, as after every update-grub: nothing is rewritten.
            self.assertEqual(self.grub.harden(root, 'arch', BOOT, EFI, mkimage=str(mkimage),
                                              modules_dir=str(root)), [])
            self.assertEqual(sorted(path.name for path in core.parent.iterdir()), ['BOOTAA64.EFI', 'grub.cfg'])


class SplashTests(unittest.TestCase):
    def test_encryption_percentage_is_in_the_message(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            fake = temporary / 'bin/plymouth'
            fake.parent.mkdir()
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$PLYMOUTH_LOG"\n')
            fake.chmod(0o755)
            wrapper = (ROOT / 'libexec/aurora-initrd-root').read_text()
            block = wrapper[wrapper.index('# BEGIN Aurora splash presentation'):
                            wrapper.index('# END Aurora splash presentation')]
            (temporary / 'splash.sh').write_text(block)
            script = f'''
set -euo pipefail
source "{ROOT}/vendor/omarchy-mac-encrypt"
PROGRESS_FILE={temporary}/progress
source {temporary}/splash.sh
omarchy_mac_encrypt_progress 0 "Encrypting your drive..."
printf '%s\\n' '{{"device_bytes":"370","device_size":"1000"}}' 'cryptsetup notice' \\
  '{{"device_bytes":"370","device_size":"1000"}}' '{{"device_bytes":"1000","device_size":"1000"}}' |
  omarchy_mac_encrypt_follow_reencrypt
'''
            log = temporary / 'plymouth.log'
            environment = dict(os.environ, PATH=f'{fake.parent}:{os.environ["PATH"]}',
                               PLYMOUTH_LOG=str(log), AURORA_SPLASH_MESSAGE=str(temporary / 'message'))
            result = subprocess.run(['bash', '-c', script], env=environment, capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout, 'cryptsetup notice\n')
            calls = [line for line in log.read_text().splitlines() if line != '--ping']
            KEEP_ON = "This takes a few minutes and happens only once. Don't turn off your Mac."
            self.assertEqual(calls, [
                'system-update --progress=0',
                'display-message --text=Encrypting your drive... 0%. ' + KEEP_ON,
                'system-update --progress=37',
                'hide-message --text=Encrypting your drive... 0%. ' + KEEP_ON,
                'display-message --text=Encrypting your drive... 37%. ' + KEEP_ON,
                'system-update --progress=100',
                'hide-message --text=Encrypting your drive... 37%. ' + KEEP_ON,
                'display-message --text=Encrypting your drive... 100%. ' + KEEP_ON,
            ])
            self.assertEqual((temporary / 'progress').read_text(), '100\n')


class UnitTests(unittest.TestCase):
    def test_greeter_waits_without_failing(self):
        dropin = (ROOT / 'systemd/aurora-display-manager.conf').read_text()
        self.assertNotIn('Requires=', dropin)
        self.assertIn('ConditionPathExists=!/var/lib/aurora/firstboot/pending', dropin)
        self.assertIn('After=aurora-firstboot.service', dropin)

    def test_console_logins_including_kmscon_wait_for_firstboot(self):
        service = (ROOT / 'systemd/aurora-firstboot.service').read_text()
        before = next(line for line in service.splitlines() if line.startswith('Before='))
        for unit in ('display-manager.service', 'getty@tty1.service',
                     'kmsconvt@tty1.service', 'kmscon.service', 'console-getty.service'):
            self.assertIn(unit, before)
        dropin = (ROOT / 'systemd/aurora-getty.conf').read_text()
        self.assertIn('ConditionPathExists=!/var/lib/aurora/firstboot/pending', dropin)
        self.assertIn('After=aurora-firstboot.service', dropin)
        makefile = (ROOT / 'Makefile').read_text()
        for target_dir in ('getty@.service.d', 'kmsconvt@.service.d',
                           'kmscon.service.d', 'console-getty.service.d',
                           'serial-getty@.service.d'):
            self.assertIn(f'{target_dir}/aurora-firstboot.conf', makefile)

    def test_setup_releases_the_splash_with_a_bound(self):
        service = (ROOT / 'systemd/aurora-firstboot.service').read_text()
        # The stock quit waits for setup, never the other way round, so the
        # splash survives until the disk-password prompt is done.
        after = next(line for line in service.splitlines() if line.startswith('After='))
        self.assertNotIn('plymouth-quit', after)
        self.assertIn('After=aurora-firstboot.service',
                      (ROOT / 'systemd/aurora-plymouth-quit.conf').read_text())
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        self.assertIn('timeout --kill-after=2 10 plymouth quit', script)
        self.assertIsNone(re.search(r'(?m)^\s*plymouth quit', script))
        # set -e must stay in force, so each attempt runs as its own process.
        self.assertIn('until "$BASH" "${BASH_SOURCE[0]}" --attempt "$mode"; do', script)

    def test_account_retry_takes_the_console_without_a_splash(self):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        retry = re.search(r'(?ms)^until .*? --attempt "\$mode"; do\n.*?^done$', script).group(0)
        with tempfile.TemporaryDirectory() as tmp:
            runner = Path(tmp) / 'setup'
            runner.write_text(r'''set -eu
error_file=reason
if [[ ${1:-} == --attempt ]]; then
  echo "$2" >>attempts
  [[ -f $error_file ]] && exit 0
  echo "Setup step failed" >"$error_file"
  exit 1
fi
mode=account
splash_up() { return 1; }
release_splash() { echo release >>events; }
show_text_console() {
  echo console >>events
  exec 0<enter 1>screen 2>&1
}
''' + retry)
            (Path(tmp) / 'enter').write_text('\n')
            result = subprocess.run(['bash', runner], cwd=tmp, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual((Path(tmp) / 'events').read_text().splitlines(), ['release', 'console'])
            self.assertEqual((Path(tmp) / 'attempts').read_text().splitlines(), ['account', 'account'])
            screen = (Path(tmp) / 'screen').read_text()
            self.assertIn('Setup step failed', screen)
            self.assertIn('press Enter', screen)

    def release(self, lifetime):
        """Run release_splash against a stand-in splash process; return (seconds, log)."""
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        functions = re.search(r'(?ms)^wait_exit\(\) \{.*?^release_splash\(\) \{.*?^\}$', script).group(0)
        # timeout runs an executable, so a shell function cannot isolate Plymouth.
        self.assertIn('/run/plymouth/pid', functions)
        functions = functions.replace('/run/plymouth/pid', '"$SPLASH_PID_FILE"')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake = root / 'plymouth'
            fake.write_text('#!/bin/sh\necho "$*" >> "$SPLASH_CALLS"\nexit 1\n')
            fake.chmod(0o755)
            pidfile = root / 'pid'
            calls = root / 'calls'
            env = dict(os.environ, PATH=f'{root}:{os.environ["PATH"]}',
                       SPLASH_PID_FILE=str(pidfile), SPLASH_CALLS=str(calls))
            # Keep the stand-in outside Bash so the wait exercises a non-child.
            with subprocess.Popen(['sleep', str(lifetime)]) as splash:
                try:
                    pidfile.write_text(f'{splash.pid}\n')
                    result = subprocess.run(['bash', '-c', f"""
                        set -euo pipefail
                        log() {{ echo "$*" >&2; }}
                        pgrep() {{ return 1; }}
                        {functions}
                        start=$EPOCHREALTIME
                        release_splash
                        echo "$start $EPOCHREALTIME"
                        """], env=env, capture_output=True, text=True, check=True, timeout=12)
                    self.assertEqual(calls.read_text().splitlines(), ['--ping'])
                    splash.wait(timeout=1)
                finally:
                    splash.kill()
            start, end = map(float, result.stdout.split())
            return end - start, result.stderr

    def test_the_splash_wait_ends_when_the_splash_exits(self):
        # The pidfd wait returns when the process exits, with no polling step.
        elapsed, log = self.release(0.3)
        self.assertLess(elapsed, 3)
        self.assertNotIn('stopping', log)
        # A splash that never exits is stopped after the 5 s bound.
        elapsed, log = self.release(60)
        self.assertGreaterEqual(elapsed, 5)
        self.assertLess(elapsed, 9)
        self.assertIn('stopping the boot splash', log)

    def test_unit_leaves_tty1_to_the_splash(self):
        # systemd's TTYReset/TTYVHangup on tty1 cut Plymouth off its keyboard,
        # so the splash's disk-password prompt never saw a keystroke.
        service = (ROOT / 'systemd/aurora-firstboot.service').read_text()
        self.assertIn('StandardInput=null', service)
        for setting in ('TTYPath', 'TTYReset', 'TTYVHangup', 'tty-force', 'StandardOutput=tty'):
            self.assertNotIn(setting, service)
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        self.assertIn('exec 0<>"$console" 1>&0 2>&0', script)

    def test_status_output_is_off_while_setup_owns_the_console(self):
        # Images boot with systemd.show_status=auto; once setup had waited a
        # few seconds, status lines and "A start job is running" covered the
        # text wizard's prompts. Status is turned off whatever it reads when
        # setup starts, then reset to the configured mode.
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        functions = re.search(r'(?ms)^show_status_call\(\) \{.*?^restore_console\(\) \{.*?^\}$', script).group(0)
        for shown in ('yes', 'no'):
            with self.subTest(shown=shown), tempfile.TemporaryDirectory() as temporary:
                log = Path(temporary) / 'modes'
                subprocess.run(['bash', '-c', f"""
                    systemctl() {{ echo {shown}; }}
                    busctl() {{ [[ $5 == SetShowStatus && $6 == s ]] && echo "mode=$7" >> {log}; }}
                    {functions}
                    quiet_console; restore_console"""], check=True)
                self.assertEqual(log.read_text().split(), ['mode=no', 'mode='])

    def test_unfinished_id_rebuild_starts_firstboot(self):
        service = (ROOT / 'systemd/aurora-firstboot.service').read_text()
        self.assertIn('ConditionPathExists=|/var/lib/aurora/firstboot/ids-changed', service)

    def test_id_rebuild_retries_without_reopening_owner_setup(self):
        # Owner setup removed pending even though the image builder failed.
        script = (ROOT / 'libexec/aurora-firstboot').read_text().replace('/proc/cmdline', '/dev/null')
        for builder, args in [('dracut', '--regenerate-all --force'), ('mkinitcpio', '-P')]:
            with self.subTest(builder=builder), tempfile.TemporaryDirectory() as temporary:
                state = Path(temporary)
                marker = state / 'ids-changed'
                marker.touch()
                for tool in ('rm', 'sync', 'flock'):
                    (state / tool).symlink_to(shutil.which(tool))
                stub = state / builder
                stub.write_text('#!/bin/bash\necho "$*" >> "$AURORA_FIRSTBOOT_STATE/calls"\nexit "$STATUS"\n')
                stub.chmod(0o755)
                env = dict(PATH=temporary, AURORA_FIRSTBOOT_STATE=temporary, AURORA_RUN_DIR=temporary,
                           AURORA_SYSTEMD_DIR=str(state / 'no-systemd'), AURORA_BOOT_DIR=str(state / 'no-boot'),
                           AURORA_NIXOS_MARKER=str(state / 'no-nixos'))
                for status, remaining, count in [('1', True, 1), ('0', False, 2), ('0', False, 2)]:
                    subprocess.run(['/bin/bash', '-c', script], env=dict(env, STATUS=status),
                                   check=True, timeout=10, capture_output=True)
                    self.assertEqual(marker.exists(), remaining)
                    self.assertFalse((state / 'pending').exists())
                    self.assertEqual((state / 'calls').read_text().splitlines(), [args] * count)

    def id_rebuild_env(self, temporary, systemd_run_status=None, loaded=False):
        state = Path(temporary)
        (state / 'ids-changed').touch()
        for tool in ('rm', 'sync', 'flock'):
            (state / tool).symlink_to(shutil.which(tool))
        calls = state / 'calls'
        for name, body in [('dracut', 'echo "dracut $*" >> CALLS'),
                           ('systemctl', f'echo {"loaded" if loaded else "not-found"}'),
                           ('systemd-run', f'echo "systemd-run $*" >> CALLS; exit {systemd_run_status or 0}')]:
            if name == 'systemd-run' and systemd_run_status is None:
                continue
            tool = state / name
            tool.write_text('#!/bin/bash\n' + body.replace('CALLS', str(calls)) + '\n')
            tool.chmod(0o755)
        own = state / 'aurora-firstboot'
        own.write_text('#!/bin/bash\n')
        own.chmod(0o755)
        (state / 'systemd').mkdir()
        env = dict(PATH=temporary, AURORA_FIRSTBOOT_STATE=temporary, AURORA_RUN_DIR=temporary,
                   AURORA_SYSTEMD_DIR=str(state / 'systemd'), AURORA_FIRSTBOOT_SELF=str(own),
                   AURORA_BOOT_DIR=str(state / 'no-boot'),
                   AURORA_NIXOS_MARKER=str(state / 'no-nixos'))
        return state, calls, env

    def run_firstboot(self, env, *args):
        script = (ROOT / 'libexec/aurora-firstboot').read_text().replace('/proc/cmdline', '/dev/null')
        return subprocess.run(['/bin/bash', '-c', script, 'aurora-firstboot', *args], env=env,
                              timeout=10, capture_output=True, text=True)

    def test_id_rebuild_waits_for_the_greeter(self):
        # The rebuild of a generic initrd took tens of seconds before the
        # greeter on the first boot. It is queued after graphical.target.
        with tempfile.TemporaryDirectory() as temporary:
            state, calls, env = self.id_rebuild_env(temporary, systemd_run_status=0)
            result = self.run_firstboot(env)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = calls.read_text().splitlines()
            self.assertEqual(len(lines), 1, lines)
            self.assertTrue(lines[0].startswith('systemd-run --no-block'), lines)
            for option in ('--unit=aurora-initrd-ids.service', '--property=After=graphical.target',
                           '--property=RequiresMountsFor=/boot', '--nice=10',
                           '--property=IOSchedulingClass=idle'):
                self.assertIn(option, lines[0])
            self.assertTrue(lines[0].endswith(str(state / 'aurora-firstboot') + ' --refresh-install-ids'))
            self.assertTrue((state / 'ids-changed').exists())

    def test_queued_id_rebuild_rebuilds_and_clears_the_marker(self):
        with tempfile.TemporaryDirectory() as temporary:
            state, calls, env = self.id_rebuild_env(temporary)
            for _ in range(2):
                result = self.run_firstboot(env, '--refresh-install-ids')
                self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(calls.read_text().splitlines(), ['dracut --regenerate-all --force'])
            self.assertFalse((state / 'ids-changed').exists())

    def test_id_rebuild_runs_now_when_it_cannot_be_queued(self):
        with tempfile.TemporaryDirectory() as temporary:
            state, calls, env = self.id_rebuild_env(temporary, systemd_run_status=1)
            result = self.run_firstboot(env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(calls.read_text().splitlines()[1:], ['dracut --regenerate-all --force'])
            self.assertFalse((state / 'ids-changed').exists())

    def test_id_rebuild_is_queued_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            state, calls, env = self.id_rebuild_env(temporary, systemd_run_status=0, loaded=True)
            result = self.run_firstboot(env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(calls.exists())
            self.assertTrue((state / 'ids-changed').exists())

    def test_id_rebuild_skips_initrds_rebuilt_since(self):
        # A keymap or Secure Enclave rebuild that ran while the queued one
        # waited for the lock already wrote every initrd with these IDs.
        with tempfile.TemporaryDirectory() as temporary:
            state, calls, env = self.id_rebuild_env(temporary)
            boot = state / 'boot'
            boot.mkdir()
            old, new = boot / 'initrd.img-7.3.0-1-aurora', boot / 'initrd.img-7.3.0-2-aurora'
            for image in (old, new):
                image.write_bytes(b'')
            marker = state / 'ids-changed'
            os.utime(marker, (1000, 1000))
            os.utime(old, (500, 500))
            os.utime(new, (2000, 2000))
            env = dict(env, AURORA_BOOT_DIR=str(boot))
            result = self.run_firstboot(env, '--refresh-install-ids')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(calls.read_text().splitlines(), ['dracut --regenerate-all --force'])
            self.assertFalse(marker.exists())
            marker.touch()
            os.utime(marker, (1000, 1000))
            os.utime(old, (2000, 2000))
            calls.unlink()
            result = self.run_firstboot(env, '--refresh-install-ids')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(calls.exists())
            self.assertFalse(marker.exists())

    def test_text_wizard_can_be_asked_for_recovery(self):
        service = (ROOT / 'systemd/aurora-firstboot.service').read_text()
        self.assertIn('ConditionPathExists=|/var/lib/aurora/firstboot/pending', service)
        self.assertIn('ConditionKernelCommandLine=|aurora.firstboot=text', service)

    def test_text_wizard_finishes_an_account_that_the_desktop_setup_left(self):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        functions = '\n'.join(
            re.search(r'(?ms)^' + name + r'\(\) \{.*?^\}$', script).group(0)
            for name in ('owner_exists', 'is_owner', 'never_had_password', 'desktop_setup_failed', 'wheel_owner',
                         'choose_mode'))
        ask_name = re.search(r"(?ms)^    while :; do\n      read -r -p 'Linux username: '.*?^    done$", script).group(0)
        gate = re.search(r'(?m)^  \[\[ \$\{1:-\} != --attempt \]\] && text_requested .*$', script).group(0)

        def run_case(hashes, files=('desktop',), wheel=''):
            with tempfile.TemporaryDirectory() as temporary:
                for name in files:
                    (Path(temporary) / name).touch()
                users = {f'user{number}': value for number, value in enumerate(hashes)}
                passwd = '\n'.join(['root:x:0:0::/root:/bin/bash'] + [
                    f'{name}:x:{1000 + number}:1000::/home/{name}:/bin/bash' for number, name in enumerate(users)])
                shadow = '\n'.join(f'{name}:{value}:20812:0:99999:7:::' for name, value in users.items())
                result = subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    state=$1 passwd=$2 shadow=$3 wheel=$4
                    text_requested() {{ return 0; }}
                    systemctl() {{ return 1; }}
                    getent() {{
                      case $1 in
                        passwd) if (( $# == 1 )); then printf '%s\\n' "$passwd"; else grep "^$2:" <<< "$passwd"; fi ;;
                        shadow) grep "^$2:" <<< "$shadow" ;;
                        group) grep "^$2:" <<< "wheel:x:10:$wheel" ;;
                      esac
                    }}
                    {functions}
                    choose_mode
                    {ask_name} > /dev/null <<< $'user0\\nfresh'
                    echo "$username"
                    set --
                    {gate}
                    echo wizard
                """, 'test', temporary, passwd, shadow, wheel], capture_output=True, text=True, check=True)
                return result.stdout.split()

        # The setup made the account and never set its password: nobody can
        # sign in, so the wizard starts and takes the account's name, also when
        # the account is in wheel.
        for never_set in ('!', '!!', '*', '!*'):
            self.assertEqual(run_case([never_set]), ['text', 'user0', 'wizard'], never_set)
        self.assertEqual(run_case(['!'], wheel='user0'), ['text', 'user0', 'wizard'])
        # Somebody can sign in, or could until the account was locked.
        self.assertEqual(run_case(['$y$hash'], wheel='user0'), ['preprovisioned', 'fresh'])
        self.assertEqual(run_case(['!$y$hash'], wheel='user0'), ['preprovisioned', 'fresh'])
        self.assertEqual(run_case(['!', '$y$hash'], wheel='user1'), ['preprovisioned', 'fresh'])
        # PAM can let an account with an empty password in.
        self.assertEqual(run_case([''], wheel='user0'), ['preprovisioned', 'fresh'])
        # An owner without a password that no desktop setup made (SSH keys).
        self.assertEqual(run_case(['!'], (), 'user0'), ['preprovisioned', 'fresh'])
        self.assertEqual(run_case(['!'], ('desktop', 'complete'), 'user0'), ['preprovisioned', 'fresh'])
        # Without any account the wizard starts as before.
        self.assertEqual(run_case([]), ['text', 'user0', 'wizard'])

    def test_desktop_setup_protects_the_disk_before_the_greeter(self):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        desktop = script[script.index('setup_desktop() {'):script.index('setup_text() {')]
        self.assertLess(desktop.index('protect_disk "$password"'), desktop.index('rm -- "$state/pending"'))
        self.assertIn('plymouth ask-for-password', script)
        self.assertLess(desktop.index('allow_wheel'), desktop.index('rm -- "$state/pending"'))

    def test_desktop_setup_lets_the_account_password_unlock_the_disk(self):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        desktop = script[script.index('setup_desktop() {'):script.index('setup_text() {')]
        # Account mode asks nothing on the splash: the hooks are armed before
        # the greeter or Plasma Setup can start.
        self.assertLess(desktop.index('arm_password_hooks'), desktop.index('rm -- "$state/pending"'))
        self.assertIn('[[ $mode != desktop ]] || ! password_hooks_available || mode=account', script)
        self.assertNotIn('chpasswd password', script)
        self.assertIn('account) setup_desktop account ;;', script)

    @staticmethod
    def hook_functions():
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        return script[script.index('pam_dir='):script.index('# Ask twice for the disk password')]

    PLASMALOGIN = '#%PAM-1.0\nauth     substack      password-auth\nsession  include       postlogin\n'
    AUTOLOGIN = '#%PAM-1.0\nauth     required      pam_permit.so\n'

    def run_hooks(self, pam, vendor, action, extra=''):
        return subprocess.run(['bash', '-c', f"""
            set -euo pipefail
            label() {{ :; }}
            AURORA_PAM_DIR={pam}
            AURORA_PAM_VENDOR_DIR={vendor}
            AURORA_DECLARED_HOOKS={pam}/../declared
            {extra}
            {self.hook_functions()}
            {action}"""])

    def test_greeter_hooks_use_vendor_files_through_a_temporary_override(self):
        hook = '/usr/lib/aurora/aurora-password-hook'
        with tempfile.TemporaryDirectory() as temporary:
            pam, vendor = Path(temporary) / 'pam.d', Path(temporary) / 'vendor'
            pam.mkdir()
            vendor.mkdir()
            # Fedora 44: the greeter's files are vendor files; sddm is edited in place.
            (vendor / 'plasmalogin').write_text(self.PLASMALOGIN)
            (vendor / 'plasmalogin-autologin').write_text(self.AUTOLOGIN)
            (pam / 'sddm').write_text(self.PLASMALOGIN)
            (pam / 'sddm').chmod(0o640)
            # A generated, read-only configuration is never edited.
            (pam / 'store').write_text('auth required pam_unix.so\n')
            (pam / 'gdm-password').symlink_to(pam / 'store')
            self.assertEqual(self.run_hooks(pam, vendor,
                'password_hooks_available; arm_password_hooks; arm_password_hooks').returncode, 0)
            login = (pam / 'plasmalogin').read_text().splitlines()
            self.assertTrue(login[0].startswith('# aurora-firstboot: a temporary copy'))
            self.assertEqual(login[1], '#%PAM-1.0')
            self.assertTrue(login[2].startswith('# aurora-firstboot: the owner password'))
            self.assertEqual(login[3], f'auth optional pam_exec.so quiet expose_authtok {hook}')
            self.assertEqual(login[4:], self.PLASMALOGIN.splitlines()[1:])
            self.assertIn(f'auth requisite pam_exec.so quiet {hook} --gate',
                          (pam / 'plasmalogin-autologin').read_text())
            self.assertEqual((pam / 'sddm').read_text().count(hook), 1)
            self.assertEqual((pam / 'sddm').stat().st_mode & 0o777, 0o640)
            self.assertEqual((pam / 'store').read_text(), 'auth required pam_unix.so\n')
            self.assertEqual((vendor / 'plasmalogin').read_text(), self.PLASMALOGIN)
            self.assertEqual(self.run_hooks(pam, vendor, 'disarm_password_hooks').returncode, 0)
            # The vendor files apply again; the edited file is as it was.
            self.assertFalse((pam / 'plasmalogin').exists())
            self.assertFalse((pam / 'plasmalogin-autologin').exists())
            self.assertEqual((pam / 'sddm').read_text(), self.PLASMALOGIN)

    def test_without_a_greeter_file_the_disk_password_is_asked_on_the_console(self):
        with tempfile.TemporaryDirectory() as temporary:
            pam, vendor = Path(temporary) / 'pam.d', Path(temporary) / 'vendor'
            pam.mkdir()
            vendor.mkdir()
            (pam / 'store').write_text('auth required pam_unix.so\n')
            for service in ('sddm', 'sddm-autologin', 'gdm-password'):
                (pam / service).symlink_to(pam / 'store')
            self.assertEqual(self.run_hooks(pam, vendor, 'password_hooks_available').returncode, 1)
            # A distribution can declare its own permanent hooks (NixOS).
            (Path(temporary) / 'declared').write_text('sddm\n')
            self.assertEqual(self.run_hooks(pam, vendor,
                'password_hooks_available && arm_password_hooks').returncode, 0)
            self.assertFalse(any(p.name.endswith('aurora-new') for p in pam.iterdir()))
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        self.assertIn('if [[ $mode == text || $mode == desktop ]]; then\n  release_splash', script)

    def test_owner_sign_in_is_handed_to_the_rekey_and_the_gate_holds_autologin(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            state = temporary / 'state'
            state.mkdir()
            (state / 'desktop').write_text('desktop\n')
            (state / 'luks-key').write_bytes(b'k' * 64)
            checker = temporary / 'unix_chkpwd'
            # The fake checker accepts only "right" for alice.
            checker.write_text('#!/bin/bash\nIFS= read -r -d "" p; [[ $1 == alice && $p == right ]]\n')
            checker.chmod(0o755)
            started = temporary / 'started'

            def hook(user, kind, password, *arguments):
                rekey = temporary / 'rekey'
                if rekey.exists():
                    for path in rekey.iterdir():
                        path.unlink()
                result = subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    label() {{ :; }}
                    log() {{ :; }}
                    getent() {{ [[ $2 == alice ]] && echo 'alice:x:1000:1000::/home/alice:/bin/bash'; [[ $2 == plasma-setup ]] && echo 'plasma-setup:x:990:990::/run/plasma-setup:/bin/sh'; true; }}
                    systemctl() {{ echo "$*" >> {started}; }}
                    state={state}
                    AURORA_REKEY_DIR={rekey}
                    AURORA_UNIX_CHKPWD={checker}
                    {self.hook_functions()}
                    PAM_USER={user} PAM_TYPE={kind} password_hook {' '.join(arguments)}"""],
                    input=password.encode() + b'\0')
                file = rekey / 'password'
                return result.returncode, file.read_text() if file.exists() else None

            self.assertEqual(hook('alice', 'auth', 'right'), (0, 'right'))
            self.assertEqual(hook('alice', 'auth', 'wrong'), (0, None))
            self.assertEqual(hook('plasma-setup', 'auth', 'right'), (0, None))
            self.assertEqual(hook('alice', 'session', 'right'), (0, None))
            self.assertEqual(started.read_text().splitlines(), ['start --no-block aurora-disk-rekey.service'])
            # The owner's automatic login waits for a password sign-in; the
            # setup user's does not.
            self.assertEqual(hook('alice', 'auth', '', '--gate')[0], 1)
            self.assertEqual(hook('plasma-setup', 'auth', '', '--gate')[0], 0)
            # Once the temporary key is gone, nothing is held or handed over.
            (state / 'luks-key').unlink()
            self.assertEqual(hook('alice', 'auth', '', '--gate')[0], 0)
            self.assertEqual(hook('alice', 'auth', 'right'), (0, None))

    def test_plasma_setup_runs_after_the_disk_step(self):
        dropin = (ROOT / 'systemd/aurora-plasma-setup.conf').read_text()
        self.assertIn('After=aurora-firstboot.service', dropin)
        self.assertIn('ConditionPathExists=!/var/lib/aurora/firstboot/pending', dropin)
        self.assertIn('ConditionPathExists=!/var/lib/aurora/firstboot/complete', dropin)
        self.assertNotIn('Requires=', dropin)
        with tempfile.TemporaryDirectory() as temporary:
            subprocess.run(['make', '-s', 'install-common', 'DESTDIR=' + temporary], cwd=ROOT, check=True)
            installed = Path(temporary) / 'usr/lib/systemd/system/plasma-setup.service.d/aurora-firstboot.conf'
            self.assertEqual(installed.read_text(), dropin)

    def test_selinux_labels_every_installed_program(self):
        pattern = (ROOT / 'selinux/aurora_firstboot.fc').read_text().split()[0]
        with tempfile.TemporaryDirectory() as temporary:
            subprocess.run(['make', '-s', 'install-common', 'DESTDIR=' + temporary], cwd=ROOT, check=True)
            programs = [path for path in (Path(temporary) / 'usr/lib/aurora').iterdir()
                        if path.is_file() and path.stat().st_mode & stat.S_IXUSR]
            self.assertGreaterEqual(len(programs), 4)
            for path in programs:
                self.assertRegex('/usr/lib/aurora/' + path.name, '^' + pattern + '$')

    def test_wheel_owner_and_choose_mode_detect_preprovisioned_account(self):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        wheel_fn = re.search(r'(?ms)^wheel_owner\(\) \{.*?^\}$', script).group(0)
        choose_fn = re.search(r'(?ms)^choose_mode\(\) \{.*?^\}$', script).group(0)

        def run_case(passwd_lines, wheel_line):
            import shlex
            result = subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                text_requested() {{ return 1; }}
                owner_exists() {{ return 1; }}
                desktop_setup_failed() {{ return 1; }}
                systemctl() {{ return 1; }}
                getent() {{
                  if [[ $1 == group && $2 == wheel ]]; then
                    [[ -n {shlex.quote(wheel_line)} ]] && printf '%s\\n' {shlex.quote(wheel_line)}
                  elif [[ $1 == passwd ]]; then
                    printf '%s\\n' {shlex.quote(passwd_lines)}
                  fi
                }}
                {wheel_fn}
                {choose_fn}
                owner=$(wheel_owner || true)
                mode=$(choose_mode)
                printf '%s|%s\\n' "$owner" "$mode"
            """], capture_output=True, text=True, check=True)
            return result.stdout.strip()

        # Regular wheel member is detected as preprovisioned owner.
        self.assertEqual(
            run_case(
                'root:x:0:0::/root:/bin/bash\n'
                'svc:x:1000:10::/var/empty:/usr/sbin/nologin\n'
                'bob:x:1001:1001::/home/bob:/bin/bash\n'
                'alice:x:1002:1002::/home/alice:/bin/bash',
                'wheel:x:10:root,svc,alice',
            ),
            'alice|preprovisioned',
        )
        # Primary GID matching wheel also qualifies.
        self.assertEqual(
            run_case(
                'alice:x:1000:10::/home/alice:/bin/zsh',
                'wheel:x:10:',
            ),
            'alice|preprovisioned',
        )
        # Non-wheel user does not qualify.
        self.assertEqual(
            run_case(
                'bob:x:1000:1000::/home/bob:/bin/bash',
                'wheel:x:10:',
            ),
            '|text',
        )

    def test_install_authorized_key_validates_and_installs_idempotently(self):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        block = script[script.index('# BEGIN authorized_key'):script.index('# END authorized_key')]
        valid_key = (
            'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
            ' owner@host'
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            esp = root / 'esp'
            (esp / 'omarchy').mkdir(parents=True)
            home = root / 'home/alice'
            home.mkdir(parents=True)

            def run_install(conf_text=None, symlink_conf=False):
                conf = esp / 'omarchy/install.conf'
                if conf.exists() or conf.is_symlink():
                    conf.unlink()
                if symlink_conf:
                    target = root / 'other'
                    target.write_text(conf_text)
                    conf.symlink_to(target)
                elif conf_text is not None:
                    conf.write_text(conf_text)
                return subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    esp_dir={esp}
                    log() {{ :; }}
                    warn() {{ printf 'WARN: %s\\n' "$*" >&2; }}
                    label() {{ :; }}
                    getent() {{
                      [[ $1 == passwd && $2 == alice ]] && printf 'alice:x:1000:1000::%s:/bin/bash\\n' {str(home)!r}
                    }}
                    {block}
                    install_authorized_key alice
                """], capture_output=True, text=True, check=True)

            # Valid key is installed once with strict permissions.
            run_install(f'format=1\nencrypt=0\nlane=edge\nauthorized_key={valid_key}\n')
            run_install(f'format=1\nencrypt=0\nlane=edge\nauthorized_key={valid_key}\n')
            auth_keys = home / '.ssh/authorized_keys'
            self.assertEqual(auth_keys.read_text().splitlines(), [valid_key])
            self.assertEqual((home / '.ssh').stat().st_mode & 0o777, 0o700)
            self.assertEqual(auth_keys.stat().st_mode & 0o777, 0o600)

            # Appending to an existing authorized_keys lacking a trailing newline
            # preserves the existing key on its own line rather than concatenating.
            second_key = (
                'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG5V0N3kC3vB1j4nC9J5vP5F8xX8oE8hH1gK7nM2pQ4r'
                ' second@host'
            )
            auth_keys.write_text(valid_key)  # intentionally no trailing newline
            run_install(f'format=1\nencrypt=0\nlane=edge\nauthorized_key={second_key}\n')
            self.assertEqual(auth_keys.read_text(), f'{valid_key}\n{second_key}\n')
            subprocess.run(['ssh-keygen', '-lf', str(auth_keys)], capture_output=True, check=True)

            # Invalid keys and symlinked install.conf are warned and ignored.
            auth_keys.unlink()
            for bad in (
                'command="/bin/sh" ' + valid_key,
                'ssh-dss AAAAB3NzaC1kc3MAAACBAAAA',
                'ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl',
            ):
                res = run_install(f'format=1\nencrypt=0\nlane=edge\nauthorized_key={bad}\n')
                self.assertIn('ignoring invalid authorized_key', res.stderr)
                self.assertFalse(auth_keys.exists())
            run_install(f'format=1\nencrypt=0\nlane=edge\nauthorized_key={valid_key}\n', symlink_conf=True)
            self.assertFalse(auth_keys.exists())

    def test_setup_preprovisioned_completes_without_interactive_wizard(self):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        auth_block = script[script.index('# BEGIN authorized_key'):script.index('# END authorized_key')]
        setup_fn = re.search(r'(?ms)^setup_preprovisioned\(\) \{.*?^\}$', script).group(0)
        valid_key = (
            'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
        )
        for scenario in ('declined', 'account'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                state = root / 'state'
                state.mkdir()
                (state / 'pending').write_text('')
                esp = root / 'esp'
                (esp / 'omarchy').mkdir(parents=True)
                (esp / 'omarchy/install.conf').write_text(
                    f'format=1\nencrypt=0\nlane=edge\nauthorized_key={valid_key}\n'
                )
                home = root / 'home/alice'
                home.mkdir(parents=True)
                calls = root / 'calls'
                needs_pw = 'return 1' if scenario == 'declined' else 'return 0'
                arg = '' if scenario == 'declined' else 'account'
                subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    state={state}
                    esp_dir={esp}
                    log() {{ :; }}
                    warn() {{ printf 'WARN: %s\\n' "$*" >&2; }}
                    fail() {{ printf 'FAIL: %s\\n' "$*" >&2; exit 1; }}
                    label() {{ :; }}
                    prepare() {{ echo prepare >> {calls}; }}
                    read_journal() {{ echo read_journal >> {calls}; }}
                    disk_needs_password() {{ {needs_pw}; }}
                    arm_password_hooks() {{ echo arm_password_hooks >> {calls}; }}
                    ask_disk_password() {{ echo ask_disk_password >> {calls}; exit 99; }}
                    protect_disk() {{ echo protect_disk >> {calls}; exit 99; }}
                    allow_wheel() {{ echo allow_wheel >> {calls}; }}
                    wheel_owner() {{ echo alice; }}
                    getent() {{
                      [[ $1 == passwd && $2 == alice ]] && printf 'alice:x:1000:1000::%s:/bin/bash\\n' {str(home)!r}
                    }}
                    {auth_block}
                    {setup_fn}
                    setup_preprovisioned {arg}
                """], check=True)
                self.assertFalse((state / 'pending').exists())
                self.assertEqual((state / 'complete').read_text().strip(), 'alice')
                self.assertEqual((home / '.ssh/authorized_keys').read_text().strip(), valid_key)
                ran = calls.read_text().splitlines()
                self.assertIn('allow_wheel', ran)
                if scenario == 'account':
                    self.assertIn('arm_password_hooks', ran)
                    self.assertEqual((state / 'desktop').read_text().strip(), 'desktop')
                else:
                    self.assertNotIn('arm_password_hooks', ran)
                    self.assertFalse((state / 'desktop').exists())

    def test_console_password_prompts_keep_leading_and_trailing_spaces(self):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        ask_fn = re.search(r'(?ms)^ask_disk_password\(\) \{.*?^\}$', script).group(0)
        setup_fn = script[script.index('setup_text() {'):script.index('# BEGIN authorized_key')]

        # systemd-ask-password drops a typed tab, so one at the ends must not be enrolled.
        for sample, kept in ((' secret', ' secret'), ('secret ', 'secret '), ('  my secret  ', '  my secret  '),
                             ('   ', '   '), (' a\\b ', ' a\\b '), ('secret\t', 'secret'), ('\tsecret', 'secret')):
            with self.subTest(prompt='ask_disk_password', sample=sample):
                result = subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    splash_up() {{ return 1; }}
                    say() {{ printf '%s\\n' "$*" >&2; }}
                    fail() {{ printf 'FAIL: %s\\n' "$*" >&2; exit 1; }}
                    {ask_fn}
                    password=''
                    ask_disk_password >/dev/null
                    printf '<%s>' "$password"
                """], input=f'{sample}\n{sample}\n', capture_output=True, text=True, check=True)
                self.assertEqual(result.stdout, f'<{kept}>')

        # A leading or trailing space typo on the confirmation must not match.
        result = subprocess.run(['bash', '-c', f"""
            set -euo pipefail
            splash_up() {{ return 1; }}
            say() {{ printf '%s\\n' "$*" >&2; }}
            fail() {{ printf 'FAIL: %s\\n' "$*" >&2; exit 1; }}
            {ask_fn}
            password=''
            ask_disk_password >/dev/null
            printf '<%s>' "$password"
        """], input='secret\n secret \nfinal \nfinal \n', capture_output=True, text=True, check=True)
        self.assertIn('did not match', result.stderr)
        self.assertEqual(result.stdout, '<final >')

        # setup_text passes the verbatim password to both protect_disk and chpasswd,
        # and rejects a space-only mismatch on confirmation.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / 'state'
            state.mkdir()
            (state / 'pending').write_text('')
            (state / 'owner').write_text('alice\naurora\n')
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            disk_pw = root / 'disk-password'
            chpasswd_in = root / 'chpasswd-input'
            (bin_dir / 'chpasswd').write_text(f'#!/bin/bash\ncat > {chpasswd_in}\n')
            (bin_dir / 'chpasswd').chmod(0o755)
            # Patch fixed /etc and /proc paths inside setup_text so it runs unprivileged.
            local_setup = (setup_fn
                           .replace('/etc/hostname', str(root / 'hostname'))
                           .replace('/proc/sys/kernel/hostname', str(root / 'kernel-hostname'))
                           .replace('/etc/NIXOS', str(root / 'no-nixos'))
                           .replace('/etc/gshadow', str(root / 'no-gshadow'))
                           .replace('/etc/passwd', str(root / 'passwd'))
                           .replace('/etc/shadow', str(root / 'shadow'))
                           .replace('/etc/group', str(root / 'group'))
                           .replace('"$(dirname -- "${BASH_SOURCE[0]}")/aurora-install-report"', 'true'))
            for name in ('passwd', 'shadow', 'group'):
                (root / name).write_text('')
            res = subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                PATH={bin_dir}:$PATH
                state={state}
                recovery_key={state}/recovery-key
                phase=configured
                prepare() {{ :; }}
                read_journal() {{ :; }}
                disk_sealed() {{ return 1; }}
                disk_needs_password() {{ return 0; }}
                sep_root_capable() {{ return 1; }}
                protect_disk() {{ printf '%s' "$1" > {disk_pw}; }}
                id() {{ if [[ ${{1:-}} == -u ]]; then echo 1000; else return 0; fi; }}
                usermod() {{ :; }}
                label() {{ :; }}
                allow_wheel() {{ :; }}
                install_authorized_key() {{ :; }}
                fail() {{ printf 'FAIL: %s\\n' "$*" >&2; exit 1; }}
                {local_setup}
                setup_text
            """], input='secret\nsecret \n my pass \n my pass \n', capture_output=True, text=True, check=True)
            self.assertIn('do not match', res.stdout)
            self.assertEqual(disk_pw.read_text(), ' my pass ')
            self.assertEqual(chpasswd_in.read_text(), 'alice: my pass \n')

    def test_text_wizard_refuses_the_name_of_a_system_group(self):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        ask_name = re.search(r"(?ms)^    while :; do\n      read -r -p 'Linux username: '.*?^    done$", script).group(0)

        def choose(*names, unfinished=''):
            return subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                unfinished=$1
                desktop_setup_failed() {{ [[ -n $unfinished ]]; }}
                is_owner() {{ [[ $1 == "$unfinished" ]]; }}
                getent() {{
                  case $1:$2 in
                    passwd:root|group:root|group:video) return 0 ;;
                    passwd:"$unfinished"|group:"$unfinished") [[ -n $unfinished ]] ;;
                    *) return 2 ;;
                  esac
                }}
                {ask_name} >&2
                printf '%s' "$username"
            """, 'test', unfinished], input='\n'.join(names) + '\n', capture_output=True, text=True, check=True)

        result = choose('video', 'alice')
        self.assertEqual(result.stdout, 'alice')
        self.assertIn('group with that name', result.stderr)
        result = choose('root', 'alice')
        self.assertEqual(result.stdout, 'alice')
        self.assertIn('already exists', result.stderr)
        # An account that a failed desktop setup left has a group of its own.
        self.assertEqual(choose('alice', unfinished='alice').stdout, 'alice')

    def test_text_wizard_adds_networkmanager_group_when_present(self):
        script = (ROOT / 'libexec/aurora-firstboot').read_text()
        setup_fn = script[script.index('setup_text() {'):script.index('# BEGIN authorized_key')]

        for has_nm, expected_usermod, expected_nix in (
            (True, '--append --groups wheel,networkmanager alice', 'extraGroups = [ "wheel" "networkmanager" ];'),
            (False, '--append --groups wheel alice', 'extraGroups = [ "wheel" ];'),
        ):
            with self.subTest(networkmanager_group=has_nm), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                state = root / 'state'
                state.mkdir()
                (state / 'pending').write_text('')
                (state / 'owner').write_text('alice\naurora\n')
                nixos_dir = root / 'etc-nixos'
                nixos_dir.mkdir()
                (nixos_dir / 'owner.nix').write_text('{ ... }: {}\n')
                (root / 'NIXOS').write_text('')
                var_lib = root / 'var-lib-aurora'
                var_lib.mkdir()
                for name in ('passwd', 'shadow', 'group'):
                    (root / name).write_text('')
                usermod_log = root / 'usermod-args'
                local_setup = (setup_fn
                               .replace('/etc/hostname', str(root / 'hostname'))
                               .replace('/proc/sys/kernel/hostname', str(root / 'kernel-hostname'))
                               .replace('/etc/NIXOS', str(root / 'NIXOS'))
                               .replace('/etc/nixos', str(nixos_dir))
                               .replace('/var/lib/aurora', str(var_lib))
                               .replace('/etc/gshadow', str(root / 'no-gshadow'))
                               .replace('/etc/passwd', str(root / 'passwd'))
                               .replace('/etc/shadow', str(root / 'shadow'))
                               .replace('/etc/group', str(root / 'group'))
                               .replace('"$(dirname -- "${BASH_SOURCE[0]}")/aurora-install-report"', 'true'))
                nm_case = 'group:networkmanager) echo "networkmanager:x:57:" ;;' if has_nm else ''
                subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    state={state}
                    recovery_key={state}/recovery-key
                    nixos_hooks_off='aurora.firstboot.passwordHooks = false;'
                    phase=declined
                    prepare() {{ :; }}
                    read_journal() {{ :; }}
                    disk_rekeyed() {{ return 1; }}
                    id() {{ if [[ ${{1:-}} == -u ]]; then echo 1000; else return 0; fi; }}
                    getent() {{
                      case $1:$2 in
                        shadow:alice) echo 'alice:$y$hash:20812:0:99999:7:::' ;;
                        {nm_case}
                        *) return 2 ;;
                      esac
                    }}
                    usermod() {{ printf '%s\\n' "$*" > {usermod_log}; }}
                    chpasswd() {{ cat >/dev/null; }}
                    label() {{ :; }}
                    allow_wheel() {{ :; }}
                    install_authorized_key() {{ :; }}
                    fail() {{ printf 'FAIL: %s\\n' "$*" >&2; exit 1; }}
                    {local_setup}
                    setup_text
                """], input='secret\nsecret\n', capture_output=True, text=True, check=True)
                self.assertEqual(usermod_log.read_text().strip(), expected_usermod)
                owner_nix = (nixos_dir / 'owner.nix').read_text()
                self.assertIn(expected_nix, owner_nix)


if __name__ == '__main__':
    unittest.main()
