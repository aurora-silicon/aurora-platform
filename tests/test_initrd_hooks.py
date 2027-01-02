from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
UUID = '5b3ccad8-7145-4d61-a30a-14cd68e586ff'
UUID_UNIT = r'dev-disk-by\x2duuid-5b3ccad8\x2d7145\x2d4d61\x2da30a\x2d14cd68e586ff.device'
LABEL_UNIT = r'dev-disk-by\x2dlabel-AURORA_ROOT.device'


class InitrdHookTests(unittest.TestCase):
    """The root= device must wait as long as the unlock prompt (no 90 s device timeout)."""

    def run_hook(self, script, has_keyctl=True):
        with tempfile.TemporaryDirectory() as temporary:
            layout = Path(temporary) / 'image-layout'
            layout.write_text(f'format=1\nroot_uuid={UUID}\nboot_uuid=2025cecd-807c-5835-9ad4-e547cfdeb279\nroot_subvolume=root\n')
            env = {**os.environ, 'AURORA_IMAGE_LAYOUT': str(layout),
                   'AURORA_INITRD_ROOT': str(ROOT / 'libexec/aurora-initrd-root')}
            # Resolve binaries without depending on the host's initrd tools.
            resolver = 'command() { [[ $1 == -v ]] && printf "/usr/bin/%s\\n" "$2"; }; '
            if not has_keyctl:
                resolver = resolver.replace('&& printf', '&& [[ $2 != keyctl ]] && printf')
            result = subprocess.run(['bash', '-e', '-c', resolver + script], env=env, check=True, text=True,
                                    stdout=subprocess.PIPE)
            return result.stdout.splitlines()

    def test_mkinitcpio_hook_bounds_no_root_device_wait(self):
        script = f'''
            warning() {{ printf 'warning\n'; }}
            add_binary() {{ printf 'binary|%s\\n' "$1"; }}; add_module() {{ :; }}; add_symlink() {{ :; }}
            add_file() {{ printf '%s|%s\\n' "$1" "${{2:-$1}}"; }}
            source {ROOT / 'mkinitcpio/aurora-root'}; build'''
        calls = self.run_hook(script)
        mapper = '/usr/lib/aurora/initrd/aurora-root-mapper.conf'
        for unit in (UUID_UNIT, LABEL_UNIT, 'dev-mapper-root.device'):
            self.assertIn(f'{mapper}|/usr/lib/systemd/system/{unit}.d/aurora-root.conf', calls)
        self.assertTrue(any(call.endswith('|/etc/aurora/image-layout') for call in calls))
        self.assertIn('binary|/usr/bin/keyctl', calls)
        self.assertIn('binary|/usr/bin/mktemp', calls)
        self.assertIn('binary|/usr/bin/rmdir', calls)
        without_keyctl = self.run_hook(script, has_keyctl=False)
        self.assertIn('warning', without_keyctl)
        self.assertNotIn('binary|/usr/bin/keyctl', without_keyctl)
        self.assertIn(f'{mapper}|/usr/lib/systemd/system/{UUID_UNIT}.d/aurora-root.conf',
                      without_keyctl)

    def test_dracut_module_bounds_no_root_device_wait(self):
        script = f'''
            systemdsystemunitdir=/usr/lib/systemd/system; initdir=$(mktemp -d)
            inst_binary() {{ printf 'binary|%s\\n' "$1"; }}; inst_script() {{ :; }}; ln_r() {{ :; }}
            dwarn() {{ printf 'warning\n'; }}
            dracut_module_included() {{ :; }}
            inst_simple() {{ printf '%s|%s\\n' "$1" "${{2:-$1}}"; }}
            source {ROOT / 'dracut/97aurora-root/module-setup.sh'}; install; rm -rf "$initdir"'''
        calls = self.run_hook(script)
        mapper = '/usr/lib/aurora/initrd/aurora-root-mapper.conf'
        for unit in (UUID_UNIT, LABEL_UNIT, 'dev-mapper-root.device'):
            self.assertIn(f'{mapper}|/usr/lib/systemd/system/{unit}.d/aurora-root.conf', calls)
        self.assertTrue(any(call.endswith('|/etc/aurora/image-layout') for call in calls))
        self.assertIn('binary|/usr/bin/keyctl', calls)
        self.assertIn('binary|/usr/bin/mktemp', calls)
        self.assertIn('binary|/usr/bin/rmdir', calls)
        without_keyctl = self.run_hook(script, has_keyctl=False)
        self.assertIn('warning', without_keyctl)
        self.assertNotIn('binary|/usr/bin/keyctl', without_keyctl)
        self.assertIn(f'{mapper}|/usr/lib/systemd/system/{UUID_UNIT}.d/aurora-root.conf',
                      without_keyctl)

    def test_layout_without_root_uuid_is_rejected(self):
        with tempfile.NamedTemporaryFile('w') as layout:
            layout.write('format=1\n')
            layout.flush()
            result = subprocess.run([str(ROOT / 'libexec/aurora-initrd-root'), '--root-device-units', layout.name],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')

    def test_unit_generator_checks_the_boot_layout_too(self):
        with tempfile.NamedTemporaryFile('w') as layout:
            layout.write(f'format=1\nroot_uuid={UUID}\n')
            layout.flush()
            result = subprocess.run([str(ROOT / 'libexec/aurora-initrd-root'), '--root-device-units', layout.name],
                                    capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertIn('boot_uuid', result.stderr)

    def test_builders_abort_if_the_generator_fails_after_one_unit(self):
        # Both builders can ignore a hook's return value. Run without set -e
        # and try to finish the build even when the hook returns nonzero.
        with tempfile.TemporaryDirectory() as tmp:
            helper = Path(tmp) / 'helper'
            helper.write_text('#!/bin/bash\necho partial.device\nexit 17\n')
            helper.chmod(0o755)
            env = dict(os.environ, AURORA_INITRD_ROOT=str(helper), AURORA_IMAGE_LAYOUT=str(helper), initdir=tmp)
            stubs = """
                die() { echo "$*" >&2; exit 1; }
                dfatal() { echo "$*" >&2; }
                command() { echo /usr/bin/tool; }
                add_binary() { :; }; add_module() { :; }; add_symlink() { :; }
                inst_binary() { :; }; inst_script() { :; }; ln_r() { :; }
                dracut_module_included() { :; }; systemdsystemunitdir=/usr/lib/systemd/system
                add_file() { echo "$2"; }; inst_simple() { echo "$2"; }
                source "$1"
                "$2"
                echo finished
            """
            for hook, function in [('mkinitcpio/aurora-root', 'build'), ('dracut/97aurora-root/module-setup.sh', 'install')]:
                with self.subTest(hook=hook):
                    result = subprocess.run(['bash', '-c', stubs, 'test', ROOT / hook, function],
                                            env=env, capture_output=True, text=True)
                    self.assertNotIn('partial.device', result.stdout)
                    self.assertNotIn('finished', result.stdout)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('root device', result.stderr)

    def test_mkinitcpio_stops_if_a_required_root_file_is_lost(self):
        # A failed add_* call alone lets mkinitcpio write the incomplete image.
        script = r"""
            source "$1"
            fail=$2
            command() { echo "/usr/bin/$2"; }
            die() { echo "$*" >&2; exit 1; }
            add_binary() { [[ $1 != "$fail" ]]; }
            add_module() { :; }
            add_file() { [[ ${2:-$1} != "$fail" ]]; }
            add_symlink() { [[ $1 != "$fail" ]]; }
            build
            echo continued
        """
        with tempfile.TemporaryDirectory() as temporary:
            layout = Path(temporary) / 'image-layout'
            layout.write_text(f'format=1\nroot_uuid={UUID}\nboot_uuid=2025cecd-807c-5835-9ad4-e547cfdeb279\n')
            env = {**os.environ, 'AURORA_IMAGE_LAYOUT': str(layout),
                   'AURORA_INITRD_ROOT': str(ROOT / 'libexec/aurora-initrd-root')}
            units = '/usr/lib/systemd/system'
            for missing in ('/usr/bin/blkid', '/etc/aurora/image-layout',
                            '/usr/lib/aurora/aurora-initrd-root', '/usr/lib/aurora/vendor/omarchy-mac-encrypt',
                            f'{units}/aurora-initrd-root.service',
                            f'{units}/initrd.target.wants/aurora-initrd-root.service',
                            f'{units}/sysroot.mount.d/aurora-root.conf',
                            f'{units}/dev-mapper-root.device.d/aurora-root.conf',
                            f'{units}/{UUID_UNIT}.d/aurora-root.conf',
                            f'{units}/{LABEL_UNIT}.d/aurora-root.conf'):
                with self.subTest(missing=missing):
                    result = subprocess.run(['bash', '-c', script, 'test', ROOT / 'mkinitcpio/aurora-root', missing],
                                            env=env, capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn('continued', result.stdout)
                    self.assertIn(missing, result.stderr)

    def test_dracut_stops_if_a_required_root_file_is_lost(self):
        # dracut continues after a nonzero install return, without errexit.
        hook = ROOT / 'dracut/97aurora-root/module-setup.sh'
        script = r"""
            source "$1"
            fail=$2
            systemdsystemunitdir=/usr/lib/systemd/system
            command() { echo "/usr/bin/$2"; }
            dfatal() { echo "$*" >&2; }
            dracut_module_included() { :; }
            inst_binary() { [[ $1 != "$fail" ]]; }
            inst_simple() { [[ ${2:-$1} != "$fail" ]]; }
            inst_script() { [[ $1 != "$fail" ]]; }
            ln_r() { [[ $2 != "$fail" ]]; }
            install
            echo continued
        """
        with tempfile.TemporaryDirectory() as temporary:
            layout = Path(temporary) / 'image-layout'
            layout.write_text(f'format=1\nroot_uuid={UUID}\nboot_uuid=2025cecd-807c-5835-9ad4-e547cfdeb279\n')
            env = {**os.environ, 'AURORA_IMAGE_LAYOUT': str(layout), 'initdir': temporary,
                   'AURORA_INITRD_ROOT': str(ROOT / 'libexec/aurora-initrd-root')}
            units = '/usr/lib/systemd/system'
            for missing in ('/usr/bin/blkid', '/usr/bin/systemd-ask-password', '/etc/aurora/image-layout',
                            '/usr/lib/aurora/aurora-initrd-root', '/usr/lib/aurora/vendor/omarchy-mac-encrypt',
                            f'{units}/aurora-initrd-root.service',
                            f'{units}/initrd.target.wants/aurora-initrd-root.service',
                            f'{units}/sysroot.mount.d/aurora-root.conf',
                            f'{units}/dev-mapper-root.device.d/aurora-root.conf'):
                with self.subTest(missing=missing):
                    result = subprocess.run(['bash', '-c', script, 'test', hook, missing],
                                            env=env, capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn('continued', result.stdout)
                    self.assertIn(missing, result.stderr)

    def test_initrd_root_runs_before_dracut_initqueue(self):
        unit = (ROOT / 'systemd/aurora-initrd-root.service').read_text()
        self.assertIn('Before=dracut-initqueue.service', unit)


if __name__ == '__main__':
    unittest.main()
