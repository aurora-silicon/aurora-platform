import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NvidiaEgpuTests(unittest.TestCase):
    def test_scripts_have_valid_shell_syntax(self):
        for rel in (
            'egpu/aurora-nvidia-egpu-up',
            'egpu/aurora-egpu-env-generator',
            'egpu/aurora-egpu-profile.sh',
        ):
            with self.subTest(shell='bash', script=rel):
                subprocess.run(['bash', '-n', str(ROOT / rel)], check=True)
        for sh_bin in ('sh', 'dash'):
            if shutil.which(sh_bin):
                with self.subTest(shell=sh_bin, script='egpu/aurora-egpu-profile.sh'):
                    subprocess.run([sh_bin, '-n', str(ROOT / 'egpu/aurora-egpu-profile.sh')], check=True)

    def test_install_egpu_stages_expected_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['make', '-s', 'install-egpu', 'DESTDIR=' + tmp], cwd=ROOT, check=True)
            staged = Path(tmp)
            helper = staged / 'usr/libexec/aurora/aurora-nvidia-egpu-up'
            gen = staged / 'usr/lib/systemd/user-environment-generators/60-aurora-egpu'
            self.assertTrue(helper.is_file() and os.access(helper, os.X_OK))
            self.assertTrue(gen.is_file() and os.access(gen, os.X_OK))
            unit = (staged / 'usr/lib/systemd/system/aurora-nvidia-egpu.service').read_text()
            self.assertIn('Type=oneshot', unit)
            self.assertNotIn('RemainAfterExit=yes', unit)
            self.assertIn('ConditionPathExists=|/usr/share/vulkan/icd.d/nvidia_icd.json', unit)
            rules = (staged / 'usr/lib/udev/rules.d/70-aurora-nvidia-egpu.rules').read_text()
            self.assertIn('ACTION=="add"', rules)
            self.assertIn('ACTION=="remove"', rules)
            self.assertIn('ACTION=="change", SUBSYSTEM=="drm", KERNEL=="card[0-9]*", DRIVERS=="nvidia"', rules)
            self.assertEqual(rules.count('systemctl --no-block start aurora-nvidia-egpu.service'), 2)
            self.assertNotIn('/usr/libexec', rules)
            self.assertTrue((staged / 'etc/profile.d/aurora-egpu.sh').is_file())
            modprobe = (staged / 'usr/lib/modprobe.d/aurora-nvidia-egpu.conf').read_text()
            self.assertIn('softdep nvidia pre: drm_ttm_helper', modprobe)
            self.assertIn('modeset=1 fbdev=1', modprobe)
            self.assertNotIn('PowerMizer', modprobe)
            self.assertNotIn('DynamicPowerManagement', modprobe)
            self.assertIn('blacklist nouveau', modprobe)

    def test_default_install_does_not_blacklist_nouveau(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['make', '-s', 'install', 'DESTDIR=' + tmp], cwd=ROOT, check=True)
            self.assertFalse((Path(tmp) / 'usr/lib/modprobe.d/aurora-nvidia-egpu.conf').exists())

    def test_egpu_up_is_noop_without_nvidia_pci_and_leaves_internal_panel_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'sys/bus/pci/devices').mkdir(parents=True)
            (root / 'sys/class/graphics/fb0').mkdir(parents=True)
            (root / 'sys/class/graphics/fb0/blank').write_text('0\n')
            (root / 'sys/class/backlight/apple-panel-bl').mkdir(parents=True)
            (root / 'sys/class/backlight/apple-panel-bl/brightness').write_text('48\n')
            (root / 'run/user').mkdir(parents=True)
            env = {
                **os.environ,
                'AURORA_EGPU_SYSFS': str(root / 'sys'),
                'AURORA_EGPU_DEV': str(root / 'dev'),
                'AURORA_EGPU_RUN': str(root / 'run'),
                'AURORA_EGPU_GENERATOR': str(ROOT / 'egpu/aurora-egpu-env-generator'),
            }
            result = subprocess.run([str(ROOT / 'egpu/aurora-nvidia-egpu-up')], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / 'sys/class/graphics/fb0/blank').read_text(), '0\n')
            self.assertEqual((root / 'sys/class/backlight/apple-panel-bl/brightness').read_text(), '48\n')
            helper_text = (ROOT / 'egpu/aurora-nvidia-egpu-up').read_text()
            self.assertNotIn('fb0/blank', helper_text)
            self.assertNotIn('apple-panel-bl', helper_text)
            self.assertNotIn('mknod', helper_text)
            self.assertNotIn('aurora-m5', helper_text)
            self.assertNotIn('ensure_gbm_backend', helper_text)

    def test_egpu_up_requests_display_nodes_separately_from_uvm(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gpu = root / 'sys/bus/pci/devices/0003:03:00.0'
            gpu.mkdir(parents=True)
            (gpu / 'vendor').write_text('0x10de\n')
            (gpu / 'class').write_text('0x030000\n')
            tools = root / 'bin'
            tools.mkdir()
            for name in ('modprobe', 'nvidia-modprobe', 'nvidia-smi'):
                stub = tools / name
                stub.write_text(
                    '#!/bin/sh\n'
                    'case "${0##*/}" in\n'
                    '  nvidia-modprobe) echo "$*" >> "$CALLS"; [ "$*" != "$FAIL" ] ;;\n'
                    '  nvidia-smi) echo smi >> "$CALLS" ;;\n'
                    'esac\n'
                )
                stub.chmod(0o755)

            calls = root / 'calls'
            env = {
                **os.environ,
                'PATH': str(tools) + os.pathsep + os.environ['PATH'],
                'CALLS': str(calls),
                'AURORA_EGPU_SYSFS': str(root / 'sys'),
                'AURORA_EGPU_DEV': str(root / 'dev'),
                'AURORA_EGPU_RUN': str(root / 'run'),
                'AURORA_EGPU_GENERATOR': str(root / 'no-generator'),
            }
            display = '-c=0 -c=255 -m'
            uvm = '-c=0 -u'
            for fail, expected in (('', [display, uvm, 'smi']),
                                   (display, [display]), (uvm, [display, uvm])):
                with self.subTest(fail=fail):
                    calls.write_text('')
                    result = subprocess.run(
                        [str(ROOT / 'egpu/aurora-nvidia-egpu-up')],
                        env={**env, 'FAIL': fail}, capture_output=True, text=True,
                    )
                    self.assertEqual(calls.read_text().splitlines(), expected)
                    self.assertEqual(result.returncode == 0, not fail, result.stderr)

    def _setup_connected_nvidia(self, root: Path) -> None:
        (root / 'dev').mkdir(parents=True, exist_ok=True)
        (root / 'dev/nvidia0').touch()
        drv = root / 'sys/bus/pci/drivers/nvidia'
        drv.mkdir(parents=True, exist_ok=True)
        card = root / 'sys/class/drm/card1'
        (card / 'device').mkdir(parents=True, exist_ok=True)
        if not (card / 'device/driver').exists():
            (card / 'device/driver').symlink_to(drv)
        conn = root / 'sys/class/drm/card1-HDMI-A-1'
        conn.mkdir(parents=True, exist_ok=True)
        (conn / 'status').write_text('connected\n')
        (root / 'etc/vulkan/icd.d').mkdir(parents=True, exist_ok=True)
        (root / 'etc/vulkan/icd.d/nvidia_icd.json').write_text('{}')
        (root / 'usr/share/glvnd/egl_vendor.d').mkdir(parents=True, exist_ok=True)
        (root / 'usr/share/glvnd/egl_vendor.d/10_nvidia.json').write_text('{}')

    def test_env_generator_emits_nothing_when_undocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'sys/class/drm').mkdir(parents=True)
            (root / 'dev').mkdir(parents=True)
            env = {
                **os.environ,
                'AURORA_EGPU_SYSFS': str(root / 'sys'),
                'AURORA_EGPU_DEV': str(root / 'dev'),
                'AURORA_EGPU_ETC': str(root / 'etc'),
                'AURORA_EGPU_USR': str(root / 'usr'),
            }
            result = subprocess.run(
                [str(ROOT / 'egpu/aurora-egpu-env-generator')],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertEqual(result.stdout, '')

    def test_env_generator_selects_nvidia_when_connected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_connected_nvidia(root)
            env = {
                **os.environ,
                'AURORA_EGPU_SYSFS': str(root / 'sys'),
                'AURORA_EGPU_DEV': str(root / 'dev'),
                'AURORA_EGPU_ETC': str(root / 'etc'),
                'AURORA_EGPU_USR': str(root / 'usr'),
            }
            result = subprocess.run(
                [str(ROOT / 'egpu/aurora-egpu-env-generator')],
                env=env, capture_output=True, text=True, check=True,
            )
            lines = dict(line.split('=', 1) for line in result.stdout.strip().splitlines())
            self.assertEqual(lines['VK_DRIVER_FILES'], str(root / 'etc/vulkan/icd.d/nvidia_icd.json'))
            self.assertEqual(lines['AURORA_EGPU_VK_DRIVER_FILES'], str(root / 'etc/vulkan/icd.d/nvidia_icd.json'))
            self.assertEqual(lines['__GLX_VENDOR_LIBRARY_NAME'], 'nvidia')
            self.assertEqual(lines['AURORA_EGPU_GLX_VENDOR'], 'nvidia')
            self.assertEqual(lines['__EGL_VENDOR_LIBRARY_FILENAMES'], str(root / 'usr/share/glvnd/egl_vendor.d/10_nvidia.json'))
            self.assertEqual(lines['AURORA_EGPU_EGL_FILENAMES'], str(root / 'usr/share/glvnd/egl_vendor.d/10_nvidia.json'))
            self.assertEqual(lines['GBM_BACKEND'], 'nvidia-drm')
            self.assertEqual(lines['AURORA_EGPU_GBM_BACKEND'], 'nvidia-drm')
            self.assertEqual(lines['AQ_DRM_DEVICES'], str(root / 'dev/dri/card1'))
            self.assertEqual(lines['AURORA_EGPU_DRM_DEVICES'], str(root / 'dev/dri/card1'))

    def test_profile_script_per_variable_ownership_in_posix_sh(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_connected_nvidia(root)
            base_env = {
                'PATH': os.environ['PATH'],
                'AURORA_EGPU_SYSFS': str(root / 'sys'),
                'AURORA_EGPU_DEV': str(root / 'dev'),
                'AURORA_EGPU_ETC': str(root / 'etc'),
                'AURORA_EGPU_USR': str(root / 'usr'),
                'AURORA_EGPU_GENERATOR': str(ROOT / 'egpu/aurora-egpu-env-generator'),
            }
            profile = str(ROOT / 'egpu/aurora-egpu-profile.sh')
            egpu_keys = (
                'VK_DRIVER_FILES', '__GLX_VENDOR_LIBRARY_NAME',
                '__EGL_VENDOR_LIBRARY_FILENAMES', 'GBM_BACKEND', 'AQ_DRM_DEVICES',
            )

            def run_profile(extra_env):
                out = subprocess.check_output(
                    ['sh', '-c', f'. "{profile}"; env'],
                    env={**base_env, **extra_env}, text=True,
                )
                return dict(line.split('=', 1) for line in out.splitlines() if '=' in line)

            def pick_carried(env_map):
                return {k: env_map[k] for k in env_map if k.startswith('AURORA_EGPU_') or k in egpu_keys}

            # 1) Docked fresh shell exports all 5 NVIDIA variables
            docked = run_profile({})
            self.assertEqual(docked.get('VK_DRIVER_FILES'), str(root / 'etc/vulkan/icd.d/nvidia_icd.json'))
            self.assertEqual(docked.get('__GLX_VENDOR_LIBRARY_NAME'), 'nvidia')
            self.assertEqual(docked.get('GBM_BACKEND'), 'nvidia-drm')
            self.assertEqual(docked.get('AQ_DRM_DEVICES'), str(root / 'dev/dri/card1'))

            # 2) Undocked clears all 5 Aurora-owned variables and markers
            (root / 'sys/class/drm/card1-HDMI-A-1/status').write_text('disconnected\n')
            undocked = run_profile(pick_carried(docked))
            for key in egpu_keys:
                self.assertNotIn(key, undocked)
            self.assertFalse([k for k in undocked if k.startswith('AURORA_EGPU_') and k not in base_env])

            # 3) Post-import user override of VK_DRIVER_FILES survives docked re-source and undock
            (root / 'sys/class/drm/card1-HDMI-A-1/status').write_text('connected\n')
            override_in = {**pick_carried(docked), 'VK_DRIVER_FILES': '/custom/icd.json'}
            docked_re = run_profile(override_in)
            self.assertEqual(docked_re.get('VK_DRIVER_FILES'), '/custom/icd.json')
            (root / 'sys/class/drm/card1-HDMI-A-1/status').write_text('disconnected\n')
            undocked_ov = run_profile(pick_carried(docked_re))
            self.assertEqual(undocked_ov.get('VK_DRIVER_FILES'), '/custom/icd.json')
            self.assertNotIn('AQ_DRM_DEVICES', undocked_ov)

            # 4) Explicit user values equal to NVIDIA defaults set BEFORE docking survive dock + undock
            (root / 'sys/class/drm/card1-HDMI-A-1/status').write_text('connected\n')
            preset_docked = run_profile({
                'VK_DRIVER_FILES': '/custom/icd.json',
                '__GLX_VENDOR_LIBRARY_NAME': 'nvidia',
                'GBM_BACKEND': 'nvidia-drm',
            })
            self.assertEqual(preset_docked.get('VK_DRIVER_FILES'), '/custom/icd.json')
            self.assertEqual(preset_docked.get('__GLX_VENDOR_LIBRARY_NAME'), 'nvidia')
            self.assertEqual(preset_docked.get('GBM_BACKEND'), 'nvidia-drm')
            self.assertEqual(preset_docked.get('AQ_DRM_DEVICES'), str(root / 'dev/dri/card1'))
            self.assertNotIn('AURORA_EGPU_GLX_VENDOR', preset_docked)
            self.assertNotIn('AURORA_EGPU_GBM_BACKEND', preset_docked)

            (root / 'sys/class/drm/card1-HDMI-A-1/status').write_text('disconnected\n')
            preset_undocked = run_profile(pick_carried(preset_docked))
            self.assertEqual(preset_undocked.get('VK_DRIVER_FILES'), '/custom/icd.json')
            self.assertEqual(preset_undocked.get('__GLX_VENDOR_LIBRARY_NAME'), 'nvidia')
            self.assertEqual(preset_undocked.get('GBM_BACKEND'), 'nvidia-drm')
            self.assertNotIn('AQ_DRM_DEVICES', preset_undocked)
            self.assertNotIn('__EGL_VENDOR_LIBRARY_FILENAMES', preset_undocked)

    def test_sync_env_updates_and_clears_active_user_manager(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_connected_nvidia(root)
            sock = root / 'run/user/1000/systemd/private'
            sock.parent.mkdir(parents=True)
            sock.touch()

            state_file = root / 'user_env.txt'
            state_file.write_text('HOME=/home/test\n')
            fake_bin = root / 'bin'
            fake_bin.mkdir()
            fake_systemctl = fake_bin / 'systemctl'
            fake_systemctl.write_text(f"""#!/usr/bin/env python3
import pathlib, sys
state = pathlib.Path({str(state_file)!r})
env = {{}}
for line in state.read_text().splitlines():
    if '=' in line:
        k, v = line.split('=', 1)
        env[k] = v
args = [a for a in sys.argv[1:] if a != '--user' and not a.startswith('--machine=')]
cmd = args[0]
if cmd == 'show-environment':
    for k, v in sorted(env.items()):
        print(f'{{k}}={{v}}')
elif cmd == 'set-environment':
    for item in args[1:]:
        k, v = item.split('=', 1)
        env[k] = v
    state.write_text(''.join(f'{{k}}={{v}}\\n' for k, v in sorted(env.items())))
elif cmd == 'unset-environment':
    for k in args[1:]:
        env.pop(k, None)
    state.write_text(''.join(f'{{k}}={{v}}\\n' for k, v in sorted(env.items())))
""")
            fake_systemctl.chmod(fake_systemctl.stat().st_mode | stat.S_IXUSR)

            run_env = {
                **os.environ,
                'PATH': f'{fake_bin}:{os.environ["PATH"]}',
                'AURORA_EGPU_SYSFS': str(root / 'sys'),
                'AURORA_EGPU_DEV': str(root / 'dev'),
                'AURORA_EGPU_ETC': str(root / 'etc'),
                'AURORA_EGPU_USR': str(root / 'usr'),
                'AURORA_EGPU_RUN': str(root / 'run'),
                'AURORA_EGPU_GENERATOR': str(ROOT / 'egpu/aurora-egpu-env-generator'),
            }

            # Attach / dock sync pushes NVIDIA env to active user manager
            subprocess.run(
                [str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'],
                env=run_env, check=True,
            )
            docked_state = state_file.read_text()
            self.assertIn('VK_DRIVER_FILES=' + str(root / 'etc/vulkan/icd.d/nvidia_icd.json'), docked_state)
            self.assertIn('AQ_DRM_DEVICES=' + str(root / 'dev/dri/card1'), docked_state)

            # Detach / undock sync clears Aurora-managed vars from active user manager
            (root / 'dev/nvidia0').unlink()
            subprocess.run(
                [str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'],
                env=run_env, check=True,
            )
            undocked_state = state_file.read_text()
            self.assertIn('HOME=/home/test', undocked_state)
            for key in (
                'VK_DRIVER_FILES', '__GLX_VENDOR_LIBRARY_NAME',
                '__EGL_VENDOR_LIBRARY_FILENAMES', 'GBM_BACKEND', 'AQ_DRM_DEVICES',
            ):
                self.assertNotIn(key, undocked_state)

            # Pre-set user GLX/GBM matching NVIDIA defaults + custom VK_DRIVER_FILES survive dock & undock
            state_file.write_text(
                'HOME=/home/test\n'
                'VK_DRIVER_FILES=/custom/icd.json\n'
                '__GLX_VENDOR_LIBRARY_NAME=nvidia\n'
                'GBM_BACKEND=nvidia-drm\n'
            )
            (root / 'dev/nvidia0').touch()
            subprocess.run(
                [str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'],
                env=run_env, check=True,
            )
            (root / 'dev/nvidia0').unlink()
            subprocess.run(
                [str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'],
                env=run_env, check=True,
            )
            preserved = state_file.read_text()
            self.assertIn('VK_DRIVER_FILES=/custom/icd.json', preserved)
            self.assertIn('__GLX_VENDOR_LIBRARY_NAME=nvidia', preserved)
            self.assertIn('GBM_BACKEND=nvidia-drm', preserved)
            self.assertNotIn('AQ_DRM_DEVICES=', preserved)


if __name__ == '__main__':
    unittest.main()
