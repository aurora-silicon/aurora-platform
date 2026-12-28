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
            ngx_tool = staged / 'usr/bin/nvidia-ngx-extract'
            self.assertTrue(helper.is_file() and os.access(helper, os.X_OK))
            self.assertTrue(gen.is_file() and os.access(gen, os.X_OK))
            self.assertTrue(ngx_tool.is_file() and os.access(ngx_tool, os.X_OK))
            self.assertTrue((staged / 'usr/share/doc/nvidia-ngx-extract/README.md').is_file())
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

    def _setup_connected_nvidia(self, root: Path, with_igpu: bool = False, with_ngx: bool = False) -> None:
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

        if with_igpu:
            igpu_drv = root / 'sys/bus/platform/drivers/apple-drm'
            igpu_drv.mkdir(parents=True, exist_ok=True)
            igpu = root / 'sys/class/drm/card0'
            (igpu / 'device').mkdir(parents=True, exist_ok=True)
            if not (igpu / 'device/driver').exists():
                (igpu / 'device/driver').symlink_to(igpu_drv)
            igpu_conn = root / 'sys/class/drm/card0-eDP-1'
            igpu_conn.mkdir(parents=True, exist_ok=True)
            (igpu_conn / 'status').write_text('connected\n')

            # Render-only card (e.g. asahi AGX without KMS connectors) must be excluded.
            render_drv = root / 'sys/bus/platform/drivers/asahi'
            render_drv.mkdir(parents=True, exist_ok=True)
            render_card = root / 'sys/class/drm/card2'
            (render_card / 'device').mkdir(parents=True, exist_ok=True)
            if not (render_card / 'device/driver').exists():
                (render_card / 'device/driver').symlink_to(render_drv)

        if with_ngx:
            lib64 = root / 'usr/lib64'
            (lib64 / 'nvidia/wine').mkdir(parents=True, exist_ok=True)
            (lib64 / 'libGLX_nvidia.so.595.45.04').write_bytes(b'')
            glx_link = lib64 / 'libGLX_nvidia.so.0'
            if not glx_link.exists():
                glx_link.symlink_to('libGLX_nvidia.so.595.45.04')
            (lib64 / 'nvidia/wine/nvngx.dll').write_bytes(b'MZ')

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
            self.assertEqual(lines['KWIN_DRM_DEVICES'], str(root / 'dev/dri/card1'))
            self.assertEqual(lines['AURORA_EGPU_KWIN_DRM_DEVICES'], str(root / 'dev/dri/card1'))
            # NGX vars are omitted when nvngx.dll is absent
            for key in (
                'NVIDIA_WINE_DLL_DIR', 'PROTON_ENABLE_NVAPI', 'DXVK_ENABLE_NVAPI',
                'AURORA_EGPU_NVIDIA_WINE_DLL_DIR', 'AURORA_EGPU_PROTON_ENABLE_NVAPI',
                'AURORA_EGPU_DXVK_ENABLE_NVAPI',
            ):
                self.assertNotIn(key, lines)

    def test_env_generator_kwin_drm_devices_and_ngx_vars(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_connected_nvidia(root, with_igpu=True, with_ngx=True)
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
            expected_kwin = f'{root / "dev/dri/card1"}:{root / "dev/dri/card0"}'
            expected_wine = str((root / 'usr/lib64/nvidia/wine').resolve())
            self.assertEqual(lines['AQ_DRM_DEVICES'], str(root / 'dev/dri/card1'))
            self.assertEqual(lines['KWIN_DRM_DEVICES'], expected_kwin)
            self.assertEqual(lines['AURORA_EGPU_KWIN_DRM_DEVICES'], expected_kwin)
            self.assertEqual(lines['NVIDIA_WINE_DLL_DIR'], expected_wine)
            self.assertEqual(lines['AURORA_EGPU_NVIDIA_WINE_DLL_DIR'], expected_wine)
            self.assertEqual(lines['PROTON_ENABLE_NVAPI'], '1')
            self.assertEqual(lines['AURORA_EGPU_PROTON_ENABLE_NVAPI'], '1')
            self.assertEqual(lines['DXVK_ENABLE_NVAPI'], '1')
            self.assertEqual(lines['AURORA_EGPU_DXVK_ENABLE_NVAPI'], '1')

        # Fallback discovery via /usr/lib/nvidia/wine without libGLX_nvidia.so.0
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_connected_nvidia(root)
            (root / 'usr/lib/nvidia/wine').mkdir(parents=True)
            (root / 'usr/lib/nvidia/wine/nvngx.dll').write_bytes(b'MZ')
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
            self.assertEqual(lines['NVIDIA_WINE_DLL_DIR'], str(root / 'usr/lib/nvidia/wine'))
            self.assertEqual(lines['PROTON_ENABLE_NVAPI'], '1')
            self.assertEqual(lines['DXVK_ENABLE_NVAPI'], '1')

    def test_mixed_apple_display_exposes_mesa_egl_after_nvidia(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_connected_nvidia(root, with_igpu=True)
            env = {f'AURORA_EGPU_{k}': str(root / v) for k, v in (
                ('SYSFS', 'sys'), ('USR', 'usr'), ('DEV', 'dev'), ('ETC', 'etc'), ('RUN', 'run'),
            )}
            env['PATH'] = os.environ['PATH']

            def generate():
                output = subprocess.check_output(
                    [str(ROOT / 'egpu/aurora-egpu-env-generator')], env=env, text=True)
                return dict(line.split('=', 1) for line in output.splitlines())

            vendor = root / 'usr/share/glvnd/egl_vendor.d'
            nv = vendor / '10_nvidia.json'
            mesa = vendor / '50_mesa.json'
            base = generate()
            self.assertEqual(base['__EGL_VENDOR_LIBRARY_FILENAMES'], str(nv))
            mesa.write_text('{}')
            driver = root / 'sys/class/drm/card0/device/driver'
            status = root / 'sys/class/drm/card0-eDP-1/status'
            status.write_text('disconnected\n')  # KWin still lists the card
            expected = dict(base)
            for key in ('__EGL_VENDOR_LIBRARY_FILENAMES', 'AURORA_EGPU_EGL_FILENAMES'):
                expected[key] = f'{nv}:{mesa}'
            self.assertEqual(generate(), expected)
            mesa.unlink()
            self.assertEqual(generate(), base)
            etc = root / 'etc/glvnd/egl_vendor.d/50_mesa.json'
            etc.parent.mkdir(parents=True)
            etc.write_text('{}')
            self.assertEqual(generate()['__EGL_VENDOR_LIBRARY_FILENAMES'], f'{nv}:{etc}')
            nv.unlink()
            self.assertNotIn('__EGL_VENDOR_LIBRARY_FILENAMES', generate())
            nv.write_text('{}')
            apple = driver.resolve()
            driver.unlink()
            driver.symlink_to(apple.parent / 'asahi')
            self.assertEqual(generate(), base)
            driver.unlink()
            driver.symlink_to(apple)
            status.unlink()  # render-only device
            self.assertEqual(generate()['__EGL_VENDOR_LIBRARY_FILENAMES'], str(nv))

    def test_profile_script_per_variable_ownership_in_posix_sh(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_connected_nvidia(root, with_igpu=True, with_ngx=True)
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
                'KWIN_DRM_DEVICES', 'NVIDIA_WINE_DLL_DIR',
                'PROTON_ENABLE_NVAPI', 'DXVK_ENABLE_NVAPI',
            )
            expected_kwin = f'{root / "dev/dri/card1"}:{root / "dev/dri/card0"}'
            expected_wine = str((root / 'usr/lib64/nvidia/wine').resolve())

            def run_profile(extra_env):
                out = subprocess.check_output(
                    ['sh', '-c', f'. "{profile}"; env'],
                    env={**base_env, **extra_env}, text=True,
                )
                return dict(line.split('=', 1) for line in out.splitlines() if '=' in line)

            def pick_carried(env_map):
                return {k: env_map[k] for k in env_map if k.startswith('AURORA_EGPU_') or k in egpu_keys}

            # 1) Docked fresh shell exports all 9 NVIDIA/KWin/NGX variables and leaks no temps
            docked = run_profile({})
            self.assertEqual(docked.get('VK_DRIVER_FILES'), str(root / 'etc/vulkan/icd.d/nvidia_icd.json'))
            self.assertEqual(docked.get('__GLX_VENDOR_LIBRARY_NAME'), 'nvidia')
            self.assertEqual(docked.get('GBM_BACKEND'), 'nvidia-drm')
            self.assertEqual(docked.get('AQ_DRM_DEVICES'), str(root / 'dev/dri/card1'))
            self.assertEqual(docked.get('KWIN_DRM_DEVICES'), expected_kwin)
            self.assertEqual(docked.get('NVIDIA_WINE_DLL_DIR'), expected_wine)
            self.assertEqual(docked.get('PROTON_ENABLE_NVAPI'), '1')
            self.assertEqual(docked.get('DXVK_ENABLE_NVAPI'), '1')
            self.assertFalse([k for k in docked if k.startswith('_aurora_')])

            # Upgrade an owned NVIDIA-only list, but keep an explicit EGL override.
            vendor = root / 'usr/share/glvnd/egl_vendor.d'
            mesa = vendor / '50_mesa.json'
            mesa.write_text('{}')
            docked = run_profile(pick_carried(docked))
            mixed = f'{vendor / "10_nvidia.json"}:{mesa}'
            self.assertEqual(docked['__EGL_VENDOR_LIBRARY_FILENAMES'], mixed)
            self.assertEqual(docked['AURORA_EGPU_EGL_FILENAMES'], mixed)
            custom = run_profile({**pick_carried(docked), '__EGL_VENDOR_LIBRARY_FILENAMES': '/custom.json'})
            self.assertEqual(custom['__EGL_VENDOR_LIBRARY_FILENAMES'], '/custom.json')
            self.assertNotIn('AURORA_EGPU_EGL_FILENAMES', custom)

            # 2) Undocked clears all 9 Aurora-owned variables and markers
            (root / 'sys/class/drm/card1-HDMI-A-1/status').write_text('disconnected\n')
            undocked = run_profile(pick_carried(docked))
            for key in egpu_keys:
                self.assertNotIn(key, undocked)
            self.assertFalse([k for k in undocked if k.startswith('AURORA_EGPU_') and k not in base_env])

            # 3) Removing nvngx.dll while docked clears only Aurora-owned NGX vars
            (root / 'sys/class/drm/card1-HDMI-A-1/status').write_text('connected\n')
            nvngx_path = root / 'usr/lib64/nvidia/wine/nvngx.dll'
            nvngx_path.unlink()
            docked_no_ngx = run_profile(pick_carried(docked))
            self.assertEqual(docked_no_ngx.get('KWIN_DRM_DEVICES'), expected_kwin)
            for key in ('NVIDIA_WINE_DLL_DIR', 'PROTON_ENABLE_NVAPI', 'DXVK_ENABLE_NVAPI'):
                self.assertNotIn(key, docked_no_ngx)
            nvngx_path.write_bytes(b'MZ')

            # 4) Post-import user overrides survive docked re-source and undock
            override_in = {
                **pick_carried(docked),
                'VK_DRIVER_FILES': '/custom/icd.json',
                'KWIN_DRM_DEVICES': '/dev/dri/card0',
                'NVIDIA_WINE_DLL_DIR': '/custom/wine',
            }
            docked_re = run_profile(override_in)
            self.assertEqual(docked_re.get('VK_DRIVER_FILES'), '/custom/icd.json')
            self.assertEqual(docked_re.get('KWIN_DRM_DEVICES'), '/dev/dri/card0')
            self.assertEqual(docked_re.get('NVIDIA_WINE_DLL_DIR'), '/custom/wine')
            (root / 'sys/class/drm/card1-HDMI-A-1/status').write_text('disconnected\n')
            undocked_ov = run_profile(pick_carried(docked_re))
            self.assertEqual(undocked_ov.get('VK_DRIVER_FILES'), '/custom/icd.json')
            self.assertEqual(undocked_ov.get('KWIN_DRM_DEVICES'), '/dev/dri/card0')
            self.assertEqual(undocked_ov.get('NVIDIA_WINE_DLL_DIR'), '/custom/wine')
            self.assertNotIn('AQ_DRM_DEVICES', undocked_ov)
            self.assertNotIn('PROTON_ENABLE_NVAPI', undocked_ov)

            # 5) Explicit user values equal to NVIDIA defaults set BEFORE docking survive dock + undock
            (root / 'sys/class/drm/card1-HDMI-A-1/status').write_text('connected\n')
            preset_docked = run_profile({
                'VK_DRIVER_FILES': '/custom/icd.json',
                '__GLX_VENDOR_LIBRARY_NAME': 'nvidia',
                'GBM_BACKEND': 'nvidia-drm',
                'KWIN_DRM_DEVICES': expected_kwin,
                'PROTON_ENABLE_NVAPI': '1',
                'DXVK_ENABLE_NVAPI': '0',
            })
            self.assertEqual(preset_docked.get('VK_DRIVER_FILES'), '/custom/icd.json')
            self.assertEqual(preset_docked.get('__GLX_VENDOR_LIBRARY_NAME'), 'nvidia')
            self.assertEqual(preset_docked.get('GBM_BACKEND'), 'nvidia-drm')
            self.assertEqual(preset_docked.get('KWIN_DRM_DEVICES'), expected_kwin)
            self.assertEqual(preset_docked.get('PROTON_ENABLE_NVAPI'), '1')
            self.assertEqual(preset_docked.get('DXVK_ENABLE_NVAPI'), '0')
            self.assertEqual(preset_docked.get('AQ_DRM_DEVICES'), str(root / 'dev/dri/card1'))
            self.assertNotIn('AURORA_EGPU_GLX_VENDOR', preset_docked)
            self.assertNotIn('AURORA_EGPU_GBM_BACKEND', preset_docked)
            self.assertNotIn('AURORA_EGPU_KWIN_DRM_DEVICES', preset_docked)
            self.assertNotIn('AURORA_EGPU_PROTON_ENABLE_NVAPI', preset_docked)
            self.assertNotIn('AURORA_EGPU_DXVK_ENABLE_NVAPI', preset_docked)

            (root / 'sys/class/drm/card1-HDMI-A-1/status').write_text('disconnected\n')
            preset_undocked = run_profile(pick_carried(preset_docked))
            self.assertEqual(preset_undocked.get('VK_DRIVER_FILES'), '/custom/icd.json')
            self.assertEqual(preset_undocked.get('__GLX_VENDOR_LIBRARY_NAME'), 'nvidia')
            self.assertEqual(preset_undocked.get('GBM_BACKEND'), 'nvidia-drm')
            self.assertEqual(preset_undocked.get('KWIN_DRM_DEVICES'), expected_kwin)
            self.assertEqual(preset_undocked.get('PROTON_ENABLE_NVAPI'), '1')
            self.assertEqual(preset_undocked.get('DXVK_ENABLE_NVAPI'), '0')
            self.assertNotIn('AQ_DRM_DEVICES', preset_undocked)
            self.assertNotIn('__EGL_VENDOR_LIBRARY_FILENAMES', preset_undocked)
            self.assertNotIn('NVIDIA_WINE_DLL_DIR', preset_undocked)

    def test_sync_env_updates_and_clears_active_user_manager(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_connected_nvidia(root, with_igpu=True, with_ngx=True)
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

            expected_kwin = f'{root / "dev/dri/card1"}:{root / "dev/dri/card0"}'
            expected_wine = str((root / 'usr/lib64/nvidia/wine').resolve())

            vendor = root / 'usr/share/glvnd/egl_vendor.d'
            (vendor / '50_mesa.json').write_text('{}')
            mixed = f'{vendor / "10_nvidia.json"}:{vendor / "50_mesa.json"}'

            # Attach / dock sync pushes NVIDIA + KWin + NGX env to active user manager
            subprocess.run(
                [str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'],
                env=run_env, check=True,
            )
            docked_state = state_file.read_text()
            self.assertIn('__EGL_VENDOR_LIBRARY_FILENAMES=' + mixed, docked_state.splitlines())
            self.assertIn('AURORA_EGPU_EGL_FILENAMES=' + mixed, docked_state.splitlines())
            self.assertIn('VK_DRIVER_FILES=' + str(root / 'etc/vulkan/icd.d/nvidia_icd.json'), docked_state)
            self.assertIn('AQ_DRM_DEVICES=' + str(root / 'dev/dri/card1'), docked_state)
            self.assertIn('KWIN_DRM_DEVICES=' + expected_kwin, docked_state)
            self.assertIn('AURORA_EGPU_KWIN_DRM_DEVICES=' + expected_kwin, docked_state)
            self.assertIn('NVIDIA_WINE_DLL_DIR=' + expected_wine, docked_state)
            self.assertIn('PROTON_ENABLE_NVAPI=1', docked_state)
            self.assertIn('DXVK_ENABLE_NVAPI=1', docked_state)

            # Removing nvngx.dll while docked clears only Aurora-owned NGX vars
            nvngx_path = root / 'usr/lib64/nvidia/wine/nvngx.dll'
            nvngx_path.unlink()
            subprocess.run(
                [str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'],
                env=run_env, check=True,
            )
            no_ngx_state = state_file.read_text()
            self.assertIn('KWIN_DRM_DEVICES=' + expected_kwin, no_ngx_state)
            for key in (
                'NVIDIA_WINE_DLL_DIR', 'PROTON_ENABLE_NVAPI', 'DXVK_ENABLE_NVAPI',
                'AURORA_EGPU_NVIDIA_WINE_DLL_DIR', 'AURORA_EGPU_PROTON_ENABLE_NVAPI',
                'AURORA_EGPU_DXVK_ENABLE_NVAPI',
            ):
                self.assertNotIn(key, no_ngx_state)
            nvngx_path.write_bytes(b'MZ')
            subprocess.run(
                [str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'],
                env=run_env, check=True,
            )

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
                'KWIN_DRM_DEVICES', 'NVIDIA_WINE_DLL_DIR',
                'PROTON_ENABLE_NVAPI', 'DXVK_ENABLE_NVAPI',
                'AURORA_EGPU_KWIN_DRM_DEVICES', 'AURORA_EGPU_NVIDIA_WINE_DLL_DIR',
                'AURORA_EGPU_PROTON_ENABLE_NVAPI', 'AURORA_EGPU_DXVK_ENABLE_NVAPI',
            ):
                self.assertNotIn(key, undocked_state)

            # Pre-set user values (including ones matching NVIDIA defaults) survive dock & undock
            state_file.write_text(
                'HOME=/home/test\n'
                'VK_DRIVER_FILES=/custom/icd.json\n'
                '__GLX_VENDOR_LIBRARY_NAME=nvidia\n'
                'GBM_BACKEND=nvidia-drm\n'
                'KWIN_DRM_DEVICES=/dev/dri/card0\n'
                'PROTON_ENABLE_NVAPI=1\n'
                'DXVK_ENABLE_NVAPI=0\n'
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
            self.assertIn('KWIN_DRM_DEVICES=/dev/dri/card0', preserved)
            self.assertIn('PROTON_ENABLE_NVAPI=1', preserved)
            self.assertIn('DXVK_ENABLE_NVAPI=0', preserved)
            self.assertNotIn('AQ_DRM_DEVICES=', preserved)
            self.assertNotIn('NVIDIA_WINE_DLL_DIR=', preserved)


    def test_env_generator_auto_selects_upload_shadow_and_respects_opt_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_connected_nvidia(root, with_igpu=True)
            real_icd = root / 'etc/vulkan/icd.d/nvidia_icd.json'
            real_icd.write_text(
                '{"file_format_version": "1.0.0", "ICD": {"library_path": "/opt/nvidia-620/lib/libGLX_nvidia.so.0", "api_version": "1.4.303"}}\n'
            )

            shadow_dir = root / 'usr/share/aurora-egpu-upload-shadow'
            shadow_dir.mkdir(parents=True)
            shadow_icd = shadow_dir / 'nvidia_egpu_shadow_icd.json'
            shadow_icd.write_text(
                '{"file_format_version": "1.0.0", "ICD": {"library_path": "/usr/lib/libvk_egpu_upload_shadow.so", "api_version": "1.4.303"}}\n'
            )

            env = {
                'PATH': os.environ['PATH'],
                'AURORA_EGPU_SYSFS': str(root / 'sys'),
                'AURORA_EGPU_DEV': str(root / 'dev'),
                'AURORA_EGPU_ETC': str(root / 'etc'),
                'AURORA_EGPU_USR': str(root / 'usr'),
            }

            # Missing shadow .so falls back safely to raw nvidia_icd.json
            res_missing = subprocess.run(
                [str(ROOT / 'egpu/aurora-egpu-env-generator')],
                env=env, check=True, capture_output=True, text=True,
            )
            vals_missing = dict(line.split('=', 1) for line in res_missing.stdout.splitlines() if '=' in line)
            self.assertEqual(vals_missing['VK_DRIVER_FILES'], str(real_icd))
            self.assertNotIn('EGPU_SHADOW_REAL_ICD', vals_missing)

            # Present shadow .so auto-selects shadow ICD + EGPU_SHADOW_REAL_ICD for absolute library_path
            (root / 'usr/lib').mkdir(parents=True, exist_ok=True)
            (root / 'usr/lib/libvk_egpu_upload_shadow.so').write_bytes(b'\x7fELF')
            res_shadow = subprocess.run(
                [str(ROOT / 'egpu/aurora-egpu-env-generator')],
                env=env, check=True, capture_output=True, text=True,
            )
            vals_shadow = dict(line.split('=', 1) for line in res_shadow.stdout.splitlines() if '=' in line)
            self.assertEqual(vals_shadow['VK_DRIVER_FILES'], str(shadow_icd))
            self.assertEqual(vals_shadow['AURORA_EGPU_VK_DRIVER_FILES'], str(shadow_icd))
            self.assertEqual(vals_shadow['EGPU_SHADOW_REAL_ICD'], '/opt/nvidia-620/lib/libGLX_nvidia.so.0')
            self.assertEqual(vals_shadow['AURORA_EGPU_SHADOW_REAL_ICD'], '/opt/nvidia-620/lib/libGLX_nvidia.so.0')

            # Standard bare-soname nvidia_icd.json selects shadow ICD without emitting EGPU_SHADOW_REAL_ICD
            real_icd.write_text('{"ICD": {"library_path": "libGLX_nvidia.so.0"}}\n')
            res_bare = subprocess.run(
                [str(ROOT / 'egpu/aurora-egpu-env-generator')],
                env=env, check=True, capture_output=True, text=True,
            )
            vals_bare = dict(line.split('=', 1) for line in res_bare.stdout.splitlines() if '=' in line)
            self.assertEqual(vals_bare['VK_DRIVER_FILES'], str(shadow_icd))
            self.assertNotIn('EGPU_SHADOW_REAL_ICD', vals_bare)

            # Recursive nvidia_icd.json pointing at libvk_egpu_upload_shadow.so is not double-wrapped
            real_icd.write_text('{"ICD": {"library_path": "/usr/lib/libvk_egpu_upload_shadow.so"}}\n')
            res_rec = subprocess.run(
                [str(ROOT / 'egpu/aurora-egpu-env-generator')],
                env=env, check=True, capture_output=True, text=True,
            )
            vals_rec = dict(line.split('=', 1) for line in res_rec.stdout.splitlines() if '=' in line)
            self.assertEqual(vals_rec['VK_DRIVER_FILES'], str(real_icd))
            self.assertNotIn('EGPU_SHADOW_REAL_ICD', vals_rec)

            # Restore absolute nvidia_icd.json and verify both env and file opt-outs
            real_icd.write_text('{"ICD": {"library_path": "/opt/nvidia-620/lib/libGLX_nvidia.so.0"}}\n')
            res_optout = subprocess.run(
                [str(ROOT / 'egpu/aurora-egpu-env-generator')],
                env=dict(env, AURORA_EGPU_UPLOAD_SHADOW='0'), check=True, capture_output=True, text=True,
            )
            vals_optout = dict(line.split('=', 1) for line in res_optout.stdout.splitlines() if '=' in line)
            self.assertEqual(vals_optout['VK_DRIVER_FILES'], str(real_icd))
            self.assertNotIn('EGPU_SHADOW_REAL_ICD', vals_optout)

            disable_file = root / 'etc/aurora/egpu-upload-shadow.disable'
            disable_file.parent.mkdir(parents=True, exist_ok=True)
            disable_file.touch()
            res_disabled = subprocess.run(
                [str(ROOT / 'egpu/aurora-egpu-env-generator')],
                env=env, check=True, capture_output=True, text=True,
            )
            vals_disabled = dict(line.split('=', 1) for line in res_disabled.stdout.splitlines() if '=' in line)
            self.assertEqual(vals_disabled['VK_DRIVER_FILES'], str(real_icd))
            self.assertNotIn('EGPU_SHADOW_REAL_ICD', vals_disabled)
            disable_file.unlink()

            # POSIX sh profile script exports, clears on docked opt-out, preserves user overrides, and unsets on undock
            sh_res = subprocess.run(
                [
                    'sh', '-c',
                    '. "$1"; printf "DOCK:%s|%s\n" "${VK_DRIVER_FILES:-}" "${EGPU_SHADOW_REAL_ICD:-}"; '
                    'export AURORA_EGPU_UPLOAD_SHADOW=0; . "$1"; printf "OPTOUT:%s|%s|%s\n" "${VK_DRIVER_FILES:-}" "${EGPU_SHADOW_REAL_ICD:-}" "${AURORA_EGPU_SHADOW_REAL_ICD:-}"; '
                    'unset AURORA_EGPU_UPLOAD_SHADOW; . "$1"; EGPU_SHADOW_REAL_ICD=/custom/libGLX.so; '
                    'rm -f "$AURORA_EGPU_DEV/nvidia0"; '
                    '. "$1"; printf "UNDOCK_USER:%s|%s|%s\n" "${VK_DRIVER_FILES:-}" "${EGPU_SHADOW_REAL_ICD:-}" "${AURORA_EGPU_SHADOW_REAL_ICD:-}"',
                    'sh', str(ROOT / 'egpu/aurora-egpu-profile.sh'),
                ],
                env=dict(env, AURORA_EGPU_GENERATOR=str(ROOT / 'egpu/aurora-egpu-env-generator')),
                check=True, capture_output=True, text=True,
            )
            self.assertIn(f'DOCK:{shadow_icd}|/opt/nvidia-620/lib/libGLX_nvidia.so.0', sh_res.stdout)
            self.assertIn(f'OPTOUT:{real_icd}||', sh_res.stdout)
            self.assertIn('UNDOCK_USER:|/custom/libGLX.so|', sh_res.stdout)

    def test_sync_env_manages_upload_shadow_real_icd_ownership(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_connected_nvidia(root, with_igpu=True)
            real_icd = root / 'etc/vulkan/icd.d/nvidia_icd.json'
            real_icd.write_text('{"ICD": {"library_path": "/opt/nvidia-620/lib/libGLX_nvidia.so.0"}}\n')
            shadow_dir = root / 'usr/share/aurora-egpu-upload-shadow'
            shadow_dir.mkdir(parents=True)
            shadow_icd = shadow_dir / 'nvidia_egpu_shadow_icd.json'
            shadow_icd.write_text('{"ICD": {"library_path": "/usr/lib/libvk_egpu_upload_shadow.so"}}\n')
            (root / 'usr/lib').mkdir(parents=True, exist_ok=True)
            (root / 'usr/lib/libvk_egpu_upload_shadow.so').write_bytes(b'\x7fELF')

            (root / 'run/user/1000/systemd').mkdir(parents=True)
            (root / 'run/user/1000/systemd/private').touch()
            state_file = root / 'user_env.txt'
            state_file.write_text('')

            fake_bin = root / 'bin'
            fake_bin.mkdir()
            fake_systemctl = fake_bin / 'systemctl'
            fake_systemctl.write_text(
                '#!/usr/bin/env python3\n'
                'import pathlib, sys\n'
                f'state = pathlib.Path({str(state_file)!r})\n'
                'env = {}\n'
                'for line in state.read_text().splitlines():\n'
                '    if "=" in line:\n'
                '        k, v = line.split("=", 1)\n'
                '        env[k] = v\n'
                'args = [a for a in sys.argv[1:] if a != "--user" and not a.startswith("--machine=")]\n'
                'cmd = args[0]\n'
                'if cmd == "show-environment":\n'
                '    for k, v in sorted(env.items()):\n'
                '        print(f"{k}={v}")\n'
                'elif cmd == "set-environment":\n'
                '    for item in args[1:]:\n'
                '        k, v = item.split("=", 1)\n'
                '        env[k] = v\n'
                '    state.write_text("".join(f"{k}={v}\\n" for k, v in sorted(env.items())))\n'
                'elif cmd == "unset-environment":\n'
                '    for k in args[1:]:\n'
                '        env.pop(k, None)\n'
                '    state.write_text("".join(f"{k}={v}\\n" for k, v in sorted(env.items())))\n'
            )
            fake_systemctl.chmod(0o755)

            env = {
                'PATH': f'{fake_bin}:{os.environ["PATH"]}',
                'AURORA_EGPU_SYSFS': str(root / 'sys'),
                'AURORA_EGPU_DEV': str(root / 'dev'),
                'AURORA_EGPU_ETC': str(root / 'etc'),
                'AURORA_EGPU_USR': str(root / 'usr'),
                'AURORA_EGPU_RUN': str(root / 'run'),
                'AURORA_EGPU_GENERATOR': str(ROOT / 'egpu/aurora-egpu-env-generator'),
            }

            # Docked: sets shadow ICD + EGPU_SHADOW_REAL_ICD + ownership markers
            subprocess.run([str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'], env=env, check=True)
            docked = state_file.read_text()
            self.assertIn(f'VK_DRIVER_FILES={shadow_icd}', docked)
            self.assertIn('EGPU_SHADOW_REAL_ICD=/opt/nvidia-620/lib/libGLX_nvidia.so.0', docked)
            self.assertIn('AURORA_EGPU_SHADOW_REAL_ICD=/opt/nvidia-620/lib/libGLX_nvidia.so.0', docked)

            # Disabling upload shadow while docked switches VK_DRIVER_FILES back and clears EGPU_SHADOW_REAL_ICD
            disable_file = root / 'etc/aurora/egpu-upload-shadow.disable'
            disable_file.parent.mkdir(parents=True, exist_ok=True)
            disable_file.touch()
            subprocess.run([str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'], env=env, check=True)
            disabled = state_file.read_text()
            self.assertIn(f'VK_DRIVER_FILES={real_icd}', disabled)
            self.assertNotIn('EGPU_SHADOW_REAL_ICD=', disabled)
            self.assertNotIn('AURORA_EGPU_SHADOW_REAL_ICD=', disabled)

            # Re-enable, then user overrides EGPU_SHADOW_REAL_ICD: undock must preserve user override
            disable_file.unlink()
            subprocess.run([str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'], env=env, check=True)
            lines = [
                'EGPU_SHADOW_REAL_ICD=/custom/libGLX_nvidia.so.0'
                if l.startswith('EGPU_SHADOW_REAL_ICD=') else l
                for l in state_file.read_text().splitlines()
            ]
            state_file.write_text('\n'.join(lines) + '\n')
            (root / 'dev/nvidia0').unlink()
            subprocess.run([str(ROOT / 'egpu/aurora-nvidia-egpu-up'), '--sync-env'], env=env, check=True)
            undocked = state_file.read_text()
            self.assertIn('EGPU_SHADOW_REAL_ICD=/custom/libGLX_nvidia.so.0', undocked)
            self.assertNotIn('AURORA_EGPU_SHADOW_REAL_ICD=', undocked)
            self.assertNotIn('VK_DRIVER_FILES=', undocked)


if __name__ == '__main__':
    unittest.main()
