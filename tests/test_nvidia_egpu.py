import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NvidiaEgpuTests(unittest.TestCase):
    def test_scripts_have_valid_bash_syntax(self):
        for rel in (
            'egpu/aurora-nvidia-egpu-up',
            'egpu/aurora-egpu-env-generator',
            'egpu/aurora-egpu-profile.sh',
        ):
            subprocess.run(['bash', '-n', str(ROOT / rel)], check=True)

    def test_install_egpu_stages_expected_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['make', '-s', 'install-egpu', 'DESTDIR=' + tmp], cwd=ROOT, check=True)
            staged = Path(tmp)
            helper = staged / 'usr/libexec/aurora/aurora-nvidia-egpu-up'
            gen = staged / 'usr/lib/systemd/user-environment-generators/60-aurora-egpu'
            self.assertTrue(helper.is_file() and os.access(helper, os.X_OK))
            self.assertTrue(gen.is_file() and os.access(gen, os.X_OK))
            self.assertTrue((staged / 'usr/lib/systemd/system/aurora-nvidia-egpu.service').is_file())
            self.assertTrue((staged / 'usr/lib/udev/rules.d/70-aurora-nvidia-egpu.rules').is_file())
            self.assertTrue((staged / 'etc/profile.d/aurora-egpu.sh').is_file())
            modprobe = (staged / 'usr/lib/modprobe.d/aurora-nvidia-egpu.conf').read_text()
            self.assertIn('softdep nvidia pre: drm_ttm_helper', modprobe)
            self.assertIn('modeset=1 fbdev=1 vblank=1', modprobe)
            self.assertIn('blacklist nouveau', modprobe)

    def test_default_install_does_not_blacklist_nouveau(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['make', '-s', 'install', 'DESTDIR=' + tmp], cwd=ROOT, check=True)
            self.assertFalse((Path(tmp) / 'usr/lib/modprobe.d/aurora-nvidia-egpu.conf').exists())

    def test_egpu_up_is_noop_without_nvidia_pci(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'sys/bus/pci/devices').mkdir(parents=True)
            env = {**os.environ, 'AURORA_EGPU_SYSFS': str(root / 'sys'), 'AURORA_EGPU_DEV': str(root / 'dev')}
            result = subprocess.run([str(ROOT / 'egpu/aurora-nvidia-egpu-up')], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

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
            (root / 'dev').mkdir(parents=True)
            (root / 'dev/nvidia0').touch()
            drv = root / 'sys/bus/pci/drivers/nvidia'
            drv.mkdir(parents=True)
            card = root / 'sys/class/drm/card1'
            (card / 'device').mkdir(parents=True)
            (card / 'device/driver').symlink_to(drv)
            conn = root / 'sys/class/drm/card1-HDMI-A-1'
            conn.mkdir(parents=True)
            (conn / 'status').write_text('connected\n')
            (root / 'etc/vulkan/icd.d').mkdir(parents=True)
            (root / 'etc/vulkan/icd.d/nvidia_icd.json').write_text('{}')
            (root / 'usr/share/glvnd/egl_vendor.d').mkdir(parents=True)
            (root / 'usr/share/glvnd/egl_vendor.d/10_nvidia.json').write_text('{}')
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
            self.assertEqual(lines['__GLX_VENDOR_LIBRARY_NAME'], 'nvidia')
            self.assertEqual(lines['__EGL_VENDOR_LIBRARY_FILENAMES'], str(root / 'usr/share/glvnd/egl_vendor.d/10_nvidia.json'))
            self.assertEqual(lines['GBM_BACKEND'], 'nvidia-drm')
            self.assertEqual(lines['AQ_DRM_DEVICES'], str(root / 'dev/dri/card1'))


if __name__ == '__main__':
    unittest.main()
