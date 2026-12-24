# SPDX-License-Identifier: MIT
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'libexec/aurora-gpu-ready'


class GpuReadyScriptTests(unittest.TestCase):
    def make_stubs(self, root: Path, *, resolve_modules='aurora', blacklist_conf='',
                   udevadm_rc=0):
        bin_dir = root / 'bin'
        bin_dir.mkdir()
        modprobe_log = root / 'modprobe.log'
        udevadm_log = root / 'udevadm.log'

        modprobe = bin_dir / 'modprobe'
        modprobe.write_text(f'''#!/bin/bash
set -eu
case "${{1:-}}" in
  -c)
    cat <<'EOF'
{blacklist_conf}
EOF
    ;;
  -R)
    printf '%s\\n' {resolve_modules!r}
    ;;
  -b)
    printf '%s\\n' "$*" >> {str(modprobe_log)!r}
    ;;
  *)
    printf '%s\\n' "$*" >> {str(modprobe_log)!r}
    ;;
esac
''')
        modprobe.chmod(0o755)

        udevadm = bin_dir / 'udevadm'
        udevadm.write_text(f'''#!/bin/bash
set -eu
printf '%s\\n' "$*" >> {str(udevadm_log)!r}
exit {udevadm_rc}
''')
        udevadm.chmod(0o755)
        return modprobe, udevadm, modprobe_log, udevadm_log

    def run_helper(self, root: Path, *, modprobe: Path, udevadm: Path,
                   cmdline_text='', timeout='2', poll='0.02'):
        sysfs = root / 'sys'
        dev = root / 'dev'
        cmdline = root / 'cmdline'
        cmdline.write_text(cmdline_text)
        env = dict(
            os.environ,
            AURORA_GPU_SYSFS=str(sysfs),
            AURORA_GPU_DEV=str(dev),
            AURORA_GPU_CMDLINE=str(cmdline),
            AURORA_GPU_TIMEOUT=timeout,
            AURORA_GPU_POLL_INTERVAL=poll,
            AURORA_GPU_MODPROBE=str(modprobe),
            AURORA_GPU_UDEVADM=str(udevadm),
        )
        start = time.monotonic()
        proc = subprocess.run(
            ['bash', str(SCRIPT)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        return proc, time.monotonic() - start

    def test_waits_for_async_render_node_and_triggers_modprobe(self):
        for name, modalias in (
            ('292400000.gpu', 'of:NgpuT<NULL>Capple,agx-t6030Capple,agx-g15xCapple,agx-g15s'),
            ('302600000.gpu', 'of:NgpuT<NULL>Capple,agx-t8132'),
            ('482600000.gpu', 'of:NgpuT<NULL>Capple,agx-t8140'),
            ('2300000000.gpu', 'of:NgpuT<NULL>Cgpu,t6050'),
            ('580000000.gpu', 'of:NgpuT<NULL>Capple,agx-t8152'),
        ):
            with self.subTest(device=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                gpu_dev = root / 'sys/bus/platform/devices' / name
                gpu_dev.mkdir(parents=True)
                (gpu_dev / 'modalias').write_text(modalias + '\n')
                (root / 'dev/dri').mkdir(parents=True)
                modprobe, udevadm, modprobe_log, udevadm_log = self.make_stubs(root)

                def publish_later():
                    time.sleep(0.15)
                    (gpu_dev / 'drm/renderD128').mkdir(parents=True)
                    (root / 'dev/dri/renderD128').touch()

                worker = threading.Thread(target=publish_later)
                worker.start()
                try:
                    proc, elapsed = self.run_helper(
                        root, modprobe=modprobe, udevadm=udevadm, timeout='3'
                    )
                finally:
                    worker.join()

                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertGreaterEqual(elapsed, 0.12)
                self.assertLess(elapsed, 2.5)
                self.assertEqual(proc.stderr, '')
                self.assertIn(f'-b {modalias}', modprobe_log.read_text())
                self.assertRegex(
                    udevadm_log.read_text().strip(),
                    rf'^wait --timeout=\d+ {re.escape(str(root / "dev/dri/renderD128"))}$',
                )

    def test_waits_for_apple_gpu_non_128_render_node_with_egpu(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gpu_dev = root / 'sys/bus/platform/devices/2302600000.gpu'
            gpu_dev.mkdir(parents=True)
            (gpu_dev / 'modalias').write_text('of:NgpuT<NULL>Capple,agx-g17cCapple,agx-g17s\n')
            (gpu_dev / 'driver').mkdir()
            (root / 'dev/dri').mkdir(parents=True)
            # Another GPU (e.g. TB5 eGPU) already owns renderD128.
            (root / 'dev/dri/renderD128').touch()
            modprobe, udevadm, modprobe_log, udevadm_log = self.make_stubs(root)

            def publish_later():
                time.sleep(0.12)
                (gpu_dev / 'drm/renderD129').mkdir(parents=True)
                (root / 'dev/dri/renderD129').touch()

            worker = threading.Thread(target=publish_later)
            worker.start()
            try:
                proc, elapsed = self.run_helper(
                    root, modprobe=modprobe, udevadm=udevadm, timeout='3'
                )
            finally:
                worker.join()

            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertGreaterEqual(elapsed, 0.10)
            self.assertFalse(modprobe_log.exists())
            self.assertIn(str(root / 'dev/dri/renderD129'), udevadm_log.read_text())

    def test_no_apple_gpu_node_exits_immediately(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Non-Apple platform device (VM / QEMU / x86).
            other = root / 'sys/bus/platform/devices/virtio-mmio.0'
            other.mkdir(parents=True)
            (other / 'modalias').write_text('of:Nvirtio_mmioT<NULL>Cvirtio,mmio\n')
            modprobe, udevadm, modprobe_log, udevadm_log = self.make_stubs(root)

            proc, elapsed = self.run_helper(
                root, modprobe=modprobe, udevadm=udevadm, timeout='5'
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertLess(elapsed, 0.5)
            self.assertEqual(proc.stderr, '')
            self.assertFalse(modprobe_log.exists())
            self.assertFalse(udevadm_log.exists())

    def test_blacklisted_gpu_module_exits_immediately(self):
        for case, blacklist_conf, cmdline in (
            ('modprobe.d', 'blacklist aurora', ''),
            ('cmdline', '', 'quiet modprobe.blacklist=aurora root=UUID=1234'),
            ('module_blacklist', '', 'module_blacklist=foo,aurora,bar'),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                gpu_dev = root / 'sys/bus/platform/devices/292400000.gpu'
                gpu_dev.mkdir(parents=True)
                (gpu_dev / 'modalias').write_text('of:NgpuT<NULL>Capple,agx-t6030\n')
                modprobe, udevadm, modprobe_log, udevadm_log = self.make_stubs(
                    root, blacklist_conf=blacklist_conf
                )

                proc, elapsed = self.run_helper(
                    root, modprobe=modprobe, udevadm=udevadm,
                    cmdline_text=cmdline, timeout='5'
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertLess(elapsed, 0.5)
                self.assertFalse(modprobe_log.exists())
                self.assertFalse(udevadm_log.exists())

    def test_missing_render_node_times_out_cleanly_with_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gpu_dev = root / 'sys/bus/platform/devices/292400000.gpu'
            gpu_dev.mkdir(parents=True)
            (gpu_dev / 'modalias').write_text('of:NgpuT<NULL>Capple,agx-t6030\n')
            modprobe, udevadm, _, _ = self.make_stubs(root)

            proc, elapsed = self.run_helper(
                root, modprobe=modprobe, udevadm=udevadm, timeout='0.25', poll='0.02'
            )
            self.assertEqual(proc.returncode, 0)
            self.assertGreaterEqual(elapsed, 0.22)
            self.assertLess(elapsed, 1.5)
            self.assertIn('timed out', proc.stderr)


class GpuReadyUnitContractTests(unittest.TestCase):
    def test_service_and_dropin_ordering(self):
        service = (ROOT / 'systemd/aurora-gpu-ready.service').read_text()
        self.assertIn('DefaultDependencies=no', service)
        self.assertIn('After=systemd-udevd.service local-fs.target aurora-vendor-firmware.service', service)
        self.assertIn('Before=display-manager.service greetd.service plymouth-quit.service shutdown.target', service)
        self.assertIn('Type=oneshot', service)
        self.assertIn('RemainAfterExit=yes', service)
        self.assertIn('ExecStart=/usr/lib/aurora/aurora-gpu-ready', service)

        dm_dropin = (ROOT / 'systemd/aurora-display-manager.conf').read_text()
        self.assertIn('Wants=aurora-gpu-ready.service', dm_dropin)
        self.assertIn('After=aurora-firstboot.service aurora-gpu-ready.service', dm_dropin)
        # Never put plymouth-quit-wait on display-manager.service (deadlocks GDM).
        self.assertNotIn('plymouth-quit-wait.service', dm_dropin)

        plymouth_dropin = (ROOT / 'systemd/aurora-plymouth-quit.conf').read_text()
        self.assertIn('After=aurora-firstboot.service aurora-gpu-ready.service', plymouth_dropin)

        plasma_dropin = (ROOT / 'systemd/aurora-plasmalogin-plymouth.conf').read_text()
        self.assertIn('After=plymouth-quit-wait.service', plasma_dropin)

        greetd_dropin = (ROOT / 'systemd/aurora-greetd-gpu.conf').read_text()
        self.assertIn('Wants=aurora-gpu-ready.service', greetd_dropin)
        self.assertIn('After=aurora-gpu-ready.service', greetd_dropin)

    def test_selinux_fc_covers_aurora_gpu_ready(self):
        fc = (ROOT / 'selinux/aurora_firstboot.fc').read_text()
        patterns = [
            line.split()[0] for line in fc.splitlines()
            if line.strip() and not line.strip().startswith('#')
        ]
        self.assertTrue(
            any(re.fullmatch(pat, '/usr/lib/aurora/aurora-gpu-ready') for pat in patterns),
            f'/usr/lib/aurora/aurora-gpu-ready not matched by {patterns}',
        )


if __name__ == '__main__':
    unittest.main()
