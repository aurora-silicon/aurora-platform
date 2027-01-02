"""Dynamic swapfile manager and memory pressure daemon (memory/pager/README.md)."""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
PAGER_DIR = ROOT / 'memory' / 'pager'


def _find_cc():
    cc = os.environ.get('CC')
    if cc:
        return shutil.which(cc)
    return shutil.which('cc') or shutil.which('gcc')


def _unit_settings(path):
    return [line for line in path.read_text().splitlines()
            if line and not line.startswith('#')]


class MemoryPagerTests(unittest.TestCase):
    def test_makefile_isolation_from_noarch_install(self):
        makefile = (ROOT / 'Makefile').read_text()
        self.assertIn('install-memory-pager:', makefile)
        for line in makefile.splitlines():
            if line.startswith('install:'):
                self.assertNotIn('install-memory-pager', line)
            if line.startswith('install-memory:'):
                self.assertNotIn('install-memory-pager', line)

        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['make', '-s', 'install-memory', f'DESTDIR={tmp}'],
                           cwd=ROOT, check=True)
            staged = Path(tmp)
            self.assertFalse((staged / 'usr/bin/aurora-pagerd').exists())
            self.assertFalse((staged / 'usr/lib/systemd/system/aurora-pagerd.service').exists())
            self.assertFalse((staged / 'usr/lib/systemd/zram-generator.conf.d/90-aurora-pagerd.conf').exists())

    def test_c_unit_and_integration_suite(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(
                ['make', '-s', '-C', str(PAGER_DIR), f'CC={cc}',
                 f'BUILDDIR={tmp}', 'check'],
                check=True,
            )

    def test_stage_install_unit_and_systemd_verify(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / 'stage'
            build = Path(tmp) / 'build'
            subprocess.run(
                ['make', '-s', 'install-memory-pager',
                 f'DESTDIR={stage}', f'BUILDDIR={build}', f'CC={cc}'],
                cwd=ROOT,
                check=True,
            )

            binary = stage / 'usr/bin/aurora-pagerd'
            self.assertTrue(binary.is_file() and os.access(binary, os.X_OK))
            # Single tiny binary well under 512 KiB.
            self.assertLess(binary.stat().st_size, 512 * 1024)

            unit_path = stage / 'usr/lib/systemd/system/aurora-pagerd.service'
            unit_lines = _unit_settings(unit_path)
            self.assertIn('Type=notify', unit_lines)
            self.assertIn('ExecStart=/usr/bin/aurora-pagerd daemon', unit_lines)
            self.assertIn('Conflicts=dev-zram0.swap systemd-zram-setup@zram0.service', unit_lines)
            self.assertIn('OnFailure=aurora-pagerd-zram-fallback.service', unit_lines)
            self.assertIn('OOMScoreAdjust=-1000', unit_lines)
            self.assertIn('MemoryMin=8M', unit_lines)
            self.assertIn('LimitMEMLOCK=16M', unit_lines)
            self.assertIn('NoNewPrivileges=yes', unit_lines)
            self.assertIn('ProtectHome=yes', unit_lines)
            # Must NOT enable ProtectKernelTunables: writes /proc/sys/vm and /sys/module/zswap.
            self.assertNotIn('ProtectKernelTunables=yes', unit_lines)

            modules = _unit_settings(unit_path.parent / 'aurora-pagerd.service.d/20-modules.conf')
            for key in ('Wants', 'After'):
                units = next(line.split('=', 1)[1] for line in modules if line.startswith(key + '='))
                for module in ('apple_wkdm', 'zstd', 'lz4', 'zram'):
                    self.assertIn(f'modprobe@{module}.service', units.split())
                self.assertNotIn('modprobe@loop.service', units.split())

            preset = stage / 'usr/lib/systemd/system-preset/90-aurora-pagerd.preset'
            self.assertEqual(_unit_settings(preset), ['enable aurora-pagerd.service'])

            zram_dropin = stage / 'usr/lib/systemd/zram-generator.conf.d/90-aurora-pagerd.conf'
            self.assertEqual(
                _unit_settings(zram_dropin),
                ['[zram0]', 'host-memory-limit = 0', 'zram-size = 0'],
            )

            conf = stage / 'etc/aurora/pager.conf'
            conf_text = conf.read_text()
            conf_lines = _unit_settings(conf)
            for key in ('swap_dir', 'initial_chunk_mib', 'min_free_mib',
                        'min_free_percent', 'shrink_hysteresis_sec',
                        'grow_cooldown_sec', 'lru_gen_min_ttl_ms',
                        'encrypt_unencrypted', 'zswap_mode'):
                self.assertIn(key, conf_text)
            self.assertIn('encrypt_unencrypted = require', conf_lines)
            self.assertIn('grow_cooldown_sec = 1', conf_lines)
            self.assertIn('lru_gen_min_ttl_ms = 0', conf_lines)

            self.assertTrue((stage / 'usr/share/doc/aurora-memory-pager/README.md').is_file())

            fb_unit = stage / 'usr/lib/systemd/system/aurora-pagerd-zram-fallback.service'
            fb_lines = _unit_settings(fb_unit)
            self.assertIn('Type=oneshot', fb_lines)
            self.assertIn('ExecStart=/usr/bin/aurora-pagerd ensure-fallback', fb_lines)
            self.assertFalse(any(line.startswith('RuntimeDirectory=') for line in fb_lines))
            fb_link = (stage / 'usr/lib/systemd/system/multi-user.target.wants/'
                       'aurora-pagerd-zram-fallback.service')
            self.assertTrue(fb_link.is_symlink())
            self.assertEqual(os.readlink(fb_link), '../aurora-pagerd-zram-fallback.service')

            if shutil.which('systemd-analyze'):
                # --root stages only this package; provide a stub /usr/bin/kill so
                # ExecReload verification checks our unit cleanly inside --root.
                staged_kill = stage / 'usr/bin/kill'
                if not staged_kill.exists():
                    staged_kill.write_text('#!/bin/sh\n')
                    staged_kill.chmod(0o755)
                for uname in ('aurora-pagerd.service',
                              'aurora-pagerd-zram-fallback.service'):
                    res = subprocess.run(
                        ['systemd-analyze', 'verify', '--man=no',
                         '--recursive-errors=no', f'--root={stage}',
                         uname],
                        capture_output=True, text=True,
                        env={**os.environ, 'LC_ALL': 'C'},
                    )
                    self.assertEqual((res.returncode, res.stderr), (0, ''))

    @unittest.skipUnless(
        Path('/usr/lib/systemd/system-generators/zram-generator').is_file(),
        'needs systemd zram-generator',
    )
    def test_zram_generator_dropin_suppresses_zram0(self):
        gen = '/usr/lib/systemd/system-generators/zram-generator'
        dropin_src = PAGER_DIR / '90-aurora-pagerd-zram.conf'

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            root = tdir / 'root'
            (root / 'proc').mkdir(parents=True)
            (root / 'usr/lib/systemd/zram-generator.conf.d').mkdir(parents=True)
            (root / 'run/systemd').mkdir(parents=True)
            (root / 'proc/meminfo').write_text('MemTotal:        8388608 kB\n')

            # Both modern zram-size (Fedora + aurora-zram-8gb) and legacy zram-fraction
            # must produce zero dev-zram0.swap units when 90-aurora-pagerd.conf is present.
            for idx, base_cfg in enumerate((
                '[zram0]\nzram-size = min(ram, 8192)\n',
                '[zram0]\nzram-fraction = 0.5\nmax-zram-size = 4096\n',
            )):
                (root / 'usr/lib/systemd/zram-generator.conf').write_text(base_cfg)
                (root / 'run/systemd/zram-generator.conf').write_text(
                    '[zram0]\nzram-size = ram * 1.5\ncompression-algorithm = zstd\n'
                )
                dropin = root / 'usr/lib/systemd/zram-generator.conf.d/90-aurora-pagerd.conf'
                dropin.write_text(dropin_src.read_text())

                out = tdir / f'out-{idx}'
                out.mkdir()
                subprocess.run(
                    [gen, str(out), str(out), str(out)],
                    env={**os.environ, 'ZRAM_GENERATOR_ROOT': str(root)},
                    capture_output=True, text=True, check=True,
                )
                self.assertFalse((out / 'dev-zram0.swap').exists())

            # Admin mask in /etc/systemd/zram-generator.conf.d/90-aurora-pagerd.conf -> /dev/null
            # restores zram0 cleanly.
            etc_d = root / 'etc/systemd/zram-generator.conf.d'
            etc_d.mkdir(parents=True)
            (etc_d / '90-aurora-pagerd.conf').symlink_to('/dev/null')
            out_masked = tdir / 'out-masked'
            out_masked.mkdir()
            subprocess.run(
                [gen, str(out_masked), str(out_masked), str(out_masked)],
                env={**os.environ, 'ZRAM_GENERATOR_ROOT': str(root)},
                capture_output=True, text=True, check=True,
            )
            self.assertTrue((out_masked / 'dev-zram0.swap').exists())

    def test_apply_tuning_shipped_conf_resets_mglru_min_ttl_zero(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            binary = tdir / 'aurora-pagerd'
            subprocess.run(
                ['make', '-s', '-C', str(PAGER_DIR), f'CC={cc}',
                 f'BUILDDIR={tdir}', 'all'],
                check=True,
            )

            mock = tdir / 'root'
            (mock / 'proc' / 'sys' / 'vm').mkdir(parents=True)
            (mock / 'sys' / 'kernel' / 'mm' / 'lru_gen').mkdir(parents=True)
            (mock / 'proc' / 'meminfo').write_text(
                'MemTotal:        8388608 kB\n'
                'MemFree:         1048576 kB\n'
                'MemAvailable:    5242880 kB\n'
                'SwapTotal:             0 kB\n'
                'SwapFree:              0 kB\n'
            )
            (mock / 'proc' / 'swaps').write_text(
                'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'
            )
            (mock / 'proc' / 'crypto').write_text('')
            for knob, val in (
                ('page-cluster', '3\n'),
                ('watermark_boost_factor', '15000\n'),
                ('watermark_scale_factor', '10\n'),
                ('swappiness', '60\n'),
            ):
                (mock / 'proc' / 'sys' / 'vm' / knob).write_text(val)
            (mock / 'sys' / 'kernel' / 'mm' / 'lru_gen' / 'enabled').write_text('0x0000\n')
            (mock / 'sys' / 'kernel' / 'mm' / 'lru_gen' / 'min_ttl_ms').write_text('1000\n')

            res = subprocess.run(
                [str(binary), 'apply-tuning', '--root', str(mock),
                 '--config', str(PAGER_DIR / 'pager.conf')],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(res.stderr, '')
            self.assertIn('mglru=yes', res.stdout)
            self.assertIn('min_ttl_ms=0', res.stdout)
            self.assertEqual(
                (mock / 'sys' / 'kernel' / 'mm' / 'lru_gen' / 'enabled').read_text().strip(),
                'y',
            )
            self.assertEqual(
                (mock / 'sys' / 'kernel' / 'mm' / 'lru_gen' / 'min_ttl_ms').read_text().strip(),
                '0',
            )

    def test_live_daemon_mock_root_pressure_transitions_and_rss(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            binary = tdir / 'aurora-pagerd'
            subprocess.run(
                ['make', '-s', '-C', str(PAGER_DIR), f'CC={cc}',
                 f'BUILDDIR={tdir}', 'all'],
                check=True,
            )

            mock = tdir / 'root'
            (mock / 'proc' / 'pressure').mkdir(parents=True)
            (mock / 'proc' / 'self').mkdir(parents=True)
            (mock / 'proc' / 'sys' / 'kernel').mkdir(parents=True)
            (mock / 'proc' / 'sys' / 'kernel' / 'osrelease').write_text('7.4.0-aurora30\n')
            (mock / 'sys' / 'module' / 'zswap' / 'parameters').mkdir(parents=True)
            (mock / 'sys' / 'kernel' / 'debug' / 'zswap').mkdir(parents=True)
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm').mkdir(parents=True)
            (mock / 'var' / 'swap' / 'aurora-pager').mkdir(parents=True)
            (mock / 'run' / 'aurora-pagerd').mkdir(parents=True)

            # LUKS2 encrypted root fixture (synthetic dm path isolated from host /dev)
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm' / 'name').write_text('aurora-test-root\n')
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm' / 'uuid').write_text(
                'CRYPT-LUKS2-deadbeef-root\n'
            )
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm' / 'table').write_text(
                '0 2097152 crypt aes-xts-plain64 00000000 0 259:2 32768\n'
            )
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'size').write_text('2097152\n')
            (mock / 'proc' / 'self' / 'mountinfo').write_text(
                f'29 1 0:26 / {mock} rw,relatime - btrfs /dev/mapper/aurora-test-root rw,compress=zstd:1\n'
            )
            (mock / 'proc' / 'self' / 'status').write_text('VmRSS:\t1800 kB\nVmLck:\t1800 kB\n')
            (mock / 'proc' / 'crypto').write_text('name : wkdm\ntype : acomp\n\nname : zstd\ntype : scomp\n')
            (mock / 'proc' / 'swaps').write_text(
                'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'
            )
            (mock / 'sys' / 'module' / 'zswap' / 'parameters' / 'enabled').write_text('Y\n')
            (mock / 'sys' / 'module' / 'zswap' / 'parameters' / 'compressor').write_text('wkdm\n')
            (mock / 'sys' / 'module' / 'zswap' / 'parameters' / 'fallback_compressor').write_text('zstd\n')
            (mock / 'sys' / 'module' / 'zswap' / 'parameters' / 'max_pool_percent').write_text('50\n')
            (mock / 'sys' / 'module' / 'zswap' / 'parameters' / 'shrinker_enabled').write_text('Y\n')
            (mock / 'sys' / 'module' / 'zswap' / 'parameters' / 'backingless').write_text('Y\n')
            (mock / 'sys' / 'kernel' / 'debug' / 'zswap' / 'pool_total_size').write_text('104857600\n')
            (mock / 'sys' / 'kernel' / 'debug' / 'zswap' / 'stored_pages').write_text('20000\n')

            def set_state(avail_kib, some10, full10):
                (mock / 'proc' / 'meminfo').write_text(
                    'MemTotal:        8388608 kB\n'
                    'MemFree:         1048576 kB\n'
                    f'MemAvailable:    {avail_kib} kB\n'
                    'SwapTotal:             0 kB\n'
                    'SwapFree:              0 kB\n'
                )
                (mock / 'proc' / 'pressure' / 'memory').write_text(
                    f'some avg10={some10:.2f} avg60=0.00 avg300=0.00 total=100\n'
                    f'full avg10={full10:.2f} avg60=0.00 avg300=0.00 total=10\n'
                )

            set_state(5242880, 0.20, 0.00)  # 5 GiB avail -> normal

            # Bind a real NOTIFY_SOCKET to confirm READY=1 and STOPPING=1.
            notify_path = str(tdir / 'notify.sock')
            notify_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            notify_sock.bind(notify_path)
            notify_sock.settimeout(5.0)
            self.addCleanup(notify_sock.close)

            env = {**os.environ, 'NOTIFY_SOCKET': notify_path}
            proc = subprocess.Popen(
                [str(binary), 'daemon', '--root', str(mock), '--dry-run'],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                ready_pkt = notify_sock.recv(1024).decode()
                self.assertIn('READY=1', ready_pkt)
                self.assertIn('STATUS=normal', ready_pkt)

                # Measure real host VmRSS of the running daemon (< 3 MiB requirement!).
                rss_kib = None
                for line in Path(f'/proc/{proc.pid}/status').read_text().splitlines():
                    if line.startswith('VmRSS:'):
                        rss_kib = int(line.split()[1])
                        break
                self.assertIsNotNone(rss_kib)
                self.assertLess(rss_kib, 3072, f'daemon VmRSS too high: {rss_kib} KiB')

                # Query live status over Unix socket via CLI.
                res = subprocess.run(
                    [str(binary), 'status', '--json', '--root', str(mock)],
                    capture_output=True, text=True, check=True,
                )
                data = json.loads(res.stdout)
                self.assertEqual(data['pressure'], 'normal')
                self.assertEqual(data['managed_swap']['count'], 0)
                self.assertEqual(data['disk']['encryption'], 'luks2')
                self.assertTrue(data['disk']['encrypted'])
                self.assertFalse(data['disk']['encryption_blocked'])
                self.assertFalse(data['memory']['degraded_no_swap'])
                self.assertTrue(data['zswap']['wkdm_available'])
                self.assertTrue(data['zswap']['backingless'])
                self.assertEqual(data['zswap']['compressor'], 'wkdm')
                self.assertEqual(data['zswap']['fallback_compressor'], 'zstd')

                # Human-readable CLI output works cleanly.
                human = subprocess.run(
                    [str(binary), 'status', '--root', str(mock)],
                    capture_output=True, text=True, check=True,
                )
                self.assertIn('Memory pressure : normal', human.stdout)

                # Simulate memory pressure rising to WARN -> SIGUSR1 -> verify.
                set_state(900000, 15.00, 0.50)
                proc.send_signal(signal.SIGUSR1)
                pkt = notify_sock.recv(1024).decode()
                self.assertIn('STATUS=warn', pkt)

                res = subprocess.run(
                    [str(binary), 'status', '--json', '--root', str(mock)],
                    capture_output=True, text=True, check=True,
                )
                self.assertEqual(json.loads(res.stdout)['pressure'], 'warn')

                # Simulate CRITICAL pressure -> SIGUSR1 -> verify.
                set_state(300000, 45.00, 8.00)
                proc.send_signal(signal.SIGUSR1)
                pkt = notify_sock.recv(1024).decode()
                self.assertIn('STATUS=critical', pkt)

                res = subprocess.run(
                    [str(binary), 'status', '--json', '--root', str(mock)],
                    capture_output=True, text=True, check=True,
                )
                self.assertEqual(json.loads(res.stdout)['pressure'], 'critical')

                # Clean shutdown via SIGTERM.
                proc.send_signal(signal.SIGTERM)
                stop_pkt = notify_sock.recv(1024).decode()
                self.assertIn('STOPPING=1', stop_pkt)
                self.assertEqual(proc.wait(timeout=5), 0)
                self.assertFalse((mock / 'run' / 'aurora-pagerd' / 'status.sock').exists())
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    @unittest.skipUnless(Path('/proc/pressure/memory').exists(), 'needs kernel PSI')
    def test_real_kernel_psi_registration_and_rss(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            subprocess.run(
                ['make', '-s', '-C', str(PAGER_DIR), f'CC={cc}',
                 f'BUILDDIR={tdir}', 'all'],
                check=True,
            )
            binary = tdir / 'aurora-pagerd'
            run_dir = tdir / 'run'
            notify_path = str(tdir / 'notify.sock')
            notify_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            notify_sock.bind(notify_path)
            notify_sock.settimeout(5.0)
            self.addCleanup(notify_sock.close)

            proc = subprocess.Popen(
                [str(binary), 'daemon', '--run-dir', str(run_dir), '--dry-run'],
                env={**os.environ, 'NOTIFY_SOCKET': notify_path},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                ready = notify_sock.recv(1024).decode()
                self.assertIn('READY=1', ready)

                # Probe whether this kernel/container permits unprivileged PSI triggers.
                psi_trigger_allowed = False
                try:
                    pfd = os.open('/proc/pressure/memory', os.O_RDWR | os.O_NONBLOCK)
                    try:
                        os.write(pfd, b'some 200000 2000000\x00')
                        psi_trigger_allowed = True
                    finally:
                        os.close(pfd)
                except OSError:
                    psi_trigger_allowed = False

                # Verify real kernel PSI fds are open when kernel allows triggers.
                fd_targets = []
                for fd_entry in Path(f'/proc/{proc.pid}/fd').iterdir():
                    try:
                        fd_targets.append(os.readlink(fd_entry))
                    except OSError:
                        pass
                psi_fds = [t for t in fd_targets if t == '/proc/pressure/memory']
                if psi_trigger_allowed:
                    self.assertEqual(len(psi_fds), 2, f'expected 2 PSI trigger fds, got {fd_targets}')

                # Verify real live VmRSS < 3 MiB.
                status_text = Path(f'/proc/{proc.pid}/status').read_text()
                rss_kib = int([l.split()[1] for l in status_text.splitlines()
                               if l.startswith('VmRSS:')][0])
                self.assertLess(rss_kib, 3072, f'live daemon VmRSS too high: {rss_kib} KiB')

                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()



    def test_check_separate_var_mount_adoption_and_disk_budget_json(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            binary = tdir / 'aurora-pagerd'
            subprocess.run(
                ['make', '-s', '-C', str(PAGER_DIR), f'CC={cc}',
                 f'BUILDDIR={tdir}', 'all'],
                check=True,
            )

            mock = tdir / 'root'
            (mock / 'proc' / 'self').mkdir(parents=True)
            (mock / 'var' / 'swap' / 'aurora-pager').mkdir(parents=True)
            swapfile0 = mock / 'var' / 'swap' / 'aurora-pager' / 'swapfile0'
            swapfile0.write_bytes(b'live')

            (mock / 'proc' / 'meminfo').write_text(
                'MemTotal:        8388608 kB\n'
                'MemFree:         2097152 kB\n'
                'MemAvailable:    5242880 kB\n'
                'SwapTotal:       1048576 kB\n'
                'SwapFree:        1015808 kB\n'
            )
            (mock / 'proc' / 'self' / 'mountinfo').write_text(
                '29 1 254:0 / / rw,relatime - ext4 /dev/mapper/root rw\n'
                f'45 29 254:1 / {mock / "var"} rw,relatime - ext4 /dev/mapper/var rw\n'
            )
            (mock / 'proc' / 'swaps').write_text(
                'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'
                '/swap/aurora-pager/swapfile0            file\t\t1048576\t\t32768\t\t50\n'
            )
            (mock / 'proc' / 'crypto').write_text('')

            res = subprocess.run(
                [str(binary), 'check', '--json', '--root', str(mock)],
                capture_output=True, text=True, check=True,
            )
            data = json.loads(res.stdout)
            self.assertEqual(data['managed_swap']['count'], 1)
            self.assertEqual(data['managed_swap']['files'][0]['path'], str(swapfile0))
            self.assertIn('swap_budget_bytes', data['disk'])
            self.assertIn('zram_baseline_bytes', data['memory'])
            self.assertIn('zram_fallback_needed', data['memory'])

    def test_live_daemon_non_backingless_keeps_normal_pressure_on_baseline_check(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            binary = tdir / 'aurora-pagerd'
            subprocess.run(
                ['make', '-s', '-C', str(PAGER_DIR), f'CC={cc}',
                 f'BUILDDIR={tdir}', 'all'],
                check=True,
            )

            mock = tdir / 'root'
            (mock / 'proc' / 'self').mkdir(parents=True)
            (mock / 'proc' / 'pressure').mkdir(parents=True)
            (mock / 'var' / 'swap' / 'aurora-pager').mkdir(parents=True)
            (mock / 'proc' / 'meminfo').write_text(
                'MemTotal:        2097152 kB\n'
                'MemFree:         1048576 kB\n'
                'MemAvailable:    1572864 kB\n'
                'SwapTotal:             0 kB\n'
                'SwapFree:              0 kB\n'
            )
            (mock / 'proc' / 'pressure' / 'memory').write_text(
                'some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
                'full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
            )
            (mock / 'proc' / 'swaps').write_text(
                'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'
            )
            (mock / 'proc' / 'crypto').write_text('')

            res = subprocess.run(
                [str(binary), 'daemon', '--root', str(mock), '--once', '--dry-run'],
                capture_output=True, text=True, check=True,
            )
            data = json.loads(res.stdout)
            self.assertEqual(data['pressure'], 'normal')
            self.assertEqual(data['managed_swap']['count'], 0)

    def test_live_daemon_sighup_reloads_swap_dir_and_encryption_status(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            binary = tdir / 'aurora-pagerd'
            subprocess.run(
                ['make', '-s', '-C', str(PAGER_DIR), f'CC={cc}',
                 f'BUILDDIR={tdir}', 'all'],
                check=True,
            )

            mock = tdir / 'root'
            (mock / 'proc' / 'self').mkdir(parents=True)
            (mock / 'proc' / 'pressure').mkdir(parents=True)
            (mock / 'proc' / 'sys' / 'kernel').mkdir(parents=True)
            (mock / 'proc' / 'sys' / 'kernel' / 'osrelease').write_text('7.4.0-aurora30\n')
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm').mkdir(parents=True)
            (mock / 'sys' / 'dev' / 'block' / '259:1').mkdir(parents=True)
            (mock / 'run' / 'aurora-pagerd').mkdir(parents=True)
            enc_dir = mock / 'enc_mnt' / 'pager'
            plain_dir = mock / 'plain_mnt' / 'pager'
            enc_dir.mkdir(parents=True)
            plain_dir.mkdir(parents=True)

            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm' / 'name').write_text('luks-root\n')
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm' / 'uuid').write_text(
                'CRYPT-LUKS2-abcdef1234567890-root\n'
            )
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm' / 'table').write_text(
                '0 2097152 crypt aes-xts-plain64 00000000 0 259:2 32768\n'
            )
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'size').write_text('2097152\n')
            (mock / 'proc' / 'self' / 'mountinfo').write_text(
                f'10 1 254:0 / {mock / "enc_mnt"} rw,relatime - ext4 /dev/mapper/luks-root rw\n'
                f'11 1 259:1 / {mock / "plain_mnt"} rw,relatime - ext4 /dev/nvme0n1p9 rw\n'
            )
            (mock / 'proc' / 'meminfo').write_text(
                'MemTotal:        8388608 kB\n'
                'MemFree:         4194304 kB\n'
                'MemAvailable:    6291456 kB\n'
                'SwapTotal:             0 kB\n'
                'SwapFree:              0 kB\n'
            )
            (mock / 'proc' / 'pressure' / 'memory').write_text(
                'some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
                'full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
            )
            (mock / 'proc' / 'swaps').write_text(
                'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'
            )
            (mock / 'proc' / 'crypto').write_text('')

            conf = tdir / 'pager.conf'
            conf.write_text(f'swap_dir = {enc_dir}\nmlock_daemon = false\n')

            status_path = mock / 'run' / 'aurora-pagerd' / 'status.json'
            proc = subprocess.Popen(
                [str(binary), 'daemon', '--root', str(mock),
                 '--config', str(conf), '--dry-run'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not status_path.exists():
                    time.sleep(0.05)
                self.assertTrue(status_path.exists())
                initial = json.loads(status_path.read_text())
                self.assertTrue(initial['disk']['encrypted'])
                self.assertEqual(initial['disk']['encryption'], 'luks2')

                conf.write_text(f'swap_dir = {plain_dir}\nmlock_daemon = false\n')
                proc.send_signal(signal.SIGHUP)

                deadline = time.monotonic() + 5.0
                reloaded = initial
                while time.monotonic() < deadline:
                    try:
                        reloaded = json.loads(status_path.read_text())
                        if not reloaded['disk']['encrypted']:
                            break
                    except json.JSONDecodeError:
                        pass
                    time.sleep(0.05)
                self.assertFalse(reloaded['disk']['encrypted'])
                self.assertEqual(reloaded['disk']['encryption'], 'none')
                self.assertTrue(reloaded['disk']['encryption_blocked'])
                self.assertEqual(reloaded['disk']['swap_budget_bytes'], 0)
                self.assertTrue(reloaded['memory']['zram_fallback_needed'])
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_live_daemon_single_instance_lock_and_ensure_fallback(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            binary = tdir / 'aurora-pagerd'
            subprocess.run(
                ['make', '-s', '-C', str(PAGER_DIR), f'CC={cc}',
                 f'BUILDDIR={tdir}', 'all'],
                check=True,
            )

            mock = tdir / 'root'
            (mock / 'proc' / 'pressure').mkdir(parents=True)
            (mock / 'run' / 'aurora-pagerd').mkdir(parents=True)
            (mock / 'var' / 'swap' / 'aurora-pager').mkdir(parents=True)
            (mock / 'proc' / 'meminfo').write_text(
                'MemTotal:        8388608 kB\n'
                'MemFree:         4194304 kB\n'
                'MemAvailable:    6291456 kB\n'
                'SwapTotal:             0 kB\n'
                'SwapFree:              0 kB\n'
            )
            (mock / 'proc' / 'pressure' / 'memory').write_text(
                'some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
                'full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
            )
            (mock / 'proc' / 'swaps').write_text(
                'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'
            )
            (mock / 'proc' / 'crypto').write_text('')

            conf = tdir / 'pager.conf'
            conf.write_text('mlock_daemon = false\n')

            sock_path = mock / 'run' / 'aurora-pagerd' / 'status.sock'
            proc = subprocess.Popen(
                [str(binary), 'daemon', '--root', str(mock),
                 '--config', str(conf), '--dry-run'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not sock_path.exists():
                    time.sleep(0.05)
                self.assertTrue(sock_path.exists())

                # Second daemon instance MUST exit non-zero without disturbing status.sock.
                dup = subprocess.run(
                    [str(binary), 'daemon', '--root', str(mock),
                     '--config', str(conf), '--dry-run'],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertNotEqual(dup.returncode, 0)
                self.assertIn('already running', dup.stderr)
                self.assertTrue(sock_path.exists())

                # ensure-fallback is a clean no-op while the daemon holds the lock.
                fb_busy = subprocess.run(
                    [str(binary), 'ensure-fallback', '--root', str(mock),
                     '--config', str(conf), '--dry-run'],
                    capture_output=True, text=True, check=True, timeout=5,
                )
                self.assertEqual(fb_busy.stdout, '')
            finally:
                proc.terminate()
                proc.wait(timeout=5)

            # Once daemon is stopped with SwapTotal=0, ensure-fallback triggers zram.
            fb_idle = subprocess.run(
                [str(binary), 'ensure-fallback', '--root', str(mock),
                 '--config', str(conf), '--dry-run'],
                capture_output=True, text=True, check=True, timeout=5,
            )
            self.assertIn('fallback_zram_needed=yes', fb_idle.stdout)

    def test_unencrypted_root_surfaces_degraded_no_swap_without_creating_swapfile(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            binary = tdir / 'aurora-pagerd'
            subprocess.run(
                ['make', '-s', '-C', str(PAGER_DIR), f'CC={cc}',
                 f'BUILDDIR={tdir}', 'all'],
                check=True,
            )

            mock = tdir / 'root'
            swap_dir = mock / 'var' / 'swap' / 'aurora-pager'
            (mock / 'proc' / 'self').mkdir(parents=True)
            (mock / 'proc' / 'pressure').mkdir(parents=True)
            (mock / 'proc' / 'sys' / 'kernel').mkdir(parents=True)
            (mock / 'proc' / 'sys' / 'kernel' / 'osrelease').write_text('7.4.0-aurora30\n')
            (mock / 'sys' / 'dev' / 'block' / '259:1').mkdir(parents=True)
            (mock / 'run' / 'aurora-pagerd').mkdir(parents=True)
            swap_dir.mkdir(parents=True)

            (mock / 'proc' / 'self' / 'mountinfo').write_text(
                f'11 1 259:1 / {mock} rw,relatime - ext4 /dev/nvme0n1p9 rw\n'
            )
            (mock / 'proc' / 'meminfo').write_text(
                'MemTotal:        8388608 kB\n'
                'MemFree:         4194304 kB\n'
                'MemAvailable:    6291456 kB\n'
                'SwapTotal:             0 kB\n'
                'SwapFree:              0 kB\n'
            )
            (mock / 'proc' / 'pressure' / 'memory').write_text(
                'some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
                'full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
            )
            (mock / 'proc' / 'swaps').write_text(
                'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'
            )
            (mock / 'proc' / 'crypto').write_text('')

            conf = tdir / 'pager.conf'
            conf.write_text(
                f'swap_dir = {swap_dir}\n'
                'apply_vm_tuning = false\n'
                'mlock_daemon = false\n'
            )

            notify_path = str(tdir / 'notify.sock')
            notify_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            notify_sock.bind(notify_path)
            notify_sock.settimeout(5.0)
            self.addCleanup(notify_sock.close)

            proc = subprocess.Popen(
                [str(binary), 'daemon', '--root', str(mock), '--config', str(conf)],
                env={**os.environ, 'NOTIFY_SOCKET': notify_path},
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                ready_pkt = notify_sock.recv(1024).decode()
                self.assertIn('READY=1', ready_pkt)
                self.assertIn('STATUS=degraded: no active swap', ready_pkt)

                res = subprocess.run(
                    [str(binary), 'status', '--json', '--root', str(mock)],
                    capture_output=True, text=True, check=True,
                )
                data = json.loads(res.stdout)
                self.assertFalse(data['disk']['encrypted'])
                self.assertTrue(data['disk']['encryption_blocked'])
                self.assertEqual(data['disk']['swap_budget_bytes'], 0)
                self.assertTrue(data['memory']['zram_fallback_needed'])
                self.assertTrue(data['memory']['zram_fallback_failed'])
                self.assertTrue(data['memory']['degraded_no_swap'])
                self.assertEqual(data['managed_swap']['count'], 0)
                # Zero plaintext swapfiles created on unencrypted root.
                self.assertEqual(list(swap_dir.glob('swapfile*')), [])
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_old_kernel_keeps_zswap_disabled_and_legacy_unencrypted_warning(self):
        cc = _find_cc()
        if not cc:
            self.skipTest('C compiler (cc/gcc) is not installed')

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            binary = tdir / 'aurora-pagerd'
            subprocess.run(
                ['make', '-s', '-C', str(PAGER_DIR), f'CC={cc}',
                 f'BUILDDIR={tdir}', 'all'],
                check=True,
            )

            mock = tdir / 'root'
            swap_dir = mock / 'var' / 'swap' / 'aurora-pager'
            (mock / 'proc' / 'self').mkdir(parents=True)
            (mock / 'proc' / 'pressure').mkdir(parents=True)
            (mock / 'proc' / 'sys' / 'kernel').mkdir(parents=True)
            (mock / 'sys' / 'module' / 'zswap' / 'parameters').mkdir(parents=True)
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm').mkdir(parents=True)
            (mock / 'run' / 'aurora-pagerd').mkdir(parents=True)
            swap_dir.mkdir(parents=True)

            # Encrypted LUKS2 root, but kernel 7.4.0-aurora29 lacks the zswap fix.
            (mock / 'proc' / 'sys' / 'kernel' / 'osrelease').write_text('7.4.0-aurora29\n')
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm' / 'name').write_text('luks-root\n')
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm' / 'uuid').write_text('CRYPT-LUKS2-1234-root\n')
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'dm' / 'table').write_text(
                '0 2097152 crypt aes-xts-plain64 00000000 0 259:2 32768\n'
            )
            (mock / 'sys' / 'dev' / 'block' / '254:0' / 'size').write_text('2097152\n')
            (mock / 'proc' / 'self' / 'mountinfo').write_text(
                f'10 1 254:0 / {mock} rw,relatime - ext4 /dev/mapper/luks-root rw\n'
            )
            (mock / 'proc' / 'meminfo').write_text(
                'MemTotal:        8388608 kB\n'
                'MemFree:         4194304 kB\n'
                'MemAvailable:    6291456 kB\n'
                'SwapTotal:             0 kB\n'
                'SwapFree:              0 kB\n'
            )
            (mock / 'proc' / 'pressure' / 'memory').write_text(
                'some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
                'full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
            )
            (mock / 'proc' / 'swaps').write_text(
                'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'
            )
            (mock / 'proc' / 'crypto').write_text('name : wkdm\ntype : acomp\n')
            zswap_en = mock / 'sys' / 'module' / 'zswap' / 'parameters' / 'enabled'
            zswap_en.write_text('Y\n')

            conf = tdir / 'pager.conf'
            conf.write_text(
                f'swap_dir = {swap_dir}\n'
                'apply_vm_tuning = false\n'
                'mlock_daemon = false\n'
            )

            res = subprocess.run(
                [str(binary), 'daemon', '--root', str(mock), '--config', str(conf), '--once'],
                capture_output=True, text=True, check=True,
            )
            data = json.loads(res.stdout)
            self.assertEqual(zswap_en.read_text().strip(), 'N')
            self.assertEqual(data['zswap']['kernel_release'], '7.4.0-aurora29')
            self.assertFalse(data['zswap']['kernel_supported'])
            self.assertTrue(data['zswap']['skipped_for_kernel'])
            self.assertTrue(data['memory']['zram_fallback_needed'])
            self.assertEqual(list(swap_dir.glob('swapfile*')), [])

            # Adopted swapfile on an unencrypted root surfaces legacy_unencrypted_swap_active.
            (mock / 'proc' / 'sys' / 'kernel' / 'osrelease').write_text('7.4.0-aurora30\n')
            (mock / 'sys' / 'dev' / 'block' / '259:9').mkdir(parents=True)
            (mock / 'proc' / 'self' / 'mountinfo').write_text(
                f'11 1 259:9 / {mock} rw,relatime - ext4 /dev/nvme0n1p9 rw\n'
            )
            legacy_sf = swap_dir / 'swapfile0'
            legacy_sf.write_bytes(b'\x00' * 16384)
            (mock / 'proc' / 'swaps').write_text(
                'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n'
                f'{legacy_sf}\tfile\t\t1048576\t\t4096\t\t50\n'
            )
            res2 = subprocess.run(
                [str(binary), 'daemon', '--root', str(mock), '--config', str(conf), '--once', '--dry-run'],
                capture_output=True, text=True, check=True,
            )
            data2 = json.loads(res2.stdout)
            self.assertTrue(data2['managed_swap']['legacy_unencrypted_swap_active'])
            self.assertIn('unencrypted', res2.stderr)

if __name__ == '__main__':
    unittest.main()
