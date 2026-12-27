"""Low-RAM (<= 9 GiB) memory diet defaults (memory/README.md)."""
from pathlib import Path
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def settings(path):
    return [line for line in path.read_text().splitlines() if line and not line.startswith('#')]


class Memory8GBDietTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.stage = Path(temporary.name)
        subprocess.run(['make', '-s', 'install-memory', f'DESTDIR={cls.stage}'], cwd=ROOT, check=True)
        cls.units = cls.stage / 'usr/lib/systemd/system'
        cls.user_units = cls.stage / 'usr/lib/systemd/user'
        cls.unit = settings(cls.units / 'aurora-mem-8gb.service')
        cls.sys_gen = cls.stage / 'usr/lib/systemd/system-environment-generators/50-aurora-mem-8gb'
        cls.usr_gen = cls.stage / 'usr/lib/systemd/user-environment-generators/50-aurora-mem-8gb'

    def test_service_conditions_and_ordering(self):
        self.assertIn('DefaultDependencies=no', self.unit)
        self.assertIn('Before=systemd-tmpfiles-setup.service systemd-journald.service', self.unit)
        self.assertIn('ConditionMemory=<=9G', self.unit)
        self.assertIn('ConditionPathExists=!/etc/aurora/no-mem-8gb', self.unit)
        self.assertNotIn('[Install]', self.unit)
        for parent in ('systemd-tmpfiles-setup.service', 'systemd-journald.service'):
            dropin = self.units / f'{parent}.d/50-aurora-mem-8gb.conf'
            self.assertEqual(settings(dropin), ['[Unit]', 'Wants=aurora-mem-8gb.service'])

    def test_service_installs_mthp_and_journald_configs(self):
        execs = [line.removeprefix('ExecStart=').split() for line in self.unit if line.startswith('ExecStart=')]
        self.assertEqual(len(execs), 2)

        mthp_src = self.stage / execs[0][-2].lstrip('/')
        self.assertEqual(execs[0][-1], '/run/tmpfiles.d/99-aurora-mthp-2m.conf')
        self.assertEqual(settings(mthp_src), [
            'w- /sys/kernel/mm/transparent_hugepage/hugepages-32768kB/enabled - - - - madvise',
            'w- /sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled - - - - madvise',
            'w- /sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_none - - - - 0',
        ])

        journal_src = self.stage / execs[1][-2].lstrip('/')
        self.assertEqual(execs[1][-1], '/run/systemd/journald.conf.d/50-aurora-mem-8gb.conf')
        self.assertEqual(settings(journal_src), [
            '[Journal]',
            'RuntimeMaxUse=32M',
            'RuntimeMaxFileSize=8M',
        ])

    def test_indexer_dropins(self):
        for unit in ('kde-baloo.service', 'localsearch-3.service', 'tracker-miner-fs-3.service'):
            dropin = self.user_units / f'{unit}.d/50-aurora-mem-8gb.conf'
            self.assertEqual(settings(dropin), [
                '[Unit]',
                'ConditionMemory=|>9G',
                'ConditionPathExists=|/etc/aurora/no-mem-8gb',
            ])

    def _run_generator(self, generator, mem_kib, extra_env=None, opt_out=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meminfo = root / 'meminfo'
            if mem_kib is not None:
                meminfo.write_text(f'MemTotal:       {mem_kib} kB\nMemFree:        1000000 kB\n')
            etc = root / 'etc'
            etc.mkdir()
            if opt_out:
                (etc / 'aurora').mkdir()
                (etc / 'aurora/no-mem-8gb').write_text('')
            env = {
                'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
                'AURORA_MEM_8GB_MEMINFO': str(meminfo),
                'AURORA_MEM_8GB_ETC': str(etc),
            }
            if extra_env:
                env.update(extra_env)
            res = subprocess.run([str(generator)], capture_output=True, text=True, env=env, check=True)
            self.assertEqual(res.stderr, '')
            return res.stdout.splitlines()

    def test_generators_installed_executable_and_syntax_clean(self):
        for gen in (self.sys_gen, self.usr_gen):
            self.assertTrue(gen.is_file())
            self.assertTrue(gen.stat().st_mode & stat.S_IXUSR)
            res = subprocess.run(['sh', '-n', str(gen)], capture_output=True, text=True, check=True)
            self.assertEqual(res.stderr, '')
        self.assertEqual(self.sys_gen.read_text(), self.usr_gen.read_text())

    def test_generator_memory_thresholds(self):
        expected = [
            'GLIBC_TUNABLES=glibc.malloc.hugetlb=0:glibc.malloc.arena_max=2:glibc.malloc.trim_threshold=65536',
            'MALLOC_ARENA_MAX=2',
            'MALLOC_TRIM_THRESHOLD_=65536',
        ]
        # 7.3 GiB (MacBook Neo), 8 GiB, and exact 9 GiB boundary apply the diet.
        for kib in (7651440, 8388608, 9437184):
            self.assertEqual(self._run_generator(self.usr_gen, kib), expected)
        # Anything above 9 GiB (e.g. 9 GiB + 1 KiB, 16 GiB, 24 GiB) emits nothing.
        for kib in (9437185, 16777216, 25165824):
            self.assertEqual(self._run_generator(self.usr_gen, kib), [])
        # Missing meminfo or opt-out file emits nothing.
        self.assertEqual(self._run_generator(self.usr_gen, None), [])
        self.assertEqual(self._run_generator(self.usr_gen, 7651440, opt_out=True), [])

    def test_generator_respects_existing_env_overrides(self):
        # User set MALLOC_ARENA_MAX -> omit arena_max from both GLIBC_TUNABLES and MALLOC_ARENA_MAX.
        out = self._run_generator(self.usr_gen, 7651440, extra_env={'MALLOC_ARENA_MAX': '8'})
        self.assertEqual(out, [
            'GLIBC_TUNABLES=glibc.malloc.hugetlb=0:glibc.malloc.trim_threshold=65536',
            'MALLOC_TRIM_THRESHOLD_=65536',
        ])
        # User set GLIBC_TUNABLES -> leave GLIBC_TUNABLES untouched.
        out = self._run_generator(self.usr_gen, 7651440, extra_env={'GLIBC_TUNABLES': 'glibc.malloc.hugetlb=1'})
        self.assertEqual(out, [
            'MALLOC_ARENA_MAX=2',
            'MALLOC_TRIM_THRESHOLD_=65536',
        ])
        # User set all three -> emit nothing.
        out = self._run_generator(self.usr_gen, 7651440, extra_env={
            'GLIBC_TUNABLES': 'glibc.malloc.hugetlb=1',
            'MALLOC_ARENA_MAX': '8',
            'MALLOC_TRIM_THRESHOLD_': '131072',
        })
        self.assertEqual(out, [])

    @unittest.skipUnless(shutil.which('systemd-tmpfiles'), 'needs systemd-tmpfiles')
    def test_mthp_tmpfiles_overrides_vendor_and_yields_to_etc(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                'usr/lib/tmpfiles.d',
                'run/tmpfiles.d',
                'etc/tmpfiles.d',
                'sys/kernel/mm/transparent_hugepage/hugepages-32768kB',
                'sys/kernel/mm/transparent_hugepage/hugepages-2048kB',
                'sys/kernel/mm/transparent_hugepage/khugepaged',
            ):
                (root / rel).mkdir(parents=True)
            p2m = root / 'sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled'
            p32m = root / 'sys/kernel/mm/transparent_hugepage/hugepages-32768kB/enabled'
            pnone = root / 'sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_none'
            for p in (p2m, p32m, pnone):
                p.write_text('')

            (root / 'usr/lib/tmpfiles.d/99-aurora-mthp-2m.conf').write_text(
                'w- /sys/kernel/mm/transparent_hugepage/hugepages-32768kB/enabled - - - - madvise\n'
                'w- /sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled - - - - always\n'
                'w- /sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_none - - - - 256\n'
            )
            shutil.copyfile(self.stage / 'usr/lib/aurora/mthp-8gb.conf',
                            root / 'run/tmpfiles.d/99-aurora-mthp-2m.conf')
            res = subprocess.run(['systemd-tmpfiles', f'--root={root}', '--create'],
                                 capture_output=True, text=True, check=True)
            self.assertEqual(res.stderr, '')
            self.assertEqual(p2m.read_text(), 'madvise')
            self.assertEqual(p32m.read_text(), 'madvise')
            self.assertEqual(pnone.read_text(), '0')

            # Owner file in /etc overrides /run cleanly.
            p2m.write_text('')
            pnone.write_text('')
            (root / 'etc/tmpfiles.d/99-aurora-mthp-2m.conf').write_text(
                'w- /sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled - - - - always\n'
                'w- /sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_none - - - - 128\n'
            )
            res = subprocess.run(['systemd-tmpfiles', f'--root={root}', '--create'],
                                 capture_output=True, text=True, check=True)
            self.assertEqual(res.stderr, '')
            self.assertEqual(p2m.read_text(), 'always')
            self.assertEqual(pnone.read_text(), '128')

    @unittest.skipUnless(shutil.which('systemd-analyze'), 'needs systemd-analyze')
    def test_unit_verifies(self):
        result = subprocess.run(['systemd-analyze', 'verify', '--man=no', '--recursive-errors=no',
                                 self.units / 'aurora-mem-8gb.service'],
                                capture_output=True, text=True, env={**os.environ, 'LC_ALL': 'C'})
        self.assertEqual((result.returncode, result.stderr), (0, ''))


if __name__ == '__main__':
    unittest.main()
