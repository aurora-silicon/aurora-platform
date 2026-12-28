import ctypes
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / 'egpu' / 'upload-shadow'
ICD_SYMBOLS = (
    'vk_icdGetInstanceProcAddr',
    'vk_icdGetPhysicalDeviceProcAddr',
    'vk_icdNegotiateLoaderICDInterfaceVersion',
)


def _find_compiler_and_vulkan_headers():
    cc = os.environ.get('CC')
    if cc:
        cc_path = shutil.which(cc)
    else:
        cc_path = shutil.which('cc') or shutil.which('gcc')
    if not cc_path:
        return None, 'C compiler (cc/gcc) is not installed'

    probe = subprocess.run(
        [cc_path, '-E', '-xc', '-'],
        input='#include <vulkan/vulkan.h>\n',
        text=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    if probe.returncode != 0:
        return None, f'<vulkan/vulkan.h> is not available for {cc_path}'
    return cc_path, None


class EgpuUploadShadowTest(unittest.TestCase):
    def test_manifest_template_docs_and_makefile_isolation(self):
        manifest = json.loads((SRC_DIR / 'nvidia_egpu_shadow_icd.json.in').read_text())
        self.assertIn('file_format_version', manifest)
        self.assertEqual(manifest['ICD']['library_path'], '@LIBRARY_PATH@')
        self.assertIn('api_version', manifest['ICD'])

        readme = (SRC_DIR / 'README.md').read_text()
        for token in (
            'EGPU_SHADOW_REAL_ICD',
            'EGPU_SHADOW_ASSUME_RO_UPLOAD',
            'EGPU_SHADOW_MIN_SIZE',
            'EGPU_SHADOW_DEBUG',
            'EGPU_SHADOW_STATS',
            'VK_DRIVER_FILES=/usr/share/aurora-egpu-upload-shadow/nvidia_egpu_shadow_icd.json',
            'install-egpu-upload-shadow',
        ):
            self.assertIn(token, readme)

        makefile = (ROOT / 'Makefile').read_text()
        self.assertIn('install-egpu-upload-shadow:', makefile)
        for line in makefile.splitlines():
            if line.startswith('install:'):
                self.assertNotIn('install-egpu-upload-shadow', line)
            if line.startswith('install-egpu:'):
                self.assertNotIn('install-egpu-upload-shadow', line)

        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(
                ['make', '-s', 'install-egpu', f'DESTDIR={tmp}'],
                cwd=ROOT,
                check=True,
            )
            staged = Path(tmp)
            self.assertFalse((staged / 'usr/lib/libvk_egpu_upload_shadow.so').exists())
            self.assertFalse((staged / 'usr/share/aurora-egpu-upload-shadow').exists())
            self.assertFalse((staged / 'usr/share/vulkan/icd.d/nvidia_egpu_shadow_icd.json').exists())

    def test_compile_and_exported_icd_symbols(self):
        cc, skip_reason = _find_compiler_and_vulkan_headers()
        if not cc:
            self.skipTest(skip_reason)

        with tempfile.TemporaryDirectory() as tmp:
            so_path = Path(tmp) / 'libvk_egpu_upload_shadow.so'
            subprocess.run(
                [
                    cc,
                    '-O2',
                    '-Wall',
                    '-Wextra',
                    '-Werror',
                    '-shared',
                    '-fPIC',
                    str(SRC_DIR / 'vk_egpu_upload_shadow.c'),
                    '-o',
                    str(so_path),
                    '-ldl',
                    '-lpthread',
                ],
                check=True,
            )
            self.assertTrue(so_path.is_file())

            lib = ctypes.CDLL(str(so_path))
            for sym in ICD_SYMBOLS:
                self.assertTrue(hasattr(lib, sym), f'missing exported symbol {sym}')

            nm = shutil.which('nm')
            if nm:
                out = subprocess.check_output([nm, '-D', '--defined-only', str(so_path)], text=True)
                for sym in ICD_SYMBOLS:
                    self.assertRegex(out, rf'\bT\s+{sym}\b')

    def test_c_unit_suite(self):
        cc, skip_reason = _find_compiler_and_vulkan_headers()
        if not cc:
            self.skipTest(skip_reason)

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            shim_so = tdir / 'libvk_egpu_upload_shadow.so'
            mock_so = tdir / 'libmock_vk_icd.so'
            runner = tdir / 'test_egpu_upload_shadow'

            subprocess.run(
                [
                    cc, '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
                    str(SRC_DIR / 'vk_egpu_upload_shadow.c'),
                    '-o', str(shim_so), '-ldl', '-lpthread',
                ],
                check=True,
            )
            subprocess.run(
                [
                    cc, '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
                    '-DMOCK_ICD_BUILD',
                    str(SRC_DIR / 'test_egpu_upload_shadow.c'),
                    '-o', str(mock_so), '-lpthread',
                ],
                check=True,
            )
            subprocess.run(
                [
                    cc, '-O2', '-Wall', '-Wextra', '-Werror',
                    str(SRC_DIR / 'test_egpu_upload_shadow.c'),
                    '-o', str(runner), '-ldl', '-lpthread',
                ],
                check=True,
            )

            faults = tdir / 'test_egpu_upload_shadow_faults'
            subprocess.run(
                [
                    cc, '-O2', '-Wall', '-Wextra', '-Werror',
                    str(SRC_DIR / 'test_egpu_upload_shadow_faults.c'),
                    '-o', str(faults), '-ldl', '-lpthread',
                ],
                check=True,
            )
            for debug in ('0', '1'):
                probe = subprocess.run(
                    [str(faults), str(mock_so)], timeout=20, check=True, capture_output=True,
                    env=dict(os.environ, EGPU_SHADOW_DEBUG=debug),
                )
                self.assertEqual(b'[egpu-shadow] dlopen(' in probe.stderr, debug == '1')

            env = dict(os.environ)
            env['EGPU_SHADOW_TEST_WAIT_STATS'] = '1'
            res = subprocess.run(
                [str(runner), str(shim_so), str(mock_so)],
                env=env,
                timeout=60,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                res.returncode,
                0,
                f'C test failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}',
            )
            self.assertIn('PASS: icd_negotiate_ngx_passthrough_and_device_local_isolation', res.stdout)

            if 'SKIP: userfaultfd_subtests' in res.stdout:
                return

            for marker in (
                'PASS: first_touch_full_page_overwrite_of_0xA5_vram',
                'PASS: sparse_subpage_diff_and_coalescing',
                'PASS: ring_wraparound_ring_waits_0',
                'PASS: concurrent_writer_stress',
                'PASS: lazy_64mib_alloc_latency',
                'PASS: instance_lifetime_features_and_loader_dispatch',
                'PASS: dedicated_cached_and_buffer_requirements',
                'PASS: deferred_dma_snapshot_isolation',
                'PASS: multi_batch_waits_and_barriers',
                'PASS: invalidate_partial_and_full_readback',
                'PASS: coherent_binding_waits_and_remap',
                'PASS: partial_invalidate_preserves_first_touch',
                'PASS: writable_zero_fill_and_device_address_readback',
                'PASS: pending_queue_survives_invalidate_and_remap',
                'PASS: fence_and_timeline_poll_readback',
                'PASS: dma_failure_rollback_and_cleanup',
                'PASS: ring_pressure_and_chunked_readback',
                'PASS: unsupported_features_protected_queue_and_optional_dispatch',
                'ALL_TESTS_PASSED',
            ):
                self.assertIn(marker, res.stdout)

            self.assertIn('[egpu-shadow-v9 stats]', res.stderr)
            self.assertIn('wp_ioctls=0', res.stderr)
            self.assertIn('ring_waits=0', res.stderr)

    def test_make_build_and_install_egpu_upload_shadow(self):
        cc, skip_reason = _find_compiler_and_vulkan_headers()
        if not cc:
            self.skipTest(skip_reason)

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            bdir = tdir / 'build'
            stage = tdir / 'stage'

            subprocess.run(
                ['make', '-s', '-C', str(SRC_DIR), f'CC={cc}', f'BUILDDIR={bdir}'],
                check=True,
            )
            built_so = bdir / 'libvk_egpu_upload_shadow.so'
            built_json = bdir / 'nvidia_egpu_shadow_icd.json'
            self.assertTrue(built_so.is_file())
            self.assertTrue(built_json.is_file())
            self.assertEqual(
                json.loads(built_json.read_text())['ICD']['library_path'],
                '/usr/lib/libvk_egpu_upload_shadow.so',
            )

            subprocess.run(
                ['make', '-s', '-C', str(SRC_DIR), f'BUILDDIR={bdir}', 'clean'],
                check=True,
            )
            self.assertFalse(built_so.exists())
            self.assertFalse(built_json.exists())

            subprocess.run(
                [
                    'make',
                    '-s',
                    'install-egpu-upload-shadow',
                    f'CC={cc}',
                    f'BUILDDIR={bdir}',
                    f'DESTDIR={stage}',
                    'PREFIX=/usr/local',
                    'LIBDIR=/usr/local/lib64',
                ],
                cwd=ROOT,
                check=True,
            )

            inst_so = stage / 'usr/local/lib64/libvk_egpu_upload_shadow.so'
            inst_json = stage / 'usr/local/share/aurora-egpu-upload-shadow/nvidia_egpu_shadow_icd.json'
            inst_doc = stage / 'usr/local/share/doc/aurora-egpu-upload-shadow/README.md'

            self.assertEqual(list(stage.glob('**/share/vulkan/icd.d')), [])
            self.assertTrue(inst_so.is_file())
            self.assertEqual(stat.S_IMODE(inst_so.stat().st_mode), 0o755)
            self.assertTrue(inst_json.is_file())
            self.assertEqual(stat.S_IMODE(inst_json.stat().st_mode), 0o644)
            self.assertTrue(inst_doc.is_file())
            self.assertEqual(stat.S_IMODE(inst_doc.stat().st_mode), 0o644)

            data = json.loads(inst_json.read_text())
            self.assertEqual(data['ICD']['library_path'], '/usr/local/lib64/libvk_egpu_upload_shadow.so')


if __name__ == '__main__':
    unittest.main()
