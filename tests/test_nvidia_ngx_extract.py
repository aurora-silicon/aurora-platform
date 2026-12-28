# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for tools/nvidia-ngx-extract on synthetic PE images and .run archives."""
import contextlib
import gzip
import hashlib
import importlib.machinery
import importlib.util
import io
import lzma
import os
from pathlib import Path
import random
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/nvidia-ngx-extract/nvidia-ngx-extract'


def load_tool():
    loader = importlib.machinery.SourceFileLoader('nvidia_ngx_extract', str(TOOL))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def build_pe(payload: bytes, machine: int = 0x8664) -> bytes:
    """Build a minimal synthetic Windows PE binary (no proprietary data)."""
    pe_off = 0x80
    hdr = bytearray(pe_off + 24)
    hdr[0:2] = b'MZ'
    struct.pack_into('<I', hdr, 0x3C, pe_off)
    hdr[pe_off:pe_off + 4] = b'PE\x00\x00'
    struct.pack_into('<H', hdr, pe_off + 4, machine)
    return bytes(hdr) + payload


def build_run(entries, compression='gzip', sentinel_path=None) -> bytes:
    """Build a synthetic makeself .run installer with a compressed tar payload."""
    tar_io = io.BytesIO()
    with tarfile.open(fileobj=tar_io, mode='w') as tar:
        for item in entries:
            if len(item) == 2:
                name, data = item
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                name, kind, target = item
                info = tarfile.TarInfo(name)
                info.type = kind
                info.linkname = target
                tar.addfile(info)
    raw_tar = tar_io.getvalue()

    if compression == 'gzip':
        compressed = gzip.compress(raw_tar)
    elif compression == 'xz':
        compressed = lzma.compress(raw_tar)
    elif compression == 'zstd':
        compressed = subprocess.check_output(['zstd', '-c', '-q'], input=raw_tar)
    else:
        raise ValueError(f'unsupported compression: {compression}')

    # If the makeself script were ever executed, it would create sentinel_path and exit 99.
    guard = f'touch "{sentinel_path}"\n' if sentinel_path else ''
    header_lines = ['#!/bin/sh', '# synthetic makeself header']
    if guard:
        header_lines.append(guard.rstrip('\n'))
    skip_line_no = len(header_lines) + 3  # skip= line + exit line + 1-indexed payload start
    header_lines.append(f'skip={skip_line_no}')
    header_lines.append('exit 99')
    header = ('\n'.join(header_lines) + '\n').encode('ascii')
    return header + compressed


class NvidiaNgxExtractTests(unittest.TestCase):
    def setUp(self):
        self.t = load_tool()
        rng = random.Random(5070)
        self.pe_nvngx = build_pe(bytes(rng.getrandbits(8) for _ in range(512)))
        self.pe_under = build_pe(bytes(rng.getrandbits(8) for _ in range(768)))
        self.pe_dlssg = build_pe(bytes(rng.getrandbits(8) for _ in range(640)))
        self.pe_dlssd = build_pe(bytes(rng.getrandbits(8) for _ in range(600)))
        self.pe_update = build_pe(bytes(rng.getrandbits(8) for _ in range(400)))
        self.pe_32 = build_pe(bytes(rng.getrandbits(8) for _ in range(256)), machine=0x014C)

    def _full_entries(self, prefix='./'):
        return [
            (f'{prefix}nvngx.dll', self.pe_nvngx),
            (f'{prefix}_nvngx.dll', self.pe_under),
            (f'{prefix}nvngx_dlssg.dll', self.pe_dlssg),
            (f'{prefix}nvngx_update.exe', self.pe_update),
            (f'{prefix}ngx-builtins/nvngx_dlssd.dll', self.pe_dlssd),
            (f'{prefix}README.txt', b'ignored text file'),
        ]

    def test_extract_from_run_all_compressions_never_executes_header(self):
        compressions = ['gzip', 'xz']
        if shutil.which('zstd'):
            compressions.append('zstd')
        for comp in compressions:
            with self.subTest(compression=comp), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                sentinel = root / 'executed'
                run_file = root / f'NVIDIA-Linux-x86_64-595.45.04-{comp}.run'
                run_file.write_bytes(
                    build_run(self._full_entries(), compression=comp, sentinel_path=sentinel)
                )
                dest = root / 'dest/nvidia/wine'
                res = subprocess.run(
                    [str(TOOL), '--dest', str(dest), str(run_file)],
                    capture_output=True, text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertFalse(sentinel.exists(), 'makeself script must never be executed')
                self.assertEqual((dest / 'nvngx.dll').read_bytes(), self.pe_nvngx)
                self.assertEqual((dest / '_nvngx.dll').read_bytes(), self.pe_under)
                self.assertEqual((dest / 'nvngx_dlssg.dll').read_bytes(), self.pe_dlssg)
                self.assertEqual((dest / 'nvngx_update.exe').read_bytes(), self.pe_update)
                self.assertEqual((dest / 'ngx-builtins/nvngx_dlssd.dll').read_bytes(), self.pe_dlssd)
                self.assertEqual(stat.S_IMODE((dest / 'nvngx.dll').stat().st_mode), 0o644)
                self.assertIn('Do not redistribute', res.stderr)

    def test_ignores_32bit_and_prefers_ngx_builtins_over_flat_dlssd(self):
        other_dlssd = build_pe(b'flat-dlssd-fallback-bytes')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_file = root / 'NVIDIA-Linux-x86_64-595.45.04.run'
            entries = [
                ('./32/nvngx.dll', self.pe_32),
                ('./32/_nvngx.dll', self.pe_32),
                ('./nvngx_dlssd.dll', other_dlssd),
                ('./nvngx.dll', self.pe_nvngx),
                ('./_nvngx.dll', self.pe_under),
                ('./ngx-builtins/nvngx_dlssd.dll', self.pe_dlssd),
            ]
            run_file.write_bytes(build_run(entries, compression='gzip'))
            dest = root / 'wine'
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = self.t.main(['--dest', str(dest), str(run_file)])
            self.assertEqual(rc, 0)
            self.assertEqual((dest / 'nvngx.dll').read_bytes(), self.pe_nvngx)
            self.assertEqual((dest / 'ngx-builtins/nvngx_dlssd.dll').read_bytes(), self.pe_dlssd)

    def test_flat_dlssd_maps_into_ngx_builtins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_file = root / 'NVIDIA-Linux-x86_64-595.45.04.run'
            entries = [
                ('./nvngx.dll', self.pe_nvngx),
                ('./_nvngx.dll', self.pe_under),
                ('./nvngx_dlssd.dll', self.pe_dlssd),
            ]
            run_file.write_bytes(build_run(entries, compression='gzip'))
            dest = root / 'wine'
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = self.t.main(['--dest', str(dest), str(run_file)])
            self.assertEqual(rc, 0)
            self.assertEqual((dest / 'ngx-builtins/nvngx_dlssd.dll').read_bytes(), self.pe_dlssd)

    def test_extract_from_directory_and_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / 'NVIDIA-Linux-x86_64-595.45.04'
            (src / 'ngx-builtins').mkdir(parents=True)
            (src / '32').mkdir(parents=True)
            (src / '32/nvngx.dll').write_bytes(self.pe_32)
            (src / 'nvngx.dll').write_bytes(self.pe_nvngx)
            (src / '_nvngx.dll').write_bytes(self.pe_under)
            (src / 'nvngx_dlssg.dll').write_bytes(self.pe_dlssg)
            (src / 'ngx-builtins/nvngx_dlssd.dll').write_bytes(self.pe_dlssd)

            dest = root / 'wine'
            dry = subprocess.run(
                [str(TOOL), '--dry-run', '--dest', str(dest), str(src)],
                capture_output=True, text=True,
            )
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertIn('would write', dry.stdout)
            self.assertFalse(dest.exists())

            real = subprocess.run(
                [str(TOOL), '--dest', str(dest), str(src)],
                capture_output=True, text=True,
            )
            self.assertEqual(real.returncode, 0, real.stderr)
            self.assertEqual((dest / 'nvngx.dll').read_bytes(), self.pe_nvngx)
            self.assertEqual((dest / '_nvngx.dll').read_bytes(), self.pe_under)
            self.assertEqual((dest / 'nvngx_dlssg.dll').read_bytes(), self.pe_dlssg)
            self.assertEqual((dest / 'ngx-builtins/nvngx_dlssd.dll').read_bytes(), self.pe_dlssd)

    def test_missing_required_file_fails_without_partial_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_file = root / 'incomplete.run'
            run_file.write_bytes(build_run([('./nvngx.dll', self.pe_nvngx)]))
            dest = root / 'wine'
            res = subprocess.run(
                [str(TOOL), '--dest', str(dest), str(run_file)],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn('_nvngx.dll', res.stderr)
            self.assertFalse(dest.exists())

    def test_verify_handles_valid_optional_missing_and_corrupt_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / 'wine'
            dest.mkdir()
            (dest / 'nvngx.dll').write_bytes(self.pe_nvngx)
            (dest / '_nvngx.dll').write_bytes(self.pe_under)

            # Required valid, optional absent -> pass
            ok = subprocess.run(
                [str(TOOL), '--verify', '--dest', str(dest)],
                capture_output=True, text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertIn(hashlib.sha256(self.pe_nvngx).hexdigest(), ok.stdout)
            self.assertIn('optional', ok.stdout)

            # Corrupt optional file -> fail
            (dest / 'nvngx_dlssg.dll').write_bytes(b'not a PE file')
            bad_opt = subprocess.run(
                [str(TOOL), '--verify', '--dest', str(dest)],
                capture_output=True, text=True,
            )
            self.assertEqual(bad_opt.returncode, 1)
            self.assertIn('INVALID', bad_opt.stdout)

            # 32-bit DLL in place of 64-bit DLL -> fail
            (dest / 'nvngx_dlssg.dll').write_bytes(self.pe_32)
            bad_arch = subprocess.run(
                [str(TOOL), '--verify', '--dest', str(dest)],
                capture_output=True, text=True,
            )
            self.assertEqual(bad_arch.returncode, 1)
            self.assertIn('0x8664', bad_arch.stdout)

            # Valid optional file -> pass
            (dest / 'nvngx_dlssg.dll').write_bytes(self.pe_dlssg)
            ok2 = subprocess.run(
                [str(TOOL), '--verify', '--dest', str(dest)],
                capture_output=True, text=True,
            )
            self.assertEqual(ok2.returncode, 0, ok2.stdout)

            # Missing required file -> fail
            (dest / '_nvngx.dll').unlink()
            missing = subprocess.run(
                [str(TOOL), '--verify', '--dest', str(dest)],
                capture_output=True, text=True,
            )
            self.assertEqual(missing.returncode, 1)
            self.assertIn('missing', missing.stdout)

    def test_refuses_path_traversal_and_symlinks(self):
        bad_names = [
            '../nvngx.dll',
            'NVIDIA-Linux-x86_64/../../etc/nvngx.dll',
            '/etc/nvngx.dll',
            'foo\\nvngx.dll',
        ]
        for bad_name in bad_names:
            with self.subTest(bad_name=bad_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                run_file = root / 'bad.run'
                entries = [
                    ('./nvngx.dll', self.pe_nvngx),
                    ('./_nvngx.dll', self.pe_under),
                    (bad_name, self.pe_dlssg),
                ]
                run_file.write_bytes(build_run(entries))
                dest = root / 'wine'
                with self.assertRaises(self.t.ExtractError):
                    self.t.extract_from_run(str(run_file))
                res = subprocess.run(
                    [str(TOOL), '--dest', str(dest), str(run_file)],
                    capture_output=True, text=True,
                )
                self.assertEqual(res.returncode, 1)
                self.assertFalse(dest.exists())

        # Tar symlink member for a target DLL is refused
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_file = root / 'symlink.run'
            entries = [
                ('./nvngx.dll', tarfile.SYMTYPE, '/etc/passwd'),
                ('./_nvngx.dll', self.pe_under),
            ]
            run_file.write_bytes(build_run(entries))
            with self.assertRaises(self.t.ExtractError):
                self.t.extract_from_run(str(run_file))

        # Symlink in source directory is refused
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / 'src'
            src.mkdir()
            outside = root / 'outside.dll'
            outside.write_bytes(self.pe_nvngx)
            (src / 'nvngx.dll').symlink_to(outside)
            (src / '_nvngx.dll').write_bytes(self.pe_under)
            with self.assertRaises(self.t.ExtractError):
                self.t.extract_from_dir(str(src))

        # Symlinked destination subdirectory is refused
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / 'wine'
            dest.mkdir()
            escape = root / 'escape'
            escape.mkdir()
            (dest / 'ngx-builtins').symlink_to(escape)
            with self.assertRaises(self.t.ExtractError):
                self.t.write_files(
                    {
                        'nvngx.dll': self.pe_nvngx,
                        '_nvngx.dll': self.pe_under,
                        'ngx-builtins/nvngx_dlssd.dll': self.pe_dlssd,
                    },
                    str(dest),
                )
            self.assertFalse((escape / 'nvngx_dlssd.dll').exists())

    def test_auto_detects_dest_and_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib64 = root / 'usr/lib64'
            lib64.mkdir(parents=True)
            real_glx = lib64 / 'libGLX_nvidia.so.595.45.04'
            real_glx.write_bytes(b'')
            (lib64 / 'libGLX_nvidia.so.0').symlink_to(real_glx.name)

            self.assertEqual(
                self.t.detect_dest(lib_dirs=[str(lib64)], use_ldconfig=False),
                str(lib64 / 'nvidia/wine'),
            )
            self.assertEqual(
                self.t.detect_version(
                    lib_dirs=[str(lib64)],
                    sys_version_path=str(root / 'missing'),
                    use_nvidia_smi=False,
                    use_ldconfig=False,
                ),
                '595.45.04',
            )

            # Fallback to /sys/module/nvidia/version
            sys_ver = root / 'sys_version'
            sys_ver.write_text('590.48.01\n')
            self.assertEqual(
                self.t.detect_version(
                    lib_dirs=[str(root / 'empty')],
                    sys_version_path=str(sys_ver),
                    use_nvidia_smi=False,
                    use_ldconfig=False,
                ),
                '590.48.01',
            )

            # Fallback to nvidia-smi
            fake_bin = root / 'bin'
            fake_bin.mkdir()
            smi = fake_bin / 'nvidia-smi'
            smi.write_text('#!/bin/sh\necho "580.196.07"\n')
            smi.chmod(0o755)
            with mock.patch.dict(os.environ, {'PATH': f'{fake_bin}:{os.environ["PATH"]}'}):
                self.assertEqual(
                    self.t.detect_version(
                        lib_dirs=[str(root / 'empty')],
                        sys_version_path=str(root / 'missing'),
                        use_nvidia_smi=True,
                        use_ldconfig=False,
                    ),
                    '580.196.07',
                )

    def test_download_uses_detected_version_and_checks_content_length(self):
        payload = build_run(self._full_entries(), compression='gzip')

        class FakeResponse(io.BytesIO):
            def __init__(self, data, content_length=None):
                super().__init__(data)
                self.headers = {}
                if content_length is not None:
                    self.headers['Content-Length'] = str(content_length)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.close()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib64 = root / 'usr/lib64'
            lib64.mkdir(parents=True)
            real_glx = lib64 / 'libGLX_nvidia.so.595.45.04'
            real_glx.write_bytes(b'')
            (lib64 / 'libGLX_nvidia.so.0').symlink_to(real_glx.name)

            seen_urls = []

            def fake_urlopen(url, timeout=None):
                seen_urls.append(url)
                return FakeResponse(payload, content_length=len(payload))

            with mock.patch.dict(os.environ, {'NVIDIA_NGX_LIB_DIRS': str(lib64)}), \
                 mock.patch.object(self.t.urllib.request, 'urlopen', side_effect=fake_urlopen):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc = self.t.main(['--download', '--tmpdir', str(root)])
            self.assertEqual(rc, 0)
            self.assertEqual(
                seen_urls,
                ['https://download.nvidia.com/XFree86/Linux-x86_64/595.45.04/'
                 'NVIDIA-Linux-x86_64-595.45.04.run'],
            )
            dest = lib64 / 'nvidia/wine'
            self.assertEqual((dest / 'nvngx.dll').read_bytes(), self.pe_nvngx)
            self.assertEqual((dest / '_nvngx.dll').read_bytes(), self.pe_under)
            self.assertEqual((dest / 'ngx-builtins/nvngx_dlssd.dll').read_bytes(), self.pe_dlssd)

            # Truncated download fails Content-Length check
            def short_urlopen(url, timeout=None):
                return FakeResponse(payload[:32], content_length=len(payload))

            with mock.patch.object(self.t.urllib.request, 'urlopen', side_effect=short_urlopen):
                with self.assertRaises(self.t.ExtractError):
                    self.t.download('595.45.04', str(root))

            # Invalid driver version rejected
            with self.assertRaises(self.t.ExtractError):
                self.t.download('../evil', str(root))

    def test_make_install_stages_tool_and_doc(self):
        for target in ('install-nvidia-ngx-extract', 'install-egpu'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                subprocess.run(['make', '-s', target, 'DESTDIR=' + tmp], cwd=ROOT, check=True)
                tool = Path(tmp) / 'usr/bin/nvidia-ngx-extract'
                self.assertTrue(tool.is_file() and os.access(tool, os.X_OK))
                self.assertTrue((Path(tmp) / 'usr/share/doc/nvidia-ngx-extract/README.md').is_file())



    def test_extract_from_run_drains_large_trailing_tar_padding(self):
        for comp in ("gzip", "xz", "zstd"):
            if comp != "gzip" and shutil.which(comp) is None:
                continue
            with self.subTest(compression=comp), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                buf = io.BytesIO()
                nv_bytes = build_pe(b"nvngx-pad-" + comp.encode())
                unv_bytes = build_pe(b"_nvngx-pad-" + comp.encode())
                with tarfile.open(fileobj=buf, mode="w") as tar:
                    for name, payload in (("nvngx.dll", nv_bytes), ("_nvngx.dll", unv_bytes)):
                        info = tarfile.TarInfo(name=name)
                        info.size = len(payload)
                        tar.addfile(info, io.BytesIO(payload))
                # Append 256 KiB of zero padding past first tar EOF block to exceed pipe buffer
                padded_tar = buf.getvalue() + (b"\x00" * (256 * 1024))
                if comp == "gzip":
                    payload = gzip.compress(padded_tar)
                elif comp == "xz":
                    payload = lzma.compress(padded_tar)
                else:
                    payload = subprocess.run(
                        ["zstd", "-q", "-c"], input=padded_tar, check=True, capture_output=True
                    ).stdout
                header = b"#!/bin/sh\nskip=5\nexit 99\n# pad\n"
                run_path = root / f"NVIDIA-Linux-x86_64-620.85.02-{comp}.run"
                run_path.write_bytes(header + payload)
                dest = root / "wine"
                rc = self.t.main(["--dest", str(dest), str(run_path)])
                self.assertEqual(rc, 0)
                self.assertEqual((dest / "nvngx.dll").read_bytes(), nv_bytes)
                self.assertEqual((dest / "_nvngx.dll").read_bytes(), unv_bytes)

    def test_refuses_symlinked_dest_with_trailing_slash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "nvngx.dll").write_bytes(build_pe(b"nv"))
            (src / "_nvngx.dll").write_bytes(build_pe(b"_nv"))
            real_dest = root / "real"
            real_dest.mkdir()
            link_dest = root / "link"
            link_dest.symlink_to(real_dest)
            with self.assertRaises(self.t.ExtractError):
                self.t.write_files(self.t.extract_from_dir(str(src)), str(link_dest) + os.sep)
            self.assertEqual(list(real_dest.iterdir()), [])

if __name__ == '__main__':
    unittest.main()
