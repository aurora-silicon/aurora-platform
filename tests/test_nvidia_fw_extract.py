# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for tools/nvidia-fw-extract on synthetic driver objects (no NVIDIA bytes)."""
import gzip
import hashlib
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/nvidia-fw-extract/nvidia-fw-extract'


def load_tool():
    loader = importlib.machinery.SourceFileLoader('nvidia_fw_extract', str(TOOL))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def layout_table(image_size, bl=0x500, n=3):
    """A layout table in the tool's input format: code overlays fill [bl, code_end)."""
    code_end = image_size - 0x400
    step = (code_end - bl) // n // 256 * 256
    code, off = [], bl
    for i in range(n):
        size = step if i < n - 1 else code_end - off
        code.append((off, size))
        off += size
    data = [(code_end + 0x100 * i, 0x100) for i in range(n)]
    words = [0, bl, image_size - bl, bl, n]
    for a, b in code + data:
        words += [a, b]
    words += [bl + 0x100, 0x80]
    return struct.pack('<%dI' % len(words), *words), code_end


def build_elf(payloads, deflate=True):
    """ELF64 relocatable: .rodata holds 24-byte records whose +8 pointer is an R_X86_64_64 reloc."""
    blobs, records, relas = b'', b'', []
    for i, data in enumerate(payloads):
        stored = data
        if deflate:
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
            stored = c.compress(data) + c.flush()
        blob_off = len(blobs)
        blobs += stored + b'\0' * (-len(stored) % 8)
        rec_off = 24 * i
        records += struct.pack('<IIQII', len(data), len(stored), 0, 1 if deflate else 0, 0)
        relas.append((rec_off + 8, blob_off))
    rodata = records + blobs
    blob_base = len(records)
    # section symbol for .rodata (index 1 in symtab)
    symtab = b'\0' * 24 + struct.pack('<IBBHQQ', 0, 3, 0, 1, 0, 0)
    rela = b''.join(struct.pack('<QQq', off, (1 << 32) | 1, blob_base + add) for off, add in relas)
    shstr = b'\0.rodata\0.rela.rodata\0.symtab\0.strtab\0.shstrtab\0'
    names = {n: shstr.index(n.encode() + b'\0') for n in ('.rodata', '.rela.rodata', '.symtab', '.strtab', '.shstrtab')}
    body = bytearray(b'\0' * 64)
    offs = {}
    for name, data in (('.rodata', rodata), ('.rela.rodata', rela), ('.symtab', symtab), ('.strtab', b'\0'),
                       ('.shstrtab', shstr)):
        body += b'\0' * (-len(body) % 8)
        offs[name] = (len(body), len(data))
        body += data
    body += b'\0' * (-len(body) % 8)
    shoff = len(body)
    sh = [b'\0' * 64]
    sh.append(struct.pack('<IIQQQQIIQQ', names['.rodata'], 1, 2, 0, *offs['.rodata'], 0, 0, 32, 0))
    sh.append(struct.pack('<IIQQQQIIQQ', names['.rela.rodata'], 4, 0x40, 0, *offs['.rela.rodata'], 3, 1, 8, 24))
    sh.append(struct.pack('<IIQQQQIIQQ', names['.symtab'], 2, 0, 0, *offs['.symtab'], 4, 2, 8, 24))
    sh.append(struct.pack('<IIQQQQIIQQ', names['.strtab'], 3, 0, 0, *offs['.strtab'], 0, 0, 1, 0))
    sh.append(struct.pack('<IIQQQQIIQQ', names['.shstrtab'], 3, 0, 0, *offs['.shstrtab'], 0, 0, 1, 0))
    body += b''.join(sh)
    hdr = b'\x7fELF' + bytes([2, 1, 1, 0]) + b'\0' * 8
    hdr += struct.pack('<HHIQQQIHHHHHH', 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(sh), 5)
    body[:64] = hdr
    return bytes(body)


def build_run(obj):
    """A minimal makeself-style installer: shell header with skip=, then a gzip tar payload."""
    tar_io = io.BytesIO()
    with tarfile.open(fileobj=tar_io, mode='w') as tar:
        info = tarfile.TarInfo('NVIDIA-Linux-x86_64-0.0/kernel/nvidia/nv-kernel.o_binary')
        info.size = len(obj)
        tar.addfile(info, io.BytesIO(obj))
    header = b'#!/bin/sh\n# test installer\nskip=5\nexit 0\n'
    return header + gzip.compress(tar_io.getvalue())


class NvidiaFwExtractTests(unittest.TestCase):
    def setUp(self):
        self.t = load_tool()
        rng = random.Random(1080)
        self.image = bytes(rng.getrandbits(8) for _ in range(0x4000))
        self.image7 = bytes(rng.getrandbits(8) for _ in range(0x4000))
        self.sig = bytes(rng.getrandbits(8) for _ in range(192))
        self.sig7 = bytes(rng.getrandbits(8) for _ in range(192))
        self.layout, self.code_end = layout_table(len(self.image))
        self.enc = bytes(rng.getrandbits(8) for _ in range(0x3000))
        self.enc_layout, _ = layout_table(len(self.enc), bl=0x400, n=2)
        h = lambda b: (len(b), hashlib.sha256(b).hexdigest())
        # The 364-byte layout record and the 236-byte one share a size key in the real list;
        # here each gets its own synthetic size, which is the point of matching by content.
        self.t.RECORDS = {
            'nvdec-gp102-image': h(self.image), 'nvdec-gp102-layout': h(self.layout),
            'nvdec-gp102-sig': h(self.sig), 'nvdec-gp107-image': h(self.image7),
            'nvdec-gp107-sig': h(self.sig7), 'nvenc-gp102-image': h(self.enc),
            'nvenc-gp102-layout': h(self.enc_layout),
        }
        self.t.OUTPUT_SHA256 = {}
        self.payloads = [self.image, self.layout, self.sig, self.image7, self.sig7, self.enc, self.enc_layout]

    def test_finds_records_by_content(self):
        noise = bytes(random.Random(5).getrandbits(8) for _ in range(len(self.image)))
        obj = build_elf([noise] + self.payloads)
        found = self.t.find_records(obj, self.t.RECORDS)
        self.assertEqual(set(found), set(self.t.RECORDS))
        self.assertEqual(found['nvdec-gp102-image'], self.image)

    def test_uncompressed_records(self):
        found = self.t.find_records(build_elf(self.payloads, deflate=False), self.t.RECORDS)
        self.assertEqual(found['nvdec-gp102-sig'], self.sig)

    def test_wrong_bytes_are_not_taken(self):
        bad = bytearray(self.image)
        bad[100] ^= 1
        found = self.t.find_records(build_elf([bytes(bad)]), self.t.RECORDS)
        self.assertNotIn('nvdec-gp102-image', found)

    def test_ls_desc_fields(self):
        desc = self.t.make_ls_desc(self.layout, len(self.image))
        self.assertEqual(len(desc), 656)
        size, img = struct.unpack_from('<II', desc, 0)
        self.assertEqual((size, img), (656, len(self.image)))
        f = struct.unpack_from('<13I', desc, 80)
        bl_off, bl_size, app_off, app_size = f[0], f[1], f[4], f[5]
        res_data_off, res_data_size = f[11], f[12]
        self.assertEqual((bl_off, bl_size, app_off, app_size), (0, 0x500, 0x500, len(self.image) - 0x500))
        # nouveau: ucode_size = ALIGN(res_data_off, 256) + bootloader size; data = the rest
        self.assertEqual(res_data_off + bl_size, self.code_end)
        self.assertEqual(res_data_size, len(self.image) - self.code_end)
        n_imem, n_dmem = struct.unpack_from('<II', desc, 132)
        self.assertEqual((n_imem, n_dmem), (3, 3))

    def test_ls_desc_rejects_bad_tables(self):
        with self.assertRaises(self.t.ExtractError):
            self.t.make_ls_desc(self.layout[:-8], len(self.image))
        with self.assertRaises(self.t.ExtractError):
            self.t.make_ls_desc(self.layout, 0x1000)

    def test_pinned_output_hash_is_enforced(self):
        found = self.t.find_records(build_elf(self.payloads), self.t.RECORDS)
        self.t.OUTPUT_SHA256 = {'nvidia/gp102/nvdec/image.bin': '0' * 64}
        with self.assertRaises(self.t.ExtractError):
            self.t.build_outputs(found)

    def test_run_installer_end_to_end(self):
        obj = build_elf(self.payloads)
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / 'NVIDIA-Linux-x86_64-0.0.run'
            run.write_bytes(build_run(obj))
            prefix = Path(tmp) / 'fw'
            self.assertEqual(self.t.main([str(run), '--prefix', str(prefix)]), 0)
            self.assertEqual((prefix / 'nvidia/gp102/nvdec/image.bin').read_bytes(), self.image)
            self.assertEqual((prefix / 'nvidia/gp107/nvdec/sig.bin').read_bytes(), self.sig7)
            link = prefix / 'nvidia/gp104/nvdec/image.bin'
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.readlink(link), '../../gp102/nvdec/image.bin')
            self.assertEqual(link.read_bytes(), self.image)
            self.assertEqual((prefix / 'nvidia/gp108/nvenc/desc.bin').read_bytes(),
                             (prefix / 'nvidia/gp102/nvenc/desc.bin').read_bytes())
            # a second run replaces files and links in place
            self.assertEqual(self.t.main([str(run), '--prefix', str(prefix)]), 0)

    def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / 'nv-kernel.o_binary'
            obj.write_bytes(build_elf(self.payloads))
            prefix = Path(tmp) / 'fw'
            self.assertEqual(self.t.main([str(obj), '--prefix', str(prefix), '--dry-run']), 0)
            self.assertFalse(prefix.exists())

    def test_driver_without_ucode_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / 'nv-kernel.o_binary'
            obj.write_bytes(build_elf([b'x' * 64]))
            self.assertEqual(self.t.main([str(obj), '--prefix', str(Path(tmp) / 'fw')]), 1)

    def test_not_an_installer(self):
        with tempfile.TemporaryDirectory() as tmp:
            junk = Path(tmp) / 'junk.run'
            junk.write_bytes(b'hello\n')
            self.assertEqual(self.t.main([str(junk), '--prefix', str(Path(tmp) / 'fw')]), 1)

    def test_make_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['make', '-s', 'install-nvidia-fw-extract', 'DESTDIR=' + tmp], cwd=ROOT, check=True)
            tool = Path(tmp) / 'usr/bin/nvidia-fw-extract'
            self.assertTrue(os.access(tool, os.X_OK))
            self.assertTrue((Path(tmp) / 'usr/share/doc/nvidia-fw-extract/README.md').is_file())

    def test_cli_help(self):
        subprocess.run([sys.executable, str(TOOL), '--help'], check=True, stdout=subprocess.DEVNULL)


if __name__ == '__main__':
    unittest.main()
