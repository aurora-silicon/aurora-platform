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
from unittest import mock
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
        self.pmu_img_new = bytes(rng.getrandbits(8) for _ in range(0x2800))
        self.pmu_desc_new = bytes(rng.getrandbits(8) for _ in range(940))
        self.pmu_sig_new = bytes(rng.getrandbits(8) for _ in range(192))
        self.pmu_img_old = bytes(rng.getrandbits(8) for _ in range(0x2800))
        self.pmu_desc_old = bytes(rng.getrandbits(8) for _ in range(940))
        self.pmu_sig_old = bytes(rng.getrandbits(8) for _ in range(192))
        self.sec2_img_new = bytes(rng.getrandbits(8) for _ in range(0x2400))
        self.sec2_desc_new = bytes(rng.getrandbits(8) for _ in range(656))
        self.sec2_sig_new = bytes(rng.getrandbits(8) for _ in range(192))
        self.sec2_img_old = bytes(rng.getrandbits(8) for _ in range(0x2400))
        self.sec2_desc_old = bytes(rng.getrandbits(8) for _ in range(656))
        self.sec2_sig_old = bytes(rng.getrandbits(8) for _ in range(192))
        h = lambda b: (len(b), hashlib.sha256(b).hexdigest())
        sha = lambda b: hashlib.sha256(b).hexdigest()
        desc_nvdec = self.t.make_ls_desc(self.layout, len(self.image))
        desc_nvenc = self.t.make_ls_desc(self.enc_layout, len(self.enc))
        # Synthetic stand-ins with their own sizes; records are matched by size + content.
        self.t.RECORDS = {
            'nvdec-gp102-image': h(self.image), 'nvdec-gp102-layout': h(self.layout),
            'nvdec-gp102-sig': h(self.sig), 'nvdec-gp107-image': h(self.image7),
            'nvdec-gp107-sig': h(self.sig7), 'nvenc-gp102-image': h(self.enc),
            'nvenc-gp102-layout': h(self.enc_layout),
            'pmu-gp102-image-580.196': h(self.pmu_img_new),
            'pmu-gp102-desc-580.196': h(self.pmu_desc_new),
            'pmu-gp102-sig-580.196': h(self.pmu_sig_new),
            'pmu-gp102-image-580.178': h(self.pmu_img_old),
            'pmu-gp102-desc-580.178': h(self.pmu_desc_old),
            'pmu-gp102-sig-580.178': h(self.pmu_sig_old),
            'sec2-gp102-image-580.196': h(self.sec2_img_new),
            'sec2-gp102-desc-580.196': h(self.sec2_desc_new),
            'sec2-gp102-sig-580.196': h(self.sec2_sig_new),
            'sec2-gp102-image-580.178': h(self.sec2_img_old),
            'sec2-gp102-desc-580.178': h(self.sec2_desc_old),
            'sec2-gp102-sig-580.178': h(self.sec2_sig_old),
        }
        self.t.ENGINE_RECIPES = {
            'nvidia/gp102/nvdec': [{
                'image.bin': ('copy', 'nvdec-gp102-image', sha(self.image)),
                'desc.bin': ('lsdesc', ('nvdec-gp102-layout', 'nvdec-gp102-image'), sha(desc_nvdec)),
                'sig.bin': ('copy', 'nvdec-gp102-sig', sha(self.sig)),
            }],
            'nvidia/gp107/nvdec': [{
                'image.bin': ('copy', 'nvdec-gp107-image', sha(self.image7)),
                'desc.bin': ('lsdesc', ('nvdec-gp102-layout', 'nvdec-gp107-image'), sha(desc_nvdec)),
                'sig.bin': ('copy', 'nvdec-gp107-sig', sha(self.sig7)),
            }],
            'nvidia/gp102/nvenc': [{
                'image.bin': ('copy', 'nvenc-gp102-image', sha(self.enc)),
                'desc.bin': ('lsdesc', ('nvenc-gp102-layout', 'nvenc-gp102-image'), sha(desc_nvenc)),
            }],
            'nvidia/gp102/pmu': [
                {
                    'image.bin': ('copy', 'pmu-gp102-image-580.196', sha(self.pmu_img_new)),
                    'desc.bin': ('copy', 'pmu-gp102-desc-580.196', sha(self.pmu_desc_new)),
                    'sig.bin': ('copy', 'pmu-gp102-sig-580.196', sha(self.pmu_sig_new)),
                },
                {
                    'image.bin': ('copy', 'pmu-gp102-image-580.178', sha(self.pmu_img_old)),
                    'desc.bin': ('copy', 'pmu-gp102-desc-580.178', sha(self.pmu_desc_old)),
                    'sig.bin': ('copy', 'pmu-gp102-sig-580.178', sha(self.pmu_sig_old)),
                },
            ],
            'nvidia/gp102/sec2': [
                {
                    'image-2.bin': ('copy', 'sec2-gp102-image-580.196', sha(self.sec2_img_new)),
                    'desc-2.bin': ('copy', 'sec2-gp102-desc-580.196', sha(self.sec2_desc_new)),
                    'sig-2.bin': ('copy', 'sec2-gp102-sig-580.196', sha(self.sec2_sig_new)),
                },
                {
                    'image-2.bin': ('copy', 'sec2-gp102-image-580.178', sha(self.sec2_img_old)),
                    'desc-2.bin': ('copy', 'sec2-gp102-desc-580.178', sha(self.sec2_desc_old)),
                    'sig-2.bin': ('copy', 'sec2-gp102-sig-580.178', sha(self.sec2_sig_old)),
                },
            ],
        }
        self.payloads = [
            self.image, self.layout, self.sig, self.image7, self.sig7,
            self.enc, self.enc_layout,
            self.pmu_img_new, self.pmu_desc_new, self.pmu_sig_new,
            self.sec2_img_new, self.sec2_desc_new, self.sec2_sig_new,
        ]
        self.payloads_old_pmu = [
            self.image, self.layout, self.sig, self.image7, self.sig7,
            self.enc, self.enc_layout,
            self.pmu_img_old, self.pmu_desc_old, self.pmu_sig_old,
            self.sec2_img_old, self.sec2_desc_old, self.sec2_sig_old,
        ]

    def test_finds_records_by_content(self):
        noise = bytes(random.Random(5).getrandbits(8) for _ in range(len(self.image)))
        obj = build_elf([noise] + self.payloads)
        found = self.t.find_records(obj, self.t.RECORDS)
        self.assertEqual(len(found), len(self.payloads))
        self.assertEqual(found['nvdec-gp102-image'], self.image)
        self.assertEqual(found['pmu-gp102-image-580.196'], self.pmu_img_new)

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
        self.t.ENGINE_RECIPES['nvidia/gp102/nvdec'][0]['image.bin'] = ('copy', 'nvdec-gp102-image', '0' * 64)
        with self.assertRaises(self.t.ExtractError):
            self.t.build_outputs(found)

    def test_pmu_extract_verify_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            for payloads, img, desc, sig, simg in (
                (self.payloads, self.pmu_img_new, self.pmu_desc_new, self.pmu_sig_new, self.sec2_img_new),
                (self.payloads_old_pmu, self.pmu_img_old, self.pmu_desc_old, self.pmu_sig_old, self.sec2_img_old),
            ):
                obj = Path(tmp) / 'nv-kernel.o_binary'
                obj.write_bytes(build_elf(payloads))
                prefix = Path(tmp) / 'fw'
                # Pre-existing linux-firmware sec2/*-1.bin must never be touched.
                (prefix / 'nvidia/gp102/sec2').mkdir(parents=True, exist_ok=True)
                (prefix / 'nvidia/gp102/sec2/image-1.bin').write_bytes(b'linux-fw-sec2-v1')
                self.assertEqual(self.t.main([str(obj), '--prefix', str(prefix)]), 0)
                self.assertEqual((prefix / 'nvidia/gp102/pmu/image.bin').read_bytes(), img)
                self.assertEqual((prefix / 'nvidia/gp102/pmu/desc.bin').read_bytes(), desc)
                self.assertEqual((prefix / 'nvidia/gp102/pmu/sig.bin').read_bytes(), sig)
                self.assertEqual((prefix / 'nvidia/gp102/sec2/image-2.bin').read_bytes(), simg)
                self.assertEqual((prefix / 'nvidia/gp102/sec2/image-1.bin').read_bytes(), b'linux-fw-sec2-v1')
                for chip in ('gp104', 'gp106', 'gp107', 'gp108'):
                    link = prefix / f'nvidia/{chip}/pmu/image.bin'
                    self.assertTrue(link.is_symlink())
                    self.assertEqual(os.readlink(link), '../../gp102/pmu/image.bin')
                    self.assertEqual(link.read_bytes(), img)
                    slink = prefix / f'nvidia/{chip}/sec2/image-2.bin'
                    self.assertTrue(slink.is_symlink())
                    self.assertEqual(os.readlink(slink), '../../gp102/sec2/image-2.bin')
                    self.assertEqual(slink.read_bytes(), simg)
                self.assertEqual(self.t.main(['--verify', '--prefix', str(prefix)]), 0)

    def test_mixed_pmu_versions_fail_closed_on_extract_and_verify(self):
        # Mix 580.196 image+desc with 580.178 sig: PMU must NOT be written.
        mixed = [
            self.image, self.layout, self.sig, self.image7, self.sig7,
            self.enc, self.enc_layout,
            self.pmu_img_new, self.pmu_desc_new, self.pmu_sig_old,
            self.sec2_img_new, self.sec2_desc_new, self.sec2_sig_new,
        ]
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / 'nv-kernel.o_binary'
            obj.write_bytes(build_elf(mixed))
            prefix = Path(tmp) / 'fw'
            self.assertEqual(self.t.main([str(obj), '--prefix', str(prefix)]), 2)
            self.assertFalse((prefix / 'nvidia/gp102/pmu').exists())
            self.assertFalse((prefix / 'nvidia/gp104/pmu').exists())
            # Also verify --verify catches a manually mixed PMU directory.
            obj.write_bytes(build_elf(self.payloads))
            self.assertEqual(self.t.main([str(obj), '--prefix', str(prefix)]), 0)
            (prefix / 'nvidia/gp102/pmu/sig.bin').write_bytes(self.pmu_sig_old)
            self.assertEqual(self.t.main(['--verify', '--prefix', str(prefix)]), 1)

    def test_acr_hs_and_bl_wrappers(self):
        rng = random.Random(2026)
        bl_hdr = bytes(rng.getrandbits(8) for _ in range(24))
        bl_img = bytes(rng.getrandbits(8) for _ in range(768))
        hs_img = bytes(rng.getrandbits(8) for _ in range(0x1000))
        hs_lay = bytes(rng.getrandbits(8) for _ in range(36))
        sig_d = bytes(rng.getrandbits(8) for _ in range(16))
        sig_p = bytes(rng.getrandbits(8) for _ in range(16))
        pl = struct.pack('<I', 0x3a20)
        ps = struct.pack('<I', 0)

        bl = self.t.make_bl_bin(bl_hdr, bl_img)
        self.assertEqual(len(bl), 0x200 + len(bl_img))
        self.assertEqual(struct.unpack_from('<6I', bl, 0), (0x10de, 1, len(bl), 0x100, 0x200, len(bl_img)))
        self.assertEqual(bl[0x100:0x118], bl_hdr)
        self.assertEqual(bl[0x200:], bl_img)

        hs = self.t.make_hs_bin(hs_img, hs_lay, sig_d, sig_p, pl, ps)
        self.assertEqual(len(hs), 0x200 + len(hs_img))
        self.assertEqual(struct.unpack_from('<6I', hs, 0), (0x10de, 1, len(hs), 0x100, 0x200, len(hs_img)))
        self.assertEqual(struct.unpack_from('<8I', hs, 0x100), (0x120, 16, 0x130, 16, 0x140, 0x144, 0x148, 36))
        self.assertEqual(hs[0x120:0x130], sig_d)
        self.assertEqual(hs[0x130:0x140], sig_p)
        self.assertEqual(hs[0x140:0x144], pl)
        self.assertEqual(hs[0x144:0x148], ps)
        self.assertEqual(hs[0x148:0x148 + 36], hs_lay)
        self.assertEqual(hs[0x200:], hs_img)

        with self.assertRaises(self.t.ExtractError):
            self.t.make_hs_bin(hs_img, hs_lay, sig_d[:-1], sig_p, pl, ps)
        with self.assertRaises(self.t.ExtractError):
            self.t.make_bl_bin(b'\0' * 0x101, bl_img)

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

    def _obj(self, tmp, name, payloads):
        d = Path(tmp) / name / 'kernel/nvidia'
        d.mkdir(parents=True)
        (d / 'nv-kernel.o_binary').write_bytes(build_elf(payloads))
        return str(d / 'nv-kernel.o_binary')

    def test_directory_link_does_not_clobber_target(self):
        obj = build_elf(self.payloads)
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / 'NVIDIA-Linux-x86_64-0.0.run'
            run.write_bytes(build_run(obj))
            prefix = Path(tmp) / 'fw'
            (prefix / 'nvidia/gp102/nvdec').mkdir(parents=True)
            (prefix / 'nvidia/gp104').mkdir(parents=True)
            os.symlink('../gp102/nvdec', prefix / 'nvidia/gp104/nvdec')
            for _ in range(2):
                self.assertEqual(self.t.main([str(run), '--prefix', str(prefix)]), 0)
                img = prefix / 'nvidia/gp102/nvdec/image.bin'
                self.assertFalse(img.is_symlink())
                self.assertEqual(img.read_bytes(), self.image)
                self.assertEqual((prefix / 'nvidia/gp104/nvdec/sig.bin').read_bytes(), self.sig)

    def test_incomplete_engine_is_not_written(self):
        payloads = [p for p in self.payloads if p is not self.sig]
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / 'nv-kernel.o_binary'
            obj.write_bytes(build_elf(payloads))
            prefix = Path(tmp) / 'fw'
            self.assertEqual(self.t.main([str(obj), '--prefix', str(prefix)]), 2)
            self.assertFalse((prefix / 'nvidia/gp102/nvdec').exists())
            self.assertFalse((prefix / 'nvidia/gp104/nvdec').exists())
            self.assertEqual((prefix / 'nvidia/gp107/nvdec/sig.bin').read_bytes(), self.sig7)

    def test_malformed_inputs_fail_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            fw = str(Path(tmp) / 'fw')
            elf = Path(tmp) / 'short.o'
            elf.write_bytes(b'\x7fELF\x02\x01' + b'\0' * 10)
            self.assertEqual(self.t.main([str(elf), '--prefix', fw]), 1)
            bad = Path(tmp) / 'shoff.o'
            bad.write_bytes(b'\x7fELF\x02\x01' + b'\0' * 34 + struct.pack('<Q', 1 << 62) + b'\0' * 30)
            self.assertEqual(self.t.main([str(bad), '--prefix', fw]), 1)
            run = build_run(build_elf(self.payloads))
            trunc = Path(tmp) / 'NVIDIA-Linux-x86_64-0.1.run'
            trunc.write_bytes(run[:len(run) // 2])
            self.assertEqual(self.t.main([str(trunc), '--prefix', fw]), 1)
            self.assertFalse(Path(fw).exists())
        zero = struct.pack('<7I', 0, 0x500, 0x100, 0x500, 0, 0, 0)
        with self.assertRaises(self.t.ExtractError):
            self.t.make_ls_desc(zero, len(self.image))

    def test_installed_drivers_newest_first_and_complete_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = self._obj(tmp, 'nvidia-580.65.06', self.payloads)
            new = self._obj(tmp, 'nvidia-580.196.07', self.payloads)
            newer = self._obj(tmp, 'nvidia-590.44.01', [b'y' * 64])
            self.assertEqual(self.t.find_installed((tmp,)), [newer, new, old])
            self.t.find_installed = lambda: [newer, new, old]
            prefix = Path(tmp) / 'fw'
            self.assertEqual(self.t.main(['--prefix', str(prefix)]), 0)
            self.assertEqual((prefix / 'nvidia/gp102/nvdec/image.bin').read_bytes(), self.image)

    def test_branch_releases_from_index(self):
        html = ("<a href='570.211.01/'>x</a><a href='580.65.06/'>x</a>"
                "<a href='580.196.11/'>x</a><a href='580.196.7/'>x</a><a href='590.48.01/'>x</a>")
        self.assertEqual(self.t.branch_releases(html), ['580.196.11', '580.196.7', '580.65.06'])
        with self.assertRaises(self.t.ExtractError):
            self.t.branch_releases("<a href='590.48.01/'>")

    def _fake_downloads(self, runs, fetched):
        def fake_download(version, dest):
            fetched.append(version)
            out = Path(dest) / ('NVIDIA-Linux-x86_64-%s.run' % version)
            out.write_bytes(runs[version])
            return str(out)
        self.t.download = fake_download

    def test_download_walks_older_releases_when_ucode_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            runs = {'580.999.01': build_run(build_elf([b'z' * 64])),
                    '580.998.02': build_run(build_elf(self.payloads))}
            fetched = []
            self._fake_downloads(runs, fetched)
            self.t.resolve_downloads = lambda: ['580.999.01', '580.998.02', '580.997.03']
            prefix = Path(tmp) / 'fw'
            self.assertEqual(self.t.main(['--download', '--tmpdir', tmp, '--prefix', str(prefix)]), 0)
            self.assertEqual(fetched, ['580.999.01', '580.998.02'])
            self.assertEqual((prefix / 'nvidia/gp102/nvenc/image.bin').read_bytes(), self.enc)
            # an explicit version is used alone
            fetched.clear()
            self.assertEqual(self.t.main(['--download', '580.999.01', '--tmpdir', tmp,
                                          '--prefix', str(prefix)]), 1)
            self.assertEqual(fetched, ['580.999.01'])

    def test_download_index_unreadable_fails_cleanly(self):
        with mock.patch.object(self.t.urllib.request, 'urlopen', side_effect=OSError('unreachable')), \
                tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(self.t.ExtractError) as cm:
                self.t.resolve_downloads()
            self.assertIn('--download VERSION', str(cm.exception))
            self.assertEqual(self.t.main(['--download', '--tmpdir', tmp,
                                          '--prefix', str(Path(tmp) / 'fw')]), 1)
            self.assertFalse((Path(tmp) / 'fw').exists())

    def test_download_short_body_is_reported(self):
        class Resp(io.BytesIO):
            headers = {'Content-Length': '100'}
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        with mock.patch.object(self.t.urllib.request, 'urlopen', return_value=Resp(b'x' * 40)), \
                tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(self.t.ExtractError, 'download incomplete: 40 of 100'):
                self.t.download('580.196.07', tmp)

    def test_dangling_chip_link_dir_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / 'nv-kernel.o_binary'
            obj.write_bytes(build_elf(self.payloads))
            prefix = Path(tmp) / 'fw'
            (prefix / 'nvidia/gp104').mkdir(parents=True)
            os.symlink('../nowhere/nvdec', prefix / 'nvidia/gp104/nvdec')
            self.assertEqual(self.t.main([str(obj), '--prefix', str(prefix)]), 0)
            self.assertTrue((prefix / 'nvidia/gp104/nvdec').is_symlink())
            self.assertEqual((prefix / 'nvidia/gp106/nvdec/image.bin').read_bytes(), self.image)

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
