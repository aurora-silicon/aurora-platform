#!/usr/bin/env python3
"""harden-grub.py replaces the GRUB core so that a power cut can't leave the Mac without one."""
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / 'images/harden-grub.py'
spec = importlib.util.spec_from_file_location('harden_grub', SOURCE)
harden_grub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harden_grub)
UUID = '3429647d-29a2-411c-8924-2545fda1ec34'


class CoreReplacement(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.core = self.root / 'boot/efi/EFI/BOOT/BOOTAA64.EFI'
        self.core.parent.mkdir(parents=True)
        self.core.write_bytes(b'OLD')
        (self.root / 'boot/grub').mkdir(parents=True)
        self.mkimage = self.root / 'grub-mkimage'
        self.mkimage.write_text(
            '#!/bin/sh\nfor a; do case $a in --output=*) printf NEW > "${a#--output=}" ;; esac; done\n')
        self.mkimage.chmod(0o755)

    def harden(self):
        """Run harden() and return the order in which the core was synced and renamed."""
        calls = []
        real_fsync, real_replace = os.fsync, os.replace

        def fsync(fd):
            mode = os.fstat(fd).st_mode
            calls.append('sync directory' if stat.S_ISDIR(mode) else 'sync ' + os.pread(fd, 8, 0).decode())
            real_fsync(fd)

        def replace(src, dst):
            calls.append('rename')
            real_replace(src, dst)

        with mock.patch.object(os, 'fsync', fsync), mock.patch.object(os, 'replace', replace):
            changed = harden_grub.harden(self.root, 'arch', UUID, '1E08-14ED',
                                         mkimage=str(self.mkimage), modules_dir='/modules')
        return calls, changed

    def test_new_core_is_on_disk_before_and_after_the_rename(self):
        calls, changed = self.harden()
        self.assertEqual(calls, ['sync NEW', 'rename', 'sync directory', 'sync NEW'])
        self.assertIn(self.core, changed)
        self.assertEqual(self.core.read_bytes(), b'NEW')
        self.assertFalse(self.core.with_name('BOOTAA64.EFI.new').exists())

    def test_an_unchanged_core_is_left_alone(self):
        self.core.write_bytes(b'NEW')
        inode = self.core.stat().st_ino
        calls, changed = self.harden()
        self.assertEqual(calls, [])
        self.assertNotIn(self.core, changed)
        self.assertEqual(self.core.stat().st_ino, inode)
        self.assertFalse(self.core.with_name('BOOTAA64.EFI.new').exists())


if __name__ == '__main__':
    unittest.main()
