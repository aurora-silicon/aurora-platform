#!/usr/bin/env python3
"""harden-grub.py replaces GRUB boot files so a power cut leaves old or new intact."""
import errno
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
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
        # Pre-populate unchanged marker and stub so this fixture isolates the core replacement.
        (self.root / 'boot/grub' / harden_grub.marker_name(UUID)).write_text('')
        self.core.with_name('grub.cfg').write_text(harden_grub.arch_stub(UUID, '/grub'))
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


class ConfigReplacement(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_existing_config_syncs_before_and_after_rename_while_pinning_previous(self):
        cfg = self.dir / 'grub.cfg'
        cfg.write_text('OLD MENU\n')
        old_ino = cfg.stat().st_ino

        events = []
        previous_fd = []
        previous_closed = [False]
        real_open, real_close = os.open, os.close
        real_fsync, real_replace = os.fsync, os.replace

        def tracked_open(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if Path(path) == cfg and (flags & os.O_PATH):
                previous_fd.append(fd)
            return fd

        def tracked_close(fd):
            if fd in previous_fd:
                previous_closed[0] = True
                events.append('close previous')
            return real_close(fd)

        def tracked_fsync(fd):
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                events.append(('sync directory', previous_closed[0]))
            else:
                events.append(('sync ' + os.pread(fd, 8, 0).decode(), previous_closed[0]))
            real_fsync(fd)

        def tracked_replace(src, dst):
            self.assertEqual(Path(src).parent, cfg.parent)
            self.assertNotEqual(Path(src).name, cfg.name)
            self.assertEqual(Path(dst), cfg)
            self.assertEqual(len(previous_fd), 1)
            self.assertFalse(previous_closed[0])
            events.append('rename')
            real_replace(src, dst)

        changed = []
        with mock.patch.object(os, 'open', tracked_open), \
                mock.patch.object(os, 'close', tracked_close), \
                mock.patch.object(os, 'fsync', tracked_fsync), \
                mock.patch.object(os, 'replace', tracked_replace):
            harden_grub.write_if_changed(cfg, 'NEW MENU\n', changed)

        self.assertEqual(changed, [cfg])
        self.assertEqual(cfg.read_text(), 'NEW MENU\n')
        self.assertNotEqual(cfg.stat().st_ino, old_ino)
        self.assertEqual(list(self.dir.iterdir()), [cfg])
        self.assertEqual(events, [
            ('sync NEW MENU', False),
            'rename',
            ('sync directory', False),
            ('sync NEW MENU', False),
            'close previous',
        ])

    def test_new_file_is_staged_synced_and_renamed_with_0644(self):
        marker = self.dir / harden_grub.marker_name(UUID)
        calls = []
        real_fsync, real_replace = os.fsync, os.replace

        def fsync(fd):
            calls.append('sync directory' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'sync file')
            real_fsync(fd)

        def replace(src, dst):
            calls.append('rename')
            real_replace(src, dst)

        changed = []
        with mock.patch.object(os, 'fsync', fsync), mock.patch.object(os, 'replace', replace):
            harden_grub.write_if_changed(marker, '', changed)

        self.assertEqual(changed, [marker])
        self.assertEqual(marker.read_text(), '')
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o644)
        self.assertEqual(calls, ['sync file', 'rename', 'sync directory', 'sync file'])
        self.assertEqual(list(self.dir.iterdir()), [marker])

    def test_unchanged_config_does_not_write_sync_or_replace(self):
        cfg = self.dir / 'grub.cfg'
        cfg.write_text('SAME MENU\n')
        inode = cfg.stat().st_ino
        changed = []
        with mock.patch.object(os, 'fsync') as fsync, mock.patch.object(os, 'replace') as replace:
            harden_grub.write_if_changed(cfg, 'SAME MENU\n', changed)
        self.assertEqual(changed, [])
        self.assertEqual(cfg.stat().st_ino, inode)
        fsync.assert_not_called()
        replace.assert_not_called()
        self.assertEqual(list(self.dir.iterdir()), [cfg])

    def test_preserves_existing_file_modes_including_0600_and_readonly_0444(self):
        for mode in (0o600, 0o444, 0o644):
            cfg = self.dir / f'grub-{mode:o}.cfg'
            cfg.write_text('OLD\n')
            cfg.chmod(mode)
            changed = []
            harden_grub.write_if_changed(cfg, 'NEW\n', changed)
            self.assertEqual(changed, [cfg])
            self.assertEqual(cfg.read_text(), 'NEW\n')
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), mode)

    def test_tolerates_vfat_eperm_on_fchmod(self):
        cfg = self.dir / 'grub.cfg'
        changed = []
        with mock.patch.object(os, 'fchmod', side_effect=PermissionError(errno.EPERM, 'vfat')):
            harden_grub.write_if_changed(cfg, 'STUB\n', changed)
        self.assertEqual(changed, [cfg])
        self.assertEqual(cfg.read_text(), 'STUB\n')

    def test_preserves_selinux_label_when_present(self):
        cfg = self.dir / 'grub.cfg'
        cfg.write_text('OLD\n')
        label = b'system_u:object_r:boot_t:s0\x00'
        set_calls = []

        def fake_getxattr(target, attr, *, follow_symlinks=True):
            self.assertEqual(attr, 'security.selinux')
            if isinstance(target, Path):
                return label
            raise OSError(errno.ENODATA, 'no data')

        def fake_setxattr(fd, attr, value):
            set_calls.append((isinstance(fd, int), attr, value))

        changed = []
        with mock.patch.object(os, 'getxattr', side_effect=fake_getxattr), \
                mock.patch.object(os, 'setxattr', side_effect=fake_setxattr):
            harden_grub.write_if_changed(cfg, 'NEW\n', changed)

        self.assertEqual(changed, [cfg])
        self.assertEqual(set_calls, [(True, 'security.selinux', label)])

    def test_enospc_during_fsync_keeps_original_and_cleans_staged_file(self):
        cfg = self.dir / 'grub.cfg'
        cfg.write_text('INTACT MENU\n')
        inode = cfg.stat().st_ino
        changed = []
        with mock.patch.object(os, 'fsync', side_effect=OSError(errno.ENOSPC, 'no space')):
            with self.assertRaises(OSError) as ctx:
                harden_grub.write_if_changed(cfg, 'UPDATED MENU\n', changed)
        self.assertEqual(ctx.exception.errno, errno.ENOSPC)
        self.assertEqual(changed, [])
        self.assertEqual(cfg.read_text(), 'INTACT MENU\n')
        self.assertEqual(cfg.stat().st_ino, inode)
        self.assertEqual(list(self.dir.iterdir()), [cfg])

    def test_efbig_child_write_failure_keeps_original_menu_and_cleans_temp(self):
        cfg = self.dir / 'grub.cfg'
        original = "menuentry 'Aurora 7.3' {\n  linux /vmlinuz-7.3 ro\n  initrd /initrd-7.3\n}\n"
        cfg.write_text(original)
        inode = cfg.stat().st_ino

        helper = (
            'import importlib.util, resource, sys\n'
            'from pathlib import Path\n'
            'spec = importlib.util.spec_from_file_location("harden_grub", sys.argv[1])\n'
            'mod = importlib.util.module_from_spec(spec)\n'
            'spec.loader.exec_module(mod)\n'
            'resource.setrlimit(resource.RLIMIT_FSIZE, (16, 16))\n'
            'mod.write_if_changed(Path(sys.argv[2]), sys.argv[3], [])\n'
        )
        updated = original + "menuentry 'Aurora 7.4' {\n  linux /vmlinuz-7.4 ro\n  initrd /initrd-7.4\n}\n"
        proc = subprocess.run([sys.executable, '-c', helper, str(SOURCE), str(cfg), updated],
                              capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(cfg.read_text(), original)
        self.assertEqual(cfg.stat().st_ino, inode)
        self.assertEqual(list(self.dir.iterdir()), [cfg])

    def test_refuses_symlinks_without_modifying_target_or_creating_temp(self):
        target = self.dir / 'real.cfg'
        target.write_text('REAL\n')
        link = self.dir / 'grub.cfg'
        link.symlink_to(target)
        dangling = self.dir / 'dangling.cfg'
        dangling.symlink_to(self.dir / 'missing.cfg')

        for path in (link, dangling):
            changed = []
            with self.assertRaises(SystemExit):
                harden_grub.write_if_changed(path, 'NEW\n', changed)
            self.assertEqual(changed, [])
            self.assertTrue(path.is_symlink())
        self.assertEqual(target.read_text(), 'REAL\n')
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()),
                         ['dangling.cfg', 'grub.cfg', 'real.cfg'])

    def test_harden_fedora_replaces_stub_and_main_menu_atomically_and_is_idempotent(self):
        root = self.dir / 'fedora-root'
        grub2 = root / 'boot/grub2'
        efi_vendor = root / 'boot/efi/EFI/fedora'
        grub2.mkdir(parents=True)
        efi_vendor.mkdir(parents=True)
        stub = efi_vendor / 'grub.cfg'
        stub.write_text('search --no-floppy --fs-uuid --set=dev old\nconfigfile ($dev)/grub2/grub.cfg\n')
        main = grub2 / 'grub.cfg'
        main.write_text(f'search --no-floppy --fs-uuid --set=root {UUID}\nmenuentry "Aurora" {{}}\n')
        main.chmod(0o600)

        changed = harden_grub.harden(root, 'fedora', UUID, '1E08-14ED')
        self.assertIn(grub2 / harden_grub.marker_name(UUID), changed)
        self.assertIn(stub, changed)
        self.assertIn(main, changed)
        self.assertEqual(stat.S_IMODE(main.stat().st_mode), 0o600)
        self.assertIn('set root="$aurora_boot"', main.read_text())
        self.assertEqual(sorted(p.name for p in grub2.iterdir()),
                         [harden_grub.marker_name(UUID), 'grub.cfg'])
        self.assertEqual(sorted(p.name for p in efi_vendor.iterdir()), ['grub.cfg'])

        # Second pass must touch nothing.
        with mock.patch.object(os, 'fsync') as fsync, mock.patch.object(os, 'replace') as replace:
            second = harden_grub.harden(root, 'fedora', UUID, '1E08-14ED')
        self.assertEqual(second, [])
        fsync.assert_not_called()
        replace.assert_not_called()


if __name__ == '__main__':
    unittest.main()
