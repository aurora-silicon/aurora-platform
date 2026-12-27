#!/usr/bin/env python3
"""Unit tests for tests/vm-firstboot.py (no QEMU/root required)."""
import gzip
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

MOD_PATH = Path(__file__).resolve().parent / 'vm-firstboot.py'
SPEC = importlib.util.spec_from_file_location('vm_firstboot', MOD_PATH)
VM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VM)


def make_fake_arm64_image(page_flag):
    buf = bytearray(128)
    struct.pack_into('<Q', buf, 24, page_flag << 1)
    buf[56:60] = b'ARM\x64'
    return bytes(buf)


def make_fake_zboot(inner, comp=b'gzip'):
    comp_bytes = gzip.compress(inner)
    header = bytearray(64)
    header[0:2] = b'MZ'
    header[4:8] = b'zimg'
    struct.pack_into('<II', header, 8, len(header), len(comp_bytes))
    header[24:24 + len(comp)] = comp
    return bytes(header) + comp_bytes


def make_fake_uki(linux_bytes, initrd_bytes, cmdline_bytes):
    pe_off = 0x80
    opt_size = 0x10
    sections = [
        (b'.linux', linux_bytes),
        (b'.initrd', initrd_bytes),
        (b'.cmdline', cmdline_bytes),
    ]
    sec_off = pe_off + 24 + opt_size
    data_off = sec_off + 40 * len(sections)
    buf = bytearray(data_off)
    buf[0:2] = b'MZ'
    struct.pack_into('<I', buf, 0x3C, pe_off)
    buf[pe_off:pe_off + 4] = b'PE\x00\x00'
    struct.pack_into('<H', buf, pe_off + 6, len(sections))
    struct.pack_into('<H', buf, pe_off + 20, opt_size)
    cursor = data_off
    for idx, (name, payload) in enumerate(sections):
        off = sec_off + idx * 40
        buf[off:off + len(name)] = name
        struct.pack_into('<IIII', buf, off + 8, len(payload), 0, len(payload), cursor)
        buf.extend(payload)
        cursor += len(payload)
    return bytes(buf)


class TestVmFirstboot(unittest.TestCase):
    def test_unlock_prompts_in_new_and_existing_images(self):
        for label in ('Aurora disk password', 'Unlock Aurora root'):
            for keyboard in ('', ' (de keyboard)'):
                self.assertRegex(f'{label}{keyboard}:', VM.UNLOCK_PROMPT)
        self.assertRegex('Please enter passphrase for disk', VM.UNLOCK_PROMPT)
        self.assertNotRegex('Retype disk password:', VM.UNLOCK_PROMPT)

    def test_arm64_kernel_page_size(self):
        with tempfile.TemporaryDirectory() as td:
            p16 = Path(td) / 'k16'
            p4 = Path(td) / 'k4'
            p16.write_bytes(make_fake_arm64_image(2))
            p4.write_bytes(make_fake_arm64_image(1))
            self.assertEqual(VM.arm64_kernel_page_size(p16), '16K')
            self.assertEqual(VM.arm64_kernel_page_size(p4), '4K')

    def test_unwrap_zboot_and_gzip_kernel(self):
        raw = make_fake_arm64_image(2)
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            zb = tdp / 'vmlinuz.zboot'
            zb.write_bytes(make_fake_zboot(raw, b'gzip'))
            out1 = tdp / 'out1'
            VM.unwrap_kernel_if_needed(zb, out1)
            self.assertEqual(out1.read_bytes(), raw)
            self.assertEqual(VM.arm64_kernel_page_size(out1), '16K')

            gz = tdp / 'vmlinuz.gz'
            gz.write_bytes(gzip.compress(raw))
            out2 = tdp / 'out2'
            VM.unwrap_kernel_if_needed(gz, out2)
            self.assertEqual(out2.read_bytes(), raw)

    def test_extract_uki_sections(self):
        raw = make_fake_arm64_image(2)
        initrd = b'FAKE-INITRD-CPIO'
        cmd = b'root=UUID=11111111-2222-3333-4444-555555555555 rootflags=subvol=root rw quiet\x00'
        uki = make_fake_uki(make_fake_zboot(raw), initrd, cmd)
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            up = tdp / 'aurora.efi'
            up.write_bytes(uki)
            k, i, c = VM.extract_uki_sections(up, tdp / 'out')
            self.assertEqual(k.read_bytes(), raw)
            self.assertEqual(i.read_bytes(), initrd)
            self.assertIn('root=UUID=11111111-2222-3333-4444-555555555555', c)

    def test_parse_bls_entry(self):
        text = """
        # Fedora BLS entry
        title Aurora Linux 7.3
        linux /vmlinuz-7.3.0-aurora
        initrd /initramfs-7.3.0-aurora.img $tuned_initrd
        options root=UUID=aaaa rootflags=subvol=root rw rhgb quiet $tuned_params
        """
        k, i, opts = VM.parse_bls_entry(text)
        self.assertEqual(k, '/vmlinuz-7.3.0-aurora')
        self.assertEqual(i, '/initramfs-7.3.0-aurora.img')
        self.assertIn('root=UUID=aaaa', opts)
        self.assertNotIn('$tuned_params', opts)

    def test_parse_grub_cfg_skips_recovery(self):
        text = """
        menuentry 'Debian (recovery mode)' {
            linux /vmlinuz-rec root=UUID=bad single
            initrd /initrd-rec.img
        }
        menuentry 'Debian Aurora' {
            linux /vmlinuz-7.3.0-10-aurora root=UUID=good rootflags=subvol=root rw quiet
            initrd /initrd.img-7.3.0-10-aurora
        }
        """
        k, i, opts = VM.parse_grub_cfg(text)
        self.assertEqual(k, '/vmlinuz-7.3.0-10-aurora')
        self.assertEqual(i, '/initrd.img-7.3.0-10-aurora')
        self.assertIn('root=UUID=good', opts)

        nixos = """
        menuentry "NixOS" --class nixos --unrestricted {
          linux ($drive1)//kernels/abc-linux-aurora-7.3.0-Image init=/nix/store/xyz/init root=fstab quiet
          initrd ($drive1)//kernels/def-initrd-linux-aurora-7.3.0-initrd
        }
        """
        kn, in_, optsn = VM.parse_grub_cfg(nixos)
        self.assertEqual(kn, '/kernels/abc-linux-aurora-7.3.0-Image')
        self.assertEqual(in_, '/kernels/def-initrd-linux-aurora-7.3.0-initrd')
        self.assertIn('root=fstab', optsn)

    def test_parse_limine_conf(self):
        text = """
        /Aurora Omarchy
            protocol: efi_chainload
            path: boot():///EFI/Linux/omarchy_linux.efi
            cmdline: root=UUID=cafe rw quiet
        """
        k, m, opts = VM.parse_limine_conf(text)
        self.assertEqual(k, 'boot():///EFI/Linux/omarchy_linux.efi')
        self.assertIsNone(m)
        self.assertIn('root=UUID=cafe', opts)

        multi = """
        timeout: 5
        default_entry: 1
        /Arch Linux ARM (linux-aurora, UKI)
          protocol: efi
          path: boot():/Aurora/limine/linux-aurora/linux.efi

        /Arch Linux ARM (linux-aurora)
          protocol: linux
          path: boot():/Aurora/limine/linux-aurora/Image
          module_path: boot():/Aurora/limine/linux-aurora/initramfs.img
          cmdline: root=UUID=beef rw
        """
        k2, m2, opts2 = VM.parse_limine_conf(multi)
        self.assertEqual(k2, 'boot():/Aurora/limine/linux-aurora/linux.efi')
        self.assertIsNone(m2)
        self.assertEqual(opts2, '')

        hashed = """
        /+Omarchy
          //linux-aurora
          protocol: linux
          module_path: boot():/6d9003a0/linux-aurora/initramfs#5e8129b7deadbeef
          path: boot():/6d9003a0/linux-aurora/vmlinuz#60235b93cafebabe
          cmdline: root=UUID=12147abb rw
        """
        k3, m3, opts3 = VM.parse_limine_conf(hashed)
        self.assertEqual(k3, 'boot():/6d9003a0/linux-aurora/vmlinuz')
        self.assertEqual(m3, 'boot():/6d9003a0/linux-aurora/initramfs')
        self.assertEqual(opts3, 'root=UUID=12147abb rw')

    def test_sanitize_cmdline_for_vm(self):
        out = VM.sanitize_cmdline_for_vm(
            'root=UUID=1234 rootflags=subvol=root rw quiet splash rhgb loglevel=3',
            '1234',
        )
        self.assertNotIn('quiet', out.split())
        self.assertNotIn('splash', out.split())
        self.assertNotIn('rhgb', out.split())
        self.assertNotIn('loglevel=3', out.split())
        self.assertIn('console=tty0', out)
        self.assertIn('console=ttyAMA0,115200', out)
        self.assertIn('systemd.journald.forward_to_console=1', out)
        self.assertIn('systemd.journald.forward_to_kmsg=1', out)
        self.assertIn('systemd.log_target=kmsg', out)
        self.assertIn('systemd.status_unit_format=combined', out)
        self.assertIn('printk.devkmsg=on', out)
        self.assertIn('ignore_loglevel', out)
        self.assertIn('loglevel=6', out)
        self.assertIn('sysrq_always_enabled=1', out)

        out_extra = VM.sanitize_cmdline_for_vm(
            'root=UUID=1234 rw', '1234', extra_cmdline='systemd.default_device_timeout_sec=300'
        )
        self.assertIn('systemd.default_device_timeout_sec=300', out_extra)

    def test_should_request_powerdown_waits_for_firstboot_and_deferred_initrd(self):
        # Must wait for aurora-firstboot even when display_manager is already up
        self.assertFalse(VM.should_request_powerdown({'display_manager': 10.0, 'firstboot_start': 5.0}))
        self.assertTrue(VM.should_request_powerdown({
            'display_manager': 10.0, 'firstboot_start': 5.0, 'firstboot_done': 9.0,
        }))
        # Must wait for deferred aurora-initrd-ids rebuild (#129) before powerdown
        self.assertFalse(VM.should_request_powerdown({
            'display_manager': 10.0,
            'firstboot_start': 5.0,
            'firstboot_done': 9.0,
            'initrd_deferred': 8.5,
        }))
        self.assertTrue(VM.should_request_powerdown({
            'display_manager': 10.0,
            'firstboot_start': 5.0,
            'firstboot_done': 9.0,
            'initrd_deferred': 8.5,
            'initrd_rebuilt': 42.0,
        }))
        # Must wait for post-firstboot owners setup if started
        self.assertFalse(VM.should_request_powerdown({
            'display_manager': 10.0, 'firstboot_start': 5.0, 'firstboot_done': 9.0,
            'owners_start': 10.5,
        }))
        self.assertTrue(VM.should_request_powerdown({
            'display_manager': 10.0, 'firstboot_start': 5.0, 'firstboot_done': 9.0,
            'owners_start': 10.5, 'owners_done': 18.0,
        }))

    def test_parse_firstboot_mode_strips_ansi(self):
        self.assertEqual(
            VM.parse_firstboot_mode('\x1b[0;32maurora-firstboot[1360]: first-boot mode: text\x1b[0m\r'),
            'text',
        )
        self.assertEqual(
            VM.parse_firstboot_mode('[  101.46] aurora-firstboot[1360]: \x1b[0;1;39mfirst-boot mode: preprovisioned-disk\x1b[0m'),
            'preprovisioned-disk',
        )
        self.assertIsNone(VM.parse_firstboot_mode('unrelated log line'))

    def test_set_btrfs_super_flags_updates_crc32c(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'disk.raw'
            part_off = 4096 * 4
            buf = bytearray(part_off + VM.BTRFS_SUPER_OFFSET + 4096)
            sb_off = part_off + VM.BTRFS_SUPER_OFFSET
            buf[sb_off + 0x40:sb_off + 0x48] = b'_BHRfS_M'
            struct.pack_into('<Q', buf, sb_off + 0x38, 0x1)
            img.write_bytes(buf)

            VM.set_btrfs_super_flags(img, part_off, VM.CHANGING_FSID_V2)

            after = img.read_bytes()[sb_off:sb_off + 4096]
            flags = struct.unpack_from('<Q', after, 0x38)[0]
            self.assertEqual(flags, 0x1 | VM.CHANGING_FSID_V2)
            expected_crc = VM.crc32c(after[32:])
            stored_crc = struct.unpack_from('<I', after, 0)[0]
            self.assertEqual(stored_crc, expected_crc)

    def test_validate_debugfs_path(self):
        self.assertEqual(
            VM._validate_debugfs_path('/loader/entries/foo+1_2:3~4-5.conf'),
            '/loader/entries/foo+1_2:3~4-5.conf',
        )
        for bad in (
            'relative/path',
            '/boot/foo bar',
            '/boot/foo;rm -rf /',
            '/boot/../etc/passwd',
            '/boot/foo"bar',
            '/boot/foo\nquit',
        ):
            with self.assertRaises(ValueError):
                VM._validate_debugfs_path(bad)

    def test_download_release_repo_allowlist(self):
        with tempfile.TemporaryDirectory() as td:
            for bad in (
                'not-a-spec',
                'evil-org/debian-aurora@tag1',
                'aurora-silicon/debian-aurora@bad tag',
                'aurora-silicon/foo/bar@tag1',
            ):
                with self.assertRaises(ValueError):
                    VM.download_release(bad, td)


if __name__ == '__main__':
    unittest.main()
