import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INITRD_ROOT = ROOT / 'libexec/aurora-initrd-root'
FIRSTBOOT = ROOT / 'libexec/aurora-firstboot'
SECBOOT = ROOT / 'secboot/aurora-secboot'

IMG_BOOT_UUID = '11111111-1111-4111-8111-111111111111'
IMG_ROOT_UUID = '22222222-2222-4222-8222-222222222222'
NEW_BOOT_UUID = '33333333-3333-4333-8333-333333333333'
BOOT_PARTUUID = '44444444-4444-4444-8444-444444444444'
ROOT_PARTUUID = '55555555-5555-4555-8555-555555555555'
VOL_UUID = '66666666-6666-4666-8666-666666666666'
IMG_ESP_SERIAL = 'AAAA-BBBB'
NEW_ESP_SERIAL = 'CCCC-DDDD'


class ApfsInitrdRootTests(unittest.TestCase):
    def _layout_file(self, tmp, text):
        path = Path(tmp) / 'image-layout'
        path.write_text(text)
        return path

    def test_root_device_units_for_format2_apfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = self._layout_file(tmp, (
                f'format=2\nroot_fstype=apfs\nboot_uuid={NEW_BOOT_UUID}\n'
                f'root_partuuid={ROOT_PARTUUID}\nroot_volume_uuid={VOL_UUID}\nroot_encrypted=1\n'
            ))
            result = subprocess.run(
                [str(INITRD_ROOT), '--root-device-units', str(layout)],
                check=True, text=True, capture_output=True,
            )
            self.assertEqual(
                result.stdout.splitlines(),
                [r'dev-disk-by\x2dpartuuid-55555555\x2d5555\x2d4555\x2d8555\x2d555555555555.device'],
            )

    def test_format2_install_ids_parsing_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = self._layout_file(tmp, (
                f'format=1\nroot_uuid={IMG_ROOT_UUID}\nboot_uuid={IMG_BOOT_UUID}\nroot_subvolume=root\n'
            ))
            ids = Path(tmp) / 'install-ids'
            ids.write_text(
                f'format=2\nroot_fstype=apfs\n'
                f'image_esp_serial={IMG_ESP_SERIAL}\nesp_serial={NEW_ESP_SERIAL}\n'
                f'image_boot_uuid={IMG_BOOT_UUID}\nimage_root_uuid={IMG_ROOT_UUID}\n'
                f'boot_partuuid={BOOT_PARTUUID}\nroot_partuuid={ROOT_PARTUUID}\n'
                f'boot_uuid={NEW_BOOT_UUID}\nroot_apfs_volume_uuid={VOL_UUID}\n'
                f'root_apfs_encrypted=1\n'
            )
            env = {**os.environ, 'AURORA_IMAGE_LAYOUT': str(layout),
                   'AURORA_ENCRYPT_LIBRARY': str(ROOT / 'vendor/omarchy-mac-encrypt')}
            script = (
                f'source {INITRD_ROOT}\n'
                f'aurora_read_install_ids {ids}\n'
                'printf "%s|%s|%s|%s\\n" "$AURORA_IDS_FORMAT" "$AURORA_IDS_ROOT_FSTYPE" '
                '"$AURORA_IDS_ROOT_VOLUME_UUID" "$AURORA_IDS_ROOT_ENCRYPTED"\n'
            )
            res = subprocess.run(['bash', '-e', '-c', script], env=env, check=True, text=True, capture_output=True)
            self.assertEqual(res.stdout.strip(), f'2|apfs|{VOL_UUID}|1')

            # Reject invalid root_apfs_encrypted
            ids.write_text(ids.read_text().replace('root_apfs_encrypted=1', 'root_apfs_encrypted=yes'))
            bad = subprocess.run(['bash', '-e', '-c', script], env=env, text=True, capture_output=True)
            self.assertNotEqual(bad.returncode, 0)

    def test_rewrite_boot_file_and_fstab_for_apfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = self._layout_file(tmp, (
                f'format=1\nroot_uuid={IMG_ROOT_UUID}\nboot_uuid={IMG_BOOT_UUID}\nroot_subvolume=root\n'
            ))
            bls = Path(tmp) / 'fedora.conf'
            bls.write_text(
                f'title Fedora\n'
                f'options root=UUID={IMG_ROOT_UUID} ro rootflags=compress=zstd:1,subvol=root rhgb quiet\n'
            )
            limine = Path(tmp) / 'limine.conf'
            limine.write_text(
                f'cmdline: root=UUID={IMG_ROOT_UUID} rw rootflags=subvol=root quiet\n'
            )
            grub_stub = Path(tmp) / 'grub.cfg'
            grub_stub.write_text(f'search --no-floppy --fs-uuid --set=root {IMG_BOOT_UUID}\n')
            fstab = Path(tmp) / 'fstab'
            fstab.write_text(
                f'UUID={IMG_ROOT_UUID} / btrfs subvol=root,compress=zstd:1 0 0\n'
                f'UUID={IMG_ROOT_UUID} /home btrfs subvol=home,compress=zstd:1 0 0\n'
                f'UUID={IMG_BOOT_UUID} /boot ext4 defaults 0 2\n'
                f'UUID={IMG_ESP_SERIAL} /boot/efi vfat umask=0077 0 2\n'
            )
            env = {**os.environ, 'AURORA_IMAGE_LAYOUT': str(layout),
                   'AURORA_ENCRYPT_LIBRARY': str(ROOT / 'vendor/omarchy-mac-encrypt')}
            script = f'''
                source {INITRD_ROOT}
                AURORA_IMAGE_BOOT_UUID={IMG_BOOT_UUID}
                AURORA_IDS_BOOT_UUID={NEW_BOOT_UUID}
                AURORA_IMAGE_ROOT_UUID={IMG_ROOT_UUID}
                AURORA_IMAGE_ESP_SERIAL={IMG_ESP_SERIAL}
                ESP_UUID={NEW_ESP_SERIAL}
                rf=$(aurora_apfs_rootflags {VOL_UUID} 1)
                opts=$(aurora_apfs_mount_opts {VOL_UUID} 1)
                aurora_apfs_rewrite_boot_file {bls} {ROOT_PARTUUID} "$rf"
                aurora_apfs_rewrite_boot_file {limine} {ROOT_PARTUUID} "$rf"
                aurora_apfs_rewrite_boot_file {grub_stub} {ROOT_PARTUUID} "$rf"
                aurora_apfs_rewrite_fstab {fstab} {ROOT_PARTUUID} "$opts"
            '''
            subprocess.run(['bash', '-e', '-c', script], env=env, check=True, text=True, capture_output=True)

            bls_out = bls.read_text()
            self.assertIn(f'root=PARTUUID={ROOT_PARTUUID} rootfstype=apfs', bls_out)
            self.assertIn(f'rootflags=volume_uuid={VOL_UUID},experiment', bls_out)
            self.assertIn(' rw ', bls_out)
            self.assertNotIn(' ro ', bls_out)
            self.assertNotIn('subvol=', bls_out)
            self.assertNotIn('compress=', bls_out)

            limine_out = limine.read_text()
            self.assertIn(f'root=PARTUUID={ROOT_PARTUUID} rootfstype=apfs rw rootflags=volume_uuid={VOL_UUID},experiment quiet', limine_out)

            self.assertIn(NEW_BOOT_UUID, grub_stub.read_text())

            fstab_out = fstab.read_text()
            self.assertIn(f'PARTUUID={ROOT_PARTUUID} / apfs rw,volume_uuid={VOL_UUID},experiment 0 0', fstab_out)
            self.assertNotIn('/home', fstab_out)
            self.assertIn(f'UUID={NEW_BOOT_UUID} /boot ext4 defaults 0 2', fstab_out)
            self.assertIn(f'UUID={NEW_ESP_SERIAL} /boot/efi vfat umask=0077 0 2', fstab_out)

    def test_point_sysroot_writes_dropin_and_udev_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = self._layout_file(tmp, (
                f'format=1\nroot_uuid={IMG_ROOT_UUID}\nboot_uuid={IMG_BOOT_UUID}\nroot_subvolume=root\n'
            ))
            sysd = Path(tmp) / 'systemd'
            udev = Path(tmp) / 'udev'
            sysd.mkdir()
            cmdline = Path(tmp) / 'cmdline'
            cmdline.write_text(f'root=UUID={IMG_ROOT_UUID} ro quiet\n')
            env = {
                **os.environ,
                'AURORA_IMAGE_LAYOUT': str(layout),
                'AURORA_ENCRYPT_LIBRARY': str(ROOT / 'vendor/omarchy-mac-encrypt'),
                'OMARCHY_MAC_ENCRYPT_SYSTEMD_RUN': str(sysd),
                'OMARCHY_MAC_ENCRYPT_CMDLINE': str(cmdline),
                'AURORA_UDEV_RULES': str(udev),
            }
            script = f'''
                source {INITRD_ROOT}
                udevadm() {{ :; }}
                AURORA_IMAGE_ROOT_UUID={IMG_ROOT_UUID}
                aurora_apfs_point_sysroot /dev/nvme0n1p4 {ROOT_PARTUUID} {VOL_UUID} 1
            '''
            subprocess.run(['bash', '-e', '-c', script], env=env, check=True, text=True, capture_output=True)
            dropin = (sysd / 'sysroot.mount.d/99-aurora-apfs.conf').read_text()
            self.assertIn(f'What=/dev/disk/by-partuuid/{ROOT_PARTUUID}', dropin)
            self.assertIn('Type=apfs', dropin)
            self.assertIn(f'Options=rw,volume_uuid={VOL_UUID},experiment', dropin)
            rule = (udev / '61-aurora-apfs-image-root.rules').read_text()
            self.assertIn(f'ENV{{ID_PART_ENTRY_UUID}}=="{ROOT_PARTUUID}"', rule)
            self.assertIn(f'SYMLINK+="disk/by-uuid/{IMG_ROOT_UUID}"', rule)


class ApfsFirstbootAndSecbootTests(unittest.TestCase):
    def test_firstboot_accepts_apfs_filevault_journal_without_rekey(self):
        with tempfile.TemporaryDirectory() as tmp:
            boot = Path(tmp) / 'boot'
            (boot / 'omarchy').mkdir(parents=True)
            (boot / 'omarchy/encrypt.state').write_text(
                f'format=2\nphase=apfs-filevault\npartition={ROOT_PARTUUID}\nvolume_uuid={VOL_UUID}\n'
            )
            script_text = FIRSTBOOT.read_text()
            # Extract read_journal and disk_needs_password and test them.
            import re
            funcs = '\n'.join(
                re.search(rf'(?ms)^{name}\(\) \{{.*?^\}}$', script_text).group(0)
                for name in ('read_journal', 'disk_needs_password')
            )
            cmd = f'''set -euo pipefail
                boot_dir={boot}
                journal={boot}/omarchy/encrypt.state
                state={tmp}/state
                boot_key={boot}/omarchy/luks-key
                fail() {{ echo "FAIL:$*" >&2; exit 1; }}
                {funcs}
                read_journal
                printf "%s|%s|%s\\n" "$phase" "$partition" "$volume_uuid"
                if disk_needs_password; then echo "NEEDS_PW"; else echo "NO_PW"; fi
            '''
            res = subprocess.run(['bash', '-c', cmd], check=True, text=True, capture_output=True)
            self.assertEqual(res.stdout.splitlines(), [f'apfs-filevault|{ROOT_PARTUUID}|{VOL_UUID}', 'NO_PW'])

    def test_secboot_supports_apfs_partuuid_fstab_and_grub_cmdline(self):
        import importlib.machinery
        import importlib.util
        import sys
        from unittest import mock

        loader = importlib.machinery.SourceFileLoader('aurora_secboot_apfs', str(SECBOOT))
        spec = importlib.util.spec_from_loader('aurora_secboot_apfs', loader)
        mod = importlib.util.module_from_spec(spec)
        with mock.patch.object(sys, 'dont_write_bytecode', True):
            loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'etc/default').mkdir(parents=True)
            (root / 'etc/fstab').write_text(
                f'PARTUUID={ROOT_PARTUUID} / apfs rw,volume_uuid={VOL_UUID},experiment 0 0\n'
            )
            (root / 'etc/default/grub').write_text(
                'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\n'
            )
            sysobj = mod.System(root=str(root))
            cfg = sysobj.config()
            cmdline, warnings = mod.secure_cmdline(sysobj, cfg)
            self.assertEqual(warnings, [])
            self.assertIn(f'root=PARTUUID={ROOT_PARTUUID}', cmdline)
            self.assertIn('rw', cmdline.split())
            self.assertIn('rootfstype=apfs', cmdline)
            self.assertIn(f'rootflags=volume_uuid={VOL_UUID},experiment', cmdline)


if __name__ == '__main__':
    unittest.main()
