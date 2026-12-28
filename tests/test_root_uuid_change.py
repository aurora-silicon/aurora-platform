"""Root gets this installation's UUID on first boot, on a real Btrfs image.

aurora_ids_new_root_uuid runs here against Btrfs filesystems in regular
files, with the btrfs-progs of the test host: no loop devices and no root.
The first boot must change only the superblock (btrfstune -M), finish a
change that power loss interrupted (the -M in-progress flag, and the
full-rewrite flag an earlier initramfs's btrfstune -U left behind), and say
on the splash that setup is still running.
"""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / 'libexec/aurora-initrd-root').read_text()
ADAPTER = SCRIPT[SCRIPT.index('omarchy_mac_encrypt_say() {'):
                 SCRIPT.index('if [[ ${BASH_SOURCE[0]} == "$0" ]]')]
IMAGE_ROOT = 'cd2d12a6-bf24-4ab5-864d-120ecbc9fe01'
NEW_ROOT = '02d488f6-2ad7-416b-80b5-95f3ce5226a1'
CHANGING_FSID = 1 << 35
CHANGING_FSID_V2 = 1 << 36
SUPER = 0x10000
TOOLS = ('mkfs.btrfs', 'btrfstune', 'btrfs', 'blkid')

# plymouth answers --ping and records what the splash was asked to show.
PLYMOUTH = r'''#!/bin/bash
printf '%s\n' "$*" >> "$FIXTURE/plymouth"
exit 0
'''


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def set_super_flags(image, flags):
    """Rewrite the primary superblock's flags and its crc32c checksum."""
    with open(image, 'r+b') as disk:
        disk.seek(SUPER)
        block = bytearray(disk.read(4096))
        assert block[0x40:0x48] == b'_BHRfS_M'
        struct.pack_into('<Q', block, 0x38, flags)
        block[0:32] = struct.pack('<I', crc32c(bytes(block[32:]))) + bytes(28)
        disk.seek(SUPER)
        disk.write(block)


def super_field(image, field):
    out = subprocess.run(['btrfs', 'inspect-internal', 'dump-super', str(image)],
                         capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0] == field:
            return parts[1]
    raise AssertionError(field)


@unittest.skipUnless(all(shutil.which(tool) for tool in TOOLS), 'btrfs-progs and blkid are needed')
class RootUuidChangeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        self.image = self.dir / 'root.img'
        with open(self.image, 'wb') as disk:
            disk.truncate(256 << 20)
        subprocess.run(['mkfs.btrfs', '-q', '-f', '-L', 'AURORA_ROOT', '-U', IMAGE_ROOT, str(self.image)],
                       check=True)
        bin_dir = self.dir / 'bin'
        bin_dir.mkdir()
        (bin_dir / 'plymouth').write_text(PLYMOUTH)
        (bin_dir / 'plymouth').chmod(0o755)

    def run_change(self, extra=''):
        result = subprocess.run(['bash', '-c', f'''
            set -euo pipefail
            source "{ROOT}/vendor/omarchy-mac-encrypt"
            {ADAPTER}
            AURORA_IMAGE_ROOT_UUID={IMAGE_ROOT}
            AURORA_IDS_ROOT_UUID={NEW_ROOT}
            {extra}
            aurora_ids_new_root_uuid "{self.image}"
            '''], env=dict(os.environ, PATH=f'{self.dir / "bin"}:{os.environ["PATH"]}',
                           FIXTURE=str(self.dir),
                           AURORA_SPLASH_MESSAGE=str(self.dir / 'splash-message'),
                           AURORA_KMSG=str(self.dir / 'kmsg'),
                           OMARCHY_MAC_ENCRYPT_CONSOLE=str(self.dir / 'console'),
                           OMARCHY_MAC_ENCRYPT_FAILED_FILE=str(self.dir / 'failed')),
            text=True, capture_output=True, timeout=120)
        result.splash = (self.dir / 'plymouth').read_text() if (self.dir / 'plymouth').exists() else ''
        return result

    def assert_changed(self):
        self.assertEqual(super_field(self.image, 'fsid'), NEW_ROOT)
        self.assertEqual(int(super_field(self.image, 'flags'), 16) & (CHANGING_FSID | CHANGING_FSID_V2), 0)
        blkid = subprocess.run(['blkid', '-p', '-s', 'UUID', '-o', 'value', str(self.image)],
                               capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(blkid, NEW_ROOT)
        check = subprocess.run(['btrfs', 'check', '--readonly', str(self.image)], capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_first_boot_changes_only_the_superblock(self):
        before = self.image.read_bytes()
        started = time.monotonic()
        result = self.run_change()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(time.monotonic() - started, 30)
        self.assert_changed()
        # The tree blocks keep the image's fsid as the metadata UUID.
        self.assertEqual(super_field(self.image, 'metadata_uuid'), IMAGE_ROOT)
        after = self.image.read_bytes()
        changed = {offset // 4096 for offset in range(0, len(before), 4096)
                   if before[offset:offset + 4096] != after[offset:offset + 4096]}
        # Only superblock copies and the two small commits change, never a
        # pass over every tree block.
        self.assertLess(len(changed), 64, sorted(changed))

    def test_a_second_boot_changes_nothing(self):
        self.assertEqual(self.run_change().returncode, 0)
        before = self.image.read_bytes()
        result = self.run_change()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.image.read_bytes(), before)

    def test_interrupted_metadata_uuid_change_is_finished(self):
        # A power cut between -M's two commits: in-progress flag, image fsid.
        set_super_flags(self.image, int(super_field(self.image, 'flags'), 16) | CHANGING_FSID_V2)
        result = self.run_change()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_changed()
        self.assertEqual(super_field(self.image, 'metadata_uuid'), IMAGE_ROOT)

    def test_interrupted_full_rewrite_from_an_earlier_initramfs_is_finished(self):
        # Kill btrfstune -U while it rewrites the tree blocks, as a power cut
        # during an earlier initramfs's first boot did on a J616s.
        log = self.dir / 'tune.log'
        with open(log, 'w') as out:
            tune = subprocess.Popen(['stdbuf', '-oL', 'btrfstune', '-f', '-U', NEW_ROOT, str(self.image)],
                                    stdout=out, stderr=subprocess.STDOUT)
            while tune.poll() is None and 'Change fsid in extent tree' not in log.read_text():
                pass
            tune.kill()
            tune.wait()
        flags = int(super_field(self.image, 'flags'), 16)
        if not flags & CHANGING_FSID:
            # btrfstune finished first: leave the flag as the power cut did.
            set_super_flags(self.image, flags | CHANGING_FSID)
        self.assertEqual(super_field(self.image, 'fsid'), NEW_ROOT)
        result = self.run_change()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_changed()
        self.assertIn('display-message --text=Finishing first-time setup', result.splash)
        self.assertIn("Don't turn off your Mac.", result.splash)

    def test_another_installations_root_is_refused(self):
        other = 'aaaaaaaa-0000-4000-8000-000000000003'
        subprocess.run(['btrfstune', '-M', other, str(self.image)], check=True, capture_output=True)
        before = self.image.read_bytes()
        result = self.run_change()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('neither the image', (self.dir / 'failed').read_text())
        self.assertEqual(self.image.read_bytes(), before)

    def test_unfinished_rewrite_to_another_uuid_is_refused(self):
        set_super_flags(self.image, int(super_field(self.image, 'flags'), 16) | CHANGING_FSID)
        result = self.run_change()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not this installation's", (self.dir / 'failed').read_text())

    def test_setup_message_is_shown_and_cleared(self):
        result = self.run_change('''
            aurora_splash_message "$AURORA_SETUP_MESSAGE"
            trap aurora_splash_clear EXIT
        ''')
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.splash.splitlines()
        shown = [line for line in lines if line.startswith('display-message')]
        hidden = [line for line in lines if line.startswith('hide-message')]
        self.assertEqual(shown, ["display-message --text=Finishing first-time setup... This can take a few "
                                 "minutes. Don't turn off your Mac."])
        self.assertEqual([line.replace('hide-', 'display-', 1) for line in hidden], shown)
        self.assertFalse((self.dir / 'splash-message').exists())


if __name__ == '__main__':
    unittest.main()
