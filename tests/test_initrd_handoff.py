"""Boot an image install without the EFI partition handoff from Stage 1.

The handoff (/chosen/aurora,efi-system-partition) names the disk this Mac
started from. Only a conversion needs it. Every other root must boot without
it, and a fresh image must be refused loudly with nothing written.
tests/loop-conversion repeats these cases on real loop devices.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / 'libexec/aurora-initrd-root').read_text()
ADAPTER = SCRIPT[SCRIPT.index('omarchy_mac_encrypt_say() {'):
                 SCRIPT.index('if [[ ${BASH_SOURCE[0]} == "$0" ]]')]
ESP_PARTUUID = '4cec36fc-adb8-4878-a378-849037bef36e'
ROOT_UUID = '11111111-2222-4333-8444-555555555555'
ROOT_PARTUUID = '66666666-7777-4888-9999-aaaaaaaaaaaa'

# Disk tools answer from the fixture: which device nodes exist, their types,
# filesystem UUIDs and parent disks.
TOOL = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

state = json.loads(Path(os.environ['FIXTURE_STATE']).read_text())
tool, args = Path(sys.argv[0]).name, sys.argv[1:]
with open(os.environ['FIXTURE_EVENTS'], 'a') as events:
    events.write(json.dumps([tool] + args) + '\n')
device = args[-1] if args else ''
node = state['devices'].get(device)
if tool == 'udevadm':
    if args[0] == 'settle':
        sys.exit(0)
    assert args[:2] == ['wait', '--timeout=60'], args
    sys.exit(0 if node else 1)
if tool == 'blkid':
    if not node:
        sys.exit(2)
    key = args[args.index('-s') + 1]
    value = {'UUID': node.get('uuid'), 'TYPE': node.get('type'), 'PARTUUID': node.get('partuuid'),
             'UUID_SUB': node.get('uuid_sub')}[key]
    if not value:
        sys.exit(2)
    print(value)
    sys.exit(0)
if tool == 'lsblk' and args[0] == '-lnpo':
    # Every partition of one disk, as the shared-ID check lists them.
    assert args[1] == 'NAME,TYPE', args
    for name, entry in state['devices'].items():
        if entry['disk'] == Path(args[2]).name:
            print(name, 'part')
    sys.exit(0)
if tool == 'lsblk':
    print({'TYPE': 'part', 'PKNAME': node['disk'], 'PARTUUID': node.get('partuuid', '')}[args[1]])
    sys.exit(0)
if tool == 'cryptsetup':
    assert args[0] == 'isLuks', args
    sys.exit(0 if node and node.get('type') == 'crypto_LUKS' else 1)
# No splash, and nothing mounted for the cleanup to undo.
if tool in ('plymouth', 'findmnt'):
    sys.exit(1)
raise AssertionError([tool] + args)
'''

# Hardware-facing steps the fixture cannot perform, and every step that
# writes to the disk: none of those may run without the handoff.
STUBS = r'''
aurora_mount_boot_without_handoff() {
  [[ -d $FIXTURE/boot ]] || return 1
  BOOT_MNT=$FIXTURE/boot
  BOOT_MOUNTED=1
  AURORA_BOOT_DEVICE=/dev/fixture/boot
}
omarchy_mac_encrypt_resolve_root() { ROOT_DEV=/dev/fixture/root; }
omarchy_mac_encrypt_fresh_image() { echo probe >> "$FIXTURE/log"; [[ -e $FIXTURE/fresh ]]; }
omarchy_mac_encrypt_open_continue() { echo "unlock phase=$STATE_PHASE" >> "$FIXTURE/log"; }
omarchy_mac_encrypt_main() { echo "handoff main $ESP_DEVICE $ESP_UUID" >> "$FIXTURE/log"; }
for writer in write_state ensure_key require_key start shrink reencrypt finish unmount_plaintext \
    mount_esp mount_boot; do
  eval "omarchy_mac_encrypt_$writer() { echo 'WRITE $writer' >> \"\$FIXTURE/log\"; exit 99; }"
done
'''


class HandoffFixture:
    def __init__(self, temporary):
        self.dir = Path(temporary)
        self.property = self.dir / 'esp-property'
        self.devices = {
            '/dev/fixture/root': dict(type='btrfs', uuid=ROOT_UUID, partuuid=ROOT_PARTUUID, disk='nvme0n1'),
            '/dev/fixture/boot': dict(type='ext4', disk='nvme0n1'),
        }
        for name in ('udevadm', 'blkid', 'lsblk', 'cryptsetup', 'plymouth', 'findmnt'):
            tool = self.dir / 'bin' / name
            tool.parent.mkdir(exist_ok=True)
            tool.write_text(TOOL)
            tool.chmod(0o755)
        (self.dir / 'console').touch()

    def handoff(self, partuuid=ESP_PARTUUID, present=True, fs_uuid='4F4D-5801'):
        self.property.write_bytes(partuuid.encode() + b'\0')
        if present:
            self.devices[f'/dev/disk/by-partuuid/{partuuid}'] = dict(type='vfat', uuid=fs_uuid, disk='nvme0n1')

    def state(self, phase):
        (self.dir / 'boot/omarchy').mkdir(parents=True, exist_ok=True)
        partition = 'unknown' if phase == 'declined' else ROOT_PARTUUID
        (self.dir / 'boot/omarchy/encrypt.state').write_text(
            f'format=1\nphase={phase}\npartition={partition}\nluks_uuid=\n')

    def run(self):
        (self.dir / 'state.json').write_text(json.dumps(dict(devices=self.devices)))
        result = subprocess.run(['bash', '-c', f'''
            set -euo pipefail
            source "{ROOT}/vendor/omarchy-mac-encrypt"
            ROOT_PARTLABEL=AURORA_ROOT
            PROVISIONING_DIR=/var/lib/aurora/firstboot
            ROOT_SUBVOLUME=root
            AURORA_ROOT_UUID={ROOT_UUID}
            BOOT_UUID=4f4d5801-424f-4f54-8000-000000000001
            ESP_PARTUUID=""
            ESP_DEVICE=""
            AURORA_HANDOFF_PROBLEM=""
            {ADAPTER}
            {STUBS}
            aurora_root_main
            '''], env=dict(os.environ, PATH=f'{self.dir / "bin"}:{os.environ["PATH"]}',
                           FIXTURE=str(self.dir), FIXTURE_STATE=str(self.dir / 'state.json'),
                           FIXTURE_EVENTS=str(self.dir / 'events'),
                           AURORA_ESP_PROPERTY=str(self.property),
                           AURORA_KMSG=str(self.dir / 'kmsg'),
                           OMARCHY_MAC_ENCRYPT_CONSOLE=str(self.dir / 'console'),
                           OMARCHY_MAC_ENCRYPT_FAILED_FILE=str(self.dir / 'failed'),
                           OMARCHY_MAC_ENCRYPT_PROGRESS_FILE=str(self.dir / 'progress')),
            text=True, capture_output=True, timeout=30)
        log = self.dir / 'log'
        result.log = log.read_text().splitlines() if log.exists() else []
        result.failure = (self.dir / 'failed').read_text() if (self.dir / 'failed').exists() else ''
        result.kmsg = (self.dir / 'kmsg').read_text() if (self.dir / 'kmsg').exists() else ''
        result.console = (self.dir / 'console').read_text()
        return result


class NoHandoffTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return HandoffFixture(temporary.name)

    def assert_boots(self, result, message):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('no EFI partition handoff', result.stdout)
        self.assertIn(message, result.stdout)
        self.assertFalse(any(line.startswith('WRITE') for line in result.log), result.log)
        self.assertEqual((result.failure, result.kmsg, result.console), ('', '', ''))

    def assert_refused(self, result, why):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertFalse(any(line.startswith('WRITE') for line in result.log), result.log)
        self.assertNotIn('unlock', ' '.join(result.log))
        for surface in (result.stderr, result.failure, result.kmsg, result.console):
            self.assertIn(why, surface)
            self.assertIn('/chosen/aurora,efi-system-partition is missing', surface)
            self.assertIn('changed nothing', surface)
        self.assertTrue(result.kmsg.startswith('<2>aurora-root: '), result.kmsg)

    def test_declined_root_is_left_alone(self):
        # hardware-validation#129: the M4 mini's install declined encryption.
        fixture = self.fixture()
        fixture.state('declined')
        result = fixture.run()
        self.assert_boots(result, 'encryption was declined at install time; leaving the root alone')
        self.assertNotIn('probe', result.log)

    def test_plaintext_root_that_is_not_fresh_is_left_alone(self):
        for boot in (True, False):
            with self.subTest(boot_partition=boot):
                fixture = self.fixture()
                if boot:
                    (fixture.dir / 'boot').mkdir()
                result = fixture.run()
                self.assert_boots(result, 'not a fresh image; leaving the root alone')
                self.assertEqual(result.log, ['probe'])

    def test_converted_root_is_unlocked(self):
        for phase in ('configured', 'rekeyed', 'finished'):
            with self.subTest(phase=phase):
                fixture = self.fixture()
                fixture.devices['/dev/fixture/root']['type'] = 'crypto_LUKS'
                fixture.state(phase)
                result = fixture.run()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.log, [f'unlock phase={phase}'])
                self.assertEqual(result.failure, '')

    def test_luks_root_without_a_journal_is_left_to_sd_encrypt(self):
        fixture = self.fixture()
        fixture.devices['/dev/fixture/root']['type'] = 'crypto_LUKS'
        self.assert_boots(fixture.run(), 'leaving unlock to sd-encrypt')

    def test_fresh_image_is_refused_loudly_and_untouched(self):
        fixture = self.fixture()
        (fixture.dir / 'boot').mkdir()
        (fixture.dir / 'fresh').touch()
        result = fixture.run()
        self.assert_refused(result, 'This is a fresh Aurora image')
        self.assertEqual(result.log, ['probe'])
        self.assertFalse((fixture.dir / 'boot/omarchy').exists())

    def test_unfinished_conversion_is_refused(self):
        for phase, fstype in (('plaintext', 'btrfs'), ('shrunk', 'btrfs'), ('reencrypting', 'btrfs'),
                              ('reencrypting', 'crypto_LUKS'), ('encrypted', 'crypto_LUKS')):
            with self.subTest(phase=phase, fstype=fstype):
                fixture = self.fixture()
                fixture.devices['/dev/fixture/root']['type'] = fstype
                fixture.state(phase)
                result = fixture.run()
                self.assert_refused(result, f'The disk encryption stopped at phase={phase}')
                self.assertIn(f'phase={phase}', (fixture.dir / 'boot/omarchy/encrypt.state').read_text())

    def test_boot_from_another_disk_is_not_trusted(self):
        fixture = self.fixture()
        fixture.devices['/dev/fixture/root']['type'] = 'crypto_LUKS'
        fixture.devices['/dev/fixture/boot']['disk'] = 'sda'
        fixture.state('configured')
        result = fixture.run()
        self.assertEqual(result.returncode, 1)
        self.assertIn('Boot and root are on different disks', result.failure)
        self.assertEqual(result.log, [])

    def test_declined_boot_on_another_disk_is_not_trusted(self):
        # A declined install on another disk from the same image shares
        # BOOT_UUID; its state must not let a fresh root here boot unencrypted.
        fixture = self.fixture()
        fixture.devices['/dev/fixture/boot']['disk'] = 'sda'
        (fixture.dir / 'fresh').touch()
        fixture.state('declined')
        result = fixture.run()
        self.assertEqual(result.returncode, 1)
        self.assertIn('Boot and root are on different disks', result.failure)
        self.assertEqual(result.log, [])

    def test_unusable_handoff_is_treated_as_missing(self):
        for name, setup, problem in (
                ('malformed', lambda f: f.property.write_bytes(b'not-a-partuuid\0'),
                 'not a partition UUID'),
                ('absent device', lambda f: f.handoff(present=False), 'did not appear'),
                ('not FAT', lambda f: f.handoff(fs_uuid=''), 'is not a FAT EFI partition')):
            with self.subTest(handoff=name):
                fixture = self.fixture()
                setup(fixture)
                fixture.state('declined')
                result = fixture.run()
                self.assert_boots(result, 'leaving the root alone')
                self.assertIn(problem, result.stdout)
                self.assertNotIn('handoff main', ' '.join(result.log))

    def test_handoff_runs_the_conversion_state_machine_unchanged(self):
        fixture = self.fixture()
        fixture.handoff()
        fixture.state('declined')
        result = fixture.run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.log, [f'handoff main /dev/disk/by-partuuid/{ESP_PARTUUID} 4F4D-5801'])
        self.assertNotIn('no EFI partition handoff', result.stdout)

    def test_boot_is_only_read_without_the_handoff(self):
        block = SCRIPT[SCRIPT.index('# BEGIN Aurora boot without the EFI partition handoff'):
                       SCRIPT.index('# END Aurora boot without the EFI partition handoff')]
        mounts = [line.strip() for line in block.splitlines() if 'mount ' in line and 'say' not in line]
        self.assertEqual(mounts, ['if ! mount -o ro -t ext4 "$boot_device" "$BOOT_MNT"; then'])

    def test_a_refusal_still_stops_sysroot(self):
        # The conversion gate: a fresh image never boots unencrypted.
        conf = (ROOT / 'systemd/aurora-root-sysroot.conf').read_text().splitlines()
        self.assertIn('Requires=aurora-initrd-root.service', conf)



BOOT_UUID = '4f4d5801-424f-4f54-8000-000000000001'


class SharedImageIdTests(unittest.TestCase):
    """The same image installed twice on one disk shares its partition IDs.

    by-uuid then names either copy, so the conversion could read the other
    installation's Boot or encrypt its root. Both paths refuse first.
    """

    def fixture(self, handoff=True):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        fixture = HandoffFixture(temporary.name)
        fixture.devices['/dev/fixture/boot']['uuid'] = BOOT_UUID
        fixture.devices['/dev/fixture/root']['uuid_sub'] = 'aaaaaaaa-0000-4000-8000-000000000001'
        if handoff:
            fixture.handoff()
        return fixture

    def assert_refused(self, result, *named):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn('handoff main', ' '.join(result.log))
        self.assertFalse(any(line.startswith('WRITE') for line in result.log), result.log)
        self.assertNotIn('unlock', ' '.join(result.log))
        for surface in (result.stderr, result.failure, result.kmsg, result.console):
            self.assertIn('Partitions on /dev/nvme0n1 share this installation', surface)
            self.assertIn('changed nothing', surface)
            for text in named:
                self.assertIn(text, surface)

    def test_second_boot_partition_is_refused(self):
        fixture = self.fixture()
        fixture.devices['/dev/fixture/old-boot'] = dict(type='ext4', uuid=BOOT_UUID, disk='nvme0n1')
        self.assert_refused(fixture.run(), f'Boot ID {BOOT_UUID}', '/dev/fixture/boot', '/dev/fixture/old-boot')

    def test_second_efi_partition_is_refused(self):
        fixture = self.fixture()
        fixture.devices['/dev/fixture/old-esp'] = dict(type='vfat', uuid='4F4D-5801', disk='nvme0n1')
        self.assert_refused(fixture.run(), 'EFI partition ID 4F4D-5801', '/dev/fixture/old-esp',
                            f'/dev/disk/by-partuuid/{ESP_PARTUUID}')

    def test_copied_root_is_refused(self):
        fixture = self.fixture()
        fixture.devices['/dev/fixture/old-root'] = dict(
            fixture.devices['/dev/fixture/root'], partuuid='77777777-7777-4888-9999-aaaaaaaaaaaa')
        self.assert_refused(fixture.run(), f'Root ID {ROOT_UUID}', '/dev/fixture/root', '/dev/fixture/old-root')

    def test_all_three_are_named_at_once(self):
        fixture = self.fixture()
        fixture.devices['/dev/fixture/old-esp'] = dict(type='vfat', uuid='4F4D-5801', disk='nvme0n1')
        fixture.devices['/dev/fixture/old-boot'] = dict(type='ext4', uuid=BOOT_UUID, disk='nvme0n1')
        fixture.devices['/dev/fixture/old-root'] = dict(fixture.devices['/dev/fixture/root'])
        self.assert_refused(fixture.run(), 'EFI partition ID', 'Boot ID', 'Root ID')

    def test_refused_without_the_handoff_too(self):
        # A declined Boot would otherwise boot this root as it is.
        fixture = self.fixture(handoff=False)
        fixture.state('declined')
        fixture.devices['/dev/fixture/old-boot'] = dict(type='ext4', uuid=BOOT_UUID, disk='nvme0n1')
        self.assert_refused(fixture.run(), f'Boot ID {BOOT_UUID}', '/dev/fixture/old-boot')

    def test_multi_device_root_still_boots(self):
        # aurora-whole-disk claim can leave the root on two btrfs devices:
        # one file system UUID, two device UUIDs.
        fixture = self.fixture()
        fixture.devices['/dev/fixture/root2'] = dict(
            type='btrfs', uuid=ROOT_UUID, uuid_sub='aaaaaaaa-0000-4000-8000-000000000002', disk='nvme0n1')
        result = fixture.run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.log, [f'handoff main /dev/disk/by-partuuid/{ESP_PARTUUID} 4F4D-5801'])

    def test_copies_on_another_disk_are_left_to_the_disk_pin(self):
        # The conversion already pins Boot and root to the handed-off ESP's disk.
        fixture = self.fixture()
        fixture.devices['/dev/sda1'] = dict(type='vfat', uuid='4F4D-5801', disk='sda')
        fixture.devices['/dev/sda2'] = dict(type='ext4', uuid=BOOT_UUID, disk='sda')
        fixture.devices['/dev/sda3'] = dict(fixture.devices['/dev/fixture/root'], disk='sda')
        result = fixture.run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.log, [f'handoff main /dev/disk/by-partuuid/{ESP_PARTUUID} 4F4D-5801'])

    def test_one_installation_boots(self):
        result = self.fixture().run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.log, [f'handoff main /dev/disk/by-partuuid/{ESP_PARTUUID} 4F4D-5801'])


if __name__ == '__main__':
    unittest.main()
