"""Boot an image install without the EFI partition handoff from Stage 1.

The handoff (/chosen/aurora,efi-system-partition) names the disk this Mac
started from. Only a conversion needs it. Every other root must boot without
it, and a fresh image must be refused loudly with nothing written.
tests/loop-conversion repeats these cases on real loop devices.
"""
import json
import os
from pathlib import Path
import runpy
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
                           OMARCHY_MAC_ENCRYPT_PROGRESS_FILE=str(self.dir / 'progress'),
                           **getattr(self, 'env', {})),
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


class PerInstallIDTests(unittest.TestCase):
    """aurora/install-ids gives an installation its own IDs on first boot.

    The real filesystem steps run in tests/loop-install-ids; these cover the
    decisions made before any of them.
    """
    IMAGE_BOOT = 'bbbbbbbb-0000-4000-8000-000000000001'
    IMAGE_ROOT = 'bbbbbbbb-0000-4000-8000-000000000002'
    IDS = ('format=1\nimage_esp_serial=1FE0-7AA4\nesp_serial={esp}\nimage_boot_uuid={image_boot}\n'
           'image_root_uuid={image_root}\nboot_partuuid=cccccccc-0000-4000-8000-000000000001\n'
           'root_partuuid=cccccccc-0000-4000-8000-000000000002\nboot_uuid={boot}\nroot_uuid={root}\n')

    def ids(self, esp='4F4D-5801', **values):
        return self.IDS.format(esp=esp, image_boot=self.IMAGE_BOOT, image_root=self.IMAGE_ROOT, **values)

    def fixture(self, text):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        fixture = HandoffFixture(temporary.name)
        fixture.handoff()
        esp = fixture.dir / 'esp'
        (esp / 'aurora').mkdir(parents=True)
        (esp / 'aurora/install-ids').write_text(text)
        fixture.env = dict(AURORA_IDS_ESP_DIR=str(esp))
        return fixture

    def test_rewrite_uses_the_installed_marker_and_filesystem_id_spelling(self):
        boot = 'abcdef01-0000-4000-8000-000000000001'
        root = 'fedcba02-0000-4000-8000-000000000002'
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'grub.cfg'
            def references(b, r, esp):
                return f'test -f /grub/aurora-boot-{b}\nroot=UUID={r} esp=UUID={esp}\n'
            cfg.write_text(references(self.IMAGE_BOOT.upper(), self.IMAGE_ROOT.upper(), '1fe0-7aa4')
                           + references(self.IMAGE_BOOT.capitalize(), self.IMAGE_ROOT.capitalize(), '1Fe0-7Aa4'))
            subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                source "{ROOT}/vendor/omarchy-mac-encrypt"
                {ADAPTER}
                sync() {{ :; }}
                omarchy_mac_encrypt_say() {{ :; }}
                AURORA_IMAGE_ESP_SERIAL=1FE0-7AA4 ESP_UUID=4F4D-5801
                AURORA_IMAGE_BOOT_UUID={self.IMAGE_BOOT} AURORA_IMAGE_ROOT_UUID={self.IMAGE_ROOT}
                AURORA_IDS_BOOT_UUID={boot} AURORA_IDS_ROOT_UUID={root}
                aurora_ids_rewrite_file "$1"
            """, 'rewrite', str(cfg)], check=True, timeout=10)
            self.assertEqual(cfg.read_text(), references(boot, root, '4F4D-5801') * 2)

    def test_only_this_installations_complete_marker_skips_the_rewrite(self):
        expected = f'boot_uuid={ROOT_PARTUUID}\nroot_uuid={ROOT_UUID}\n'
        for case in ('valid', 'empty', 'truncated', 'extra', 'foreign', 'directory', 'link', 'parent'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                marker = base / 'boot/aurora/install-ids.applied'
                marker.parent.mkdir(parents=True)
                if case == 'directory':
                    marker.mkdir()
                elif case == 'link':
                    (base / 'other').write_text(expected)
                    marker.symlink_to(base / 'other')
                elif case == 'parent':
                    marker.parent.rename(base / 'other')
                    marker.parent.symlink_to(base / 'other')
                    marker.write_text(expected)
                else:
                    marker.write_text({'empty': '', 'truncated': expected[:-1], 'extra': expected + '\n',
                                       'foreign': expected.replace(ROOT_UUID, self.IMAGE_ROOT)}.get(case, expected))
                result = subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    source "{ROOT}/vendor/omarchy-mac-encrypt"
                    {ADAPTER.replace('/run/aurora-root/ids', '$FIXTURE')}
                    mount() {{ :; }}
                    umount() {{ :; }}
                    omarchy_mac_encrypt_fstype() {{ echo crypto_LUKS; }}
                    omarchy_mac_encrypt_fail() {{ echo "$*" >&2; exit 1; }}
                    ESP_DEVICE=esp
                    AURORA_IDS_BOOT_UUID={ROOT_PARTUUID}
                    AURORA_IDS_ROOT_UUID={ROOT_UUID}
                    aurora_ids_rewrite boot root
                """], env=dict(os.environ, FIXTURE=tmp), text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0 if case == 'valid' else 1, result.stderr)
                if case != 'valid':
                    self.assertIn('completion marker', result.stderr)

    def test_boot_uuid_change_requires_mounted_boot_and_readback(self):
        for fault, events in [
            ('already', ''), ('foreign', ''), ('seedless', ''), ('check', ''),
            ('mount', 'mount'), ('write', 'mount write unmount'),
            ('unmount', 'mount write unmount'), ('unchanged', 'mount write unmount'),
            ('none', 'mount write unmount'),
        ]:
            with self.subTest(fault=fault):
                result = subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    {ADAPTER}
                    aurora_ids_fail() {{ exit 72; }}
                    omarchy_mac_encrypt_say() {{ :; }}
                    AURORA_IMAGE_BOOT_UUID={self.IMAGE_BOOT}
                    AURORA_IDS_BOOT_UUID={ROOT_PARTUUID}
                    current_id=$AURORA_IMAGE_BOOT_UUID
                    if [[ $FAULT == already ]]; then current_id=$AURORA_IDS_BOOT_UUID; fi
                    if [[ $FAULT == foreign ]]; then current_id=foreign; fi
                    blkid() {{ echo "$current_id"; }}
                    e2fsck() {{ [[ $FAULT != check ]] || return 4; }}
                    mount() {{ echo mount; [[ $FAULT != mount ]]; }}
                    umount() {{ echo unmount; [[ $FAULT != unmount ]]; }}
                    tune2fs() {{
                        if [[ $1 == -l ]]; then
                            echo "Filesystem features: metadata_csum"
                            if [[ $FAULT != seedless ]]; then echo "Filesystem features: metadata_csum_seed"; fi
                            return 0
                        fi
                        echo write
                        [[ $FAULT != write ]] || return 1
                        if [[ $FAULT != unchanged ]]; then current_id=$2; fi
                    }}
                    aurora_ids_new_boot_uuid boot
                """], env=dict(os.environ, FAULT=fault), capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode == 0, fault in ('none', 'already'), result.stderr)
                self.assertEqual(result.stdout.split(), events.split())

    def test_failed_config_scan_or_read_never_marks_the_rewrite_complete(self):
        for failure in ('find', 'grep', 'directory', 'symlink', 'missing', 'resumed', 'partial', 'stale', 'none'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                (base / 'root/etc').mkdir(parents=True)
                (base / 'esp/aurora').mkdir(parents=True)
                if failure == 'stale':
                    (base / f'esp/aurora/grub-{self.IMAGE_BOOT}.env').write_text('wrong installation')
                fstab = base / 'root/etc/fstab'
                fstab.write_text(f'UUID={self.IMAGE_BOOT} /boot ext4 defaults 0 2\n')
                stubs = []
                for grub in ('grub', 'grub2'):
                    boot = base / 'boot' / grub
                    boot.mkdir(parents=True)
                    (boot / f'aurora-boot-{self.IMAGE_BOOT}').touch()
                    stub = base / 'esp/EFI' / grub / 'grub.cfg'
                    stub.parent.mkdir(parents=True)
                    stub.write_text(f'test -f /{grub}/aurora-boot-{self.IMAGE_BOOT}\n')
                    destination = boot / f'aurora-boot-{ROOT_PARTUUID}'
                    if failure == 'directory':
                        destination.mkdir()
                    elif failure == 'symlink':
                        destination.symlink_to(boot / f'aurora-boot-{self.IMAGE_BOOT}')
                    elif failure in ('missing', 'resumed') and grub == 'grub2':
                        (boot / f'aurora-boot-{self.IMAGE_BOOT}').unlink()
                        if failure == 'resumed':
                            destination.touch()
                            stub.write_text(f'test -f /{grub}/aurora-boot-{ROOT_PARTUUID}\n')
                    stubs.append(stub)
                # Exercise the real rewrite and marker publication with directories
                # standing in for mounted partitions. Optional config dirs are absent.
                result = subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    source "{ROOT}/vendor/omarchy-mac-encrypt"
                    {ADAPTER.replace('/run/aurora-root/ids', '$FIXTURE')}
                    mount() {{ :; }}
                    umount() {{ :; }}
                    sync() {{ :; }}
                    omarchy_mac_encrypt_fstype() {{ echo btrfs; }}
                    aurora_ids_new_root_uuid() {{ :; }}
                    omarchy_mac_encrypt_fail() {{ echo "$*" >&2; exit 1; }}
                    mv() {{
                        command mv "$@"
                        if [[ $FAILURE == partial && ${{!#}} == "$FIXTURE"/esp/*/grub.cfg ]]; then exit 73; fi
                    }}
                    find() {{
                        if [[ $FAILURE == find && $1 == "$FIXTURE/root/etc" ]]; then return 1; fi
                        command find "$@"
                    }}
                    grep() {{
                        if [[ $FAILURE == grep ]]; then return 2; fi
                        command grep "$@"
                    }}
                    ESP_DEVICE=esp ESP_UUID=4F4D-5801
                    AURORA_IMAGE_ESP_SERIAL=1FE0-7AA4
                    AURORA_IMAGE_BOOT_UUID={self.IMAGE_BOOT}
                    AURORA_IMAGE_ROOT_UUID={self.IMAGE_ROOT}
                    AURORA_IDS_BOOT_UUID={ROOT_PARTUUID}
                    AURORA_IDS_ROOT_UUID={ROOT_UUID}
                    aurora_ids_rewrite boot root
                """], env=dict(os.environ, FIXTURE=tmp, FAILURE=failure),
                    text=True, capture_output=True, timeout=10)
                success = failure in ('none', 'resumed')
                self.assertEqual(result.returncode == 0, success, result.stderr)
                self.assertEqual((base / 'boot/aurora/install-ids.applied').exists(), success)
                if failure == 'partial':
                    self.assertEqual(result.returncode, 73, result.stderr)
                    self.assertEqual(sum(ROOT_PARTUUID in stub.read_text() for stub in stubs), 1)
                if failure in ('missing', 'stale'):
                    self.assertIn('missing GRUB Boot marker' if failure == 'missing' else 'stale GRUB', result.stderr)
                    self.assertTrue(all(self.IMAGE_BOOT in stub.read_text() for stub in stubs))
                    self.assertIn(self.IMAGE_BOOT, fstab.read_text())
                    continue
                for stub in stubs:
                    target = stub.read_text().split()[-1].lstrip('/')
                    self.assertTrue((base / 'boot' / target).is_file(), target)
                self.assertIn(ROOT_PARTUUID if success else self.IMAGE_BOOT, fstab.read_text())

    def test_grub_reaches_own_initramfs_through_interrupted_conversion(self):
        grub = runpy.run_path(str(ROOT / 'images/harden-grub.py'))
        env_name = f'aurora/grub-{self.IMAGE_BOOT}.env'
        for directory, generate in (('grub', grub['arch_stub']), ('grub2', grub['fedora_stub'])):
            with self.subTest(directory=directory), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                (base / 'root/etc').mkdir(parents=True)
                (base / 'esp/aurora').mkdir(parents=True)
                (base / 'esp/aurora/install-ids').write_text(self.ids(boot=ROOT_PARTUUID, root=ROOT_UUID))
                boot = base / 'boot' / directory
                boot.mkdir(parents=True)
                (boot / f'aurora-boot-{self.IMAGE_BOOT}').touch()
                (base / 'boot/initrd.img').touch()
                (base / 'uuid').write_text(self.IMAGE_BOOT)
                main = boot / 'grub.cfg'
                main.write_text(grub['harden_main'](
                    f'search --fs-uuid --set=root {self.IMAGE_BOOT}\ninitrd /initrd.img\n',
                    '1FE0-7AA4', self.IMAGE_BOOT))
                stubs = [base / 'esp/EFI' / vendor / 'grub.cfg' for vendor in ('BOOT', 'vendor')]
                for stub in stubs:
                    stub.parent.mkdir(parents=True)
                    stub.write_text(generate(self.IMAGE_BOOT, '/' + directory))

                # Each retry sees the preceding writes. The second copy in an
                # earlier GPT slot still has the original marker and UUID.
                for stop in ('root', 'first-stub', 'retired', 'ext4', 'done'):
                    result = subprocess.run(['bash', '-c', f"""
                        set -euo pipefail
                        source "{ROOT}/vendor/omarchy-mac-encrypt"
                        {ADAPTER.replace('/run/aurora-root/ids', '$FIXTURE')}
                        mount() {{ :; }}
                        umount() {{ :; }}
                        sync() {{ :; }}
                        udevadm() {{ :; }}
                        aurora_ids_partition() {{ echo "$2"; }}
                        blkid() {{ cat "$FIXTURE/uuid"; }}
                        e2fsck() {{ :; }}
                        tune2fs() {{
                            if [[ $1 == -l ]]; then echo 'Filesystem features: metadata_csum_seed'; return; fi
                            if [[ $STOP == ext4 ]]; then exit 73; fi
                            echo "$2" > "$FIXTURE/uuid"
                        }}
                        aurora_ids_new_root_uuid() {{ if [[ $STOP == root ]]; then exit 73; fi; }}
                        aurora_ids_alias_root() {{ :; }}
                        omarchy_mac_encrypt_fstype() {{ echo btrfs; }}
                        omarchy_mac_encrypt_fail() {{ echo "$*" >&2; exit 1; }}
                        mv() {{
                            command mv "$@"
                            if [[ $STOP == first-stub && ${{!#}} == */grub.cfg ]]; then exit 73; fi
                        }}
                        rm() {{
                            command rm "$@"
                            if [[ $STOP == retired && ${{!#}} == */aurora-boot-$AURORA_IMAGE_BOOT_UUID ]]; then exit 73; fi
                        }}
                        AURORA_IDS_ESP_DIR=$FIXTURE/esp AURORA_IDS_RUNTIME_FILE=$FIXTURE/runtime-install-ids ESP_DEVICE=esp ESP_UUID=4F4D-5801
                        BOOT_UUID={self.IMAGE_BOOT} AURORA_ROOT_UUID={self.IMAGE_ROOT}
                        aurora_install_ids
                    """], env=dict(os.environ, FIXTURE=tmp, STOP=stop), text=True, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, 0 if stop == 'done' else 73, (stop, result.stderr))
                    self.assertEqual((base / 'uuid').read_text().strip(),
                                     ROOT_PARTUUID if stop == 'done' else self.IMAGE_BOOT)
                    env = base / 'esp' / env_name
                    self.assertEqual(env.exists(), stop in ('root', 'first-stub'))
                    if env.exists():
                        block = f'# GRUB Environment Block\naurora_install_boot={ROOT_PARTUUID}\n'
                        self.assertEqual(env.read_bytes(), block.ljust(1024, '#').encode())
                    expected = {'root': 0, 'first-stub': 1}.get(stop, 2)
                    self.assertEqual(sum(ROOT_PARTUUID in stub.read_text() for stub in stubs), expected)
                    for stub in stubs:
                        self.check_grub_handoff(base, stub.read_text(), main.read_text())
                    if stop == 'root':
                        # Even if only the peer still has the image marker,
                        # a damaged handoff cannot make it the recovery disk.
                        original = env.read_bytes()
                        env.write_text('aurora_install_boot=bad-id\n')
                        old_marker = boot / f'aurora-boot-{self.IMAGE_BOOT}'
                        old_marker.unlink()
                        self.check_grub_handoff(base, stubs[0].read_text(), main.read_text(), reachable=False)
                        old_marker.touch()
                        env.write_bytes(original)

    def check_grub_handoff(self, base, stub, main, reachable=True):
        # Execute the generated discovery and main root assignment with GRUB
        # filesystem commands backed by the fixture. Never search by UUID.
        self.assertNotIn('--fs-uuid', stub + main)
        script = r"""
            aurora_disk=hd0 aurora_esp=hd0,gpt1
            set() { export "$1"; }
            test() {
                case $2 in
                    "(hd0,gpt1)"*) [[ -f esp/${2#*)} ]] ;;
                    "(hd0,gpt4)"*) [[ $2 == */aurora-boot-"$IMAGE" ]] ;;
                    "(hd0,gpt128)"*) [[ -f boot/${2#*)} ]] ;;
                    *) return 1 ;;
                esac
            }
            load_env() {
                [[ $1 == "--file=(hd0,gpt1)"* && $2 == aurora_install_boot ]]
                aurora_install_boot=$(sed -n 's/^aurora_install_boot=//p' "esp/${1#*)}")
            }
            regexp() { [[ $2 =~ $1 ]]; }
            initrd() { [[ $root == hd0,gpt128 && -f boot/$1 ]]; }
        """ + stub[stub.index('set aurora_boot='):stub.index('  set prefix=')] + 'else exit 1; fi\n'
        script += '[[ $root == hd0,gpt128 ]] || exit 2\nroot=\n' + main[main.index('set root='):]
        result = subprocess.run(['bash', '-ec', script], cwd=base, env=dict(os.environ, IMAGE=self.IMAGE_BOOT),
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0 if reachable else 1, result.stdout + result.stderr)

    def test_an_initramfs_that_knows_this_installations_ids_changes_nothing(self):
        result = self.fixture(self.ids(boot='4f4d5801-424f-4f54-8000-000000000001', root=ROOT_UUID)).run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.log, [f'handoff main /dev/disk/by-partuuid/{ESP_PARTUUID} 4F4D-5801'])

    def test_a_file_left_by_another_image_is_ignored(self):
        result = self.fixture(self.ids(boot='dddddddd-0000-4000-8000-000000000001',
                                       root='dddddddd-0000-4000-8000-000000000002')).run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("names another image's IDs", result.stdout + result.stderr)
        self.assertEqual(result.log, [f'handoff main /dev/disk/by-partuuid/{ESP_PARTUUID} 4F4D-5801'])

    def test_a_file_written_for_another_efi_partition_is_ignored(self):
        # Checked first: its partition UUIDs may name another installation's.
        result = self.fixture(self.ids(esp='0A0B-0C0D', boot='dddddddd-0000-4000-8000-000000000001',
                                       root='dddddddd-0000-4000-8000-000000000002')).run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('written for another EFI partition', result.stdout + result.stderr)
        self.assertEqual(result.log, [f'handoff main /dev/disk/by-partuuid/{ESP_PARTUUID} 4F4D-5801'])

    def test_duplicate_install_ids_stop_before_handoff(self):
        text = self.ids(boot='4f4d5801-424f-4f54-8000-000000000001', root=ROOT_UUID)
        for line in text.splitlines():
            key = line.split('=', 1)[0]
            with self.subTest(key=key):
                result = self.fixture(f'{key}=conflicting\n' + text).run()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f'repeated {key}', result.failure)
                self.assertNotIn('handoff main', ' '.join(result.log))

    def test_a_malformed_file_stops_before_any_change(self):
        for text in ('format=2\n',
                     self.ids(boot=self.IMAGE_BOOT, root='dddddddd-0000-4000-8000-000000000002'),
                     self.ids(boot='not-a-uuid', root='dddddddd-0000-4000-8000-000000000002'),
                     self.ids(esp='1FE0-7AA4', boot='dddddddd-0000-4000-8000-000000000001',
                              root='dddddddd-0000-4000-8000-000000000002'),
                     self.ids(boot='dddddddd-0000-4000-8000-000000000001',
                              root='dddddddd-0000-4000-8000-000000000002').replace('esp_serial=4F4D-5801\n', '')):
            with self.subTest(text=text):
                result = self.fixture(text).run()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("own partition IDs could not be set up", result.failure)
                self.assertNotIn('handoff main', ' '.join(result.log))


    def test_runtime_mapping_and_static_sysroot_redirect(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / 'esp/aurora').mkdir(parents=True)
            (base / 'esp/aurora/install-ids').write_text(self.ids(boot=ROOT_PARTUUID, root=ROOT_UUID))
            (base / 'systemd').mkdir()
            sysroot = base / 'sysroot.mount'
            sysroot.write_text(f'[Mount]\nWhat=/dev/disk/by-uuid/{self.IMAGE_ROOT}\nWhere=/sysroot\n')
            runtime_file = base / 'run/install-ids'

            # Plaintext boot with updated cmdline (Boot 2 before rebuild):
            # runtime mapping is published and static sysroot.mount is redirected.
            result = subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                source "{ROOT}/vendor/omarchy-mac-encrypt"
                {ADAPTER.replace('/run/aurora-root/ids', '$FIXTURE')}
                udevadm() {{ :; }}
                aurora_ids_partition() {{ echo "$2"; }}
                aurora_ids_check_boot_uuid() {{ echo "{ROOT_PARTUUID}"; }}
                aurora_ids_rewrite() {{ :; }}
                aurora_ids_new_boot_uuid() {{ :; }}
                AURORA_IDS_ESP_DIR=$FIXTURE/esp
                AURORA_IDS_RUNTIME_FILE={runtime_file}
                AURORA_SYSROOT_MOUNT={sysroot}
                OMARCHY_MAC_ENCRYPT_SYSTEMD_RUN=$FIXTURE/systemd
                OMARCHY_MAC_ENCRYPT_CMDLINE=$FIXTURE/cmdline
                printf 'root=UUID={ROOT_UUID}\n' > "$FIXTURE/cmdline"
                ESP_DEVICE=esp ESP_UUID=4F4D-5801
                BOOT_UUID={self.IMAGE_BOOT} AURORA_ROOT_UUID={self.IMAGE_ROOT}
                aurora_install_ids
                aurora_ids_point_sysroot
            """], env=dict(os.environ, FIXTURE=tmp), text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(runtime_file.read_text(), (
                f'format=1\n'
                f'image_esp_serial=1FE0-7AA4\n'
                f'image_boot_uuid={self.IMAGE_BOOT}\n'
                f'image_root_uuid={self.IMAGE_ROOT}\n'
                f'esp_serial=4F4D-5801\n'
                f'boot_uuid={ROOT_PARTUUID}\n'
                f'root_uuid={ROOT_UUID}\n'
                'boot_partuuid=cccccccc-0000-4000-8000-000000000001\n'
                'root_partuuid=cccccccc-0000-4000-8000-000000000002\n'
            ))
            dropin = base / 'systemd/sysroot.mount.d/aurora-install-ids.conf'
            self.assertTrue(dropin.is_file())
            self.assertIn(f'What=/dev/disk/by-uuid/{ROOT_UUID}\n', dropin.read_text())

            # When omarchy-mac-encrypt already redirected sysroot.mount to
            # /dev/mapper/root, aurora_ids_point_sysroot leaves it untouched.
            dropin.unlink()
            (base / 'systemd/sysroot.mount.d/omarchy-mac-encrypt.conf').write_text('[Mount]\nWhat=/dev/mapper/root\n')
            result2 = subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                source "{ROOT}/vendor/omarchy-mac-encrypt"
                {ADAPTER.replace('/run/aurora-root/ids', '$FIXTURE')}
                AURORA_IDS_REMAPPED=1
                AURORA_IMAGE_ROOT_UUID={self.IMAGE_ROOT}
                AURORA_IDS_ROOT_UUID={ROOT_UUID}
                AURORA_SYSROOT_MOUNT={sysroot}
                OMARCHY_MAC_ENCRYPT_SYSTEMD_RUN=$FIXTURE/systemd
                aurora_ids_point_sysroot
            """], env=dict(os.environ, FIXTURE=tmp), text=True, capture_output=True, timeout=10)
            self.assertEqual(result2.returncode, 0, result2.stderr)
            self.assertFalse(dropin.exists())

    def test_rebuilt_initramfs_writes_no_runtime_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runtime_file = base / 'run/install-ids'
            f = self.fixture(self.ids(boot='4f4d5801-424f-4f54-8000-000000000001', root=ROOT_UUID))
            f.env['AURORA_IDS_RUNTIME_FILE'] = str(runtime_file)
            result = f.run()
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse(runtime_file.exists())


if __name__ == '__main__':
    unittest.main()
