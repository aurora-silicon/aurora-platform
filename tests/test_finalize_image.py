from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FINALIZE = ROOT / 'images/finalize-image'


def gnu_install():
    try:
        result = subprocess.run(['install', '--version'], capture_output=True, text=True)
    except OSError:
        return False
    return 'GNU' in result.stdout


def stage1_block():
    """The finalizer's Stage 1 step: from stage1.bin up to the Stage 2 preparation."""
    text = FINALIZE.read_text()
    start = text.index('install -Dm644 "$scratch/root/usr/share/aura/stage1/aura-raw.bin"')
    return text[start:text.index('# BEGIN stage2 aura\n', start)]


@unittest.skipUnless(gnu_install(), 'GNU install is required')
class Stage1Tests(unittest.TestCase):
    def run_block(self, files):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage1 = root / 'scratch/root/usr/share/aura/stage1'
            stage1.mkdir(parents=True)
            for name, data in files.items():
                (stage1 / name).write_bytes(data)
            output = root / 'output'
            (output / 'esp').mkdir(parents=True)
            script = 'set -euo pipefail\nscratch=$1\noutput=$2\n' + stage1_block()
            result = subprocess.run(['bash', '-c', script, 'finalize', str(root / 'scratch'), str(output)],
                                    capture_output=True, text=True)
            esp = {path.name: path.read_bytes() for path in (output / 'esp/aurora').iterdir()} \
                if (output / 'esp/aurora').is_dir() else {}
            return result, esp

    def test_both_stage1_forms_reach_the_esp(self):
        result, esp = self.run_block({'aura-raw.bin': b'raw', 'aura-boot.macho': b'macho'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(esp, {'stage1.bin': b'raw', 'stage1.macho': b'macho'})
        self.assertEqual(result.stderr, '')

    def test_an_aura_without_the_macho_form_warns_and_keeps_stage1_bin(self):
        result, esp = self.run_block({'aura-raw.bin': b'raw'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(esp, {'stage1.bin': b'raw'})
        self.assertIn('Warning: no /usr/share/aura/stage1/aura-boot.macho', result.stderr)

    def test_the_secure_stage1_object_reaches_the_esp_beside_the_common_one(self):
        result, esp = self.run_block({'aura-raw.bin': b'raw', 'aura-boot.macho': b'macho',
                                      'aura-secure-boot.macho': b'secure'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(esp, {'stage1.bin': b'raw', 'stage1.macho': b'macho', 'stage1-secure.macho': b'secure'})
        # The installer needs the common object to copy this install's configuration from.
        result, esp = self.run_block({'aura-raw.bin': b'raw', 'aura-secure-boot.macho': b'secure'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(esp, {'stage1.bin': b'raw'})

    def test_stage1_bin_is_still_required(self):
        result, _ = self.run_block({'aura-boot.macho': b'macho'})
        self.assertNotEqual(result.returncode, 0)


def image_record_block():
    """The finalizer's image.json writer."""
    text = FINALIZE.read_text()
    start = text.index("<<'PY'\n") + len("<<'PY'\n")
    return text[start:text.index('\nPY\n', start)]


class ImageRecordTests(unittest.TestCase):
    def write_record(self, profile, distribution):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            for name in ('boot.img', 'root.img'):
                (output / name).write_bytes(name.encode())
            subprocess.run(['python3', '-c', image_record_block(), str(output), profile, 'r-uuid', 'b-uuid',
                            'ABCD-1234', '536870912', distribution], check=True)
            import json
            return json.loads((output / 'image.json').read_text())

    def test_each_distribution_names_its_own_layout(self):
        for profile, distribution, layout in (('fedora-kde', 'fedora', 'fedora-btrfs-v1'),
                                              ('arch-gnome', 'arch', 'alarm-btrfs-v1'),
                                              ('debian-minimal', 'debian', 'debian-btrfs-v1'),
                                              ('ubuntu-gnome', 'ubuntu', 'ubuntu-btrfs-v1'),
                                              ('gentoo-gnome', 'gentoo', 'gentoo-btrfs-v1')):
            record = self.write_record(profile, distribution)
            self.assertEqual(record['layout_kind'], layout)
            self.assertEqual(record['installation_profile'], profile)
            self.assertEqual(record['root_subvolume'], 'root')
            self.assertEqual(record['efi_volume_id'], 'ABCD1234')
            self.assertEqual(record['install_ids'], 0)

    def test_per_install_ids_are_recorded_only_when_the_initramfs_applies_them(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            for name in ('boot.img', 'root.img'):
                (output / name).write_bytes(name.encode())
            subprocess.run(['python3', '-c', image_record_block(), str(output), 'arch-kde', 'r-uuid', 'b-uuid',
                            'ABCD-1234', '536870912', 'arch', '1'], check=True)
            import json
            self.assertEqual(json.loads((output / 'image.json').read_text())['install_ids'], 1)
            adapter = output / 'root/usr/lib/aurora/aurora-initrd-root'
            adapter.parent.mkdir(parents=True)
            adapter.write_text('# BEGIN Aurora per-install IDs\n')
            tools = ['aurora-initrd-root', 'tune2fs', 'e2fsck', 'btrfstune', 'find', 'rm']
            for missing in [None, *tools, 'seed', 'read-error']:
                with self.subTest(missing=missing):
                    (output / 'initramfs-inventory.txt').write_text(
                        ''.join(f'usr/bin/{tool}\n' for tool in tools if tool != missing))
                    result = subprocess.run(
                        ['bash', '-eu', '-o', 'pipefail', '-c',
                         'distribution=debian; loop=/dev/test; features=$2; rc=$3\n'
                         'tune2fs() { [[ $* == "-l /dev/testp2" ]] || return 1; '
                         'echo "Filesystem features: $features"; return "$rc"; }\n'
                         'scratch=$1; output=$1; id_inventories=("$1/initramfs-inventory.txt")\n'
                         + block('per-install IDs')
                         + '\necho "$install_ids"', 'inventory', str(output),
                         'metadata_csum' if missing == 'seed' else 'metadata_csum metadata_csum_seed',
                         '1' if missing == 'read-error' else '0'],
                        check=True, text=True, capture_output=True)
                    self.assertEqual(result.stdout.strip(), '1' if missing is None else '0')


def block(name):
    """A marked step of the finalizer: from '# BEGIN name' to '# END name'."""
    text = FINALIZE.read_text()
    start = text.index(f'# BEGIN {name}\n')
    return text[start:text.index(f'# END {name}\n', start)]


# The commands the steps run inside the image, recorded and answered from files.
STUBS = r'''
record() { printf '%s\n' "$*" >> "$fixtures/log"; }
chroot() {
  shift
  record "$*"
  case $1 in
    systemctl)
      case $2 in
        preset-all) cat "$fixtures/preset-${3#--preset-mode=}" 2>/dev/null || true;;
        list-unit-files) cat "$fixtures/unit-files";;
      esac;;
    getent) [[ -e $fixtures/wheel ]];;
    lsinitrd) printf 'usr/lib/systemd/system/aurora-initrd-root.service\netc/aurora/image-layout\n';;
    dpkg-query|rpm|pacman) cat "$fixtures/$1";;
  esac
}
python3() { record "python3 $*"; }
'''


class StepTests(unittest.TestCase):
    """The profile, GRUB, initrd and package-list steps, run with stubbed image commands."""

    def run_step(self, name, profile, files=None):
        with tempfile.TemporaryDirectory() as temporary:
            fixtures = Path(temporary)
            (fixtures / 'scratch/root/usr/lib/modules/7.3.0-1-aurora').mkdir(parents=True)
            (fixtures / 'output').mkdir()
            for path, text in (files or {}).items():
                target = fixtures / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text)
            script = (f'set -euo pipefail\nfixtures={fixtures}\nscratch=$fixtures/scratch\n'
                      f'output=$fixtures/output\nprofile={profile}\nboot_uuid=b-uuid\nefi_uuid=e-uuid\n'
                      + STUBS + block('profile') + (block(name) if name != 'profile' else ''))
            # Run from a file: the steps find their helpers next to the script.
            (fixtures / 'step').write_text(script)
            (fixtures / 'label-fedora-rootfs').write_text('')
            result = subprocess.run(['bash', str(fixtures / 'step')], capture_output=True, text=True)
            log = (fixtures / 'log').read_text().splitlines() if (fixtures / 'log').exists() else []
            packages = fixtures / 'output/packages.txt'
            return result, log, packages.read_text() if packages.exists() else None

    def test_profiles_select_their_distribution_and_initrd_tool(self):
        for profile, expected in (('fedora-kde', 'fedora dracut'), ('arch-minimal', 'arch mkinitcpio'),
                                  ('debian-gnome', 'debian dracut'), ('ubuntu-gnome', 'ubuntu dracut'),
                                  ('ubuntu-minimal', 'ubuntu dracut'), ('gentoo-gnome', 'gentoo dracut'),
                                  ('gentoo-hyprland', None), ('nixos-kde', None)):
            with self.subTest(profile=profile):
                script = f'profile={profile}\n' + block('profile') + 'echo "$distribution $backend"\n'
                result = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
                if expected is None:
                    self.assertEqual(result.returncode, 2)
                else:
                    self.assertEqual(result.stdout.strip(), expected, result.stderr)

    def test_only_fedora_uses_fedora_grub(self):
        for profile, flavor in (('fedora-gnome', 'fedora'), ('arch-kde', 'arch'),
                                ('debian-kde', 'arch'), ('ubuntu-gnome', 'arch'), ('gentoo-gnome', 'arch')):
            with self.subTest(profile=profile):
                result, log, _ = self.run_step('grub', profile)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f'--flavor {flavor} --boot-uuid b-uuid --efi-uuid e-uuid', log[0])

    def test_limine_image_skips_grub_hardening(self):
        result, log, _ = self.run_step(
            'grub', 'arch-minimal', {'scratch/root/boot/efi/Aurora/limine/state': 'native\n'}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(log, [])

    def test_each_normal_initramfs_must_support_install_ids(self):
        tools = ['usr/bin/' + tool for tool in ('tune2fs', 'e2fsck', 'btrfstune', 'find', 'rm')]
        adapter = 'usr/lib/aurora/aurora-initrd-root'
        complete = [adapter, *tools]
        cases = [
            ([], 0),
            ([complete], 1),
            ([complete, complete], 1),
            ([complete, tools], 0),
            ([complete[:-1], complete], 0),
            ([complete, complete[:-1]], 0),
            ([complete[:3], complete[3:]], 0),
        ]
        for inputs, expected in cases:
            with self.subTest(inputs=inputs), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                installed = root / 'root' / adapter
                installed.parent.mkdir(parents=True)
                installed.write_text('# BEGIN Aurora per-install IDs\n')
                boot = root / 'root/boot'
                boot.mkdir()
                (boot / 'initramfs-fallback.img').write_text('ignored\n')
                inventories = []
                for i, files in enumerate(inputs):
                    inventories.append(''.join(path + '\n' for path in files))
                    (boot / f'initramfs-{i}.img').write_text(inventories[-1])
                script = ('scratch=$1; output=$1\n'
                          'distribution=arch; loop=/dev/test; tune2fs() { echo "Filesystem features: metadata_csum_seed"; }\n'
                          'chroot() { if [[ $2 == lsinitcpio ]]; then cat "$1$3"; fi; }\n'
                          + block('mkinitcpio') + block('per-install IDs') + 'echo "$install_ids"\n')
                result = subprocess.run(['bash', '-euc', script, 'inventory', temporary],
                                        check=True, text=True, capture_output=True)
                self.assertEqual(result.stdout.strip(), str(expected))
                if inputs:
                    self.assertEqual((root / 'initramfs-inventory.txt').read_text(), ''.join(inventories))

    def test_only_gentoo_may_have_find_as_a_link_in_the_initramfs(self):
        # lsinitrd lists a link as ls -l does. Ubuntu's rm is a link to gnurm.
        file = '-rwxr-xr-x   1 root     root       264936 Jan  1  1970 usr/bin/'
        link = 'lrwxrwxrwx   1 root     root            5 Jan  1  1970 usr/bin/'
        tools = ['usr/lib/aurora/aurora-initrd-root', file + 'tune2fs', file + 'e2fsck', file + 'btrfstune']
        find, rm, gfind = file + 'find', file + 'rm', file + 'gfind'
        linked_find, linked_rm = link + 'find -> gfind', link + 'rm -> gnurm'
        cases = (
            ('gentoo', [find, rm], '1'),
            ('gentoo', [linked_find, gfind, rm], '1'),
            ('gentoo', [linked_find, rm], '0'),
            ('gentoo', [gfind, rm], '0'),
            ('gentoo', [find, linked_rm, file + 'gnurm'], '0'),
            ('ubuntu', [find, rm], '1'),
            ('ubuntu', [find, linked_rm, file + 'gnurm'], '0'),
            ('ubuntu', [linked_find, gfind, rm], '0'),
        )
        for distribution, listed, expected in cases:
            with self.subTest(distribution, listed=listed), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                adapter = root / 'root/usr/lib/aurora/aurora-initrd-root'
                adapter.parent.mkdir(parents=True)
                adapter.write_text('# BEGIN Aurora per-install IDs\n')
                (root / 'inventory').write_text('\n'.join(tools + listed) + '\n')
                script = ('scratch=$1; distribution=$2; loop=/dev/test; id_inventories=("$1/inventory")\n'
                          'tune2fs() { echo "Filesystem features: metadata_csum_seed"; }\n'
                          + block('per-install IDs') + 'echo "$install_ids"\n')
                result = subprocess.run(['bash', '-euc', script, 'inventory', temporary, distribution],
                                        check=True, text=True, capture_output=True)
                self.assertEqual(result.stdout.strip(), expected)

    def test_mkinitcpio_refreshes_limine_esp_copies_after_initramfs_rebuild(self):
        result, log, _ = self.run_step(
            'mkinitcpio', 'arch-minimal', {'scratch/root/boot/efi/Aurora/limine/state': 'native\n'}
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(log, ['mkinitcpio -P', '/usr/lib/aurora/aurora-limine-update --no-clean'])
        # A GRUB image runs mkinitcpio without touching Limine.
        result, log, _ = self.run_step('mkinitcpio', 'arch-minimal')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(log, ['mkinitcpio -P'])

    def test_debian_checks_presets_as_its_first_boot_and_writes_its_initrd_name(self):
        result, log, _ = self.run_step('dracut', 'debian-minimal', {'wheel': '', 'unit-files': ''})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('systemctl preset-all --preset-mode=enable-only', log)
        self.assertIn('dracut --force --no-hostonly --add aurora-root systemd-ask-password '
                      '/boot/initrd.img-7.3.0-1-aurora 7.3.0-1-aurora', log)
        # Anaconda's initial setup and SELinux labelling are Fedora's alone.
        self.assertFalse([line for line in log if 'initial-setup' in line or line.startswith('/bin/bash')])

    def test_gentoo_checks_presets_as_its_first_boot_and_keeps_the_dracut_name(self):
        result, log, _ = self.run_step('dracut', 'gentoo-gnome')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('systemctl preset-all --preset-mode=enable-only', log)
        self.assertIn('dracut --force --no-hostonly --add aurora-root systemd-ask-password '
                      '/boot/initramfs-7.3.0-1-aurora.img 7.3.0-1-aurora', log)
        self.assertFalse([line for line in log if 'initial-setup' in line or line.startswith('/bin/bash')])

    def test_fedora_checks_presets_in_full_and_labels_its_root(self):
        result, log, _ = self.run_step('dracut', 'fedora-kde')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('systemctl preset-all --preset-mode=full', log)
        self.assertIn('dracut --force --no-hostonly --add aurora-root systemd-ask-password '
                      '/boot/initramfs-7.3.0-1-aurora.img 7.3.0-1-aurora', log)
        self.assertIn('systemctl disable initial-setup.service initial-setup-graphical.service', log)
        self.assertIn('/bin/bash -s -- /', log)

    def test_a_unit_the_first_boot_would_change_fails_the_image(self):
        for profile, mode in (('debian-kde', 'enable-only'), ('gentoo-gnome', 'enable-only'),
                              ('fedora-minimal', 'full')):
            with self.subTest(profile=profile):
                change = "Created symlink '/etc/systemd/system/timers.target.wants/fstrim.timer'.\n"
                result, log, _ = self.run_step('dracut', profile, {'wheel': '', 'unit-files': '',
                                                                   f'preset-{mode}': change})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('first boot cannot apply them', result.stderr)
                self.assertFalse([line for line in log if line.startswith('dracut')])

    def test_debian_units_must_match_their_presets_in_both_directions(self):
        listing = ('NetworkManager.service enabled enabled\n'
                   'default.target alias -\n'
                   'multi-user.target static -\n'
                   'ssh.service disabled disabled\n')
        result, log, _ = self.run_step('dracut', 'debian-kde', {'wheel': '', 'unit-files': listing})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('systemctl list-unit-files --no-legend --no-pager', log)
        for line in ('fstrim.timer enabled disabled', 'bluetooth.service disabled enabled'):
            with self.subTest(unit=line):
                result, log, _ = self.run_step('dracut', 'debian-kde',
                                               {'wheel': '', 'unit-files': listing + line + '\n'})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(line, result.stderr)
                self.assertIn('against their presets', result.stderr)
                self.assertFalse([entry for entry in log if entry.startswith('dracut')])

    def test_a_debian_image_without_a_wheel_group_fails(self):
        result, log, _ = self.run_step('dracut', 'debian-gnome', {'unit-files': ''})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no wheel group', result.stderr)
        self.assertIn('getent group wheel', log)
        self.assertFalse([line for line in log if line.startswith('dracut')])

    def test_fedora_relies_on_its_full_preset_pass(self):
        result, log, _ = self.run_step('dracut', 'fedora-kde')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse([line for line in log if 'list-unit-files' in line])

    def test_held_packages_are_still_installed(self):
        listing = ('ii  zstd 1.5 arm64\nhi  linux-image-aurora 7.3 arm64\n'
                   'iU  pending 1.0 arm64\nrc  oldtool 1.0 arm64\niiR broken 1.0 arm64\n')
        for profile in ('debian-minimal', 'ubuntu-gnome'):
            with self.subTest(profile=profile):
                result, _, packages = self.run_step('package list', profile, {'dpkg-query': listing})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(packages, 'linux-image-aurora 7.3 arm64\nzstd 1.5 arm64\n')

    def test_debian_lists_only_its_installed_packages(self):
        # A removed package whose configuration files remain is in state rc.
        result, log, packages = self.run_step('package list', 'debian-kde',
                                              {'dpkg-query': 'ii  zstd 1.5 arm64\nrc  oldtool 1.0 arm64\n'
                                                             'ii  bash 5.3 arm64\n'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('${db:Status-Abbrev}', log[0])
        self.assertEqual(packages, 'bash 5.3 arm64\nzstd 1.5 arm64\n')


    def test_gentoo_lists_installed_packages_from_the_portage_database(self):
        database = 'scratch/root/var/db/pkg/'
        result, _, packages = self.run_step('package list', 'gentoo-gnome', {
            database + 'sys-apps/systemd-259/SLOT': '0\n', database + 'app-shells/bash-5.3_p9/SLOT': '0\n',
            database + 'sys-apps/-MERGING-dbus-1.16/SLOT': '0\n'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(packages, 'app-shells/bash-5.3_p9\nsys-apps/systemd-259\n')


class Stage2AuraTests(unittest.TestCase):
    def run_selector(self, setup):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'scratch/root').mkdir(parents=True)
            setup(root / 'scratch/root')
            script = 'set -euo pipefail\nscratch=$1\n' + block('stage2 aura') + 'printf "%s\\n" "$aura_bin"\n'
            return subprocess.run(['bash', '-c', script, 'finalize', str(root / 'scratch')],
                                  capture_output=True, text=True)

    def test_prefers_aurora_boot_aura_bin(self):
        def setup(sysroot):
            (sysroot / 'usr/lib/aurora-boot').mkdir(parents=True)
            (sysroot / 'usr/lib/aurora-boot/aura.bin').write_bytes(b'AURA-NEW')
            (sysroot / 'usr/lib/asahi-boot').mkdir(parents=True)
            (sysroot / 'usr/lib/asahi-boot/m1n1.bin').write_bytes(b'AURA-OLD')

        result = self.run_selector(setup)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.strip().endswith('/usr/lib/aurora-boot/aura.bin'))

    def test_falls_back_to_legacy_asahi_boot_m1n1_bin(self):
        def setup(sysroot):
            (sysroot / 'usr/lib/asahi-boot').mkdir(parents=True)
            (sysroot / 'usr/lib/asahi-boot/m1n1.bin').write_bytes(b'AURA-OLD')

        result = self.run_selector(setup)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.strip().endswith('/usr/lib/asahi-boot/m1n1.bin'))

    def test_empty_or_directory_preferred_path_falls_back_to_legacy(self):
        for kind in ('empty', 'dir'):
            with self.subTest(kind=kind):
                def setup(sysroot, kind=kind):
                    if kind == 'empty':
                        (sysroot / 'usr/lib/aurora-boot').mkdir(parents=True)
                        (sysroot / 'usr/lib/aurora-boot/aura.bin').write_bytes(b'')
                    else:
                        (sysroot / 'usr/lib/aurora-boot/aura.bin').mkdir(parents=True)
                    (sysroot / 'usr/lib/asahi-boot').mkdir(parents=True)
                    (sysroot / 'usr/lib/asahi-boot/m1n1.bin').write_bytes(b'AURA-OLD')

                result = self.run_selector(setup)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.strip().endswith('/usr/lib/asahi-boot/m1n1.bin'))

    def test_missing_both_paths_fails_cleanly(self):
        result = self.run_selector(lambda sysroot: None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('/usr/lib/aurora-boot/aura.bin', result.stderr)
        self.assertIn('/usr/lib/asahi-boot/m1n1.bin', result.stderr)


if __name__ == '__main__':
    unittest.main()
