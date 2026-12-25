"""The disk password prompt's keymap, the temporary key and the PAM hooks."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / 'libexec/aurora-firstboot').read_text()


def between(start, end):
    return SCRIPT[SCRIPT.index(start):SCRIPT.index(end)]


KBD_MODEL_MAP = (
    '# Generated\n'
    'us\t\t\tus\tpc105+inet\t-\t\tterminate:ctrl_alt_bksp\n'
    'de\t\t\tde\tpc105\t\t-\t\tterminate:ctrl_alt_bksp\n'
    'de-latin1-nodeadkeys\tde\tpc105\t\tnodeadkeys\tterminate:ctrl_alt_bksp\n'
    'uk\t\t\tgb\tpc105\t\t-\t\tterminate:ctrl_alt_bksp\n'
    'dvorak\t\t\tus\tpc105\t\tdvorak\t\tterminate:ctrl_alt_bksp\n'
    'cz-lat2\t\t\tcz\tpc105\t\tqwerty\t\tterminate:ctrl_alt_bksp\n'
)


class KeyboardTests(unittest.TestCase):
    """The disk password is typed with the initrd's console keymap."""

    def run_keyboard(self, temporary, action, vconsole='', xorg=None, declared=None, extra=''):
        temporary = Path(temporary)
        (temporary / 'vconsole.conf').write_text(vconsole)
        (temporary / 'kbd-model-map').write_text(KBD_MODEL_MAP)
        if xorg is not None:
            (temporary / '00-keyboard.conf').write_text(xorg)
        if declared is not None:
            (temporary / 'keyboard').write_text(declared)
        return subprocess.run(['bash', '-c', f"""
            set -euo pipefail
            log() {{ echo "log: $*" >> {temporary}/log; }}
            warn() {{ echo "warn: $*" >> {temporary}/log; }}
            AURORA_VCONSOLE_CONF={temporary}/vconsole.conf
            AURORA_X11_KEYBOARD_CONF={temporary}/00-keyboard.conf
            AURORA_DECLARED_KEYBOARD={temporary}/keyboard
            AURORA_KBD_MODEL_MAP={temporary}/kbd-model-map
            AURORA_INITRD_DIR={temporary}/boot
            AURORA_RUN_DIR={temporary}
            AURORA_DEBIAN_KEYBOARD={temporary}/default-keyboard
            AURORA_DEBIAN_MARKER={temporary}/debian_version
            journal={temporary}/encrypt.state
            {extra}
            {between('# BEGIN keyboard', '# END keyboard')}
            {action}"""], capture_output=True, text=True)

    def test_keymaps_are_compared_with_the_layout_they_type(self):
        with tempfile.TemporaryDirectory() as temporary:
            for layout, variant, keymap, expected in [
                    ('us', '', 'us', 0), ('de', '', 'de', 0), ('de', 'nodeadkeys', 'de-latin1-nodeadkeys', 0),
                    ('de', '', 'de-latin1-nodeadkeys', 0), ('gb', '', 'uk', 0), ('de', '', 'us', 1),
                    ('us', 'dvorak', 'us', 1), ('us', 'dvorak', 'dvorak', 0), ('fr', '', 'fr-latin9', 0),
                    ('fr', 'bepo', 'fr-bepo', 0), ('us', '', 'de', 1),
                    ('de', '', '/nix/store/0000-xkb-console-keymap', 0)]:
                with self.subTest(layout=layout, variant=variant, keymap=keymap):
                    result = self.run_keyboard(temporary, f"keymap_matches '{layout}' '{variant}' '{keymap}'")
                    self.assertEqual(result.returncode, expected, result.stderr)

    def test_the_desktop_layout_is_read_where_localed_keeps_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            show = 'desktop_keyboard; echo "$kb_layout/$kb_variant"'
            # systemd 255 and later: vconsole.conf.
            result = self.run_keyboard(temporary, show,
                                       vconsole='KEYMAP=us\nXKBLAYOUT="de,us"\nXKBVARIANT=nodeadkeys,\n')
            self.assertEqual(result.stdout, 'de/nodeadkeys\n', result.stderr)
            # Older systemd and Xorg: 00-keyboard.conf.
            result = self.run_keyboard(temporary, show, xorg='Section "InputClass"\n  Option "XkbLayout" "fr"\n'
                                       '  Option "XkbVariant" "bepo"\nEndSection\n')
            self.assertEqual(result.stdout, 'fr/bepo\n', result.stderr)
            # A distribution with a read-only localed declares it (NixOS).
            result = self.run_keyboard(temporary, show, declared='layout=gb\nvariant=\n')
            self.assertEqual(result.stdout, 'gb/\n', result.stderr)
            (Path(temporary) / '00-keyboard.conf').unlink()
            (Path(temporary) / 'keyboard').unlink()
            self.assertEqual(self.run_keyboard(temporary, 'desktop_keyboard').returncode, 1)

    def test_an_image_default_console_keymap_follows_the_desktop(self):
        for vconsole in ('KEYMAP=us\nXKBLAYOUT=de\n', 'XKBLAYOUT=de\n'):
            with self.subTest(vconsole=vconsole), tempfile.TemporaryDirectory() as temporary:
                stub = (f'localectl() {{ [[ $1 == --no-convert && $2 == set-keymap ]]; echo "localectl $3" >> {temporary}/log; '
                        f'printf "KEYMAP=%s\\nXKBLAYOUT=de\\n" "$3" > {temporary}/vconsole.conf; }}')
                result = self.run_keyboard(temporary, 'follow_desktop_keyboard', vconsole=vconsole, extra=stub)
                self.assertEqual(result.returncode, 0, result.stderr)
                log = (Path(temporary) / 'log').read_text()
                self.assertIn('localectl de\n', log)
                self.assertNotIn('warn:', log)
                self.assertIn('KEYMAP=de', (Path(temporary) / 'vconsole.conf').read_text())

    def test_a_chosen_console_keymap_is_kept_and_a_difference_is_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = self.run_keyboard(temporary, 'follow_desktop_keyboard', vconsole='KEYMAP=fr\nXKBLAYOUT=de\n',
                                       extra=f'localectl() {{ echo called >> {temporary}/log; }}')
            self.assertEqual(result.returncode, 0, result.stderr)
            log = (Path(temporary) / 'log').read_text()
            self.assertNotIn('called', log)
            self.assertIn('warn: the desktop keyboard layout (de) differs from the console keymap (fr)', log)
            self.assertEqual((Path(temporary) / 'vconsole.conf').read_text(), 'KEYMAP=fr\nXKBLAYOUT=de\n')

    def test_a_matching_keyboard_changes_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = self.run_keyboard(temporary, 'follow_desktop_keyboard', vconsole='KEYMAP=us\nXKBLAYOUT=us\n',
                                       extra=f'localectl() {{ echo called >> {temporary}/log; }}')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((Path(temporary) / 'log').exists())

    def test_console_variant_can_differ_despite_matching_layout_prefix(self):
        # cz-lat2 types QWERTY, while the default Czech desktop types QWERTZ.
        with tempfile.TemporaryDirectory() as temporary:
            vconsole = 'KEYMAP=cz-lat2\nXKBLAYOUT=cz\n'
            result = self.run_keyboard(temporary, 'follow_desktop_keyboard', vconsole=vconsole)
            self.assertEqual(result.returncode, 0, result.stderr)
            log = Path(temporary) / 'log'
            self.assertIn('warn: the desktop keyboard layout (cz) differs from the console keymap (cz-lat2)',
                          log.read_text() if log.exists() else '')
            self.assertEqual((Path(temporary) / 'vconsole.conf').read_text(), vconsole)
            log.unlink()
            result = self.run_keyboard(temporary, 'follow_desktop_keyboard',
                                       vconsole=vconsole + 'XKBVARIANT=qwerty\n')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(log.exists())

    def test_initrds_are_rebuilt_only_when_their_keymap_is_stale(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            boot = temporary / 'boot'
            boot.mkdir()
            for name in ('initramfs-7.3.0.img', 'initramfs-0-rescue-abc.img'):
                (boot / name).write_text(name)
            (temporary / 'encrypt.state').write_text('format=1\nphase=finished\n')
            stubs = f'''flock() {{ :; }}
                lsinitrd() {{ [[ $1 == *7.3.0* ]] || return 1; [[ ${{2:-}} == -f ]] && cat {temporary}/initrd-vconsole || echo "-rw- 1 root etc/vconsole.conf"; }}
                dracut() {{ echo "dracut $*" >> {temporary}/log; cp {temporary}/vconsole.conf {temporary}/initrd-vconsole; }}'''
            (temporary / 'initrd-vconsole').write_text('KEYMAP="de"\n')
            result = self.run_keyboard(temporary, 'sync_initrd_keymap', vconsole='KEYMAP=de\n', extra=stubs)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('dracut', (temporary / 'log').read_text() if (temporary / 'log').exists() else '')
            result = self.run_keyboard(temporary, 'sync_initrd_keymap', vconsole='KEYMAP=fr\n', extra=stubs)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('dracut --regenerate-all --force', (temporary / 'log').read_text())
            # An unencrypted install has no disk password prompt.
            (temporary / 'log').unlink()
            (temporary / 'encrypt.state').write_text('format=1\nphase=declined\n')
            self.run_keyboard(temporary, 'sync_initrd_keymap', vconsole='KEYMAP=fr\n', extra=stubs)
            self.assertFalse((temporary / 'log').exists())

    def test_debian_initrd_names_are_checked_too(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            (temporary / 'boot').mkdir()
            (temporary / 'boot/initrd.img-7.3.0-aurora1-ARCH').write_text('initrd')
            (temporary / 'encrypt.state').write_text('format=1\nphase=finished\n')
            stubs = f'''flock() {{ :; }}
                lsinitrd() {{ [[ ${{2:-}} == -f ]] && cat {temporary}/initrd-vconsole || echo "-rw- 1 root etc/vconsole.conf"; }}
                dracut() {{ echo "dracut $*" >> {temporary}/log; cp {temporary}/vconsole.conf {temporary}/initrd-vconsole; }}'''
            (temporary / 'initrd-vconsole').write_text('KEYMAP="de"\n')
            result = self.run_keyboard(temporary, 'sync_initrd_keymap', vconsole='KEYMAP=fr\n', extra=stubs)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('dracut --regenerate-all --force', (temporary / 'log').read_text())

    def rebuild_case(self, before, now, *, debian=False, carried=True, dracut='copy', action='prompt_follows_keyboard certain'):
        """What happens to an initrd built with the settings `before` when the system has `now`."""
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            (temporary / 'boot').mkdir()
            (temporary / 'boot' / ('initrd.img-7.3.0' if debian else 'initramfs-7.3.0.img')).write_text('initrd')
            (temporary / 'encrypt.state').write_text('format=1\nphase=encrypted\n')
            (temporary / 'carried').write_text(before)
            source, name = 'vconsole.conf', 'etc/vconsole.conf'
            if debian:
                source, name = 'default-keyboard', 'etc/default/keyboard'
                (temporary / source).write_text(now)
                (temporary / 'debian_version').write_text('forky/sid\n')
            copy = f'cp {temporary}/{source} {temporary}/carried' if dracut == 'copy' else dracut
            listing = f'echo "-rw-r--r-- 1 root root 9 Dec 24 {name}"' if carried else 'echo "usr/bin/plymouth"'
            stubs = f'''flock() {{ :; }}
                lsinitrd() {{ if [[ ${{2:-}} == -f ]]; then [[ $3 == {name} ]] && cat {temporary}/carried; else {listing}; fi; }}
                dracut() {{ echo "dracut $*" >> {temporary}/log; {copy}; }}'''
            result = self.run_keyboard(temporary, action, vconsole='KEYMAP=us\n' if debian else now, extra=stubs)
            log = (temporary / 'log').read_text() if (temporary / 'log').exists() else ''
            return result.returncode, 'dracut --regenerate-all --force' in log, log

    def test_every_setting_the_prompt_uses_counts(self):
        us = 'XKBMODEL="pc105"\nXKBLAYOUT="us"\nXKBVARIANT=""\nXKBOPTIONS=""\n'
        for name, before, now, debian, rebuilt in [
                ('Debian, German', us, us.replace('"us"', '"de"'), True, True),
                ('Debian, unchanged', us, us, True, False),
                ('Debian, German already there', us.replace('"us"', '"de"'), us.replace('"us"', '"de"'), True, False),
                ('Debian, variant', us, us.replace('VARIANT=""', 'VARIANT="colemak"'), True, True),
                # localed keeps KEYMAP where it finds no console keymap for the layout.
                ('layout without a console keymap', 'KEYMAP=us\n', 'KEYMAP=us\nXKBLAYOUT=ara\n', False, True),
                ('variant only the desktop has', 'KEYMAP=de\nXKBLAYOUT=de\n',
                 'KEYMAP=de\nXKBLAYOUT=de\nXKBVARIANT=neo\n', False, True),
                ('German', 'KEYMAP=us\n', 'KEYMAP=de\nXKBLAYOUT=de\n', False, True),
                ('US spelled out', 'KEYMAP="us"\n', 'KEYMAP=us\nXKBLAYOUT=us\n', False, False)]:
            with self.subTest(name):
                status, did, log = self.rebuild_case(before, now, debian=debian)
                self.assertEqual((status, did), (0, rebuilt), log)

    def test_a_failed_rebuild_is_reported(self):
        for dracut in ('return 1', ':'):  # it fails, or it leaves the old keyboard
            with self.subTest(dracut):
                status, did, log = self.rebuild_case('KEYMAP=us\n', 'KEYMAP=de\n', dracut=dracut)
                self.assertEqual((status, did), (1, True), log)
                self.assertIn('still uses the previous one', log)

    def test_an_initrd_without_keyboard_settings_does_not_block(self):
        status, did, log = self.rebuild_case('', 'XKBLAYOUT="de"\n', debian=True, carried=False)
        self.assertEqual((status, did), (0, False), log)
        self.assertIn('asks for the disk password with the US keyboard', log)

    def test_unreadable_initrds_are_rebuilt_before_the_key_goes(self):
        for action, rebuilt in (('prompt_follows_keyboard certain', True), ('sync_initrd_keymap', False)):
            with self.subTest(action), tempfile.TemporaryDirectory() as temporary:
                (Path(temporary) / 'encrypt.state').write_text('format=1\nphase=encrypted\n')
                stubs = f'flock() {{ :; }}; dracut() {{ echo "dracut $*" >> {temporary}/log; }}'
                result = self.run_keyboard(temporary, action, vconsole='KEYMAP=de\n', extra=stubs)
                self.assertEqual(result.returncode, 0, result.stderr)
                log = Path(temporary) / 'log'
                self.assertEqual('dracut' in (log.read_text() if log.exists() else ''), rebuilt)

    def test_nixos_leaves_the_keyboard_on_boot(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            (temporary / 'boot/omarchy').mkdir(parents=True)
            (temporary / 'NIXOS').touch()
            note = temporary / 'boot/omarchy/keymap'
            extra = f"""boot_dir={temporary}/boot; nixos_marker={temporary}/NIXOS
                ckbcomp() {{ echo "keycode 21 = $*"; }}; AURORA_CKBCOMP=ckbcomp"""
            for vconsole, expected in (
                    ('KEYMAP=de\nXKBLAYOUT=de\n', 'keycode 21 = -model pc105 -layout de -variant \n'),
                    ('KEYMAP=us\nXKBLAYOUT=us\n', None),
                    ('XKBLAYOUT=us\nXKBVARIANT=colemak\nXKBOPTIONS=lv3:ralt_switch\n',
                     'keycode 21 = -model pc105 -layout us -variant colemak -option lv3:ralt_switch\n')):
                with self.subTest(vconsole):
                    result = self.run_keyboard(temporary, 'prompt_follows_keyboard certain', vconsole=vconsole, extra=extra)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(note.read_text() if note.exists() else None, expected)
            # A failed conversion keeps the key and what was there.
            result = self.run_keyboard(temporary, 'prompt_follows_keyboard certain', vconsole='XKBLAYOUT=de\n',
                                       extra=extra + '\nckbcomp() { echo broken; }')
            self.assertEqual(result.returncode, 1)
            self.assertIn('colemak', note.read_text())
            self.assertEqual([p.name for p in note.parent.iterdir()], ['keymap'])
            # One the initrd would not take keeps the key too.
            result = self.run_keyboard(temporary, 'prompt_follows_keyboard certain', vconsole='XKBLAYOUT=de\n',
                                       extra=extra + '\nckbcomp() { echo "keycode 1 = a"; head -c 1048577 /dev/zero; }')
            self.assertEqual(result.returncode, 1)
            self.assertIn('colemak', note.read_text())
            # A layout from the configuration is in the initrd already.
            result = self.run_keyboard(temporary, 'prompt_follows_keyboard certain', vconsole='KEYMAP=fr\n',
                                       declared='layout=fr\nvariant=\n', extra=extra)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(note.exists())

    def test_the_initrd_loads_the_keyboard_from_boot_before_it_asks(self):
        script = (ROOT / 'libexec/aurora-initrd-root').read_text()
        load = script[script.index('aurora_load_boot_keymap() {'):script.index('omarchy_mac_encrypt_open_continue() {')]
        ask = script[script.index('omarchy_mac_encrypt_open_continue() {'):]
        self.assertLess(ask.index('aurora_load_boot_keymap'), ask.index('systemd-ask-password'))
        for noted, own, loaded in (
                ('keycode 21 = z\n', 'KEYMAP=us\n', True), ('keycode 21 = z\n', 'KEYMAP="us"\n', True),
                ('keycode 21 = z\n', None, True), ('keycode 21 = z\n', 'FONT=x\n', True),
                # The owner's configuration names a keymap: the initrd was built with it.
                ('keycode 21 = z\n', 'KEYMAP=fr\n', False),
                ('keycode 21 = z\n', 'KEYMAP=/nix/store/0-xkb-console-keymap\n', False),
                # "de e2" is 309491 bytes.
                ('x' * 309491, 'KEYMAP=us\n', True), ('x' * 1048576, 'KEYMAP=us\n', True),
                ('x' * 1048577, 'KEYMAP=us\n', False), (None, 'KEYMAP=us\n', False), ('', 'KEYMAP=us\n', False),
                ('link', 'KEYMAP=us\n', False)):
            for status in (0, 1):
                with self.subTest(noted=(noted or '')[:20], own=own, status=status), tempfile.TemporaryDirectory() as temporary:
                    temporary = Path(temporary)
                    (temporary / 'omarchy').mkdir()
                    if noted == 'link':
                        (temporary / 'omarchy/keymap').symlink_to('/etc/hostname')
                    elif noted is not None:
                        (temporary / 'omarchy/keymap').write_text(noted)
                    if own is not None:
                        (temporary / 'vconsole.conf').write_text(own)
                    result = subprocess.run(['bash', '-c', f"""
                        set -euo pipefail
                        BOOT_MNT={temporary}; AURORA_VCONSOLE_CONF={temporary}/vconsole.conf
                        omarchy_mac_encrypt_say() {{ :; }}
                        loadkeys() {{ echo "$*" >> {temporary}/calls; return {status}; }}
                        {load}
                        aurora_load_boot_keymap"""], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    calls = temporary / 'calls'
                    self.assertEqual(calls.read_text() if calls.exists() else '',
                                     f'-C /dev/tty0 -u {temporary}/omarchy/keymap\n' if loaded else '')

    def test_debian_does_not_ask_localed(self):
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / 'default-keyboard').write_text('XKBLAYOUT="de"\n')
            (Path(temporary) / 'debian_version').write_text('forky/sid\n')
            result = self.run_keyboard(temporary, 'follow_desktop_keyboard', vconsole='KEYMAP=us\n',
                                       extra=f'localectl() {{ echo called >> {temporary}/log; }}')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((Path(temporary) / 'log').exists())

    def test_the_temporary_key_waits_for_the_keyboard(self):
        protect = between('protect_disk_for() {', "# Arch's sudoers")
        for ready, expected in ((0, 'protect secret\n'), (1, '')):
            with self.subTest(ready=ready):
                result = subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    disk_sealed() {{ return 1; }}; sep_root_capable() {{ return 1; }}; log() {{ :; }}
                    fail() {{ echo "fail: $*" >&2; exit 1; }}
                    prompt_follows_keyboard() {{ [[ $1 == certain ]]; return {ready}; }}
                    protect_disk() {{ echo "protect $1"; }}
                    recovery_key=/nonexistent
                    {protect}
                    protect_disk_for owner secret"""], capture_output=True, text=True)
                self.assertEqual((result.stdout, result.returncode), (expected, ready), result.stderr)

    def test_the_initrd_follows_vconsole_conf(self):
        path = (ROOT / 'systemd/aurora-initrd-keymap.path').read_text()
        self.assertIn('PathChanged=/etc/vconsole.conf', path)
        self.assertIn('WantedBy=paths.target', path)
        service = (ROOT / 'systemd/aurora-initrd-keymap.service').read_text()
        self.assertIn('ExecStart=/usr/lib/aurora/aurora-firstboot --sync-initrd-keymap', service)
        self.assertIn('After=systemd-vconsole-setup.service',
                      (ROOT / 'systemd/aurora-initrd-root.service').read_text())
        rekey = between('rekey_from_owner_password() {', '# Ask twice for the disk password')
        # The keyboard is checked before the password is enrolled.
        self.assertLess(rekey.index('follow_desktop_keyboard'), rekey.index('protect_disk_for "$user" "$password"'))
        with tempfile.TemporaryDirectory() as temporary:
            subprocess.run(['make', '-s', 'install-common', 'DESTDIR=' + temporary], cwd=ROOT, check=True)
            units = Path(temporary) / 'usr/lib/systemd/system'
            self.assertTrue((units / 'aurora-initrd-keymap.path').is_file())
            self.assertTrue((units / 'aurora-initrd-keymap.service').is_file())


class TemporaryKeyTests(unittest.TestCase):
    def test_the_password_slot_is_proven_around_the_temporary_slot_removal(self):
        protect = between('protect_disk() {', "# Arch's sudoers")
        first_test = protect.index('--key-slot 1 --key-file=- "$device" || fail')
        kill = protect.index('luksKillSlot')
        proven = protect.index("fail 'Unlock failed after temporary-key removal'")
        self.assertLess(first_test, kill)
        self.assertLess(kill, proven)
        self.assertLess(proven, protect.index('retire_key_files'))
        self.assertIn('[[ $slot != 1 ]] || fail', protect)
        self.assertLess(protect.index('retire_key_files'), protect.index('> "$state/disk-rekeyed"'))

    def test_every_copy_of_the_temporary_key_is_retired(self):
        retire = between('retire_key_files() {', '# The key slot a key file opens')
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            state, omarchy = temporary / 'state', temporary / 'boot/omarchy'
            state.mkdir()
            omarchy.mkdir(parents=True)
            for path in (state / 'luks-key', omarchy / 'luks-key', omarchy / 'luks-header-before-recovery.bin'):
                path.write_bytes(b'k' * 64)
            (omarchy / 'encrypt.state').write_text('format=1\n')
            subprocess.run(['bash', '-c', f"""
                set -euo pipefail
                state={state}; boot_dir={temporary}/boot
                boot_key=$boot_dir/omarchy/luks-key
                header_backup=$boot_dir/omarchy/luks-header-before-recovery.bin
                {retire}
                retire_key_files"""], check=True)
            self.assertEqual(sorted(p.name for p in omarchy.iterdir()), ['encrypt.state'])
            self.assertEqual(list(state.iterdir()), [])


class DeclaredHookTests(unittest.TestCase):
    def retire(self, temporary, owner_text):
        temporary = Path(temporary)
        owner = temporary / 'owner.nix'
        owner.write_text(owner_text)
        (temporary / 'declared').write_text('sddm sddm-autologin gdm-password\n')
        subprocess.run(['bash', '-c', f"""
            set -euo pipefail
            log() {{ echo "$*" >> {temporary}/log; }}
            declared_hooks={temporary}/declared
            AURORA_NIXOS_OWNER={owner}
            {between('nixos_owner=', '# aurora-disk-rekey.service: enroll')}
            retire_declared_hooks; retire_declared_hooks"""], check=True)
        return owner.read_text()

    def test_the_factory_owner_configuration_switches_the_hooks_off(self):
        with tempfile.TemporaryDirectory() as temporary:
            text = self.retire(temporary, '{ ... }: {}\n')
            self.assertEqual(text.count('aurora.firstboot.passwordHooks = false;'), 1)
            self.assertTrue(text.startswith('# Aurora image machine configuration\n{ ... }: {\n'))
            self.assertTrue(text.endswith('\n}\n'))
        with tempfile.TemporaryDirectory() as temporary:
            edited = '{ ... }: { services.openssh.enable = true; }\n'
            self.assertEqual(self.retire(temporary, edited), edited)
            self.assertIn('add aurora.firstboot.passwordHooks = false;', (Path(temporary) / 'log').read_text())

    def test_the_text_wizard_switches_the_hooks_off_once_the_disk_is_rekeyed(self):
        text = between('setup_text() {', '# Each attempt runs as its own process')
        self.assertLess(text.index('protect_disk "$password"'), text.index('! disk_rekeyed || hooks='))
        self.assertIn('networking.hostName = "$hostname";$hooks', text)

    def test_rekeyed_hooks_do_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            state = temporary / 'state'
            state.mkdir()
            (state / 'desktop').write_text('desktop\n')
            (state / 'luks-key').write_bytes(b'k' * 64)
            (state / 'disk-rekeyed').write_text('rekeyed\n')
            for arguments in ('--gate', ''):
                result = subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    getent() {{ echo 'alice:x:1000:1000::/home/alice:/bin/bash'; }}
                    systemctl() {{ echo started >> {temporary}/started; }}
                    log() {{ :; }}
                    state={state}
                    AURORA_REKEY_DIR={temporary}/rekey
                    {between('pam_dir=', '# Ask twice for the disk password')}
                    PAM_USER=alice PAM_TYPE=auth password_hook {arguments}"""], input=b'right\0')
                self.assertEqual(result.returncode, 0)
            self.assertFalse((temporary / 'started').exists())
            self.assertFalse((temporary / 'rekey').exists())


if __name__ == '__main__':
    unittest.main()
