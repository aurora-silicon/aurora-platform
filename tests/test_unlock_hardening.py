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

    def rebuild_case(self, before, now, *, debian=False, carried=True, dracut='copy', reading=':',
                     action='prompt_follows_keyboard certain'):
        """What happens to an initrd built with the settings `before` when the system has `now`.
        `reading` runs each time after the settings in the initrd were read."""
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
                lsinitrd() {{ if [[ ${{2:-}} == -f ]]; then [[ $3 == {name} ]] && cat {temporary}/carried; {reading}; else {listing}; fi; }}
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
                self.assertEqual(log.count('dracut '), 1 if dracut == 'return 1' else 3, log)

    # The file and the initrd, as a dracut() or lsinitrd() below sees them.
    COPY = 'cp "$AURORA_DEBIAN_KEYBOARD" "$AURORA_RUN_DIR/carried"'
    GERMAN = """echo 'XKBLAYOUT="de"' > "$AURORA_DEBIAN_KEYBOARD\""""
    US, BOTH = 'XKBLAYOUT="us"\n', 'XKBLAYOUT="us,de"\nXKBVARIANT=","\n'

    def test_a_change_during_the_rebuild_is_followed(self):
        # GNOME Settings: German is added, and US is removed when dracut has already copied the file.
        status, _, log = self.rebuild_case(self.US, self.BOTH, debian=True, dracut=f'{self.COPY}; {self.GERMAN}')
        self.assertEqual((status, log.count('dracut ')), (0, 2), log)
        self.assertNotIn('warn:', log)

    def test_a_change_while_the_initrds_are_read_is_followed(self):
        once = f'[[ -e $AURORA_RUN_DIR/once ]] || {{ : > "$AURORA_RUN_DIR/once"; {self.GERMAN}; }}'
        status, _, log = self.rebuild_case(self.BOTH, self.BOTH, debian=True, reading=once)
        self.assertEqual((status, log.count('dracut ')), (0, 1), log)

    def test_a_change_there_and_back_is_followed(self):
        # The initrd gets the keyboard in between, and then the file is as it was when the rebuild started.
        between = f"""[[ -e $AURORA_RUN_DIR/once ]] || {{ : > "$AURORA_RUN_DIR/once"; cp "$AURORA_DEBIAN_KEYBOARD" "$AURORA_RUN_DIR/first"
            {self.GERMAN}; {self.COPY}; cp "$AURORA_RUN_DIR/first" "$AURORA_DEBIAN_KEYBOARD"; return 0; }}; {self.COPY}"""
        status, _, log = self.rebuild_case(self.US, self.BOTH, debian=True, dracut=between)
        self.assertEqual((status, log.count('dracut ')), (0, 2), log)

    def test_debians_second_write_for_one_change_is_no_failure(self):
        # keyboard-configuration adds the key that switches between two layouts.
        options = """echo 'XKBOPTIONS="grp:lalt_lshift_toggle"' >> "$AURORA_DEBIAN_KEYBOARD\""""
        status, _, log = self.rebuild_case(self.US, self.BOTH, debian=True, dracut=f'{options}; {self.COPY}')
        self.assertEqual((status, log.count('dracut ')), (0, 1), log)
        self.assertNotIn('warn:', log)

    def test_a_file_that_never_settles_ends_after_three_rebuilds(self):
        # Then the prompt still has another keyboard, and the rekey keeps the temporary key.
        restless = """echo >> "$AURORA_RUN_DIR/n"; echo "XKBLAYOUT=x$(grep -c '' "$AURORA_RUN_DIR/n")" > "$AURORA_DEBIAN_KEYBOARD\""""
        for name, dracut, reading, rebuilds in (('changed by each rebuild', f'{self.COPY}; {restless}', ':', 3),
                                                ('changed by each look', self.COPY, restless, 2)):
            with self.subTest(name):
                status, _, log = self.rebuild_case(self.US, self.BOTH, debian=True, dracut=dracut, reading=reading)
                self.assertEqual((status, log.count('dracut ')), (1, rebuilds), log)
                self.assertIn('still uses the previous one', log)

    def test_an_initrd_without_keyboard_settings_does_not_block(self):
        status, did, log = self.rebuild_case('', 'XKBLAYOUT="de"\n', debian=True, carried=False)
        self.assertEqual((status, did), (0, False), log)
        self.assertIn('asks for the disk password with the US keyboard', log)

    def test_lsinitrd_reports_an_empty_file_for_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / 'default-keyboard').touch()
            (Path(temporary) / 'debian_version').touch()
            stubs = r'''
                lsinitrd() {
                    if [[ ${2:-} == -f ]]; then
                        if [[ $3 == etc/real ]]; then echo 'XKBLAYOUT="de"'; fi
                        return 0
                    fi
                    echo '-rw-r--r-- 1 root root 15 Dec 28 12:00 etc/real'
                    echo 'lrwxrwxrwx 1 root root  4 Dec 28 12:00 etc/link -> real'
                    echo 'lrwxrwxrwx 1 root root  8 Dec 28 12:00 top -> etc/real'
                    echo "$entry"
                }'''
            for target, status, text in [
                    ('../real', 0, 'XKBLAYOUT=de'), ('/etc/link', 0, 'XKBLAYOUT=de'),
                    ('/top', 0, 'XKBLAYOUT=de'), ('keyboard', 1, ''), ('missing', 1, ''), ('../*', 1, ''),
                    ('empty', 0, 'us'), ('hardlink', 1, '')]:
                with self.subTest(target):
                    entry = f'lrwxrwxrwx 1 root root 4 Dec 28 12:00 etc/default/keyboard -> {target}'
                    if target in ('empty', 'hardlink'):
                        links = 1 if target == 'empty' else 2
                        entry = f'-rw-r--r-- {links} root root 0 Dec 28 12:00 etc/default/keyboard'
                    result = self.run_keyboard(temporary, f"entry='{entry}'; initrd_keyboard image", extra=stubs)
                    self.assertEqual((result.returncode, result.stdout.strip()), (status, text), result.stderr)

    def test_dracut_hard_link_can_carry_data_under_another_name(self):
        stubs = r"""
            mktemp() {
                mkdir "$AURORA_RUN_DIR/extract" || return 1
                echo "$AURORA_RUN_DIR/extract"
            }
            lsinitrd() {
                if [[ $1 == --unpack ]]; then
                    [[ $2 == /*/image && $3 == etc/vconsole.conf && $# == 3 ]] || return 1
                    mkdir etc
                    case $mode in
                        missing) return 0 ;;
                        empty) : > "$3" ;;
                        partial) echo KEYMAP=fr > "$3"; return 1 ;;
                        *) echo KEYMAP=de > "$3" ;;
                    esac
                elif [[ ${2:-} != -f ]]; then
                    echo '-rw-r--r-- 2 root root 0 Dec 28 12:00 etc/vconsole.conf'
                    echo '-rw-r--r-- 2 root root 10 Dec 28 12:00 etc/other'
                fi
            }"""
        for mode in ('complete', 'missing', 'empty', 'partial'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                result = self.run_keyboard(tmp, f'mode={mode}; initrd_keyboard image', extra=stubs)
                expected = (0, 'KEYMAP=de') if mode == 'complete' else (1, '')
                self.assertEqual((result.returncode, result.stdout.strip()), expected, result.stderr)
                self.assertFalse((Path(tmp) / 'extract').exists())

    def test_mkinitcpio_reads_one_file_and_distinguishes_an_unreadable_image(self):
        # Force the Arch reader even on hosts with dracut. The archive may
        # be much larger than the space available for extraction.
        stubs = r"""
            command() { [[ ${2:-} != lsinitrd ]] && builtin command "$@"; }
            mktemp() {
                if [[ $mode == full && $2 != /var/tmp/* ]]; then return 1; fi
                mkdir "$AURORA_RUN_DIR/extracted"
                echo "$AURORA_RUN_DIR/extracted"
            }
            lsinitcpio() {
                if [[ $1 != -x ]]; then echo etc/vconsole.conf; return; fi
                echo extracted >> "$AURORA_RUN_DIR/log"
                mkdir -p etc
                case $mode in
                    partial) echo KEYMAP=fr > etc/vconsole.conf; return 1 ;;
                    missing) return 0 ;;
                    empty) : > etc/vconsole.conf ;;
                    *) echo KEYMAP=de > etc/vconsole.conf ;;
                esac
            }
            bsdtar() {
                [[ $* == '-xOf image etc/vconsole.conf' ]] || return 1
                case $mode in
                    direct) echo KEYMAP=de ;;
                    link) return 0 ;;
                    *) echo KEYMAP=fr; return 1 ;;
                esac
            }
        """
        for mode, status, text in [('direct', 0, 'KEYMAP=de'), ('fallback', 0, 'KEYMAP=de'),
                                   ('link', 0, 'KEYMAP=de'), ('full', 0, 'KEYMAP=de'),
                                   ('empty', 0, 'us'),
                                   ('partial', 1, ''), ('missing', 1, '')]:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                result = self.run_keyboard(temporary, f'mode={mode}; initrd_keyboard image', extra=stubs)
                self.assertEqual((result.returncode, result.stdout.strip()), (status, text), result.stderr)
                self.assertEqual((Path(temporary) / 'log').exists(), mode != 'direct')
                self.assertFalse((Path(temporary) / 'extracted').exists())

    def test_mkinitcpio_checks_space_for_each_image_before_rebuilding(self):
        stubs = r"""
            command() { [[ ${2:-} != dracut ]] && builtin command "$@"; }
            mktemp() {
                local name=ordinary
                [[ $2 != /var/tmp/* ]] || name=alternate
                mkdir "$AURORA_RUN_DIR/$name" || return 1
                echo "$AURORA_RUN_DIR/$name"
            }
            lsinitcpio() {
                [[ $1 == -x ]] || return 0
                touch partial
                [[ $2 == *fallback* ]] || return 0
                [[ $mode == enough || ( $mode == retry && $PWD == */alternate ) ]]
            }
            mkinitcpio() {
                [[ $1 == -P ]]
                echo "build $TMPDIR"
            }
        """
        for mode, expected in [('enough', 'build /limited'), ('retry', 'build /var/tmp'), ('full', '')]:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'boot').mkdir()
                for image in ('initramfs-test.img', 'initramfs-z-fallback.img'):
                    (root / 'boot' / image).touch()
                result = self.run_keyboard(root, f'mode={mode}; TMPDIR=/limited; rebuild_initrds', extra=stubs)
                self.assertEqual((result.returncode, result.stdout.strip()),
                                 (0 if expected else 1, expected), result.stderr)
                for name in ('ordinary', 'alternate'):
                    self.assertFalse((root / name).exists())

    def test_mkinitcpio_needs_room_to_replace_boot_images(self):
        # A 16 KiB image needs strictly more than 20 KiB free, otherwise
        # mkinitcpio writes in place. Allow for earlier presets growing too.
        stubs = r"""
            command() { [[ ${2:-} != dracut && ${2:-} != lsinitcpio ]] && builtin command "$@"; }
            stat() {
                if [[ $1 == -f ]]; then
                    [[ $available != unknown ]] || return 1
                    echo "$available 4096"
                elif [[ $fallback == separate && ${!#} == *fallback* ]]; then
                    echo '0 8192'
                else
                    builtin command stat "$@"
                fi
            }
            mkinitcpio() { echo built; }
        """
        cases = [('none', 5, False), ('none', 6, True), ('none', 'unknown', False),
                 ('same', 6, False), ('same', 7, True), ('separate', 6, True)]
        for fallback, available, ok in cases:
            with self.subTest(fallback=fallback, available=available), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                boot = root / 'boot'
                boot.mkdir()
                (boot / 'initramfs-test.img').write_bytes(bytes(16384))
                if fallback != 'none':
                    (boot / 'initramfs-test-fallback.img').write_bytes(bytes(8192))
                for name in ('initramfs-rescue.img', 'initrd.img-kdump'):
                    (boot / name).write_bytes(bytes(65536))
                action = f'fallback={fallback}; available={available}; rebuild_initrds'
                result = self.run_keyboard(root, action, extra=stubs)
                self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
                self.assertEqual(result.stdout.strip(), 'built' if ok else '')
                if not ok:
                    self.assertIn('boot image', (root / 'log').read_text())

    def test_mkinitcpio_also_needs_room_for_depmod(self):
        stubs = r"""
            command() { [[ ${2:-} != dracut ]] && builtin command "$@"; }
            lsinitcpio() {
                [[ $1 == -x ]] || return 0
                mkdir -p usr/lib/modules/example
            }
            mkinitcpio() { echo "build $TMPDIR"; }
            initrd_depmod_fits() {
                [[ -d usr/lib/modules/example && $PWD == /var/tmp/* && $allow == yes ]]
            }
        """
        for allow, expected in [('yes', 'build /var/tmp'), ('no', '')]:
            with self.subTest(allow=allow), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'boot').mkdir()
                (root / 'boot/initramfs-test.img').touch()
                result = self.run_keyboard(root, stubs + f'allow={allow}; TMPDIR={tmp}; rebuild_initrds')
                self.assertEqual((result.returncode, result.stdout.strip()),
                                 (0 if expected else 1, expected), result.stderr)
                self.assertFalse(list(root.glob('aurora-check.*')))

    def test_sd_vconsole_can_add_the_first_keyboard_file(self):
        # sd-vconsole skips missing and empty files on the initial build.
        stubs = r"""
            command() { [[ ${2:-} != lsinitrd && ${2:-} != dracut ]] && builtin command "$@"; }
            lsinitcpio() {
                if [[ $1 == -x ]]; then return 0; fi
                echo usr/bin/loadkeys
                if [[ $hook == yes ]]; then echo usr/lib/systemd/systemd-vconsole-setup; fi
                if [[ -f $AURORA_RUN_DIR/carried ]]; then echo etc/vconsole.conf; fi
            }
            bsdtar() { cat "$AURORA_RUN_DIR/carried"; }
            mkinitcpio() {
                echo rebuilt
                cp "$AURORA_VCONSOLE_CONF" "$AURORA_RUN_DIR/carried"
            }
        """
        for hook, keymap, expected in [('yes', 'de', 'rebuilt'), ('yes', 'us', ''), ('no', 'de', '')]:
            with self.subTest(hook=hook, keymap=keymap), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'boot').mkdir()
                (root / 'boot/initramfs-test.img').touch()
                result = self.run_keyboard(root, f'hook={hook}; prompt_follows_keyboard certain',
                                           vconsole=f'KEYMAP={keymap}\n', extra=stubs)
                self.assertEqual((result.returncode, result.stdout.strip()), (0, expected), result.stderr)

    def test_unreadable_initrds_are_rebuilt_before_the_key_goes(self):
        for action, rebuilt in (('prompt_follows_keyboard certain', True), ('sync_initrd_keymap', False)):
            with self.subTest(action), tempfile.TemporaryDirectory() as temporary:
                (Path(temporary) / 'encrypt.state').write_text('format=1\nphase=encrypted\n')
                stubs = f'flock() {{ :; }}; dracut() {{ echo "dracut $*" >> {temporary}/log; }}'
                result = self.run_keyboard(temporary, action, vconsole='KEYMAP=de\n', extra=stubs)
                self.assertEqual(result.returncode, 0, result.stderr)
                log = Path(temporary) / 'log'
                self.assertEqual('dracut' in (log.read_text() if log.exists() else ''), rebuilt)

    def test_the_prompt_names_a_keyboard_other_than_us(self):
        script = (ROOT / 'libexec/aurora-initrd-root').read_text()
        prompt = script[script.index('aurora_unlock_prompt() {'):script.index('omarchy_mac_encrypt_open_continue() {')]
        self.assertIn('--id=aurora-root "$(aurora_unlock_prompt)"', script)
        plain = 'Unlock Aurora root:\n'
        for keyboard, vconsole, expected in (
                ('XKBLAYOUT="de"\n', 'KEYMAP=us\n', 'Unlock Aurora root (de keyboard):\n'),
                ('XKBLAYOUT="us"\n', None, plain), (None, 'KEYMAP=de\nXKBLAYOUT=de,us\n', 'Unlock Aurora root (de keyboard):\n'),
                (None, 'KEYMAP=us\n', plain), (None, None, plain), ('XKBLAYOUT="$(reboot)"\n', None, plain)):
            with self.subTest(keyboard=keyboard, vconsole=vconsole), tempfile.TemporaryDirectory() as temporary:
                for name, text in (('keyboard', keyboard), ('vconsole.conf', vconsole)):
                    if text is not None:
                        (Path(temporary) / name).write_text(text)
                result = subprocess.run(['bash', '-c', f"""
                    set -euo pipefail
                    AURORA_DEBIAN_KEYBOARD={temporary}/keyboard; AURORA_VCONSOLE_CONF={temporary}/vconsole.conf
                    PATH=/nonexistent  # Debian's start image has no tail, for one
                    {prompt}
                    aurora_unlock_prompt"""], capture_output=True, text=True)
                self.assertEqual((result.stdout, result.returncode), (expected, 0), result.stderr)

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
            # A write after the last read must still queue a fresh check.
            # A path stops watching while its target is active.
            watch = (units / 'aurora-initrd-keymap.path').read_text().splitlines()
            self.assertIn('PathChanged=/etc/default/keyboard', watch)
            self.assertIn('PathChanged=/etc/vconsole.conf', watch)
            self.assertIn('Unit=aurora-initrd-keymap-queue.service', watch)
            queue = (units / 'aurora-initrd-keymap-queue.service').read_text().splitlines()
            self.assertIn('After=aurora-initrd-keymap.service', queue)
            self.assertIn('OnSuccess=aurora-initrd-keymap.service', queue)
            self.assertIn('Type=oneshot', queue)
            self.assertNotIn('RemainAfterExit=yes', queue)
            worker = (units / 'aurora-initrd-keymap.service').read_text().splitlines()
            # Even no-op writes count towards the service start limits.
            # A full window of queued checks must fit on both sides.
            self.assertIn('ExecStart=/usr/bin/sleep 0.5', queue)
            for unit in (queue, worker):
                self.assertIn('StartLimitIntervalSec=10s', unit)
            self.assertIn('StartLimitBurst=20', queue)
            self.assertIn('StartLimitBurst=21', worker)  # also started at first login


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
