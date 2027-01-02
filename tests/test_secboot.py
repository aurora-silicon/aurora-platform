import contextlib
import errno
import gzip
import hashlib
import importlib.machinery
import importlib.util
import inspect
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import uuid

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / 'secboot/aurora-secboot'
SECURE = ' module.sig_enforce=1 sysctl.kernel.kexec_load_disabled=1 iommu.passthrough=0'
loader = importlib.machinery.SourceFileLoader('aurora_secboot', str(CLI))
spec = importlib.util.spec_from_loader('aurora_secboot', loader)
sb = importlib.util.module_from_spec(spec)
loader.exec_module(sb)

MID = '0123456789abcdef0123456789abcdef'
KVER = '7.2.10-400.aurora.fc44.aarch64'
OLD = '7.2.9-400.aurora.fc44.aarch64'


def fake_pe(sections, payload=b''):
    """A minimal PE32+ image with the named sections and no signature."""
    opt_size = 240
    dos = bytearray(0x40)
    dos[:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3c, 0x40)
    coff = b'PE\0\0' + struct.pack('<HHIIIHH', 0xaa64, len(sections), 0, 0, 0, opt_size, 0x22)
    opt = bytearray(opt_size)
    struct.pack_into('<H', opt, 0, 0x20b)
    struct.pack_into('<I', opt, 108, 16)
    secs = b''.join(name.encode().ljust(8, b'\0') + bytes(32) for name in sections)
    return bytes(dos) + coff + bytes(opt) + secs + payload


SECURITY_DIR = 0x40 + 24 + 112 + 4 * 8

FAKE_TOOLS = {
    'ukify': r'''
import json, os, sys
sys.path.insert(0, os.environ['FAKE_LIB'])
from fakepe import fake_pe
a = sys.argv[1:]
open(os.environ['FAKE_LOG'], 'a').write(json.dumps(['ukify'] + a) + '\n')
out = a[a.index('--output') + 1]
cmd = a[a.index('--cmdline') + 1]
open(out, 'wb').write(fake_pe(['.text', '.osrel', '.cmdline', '.uname', '.linux', '.initrd'],
                              b'CMDLINE:' + cmd.encode() + b'\n'))
''',
    'sbsign': r'''
import hashlib, json, os, struct, sys
a = sys.argv[1:]
open(os.environ['FAKE_LOG'], 'a').write(json.dumps(['sbsign'] + a) + '\n')
cert = open(a[a.index('--cert') + 1], 'rb').read()
data = bytearray(open(a[-1], 'rb').read())
struct.pack_into('<II', data, %d, len(data), 16)
open(a[a.index('--output') + 1], 'wb').write(bytes(data) + b'SIG:' + hashlib.sha256(cert).hexdigest().encode())
''' % SECURITY_DIR,
    'sbverify': r'''
import hashlib, json, os, sys
a = sys.argv[1:]
open(os.environ['FAKE_LOG'], 'a').write(json.dumps(['sbverify'] + a) + '\n')
cert = open(a[a.index('--cert') + 1], 'rb').read()
data = open(a[-1], 'rb').read()
sys.exit(0 if data.endswith(b'SIG:' + hashlib.sha256(cert).hexdigest().encode()) else 1)
''',
    'openssl': r'''
import base64, json, os, sys
a = sys.argv[1:]
open(os.environ['FAKE_LOG'], 'a').write(json.dumps(['openssl'] + a) + '\n')
subj = a[a.index('-subj') + 1].encode()
der = b'0\x82FAKE-X509' + subj + os.urandom(8)
open(a[a.index('-keyout') + 1], 'w').write('-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n')
open(a[a.index('-out') + 1], 'w').write('-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(der).decode() +
                                         '-----END CERTIFICATE-----\n')
''',
}


class Fixture:
    """A --root tree with fake ukify, sbsign, sbverify and openssl on PATH."""

    def __init__(self, base, owner='owner', conf=True, extra_conf=''):
        self.base = Path(base)
        self.root = self.base / 'root'
        self.bin = self.base / 'bin'
        self.lib = self.base / 'lib'
        self.log = self.base / 'tools.log'
        for d in (self.bin, self.lib, self.root / 'etc/kernel', self.root / f'usr/lib/modules/{KVER}',
                  self.root / f'usr/lib/modules/{OLD}', self.root / 'boot/efi/EFI/BOOT',
                  self.root / 'usr/lib/systemd/boot/efi', self.root / 'proc/sys/kernel'):
            d.mkdir(parents=True, exist_ok=True)
        (self.lib / 'fakepe.py').write_text('import struct\n\n\n' + inspect.getsource(fake_pe))
        for name, body in FAKE_TOOLS.items():
            p = self.bin / name
            p.write_text(f'#!{sys.executable}\n' + body)
            p.chmod(0o755)
        (self.root / 'etc/machine-id').write_text(MID + '\n')
        (self.root / 'etc/os-release').write_text('NAME="Fedora Linux"\nID=fedora\nVERSION_ID=44\n')
        (self.root / 'etc/kernel/cmdline').write_text('root=UUID=x ro rhgb quiet systemd.debug_shell=1 panic=10\n')
        (self.root / 'etc/selinux').mkdir()
        (self.root / 'etc/selinux/config').write_text('SELINUX=enforcing\nSELINUXTYPE=targeted\n')
        (self.root / 'proc/sys/kernel/osrelease').write_text(KVER + '\n')
        (self.root / 'usr/lib/systemd/boot/efi/linuxaa64.efi.stub').write_bytes(fake_pe(['.text']))
        for k in (KVER, OLD):
            (self.root / f'usr/lib/modules/{k}/vmlinuz').write_bytes(b'kernel ' + k.encode())
            (self.root / f'boot/initramfs-{k}.img').write_bytes(b'initramfs ' + k.encode())
        (self.root / 'boot/efi/EFI/BOOT/BOOTAA64.EFI').write_bytes(fake_pe(['.text', '.sbat']) + b'shim')
        if conf:
            self.write_conf(owner, extra_conf)

    def write_conf(self, owner, extra=''):
        text = (ROOT / 'secboot/secboot.conf').read_text().replace('KEY_OWNER=aurora', f'KEY_OWNER={owner}')
        (self.root / 'etc/aurora').mkdir(parents=True, exist_ok=True)
        (self.root / 'etc/aurora/secboot.conf').write_text(text + extra)

    @property
    def env(self):
        return {**os.environ, 'PATH': f'{self.bin}:/usr/bin:/bin', 'FAKE_LOG': str(self.log),
                'FAKE_LIB': str(self.lib)}

    def run(self, *args, env=None):
        return subprocess.run([sys.executable, str(CLI), '--root', str(self.root), *args],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env or self.env)

    def calls(self, tool=None):
        if not self.log.exists():
            return []
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        return [c for c in calls if tool is None or c[0] == tool]

    @property
    def esp(self):
        return self.root / 'boot/efi'

    @property
    def keys(self):
        return self.root / 'var/lib/aurora/secboot/keys'

    def uki(self, kver=KVER):
        return self.esp / f'EFI/Linux/aurora-{MID}-{kver}.efi'

    def conf(self):
        return (self.root / 'etc/aurora/secboot.conf').read_text()


class TempCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def fixture(self, **kw):
        return Fixture(self.tmp, **kw)


class CmdlineTests(TempCase):
    def test_contract_example(self):
        fx = self.fixture()
        r = fx.run('cmdline')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, 'root=UUID=x ro rhgb quiet aurora.vendorfw=none lockdown=integrity' + SECURE + '\n')
        self.assertIn("removed 'systemd.debug_shell=1'", r.stderr)
        self.assertIn("removed 'panic=10'", r.stderr)

    def test_lab_keeps_only_the_dead_man(self):
        fx = self.fixture()
        (fx.root / 'etc/kernel/cmdline').write_text(
            'root=UUID=x ro systemd.debug_shell=1 panic=10 systemd.watchdog_sec=60 init=/bin/sh\n')
        r = fx.run('cmdline', '--lab')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, 'root=UUID=x ro panic=10 systemd.watchdog_sec=60 aurora.vendorfw=none '
                                    'lockdown=integrity' + SECURE + '\n')
        self.assertIn('never ship', r.stderr)

    def test_refusal_table(self):
        refused = ['systemd.debug_shell', 'systemd.debug_shell=1', 'systemd.debug-shell=tty9',
                   'rd.systemd.debug_shell', 'init=/bin/sh', 'rdinit=/bin/sh', 'rd.break', 'rd.break=pre-mount',
                   'rd.shell', 'rd.shell=1', 'single', 'emergency', 'rescue', 's', 'S', '1', '-s', '-b',
                   'systemd.unit=rescue.target', 'rd.systemd.unit=emergency.target', 'lockdown=none',
                   'module.sig_enforce=0', 'module.sig-enforce=0', 'efi=novamap', 'panic=10',
                   'systemd.watchdog_sec=60', 'systemd.watchdog-sec=60',
                   'sysctl.kernel.kexec_load_disabled=0', 'sysctl.kernel/kexec_load_disabled=0',
                   'sysctl.kernel.kexec-load-disabled=0', 'iommu.passthrough=1']
        kept = ['root=UUID=x', 'sysctl.kernel.panic_on_oops=1', 'iommu.strict=1', 'ro', 'rhgb', 'quiet', 'rootflags=subvol=root', 'rd.luks.uuid=y',
                'systemd.show_status=auto', 'initrd_extra=1', 'singleuser=0', 'apple_dcp.show_notch=1',
                'foo="a b"', 'panicky=1']
        for token in refused:
            self.assertIsNotNone(sb.refused(token, False), token)
        for token in kept:
            self.assertIsNone(sb.refused(token, False), token)
        for token in ('panic=10', 'systemd.watchdog_sec=60'):
            self.assertIsNone(sb.refused(token, True), token)
        for token in ('systemd.debug_shell=1', 'init=/bin/sh', 'lockdown=none', 'efi=novamap',
                      'sysctl.kernel.kexec_load_disabled=0', 'iommu.passthrough=1'):
            self.assertIsNotNone(sb.refused(token, True), token)

    def test_verity_cannot_be_switched_off_or_weakened(self):
        for token in ('systemd.verity=0', 'systemd.verity=no', 'rd.systemd.verity=false', 'systemd.verity=off', 'systemd.verity=f', 'systemd.verity=F',
                      'systemd.verity_usr_options=ignore-corruption',
                      'systemd.verity-root-options=panic-on-corruption,ignore-zero-blocks',
                      'rd.systemd.verity_usr_options=ignore_corruption'):
            self.assertIsNotNone(sb.refused(token, False), token)
            self.assertIsNotNone(sb.refused(token, True), token)
        for token in ('usrhash=' + 'a' * 64, 'roothash=' + 'b' * 64, 'systemd.verity=1', 'systemd.verity',
                      'systemd.verity_usr_options=restart-on-corruption',
                      'systemd.verity_usr_data=PARTUUID=x'):
            self.assertIsNone(sb.refused(token, False), token)

    def test_secure_tokens_follow_lockdown_and_replace_user_values(self):
        cfg = {'LOCKDOWN': 'integrity'}

        class Sys:
            def read(self, path):
                return {'/etc/kernel/cmdline': 'root=UUID=x iommu.passthrough=1 '
                                               'sysctl.kernel.kexec_load_disabled=0 ro\n',
                        '/etc/selinux/config': 'SELINUX=enforcing\n'}.get(path)
        line, warnings = sb.secure_cmdline(Sys(), cfg)
        self.assertEqual(line, 'root=UUID=x ro lockdown=integrity' + SECURE)
        self.assertEqual(len(warnings), 2, warnings)

    def test_secure_cmdline_refuses_init_boundary_and_unclosed_quote(self):
        fx = self.fixture()
        for text in ('root=UUID=x -- argument', 'root=UUID=x "--" argument',
                     'root=UUID=x foo="unterminated'):
            with self.subTest(text=text):
                (fx.root / 'etc/kernel/cmdline').write_text(text)
                result = fx.run('cmdline')
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertIn('secure-path command line', result.stderr)

    def test_quoted_values_stay_one_token(self):
        self.assertEqual(sb.split_cmdline('a foo="x y" b\n'), ['a', 'foo="x y"', 'b'])

    def test_proc_cmdline_fallback_and_confidentiality(self):
        fx = self.fixture(extra_conf='LOCKDOWN=confidentiality\n')
        (fx.root / 'etc/kernel/cmdline').unlink()
        (fx.root / 'proc/cmdline').write_text(
            'BOOT_IMAGE=(hd0,gpt2)/vmlinuz-7 root=UUID=x ro initrd=\\initrd lockdown=none\n')
        r = fx.run('cmdline')
        self.assertEqual(r.stdout, 'root=UUID=x ro aurora.vendorfw=none lockdown=confidentiality' + SECURE + '\n')
        self.assertEqual(r.stderr.count('removed'), 1)

    def test_apparmor_is_selected_where_selinux_is_not_set_up(self):
        fx = self.fixture()
        cmdline, proc = fx.root / 'etc/kernel/cmdline', fx.root / 'proc/cmdline'

        def security():
            r = fx.run('cmdline')
            self.assertEqual(r.returncode, 0, r.stderr)
            return [t for t in r.stdout.split() if t.startswith(('security=', 'lsm='))]
        self.assertEqual(security(), [], 'Fedora keeps the kernel default')
        (fx.root / 'etc/selinux/config').unlink()
        self.assertEqual(security(), ['security=apparmor'])
        for own in ('security=selinux', 'security=apparmor', 'lsm=landlock,yama,bpf'):
            with self.subTest(own=own):
                cmdline.write_text(f'root=UUID=x ro {own}\n')
                self.assertEqual(security(), [own])
        cmdline.unlink()
        proc.write_text('BOOT_IMAGE=/vmlinuz-7.3.0 root=UUID=x ro quiet\n')
        self.assertEqual(security(), ['security=apparmor'], 'an update from a kernel that needed no option')
        # An image builder's own command line is signed as given.
        given = fx.base / 'given'
        given.write_text('root=UUID=x ro\n')

        class Sys:
            def read(self, path):
                return None
        self.assertNotIn('security=', sb.secure_cmdline(Sys(), {'LOCKDOWN': 'integrity'}, source=str(given))[0])

    def test_bad_config_value_is_refused(self):
        fx = self.fixture(extra_conf='LOCKDOWN=none\n')
        r = fx.run('cmdline')
        self.assertEqual(r.returncode, 1)
        self.assertEqual(len(r.stderr.strip().splitlines()), 1)

    def test_usage_error_is_two(self):
        fx = self.fixture()
        self.assertEqual(fx.run('uki').returncode, 2)
        self.assertEqual(fx.run('frobnicate').returncode, 2)

    def test_installed_cmdline_derived_from_fstab_and_grub_defaults(self):
        fx = self.fixture()
        (fx.root / 'etc/kernel/cmdline').unlink()
        (fx.root / 'etc/selinux/config').unlink()
        inst = '11111111-2222-3333-4444-555555555555'
        stale = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        (fx.root / 'proc/cmdline').write_text(f'BOOT_IMAGE=/vmlinuz root=UUID={stale} rw quiet\n')
        (fx.root / 'etc/fstab').write_text(
            f'# root\nUUID={inst} / btrfs rw,relatime,subvol=/root 0 0\n'
        )
        grub_d = fx.root / 'etc/default/grub.d'
        grub_d.mkdir(parents=True)
        (fx.root / 'etc/default/grub').write_text(
            'GRUB_CMDLINE_LINUX="rd.luks.name=9999=root"\n'
            'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\n'
        )
        (grub_d / '50-aurora-user4k.cfg').write_text(
            'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:+$GRUB_CMDLINE_LINUX }user4k=on"\n'
        )
        r = fx.run('cmdline')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            f'root=UUID={inst} rw rootflags=subvol=root rd.luks.name=9999=root user4k=on '
            f'quiet splash security=apparmor aurora.vendorfw=none lockdown=integrity{SECURE}\n',
        )
        self.assertNotIn(stale, r.stdout)
        # Broken GRUB drop-in refuses instead of silently falling back to /proc/cmdline.
        (grub_d / '99-broken.cfg').write_text('GRUB_CMDLINE_LINUX="unclosed\n')
        bad = fx.run('cmdline')
        self.assertEqual(bad.returncode, 1)
        self.assertIn('GRUB command-line defaults', bad.stderr)

    def test_cmdline_refuses_mismatched_fstab_root_and_stale_install_ids(self):
        fx = self.fixture()
        inst = '11111111-2222-3333-4444-555555555555'
        stale = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        (fx.root / 'etc/fstab').write_text(f'UUID={inst} / ext4 defaults 0 1\n')
        (fx.root / 'etc/kernel/cmdline').write_text(f'root=UUID={stale} ro quiet\n')
        r = fx.run('cmdline')
        self.assertEqual(r.returncode, 1)
        self.assertIn(inst, r.stderr)
        (fx.root / 'etc/kernel/cmdline').write_text('ro quiet\n')
        r = fx.run('cmdline')
        self.assertEqual(r.returncode, 1)
        self.assertIn('no root=', r.stderr)
        (fx.root / 'etc/kernel/cmdline').write_text(f'root=UUID={inst} ro quiet\n')
        self.assertEqual(fx.run('cmdline').returncode, 0)
        # Even without /etc/fstab, install-ids catches stale image_root_uuid in /proc/cmdline.
        (fx.root / 'etc/fstab').unlink()
        (fx.root / 'etc/kernel/cmdline').unlink()
        ids = fx.esp / 'Aurora/install-ids'
        ids.parent.mkdir(parents=True, exist_ok=True)
        ids.write_text(f'image_root_uuid={stale}\nroot_uuid={inst}\n')
        (fx.root / 'proc/cmdline').write_text(f'root=UUID={stale} rw quiet\n')
        r = fx.run('cmdline')
        self.assertEqual(r.returncode, 1)
        self.assertIn('image_root_uuid', r.stderr)
        # Explicit --cmdline-file override (e.g. NixOS / image builder) is still honored.
        (fx.root / 'etc/fstab').write_text(f'UUID={inst} / ext4 defaults 0 1\n')
        (fx.root / 'tmp').mkdir(exist_ok=True)
        (fx.root / 'tmp/custom').write_text(f'root=UUID={stale} ro\n')
        fx.run('keys', 'create').check_returncode()
        r = fx.run('uki', 'build', KVER, '--cmdline-file', '/tmp/custom', '--output', '/tmp/override.efi')
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_cmdline_accepts_non_uuid_root_specs_and_compares_resolved_devices(self):
        fx = self.fixture()
        inst = '11111111-2222-3333-4444-555555555555'
        (fx.root / 'etc/fstab').write_text(f'UUID={inst} / btrfs defaults 0 0\n')
        fx.run('keys', 'create').check_returncode()
        # Without /dev/disk/by-uuid populated, non-UUID root= forms warn rather than refusing hook add.
        for spec in ('/dev/mapper/root', 'PARTUUID=22222222-3333-4444-5555-666666666666', 'LABEL=aurora-root'):
            with self.subTest(unresolved=spec):
                (fx.root / 'etc/kernel/cmdline').write_text(f'root={spec} ro quiet\n')
                r = fx.run('cmdline')
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f'root={spec}', r.stdout)
                self.assertIn('could not verify', r.stderr)
                h = fx.run('hook', 'add', KVER, '--image', f'/usr/lib/modules/{KVER}/vmlinuz',
                           '--initrd', f'/boot/initramfs-{KVER}.img')
                self.assertEqual(h.returncode, 0, h.stderr)
        # When both devices resolve: same backing device passes silently, different backing device refuses.
        mapper = fx.root / 'dev/mapper/root'
        other = fx.root / 'dev/mapper/other'
        by_uuid = fx.root / f'dev/disk/by-uuid/{inst}'
        mapper.parent.mkdir(parents=True, exist_ok=True)
        by_uuid.parent.mkdir(parents=True, exist_ok=True)
        mapper.write_bytes(b'')
        other.write_bytes(b'')
        by_uuid.symlink_to('/dev/mapper/root')
        (fx.root / 'etc/kernel/cmdline').write_text('root=/dev/mapper/root ro quiet\n')
        ok = fx.run('cmdline')
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(ok.stderr, '')
        by_uuid.unlink()
        by_uuid.symlink_to('/dev/mapper/other')
        bad = fx.run('cmdline')
        self.assertEqual(bad.returncode, 1)
        self.assertIn('different device', bad.stderr)


class KeyTests(TempCase):
    def test_ed25519_rfc8032_vector(self):
        seed = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
        self.assertEqual(sb.ed25519_public(seed).hex(),
                         'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')

    def test_create_refused_for_aurora_owner(self):
        fx = self.fixture(owner='aurora')
        r = fx.run('keys', 'create')
        self.assertEqual(r.returncode, 1)
        self.assertIn('KEY_OWNER=aurora', r.stderr)
        self.assertFalse(fx.keys.exists())
        self.assertEqual(fx.calls(), [])

    def test_create_makes_every_key_with_modes(self):
        fx = self.fixture()
        r = fx.run('keys', 'create')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(stat.S_IMODE(fx.keys.stat().st_mode), 0o700)
        for k in ('PK', 'KEK', 'db'):
            self.assertEqual(stat.S_IMODE((fx.keys / f'{k}.key').stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((fx.keys / f'{k}.crt').stat().st_mode), 0o644)
        seed = (fx.keys / 'stage2.key').read_bytes()
        self.assertEqual(len(seed), 32)
        self.assertEqual(stat.S_IMODE((fx.keys / 'stage2.key').stat().st_mode), 0o600)
        self.assertEqual((fx.keys / 'stage2.pub').read_bytes(), sb.ed25519_public(seed))
        uuid.UUID((fx.keys / 'owner.guid').read_text().strip())
        reqs = fx.calls('openssl')
        self.assertEqual(len(reqs), 3)
        for c in reqs:
            self.assertEqual(c[1:3], ['req', '-new'])
            self.assertIn('rsa:2048', c)
        self.assertIn('root can sign', r.stdout)
        self.assertEqual([p.name for p in fx.keys.iterdir() if p.name.startswith('.')], [])

    def test_create_refuses_existing_and_force_keeps_stage2(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        seed = (fx.keys / 'stage2.key').read_bytes()
        db = (fx.keys / 'db.crt').read_text()
        r = fx.run('keys', 'create')
        self.assertEqual(r.returncode, 1)
        self.assertIn('--force', r.stderr)
        r = fx.run('keys', 'create', '--force')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotEqual((fx.keys / 'db.crt').read_text(), db)
        self.assertEqual((fx.keys / 'stage2.key').read_bytes(), seed)

    def handoff(self, fx, seed, pub=None, owner='KEY_OWNER=owner\n'):
        d = fx.esp / 'aurora/secboot'
        d.mkdir(parents=True, exist_ok=True)
        (d / 'stage2.key').write_bytes(seed)
        (d / 'stage2.pub').write_bytes(pub if pub is not None else sb.ed25519_public(seed))
        if owner:
            (d / 'owner').write_text(owner)
        return d

    def test_adopt_moves_key_records_owner_and_wipes_esp(self):
        fx = self.fixture(owner='aurora')
        seed = os.urandom(32)
        d = self.handoff(fx, seed)
        r = fx.run('keys', 'adopt')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((fx.keys / 'stage2.key').read_bytes(), seed)
        self.assertEqual(stat.S_IMODE((fx.keys / 'stage2.key').stat().st_mode), 0o600)
        self.assertEqual((fx.keys / 'stage2.pub').read_bytes(), sb.ed25519_public(seed))
        self.assertEqual(sorted(p.name for p in d.iterdir()), [])
        self.assertIn('KEY_OWNER=owner', fx.conf())
        self.assertIn('# aurora (default)', fx.conf())
        again = fx.run('keys', 'adopt')
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn('nothing to adopt', again.stdout)

    def test_adopt_mismatch_is_refused_and_left(self):
        fx = self.fixture()
        seed = os.urandom(32)
        d = self.handoff(fx, seed, pub=sb.ed25519_public(os.urandom(32)))
        r = fx.run('keys', 'adopt')
        self.assertEqual(r.returncode, 1)
        self.assertIn('does not match', r.stderr)
        self.assertFalse((fx.keys / 'stage2.key').exists())
        self.assertEqual((d / 'stage2.key').read_bytes(), seed)

    def test_adopt_refuses_a_different_key_already_adopted(self):
        fx = self.fixture()
        fx.keys.mkdir(parents=True)
        (fx.keys / 'stage2.key').write_bytes(os.urandom(32))
        self.handoff(fx, os.urandom(32), owner=None)
        r = fx.run('keys', 'adopt')
        self.assertEqual(r.returncode, 1)
        self.assertIn('different Stage 2 key', r.stderr)

    def test_adopt_from_a_directory(self):
        fx = self.fixture()
        seed = os.urandom(32)
        src = fx.root / 'media/stick'
        src.mkdir(parents=True)
        (src / 'stage2.key').write_bytes(seed)
        (src / 'stage2.pub').write_bytes(sb.ed25519_public(seed))
        r = fx.run('keys', 'adopt', '--from', '/media/stick')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((fx.keys / 'stage2.key').read_bytes(), seed)
        self.assertFalse((src / 'stage2.key').exists())

    def test_adopt_syncs_esp_policy_without_stage2_key_and_preserves_file(self):
        fx = self.fixture(owner='aurora')
        d = fx.esp / 'aurora/secboot'
        d.mkdir(parents=True)
        pol = d / 'policy'
        # Legacy MEASURED_BOOT= lines are ignored silently (measured boot is always on).
        pol.write_text('MEASURED_BOOT=off\nENFORCE=on\n')
        r = fx.run('keys', 'adopt')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, '')
        self.assertNotIn('MEASURED_BOOT=', fx.conf())
        self.assertIn('ENFORCE=on', fx.conf())
        self.assertIn('SECURE_PATH=no', fx.conf())
        # Unlike stage2.key, aurora/secboot/policy stays on the ESP for Recovery.
        self.assertTrue(pol.exists())
        self.assertEqual(pol.read_text(), 'MEASURED_BOOT=off\nENFORCE=on\n')
        # Second run is a clean idempotent no-op.
        again = fx.run('keys', 'adopt')
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertNotIn('ENFORCE=', again.stdout)
        # Recovery flips ENFORCE back to off on next boot.
        pol.write_text('ENFORCE=off\n')
        revert = fx.run('keys', 'adopt')
        self.assertEqual(revert.returncode, 0, revert.stderr)
        self.assertIn('ENFORCE=off', fx.conf())
        self.assertTrue(pol.exists())

    def test_adopt_syncs_policy_alongside_stage2_key_and_keeps_policy(self):
        fx = self.fixture(owner='aurora')
        seed = os.urandom(32)
        d = self.handoff(fx, seed)
        pol = d / 'policy'
        pol.write_text('ENFORCE=on\n')
        r = fx.run('keys', 'adopt')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((fx.keys / 'stage2.key').read_bytes(), seed)
        self.assertEqual(sorted(p.name for p in d.iterdir()), ['policy'])
        self.assertIn('KEY_OWNER=owner', fx.conf())
        self.assertNotIn('MEASURED_BOOT=', fx.conf())
        self.assertIn('ENFORCE=on', fx.conf())
        # Syncing ENFORCE=on must never flip SECURE_PATH=yes on its own.
        self.assertIn('SECURE_PATH=no', fx.conf())

    def test_adopt_ignores_invalid_policy_lines_and_symlinks(self):
        fx = self.fixture(owner='aurora')
        d = fx.esp / 'aurora/secboot'
        d.mkdir(parents=True)
        pol = d / 'policy'
        pol.write_text('# comment\nMEASURED_BOOT=off\nENFORCE=bogus\nEXTRA=yes\nmalformed\n')
        r = fx.run('keys', 'adopt')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('MEASURED_BOOT=', fx.conf())
        self.assertIn('ENFORCE=off', fx.conf())
        self.assertIn('is not on or off', r.stderr)
        self.assertIn('unknown policy key EXTRA', r.stderr)
        self.assertNotIn('MEASURED_BOOT', r.stderr)
        # Symlink policy file is refused cleanly.
        target = fx.root / 'etc/hostname'
        target.write_text('ENFORCE=on\n')
        pol.unlink()
        pol.symlink_to(target)
        rsym = fx.run('keys', 'adopt')
        self.assertEqual(rsym.returncode, 0)
        self.assertIn('non-regular policy file', rsym.stderr)
        self.assertIn('ENFORCE=off', fx.conf())

    def test_adopt_mismatch_does_not_sync_policy(self):
        fx = self.fixture(owner='aurora')
        seed = os.urandom(32)
        d = self.handoff(fx, seed, pub=sb.ed25519_public(os.urandom(32)))
        (d / 'policy').write_text('ENFORCE=on\n')
        r = fx.run('keys', 'adopt')
        self.assertEqual(r.returncode, 1)
        self.assertIn('ENFORCE=off', fx.conf())

    def test_status_reports_esp_policy_and_drift(self):
        fx = self.fixture(owner='aurora')
        st0 = json.loads(fx.run('status', '--json').stdout)
        self.assertIsNone(st0['esp_policy'])
        self.assertNotIn('MEASURED_BOOT', st0['config'])
        self.assertEqual(st0['config']['ENFORCE'], 'off')
        d = fx.esp / 'aurora/secboot'
        d.mkdir(parents=True)
        (d / 'policy').write_text('ENFORCE=on\n')
        st1 = json.loads(fx.run('status', '--json').stdout)
        self.assertNotIn('measured_boot', st1['esp_policy'])
        self.assertEqual(st1['esp_policy']['enforce'], 'on')
        txt = fx.run('status').stdout
        self.assertIn('ESP policy', txt)
        self.assertIn('differs from /etc/aurora/secboot.conf: ENFORCE', txt)

    def test_adopt_policy_with_read_only_config(self):
        fx = self.fixture(owner='aurora')
        conf_target = fx.root / 'nix/store/secboot.conf'
        conf_target.parent.mkdir(parents=True)
        conf_target.write_text(fx.conf())
        conf_path = fx.root / 'etc/aurora/secboot.conf'
        conf_path.unlink()
        conf_path.symlink_to(conf_target)
        d = fx.esp / 'aurora/secboot'
        d.mkdir(parents=True)
        (d / 'policy').write_text('ENFORCE=on\n')
        r = fx.run('keys', 'adopt')
        self.assertEqual(r.returncode, 0)
        self.assertIn('system configuration', r.stderr)
        self.assertTrue((d / 'policy').exists())


class UkiTests(TempCase):
    def test_build_signs_with_the_db_key(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        uk = fx.calls('ukify')[0]
        self.assertEqual(uk[1], 'build')
        args = uk[2:]

        def opt(name):
            return args[args.index(name) + 1]
        self.assertEqual(opt('--linux'), str(fx.root / f'usr/lib/modules/{KVER}/vmlinuz'))
        self.assertEqual(opt('--initrd'), str(fx.root / f'boot/initramfs-{KVER}.img'))
        self.assertEqual(opt('--uname'), KVER)
        self.assertEqual(opt('--stub'), str(fx.root / 'usr/lib/systemd/boot/efi/linuxaa64.efi.stub'))
        self.assertEqual(opt('--os-release'), '@' + str(fx.root / 'etc/os-release'))
        self.assertEqual(opt('--cmdline'), 'root=UUID=x ro rhgb quiet aurora.vendorfw=none lockdown=integrity' + SECURE)
        self.assertNotIn('--devicetree', args)
        sign = fx.calls('sbsign')[0]
        self.assertEqual(sign[sign.index('--key') + 1], str(fx.keys / 'db.key'))
        self.assertEqual(sign[sign.index('--cert') + 1], str(fx.keys / 'db.crt'))
        self.assertTrue(fx.uki().exists())
        self.assertEqual(sb.verdict(str(fx.uki()), None), 'other-key')
        self.assertEqual([p.name for p in fx.uki().parent.iterdir()], [fx.uki().name])
        self.assertIn('sha256', r.stdout)

    def test_build_without_keys_is_unsigned_with_a_warning(self):
        fx = self.fixture(owner='aurora')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('unsigned', r.stderr)
        self.assertIn('KEY_OWNER=aurora', r.stderr)
        self.assertEqual(fx.calls('sbsign'), [])
        self.assertEqual(sb.verdict(str(fx.uki()), None), 'unsigned')

    def test_build_options(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        (fx.root / 'tmp').mkdir()
        (fx.root / 'tmp/cmd').write_text('root=/dev/x init=/bin/sh panic=5\n')
        (fx.root / 'tmp/a.img').write_bytes(b'a')
        (fx.root / 'tmp/b.img').write_bytes(b'b')
        r = fx.run('uki', 'build', KVER, '--image', f'/usr/lib/modules/{OLD}/vmlinuz', '--initrd', '/tmp/a.img',
                   '--initrd', '/tmp/b.img', '--cmdline-file', '/tmp/cmd', '--lab', '--output', '/tmp/out.efi',
                   '--no-sign')
        self.assertEqual(r.returncode, 0, r.stderr)
        args = fx.calls('ukify')[0]
        self.assertEqual(args[args.index('--cmdline') + 1],
                         'root=/dev/x panic=5 aurora.vendorfw=none lockdown=integrity' + SECURE)
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == '--initrd'],
                         [str(fx.root / 'tmp/a.img'), str(fx.root / 'tmp/b.img')])
        self.assertEqual(args[args.index('--linux') + 1], str(fx.root / f'usr/lib/modules/{OLD}/vmlinuz'))
        self.assertTrue((fx.root / 'tmp/out.efi').exists())
        self.assertEqual(fx.calls('sbsign'), [])

    def test_build_refusals(self):
        fx = self.fixture()
        (fx.root / f'boot/initramfs-{KVER}.img').unlink()
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 1)
        self.assertIn('no initramfs', r.stderr)
        r = fx.run('uki', 'build', '../../etc')
        self.assertEqual(r.returncode, 1)
        env = {**fx.env, 'PATH': '/nonexistent'}
        r = fx.run('uki', 'build', OLD, env=env)
        self.assertEqual(r.returncode, 1)
        self.assertIn('ukify is not installed', r.stderr)

    def test_build_discovers_arch_pkgbase_initramfs(self):
        fx = self.fixture()
        (fx.root / f'boot/initramfs-{KVER}.img').unlink()
        (fx.root / f'usr/lib/modules/{KVER}/pkgbase').write_text('linux-aurora\n')
        (fx.root / 'boot/initramfs-linux-aurora.img').write_bytes(b'initramfs arch')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        cmd = fx.calls('ukify')[0]
        self.assertEqual(cmd[cmd.index('--initrd') + 1], str(fx.root / 'boot/initramfs-linux-aurora.img'))

        # Path traversal in pkgbase must be ignored (fail closed).
        (fx.root / f'usr/lib/modules/{KVER}/pkgbase').write_text('../evil\n')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 1)
        self.assertIn('no initramfs', r.stderr)

    def test_only_signed_output_staged_on_esp(self):
        fx = self.fixture()
        fx.run('keys', 'create').check_returncode()
        scratch = fx.base / 'scratch'
        scratch.mkdir()
        r = fx.run('uki', 'build', KVER, env={**fx.env, 'TMPDIR': str(scratch)})
        self.assertEqual(r.returncode, 0, r.stderr)
        build = fx.calls('ukify')[0]
        sign = fx.calls('sbsign')[0]
        unsigned = Path(build[build.index('--output') + 1])
        self.assertIn(scratch, unsigned.parents)
        self.assertEqual(sign[-1], str(unsigned))
        self.assertEqual(Path(sign[sign.index('--output') + 1]).parent, fx.uki().parent)
        self.assertEqual(list(scratch.iterdir()), [])
        self.assertEqual(list(fx.uki().parent.iterdir()), [fx.uki()])

    def test_signer_failure_keeps_previous_uki_and_cleans_both_locations(self):
        fx = self.fixture()
        fx.run('keys', 'create').check_returncode()
        fx.run('uki', 'build', KVER).check_returncode()
        previous = fx.uki().read_bytes()
        scratch = fx.base / 'scratch'
        scratch.mkdir()
        (fx.bin / 'sbsign').write_text(
            f'#!{sys.executable}\nimport sys\n'
            'open(sys.argv[sys.argv.index("--output") + 1], "wb").write(b"partial")\n'
            'sys.exit(3)\n')
        r = fx.run('uki', 'build', KVER, env={**fx.env, 'TMPDIR': str(scratch)})
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(fx.uki().read_bytes(), previous)
        self.assertEqual(list(fx.uki().parent.iterdir()), [fx.uki()])
        self.assertEqual(list(scratch.iterdir()), [])

    def test_verification_failure_preserves_signed_esp_image(self):
        fx = self.fixture()
        fx.run('keys', 'create').check_returncode()
        fx.run('uki', 'build', KVER).check_returncode()
        previous = fx.uki().read_bytes()
        (fx.root / 'etc/kernel/cmdline').write_text('root=UUID=x ro quiet\n')
        scratch = fx.base / 'scratch'
        scratch.mkdir()
        (fx.bin / 'sbverify').write_text(f'#!{sys.executable}\nimport sys\nsys.exit(1)\n')
        r = fx.run('uki', 'build', KVER, env={**fx.env, 'TMPDIR': str(scratch)})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('did not verify', r.stderr)
        self.assertEqual(fx.uki().read_bytes(), previous)
        self.assertEqual(list(fx.uki().parent.iterdir()), [fx.uki()])
        self.assertEqual(list(scratch.iterdir()), [])

    def test_failed_ukify_leaves_no_temporary_files(self):
        fx = self.fixture()
        (fx.bin / 'ukify').write_text(f'#!{sys.executable}\nimport sys\nsys.stderr.write("boom\\n")\nsys.exit(3)\n')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 1)
        self.assertIn('boom', r.stderr)
        self.assertEqual(list((fx.esp / 'EFI/Linux').iterdir()), [])

    def test_verify_and_remove(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        fx.run('uki', 'build', KVER)
        fx.run('uki', 'build', OLD, '--no-sign')
        r = fx.run('uki', 'verify')
        self.assertEqual(r.returncode, 1)
        self.assertIn(f'{fx.uki()}: verified', r.stdout)
        self.assertIn(f'{fx.uki(OLD)}: unsigned', r.stdout)
        self.assertEqual(fx.run('uki', 'verify', str(fx.uki())).returncode, 0)
        self.assertEqual(fx.run('uki', 'remove', OLD).returncode, 0)
        self.assertFalse(fx.uki(OLD).exists())
        self.assertEqual(fx.run('uki', 'verify').returncode, 0)
        self.assertIn('nothing to remove', fx.run('uki', 'remove', OLD).stdout)

    def test_verify_other_key(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        fx.run('uki', 'build', KVER)
        fx.run('keys', 'create', '--force')
        r = fx.run('uki', 'verify')
        self.assertEqual(r.returncode, 1)
        self.assertIn('other-key', r.stdout)

    def test_verify_needs_a_db_certificate(self):
        fx = self.fixture(owner='aurora')
        fx.run('uki', 'build', KVER)
        r = fx.run('uki', 'verify')
        self.assertEqual(r.returncode, 1)
        self.assertIn('db.crt', r.stderr)

    def test_version_order(self):
        self.assertEqual(sb.newest(['6.9.1', '6.10.0', '6.10.0~rc7']), '6.10.0')
        self.assertEqual(sb.newest([OLD, KVER]), KVER)
        self.assertEqual(sb.vercmp('7.2.10~rc1', '7.2.10'), -1)


class VendorFirmwareTests(TempCase):
    """aurora.vendorfw= binds the ESP's vendor firmware archive to the UKI."""

    def cmdline_of(self, fx):
        args = fx.calls('ukify')[-1]
        return args[args.index('--cmdline') + 1].split()

    def archive(self, fx, data):
        (fx.esp / 'vendorfw').mkdir(parents=True, exist_ok=True)
        (fx.esp / 'vendorfw/firmware.cpio').write_bytes(data)
        return 'sha256:' + hashlib.sha256(data).hexdigest()

    def test_no_archive_trusts_none(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('aurora.vendorfw=none', self.cmdline_of(fx))
        self.assertEqual((fx.keys / 'vendorfw.sha256').read_text(), 'none\n', 'none is pinned too')
        self.archive(fx, b'')
        r = fx.run('uki', 'build', KVER)
        self.assertIn('aurora.vendorfw=none', self.cmdline_of(fx), 'an empty archive is no archive')
        self.assertNotIn('not the one pinned', r.stderr)

    def test_an_archive_that_appears_after_none_is_refused(self):
        # A routine rebuild must not bless an archive someone put on the ESP later.
        fx = self.fixture()
        fx.run('keys', 'create')
        fx.run('uki', 'build', KVER)
        self.archive(fx, b'planted archive')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('aurora.vendorfw=none', self.cmdline_of(fx))
        self.assertIn('not the one pinned', r.stderr)
        self.assertEqual((fx.keys / 'vendorfw.sha256').read_text(), 'none\n')
        (fx.keys / 'vendorfw.sha256').unlink()
        fx.run('uki', 'build', KVER)
        self.assertIn('aurora.vendorfw=' + 'sha256:' + hashlib.sha256(b'planted archive').hexdigest(),
                      self.cmdline_of(fx), 'until the owner removes the pin')

    def test_first_build_pins_the_archive(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        one = self.archive(fx, b'archive one')
        r = fx.run('cmdline')
        self.assertIn(f'aurora.vendorfw={one} lockdown=integrity', r.stdout)
        self.assertFalse((fx.keys / 'vendorfw.sha256').exists(), 'printing the command line pins nothing')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.cmdline_of(fx).count(f'aurora.vendorfw={one}'), 1)
        pin = fx.keys / 'vendorfw.sha256'
        self.assertEqual(pin.read_text(), one + '\n')
        self.assertEqual(stat.S_IMODE(pin.stat().st_mode), 0o600)

    def test_a_changed_archive_keeps_the_pin_until_it_is_removed(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        one = self.archive(fx, b'archive one')
        fx.run('uki', 'build', KVER)
        two = self.archive(fx, b'archive two')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f'aurora.vendorfw={one}', self.cmdline_of(fx))
        self.assertIn('not the one pinned', r.stderr)
        (fx.keys / 'vendorfw.sha256').unlink()
        fx.run('uki', 'build', KVER)
        self.assertIn(f'aurora.vendorfw={two}', self.cmdline_of(fx))
        self.assertEqual((fx.keys / 'vendorfw.sha256').read_text(), two + '\n')

    def assert_refused_untouched(self, r, fx, needle, pin=None):
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(needle, r.stderr)
        self.assertNotIn('Traceback', r.stderr)
        self.assertFalse(fx.uki().exists(), 'no UKI may be published')
        if pin is not None:
            self.assertEqual((fx.keys / 'vendorfw.sha256').read_bytes(), pin, 'the pin is never replaced')

    def test_a_bad_pin_is_refused_and_kept(self):
        # A pin that is not none or sha256:<64 hex> (garbage, non-UTF-8, oversized) stops the build.
        for raw in (b'sha256:XYZ\n', b'\xff\xfe\x00none\n', b'none' + b' ' * 5000, b''):
            with self.subTest(raw=raw[:16]):
                fx = Fixture(tempfile.mkdtemp(dir=self.tmp))
                fx.run('keys', 'create')
                self.archive(fx, b'archive one')
                (fx.keys / 'vendorfw.sha256').write_bytes(raw)
                r = fx.run('uki', 'build', KVER)
                self.assert_refused_untouched(r, fx, 'holds no vendor firmware digest', raw)
                r = fx.run('cmdline')
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn('holds no vendor firmware digest', r.stderr)

    def test_an_unreadable_pin_is_refused_never_replaced(self):
        cases = {
            'a directory': lambda pin: pin.mkdir(),
            'a symlink': lambda pin: ((pin.parent / 'elsewhere').write_text('none\n'),
                                      pin.symlink_to('elsewhere')),
            'a dangling symlink': lambda pin: pin.symlink_to('missing'),
        }
        if os.geteuid() != 0:
            cases['unreadable'] = lambda pin: (pin.write_text('none\n'), pin.chmod(0))
        for what, make in cases.items():
            with self.subTest(what=what):
                fx = Fixture(tempfile.mkdtemp(dir=self.tmp))
                fx.run('keys', 'create')
                self.archive(fx, b'archive one')
                pin = fx.keys / 'vendorfw.sha256'
                make(pin)
                r = fx.run('uki', 'build', KVER)
                self.assert_refused_untouched(r, fx, 'vendor firmware pin')
                self.assertTrue(os.path.lexists(pin))
                self.assertEqual(pin.is_symlink(), 'symlink' in what, 'the pin was not replaced')
                self.assertEqual(pin.is_dir(), what == 'a directory')
                if what == 'unreadable':
                    pin.chmod(0o600)
                    self.assertEqual(pin.read_text(), 'none\n')

    def test_an_unreadable_esp_archive_is_refused_not_absent(self):
        # Only a missing archive means none; anything else must not pin none or hide a mismatch.
        def symlink(fx):
            (fx.esp / 'elsewhere').write_bytes(b'archive one')
            (fx.esp / 'vendorfw').mkdir(parents=True)
            (fx.esp / 'vendorfw/firmware.cpio').symlink_to('../elsewhere')
        cases = {
            'a directory': lambda fx: (fx.esp / 'vendorfw/firmware.cpio').mkdir(parents=True),
            'a symlink': symlink,
            'under a file': lambda fx: (fx.esp / 'vendorfw').write_bytes(b'not a directory'),
        }
        if os.geteuid() != 0:
            cases['unreadable'] = lambda fx: (self.archive(fx, b'archive one'),
                                              (fx.esp / 'vendorfw/firmware.cpio').chmod(0))
        for what, make in cases.items():
            for pinned in (None, b'none\n'):
                with self.subTest(what=what, pinned=pinned):
                    fx = Fixture(tempfile.mkdtemp(dir=self.tmp))
                    fx.run('keys', 'create')
                    if pinned is not None:
                        (fx.keys / 'vendorfw.sha256').write_bytes(pinned)
                    make(fx)
                    r = fx.run('uki', 'build', KVER)
                    self.assert_refused_untouched(r, fx, 'vendor firmware archive', pinned)
                    if pinned is None:
                        self.assertFalse((fx.keys / 'vendorfw.sha256').exists(), 'nothing is pinned')
                    if what == 'unreadable':
                        (fx.esp / 'vendorfw/firmware.cpio').chmod(0o600)

    def test_a_failed_first_build_pins_nothing(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        one = self.archive(fx, b'archive one')
        pin = fx.keys / 'vendorfw.sha256'
        (fx.root / 'tmp').mkdir()
        (fx.root / 'tmp/cmd').write_text('root=fstab foo="bar\n')
        r = fx.run('uki', 'build', KVER, '--cmdline-file', '/tmp/cmd')
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn('unclosed quote', r.stderr)
        self.assertFalse(pin.exists(), 'a refused command line pins nothing')
        (fx.bin / 'ukify').unlink()
        r = fx.run('uki', 'build', KVER, env={**fx.env, 'PATH': str(fx.bin)})  # no host ukify either
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn('ukify is not installed', r.stderr)
        self.assertFalse(pin.exists(), 'a missing ukify pins nothing')
        (fx.bin / 'sbsign').write_text(f'#!{sys.executable}\nimport sys\nsys.exit(3)\n')
        (fx.bin / 'ukify').write_text(f'#!{sys.executable}\n' + FAKE_TOOLS['ukify'])
        (fx.bin / 'ukify').chmod(0o755)
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertFalse(pin.exists(), 'a failed signature pins nothing')
        (fx.bin / 'sbsign').write_text(f'#!{sys.executable}\n' + FAKE_TOOLS['sbsign'])
        out = fx.root / 'tmp/out.efi'
        out.mkdir()
        r = fx.run('uki', 'build', KVER, '--output', str(out))
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertFalse(pin.exists(), 'a UKI that could not be published pins nothing')
        self.archive(fx, b'archive two')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        two = 'sha256:' + hashlib.sha256(b'archive two').hexdigest()
        self.assertNotEqual(one, two)
        self.assertEqual(pin.read_text(), two + '\n', 'the first build that succeeds pins')
        self.assertIn(f'aurora.vendorfw={two}', self.cmdline_of(fx))

    def racing_ukify(self, fx, value):
        """A ukify during which another build commits (or replaces, or removes) the pin."""
        pin = fx.keys / 'vendorfw.sha256'
        act = (f'open({str(pin)!r}, "w").write({value!r})' if value is not None
               else f'os.unlink({str(pin)!r})')
        (fx.bin / 'ukify').write_text(f'#!{sys.executable}\n' + FAKE_TOOLS['ukify'] + act + '\n')
        (fx.bin / 'ukify').chmod(0o755)

    def test_a_concurrent_first_pin_wins_and_the_loser_publishes_nothing(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        one = self.archive(fx, b'archive one')
        other = 'sha256:' + '1' * 64
        self.racing_ukify(fx, other + '\n')
        r = fx.run('uki', 'build', KVER)
        self.assert_refused_untouched(r, fx, f'now pins {other}', (other + '\n').encode())
        self.assertNotIn(one, (fx.keys / 'vendorfw.sha256').read_text())
        # The winner wrote the same binding: this build's UKI is good and goes in.
        (fx.keys / 'vendorfw.sha256').unlink()
        self.racing_ukify(fx, one + '\n')
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(fx.uki().exists())
        self.assertEqual((fx.keys / 'vendorfw.sha256').read_text(), one + '\n')

    def test_a_pin_changed_or_removed_during_a_build_stops_it(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        one = self.archive(fx, b'archive one')
        fx.run('uki', 'build', KVER)
        fx.uki().unlink()
        self.racing_ukify(fx, 'none\n')
        r = fx.run('uki', 'build', KVER)
        self.assert_refused_untouched(r, fx, 'now pins none', b'none\n')
        (fx.keys / 'vendorfw.sha256').write_text(one + '\n')
        self.racing_ukify(fx, None)
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn('was removed while this UKI was built', r.stderr)
        self.assertFalse(fx.uki().exists())
        self.assertFalse((fx.keys / 'vendorfw.sha256').exists(), 'a removed pin is not put back')

    def test_the_first_pin_is_created_exclusively(self):
        # The commit must never replace a pin that appeared after the lock check (O_EXCL / link).
        fx = self.fixture()
        fx.run('keys', 'create')
        sysobj = sb.System(str(fx.root))
        cfg = sysobj.config()
        pin = fx.keys / 'vendorfw.sha256'
        published = []
        real = sb.vendorfw_read_pin

        def late_winner(path):
            value = real(path)
            if value is None and not pin.exists():
                pin.write_text('none\n')
            return value
        sb.vendorfw_read_pin = late_winner
        try:
            with self.assertRaises(sb.Refusal) as e:
                sb.vendorfw_commit_and_publish(sysobj, cfg, 'sha256:' + '2' * 64, True,
                                               lambda: published.append(1))
        finally:
            sb.vendorfw_read_pin = real
        self.assertIn('pinned by another build', str(e.exception))
        self.assertEqual(published, [])
        self.assertEqual(pin.read_text(), 'none\n')
        self.assertEqual([n for n in os.listdir(fx.keys) if n.startswith('.vendorfw.sha256.')], [])

    def test_no_command_line_binding_overrides_the_pin(self):
        # After a GRUB boot /proc/cmdline comes from the ESP; nothing there may name the archive.
        fx = self.fixture()
        fx.run('keys', 'create')
        one = self.archive(fx, b'archive one')
        fx.run('uki', 'build', KVER)
        planted = 'sha256:' + '0' * 64
        (fx.root / 'tmp').mkdir()
        (fx.root / 'tmp/cmd').write_text(f'root=fstab aurora.vendorfw={planted}\n')
        sources = {
            '/etc/kernel/cmdline': lambda: (fx.root / 'etc/kernel/cmdline').write_text(
                f'root=UUID=x aurora.vendorfw={planted} aurora.vendorfw=\n'),
            '/proc/cmdline': lambda: ((fx.root / 'etc/kernel/cmdline').unlink(),
                                      (fx.root / 'proc/cmdline').write_text(
                                          f'BOOT_IMAGE=/vmlinuz root=UUID=x aurora.vendorfw={planted}\n')),
            '--cmdline-file': lambda: None,
        }
        for origin, prepare in sources.items():
            with self.subTest(origin=origin):
                prepare()
                extra = ('--cmdline-file', '/tmp/cmd') if origin == '--cmdline-file' else ()
                r = fx.run('uki', 'build', KVER, *extra)
                self.assertEqual(r.returncode, 0, r.stderr)
                tokens = self.cmdline_of(fx)
                self.assertEqual([t for t in tokens if t.startswith('aurora.vendorfw=')], [f'aurora.vendorfw={one}'])
                self.assertIn(f"removed 'aurora.vendorfw={planted}'", r.stderr)
                self.assertEqual((fx.keys / 'vendorfw.sha256').read_text(), one + '\n')

    def test_an_image_builders_binding_that_names_the_pin_is_kept_once(self):
        # NixOS binds the archive in its module from the same pin.
        fx = self.fixture()
        fx.run('keys', 'create')
        one = self.archive(fx, b'archive one')
        fx.run('uki', 'build', KVER)
        (fx.root / 'tmp').mkdir()
        (fx.root / 'tmp/cmd').write_text(f'root=fstab aurora.vendorfw={one}\n')
        r = fx.run('uki', 'build', KVER, '--cmdline-file', '/tmp/cmd')
        self.assertEqual(r.returncode, 0, r.stderr)
        tokens = self.cmdline_of(fx)
        self.assertEqual([t for t in tokens if t.startswith('aurora.vendorfw=')], [f'aurora.vendorfw={one}'])
        self.assertNotIn('removed', r.stderr)

    def test_every_spelling_of_the_binding_is_removed(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        one = self.archive(fx, b'archive one')
        planted = 'sha256:' + '0' * 64
        spellings = ('aurora.vendorfw', f'"aurora.vendorfw={planted}"', f'aurora.vendorfw="{planted}"',
                     'aurora.vendorfw=')
        (fx.root / 'tmp').mkdir()
        (fx.root / 'tmp/cmd').write_text('root=fstab ' + ' '.join(spellings) + '\n')
        r = fx.run('uki', 'build', KVER, '--cmdline-file', '/tmp/cmd')
        self.assertEqual(r.returncode, 0, r.stderr)
        tokens = self.cmdline_of(fx)
        self.assertEqual([t for t in tokens if 'vendorfw' in t], [f'aurora.vendorfw={one}'])
        for t in spellings:
            self.assertIn(f"removed '{t}'", r.stderr)


class LoaderDurabilityTests(TempCase):
    def _held_inodes(self):
        held = []
        for name in os.listdir('/proc/self/fd'):
            try:
                held.append(os.fstat(int(name)).st_ino)
            except OSError:
                pass
        return held

    def test_loader_syncs_directory_before_moved_inode(self):
        src = Path(self.tmp) / 'new'
        dst = Path(self.tmp) / 'loader'
        src.write_bytes(b'new')
        dst.write_bytes(b'old')
        old = dst.stat().st_ino
        order = []
        sync = os.fsync

        def record(fd):
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                # The previous file must still be held open while the directory
                # entry and moved inode are written back to VFAT.
                self.assertIn(old, self._held_inodes())
                order.append('directory')
            elif st.st_ino == dst.stat().st_ino:
                self.assertIn(old, self._held_inodes())
                order.append('installed')
            else:
                order.append('staged')
            sync(fd)

        with mock.patch.object(sb.os, 'fsync', side_effect=record):
            sb.atomic_copy(str(src), str(dst))
        self.assertEqual(order, ['staged', 'directory', 'installed'])
        self.assertEqual(dst.read_bytes(), b'new')

    def test_replace_loader_creates_missing_target_in_sync_order(self):
        src = Path(self.tmp) / 'staged'
        dst = Path(self.tmp) / 'fresh'
        src.write_bytes(b'fresh-loader')
        order = []
        sync = os.fsync

        def record(fd):
            st = os.fstat(fd)
            order.append('directory' if stat.S_ISDIR(st.st_mode) else 'installed')
            sync(fd)

        with mock.patch.object(sb.os, 'fsync', side_effect=record):
            sb.replace_loader(str(src), str(dst))
        self.assertEqual(order, ['directory', 'installed'])
        self.assertEqual(dst.read_bytes(), b'fresh-loader')
        self.assertFalse(src.exists())

    def test_uki_build_replaces_existing_uki_in_loader_sync_order(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        fx.run('uki', 'build', KVER)
        out = fx.uki()
        old = out.stat().st_ino
        system = sb.System(str(fx.root))
        args = sb.parser().parse_args(['uki', 'build', KVER, '--no-sign'])
        order = []
        sync = os.fsync

        def record(fd):
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                if st.st_ino == out.parent.stat().st_ino:
                    self.assertIn(old, self._held_inodes())
                    order.append('directory')
            elif st.st_ino == out.stat().st_ino:
                self.assertIn(old, self._held_inodes())
                order.append('installed')
            else:
                order.append('staged')
            sync(fd)

        with mock.patch.dict(os.environ, fx.env, clear=True), \
             contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()):
            with mock.patch.object(sb.os, 'fsync', side_effect=record):
                rc = sb.cmd_uki_build(system, system.config(), args)
        self.assertEqual(rc, 0)
        self.assertEqual(order[-3:], ['staged', 'directory', 'installed'])

    def test_stage2_sign_replaces_stage2_in_loader_sync_order(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        target = fx.esp / 'm1n1/boot.bin'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(stage2_image())
        old = target.stat().st_ino
        system = sb.System(str(fx.root))
        args = sb.parser().parse_args(['stage2', 'sign', '--path', str(target)])
        order = []
        sync = os.fsync

        def record(fd):
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                if st.st_ino == target.parent.stat().st_ino:
                    self.assertIn(old, self._held_inodes())
                    order.append('directory')
            elif st.st_ino == target.stat().st_ino:
                self.assertIn(old, self._held_inodes())
                order.append('installed')
            else:
                order.append('staged')
            sync(fd)

        with mock.patch.dict(os.environ, fx.env, clear=True), \
             contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()):
            with mock.patch.object(sb, 'sign_stage2_bytes', side_effect=lambda s, c, a, d, k, v: d + b'SIGNED'), \
                 mock.patch.object(sb, 'check_stage2_update', return_value=None), \
                 mock.patch.object(sb, 'trailer_key_id', return_value='deadbeef'), \
                 mock.patch.object(sb.os, 'fsync', side_effect=record):
                rc = sb.cmd_stage2_sign(system, system.config(), args)
        self.assertEqual(rc, 0)
        self.assertEqual(order, ['staged', 'directory', 'installed'])
        self.assertTrue(target.read_bytes().endswith(b'SIGNED'))

    def test_loader_does_not_report_success_on_sync_error(self):
        for failure in ('file', 'directory'):
            with self.subTest(failure=failure):
                src = Path(self.tmp) / 'new'
                dst = Path(self.tmp) / 'loader'
                src.write_bytes(b'new')
                dst.write_bytes(b'old')

                def fail(fd):
                    st = os.fstat(fd)
                    if (stat.S_ISDIR(st.st_mode) if failure == 'directory'
                            else st.st_ino == dst.stat().st_ino):
                        raise OSError(errno.EIO, 'writeback')

                with mock.patch.object(sb.os, 'fsync', side_effect=fail):
                    with self.assertRaisesRegex(OSError, 'writeback'):
                        sb.atomic_copy(str(src), str(dst))
                self.assertEqual(dst.read_bytes(), b'new')
                self.assertEqual(set(Path(self.tmp).iterdir()), {src, dst})

    def test_restore_sync_failure_keeps_secure_path_setting(self):
        fx = self.fixture(extra_conf='SECURE_PATH=yes\n')
        system = sb.System(str(fx.root))
        loader = fx.esp / sb.BOOT_LOADER
        saved = fx.esp / sb.SAVED_LOADER
        loader.rename(saved)
        original = saved.read_bytes()
        with mock.patch.object(sb.os, 'fsync', side_effect=OSError(errno.EIO, 'writeback')):
            with self.assertRaisesRegex(OSError, 'writeback'):
                sb.cmd_disable(system, system.config(), None)
        self.assertEqual(loader.read_bytes(), original)
        self.assertIn('SECURE_PATH=yes', fx.conf())


class SecurePathTests(TempCase):
    def ready(self, owner='owner'):
        fx = self.fixture(owner=owner)
        if owner != 'aurora':
            fx.run('keys', 'create')
        fx.run('uki', 'build', OLD)
        fx.run('uki', 'build', KVER)
        return fx

    def test_enable_refused_for_aurora_owner(self):
        fx = self.ready(owner='aurora')
        r = fx.run('enable')
        self.assertEqual(r.returncode, 1)
        self.assertIn('KEY_OWNER=aurora', r.stderr)
        self.assertIn('SECURE_PATH=no', fx.conf())
        self.assertTrue((fx.esp / 'EFI/BOOT/BOOTAA64.EFI').read_bytes().endswith(b'shim'))

    def test_enable_refused_without_a_verified_uki(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        fx.run('uki', 'build', KVER, '--no-sign')
        r = fx.run('enable')
        self.assertEqual(r.returncode, 1)
        self.assertIn('no verified UKI', r.stderr)
        self.assertFalse((fx.esp / sb.SAVED_LOADER).exists())

    def test_owner_signed_non_uki_is_not_a_boot_candidate(self):
        fx = self.ready()
        loader = fx.esp / sb.BOOT_LOADER
        previous = loader.read_bytes()
        subprocess.run([str(fx.bin / 'sbsign'), '--key', str(fx.keys / 'db.key'),
                        '--cert', str(fx.keys / 'db.crt'), '--output', str(fx.uki()), str(loader)],
                       env=fx.env, check=True)
        r = fx.run('uki', 'verify')
        self.assertEqual(r.returncode, 1)
        self.assertIn(f'{fx.uki()}: not-uki', r.stdout)
        r = fx.run('enable')
        self.assertEqual(r.returncode, 1)
        self.assertIn('no verified UKI', r.stderr)
        self.assertEqual(loader.read_bytes(), previous)
        self.assertFalse((fx.esp / sb.SAVED_LOADER).exists())
        self.assertIn('SECURE_PATH=no', fx.conf())

    def test_enable_installs_the_newest_and_disable_restores_shim(self):
        fx = self.ready()
        shim = (fx.esp / 'EFI/BOOT/BOOTAA64.EFI').read_bytes()
        r = fx.run('enable')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((fx.esp / sb.SAVED_LOADER).read_bytes(), shim)
        self.assertEqual((fx.esp / sb.BOOT_LOADER).read_bytes(), fx.uki().read_bytes())
        self.assertIn('SECURE_PATH=yes          # no:', fx.conf())
        self.assertIn('SECURE_PATH=yes', r.stdout)
        again = fx.run('enable')
        self.assertIn('nothing changed', again.stdout)
        self.assertEqual((fx.esp / sb.SAVED_LOADER).read_bytes(), shim)
        r = fx.run('disable')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((fx.esp / sb.BOOT_LOADER).read_bytes(), shim)
        self.assertFalse((fx.esp / sb.SAVED_LOADER).exists())
        self.assertIn('SECURE_PATH=no', fx.conf())
        self.assertIn('nothing changed', fx.run('disable').stdout)

    def test_disable_refuses_without_a_saved_loader(self):
        fx = self.ready()
        fx.run('enable')
        (fx.esp / sb.SAVED_LOADER).unlink()
        r = fx.run('disable')
        self.assertEqual(r.returncode, 1)
        self.assertIn('no saved loader', r.stderr)

    def test_status_reports_verdicts_and_first_gap(self):
        fx = self.ready()
        fx.run('enable')
        bs = fx.root / 'sys/firmware/aurora/boot_security'
        bs.mkdir(parents=True)
        (bs / 'state').write_text('verified\n')
        (bs / 'advisory').write_text('1\n')
        efivars = fx.root / 'sys/firmware/efi/efivars'
        efivars.mkdir(parents=True)
        (efivars / f'SecureBoot-{sb.EFI_GLOBAL}').write_bytes(b'\x06\0\0\0\x01')
        (fx.root / 'sys/kernel/security').mkdir(parents=True)
        (fx.root / 'sys/kernel/security/lockdown').write_text('none [integrity] confidentiality\n')
        st = json.loads(fx.run('status', '--json').stdout)
        self.assertEqual(st['config']['SECURE_PATH'], 'yes')
        self.assertTrue(st['private_keys_on_machine'])
        self.assertEqual(st['efi']['SecureBoot'], 1)
        self.assertEqual(st['lockdown'], 'integrity')
        self.assertEqual({u['kernel']: u['verdict'] for u in st['ukis']}, {KVER: 'verified', OLD: 'verified'})
        self.assertEqual(st['boot_loader']['kind'], 'uki')
        self.assertEqual(st['boot_loader']['verdict'], 'verified')
        self.assertIn('advisory', st['first_gap'])
        (bs / 'advisory').write_text('0\n')
        text = fx.run('status').stdout
        self.assertIn('first gap: none', text)
        self.assertIn('root can sign', text)
        (efivars / f'SecureBoot-{sb.EFI_GLOBAL}').write_bytes(b'\x06\0\0\0\x00')
        self.assertIn('first gap: UEFI Secure Boot', fx.run('status').stdout)

    def test_disable_and_status_guard_unsigned_loader_under_enforcing_stage2(self):
        fx = self.ready()
        shim = (fx.esp / sb.BOOT_LOADER).read_bytes()
        fx.run('enable').check_returncode()
        uki_bytes = (fx.esp / sb.BOOT_LOADER).read_bytes()
        (fx.root / 'tmp').mkdir(exist_ok=True)
        fx.run('seed', '-o', '/tmp/seed.var').check_returncode()
        seed = (fx.root / 'tmp/seed.var').read_bytes()
        seeded_raw = sb.fill_uboot_seed(stage2_image(), seed)
        seeded_enforced = sb.fill_uboot_seed(enforcing_image(), seed)
        s2_dir = fx.esp / 'm1n1'
        s2_dir.mkdir(parents=True, exist_ok=True)
        efivars = fx.root / 'sys/firmware/efi/efivars'
        efivars.mkdir(parents=True, exist_ok=True)
        sb_var = efivars / f'SecureBoot-{sb.EFI_GLOBAL}'
        # Case 1: live UEFI SecureBoot=1 with seeded Stage 2; Case 2: dev Stage 1 (SecureBoot=0)
        # with an enforcing Stage 2 owner descriptor on the ESP.
        for label, s2_bytes, sb_val in (
            ('live-secureboot', seeded_raw, b'\x06\0\0\0\x01'),
            ('enforced-stage2', seeded_enforced, b'\x06\0\0\0\x00'),
        ):
            with self.subTest(case=label):
                (s2_dir / 'boot.bin').write_bytes(s2_bytes)
                sb_var.write_bytes(sb_val)
                (fx.esp / sb.BOOT_LOADER).write_bytes(uki_bytes)
                (fx.esp / sb.SAVED_LOADER).write_bytes(shim)
                fx.write_conf('owner', 'SECURE_PATH=yes\n')
                r = fx.run('disable')
                self.assertEqual(r.returncode, 1)
                self.assertIn('enforces UEFI Secure Boot', r.stderr)
                self.assertIn('loop', r.stderr)
                self.assertEqual((fx.esp / sb.BOOT_LOADER).read_bytes(), uki_bytes)
                self.assertEqual((fx.esp / sb.SAVED_LOADER).read_bytes(), shim)
                self.assertIn('SECURE_PATH=yes', fx.conf())
                st_ok = json.loads(fx.run('status', '--json').stdout)
                self.assertFalse(st_ok['enforcing_loader_unverified'])
                # Unsigned loader in BOOTAA64.EFI: disable refuses and status warns loudly.
                (fx.esp / sb.BOOT_LOADER).write_bytes(shim)
                r2 = fx.run('disable')
                self.assertEqual(r2.returncode, 1)
                self.assertIn('enforces UEFI Secure Boot', r2.stderr)
                st_bad = json.loads(fx.run('status', '--json').stdout)
                self.assertTrue(st_bad['enforcing_loader_unverified'])
                self.assertIn('loop', st_bad['first_gap'])
                txt = fx.run('status').stdout
                self.assertIn('warning: committed enforcing Stage 2', txt)
        # Once an unseeded Stage 2 is restored and SecureBoot=0, disable works normally.
        (s2_dir / 'boot.bin').write_bytes(stage2_image())
        sb_var.write_bytes(b'\x06\0\0\0\x00')
        (fx.esp / sb.BOOT_LOADER).write_bytes(uki_bytes)
        (fx.esp / sb.SAVED_LOADER).write_bytes(shim)
        fx.write_conf('owner', 'SECURE_PATH=yes\n')
        r_ok = fx.run('disable')
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertEqual((fx.esp / sb.BOOT_LOADER).read_bytes(), shim)
        self.assertIn('SECURE_PATH=no', fx.conf())


class ImageBuilderTests(TempCase):
    """The options an image builder (the NixOS module) passes."""

    def nixos(self):
        fx = self.fixture(conf=False)
        conf = fx.root / 'nix/store/x-secboot.conf'
        conf.parent.mkdir(parents=True)
        conf.write_text('KEY_OWNER=owner\nSECURE_PATH=yes\nKEY_DIR=/var/lib/aurora/secboot/keys\nESP=/boot\n')
        (fx.root / 'etc/aurora').mkdir(parents=True)
        os.symlink(conf, fx.root / 'etc/aurora/secboot.conf')
        gen = fx.root / 'nix/var/system-42'
        gen.mkdir(parents=True)
        (gen / 'kernel').write_bytes(b'kernel')
        (gen / 'kernel-params').write_text('init=/old root=fstab systemd.debug_shell loglevel=4\n')
        (fx.root / 'boot/EFI/BOOT').mkdir(parents=True)
        (fx.root / 'boot/EFI/BOOT/BOOTAA64.EFI').write_bytes(fake_pe(['.text']) + b'systemd-boot')
        (fx.root / 'tmp').mkdir()
        (fx.root / 'tmp/initrd').write_bytes(b'initrd')
        return fx, '/etc/aurora/secboot.conf', '/nix/var/system-42'

    def build(self, fx, conf, gen, *extra):
        return fx.run('--config', conf, 'uki', 'build', '7.2.10', '--image', f'{gen}/kernel', '--initrd', '/tmp/initrd',
                      '--cmdline-file', f'{gen}/kernel-params', '--init', f'{gen}/init',
                      '--output', '/boot/EFI/Linux/aurora-nixos-abc.efi', *extra)

    def test_config_option_replaces_the_default_file(self):
        fx = self.fixture(conf=False)
        (fx.root / 'srv').mkdir()
        (fx.root / 'srv/sb.conf').write_text('LOCKDOWN=confidentiality\n')
        self.assertTrue(fx.run('cmdline').stdout.strip().endswith('lockdown=integrity' + SECURE))
        r = fx.run('--config', '/srv/sb.conf', 'cmdline')
        self.assertTrue(r.stdout.strip().endswith('lockdown=confidentiality' + SECURE), r.stdout)
        (fx.root / 'srv/sb.conf').write_text('LOCKDOWN=none\n')
        r = fx.run('--config', '/srv/sb.conf', 'cmdline')
        self.assertEqual(r.returncode, 1)
        self.assertIn('/srv/sb.conf', r.stderr)

    def test_init_is_added_after_the_filter(self):
        fx, conf, gen = self.nixos()
        fx.run('--config', conf, 'keys', 'create')
        r = self.build(fx, conf, gen)
        self.assertEqual(r.returncode, 0, r.stderr)
        args = fx.calls('ukify')[0]
        self.assertEqual(args[args.index('--cmdline') + 1],
                         f'root=fstab loglevel=4 aurora.vendorfw=none init={gen}/init lockdown=integrity' + SECURE)
        self.assertIn("removed 'init=/old'", r.stderr)
        self.assertTrue((fx.root / 'boot/EFI/Linux/aurora-nixos-abc.efi').exists())

    def test_init_must_be_one_absolute_path(self):
        fx, conf, gen = self.nixos()
        for bad in ('relative/init', '/nix/a b', '/nix/"x'):
            r = fx.run('--config', conf, 'uki', 'build', '7.2.10', '--image', f'{gen}/kernel', '--initrd',
                       '/tmp/initrd', '--init', bad, '--output', '/out.efi')
            self.assertEqual(r.returncode, 1, bad)
            self.assertIn('--init', r.stderr)
        self.assertEqual(fx.calls('ukify'), [])

    def test_stub_option_and_environment(self):
        fx, conf, gen = self.nixos()
        (fx.root / 'usr/lib/systemd/boot/efi/linuxaa64.efi.stub').unlink()
        r = self.build(fx, conf, gen)
        self.assertEqual(r.returncode, 1)
        self.assertIn('stub', r.stderr)
        (fx.root / 'nix/store/s').mkdir()
        (fx.root / 'nix/store/s/env.stub').write_bytes(fake_pe(['.text']))
        (fx.root / 'nix/store/s/opt.stub').write_bytes(fake_pe(['.text']))
        env = {**fx.env, 'AURORA_SECBOOT_STUB': '/nix/store/s/env.stub'}
        r = fx.run('--config', conf, 'uki', 'build', '7.2.10', '--image', f'{gen}/kernel', '--initrd', '/tmp/initrd',
                   '--output', '/a.efi', env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        args = fx.calls('ukify')[-1]
        self.assertEqual(args[args.index('--stub') + 1], str(fx.root / 'nix/store/s/env.stub'))
        r = fx.run('--config', conf, 'uki', 'build', '7.2.10', '--image', f'{gen}/kernel', '--initrd', '/tmp/initrd',
                   '--output', '/b.efi', '--stub', '/nix/store/s/opt.stub', env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        args = fx.calls('ukify')[-1]
        self.assertEqual(args[args.index('--stub') + 1], str(fx.root / 'nix/store/s/opt.stub'))

    def test_os_release_option_and_sandbox_fallback(self):
        fx, conf, gen = self.nixos()
        (fx.root / 'nix/store/s').mkdir(exist_ok=True)
        (fx.root / 'nix/store/s/os-release').write_text('ID=nixos\nNAME=NixOS\n')
        r = fx.run('--config', conf, 'uki', 'build', '7.2.10', '--image', f'{gen}/kernel', '--initrd', '/tmp/initrd',
                   '--output', '/a.efi', '--os-release', '/nix/store/s/os-release')
        self.assertEqual(r.returncode, 0, r.stderr)
        args = fx.calls('ukify')[-1]
        self.assertEqual(args[args.index('--os-release') + 1], '@' + str(fx.root / 'nix/store/s/os-release'))
        r = fx.run('--config', conf, 'uki', 'build', '7.2.10', '--image', f'{gen}/kernel', '--initrd', '/tmp/initrd',
                   '--output', '/b.efi', '--os-release', '/nix/store/s/missing')
        self.assertEqual(r.returncode, 1)
        self.assertIn('missing', r.stderr)
        # No os-release anywhere (a build sandbox): ukify still gets one.
        for f in ('etc/os-release', 'usr/lib/os-release'):
            if (fx.root / f).exists():
                (fx.root / f).unlink()
        r = fx.run('--config', conf, 'uki', 'build', '7.2.10', '--image', f'{gen}/kernel', '--initrd', '/tmp/initrd',
                   '--output', '/c.efi')
        self.assertEqual(r.returncode, 0, r.stderr)
        args = fx.calls('ukify')[-1]
        text = args[args.index('--os-release') + 1]
        self.assertFalse(text.startswith('@'))
        self.assertIn('PRETTY_NAME="Linux 7.2.10"', text)

    def test_enable_given_uki_and_read_only_config(self):
        fx, conf, gen = self.nixos()
        fx.run('--config', conf, 'keys', 'create')
        self.build(fx, conf, gen)
        uki = '/boot/EFI/Linux/aurora-nixos-abc.efi'
        self.assertEqual(fx.run('--config', conf, 'uki', 'verify', uki).returncode, 0)
        loader = fx.root / 'boot/EFI/BOOT/BOOTAA64.EFI'
        saved = fx.root / 'boot' / sb.SAVED_LOADER
        before = (fx.root / 'nix/store/x-secboot.conf').read_text()
        cfg = fx.root / 'nix/store/x-secboot.conf'
        cfg.write_text(before.replace('SECURE_PATH=yes', 'SECURE_PATH=no'))
        r = fx.run('--config', conf, 'enable', '--uki', uki)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(loader.read_bytes(), (fx.root / uki.lstrip('/')).read_bytes())
        self.assertTrue(saved.read_bytes().endswith(b'systemd-boot'))
        self.assertIn('system configuration', r.stdout)
        self.assertIn('SECURE_PATH=no', cfg.read_text())
        # A UKI that does not verify is refused.
        fx.run('--config', conf, 'uki', 'build', '7.2.10', '--image', f'{gen}/kernel', '--initrd', '/tmp/initrd',
               '--output', '/boot/EFI/Linux/unsigned.efi', '--no-sign')
        r = fx.run('--config', conf, 'enable', '--uki', '/boot/EFI/Linux/unsigned.efi')
        self.assertEqual(r.returncode, 1)
        self.assertIn('not a UKI signed', r.stderr)
        r = fx.run('--config', conf, 'disable')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(loader.read_bytes().endswith(b'systemd-boot'))
        self.assertFalse(saved.exists())

    def test_adopt_with_read_only_config(self):
        fx, conf, gen = self.nixos()
        seed = os.urandom(32)
        d = fx.root / 'boot/aurora/secboot'
        d.mkdir(parents=True)
        (d / 'stage2.key').write_bytes(seed)
        (d / 'stage2.pub').write_bytes(sb.ed25519_public(seed))
        (d / 'owner').write_text('KEY_OWNER=both\n')
        r = fx.run('--config', conf, 'keys', 'adopt')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((fx.keys / 'stage2.key').read_bytes(), seed)
        self.assertFalse((d / 'stage2.key').exists())
        self.assertIn('KEY_OWNER=owner', (fx.root / 'nix/store/x-secboot.conf').read_text())
        self.assertIn('system configuration', r.stderr)


class LoaderRefreshTests(TempCase):
    def ready(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        fx.run('uki', 'build', KVER)
        return fx, fx.esp / sb.BOOT_LOADER, fx.esp / sb.SAVED_LOADER

    def test_enable_refreshes_the_saved_loader_after_a_loader_update(self):
        fx, loader, saved = self.ready()
        fx.run('enable')
        new_shim = fake_pe(['.text', '.sbat']) + b'shim 16.2'
        loader.write_bytes(new_shim)
        r = fx.run('enable')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(saved.read_bytes(), new_shim)
        self.assertEqual(loader.read_bytes(), fx.uki().read_bytes())
        self.assertEqual(fx.run('disable').returncode, 0)
        self.assertEqual(loader.read_bytes(), new_shim)

    def test_disable_keeps_a_fresh_loader_and_drops_the_stale_copy(self):
        fx, loader, saved = self.ready()
        fx.run('enable')
        new_shim = fake_pe(['.text', '.sbat']) + b'shim 16.2'
        loader.write_bytes(new_shim)
        r = fx.run('disable')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(loader.read_bytes(), new_shim)
        self.assertFalse(saved.exists())
        self.assertIn('stale', r.stdout)


class SeedTests(TempCase):
    def test_seed_parses_back(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        r = fx.run('seed', '-o', '/seed.var')
        self.assertEqual(r.returncode, 0, r.stderr)
        data = (fx.root / 'seed.var').read_bytes()
        hdr = struct.unpack_from('<QQII', data)
        self.assertEqual(hdr[1], 0x0161566966456255)
        self.assertEqual(hdr[2], len(data))
        v = sb.parse_seed(data)
        self.assertEqual(sorted(v), ['KEK', 'PK', 'db', 'dbx'])
        self.assertEqual(v['PK'][0], uuid.UUID('8be4df61-93ca-11d2-aa0d-00e098032b8c'))
        self.assertEqual(v['db'][0], uuid.UUID('d719b2cb-3d3a-4596-a3bc-dad00e67656f'))
        self.assertEqual({a for _, a, _ in v.values()}, {0x27})
        owner = uuid.UUID((fx.keys / 'owner.guid').read_text().strip())
        for k in ('PK', 'KEK', 'db'):
            esl = v[k][2]
            stype, lsize, hsize, ssize = struct.unpack_from('<16sIII', esl)
            self.assertEqual(uuid.UUID(bytes_le=stype), uuid.UUID('a5c059a1-94e4-4aa7-87b5-ab155c2bf072'))
            self.assertEqual((lsize, hsize), (len(esl), 0))
            self.assertEqual(uuid.UUID(bytes_le=esl[28:44]), owner)
            der = sb.pem_certs((fx.keys / f'{k}.crt').read_text())[0]
            self.assertEqual(esl[44:], der)
            self.assertEqual(ssize, 16 + len(der))
        self.assertEqual(v['dbx'][2], sb.no_revocations())

    def test_seed_refuses_microsoft_ca(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        import base64
        der = b'0\x82' + b'CN=Microsoft Corporation UEFI CA 2011'
        (fx.keys / 'db.crt').write_text('-----BEGIN CERTIFICATE-----\n' + base64.b64encode(der).decode() +
                                        '\n-----END CERTIFICATE-----\n')
        r = fx.run('seed', '-o', '/seed.var')
        self.assertEqual(r.returncode, 1)
        self.assertIn('Microsoft Corporation UEFI CA', r.stderr)
        self.assertFalse((fx.root / 'seed.var').exists())

    def test_seed_needs_keys(self):
        fx = self.fixture(owner='aurora')
        r = fx.run('seed', '-o', '/seed.var')
        self.assertEqual(r.returncode, 1)
        self.assertIn('keys create', r.stderr)


class BothTests(TempCase):
    """KEY_OWNER=both: the owner's db key and Aurora's UKI keys in AURORA_DB."""

    def aurora_cert(self, fx, name='aurora-uki.crt'):
        import base64
        d = fx.root / 'usr/share/aurora/secboot/aurora-db'
        d.mkdir(parents=True, exist_ok=True)
        der = b'0\x82FAKE-X509/CN=Aurora UKI ' + name.encode()
        (d / name).write_text('-----BEGIN CERTIFICATE-----\n' + base64.b64encode(der).decode() +
                              '\n-----END CERTIFICATE-----\n')
        return d / name, der

    def aurora_signed(self, fx, cert):
        """This machine's unsigned UKI, signed as Aurora would sign it (with Aurora's certificate)."""
        fx.run('uki', 'build', KVER, '--no-sign')
        out = fx.root / 'aurora-signed.efi'
        r = subprocess.run([str(fx.bin / 'sbsign'), '--key', '/dev/null', '--cert', str(cert), '--output', str(out),
                            str(fx.uki())], env=fx.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(r.returncode, 0, r.stderr)
        return out

    @staticmethod
    def arg(path):
        return '/' + path.name

    def test_seed_db_holds_the_owner_key_then_aurora_keys(self):
        fx = self.fixture(owner='both')
        fx.run('keys', 'create')
        _, aurora = self.aurora_cert(fx)
        r = fx.run('seed', '-o', '/seed.var')
        self.assertEqual(r.returncode, 0, r.stderr)
        v = sb.parse_seed((fx.root / 'seed.var').read_bytes())
        owner = sb.pem_certs((fx.keys / 'db.crt').read_text())[0]
        db, at, ders = v['db'][2], 0, []
        while at < len(db):
            _, lsize, _, ssize = struct.unpack_from('<16sIII', db, at)
            ders.append(db[at + 44:at + lsize])
            at += lsize
        self.assertEqual(ders, [owner, aurora])
        for k in ('PK', 'KEK'):
            self.assertEqual(v[k][2][44:], sb.pem_certs((fx.keys / f'{k}.crt').read_text())[0])

    def test_owner_mode_ignores_aurora_keys(self):
        fx = self.fixture(owner='owner')
        fx.run('keys', 'create')
        cert, _ = self.aurora_cert(fx)
        fx.run('seed', '-o', '/seed.var')
        v = sb.parse_seed((fx.root / 'seed.var').read_bytes())
        self.assertEqual(v['db'][2][44:], sb.pem_certs((fx.keys / 'db.crt').read_text())[0])
        uki = self.aurora_signed(fx, cert)
        r = fx.run('uki', 'verify', self.arg(uki))
        self.assertEqual(r.returncode, 1)
        self.assertIn('other-key', r.stdout)

    def test_a_uki_signed_by_aurora_or_the_owner_verifies(self):
        fx = self.fixture(owner='both')
        fx.run('keys', 'create')
        cert, _ = self.aurora_cert(fx)
        uki = self.aurora_signed(fx, cert)
        self.assertEqual(fx.run('uki', 'verify', self.arg(uki)).returncode, 0)
        fx.run('uki', 'build', OLD)
        r = fx.run('uki', 'verify', str(fx.uki(OLD)), self.arg(uki))
        self.assertEqual(r.returncode, 0, r.stdout)
        fx.run('uki', 'build', OLD, '--no-sign')
        r = fx.run('uki', 'verify', str(fx.uki(OLD)))
        self.assertEqual(r.returncode, 1)
        self.assertIn('unsigned', r.stdout)
        r = fx.run('enable', '--uki', self.arg(uki))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((fx.esp / 'EFI/BOOT/BOOTAA64.EFI').read_bytes(), uki.read_bytes())

    def test_a_stranger_signed_uki_is_refused(self):
        fx = self.fixture(owner='both')
        fx.run('keys', 'create')
        self.aurora_cert(fx)
        stranger = fx.base / 'stranger.crt'
        stranger.write_text('-----BEGIN CERTIFICATE-----\nMIIstranger\n-----END CERTIFICATE-----\n')
        uki = self.aurora_signed(fx, stranger)
        r = fx.run('uki', 'verify', self.arg(uki))
        self.assertEqual(r.returncode, 1)
        self.assertIn('other-key', r.stdout)
        r = fx.run('enable', '--uki', self.arg(uki))
        self.assertEqual(r.returncode, 1)
        self.assertIn('an Aurora key in', r.stderr)

    def test_status_names_aurora_keys(self):
        fx = self.fixture(owner='both')
        fx.run('keys', 'create')
        self.assertIn('none yet, so only UKIs signed with the owner key verify', fx.run('status').stdout)
        self.aurora_cert(fx)
        self.assertIn('Aurora UKI keys in /usr/share/aurora/secboot/aurora-db: aurora-uki.crt', fx.run('status').stdout)
        st = json.loads(fx.run('status', '--json').stdout)
        self.assertEqual([os.path.basename(p) for p in st['aurora_db']], ['aurora-uki.crt'])

    def test_seed_refuses_a_microsoft_ca_among_aurora_keys(self):
        import base64
        fx = self.fixture(owner='both')
        fx.run('keys', 'create')
        d = fx.root / 'usr/share/aurora/secboot/aurora-db'
        d.mkdir(parents=True)
        der = b'0\x82' + b'CN=Microsoft Corporation UEFI CA 2011'
        (d / 'ms.crt').write_text('-----BEGIN CERTIFICATE-----\n' + base64.b64encode(der).decode() +
                                  '\n-----END CERTIFICATE-----\n')
        r = fx.run('seed', '-o', '/seed.var')
        self.assertEqual(r.returncode, 1)
        self.assertIn('Microsoft Corporation UEFI CA', r.stderr)


class HookTests(TempCase):
    def plugin(self, fx, *args, env=None):
        env = {**fx.env, 'AURORA_SECBOOT_ROOT': str(fx.root),
               'AURORA_SECBOOT_CLI': str(CLI), **(env or {})}
        return subprocess.run(['bash', str(ROOT / 'secboot/92-aurora-secboot.install'), *args],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    def test_plugin_without_config_does_nothing(self):
        fx = self.fixture(conf=False)
        r = self.plugin(fx, 'add', KVER, '/boot/x', str(fx.root / f'usr/lib/modules/{KVER}/vmlinuz'))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(fx.calls(), [])

    def test_plugin_auto_needs_a_db_key(self):
        fx = self.fixture(owner='aurora')
        r = self.plugin(fx, 'add', KVER, '/boot/x', str(fx.root / f'usr/lib/modules/{KVER}/vmlinuz'))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(fx.calls('ukify'), [])

    def test_plugin_add_and_remove(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        staging = Path(self.tmp) / 'staging'
        staging.mkdir()
        (staging / 'initrd').write_bytes(b'staged')
        image = str(fx.root / f'usr/lib/modules/{KVER}/vmlinuz')
        r = self.plugin(fx, 'add', KVER, str(fx.root / 'boot' / MID / KVER), image,
                        env={'KERNEL_INSTALL_STAGING_AREA': str(staging)})
        self.assertEqual(r.returncode, 0, r.stderr)
        args = fx.calls('ukify')[0]
        self.assertEqual(args[args.index('--initrd') + 1], str(staging / 'initrd'))
        self.assertEqual(args[args.index('--linux') + 1], image)
        self.assertTrue(fx.uki().exists())
        self.assertTrue((fx.esp / sb.BOOT_LOADER).read_bytes().endswith(b'shim'))
        r = self.plugin(fx, 'remove', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(fx.uki().exists())

    def test_plugin_initrd_arguments_and_uki_build_no(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        extra = fx.root / 'boot/extra.img'
        extra.write_bytes(b'x')
        r = self.plugin(fx, 'add', KVER, '/nonexistent', str(fx.root / f'usr/lib/modules/{KVER}/vmlinuz'),
                        str(extra))
        self.assertEqual(r.returncode, 0, r.stderr)
        args = fx.calls('ukify')[0]
        self.assertEqual(args[args.index('--initrd') + 1], str(extra))
        fx.write_conf('owner', 'UKI_BUILD=no\n')
        fx.log.unlink()
        self.plugin(fx, 'add', OLD, '/x', str(fx.root / f'usr/lib/modules/{OLD}/vmlinuz'))
        self.assertEqual(fx.calls('ukify'), [])

    def test_plugin_refreshes_the_secure_path(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        fx.run('uki', 'build', OLD)
        self.assertEqual(fx.run('enable').returncode, 0)
        r = self.plugin(fx, 'add', KVER, '/x', str(fx.root / f'usr/lib/modules/{KVER}/vmlinuz'))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((fx.esp / sb.BOOT_LOADER).read_bytes(), fx.uki().read_bytes())
        r = self.plugin(fx, 'remove', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((fx.esp / sb.BOOT_LOADER).read_bytes(), fx.uki(OLD).read_bytes())

    def test_hook_derives_installed_cmdline_when_etc_kernel_cmdline_is_absent(self):
        fx = self.fixture()
        (fx.root / 'etc/kernel/cmdline').unlink()
        (fx.root / 'etc/selinux/config').unlink()
        inst = '11111111-2222-3333-4444-555555555555'
        stale = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        (fx.root / 'proc/cmdline').write_text(f'root=UUID={stale} rw quiet\n')
        (fx.root / 'etc/fstab').write_text(f'UUID={inst} / btrfs rw,subvol=root 0 0\n')
        grub_d = fx.root / 'etc/default/grub.d'
        grub_d.mkdir(parents=True)
        (fx.root / 'etc/default/grub').write_text('GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n')
        (grub_d / '50-aurora-user4k.cfg').write_text(
            'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:+$GRUB_CMDLINE_LINUX }user4k=on"\n'
        )
        fx.run('keys', 'create').check_returncode()
        r = fx.run('hook', 'add', KVER, '--image', f'/usr/lib/modules/{KVER}/vmlinuz',
                   '--initrd', f'/boot/initramfs-{KVER}.img')
        self.assertEqual(r.returncode, 0, r.stderr)
        args = fx.calls('ukify')[-1]
        built_cmd = args[args.index('--cmdline') + 1]
        self.assertIn(f'root=UUID={inst}', built_cmd)
        self.assertIn('rootflags=subvol=root', built_cmd)
        self.assertIn('user4k=on', built_cmd)
        self.assertIn('security=apparmor', built_cmd)
        self.assertNotIn(stale, built_cmd)

    def root_store(self):
        fx = self.fixture(extra_conf='UKI_STORE=root\n')
        for args in (('keys', 'create'), ('uki', 'build', OLD), ('enable',)):
            r = fx.run(*args)
            self.assertEqual(r.returncode, 0, r.stderr)
        store = fx.root / 'var/lib/aurora/ukis'
        old = store / fx.uki(OLD).name
        self.assertTrue(old.exists())
        (fx.root / 'etc/kernel/cmdline').write_text('root=UUID=x ro loglevel=5\n')
        return fx, old, store / fx.uki().name, fx.esp / sb.BOOT_LOADER

    def test_root_store_update_and_rollback(self):
        fx, old, new, loader = self.root_store()
        self.assertEqual(stat.S_IMODE(old.parent.stat().st_mode), 0o700)
        self.assertEqual(loader.read_bytes(), old.read_bytes())
        self.assertFalse(fx.uki().parent.exists())
        fx.uki().parent.mkdir()
        fx.uki().write_bytes(b'unrelated')
        r = self.plugin(fx, 'add', KVER, '/x', str(fx.root / f'usr/lib/modules/{KVER}/vmlinuz'))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotEqual(old.read_bytes(), new.read_bytes())
        self.assertEqual(loader.read_bytes(), new.read_bytes())
        r = fx.run('uki', 'verify')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(str(new), r.stdout)
        self.assertIn(str(old), r.stdout)
        r = self.plugin(fx, 'remove', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(new.exists())
        self.assertEqual(loader.read_bytes(), old.read_bytes())
        self.assertEqual(fx.uki().read_bytes(), b'unrelated')
        self.assertEqual(fx.run('disable').returncode, 0)
        self.assertTrue(loader.read_bytes().endswith(b'shim'))
        self.assertTrue(old.exists())

    def test_root_store_preserves_last_good_image(self):
        fx, old, new, loader = self.root_store()
        original = old.read_bytes()
        self.assertNotEqual(self.plugin(fx, 'remove', OLD).returncode, 0)
        new.write_bytes(b'invalid')
        self.assertNotEqual(fx.run('uki', 'remove', OLD).returncode, 0)
        # A signer that exits successfully can still produce an unusable image.
        with (fx.bin / 'sbsign').open('a') as f:
            f.write("open(a[a.index('--output') + 1], 'ab').write(b'bad')\n")
        self.assertNotEqual(fx.run('uki', 'build', OLD).returncode, 0)
        (fx.keys / 'db.key').unlink()
        r = self.plugin(fx, 'add', OLD, '/x', str(fx.root / f'usr/lib/modules/{OLD}/vmlinuz'))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(loader.read_bytes(), original)
        self.assertEqual(old.read_bytes(), original)

    def test_root_store_full_esp(self):
        fx, old, new, loader = self.root_store()
        original = old.read_bytes()
        r = fx.run('uki', 'build', KVER)
        self.assertEqual(r.returncode, 0, r.stderr)
        system = sb.System(str(fx.root))
        cfg = system.config()
        replace = os.replace

        def full(src, dst):
            if Path(dst) == loader:
                raise OSError(errno.ENOSPC, 'full')
            replace(src, dst)

        with mock.patch.dict(os.environ, fx.env), mock.patch.object(os, 'replace', full):
            for operation in ('refresh', 'remove'):
                with self.subTest(operation=operation), self.assertRaises(OSError) as err:
                    if operation == 'refresh':
                        sb.refresh_loader(system, cfg)
                    else:
                        sb.cmd_hook(system, cfg, sb.argparse.Namespace(event='remove', kver=OLD))
                self.assertEqual(err.exception.errno, errno.ENOSPC)
                self.assertEqual(loader.read_bytes(), original)
                self.assertEqual(old.read_bytes(), original)
                self.assertTrue(new.exists())
                self.assertFalse(list(loader.parent.glob('.*.tmp')))

    def test_unknown_uki_store(self):
        fx = self.fixture(extra_conf='UKI_STORE=other\n')
        r = fx.run('uki', 'build', OLD)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('UKI_STORE', r.stderr)

    def test_plugin_failure_only_fails_on_the_secure_path(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        (fx.root / f'boot/initramfs-{KVER}.img').unlink()
        r = self.plugin(fx, 'add', KVER, '/x', str(fx.root / f'usr/lib/modules/{KVER}/vmlinuz'))
        self.assertEqual(r.returncode, 0)
        self.assertIn('no UKI', r.stderr)
        fx.write_conf('owner', 'SECURE_PATH=yes\n')
        r = self.plugin(fx, 'add', KVER, '/x', str(fx.root / f'usr/lib/modules/{KVER}/vmlinuz'))
        self.assertEqual(r.returncode, 1)

    def mkinitcpio(self, fx, *args, kver=KVER):
        env = {**fx.env, 'AURORA_SECBOOT_ROOT': str(fx.root), 'AURORA_SECBOOT_CLI': str(CLI)}
        if kver is not None:
            env['KERNELVERSION'] = kver
        return subprocess.run(['bash', str(ROOT / 'secboot/aurora-secboot.initcpio-post'), *args],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    def test_mkinitcpio_post_hook(self):
        fx = self.fixture()
        fx.run('keys', 'create')
        image = str(fx.root / f'usr/lib/modules/{KVER}/vmlinuz')
        fallback = fx.root / 'boot/initramfs-linux-fallback.img'
        fallback.write_bytes(b'f')
        r = self.mkinitcpio(fx, image, str(fallback))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(fx.calls('ukify'), [])
        main = fx.root / 'boot/initramfs-linux.img'
        main.write_bytes(b'm')
        r = self.mkinitcpio(fx, image, str(main), kver=None)
        self.assertEqual(r.returncode, 0, r.stderr)
        args = fx.calls('ukify')[0]
        self.assertEqual(args[args.index('--initrd') + 1], str(main))
        self.assertEqual(args[args.index('--uname') + 1], KVER)
        self.assertTrue(fx.uki().exists())


# --- Stage 1 for an existing install, Stage 2 signing ---------------------------------------------

AURA = os.environ.get('AURORA_TEST_AURA') or str(ROOT.parent / 'aura')
# aurora-installer, whose macOS/scripts/stage1-execute-window.json defines the execute-window chips.
INSTALLER = os.environ.get('AURORA_TEST_INSTALLER') or (
    str(ROOT.parent / 'aurora-installer') if (ROOT.parent / 'aurora-installer/macOS/scripts').is_dir() else None)
HAVE_AURA = all(os.path.exists(os.path.join(AURA, 'tools', n)) for n in
                ('fill_stage1_config.py', 'secboot_sign.py', 'macho_boot_object.py', 'recovery/enroll-stage1.sh'))
HAVE_PAYLOAD_TOOLS = HAVE_AURA and 'def sign_enforced_payloads(' in (Path(AURA) / 'tools/secboot_sign.py').read_text()
ESP_UUID = '5a3c8f1e-2b4d-4c6e-8f00-1234567890ab'
SEED = bytes(range(32))


def raw_stage1(flavour='secure', keys=True):
    """A raw aura Stage 1 with the blocks and strings the tools look for."""
    raw = bytearray(0x40000)
    raw[:8] = bytes.fromhex('090680d2b4020014')
    raw[0x808:0x810] = b'AURALOAD'
    struct.pack_into('<Q', raw, 0x818, 0x200000)
    raw[0x20000:0x20014] = b'AURORA-S1-CFG01\0' + struct.pack('<I', 1)
    if keys:
        raw[0x21000:0x21014] = b'AURORA-S1-KEY01\0' + struct.pack('<I', 1)
    if flavour:
        tag = b'chosen.aurora,stage1-flavour=' + flavour.encode() + b'\0'
        raw[0x22000:0x22000 + len(tag)] = tag
    raw[0x23000:0x23008] = b'AURSIGT1'
    raw[-8:] = b'STACKBOT'
    return bytes(raw)


def uboot_image(size=None):
    """A U-Boot stand-in carrying the empty Secure Boot seed region (board/apple/mac/uefi-seed.var)."""
    size = size or sb.UBOOT_SEED_SIZE
    region = sb.EMPTY_SEED + bytes(size - 32 - len(sb.EMPTY_SEED)) + sb.UBOOT_SEED_MARKER + \
        struct.pack('<II', size, 1) + bytes(8)
    return b'u-boot code ' * 64 + region + b'u-boot data ' * 64


def stage2_image(old=False, lines=b'chosen.x=1\n', uboot='gzip'):
    """An aura Stage 2 laid out like the build (footprint = image size, STACKBOT at its end); a
    current one holds the measure line format string in its code, as aura's does. U-Boot follows
    the DTBs gzipped, as update-aura writes it."""
    head = bytearray(0x10000)
    head[0x808:0x810] = b'AURALOAD'
    struct.pack_into('<IIQ', head, 0x810, 1, 1, len(head))
    if not old:
        head[0x9000:0x9008] = b'AURSIGT1'
        head[0x9100:0x9117] = b'aurora,boot-security-v1'
        head[0x9200:0x9220] = b'chosen.aurora,measure-%d=%s;%s;\0'
    head[-8:] = b'STACKBOT'
    payload = {'gzip': gzip.compress(uboot_image(), mtime=0), 'raw': uboot_image(),
               'none': gzip.compress(b'an older u-boot' * 64, mtime=0),
               'twice': gzip.compress(uboot_image(), mtime=0) * 2,
               'malformed': gzip.compress(uboot_image(8192), mtime=0)}[uboot]
    return bytes(head) + b'\xd0\x0d\xfe\xed' + bytes(60) + payload + lines


def enforcing_image(key=SEED, floor=1):
    image = bytearray(stage2_image())
    marker = sb.S2_ENFORCE_MAGIC + sb.ed25519_public(key) + struct.pack('<I', floor)
    image[0x9400:0x9400 + len(marker)] = marker
    return bytes(image)


def uboot_seed(stage2):
    """The variables in a Stage 2's U-Boot seed region (sb.parse_seed form)."""
    found, payload, members = sb.uboot_seed_regions(stage2)
    assert len(found) == 1, found
    idx, start = found[0]
    blob = payload if idx is None else members[idx][2]
    assert blob[start + sb.UBOOT_SEED_SIZE - 32:].startswith(sb.UBOOT_SEED_MARKER)
    length = struct.unpack_from('<QQII', blob, start)[2]
    return sb.parse_seed(blob[start:start + length])


def key_block(obj):
    off = obj.index(b'AURORA-S1-KEY01\0') + 16
    version, count, floor, flags = struct.unpack_from('<IIII', obj, off)
    return count, floor, flags, obj[off + 16:off + 16 + 32 * count]


@unittest.skipUnless(HAVE_AURA, 'needs aura tools (an aura checkout next to this repo, or AURORA_TEST_AURA)')
class Stage1Tests(TempCase):
    def mount_esp(self, fx, partuuid=ESP_UUID, dev='/dev/nvme0n1p4', mountpoint='/boot/efi',
                  fstype='vfat', fs_root='/', transport='apple-nvme',
                  part_type='c12a7328-f81f-11d2-ba4b-00a0c93ec93b', scheme='gpt',
                  major=None, minor=None, create_prior_slots=True, add_mount=True, reset=False):
        dev_name = os.path.basename(dev)
        dev_path = fx.root / dev.lstrip('/')
        dev_path.parent.mkdir(parents=True, exist_ok=True)
        dev_path.write_bytes(b'')
        m_nvme = sb.re.fullmatch(r'(nvme\d+n\d+)p(\d+)', dev_name)
        m_num = sb.re.search(r'(\d+)$', dev_name)
        partn = int(m_nvme.group(2)) if m_nvme else (int(m_num.group(1)) if m_num else 1)
        if major is None:
            major = 259 if m_nvme else 8
        if minor is None:
            minor = partn
        sys_block = fx.root / 'sys/class/block'
        if m_nvme:
            disk = m_nvme.group(1)
            if transport is not None:
                tfile = sys_block / disk / 'device/transport'
                tfile.parent.mkdir(parents=True, exist_ok=True)
                tfile.write_text(transport + '\n')
            if create_prior_slots:
                for k in range(1, partn):
                    prior = sys_block / f'{disk}p{k}/uevent'
                    if not prior.exists():
                        prior.parent.mkdir(parents=True, exist_ok=True)
                        prior.write_text(
                            f'MAJOR={major}\nMINOR={k}\nDEVNAME={disk}p{k}\n'
                            f'DEVTYPE=partition\nPARTN={k}\n'
                            f'PARTUUID=00000000-0000-0000-0000-{k:012d}\n'
                        )
        uevent = sys_block / dev_name / 'uevent'
        uevent.parent.mkdir(parents=True, exist_ok=True)
        uevent_lines = [
            f'MAJOR={major}',
            f'MINOR={minor}',
            f'DEVNAME={dev_name}',
            'DEVTYPE=partition',
            f'PARTN={partn}',
        ]
        if partuuid is not None:
            uevent_lines.append(f'PARTUUID={partuuid.lower()}')
        uevent.write_text('\n'.join(uevent_lines) + '\n')
        if scheme is not None or part_type is not None:
            udev_file = fx.root / f'run/udev/data/b{major}:{minor}'
            udev_file.parent.mkdir(parents=True, exist_ok=True)
            udev_lines = []
            if scheme is not None:
                udev_lines.append(f'E:ID_PART_ENTRY_SCHEME={scheme}')
            if part_type is not None:
                udev_lines.append(f'E:ID_PART_ENTRY_TYPE={part_type}')
            if partuuid is not None:
                udev_lines.append(f'E:ID_PART_ENTRY_UUID={partuuid.lower()}')
            udev_lines.append(f'E:ID_PART_ENTRY_NUMBER={partn}')
            udev_file.write_text('\n'.join(udev_lines) + '\n')
        if partuuid is not None:
            by_pu = fx.root / 'dev/disk/by-partuuid'
            by_pu.mkdir(parents=True, exist_ok=True)
            link = by_pu / partuuid.lower()
            if link.is_symlink() or link.exists():
                link.unlink()
            os.symlink('../../' + dev_name, str(link))
        if add_mount and mountpoint is not None:
            mp_path = fx.root / mountpoint.lstrip('/')
            mp_path.mkdir(parents=True, exist_ok=True)
            mi = fx.root / 'proc/self/mountinfo'
            mi.parent.mkdir(parents=True, exist_ok=True)
            line = f'50 1 {major}:{minor} {fs_root} {mountpoint} rw,relatime - {fstype} {dev} rw\n'
            existing = '' if reset or not mi.exists() else mi.read_text()
            mi.write_text(existing + line)

    def ready(self, chip='t8112', board='j413', owner='owner', extra='', flavour='secure', stage2=True,
              esp_props=('aurora,efi-system-partition',)):
        fx = Fixture(tempfile.mkdtemp(dir=self.tmp), owner=owner, extra_conf='ESP=/boot/efi\n' + extra)
        dt = fx.root / 'proc/device-tree'
        (dt / 'chosen').mkdir(parents=True)
        (dt / 'compatible').write_bytes(f'apple,{board}\0apple,{chip}\0apple,arm-platform\0'.encode())
        for prop in esp_props:
            (dt / 'chosen' / prop).write_bytes(ESP_UUID.encode() + b'\0')
        if esp_props:
            self.mount_esp(fx)
        aura = fx.root / 'usr/share/aura'
        (aura / 'stage1').mkdir(parents=True)
        (aura / 'tools').mkdir()
        for n in ('fill_stage1_config.py', 'secboot_sign.py', 'macho_boot_object.py'):
            shutil.copy(os.path.join(AURA, 'tools', n), aura / 'tools' / n)
        shutil.copy(os.path.join(AURA, 'tools/recovery/enroll-stage1.sh'), aura / 'tools/enroll-stage1.sh')
        (aura / 'stage1/aura-secure-raw.bin').write_bytes(raw_stage1(flavour))
        (aura / 'stage1/aura-raw.bin').write_bytes(raw_stage1(None, keys=False))
        if owner != 'aurora':
            fx.keys.mkdir(parents=True)
            (fx.keys / 'stage2.key').write_bytes(SEED)
            (fx.keys / 'stage2.pub').write_bytes(sb.ed25519_public(SEED))
        if stage2:
            name = 'boot-ctxr.bin' if sb.uses_execute_window(int(chip[1:], 16)) else 'boot.bin'
            (fx.esp / 'm1n1').mkdir(parents=True)
            (fx.esp / 'm1n1' / name).write_bytes(stage2_image())
        return fx

    def record(self, fx, verdict='verified', policy='audit', key_id=None):
        node = fx.root / 'proc/device-tree/chosen/aurora,boot-security'
        m = node / 'measurement@0'
        m.mkdir(parents=True)
        (node / 'state').write_bytes(b'partial\0')
        (node / 'stage1-flavour').write_bytes(b'secure\0')
        for k, v in (('stage', 'stage1'), ('policy', policy), ('component', 'next-stage'), ('verdict', verdict)):
            (m / k).write_bytes(v.encode() + b'\0')
        kid = key_id or hashlib.sha256(sb.ed25519_public(SEED)).digest()[:8]
        (m / 'key-id').write_bytes(kid)
        (m / 'security-version').write_bytes(struct.pack('>I', 1))
        (m / 'sha256').write_bytes(bytes(32))

    def objects(self, fx):
        return fx.esp / 'aurora/stage1'

    def test_audit_build_fills_this_install_and_prints_the_1tr_command(self):
        fx = self.ready()
        r = fx.run('stage1', 'build', '--audit', '--volume', 'Fedora')
        self.assertEqual(r.returncode, 0, r.stderr)
        out = self.objects(fx)
        obj = (out / 'stage1-audit.macho').read_bytes()
        self.assertEqual(obj[:4], struct.pack('<I', 0xFEEDFACF))
        count, floor, flags, keys = key_block(obj)
        self.assertEqual((count, floor, flags, keys), (1, 1, 0, sb.ed25519_public(SEED)))
        self.assertIn(ESP_UUID.encode(), obj)
        self.assertIn(b';m1n1/boot.bin', obj)
        stock = (out / 'stage1-stock.macho').read_bytes()
        self.assertIn(ESP_UUID.encode(), stock)
        self.assertNotIn(b'AURORA-S1-KEY01', stock)
        self.assertTrue((out / 'enroll-stage1.sh').exists())
        md5 = hashlib.md5(obj).hexdigest()
        smd5 = hashlib.md5(stock).hexdigest()
        cmd = f'bash enroll-stage1.sh --keep stage1-stock.macho {smd5} Fedora stage1-audit.macho {md5}'
        self.assertIn(cmd, r.stdout)
        self.assertIn(cmd, (out / 'ENROLL-audit.txt').read_text())
        self.assertNotIn('--compress', r.stdout)
        manifests = list((fx.root / 'var/lib/aurora/secboot/stage1').glob('*-audit.json'))
        self.assertEqual(len(manifests), 1)
        m = json.loads(manifests[0].read_text())
        self.assertEqual((m['object_md5'], m['esp_partuuid'], m['stage2_path'], m['padded']),
                         (md5, ESP_UUID, 'm1n1/boot.bin', False))
        self.assertEqual(stat.S_IMODE(manifests[0].stat().st_mode), 0o600)

    def test_esp_from_the_legacy_property(self):
        # LEGACY-ASAHI(2027-02-28): aura builds before the rename write only asahi,efi-system-partition.
        fx = self.ready(esp_props=('asahi,efi-system-partition',))
        r = fx.run('stage1', 'build', '--audit')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(ESP_UUID.encode(), (self.objects(fx) / 'stage1-audit.macho').read_bytes())
        # The aurora, name wins over a different legacy value.
        fx = self.ready()
        (fx.root / 'proc/device-tree/chosen/asahi,efi-system-partition').write_bytes(
            b'00000000-0000-0000-0000-000000000000\0')
        r = fx.run('stage1', 'build', '--audit')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(ESP_UUID.encode(), (self.objects(fx) / 'stage1-audit.macho').read_bytes())
        # Neither name: refused.
        fx = self.ready(esp_props=())
        r = fx.run('stage1', 'build', '--audit')
        self.assertEqual(r.returncode, 1)
        self.assertIn('named no ESP', r.stderr)

    def test_m4_object_is_padded_and_loads_the_confined_stage2(self):
        fx = self.ready(chip='t8132', board='j713')
        r = fx.run('stage1', 'build', '--audit')
        self.assertEqual(r.returncode, 0, r.stderr)
        obj = self.objects(fx) / 'stage1-audit.macho'
        self.assertGreater(obj.stat().st_size, 146 << 20)
        with open(obj, 'rb') as f:
            head = f.read(1 << 20)
        self.assertIn(b';m1n1/boot-ctxr.bin', head)
        self.assertIn('enroll-stage1.sh --compress --keep stage1-stock.macho', r.stdout)
        self.assertIn('<VOLUME>', r.stdout)

    def test_refusals(self):
        fx = self.ready(owner='aurora')
        r = fx.run('stage1', 'build', '--audit')
        self.assertEqual(r.returncode, 1)
        self.assertIn('KEY_OWNER=aurora', r.stderr)
        fx = self.ready(flavour='dev')
        r = fx.run('stage1', 'build', '--audit')
        self.assertIn('dev-flavour', r.stderr)
        self.assertEqual(fx.run('stage1', 'build', '--audit', '--allow-dev-flavour').returncode, 0)

    def test_m4_needs_a_padding_capable_aura(self):
        fx = self.ready(chip='t8132', board='j713')
        tool_path = fx.root / 'usr/share/aura/tools/macho_boot_object.py'
        tool_path.write_text(tool_path.read_text().replace('--execute-window', '--other'))
        r = fx.run('stage1', 'build', '--audit')
        self.assertEqual(r.returncode, 1)
        self.assertIn('aura#195', r.stderr)

    def test_m4_without_the_confined_stage2_is_refused(self):
        fx = self.ready(chip='t8132', board='j713', stage2=False)
        r = fx.run('stage1', 'build', '--audit')
        self.assertEqual(r.returncode, 1)
        self.assertIn('confined Stage 2', r.stderr)

    def test_image_checks(self):
        fx = self.ready()
        img = fx.root / 'usr/share/aura/stage1/aura-secure-raw.bin'
        img.write_bytes(raw_stage1(keys=False))
        self.assertIn('AURORA-S1-KEY01', fx.run('stage1', 'build', '--audit').stderr)
        img.write_bytes(struct.pack('<I', 0xFEEDFACF) + raw_stage1()[4:])
        self.assertIn('Mach-O', fx.run('stage1', 'build', '--audit').stderr)
        (fx.root / 'proc/device-tree/compatible').write_bytes(b'qemu,virt\0')
        self.assertIn('no Apple chip', fx.run('stage1', 'build', '--audit').stderr)

    def test_no_stage2_key(self):
        fx = self.ready()
        (fx.keys / 'stage2.pub').unlink()
        (fx.keys / 'stage2.key').unlink()
        self.assertIn('keys create', fx.run('stage1', 'build', '--audit').stderr)

    def test_enforce_needs_a_signed_stage2_and_an_audit_boot_that_verified_it(self):
        fx = self.ready()
        self.assertEqual(fx.run('stage1', 'build', '--audit').returncode, 0)
        r = fx.run('stage1', 'build', '--enforce')
        self.assertEqual(r.returncode, 1)
        self.assertIn('--sign-stage2-by-hand', r.stderr)
        (fx.root / 'usr/share/aurora').mkdir(parents=True)
        (fx.root / 'usr/share/aurora/stage2-sign-hook').touch()
        r = fx.run('stage1', 'build', '--enforce')
        self.assertIn('is unsigned', r.stderr)
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)
        r = fx.run('stage1', 'build', '--enforce')
        self.assertIn('enrol the audit Stage 1 and boot it first', r.stderr)
        self.record(fx, verdict='unsigned')
        r = fx.run('stage1', 'build', '--enforce')
        self.assertIn('recorded Stage 2 as unsigned', r.stderr)
        shutil.rmtree(fx.root / 'proc/device-tree/chosen/aurora,boot-security')
        self.record(fx, key_id=b'\x11' * 8)
        self.assertIn('1111111111111111', fx.run('stage1', 'build', '--enforce').stderr)
        shutil.rmtree(fx.root / 'proc/device-tree/chosen/aurora,boot-security')
        self.record(fx)
        (fx.esp / 'aura-try').write_bytes(b'armed\nm1n1/boot.bin.next\n')
        self.assertIn('trial is armed', fx.run('stage1', 'build', '--enforce').stderr)
        (fx.esp / 'aura-try').unlink()
        # Signed without UEFI keys, the Stage 2's U-Boot has an empty Secure Boot seed.
        r = fx.run('stage1', 'build', '--enforce', '--volume', 'Fedora')
        self.assertEqual(r.returncode, 1)
        self.assertIn('carries no Secure Boot keys', r.stderr)
        self.assertEqual(fx.run('keys', 'create').returncode, 0)
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)
        # Its keys don't verify shim, the only file U-Boot would boot.
        r = fx.run('stage1', 'build', '--enforce', '--volume', 'Fedora')
        self.assertEqual(r.returncode, 1)
        self.assertIn('is not a UKI that the Secure Boot keys', r.stderr)
        self.assertEqual(fx.run('uki', 'build', KVER).returncode, 0)
        self.assertEqual(fx.run('enable').returncode, 0)
        r = fx.run('stage1', 'build', '--enforce', '--volume', 'Fedora')
        self.assertEqual(r.returncode, 0, r.stderr)
        obj = (self.objects(fx) / 'stage1-enforce.macho').read_bytes()
        self.assertEqual(key_block(obj)[2], 1)
        audit_md5 = hashlib.md5((self.objects(fx) / 'stage1-audit.macho').read_bytes()).hexdigest()
        self.assertIn(f'--keep stage1-audit.macho {audit_md5} Fedora stage1-enforce.macho', r.stdout)
        self.assertIn('REFUSES', r.stdout)

    def test_enforce_requires_the_uefi_seed_on_each_signed_image(self):
        fx = self.ready()
        (fx.root / 'usr/share/aurora').mkdir(parents=True)
        (fx.root / 'usr/share/aurora/stage2-sign-hook').touch()
        fx.run('keys', 'create').check_returncode()
        fx.run('uki', 'build', KVER).check_returncode()
        fx.run('enable').check_returncode()
        self.record(fx)
        boot = fx.esp / 'm1n1/boot.bin'
        nxt = fx.esp / 'm1n1/boot.bin.next'
        fx.run('stage2', 'sign').check_returncode()
        good = boot.read_bytes()
        old = fx.root / 'legacy.bin'
        old.write_bytes(stage2_image(old=True, uboot='none'))
        for path in (boot, nxt):
            with self.subTest(path=path.name):
                boot.write_bytes(good)
                subprocess.run([sys.executable, str(Path(AURA) / 'tools/secboot_sign.py'), 'sign-image',
                                '--key', str(fx.keys / 'stage2.key'), '--secver', '1', str(old), str(path)],
                               check=True, capture_output=True)
                fx.run('stage2', 'verify').check_returncode()
                r = fx.run('stage1', 'build', '--enforce', '--volume', 'Fedora')
                self.assertEqual(r.returncode, 1)
                self.assertIn(f'{path} has no unique U-Boot Secure Boot seed region', r.stderr)
                self.assertFalse((self.objects(fx) / 'stage1-enforce.macho').exists())

    def test_enable_follows_the_keys_in_the_signed_stage2(self):
        import base64
        fx = self.ready(owner='both')
        self.assertEqual(fx.run('keys', 'create').returncode, 0)
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)
        self.assertEqual(fx.run('uki', 'build', KVER).returncode, 0)
        self.assertEqual(fx.run('enable').returncode, 0)
        # Aurora's key arrives after Stage 2 was signed: its U-Boot doesn't hold it yet.
        d = fx.root / 'usr/share/aurora/secboot/aurora-db'
        d.mkdir(parents=True)
        cert = d / 'aurora.crt'
        cert.write_text('-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(b'0\x82FAKE-X509/CN=Aurora').decode() +
                        '-----END CERTIFICATE-----\n')
        fx.run('uki', 'build', OLD, '--no-sign')
        uki = fx.root / 'aurora-signed.efi'
        subprocess.run([str(fx.bin / 'sbsign'), '--key', '/dev/null', '--cert', str(cert), '--output', str(uki),
                        str(fx.uki(OLD))], env=fx.env, check=True)
        self.assertEqual(fx.run('uki', 'verify', '/aurora-signed.efi').returncode, 0)
        r = fx.run('enable', '--uki', '/aurora-signed.efi')
        self.assertEqual(r.returncode, 1)
        self.assertIn('stage2 sign', r.stderr)
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)
        r = fx.run('enable', '--uki', '/aurora-signed.efi')
        self.assertEqual(r.returncode, 0, r.stderr)
        stage2 = (fx.esp / 'm1n1/boot.bin').read_bytes()
        self.assertEqual(len(sb.seed_db_certs(stage2)), 2)

    def test_enforce_refused_while_stage2_signing_is_off(self):
        fx = self.ready(extra='STAGE2_SIGN=no\n')
        self.record(fx)
        r = fx.run('stage1', 'build', '--enforce', '--sign-stage2-by-hand')
        self.assertIn('Stage 2 signing is off', r.stderr)
        self.assertEqual(r.returncode, 1)

    def test_secver_below_the_floor_is_refused(self):
        fx = self.ready(extra='STAGE2_SECVER=0\n')
        r = fx.run('stage1', 'build', '--audit', '--min-secver', '2')
        self.assertIn('below the Stage 1 floor', r.stderr)

    def test_enforce_holds_staged_next_to_secver_floor(self):
        fx = self.ready(extra='STAGE2_SECVER=3\n')
        (fx.root / 'usr/share/aurora').mkdir(parents=True)
        (fx.root / 'usr/share/aurora/stage2-sign-hook').touch()
        self.assertEqual(fx.run('keys', 'create').returncode, 0)
        self.assertEqual(fx.run('uki', 'build', KVER).returncode, 0)
        self.assertEqual(fx.run('enable').returncode, 0)
        self.record(fx)
        nxt = fx.esp / 'm1n1/boot.bin.next'
        nxt.write_bytes(stage2_image())
        # Active Stage 2 at secver 3, staged .next at secver 2 -> refused under --min-secver 3.
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SECVER=2\n')
        self.assertEqual(fx.run('stage2', 'sign', '--path', str(nxt)).returncode, 0)
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SECVER=3\n')
        r = fx.run('stage1', 'build', '--enforce', '--min-secver', '3', '--volume', 'Fedora')
        self.assertEqual(r.returncode, 1)
        self.assertIn('carries security version 2, below the floor 3', r.stderr)
        # Active Stage 2 at secver 4, staged .next at secver 3 -> accepted at floor 3.
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SECVER=4\n')
        self.assertEqual(fx.run('stage2', 'sign', '--path', str(fx.esp / 'm1n1/boot.bin')).returncode, 0)
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SECVER=3\n')
        self.assertEqual(fx.run('stage2', 'sign', '--path', str(nxt)).returncode, 0)
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SECVER=4\n')
        r = fx.run('stage1', 'build', '--enforce', '--min-secver', '3', '--volume', 'Fedora')
        self.assertEqual(r.returncode, 0, r.stderr)
        # Corrupted signature on .next -> refused.
        data = bytearray(nxt.read_bytes())
        data[0] ^= 0xff
        nxt.write_bytes(bytes(data))
        r = fx.run('stage1', 'build', '--enforce', '--min-secver', '3', '--volume', 'Fedora')
        self.assertEqual(r.returncode, 1)
        self.assertIn('is not signed with key', r.stderr)

    def test_rollback_option_copies_next_to_the_object(self):
        fx = self.ready()
        mine = fx.root / 'old.macho'
        mine.write_bytes(b'old stage 1')
        r = fx.run('stage1', 'build', '--audit', '--rollback', '/old.macho')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f'--keep old.macho {hashlib.md5(b"old stage 1").hexdigest()} <VOLUME>', r.stdout)
        self.assertEqual((self.objects(fx) / 'old.macho').read_bytes(), b'old stage 1')
        self.assertFalse((self.objects(fx) / 'stage1-stock.macho').exists())

    def test_stage2_sign_verify_and_status(self):
        fx = self.ready()
        boot = fx.esp / 'm1n1/boot.bin'
        before = boot.read_bytes()
        self.assertEqual(fx.run('stage2', 'verify').returncode, 1)
        nxt = fx.esp / 'm1n1/boot.bin.next'
        nxt.write_bytes(stage2_image())
        r = fx.run('stage2', 'sign')
        self.assertEqual(r.returncode, 0, r.stderr)
        data = boot.read_bytes()
        self.assertTrue(data.startswith(before) and data.endswith(b'AURSIGT1'))
        v = fx.run('stage2', 'verify')
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        self.assertEqual(v.stdout.count(': verified'), 2)
        chk = subprocess.run([sys.executable, os.path.join(AURA, 'tools/secboot_sign.py'), 'verify', '--pub',
                              str(fx.keys / 'stage2.pub'), str(boot)], capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stdout)
        self.assertIn('already signed', fx.run('stage2', 'sign').stdout)
        # A measure line appended after the image is refused, and nothing is written.
        nxt.write_bytes(stage2_image(lines=b'chosen.aurora,measure-0=x\n'))
        r = fx.run('stage2', 'sign')
        self.assertEqual(r.returncode, 1)
        self.assertIn('measure-', r.stderr)
        nxt.unlink()
        self.assertEqual(boot.read_bytes(), data)
        # Another key: the old trailer is replaced, and the old key no longer verifies it.
        (fx.keys / 'stage2.key').write_bytes(bytes(32))
        (fx.keys / 'stage2.pub').write_bytes(sb.ed25519_public(bytes(32)))
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)
        self.assertEqual(boot.read_bytes().count(b'aura_sig'), 1)
        self.record(fx)
        st = json.loads(fx.run('status', '--json').stdout)
        self.assertEqual(st['stage1']['policy'], 'audit')
        self.assertEqual(st['stage1']['flavour'], 'secure')
        self.assertEqual(st['stage2']['verdict'], 'verified')
        self.assertIn('Stage 1: policy audit, secure flavour', fx.run('status').stdout)

    def test_signing_puts_the_owner_keys_in_u_boot(self):
        # Under an enforcing aura U-Boot boots only what Secure Boot verifies with the keys in its
        # seed region; filled before signing, they are covered by the signature Stage 1 checks.
        fx = self.ready()
        self.assertEqual(fx.run('keys', 'create').returncode, 0)
        sysobj = sb.System(str(fx.root))
        want = sb.parse_seed(sb.owner_seed(sysobj, sysobj.config()))
        for uboot in ('gzip', 'raw'):
            with self.subTest(uboot=uboot):
                boot = fx.esp / 'm1n1/boot.bin'
                boot.write_bytes(stage2_image(uboot=uboot))
                r = fx.run('stage2', 'sign')
                self.assertEqual(r.returncode, 0, r.stderr)
                data = boot.read_bytes()
                self.assertEqual(uboot_seed(data[:sb.read_trailer(data)[0]]), want)
                self.assertEqual(set(want), {'PK', 'KEK', 'db', 'dbx'})
                v = fx.run('stage2', 'verify')
                self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
                self.assertIn('U-Boot Secure Boot seed: owner keys', v.stdout)
        src, dst = fx.root / 'in.bin', fx.root / 'out.bin'
        src.write_bytes(stage2_image())
        fx.run('stage2', 'hook', '/in.bin', '/out.bin')
        first = dst.read_bytes()
        self.assertEqual(uboot_seed(first[:sb.read_trailer(first)[0]]), want)
        fx.run('stage2', 'hook', '/in.bin', '/out.bin')
        self.assertEqual(dst.read_bytes(), first, 'the hook stays deterministic')

    def test_a_u_boot_without_exactly_one_seed_region_is_not_signed(self):
        fx = self.ready()
        fx.run('keys', 'create')
        boot = fx.esp / 'm1n1/boot.bin'
        for uboot, why in (('none', '0 U-Boot Secure Boot seed regions'),
                           ('twice', '2 U-Boot Secure Boot seed regions'),
                           ('malformed', 'without a 16384-byte version 1 region')):
            with self.subTest(uboot=uboot):
                boot.write_bytes(stage2_image(uboot=uboot))
                before = boot.read_bytes()
                r = fx.run('stage2', 'sign')
                self.assertEqual(r.returncode, 1)
                self.assertIn(why, r.stderr)
                self.assertEqual(boot.read_bytes(), before)
                src, dst = fx.root / 'in.bin', fx.root / 'out.bin'
                src.write_bytes(before)
                dst.unlink(missing_ok=True)
                r = fx.run('stage2', 'hook', '/in.bin', '/out.bin')
                self.assertEqual(r.returncode, 1)
                self.assertFalse(dst.exists(), 'a refused hook writes nothing; the last Stage 2 stays')

    def test_without_uefi_keys_u_boot_gets_an_empty_seed(self):
        fx = self.ready()
        boot = fx.esp / 'm1n1/boot.bin'
        boot.write_bytes(stage2_image())
        r = fx.run('stage2', 'sign')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('U-Boot gets no Secure Boot keys', r.stderr)
        data = boot.read_bytes()
        self.assertEqual(uboot_seed(data[:sb.read_trailer(data)[0]]), {})
        self.assertIn('U-Boot Secure Boot seed: empty', fx.run('stage2', 'verify').stdout)

    def test_a_pre_trailer_stage1_is_not_given_a_stage2_that_stops_at_the_trailer(self):
        """A Stage 1 older than aura 1.0.0b11 appends its lines after the trailer; only a Stage 2
        that steps over it (aura#710) may be signed there."""
        fx = self.ready()
        version = fx.root / 'proc/device-tree/chosen/asahi,m1n1-stage1-version'
        boot = fx.esp / 'm1n1/boot.bin'
        stops = stage2_image()
        steps = stage2_image(lines=b'chosen.x=1\n' + sb.TRAILER_SKIP[1])
        steps_off = stage2_image(lines=b'chosen.x=1\n' + sb.TRAILER_SKIP[0])
        src, dst = fx.root / 'in.bin', fx.root / 'out.bin'
        for v in ('1.0.0b10-gdab56f2f', '0.9.4', 'dev-33ec969c97d2'):
            with self.subTest(stage1=v):
                version.write_bytes(v.encode() + b'\0')
                boot.write_bytes(stops)
                r = fx.run('stage2', 'sign')
                self.assertEqual(r.returncode, 1)
                self.assertIn('older than image trailers', r.stderr)
                self.assertEqual('no release number' in r.stderr, v.startswith('dev-'))
                self.assertEqual(boot.read_bytes(), stops)
                src.write_bytes(stops)
                dst.unlink(missing_ok=True)
                r = fx.run('stage2', 'hook', '/in.bin', '/out.bin')
                self.assertEqual((r.returncode, dst.read_bytes()), (0, stops), r.stderr)
                self.assertIn('left unsigned', r.stdout)
                for ok in (steps, steps_off):
                    boot.write_bytes(ok)
                    r = fx.run('stage2', 'sign')
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertIsNotNone(sb.read_trailer(boot.read_bytes()))
        # A staged .next that would strand the Mac: nothing is written, the active image either.
        version.write_bytes(b'1.0.0b10-gdab56f2f\0')
        boot.write_bytes(steps)
        nxt = fx.esp / 'm1n1/boot.bin.next'
        nxt.write_bytes(stops)
        r = fx.run('stage2', 'sign')
        self.assertEqual(r.returncode, 1)
        self.assertIn('boot.bin.next', r.stderr)
        self.assertEqual((boot.read_bytes(), nxt.read_bytes()), (steps, stops))
        nxt.unlink()
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SIGN=yes\n')
        version.write_bytes(b'1.0.0b10-gdab56f2f\0')
        src.write_bytes(stops)
        dst.unlink(missing_ok=True)
        self.assertEqual(fx.run('stage2', 'hook', '/in.bin', '/out.bin').returncode, 1)
        self.assertFalse(dst.exists())
        for v in ('1.0.0b11', '1.0.0b17-g5a244b5b', '1.0.0', '1.1.0b2', None):
            with self.subTest(stage1=v):
                if v is None:
                    version.unlink()  # no Apple device tree: not a Mac's Stage 1
                else:
                    version.write_bytes(v.encode() + b'\0')
                boot.write_bytes(stops)
                self.assertEqual(fx.run('stage2', 'sign').returncode, 0, v)

    def test_stage1_version_prefers_aurora_property_with_legacy_fallback(self):
        fx = self.ready()
        chosen = fx.root / 'proc/device-tree/chosen'
        new_prop = chosen / 'aurora,aura-stage1-version'
        old_prop = chosen / 'asahi,m1n1-stage1-version'
        boot = fx.esp / 'm1n1/boot.bin'
        stops = stage2_image()
        # Preferred aurora,aura-stage1-version alone (post-rename aura) refuses pre-trailer Stage 1.
        old_prop.unlink(missing_ok=True)
        new_prop.write_bytes(b'1.0.0b10-gdab56f2f\0')
        boot.write_bytes(stops)
        self.assertEqual(fx.run('stage2', 'sign').returncode, 1)
        # Preferred aurora,aura-stage1-version wins over legacy when both exist.
        old_prop.write_bytes(b'1.0.0b17\0')
        self.assertEqual(fx.run('stage2', 'sign').returncode, 1)
        new_prop.write_bytes(b'1.0.0b20\0')
        old_prop.write_bytes(b'1.0.0b10\0')
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)
        # Empty/NUL/whitespace preferred property does not mask a legacy pre-trailer Stage 1.
        for blank in (b'', b'\0', b'   \n\0'):
            with self.subTest(blank=blank):
                new_prop.write_bytes(blank)
                old_prop.write_bytes(b'1.0.0b10\0')
                boot.write_bytes(stops)
                self.assertEqual(fx.run('stage2', 'sign').returncode, 1)
        # Trailing garbage after first NUL does not defeat version parsing.
        new_prop.write_bytes(b'1.0.0b10\0trailing-bytes')
        old_prop.unlink()
        self.assertEqual(fx.run('stage2', 'sign').returncode, 1)

    def test_enforcing_stage1_refuses_unsigned_hook_fallbacks(self):
        for case in ('no config', 'no key', 'disabled', 'old image'):
            with self.subTest(case=case):
                fx = self.ready()
                self.record(fx, policy='enforce')
                if case == 'no config':
                    (fx.root / 'etc/aurora/secboot.conf').unlink()
                elif case == 'no key':
                    (fx.keys / 'stage2.key').unlink()
                elif case == 'disabled':
                    fx.write_conf('owner', 'STAGE2_SIGN=no\n')
                (fx.root / 'in.bin').write_bytes(stage2_image(old=case == 'old image'))
                dst = fx.root / 'out.bin'
                dst.write_bytes(b'last good image')
                r = fx.run('stage2', 'hook', '/in.bin', '/out.bin')
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn('unsigned', r.stderr)
                self.assertEqual(dst.read_bytes(), b'last good image')

    def test_fresh_signed_update_preserves_verified_security_version(self):
        fx = self.ready()
        self.record(fx, policy='enforce')
        m = fx.root / 'proc/device-tree/chosen/aurora,boot-security/measurement@0'
        version = m / 'security-version'
        self.assertEqual(fx.run('keys', 'create').returncode, 0)
        self.assertEqual(fx.run('uki', 'build', KVER).returncode, 0)
        self.assertEqual(fx.run('enable').returncode, 0)
        boot = fx.esp / 'm1n1/boot.bin'
        before = boot.read_bytes()
        src, dst = fx.root / 'in.bin', fx.root / 'out.bin'
        src.write_bytes(stage2_image())
        dst.write_bytes(b'last good image')
        hook = ('stage2', 'hook', '/in.bin', '/out.bin')
        for raw in (None, b'\x02', struct.pack('>I', 257)):
            with self.subTest(raw=raw):
                version.unlink(missing_ok=True)
                if raw is not None:
                    version.write_bytes(raw)
                for command in (hook, ('stage2', 'sign')):
                    r = fx.run(*command)
                    self.assertEqual(r.returncode, 1)
                    self.assertIn('security version', r.stderr)
                    self.assertEqual(dst.read_bytes(), b'last good image')
                    self.assertEqual(boot.read_bytes(), before)
        for candidate in (257, 258):
            fx.write_conf('owner', f'ESP=/boot/efi\nSTAGE2_SECVER={candidate}\n')
            r = fx.run(*hook)
            self.assertEqual(r.returncode, 0, r.stderr)
            rec = sb.read_trailer(dst.read_bytes())[1]
            self.assertEqual(struct.unpack_from('<I', rec, 28)[0], candidate)
        self.assertEqual(boot.read_bytes(), before)
        shutil.copytree(m, m.with_name('measurement@1'))
        self.assertIn('ambiguous Stage 1', fx.run(*hook).stderr)

    def test_enforcing_stage1_requires_a_bootable_stage2_update(self):
        fx = self.ready()
        self.record(fx, policy='enforce')
        boot = fx.esp / 'm1n1/boot.bin'
        nxt = boot.with_suffix('.bin.next')
        nxt.write_bytes(stage2_image(uboot='raw'))
        src = fx.root / 'in.bin'
        src.write_bytes(stage2_image())
        dst = fx.root / 'out.bin'

        def refused(why):
            before = (boot.read_bytes(), nxt.read_bytes())
            for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
                with self.subTest(command=args[0], reason=why):
                    r = fx.run('stage2', *args)
                    self.assertEqual(r.returncode, 1, r.stderr)
                    self.assertIn(why, r.stderr)
                    self.assertEqual((boot.read_bytes(), nxt.read_bytes()), before)
                    self.assertFalse(dst.exists())

        refused('Secure Boot keys')
        self.assertEqual(fx.run('keys', 'create').returncode, 0)
        refused('BOOTAA64.EFI')
        self.assertEqual(fx.run('uki', 'build', KVER).returncode, 0)
        self.assertEqual(fx.run('enable').returncode, 0)
        loader = fx.esp / sb.BOOT_LOADER
        good = loader.read_bytes()
        loader.write_bytes(fake_pe(['.linux']))
        refused('BOOTAA64.EFI')
        loader.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
        refused('BOOTAA64.EFI')
        loader.write_bytes(good)
        # A bad second candidate must not leave the first one replaced.
        before = boot.read_bytes()
        nxt.write_bytes(stage2_image(uboot='none'))
        r = fx.run('stage2', 'sign')
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn('0 U-Boot Secure Boot seed regions', r.stderr)
        self.assertEqual(boot.read_bytes(), before)
        nxt.write_bytes(stage2_image(uboot='raw'))
        for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
            r = fx.run('stage2', *args)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(dst.read_bytes(), boot.read_bytes())
        self.assertEqual(fx.run('stage2', 'verify').returncode, 0)
        dst.unlink()
        (fx.keys / 'stage2.key').write_bytes(bytes(32))
        (fx.keys / 'stage2.pub').write_bytes(sb.ed25519_public(bytes(32)))
        refused('key id')

    def _enforcing_ready_with_uki(self, *, esp_props=('aurora,efi-system-partition',), conf_esp='/boot/efi'):
        fx = self.ready(esp_props=esp_props)
        self.record(fx, policy='enforce')
        self.assertEqual(fx.run('keys', 'create').returncode, 0)
        self.assertEqual(fx.run('uki', 'build', KVER).returncode, 0)
        self.assertEqual(fx.run('enable').returncode, 0)
        if conf_esp is None:
            fx.write_conf('owner', '')
        elif conf_esp != '/boot/efi':
            fx.write_conf('owner', f'ESP={conf_esp}\n')
        (fx.root / 'in.bin').write_bytes(stage2_image())
        return fx

    def test_enforcing_stage1_esp_normal_legacy_and_audit_compatibility(self):
        # 1) Normal aurora,efi-system-partition with ESP=/boot/efi and with ESP= unset.
        for conf_esp in ('/boot/efi', None):
            with self.subTest(conf_esp=conf_esp):
                fx = self._enforcing_ready_with_uki(conf_esp=conf_esp)
                dst = fx.root / 'out.bin'
                for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
                    r = fx.run('stage2', *args)
                    self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(dst.read_bytes(), (fx.esp / 'm1n1/boot.bin').read_bytes())

        # 2) Uppercase UUID in aurora,efi-system-partition (U-Boot compares case-insensitively).
        fx = self._enforcing_ready_with_uki(conf_esp=None)
        (fx.root / 'proc/device-tree/chosen/aurora,efi-system-partition').write_bytes(
            ESP_UUID.upper().encode() + b'\0'
        )
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)

        # 3) Named ESP mounted at a non-/boot/efi mountpoint with ESP= unset:
        #    checks loader AND writes Stage 2 on the named mountpoint, leaving /boot/efi untouched.
        fx = self._enforcing_ready_with_uki(conf_esp=None)
        named_mp = fx.root / 'mnt/named-esp'
        other_uuid = '99999999-8888-7777-6666-555555555555'
        self.mount_esp(fx, partuuid=other_uuid, dev='/dev/nvme0n1p5', mountpoint='/boot/efi', reset=True)
        self.mount_esp(fx, partuuid=ESP_UUID, dev='/dev/nvme0n1p4', mountpoint='/mnt/named-esp')
        (named_mp / 'EFI/BOOT').mkdir(parents=True, exist_ok=True)
        (named_mp / 'm1n1').mkdir(parents=True, exist_ok=True)
        shutil.copy2(fx.esp / sb.BOOT_LOADER, named_mp / sb.BOOT_LOADER)
        (named_mp / 'm1n1/boot.bin').write_bytes(stage2_image())
        other_boot_before = (fx.esp / 'm1n1/boot.bin').read_bytes()
        r = fx.run('stage2', 'sign')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotEqual((named_mp / 'm1n1/boot.bin').read_bytes(), other_boot_before)
        self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), other_boot_before)

        # 4) Legacy asahi,efi-system-partition works when aurora,efi-system-partition is absent.
        fx = self._enforcing_ready_with_uki(esp_props=('asahi,efi-system-partition',), conf_esp=None)
        for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
            r = fx.run('stage2', *args)
            self.assertEqual(r.returncode, 0, r.stderr)

        # 5) Conflicting aurora, vs asahi,: valid aurora, wins (matches U-Boot 21bb08999ff0).
        fx = self._enforcing_ready_with_uki(
            esp_props=('aurora,efi-system-partition', 'asahi,efi-system-partition'),
            conf_esp=None,
        )
        (fx.root / 'proc/device-tree/chosen/asahi,efi-system-partition').write_bytes(
            other_uuid.encode() + b'\0'
        )
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)

        # 6) Non-enforcing compatibility (policy=audit, state=partial): behavior unchanged even when
        #    named ESP is unmounted, aurora, is malformed, ESP= points elsewhere, or sysfs has duplicate alias.
        for case in ('unmounted', 'malformed_aurora', 'esp_elsewhere', 'duplicate_sysfs_partuuid'):
            with self.subTest(audit_case=case):
                fx = self.ready(esp_props=('aurora,efi-system-partition', 'asahi,efi-system-partition'))
                self.record(fx, policy='audit')
                self.assertEqual(fx.run('keys', 'create').returncode, 0)
                (fx.root / 'in.bin').write_bytes(stage2_image())
                if case == 'unmounted':
                    (fx.root / 'proc/self/mountinfo').unlink()
                elif case == 'malformed_aurora':
                    (fx.root / 'proc/device-tree/chosen/aurora,efi-system-partition').write_bytes(b'bad\0')
                elif case == 'esp_elsewhere':
                    self.mount_esp(fx, partuuid=other_uuid, dev='/dev/nvme0n1p5', mountpoint='/boot/efi', reset=True)
                elif case == 'duplicate_sysfs_partuuid':
                    dup = fx.root / 'sys/class/block/sda1/uevent'
                    dup.parent.mkdir(parents=True, exist_ok=True)
                    dup.write_text(f'MAJOR=8\nMINOR=1\nDEVNAME=sda1\nDEVTYPE=partition\nPARTN=1\nPARTUUID={ESP_UUID}\n')
                for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
                    r = fx.run('stage2', *args)
                    self.assertEqual(r.returncode, 0, f'audit {case} {args} regressed: {r.stderr}')

    def test_enforcing_stage1_refuses_stage2_only_stub_and_absent_loader(self):
        # 1) Early Stage 2-only named partition (stub ESP): holds only m1n1/boot.bin (no BOOTAA64.EFI),
        #    while another ESP at /boot/efi holds a verified signed UKI.
        other_uuid = '99999999-8888-7777-6666-555555555555'
        for conf_esp in ('/boot/efi', None):
            with self.subTest(case='stub_esp', conf_esp=conf_esp):
                fx = self._enforcing_ready_with_uki(conf_esp=conf_esp)
                named_mp = fx.root / 'mnt/named-esp'
                self.mount_esp(fx, partuuid=other_uuid, dev='/dev/nvme0n1p5', mountpoint='/boot/efi', reset=True)
                self.mount_esp(fx, partuuid=ESP_UUID, dev='/dev/nvme0n1p4', mountpoint='/mnt/named-esp')
                (named_mp / 'm1n1').mkdir(parents=True, exist_ok=True)
                (named_mp / 'm1n1/boot.bin').write_bytes(stage2_image())
                named_before = (named_mp / 'm1n1/boot.bin').read_bytes()
                other_before = (fx.esp / 'm1n1/boot.bin').read_bytes()
                dst = fx.root / 'out.bin'
                for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
                    r = fx.run('stage2', *args)
                    self.assertEqual(r.returncode, 1, f'{args} unexpectedly passed: {r.stdout}\n{r.stderr}')
                    self.assertEqual((named_mp / 'm1n1/boot.bin').read_bytes(), named_before)
                    self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), other_before)
                    self.assertFalse(dst.exists())

        # 2) Absent loader on the mounted named partition at /boot/efi (even when another ESP mounted at
        #    /mnt/other-esp holds a valid signed UKI — must never scan other EFI partitions).
        with self.subTest(case='absent_loader_other_esp_mounted'):
            fx = self._enforcing_ready_with_uki(conf_esp=None)
            other_mp = fx.root / 'mnt/other-esp'
            self.mount_esp(fx, partuuid=other_uuid, dev='/dev/nvme0n1p5', mountpoint='/mnt/other-esp')
            (other_mp / 'EFI/BOOT').mkdir(parents=True, exist_ok=True)
            shutil.move(str(fx.esp / sb.BOOT_LOADER), str(other_mp / sb.BOOT_LOADER))
            boot_before = (fx.esp / 'm1n1/boot.bin').read_bytes()
            dst = fx.root / 'out.bin'
            for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
                r = fx.run('stage2', *args)
                self.assertEqual(r.returncode, 1, f'{args} passed with absent loader on named ESP')
                self.assertIn('BOOTAA64.EFI', r.stderr)
                self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), boot_before)
                self.assertFalse(dst.exists())

    def test_enforcing_stage1_refuses_unmounted_or_absent_named_partition(self):
        # Named ESP is unmounted (present on disk vs completely absent vs autofs-only), while /boot/efi
        # has another partition with a verified UKI and Stage 2. Never mount silently or fall back.
        other_uuid = '99999999-8888-7777-6666-555555555555'
        for conf_esp in (None, '/boot/efi'):
            for mode in ('unmounted', 'absent_partition', 'autofs_only'):
                with self.subTest(conf_esp=conf_esp, mode=mode):
                    fx = self._enforcing_ready_with_uki(conf_esp=conf_esp)
                    if mode == 'autofs_only':
                        mi = fx.root / 'proc/self/mountinfo'
                        mi.write_text('50 1 0:42 / /boot/efi rw,relatime - autofs systemd-1 rw\n')
                    else:
                        self.mount_esp(fx, partuuid=other_uuid, dev='/dev/nvme0n1p5', mountpoint='/boot/efi', reset=True)
                    if mode == 'absent_partition':
                        link = fx.root / 'dev/disk/by-partuuid' / ESP_UUID
                        if link.is_symlink() or link.exists():
                            link.unlink()
                        shutil.rmtree(fx.root / 'sys/class/block/nvme0n1p4', ignore_errors=True)
                    mountinfo_before = (fx.root / 'proc/self/mountinfo').read_text()
                    boot_before = (fx.esp / 'm1n1/boot.bin').read_bytes()
                    dst = fx.root / 'out.bin'
                    for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
                        r = fx.run('stage2', *args)
                        self.assertEqual(r.returncode, 1, f'{args} passed with {mode}: {r.stdout}')
                        self.assertIn(ESP_UUID, r.stderr)
                        self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), boot_before)
                        self.assertEqual((fx.root / 'proc/self/mountinfo').read_text(), mountinfo_before)
                        self.assertFalse(dst.exists())

    def test_enforcing_stage1_refuses_esp_config_or_target_on_other_partition(self):
        other_uuid = '99999999-8888-7777-6666-555555555555'
        fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
        named_mp = fx.root / 'mnt/named-esp'
        self.mount_esp(fx, partuuid=other_uuid, dev='/dev/nvme0n1p5', mountpoint='/boot/efi', reset=True)
        self.mount_esp(fx, partuuid=ESP_UUID, dev='/dev/nvme0n1p4', mountpoint='/mnt/named-esp')
        (named_mp / 'EFI/BOOT').mkdir(parents=True, exist_ok=True)
        (named_mp / 'm1n1').mkdir(parents=True, exist_ok=True)
        shutil.copy2(fx.esp / sb.BOOT_LOADER, named_mp / sb.BOOT_LOADER)
        (named_mp / 'm1n1/boot.bin').write_bytes(stage2_image())
        named_before = (named_mp / 'm1n1/boot.bin').read_bytes()
        other_before = (fx.esp / 'm1n1/boot.bin').read_bytes()
        dst = fx.root / 'out.bin'

        # 1) ESP=/boot/efi points to a different mounted partition -> refused even though both have valid UKIs.
        for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
            r = fx.run('stage2', *args)
            self.assertEqual(r.returncode, 1, f'{args} accepted mismatched ESP=: {r.stdout}')
            self.assertIn('ESP=/boot/efi', r.stderr)
            self.assertEqual((named_mp / 'm1n1/boot.bin').read_bytes(), named_before)
            self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), other_before)
            self.assertFalse(dst.exists())

        # 2) ESP=/mnt/unmounted points to an unmounted path -> refused.
        (fx.root / 'mnt/unmounted').mkdir(parents=True, exist_ok=True)
        fx.write_conf('owner', 'ESP=/mnt/unmounted\n')
        for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
            r = fx.run('stage2', *args)
            self.assertEqual(r.returncode, 1)
            self.assertIn('ESP=/mnt/unmounted', r.stderr)
            self.assertFalse(dst.exists())

        # 3) ESP=/mnt/named-esp matches, but the Stage 2 write target is on the OTHER partition -> refused!
        fx.write_conf('owner', 'ESP=/mnt/named-esp\n')
        r_sign_other = fx.run('stage2', 'sign', '--path', '/boot/efi/m1n1/boot.bin')
        self.assertEqual(r_sign_other.returncode, 1, r_sign_other.stdout)
        self.assertIn(ESP_UUID, r_sign_other.stderr)
        self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), other_before)

        r_hook_direct = fx.run('stage2', 'hook', '/in.bin', '/boot/efi/m1n1/boot.bin')
        self.assertEqual(r_hook_direct.returncode, 1, r_hook_direct.stdout)
        self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), other_before)

        for env_key, env_val in (
            ('TARGET', '/boot/efi/m1n1/boot.bin'),
            ('STAGE2_TARGET', '/boot/efi/m1n1/boot.bin'),
            ('ESP_ROOT', '/boot/efi'),
        ):
            env = dict(fx.env)
            env[env_key] = env_val
            r_env = fx.run('stage2', 'hook', '/in.bin', '/out.bin', env=env)
            self.assertEqual(r_env.returncode, 1, f'{env_key}={env_val} accepted: {r_env.stdout}')
            self.assertFalse(dst.exists())

        # Matching TARGET + ESP_ROOT on the named partition succeeds.
        env_ok = dict(fx.env)
        env_ok['TARGET'] = '/mnt/named-esp/m1n1/boot.bin'
        env_ok['ESP_ROOT'] = '/mnt/named-esp'
        r_ok = fx.run('stage2', 'hook', '/in.bin', '/out.bin', env=env_ok)
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertTrue(dst.exists())

    def test_enforcing_stage1_refuses_malformed_or_missing_dt_esp(self):
        # Match U-Boot 21bb08999ff0 rules: aurora,efi-system-partition is binding when present;
        # malformed or missing-on-disk values never fall back to asahi,efi-system-partition or /boot/efi.
        other_uuid = '99999999-8888-7777-6666-555555555555'
        malformed_values = (
            b'bad\0',
            b'',
            b'\0',
            ('z' + ESP_UUID[1:] + '\0').encode(),
            ESP_UUID.encode(),              # missing NUL terminator (len == 36 <= UUID_STR_LEN)
            (ESP_UUID + '\n\0').encode(),   # trailing newline before NUL
            (' ' + ESP_UUID + '\0').encode(),
            (ESP_UUID + '\0' + other_uuid + '\0').encode(),  # multi-string duplicate alias
        )
        for raw in malformed_values:
            for conf_esp in ('/boot/efi', None):
                with self.subTest(raw=raw, conf_esp=conf_esp):
                    fx = self._enforcing_ready_with_uki(
                        esp_props=('aurora,efi-system-partition', 'asahi,efi-system-partition'),
                        conf_esp=conf_esp,
                    )
                    (fx.root / 'proc/device-tree/chosen/aurora,efi-system-partition').write_bytes(raw)
                    boot_before = (fx.esp / 'm1n1/boot.bin').read_bytes()
                    dst = fx.root / 'out.bin'
                    for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
                        r = fx.run('stage2', *args)
                        self.assertEqual(r.returncode, 1, f'malformed {raw!r} accepted by {args}')
                        self.assertIn('aurora,efi-system-partition', r.stderr)
                        self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), boot_before)
                        self.assertFalse(dst.exists())

        # Valid aurora, naming an absent partition must NOT fall back to mounted asahi, (matches U-Boot GONE/OS_B).
        with self.subTest(case='aurora_gone_does_not_fallback_to_asahi'):
            gone_uuid = '44444444-4444-4444-4444-444444444444'
            fx = self._enforcing_ready_with_uki(
                esp_props=('aurora,efi-system-partition', 'asahi,efi-system-partition'),
                conf_esp='/boot/efi',
            )
            (fx.root / 'proc/device-tree/chosen/aurora,efi-system-partition').write_bytes(gone_uuid.encode() + b'\0')
            boot_before = (fx.esp / 'm1n1/boot.bin').read_bytes()
            for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
                r = fx.run('stage2', *args)
                self.assertEqual(r.returncode, 1, f'gone aurora fell back to asahi for {args}')
                self.assertIn(gone_uuid, r.stderr)
                self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), boot_before)

        # aurora, absent and asahi, malformed -> refused; both absent -> refused.
        for asahi_raw in (b'bad\0', ESP_UUID.encode(), None):
            with self.subTest(asahi_raw=asahi_raw):
                fx = self._enforcing_ready_with_uki(esp_props=('asahi,efi-system-partition',), conf_esp='/boot/efi')
                p = fx.root / 'proc/device-tree/chosen/asahi,efi-system-partition'
                if asahi_raw is None:
                    p.unlink()
                else:
                    p.write_bytes(asahi_raw)
                boot_before = (fx.esp / 'm1n1/boot.bin').read_bytes()
                dst = fx.root / 'out.bin'
                for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
                    r = fx.run('stage2', *args)
                    self.assertEqual(r.returncode, 1, f'asahi={asahi_raw!r} accepted by {args}')
                    self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), boot_before)
                    self.assertFalse(dst.exists())

    def test_enforcing_stage1_refuses_duplicate_aliases_and_visibility_mismatches(self):
        other_uuid = '99999999-8888-7777-6666-555555555555'

        def check_refused(fx, needle):
            boot_before = (fx.esp / 'm1n1/boot.bin').read_bytes()
            dst = fx.root / 'out.bin'
            for args in (('sign',), ('hook', '/in.bin', '/out.bin')):
                r = fx.run('stage2', *args)
                self.assertEqual(r.returncode, 1, f'{args} unexpectedly passed ({needle}): {r.stdout}\n{r.stderr}')
                self.assertIn(needle.lower(), r.stderr.lower(), r.stderr)
                self.assertEqual((fx.esp / 'm1n1/boot.bin').read_bytes(), boot_before)
                self.assertFalse(dst.exists())

        # 1) Duplicate GPT PARTUUID across two block devices in /sys/class/block/*/uevent (e.g. cloned USB/partition).
        with self.subTest(case='duplicate_partuuid_sysfs'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            dup = fx.root / 'sys/class/block/sda1/uevent'
            dup.parent.mkdir(parents=True, exist_ok=True)
            dup.write_text(f'MAJOR=8\nMINOR=1\nDEVNAME=sda1\nDEVTYPE=partition\nPARTN=1\nPARTUUID={ESP_UUID}\n')
            check_refused(fx, 'duplicate')

        # 2) Conflicting case aliases in /dev/disk/by-partuuid/.
        with self.subTest(case='duplicate_partuuid_symlink_case'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            (fx.root / 'dev/nvme0n1p5').write_bytes(b'')
            os.symlink('../../nvme0n1p5', str(fx.root / 'dev/disk/by-partuuid' / ESP_UUID.upper()))
            check_refused(fx, 'duplicate')

        # 3) Conflicting DT roots (/proc/device-tree vs /sys/firmware/devicetree/base).
        with self.subTest(case='conflicting_dt_roots'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            alt = fx.root / 'sys/firmware/devicetree/base/chosen/aurora,efi-system-partition'
            alt.parent.mkdir(parents=True, exist_ok=True)
            alt.write_bytes(other_uuid.encode() + b'\0')
            check_refused(fx, 'disagree')

        # 4) Overmounted /boot/efi where another partition shadows the named ESP.
        with self.subTest(case='overmounted_esp'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            self.mount_esp(fx, partuuid=other_uuid, dev='/dev/nvme0n1p5', mountpoint='/boot/efi', reset=False)
            check_refused(fx, 'overmount')

        # 5) Subdirectory bind-mount (fs_root != '/') of the named ESP.
        with self.subTest(case='subdir_bind_mount'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            self.mount_esp(fx, partuuid=ESP_UUID, dev='/dev/nvme0n1p4', mountpoint='/boot/efi',
                           fs_root='/subdir', reset=True)
            check_refused(fx, '/subdir')

        # 6) Submount shadowing /boot/efi/EFI/BOOT with another device.
        with self.subTest(case='submount_over_efi_boot'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            self.mount_esp(fx, partuuid=other_uuid, dev='/dev/nvme0n1p5',
                           mountpoint='/boot/efi/EFI/BOOT', reset=False)
            check_refused(fx, 'BOOTAA64.EFI')

        # 7) Non-NVMe USB block device (/dev/sda1) — U-Boot only searches internal apple_nvme.
        with self.subTest(case='non_nvme_usb'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            shutil.rmtree(fx.root / 'sys/class/block/nvme0n1p4', ignore_errors=True)
            self.mount_esp(fx, partuuid=ESP_UUID, dev='/dev/sda1', mountpoint='/boot/efi',
                           transport=None, create_prior_slots=False, reset=True)
            check_refused(fx, 'apple nvme')

        # 8) External PCIe/Thunderbolt NVMe (transport=pcie, not apple-nvme).
        with self.subTest(case='external_pcie_nvme'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            (fx.root / 'sys/class/block/nvme0n1/device/transport').write_text('pcie\n')
            check_refused(fx, 'apple-nvme')

        # 9) Non-ESP GPT partition type GUID (Basic Data instead of EFI System Partition).
        with self.subTest(case='non_esp_gpt_type'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            self.mount_esp(fx, partuuid=ESP_UUID, dev='/dev/nvme0n1p4', mountpoint='/boot/efi',
                           part_type='ebd0a0a2-b9e5-4433-87c0-68b6b72699c7', reset=True)
            check_refused(fx, 'efi system partition')

        # 10) Missing udev GPT partition metadata -> refuse instead of guessing.
        with self.subTest(case='missing_udev_metadata'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            (fx.root / 'run/udev/data/b259:4').unlink()
            check_refused(fx, 'udev')

        # 11) Sparse GPT slot gap before the ESP (p3 missing before p4) -> U-Boot breaks on empty slot.
        with self.subTest(case='sparse_gpt_slot_gap'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            shutil.rmtree(fx.root / 'sys/class/block/nvme0n1p3')
            check_refused(fx, 'empty gpt slot')

        # 12) Non-FAT filesystem mounted for the named ESP (ext4).
        with self.subTest(case='non_fat_fstype'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            self.mount_esp(fx, partuuid=ESP_UUID, dev='/dev/nvme0n1p4', mountpoint='/boot/efi',
                           fstype='ext4', reset=True)
            check_refused(fx, 'ext4')

        # 13) Symlinked EFI/BOOT/BOOTAA64.EFI (U-Boot FAT does not follow symlinks).
        with self.subTest(case='symlinked_loader'):
            fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
            loader = fx.esp / sb.BOOT_LOADER
            real = fx.esp / 'EFI/BOOT/REAL.EFI'
            shutil.move(str(loader), str(real))
            os.symlink('REAL.EFI', str(loader))
            check_refused(fx, 'symlink')

        # 14) Top-level state=verified / policy=enforce (without stage1 enforce subnode) still enforces named ESP
        #     like U-Boot's apple_boot_enforced().
        for prop_k, prop_v in (('policy', b'enforce\0'), ('state', b'verified\0')):
            with self.subTest(case=f'top_level_{prop_k}'):
                fx = self.ready()
                self.record(fx, policy='audit')
                self.assertEqual(fx.run('keys', 'create').returncode, 0)
                self.assertEqual(fx.run('uki', 'build', KVER).returncode, 0)
                self.assertEqual(fx.run('enable').returncode, 0)
                (fx.root / 'in.bin').write_bytes(stage2_image())
                (fx.root / 'proc/device-tree/chosen/aurora,boot-security' / prop_k).write_bytes(prop_v)
                self.mount_esp(fx, partuuid=other_uuid, dev='/dev/nvme0n1p5', mountpoint='/boot/efi', reset=True)
                check_refused(fx, ESP_UUID)

    def test_enforcing_stage1_esp_interruption_and_rollback_keep_system_bootable(self):
        # Start from a working enforcing install with a signed, verified Stage 2 and verified UKI on named ESP.
        fx = self._enforcing_ready_with_uki(conf_esp='/boot/efi')
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)
        self.assertEqual(fx.run('stage2', 'verify').returncode, 0)
        boot = fx.esp / 'm1n1/boot.bin'
        working_stage2 = boot.read_bytes()
        working_loader = (fx.esp / sb.BOOT_LOADER).read_bytes()

        # 1) Refusal during a later update (e.g. named ESP unmounted or ESP= mismatch) keeps working Stage 2 intact.
        other_uuid = '99999999-8888-7777-6666-555555555555'
        self.mount_esp(fx, partuuid=other_uuid, dev='/dev/nvme0n1p5', mountpoint='/boot/efi', reset=True)
        hook_dst = fx.root / 'out.bin'
        hook_dst.write_bytes(b'previous-hook-output')
        self.assertEqual(fx.run('stage2', 'sign').returncode, 1)
        self.assertEqual(fx.run('stage2', 'hook', '/in.bin', '/out.bin').returncode, 1)
        self.assertEqual(boot.read_bytes(), working_stage2)
        self.assertEqual((fx.esp / sb.BOOT_LOADER).read_bytes(), working_loader)
        self.assertEqual(hook_dst.read_bytes(), b'previous-hook-output')

        # Restore named ESP mount and confirm working Stage 2 still verifies cleanly.
        self.mount_esp(fx, partuuid=ESP_UUID, dev='/dev/nvme0n1p4', mountpoint='/boot/efi', reset=True)
        self.assertEqual(fx.run('stage2', 'verify').returncode, 0)

        # 2) Simulated crash mid-stage2 sign (I/O error during os.replace after staging temp file):
        #    previous working Stage 2 remains intact and verified, temp file is cleaned up, and retry succeeds.
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SECVER=2\n')
        system = sb.System(str(fx.root))
        args = sb.parser().parse_args(['stage2', 'sign'])
        with mock.patch.dict(os.environ, fx.env, clear=True), \
             contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()), \
             mock.patch.object(sb.os, 'replace', side_effect=OSError(errno.EIO, 'power loss')):
            with self.assertRaisesRegex(OSError, 'power loss'):
                sb.cmd_stage2_sign(system, system.config(), args)
        self.assertEqual(boot.read_bytes(), working_stage2)
        self.assertEqual([p.name for p in boot.parent.iterdir()], ['boot.bin'])
        self.assertEqual(fx.run('stage2', 'verify').returncode, 0)

        # Retry succeeds after interruption and advances Stage 2 to secver 2.
        r_retry = fx.run('stage2', 'sign')
        self.assertEqual(r_retry.returncode, 0, r_retry.stderr)
        self.assertEqual(fx.run('stage2', 'verify').returncode, 0)
        rec = sb.read_trailer(boot.read_bytes())[1]
        self.assertEqual(struct.unpack_from('<I', rec, 28)[0], 2)

    def test_audit_boot_allows_staging_before_enrolment(self):
        fx = self.ready(extra='ENFORCE=on\n')
        self.record(fx, policy='audit')
        (fx.root / 'in.bin').write_bytes(stage2_image())
        r = fx.run('stage2', 'hook', '/in.bin', '/out.bin')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sb.uboot_seed_state((fx.root / 'out.bin').read_bytes()), 'empty')

    def test_stage2_update_refuses_unsigned_loader_when_stage2_enforces_under_dev_stage1(self):
        fx = self.ready()
        self.record(fx, policy='audit')
        fx.run('keys', 'create').check_returncode()
        efivars = fx.root / 'sys/firmware/efi/efivars'
        efivars.mkdir(parents=True, exist_ok=True)
        (efivars / f'SecureBoot-{sb.EFI_GLOBAL}').write_bytes(b'\x06\0\0\0\x01')
        (fx.root / 'in.bin').write_bytes(stage2_image())
        dst = fx.root / 'out.bin'
        # Unsigned shim in BOOTAA64.EFI must be refused by stage2 sign and stage2 hook.
        for argv in (('stage2', 'sign'), ('stage2', 'hook', '/in.bin', '/out.bin')):
            r = fx.run(*argv)
            self.assertEqual(r.returncode, 1)
            self.assertIn('BOOTAA64.EFI', r.stderr)
            self.assertIn('boot loop', r.stderr)
        self.assertFalse(dst.exists())
        # Once a signed UKI is enabled in BOOTAA64.EFI, signing succeeds.
        fx.run('uki', 'build', KVER).check_returncode()
        fx.run('enable').check_returncode()
        self.assertEqual(fx.run('stage2', 'sign').returncode, 0)
        self.assertEqual(fx.run('stage2', 'hook', '/in.bin', '/out.bin').returncode, 0)

    def payload_owner(self):
        fx = self.ready()
        for cmd in [('keys', 'create'), ('uki', 'build', KVER), ('enable',)]:
            result = fx.run(*cmd)
            self.assertEqual(result.returncode, 0, result.stderr)
        (fx.root / 'in.bin').write_bytes(enforcing_image())
        (fx.root / 'out.bin').write_bytes(b'previous')
        return fx

    def test_only_payload_aware_updaters_can_request_enforcing_signatures(self):
        fx = self.payload_owner()
        self.record(fx)
        src, dst = fx.root / 'in.bin', fx.root / 'out.bin'
        hook = ('stage2', 'hook', '/in.bin', '/out.bin')
        self.assertEqual(fx.run('stage2', 'sign', '--path', '/in.bin').returncode, 1)
        self.assertEqual(src.read_bytes(), enforcing_image())
        self.assertEqual(fx.run(*hook).returncode, 1)
        with (fx.root / 'usr/share/aura/tools/secboot_sign.py').open('a') as tool:
            tool.write("\nglobals().pop('sign_enforced_payloads', None)\n")
        self.assertIn('payload signing and verification', fx.run(*hook, '--require-payloads').stderr)
        for owner, policy in [('aurora', 'auto'), ('owner', 'no')]:
            fx.write_conf(owner, f'ESP=/boot/efi\nSTAGE2_SIGN={policy}\n')
            for opts in [(), ('--require-payloads',)]:
                self.assertEqual(fx.run(*hook, *opts).returncode, 1)
        self.assertEqual(dst.read_bytes(), b'previous')
        # A matching string in appended data does not select a new signing mode.
        fx.write_conf('owner', 'ESP=/boot/efi\n')
        src.write_bytes(stage2_image(lines=sb.S2_ENFORCE_MAGIC))
        self.assertEqual(fx.run(*hook, '--require-payloads').returncode, 1)
        self.assertEqual(fx.run(*hook).returncode, 0)
        verify = ('stage2', 'verify', '--path', '/out.bin')
        self.assertEqual(fx.run(*verify).returncode, 0)
        self.assertEqual(fx.run(*verify, '--require-payloads').returncode, 1)

    @unittest.skipUnless(HAVE_PAYLOAD_TOOLS, 'needs aura tools with enforced payload signatures')
    def test_payload_hook_signs_seeded_bytes_in_audit_and_enforce(self):
        hook = ('stage2', 'hook', '/in.bin', '/out.bin', '--require-payloads')
        for policy in ('audit', 'enforce'):
            with self.subTest(policy=policy):
                fx = self.payload_owner()
                self.record(fx, policy=policy)
                src, dst = fx.root / 'in.bin', fx.root / 'out.bin'
                result = fx.run(*hook)
                self.assertEqual(result.returncode, 0, result.stderr)
                first = dst.read_bytes()
                body = first[:sb.read_trailer(first)[0]]
                tail = sb.payload_region(body)
                self.assertEqual(tail[:12], b'aura_sig' + struct.pack('<I', 4096))
                self.assertEqual(tail[4096:4100], b'\xd0\x0d\xfe\xed')
                self.assertEqual(sb.uboot_seed_state(body), 'owner keys')
                for opts in [(), ('--require-payloads',)]:
                    verify = fx.run('stage2', 'verify', '--path', '/out.bin', *opts)
                    self.assertEqual(verify.returncode, 0, verify.stderr)
                self.assertEqual(fx.run(*hook).returncode, 0)
                self.assertEqual(dst.read_bytes(), first)
                for invalid in (first, body, enforcing_image(key=bytes(32)), enforcing_image(floor=2)):
                    src.write_bytes(invalid)
                    self.assertEqual(fx.run(*hook).returncode, 1)
                    self.assertEqual(dst.read_bytes(), first)

    @unittest.skipUnless(HAVE_PAYLOAD_TOOLS, 'needs aura tools with enforced payload signatures')
    def test_payload_hook_requires_measured_owner_and_bootable_uki(self):
        fx = self.payload_owner()
        hook = ('stage2', 'hook', '/in.bin', '/out.bin', '--require-payloads')
        self.assertIn('measured Stage 1', fx.run(*hook).stderr)
        self.record(fx)
        node = fx.root / 'proc/device-tree/chosen/aurora,boot-security/measurement@0'
        fields = [('verdict', b'unverified\0'), ('key-id', bytes(8)), ('security-version', struct.pack('>I', 2))]
        for field, value in fields:
            old = (node / field).read_bytes()
            (node / field).write_bytes(value)
            self.assertEqual(fx.run(*hook).returncode, 1)
            (node / field).write_bytes(old)
        (fx.esp / 'EFI/BOOT/BOOTAA64.EFI').unlink()
        self.assertIn('BOOTAA64.EFI', fx.run(*hook).stderr)
        self.assertEqual((fx.root / 'out.bin').read_bytes(), b'previous')

    @unittest.skipUnless(HAVE_PAYLOAD_TOOLS, 'needs aura tools with enforced payload signatures')
    def test_payload_verification_requires_both_records_at_the_same_version(self):
        fx = self.ready()
        mod = sb.aura_signer(sb.System(str(fx.root)), mock.Mock(aura_dir=None))
        public = sb.ed25519_public(SEED)
        unsigned = enforcing_image()
        signed = mod.sign_enforced_payloads(unsigned, SEED, 1)
        for body, version in [(unsigned, 1), (signed, 2)]:
            record, _ = mod.make_record(SEED, body, version)
            self.assertEqual(mod.check_record(public, record, body, mod.FORM_IMAGE)[0], 'verified')
            image = body + record + struct.pack('<Q', len(body)) + mod.FOOTER
            (fx.root / 'out.bin').write_bytes(image)
            for opts in [(), ('--require-payloads',)]:
                result = fx.run('stage2', 'verify', '--path', '/out.bin', *opts)
                self.assertEqual(result.returncode, 1)
                self.assertIn('bad-payloads', result.stdout)

    def test_stage2_hook(self):
        fx = self.ready()
        src, dst = fx.root / 'in.bin', fx.root / 'out.bin'
        src.write_bytes(stage2_image())
        r = fx.run('stage2', 'hook', '/in.bin', '/out.bin')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('signed', r.stdout)
        self.assertEqual(sb.read_trailer(dst.read_bytes())[0], len(src.read_bytes()))
        # Deterministic: the same input gives the same bytes (update-aura compares them).
        first = dst.read_bytes()
        fx.run('stage2', 'hook', '/in.bin', '/out.bin')
        self.assertEqual(dst.read_bytes(), first)
        src.write_bytes(stage2_image(old=True))
        r = fx.run('stage2', 'hook', '/in.bin', '/out.bin')
        self.assertEqual((r.returncode, dst.read_bytes()), (0, src.read_bytes()))
        self.assertIn('older than aura 1.0.0b11', r.stdout)
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SIGN=yes\n')
        self.assertEqual(fx.run('stage2', 'hook', '/in.bin', '/out.bin').returncode, 1)
        src.write_bytes(stage2_image())
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SIGN=no\n')
        r = fx.run('stage2', 'hook', '/in.bin', '/out.bin')
        self.assertEqual((r.returncode, dst.read_bytes(), r.stdout), (0, src.read_bytes(), ''))
        fx.write_conf('aurora', 'ESP=/boot/efi\nSTAGE2_SIGN=auto\n')
        r = fx.run('stage2', 'hook', '/in.bin', '/out.bin')
        self.assertEqual((r.returncode, dst.read_bytes(), r.stdout), (0, src.read_bytes(), ''))
        (fx.root / 'etc/aurora/secboot.conf').unlink()
        r = fx.run('stage2', 'hook', '/in.bin', '/out.bin')
        self.assertEqual((r.returncode, dst.read_bytes(), r.stdout), (0, src.read_bytes(), ''))
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SIGN=auto\n')
        (fx.keys / 'stage2.key').unlink()
        r = fx.run('stage2', 'hook', '/in.bin', '/out.bin')
        self.assertEqual((r.returncode, dst.read_bytes(), r.stdout), (0, src.read_bytes(), ''))
        fx.write_conf('owner', 'ESP=/boot/efi\nSTAGE2_SIGN=yes\n')
        self.assertIn('no', fx.run('stage2', 'hook', '/in.bin', '/out.bin').stderr)


class ExecuteWindowTests(unittest.TestCase):
    @unittest.skipUnless(INSTALLER, 'needs an aurora-installer checkout next to this repo, or AURORA_TEST_INSTALLER')
    def test_execute_window_chips_are_the_installers_definition(self):
        doc = json.loads((Path(INSTALLER) / 'macOS/scripts/stage1-execute-window.json').read_text())
        self.assertEqual(doc['schema_version'], 1)
        ranges = tuple((int(e['first'], 16), int(e['last'], 16)) for e in doc['chip_id_ranges'])
        self.assertEqual(ranges, sb.EXECUTE_WINDOW_CHIP_IDS)
        for chip in range(0x10000):
            self.assertEqual(sb.uses_execute_window(chip), any(a <= chip <= b for a, b in ranges), hex(chip))

    def test_execute_window_splits_m1_to_m3_from_m4_and_later(self):
        for chip in (0x8103, 0x8112, 0x8122, 0x6000, 0x6020, 0x6031, 0x6034):
            self.assertFalse(sb.uses_execute_window(chip), hex(chip))
        for chip in (0x8132, 0x8140, 0x8142, 0x6040, 0x6041, 0x6050):
            self.assertTrue(sb.uses_execute_window(chip), hex(chip))


class InstallTests(unittest.TestCase):
    def test_default_config_is_the_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'etc/aurora').mkdir(parents=True)
            shutil.copy(ROOT / 'secboot/secboot.conf', Path(tmp) / 'etc/aurora/secboot.conf')
            cfg = sb.System(tmp).config()
        self.assertTrue(cfg.pop('_present'))
        self.assertEqual(cfg, sb.DEFAULTS)

    def test_adopt_unit(self):
        unit = (ROOT / 'secboot/aurora-secboot-adopt.service').read_text()
        self.assertIn('ConditionPathExists=|/boot/efi/aurora/secboot/stage2.key', unit)
        self.assertIn('ExecStart=/usr/bin/aurora-secboot keys adopt', unit)
        self.assertIn('Type=oneshot', unit)

    def test_boot_complete_readiness_dropin(self):
        dropin = (ROOT / 'secboot/boot-complete-readiness.conf').read_text()
        self.assertIn('[Unit]', dropin)
        self.assertIn('Requires=systemd-boot-check-no-failures.service', dropin)
        self.assertIn('After=systemd-boot-check-no-failures.service', dropin)

    def test_nothing_shipped_carries_lab_settings(self):
        for name in ('secboot.conf', '92-aurora-secboot.install', 'aurora-secboot.initcpio-post',
                     'aurora-secboot-adopt.service', 'boot-complete-readiness.conf'):
            text = (ROOT / 'secboot' / name).read_text()
            for lab in ('debug_shell', 'panic=', 'watchdog_sec'):
                self.assertNotIn(lab, text, name)

    @unittest.skipUnless(shutil.which('make') and subprocess.run(['install', '--version'], stdout=subprocess.DEVNULL,
                                                                 stderr=subprocess.DEVNULL).returncode == 0,
                         'needs GNU make and install')
    def test_make_install_secboot(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['make', '-s', '-C', str(ROOT), 'install-secboot', 'install-secboot-mkinitcpio',
                            f'DESTDIR={tmp}'], check=True)
            files = sorted(str(p.relative_to(tmp)) for p in Path(tmp).rglob('*') if p.is_file())
            self.assertEqual(files, ['etc/aurora/secboot.conf', 'usr/bin/aurora-dma-audit',
                                     'usr/bin/aurora-secboot',
                                     'usr/lib/initcpio/post/aurora-secboot',
                                     'usr/lib/kernel/install.d/92-aurora-secboot.install',
                                     'usr/lib/systemd/system/aurora-secboot-adopt.service',
                                     'usr/lib/systemd/system/boot-complete.target.d/50-aurora-secboot.conf',
                                     'usr/share/doc/aurora-secboot/README.md',
                                     'usr/share/doc/aurora-secboot/own-keys.md',
                                     'usr/share/doc/aurora-secboot/stage1-existing-install.md'])
            self.assertEqual(stat.S_IMODE((Path(tmp) / 'var/lib/aurora/secboot').stat().st_mode), 0o700)
            self.assertTrue(os.access(Path(tmp) / 'usr/bin/aurora-dma-audit', os.X_OK))
            self.assertTrue(os.access(Path(tmp) / 'usr/bin/aurora-secboot', os.X_OK))


class SocDetectionTests(TempCase):
    def test_soc_parses_j_and_k_boards_without_confusing_chip_id(self):
        cases = [
            (b'apple,k114s\0apple,t6050\0apple,arm-platform\0', (0x6050, 'k114s')),
            (b'apple,k116c\0apple,t6050\0apple,arm-platform\0', (0x6050, 'k116c')),
            (b'apple,j473\0apple,t8112\0apple,arm-platform\0', (0x8112, 'j473')),
            (b'apple,t8132\0apple,j713\0apple,arm-platform\0', (0x8132, 'j713')),
            (b'apple,arm-platform\0', (None, None)),
        ]
        for compat, expected in cases:
            with self.subTest(compat=compat):
                root = Path(self.tmp) / hashlib.sha256(compat).hexdigest()[:12]
                dt = root / 'proc/device-tree'
                dt.mkdir(parents=True)
                (dt / 'compatible').write_bytes(compat)
                self.assertEqual(sb.soc(sb.System(str(root))), expected)


if __name__ == '__main__':
    unittest.main()
