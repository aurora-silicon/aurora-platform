import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
VR_DIR = ROOT / 'secboot/verified-root'
CLI = VR_DIR / 'aurora-verified-root'
DRACUT_MOD = VR_DIR / 'dracut/95aurora-verified-root'

HASH_A = '11' * 16 + 'aa' * 16
HASH_B = '22' * 16 + 'bb' * 16
STATE_UUID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
STATE_UUID_HEX = STATE_UUID.replace('-', '')
WRONG_UUID = '99999999-8888-7777-6666-555555555555'
WRONG_UUID_HEX = WRONG_UUID.replace('-', '')
KVER = '7.3.0-88.fc45.aurora.aarch64'


class VerifiedRootFixture:
    def __init__(self, tmpdir):
        self.base = Path(tmpdir)
        self.root = self.base / 'root'
        self.bin = self.base / 'bin'
        self.log = self.base / 'calls.log'
        self.root.mkdir()
        self.bin.mkdir()
        (self.root / 'etc/aurora/verified-root').mkdir(parents=True)
        (self.root / 'var/lib/aurora/verified-root/slots').mkdir(parents=True)
        (self.root / 'run/aurora-verified-root').mkdir(parents=True)
        self.install_fakes()

    def install_fakes(self):
        self.write_fake('veritysetup', """#!/usr/bin/env python3
import os, sys
open(os.environ['VR_FAKE_LOG'], 'a').write('veritysetup ' + ' '.join(sys.argv[1:]) + '\\n')
args = sys.argv[1:]
cmd = args[0] if args else ''
if cmd == 'format':
    img, tree = args[-2], args[-1]
    rh_file = next(a.split('=', 1)[1] for a in args if a.startswith('--root-hash-file='))
    data = open(img, 'rb').read()
    digest = os.environ.get('VR_FAKE_HASH_' + os.path.basename(img), '11' * 16 + 'aa' * 16 if b'SLOT_A' in data else '22' * 16 + 'bb' * 16)
    open(rh_file, 'w').write(digest + '\\n')
    open(tree, 'wb').write(b'TREE:' + digest.encode())
    sys.exit(0)
if cmd == 'verify':
    img, tree, rh = args[-3], args[-2], args[-1]
    mode = os.environ.get('VR_VERIFY_FAIL_' + os.path.basename(os.path.realpath(img)), '')
    if mode == 'integrity':
        sys.stderr.write('Verification failed at position 4096 in data device.\\n')
        sys.exit(2)
    if mode == 'root-hash':
        sys.stderr.write('Verification of root hash failed.\\n')
        sys.exit(1)
    if mode == 'op-error':
        sys.stderr.write('Device read I/O failure.\\n')
        sys.exit(5)
    t = open(tree, 'rb').read()
    if t != b'TREE:' + rh.encode():
        sys.stderr.write('Verification failed at position 0 in data device.\\n')
        sys.exit(2)
    sys.exit(0)
sys.exit(2)
""")
        self.write_fake('aurora-secboot', """#!/usr/bin/env python3
import os, sys
open(os.environ['VR_FAKE_LOG'], 'a').write('aurora-secboot ' + ' '.join(sys.argv[1:]) + '\\n')
args = sys.argv[1:]
root = ''
if '--root' in args:
    i = args.index('--root')
    root = args[i + 1]
    args = args[:i] + args[i + 2:]
if args[:2] == ['uki', 'build']:
    out = args[args.index('--output') + 1] if '--output' in args else '/boot/efi/EFI/Linux/aurora.efi'
    target = root + out if (root and out.startswith('/') and not out.startswith(root)) else out
    os.makedirs(os.path.dirname(target), exist_ok=True)
    open(target, 'wb').write(b'SIGNED-UKI')
    print(f'{target}: signed with db.crt, sha256 ' + 'ab' * 32)
    print('cmdline: root=/dev/mapper/root ro lockdown=integrity module.sig_enforce=1 sysctl.kernel.kexec_load_disabled=1 iommu.passthrough=0')
    sys.exit(0)
if args[:2] == ['uki', 'verify']:
    if os.environ.get('VR_UKI_FAIL'):
        sys.stderr.write('uki verify failed\\n')
        sys.exit(1)
    path = args[2] if len(args) > 2 else '/boot/efi/EFI/Linux/aurora.efi'
    print(f'{path}: verified')
    sys.exit(0)
if args[:1] == ['enable']:
    print('enabled')
    sys.exit(0)
sys.exit(2)
""")
        self.write_fake('dmsetup', """#!/usr/bin/env python3
import os, sys
open(os.environ['VR_FAKE_LOG'], 'a').write('dmsetup ' + ' '.join(sys.argv[1:]) + '\\n')
args = sys.argv[1:]
if args[:2] == ['status', 'root']:
    print(os.environ.get('VR_DM_STATUS_ROOT', '0 16 verity V'))
    sys.exit(0)
if args[:2] == ['table', 'root']:
    print(os.environ.get('VR_DM_TABLE_ROOT', '0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 ' + '11' * 32 + ' -'))
    sys.exit(0)
if args[:3] == ['status', '--target', 'integrity']:
    print(os.environ.get('VR_DM_INTEGRITY_STATUS', '0 524288 integrity'))
    sys.exit(0)
if args[:2] == ['status', 'persistent']:
    print(os.environ.get('VR_DM_PERSISTENT_STATUS', '0 524288 crypt'))
    sys.exit(0)
if args[:2] == ['create', 'state-scan']:
    mapper = os.environ.get('VR_DEV_DIR', '') + '/mapper'
    if mapper != '/mapper':
        os.makedirs(mapper, exist_ok=True)
        open(mapper + '/state-scan', 'wb').write(b'')
    sys.exit(0)
if args[:2] == ['status', 'state-scan']:
    print(os.environ.get('VR_DM_STATE_SCAN_STATUS', '0 524288 snapshot 0/65536 0'))
    sys.exit(0)
if args[:2] == ['remove', '--retry']:
    sys.exit(0)
sys.exit(0)
""")
        self.write_fake('cryptsetup', """#!/usr/bin/env python3
import os, sys
open(os.environ['VR_FAKE_LOG'], 'a').write('cryptsetup ' + ' '.join(sys.argv[1:]) + '\\n')
args = sys.argv[1:]
if args and args[0] == 'isLuks':
    if os.environ.get('VR_NOT_LUKS2'):
        sys.exit(1)
    sys.exit(0)
if args[:2] == ['status', 'persistent']:
    if os.environ.get('VR_PLAIN_LUKS'):
        print('/dev/mapper/persistent is active.')
        print('  type:    LUKS2')
        print('  cipher:  aes-xts-plain64')
        print('  sector size:  4096 [bytes]')
    else:
        print('/dev/mapper/persistent is active and is in use.')
        print('  type:    LUKS2')
        print('  cipher:  aes-xts-plain64')
        print('  integrity: hmac(sha256)')
        print('  sector size:  4096 [bytes]')
    sys.exit(0)
if args and args[0] == 'open':
    dev = os.environ.get('VR_DEV_DIR', '')
    if dev:
        os.makedirs(dev + '/mapper', exist_ok=True)
        open(dev + '/mapper/persistent', 'wb').write(b'\\x00' * 1024)
    sys.exit(0)
if args and args[0] == 'close':
    dev = os.environ.get('VR_DEV_DIR', '')
    p = dev + '/mapper/persistent'
    if dev and os.path.exists(p):
        os.unlink(p)
    sys.exit(0)
sys.exit(0)
""")
        self.write_fake('systemd-veritysetup', """#!/usr/bin/env python3
import os, sys
open(os.environ['VR_FAKE_LOG'], 'a').write('systemd-veritysetup ' + ' '.join(sys.argv[1:]) + '\\n')
dev = os.environ.get('VR_DEV_DIR', '')
if dev and sys.argv[1:3] == ['attach', 'root']:
    os.makedirs(dev + '/mapper', exist_ok=True)
    open(dev + '/mapper/root', 'wb').write(b'')
sys.exit(0)
""")
        self.write_fake('systemd-cryptsetup', """#!/usr/bin/env python3
import os, sys
open(os.environ['VR_FAKE_LOG'], 'a').write('systemd-cryptsetup ' + ' '.join(sys.argv[1:]) + '\\n')
args = sys.argv[1:]
dev = os.environ.get('VR_DEV_DIR', '')
if args[:2] == ['attach', 'persistent']:
    if dev:
        os.makedirs(dev + '/mapper', exist_ok=True)
        open(dev + '/mapper/persistent', 'wb').write(b'\\x00' * 1024)
    sys.exit(0)
if args[:2] == ['detach', 'persistent']:
    p = dev + '/mapper/persistent'
    if dev and os.path.exists(p):
        os.unlink(p)
    sys.exit(0)
sys.exit(0)
""")
        self.write_fake('modprobe', """#!/usr/bin/env python3
import os, sys
open(os.environ['VR_FAKE_LOG'], 'a').write('modprobe ' + ' '.join(sys.argv[1:]) + '\\n')
args = sys.argv[1:]
if os.environ.get('VR_MODPROBE_FAIL'):
    sys.exit(1)
if args and args[0] == 'brd':
    dev = os.environ.get('VR_DEV_DIR', '')
    sysd = os.environ.get('AURORA_VR_SYS', '')
    rd_size = 65536
    for a in args[1:]:
        if a.startswith('rd_size='):
            rd_size = int(a.split('=', 1)[1])
    if dev:
        open(dev + '/ram0', 'wb').write(b'\\x00' * 1024)
    if sysd:
        os.makedirs(sysd + '/class/block/ram0', exist_ok=True)
        open(sysd + '/class/block/ram0/size', 'w').write(str(rd_size * 2) + '\\n')
elif args[:2] == ['-r', 'brd']:
    dev = os.environ.get('VR_DEV_DIR', '')
    sysd = os.environ.get('AURORA_VR_SYS', '')
    if dev and os.path.exists(dev + '/ram0'):
        os.unlink(dev + '/ram0')
    if sysd and os.path.exists(sysd + '/class/block/ram0/size'):
        os.unlink(sysd + '/class/block/ram0/size')
sys.exit(0)
""")
        self.write_fake('udevadm', """#!/usr/bin/env python3
import os, sys
open(os.environ['VR_FAKE_LOG'], 'a').write('udevadm ' + ' '.join(sys.argv[1:]) + '\\n')
sys.exit(0)
""")
        self.write_fake('blkid', """#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
if '-t' in args and 'PARTLABEL=aurora-trial' in args:
    devs = os.environ.get('VR_BLKID_TRIAL_DEVS', '')
    if devs:
        print(devs)
    sys.exit(0 if devs else 2)
if '-t' in args and any(a.startswith('UUID=') for a in args):
    devs = os.environ.get('VR_BLKID_UUID_DEVS', '')
    if devs:
        print(devs)
    sys.exit(0 if devs else 2)
if 'TYPE' in args:
    print(os.environ.get('VR_BLKID_TYPE', 'crypto_LUKS'))
elif 'UUID' in args:
    print(os.environ.get('VR_BLKID_UUID', 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'))
sys.exit(0)
""")

    def write_fake(self, name, content):
        p = self.bin / name
        p.write_text(content)
        p.chmod(0o755)

    def env(self, extra=None):
        return {
            **os.environ,
            'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
            'VR_FAKE_LOG': str(self.log),
            'AURORA_VR_TEST_BIN': str(self.bin),
            'AURORA_VERIFIED_ROOT_VERITYSETUP': str(self.bin / 'veritysetup'),
            'AURORA_SECBOOT_CLI': str(self.bin / 'aurora-secboot'),
            **(extra or {}),
        }

    def run(self, *args, extra_env=None):
        return subprocess.run(
            [sys.executable, str(CLI), '--root', str(self.root), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=self.env(extra_env),
        )


class VerifiedRootCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aurora-vr-test-')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_slot_image(self, fx, name, marker):
        img = fx.base / name
        img.write_bytes(marker.ljust(8192, b'\0'))
        return img

    def setup_runtime_health(self, fx, *, root_ro='1', mount_opts='rw,nosuid,nodev',
                             dm_uuid=None, home_symlink=True):
        sys_dm0 = fx.root / 'sys/block/dm-0'
        (sys_dm0 / 'dm').mkdir(parents=True, exist_ok=True)
        (sys_dm0 / 'dm/name').write_text('root\n')
        (sys_dm0 / 'ro').write_text(root_ro + '\n')
        (sys_dm0 / 'dev').write_text('253:0\n')

        sys_dm1 = fx.root / 'sys/block/dm-1'
        (sys_dm1 / 'dm').mkdir(parents=True, exist_ok=True)
        (sys_dm1 / 'dm/name').write_text('persistent\n')
        (sys_dm1 / 'dm/uuid').write_text((dm_uuid or f'CRYPT-LUKS2-{STATE_UUID_HEX}-persistent') + '\n')
        (sys_dm1 / 'dev').write_text('253:1\n')

        proc = fx.root / 'proc/self'
        proc.mkdir(parents=True, exist_ok=True)
        (proc / 'mountinfo').write_text(
            f'10 1 253:0 / / ro,relatime - ext4 /dev/mapper/root ro\n'
            f'11 10 253:1 / /var {mount_opts},relatime - ext4 /dev/mapper/persistent rw\n'
        )
        (fx.root / 'var/home').mkdir(parents=True, exist_ok=True)
        home = fx.root / 'home'
        if home.is_symlink() or home.is_file():
            home.unlink()
        elif home.is_dir():
            shutil.rmtree(home)
        if home_symlink:
            home.symlink_to('var/home')
        else:
            home.mkdir()

    def copy_etc_to_run_handoff(self, fx, trial_dev=None, include_active_trial=True):
        etc = fx.root / 'etc/aurora/verified-root'
        run = fx.root / 'run/aurora-verified-root'
        run.mkdir(parents=True, exist_ok=True)
        for rel in ('policy.json', 'candidate-slot', 'fallback-slot', 'expected-A',
                    'expected-B', 'state.uuid', 'require-authenticated-state', 'expected-kernel'):
            src = etc / rel
            if src.is_file():
                shutil.copy2(src, run / rel)
        if (etc / 'trial/spent').is_file():
            (run / 'trial').mkdir(parents=True, exist_ok=True)
            shutil.copy2(etc / 'trial/spent', run / 'trial/spent')
        if include_active_trial:
            if (etc / 'trial/spent').is_file():
                shutil.copy2(etc / 'trial/spent', run / 'spent')
            if (etc / 'trial/good').is_file():
                shutil.copy2(etc / 'trial/good', run / 'good')
            if trial_dev is not None:
                (run / 'trial-device').write_text(str(trial_dev) + '\n')
            if (etc / 'candidate-slot').is_file():
                (run / 'selected-slot').write_text((etc / 'candidate-slot').read_text())

    def test_seal_verify_stage_commit_rollback_lifecycle(self):
        fx = VerifiedRootFixture(self.tmp)
        img_a = self.make_slot_image(fx, 'slot-a.img', b'SLOT_A')
        img_b = self.make_slot_image(fx, 'slot-b.img', b'SLOT_B')
        trial_dev = fx.base / 'trial.img'
        trial_dev.write_bytes(b'\0' * 4096)

        # Seal A & B
        r_a = fx.run('seal', str(img_a), '--slot', 'A', '--state-uuid', STATE_UUID, '--require-authenticated-state')
        self.assertEqual(r_a.returncode, 0, r_a.stderr)
        self.assertIn(f'roothash={HASH_A}', r_a.stdout)
        r_b = fx.run('seal', str(img_b), '--slot', 'B')
        self.assertEqual(r_b.returncode, 0, r_b.stderr)
        self.assertIn(f'roothash={HASH_B}', r_b.stdout)

        # Verify both slots and confirm veritysetup invocations pass '--' before file paths
        r_v = fx.run('verify', '--all')
        self.assertEqual(r_v.returncode, 0, r_v.stderr)
        self.assertIn(f'slot A: verified ({HASH_A})', r_v.stdout)
        self.assertIn(f'slot B: verified ({HASH_B})', r_v.stdout)
        vs_calls = [ln for ln in fx.log.read_text().splitlines() if ln.startswith('veritysetup ')]
        self.assertTrue(vs_calls)
        for ln in vs_calls:
            self.assertIn(' -- ', ln, f'veritysetup call missing -- separator: {ln!r}')

        # Stage B as candidate with A as fallback, build signed UKI, and arm trial device
        uki_out = '/boot/efi/EFI/Linux/verified.efi'
        r_st = fx.run('stage', '--candidate', 'B', '--kver', KVER,
                      '--trial-dev', str(trial_dev), '--uki-output', uki_out, '--enable')
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertIn('armed trial generation', r_st.stdout)
        self.assertTrue((fx.root / uki_out.lstrip('/')).is_file())

        etc = fx.root / 'etc/aurora/verified-root'
        policy = json.loads((etc / 'policy.json').read_text())
        self.assertEqual(policy['candidate_slot'], 'B')
        self.assertEqual(policy['fallback_slot'], 'A')
        self.assertEqual(policy['state_uuid'], STATE_UUID)
        self.assertTrue(policy['require_authenticated_state'])
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/armed').read_bytes())
        self.assertEqual(len((etc / 'trial/spent').read_bytes()), 4096)
        self.assertEqual(len((etc / 'trial/good').read_bytes()), 4096)

        st = json.loads(fx.run('status', '--json', '--trial-dev', str(trial_dev)).stdout)
        self.assertEqual(st['trial_state'], 'armed')

        self.setup_runtime_health(fx)
        cand_table = f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} -'
        fb_table = f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_A} -'

        # Trust boundary: commit & rollback MUST refuse when metadata exists only in /etc, not /run
        trial_dev.write_bytes((etc / 'trial/spent').read_bytes())
        r_no_handoff = fx.run('commit', '--trial-dev', str(trial_dev), extra_env={'VR_DM_TABLE_ROOT': cand_table})
        self.assertEqual(r_no_handoff.returncode, 1)
        self.assertIn('/run/aurora-verified-root', r_no_handoff.stderr)
        r_rb_no_handoff = fx.run('rollback', '--trial-dev', str(trial_dev))
        self.assertEqual(r_rb_no_handoff.returncode, 1)
        self.assertIn('/run/aurora-verified-root', r_rb_no_handoff.stderr)

        # Populate signed initramfs handoff under /run/aurora-verified-root/
        self.copy_etc_to_run_handoff(fx, trial_dev=trial_dev)

        # Commit must refuse while trial is still armed (not yet spent by initrd)
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        r_c_armed = fx.run('commit', extra_env={'VR_DM_TABLE_ROOT': cand_table})
        self.assertEqual(r_c_armed.returncode, 1)
        self.assertIn('spent', r_c_armed.stderr)

        # Simulate initrd consuming armed -> spent
        trial_dev.write_bytes((etc / 'trial/spent').read_bytes())

        # Trust boundary: even if /etc/aurora/verified-root is tampered/removed, commit trusts /run
        (etc / 'policy.json').write_text(json.dumps({
            'candidate_slot': 'A',
            'state_uuid': WRONG_UUID,
            'require_authenticated_state': False,
            'slots': {'A': {'roothash': HASH_A, 'sectors': 16}},
        }))

        # Commit must refuse if booted on fallback root hash instead of staged candidate hash
        r_c_fb = fx.run('commit', extra_env={'VR_DM_TABLE_ROOT': fb_table})
        self.assertEqual(r_c_fb.returncode, 1)
        self.assertIn('staged candidate roothash', r_c_fb.stderr)
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/spent').read_bytes())

        # Commit refuses if authenticated profile (hmac(sha256)) is missing (still enforced from /run!)
        r_c_plain = fx.run('commit', extra_env={'VR_PLAIN_LUKS': '1', 'VR_DM_TABLE_ROOT': cand_table})
        self.assertEqual(r_c_plain.returncode, 1)
        self.assertIn('hmac(sha256)', r_c_plain.stderr)

        # Commit refuses if persistent DM UUID does not match state.uuid from /run
        self.setup_runtime_health(fx, dm_uuid=f'CRYPT-LUKS2-{WRONG_UUID_HEX}-persistent')
        r_c_wrong_uuid = fx.run('commit', extra_env={'VR_DM_TABLE_ROOT': cand_table})
        self.assertEqual(r_c_wrong_uuid.returncode, 1)
        self.assertIn('does not match expected state UUID', r_c_wrong_uuid.stderr)
        # Case-insensitive hex in DM UUID must succeed
        self.setup_runtime_health(fx, dm_uuid=f'CRYPT-LUKS2-{STATE_UUID_HEX.upper()}-persistent')

        # Dry-run succeeds without writing good
        r_dry = fx.run('commit', '--dry-run', extra_env={'VR_DM_TABLE_ROOT': cand_table})
        self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/spent').read_bytes())

        # Real commit writes good (also verify safe fail-closed opt param restart_on_corruption accepted)
        cand_table_opt = f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} {"00" * 32} 1 restart_on_corruption'
        r_c = fx.run('commit', extra_env={'VR_DM_TABLE_ROOT': cand_table_opt})
        self.assertEqual(r_c.returncode, 0, r_c.stderr)
        self.assertIn('TRIAL committed', r_c.stdout)
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/good').read_bytes())

        # Explicit rollback writes spent using /run/aurora-verified-root/trial/spent (even after /run/spent removed)
        (fx.root / 'run/aurora-verified-root/spent').unlink()
        r_rb = fx.run('rollback', '--trial-dev', str(trial_dev), '--uki', uki_out)
        self.assertEqual(r_rb.returncode, 0, r_rb.stderr)
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/spent').read_bytes())

    def test_dm_verity_table_anchoring_and_edge_refusals(self):
        fx = VerifiedRootFixture(self.tmp)
        self.setup_runtime_health(fx)
        trial_dev = fx.base / 'trial.img'
        trial_dev.write_bytes(b's' * 4096)

        run = fx.root / 'run/aurora-verified-root'
        (run / 'candidate-slot').write_text('B\n')
        (run / 'expected-B').write_text(
            f'B {HASH_B} 00000000-0000-0000-0000-000000000001 00000000-0000-0000-0000-000000000002 16\n'
        )
        (run / 'state.uuid').write_text(STATE_UUID + '\n')
        (run / 'spent').write_bytes(b's' * 4096)
        (run / 'good').write_bytes(b'g' * 4096)
        (run / 'trial-device').write_text(str(trial_dev) + '\n')

        bad_tables = [
            # Missing salt
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B}',
            # ignore_corruption must be rejected
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} - 1 ignore_corruption',
            # ignore_zero_blocks must be rejected
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} - 1 ignore_zero_blocks',
            # check_at_most_once must be rejected
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} - 1 check_at_most_once',
            # Unknown optional parameter
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} - 1 bogus_opt',
            # Mismatched opt count
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} - 2 restart_on_corruption',
            # Multi-segment DM table (extra linear segment)
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} -\n16 16 linear 253:9 0',
            # Wrong sector count
            f'0 24 verity 1 253:1 253:2 4096 4096 3 1 sha256 {HASH_B} -',
            # Invalid odd-length hex salt
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} abc',
            # Non-ASCII digit in optional parameter count must be rejected
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} - \u00b2 restart_on_corruption',
        ]
        for tbl in bad_tables:
            r = fx.run('commit', '--dry-run', extra_env={'VR_DM_TABLE_ROOT': tbl})
            self.assertEqual(r.returncode, 1, f'table should have been rejected: {tbl!r}')

        # Good tables with 0 opt params and panic_on_corruption must pass
        for tbl in (
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} -',
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} - 0',
            f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} abcd 1 panic_on_corruption',
        ):
            r = fx.run('commit', '--dry-run', extra_env={'VR_DM_TABLE_ROOT': tbl})
            self.assertEqual(r.returncode, 0, f'table should have passed: {tbl!r}: {r.stderr}')

        # /home as plain directory (not symlink to var/home) must fail health check
        self.setup_runtime_health(fx, home_symlink=False)
        r_home = fx.run('commit', '--dry-run', extra_env={
            'VR_DM_TABLE_ROOT': f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} -',
        })
        self.assertEqual(r_home.returncode, 1)
        self.assertIn('/home must be a symlink', r_home.stderr)

        # Overmount / shadow-mount on / or /var MUST be rejected
        self.setup_runtime_health(fx, home_symlink=True)
        cand_tbl_env = {'VR_DM_TABLE_ROOT': f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} -'}
        mountinfo_p = fx.root / 'proc/self/mountinfo'
        base_mi = mountinfo_p.read_text()
        for bad_mi, expected_err in (
            (base_mi + '20 10 0:42 / / rw,relatime - tmpfs tmpfs rw\n', 'duplicate stacked mounts'),
            ('9 1 0:42 / / rw,relatime - tmpfs tmpfs rw\n' + base_mi, 'duplicate stacked mounts'),
            (base_mi + '21 11 0:43 / /var rw,relatime - tmpfs tmpfs rw\n', 'duplicate stacked mounts'),
            ('12 10 0:43 / /var rw,relatime - tmpfs tmpfs rw\n' + base_mi, 'duplicate stacked mounts'),
        ):
            mountinfo_p.write_text(bad_mi)
            r_om = fx.run('commit', '--dry-run', extra_env=cand_tbl_env)
            self.assertEqual(r_om.returncode, 1, f'overmount should fail: {bad_mi!r}')
            self.assertIn(expected_err, r_om.stderr)
        mountinfo_p.write_text(base_mi)

        # /var/home as a symlink (pointing outside /var) MUST be rejected
        outside_home = fx.base / 'outside-home'
        outside_home.mkdir()
        shutil.rmtree(fx.root / 'var/home')
        (fx.root / 'var/home').symlink_to(outside_home)
        r_vh_sym = fx.run('commit', '--dry-run', extra_env=cand_tbl_env)
        self.assertEqual(r_vh_sym.returncode, 1)
        self.assertIn('not a symlink', r_vh_sym.stderr)
        (fx.root / 'var/home').unlink()
        (fx.root / 'var/home').mkdir()

        # Malformed /run/aurora-verified-root/policy.json without fallback expected-<cand> MUST fail closed
        self.setup_runtime_health(fx, home_symlink=True)
        (run / 'candidate-slot').unlink()
        (run / 'expected-B').unlink()
        (run / 'policy.json').write_text('{corrupt-json\n')
        r_corrupt = fx.run('commit', '--dry-run', extra_env=cand_tbl_env)
        self.assertEqual(r_corrupt.returncode, 1)
        self.assertIn('/run/aurora-verified-root', r_corrupt.stderr)

    def test_etc_dir_staging_workflow_and_commit_rollback_rejection(self):
        fx = VerifiedRootFixture(self.tmp)
        img_a = self.make_slot_image(fx, 'slot-a.img', b'SLOT_A')
        img_b = self.make_slot_image(fx, 'slot-b.img', b'SLOT_B')
        trial_dev = fx.base / 'trial.img'
        trial_dev.write_bytes(b'\0' * 4096)

        etc_default = fx.root / 'etc/aurora/verified-root'
        etc_stage_arg = '/var/lib/aurora/verified-root/etc'
        etc_stage = fx.root / 'var/lib/aurora/verified-root/etc'

        r_a = fx.run('seal', str(img_a), '--slot', 'A', '--etc-dir', etc_stage_arg,
                     '--state-uuid', STATE_UUID, '--require-authenticated-state')
        self.assertEqual(r_a.returncode, 0, r_a.stderr)
        r_b = fx.run('seal', str(img_b), '--slot', 'B', '--etc-dir', etc_stage_arg)
        self.assertEqual(r_b.returncode, 0, r_b.stderr)
        r_st = fx.run('stage', '--candidate', 'B', '--fallback', 'A', '--etc-dir', etc_stage_arg,
                      '--kver', KVER, '--no-uki', '--trial-dev', str(trial_dev))
        self.assertEqual(r_st.returncode, 0, r_st.stderr)

        # Default /etc/aurora/verified-root MUST remain completely untouched
        self.assertEqual(list(etc_default.iterdir()), [])
        # Staged directory under /var receives policy, expectations, and trial templates
        for rel in ('policy.json', 'expected-A', 'expected-B', 'candidate-slot',
                    'fallback-slot', 'state.uuid', 'require-authenticated-state',
                    'trial/armed', 'trial/spent', 'trial/good'):
            self.assertTrue((etc_stage / rel).is_file(), f'missing staged file {rel}')

        # status --etc-dir inspects the staged directory accurately
        r_status = fx.run('status', '--json', '--etc-dir', etc_stage_arg, '--trial-dev', str(trial_dev))
        self.assertEqual(r_status.returncode, 0, r_status.stderr)
        st = json.loads(r_status.stdout)
        self.assertEqual(st['etc_dir'], str(etc_stage))
        self.assertEqual(st['trial_state'], 'armed')
        self.assertEqual(st['policy']['candidate_slot'], 'B')
        self.assertTrue(st['require_authenticated_state'])

        # commit and rollback MUST NOT accept --etc-dir (usage error exit 2)
        self.assertEqual(fx.run('commit', '--etc-dir', etc_stage_arg).returncode, 2)
        self.assertEqual(fx.run('rollback', '--etc-dir', etc_stage_arg).returncode, 2)

    def test_refusals_on_invalid_inputs_trial_size_bare_paths_and_env_gating(self):
        fx = VerifiedRootFixture(self.tmp)
        bad_img = fx.base / 'bad.img'
        bad_img.write_bytes(b'not-4k-aligned')
        self.assertEqual(fx.run('seal', str(bad_img), '--slot', 'A').returncode, 1)

        img_a = self.make_slot_image(fx, 'slot-a.img', b'SLOT_A')
        self.assertEqual(fx.run('seal', str(img_a), '--slot', 'A', '--state-uuid', 'not-a-uuid').returncode, 1)

        # Bare filename for --tree (empty dirname) must not fail os.makedirs('')
        r_bare = subprocess.run(
            [sys.executable, str(CLI), '--root', str(fx.root), 'seal', str(img_a),
             '--slot', 'A', '--tree', 'bare.tree', '--state-uuid', STATE_UUID],
            cwd=str(fx.base), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=fx.env(),
        )
        self.assertEqual(r_bare.returncode, 0, r_bare.stderr)
        self.assertTrue((fx.base / 'bare.tree').is_file())

        # Staging with identical hashes fails
        img_dup = self.make_slot_image(fx, 'slot-b-dup.img', b'SLOT_A')
        self.assertEqual(fx.run('seal', str(img_dup), '--slot', 'B').returncode, 0)
        r_dup = fx.run('stage', '--candidate', 'B', '--kver', KVER, '--no-uki')
        self.assertEqual(r_dup.returncode, 1)
        self.assertIn('distinct root hashes', r_dup.stderr)

        # Seal real slot B and verify stage WITHOUT --uki-output works cleanly
        img_b = self.make_slot_image(fx, 'slot-b.img', b'SLOT_B')
        self.assertEqual(fx.run('seal', str(img_b), '--slot', 'B').returncode, 0)
        trial_ok = fx.base / 'trial-ok.img'
        trial_ok.write_bytes(b'\0' * 4096)
        r_no_out = fx.run('stage', '--candidate', 'B', '--kver', KVER, '--trial-dev', str(trial_ok), '--enable')
        self.assertEqual(r_no_out.returncode, 0, r_no_out.stderr)
        self.assertIn('UKI: ', r_no_out.stdout)
        self.assertNotIn('cmdline:', r_no_out.stdout)

        # write_trial_record MUST refuse oversized or undersized trial devices without clobbering byte 0
        oversized = fx.base / 'oversized.img'
        oversized.write_bytes(b'KEEP' + b'\0' * 8188)
        r_over = fx.run('stage', '--candidate', 'B', '--kver', KVER, '--no-uki', '--trial-dev', str(oversized))
        self.assertEqual(r_over.returncode, 1)
        self.assertIn('must be exactly 4096 bytes', r_over.stderr)
        self.assertEqual(oversized.read_bytes()[:4], b'KEEP')

        undersized = fx.base / 'undersized.img'
        undersized.write_bytes(b'TINY' + b'\0' * 508)
        r_under = fx.run('stage', '--candidate', 'B', '--kver', KVER, '--no-uki', '--trial-dev', str(undersized))
        self.assertEqual(r_under.returncode, 1)
        self.assertIn('must be exactly 4096 bytes', r_under.stderr)
        self.assertEqual(undersized.read_bytes()[:4], b'TINY')

        # Production CLI (without --root) MUST ignore AURORA_VERIFIED_ROOT_VERITYSETUP and poisoned PATH.
        # Point --tree at an existing directory inside tmpdir and --etc-dir inside tmpdir so even if
        # tests run as root in a container with real veritysetup installed, veritysetup format fails
        # immediately (EISDIR) and NEVER writes to /var/lib/aurora/verified-root or /etc/aurora/verified-root.
        poison_dir = fx.base / 'poison'
        poison_dir.mkdir()
        marker = fx.base / 'pwned'
        poison_bin = poison_dir / 'veritysetup'
        poison_bin.write_text(f'#!/bin/sh\ntouch {marker}\nexit 0\n')
        poison_bin.chmod(0o755)
        tree_dir_trap = fx.base / 'tree-is-a-dir'
        tree_dir_trap.mkdir()
        isolated_etc = fx.base / 'isolated-etc'
        r_prod_env = subprocess.run(
            [sys.executable, str(CLI), 'seal', str(img_a), '--slot', 'A',
             '--tree', str(tree_dir_trap), '--etc-dir', str(isolated_etc)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={
                **os.environ,
                'PATH': f'{poison_dir}:/usr/sbin:/usr/bin:/sbin:/bin',
                'AURORA_VERIFIED_ROOT_VERITYSETUP': str(poison_bin),
                'AURORA_VR_TEST_BIN': str(poison_dir),
            },
        )
        self.assertNotEqual(r_prod_env.returncode, 0)
        self.assertFalse(marker.exists(), 'CLI executed poisoned veritysetup outside test mode!')
        self.assertFalse(isolated_etc.exists())

        # Also directly verify _is_test_mode & find_veritysetup env gating (including euid==0 with --root)
        loader = importlib.machinery.SourceFileLoader('aurora_vr_cli_gate', str(CLI))
        spec = importlib.util.spec_from_loader('aurora_vr_cli_gate', loader)
        cli_mod = importlib.util.module_from_spec(spec)
        loader.exec_module(cli_mod)
        self.assertFalse(cli_mod._is_test_mode(cli_mod.System('')))
        with mock.patch.object(cli_mod.os, 'geteuid', return_value=0):
            self.assertFalse(cli_mod._is_test_mode(cli_mod.System(str(fx.root))))
        with mock.patch.dict(os.environ, {
            'PATH': f'{poison_dir}:/usr/sbin:/usr/bin:/sbin:/bin',
            'AURORA_VERIFIED_ROOT_VERITYSETUP': str(poison_bin),
            'AURORA_VR_TEST_BIN': str(poison_dir),
        }):
            try:
                resolved = cli_mod.find_veritysetup(cli_mod.System(''))
            except cli_mod.Refusal:
                resolved = None
            if resolved is not None:
                self.assertIn(resolved, ('/usr/sbin/veritysetup', '/usr/bin/veritysetup',
                                         '/sbin/veritysetup', '/bin/veritysetup'))

        # Commit fails if root is writable or /var lacks nosuid,nodev
        self.setup_runtime_health(fx, root_ro='0')
        trial_dev = fx.base / 'trial.img'
        trial_dev.write_bytes(b'x' * 4096)
        self.copy_etc_to_run_handoff(fx, trial_dev=trial_dev)
        self.assertEqual(fx.run('commit', '--trial-dev', str(trial_dev)).returncode, 1)
        self.setup_runtime_health(fx, root_ro='1', mount_opts='rw')
        self.assertEqual(fx.run('commit', '--trial-dev', str(trial_dev)).returncode, 1)
        self.assertEqual(fx.run('stage', '--candidate', 'B', '--kver', '../bad', '--no-uki').returncode, 1)

        # Commit accepts rw,nodev,nosuid option order when candidate root matches
        self.setup_runtime_health(fx, root_ro='1', mount_opts='rw,nodev,nosuid')
        run = fx.root / 'run/aurora-verified-root'
        (run / 'spent').write_bytes(b's' * 4096)
        (run / 'good').write_bytes(b'g' * 4096)
        trial_dev.write_bytes(b's' * 4096)
        cand_table = f'0 16 verity 1 253:1 253:2 4096 4096 2 1 sha256 {HASH_B} -'
        self.assertEqual(
            fx.run('commit', '--trial-dev', str(trial_dev), '--dry-run',
                   extra_env={'VR_DM_TABLE_ROOT': cand_table}).returncode,
            0,
        )

    def test_stage_reuse_generation_two_step_and_refusals(self):
        fx = VerifiedRootFixture(self.tmp)
        img_a = self.make_slot_image(fx, 'slot-a.img', b'SLOT_A')
        img_b = self.make_slot_image(fx, 'slot-b.img', b'SLOT_B')
        initrd = fx.base / 'initramfs.img'
        initrd.write_bytes(b'INITRD')
        trial_dev = fx.base / 'trial.img'
        trial_dev.write_bytes(b'\0' * 4096)
        uki_out = '/boot/efi/EFI/Linux/two-step.efi'
        etc = fx.root / 'etc/aurora/verified-root'

        self.assertEqual(fx.run('seal', str(img_a), '--slot', 'A', '--state-uuid', STATE_UUID).returncode, 0)
        self.assertEqual(fx.run('seal', str(img_b), '--slot', 'B').returncode, 0)

        # --reuse-generation refuses when no prior policy.json exists
        r_missing = fx.run('stage', '--candidate', 'B', '--fallback', 'A', '--kver', KVER,
                           '--reuse-generation', '--no-uki', '--no-arm')
        self.assertEqual(r_missing.returncode, 1)
        self.assertIn('missing', r_missing.stderr)

        # Step 1: stage policy & trial templates without UKI or arming
        r_step1 = fx.run('stage', '--candidate', 'B', '--fallback', 'A', '--kver', KVER,
                         '--no-uki', '--no-arm')
        self.assertEqual(r_step1.returncode, 0, r_step1.stderr)
        policy1 = json.loads((etc / 'policy.json').read_text())
        gen1 = policy1['generation']
        armed1 = (etc / 'trial/armed').read_bytes()
        spent1 = (etc / 'trial/spent').read_bytes()
        good1 = (etc / 'trial/good').read_bytes()
        self.assertEqual(trial_dev.read_bytes(), b'\0' * 4096)

        # Step 2 (after dracut): --reuse-generation preserves generation and exact trial bytes
        r_step2 = fx.run('stage', '--candidate', 'B', '--fallback', 'A', '--kver', KVER,
                         '--reuse-generation', '--initrd', str(initrd),
                         '--trial-dev', str(trial_dev), '--uki-output', uki_out)
        self.assertEqual(r_step2.returncode, 0, r_step2.stderr)
        policy2 = json.loads((etc / 'policy.json').read_text())
        self.assertEqual(policy2['generation'], gen1)
        self.assertEqual((etc / 'trial/armed').read_bytes(), armed1)
        self.assertEqual((etc / 'trial/spent').read_bytes(), spent1)
        self.assertEqual((etc / 'trial/good').read_bytes(), good1)
        self.assertEqual(trial_dev.read_bytes(), armed1)
        self.assertTrue((fx.root / uki_out.lstrip('/')).is_file())

        # --reuse-generation refuses on kernel, slot, state_uuid, or auth-state mismatch
        r_kver = fx.run('stage', '--candidate', 'B', '--fallback', 'A', '--kver', KVER + '.next',
                        '--reuse-generation', '--no-uki', '--no-arm')
        self.assertEqual(r_kver.returncode, 1)
        self.assertIn('kernel', r_kver.stderr)

        r_slot = fx.run('stage', '--candidate', 'A', '--fallback', 'B', '--kver', KVER,
                        '--reuse-generation', '--no-uki', '--no-arm')
        self.assertEqual(r_slot.returncode, 1)
        self.assertIn('candidate_slot', r_slot.stderr)

        r_uuid = fx.run('stage', '--candidate', 'B', '--fallback', 'A', '--kver', KVER,
                        '--state-uuid', WRONG_UUID, '--reuse-generation', '--no-uki', '--no-arm')
        self.assertEqual(r_uuid.returncode, 1)
        self.assertIn('state_uuid', r_uuid.stderr)

        r_auth = fx.run('stage', '--candidate', 'B', '--fallback', 'A', '--kver', KVER,
                        '--require-authenticated-state', '--reuse-generation', '--no-uki', '--no-arm')
        self.assertEqual(r_auth.returncode, 1)
        self.assertIn('require_authenticated_state', r_auth.stderr)

        # --reuse-generation refuses if candidate slot roothash changed
        new_hash_b = '33' * 16 + 'cc' * 16
        self.assertEqual(
            fx.run('seal', str(img_b), '--slot', 'B',
                   extra_env={'VR_FAKE_HASH_slot-b.img': new_hash_b}).returncode,
            0,
        )
        r_hash = fx.run('stage', '--candidate', 'B', '--fallback', 'A', '--kver', KVER,
                        '--reuse-generation', '--no-uki', '--no-arm')
        self.assertEqual(r_hash.returncode, 1)
        self.assertIn('slot B roothash', r_hash.stderr)

        # --reuse-generation refuses on malformed policy.json
        (etc / 'policy.json').write_text('{not-json\n')
        r_bad = fx.run('stage', '--candidate', 'B', '--fallback', 'A', '--kver', KVER,
                       '--reuse-generation', '--no-uki', '--no-arm')
        self.assertEqual(r_bad.returncode, 1)
        self.assertIn('malformed', r_bad.stderr)

    def test_seal_verify_and_stage_refuse_symlinked_trees(self):
        fx = VerifiedRootFixture(self.tmp)
        img_a = self.make_slot_image(fx, 'slot-a.img', b'SLOT_A')
        img_b = self.make_slot_image(fx, 'slot-b.img', b'SLOT_B')
        tree = fx.root / 'B.tree'
        self.assertEqual(fx.run('seal', str(img_a), '--slot', 'A', '--state-uuid', STATE_UUID).returncode, 0)
        self.assertEqual(fx.run('seal', str(img_b), '--slot', 'B', '--tree', str(tree)).returncode, 0)

        # Keep the valid tree behind a symlink so verification would otherwise pass.
        target = tree.rename(fx.base / 'original.tree')
        tree.symlink_to(target)
        for cmd in (
            ('verify', '--slot', 'B'),
            ('stage', '--candidate', 'B', '--kver', KVER, '--no-uki', '--no-arm'),
            ('seal', str(img_b), '--slot', 'B', '--tree', str(tree)),
        ):
            with self.subTest(command=cmd[0]):
                fx.log.write_text('')
                result = fx.run(*cmd)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn('symlink', result.stderr)
                self.assertEqual(fx.log.read_text(), '')

        # A dangling output link must not create its target.
        target.unlink()
        result = fx.run('seal', str(img_b), '--slot', 'B', '--tree', str(tree))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('symlink', result.stderr)
        self.assertFalse(target.exists())

    def test_commit_refuses_non_string_candidate_roothash(self):
        fx = VerifiedRootFixture(self.tmp)
        policy = fx.root / 'run/aurora-verified-root/policy.json'
        policy.write_text(json.dumps({
            'candidate_slot': 'B',
            'slots': {'B': {'roothash': 123, 'sectors': 16}},
        }))
        result = fx.run('commit', '--dry-run')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('cannot determine staged candidate roothash', result.stderr)
        self.assertNotIn('Traceback', result.stderr)

    def test_commit_refuses_non_string_state_uuid(self):
        fx = VerifiedRootFixture(self.tmp)
        policy = fx.root / 'run/aurora-verified-root/policy.json'
        policy.write_text(json.dumps({
            'candidate_slot': 'B',
            'slots': {'B': {'roothash': HASH_B, 'sectors': 16}},
            'state_uuid': 123,
        }))
        result = fx.run('commit', '--dry-run')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('invalid LUKS2 state UUID', result.stderr)
        self.assertNotIn('Traceback', result.stderr)

    def test_stage_and_verify_refuse_corrupt_or_mismatched_slot_manifests(self):
        fx = VerifiedRootFixture(self.tmp)
        img_a = self.make_slot_image(fx, 'slot-a.img', b'SLOT_A')
        img_b = self.make_slot_image(fx, 'slot-b.img', b'SLOT_B')
        self.assertEqual(fx.run('seal', str(img_a), '--slot', 'A', '--state-uuid', STATE_UUID).returncode, 0)
        self.assertEqual(fx.run('seal', str(img_b), '--slot', 'B').returncode, 0)

        manifest_b = fx.root / 'var/lib/aurora/verified-root/slots/B.json'
        orig_b = json.loads(manifest_b.read_text())

        cases = [
            # Missing required keys MUST raise Refusal (exit 1, never KeyError traceback)
            ({k: v for k, v in orig_b.items() if k != 'roothash'}, 'invalid roothash'),
            ({k: v for k, v in orig_b.items() if k != 'sectors'}, 'invalid sector count'),
            ({k: v for k, v in orig_b.items() if k != 'image'}, 'missing image'),
            ({k: v for k, v in orig_b.items() if k != 'data_partuuid'}, 'partition UUIDs do not match'),
            # Invalid field values
            ({**orig_b, 'roothash': 'not-a-hash'}, 'invalid roothash'),
            ({**orig_b, 'data_partuuid': '00000000-0000-0000-0000-000000000000'}, 'partition UUIDs do not match'),
            ({**orig_b, 'hash_partuuid': '00000000-0000-0000-0000-000000000000'}, 'partition UUIDs do not match'),
            ({**orig_b, 'sectors': 17}, 'invalid sector count'),
            ({**orig_b, 'sectors': True}, 'invalid sector count'),
            ({**orig_b, 'sectors': 32}, 'does not match manifest sectors'),
            ({**orig_b, 'slot': 'A'}, 'mismatched slot'),
        ]
        for bad_data, expected_msg in cases:
            manifest_b.write_text(json.dumps(bad_data) + '\n')
            for cmd in (
                ('stage', '--candidate', 'B', '--fallback', 'A', '--kver', KVER, '--no-uki', '--no-arm'),
                ('verify', '--slot', 'B'),
            ):
                r = fx.run(*cmd)
                self.assertEqual(r.returncode, 1, f'{cmd} should refuse {bad_data!r}: {r.stderr}')
                self.assertNotIn('Traceback', r.stderr)
                self.assertIn(expected_msg, r.stderr)

        # Restore valid manifest and confirm stage succeeds cleanly
        manifest_b.write_text(json.dumps(orig_b) + '\n')
        r_ok = fx.run('stage', '--candidate', 'B', '--fallback', 'A', '--kver', KVER, '--no-uki', '--no-arm')
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

    def test_write_trial_record_block_device_size_and_blkflsbuf(self):
        loader = importlib.machinery.SourceFileLoader('aurora_vr_cli', str(CLI))
        spec = importlib.util.spec_from_loader('aurora_vr_cli', loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        dev_file = Path(self.tmp) / 'fake-blk'
        dev_file.write_bytes(b'\0' * 4096)
        rec = b'A' * 4096

        blk_stat = os.stat_result((stat.S_IFBLK | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        ioctls = []

        def fake_ioctl_ok(fd, req, arg=0):
            ioctls.append(req)
            if req == mod.BLKGETSIZE64:
                return struct.pack('Q', 4096)
            if req == mod.BLKFLSBUF:
                return 0
            raise AssertionError(f'unexpected ioctl {req:#x}')

        with mock.patch.object(mod.os, 'fstat', return_value=blk_stat), \
             mock.patch.object(mod.fcntl, 'ioctl', side_effect=fake_ioctl_ok):
            mod.write_trial_record(str(dev_file), rec)
        self.assertEqual(ioctls, [mod.BLKGETSIZE64, mod.BLKFLSBUF])
        self.assertEqual(dev_file.read_bytes(), rec)

        # Oversized block device must be refused before any write
        dev_file.write_bytes(b'ORIG' + b'\0' * 4092)
        with mock.patch.object(mod.os, 'fstat', return_value=blk_stat), \
             mock.patch.object(mod.fcntl, 'ioctl', return_value=struct.pack('Q', 8192)):
            with self.assertRaises(mod.Refusal) as ctx:
                mod.write_trial_record(str(dev_file), rec)
        self.assertIn('must be exactly 4096 bytes', str(ctx.exception))
        self.assertEqual(dev_file.read_bytes()[:4], b'ORIG')


class DracutModuleAndHooksTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='aurora-vr-dracut-')
        self.fx = VerifiedRootFixture(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def setup_dracut_env(self):
        fx = self.fx
        etc = fx.root / 'etc/aurora/verified-root'
        proc = fx.root / 'proc'
        sysd = fx.root / 'sys'
        run = fx.root / 'run/aurora-verified-root'
        dev = fx.root / 'dev'
        sysroot = fx.root / 'sysroot'
        sd_run = fx.root / 'run/systemd/system'

        for d in (etc / 'trial', proc / 'sys/kernel', proc / '1', proc / 'self',
                  sysd / 'kernel/security', sysd / 'module/module/parameters',
                  sysd / 'firmware/efi/efivars', sysd / 'block/dm-0/dm',
                  sysd / 'block/dm-1/dm', sysd / 'class/block/vdb1', sysd / 'class/block/vdb2',
                  sysd / 'class/block/vdc', sysd / 'class/block/vde1', sysd / 'class/block/vde2',
                  sysd / 'class/block/vdf', sysd / 'class/block/ram0',
                  dev / 'disk/by-partuuid', dev / 'disk/by-uuid', dev / 'disk/by-partlabel',
                  dev / 'mapper', sysroot / 'var/home', sd_run):
            d.mkdir(parents=True, exist_ok=True)

        (proc / '1/comm').write_text('systemd\n')
        (proc / 'cmdline').write_text(
            f'root=/dev/mapper/root ro roothash={HASH_A} lockdown=integrity module.sig_enforce=1 sysctl.kernel.kexec_load_disabled=1\n'
        )
        (fx.root / 'etc/initrd-release').write_text('NAME=dracut\n')
        (sysd / 'kernel/security/lockdown').write_text('none [integrity] confidentiality\n')
        (sysd / 'module/module/parameters/sig_enforce').write_text('Y\n')
        (proc / 'sys/kernel/kexec_load_disabled').write_text('1\n')
        (proc / 'sys/kernel/osrelease').write_text(KVER + '\n')
        (sysd / 'firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c').write_bytes(b'\x06\0\0\0\x01')

        left_a = f'{HASH_A[0:8]}-{HASH_A[8:12]}-{HASH_A[12:16]}-{HASH_A[16:20]}-{HASH_A[20:32]}'
        right_a = f'{HASH_A[32:40]}-{HASH_A[40:44]}-{HASH_A[44:48]}-{HASH_A[48:52]}-{HASH_A[52:64]}'
        left_b = f'{HASH_B[0:8]}-{HASH_B[8:12]}-{HASH_B[12:16]}-{HASH_B[16:20]}-{HASH_B[20:32]}'
        right_b = f'{HASH_B[32:40]}-{HASH_B[40:44]}-{HASH_B[44:48]}-{HASH_B[48:52]}-{HASH_B[52:64]}'

        (etc / 'expected-A').write_text(f'A {HASH_A} {left_a} {right_a} 16\n')
        (etc / 'expected-B').write_text(f'B {HASH_B} {left_b} {right_b} 16\n')
        (etc / 'expected-root').write_text(f'A {HASH_A} {left_a} {right_a} 16\n')
        (etc / 'candidate-slot').write_text('B\n')
        (etc / 'fallback-slot').write_text('A\n')
        (etc / 'expected-kernel').write_text(KVER + '\n')
        (etc / 'state.uuid').write_text(STATE_UUID + '\n')
        (etc / 'policy.json').write_text(json.dumps({
            'version': 1,
            'generation': '12345678-1234-1234-1234-123456789abc',
            'candidate_slot': 'B',
            'fallback_slot': 'A',
            'kernel': KVER,
            'state_uuid': STATE_UUID,
            'require_authenticated_state': False,
            'slots': {
                'A': {'roothash': HASH_A, 'data_partuuid': left_a, 'hash_partuuid': right_a, 'sectors': 16},
                'B': {'roothash': HASH_B, 'data_partuuid': left_b, 'hash_partuuid': right_b, 'sectors': 16},
            },
        }) + '\n')

        gen = '12345678-1234-1234-1234-123456789abc'
        for st in ('armed', 'spent', 'good'):
            (etc / 'trial' / st).write_bytes(
                f'trial-v1 {st} {gen} {HASH_B} {HASH_A} {STATE_UUID}'.ljust(4096).encode('ascii')
            )

        # Mock block devices + sysfs nodes
        for name, target in (('vdb1', left_a), ('vdb2', right_a), ('vde1', left_b), ('vde2', right_b)):
            blk = dev / name
            blk.write_bytes(b'TREE:' + (HASH_A if name.startswith('vdb') else HASH_B).encode() if name.endswith('2') else b'DATA')
            (dev / 'disk/by-partuuid' / target).symlink_to(blk)
            (sysd / 'class/block' / name / 'dev').write_text(f'254:{1 if name.endswith("1") else 2}\n')
            (sysd / 'class/block' / name / 'size').write_text('16\n')

        trial_dev = dev / 'vdf'
        trial_dev.write_bytes((etc / 'trial/spent').read_bytes())
        (sysd / 'block/vdf').mkdir(parents=True, exist_ok=True)
        (sysd / 'block/vdf/serial').write_text('aurora-trial\n')
        (sysd / 'block/vdf/ro').write_text('0\n')
        (sysd / 'class/block/vdf').mkdir(parents=True, exist_ok=True)
        (sysd / 'class/block/vdf/size').write_text('8\n')

        state_blk = dev / 'vdc'
        state_blk.write_bytes(b'LUKS2-STATE')
        (dev / 'disk/by-uuid' / STATE_UUID).symlink_to(state_blk)
        (sysd / 'class/block/vdc/size').write_text('524288\n')
        (dev / 'ram0').write_bytes(b'\0' * 1024)
        (sysd / 'class/block/ram0/size').write_text('131072\n')

        (sysd / 'block/dm-0/dm/name').write_text('root\n')
        (sysd / 'block/dm-0/ro').write_text('1\n')
        (sysd / 'block/dm-0/size').write_text('16\n')
        (sysd / 'block/dm-0/dev').write_text('253:0\n')
        (sysd / 'block/dm-1/dm/name').write_text('persistent\n')
        (sysd / 'block/dm-1/dm/uuid').write_text(f'CRYPT-LUKS2-{STATE_UUID_HEX}-persistent\n')
        (sysd / 'block/dm-1/dev').write_text('253:1\n')

        (proc / 'self/mountinfo').write_text(
            f'10 1 253:0 / {sysroot} ro,relatime - ext4 /dev/mapper/root ro\n'
            f'11 10 253:1 / {sysroot}/var rw,nosuid,nodev,relatime - ext4 /dev/mapper/persistent rw\n'
        )
        (sysroot / 'home').symlink_to('var/home')

        env = fx.env({
            'AURORA_VR_TEST_MODE': '1',
            'AURORA_VR_ETC': str(etc),
            'AURORA_VR_PROC': str(proc),
            'AURORA_VR_SYS': str(sysd),
            'AURORA_VR_RUN': str(run),
            'AURORA_VR_DEV': str(dev),
            'AURORA_VR_SYSROOT': str(sysroot),
            'AURORA_VR_INITRD_RELEASE': str(fx.root / 'etc/initrd-release'),
            'AURORA_VR_VERITYSETUP': str(fx.bin / 'veritysetup'),
            'AURORA_VR_DMSETUP': str(fx.bin / 'dmsetup'),
            'AURORA_VR_CRYPTSETUP': str(fx.bin / 'cryptsetup'),
            'AURORA_VR_BLKID': str(fx.bin / 'blkid'),
            'AURORA_VR_MODPROBE': str(fx.bin / 'modprobe'),
            'AURORA_VR_UDEVADM': str(fx.bin / 'udevadm'),
            'AURORA_VR_SYSTEMD_VERITYSETUP': str(fx.bin / 'systemd-veritysetup'),
            'AURORA_VR_SYSTEMD_CRYPTSETUP': str(fx.bin / 'systemd-cryptsetup'),
            'AURORA_VR_SYSTEMD_RUN_DIR': str(sd_run),
            'AURORA_VR_SELECT_BIN': str(DRACUT_MOD / 'aurora-verified-root-select'),
            'AURORA_VR_TRIAL_DEV': str(trial_dev),
            'AURORA_VR_ALLOW_REGULAR': '1',
            'VR_DEV_DIR': str(dev),
        })
        return etc, run, dev, trial_dev, sd_run, env

    def test_dracut_module_setup_check_depends_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'sysroot'
            initdir = Path(tmp) / 'initdir'
            etc = root / 'etc/aurora/verified-root'
            (etc / 'trial').mkdir(parents=True)
            (root / 'usr/lib/systemd/system').mkdir(parents=True)
            for tool in ('systemd-veritysetup', 'systemd-cryptsetup'):
                p = root / 'usr/lib/systemd' / tool
                p.write_text('#!/bin/sh\n')
                p.chmod(0o755)
            (root / 'usr/lib/systemd/system/systemd-udev-settle.service').write_text('[Unit]\n')
            initdir.mkdir()

            # check() fails when unconfigured
            r_unconf = subprocess.run(
                ['bash', '-e', '-c', f'dracutsysrootdir={root}; source {DRACUT_MOD / "module-setup.sh"}; check'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            self.assertNotEqual(r_unconf.returncode, 0)

            (etc / 'policy.json').write_text('{}\n')
            (etc / 'expected-A').write_text('A\n')
            (etc / 'expected-B').write_text('B\n')
            (etc / 'candidate-slot').write_text('A\n')
            (etc / 'fallback-slot').write_text('B\n')
            (etc / 'state.uuid').write_text(STATE_UUID + '\n')
            for st in ('armed', 'spent', 'good'):
                (etc / 'trial' / st).write_bytes(b'0' * 4096)

            script = f'''
                dracutsysrootdir={root}
                moddir={DRACUT_MOD}
                initdir={initdir}
                systemdsystemunitdir=/usr/lib/systemd/system
                command() {{ [[ $1 == -v ]] && printf '/usr/bin/%s\\n' "$2"; }}
                inst_binary() {{ printf 'bin|%s\\n' "$1"; }}
                inst_script() {{ printf 'script|%s|%s\\n' "$1" "$2"; }}
                inst_simple() {{ printf 'simple|%s|%s\\n' "$1" "${{2:-$1}}"; }}
                ln_r() {{ printf 'ln|%s|%s\\n' "$1" "$2"; }}
                instmods() {{ printf 'mods|%s\\n' "$*"; }}
                dwarn() {{ printf 'warn|%s\\n' "$1"; }}
                derror() {{ printf 'error|%s\\n' "$1"; }}
                source {DRACUT_MOD / 'module-setup.sh'}
                check
                depends
                install
                installkernel
            '''
            r = subprocess.run(['bash', '-e', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
            lines = r.stdout.splitlines()
            self.assertIn('systemd systemd-veritysetup dm crypt', lines)
            self.assertIn('bin|/usr/bin/veritysetup', lines)
            self.assertIn('bin|/usr/bin/cryptsetup', lines)
            self.assertIn('bin|/usr/bin/modprobe', lines)
            self.assertIn('bin|/usr/bin/udevadm', lines)
            self.assertIn('bin|/usr/bin/chmod', lines)
            self.assertIn('bin|/usr/bin/ln', lines)
            self.assertIn('bin|/usr/bin/sleep', lines)
            self.assertIn('bin|/usr/lib/systemd/systemd-veritysetup', lines)
            self.assertIn('bin|/usr/lib/systemd/systemd-cryptsetup', lines)
            self.assertIn(f'simple|{root}/usr/lib/systemd/system/systemd-udev-settle.service|/usr/lib/systemd/system/systemd-udev-settle.service', lines)
            self.assertIn(f'script|{DRACUT_MOD / "aurora-verified-root-select"}|/usr/libexec/aurora/aurora-verified-root-select', lines)
            self.assertIn(f'script|{DRACUT_MOD / "aurora-verified-root-verity"}|/usr/libexec/aurora/aurora-verified-root-verity', lines)
            self.assertIn(f'script|{DRACUT_MOD / "aurora-verified-root-state"}|/usr/libexec/aurora/aurora-verified-root-state', lines)
            self.assertIn(f'simple|{root}/etc/aurora/verified-root/policy.json|/etc/aurora/verified-root/policy.json', lines)
            self.assertIn(f'simple|{DRACUT_MOD / "aurora-verified-root-select.service"}|/usr/lib/systemd/system/aurora-verified-root-select.service', lines)
            self.assertIn('ln|/usr/lib/systemd/system/aurora-verified-root-select.service|/usr/lib/systemd/system/initrd-root-device.target.wants/aurora-verified-root-select.service', lines)
            self.assertIn('mods|dm_verity dm_crypt dm_integrity dm_snapshot authenc brd ext4 erofs', lines)

            # Missing systemd-veritysetup must fail install() cleanly
            (root / 'usr/lib/systemd/systemd-veritysetup').unlink()
            r_miss_vs = subprocess.run(['bash', '-e', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(r_miss_vs.returncode, 0)
            self.assertIn('systemd-veritysetup not found', r_miss_vs.stdout)

            # Restore systemd-veritysetup and verify failing inst_simple aborts install()
            p = root / 'usr/lib/systemd/systemd-veritysetup'
            p.write_text('#!/bin/sh\n')
            p.chmod(0o755)
            fail_simple_script = script.replace('inst_simple() { printf \'simple|%s|%s\\n\' "$1" "${2:-$1}"; }', 'inst_simple() { return 1; }')
            r_fail_simple = subprocess.run(['bash', '-e', '-c', fail_simple_script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(r_fail_simple.returncode, 0)

            # Missing required A/B policy file (e.g. trial/good) MUST fail install() explicitly
            (etc / 'trial/good').unlink()
            r_miss_req = subprocess.run(['bash', '-e', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(r_miss_req.returncode, 0)
            self.assertIn('error|aurora-verified-root: required policy file missing or symlink', r_miss_req.stdout)
            (etc / 'trial/good').write_bytes(b'0' * 4096)

            # Symlinked required policy file (e.g. state.uuid) MUST fail install() explicitly
            real_su = Path(tmp) / 'real-state.uuid'
            real_su.write_text(STATE_UUID + '\n')
            (etc / 'state.uuid').unlink()
            (etc / 'state.uuid').symlink_to(real_su)
            r_sym_req = subprocess.run(['bash', '-e', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(r_sym_req.returncode, 0)
            self.assertIn('error|aurora-verified-root: required policy file missing or symlink', r_sym_req.stdout)
            (etc / 'state.uuid').unlink()
            (etc / 'state.uuid').write_text(STATE_UUID + '\n')

            # Symlinked optional file (require-authenticated-state) MUST fail install() explicitly
            real_req = Path(tmp) / 'real-req'
            real_req.write_text('1\n')
            (etc / 'require-authenticated-state').symlink_to(real_req)
            r_sym_opt = subprocess.run(['bash', '-e', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(r_sym_opt.returncode, 0)
            self.assertIn('error|aurora-verified-root: refusing symlink for policy file', r_sym_opt.stdout)
            (etc / 'require-authenticated-state').unlink()

            # Single-root mode requires expected-root + state.uuid (and does not install select.service)
            for rel in ('policy.json', 'expected-A', 'expected-B', 'candidate-slot', 'fallback-slot',
                        'trial/armed', 'trial/spent', 'trial/good'):
                (etc / rel).unlink()
            (etc / 'expected-root').write_text('A\n')
            r_single = subprocess.run(['bash', '-e', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(r_single.returncode, 0, r_single.stderr + r_single.stdout)
            self.assertNotIn('aurora-verified-root-select.service', r_single.stdout)
            (etc / 'state.uuid').unlink()
            r_single_miss = subprocess.run(['bash', '-e', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(r_single_miss.returncode, 0)
            self.assertIn('error|aurora-verified-root: required policy file missing or symlink', r_single_miss.stdout)

    def test_direct_slot_refuses_mislabeled_spec_before_attach(self):
        etc, run, dev, trial_dev, sd_run, env = self.setup_dracut_env()
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        (etc / 'expected-B').write_text((etc / 'expected-A').read_text())
        result = subprocess.run(['bash', str(DRACUT_MOD / 'aurora-verified-root-verity'), 'select'],
                                capture_output=True, text=True, env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((dev / 'mapper/root').exists())
        self.assertEqual((run / 'selected-slot').read_text().strip(), 'B')
        self.assertNotIn('veritysetup verify', self.fx.log.read_text())
        self.assertFalse((sd_run / 'multi-user.target.wants/aurora-verified-root-commit.service').is_symlink())

    def test_sector_count_is_decimal_in_mapping_check(self):
        etc, run, dev, _, _, env = self.setup_dracut_env()
        (dev / 'mapper/root').touch()
        (run / 'selected-slot').write_text('B\n')
        spec = etc / 'expected-B'
        fields = spec.read_text().split()[:4]
        env['VR_DM_TABLE_ROOT'] = f'0 16 verity 1 254:1 254:2 4096 4096 2 1 sha256 {HASH_B} -'
        for sectors, valid in (('016', True), ('08', False), ('000', False), ('18446744073709551632', False)):
            with self.subTest(sectors=sectors):
                spec.write_text(' '.join([*fields, sectors]) + '\n')
                result = subprocess.run(['bash', str(DRACUT_MOD / 'aurora-verified-root-verity'), 'verify'],
                                        capture_output=True, text=True, env=env)
                self.assertEqual(result.returncode == 0, valid, result.stderr)
                self.assertNotIn('value too great for base', result.stderr)

    def test_verity_select_trial_consume_fallback_retire_and_handoff(self):
        etc, run, dev, trial_dev, sd_run, env = self.setup_dracut_env()
        verity_script = str(DRACUT_MOD / 'aurora-verified-root-verity')

        # 1. Armed trial -> settles udev, consumes to spent, persists verified handoff (0700/0600), attaches root, installs drop-in
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        r = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        log_text = self.fx.log.read_text()
        self.assertIn('udevadm settle --timeout=30', log_text)
        # Verify data & tree symlinks were resolved via readlink -f before BOTH verify and attach
        self.assertIn(f'veritysetup verify -- {dev / "vde1"} {dev / "vde2"} {HASH_B}', log_text)
        self.assertIn(f'systemd-veritysetup attach root {dev / "vde1"} {dev / "vde2"} {HASH_B}', log_text)
        self.assertIn('TRIAL consumed', r.stdout)
        self.assertIn('VERITY direct B secure-boot=1', r.stdout)
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/spent').read_bytes())
        self.assertEqual((run / 'selected-slot').read_text().strip(), 'B')
        trial_conf = (sd_run / 'aurora-verified-root-commit.service.d/trial.conf').read_text()
        self.assertIn('Wants=boot-complete.target systemd-boot-check-no-failures.service', trial_conf)
        self.assertIn('FailureAction=reboot-force', trial_conf)
        commit_link = sd_run / 'multi-user.target.wants/aurora-verified-root-commit.service'
        self.assertEqual(os.readlink(commit_link), '/usr/lib/systemd/system/aurora-verified-root-commit.service')
        # Verify signed handoff persisted to /run with strict 0700/0600 permissions
        self.assertEqual(stat.S_IMODE(run.stat().st_mode), 0o700)
        for fname in ('policy.json', 'candidate-slot', 'fallback-slot', 'expected-A',
                      'expected-B', 'state.uuid', 'spent', 'good', 'trial-device', 'selected-slot'):
            p = run / fname
            self.assertTrue(p.is_file(), f'missing handoff file {fname}')
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600, f'bad mode on {fname}')
        self.assertTrue((run / 'trial/spent').is_file())
        self.assertEqual(stat.S_IMODE((run / 'trial/spent').stat().st_mode), 0o600)

        # 2. Verify active mapping (strict anchored table check)
        env_v = {**env, 'VR_DM_TABLE_ROOT': f'0 16 verity 1 254:1 254:2 4096 4096 2 1 sha256 {HASH_B} -'}
        rv = subprocess.run(['bash', verity_script, 'verify'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_v)
        self.assertEqual(rv.returncode, 0, rv.stderr + rv.stdout)
        self.assertIn('VERITY verified B', rv.stdout)
        self.assertEqual((run / 'checked-root').read_text().strip(), 'B')

        # 2b. Verify rejects ignore_corruption, ignore_zero_blocks, unknown opts, multi-line tables, bad selected-slot
        for bad_tbl in (
            f'0 16 verity 1 254:1 254:2 4096 4096 2 1 sha256 {HASH_B} - 1 ignore_corruption',
            f'0 16 verity 1 254:1 254:2 4096 4096 2 1 sha256 {HASH_B} - 1 ignore_zero_blocks',
            f'0 16 verity 1 254:1 254:2 4096 4096 2 1 sha256 {HASH_B} - 1 unknown_flag',
            f'0 16 verity 1 254:1 254:2 4096 4096 2 1 sha256 {HASH_B}',
            f'0 16 verity 1 254:1 254:2 4096 4096 2 1 sha256 {HASH_B} -\n16 16 linear 254:9 0',
        ):
            r_bt = subprocess.run(
                ['bash', verity_script, 'verify'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env={**env, 'VR_DM_TABLE_ROOT': bad_tbl},
            )
            self.assertNotEqual(r_bt.returncode, 0, f'should reject table: {bad_tbl!r}')

        # Valid safe fail-closed opt param passes (including base-10 leading-zero opt count without octal error)
        for ok_tbl in (
            f'0 16 verity 1 254:1 254:2 4096 4096 2 1 sha256 {HASH_B} abcd 1 restart_on_corruption',
            f'0 16 verity 1 254:1 254:2 4096 4096 2 1 sha256 {HASH_B} abcd 01 restart_on_corruption',
        ):
            r_opt = subprocess.run(
                ['bash', verity_script, 'verify'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env={**env, 'VR_DM_TABLE_ROOT': ok_tbl},
            )
            self.assertEqual(r_opt.returncode, 0, r_opt.stderr)

        # Leading-zero '08' opt count must fail cleanly on count mismatch (no bash octal syntax error)
        r_oct = subprocess.run(
            ['bash', verity_script, 'verify'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**env, 'VR_DM_TABLE_ROOT': f'0 16 verity 1 254:1 254:2 4096 4096 2 1 sha256 {HASH_B} abcd 08 restart_on_corruption'},
        )
        self.assertNotEqual(r_oct.returncode, 0)
        self.assertNotIn('value too great for base', r_oct.stderr)

        # Invalid selected-slot traversal rejected
        (run / 'selected-slot').write_text('../root\n')
        r_bad_sel = subprocess.run(['bash', verity_script, 'verify'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_v)
        self.assertNotEqual(r_bad_sel.returncode, 0)
        (run / 'selected-slot').write_text('B\n')

        # 3. Damaged armed B -> consumes trial, refuses B integrity, clears trial-device/wants, activates fallback A
        (dev / 'mapper/root').unlink()
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        env_bad_b = {**env, 'VR_VERIFY_FAIL_vde1': 'integrity'}
        rb = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_bad_b)
        self.assertEqual(rb.returncode, 0, rb.stderr + rb.stdout)
        self.assertIn('TRIAL consumed', rb.stdout)
        self.assertIn('VERITY refused B integrity', rb.stdout)
        self.assertIn('VERITY direct A secure-boot=1', rb.stdout)
        self.assertEqual((run / 'selected-slot').read_text().strip(), 'A')
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/spent').read_bytes())
        self.assertFalse((run / 'trial-device').exists())
        self.assertFalse((run / 'spent').exists())
        self.assertFalse((run / 'good').exists())
        self.assertFalse((run / 'confirmed-device').exists())
        self.assertFalse((sd_run / 'aurora-verified-root-commit.service.d/trial.conf').exists())
        self.assertFalse(commit_link.is_symlink())

        # 4. Confirmed (good) B damaged -> retires good -> spent and activates A
        (dev / 'mapper/root').unlink()
        trial_dev.write_bytes((etc / 'trial/good').read_bytes())
        rg = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_bad_b)
        self.assertEqual(rg.returncode, 0, rg.stderr + rg.stdout)
        self.assertIn('TRIAL confirmed', rg.stdout)
        self.assertIn('VERITY refused B integrity', rg.stdout)
        self.assertIn('TRIAL retired B', rg.stdout)
        self.assertIn('VERITY direct A secure-boot=1', rg.stdout)
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/spent').read_bytes())
        self.assertFalse((run / 'confirmed-device').exists())
        self.assertFalse((run / 'trial-device').exists())

        # 5. Both damaged -> refuses without activating root
        (dev / 'mapper/root').unlink()
        env_both = {**env, 'VR_VERIFY_FAIL_vde1': 'integrity', 'VR_VERIFY_FAIL_vdb1': 'integrity'}
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        r_both = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_both)
        self.assertNotEqual(r_both.returncode, 0)
        self.assertFalse((dev / 'mapper/root').exists())

        # 6. Operational error on B must NOT fall back to A
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        env_op = {**env, 'VR_VERIFY_FAIL_vde1': 'op-error'}
        r_op = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_op)
        self.assertEqual(r_op.returncode, 5)
        self.assertNotIn('VERITY direct A', r_op.stdout)

        # 7. Symlinked AURORA_VR_TRIAL_DEV pointing to oversized device must resolve via readlink -f and fall back
        trial_link = dev / 'trial-symlink'
        trial_link.symlink_to(trial_dev)
        (self.fx.root / 'sys/class/block/vdf/size').write_text('16\n')
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        r_sz = subprocess.run(
            ['bash', verity_script, 'select'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**env, 'AURORA_VR_TRIAL_DEV': str(trial_link)},
        )
        self.assertEqual(r_sz.returncode, 0, r_sz.stderr + r_sz.stdout)
        self.assertIn('trial device size != 4096 bytes', r_sz.stdout)
        self.assertEqual((run / 'selected-slot').read_text().strip(), 'A')
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/armed').read_bytes())
        (self.fx.root / 'sys/class/block/vdf/size').write_text('8\n')

        # 7b. Read-only partition reported under sys/class/block/<part>/ro falls back to A (even via symlink)
        (dev / 'mapper/root').unlink()
        (self.fx.root / 'sys/class/block/vdf/ro').write_text('1\n')
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        r_ro = subprocess.run(
            ['bash', verity_script, 'select'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**env, 'AURORA_VR_TRIAL_DEV': str(trial_link)},
        )
        self.assertEqual(r_ro.returncode, 0, r_ro.stderr + r_ro.stdout)
        self.assertIn('trial device read-only', r_ro.stdout)
        self.assertEqual((run / 'selected-slot').read_text().strip(), 'A')
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/armed').read_bytes())
        (self.fx.root / 'sys/class/block/vdf/ro').unlink()

        # 8. Duplicate PARTLABEL=aurora-trial devices reported by blkid must fall back to A
        (dev / 'mapper/root').unlink()
        env_no_override = {k: v for k, v in env.items() if k != 'AURORA_VR_TRIAL_DEV'}
        dup_part = dev / 'nvme0n1p9'
        dup_part.write_bytes((etc / 'trial/armed').read_bytes())
        r_dup_lbl = subprocess.run(
            ['bash', verity_script, 'select'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**env_no_override, 'VR_BLKID_TRIAL_DEVS': f'{trial_dev}\n{dup_part}'},
        )
        self.assertEqual(r_dup_lbl.returncode, 0, r_dup_lbl.stderr + r_dup_lbl.stdout)
        self.assertIn('duplicate trial device', r_dup_lbl.stdout)
        self.assertEqual((run / 'selected-slot').read_text().strip(), 'A')

        # 8b. Duplicate aurora-trial serial also falls back to A
        (dev / 'mapper/root').unlink()
        dup_sys = self.fx.root / 'sys/block/vdg'
        dup_sys.mkdir(parents=True, exist_ok=True)
        (dup_sys / 'serial').write_text('aurora-trial\n')
        (dev / 'vdg').write_bytes((etc / 'trial/armed').read_bytes())
        r_dup = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_no_override)
        self.assertEqual(r_dup.returncode, 0, r_dup.stderr + r_dup.stdout)
        self.assertIn('duplicate trial device', r_dup.stdout)
        self.assertEqual((run / 'selected-slot').read_text().strip(), 'A')

    def test_precheck_cmdline_tokenization_spec_validation_and_env_gating(self):
        etc, _, _, _, _, env = self.setup_dracut_env()
        proc = self.fx.root / 'proc'
        verity_script = str(DRACUT_MOD / 'aurora-verified-root-verity')

        # Valid single exact roothash passes (with and without trailing newline)
        r_ok = subprocess.run(['bash', verity_script, 'precheck'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        (proc / 'cmdline').write_text(f'root=/dev/mapper/root roothash={HASH_A}')
        r_no_nl = subprocess.run(['bash', verity_script, 'precheck'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertEqual(r_no_nl.returncode, 0, r_no_nl.stderr)

        # Duplicate roothash= arguments MUST fail even when one or both match
        for bad_cmd in (
            f'root=/dev/mapper/root roothash={HASH_A} roothash={HASH_B}\n',
            f'root=/dev/mapper/root roothash={HASH_A} roothash={HASH_A}\n',
            f'root=/dev/mapper/root foo_roothash={HASH_A}\n',
            'root=/dev/mapper/root ro\n',
        ):
            (proc / 'cmdline').write_text(bad_cmd)
            r_bad = subprocess.run(['bash', verity_script, 'precheck'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            self.assertNotEqual(r_bad.returncode, 0, f'cmdline should have failed: {bad_cmd!r}')
        (proc / 'cmdline').write_text(f'root=/dev/mapper/root roothash={HASH_A}\n')

        # sectors % 8 != 0 and malformed UUID in expected-root MUST fail
        orig_spec = (etc / 'expected-root').read_text()
        left_a = f'{HASH_A[0:8]}-{HASH_A[8:12]}-{HASH_A[12:16]}-{HASH_A[16:20]}-{HASH_A[20:32]}'
        right_a = f'{HASH_A[32:40]}-{HASH_A[40:44]}-{HASH_A[44:48]}-{HASH_A[48:52]}-{HASH_A[52:64]}'
        (etc / 'expected-root').write_text(f'A {HASH_A} {left_a} {right_a} 17\n')
        r_mod8 = subprocess.run(['bash', verity_script, 'precheck'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_mod8.returncode, 0)
        (etc / 'expected-root').write_text(f'A {HASH_A} {"-" * 36} {right_a} 16\n')
        r_bad_uuid = subprocess.run(['bash', verity_script, 'precheck'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_bad_uuid.returncode, 0)
        # Symlinked expected-root spec file MUST be rejected by read_slot_spec
        real_spec = self.fx.base / 'real-expected-root'
        real_spec.write_text(orig_spec)
        (etc / 'expected-root').unlink()
        (etc / 'expected-root').symlink_to(real_spec)
        r_sym_spec = subprocess.run(['bash', verity_script, 'precheck'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_sym_spec.returncode, 0)
        (etc / 'expected-root').unlink()
        (etc / 'expected-root').write_text(orig_spec)

        # Without AURORA_VR_TEST_MODE=1, AURORA_VR_SELECT_BIN / AURORA_VR_PROC MUST be ignored (never sourced!)
        marker = self.fx.base / 'sourced-evil'
        evil = self.fx.base / 'evil.sh'
        evil.write_text(f'touch {marker}\n')
        env_no_test = {k: v for k, v in env.items() if k != 'AURORA_VR_TEST_MODE'}
        env_no_test['AURORA_VR_SELECT_BIN'] = str(evil)
        r_gated = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_no_test)
        self.assertNotEqual(r_gated.returncode, 0)
        self.assertFalse(marker.exists(), 'AURORA_VR_SELECT_BIN was sourced outside test mode!')

    def test_state_uuid_interactive_unlock_brd_and_preopened_checks(self):
        etc, run, dev, _, _, env = self.setup_dracut_env()
        state_script = str(DRACUT_MOD / 'aurora-verified-root-state')
        (run / 'checked-root').write_text('B\n')
        key_file = self.fx.base / 'key.bin'
        key_file.write_bytes(b'test-key')
        (etc / 'require-authenticated-state').write_text('1\n')

        # Wrong LUKS2 UUID must be refused BEFORE calling cryptsetup open
        env_wrong = {**env, 'AURORA_VR_KEY_FILE': str(key_file), 'VR_BLKID_UUID': WRONG_UUID}
        rw = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_wrong)
        self.assertNotEqual(rw.returncode, 0)
        self.assertIn('STATE refused B state-uuid', rw.stderr)
        self.assertNotIn('cryptsetup open', self.fx.log.read_text() if self.fx.log.exists() else '')

        # Non-LUKS2 (LUKS1) volume must be refused before unlock
        env_luks1 = {**env, 'AURORA_VR_KEY_FILE': str(key_file), 'VR_NOT_LUKS2': '1'}
        rl1 = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_luks1)
        self.assertNotEqual(rl1.returncode, 0)
        self.assertIn('STATE refused B state-not-luks2', rl1.stderr)

        # Too-small /dev/ram0 must fail closed (state-cow-size)
        (self.fx.root / 'sys/class/block/ram0/size').write_text('4096\n')
        r_small_ram = subprocess.run(
            ['bash', state_script, 'unlock'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**env, 'AURORA_VR_KEY_FILE': str(key_file)},
        )
        self.assertNotEqual(r_small_ram.returncode, 0)
        self.assertIn('STATE refused B state-cow-size', r_small_ram.stderr)
        (self.fx.root / 'sys/class/block/ram0/size').write_text('131072\n')

        # Missing /dev/ram0 loads brd via modprobe with computed rd_size, succeeds, and reclaims brd afterwards
        (dev / 'ram0').unlink()
        (self.fx.root / 'sys/class/block/ram0/size').unlink()
        if self.fx.log.exists():
            self.fx.log.unlink()
        env_ok = {**env, 'AURORA_VR_KEY_FILE': str(key_file)}
        ru = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_ok)
        self.assertEqual(ru.returncode, 0, ru.stderr)
        brd_log = self.fx.log.read_text()
        self.assertIn('modprobe brd rd_nr=1 rd_size=65536', brd_log)
        self.assertIn('dmsetup remove --retry state-scan', brd_log)
        self.assertIn('modprobe -r brd', brd_log)
        self.assertLess(brd_log.index('dmsetup remove --retry state-scan'), brd_log.index('modprobe -r brd'))
        self.assertEqual((run / 'authenticated-state').read_text().strip(), 'B')

        # Interactive unlock (no AURORA_VR_KEY_FILE) MUST use systemd-cryptsetup AND run snapshot preflight!
        (dev / 'mapper/persistent').unlink()
        (run / 'authenticated-state').unlink()
        self.fx.log.unlink()
        r_int = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertEqual(r_int.returncode, 0, r_int.stderr)
        int_log = self.fx.log.read_text()
        self.assertIn(f'systemd-cryptsetup attach persistent {dev}/mapper/state-scan none luks,readonly', int_log)
        self.assertIn('systemd-cryptsetup detach persistent', int_log)
        self.assertIn(f'systemd-cryptsetup attach persistent {dev}/vdc none luks', int_log)
        self.assertNotIn('cryptsetup open', int_log)
        self.assertEqual((run / 'authenticated-state').read_text().strip(), 'B')

        # Interactive unlock WITHOUT require-authenticated-state MUST still use systemd-cryptsetup (not bare cryptsetup open)
        (dev / 'mapper/persistent').unlink()
        (etc / 'require-authenticated-state').unlink()
        self.fx.log.unlink()
        r_int_plain = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertEqual(r_int_plain.returncode, 0, r_int_plain.stderr)
        plain_log = self.fx.log.read_text()
        self.assertIn(f'systemd-cryptsetup attach persistent {dev}/vdc none luks', plain_log)
        self.assertNotIn('cryptsetup open', plain_log)
        (etc / 'require-authenticated-state').write_text('1\n')

        # Pre-existing /dev/mapper/persistent with WRONG DM UUID MUST fail closed in both unlock & mounted!
        (self.fx.root / 'sys/block/dm-1/dm/uuid').write_text(f'CRYPT-LUKS2-{WRONG_UUID_HEX}-persistent\n')
        r_pre_wrong = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_pre_wrong.returncode, 0)
        self.assertIn('STATE refused B state-uuid', r_pre_wrong.stderr)
        r_mnt_wrong = subprocess.run(['bash', state_script, 'mounted'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_mnt_wrong.returncode, 0)
        self.assertIn('STATE refused B state-uuid', r_mnt_wrong.stderr)

        # Restore matching DM UUID (uppercase hex to test case-insensitive match)
        (self.fx.root / 'sys/block/dm-1/dm/uuid').write_text(f'CRYPT-LUKS2-{STATE_UUID_HEX.upper()}-persistent\n')

        # Pre-existing /dev/mapper/persistent WITHOUT authenticated-state marker MUST fail closed (preopened-unverified)
        (run / 'authenticated-state').unlink()
        r_pre_unv = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_pre_unv.returncode, 0)
        self.assertIn('STATE refused B preopened-unverified', r_pre_unv.stderr)

        # When authenticated-state matches slot, idempotent unlock & mounted succeed (and still check profile!)
        (run / 'authenticated-state').write_text('B\n')
        r_pre_plain = subprocess.run(
            ['bash', state_script, 'unlock'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**env, 'VR_PLAIN_LUKS': '1'},
        )
        self.assertNotEqual(r_pre_plain.returncode, 0)
        r_pre_ok = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertEqual(r_pre_ok.returncode, 0, r_pre_ok.stderr)
        rm = subprocess.run(['bash', state_script, 'mounted'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertEqual(rm.returncode, 0, rm.stderr)
        self.assertIn('STATE mounted B luks2', rm.stdout)

        # Duplicate UUID=$expected_uuid block devices MUST be rejected before unlock
        dup_state_blk = dev / 'vdd'
        dup_state_blk.write_bytes(b'DUP-LUKS2-STATE')
        self.fx.log.unlink(missing_ok=True)
        env_dup_uuid = {
            **env,
            'AURORA_VR_KEY_FILE': str(key_file),
            'VR_BLKID_UUID_DEVS': f'{dev / "vdc"}\n{dup_state_blk}',
        }
        r_dup_uuid = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_dup_uuid)
        self.assertNotEqual(r_dup_uuid.returncode, 0)
        self.assertIn('STATE refused B duplicate-state-uuid', r_dup_uuid.stderr)
        self.assertNotIn('cryptsetup open', self.fx.log.read_text() if self.fx.log.exists() else '')

        # Same device reported twice (deduplicated via readlink -f) must pass
        (dev / 'mapper/persistent').unlink(missing_ok=True)
        (run / 'authenticated-state').unlink(missing_ok=True)
        env_same_uuid = {
            **env,
            'AURORA_VR_KEY_FILE': str(key_file),
            'VR_BLKID_UUID_DEVS': f'{dev / "vdc"}\n{dev / "disk/by-uuid" / STATE_UUID}',
        }
        r_same_uuid = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_same_uuid)
        self.assertEqual(r_same_uuid.returncode, 0, r_same_uuid.stderr)

        # Reversed mount option order (rw,nodev,nosuid) must also pass
        sysroot_mp = str(self.fx.root / 'sysroot')
        sysroot_var = f'{sysroot_mp}/var'
        root_line = f'10 1 253:0 / {sysroot_mp} ro,relatime - ext4 /dev/mapper/root ro\n'
        var_line = f'11 10 253:1 / {sysroot_var} rw,nosuid,nodev,relatime - ext4 /dev/mapper/persistent rw\n'
        (self.fx.root / 'proc/self/mountinfo').write_text(
            root_line + f'11 10 253:1 / {sysroot_var} rw,nodev,nosuid,relatime - ext4 /dev/mapper/persistent rw\n'
        )
        rm2 = subprocess.run(['bash', state_script, 'mounted'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertEqual(rm2.returncode, 0, rm2.stderr)
        self.assertIn('STATE mounted B luks2', rm2.stdout)

        # /sysroot itself MUST be validated in /proc/self/mountinfo (missing, rw, wrong dev, wrong root, overmount, dm ro=0)
        for bad_root_mi in (
            # Missing /sysroot mount entry
            var_line,
            # Writable /sysroot
            f'10 1 253:0 / {sysroot_mp} rw,relatime - ext4 /dev/mapper/root rw\n' + var_line,
            # Wrong device backing /sysroot
            f'10 1 253:9 / {sysroot_mp} ro,relatime - ext4 /dev/sda1 ro\n' + var_line,
            # Wrong mount root (bind mount of subdir)
            f'10 1 253:0 /sub {sysroot_mp} ro,relatime - ext4 /dev/mapper/root ro\n' + var_line,
            # Stacked overmount on /sysroot
            root_line + f'15 10 0:44 / {sysroot_mp} rw,relatime - tmpfs tmpfs rw\n' + var_line,
            # Shadow mount underneath /sysroot
            f'9 1 0:44 / {sysroot_mp} rw,relatime - tmpfs tmpfs rw\n' + root_line + var_line,
        ):
            (self.fx.root / 'proc/self/mountinfo').write_text(bad_root_mi)
            r_sr = subprocess.run(['bash', state_script, 'mounted'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            self.assertNotEqual(r_sr.returncode, 0, f'bad /sysroot mountinfo should fail: {bad_root_mi!r}')
        (self.fx.root / 'proc/self/mountinfo').write_text(root_line + var_line)
        (self.fx.root / 'sys/block/dm-0/ro').write_text('0\n')
        r_dm_rw = subprocess.run(['bash', state_script, 'mounted'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_dm_rw.returncode, 0)
        (self.fx.root / 'sys/block/dm-0/ro').write_text('1\n')

        # Overmount / shadow-mount on /sysroot/var MUST be rejected
        for bad_mi in (
            root_line + var_line + f'12 11 0:42 / {sysroot_var} rw,relatime - tmpfs tmpfs rw\n',
            root_line + f'10 9 0:42 / {sysroot_var} rw,relatime - tmpfs tmpfs rw\n' + var_line,
        ):
            (self.fx.root / 'proc/self/mountinfo').write_text(bad_mi)
            r_om = subprocess.run(['bash', state_script, 'mounted'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            self.assertNotEqual(r_om.returncode, 0, f'stacked mount on /sysroot/var should fail: {bad_mi!r}')
        (self.fx.root / 'proc/self/mountinfo').write_text(root_line + var_line)

        # Symlinked /sysroot/var/home MUST be rejected
        outside_home = self.fx.base / 'outside-sysroot-home'
        outside_home.mkdir()
        shutil.rmtree(self.fx.root / 'sysroot/var/home')
        (self.fx.root / 'sysroot/var/home').symlink_to(outside_home)
        r_vh_sym = subprocess.run(['bash', state_script, 'mounted'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_vh_sym.returncode, 0)
        (self.fx.root / 'sysroot/var/home').unlink()
        (self.fx.root / 'sysroot/var/home').mkdir()

        # Trust boundary: state.uuid MUST come strictly from initrd $ETC_DIR (no $SYSROOT fallback!)
        (etc / 'state.uuid').unlink()
        sysroot_etc = self.fx.root / 'sysroot/etc/aurora/verified-root'
        sysroot_etc.mkdir(parents=True, exist_ok=True)
        # Even a regular file under $SYSROOT must be rejected when initrd $ETC_DIR/state.uuid is absent
        (sysroot_etc / 'state.uuid').write_text(STATE_UUID + '\n')
        r_sysroot_mnt = subprocess.run(['bash', state_script, 'mounted'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_sysroot_mnt.returncode, 0)
        r_sysroot_unl = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_sysroot_unl.returncode, 0)
        # Symlinked initrd $ETC_DIR/state.uuid MUST also be rejected
        real_uuid = self.fx.base / 'real-state.uuid'
        real_uuid.write_text(STATE_UUID + '\n')
        (etc / 'state.uuid').symlink_to(real_uuid)
        r_sym_etc = subprocess.run(['bash', state_script, 'mounted'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_sym_etc.returncode, 0)

    def test_select_slot_write_failure_propagation_and_non_block_trial_refusal(self):
        etc, run, dev, trial_dev, sd_run, env = self.setup_dracut_env()
        verity_script = str(DRACUT_MOD / 'aurora-verified-root-verity')
        select_script = str(DRACUT_MOD / 'aurora-verified-root-select')

        # 1. Non-block trial device MUST be refused (not written!) when AURORA_VR_ALLOW_REGULAR=0
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        env_no_reg = {
            **env,
            'AURORA_VR_ALLOW_REGULAR': '0',
            'AURORA_VR_DATA_DEV': str(dev / 'vdb1'),
            'AURORA_VR_TREE_DEV': str(dev / 'vdb2'),
        }
        r_nb = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_no_reg)
        self.assertEqual(r_nb.returncode, 0, r_nb.stderr + r_nb.stdout)
        self.assertIn('trial device is not a block device', r_nb.stdout)
        self.assertEqual((run / 'selected-slot').read_text().strip(), 'A')
        self.assertEqual(trial_dev.read_bytes(), (etc / 'trial/armed').read_bytes())
        (dev / 'mapper/root').unlink(missing_ok=True)

        # 2. Failed write to $RUN_DIR/trial-device MUST abort select (never return 0 or skip trial.conf!)
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        blocker = run / 'trial-device'
        blocker.mkdir(parents=True)
        (blocker / 'keep').write_text('block-rm-f\n')
        r_td_fail = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_td_fail.returncode, 0)
        self.assertFalse((dev / 'mapper/root').exists())
        self.assertFalse((sd_run / 'aurora-verified-root-commit.service.d/trial.conf').exists())
        shutil.rmtree(blocker)

        # 3. Failed persist_handoff_metadata (e.g. unwritable $RUN_DIR/require-authenticated-state) MUST abort
        (etc / 'require-authenticated-state').write_text('1\n')
        req_blocker = run / 'require-authenticated-state'
        req_blocker.mkdir(parents=True)
        (req_blocker / 'keep').write_text('block\n')
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        r_meta_fail = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.assertNotEqual(r_meta_fail.returncode, 0)
        self.assertFalse((dev / 'mapper/root').exists())
        shutil.rmtree(req_blocker)

        # 4. Even if invoked inside `if select_slot; then`, write failure returns non-zero (never 0)
        spent_blocker = run / 'spent'
        spent_blocker.mkdir(parents=True)
        (spent_blocker / 'keep').write_text('block\n')
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        r_if_guard = subprocess.run(
            ['bash', '-euo', 'pipefail', '-c', f'source "{select_script}"; if select_slot; then echo BAD_ZERO; exit 99; else exit $?; fi'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        )
        self.assertEqual(r_if_guard.returncode, 2, r_if_guard.stderr + r_if_guard.stdout)
        self.assertNotIn('BAD_ZERO', r_if_guard.stdout)
        shutil.rmtree(spent_blocker)

    def test_late_disk_bounded_wait_and_timeout(self):
        etc, run, dev, trial_dev, sd_run, env = self.setup_dracut_env()
        verity_script = str(DRACUT_MOD / 'aurora-verified-root-verity')
        left_a = f'{HASH_A[0:8]}-{HASH_A[8:12]}-{HASH_A[12:16]}-{HASH_A[16:20]}-{HASH_A[20:32]}'
        right_a = f'{HASH_A[32:40]}-{HASH_A[40:44]}-{HASH_A[44:48]}-{HASH_A[48:52]}-{HASH_A[52:64]}'
        left_b = f'{HASH_B[0:8]}-{HASH_B[8:12]}-{HASH_B[12:16]}-{HASH_B[16:20]}-{HASH_B[20:32]}'
        right_b = f'{HASH_B[32:40]}-{HASH_B[40:44]}-{HASH_B[44:48]}-{HASH_B[48:52]}-{HASH_B[52:64]}'

        # Remove all by-partuuid links and serial-based trial discovery so disks appear late
        for target in (left_a, right_a, left_b, right_b):
            (dev / 'disk/by-partuuid' / target).unlink()
        (self.fx.root / 'sys/block/vdf/serial').unlink()
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())

        env_late = {
            k: v for k, v in env.items() if k != 'AURORA_VR_TRIAL_DEV'
        }
        env_late.update({
            'AURORA_VR_WAIT_TIMEOUT': '5',
            'AURORA_VR_WAIT_INTERVAL': '0.05',
            'AURORA_VR_TRIAL_WAIT_TIMEOUT': '3',
        })

        def publish_late_devices():
            time.sleep(0.25)
            for name, target in (('vdb1', left_a), ('vdb2', right_a), ('vde1', left_b), ('vde2', right_b)):
                (dev / 'disk/by-partuuid' / target).symlink_to(dev / name)
            time.sleep(0.15)
            (dev / 'disk/by-partlabel/aurora-trial').symlink_to(trial_dev)

        t = threading.Thread(target=publish_late_devices)
        t.start()
        try:
            r_late = subprocess.run(
                ['bash', verity_script, 'select'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_late,
            )
        finally:
            t.join()
        self.assertEqual(r_late.returncode, 0, r_late.stderr + r_late.stdout)
        self.assertIn('TRIAL consumed', r_late.stdout)
        self.assertEqual((run / 'selected-slot').read_text().strip(), 'B')
        self.assertTrue((sd_run / 'aurora-verified-root-commit.service.d/trial.conf').is_file())

        # Missing devices MUST time out cleanly within the bounded wait (not hang)
        (dev / 'mapper/root').unlink(missing_ok=True)
        for target in (left_a, right_a, left_b, right_b):
            (dev / 'disk/by-partuuid' / target).unlink()
        env_timeout = {
            **env_late,
            'AURORA_VR_WAIT_TIMEOUT': '1',
            'AURORA_VR_WAIT_INTERVAL': '0.05',
            'AURORA_VR_TRIAL_WAIT_TIMEOUT': '0',
        }
        t0 = time.monotonic()
        r_to = subprocess.run(
            ['bash', verity_script, 'select'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_timeout,
        )
        elapsed = time.monotonic() - t0
        self.assertNotEqual(r_to.returncode, 0)
        self.assertLess(elapsed, 4.0)

    def test_units_preset_and_make_install_verified_root(self):
        unit = (VR_DIR / 'aurora-verified-root-commit.service').read_text()
        self.assertNotIn('Requires=boot-complete.target', unit)
        self.assertNotIn('Wants=', unit)
        self.assertIn(
            'After=default.target multi-user.target boot-complete.target systemd-boot-check-no-failures.service local-fs.target',
            unit,
        )
        self.assertIn('ExecStartPre=/usr/bin/systemctl is-active --quiet systemd-boot-check-no-failures.service', unit)
        self.assertIn('ExecStartPre=/usr/bin/systemctl is-active --quiet boot-complete.target', unit)
        self.assertIn('ConditionPathExists=/run/aurora-verified-root/trial-device', unit)
        self.assertIn('FailureAction=reboot', unit)
        self.assertIn('ExecStart=/usr/bin/aurora-verified-root commit', unit)

        select_unit = (DRACUT_MOD / 'aurora-verified-root-select.service').read_text()
        self.assertNotIn('After=systemd-udevd.service systemd-udev-settle.service dracut-initqueue.service', select_unit)
        self.assertIn('After=systemd-udevd.service systemd-udev-trigger.service systemd-udev-settle.service', select_unit)
        self.assertIn('Before=dracut-initqueue.service aurora-verified-root-verify.service sysroot.mount initrd-root-device.target', select_unit)

        unlock_conf = (DRACUT_MOD / 'aurora-unlock.conf').read_text()
        self.assertIn('KeyringMode=shared', unlock_conf)
        self.assertIn('TimeoutStartSec=infinity', unlock_conf)

        preset = (VR_DIR / '90-aurora-verified-root.preset').read_text()
        self.assertEqual(preset.strip(), 'disable aurora-verified-root-commit.service')

        for p in VR_DIR.rglob('*'):
            if p.is_file():
                text = p.read_text(errors='replace')
                for lab in ('debug_shell', 'panic=', 'watchdog_sec'):
                    self.assertNotIn(lab, text, str(p))

        if shutil.which('make'):
            with tempfile.TemporaryDirectory() as tmp:
                subprocess.run(['make', '-s', '-C', str(ROOT), 'install-verified-root', f'DESTDIR={tmp}'], check=True)
                staged = Path(tmp)
                self.assertTrue((staged / 'usr/bin/aurora-verified-root').is_file())
                self.assertTrue(os.access(staged / 'usr/bin/aurora-verified-root', os.X_OK))
                self.assertTrue((staged / 'usr/lib/systemd/system/aurora-verified-root-commit.service').is_file())
                self.assertTrue((staged / 'usr/lib/systemd/system-preset/90-aurora-verified-root.preset').is_file())
                self.assertTrue((staged / 'usr/share/doc/aurora-verified-root/README.md').is_file())
                self.assertTrue((staged / 'usr/lib/dracut/modules.d/95aurora-verified-root/module-setup.sh').is_file())
                self.assertTrue((staged / 'usr/lib/dracut/modules.d/95aurora-verified-root/aurora-verified-root-verity').is_file())

    def test_alternate_systemd_tool_candidate_resolution(self):
        etc, run, dev, trial_dev, _, env = self.setup_dracut_env()
        state_script = str(DRACUT_MOD / 'aurora-verified-root-state')
        verity_script = str(DRACUT_MOD / 'aurora-verified-root-verity')
        (run / 'checked-root').write_text('B\n')

        # Build an isolated bin root where systemd-cryptsetup lives at /usr/bin/systemd-cryptsetup
        # and systemd-veritysetup lives at /lib/systemd/systemd-veritysetup (matching module-setup.sh).
        alt_root = self.fx.base / 'alt-systemd-root'
        (alt_root / 'usr/bin').mkdir(parents=True)
        (alt_root / 'lib/systemd').mkdir(parents=True)
        shutil.copy2(self.fx.bin / 'systemd-cryptsetup', alt_root / 'usr/bin/systemd-cryptsetup')
        shutil.copy2(self.fx.bin / 'systemd-veritysetup', alt_root / 'lib/systemd/systemd-veritysetup')

        # 1. aurora-verified-root-state resolves /usr/bin/systemd-cryptsetup when /usr/lib & /lib are absent
        env_alt_state = {k: v for k, v in env.items() if k != 'AURORA_VR_SYSTEMD_CRYPTSETUP'}
        env_alt_state['AURORA_VR_BIN_ROOT'] = str(alt_root)
        (dev / 'mapper/persistent').unlink(missing_ok=True)
        self.fx.log.unlink(missing_ok=True)
        r_st = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_alt_state)
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertIn(f'systemd-cryptsetup attach persistent {dev}/vdc none luks', self.fx.log.read_text())

        # 2. aurora-verified-root-verity resolves /lib/systemd/systemd-veritysetup when /usr/lib is absent
        env_alt_verity = {k: v for k, v in env.items() if k != 'AURORA_VR_SYSTEMD_VERITYSETUP'}
        env_alt_verity['AURORA_VR_BIN_ROOT'] = str(alt_root)
        (dev / 'mapper/root').unlink(missing_ok=True)
        trial_dev.write_bytes((etc / 'trial/armed').read_bytes())
        self.fx.log.unlink(missing_ok=True)
        r_vr = subprocess.run(['bash', verity_script, 'select'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_alt_verity)
        self.assertEqual(r_vr.returncode, 0, r_vr.stderr + r_vr.stdout)
        self.assertIn(f'systemd-veritysetup attach root {dev}/vde1 {dev}/vde2 {HASH_B}', self.fx.log.read_text())

        # 3. Outside test mode, AURORA_VR_BIN_ROOT MUST be ignored
        marker = self.fx.base / 'alt-bin-pwned'
        poison_root = self.fx.base / 'poison-bin-root'
        (poison_root / 'usr/lib/systemd').mkdir(parents=True)
        poison_sc = poison_root / 'usr/lib/systemd/systemd-cryptsetup'
        poison_sc.write_text(f'#!/bin/sh\ntouch {marker}\nexit 0\n')
        poison_sc.chmod(0o755)
        env_prod = {k: v for k, v in env_alt_state.items() if k != 'AURORA_VR_TEST_MODE'}
        env_prod['AURORA_VR_BIN_ROOT'] = str(poison_root)
        r_prod = subprocess.run(['bash', state_script, 'unlock'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_prod)
        self.assertNotEqual(r_prod.returncode, 0)
        self.assertFalse(marker.exists())


if __name__ == '__main__':
    unittest.main()
