import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[1] / 'libexec/aurora-firstboot').read_text()
FUNCTION = re.search(r'(?ms)^install_beta_channel\(\) \{.*?^\}$', SCRIPT).group()
BETA = b'format=1\nencrypt=1\nlane=rc\n'


class InstallChannelTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.conf = self.root / 'omarchy/install.conf'
        self.conf.parent.mkdir()
        self.channel = self.root / 'aurora/channel'

    def run_setup(self):
        subprocess.run(['bash', '-c', '''
set -eu
umask 077
install_conf=$1
label() { :; }
''' + FUNCTION + '\ninstall_beta_channel "$2"', 'firstboot', self.conf,
                        self.channel.parent], check=True)

    def test_beta(self):
        for data in (
            BETA,
            BETA.replace(b'encrypt=1', b'encrypt=0') +
            b'authorized_key=ssh-ed25519 example\nkeyboard=US\nkeymap=1:2\n',
            BETA + b'stats=0\n',
            BETA + b'boot_mode=single-boot\nstats=1\n',
            BETA.replace(b'encrypt=1', b'encrypt=0') +
            b'authorized_key=ssh-ed25519 example\nkeyboard=com.apple.keylayout.US\n'
            b'keymap=1:2\nboot_mode=single-boot\nstats=1\n',
            BETA + b'boot_mode=dual-boot\nstats=1\nfuture_field=value\n',
        ):
            self.conf.write_bytes(data)
            self.run_setup()
            self.assertEqual(self.channel.read_bytes(), b'beta\n')
            self.assertEqual(self.channel.stat().st_mode & 0o777, 0o644)
            self.assertEqual(self.conf.read_bytes(), data)
            self.channel.unlink()

    def test_other_lanes_and_invalid_handover(self):
        self.run_setup()
        for data in (
            [BETA.replace(b'rc', lane) for lane in
             (b'stable', b'testing', b'edge', b'beta', b'rc\0')] +
            [
                BETA + b'lane=stable\n',
                BETA + b'stats=1\nstats=0\n',
                BETA + b'stats=\n',
                BETA + b'\n',
                BETA + b'Stats=1\n',
                BETA + b'stats=1\r\n',
                BETA[:-1],
                BETA.replace(b'format=1', b'format=2'),
                BETA + b'keyboard=' + b'a' * 4096 + b'\n',
            ]
        ):
            self.conf.write_bytes(data)
            self.run_setup()
            self.assertFalse(self.channel.exists(), data[:60])

    def test_retry_and_symlinks(self):
        self.conf.write_bytes(BETA)
        self.run_setup()
        self.channel.write_text('stable\n')
        self.run_setup()
        self.assertEqual(self.channel.read_text(), 'stable\n')
        self.channel.unlink()
        self.channel.symlink_to(self.root / 'missing')
        self.run_setup()
        self.assertTrue(self.channel.is_symlink())
        self.assertFalse(self.channel.exists())
        self.channel.unlink()
        self.conf.rename(self.root / 'original')
        self.conf.symlink_to(self.root / 'original')
        self.run_setup()
        self.assertFalse(self.channel.exists())
