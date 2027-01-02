# SPDX-License-Identifier: MIT
"""Exercise only the file selection part of the on-target script, without mounts."""
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.firststart import prestart as check


class PrestartTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.media = self.root / "media"
        self.media.mkdir()
        self.modules = self.root / "root/usr/lib/modules/7.4-test"
        self.modules.mkdir(parents=True)
        (self.modules / "modules.order").write_text("module.ko\n")
        self.before = {k: f"00000000-0000-0000-0000-{i:012x}"
                       for i, k in enumerate(("ESP", "BOOT", "ROOT", "ROOT_uuid"), 1)}
        self.pair = (check.digest(b"kernel"), check.digest(b"initrd"))
        self.unit = "trial.timer"

    def files(self, pair, ok, system=None):
        script = check.script(self.before, "7.4-test", self.unit, pair, "exit 1", "# root mount\n")
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
        body = shlex.split(script)[-1]
        self.assertIn("mount -t " + ("ext4 -o ro,nosuid,nodev,noexec,noload" if pair[1] else "vfat -o ro"), body)
        self.assertIn("--config \"$cfg\"", body)
        # No mount, production path or real checker is ever executed by these tests.
        cmd = 'set -euo pipefail\nd=$1\nm=$1/root\nrelease=$2\nimage=$3\nramdisk=$4\n'
        cmd += 'nix_system=$5\n'
        cmd += check._FILES + 'cat "$kernel" "$initrd"\n'
        run = subprocess.run(["bash", "-c", cmd, "fixture", self.root, "7.4-test", pair[0], pair[1] or "uki", system or ""],
                             capture_output=True, timeout=5)
        if ok:
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stdout, b"kernelinitrd")
        else:
            self.assertNotEqual(run.returncode, 0)

    def test_exact_files(self):
        (self.media / "vmlinuz").write_bytes(b"kernel")
        (self.media / "initrd").write_bytes(b"initrd")
        other = self.media / "fallback"
        other.write_bytes(b"other")
        self.files(self.pair, True)
        other.write_bytes(b"initrd")
        self.files(self.pair, False)
        other.unlink()
        (self.media / "initrd").write_bytes(b"bad")
        self.files(self.pair, False)

    def test_refuse_wrong_modules(self):
        (self.media / "vmlinuz").write_bytes(b"kernel")
        (self.media / "initrd").write_bytes(b"initrd")
        nested = self.modules.parent / "lib/modules"
        nested.mkdir(parents=True)
        self.files(self.pair, False)
        nested.rmdir()
        (self.modules / "modules.order").unlink()
        self.files(self.pair, False)
        (self.modules / "modules.order").symlink_to(self.media / "initrd")
        self.files(self.pair, False)

    def test_unified_sections_have_padding(self):
        src = bytearray(512)
        src[:2] = b"MZ"
        struct.pack_into("<I", src, 60, 64)
        struct.pack_into("<4sHH", src, 64, b"PE\0\0", 0xaa64, 2)
        for i, (name, data) in enumerate(((b".linux", b"kernel"), (b".initrd", b"initrd"))):
            struct.pack_into("<8sIIII", src, 88+i*40, name, len(data), 0, 32, 256+i*32)
            src[256+i*32:256+i*32+len(data)] = data
        (self.media / "image.efi").write_bytes(src)
        self.files((check.digest(src), None), True)
        for name in ("vmlinuz", "initrd"):
            (self.root / name).unlink()
        (self.media / "image.efi").write_bytes(src[:291])
        self.files((check.digest(src[:291]), None), False)

    def test_only_the_selected_nix_system(self):
        system = "/nix/store/" + "0" * 32 + "-nixos-system-test"
        cmd = f"root=fstab init={system}/init".encode()
        self.assertEqual(check.selected_system(cmd + b"\0"), system)
        self.assertIsNone(check.selected_system(b"root=UUID=example"))
        for bad in (cmd + b" init=/other", b"root=fstab -- " + cmd,
                    cmd.replace(b"nixos-system", b"other"), cmd.replace(b"/init", b"/../init")):
            with self.assertRaises(ValueError):
                check.selected_system(bad)

    def test_nix_store_links_stay_in_guest(self):
        system = "/nix/store/" + "0" * 32 + "-nixos-system-test"
        first = "/nix/store/" + "1" * 32 + "-modules"
        dest = "/nix/store/" + "2" * 32 + "-modules/lib/modules/7.4-test"
        kernel = "/nix/store/" + "3" * 32 + "-linux/Image"
        guest = self.root / "root"
        selected = guest / system[1:]
        selected.mkdir(parents=True)
        (selected / "kernel").symlink_to(kernel)
        (selected / "kernel-modules").symlink_to(first)
        link = guest / first[1:] / "lib/modules/7.4-test"
        link.parent.mkdir(parents=True)
        link.symlink_to(dest)
        modules = guest / dest[1:]
        modules.mkdir(parents=True)
        (modules / "modules.dep").write_text("module.ko:\n")
        (modules / "modules.order").write_text("module.ko\n")
        installed = guest / kernel[1:]
        installed.parent.mkdir(parents=True)
        installed.write_bytes(b"kernel")
        (self.media / "vmlinuz").write_bytes(b"kernel")
        (self.media / "initrd").write_bytes(b"initrd")
        self.files(self.pair, True, system)
        self.files(self.pair, False, system + "-other")
        installed.write_bytes(b"wrong")
        self.files(self.pair, False, system)
        installed.write_bytes(b"kernel")
        for changed in (str(modules), "relative", dest + "-other", dest + "/../7.4-test"):
            link.unlink()
            link.symlink_to(changed)
            self.files(self.pair, False, system)
        link.unlink()
        link.symlink_to(dest)
        (modules / "modules.dep").unlink()
        self.files(self.pair, False, system)

    def test_real_unit_required(self):
        for unit in ("", "other target", "aurora-qa-initrd-watchdog.timer", "../foo.timer"):
            with self.assertRaises(ValueError):
                check.script(self.before, "7.4-test", unit, self.pair, "", "")
        # Prerelease kernel versions with '~' are allowed; embedded heredoc delimiter is refused.
        rendered = check.script(self.before, "7.4.0~rc1-aurora", self.unit, self.pair, "true\n", "")
        self.assertIn("release=7.4.0~rc1-aurora", rendered)
        with self.assertRaisesRegex(ValueError, "heredoc delimiter"):
            check.script(self.before, "7.4-test", self.unit, self.pair, "FIRSTSTART_SHARED_CHECK\n", "")

    def test_exit_and_terminal_record_and_copy_required(self):
        site = self.root / "checker"
        site.write_text("fixture\n")
        args = SimpleNamespace(out=self.root, kernel_release="7.4-test", prestart_unit=self.unit)
        good = ("PRESTART_CHECK=GO krel=7.4-test initrd=/run/firststart-check.AAA/media/rd "
                "deadman=trial.timer selinux=absent\n")
        with patch.object(check, "selection", return_value=(*self.pair, None, "c" * 64)), patch.object(check.hw, "_ssh") as ssh:
            def run(rc, log):
                ssh.return_value = subprocess.CompletedProcess([], rc, log, "")
                return check.run("fixture", args, self.before, {}, site, "true\n", "# root\n")
            for rc, log in ((1, good), (255, good), (0, ""), (0, good*2), (0, good+"other\n"),
                            (0, good.replace("GO", "REFUSE")), (0, good.replace("7.4", "7.5")),
                            (0, good.replace("trial.timer", "other.timer")),
                            (0, good.replace("/run/firststart-check.AAA/media", "/boot"))):
                with self.subTest(log=log), self.assertRaises((check.hw.BootSafetyRefusal, ValueError)):
                    run(rc, log)
            proof = run(0, good)
            for name in ("prestart.log", "prestart-check.sh"):
                file = self.root / name
                old = file.read_bytes()
                file.write_bytes(old + b"extra")
                with self.assertRaises(ValueError):
                    check.verify(self.root, proof, args.kernel_release)
                file.write_bytes(old)
