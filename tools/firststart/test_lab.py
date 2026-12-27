# SPDX-License-Identifier: MIT
"""Offline first-start tests. Run the shell readers only against synthetic files."""

import argparse
import base64
import contextlib
from datetime import datetime
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

if __package__:
    from . import lab
    from .test_stage2 import image_parts
else:
    import lab
    from test_stage2 import image_parts


def ident(n):
    return f"00000000-0000-0000-0000-{n:012x}"


def digest(content):
    return hashlib.sha256(content).hexdigest()


def fields(data):
    return "".join(f"{key}={value}\n" for key, value in data.items())


def ext4(n):
    return bytes(1080) + b"\x53\xef" + bytes(46) + bytes(15) + bytes([n])


def btrfs(n):
    return bytes(65568 + 15) + bytes([n]) + bytes(16) + b"_BHRfS_M"


TEMPLATE = b"image##aura_ver##s1\0" + lab.MAGIC + struct.pack("<I", 1) + bytes(240) + b"STACKBOT"
TREE, UBOOT = image_parts(b"j473")
PAYLOAD = b"target##aura_ver##s2\0" + TREE + gzip.compress(UBOOT, mtime=0)
BOARD = "j473"
TRIAL = "m1n1/fs-1234567890abcdef.bin"
RELEASE = "7.4.0-test"


class FirmwareReaderTests(unittest.TestCase):
    def read_chosen(self, props):
        with tempfile.TemporaryDirectory() as directory:
            chosen = Path(directory)
            for name, value in props.items():
                (chosen / name).write_bytes(value.encode() + b"\0")
            return subprocess.run(["sh", lab.HERE / "lab-firmware.sh", str(chosen)],
                                  capture_output=True, text=True, timeout=5)

    def test_disposable_root_probe_requires_the_image_volume_and_subvolume(self):
        # Bash builtins only. None of the command names can resolve to a system tool.
        script = r"""
set -eu
root=fixture root_uuid=expected m=target
lsblk() { [[ "$*" = "-ndo FSTYPE fixture" ]] && echo "$type"; }
mount() {
    [[ "$*" = "-t btrfs -o ro,nosuid,nodev,noexec,nologreplay,subvol=root fixture target" ]]
    echo probe
}
findmnt() {
    case "$*" in
        "-nro UUID target") echo "$uuid" ;;
        "-nro FSROOT target") echo "$path" ;;
        *) exit 2 ;;
    esac
}
""" + lab.MOUNT_ROOT
        for kind, uuid, path, ok in (("btrfs", "expected", "/root", True), ("ext4", "expected", "/", False),
                                      ("btrfs", "other", "/root", False), ("btrfs", "expected", "/home", False)):
            with self.subTest(kind=kind, uuid=uuid, path=path):
                result = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=5,
                                        env=dict(PATH="/nonexistent", type=kind, uuid=uuid, path=path))
                self.assertEqual(result.returncode == 0, ok, result.stderr)
                self.assertEqual(result.stdout.strip(), "probe" if kind == "btrfs" else "")

    def test_chosen_aliases(self):
        for prefix in ("aurora", "asahi"):
            with self.subTest(prefix=prefix):
                result = self.read_chosen({prefix + ",system-fw-version": "27.3",
                                           prefix + ",os-fw-version": "27.2"})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), ["system_firmware=27.3", "stub_firmware=27.2"])

    def test_unrecognized_release_uses_raw_boot_versions_in_order(self):
        result = self.read_chosen({"aurora,system-fw-version": "unknown", "asahi,os-fw-version": "unknown",
                                   "aurora,iboot1-version": "mBoot-12345.11.2",
                                   "asahi,iboot2-version": "mBoot-12345.10.3"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["system_firmware=mBoot-12345.11.2",
                                                      "stub_firmware=mBoot-12345.10.3"])

    def test_plain_raw_versions_when_release_is_unknown(self):
        result = self.read_chosen({"aurora,system-fw-version": "unknown", "iboot1-version": "iBoot-12345.11.2",
                                   "iboot2-version": "mBoot-12345.10.3"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["system_firmware=iBoot-12345.11.2",
                                                      "stub_firmware=mBoot-12345.10.3"])

    def test_low_system_battery_blocks_even_with_peripheral_attached(self):
        block = lab.INVENTORY[lab.INVENTORY.index("for b in "):lab.INVENTORY.index("for label in ")]
        script = 'set -eu\nrefuse() { exit 2; }\n' + block.replace("/sys/class/power_supply", '"$1"')
        with tempfile.TemporaryDirectory() as root:
            for scope, capacity, code in (("Device", "10", 0), ("System", "39", 2), ("System", "40", 0)):
                supply = Path(root) / scope
                supply.mkdir(exist_ok=True)
                for key, value in (("type", "Battery"), ("scope", scope), ("capacity", capacity)):
                    (supply / key).write_text(value)
                result = subprocess.run(["bash", "-c", script, "power", root], timeout=5)
                self.assertEqual(result.returncode, code)

    def test_observer_reads_binary_loader_measurements_in_order(self):
        observer = (lab.HERE / "lab-observer.sh").read_text()
        readers = observer[observer.index("read_hex()"):observer.index("trial=$(read_dt")]
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))

        def read():
            return subprocess.run(["sh", "-c", "set -eu\n" + readers + 'record_loaders "$1"', "sh", str(root)],
                                  capture_output=True, text=True, timeout=5)

        expected = {}
        roles = (("stage1", "next-stage"), ("stage1", "next-stage"), ("stage2", "dtb"), ("stage2", "kernel"))

        def write(i):
            node = root / f"measurement@{i}"
            node.mkdir()
            stage, component = roles[i] if i < len(roles) else ("u-boot", "efi-image")
            raw = bytes([i] * 32)
            (node / "reg").write_bytes(struct.pack(">I", i))
            (node / "stage").write_bytes(stage.encode() + b"\0")
            (node / "component").write_bytes(component.encode() + b"\0")
            (node / "sha256").write_bytes(raw)
            expected[f"measurement{i}"] = f"{stage}/{component}/{raw.hex()}"

        for i in reversed(range(6)):
            write(i)
        record = read()
        self.assertEqual(record.returncode, 0, record.stderr)
        self.assertEqual(lab.parse(record.stdout), expected)
        for name, wrong in [("reg", struct.pack(">I", 0)), ("sha256", b"x" * 31)]:
            path = root / "measurement@4" / name
            original = path.read_bytes()
            path.write_bytes(wrong)
            self.assertNotEqual(read().returncode, 0)
            path.write_bytes(original)
        write(6)
        record = read()
        self.assertEqual(record.returncode, 0, record.stderr)
        self.assertEqual(lab.parse(record.stdout), expected)
        write(7)
        self.assertNotEqual(read().returncode, 0)

    def test_missing_or_unrecognized_measurement_fails(self):
        for props in ({}, {"aurora,os-fw-version": "27.2"}, {"asahi,system-fw-version": "27.3"},
                      {"aurora,system-fw-version": "unknown", "aurora,os-fw-version": "27.2"},
                      {"asahi,system-fw-version": "27.3", "asahi,os-fw-version": "invalid"},
                      {"asahi,iboot1-version": "mBoot-unknown", "asahi,os-fw-version": "27.2"}):
            with self.subTest(props=props):
                self.assertNotEqual(self.read_chosen(props).returncode, 0)


class ObserverLifecycleTests(unittest.TestCase):
    def observe(self, mode):
        from shutil import which

        source = (lab.HERE / "lab-observer.sh").read_text()
        # Use only builtins and an explicit mv on two temporary files.
        # Even if a stub is missing, no host tools are on PATH.
        script = r"""
set -eu
ready=0 chosen=tree closed=0
read_dt() { echo esp; }
grep() { :; }
findmnt() {
    case "$2:$mode" in
        TARGET,FSTYPE,FSROOT:other) echo '/etc btrfs /root' ;;
        TARGET,FSTYPE,FSROOT:subvol) echo '/ btrfs /other' ;;
        TARGET,FSTYPE,FSROOT:*) echo '/ btrfs /root' ;;
        OPTIONS:ro) echo 'ro,relatime' ;;
        OPTIONS:*) echo 'rw,relatime' ;;
        *) echo 'root[/root]' ;;
    esac
}
stat() {
    if [ "$mode" = changed ] && [ "$closed" = 1 ]; then return 13; fi
    if [ -s "$3" ]; then echo 0:0:600:1:1; else echo 0:0:600:1:0; fi
}
udevadm() {
    [ "$*" = "wait --timeout=20 root /dev/disk/by-partuuid/esp" ] || exit 90
    [ "$mode" != timeout ] || return 8
    ready=1
}
readlink() { if [ "$mode:$1" = link:-e ]; then echo other; else echo "$2"; fi; }
lsblk() {
    [ "$ready" = 1 ] || exit 91
    case "$2:$3" in
        PARTLABEL:root) [ "$mode" = wrong-root ] || echo QA-FIRSTSTART-ROOT ;;
        PARTLABEL:/dev/disk/by-partuuid/esp) [ "$mode" = wrong-esp ] || echo QA-FIRSTSTART-ESP ;;
        PKNAME:*) echo nvme0n1 ;;
        UUID:*) [ "$mode" != bad-uuid ] || return 2; echo id ;;
        PARTUUID:*) echo partition ;;
        *) exit 92 ;;
    esac
}
mkdir() { :; }
mount() { echo open >&2; }
sh() { echo firmware; }
record_loaders() { [ "$mode" != missing ]; }
read_hex() { echo 00; }
tr() { echo 'apple,j473 apple,t8103 '; }
cat() { echo guest; }
uname() { echo kernel; }
sha256sum() {
    if [ "$mode:$1" = digest:first-start.log ]; then return 12; fi
    echo "$hash  $1"
}
record_kernel() { echo ring; [ "$mode" != partial ] || return 5; }
sync() {
    echo "sync $*" >&2
    case "$2" in
        first-start.log) [ "$mode" != flush ] || return 9 ;;
        .) [ "$mode" != final ] && [ "$mode" != partial ] ;;
        "$pending") [ "$mode" != receipt-sync ] || return 14 ;;
    esac
}
umount() {
    [ ! -s "$pending" ] || exit 93
    echo close >&2
    closed=1
    if [ "$mode" = appeared ]; then echo other > "$receipt"; fi
    [ "$mode" != close ]
}
mv() {
    [ "$*" = "-nT -- $proof.pending $proof" ] || exit 94
    echo rename >&2
    [ "$mode" != rename ] || return 15
    [ "$mode" != skipped ] || return 0
    "$move" "$@"
}
""" + source[source.index("cleanup() {"):]
        script = script.replace("/sys/firmware/efi", ".").replace("/run/first-start", ".")
        script = script.replace("/proc/device-tree/compatible", "compatible")
        script = script.replace("/etc/aurora-firststart/esp-clean", '"$proof"')
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "compatible").touch()
            receipt = Path(directory) / "esp-clean"
            pending = Path(directory) / "esp-clean.pending"
            original = "old" if mode == "used" else ""
            pending.write_text(original)
            if mode == "existing":
                receipt.write_text("other\n")
            if mode == "dangling":
                receipt.symlink_to("missing")
            log = Path(directory) / "first-start.log"
            if mode == "stale":
                log.write_text("old")
            env = {"PATH": "/nonexistent", "mode": mode, "proof": str(receipt), "hash": "a" * 64, "move": which("mv")}
            result = subprocess.run(["/bin/sh", "-c", script], cwd=directory, timeout=5,
                                    env=env, text=True, capture_output=True)
            expected = "esp-clean-v1 esp guest " + env["hash"] + "\n"
            if mode == "clean":
                self.assertEqual(receipt.read_text(), expected)
                self.assertFalse(pending.exists())
            else:
                staged = mode in ("receipt-sync", "rename", "skipped")
                self.assertEqual(pending.read_text(), expected if staged else original)
                self.assertEqual(receipt.is_symlink(), mode == "dangling")
                if mode in ("existing", "appeared"):
                    self.assertEqual(receipt.read_text(), "other\n")
                else:
                    self.assertFalse(receipt.exists())
            actions = result.stderr.replace(str(receipt), "receipt").replace(directory, "dir").splitlines()
            return result.returncode, actions, log.read_text() if log.exists() else ""

    def test_wait_for_both_labels_before_mount(self):
        for mode, status in (("timeout", 8), ("wrong-root", 1), ("wrong-esp", 1),
                             ("used", 1), ("link", 1), ("ro", 1), ("other", 1), ("subvol", 1),
                             ("existing", 1), ("dangling", 1)):
            with self.subTest(mode=mode):
                self.assertEqual(self.observe(mode), (status, [], ""))

    def test_flush_before_trailer_and_cleanup_after_any_mounted_exit(self):
        for mode, status in (("clean", 0), ("partial", 5), ("flush", 9), ("missing", 1),
                             ("bad-uuid", 1), ("stale", 1), ("final", 1), ("close", 1),
                             ("changed", 13), ("digest", 12), ("receipt-sync", 14),
                             ("rename", 15), ("skipped", 1), ("appeared", 1)):
            with self.subTest(mode=mode):
                rc, actions, log = self.observe(mode)
                self.assertEqual(rc, status)
                started = ["open"]
                staged = mode in ("clean", "receipt-sync", "rename", "skipped")
                trailer = staged or mode in ("final", "close", "changed", "digest", "appeared")
                if trailer or mode == "flush":
                    started.append("sync -f first-start.log")
                started += ["sync -f .", "close"]
                if staged:
                    started.append("sync -f receipt.pending")
                    if mode != "receipt-sync":
                        started.append("rename")
                    if mode == "clean":
                        started.append("sync -f dir")
                self.assertEqual(actions, started)
                self.assertEqual(log.endswith("--- complete\n"), trailer)
                if mode == "stale":
                    self.assertEqual(log, "old")
                if mode in ("partial", "missing"):
                    self.assertTrue(log.endswith("ring\n"))


class KernelLogTests(unittest.TestCase):
    def record(self, ring, *, ring_rc=0, journal_rc=0, boot_id=ident(12)):
        observer = (lab.HERE / "lab-observer.sh").read_text()
        function = observer[observer.index("record_kernel()"):observer.index("read_hex()")]
        script = """set -eu
ring=$1 ring_rc=$2 journal_rc=$3
dmesg() { printf '%s' "$ring"; return "$ring_rc"; }
journalctl() {
    printf '%s\\n' "$@" >&2
    echo kernel
    return "$journal_rc"
}
""" + function + 'record_kernel "$4"\necho "--- complete"\n'
        return subprocess.run(["sh", "-c", script, "observer", ring, str(ring_rc),
                               str(journal_rc), boot_id], capture_output=True, text=True, timeout=5)

    def test_empty_ring_queries_only_the_guest_boot_kernel_transport(self):
        compact = ident(12).replace("-", "")
        for rc in (0, 1):
            result = self.record("", ring_rc=rc)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr.splitlines(), ["--no-pager", "--quiet", "--output=cat",
                                                          "_BOOT_ID=" + compact, "_TRANSPORT=kernel"])
            self.assertEqual(result.stdout, "--- kernel journal " + compact + "\nkernel\n--- complete\n")

    def test_nonempty_ring_is_never_replaced(self):
        for rc in (0, 1):
            result = self.record("Asynchronous SError Interrupt\n", ring_rc=rc)
            self.assertEqual(result.returncode, rc)
            self.assertEqual(result.stderr, "")
            self.assertEqual(result.stdout, "--- dmesg\nAsynchronous SError Interrupt\n"
                             + ("" if rc else "--- complete\n"))

    def test_failed_journal_or_missing_boot_id_cannot_complete(self):
        for result in (self.record("", journal_rc=1), self.record("", boot_id="")):
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("--- complete", result.stdout)


class LabTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.args = argparse.Namespace(board=BOARD, archive=self.root / "payload.zip",
                                       out=self.root / "result", inventory=False, execute=True,
                                       kernel_release=RELEASE, deadman=self.root / "controller")
        self.members = {"esp/aurora/stage1.bin": TEMPLATE, "esp/m1n1/boot-j473.bin": PAYLOAD,
                        "esp/m1n1/boot-j615.bin": b"other", "esp/" + lab.EFI: b"menu",
                        "esp/EFI/Linux/test.efi": b"kernel", "esp/EFI/BOOT/grub.cfg": b"default",
                        "boot.img": ext4(8), "root.img": btrfs(9)}
        self.archive()
        self.args.payload_sha256 = digest(self.args.archive.read_bytes())
        self.before = dict(esp_bytes="536870912", ESP_uuid="1234-5678", ESP=ident(1), BOOT=ident(2), ROOT=ident(3), production=ident(4),
                           BOOT_uuid=ident(8), ROOT_uuid=ident(9), outer_stage1="outer",
                           boot_selection_sha256=digest(b"Host volume\n"),
                           system_firmware="27.3", stub_firmware="27.2",
                           root_source="/dev/nvme0n1p6", host_root_uuid=ident(60), host_root_type="btrfs",
                           host_root_path="/root", loader="installed", boot_id=ident(5))
        self.after = dict(self.before, boot_id=ident(7), BOOT_uuid=ident(18), ROOT_uuid=ident(19))
        self.ids = dict(format="1", esp_serial=self.before["ESP_uuid"], image_esp_serial="9876-5432",
                        image_boot_uuid=ident(8), image_root_uuid=ident(9),
                        boot_partuuid=ident(2), root_partuuid=ident(3), boot_uuid=ident(18), root_uuid=ident(19))
        self.pre = dict(boot_id=ident(5), compatible="apple,j473 apple,t8112",
                        stage2_slot="m1n1/boot.bin", stage2_sha=digest(b"installed"),
                        saved_entry="normal", uname="installed", selinux="Enforcing", stage2_version="host")
        self.restored = dict(self.pre, boot_id=ident(7))
        self.state = dict(boot_id=ident(7), next="", failed="0", uname="installed")
        self.guest = dict(board="apple,j473", trial=TRIAL, esp=ident(1), root=ident(3), root_uuid=ident(19),
                          root_type="btrfs", root_path="/root",
                          bootargs_hex=f"root=UUID={ident(9)} rootflags=subvol=root\0".encode().hex(),
                          kernel=RELEASE, efi=digest(b"menu"), boot_id=ident(6),
                          system_firmware="27.3", stub_firmware="27.2",
                          stage1="outer", stage2="s2")
        configured = lab.configure(TEMPLATE, self.before["ESP"], "m1n1/boot.bin")
        self.guest.update(measurement0="stage1/next-stage/" + digest(configured),
                          measurement1="stage1/next-stage/" + digest(PAYLOAD),
                          measurement2="stage2/dtb/" + digest(TREE),
                          measurement3="stage2/kernel/" + digest(UBOOT),
                          measurement4="u-boot/efi-image/" + digest(b"menu"),
                          measurement5="u-boot/efi-image/" + digest(b"kernel"))
        self.dmesg = f"--- dmesg\nLinux version {RELEASE} (test)\nefi: EFI v2.10 by U-Boot\n--- complete\n"
        self.marker = "spent"
        self.args.deadman.touch()
        self.bad_ack = None
        self.controller_active = False
        self.cancel_stuck = False
        self.failed_units = 0
        self.reboot_rc = 0
        self.events = []
        # Block every unmocked process launch even if the runner adds a new transport.
        self.enterContext(patch.object(subprocess, "Popen", side_effect=AssertionError("unexpected process")))
        self.enterContext(patch.object(lab.os, "fsync"))
        self.enterContext(patch.object(lab, "SWARM", self.root))
        self.commands = self.enterContext(patch.object(subprocess, "run", side_effect=self.simulate_command))
        self.enterContext(patch.object(lab.secrets, "token_hex", return_value="1234567890abcdef"))
        self.enterContext(patch.object(lab.hw, "_ssh", side_effect=self.simulate_ssh))
        self.copy = self.enterContext(patch.object(lab.hw, "_scp_to"))
        self.wait = self.enterContext(patch.object(lab.hw, "_wait_return_to_production",
                                                  return_value=self.state))
        self.pace = self.enterContext(patch.object(lab.hw, "check_pacing"))
        self.restart = self.enterContext(patch.object(lab.hw, "record_restart"))
        self.abnormal = self.enterContext(patch.object(lab.hw, "record_abnormal_return"))

        self.model_command = bytes.fromhex(self.guest["bootargs_hex"])
        self.select = self.enterContext(patch.object(lab.prestart, "selection"))
        self.prestart = self.enterContext(patch.object(lab.prestart, "run", side_effect=self.check_shared))

    def check_shared(self, host, args, before, plan, checker, guard, mount):
        self.assertTrue(self.controller_active)
        self.assertNotIn("arm", self.events)
        self.assertIn(before["BOOT"], guard)
        self.events.append("prestart")
        proof = dict(unit="trial.timer", kernel=digest(b"kernel"), initrd="f" * 64,
                     command_sha256=lab.chain.check_root({"bootargs": self.model_command}, plan))
        log = (f"PRESTART_CHECK=GO krel={RELEASE} initrd=/run/firststart-check.ABC123/media/initrd "
               "deadman=trial.timer selinux=Enforcing\n").encode()
        (args.out / "prestart.log").write_bytes(log)
        (args.out / "prestart-check.sh").write_bytes(b"fixture")
        return dict(proof, log_sha256=digest(log), checker_sha256=digest(b"fixture"))

    def assert_selection_refused(self):
        with self.assertRaisesRegex(ValueError, "differs from the prestart model"):
            lab.run(self.args)
        self.assert_no_pass()
        self.assert_released()
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))

    def test_stale_model_stops_before_controller_or_copy(self):
        self.select.side_effect = ValueError("different model delivery")
        with self.assertRaisesRegex(ValueError, "different model"):
            lab.run(self.args)
        self.copy.assert_not_called()
        self.prestart.assert_not_called()
        self.assertNotIn("deadman-arm600", self.events)
        self.assert_no_pass()
        self.assert_released()

    def test_other_kernel_of_same_release(self):
        self.guest["measurement5"] = "u-boot/efi-image/" + digest(b"another kernel")
        self.assert_selection_refused()

    def test_other_menu_command(self):
        self.guest["bootargs_hex"] = (b"quiet " + self.model_command).hex()
        self.assert_selection_refused()

    def test_other_nixos_generation(self):
        self.model_command = b"root=fstab init=/nix/store/" + b"1" * 32 + b"-nixos-system-test/init\0"
        self.guest["bootargs_hex"] = self.model_command.replace(b"1", b"2").hex()
        self.assert_selection_refused()

    def test_trial_partition_renumbering(self):
        self.model_command = b"BOOT_IMAGE=(hd0,gpt2)/vmlinuz " + self.model_command
        self.guest["bootargs_hex"] = self.model_command.replace(b"gpt2", b"gpt3").hex()
        lab.run(self.args)
        self.assertTrue((self.args.out / "lab.json").is_file())

    def test_shared_prestart_refusal_cancels_before_marker(self):
        self.prestart.side_effect = ValueError("prestart refused")
        with self.assertRaisesRegex(ValueError, "prestart refused"):
            lab.run(self.args)
        self.assertNotIn("arm", self.events)
        self.assertNotIn("reboot", self.events)
        self.assertIn("deadman-cancel", self.events)
        self.assert_no_pass()
        self.assert_released()

    def archive(self):
        with zipfile.ZipFile(self.args.archive, "w") as z:
            for name, content in self.members.items():
                z.writestr(name, content)

    def simulate_command(self, cmd, **kwargs):
        if cmd[0] == "zsh" and Path(cmd[1]).name == "lock.sh":
            self.assertTrue(lab.SWARM.is_relative_to(self.root))
            self.assertEqual(Path(cmd[1]), lab.SWARM / "lock.sh")
            lock = lab.SWARM / "locks" / cmd[3]
            if cmd[2] == "take":
                lock.mkdir(parents=True)
                (lock / "owner").write_text(f"{cmd[4]} 12:45 {cmd[5]}\n")
            else:
                (lock / "owner").unlink()
                lock.rmdir()
            self.events.append((cmd[2], cmd[3]))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[0] == self.args.deadman.resolve():
            _, action, board, nonce = cmd
            self.assertEqual((board, nonce), (BOARD, "1234567890abcdef"))
            self.assertIn(action, ("arm600", "status", "prepare", "launch", "cancel", "complete"))
            if action == "status" and not self.controller_active:
                action = "idle"
            elif action == "arm600":
                self.controller_active = True
            elif action == "complete" and not self.controller_active:
                action = "expired"
            elif action in ("complete", "cancel") and not self.cancel_stuck:
                self.controller_active = False
            self.events.append("deadman-" + action)
            if action == self.bad_ack:
                nonce = "wrong"
            return subprocess.CompletedProcess(cmd, 0, f"{action} {board} {nonce}\n", "")
        self.fail(f"unexpected command {cmd}")

    def simulate_ssh(self, host, cmd, **kwargs):
        self.assertEqual(host, lab.HOSTS[BOARD][0])
        self.assertEqual(self.events[:len(lab.HOSTS[BOARD])], [("take", n) for n in lab.HOSTS[BOARD]])
        returned = self.wait.called
        stdout = ""
        if lab.INVENTORY in cmd:
            self.events.append("inventory")
            stdout = fields(self.after if returned else self.before)
        elif "systemctl --failed --no-legend" in cmd:
            stdout = str(self.failed_units)
        elif "stage2_version=" in cmd:
            self.events.append("preflight")
            stdout = fields(self.restored if returned else self.pre)
        elif "payload.sha256" in cmd:
            self.events.append("check-target")
            if getattr(self, "fixed", False):
                self.assertIn('! -e "$m/aurora/install-ids"', cmd)
                self.assertNotIn('cat "$m/aurora/install-ids"', cmd)
            else:
                self.assertIn('cat "$m/aurora/install-ids"', cmd)
                stdout = fields(self.ids)
            self.assertIn("ro,nosuid,nodev,noexec", cmd)
            self.assertIn(lab.MOUNT_ROOT, cmd)
            self.assertIn("root_uuid=" + self.before["ROOT_uuid"], cmd)
            self.assertIn(digest(self.args.archive.read_bytes()), cmd)
            for name in ("boot.img", "esp/m1n1/boot-j473.bin", "esp/" + lab.EFI):
                self.assertIn(digest(self.members[name]), cmd)
            self.assertNotIn(digest(b"other"), cmd)
            self.assertIn("! -e \"$m/first-start.log\"", cmd)
        elif " > /boot/efi/aura-try" in cmd:
            self.events.append("arm")
            self.assertIn(self.before["production"], cmd)
            self.assertIn(f" > /boot/efi/{TRIAL}", cmd)
            self.assertIn("! -e /boot/efi/aura-try", cmd)
            self.assertIn("set -C", cmd)
            self.assertLess(cmd.index(f"sync -f /boot/efi/{TRIAL}"), cmd.index(" > /boot/efi/aura-try"))
        elif "systemctl --no-block reboot" in cmd:
            self.assertIn(self.before["production"], cmd)
            self.assertIn("cmp - /boot/efi/aura-try", cmd)
            self.assertIn(f"sha256sum /boot/efi/{TRIAL}", cmd)
            self.events.append("reboot")
            out = getattr(self, "reboot_stdout", "FIRSTSTART_REBOOT_REQUESTED 1234567890abcdef\n")
            return subprocess.CompletedProcess([], self.reboot_rc, out, "")
        elif cmd == "rm -f -- /run/" + Path(TRIAL).name:
            self.events.append("discard-transfer")
        elif 'rm -- "$m"' in cmd:
            self.events.append("cleanup")
            self.assertIn(f"f=/boot/efi/{TRIAL}", cmd)
            self.assertLess(cmd.index('cmp - "$m"'), cmd.index('rm -- "$m"'))
            stdout = self.marker + "\n"
        elif 'base64 -w0 "$m/first-start.log"' in cmd:
            self.events.append("guest")
            self.assertIn("/aurora/install-ids.applied", cmd)
            if getattr(self, "fixed", False):
                self.assertIn('! -e "$m/aurora/install-ids.applied"', cmd)
            else:
                self.assertIn(self.after["BOOT_uuid"], cmd)
                self.assertIn(self.after["ROOT_uuid"], cmd)
            stdout = base64.b64encode((fields(self.guest) + self.dmesg).encode()).decode()
        elif 'base64 -w0 "$note"' in cmd:
            self.events.append("esp-clean")
            self.assertIn(lab.production_guard(self.after), cmd)
            self.assertIn(lab.MOUNT_ROOT, cmd)
            self.assertIn(lab.CLEANUP_RECORD, cmd)
            self.assertIn('qa_firststart_unmounted "$root"', cmd)
            self.assertIn("root_uuid=" + self.after["ROOT_uuid"], cmd)
            self.assertIn("root=/dev/disk/by-partuuid/" + self.after["ROOT"], cmd)
            checksum = digest((fields(self.guest) + self.dmesg).encode())
            record = f"esp-clean-v1 {TRIAL} {self.guest['boot_id']} {checksum}\n".encode()
            stdout = base64.b64encode(getattr(self, "cleanup_record", record)).decode()
        else:
            self.fail(f"unexpected remote command {cmd}")
        return subprocess.CompletedProcess([], 0, stdout, "")

    def assert_released(self):
        releases = [("release", n) for n in reversed(lab.HOSTS[BOARD])]
        self.assertEqual(self.events[-len(releases):], releases)

    def assert_no_pass(self):
        self.assertFalse((self.args.out / "lab.json").exists())

    def test_raw_target_and_crc(self):
        raw, plan = lab.image_plan(self.args.archive, BOARD, self.before["ESP"])
        body = struct.pack("<II40s192s", 1, 0, ident(1).encode(), b";m1n1/boot.bin")
        expected = b"image##aura_ver##s1\0" + lab.MAGIC + body + struct.pack("<I", zlib.crc32(body)) + b"STACKBOT"
        self.assertEqual(raw, expected)
        self.assertEqual(plan["stage1_sha256"], digest(raw))
        self.assertEqual(plan["boot_sha256"], digest(PAYLOAD))
        self.assertEqual(plan["menu_sha256"], digest(b"menu"))
        self.assertEqual(plan["payload_sha256"], digest(self.args.archive.read_bytes()))
        self.assertEqual(plan["boot_img_sha256"], digest(ext4(8)))
        with self.assertRaises(ValueError):
            lab.configure(raw, ident(1), "m1n1/boot.bin")

    def test_mismatched_confined_payload_or_missing_menu(self):
        self.members["esp/m1n1/boot-ctxr-j473.bin"] = b"wrong"
        self.archive()
        with self.assertRaisesRegex(ValueError, "confined"):
            lab.image_plan(self.args.archive, BOARD, ident(1))
        del self.members["esp/m1n1/boot-ctxr-j473.bin"]
        del self.members["esp/EFI/BOOT/grub.cfg"]
        self.archive()
        with self.assertRaisesRegex(ValueError, "menu"):
            lab.image_plan(self.args.archive, BOARD, ident(1))
        self.members["esp/limine.conf"] = b"config"
        self.archive()
        _, plan = lab.image_plan(self.args.archive, BOARD, ident(1))
        self.assertEqual(plan["menu"], "limine")

    def test_limine_rewrite_uses_installed_ids_and_original_bytes(self):
        def selector(boot, root, esp):
            return f"cmdline: root=UUID={root} boot={boot} esp={esp} fallback={root}\n".encode()
        original = selector(ident(8), ident(9), "abcd-ef12")
        self.members["esp/limine.conf"] = original
        self.archive()
        plan = dict(menu="limine", files={"limine.conf": digest(original)},
                    image_esp_serial="ABCD-EF12", boot_uuid=ident(8), root_uuid=ident(9),
                    installed=lab.read_install_ids(fields(self.ids), self.before))
        self.assertEqual(lab.installed_limine(self.args.archive, self.before, plan),
                         digest(selector(ident(18), ident(19), self.before["ESP_uuid"])))
        with self.assertRaisesRegex(ValueError, "changed Limine"):
            lab.rewritten_limine(original + b"\n", self.before, plan)
        with self.assertRaisesRegex(ValueError, "serial"):
            lab.rewritten_limine(original, self.before, dict(plan, image_esp_serial=self.before["ESP_uuid"]))
        with self.assertRaisesRegex(ValueError, "missing expected"):
            lab.read_guest("host", self.after, plan)

    def test_limine_kernel_must_be_unambiguous_before_arming(self):
        self.members["esp/limine.conf"] = self.members.pop("esp/EFI/BOOT/grub.cfg")
        with patch.dict(self.members, {"esp/Aurora/limine/alternate.efi": b"other"}):
            self.archive()
            with self.assertRaisesRegex(ValueError, "ambiguous Limine"):
                lab.image_plan(self.args.archive, BOARD, ident(1))
        del self.members["esp/EFI/Linux/test.efi"]
        self.archive()
        with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
            lab.image_plan(self.args.archive, BOARD, ident(1))

    def test_excluded_boards_fail_before_access(self):
        for board in ("j700", "j413", "j713", "unknown"):
            with self.subTest(board=board), self.assertRaises(ValueError):
                lab.image_plan(self.root / "absent", board, ident(1))
        self.commands.assert_not_called()

    def test_partial_lock_releases_only_taken_alias(self):
        failure = subprocess.CalledProcessError(1, ["lock.sh"])
        def unavailable(cmd, **kwargs):
            if cmd[3] == lab.HOSTS[BOARD][1]:
                raise failure
            return self.simulate_command(cmd, **kwargs)

        self.commands.side_effect = unavailable
        with self.assertRaises(subprocess.CalledProcessError):
            lab.run(self.args)
        first, second = lab.HOSTS[BOARD][:2]
        self.assertEqual([c.args[0][2:4] for c in self.commands.call_args_list],
                         [["take", first], ["take", second], ["release", first]])
        self.pace.assert_not_called()
        self.assert_no_pass()

    def test_inventory_requires_measured_esp_capacity(self):
        for size in ("", "500M", "524287999", "0"):
            with self.subTest(size=size), patch.dict(self.before, esp_bytes=size):
                with self.assertRaisesRegex(ValueError, "lab ESP size"):
                    lab.run(self.args)
                self.assertNotIn("arm", self.events)
                self.copy.assert_not_called()

    def test_inventory_and_preflight_never_arm(self):
        for inventory in (True, False):
            self.events.clear()
            self.args.inventory = inventory
            self.args.execute = False
            with contextlib.redirect_stdout(io.StringIO()) as output:
                lab.run(self.args)
            self.assertEqual(output.getvalue().splitlines()[:2], ["system firmware: 27.3", "stub firmware: 27.2"])
            self.assertEqual("check-target" in self.events, not inventory)
            self.assertNotIn("arm", self.events)
            self.assertNotIn("deadman-arm600", self.events)
            self.copy.assert_not_called()
            self.restart.assert_not_called()
            self.assert_released()
            self.assertFalse(self.args.out.exists())

    def test_blank_partitions_provide_only_planning_uuids(self):
        for key in ("ESP_uuid", "BOOT_uuid", "ROOT_uuid"):
            self.before[key] = ""
        self.args.inventory = True
        self.args.execute = False
        with contextlib.redirect_stdout(io.StringIO()) as output:
            lab.run(self.args)
        for label in ("ESP", "BOOT", "ROOT"):
            self.assertIn(f"{label}={self.before[label]}", output.getvalue().splitlines())
        self.args.inventory = False
        with self.assertRaisesRegex(ValueError, "filesystem UUID"):
            lab.run(self.args)
        self.copy.assert_not_called()
        self.assert_released()

    def test_no_trial_without_two_measured_firmware_versions(self):
        for key in ("system_firmware", "stub_firmware"):
            for value in (None, "", "unknown", "not-a-version"):
                with self.subTest(key=key, value=value), patch.dict(self.before):
                    if value is None:
                        del self.before[key]
                    else:
                        self.before[key] = value
                    with self.assertRaises((ValueError, lab.hw.BootSafetyRefusal)):
                        lab.run(self.args)
                    self.copy.assert_not_called()
                    self.assertNotIn("deadman-arm600", self.events)
                    self.assert_no_pass()
                    self.assert_released()

    def test_guest_or_returned_system_firmware_drift_cannot_pass(self):
        _, plan = lab.image_plan(self.args.archive, BOARD, self.before["ESP"])
        plan["installed"] = lab.read_install_ids(fields(self.ids), self.before)
        for phase, record in (("guest", self.guest), ("return", self.after)):
            for key in ("system_firmware", "stub_firmware"):
                with self.subTest(phase=phase, key=key), patch.dict(record, {key: "27.4"}):
                    with self.assertRaises(ValueError):
                        lab.validate_guest(fields(self.guest) + self.dmesg, plan, self.before,
                                           self.after, TRIAL, RELEASE)

    def test_colliding_production_partition_refuses(self):
        self.before["ESP"] = self.before["production"]
        with self.assertRaisesRegex(ValueError, "separate"):
            lab.run(self.args)
        self.copy.assert_not_called()
        self.assert_no_pass()
        self.assert_released()

    def test_production_root_must_have_a_separate_measured_identity(self):
        for field, value in (("host_root_uuid", ident(8)), ("host_root_uuid", ident(9)),
                             ("host_root_uuid", ""), ("host_root_type", ""), ("host_root_path", "unknown")):
            with self.subTest(field=field, value=value), patch.dict(self.before, {field: value}):
                with self.assertRaisesRegex(ValueError, "production root"):
                    lab.run(self.args)
                self.copy.assert_not_called()
                self.assert_no_pass()

    def test_production_root_can_be_a_different_mount_layout_from_the_guest(self):
        for layout, source, kind, path in (("mapped", "/dev/mapper/os[/@]", "btrfs", "/@"),
                                           ("plain", "/dev/nvme0n1p6", "ext4", "/")):
            observation = dict(root_source=source, host_root_type=kind, host_root_path=path)
            with self.subTest(layout=layout), patch.dict(self.before, observation), patch.dict(self.after, observation):
                self.args.out = self.root / layout
                lab.run(self.args)
                self.assertTrue((self.args.out / "lab.json").is_file())
                self.events.clear()
                self.wait.reset_mock()

    def test_wrong_boot_or_root_identity_blocks_transfer(self):
        for key in ("BOOT_uuid", "ROOT_uuid"):
            with self.subTest(key=key), patch.dict(self.before, {key: ident(80)}):
                with self.assertRaisesRegex(ValueError, "filesystem"):
                    lab.run(self.args)
                self.copy.assert_not_called()
                self.assert_released()

    def test_unrecognised_or_duplicate_filesystem_refused(self):
        for data in (b"unknown", ext4(8), btrfs(0)):
            self.members["root.img"] = data
            self.archive()
            with self.assertRaises(ValueError):
                lab.image_plan(self.args.archive, BOARD, ident(1))

    def test_dry_preflight_honors_supplied_digest(self):
        self.args.execute = False
        self.args.payload_sha256 = digest(b"other")
        with self.assertRaisesRegex(ValueError, "authenticated"):
            lab.run(self.args)
        self.copy.assert_not_called()
        self.assert_released()

    def test_cannot_arm_a_different_zip(self):
        self.args.payload_sha256 = digest(b"other")
        with self.assertRaisesRegex(ValueError, "authenticated"):
            lab.run(self.args)
        self.copy.assert_not_called()
        self.assert_released()

    def test_install_ids_must_only_refer_to_disposable_partitions(self):
        for key in self.ids:
            with self.subTest(key=key), patch.dict(self.ids, {key: self.before["production"]}):
                with self.assertRaisesRegex(ValueError, "install-ids"):
                    lab.run(self.args)
                self.copy.assert_not_called()
                self.assert_released()

    def test_reused_install_id_or_duplicate_field_blocks_reboot(self):
        for key, value in (("boot_uuid", ident(9)), ("boot_uuid", ident(19)),
                           ("image_esp_serial", self.before["ESP_uuid"])):
            with self.subTest(key=key), patch.dict(self.ids, {key: value}):
                with self.assertRaisesRegex(ValueError, "install-ids"):
                    lab.run(self.args)
                self.copy.assert_not_called()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            lab.read_install_ids(fields(self.ids) + "root_partuuid=" + ident(4), self.before)

    def fixed_ubuntu(self):
        self.fixed = True
        self.args.catalog = self.root / "catalog"
        self.args.catalog_key = self.root / "catalog.pub"
        self.args.models = self.root / "models"
        self.args.models.write_text(json.dumps(dict(supported=["apple,j473"])))
        self.args.metadata = self.root / "installer.json"
        entry = dict(package=self.args.archive.name, layout_kind="ubuntu-btrfs-v1",
                     installation_profile="ubuntu-minimal",
                     aurora_stage1=dict(kind="common-raw-v1", qualified_machines={"j473ap": ["27.2"]}),
                     aurora_stage2=dict(kind="board-file-v1", board_members={"j473ap": "esp/m1n1/boot-j473.bin"}),
                     partitions=[dict(type="EFI", format="fat", source="esp", size="536870912B", volume_id="0x12345678"),
                                 dict(type="Linux", image="boot.img", size=f"{len(ext4(8))}B"), dict(type="Linux", image="root.img")])
        self.args.metadata.write_text(json.dumps(dict(os_list=[entry])))
        artifact = dict(sizeBytes=self.args.archive.stat().st_size, sourceURL=(
            "https://github.com/aurora-silicon/ubuntu-aurora/releases/download/payload-ubuntu-minimal-1/payload.zip"))
        model = dict(deviceIdentifier="apple,j473", status="enabled", installationProfile="ubuntu-minimal",
                     payloadDigest="sha256:" + self.args.payload_sha256, payloadArtifact=artifact,
                     metadataDigest="sha256:" + digest(self.args.metadata.read_bytes()))
        raw = json.dumps(dict(schemaVersion=5, channel="testing", models=[model])).encode()
        self.signature = self.enterContext(patch.object(lab.delivery, "verify_signature", return_value=raw))
        self.after.update(BOOT_uuid=ident(8), ROOT_uuid=ident(9))
        self.guest.update(root_uuid=ident(9))

    def test_ubuntu_preserves_ids_only_with_matching_signed_metadata(self):
        self.fixed_ubuntu()
        lab.run(self.args)
        self.signature.assert_called_once()
        self.assert_released()
        self.assertEqual(json.loads((self.args.out / "lab.json").read_text())["status"], "pass")
        plan = json.loads((self.args.out / "before.json").read_text())["plan"]
        self.assertEqual(plan["fixed_esp_serial"], "1234-5678")
        self.assertEqual(plan["esp_blocks"], 131072)
        self.assertEqual(plan["installed"], dict(BOOT_uuid=ident(8), ROOT_uuid=ident(9)))

    def test_ubuntu_rejects_changed_metadata_or_wrong_esp_before_arming(self):
        self.fixed_ubuntu()
        with patch.dict(self.before, ESP_uuid="CAFE-0001"), self.assertRaisesRegex(ValueError, "serial"):
            lab.run(self.args)
        self.args.metadata.write_text("{}")
        with self.assertRaisesRegex(ValueError, "metadata"):
            lab.run(self.args)
        self.copy.assert_not_called()
        self.assertNotIn("reboot", self.events)
        self.assert_no_pass()

    def test_ubuntu_refuses_an_unexpected_uuid_change_on_return(self):
        self.fixed_ubuntu()
        self.after["ROOT_uuid"] = ident(19)
        with self.assertRaisesRegex(ValueError, "restoration"):
            lab.run(self.args)
        self.assert_no_pass()
        self.assertNotIn(("release", BOARD), self.events)

    def test_missing_guest_uuid_transition_keeps_locks(self):
        self.after["BOOT_uuid"] = self.before["BOOT_uuid"]
        with self.assertRaisesRegex(ValueError, "restoration"):
            lab.run(self.args)
        self.assert_no_pass()
        self.assertNotIn(("release", BOARD), self.events)

    def test_pacing_or_change_of_host_blocks_transfer(self):
        self.pace.side_effect = lab.hw.BootSafetyRefusal("cooldown")
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "cooldown"):
            lab.run(self.args)
        self.pace.side_effect = None
        self.pre["boot_id"] = ident(9)
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "changed"):
            lab.run(self.args)
        self.copy.assert_not_called()
        self.assert_no_pass()
        self.assert_released()

    def test_guest_journal_must_be_complete_clean_and_bound_to_the_same_boot(self):
        _, plan = lab.image_plan(self.args.archive, BOARD, self.before["ESP"])
        plan["installed"] = lab.read_install_ids(fields(self.ids), self.before)
        compact = self.guest["boot_id"].replace("-", "")
        marker = "--- kernel journal " + compact
        log = self.dmesg.replace("--- dmesg", marker)

        def check(body):
            lab.validate_guest(fields(self.guest) + body, plan, self.before, self.after, TRIAL, RELEASE)

        check(log)
        for wrong in (log.replace(compact, self.before["boot_id"].replace("-", "")),
                      log.replace(compact, ""), log.replace("kernel journal", "journal"),
                      log.replace("U-Boot", "other"), log.replace(RELEASE, "other"),
                      marker + "\n--- complete\n", log.removesuffix("--- complete\n"),
                      "--- dmesg\n" + log, log + self.dmesg, log + log):
            with self.subTest(body=wrong), self.assertRaises(ValueError):
                check(wrong)
        for failure in ("Asynchronous SError Interrupt", "Kernel panic", "Oops:",
                        "AURORA_UBOOT_BOOT: fallback", "aurora.qa=test"):
            with self.subTest(failure=failure), self.assertRaises(ValueError):
                check(log.replace("--- complete", failure + "\n--- complete"))

    def test_guest_must_match_this_trial_and_have_clean_kernel_evidence(self):
        _, plan = lab.image_plan(self.args.archive, BOARD, self.before["ESP"])
        plan["installed"] = lab.read_install_ids(fields(self.ids), self.before)

        def check(log):
            lab.validate_guest(log, plan, self.before, self.after, TRIAL, RELEASE)
        check(fields(self.guest) + self.dmesg)
        for key in self.guest:
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(fields(dict(self.guest, **{key: ""})) + self.dmesg)
        command = bytes.fromhex(self.guest["bootargs_hex"])
        for raw in ("ff", "00a", "invalid", command[:-1].hex(), (b"single " + command).hex(),
                    command.replace(ident(9).encode(), ident(19).encode()).hex()):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                check(fields(dict(self.guest, bootargs_hex=raw)) + self.dmesg)
        for change in (dict(root_type="ext4"), dict(root_path="/home"), dict(root_path="/")):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "wrong test system"):
                check(fields(dict(self.guest, **change)) + self.dmesg)
        for field in ("stage1", "stage2"):
            with self.assertRaises(ValueError):
                check(fields(dict(self.guest, **{field: "wrong-version"})) + self.dmesg)
        for suffix in ("Asynchronous SError Interrupt", "Kernel panic", "Oops:",
                       "AURORA_UBOOT_BOOT: fallback"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                check(fields(self.guest) + self.dmesg.replace("--- complete", suffix + "\n--- complete"))
        for log in (fields(self.guest) + self.dmesg.removesuffix("--- complete\n"),
                    fields(self.guest) + "kernel=test\n" + self.dmesg,
                    fields(self.guest) + self.dmesg.replace("U-Boot", "other"),
                    fields(self.guest) + self.dmesg.replace(RELEASE, "other"),
                    fields(dict(self.guest, boot_id=self.before["boot_id"])) + self.dmesg):
            with self.assertRaises(ValueError):
                check(log)

    def test_matching_disk_files_do_not_prove_the_measured_loaders(self):
        _, plan = lab.image_plan(self.args.archive, BOARD, self.before["ESP"])
        plan.update(installed=lab.read_install_ids(fields(self.ids), self.before), menu="limine")
        for i in range(6):
            key = f"measurement{i}"
            for value in (None, "unexpected/" + self.guest[key],
                          self.guest[key].rsplit("/", 1)[0] + "/" + digest(b"other")):
                guest = self.guest.copy()
                guest.pop(key)
                if value:
                    guest[key] = value
                with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, "measurement"):
                    lab.validate_guest(fields(guest) + self.dmesg, plan, self.before, self.after, TRIAL, RELEASE)
        for menu in ("limine", "grub"):
            plan["menu"] = menu
            for changed in (dict(measurement6=self.guest["measurement4"]),
                            dict(measurement5=self.guest["measurement4"]),
                            dict(measurement5="u-boot/efi-image/" + "0" * 64)):
                with self.subTest(menu=menu, changed=changed), self.assertRaisesRegex(ValueError, "measurement"):
                    lab.validate_guest(fields({**self.guest, **changed}) + self.dmesg, plan,
                                       self.before, self.after, TRIAL, RELEASE)

    def test_nested_fedora_requires_repeated_shim_then_distinct_kernel(self):
        _, plain = lab.image_plan(self.args.archive, BOARD, self.before["ESP"])
        direct = (digest(UBOOT), digest(b"menu"), digest(b"kernel"))
        self.assertEqual(lab.check_measurements(self.guest, plain), direct)
        self.assertEqual(lab.check_measurements(self.guest, dict(plain, menu="limine")), direct)
        for path in ("EFI/fedora/shim.efi", "EFI/fedora/shimaa64.efi"):
            self.members["esp/" + path] = b"menu"
        for path in ("EFI/BOOT/grubaa64.efi", "EFI/fedora/grubaa64.efi"):
            self.members["esp/" + path] = b"grub"
        self.archive()
        _, plan = lab.image_plan(self.args.archive, BOARD, self.before["ESP"])
        plan["installed"] = lab.read_install_ids(fields(self.ids), self.before)
        guest = dict(self.guest, measurement5=self.guest["measurement4"], measurement6=self.guest["measurement5"])
        self.assertEqual(lab.check_measurements(guest, plan), (*direct[:2], digest(b"grub"), direct[2]))
        lab.validate_guest(fields(guest) + self.dmesg, plan, self.before, self.after, TRIAL, RELEASE)
        # The repeated shim is a loader observation. The GRUB hash is a file on the verified ESP.
        grub = "u-boot/efi-image/" + digest(b"grub")
        for invalid in (self.guest, dict(guest, measurement5=grub), dict(guest, measurement5=guest["measurement6"]),
                        dict(guest, measurement6=guest["measurement4"]), dict(guest, measurement6=grub),
                        dict(guest, measurement6="stage2/kernel/" + digest(b"kernel")),
                        dict(guest, measurement7=guest["measurement6"])):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "measurement"):
                lab.check_measurements(invalid, plan)
        for invalid in (plain, dict(plain, menu="limine"), dict(plan, menu="limine")):
            with self.assertRaises(ValueError):
                lab.check_measurements(guest, invalid)
        # A consistent set of aliases for a different shim must also fail.
        aliases = {k: digest(b"other") if v == digest(b"menu") else v for k, v in plan["files"].items()}
        with self.assertRaisesRegex(ValueError, "measurement"):
            lab.check_measurements(guest, dict(plan, files=aliases))
        for alias in ("EFI/fedora/shim.efi", "EFI/fedora/shimaa64.efi", "EFI/BOOT/grubaa64.efi",
                      "EFI/fedora/grubaa64.efi"):
            files = dict(plan["files"])
            files[alias] = digest(b"other")
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                lab.check_measurements(guest, dict(plan, files=files))

    def test_measured_menu_differs_even_with_expected_file_on_disk(self):
        self.guest["measurement4"] = "u-boot/efi-image/" + digest(b"installed host menu")
        with self.assertRaisesRegex(ValueError, "measurement"):
            lab.run(self.args)
        self.assert_no_pass()
        self.assert_released()

    def test_execute_without_controller_refuses_before_locking(self):
        argv = ["lab", "--board", BOARD, "--archive", str(self.args.archive), "--execute",
                "--kernel-release", RELEASE, "--out", str(self.args.out)]
        with patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()) as errors:
            with self.assertRaises(SystemExit) as exc:
                lab.main()
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("--deadman", errors.getvalue())
        self.commands.assert_not_called()

    def test_legacy_timer_acknowledgement_refuses_before_marker(self):
        def legacy(command, **kwargs):
            reply = self.simulate_command(command, **kwargs)
            if command[0] == self.args.deadman.resolve() and command[1] == "arm600":
                reply.stdout = reply.stdout.replace("arm600", "arm")
            return reply

        self.commands.side_effect = legacy
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        self.assertIn("deadman-arm600", self.events)
        self.assertIn("deadman-cancel", self.events)
        self.assertNotIn("arm", self.events)
        self.restart.assert_not_called()
        self.assert_released()
        self.assert_no_pass()

    def test_deadman_must_acknowledge_this_trial_before_any_marker(self):
        self.bad_ack = "status"
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        self.assertIn("deadman-cancel", self.events)
        self.assertNotIn("arm", self.events)
        self.restart.assert_not_called()
        self.assert_released()
        self.assert_no_pass()

    def test_controller_expired_during_marker_sync_prevents_reboot(self):
        def expire(host, cmd, **kwargs):
            result = self.simulate_ssh(host, cmd, **kwargs)
            if self.events[-1] == "arm":
                self.controller_active = False
            return result

        self.marker = "armed"
        lab.hw._ssh.side_effect = expire
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        start = self.events.index("arm")
        self.assertEqual(self.events[start:start + 7],
                         ["arm", "deadman-idle", "inventory", "cleanup", "deadman-cancel",
                          "deadman-idle", "preflight"])
        self.assertNotIn("reboot", self.events)
        self.restart.assert_not_called()
        self.assert_released()
        self.assert_no_pass()

    def test_uncertain_disarm_after_marker_sync_keeps_every_reservation(self):
        def lose_ack(host, cmd, **kwargs):
            result = self.simulate_ssh(host, cmd, **kwargs)
            if self.events[-1] == "arm":
                self.bad_ack = "status"
            return result

        self.marker = "armed"
        self.cancel_stuck = True
        lab.hw._ssh.side_effect = lose_ack
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        self.assertEqual(self.events[-6:],
                         ["arm", "deadman-status", "inventory", "cleanup", "deadman-cancel", "deadman-status"])
        self.assertNotIn("reboot", self.events)
        self.restart.assert_not_called()
        self.assertFalse(any(e[0] == "release" for e in self.events))
        self.assert_no_pass()

    def test_old_controller_cannot_authorize_marker(self):
        self.bad_ack = "prepare"
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        self.assertNotIn("arm", self.events)
        self.assertIn("deadman-cancel", self.events)
        self.restart.assert_not_called()
        self.assert_released()
        self.assert_no_pass()

    def test_lost_launch_reply_rolls_back_without_a_reboot(self):
        self.bad_ack = "launch"
        self.marker = "armed"
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        self.assertIn("arm", self.events)
        self.assertIn("cleanup", self.events)
        self.assertIn("deadman-cancel", self.events)
        self.assertNotIn("reboot", self.events)
        self.restart.assert_not_called()
        self.assert_released()
        self.assert_no_pass()

    def test_suspended_after_prepare_cannot_write_marker(self):
        with patch.object(lab.deadman, "elapsed", side_effect=[10, 22]):
            with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "stale prepare"):
                lab.run(self.args)
        self.assertNotIn("arm", self.events)
        self.assertIn("deadman-cancel", self.events)
        self.restart.assert_not_called()
        self.assert_released()
        self.assert_no_pass()

    def test_suspended_after_launch_cannot_reboot(self):
        self.marker = "armed"
        with patch.object(lab.deadman, "elapsed", side_effect=[20, 20, 30, 42]):
            with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "stale launch"):
                lab.run(self.args)
        self.assertIn("deadman-cancel", self.events)
        self.assertIn("cleanup", self.events)
        self.assertNotIn("reboot", self.events)
        self.assert_released()
        self.assert_no_pass()

    def replace_alias(self):
        path = self.root / "locks" / lab.HOSTS[BOARD][-1] / "owner"
        path.write_text(f"{lab.LANE} 12:50 internal SSD first start ffffffffffffffff\n")

    def test_reassigned_alias_after_prestart_stops_esp_write(self):
        def reassign(*args):
            result = self.check_shared(*args)
            self.replace_alias()
            return result
        self.prestart.side_effect = reassign
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "reservation"):
            lab.run(self.args)
        self.assertNotIn("arm", self.events)
        self.assertNotIn("cleanup", self.events)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_reassigned_alias_after_launch_keeps_marker_for_recovery(self):
        self.restart.side_effect = lambda host: self.replace_alias()
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "reservation"):
            lab.run(self.args)
        self.assertIn("arm", self.events)
        self.assertNotIn("reboot", self.events)
        self.assertNotIn("cleanup", self.events)
        self.assertNotIn("deadman-cancel", self.events)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_reassigned_alias_during_poll_stops_further_contact(self):
        def wait(*args, before_poll, **kwargs):
            before_poll()
            self.replace_alias()
            before_poll()
            self.fail("should have stopped polling")
        self.wait.side_effect = wait
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "reservation"):
            lab.run(self.args)
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assertNotIn("deadman-complete", self.events)
        self.assertNotIn("cleanup", self.events)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def lose_alias_on_cleanup(self):
        def ssh(*args, **kwargs):
            reply = self.simulate_ssh(*args, **kwargs)
            if self.events[-1] == "cleanup":
                self.replace_alias()
            return reply
        lab.hw._ssh.side_effect = ssh

    def test_alias_change_during_cleanup_stops_restoration_probe(self):
        self.lose_alias_on_cleanup()
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "reservation"):
            lab.run(self.args)
        self.assertEqual(self.events[-1], "cleanup")
        self.assert_no_pass()

    def test_alias_change_during_rollback_stops_controller_cancel(self):
        self.lose_alias_on_cleanup()
        self.reboot_rc = 1
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "reservation"):
            lab.run(self.args)
        self.assertEqual(self.events[-1], "cleanup")
        self.assertTrue(self.controller_active)
        self.assert_no_pass()

    def test_alias_change_during_recovery_stops_restoration_probe(self):
        self.interrupted()
        self.lose_alias_on_cleanup()
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "reservation"):
            lab.recover(self.args)
        self.assertEqual(self.events[-1], "cleanup")
        self.assertFalse((self.args.out / "recovered.json").exists())
        self.assert_no_pass()

    def test_release_does_not_drop_another_reservation(self):
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "reservation"):
            with lab.locks(BOARD, [], "1234567890abcdef"):
                self.replace_alias()
        self.assertFalse(any(event[0] == "release" for event in self.events))

    def test_busy_controller_or_echo_only_program_cannot_authorize_a_boot(self):
        self.controller_active = True
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        self.copy.assert_not_called()
        self.assertNotIn("deadman-arm600", self.events)
        self.assertNotIn("deadman-cancel", self.events)
        self.assert_released()
        self.assert_no_pass()

    def test_completion_must_actually_leave_recovery_idle(self):
        self.cancel_stuck = True
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        self.assertIn("deadman-complete", self.events)
        self.assertNotIn("cleanup", self.events)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_cancel_must_actually_leave_recovery_idle(self):
        self.interrupted()
        self.cancel_stuck = True
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.recover(self.args)
        self.assertIn("deadman-cancel", self.events)
        self.assertNotIn("cleanup", self.events)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_refused_reboot_cleans_up_and_disarms(self):
        self.reboot_rc = 1
        with self.assertRaisesRegex(RuntimeError, "reboot request refused"):
            lab.run(self.args)
        self.wait.assert_not_called()
        self.assertIn("cleanup", self.events)
        self.assertIn("deadman-cancel", self.events)
        self.assert_no_pass()

    def test_lost_marker_reply_on_changed_boot_keeps_reservations(self):
        def lose_reply(host, cmd, **kwargs):
            result = self.simulate_ssh(host, cmd, **kwargs)
            if self.events[-1] == "arm":
                self.before["boot_id"] = ident(63)
                raise TimeoutError("lost arm reply")
            return result

        lab.hw._ssh.side_effect = lose_reply
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "rollback"):
            lab.run(self.args)
        self.assertEqual(self.events[-2:], ["arm", "inventory"])
        self.restart.assert_not_called()
        self.assert_no_pass()

    def test_refused_reboot_on_changed_root_keeps_reservations(self):
        def change_root(host, cmd, **kwargs):
            result = self.simulate_ssh(host, cmd, **kwargs)
            if self.events[-1] == "reboot":
                self.before["host_root_uuid"] = ident(61)
            return result

        self.reboot_rc = 1
        lab.hw._ssh.side_effect = change_root
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "rollback"):
            lab.run(self.args)
        self.assertEqual(self.events[-2:], ["reboot", "inventory"])
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assert_no_pass()

    def test_rollback_requires_healthy_original_host_before_release(self):
        self.reboot_rc = 1
        self.failed_units = 1
        with self.assertRaisesRegex(ValueError, "restoration"):
            lab.run(self.args)
        self.assertEqual(self.events[-4:], ["cleanup", "deadman-cancel", "deadman-idle", "preflight"])
        self.assert_no_pass()

    def test_lost_reboot_connection_still_needs_confirmed_return(self):
        self.reboot_rc = 255
        self.bad_ack = "complete"
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        self.wait.assert_called_once()
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assert_no_pass()

    def test_clean_log_without_esp_cleanup_cannot_pass(self):
        self.cleanup_record = b""
        with self.assertRaisesRegex(ValueError, "ESP cleanup"):
            lab.run(self.args)
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assert_no_pass()
        self.assertTrue((self.args.out / "guest.log").read_bytes().endswith(b"--- complete\n"))
        self.assertEqual((self.args.out / "esp-clean").read_bytes(), b"")

    def test_log_checksum_covers_original_bytes(self):
        self.dmesg = self.dmesg.replace("(test)\n", "(test)\r\n")
        lab.run(self.args)
        raw = (fields(self.guest) + self.dmesg).encode()
        self.assertEqual((self.args.out / "guest.log").read_bytes(), raw)
        self.assertEqual(json.loads((self.args.out / "lab.json").read_text())["log_sha256"], digest(raw))

    def test_only_a_completed_trial_earns_a_receipt(self):
        lab.run(self.args)
        self.assert_released()
        self.copy.assert_called_once()
        self.assertEqual([c.args[0] for c in self.restart.call_args_list], list(lab.HOSTS[BOARD]))
        self.abnormal.assert_not_called()
        self.wait.assert_called_once()
        self.assertEqual(self.wait.call_args.args, (lab.HOSTS[BOARD][0], ident(5), "installed"))
        self.assertEqual(self.wait.call_args.kwargs["timeout_sec"], 420)
        milestones = ["deadman-arm600", "deadman-status", "prestart", "deadman-prepare", "arm", "deadman-status",
                      "deadman-launch", "reboot",
                      "deadman-complete", "cleanup", "guest", "esp-clean"]
        self.assertEqual([e for e in self.events if e in milestones], milestones)
        self.assertNotIn("deadman-cancel", self.events)
        saved = json.loads((self.args.out / "after.json").read_text())
        self.assertEqual(saved["controller"], dict(
            sha256=digest(self.args.deadman.read_bytes()),
            prepare="prepare j473 1234567890abcdef", launch="launch j473 1234567890abcdef",
            completion="complete j473 1234567890abcdef",
            idle="idle j473 1234567890abcdef"))
        row = json.loads((self.args.out / "lab.json").read_text())
        self.assertEqual(row["status"], "pass")
        self.assertEqual(row["kernel_release"], RELEASE)
        self.assertEqual(row["system_firmware"], "27.3")
        self.assertEqual(row["stub_firmware"], "27.2")
        self.assertEqual(row["stage2"], self.guest["stage2"])
        self.assertEqual(row["root_type"], self.guest["root_type"])
        self.assertEqual(row["root_path"], self.guest["root_path"])
        self.assertEqual(datetime.strptime(row["observed_at"], "%Y-%m-%dT%H:%M:%S%z").isoformat(),
                         row["observed_at"])
        self.assertTrue(row["observed_at"].endswith("+00:00"))
        self.assertEqual(row["stages"], ["stage2", "u-boot", "menu", "kernel"])
        self.assertEqual(row["payload_sha256"], digest(self.args.archive.read_bytes()))
        self.assertEqual(row["boot_sha256"], digest(PAYLOAD))
        self.assertEqual(row["stage1_sha256"], digest((self.args.out / Path(TRIAL).name).read_bytes()))
        self.assertEqual(row["menu_sha256"], digest(b"menu"))
        self.assertEqual(row["log_sha256"], digest((fields(self.guest) + self.dmesg).encode()))
        for flag in ("one_shot", "watchdog", "returned", "internal_ssd"):
            self.assertIs(row[flag], True)

    def test_controller_expired_after_guest_wrote_its_log_cannot_pass(self):
        def recovered_by_reset(*args, **kwargs):
            self.controller_active = False
            return self.state

        self.wait.side_effect = recovered_by_reset
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        self.assertIn("deadman-expired", self.events)
        self.assertNotIn("guest", self.events)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_controller_changed_while_away_cannot_pass(self):
        def changed(*args, **kwargs):
            self.args.deadman.write_text("different")
            return self.state

        self.wait.side_effect = changed
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "deadman"):
            lab.run(self.args)
        self.assertNotIn("deadman-complete", self.events)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_postflight_detects_failed_unit_after_initial_return_poll(self):
        self.failed_units = 1
        with self.assertRaisesRegex(ValueError, "restoration"):
            lab.run(self.args)
        self.assertNotIn("guest", self.events)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_failed_transfer_never_requests_a_reboot(self):
        self.copy.side_effect = OSError("transfer interrupted")
        with self.assertRaisesRegex(OSError, "transfer interrupted"):
            lab.run(self.args)
        self.assertNotIn("arm", self.events)
        self.assertIn("discard-transfer", self.events)
        self.assertNotIn("cleanup", self.events)
        self.restart.assert_not_called()
        self.wait.assert_not_called()
        self.assert_released()
        self.assert_no_pass()

    def test_timeout_reports_abnormal_return_without_guest_access(self):
        self.wait.side_effect = TimeoutError("no return")
        with self.assertRaisesRegex(TimeoutError, "no return"):
            lab.run(self.args)
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assertNotIn("guest", self.events)
        self.assertNotIn("deadman-cancel", self.events)
        self.assertNotIn("deadman-complete", self.events)
        self.assertTrue(self.controller_active)
        self.assertFalse(any(e[0] == "release" for e in self.events))
        self.assert_no_pass()

    def interrupted(self, failure=TimeoutError):
        self.wait.side_effect = failure("interrupted")
        with self.assertRaises(failure):
            lab.run(self.args)
        self.assert_no_pass()
        self.offset = len(self.events)

    def test_recovery_consumes_no_second_boot_or_receipt(self):
        self.interrupted()
        self.after["BOOT_uuid"] = self.before["BOOT_uuid"]  # Interrupted after the root change.
        lab.recover(self.args)
        self.assertEqual(self.events[self.offset:self.offset + 5],
                         ["inventory", "deadman-cancel", "deadman-idle", "cleanup", "preflight"])
        self.assertEqual(self.events.count("arm"), 1)
        self.assertEqual(self.events.count("reboot"), 1)
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assert_released()
        self.assert_no_pass()
        self.assertEqual(json.loads((self.args.out / "recovered.json").read_text())["status"], "recovered-without-pass")

    def test_recovery_after_uncaught_exit_starts_cooldown(self):
        self.interrupted(SystemExit)
        self.abnormal.assert_not_called()
        lab.recover(self.args)
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assert_released()
        self.assert_no_pass()

    def test_recovery_keeps_reservations_with_failed_units(self):
        self.interrupted()
        self.failed_units = 1
        with self.assertRaisesRegex(ValueError, "restoration"):
            lab.recover(self.args)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_recovery_refuses_wrong_reservation_even_for_same_lane(self):
        self.interrupted()
        (self.root / "locks" / BOARD / "owner").write_text(f"{lab.LANE} 12:45 internal SSD first start ffffffffffffffff\n")
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "reservation"):
            lab.recover(self.args)
        self.assertEqual(self.events[self.offset:], [])

    def test_lost_lock_during_reconciliation_stops_before_cancel(self):
        self.interrupted()
        def inventory(*args, **kwargs):
            self.replace_alias()
            return self.after
        with patch.object(lab, "inventory", side_effect=inventory):
            with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "reservation"):
                lab.recover(self.args)
        self.assertEqual(self.events[self.offset:], [])
        self.assertFalse((self.args.out / "recovered.json").exists())
        self.assert_no_pass()

    def test_active_runner_owns_its_own_recovery(self):
        self.interrupted()
        import fcntl
        with (self.args.out / "before.json").open("rb") as journal:
            fcntl.flock(journal, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                lab.recover(self.args)
        self.assertEqual(self.events[self.offset:], [])

    def test_changed_deadman_or_loader_stops_recovery_before_access(self):
        self.interrupted()
        for filename in (self.args.deadman, self.args.out / Path(TRIAL).name):
            with self.subTest(filename=filename):
                contents = filename.read_bytes()
                filename.write_bytes(b"wrong")
                with self.assertRaisesRegex(ValueError, "wrong"):
                    lab.recover(self.args)
                filename.write_bytes(contents)
        self.assertEqual(self.events[self.offset:], [])

    def test_recovery_requires_the_same_filesystem_at_the_production_root(self):
        self.interrupted()
        for field, value in (("host_root_uuid", ident(61)), ("host_root_type", "ext4"),
                             ("host_root_path", "/old")):
            with self.subTest(field=field), patch.dict(self.after, {field: value}):
                with self.assertRaisesRegex(ValueError, "wrong production"):
                    lab.recover(self.args)
        self.assertEqual(set(self.events[self.offset:]), {"inventory"})
        self.assert_no_pass()

    def test_saved_host_without_a_measured_root_cannot_prove_return_or_recovery(self):
        self.interrupted()
        path = self.args.out / "before.json"
        journal = json.loads(path.read_text())
        for key in ("host_root_uuid", "host_root_type", "host_root_path"):
            del journal["before"][key]
        path.write_text(json.dumps(journal))
        with self.assertRaisesRegex(ValueError, "production root"):
            lab.validate_guest(fields(self.guest) + self.dmesg, journal["plan"], journal["before"],
                               self.after, TRIAL, RELEASE)
        with self.assertRaisesRegex(ValueError, "production root"):
            lab.recover(self.args)
        self.assertEqual(self.events[self.offset:], [])
        self.assert_no_pass()

    def test_recovery_needs_original_production_and_disposable_partitions(self):
        self.interrupted()
        for field in ("production", "root_source", "BOOT", "ESP", "ROOT", "ROOT_uuid", "system_firmware"):
            with self.subTest(field=field), patch.dict(self.after, {field: "29.1" if "firmware" in field else ident(67)}):
                with self.assertRaisesRegex(ValueError, "wrong production"):
                    lab.recover(self.args)
        self.assertEqual(set(self.events[self.offset:]), {"inventory"})
        self.assert_no_pass()

    def test_unobserved_host_selection_blocks_trial(self):
        for value in (None, "", "unknown", 0):
            with self.subTest(value=value), patch.dict(self.before, boot_selection_sha256=value):
                with self.assertRaisesRegex(ValueError, "boot selection"):
                    lab.run(self.args)
        self.assertNotIn("arm", self.events)
        self.assert_no_pass()

    def test_changed_host_selection_cannot_disarm_controller(self):
        self.after["boot_selection_sha256"] = digest(b"Another volume\n")
        with self.assertRaisesRegex(ValueError, "production"):
            lab.run(self.args)
        self.assertNotIn("deadman-complete", self.events)
        self.assertNotIn("cleanup", self.events)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_changed_selection_during_recovery_keeps_reservations(self):
        self.interrupted()
        self.after["boot_selection_sha256"] = digest(b"Other\n")
        with self.assertRaisesRegex(ValueError, "boot_selection"):
            lab.recover(self.args)
        self.assertNotIn("deadman-cancel", self.events)
        self.assert_no_pass()

    def test_changed_selinux_state_keeps_locks(self):
        self.restored["selinux"] = "Permissive"
        with self.assertRaisesRegex(ValueError, "restoration"):
            lab.run(self.args)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_wrong_production_root_never_deletes_a_marker(self):
        self.after["root_source"] = "different"
        with self.assertRaisesRegex(ValueError, "production"):
            lab.run(self.args)
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assertNotIn("cleanup", self.events)
        self.assert_no_pass()

    def test_changed_host_cannot_complete_or_remove_the_marker(self):
        for field, value in (("host_root_uuid", ident(61)), ("host_root_type", "ext4"),
                             ("host_root_path", "/old"), ("loader", "different"),
                             ("boot_id", ident(5)), ("boot_id", ident(62))):
            with self.subTest(field=field), patch.dict(self.after, {field: value}):
                self.args.out = self.root / (field + "-" + value.strip("/"))
                # Each interrupted run deliberately leaves its own locks in place.
                self.enterContext(patch.object(lab, "SWARM", self.args.out.with_suffix(".swarm")))
                with self.assertRaisesRegex(ValueError, "production restoration"):
                    lab.run(self.args)
                self.assertNotIn("deadman-complete", self.events)
                self.assertNotIn("cleanup", self.events)
                self.assertNotIn(("release", BOARD), self.events)
                self.assert_no_pass()
                self.events.clear()
                self.controller_active = False
                self.wait.reset_mock()

    def test_unspent_marker_cannot_pass(self):
        self.marker = "armed"
        with self.assertRaisesRegex(ValueError, "restoration"):
            lab.run(self.args)
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assertNotIn("guest", self.events)
        self.assert_no_pass()

    def test_saved_entry_drift_cannot_pass(self):
        self.restored["saved_entry"] = "changed"
        with self.assertRaisesRegex(ValueError, "restoration"):
            lab.run(self.args)
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assert_no_pass()

    def test_changed_return_firmware_keeps_locks_for_review(self):
        self.after["system_firmware"] = "27.4"
        with self.assertRaisesRegex(ValueError, "restoration"):
            lab.run(self.args)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()

    def test_guest_serror_after_kernel_banner_cannot_pass(self):
        self.dmesg += "Asynchronous SError Interrupt\n"
        with self.assertRaisesRegex(ValueError, "failed boot"):
            lab.run(self.args)
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assertIn("SError", (self.args.out / "guest.log").read_text())
        self.assert_no_pass()

    def test_ssh_disconnect_255_before_reboot_sentinel_rolls_back(self):
        self.reboot_rc = 255
        self.reboot_stdout = ""
        with self.assertRaisesRegex(RuntimeError, "reboot request refused"):
            lab.run(self.args)
        self.assertIn("deadman-cancel", self.events)
        self.assertIn("cleanup", self.events)
        self.assertFalse(self.wait.called)
        self.assert_released()
        self.assert_no_pass()

    def test_custom_lab_name_and_missing_swarm_dir_refusal(self):
        self.args.lab = "dj-lab"
        lab.run(self.args)
        row = json.loads((self.args.out / "lab.json").read_text())
        self.assertEqual(row["lab"], "dj-lab")
        with patch.object(lab, "SWARM", None):
            with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "AURORA_SWARM_DIR"):
                lab.swarm_dir()

    def test_non_utf8_kernel_body_decoded_while_header_stays_strict(self):
        raw = b"board=apple,j473\n--- dmesg\nLinux version 7.4.0 \xff\xfe ok\n--- complete\n"
        decoded = lab.decode_guest_log(raw)
        self.assertIn("board=apple,j473", decoded)
        self.assertIn("\ufffd", decoded)
        with self.assertRaises(UnicodeDecodeError):
            lab.decode_guest_log(b"board=\xff\n--- dmesg\nok\n")

    def test_pacing_hosts_includes_board_and_primary_alias(self):
        aliases = lab.pacing_hosts("j316s", "m1pro")
        self.assertEqual(aliases, ("m1pro", "j316s", "m1pro-linux", "j316s-linux"))
        with patch.object(lab.hw, "record_abnormal_return") as rec:
            lab.record_abnormal("m1pro", self.root, board="j316s")
            self.assertEqual([c.args[0] for c in rec.call_args_list], list(aliases))
        with patch.object(lab.hw, "record_restart") as rec:
            lab.record_restarts("j316s", "m1pro")
            self.assertEqual([c.args[0] for c in rec.call_args_list], list(aliases))

    def test_locks_timeout_still_releases_lock_created_before_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            swarm = Path(tmp)
            released = []

            def fake_run(cmd, **kwargs):
                action, name = cmd[2], cmd[3]
                if action == "take":
                    lock_dir = swarm / "locks" / name
                    lock_dir.mkdir(parents=True)
                    (lock_dir / "owner").write_text("TESTLANE 07:00 internal SSD first start 0123456789abcdef\n")
                    if name == lab.HOSTS[BOARD][1]:
                        raise subprocess.TimeoutExpired(cmd, 10)
                elif action == "release":
                    released.append(name)
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with patch.object(lab.subprocess, "run", side_effect=fake_run):
                with self.assertRaises(subprocess.TimeoutExpired):
                    with lab.locks(BOARD, [], "0123456789abcdef", swarm=swarm, lane="TESTLANE"):
                        pass
            self.assertEqual(released, [lab.HOSTS[BOARD][1], lab.HOSTS[BOARD][0]])

    def test_recovery_disarms_deadman_even_when_disposable_uuid_blank_mid_rotation(self):
        self.interrupted()
        self.after["ROOT_uuid"] = ""
        lab.recover(self.args)
        self.assertIn("deadman-cancel", self.events)
        self.assertIn("cleanup", self.events)
        rec = json.loads((self.args.out / "recovered.json").read_text())
        self.assertEqual(rec["status"], "recovered-without-pass")
        self.assertTrue(rec.get("disposable_warnings"))
        self.assert_released()

    def test_refused_reboot_clean_rollback_does_not_charge_abnormal_return(self):
        self.reboot_rc = 255
        self.reboot_stdout = ""
        with self.assertRaisesRegex(RuntimeError, "reboot request refused"):
            lab.run(self.args)
        self.assertFalse(self.abnormal.called)
        self.assert_released()

    def test_reboot_timeout_records_abnormal_return_and_keeps_locks(self):
        def timeout_on_reboot(host, cmd, **kwargs):
            if "systemctl --no-block reboot" in cmd:
                self.events.append("reboot-timeout")
                raise subprocess.TimeoutExpired(["ssh", host], 15)
            return self.simulate_ssh(host, cmd, **kwargs)

        lab.hw._ssh.side_effect = timeout_on_reboot
        with self.assertRaises(subprocess.TimeoutExpired):
            lab.run(self.args)
        self.assertEqual(self.events[-1], "reboot-timeout")
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assertNotIn("cleanup", self.events)
        self.assertNotIn("deadman-cancel", self.events)
        self.assertNotIn(("release", BOARD), self.events)
        self.assert_no_pass()
        # Later recovery reconciles the trial without double-charging abnormal return.
        lab.hw._ssh.side_effect = self.simulate_ssh
        self.marker = "armed"
        lab.recover(self.args)
        self.assertEqual([c.args[0] for c in self.abnormal.call_args_list], list(lab.HOSTS[BOARD]))
        self.assert_released()

    def test_mount_scripts_run_in_private_mount_namespace(self):
        wrapped = lab._private_mount_ns("echo ok")
        self.assertIn("unshare --mount --propagation private", wrapped)
        self.assertIn("echo ok", wrapped)
        with self.assertRaises(ValueError):
            lab._private_mount_ns("FIRSTSTART_UNSHARE")

    def test_observer_rejects_non_uuid_esp(self):
        source = (lab.HERE / "lab-observer.sh").read_text()
        self.assertIn("^[a-f0-9]{8}-([a-f0-9]{4}-){3}[a-f0-9]{12}$", source)
        self.assertIn('sync -f "${receipt%/*}"', source)
        unit = (lab.HERE / "lab-guest.service").read_text()
        self.assertIn("systemd-journald.service", unit)


if __name__ == "__main__":
    unittest.main()
