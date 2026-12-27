# SPDX-License-Identifier: MIT
"""Run the trial marker shell on disposable files, without a host or boot tools."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import lab
else:
    import lab


TRIAL = "m1n1/fs-1234567890abcdef.bin"
DEFAULT = "QA host (production)"
OTHER = "Other"
VOLUMES = f"*1) {DEFAULT}\n 2) {OTHER}"
ARMED = f"armed\n{TRIAL}\n".encode()
SPENT = f"spent\n{TRIAL}\n".encode()

# The only commands on PATH are the file utilities below. Record flush
# requests without syncing a host filesystem. Never consult real boot state.
FIXTURE = r"""
qa_env() { [[ $1 == next_entry ]] && printf '%s' "$next_entry"; return "${grub_status:-0}"; }
qa_saved() {
    # The host helper prints its result after reading the environment.
    local v
    v=$(echo normal; exit "${saved_status:-0}")
    echo "$v"
}
aurora-bless() {
    case "$*" in
        --get-boot) echo "$fixture_current" ;;
        "--next --get-boot") echo "$fixture_next" ;;
        --list-volumes) echo "$fixture_list" ;;
        *) return 2 ;;
    esac
    return "$bless_status"
}
if [[ -n ${no_bless:-} ]]; then unset -f aurora-bless; fi
findmnt() {
    case "$*" in
        "-nro TARGET esp") echo esp ;;
        "-nro SOURCE esp") echo device ;;
        "-nro SOURCE,FSROOT,TARGET")
            echo 'fixture/nvme0n1p7 . host'
            echo 'fixture/nvme0n1p8 . esp'
            echo 'fixture/sda1 . other'
            return "${mount_error:-0}" ;;
        *) return 2 ;;
    esac
}
readlink() {
    case "$2" in
        fixture/esp) echo fixture/nvme0n1p1 ;;
        fixture/boot) echo fixture/nvme0n1p2 ;;
        fixture/root) echo fixture/nvme0n1p3 ;;
        *) return 2 ;;
    esac
    return "${alias_status:-0}"
}
lsblk() {
    case "$*" in
        "-nrpo NAME,PARTUUID")
            printf 'fixture/nvme0n1p1 esp\nfixture/nvme0n1p2 boot\nfixture/nvme0n1p3 root\n'
            echo "${extra_part:-}"
            return "${part_status:-0}" ;;
        "-nrpo NAME,UUID")
            printf 'fixture/nvme0n1p1 serial\nfixture/nvme0n1p2 boot-fs\nfixture/nvme0n1p3 root-fs\n'
            echo "${extra_fs:-}"
            return "${fs_status:-0}" ;;
    esac
    if [[ "$*" == "-nro MOUNTPOINTS fixture/"* ]]; then
        if [[ "$3" == "fixture/${busy:-}" ]]; then echo mounted; fi
        [[ "$3" != "fixture/${unreadable:-}" ]]
        return
    fi
    [[ "$*" == "-ndo PARTUUID device" ]] || return 2
    echo "$fixture_esp"
    return "$lsblk_status"
}
systemctl() {
    [[ "$*" == "--no-block reboot" ]] || return 2
    echo requested >> restarts
}
sync() {
    [[ $# == 2 && $1 == -f && -e $2 ]] || return 2
    printf '%s\n' "$2" >> flushes
    [[ $2 != "$fail_flush" ]]
}
"""


class MarkerShellTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        tools = self.root / "bin"
        tools.mkdir()
        for name in ("awk", "cat", "cmp", "cut", "find", "head", "rm", "sha256sum"):
            (tools / name).symlink_to(shutil.which(name))
        self.env = dict(PATH=str(tools), fixture_current=DEFAULT, fixture_next=DEFAULT,
                        fixture_list=VOLUMES, fixture_esp="production", bless_status="0",
                        next_entry="", fail_flush="", lsblk_status="0")
        self.loader = self.root / "esp" / TRIAL
        self.marker = self.root / "esp/aura-try"
        self.slot = self.root / "esp/m1n1/boot.bin"
        self.source = self.root / "run" / self.loader.name
        self.loader.parent.mkdir(parents=True)
        self.source.parent.mkdir()
        self.slot.write_bytes(b"installed")
        self.source.write_bytes(b"test stub")
        (self.root / "boot-id").write_text("original\n")
        self.pre = dict(boot_id="original", production="production", saved_entry="normal",
                        stage2_slot="m1n1/boot.bin", trial_partitions=["esp", "boot", "root"],
                        trial_uuids=["serial", "boot-fs", "root-fs"], stage2_sha=lab.sha(self.slot.read_bytes()),
                        boot_selection_sha256=lab.sha((DEFAULT + "\n").encode()))
        self.plan = dict(stage1_sha256=lab.sha(self.source.read_bytes()), menu="grub",
                         boot_uuid="bbbbbbbb-2222-3333-4444-555555555555",
                         installed=dict(BOOT_uuid="boot-fs", ROOT_uuid="root-fs"))
        self.enterContext(patch.object(lab.hw, "GRUB_HOST", ""))
        self.enterContext(patch.object(lab.hw, "_ssh", self.local_shell))

    def local_shell(self, host, script, *, timeout=5, check=True):
        self.assertEqual(host, "fixture")
        script = (script.replace("/proc/sys/kernel/random/boot_id", "boot-id")
                  .replace(" == / ]]", " == . ]]")
                  .replace("/dev/disk/by-partuuid/", "fixture/").replace("/dev/nvme", "fixture/nvme")
                  .replace("/boot/efi", "esp").replace("/run/", "run/").replace("/dev/null", "null"))
        self.assertNotRegex(script, r"""(?:^|[\s=<>"'])/""")
        return subprocess.run([shutil.which("bash"), "--noprofile", "--norc", "-c", FIXTURE + script],
                              cwd=self.root, env=self.env, timeout=5, text=True, capture_output=True, check=check)

    def arm(self):
        lab.arm("fixture", self.pre, self.plan, TRIAL)

    def finish(self):
        return lab.finish("fixture", self.pre, self.plan, TRIAL)

    def test_same_disk_grub_marker_even_with_distinct_filesystem_ids(self):
        name = "aurora-boot-" + self.plan["boot_uuid"]
        other = self.root / "other/grub" / name
        other.parent.mkdir(parents=True)
        other.touch()
        for directory in ("host/grub", "host/grub2", "esp/grub"):
            duplicate = self.root / directory / name
            duplicate.parent.mkdir(parents=True)
            duplicate.touch()
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                self.arm()
            self.assertIn("duplicate GRUB Boot marker", caught.exception.stderr)
            self.assertFalse(self.marker.exists() or self.loader.exists())
            duplicate.unlink()
        self.arm()
        duplicate.touch()
        self.assertNotEqual(lab.reboot_trial("fixture", self.pre, self.plan, TRIAL).returncode, 0)
        self.assertFalse((self.root / "restarts").exists())
        self.finish()
        self.assertEqual(lab.mounted_marker_guard({"menu": "limine"}), "")

    def test_refuse_automounted_or_unreadable_volume_before_arming_and_reboot(self):
        for key in ("busy", "unreadable"):
            for part in self.pre["trial_partitions"]:
                with self.subTest(key=key, part=part), patch.dict(self.env, {key: part}):
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.arm()
                    self.assertFalse(self.marker.exists() or self.loader.exists())
                self.marker.unlink(missing_ok=True)
                self.loader.unlink(missing_ok=True)
        self.arm()
        self.env["busy"] = "root"
        self.assertNotEqual(lab.reboot_trial("fixture", self.pre, self.plan, TRIAL).returncode, 0)
        self.assertFalse((self.root / "restarts").exists())
        self.finish()
        self.assertFalse(self.marker.exists() or self.loader.exists())

    def test_stale_or_ambiguous_volumes_block_both_operations(self):
        self.plan["installed"].update(BOOT_uuid="new-boot", ROOT_uuid="new-root")
        changes = [dict(part_status="1"), dict(fs_status="1"), dict(alias_status="1"),
                   dict(mount_error="1"), dict(extra_part="other BOOT"), dict(extra_fs="other ROOT-FS"),
                   dict(extra_fs="other serial"), dict(extra_fs="other new-boot"),
                   dict(extra_fs="other new-root")]
        for change in changes:
            with self.subTest(arm=change), patch.dict(self.env, change):
                with self.assertRaises(subprocess.CalledProcessError):
                    self.arm()
                self.assertFalse(self.marker.exists() or self.loader.exists())
        self.arm()
        for change in changes:
            with self.subTest(reboot=change), patch.dict(self.env, change):
                self.assertNotEqual(lab.reboot_trial("fixture", self.pre, self.plan, TRIAL).returncode, 0)
                self.assertFalse((self.root / "restarts").exists())
        self.finish()

    def test_cleanup_retries_flush_before_removing_loader(self):
        self.arm()
        self.env["fail_flush"] = "esp"
        for _ in range(2):
            with self.assertRaises(subprocess.CalledProcessError):
                self.finish()
            self.assertFalse(self.marker.exists())
            self.assertEqual(self.loader.read_bytes(), b"test stub")
        self.env["fail_flush"] = ""
        self.assertEqual(self.finish(), "")
        self.assertFalse(self.loader.exists())

    def test_cleanup_retries_final_flush_with_both_files_already_removed(self):
        self.arm()
        self.marker.unlink()
        self.loader.unlink()
        self.env["fail_flush"] = "esp"
        with self.assertRaises(subprocess.CalledProcessError):
            self.finish()
        self.assertTrue(self.source.exists())
        self.env["fail_flush"] = ""
        self.assertEqual(self.finish(), "")
        self.assertFalse(self.source.exists())

    def test_cleanup_refuses_changed_boot_selection_or_mounted_esp(self):
        self.arm()
        for marker in (ARMED, SPENT):
            for boot_id, env in (("changed", {}), ("original", dict(fixture_esp="other")),
                                 ("original", dict(lsblk_status="1")),
                                 ("original", dict(fixture_current=OTHER, fixture_next=OTHER,
                                                   fixture_list=f"*1) {OTHER}"))):
                with self.subTest(marker=marker, boot=boot_id, env=env), patch.dict(self.env, env):
                    self.marker.write_bytes(marker)
                    (self.root / "boot-id").write_text(boot_id)
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.finish()
                    self.assertEqual(self.marker.read_bytes(), marker)
                    self.assertEqual(self.loader.read_bytes(), b"test stub")
                    self.assertEqual(self.source.read_bytes(), b"test stub")
        self.assertEqual(self.finish(), "spent")

    def test_recheck_armed_trial_after_controller_confirmation(self):
        self.arm()

        def request():
            return lab.reboot_trial("fixture", self.pre, self.plan, TRIAL).returncode

        for marker, loader, boot, env in (
            (SPENT, b"test stub", "original", {}),
            (ARMED, b"different", "original", {}),
            (ARMED, b"test stub", "changed", {}),
            (ARMED, b"test stub", "original", dict(fixture_esp="other")),
            (ARMED, b"test stub", "original", dict(next_entry="queued")),
            (ARMED, b"test stub", "original", dict(saved_status="1")),
            (ARMED, b"test stub", "original", dict(fixture_next=OTHER)),
        ):
            with self.subTest(marker=marker, loader=loader, boot=boot, env=env), patch.dict(self.env, env):
                self.marker.write_bytes(marker)
                self.loader.write_bytes(loader)
                (self.root / "boot-id").write_text(boot)
                self.assertNotEqual(request(), 0)
                self.assertFalse((self.root / "restarts").exists())
                self.assertEqual(self.marker.read_bytes(), marker)
                self.assertEqual(self.loader.read_bytes(), loader)
        self.assertEqual(request(), 0)
        self.assertEqual((self.root / "restarts").read_text(), "requested\n")

    def test_arm_spend_and_cleanup(self):
        self.arm()
        self.assertEqual(self.marker.read_bytes(), ARMED)
        self.assertEqual(self.loader.read_bytes(), self.source.read_bytes())
        self.marker.write_bytes(SPENT)
        self.assertEqual(self.finish(), "spent")
        self.assertFalse(self.marker.exists() or self.loader.exists() or self.source.exists())
        self.assertEqual(self.slot.read_bytes(), b"installed")
        self.assertEqual((self.root / "flushes").read_text().splitlines(),
                         ["esp/" + TRIAL, "esp/aura-try", "esp", "esp"])
        self.assertEqual(self.finish(), "")

    def test_arm_requires_current_production_esp_and_readable_grub_state(self):
        for env in (dict(fixture_esp="other"), dict(lsblk_status="1"),
                    dict(grub_status="1"), dict(saved_status="1")):
            with self.subTest(env=env), patch.dict(self.env, env):
                with self.assertRaises(subprocess.CalledProcessError):
                    self.arm()
                self.assertFalse(self.marker.exists() or self.loader.exists())
                self.assertEqual(self.source.read_bytes(), b"test stub")
                self.assertFalse((self.root / "flushes").exists())

    def test_refuse_changed_or_unreadable_boot_selection_before_writing(self):
        for override in (
            dict(fixture_current=OTHER, fixture_next=OTHER, fixture_list=f"*1) {OTHER}"),
            dict(fixture_next=OTHER), dict(fixture_current="", fixture_next=""),
            dict(bless_status="1"), dict(no_bless="1"), dict(next_entry="pending"),
            dict(fixture_list=f"*1) {DEFAULT}\n 2) {DEFAULT}"),
            dict(fixture_list=f" 1) {DEFAULT}\n 2) {OTHER}"),
            dict(fixture_list=f" 1) {DEFAULT}\n*2) {OTHER}"),
        ):
            with self.subTest(override=override), patch.dict(self.env, override):
                with self.assertRaises(subprocess.CalledProcessError):
                    self.arm()
                self.assertFalse(self.marker.exists() or self.loader.exists())

    def test_no_boot_target_message_is_not_a_volume(self):
        message = "No boot target set"
        self.env.update(fixture_current=message, fixture_next=message, fixture_list=f"*1) {message}")
        self.pre["boot_selection_sha256"] = lab.sha((message + "\n").encode())
        with self.assertRaises(subprocess.CalledProcessError):
            self.arm()
        self.assertFalse(self.marker.exists() or self.loader.exists())

    def test_arm_never_overwrites_an_occupied_path(self):
        for path in (self.marker, self.loader):
            with self.subTest(path=path):
                path.write_bytes(b"another trial")
                with self.assertRaises(subprocess.CalledProcessError):
                    self.arm()
                self.assertEqual(path.read_bytes(), b"another trial")
                path.unlink()
                self.assertFalse(self.marker.exists() or self.loader.exists())

    def test_arm_rechecks_both_loaders_and_the_boot_id(self):
        for path in (self.slot, self.source, self.root / "boot-id"):
            with self.subTest(path=path):
                original = path.read_bytes()
                path.write_bytes(b"changed")
                with self.assertRaises(subprocess.CalledProcessError):
                    self.arm()
                self.assertFalse(self.marker.exists() or self.loader.exists())
                path.write_bytes(original)

    def test_failed_loader_flush_never_arms(self):
        self.env["fail_flush"] = "esp/" + TRIAL
        with self.assertRaises(subprocess.CalledProcessError):
            self.arm()
        self.assertTrue(self.loader.is_file())
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.finish(), "")
        self.assertFalse(self.loader.exists())

    def test_failed_marker_flush_allows_only_unspent_cleanup(self):
        self.env["fail_flush"] = "esp/aura-try"
        with self.assertRaises(subprocess.CalledProcessError):
            self.arm()
        self.assertEqual(self.marker.read_bytes(), ARMED)
        self.assertEqual(self.finish(), "armed")
        self.assertFalse(self.marker.exists() or self.loader.exists())

    def test_missing_marker_cannot_report_consumption(self):
        self.arm()
        self.marker.unlink()
        self.assertEqual(self.finish(), "")
        self.assertFalse(self.loader.exists())

    def test_malformed_or_foreign_marker_keeps_both_files(self):
        self.arm()
        for data in (b"spent\nm1n1/other.bin\n", SPENT.rstrip(), SPENT + b"extra\n",
                     SPENT.replace(b"\n", b"\r\n"), SPENT.replace(b"spent", b"unknown")):
            with self.subTest(data=data):
                self.marker.write_bytes(data)
                with self.assertRaises(subprocess.CalledProcessError):
                    self.finish()
                self.assertEqual(self.marker.read_bytes(), data)
                self.assertEqual(self.loader.read_bytes(), b"test stub")

    def test_spent_marker_requires_the_same_loader(self):
        self.arm()
        self.marker.write_bytes(SPENT)
        self.loader.write_bytes(b"changed")
        with self.assertRaises(subprocess.CalledProcessError):
            self.finish()
        self.assertEqual(self.loader.read_bytes(), b"changed")
        self.assertEqual(self.marker.read_bytes(), SPENT)
        self.loader.unlink()
        with self.assertRaises(subprocess.CalledProcessError):
            self.finish()
        self.assertEqual(self.marker.read_bytes(), SPENT)


if __name__ == "__main__":
    unittest.main()
