# SPDX-License-Identifier: MIT
"""The provisioner can only stage ordinary files in a fresh directory."""

from contextlib import nullcontext
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

if __package__:
    from . import lab, lab_stage, trial
    from .test_lab import BOARD, PAYLOAD, TEMPLATE, btrfs, digest, ext4, ident
else:
    import lab, lab_stage, trial
    from test_lab import BOARD, PAYLOAD, TEMPLATE, btrfs, digest, ext4, ident


class StageTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.archive = root / "payload.zip"
        self.metadata = root / "installer-data.json"
        self.out = root / "provision"
        self.esp, self.boot, self.root = ident(1), ident(2), ident(3)
        self.members = {"esp/aurora/stage1.bin": TEMPLATE, "esp/m1n1/boot-j473.bin": PAYLOAD,
                        "esp/m1n1/boot-j615.bin": b"other", "esp/" + lab.EFI: b"menu",
                        "esp/EFI/BOOT/grub.cfg": b"default", "boot.img": ext4(8).ljust(4096, b"\0"),
                        "root.img": btrfs(9).ljust(2 << 20, b"\0")}
        self.ids = dict(kind="install-ids-v1", esp_serial="1234-5678", boot_uuid=ident(8), root_uuid=ident(9))
        self.profile = "arch-minimal"
        self.entry = dict(package=self.archive.name, installation_profile=self.profile, aurora_install_ids=self.ids,
                          partitions=[dict(type="EFI", source="esp", format="fat", size="524288000B"),
                                      dict(image="boot.img", size="4096B"), dict(image="root.img")],
                          aurora_stage1=dict(kind="common-raw-v1", qualified_machines={"j473ap": ["27.2"]}),
                          aurora_stage2=dict(kind="board-file-v1", board_members={"j473ap": "esp/m1n1/boot-j473.bin"}))
        self.disk = self.enterContext(patch.object(lab_stage.shutil, "disk_usage"))
        self.disk.return_value.free = 128 << 30
        self.launch = subprocess.Popen
        self.enterContext(patch.object(lab_stage.subprocess, "Popen", side_effect=AssertionError("unexpected process")))

    def test_read_return_files_from_the_same_unmounted_trial(self):
        after = dict(ESP=self.esp, BOOT=self.boot, ROOT=self.root, ROOT_uuid=ident(9),
                     boot_id=ident(4), production=ident(5), boot_selection_sha256=digest(b"Host\n"))
        self.out.mkdir()
        tools = self.out / "bin"
        tools.mkdir()
        # No external disk or firmware tools available to this shell.
        for cmd in ("base64", "sha256sum", "stat", "cut"):
            (tools / cmd).symlink_to(shutil.which(cmd))
        note = self.out / "etc/aurora-firststart/esp-clean"
        note.parent.mkdir(parents=True)
        note.touch(mode=0o600)
        note.write_bytes(b"cleanup bytes\n")
        guest = self.out / "first-start.log"
        guest.write_bytes(b"test\r\nlog\n")
        prelude = r"""
aurora-bless() {
    if [[ "$1" = --list-volumes ]]; then echo '*1) Host'; else echo Host; fi
}
cat() { [[ "$1" = /proc/sys/kernel/random/boot_id ]] && echo "$boot"; }
lsblk() {
    case "$2" in
        PARTUUID) echo "$production" ;;
        MOUNTPOINTS) echo "$mounted" ;;
        FSTYPE) echo btrfs ;;
        *) exit 20 ;;
    esac
}
findmnt() {
    case "$2" in
        TARGET) echo /boot/efi ;;
        SOURCE) echo /dev/fake ;;
        UUID) echo "$uuid" ;;
        FSROOT) echo /root ;;
        *) exit 21 ;;
    esac
}
mktemp() { echo "$PWD"; }
mount() {
    case "$2" in
        btrfs) [[ "$4" = ro,nosuid,nodev,noexec,nologreplay,subvol=root ]] ;;
        vfat) [[ "$4" = ro,nosuid,nodev,noexec ]] ;;
        ext4) [[ "$4" = ro,noload,nosuid,nodev,noexec ]] ;;
        *) exit 22 ;;
    esac
}
mountpoint() { return 1; }
umount() { :; }
rmdir() { :; }
unshare() { source /dev/stdin; }
stat() {
    if [[ "$2" = '%u:%g:%a:%h' ]]; then
        command stat -c '0:0:%a:%h' "$3"
    else
        command stat "$@"
    fi
}
"""
        env = dict(PATH=str(tools), boot=after["boot_id"], production=after["production"],
                   mounted="", uuid=after["ROOT_uuid"])

        def target(host, script):
            with patch.object(subprocess, "Popen", self.launch):
                return subprocess.run(["/bin/bash", "-s"], input=prelude + script, env=env, cwd=self.out,
                                      capture_output=True, check=True, timeout=5, text=True)

        with patch.object(lab.hw, "_ssh", side_effect=target):
            self.assertEqual(lab.read_guest("fixture", after, {"fixed_esp_serial": True}), guest.read_bytes())
            self.assertEqual(lab.read_cleanup("fixture", after), note.read_bytes())
            for key in ("boot", "production", "mounted", "uuid"):
                with self.subTest(changed=key), patch.dict(env, {key: "changed"}):
                    with self.assertRaises(subprocess.CalledProcessError):
                        lab.read_cleanup("fixture", after)
            pending = note.with_suffix(".pending")
            pending.touch()
            with self.assertRaises(subprocess.CalledProcessError):
                lab.read_cleanup("fixture", after)
            pending.unlink()
            note.write_bytes(b"x" * 256)
            with self.assertRaises(subprocess.CalledProcessError):
                lab.read_cleanup("fixture", after)

    def prepare(self, *, digest_override=None, metadata_override=None):
        with zipfile.ZipFile(self.archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for name, contents in self.members.items():
                z.writestr(name, contents)
        self.metadata.write_text(json.dumps({"os_list": [self.entry]}))
        lab_stage.stage(self.archive, digest_override or digest(self.archive.read_bytes()), BOARD,
                        self.esp, self.boot, self.root, self.metadata,
                        metadata_override or digest(self.metadata.read_bytes()), self.out, profile=self.profile)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "requires offline systemd")
    def test_disposable_guest_preflight(self):
        self.profile = self.entry["installation_profile"] = "fedora-kde"
        self.prepare()
        ids = json.loads((self.out / "provision.json").read_text())["install_ids"]
        before = dict(ESP=self.esp, BOOT=self.boot, ROOT=self.root, ESP_uuid=ids["esp_serial"],
                      BOOT_uuid=ident(8), ROOT_uuid=ident(9))
        _, plan = lab.image_plan(self.archive, BOARD, self.esp)
        lab.installer_ids(json.loads(self.metadata.read_bytes()), self.archive, plan)
        # The only executable files available to this shell are read-only utilities.
        # Use the real systemd tools exclusively on our private offline root.
        tools = self.out / "bin"
        tools.mkdir()
        for cmd in "awk cat cmp cut find head readlink sha256sum stat sed".split():
            (tools / cmd).symlink_to(shutil.which(cmd))
        (self.out / self.boot).symlink_to("boot.img")
        prelude = r"""
mktemp() { echo "$PWD"; }
stat() {
    if [[ "$2" = '%u:%g:%a:%h' ]]; then
        # Only ownership differs on the unprivileged staging tree.
        command stat -c '0:0:%a:%h' "$3"
    else
        command stat "$@"
    fi
}
rmdir() { :; }
mountpoint() { return 1; }
unshare() { source /dev/stdin; }
mount() {
    case "$2" in
        vfat) m="$PWD/esp" ;;
        btrfs) m="$PWD/guest-overlay" ;;
        *) exit 1 ;;
    esac
}
umount() { :; }
lsblk() { if [[ "$2" = FSTYPE ]]; then echo btrfs; fi; }
findmnt() {
    case "$2" in
        SOURCE,FSROOT,TARGET) echo "/dev/nvme0n1p1 / $PWD/host-esp" ;;
        UUID) echo "$root_uuid" ;;
        *) echo /root ;;
    esac
}
systemd-analyze() { [[ "$1" = "--root=$PWD/guest-overlay" && "$2" = cat-config ]] && "$analyze" "$@"; }
"""

        def target(host, script, **kwargs):
            cmd = prelude + script.replace("/dev/disk/by-partuuid/", "$PWD/").replace("/boot/efi", "$PWD/host-esp")
            env = dict(PATH=str(tools), analyze=shutil.which("systemd-analyze"))
            with patch.object(subprocess, "Popen", self.launch):
                return subprocess.run(["/bin/bash", "-c", cmd], env=env, cwd=self.out, capture_output=True,
                                      check=True, timeout=5, text=True)

        self.enterContext(patch.object(lab.hw, "_ssh", side_effect=target))
        guest = self.out / "guest-overlay"
        units = guest / "etc/systemd/system"
        units.mkdir(parents=True)
        # Fedora's generic service defaults coexist with a dedicated observer.
        generic = guest / "usr/lib/systemd/system/service.d/10-timeout.conf"
        generic.parent.mkdir(parents=True)
        generic.write_text("[Service]\nTimeoutStopFailureMode=abort\n")
        lab.check_target("fixture", before, plan)
        self.assertEqual(plan["installed"], dict(BOOT_uuid=ids["boot_uuid"], ROOT_uuid=ids["root_uuid"]))
        final = guest / "etc/aurora-firststart/esp-clean"
        final.touch()
        with self.assertRaises(subprocess.CalledProcessError):
            lab.check_target("fixture", before, plan)
        final.unlink()
        final.symlink_to("missing")
        with self.assertRaises(subprocess.CalledProcessError):
            lab.check_target("fixture", before, plan)
        final.unlink()
        record = final.with_suffix(".pending")
        for bad in ("missing", "link", "alias", "mode", "stale"):
            with self.subTest(record=bad):
                record.unlink()
                if bad == "link":
                    record.symlink_to("payload.sha256")
                elif bad == "alias":
                    record.hardlink_to(record.with_name("payload.sha256"))
                elif bad == "mode":
                    record.touch()
                    record.chmod(0o644)
                elif bad == "stale":
                    record.touch(mode=0o600)
                    record.write_bytes(b"old")
                with self.assertRaises(subprocess.CalledProcessError):
                    lab.check_target("fixture", before, plan)
                record.unlink(missing_ok=True)
                record.touch(mode=0o600)
        config = self.out / "esp/aurora/install-ids"
        original = config.read_text()
        other = "4321-8765" if ids["esp_serial"] != "4321-8765" else "9876-5432"
        config.write_text(original.replace("image_esp_serial=1234-5678", "image_esp_serial=" + other))
        with self.subTest("stale ESP serial"), self.assertRaisesRegex(ValueError, "install-ids"):
            lab.check_target("fixture", before, plan)
        config.write_bytes(original.replace("\n", "\r\n").encode())
        with self.subTest("CRLF install-ids"), self.assertRaises(subprocess.CalledProcessError):
            lab.check_target("fixture", before, plan)
        config.write_text(original)
        (tools / "find").unlink()
        with self.subTest("ESP scan failed"), self.assertRaises(subprocess.CalledProcessError):
            lab.check_target("fixture", before, plan)
        (tools / "find").symlink_to(shutil.which("find"))
        # Even an intact vendor service is unusable if its dependency is masked.
        dependency = units / "sysinit.target.wants/lab-guest.service"
        dependency.parent.mkdir()
        dependency.symlink_to("/dev/null")
        with self.subTest("masked dependency"), self.assertRaises(subprocess.CalledProcessError):
            lab.check_target("fixture", before, plan)
        dependency.unlink()
        unit = units / "lab-guest.service"
        unit.symlink_to("/dev/null")
        with self.subTest("masked"), self.assertRaises(subprocess.CalledProcessError):
            lab.check_target("fixture", before, plan)
        unit.unlink()
        unit.write_text("[Service]\nExecStart=/bin/true\n")
        with self.subTest("replaced"), self.assertRaises(subprocess.CalledProcessError):
            lab.check_target("fixture", before, plan)
        unit.unlink()
        override = units / "lab-guest.service.d/override.conf"
        override.parent.mkdir()
        override.write_text("[Unit]\nSuccessAction=none\n")
        with self.subTest("reboot disabled"), self.assertRaises(subprocess.CalledProcessError):
            lab.check_target("fixture", before, plan)
        override.unlink()
        store = guest / "nix/store/units"
        store.parent.mkdir(parents=True)
        units.rename(store)
        units.symlink_to("/nix/store/units")
        lab.check_target("fixture", before, plan)
        inherited = store / "lab-.service.d/reboot.conf"
        inherited.parent.mkdir()
        inherited.write_text("[Unit]\nSuccessAction=none\n")
        with self.subTest("inherited override"), self.assertRaises(subprocess.CalledProcessError):
            lab.check_target("fixture", before, plan)
        inherited.unlink()
        observer = guest / "etc/aurora-firststart/observe"
        observer.rename(observer.with_name("saved"))
        observer.symlink_to("saved")
        with self.subTest("linked observer"), self.assertRaises(subprocess.CalledProcessError):
            lab.check_target("fixture", before, plan)

    def test_board_and_installer_files_are_consistent(self):
        self.prepare()
        plan = json.loads((self.out / "provision.json").read_text())
        self.assertEqual(plan["scope"], "offline-provisioning")
        self.assertEqual(plan["esp_blocks"], 128000)
        self.assertEqual(plan["stage1_sha256"], digest((self.out / "configured-stage1.bin").read_bytes()))
        self.assertEqual(plan["payload_sha256"], digest(self.archive.read_bytes()))
        self.assertEqual(plan["metadata_sha256"], digest(self.metadata.read_bytes()))
        self.assertEqual(plan["menu"], "grub")
        self.assertEqual((self.out / "esp" / "omarchy/install.conf").read_text(), lab.INSTALL_CONF)
        self.assertEqual((self.out / "esp" / "m1n1/boot.bin").read_bytes(), self.members["esp/m1n1/boot-j473.bin"])
        self.assertFalse((self.out / "esp" / "m1n1/boot-j615.bin").exists())
        for name in ("root.img", "boot.img"):
            self.assertEqual((self.out / name).read_bytes(), self.members[name])
            self.assertEqual(plan[name.replace(".", "_") + "_sha256"], digest(self.members[name]))
        text = (self.out / "esp/aurora/install-ids").read_text()
        self.assertEqual(lab.parse(text), plan["install_ids"])
        before = dict(ESP_uuid=plan["install_ids"]["esp_serial"], BOOT=self.boot, ROOT=self.root,
                      BOOT_uuid=ident(8), ROOT_uuid=ident(9))
        transition = lab.read_install_ids(text, before)
        self.assertNotEqual(transition["BOOT_uuid"], before["BOOT_uuid"])
        self.assertNotEqual(transition["ROOT_uuid"], before["ROOT_uuid"])
        self.assertTrue((self.out / "guest-overlay/etc/aurora-firststart/observe").is_file())
        self.assertFalse((self.out / "esp/aura-try").exists())
        self.assertFalse((self.out / "lab.json").exists())

    def test_rehearse_staged_trial_with_guest_ids_and_detect_image_drift(self):
        self.prepare()
        args = self.out, self.archive, self.metadata, BOARD, 128000
        staged = trial.staged_esp(*args)
        self.assertEqual((staged.partuuid, staged.boot_partuuid), (self.esp, self.boot))
        self.assertEqual(staged.files, {
            str(p.relative_to(staged.path)): digest(p.read_bytes())
            for p in staged.path.rglob("*") if p.is_file()
        })
        # Model only the GPT and FAT fields being checked here.
        disk = self.out / "disk"
        serial = int(staged.serial.replace("-", ""), 16).to_bytes(4, "little")
        with disk.open("wb") as f:
            f.seek(8192 + 256 + 16)
            f.write(trial.UUID(self.boot).bytes_le)
            f.seek(3 * 4096 + 67)
            f.write(serial)
        meta = dict(esp_first_lba=3, boot_img_sha256=staged.boot_sha256, esp_files_sha256=staged.files)
        trial.check_staged_disk(disk, meta, staged, staged.stage1)
        for offset, field in [(8192 + 256 + 16, "partition"), (3 * 4096 + 67, "serial")]:
            with disk.open("r+b") as f:
                f.seek(offset)
                f.write(bytes([disk.read_bytes()[offset] ^ 1]))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                trial.check_staged_disk(disk, meta, staged, staged.stage1)
        for path in [self.out / "boot.img", self.out / "configured-stage1.bin",
                     self.out / "esp/aurora/install-ids", self.metadata]:
            raw = path.read_bytes()
            path.write_bytes(raw + b"changed")
            with self.subTest(file=path), self.assertRaises(ValueError):
                trial.staged_esp(*args)
            path.write_bytes(raw)
        install = self.out / "esp/aurora/install-ids"
        install.write_bytes(install.read_bytes().replace(b"\n", b"\r\n"))
        with self.assertRaisesRegex(ValueError, "install-ids"):
            trial.staged_esp(*args)
        with self.assertRaisesRegex(ValueError, "installer"):
            trial.staged_esp(*args[:-1], 131072)
        (staged.path / "unexpected.efi").touch()
        with self.assertRaisesRegex(ValueError, "trial ESP"):
            trial.chain.menu.build_disk(self.out, self.out, esp_partuuid=self.esp,
                                        host_partuuid=ident(5), staged=staged)

    def test_fixed_rehearsal_uses_installer_serial(self):
        self.fixed_layout()
        self.prepare()
        staged = trial.staged_esp(self.out, self.archive, self.metadata, BOARD, 131072)
        self.assertEqual(staged.serial, "ABCD-1234")
        self.assertEqual(staged.boot_partuuid, self.boot)
        self.assertNotIn("aurora/install-ids", staged.files)

    def test_fixed_rehearsal_requires_reserved_boot_and_root(self):
        self.fixed_layout()
        self.prepare()
        saved = self.out / "provision.json"
        original = json.loads(saved.read_bytes())
        for key in ("boot_partuuid", "root_partuuid"):
            for value in (None, "", self.esp, ident(8), original["root_partuuid" if key == "boot_partuuid" else "boot_partuuid"]):
                with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, "partition IDs"):
                    saved.write_text(json.dumps({**original, key: value}))
                    trial.staged_esp(self.out, self.archive, self.metadata, BOARD, 131072)

    def test_reserved_slots_check_unchanged_and_rotated_ids_before_copy(self):
        self.prepare()
        plan = json.loads((self.out / "provision.json").read_bytes())
        self.check_slots(plan)

    def test_reserved_slots_require_fixed_boot_and_root(self):
        self.fixed_layout()
        self.prepare()
        plan = json.loads((self.out / "provision.json").read_bytes())
        self.check_slots(plan)

    def test_plan_inventory_rechecks_before_releasing_reservation(self):
        self.fixed_layout()
        self.prepare()
        args = SimpleNamespace(board=BOARD, inventory=True, provision=self.out, swarm_dir=self.out)
        plan = json.loads((self.out / "provision.json").read_bytes())
        before, devices = self.blank_inventory(plan)
        listing = SimpleNamespace(stdout=json.dumps({"blockdevices": devices}))
        self.enterContext(patch.object(lab, "locks", return_value=nullcontext("fixture")))
        reservations = self.enterContext(patch.object(lab, "require_locks"))
        self.enterContext(patch.object(lab.hw, "check_pacing"))
        inventory = self.enterContext(patch.object(lab, "inventory"))
        ssh = self.enterContext(patch.object(lab.hw, "_ssh", side_effect=[listing, None]))
        inventory.side_effect = [before, dict(before, BOOT=ident(44))]
        with self.assertRaisesRegex(lab.hw.BootSafetyRefusal, "inventory changed"):
            lab.run(args)
        self.assertEqual(inventory.call_count, 2)
        self.assertEqual(ssh.call_count, 2)
        ssh.assert_called_with("fixture", lab.mounted_marker_guard(plan))
        self.assertEqual(reservations.call_count, 4)
        self.assertEqual(reservations.call_args.args[0], lab.HOSTS[BOARD])
        self.assertEqual(len(set(map(str, reservations.call_args_list))), 1)

    def blank_inventory(self, plan):
        before = dict(ESP=self.esp, BOOT=self.boot, ROOT=self.root, ESP_uuid="", BOOT_uuid="", ROOT_uuid="",
                      esp_bytes=str(plan["esp_blocks"] * 4096))
        roles = ["ESP", "BOOT", "ROOT"]
        sizes = [int(before["esp_bytes"]), *[plan["sizes"][name] for name in ("boot.img", "root.img")]]
        devices = [dict(name=f"/dev/nvme0n1p{i}", partlabel="QA-FIRSTSTART-" + role, partuuid=before[role],
                        size=size, uuid=None, mountpoints=[None], fstype=None)
                   for i, (role, size) in enumerate(zip(roles, sizes), start=4)]
        return before, devices

    def check_slots(self, plan):
        before, devices = self.blank_inventory(plan)
        external = dict(name="/dev/sda1", uuid=None, partuuid=None, partlabel="spare")
        lab.check_blank_slots(BOARD, before, plan, devices + [external])
        proposed = {plan["boot_uuid"], plan["root_uuid"]}
        ids = plan["install_ids"]
        if ids is None:
            proposed.add(plan["fixed_esp_serial"])
        else:
            proposed.update(ids[k] for k in ("esp_serial", "boot_uuid", "root_uuid"))
        for value in proposed:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "already present"):
                lab.check_blank_slots(BOARD, before, plan, devices + [dict(external, uuid=value.swapcase())])
        for row in devices:
            for key, value in [("name", "/dev/sdb1"), ("partuuid", ident(41)), ("uuid", ident(42)),
                               ("fstype", "btrfs"), ("mountpoints", None), ("mountpoints", ["/media"]),
                               ("size", row["size"] - 4096), ("partlabel", "missing")]:
                with self.subTest(key=key), patch.dict(row, {key: value}), self.assertRaises(ValueError):
                    lab.check_blank_slots(BOARD, before, plan, devices)
            with self.assertRaises(ValueError):
                lab.check_blank_slots(BOARD, before, plan, devices + [dict(external, partuuid=row["partuuid"])])
        with self.assertRaises(ValueError):
            lab.check_blank_slots("j615", before, plan, devices)
        with self.assertRaises(ValueError):
            lab.check_blank_slots(BOARD, dict(before, BOOT_uuid=ident(66)), plan, devices)

    def fixed_layout(self):
        del self.entry["aurora_install_ids"]
        self.profile = "ubuntu-minimal"
        self.entry.update(installation_profile=self.profile, layout_kind="ubuntu-btrfs-v1", partitions=[
            dict(type="EFI", source="esp", format="fat", size="536870912B", volume_id="0xABCD1234"),
            dict(type="Linux", image="boot.img", size="4096B"), dict(type="Linux", image="root.img")])

    def test_ubuntu_without_install_ids_keeps_image_serial_and_uuids(self):
        self.fixed_layout()
        self.prepare()
        plan = json.loads((self.out / "provision.json").read_text())
        self.assertIsNone(plan["install_ids"])
        self.assertEqual(plan["fixed_esp_serial"], "ABCD-1234")
        self.assertEqual((plan["boot_uuid"], plan["root_uuid"]), (ident(8), ident(9)))
        self.assertFalse((self.out / "esp/aurora/install-ids").exists())
        self.assertEqual((self.out / "esp/omarchy/install.conf").read_text().splitlines(),
                         ["format=1", "encrypt=0", "lane=testing"])

    def test_missing_ids_never_fall_back_from_a_different_layout(self):
        self.fixed_layout()
        for data, key, value in ((self.entry, "layout_kind", "debian-btrfs-v1"),
                                 (self.entry, "installation_profile", "debian-minimal"),
                                 (self.entry, "aurora_install_ids", None),
                                 (self.entry, "aurora_install_ids", {}),
                                 (self.entry["partitions"][0], "volume_id", "0x00000000"),
                                 (self.entry["partitions"][0], "volume_id", "0x123xyz"),
                                 (self.entry["partitions"][1], "image", "root.img")):
            with self.subTest(key=key), patch.dict(data, {key: value}), self.assertRaises(ValueError):
                self.prepare()
            self.assertFalse(self.out.exists())

    def test_reject_boot_partition_size_different_from_the_image(self):
        self.entry["partitions"][1]["size"] = "8192B"
        with self.assertRaisesRegex(ValueError, "Boot size"):
            self.prepare()
        self.assertFalse(self.out.exists())

    def test_refuse_wrong_catalog_or_metadata(self):
        for overrides in (dict(digest_override=digest(b"wrong")), dict(metadata_override=digest(b"wrong"))):
            with self.subTest(**overrides), self.assertRaisesRegex(ValueError, "catalog"):
                self.prepare(**overrides)
        self.assertFalse(self.out.exists())

    def test_metadata_must_match_catalog_profile_before_staging(self):
        for profile in ("omarchy-hyprland", None):
            with self.subTest(profile=profile), patch.dict(self.entry, installation_profile=profile):
                with self.assertRaisesRegex(ValueError, "metadata profile"):
                    self.prepare()
                self.assertFalse(self.out.exists())
        with patch.object(self, "entry", None), self.assertRaisesRegex(ValueError, "metadata profile"):
            self.prepare()
        self.assertFalse(self.out.exists())
        self.fixed_layout()
        self.profile = "ubuntu-gnome"
        with self.assertRaisesRegex(ValueError, "metadata profile"):
            self.prepare()
        self.assertFalse(self.out.exists())

    def test_unchanged_on_low_disk_or_existing_output(self):
        self.disk.return_value.free = 16 << 30
        with self.assertRaisesRegex(ValueError, "free space"):
            self.prepare()
        self.assertFalse(self.out.exists())
        self.disk.return_value.free = 128 << 30
        self.out.mkdir()
        with self.assertRaises(FileExistsError):
            self.prepare()
        self.assertEqual(list(self.out.iterdir()), [])

    def test_reject_duplicate_gpt_ids_and_image_id_reuse(self):
        for wrong in (self.esp, self.root, ident(9), ident(0), "../other"):
            self.boot = wrong
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                self.prepare()
            self.assertFalse(self.out.exists())

    def test_different_metadata_or_loader_refuses(self):
        for obj, key, value in ((self.entry, "package", "different.zip"), (self.ids, "root_uuid", ident(180)),
                                (self.entry["aurora_stage2"]["board_members"], "j473ap", "esp/m1n1/boot-j615.bin")):
            with self.subTest(key=key), patch.dict(obj, {key: value}), self.assertRaisesRegex(ValueError, "metadata"):
                self.prepare()
            self.assertFalse(self.out.exists())

    def test_ambiguous_case_insensitive_or_traversal_paths_refuse(self):
        for name in ("esp/efi/boot/bootaa64.efi", "esp/EFI/../x", "esp/EFI/./x", "esp/EFI//x", "esp/EFI/BOOT/x."):
            with self.subTest(name=name), patch.dict(self.members, {name: b"other"}), self.assertRaisesRegex(ValueError, "ESP"):
                self.prepare()
            self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
