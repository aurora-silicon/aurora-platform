# SPDX-License-Identifier: MIT
"""Exercise delivery authentication and matching before emulation."""
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from qa.firstboot import cli, delivery, firststart


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.models = self.root / "models"
        names = ["apple,j316s", "apple,j700"]
        self.models.write_text(json.dumps({"schema_version": 1, "supported": names}))
        self.archive = self.root / "payload.zip"
        self.archive.write_bytes(b"abcde")
        self.artifact = {
            "sourceURL": "https://github.com/aurora-silicon/alarm-aurora/releases/download/payload-arch-minimal-1/test.zip",
            "sizeBytes": 5,
            "parts": [{"sizeBytes": len(part), "sha256": sha(part)} for part in (b"ab", b"cde")],
        }
        for i, part in enumerate(self.artifact["parts"], 1):
            part["sourceURL"] = self.artifact["sourceURL"] + f".{i:03d}"
        self.rows = [
            dict(deviceIdentifier=name, installationProfile="arch-minimal", payloadArtifact=self.artifact,
                 payloadDigest=sha(b"abcde"), status=status)
            for name, status in zip(names, ("enabled", "disabled"))
        ]

    def raw(self):
        return json.dumps(dict(schemaVersion=5, channel="testing", models=self.rows)).encode()

    def check(self):
        return delivery.measure(self.raw(), self.models, self.archive)

    def test_held_model_included(self):
        result = self.check()
        self.assertEqual(result["tag"], "payload-arch-minimal-1")
        self.assertEqual(result["models"], 2)
        self.assertEqual(result["parts"], 2)
        self.assertEqual(result["payload_sha256"], sha(b"abcde")[7:])

    def test_offline_measurement_of_fully_held_zip_still_checks_its_release(self):
        for row in self.rows:
            row["status"] = "disabled"
        self.assertEqual(self.check()["tag"], "payload-arch-minimal-1")
        url = self.artifact["sourceURL"]
        for value in (None, url.replace("alarm-", "other-"), url.replace("minimal", "gnome")):
            self.artifact["sourceURL"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "release URL"):
                self.check()

    def test_models65_metadata_must_match_every_board_including_holds(self):
        tag = "payload-arch-minimal-1"
        url = self.artifact["sourceURL"].rsplit("/", 1)[0] + "-models65/metadata.json"
        for row in self.rows:
            row["metadataArtifact"] = {"sourceURL": url}
        self.assertEqual(self.check()["tag"], tag)
        self.assertEqual(self.check()["metadata_tag"], tag + "-models65")
        for value in (None, url.replace("alarm-", "other-"), url.replace("-1-", "-2-"), url + "?x"):
            self.rows[-1]["metadataArtifact"] = {"sourceURL": value}
            with self.subTest(value=value):
                self.assertNotIn("metadata_tag", self.check())

    def test_single_file(self):
        del self.artifact["parts"]
        self.assertEqual(self.check()["parts"], 1)

    def test_signed_parts_must_belong_to_the_payload_release(self):
        part = self.artifact["parts"][1]
        url = part.pop("sourceURL")
        with self.assertRaisesRegex(ValueError, "release URLs"):
            self.check()
        for value in (None, url.replace("-1/", "-2/"), url.replace("/alarm-", "/other-"), url + "?query"):
            part["sourceURL"] = value
            with self.assertRaisesRegex(ValueError, "release URLs"):
                self.check()
        for parts in (None, {}, [None]):
            self.artifact["parts"] = parts
            with self.assertRaisesRegex(ValueError, "payload parts"):
                self.check()

    def test_missing_held_model(self):
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.check()

    def test_mixed_held_delivery(self):
        self.rows[-1]["payloadDigest"] = sha(b"other")
        with self.assertRaisesRegex(ValueError, "mixes"):
            self.check()

    def test_corrupt_part_same_length(self):
        self.archive.write_bytes(b"abcdE")
        with self.assertRaisesRegex(ValueError, "part 1"):
            self.check()

    def test_bad_zip_digest_despite_valid_parts(self):
        for row in self.rows:
            row["payloadDigest"] = sha(b"other")
        with self.assertRaisesRegex(ValueError, "ZIP differs"):
            self.check()

    def test_trailing_bytes_or_wrong_part_length(self):
        self.artifact["parts"].pop()
        with self.assertRaisesRegex(ValueError, "ZIP differs"):
            self.check()
        self.artifact["parts"][0]["sizeBytes"] = 7
        with self.assertRaisesRegex(ValueError, "short ZIP"):
            self.check()

    def signed_catalog(self):
        def openssl(*args):
            return subprocess.run(["openssl", *args], cwd=self.root, check=True, capture_output=True).stdout

        file = self.root / "catalog.json"
        key = self.root / "key.pub"
        file.write_bytes(self.raw())
        openssl("genpkey", "-algorithm", "ED25519", "-out", "test.key")
        key.write_bytes(openssl("pkey", "-in", "test.key", "-pubout", "-outform", "DER")[-32:])
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", "test.key", "-in", file.name,
                "-out", file.name + ".sig")
        return file, key

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL with Ed25519")
    def test_verify_pinned_key_and_exact_bytes(self):
        file, key = self.signed_catalog()
        self.assertEqual(delivery.verify_signature(file, key, self.root), self.raw())
        file.write_bytes(self.raw() + b" ")
        with self.assertRaisesRegex(ValueError, "signature"):
            delivery.verify_signature(file, key, self.root)

    def metadata(self, size="524288000B", **changes):
        entry = dict(installation_profile="arch-minimal", package=self.archive.name, partitions=[
            dict(type="EFI", format="fat", source="esp", size=size),
            dict(image="boot.img", size="8B"), dict(image="root.img"),
        ])
        entry.update(changes)
        data = json.dumps({"os_list": [entry]}).encode()
        for row in self.rows:
            row["metadataDigest"] = sha(data)
        return data

    def esp_blocks(self, data):
        return delivery.installer_esp_blocks(self.raw(), data, self.check(), self.archive)

    def test_fixed_ubuntu_serial_is_specific_to_unrotated_layouts(self):
        data = self.metadata(installation_profile="ubuntu-minimal", layout_kind="ubuntu-btrfs-v1")
        entry = json.loads(data)["os_list"][0]
        for value in (None, "", 123, "0x00000000", "0xABCDE-F12"):
            entry["partitions"][0]["volume_id"] = value
            with self.assertRaisesRegex(ValueError, "Ubuntu"):
                delivery.fixed_esp_serial(entry)
        entry["partitions"][0]["volume_id"] = "0xaBCd1234"
        self.assertEqual(delivery.fixed_esp_serial(entry), "ABCD-1234")
        self.assertIsNone(delivery.fixed_esp_serial(dict(entry, aurora_install_ids={})))

    def test_installer_esp_uses_4k_sectors(self):
        for size, blocks in (("524288000B", 128000), ("536870912B", 131072)):
            with self.subTest(size=size):
                self.assertEqual(self.esp_blocks(self.metadata(size)), blocks)

    def test_metadata_digest_includes_held_boards_and_exact_bytes(self):
        data = self.metadata()
        with self.assertRaisesRegex(ValueError, "metadata differs"):
            self.esp_blocks(data + b" ")
        del self.rows[-1]["metadataDigest"]
        with self.assertRaisesRegex(ValueError, "metadata differs"):
            self.esp_blocks(data)
        self.rows[-1]["metadataDigest"] = sha(b"other")
        with self.assertRaisesRegex(ValueError, "metadata differs"):
            self.esp_blocks(data)

    def test_reject_signed_metadata_for_other_installer_or_layout(self):
        for changes in (dict(package="other.zip"), dict(installation_profile="fedora-minimal")):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "package"):
                self.esp_blocks(self.metadata(**changes))
        for size in (None, 524288000, "500MiB", "524288000", "0B", "524288001B"):
            with self.subTest(size=size), self.assertRaisesRegex(ValueError, "layout"):
                self.esp_blocks(self.metadata(size))
        for index, change in ((0, dict(type="Linux")), (0, dict(format="ext4")),
                              (0, dict(source="boot")), (1, dict(image="root.img")),
                              (2, dict(image="boot.img"))):
            parts = json.loads(self.metadata())["os_list"][0]["partitions"]
            parts[index].update(change)
            with self.subTest(index=index, change=change), self.assertRaisesRegex(ValueError, "layout"):
                self.esp_blocks(self.metadata(partitions=parts))

    def first_start(self, out, *args):
        with patch.object(firststart.shutil, "disk_usage", return_value=SimpleNamespace(free=20 << 30)):
            return cli.main(["first-start", "--archive", str(self.archive), "--models", str(self.models),
                             "--fwabi", str(self.root), "--out", str(out), "--kernel-release", "test", *args])

    def assert_metadata_rejected(self, data, message, *source):
        metadata = self.root / "metadata.json"
        metadata.write_bytes(data)
        out = self.root / "run"
        with patch("sys.stderr", new_callable=io.StringIO) as err, \
                patch.object(firststart, "require_disk_tools") as tools:
            with self.assertRaises(SystemExit) as stop:
                self.first_start(out, "--metadata", str(metadata), *source)
            self.assertNotEqual(stop.exception.code, 0)
            self.assertIn(message, err.getvalue())
            tools.assert_not_called()
            self.assertFalse((out / "delivery.json").exists())

    def test_metadata_requires_signed_catalog_before_emulation(self):
        self.assert_metadata_rejected(self.metadata(), "--metadata requires", "--payload-sha256", sha(b"abcde"))
        self.assert_metadata_rejected(self.metadata(), "--catalog and --catalog-key", "--catalog", "catalog.json")

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL with Ed25519")
    def test_changed_metadata_stops_before_delivery_or_emulation(self):
        data = self.metadata()
        catalog, key = self.signed_catalog()
        self.assert_metadata_rejected(data.replace(b"524288000B", b"536870912B"), "metadata differs",
                                      "--catalog", str(catalog), "--catalog-key", str(key))

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL with Ed25519")
    def test_signed_geometry_reaches_matrix_chain_and_delivery_record(self):
        with zipfile.ZipFile(self.archive, "w") as image:
            for name in ("boot.img", "root.img", "esp/aurora/stage1.bin", "esp/m1n1/boot.bin"):
                image.writestr(name, name)
        del self.artifact["parts"]
        self.artifact["sizeBytes"] = self.archive.stat().st_size
        digest = sha(self.archive.read_bytes())
        for row in self.rows:
            row["payloadDigest"] = digest
        metadata = self.root / "metadata.json"
        metadata.write_bytes(self.metadata())
        catalog, key = self.signed_catalog()
        source = ["--catalog", str(catalog), "--catalog-key", str(key)]

        def emulate(cmd):
            folder = cmd[cmd.index("--out") + 1]
            folder.mkdir()
            result = dict(status="pass", payload_sha256=digest[7:])
            (folder / (folder.name + ".json")).write_text(json.dumps(result))
            return SimpleNamespace(returncode=0)

        # Patching the wrapper module leaves delivery.verify_signature free to run OpenSSL.
        for use_metadata in (True, False):
            out = self.root / ("installer" if use_metadata else "default")
            flags = ["--metadata", str(metadata)] if use_metadata else []
            with self.subTest(metadata=use_metadata), patch.object(firststart, "require_disk_tools"), \
                    patch.object(firststart, "subprocess") as proc:
                proc.run.side_effect = emulate
                self.assertEqual(self.first_start(out, *source, *flags), 0)
                commands = [call.args[0] for call in proc.run.call_args_list]
                self.assertEqual([cmd[2].name for cmd in commands], ["matrix.py", "chain.py"])
                record = json.loads((out / "delivery.json").read_bytes())
                if use_metadata:
                    self.assertEqual(record["metadata_sha256"], sha(metadata.read_bytes())[7:])
                    self.assertEqual(record["esp_blocks"], 128000)
                    for cmd in commands:
                        self.assertEqual(cmd[cmd.index("--esp-blocks") + 1], "128000")
                else:
                    self.assertNotIn("metadata_sha256", record)
                    self.assertNotIn("esp_blocks", record)
                    for cmd in commands:
                        self.assertNotIn("--esp-blocks", cmd)
