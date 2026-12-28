# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for the Keylime Aurora measured-boot policy plugin."""
import copy
import hashlib
import json
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

import keylime_aurora_policy as kap
import reference as ref


def _sha(label: bytes) -> str:
    return hashlib.sha256(label).hexdigest()


def _sign_es256(key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    r, s = utils.decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _sample_bundle():
    owner_guid = uuid.UUID("149d84dc-26d2-4455-b928-9ed90bca25db")
    db_cert_der = b"aurora-lab-db-cert-der-fixture"
    db_der_sha = _sha(db_cert_der)
    db_auth_event_sha = hashlib.sha256(
        kap.uefi_variable_data(kap.EFI_IMAGE_SECURITY_DATABASE_GUID, "db", owner_guid.bytes_le + db_cert_der)
    ).hexdigest()
    refstate = {
        "stage1_coih": "0x" + _sha(b"stage1"),
        "stage2_aura": "0x" + _sha(b"stage2"),
        "uboot": "0x" + _sha(b"uboot"),
        "device_tree": "0x" + _sha(b"dt"),
        "uki_authenticode": "0x" + _sha(b"uki"),
        "db_der": "0x" + db_der_sha,
        "db_authority": "0x" + db_auth_event_sha,
        "pcr11": "0x" + _sha(b"pcr11-golden"),
    }
    parsed_log = {
        "events": [
            {"EventNum": 0, "PCRIndex": 0, "EventType": "EV_NO_ACTION", "SpecID": [{"Signature": "Spec ID Event03"}]},
            {"EventNum": 1, "PCRIndex": 0, "EventType": "EV_NO_ACTION", "Event": {"StartupLocality": 3}},
            {
                "EventNum": 2,
                "PCRIndex": 0,
                "EventType": "EV_S_CRTM_CONTENTS",
                "Digests": [{"AlgorithmId": "sha256", "Digest": _sha(b"stage1")}],
            },
            {
                "EventNum": 3,
                "PCRIndex": 0,
                "EventType": "EV_S_CRTM_CONTENTS",
                "Digests": [{"AlgorithmId": "sha256", "Digest": _sha(b"stage2")}],
            },
            {
                "EventNum": 4,
                "PCRIndex": 0,
                "EventType": "EV_EFI_PLATFORM_FIRMWARE_BLOB2",
                "Digests": [{"AlgorithmId": "sha256", "Digest": _sha(b"uboot")}],
                "Event": {"BlobDescription": "752d626f6f74"},
            },
            {
                "EventNum": 5,
                "PCRIndex": 1,
                "EventType": "EV_PLATFORM_CONFIG_FLAGS",
                "Digests": [{"AlgorithmId": "sha256", "Digest": _sha(b"dt")}],
            },
            {
                "EventNum": 6,
                "PCRIndex": 7,
                "EventType": "EV_EFI_VARIABLE_DRIVER_CONFIG",
                "Digests": [{"AlgorithmId": "sha256", "Digest": kap.SECUREBOOT_ENABLED_EVENT_SHA256}],
                "Event": {"UnicodeName": "SecureBoot", "VariableData": {"Enabled": "Yes"}},
            },
            {
                "EventNum": 7,
                "PCRIndex": 7,
                "EventType": "EV_SEPARATOR",
                "Digests": [{"AlgorithmId": "sha256", "Digest": kap.ZERO_SEPARATOR_SHA256}],
            },
            {
                "EventNum": 8,
                "PCRIndex": 7,
                "EventType": "EV_EFI_VARIABLE_AUTHORITY",
                "Digests": [{"AlgorithmId": "sha256", "Digest": db_auth_event_sha}],
                "Event": {
                    "UnicodeName": "db",
                    "VariableData": [{"SignatureOwner": str(owner_guid), "SignatureData": db_cert_der.hex()}],
                },
            },
            {
                "EventNum": 9,
                "PCRIndex": 4,
                "EventType": "EV_EFI_BOOT_SERVICES_APPLICATION",
                "Digests": [{"AlgorithmId": "sha256", "Digest": _sha(b"uki")}],
            },
        ],
        "pcrs": {
            "sha256": {
                "0": int(_sha(b"pcr0"), 16),
                "11": int(_sha(b"pcr11-golden"), 16),
            }
        },
    }
    return refstate, parsed_log


class KeylimeAuroraPolicyTests(unittest.TestCase):
    def test_golden_accept(self):
        refstate, log = _sample_bundle()
        self.assertEqual(kap.evaluate_parsed_bootlog(refstate, log), "")
        self.assertEqual(kap.AuroraPolicy().evaluate(refstate, log), "")
        self.assertEqual(
            kap.AuroraPolicy().get_relevant_pcrs(),
            frozenset((0, 1, 2, 3, 4, 5, 6, 7, 9, 11, 12, 14)),
        )

    def test_tamper_stage1_stage2_uboot_dt_uki_pcr11_rejected(self):
        refstate, base_log = _sample_bundle()
        mutations = (
            ("stage1", 2, _sha(b"bad-stage1")),
            ("stage2", 3, _sha(b"bad-stage2")),
            ("uboot", 4, _sha(b"bad-uboot")),
            ("dt", 5, _sha(b"bad-dt")),
            ("uki", 9, _sha(b"bad-uki")),
        )
        for name, idx, bad in mutations:
            with self.subTest(tamper=name):
                log = copy.deepcopy(base_log)
                log["events"][idx]["Digests"][0]["Digest"] = bad
                self.assertNotEqual(kap.evaluate_parsed_bootlog(refstate, log), "")

        # PCR 11 mismatch (e.g. altered kernel/cmdline inside UKI)
        log = copy.deepcopy(base_log)
        log["pcrs"]["sha256"]["11"] = int(_sha(b"pcr11-tampered"), 16)
        self.assertIn("PCR11", kap.evaluate_parsed_bootlog(refstate, log))

    def test_pcr7_event_data_to_digest_forgeries_rejected(self):
        refstate, base_log = _sample_bundle()

        # Forgery 1: Real SecureBoot=0 measurement digest with forged Enabled=Yes data.
        sb0_dig = hashlib.sha256(
            kap.uefi_variable_data(kap.EFI_GLOBAL_VARIABLE_GUID, "SecureBoot", b"\x00")
        ).hexdigest()
        log = copy.deepcopy(base_log)
        log["events"][6]["Digests"][0]["Digest"] = sb0_dig
        self.assertIn("SecureBoot digest mismatch", kap.evaluate_parsed_bootlog(refstate, log))

        # Forgery 2: Drop db_authority (as from-release does by default) and pair a
        # different certificate's event digest with SignatureData naming the pinned cert.
        rs_no_auth = dict(refstate)
        del rs_no_auth["db_authority"]
        other_cert_dig = hashlib.sha256(
            kap.uefi_variable_data(
                kap.EFI_IMAGE_SECURITY_DATABASE_GUID,
                "db",
                uuid.UUID("149d84dc-26d2-4455-b928-9ed90bca25db").bytes_le + b"rogue-db-cert",
            )
        ).hexdigest()
        log = copy.deepcopy(base_log)
        log["events"][8]["Digests"][0]["Digest"] = other_cert_dig
        self.assertIn("db authority event digest mismatch", kap.evaluate_parsed_bootlog(rs_no_auth, log))

    def test_secureboot_and_db_authority_controls(self):
        refstate, base_log = _sample_bundle()

        # SecureBoot disabled
        log = copy.deepcopy(base_log)
        log["events"][6]["Event"]["VariableData"]["Enabled"] = "No"
        self.assertIn("SecureBoot", kap.evaluate_parsed_bootlog(refstate, log))

        # Wrong db DER certificate (even if digest matches the rogue cert)
        rogue_owner = uuid.UUID("149d84dc-26d2-4455-b928-9ed90bca25db")
        rogue_der = b"rogue-cert"
        log = copy.deepcopy(base_log)
        log["events"][8]["Event"]["VariableData"][0]["SignatureData"] = rogue_der.hex()
        log["events"][8]["Digests"][0]["Digest"] = hashlib.sha256(
            kap.uefi_variable_data(kap.EFI_IMAGE_SECURITY_DATABASE_GUID, "db", rogue_owner.bytes_le + rogue_der)
        ).hexdigest()
        self.assertIn("db certificate", kap.evaluate_parsed_bootlog(refstate, log))

        # Wrong db authority event digest (when db_authority is also pinned)
        log = copy.deepcopy(base_log)
        log["events"][8]["Digests"][0]["Digest"] = _sha(b"other-event")
        self.assertIn("db authority", kap.evaluate_parsed_bootlog(refstate, log))

        # Authority before separator rejected
        log = copy.deepcopy(base_log)
        log["events"][7], log["events"][8] = log["events"][8], log["events"][7]
        self.assertIn("separator", kap.evaluate_parsed_bootlog(refstate, log))

        # Raw hex VariableData (16-byte LE GUID + DER) also accepted when digest matches
        log = copy.deepcopy(base_log)
        log["events"][8]["Event"]["VariableData"] = (
            uuid.UUID("149d84dc-26d2-4455-b928-9ed90bca25db").bytes_le + b"aurora-lab-db-cert-der-fixture"
        ).hex()
        self.assertEqual(kap.evaluate_parsed_bootlog(refstate, log), "")

    def test_structural_allowlist_and_locality_controls(self):
        refstate, base_log = _sample_bundle()

        # Wrong StartupLocality
        log = copy.deepcopy(base_log)
        log["events"][1]["Event"]["StartupLocality"] = 0
        self.assertIn("StartupLocality", kap.evaluate_parsed_bootlog(refstate, log))

        # Extra UKI application in PCR 4
        log = copy.deepcopy(base_log)
        log["events"].append({
            "EventNum": 10,
            "PCRIndex": 4,
            "EventType": "EV_EFI_BOOT_SERVICES_APPLICATION",
            "Digests": [{"AlgorithmId": "sha256", "Digest": _sha(b"second-app")}],
        })
        self.assertIn("PCR4", kap.evaluate_parsed_bootlog(refstate, log))

        # Unpinned drivers or IPL in PCR 2 / PCR 4 must be rejected by the allowlist
        disallowed = (
            (2, "EV_EFI_BOOT_SERVICES_DRIVER"),
            (2, "EV_EFI_RUNTIME_SERVICES_DRIVER"),
            (4, "EV_EFI_BOOT_SERVICES_DRIVER"),
            (4, "EV_IPL"),
        )
        for pcr, etype in disallowed:
            with self.subTest(pcr=pcr, etype=etype):
                log = copy.deepcopy(base_log)
                log["events"].append({
                    "EventNum": 10,
                    "PCRIndex": pcr,
                    "EventType": etype,
                    "Digests": [{"AlgorithmId": "sha256", "Digest": _sha(b"unpinned")}],
                })
                self.assertIn("disallowed event", kap.evaluate_parsed_bootlog(refstate, log))

        # Error separator (0xffffffff) in PCR 2 must be rejected
        log = copy.deepcopy(base_log)
        log["events"].append({
            "EventNum": 10,
            "PCRIndex": 2,
            "EventType": "EV_SEPARATOR",
            "Digests": [{"AlgorithmId": "sha256", "Digest": _sha(b"\xff\xff\xff\xff")}],
        })
        self.assertIn("EV_SEPARATOR", kap.evaluate_parsed_bootlog(refstate, log))

        # Firmware log touching IMA PCR 10
        log = copy.deepcopy(base_log)
        log["events"].append({
            "EventNum": 10,
            "PCRIndex": 10,
            "EventType": "EV_IPL",
            "Digests": [{"AlgorithmId": "sha256", "Digest": _sha(b"spoof-ima")}],
        })
        self.assertIn("PCR 10", kap.evaluate_parsed_bootlog(refstate, log))

        # Unexpected extra EV_NO_ACTION
        log = copy.deepcopy(base_log)
        log["events"].append({
            "EventNum": 10,
            "PCRIndex": 0,
            "EventType": "EV_NO_ACTION",
            "Digests": [{"AlgorithmId": "sha256", "Digest": kap.ZERO_PCR_SHA256}],
        })
        self.assertIn("EV_NO_ACTION", kap.evaluate_parsed_bootlog(refstate, log))

    def test_refstate_from_signed_corim_release(self):
        signer = ec.generate_private_key(ec.SECP256R1())
        pub_pem = signer.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        manifest = {
            "release": "aurora-keylime-test-1",
            "expires": int(time.time()) + 3600,
            "values": {
                "stage2": _sha(b"stage2"),
                "uboot": _sha(b"uboot"),
                "uki-authenticode": _sha(b"uki"),
                "db-der": _sha(b"aurora-lab-db-cert-der-fixture"),
                "ima-inventory": _sha(b"inv"),
                "event-log": _sha(b"evlog"),
                "uki-pcr11": _sha(b"pcr11-golden"),
            },
        }
        sig = _sign_es256(signer, ref.signing_input(manifest, pub_pem))
        corim = ref.assemble(manifest, pub_pem, sig)
        policy = {
            "stage1-coih-sha256": _sha(b"stage1"),
            "device-tree": _sha(b"dt"),
        }

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "manifest.json").write_text(json.dumps(manifest))
            (d / "publisher.pem").write_bytes(pub_pem)
            (d / "release.cbor").write_bytes(corim)
            (d / "policy.json").write_text(json.dumps(policy))

            rs = kap.refstate_from_release(d)
            _, log = _sample_bundle()
            self.assertEqual(kap.evaluate_parsed_bootlog(rs, log), "")

            # Tampered CoRIM fails closed
            (d / "release.cbor").write_bytes(corim[:-1] + bytes([corim[-1] ^ 1]))
            with self.assertRaises(Exception):
                kap.refstate_from_release(d)

    def test_invalid_refstate_rejected(self):
        _, log = _sample_bundle()
        self.assertIn("invalid refstate", kap.evaluate_parsed_bootlog({"stage1_coih": "bad"}, log))
        rs, _ = _sample_bundle()
        rs["unexpected"] = "0x" + _sha(b"x")
        self.assertIn("invalid refstate", kap.evaluate_parsed_bootlog(rs, log))


if __name__ == "__main__":
    unittest.main()
