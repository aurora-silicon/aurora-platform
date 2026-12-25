# SPDX-License-Identifier: GPL-2.0-only
"""Tests for the native-EL2 SEP CSR SHA-384 CoRIM profile in reference.py."""
import copy
import hashlib
import json
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0, str(Path(__file__).resolve().parent))
import keylime_aurora_policy as kap
import reference as ref
import verifier


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _sign_es256(key, data: bytes) -> bytes:
    der = key.sign(data, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _sample_sep_csr_manifest(enforcing: bool = True) -> dict:
    policy_str = (
        b"stage=stage2;policy=enforce;state=enforcing;flavour=secure"
        if enforcing
        else b"stage=stage2;policy=audit;state=measured;flavour=standard"
    )
    verdict_verified = 0 if enforcing else 6
    return {
        "release": "aurora-2026.12.16-sep-csr",
        "expires": int(time.time()) + 3600,
        "values": {
            "stage1-info": _sha384_hex(b"tbpm-48-bytes-stage1"),
            "secboot-policy": _sha384_hex(policy_str),
            "dtb": _sha384_hex(b"apple-silicon-dtb"),
            "kernel": _sha384_hex(b"vmlinuz-7.3.0-aurora"),
            "cmdline": _sha384_hex(b"lockdown=integrity module.sig_enforce=1"),
        },
        "verdicts": {
            "stage1-info": verdict_verified,
            "secboot-policy": verdict_verified,
            "dtb": verdict_verified,
            "kernel": verdict_verified,
            "cmdline": 6,
        },
    }


class SepCsrCorimTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub_pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def _sign_manifest(self, manifest: dict) -> bytes:
        sig = _sign_es256(self.key, ref.signing_input(manifest, self.pub_pem))
        return ref.assemble(manifest, self.pub_pem, sig)

    def test_enforcing_and_measured_boot_roundtrip(self):
        for enforcing in (True, False):
            manifest = _sample_sep_csr_manifest(enforcing=enforcing)
            corim = self._sign_manifest(manifest)

            components, verdicts = ref.check_sep_csr(manifest, self.pub_pem, corim)
            self.assertEqual(ref.profile(components), ref.SEP_CSR_PROFILE)
            self.assertEqual(set(components), ref.SEP_CSR_FIELDS)
            for k, v in components.items():
                self.assertEqual(len(v), 48)
                self.assertEqual(v.hex(), manifest["values"][k])
            self.assertEqual(verdicts, manifest["verdicts"])

            # Verify decoded CBOR CoRIM/CoMID wire structure (IANA sha-384 alg ID 7 + UUID tag 37).
            cose = cbor2.loads(corim)
            self.assertEqual(cose.tag, 18)
            corim_map = cbor2.loads(cose.value[2])
            self.assertEqual(corim_map.tag, 501)
            self.assertEqual(corim_map.value[3], cbor2.CBORTag(32, ref.SEP_CSR_PROFILE))
            comid = cbor2.loads(corim_map.value[1][0].value)
            env, claims = comid[4][0][0]
            self.assertEqual(env[0][2], "Apple SEP CSR AURMBL01")
            self.assertEqual(env[1], uuid.UUID(ref.SEP_CSR_SLOT_UUID))
            self.assertEqual(len(claims), 5)
            for claim in claims:
                name = claim[0]
                alg_id, raw_digest = claim[1][2][0]
                self.assertEqual(alg_id, ref.SHA384_ALG_ID)
                self.assertEqual(raw_digest, bytes.fromhex(manifest["values"][name]))
                verdict_tag = claim[1][4]
                self.assertEqual(
                    verdict_tag,
                    cbor2.CBORTag(560, manifest["verdicts"][name].to_bytes(4, "little")),
                )

    def test_negative_tampered_digest_and_verdict_rejected(self):
        manifest = _sample_sep_csr_manifest(enforcing=True)
        corim = self._sign_manifest(manifest)

        # Tampered component SHA-384
        bad_dig = copy.deepcopy(manifest)
        bad_dig["values"]["kernel"] = _sha384_hex(b"tampered-kernel")
        with self.assertRaises(InvalidSignature):
            ref.check_sep_csr(bad_dig, self.pub_pem, corim)

        # Downgraded verdict (SECBOOT_VERIFIED=0 -> SECBOOT_MEASURED=6)
        bad_verdict = copy.deepcopy(manifest)
        bad_verdict["verdicts"]["kernel"] = 6
        with self.assertRaises(InvalidSignature):
            ref.check_sep_csr(bad_verdict, self.pub_pem, corim)

        # Corrupted signature byte
        corrupt = bytearray(corim)
        corrupt[-1] ^= 0x01
        with self.assertRaises(InvalidSignature):
            ref.check_sep_csr(manifest, self.pub_pem, bytes(corrupt))

    def test_negative_malformed_inputs(self):
        manifest = _sample_sep_csr_manifest(enforcing=True)

        # 32-byte SHA-256 rejected on SEP CSR profile
        sha256_bad = copy.deepcopy(manifest)
        sha256_bad["values"]["kernel"] = hashlib.sha256(b"x").hexdigest()
        with self.assertRaises(ValueError):
            ref.signing_input(sha256_bad, self.pub_pem)

        # Missing verdicts key rejected
        no_verdicts = copy.deepcopy(manifest)
        del no_verdicts["verdicts"]
        with self.assertRaises(ValueError):
            ref.signing_input(no_verdicts, self.pub_pem)

        # Bool verdict rejected (bool is a subclass of int in Python)
        bool_verdict = copy.deepcopy(manifest)
        bool_verdict["verdicts"]["kernel"] = True
        with self.assertRaises(ValueError):
            ref.signing_input(bool_verdict, self.pub_pem)

        # Out-of-range verdict rejected
        range_verdict = copy.deepcopy(manifest)
        range_verdict["verdicts"]["kernel"] = 8
        with self.assertRaises(ValueError):
            ref.signing_input(range_verdict, self.pub_pem)

        # Missing core component rejected
        for core in ("stage1-info", "secboot-policy"):
            missing_comp = copy.deepcopy(manifest)
            del missing_comp["values"][core]
            del missing_comp["verdicts"][core]
            with self.assertRaises(ValueError, msg=f"accepted without {core}"):
                ref.signing_input(missing_comp, self.pub_pem)

        # Values and verdicts must still name the same components
        uneven = copy.deepcopy(manifest)
        del uneven["values"]["cmdline"]
        with self.assertRaises(ValueError):
            ref.signing_input(uneven, self.pub_pem)

        # Expired manifest rejected
        expired = copy.deepcopy(manifest)
        expired["expires"] = int(time.time()) - 10
        with self.assertRaises(ValueError):
            ref.signing_input(expired, self.pub_pem)

    def test_cross_profile_isolation_fail_closed(self):
        # TPM_GUEST CoRIM rejected by check_sep_csr
        tpm_manifest = {
            "release": "aurora-tpm-guest",
            "expires": int(time.time()) + 3600,
            "values": {k: hashlib.sha256(k.encode()).hexdigest() for k in ref.FIELDS},
        }
        tpm_corim = self._sign_manifest(tpm_manifest)
        with self.assertRaises(ValueError):
            ref.check_sep_csr(tpm_manifest, self.pub_pem, tpm_corim)

        # SEP CSR CoRIM rejected by TPM_GUEST ReleaseReference and Keylime refstate_from_release
        sep_manifest = _sample_sep_csr_manifest(enforcing=True)
        sep_corim = self._sign_manifest(sep_manifest)
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "manifest.json").write_text(json.dumps(sep_manifest))
            (d / "publisher.pem").write_bytes(self.pub_pem)
            (d / "release.cbor").write_bytes(sep_corim)
            with self.assertRaises(ValueError):
                verifier.ReleaseReference(d)
            with self.assertRaises(ValueError):
                kap.refstate_from_release(d)

    def test_direct_esp_and_uboot_component_sets_and_negative_controls(self):
        # Direct-ESP 7-event set matching live ESP_STAGE2=1 Stage 2 boots (e.g. J714s).
        esp7_values = {
            "stage1-info": _sha384_hex(b"tbpm-stage1"),
            "secboot-policy": _sha384_hex(b"stage=stage2;policy=audit;state=measured"),
            "prev-stage-0": _sha384_hex(b"prev-stage-record"),
            "esp-dtb": _sha384_hex(b"esp-dtb-bytes"),
            "esp-kernel": _sha384_hex(b"esp-kernel-bytes"),
            "esp-initramfs": _sha384_hex(b"esp-initramfs-bytes"),
            "cmdline": _sha384_hex(b"quiet"),
        }
        esp7_verdicts = {
            "stage1-info": 6,
            "secboot-policy": 6,
            "prev-stage-0": 6,
            "esp-dtb": 5,
            "esp-kernel": 5,
            "esp-initramfs": 5,
            "cmdline": 6,
        }
        esp7_manifest = {
            "release": "aurora-2026.12.16-esp-stage2",
            "expires": int(time.time()) + 3600,
            "values": esp7_values,
            "verdicts": esp7_verdicts,
        }
        corim = self._sign_manifest(esp7_manifest)
        comps, verdicts = ref.check_sep_csr(esp7_manifest, self.pub_pem, corim)
        self.assertEqual(set(comps), set(esp7_values))
        self.assertEqual(verdicts, esp7_verdicts)

        # Minimal 5-event direct-ESP and U-Boot/UKI sets also validate.
        for extra_keys in (
            {"stage1-info", "secboot-policy", "esp-dtb", "esp-kernel", "cmdline"},
            {"stage1-info", "secboot-policy", "u-boot", "uki", "cmdline"},
            {"stage1-info", "secboot-policy", "u-boot", "esp-dtb", "prev-stage-0", "cmdline"},
        ):
            m = {
                "release": "aurora-2026.12.16-variant",
                "expires": int(time.time()) + 3600,
                "values": {k: _sha384_hex(k.encode()) for k in extra_keys},
                "verdicts": {k: 6 for k in extra_keys},
            }
            c = self._sign_manifest(m)
            got_c, got_v = ref.check_sep_csr(m, self.pub_pem, c)
            self.assertEqual(set(got_c), extra_keys)
            self.assertEqual(set(got_v), extra_keys)

        # Real b22 U-Boot boot (J615 live capture 2026-12-17): no cmdline event, because
        # /chosen/bootargs is not set at Stage 2 time.
        b22_keys = {"dtb", "kernel", "prev-stage-0", "stage1-info", "secboot-policy"}
        self.assertTrue(ref.is_sep_csr_component_set(b22_keys))
        m = {
            "release": "aurora-2026.12.17-b22-uboot",
            "expires": int(time.time()) + 3600,
            "values": {k: _sha384_hex(k.encode()) for k in b22_keys},
            "verdicts": {k: (5 if k == "prev-stage-0" else 6) for k in b22_keys},
        }
        got_c, _ = ref.check_sep_csr(m, self.pub_pem, self._sign_manifest(m))
        self.assertEqual(set(got_c), b22_keys)

        # Without a core field the set is still refused.
        for core in ("stage1-info", "secboot-policy"):
            self.assertFalse(ref.is_sep_csr_component_set(b22_keys - {core}))

        # Negative controls: mixed boot targets, half-pairs, unknown/rogue labels must fail closed.
        for bad_keys in (
            {"stage1-info", "secboot-policy", "esp-kernel", "dtb", "cmdline"},
            {"stage1-info", "secboot-policy", "kernel", "esp-dtb", "cmdline"},
            {"stage1-info", "secboot-policy", "kernel", "dtb", "esp-initramfs", "cmdline"},
            {"stage1-info", "secboot-policy", "esp-kernel", "esp-dtb", "initramfs", "cmdline"},
            {"stage1-info", "secboot-policy", "esp-kernel", "cmdline"},
            {"stage1-info", "secboot-policy", "dtb", "kernel", "rogue", "cmdline"},
            {"stage1-info", "secboot-policy", "esp-dtb", "esp-kernel", "prev-stage-abc", "cmdline"},
            {"stage1-info", "secboot-policy", "u-boot", "dtb", "esp-dtb", "cmdline"},
        ):
            bad_m = {
                "release": "aurora-2026.12.16-bad",
                "expires": int(time.time()) + 3600,
                "values": {k: _sha384_hex(k.encode()) for k in bad_keys},
                "verdicts": {k: 6 for k in bad_keys},
            }
            with self.assertRaises(ValueError, msg=f"unexpectedly accepted {sorted(bad_keys)}"):
                ref.signing_input(bad_m, self.pub_pem)

    def test_stage1_pq_policy_roundtrip_and_tamper_rejection(self):
        # Legacy b21/b22 manifest without stage1_policy omits CoMID key 5 and returns policy=None.
        legacy = _sample_sep_csr_manifest(enforcing=True)
        legacy_corim = self._sign_manifest(legacy)
        _, _, legacy_policy = ref.check_sep_csr_policy(legacy, self.pub_pem, legacy_corim)
        self.assertIsNone(legacy_policy)
        legacy_comid = cbor2.loads(cbor2.loads(cbor2.loads(legacy_corim).value[2]).value[1][0].value)
        self.assertNotIn(5, legacy_comid)

        # Classic alg=1 explicit policy round-trip.
        classic_m = _sample_sep_csr_manifest(enforcing=True)
        classic_m["stage1_policy"] = {"min_alg": 1, "min_security_version": 2}
        classic_corim = self._sign_manifest(classic_m)
        _, _, classic_policy = ref.check_sep_csr_policy(classic_m, self.pub_pem, classic_corim)
        self.assertEqual(classic_policy, {"min_alg": 1, "require_pq": False, "min_security_version": 2})

        # Hybrid alg=2 PQ policy round-trip + CoMID key 5 wire check.
        pq_m = _sample_sep_csr_manifest(enforcing=True)
        pq_m["stage1_policy"] = {
            "min_alg": 2,
            "require_pq": True,
            "min_security_version": 5,
            "allowed_key_ids": ["deadbeefcafebabe", "0123456789abcdef"],
        }
        pq_corim = self._sign_manifest(pq_m)
        _, _, pq_policy = ref.check_sep_csr_policy(pq_m, self.pub_pem, pq_corim)
        self.assertEqual(
            pq_policy,
            {
                "min_alg": 2,
                "require_pq": True,
                "min_security_version": 5,
                "allowed_key_ids": ["0123456789abcdef", "deadbeefcafebabe"],
            },
        )
        pq_comid = cbor2.loads(cbor2.loads(cbor2.loads(pq_corim).value[2]).value[1][0].value)
        self.assertEqual(pq_comid[5][0], 2)
        self.assertIs(pq_comid[5][1], True)
        self.assertEqual(pq_comid[5][2], 5)
        self.assertEqual(
            pq_comid[5][3],
            [bytes.fromhex("0123456789abcdef"), bytes.fromhex("deadbeefcafebabe")],
        )

        # Downgrading or stripping signed stage1_policy fails COSE_Sign1 verification.
        downgraded = copy.deepcopy(pq_m)
        downgraded["stage1_policy"]["min_alg"] = 1
        downgraded["stage1_policy"]["require_pq"] = False
        with self.assertRaises(InvalidSignature):
            ref.check_sep_csr_policy(downgraded, self.pub_pem, pq_corim)

        stripped = copy.deepcopy(pq_m)
        del stripped["stage1_policy"]
        with self.assertRaises(InvalidSignature):
            ref.check_sep_csr_policy(stripped, self.pub_pem, pq_corim)

        rollback = copy.deepcopy(pq_m)
        rollback["stage1_policy"]["min_security_version"] = 1
        with self.assertRaises(InvalidSignature):
            ref.check_sep_csr_policy(rollback, self.pub_pem, pq_corim)

        # Malformed stage1_policy rejected fail-closed.
        for bad_policy in (
            {},
            {"min_alg": 1, "require_pq": True},
            {"min_alg": 2, "require_pq": False},
            {"min_alg": 3},
            {"min_alg": True},
            {"require_pq": 1},
            {"min_security_version": -1},
            {"min_security_version": True},
            {"allowed_key_ids": []},
            {"allowed_key_ids": ["NOTHEX"]},
            {"allowed_key_ids": ["0123456789abcdef", "0123456789abcdef"]},
            {"unknown": 1},
        ):
            bad_m = _sample_sep_csr_manifest(enforcing=True)
            bad_m["stage1_policy"] = bad_policy
            with self.assertRaises(ValueError, msg=f"unexpectedly accepted stage1_policy={bad_policy!r}"):
                ref.signing_input(bad_m, self.pub_pem)


if __name__ == "__main__":
    unittest.main()
