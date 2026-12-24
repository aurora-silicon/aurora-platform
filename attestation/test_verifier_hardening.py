# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic freshness, framing, and strict JSON tests for Verifier and Stage1Service."""
import copy
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import keylime_aurora_policy as kap
import stage1_service as s1
import test_keylime_aurora_policy as kap_tests
import test_stage1_service as s1_tests
import test_verifier as tv
import verifier as v


class VerifierHardeningTests(tv.ServiceFixture):
    combined = True
    use_ima = True
    def _wsgi(self, path: str, raw: bytes, content_length: int | None = None):
        env = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": path,
            "CONTENT_LENGTH": str(len(raw) if content_length is None else content_length),
            "wsgi.input": io.BytesIO(raw),
        }
        status = []
        headers_seen = []
        reply = self.app(env, lambda code, headers: (status.append(code), headers_seen.extend(headers)))
        return status[0], headers_seen, json.loads(reply[0])

    def test_expired_release_refuses_challenge(self):
        self.app.expires = int(time.time()) - 1
        status, headers, body = self._wsgi("/challenge", b"")
        self.assertEqual(status, "400 Bad Request")
        self.assertEqual(body["verdict"], "REJECT")
        self.assertIn(("Cache-Control", "no-store"), headers)

    def test_expiry_during_appraisal(self):
        raw = self.bundle()
        orig_replay = v.replay

        def expire_during_replay(*args, **kwargs):
            res = orig_replay(*args, **kwargs)
            self.app.expires = int(time.time()) - 1
            return res

        with patch.object(v, "replay", expire_during_replay):
            status, _, body = self._wsgi("/quote", raw)
        self.assertEqual(status, "400 Bad Request")
        self.assertEqual(body["verdict"], "REJECT")

    def test_truncated_and_ambiguous_json_quote_rejected_without_consuming_nonce(self):
        raw = self.bundle()
        # Truncated stream (CONTENT_LENGTH > actual bytes)
        status, _, body = self._wsgi("/quote", raw, content_length=len(raw) + 4)
        self.assertEqual(status, "400 Bad Request")
        self.assertEqual(body["verdict"], "REJECT")

        # Duplicate top-level key, duplicate nested key, and UTF-16 encoding
        for bad in (
            b'{"nonce":"' + b"00" * 32 + b'",' + raw[1:],
            b'{"extra":{"a":1,"a":2},' + raw[1:],
            raw.decode("utf-8").encode("utf-16"),
        ):
            status, _, body = self._wsgi("/quote", bad)
            self.assertEqual(status, "400 Bad Request")
            self.assertEqual(body["verdict"], "REJECT")

        # Original valid submission still succeeds because malformed JSON did not consume nonce
        status, headers, body = self._wsgi("/quote", raw)
        self.assertEqual(status, "200 OK")
        self.assertEqual(body["verdict"], "ACCEPT")
        self.assertIn(("Cache-Control", "no-store"), headers)

    def test_duplicate_keys_in_manifest_and_policy_rejected(self):
        for name in ("manifest.json", "policy.json"):
            path = self.root / name
            original = path.read_bytes()
            key = next(iter(json.loads(original)))
            path.write_bytes(b"{" + json.dumps(key).encode() + b":null," + original[1:])
            try:
                with self.assertRaisesRegex(ValueError, "duplicate JSON member"):
                    v.Verifier(self.root)
            finally:
                path.write_bytes(original)

    def test_challenge_collision_rejected(self):
        first = self.app.challenge()
        with patch.object(v.secrets, "token_bytes", return_value=first):
            with self.assertRaisesRegex(ValueError, "collision"):
                self.app.challenge()


@unittest.skipUnless(s1_tests.manifest.openssl_supports_ml_dsa_87(), "OpenSSL ML-DSA-87 required")
class Stage1DeviceJsonHardeningTests(unittest.TestCase):
    def setUp(self):
        self.fixture = s1_tests.JoinedTest()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_duplicate_key_in_device_json_rejected(self):
        path = self.fixture.root / "stage1" / "device.json"
        original = path.read_bytes()
        key = next(iter(json.loads(original)))
        path.write_bytes(b"{" + json.dumps(key).encode() + b":null," + original[1:])
        try:
            with self.assertRaisesRegex(ValueError, "duplicate JSON member"):
                s1.Stage1Service(self.fixture.root, channel="edge")
        finally:
            path.write_bytes(original)


class Stage1DeviceJsonStubbedHardeningTests(tv.ServiceFixture):
    combined = use_ima = pcr11 = True

    def test_duplicate_key_in_device_json_rejected_without_mldsa(self):
        import datetime
        from types import SimpleNamespace

        stage1_dir = self.root / "stage1"
        stage1_dir.mkdir(exist_ok=True)
        (stage1_dir / "device.json").write_bytes(
            b'{"osks_oracle_confirmed_safe":false,"osks_oracle_confirmed_safe":true,'
            b'"expected_ecid":1,"expected_chip":0,"expected_bord":0}'
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        stub_release = SimpleNamespace(
            issued_at=now - datetime.timedelta(minutes=5),
            expires_at=now + datetime.timedelta(hours=1),
            chip_id=None,
            board_id=None,
            approved_coih_sha384=None,
            approved_im4p_sha384=None,
        )
        with patch.object(s1, "check_image", return_value=(stub_release, b"", b"", {})):
            with self.assertRaisesRegex(ValueError, "duplicate JSON member"):
                s1.Stage1Service(self.root, channel="edge")


class KeylimeHardeningTests(unittest.TestCase):
    def test_pcr_hex_rejects_bool(self):
        self.assertIsNone(kap._pcr_hex({"11": True}, 11))
        self.assertIsNone(kap._pcr_hex({"11": False}, 11))

    def test_early_stage_ordering_and_pre_separator_checks(self):
        refstate, base_log = kap_tests._sample_bundle()

        # 1. U-Boot BLOB2 before Stage 2 CRTM_CONTENTS must be rejected
        log = copy.deepcopy(base_log)
        log["events"][3], log["events"][4] = log["events"][4], log["events"][3]
        self.assertNotEqual(kap.evaluate_parsed_bootlog(refstate, log), "")

        # 2. PCR0 EV_SEPARATOR before U-Boot BLOB2 must be rejected
        log = copy.deepcopy(base_log)
        log["events"].insert(4, {
            "EventNum": 99,
            "PCRIndex": 0,
            "EventType": "EV_SEPARATOR",
            "Digests": [{"AlgorithmId": "sha256", "Digest": kap.ZERO_SEPARATOR_SHA256}],
        })
        self.assertNotEqual(kap.evaluate_parsed_bootlog(refstate, log), "")

        # 3. PCR1 EV_SEPARATOR before DT EV_PLATFORM_CONFIG_FLAGS must be rejected
        log = copy.deepcopy(base_log)
        log["events"].insert(5, {
            "EventNum": 99,
            "PCRIndex": 1,
            "EventType": "EV_SEPARATOR",
            "Digests": [{"AlgorithmId": "sha256", "Digest": kap.ZERO_SEPARATOR_SHA256}],
        })
        self.assertNotEqual(kap.evaluate_parsed_bootlog(refstate, log), "")

    def test_refstate_from_release_rejects_duplicate_json_keys(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        import reference as ref

        signer = ec.generate_private_key(ec.SECP256R1())
        pub_pem = signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        manifest = {
            "release": "aurora-keylime-dup-1",
            "expires": int(time.time()) + 3600,
            "values": {
                "stage2": kap_tests._sha(b"stage2"),
                "uboot": kap_tests._sha(b"uboot"),
                "uki-authenticode": kap_tests._sha(b"uki"),
                "db-der": kap_tests._sha(b"db"),
                "ima-inventory": kap_tests._sha(b"inv"),
                "event-log": kap_tests._sha(b"evlog"),
                "uki-pcr11": kap_tests._sha(b"pcr11"),
            },
        }
        sig = kap_tests._sign_es256(signer, ref.signing_input(manifest, pub_pem))
        corim = ref.assemble(manifest, pub_pem, sig)
        policy = {"stage1-coih-sha256": kap_tests._sha(b"stage1"), "device-tree": kap_tests._sha(b"dt")}
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "manifest.json").write_text(json.dumps(manifest))
            (d / "publisher.pem").write_bytes(pub_pem)
            (d / "release.cbor").write_bytes(corim)
            (d / "policy.json").write_text(json.dumps(policy))
            for fname in ("manifest.json", "policy.json"):
                path = d / fname
                orig = path.read_bytes()
                key = next(iter(json.loads(orig)))
                path.write_bytes(b"{" + json.dumps(key).encode() + b":null," + orig[1:])
                try:
                    with self.assertRaisesRegex(ValueError, "duplicate JSON member"):
                        kap.refstate_from_release(d)
                finally:
                    path.write_bytes(orig)


class TrustAnchorsHardeningTest(unittest.TestCase):
    def test_load_trust_anchors_rejects_duplicate_json_keys(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from sep_stage1.verifier import load_trust_anchors

        def mk_spki():
            k = ec.generate_private_key(ec.SECP384R1())
            return k.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )

        pub1, pub2 = mk_spki(), mk_spki()
        with tempfile.TemporaryDirectory() as td:
            ap = Path(td) / "anchors.json"
            ap.write_text(
                '{"roots": {"r1": {"spki_der_hex": "'
                + pub1.hex()
                + '"}, "r1": {"spki_der_hex": "'
                + pub2.hex()
                + '"}}}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "Duplicate JSON key"):
                load_trust_anchors(ap)


if __name__ == "__main__":
    unittest.main()
