# SPDX-License-Identifier: GPL-2.0-only
"""Tests for Stage 1 hybrid PQ (Ed25519 + ML-DSA-65, AURSIG02) attestation & policy."""
import base64
import datetime
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from wsgiref.simple_server import make_server

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference as ref
from sep_csr_service import SepCsrVerifierService
from sep_stage1 import manifest as sm
from sep_stage1 import test_verifier as tv
from sep_stage1 import verifier as v


def _sign_es256(key, data: bytes) -> bytes:
    der = key.sign(data, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _build_mbl(items, *, flags=0x06):
    uuid_bytes = bytes.fromhex(ref.SEP_CSR_SLOT_UUID)
    replay = hashlib.sha384()
    entries = []
    for seq, (kind, verdict, name, data) in enumerate(items):
        sha384 = hashlib.sha384(data).digest()
        name_b = name.encode("ascii")
        ev = b"AURORA-MBL-V1\0" + struct.pack("<II", kind, verdict) + name_b + b"\0" + sha384
        replay.update(hashlib.sha384(ev).digest())
        entries.append(v._MBL_ENTRY.pack(seq, kind, verdict, len(data), sha384, name_b.ljust(64, b"\0")))
    final = replay.digest()
    total = v._MBL_HEADER.size + len(entries) * v._MBL_ENTRY.size
    blob = v._MBL_HEADER.pack(b"AURMBL01", 1, len(entries), flags, total, uuid_bytes, final) + b"".join(entries)
    return blob, final


def _openssl_keygen_and_sign(alg: str, message: bytes) -> tuple[bytes, bytes, bytes]:
    """Generate an OpenSSL keypair for ``ED25519`` or ``ML-DSA-65`` and return (spki_der, raw_pub, sig)."""
    with tempfile.TemporaryDirectory(prefix="sep-pq-test-") as td:
        priv = Path(td) / "priv.pem"
        pub = Path(td) / "pub.pem"
        msg = Path(td) / "msg.bin"
        sig = Path(td) / "sig.bin"
        subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-out", str(priv)], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        spki_der = sm.canonical_spki_der(pub.read_bytes())
        raw_pub = v.parse_der(spki_der).children()[1].as_bit_string()
        msg.write_bytes(message)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(msg), "-out", str(sig)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        return spki_der, raw_pub, sig.read_bytes()


def _http_req(method: str, url: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        with err:
            return err.code, json.loads(err.read())


class ManifestMlDsa65AndAuraSigTests(unittest.TestCase):
    def test_aura_verdict_codes(self):
        # Numeric codes are part of the AURMBL01 event log ABI.
        for code, name in enumerate(("verified", "bad-format", "unknown-key", "bad-signature",
                                     "rollback", "unsigned", "measured", "test-key")):
            with self.subTest(name=name):
                raw = f"stage1;audit;next-stage;{name};{'0' * 16};0;{'ab' * 32}"
                self.assertEqual(v.parse_prev_stage_evidence(raw).verdict_code, code)

    def test_prev_stage_evidence_parser_classic_and_hybrid(self):
        digest_hex = "ab" * 32
        kid = "0123456789abcdef"

        # 7-field b21/b22 verified record infers alg=1 (ed25519).
        ev_v1 = v.parse_prev_stage_evidence(f"stage1;enforce;next-stage;verified;{kid};3;{digest_hex}")
        self.assertEqual(ev_v1.sig_alg, v.STAGE1_SIG_ALG_ED25519)
        self.assertEqual(ev_v1.sig_alg_name, "ed25519")
        self.assertFalse(ev_v1.alg_explicit)
        self.assertFalse(ev_v1.is_pq_hybrid)
        self.assertEqual(ev_v1.security_version, 3)

        # 7-field unsigned/measured record requires zero key_id and reports alg=0 (none).
        ev_un = v.parse_prev_stage_evidence(f"stage1;audit;next-stage;unsigned;{'0' * 16};0;{digest_hex}")
        self.assertEqual(ev_un.sig_alg, v.STAGE1_SIG_ALG_NONE)
        self.assertEqual(ev_un.sig_alg_name, "none")

        # 8-field b23 hybrid records (ed25519+ml-dsa-65 / 2 / aursig02) and explicit alg=1.
        for tok in ("2", "ed25519+ml-dsa-65", "hybrid-mldsa65", "aursig02"):
            ev_v2 = v.parse_prev_stage_evidence(f"stage1;enforce;next-stage;verified;{kid};7;{digest_hex};{tok}")
            self.assertEqual(ev_v2.sig_alg, v.STAGE1_SIG_ALG_HYBRID_MLDSA65)
            self.assertEqual(ev_v2.sig_alg_name, "ed25519+ml-dsa-65")
            self.assertTrue(ev_v2.alg_explicit)
            self.assertTrue(ev_v2.is_pq_hybrid)

        ev_v1_exp = v.parse_prev_stage_evidence(f"stage1;audit;next-stage;verified;{kid};2;{digest_hex};ed25519")
        self.assertEqual(ev_v1_exp.sig_alg, v.STAGE1_SIG_ALG_ED25519)
        self.assertTrue(ev_v1_exp.alg_explicit)

        # Malformed inputs fail closed.
        for bad in (
            f"stage1;enforce;kernel;verified;{kid};1;{digest_hex}",  # wrong component
            f"stage1;bogus;next-stage;verified;{kid};1;{digest_hex}",  # bad policy
            f"stage1;enforce;next-stage;verified;{kid};1;{digest_hex};rsa",  # unknown alg
            f"stage1;enforce;next-stage;verified;{kid};1;{digest_hex};none",  # signed with alg=none
            f"stage1;audit;next-stage;unsigned;{'0' * 16};0;{digest_hex};2",  # unsigned claiming alg=2
            f"stage1;audit;next-stage;unsigned;{kid};0;{digest_hex}",  # unsigned with non-zero key_id
            f"stage1;enforce;next-stage;verified;{kid};01;{digest_hex}",  # leading zero secver
            f"stage1;enforce;next-stage;verified;{kid};1;{digest_hex};2;extra",  # 9 fields
            f"stage1;enforce;next-stage;verified;{kid};1;{digest_hex}\x00",  # NUL byte
        ):
            with self.assertRaises(ValueError, msg=f"unexpectedly parsed {bad!r}"):
                v.parse_prev_stage_evidence(bad)

    @unittest.skipUnless(sm.openssl_supports_ml_dsa_65(), "OpenSSL ML-DSA-65 not available")
    def test_hybrid_manifest_and_asig_record_with_ml_dsa_65(self):
        now = datetime.datetime(2026, 12, 16, 12, 0, 0, tzinfo=datetime.timezone.utc)
        payload_doc = {
            "schema_version": sm.MANIFEST_SCHEMA_VERSION,
            "channel": "stable",
            "release_id": "aurora-v1.0.0b23",
            "stage1_sha384": "11" * 48,
            "security_version": 3,
            "issued_at": "2026-12-16T00:00:00Z",
            "expires_at": "2027-01-15T00:00:00Z",
        }
        canonical = sm.canonical_manifest_bytes(payload_doc)
        ed_spki, _, ed_sig = _openssl_keygen_and_sign("ED25519", canonical)
        pq_spki, _, pq_sig = _openssl_keygen_and_sign("ML-DSA-65", canonical)

        # Canonical 8 KiB ASIG binary record round-trip for ml-dsa-65 (alg_id = 4).
        rec_bytes = sm.encode_signature_record("ml-dsa-65", pq_spki, pq_sig)
        decoded = sm.decode_signature_record(rec_bytes)
        self.assertEqual(decoded.alg, "ml-dsa-65")
        self.assertEqual(decoded.pubkey_der, pq_spki)
        self.assertEqual(decoded.signature, pq_sig)

        doc = dict(payload_doc)
        doc["signatures"] = [
            {
                "alg": "ed25519",
                "key_id": "rel-ed25519-1",
                "sig_b64": base64.b64encode(ed_sig).decode("ascii"),
                "public_key_b64": base64.b64encode(ed_spki).decode("ascii"),
            },
            {
                "alg": "ml-dsa-65",
                "key_id": "rel-mldsa65-1",
                "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
                "public_key_b64": base64.b64encode(pq_spki).decode("ascii"),
            },
        ]
        trusted = [
            sm.TrustedSigningKey(key_id="rel-ed25519-1", alg="ed25519", pubkey_sha384=sm.pubkey_sha384(ed_spki)),
            sm.TrustedSigningKey(key_id="rel-mldsa65-1", alg="ml-dsa-65", pubkey_sha384=sm.pubkey_sha384(pq_spki)),
        ]
        res = sm.verify_hybrid_manifest(doc, trusted_keys=trusted, now=now, min_security_version=3)
        self.assertTrue(res.valid, res.errors)
        self.assertEqual(res.verified_classical, ["ed25519:rel-ed25519-1"])
        self.assertEqual(res.verified_pq, ["ml-dsa-65:rel-mldsa65-1"])

        # Corrupt 1 byte in ML-DSA-65 signature -> rejected.
        bad_pq = bytearray(pq_sig)
        bad_pq[0] ^= 0x01
        bad_doc = dict(doc)
        bad_doc["signatures"] = [
            doc["signatures"][0],
            dict(doc["signatures"][1], sig_b64=base64.b64encode(bytes(bad_pq)).decode("ascii")),
        ]
        bad_res = sm.verify_hybrid_manifest(bad_doc, trusted_keys=trusted, now=now)
        self.assertFalse(bad_res.valid)

        # Algorithm confusion: ML-DSA-65 SPKI rejected as ml-dsa-87.
        with self.assertRaises(ValueError):
            sm.validate_spki_for_algorithm("ml-dsa-87", pq_spki)

    @unittest.skipUnless(sm.openssl_supports_ml_dsa_65(), "OpenSSL ML-DSA-65 not available")
    def test_aursig01_and_aursig02_verify_and_downgrade_rejection(self):
        payload = b"aurora-stage2-signed-image-bytes"
        digest = hashlib.sha256(payload).digest()

        # Generate real Ed25519 + ML-DSA-65 keys via OpenSSL 3.5+.
        with tempfile.TemporaryDirectory(prefix="aursig-test-") as td:
            ed_priv, ed_pub_p = Path(td) / "ed.key", Path(td) / "ed.pub"
            pq_priv, pq_pub_p = Path(td) / "pq.key", Path(td) / "pq.pub"
            for alg, pr, pu in (("ED25519", ed_priv, ed_pub_p), ("ML-DSA-65", pq_priv, pq_pub_p)):
                subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-out", str(pr)], check=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                subprocess.run(["openssl", "pkey", "-in", str(pr), "-pubout", "-out", str(pu)], check=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            ed_raw = v.parse_der(sm.canonical_spki_der(ed_pub_p.read_bytes())).children()[1].as_bit_string()
            pq_raw = v.parse_der(sm.canonical_spki_der(pq_pub_p.read_bytes())).children()[1].as_bit_string()

            def _sign(priv_path: Path, msg: bytes) -> bytes:
                mp, sp = Path(td) / "m.bin", Path(td) / "s.bin"
                mp.write_bytes(msg)
                subprocess.run(
                    ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_path), "-rawin", "-in", str(mp), "-out", str(sp)],
                    check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                return sp.read_bytes()

            # 1. Classic AURSIG01 (alg=1)
            kid_v1 = sm.aura_key_id(ed_raw)
            hdr_v1 = struct.pack(sm.AURA_SIG_HEADER_FMT, sm.AURA_SIG_MAGIC_V1, 1, 1, 2, sm.AURA_SIG_FORM_IMAGE, len(payload), kid_v1)
            sig_v1 = _sign(ed_priv, sm.AURA_SIG_DOMAIN_V1 + hdr_v1 + digest)
            body_v1 = hdr_v1 + sig_v1

            rec_v1 = sm.verify_aura_sig_record(
                body_v1, payload, ed25519_pub=ed_raw, require_pq=False, min_security_version=2, expected_form=sm.AURA_SIG_FORM_IMAGE
            )
            self.assertEqual(rec_v1.alg, 1)
            self.assertFalse(rec_v1.is_pq_hybrid)

            # Classic alg=1 MUST be rejected under require_pq=True!
            with self.assertRaisesRegex(ValueError, "require_pq"):
                sm.verify_aura_sig_record(body_v1, payload, ed25519_pub=ed_raw, mldsa65_pub=pq_raw, require_pq=True)

            # 2. Hybrid AURSIG02 (alg=2) in 4 KiB aura_sig envelope
            kid_v2 = sm.aura_key_id(ed_raw, pq_raw)
            hdr_v2 = struct.pack(sm.AURA_SIG_HEADER_FMT, sm.AURA_SIG_MAGIC_V2, 2, 2, 4, sm.AURA_SIG_FORM_IMAGE, len(payload), kid_v2)
            msg_v2 = sm.AURA_SIG_DOMAIN_V2 + hdr_v2 + digest
            body_v2 = hdr_v2 + _sign(ed_priv, msg_v2) + _sign(pq_priv, msg_v2)
            self.assertEqual(len(body_v2), sm.AURA_SIG_BODY_V2_LEN)
            env_v2 = b"aura_sig" + struct.pack("<I", 4096) + body_v2 + b"\x00" * (4096 - 12 - len(body_v2))

            rec_v2 = sm.verify_aura_sig_record(
                env_v2, payload, ed25519_pub=ed_raw, mldsa65_pub=pq_raw, require_pq=True,
                min_security_version=4, expected_form=sm.AURA_SIG_FORM_IMAGE,
            )
            self.assertEqual(rec_v2.alg, 2)
            self.assertTrue(rec_v2.is_pq_hybrid)
            self.assertEqual(rec_v2.key_id, kid_v2)

            # Tamper Ed25519 sig -> reject.
            bad_ed = bytearray(body_v2)
            bad_ed[sm.AURA_SIG_HEADER_LEN] ^= 0x80
            with self.assertRaisesRegex(ValueError, "Ed25519"):
                sm.verify_aura_sig_record(bytes(bad_ed), payload, ed25519_pub=ed_raw, mldsa65_pub=pq_raw, require_pq=True)

            # Tamper ML-DSA-65 sig -> reject.
            bad_pq = bytearray(body_v2)
            bad_pq[sm.AURA_SIG_HEADER_LEN + sm.ED25519_SIG_LEN + 17] ^= 0x01
            with self.assertRaisesRegex(ValueError, "ML-DSA-65"):
                sm.verify_aura_sig_record(bytes(bad_pq), payload, ed25519_pub=ed_raw, mldsa65_pub=pq_raw, require_pq=True)

            # Rollback security_version < min_security_version -> reject.
            with self.assertRaisesRegex(ValueError, "rollback"):
                sm.verify_aura_sig_record(body_v2, payload, ed25519_pub=ed_raw, mldsa65_pub=pq_raw, require_pq=True, min_security_version=5)

            # Non-zero envelope padding -> reject.
            bad_env = bytearray(env_v2)
            bad_env[-1] = 1
            with self.assertRaisesRegex(ValueError, "padding"):
                sm.verify_aura_sig_record(bytes(bad_env), payload, ed25519_pub=ed_raw, mldsa65_pub=pq_raw, require_pq=True)


class SepCsrPqAttestationTests(tv._OskaDakFixtureMixin, unittest.TestCase):
    def _verify_with_prev(
        self,
        prev_entries: list[tuple[str, int, str]],
        supplied_prev: dict[str, str] | None,
        *,
        require_pq_stage1: bool = False,
        min_stage2_security_version: int | None = None,
        allowed_stage1_key_ids: list[str] | None = None,
    ):
        nonce = bytes.fromhex("33" * 32)
        items = [
            (1, 0, "stage1-info", self.official_bundle["coih"]),
            (8, 0, "secboot-policy", b"stage=stage2;policy=enforce;state=enforcing;flavour=secure"),
            (4, 0, "esp-dtb", b"dtb-bytes"),
            (5, 0, "esp-kernel", b"kernel-bytes"),
            (7, 6, "cmdline", b"lockdown=integrity"),
        ]
        for label, verdict, raw in prev_entries:
            items.append((2, verdict, label, raw.encode("ascii")))
        mbl_blob, final_digest = _build_mbl(items, flags=0x06)
        slot = tv._csr_slot(digest=final_digest, flags=0x06)
        bundle = self._make_oska_dak_bundle(
            self.official_stage1,
            nonce,
            csr_meta=[
                tv._der_ctx(7, v.encode_der_int(0x2000000000000100)),
                tv._csr_meta(tv._csr_slot(bytes(48), 0, bytes(16)), slot),
            ],
        )
        expected_components = {name: hashlib.sha384(data).digest() for _, _, name, data in items}
        required_verdicts = {name: vd for _, vd, name, _ in items}
        return v.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=bundle["att"],
            expected_nonce=nonce,
            local_policy_im4m=bundle["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=bundle["fuos"],
            im4p_prefix=bundle["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=bundle["payp"],
            expected_ecid=self.ecid,
            event_log_bytes=mbl_blob,
            expected_components=expected_components,
            required_verdicts=required_verdicts,
            require_sealed_hashes_bound=True,
            prev_stage_evidence=supplied_prev,
            require_pq_stage1=require_pq_stage1,
            min_stage2_security_version=min_stage2_security_version,
            allowed_stage1_key_ids=allowed_stage1_key_ids,
            allow_expired_oic_leaf=True,
            now=self.now,
        )

    def test_classic_alg1_vs_hybrid_alg2_and_downgrade_controls(self):
        sha = "aa" * 32
        kid_v1 = "1122334455667788"
        kid_v2 = "8877665544332211"
        raw_v1 = f"stage1;enforce;next-stage;verified;{kid_v1};3;{sha}"
        raw_v2 = f"stage1;enforce;next-stage;verified;{kid_v2};5;{sha};ed25519+ml-dsa-65"

        # 1. Classic 7-field b21/b22 passes when require_pq_stage1=False and reports sig_alg=1, pq_verified=False.
        res_v1 = self._verify_with_prev([("prev-stage-0", 0, raw_v1)], {"prev-stage-0": raw_v1}, require_pq_stage1=False)
        self.assertTrue(res_v1.accepted, res_v1.errors)
        s1 = res_v1.details["measured_boot"]["stage1_info"]
        self.assertEqual(s1["sig_alg"], 1)
        self.assertEqual(s1["sig_alg_name"], "ed25519")
        self.assertFalse(s1["pq_verified"])
        self.assertEqual(s1["min_security_version"], 3)
        self.assertEqual(s1["key_ids"], [kid_v1])

        # 2. Classic alg=1 REJECTED when require_pq_stage1=True (downgrade rejection).
        res_down = self._verify_with_prev([("prev-stage-0", 0, raw_v1)], {"prev-stage-0": raw_v1}, require_pq_stage1=True)
        self.assertFalse(res_down.accepted)
        self.assertEqual(res_down.verdict, v.Verdict.REJECT_CSR_EVENT_LOG_MISMATCH)

        # 3. Hybrid alg=2 passes under require_pq_stage1=True + min_secver + key allowlist.
        res_v2 = self._verify_with_prev(
            [("prev-stage-0", 0, raw_v2)],
            {"prev-stage-0": raw_v2},
            require_pq_stage1=True,
            min_stage2_security_version=5,
            allowed_stage1_key_ids=[kid_v2],
        )
        self.assertTrue(res_v2.accepted, res_v2.errors)
        s1_pq = res_v2.details["measured_boot"]["stage1_info"]
        self.assertEqual(s1_pq["sig_alg"], 2)
        self.assertEqual(s1_pq["sig_alg_name"], "ed25519+ml-dsa-65")
        self.assertTrue(s1_pq["pq_verified"])
        self.assertTrue(s1_pq["pq_policy_required"])
        self.assertEqual(s1_pq["min_security_version"], 5)

        # 4. Tampered prev-stage-0 evidence (claiming alg=2 when AURMBL01 measured alg=1) -> REJECT.
        forged_raw = f"stage1;enforce;next-stage;verified;{kid_v1};3;{sha};ed25519+ml-dsa-65"
        res_tamper = self._verify_with_prev([("prev-stage-0", 0, raw_v1)], {"prev-stage-0": forged_raw}, require_pq_stage1=True)
        self.assertFalse(res_tamper.accepted)
        self.assertIn("SHA-384 mismatch", "; ".join(res_tamper.errors))

        # 5. Missing prev-stage evidence when require_pq_stage1=True -> REJECT.
        res_missing = self._verify_with_prev([("prev-stage-0", 0, raw_v2)], None, require_pq_stage1=True)
        self.assertFalse(res_missing.accepted)

        # 6. Rollback security_version < min_stage2_security_version -> REJECT.
        res_rb = self._verify_with_prev(
            [("prev-stage-0", 0, raw_v2)], {"prev-stage-0": raw_v2}, require_pq_stage1=True, min_stage2_security_version=6
        )
        self.assertFalse(res_rb.accepted)
        self.assertIn("rollback", "; ".join(res_rb.errors))

        # 7. Disallowed key_id -> REJECT.
        res_kid = self._verify_with_prev(
            [("prev-stage-0", 0, raw_v2)],
            {"prev-stage-0": raw_v2},
            require_pq_stage1=True,
            allowed_stage1_key_ids=["0000000000000001"],
        )
        self.assertFalse(res_kid.accepted)
        self.assertIn("allowed_stage1_key_ids", "; ".join(res_kid.errors))

        # 8. Mixed chain (prev-stage-0 alg=2 + prev-stage-1 alg=1) -> effective alg=1, REJECTED under require_pq_stage1=True.
        raw_v1_stage2 = f"stage2;enforce;next-stage;verified;{kid_v1};5;{sha};ed25519"
        res_mixed_ok = self._verify_with_prev(
            [("prev-stage-0", 0, raw_v2), ("prev-stage-1", 0, raw_v1_stage2)],
            {"prev-stage-0": raw_v2, "prev-stage-1": raw_v1_stage2},
            require_pq_stage1=False,
        )
        self.assertTrue(res_mixed_ok.accepted, res_mixed_ok.errors)
        self.assertEqual(res_mixed_ok.details["measured_boot"]["stage1_info"]["sig_alg"], 1)
        self.assertFalse(res_mixed_ok.details["measured_boot"]["stage1_info"]["pq_verified"])

        res_mixed_rej = self._verify_with_prev(
            [("prev-stage-0", 0, raw_v2), ("prev-stage-1", 0, raw_v1_stage2)],
            {"prev-stage-0": raw_v2, "prev-stage-1": raw_v1_stage2},
            require_pq_stage1=True,
        )
        self.assertFalse(res_mixed_rej.accepted)


class SepCsrHttpServicePqPolicyTests(tv._OskaDakFixtureMixin, unittest.TestCase):
    def _start_service(self, items, stage1_policy=None):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        pub_key = ec.generate_private_key(ec.SECP256R1())
        pub_pem = pub_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        manifest = {
            "release": "aurora-v1.0.0b23-pq",
            "expires": int(time.time()) + 3600,
            "values": {name: hashlib.sha384(data).hexdigest() for _, _, name, data in items},
            "verdicts": {name: verdict for _, verdict, name, _ in items},
        }
        if stage1_policy is not None:
            manifest["stage1_policy"] = stage1_policy
        corim = ref.assemble(manifest, pub_pem, _sign_es256(pub_key, ref.signing_input(manifest, pub_pem)))
        rel = root / "release"
        rel.mkdir()
        (rel / "manifest.json").write_text(json.dumps(manifest))
        (rel / "publisher.pem").write_bytes(pub_pem)
        (rel / "release.cbor").write_bytes(corim)
        (rel / "stage1.macho").write_bytes(self.official_stage1)
        (rel / "stage1_pins.json").write_text(json.dumps({"expected_ecid": self.ecid}))
        svc = SepCsrVerifierService(
            rel,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=True,
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        httpd = make_server("127.0.0.1", 0, svc.app)
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        return tmp, httpd, t, f"http://127.0.0.1:{httpd.server_port}"

    def _submit(self, base_url: str, items, prev_evidence=None):
        st, ch = _http_req("POST", f"{base_url}/challenge", {})
        self.assertEqual(st, 200)
        nonce = bytes.fromhex(ch["challenge"])
        mbl_blob, final_digest = _build_mbl(items, flags=0x06)
        slot = tv._csr_slot(digest=final_digest, flags=0x06)
        bundle = self._make_oska_dak_bundle(
            self.official_stage1,
            nonce,
            csr_meta=[
                tv._der_ctx(7, v.encode_der_int(0x2000000000000100)),
                tv._csr_meta(tv._csr_slot(bytes(48), 0, bytes(16)), slot),
            ],
        )
        body = {
            "challenge": ch["challenge"],
            "device_cert_kind": "dcrt",
            "device_cert_chain": [base64.b64encode(c).decode("ascii") for c in self.dcrt_chain],
            "attestation": base64.b64encode(bundle["att"]).decode("ascii"),
            "local_policy": base64.b64encode(bundle["lpol"]).decode("ascii"),
            "fuos_im4m": base64.b64encode(bundle["fuos"]).decode("ascii"),
            "im4p_prefix": base64.b64encode(bundle["prefix"]).decode("ascii"),
            "im4p_payp": base64.b64encode(bundle["payp"]).decode("ascii"),
            "measured_boot_log": base64.b64encode(mbl_blob).decode("ascii"),
        }
        if prev_evidence is not None:
            body["prev_stage_evidence"] = prev_evidence
        return _http_req("POST", f"{base_url}/sep-csr-attest", body)

    def test_http_service_enforces_corim_pq_policy_and_preserves_b22_compat(self):
        sha = "cc" * 32
        kid_pq = "aabbccddeeff0011"
        raw_v1 = f"stage1;enforce;next-stage;verified;{kid_pq};4;{sha}"
        raw_v2 = f"stage1;enforce;next-stage;verified;{kid_pq};4;{sha};ed25519+ml-dsa-65"
        base_items = [
            (1, 0, "stage1-info", self.official_bundle["coih"]),
            (8, 0, "secboot-policy", b"stage=stage2;policy=enforce;state=enforcing;flavour=secure"),
            (4, 0, "esp-dtb", b"dtb-b23"),
            (5, 0, "esp-kernel", b"kernel-b23"),
            (7, 6, "cmdline", b"lockdown=integrity"),
        ]

        # 1. b22 CoRIM (no stage1_policy) accepts classic alg=1 and reports stage1_info.
        items_v1 = base_items + [(2, 0, "prev-stage-0", raw_v1.encode("ascii"))]
        tmp1, httpd1, t1, url1 = self._start_service(items_v1, stage1_policy=None)
        try:
            st, resp = self._submit(url1, items_v1, {"prev-stage-0": raw_v1})
            self.assertEqual(st, 200, resp)
            self.assertFalse(resp["require_pq_stage1"])
            self.assertEqual(resp["stage1_info"]["sig_alg"], 1)
            self.assertFalse(resp["stage1_info"]["pq_verified"])
        finally:
            httpd1.shutdown()
            httpd1.server_close()
            t1.join(timeout=2)
            tmp1.cleanup()

        # 2. b23 CoRIM (require_pq=True, min_security_version=4, allowed_key_ids=[kid_pq])
        items_v2 = base_items + [(2, 0, "prev-stage-0", raw_v2.encode("ascii"))]
        pq_policy = {"min_alg": 2, "require_pq": True, "min_security_version": 4, "allowed_key_ids": [kid_pq]}
        tmp2, httpd2, t2, url2 = self._start_service(items_v2, stage1_policy=pq_policy)
        try:
            st, health = _http_req("GET", f"{url2}/health")
            self.assertEqual(st, 200)
            self.assertTrue(health["require_pq_stage1"])
            self.assertEqual(health["stage1_policy"]["min_alg"], 2)

            # Hybrid alg=2 accepted.
            st, resp = self._submit(url2, items_v2, {"prev-stage-0": raw_v2})
            self.assertEqual(st, 200, resp)
            self.assertTrue(resp["require_pq_stage1"])
            self.assertTrue(resp["stage1_info"]["pq_verified"])
            self.assertEqual(resp["stage1_info"]["sig_alg"], 2)

            # Omitting prev_stage_evidence rejected with 403.
            st, resp = self._submit(url2, items_v2, None)
            self.assertEqual(st, 403, resp)
            self.assertEqual(resp["decision"], "REJECT")
        finally:
            httpd2.shutdown()
            httpd2.server_close()
            t2.join(timeout=2)
            tmp2.cleanup()

        # 3. CoRIM requiring PQ rejects a classic alg=1 boot even if its SHA-384 is pinned in values.
        tmp3, httpd3, t3, url3 = self._start_service(items_v1, stage1_policy=pq_policy)
        try:
            st, resp = self._submit(url3, items_v1, {"prev-stage-0": raw_v1})
            self.assertEqual(st, 403, resp)
            self.assertEqual(resp["decision"], "REJECT")
        finally:
            httpd3.shutdown()
            httpd3.server_close()
            t3.join(timeout=2)
            tmp3.cleanup()


if __name__ == "__main__":
    unittest.main()
