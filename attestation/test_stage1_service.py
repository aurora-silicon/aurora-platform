# SPDX-License-Identifier: GPL-2.0-only
"""Loopback exercises using only synthetic certificates and disposable signers."""
import base64
import contextlib
import datetime
import hashlib
import io
import json
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import reference as ref
import verifier
from sep_stage1 import manifest, test_verifier as factory
from stage1_service import Stage1Service, device_challenge, main, preflight
from test_verifier import ServiceFixture, pem, sign


def b64(data):
    return base64.b64encode(data).decode("ascii")


class BindingVectorTest(unittest.TestCase):
    def test_public_v1_vector(self):
        # P-256 generator, ascending nonce bytes, PCR i filled with byte i.
        key = ec.derive_private_key(1, ec.SECP256R1()).public_key()
        self.assertEqual(verifier.select(verifier.UKI_PCRS).hex(), "00000001000b03ff5e00")
        composite = ref.sha(b"".join(bytes([i]) * 32 for i in verifier.UKI_PCRS))
        self.assertEqual(device_challenge(bytes(range(32)), key, composite).hex(),
                         "4a3b83272c965a453d6ead56aac7297ba6b2b124c188be326dafa76a0168b0ef")


@unittest.skipUnless(manifest.openssl_supports_ml_dsa_87(), "OpenSSL ML-DSA-87 required")
class JoinedTest(ServiceFixture):
    combined = use_ima = pcr11 = True

    def setUp(self):
        device = self.device = factory.TestGate5DiscriminationMatrix2x2()
        issue = factory._make_x509_cert
        self.now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)

        def current_certificate(**kw):
            # The upstream standalone test intentionally expires the OIC leaf.
            # Issue a current synthetic chain and leave all verifier checks untouched.
            kw.update(not_before=self.now - datetime.timedelta(hours=1),
                      not_after=self.now + datetime.timedelta(hours=1))
            return issue(**kw)

        with patch.object(factory, "_make_x509_cert", current_certificate):
            device.setUp()
        self.boot = device.official_bundle
        self.coih = self.boot["coih"]
        super().setUp()

    def service(self, root):
        stage = self.stage = root / "stage1"
        stage.mkdir()
        device = self.device
        for path, data in {"stage1.macho": device.official_stage1,
                           "issuer.der": device.factory_sub_der, "leaf.der": device.dcrt_leaf,
                           "fuos.im4m": self.boot["fuos"], "localpolicy.im4m": self.boot["lpol"],
                           "prefix.bin": self.boot["prefix"], "payp.bin": self.boot["payp"]}.items():
            (stage / path).write_bytes(data)
        (stage / "device.json").write_text(json.dumps(dict(
            expected_ecid=device.ecid, expected_chip=device.chip, expected_bord=device.bord,
            osks_oracle_confirmed_safe=True)))
        (stage / "roots.json").write_text(json.dumps(
            {"roots": {"baa_user_root_ca": {"spki_der_b64": b64(device.baa_root_spki)}}}))
        payload = dict(schema_version=manifest.MANIFEST_SCHEMA_VERSION, channel="edge",
                       release_id=self.manifest["release"], chip_id=device.chip, board_id=device.bord,
                       stage1_sha384=hashlib.sha384(device.official_stage1).hexdigest(),
                       approved_coih_sha384=self.coih.hex(),
                       approved_im4p_sha384=hashlib.sha384(
                           self.boot["prefix"] + device.official_stage1 + self.boot["payp"]).hexdigest(),
                       issued_at=(self.now - datetime.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                       expires_at=(self.now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        keys, signatures = [], []
        message = manifest.canonical_manifest_bytes(payload)
        self.asig = {}
        for alg, size in (("ed25519", 128), ("ml-dsa-87", 7261)):
            private, public = factory._gen_pkey(alg.upper(), pub_der=True)
            signature = factory._sign_rawin(private, message)
            frame = manifest.encode_signature_record(alg, public, signature)
            self.assertEqual(len(frame), 8192)
            self.assertEqual(manifest.decode_signature_record(frame).record_size, size)
            self.asig[alg] = hashlib.sha256(frame).hexdigest()
            keys.append(dict(alg=alg, key_id=alg, pubkey_sha384=manifest.pubkey_sha384(public)))
            signatures.append(dict(alg=alg, key_id=alg, public_key_b64=b64(public),
                                   sig_b64=b64(signature), record_size=size))
        (stage / "keys.json").write_text(json.dumps(dict(keys=keys)))
        (stage / "manifest.json").write_text(json.dumps(dict(payload, signatures=signatures)))
        return Stage1Service(root, channel="edge")

    def evidence(self, change=None, stale=False, variant=None):
        body = json.loads(self.bundle(change))
        nonce = self.device.nonce if stale else bytes.fromhex(body["nonce"])
        # Independent producer. These fixture quotes end in the SHA-256 PCR digest.
        key = self.ak.public_key()
        if variant == "different key":
            key = ec.generate_private_key(ec.SECP256R1()).public_key()
        spki = key.public_bytes(serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo)
        composite = base64.b64decode(body["msg"])[-32:]
        if variant == "double hash":
            composite = ref.sha(composite)
        if variant != "plain nonce":
            nonce = ref.sha(b"Aurora/EL2/AK-Binding/v1\x00" + nonce + ref.sha(spki) + composite)
        # Reuse the signed installation files across fresh responses for one boot.
        with patch.object(factory, "_build_im4m", side_effect=[self.boot["fuos"], self.boot["lpol"]]):
            response = self.device._make_oska_dak_bundle(self.device.official_stage1, nonce)
        body["attestation_der"] = b64(response["att"])
        return json.dumps(body).encode()

    def test_component_results_are_never_admission(self):
        body = self.evidence()
        self.assertEqual(self.post("/quote", body), dict(
            verdict="REJECT", stage1="verified", quote="verified",
            reason="quote-key-binding-unproven"))
        self.assertEqual(self.post("/quote", body), {"verdict": "REJECT"})
        self.assertEqual(self.post("/quote", self.evidence(stale=True)), {"verdict": "REJECT"})
        self.assertFalse(self.app.pending)

    def test_signed_device_challenge_must_bind_the_verified_quote(self):
        for variant in ("plain nonce", "different key", "double hash"):
            with self.subTest(variant=variant):
                self.assertEqual(self.post("/quote", self.evidence(variant=variant)),
                                 {"verdict": "REJECT"})
                self.assertFalse(self.app.pending)

    def test_bad_evidence_spends_the_challenge(self):
        for fields in ({"msg": "!"}, {"ak": "client"}, {"attestation_der": ""}):
            with self.subTest(fields=fields):
                good = self.evidence()
                bad = json.dumps(json.loads(good) | fields).encode()
                self.assertEqual(self.post("/quote", bad), {"verdict": "REJECT"})
                self.assertEqual(self.post("/quote", good), {"verdict": "REJECT"})
                self.assertFalse(self.app.pending)

    def test_measurement_changes(self):
        for change in (self.coih, b"stage2", b"uboot", b"uki", b"cmdline", b"module"):
            with self.subTest(change=change):
                self.assertEqual(self.post("/quote", self.evidence(change)), {"verdict": "REJECT"})

    def test_signed_release_and_enrolment(self):
        with self.assertRaises(ValueError):
            Stage1Service(self.root, channel="stable")
        device = self.stage / "device.json"
        enrolled = json.loads(device.read_bytes())
        for field in ("expected_chip", "expected_bord"):
            device.write_text(json.dumps(enrolled | {field: enrolled[field] + 1}))
            with self.assertRaises(ValueError):
                Stage1Service(self.root, channel="edge")
        device.write_text(json.dumps(enrolled))
        path = self.stage / "manifest.json"
        doc = json.loads(path.read_bytes())
        for entry in doc["signatures"]:
            path.write_text(json.dumps(dict(doc, signatures=[entry])))
            with self.assertRaises(ValueError):
                Stage1Service(self.root, channel="edge")
        path.write_text(json.dumps(doc))
        for path in (self.stage / "stage1.macho", self.stage / "fuos.im4m", self.stage / "payp.bin"):
            original = path.read_bytes()
            path.write_bytes(original + b"!")
            with self.assertRaises(ValueError):
                Stage1Service(self.root, channel="edge")
            path.write_bytes(original)

    def test_no_fallback_and_no_client_authority(self):
        for extra in ({}, {"attestation_der": b64(b"not a certificate response")},
                      {"attestation_der": b64(self.boot["att"]), "allow_expired_leaf": True},
                      {"attestation_der": b64(self.boot["att"]), "trust_anchors": {}}):
            request = json.loads(self.bundle())
            self.assertEqual(self.post("/quote", json.dumps(request | extra)), {"verdict": "REJECT"})

    def test_device_and_nonce_are_server_owned(self):
        request = self.evidence()
        self.app.inputs["expected_ecid"] += 1
        self.assertEqual(self.post("/quote", request), {"verdict": "REJECT"})
        self.app.inputs["expected_ecid"] -= 1
        self.assertEqual(self.post("/quote", request), {"verdict": "REJECT"})
        self.assertFalse(self.app.pending)

    def test_operator_assurance_required(self):
        path = self.stage / "device.json"
        enrolled = json.loads(path.read_bytes())
        for value in (False, 1, "yes"):
            path.write_text(json.dumps(dict(enrolled, osks_oracle_confirmed_safe=value)))
            with self.assertRaises(ValueError):
                Stage1Service(self.root, channel="edge")

    def test_issuer_and_key_pins(self):
        path = self.stage / "keys.json"
        original = json.loads(path.read_bytes())
        for i in range(2):
            keys = json.loads(json.dumps(original))
            keys["keys"][i]["pubkey_sha384"] = "00" * 48
            path.write_text(json.dumps(keys))
            with self.assertRaises(ValueError):
                Stage1Service(self.root, channel="edge")
        self.app.inputs["trust_anchors"] = {}
        self.assertEqual(self.post("/quote", self.evidence()), {"verdict": "REJECT"})

    def test_expiry_between_challenge_and_quote(self):
        request = self.evidence()
        self.app.expires = 0
        self.assertEqual(self.post("/quote", request), {"verdict": "REJECT"})
        self.assertEqual(self.post("/challenge"), {"verdict": "REJECT"})

    def test_offline_inputs_without_enrolment(self):
        for path in self.stage.iterdir():
            if path.name not in {"manifest.json", "keys.json", "stage1.macho"}:
                path.unlink()
        for name in ("ak.pem", "policy.json"):
            (self.root / name).unlink()
        release = self.manifest["release"]
        receipt = preflight(self.root, "edge", release, with_reference=True)
        self.assertEqual(receipt["lab_reference"], "matched")
        self.assertEqual(receipt["asig_sha256"], self.asig)
        self.assertFalse(receipt["hardware_admission"])
        self.assertEqual(receipt["stage1_sha384"],
                         hashlib.sha384(self.device.official_stage1).hexdigest())
        self.assertEqual(receipt["manifest_sha256"],
                         hashlib.sha256((self.stage / "manifest.json").read_bytes()).hexdigest())
        for name in ("inventory.json", "release.cbor", "publisher.pem", "manifest.json"):
            (self.root / name).unlink()
        with self.assertRaises(OSError):
            preflight(self.root, "edge", release, with_reference=True)
        partial = preflight(self.root, "edge", release, with_reference=False)
        self.assertEqual(partial, dict(receipt, lab_reference="unchecked"))
        with self.assertRaises(ValueError):
            preflight(self.root, "edge", "other", with_reference=False)

    def test_offline_reference_matches_selected_image(self):
        publisher = ec.generate_private_key(ec.SECP256R1())
        key = pem(publisher)
        other = dict(self.manifest, release="other")
        raw = sign(publisher, ref.signing_input(other, key))
        (self.root / "publisher.pem").write_bytes(key)
        (self.root / "release.cbor").write_bytes(ref.assemble(other, key, raw))
        (self.root / "manifest.json").write_text(json.dumps(other))
        with self.assertRaisesRegex(ValueError, "reference release mismatch"):
            preflight(self.root, "edge", self.manifest["release"], with_reference=True)

    def test_offline_commands_never_listen(self):
        args = [str(self.root), "--channel", "edge"]
        with patch("stage1_service.make_server") as listen:
            for mode, state in (("--check-image", "unchecked"), ("--check-release", "matched")):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    main([*args, mode, self.manifest["release"]])
                receipt = json.loads(output.getvalue())
                self.assertEqual(receipt["lab_reference"], state)
                self.assertFalse(receipt["hardware_admission"])
            path = self.stage / "manifest.json"
            doc = json.loads(path.read_bytes())
            # Earlier allocation budgets are not the used lengths of ASIG records.
            for index, old in enumerate((256, 7680)):
                entry = doc["signatures"][index]
                size = entry["record_size"]
                entry["record_size"] = old
                path.write_text(json.dumps(doc))
                with self.assertRaises(ValueError):
                    preflight(self.root, "edge", self.manifest["release"], with_reference=False)
                entry["record_size"] = size
            del doc["signatures"][0]["record_size"]
            path.write_text(json.dumps(doc))
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as exit_code:
                main([*args, "--check-image", self.manifest["release"]])
            self.assertEqual(exit_code.exception.code, 1)
            self.assertEqual(errors.getvalue(), "Release preflight failed\n")
            listen.assert_not_called()
