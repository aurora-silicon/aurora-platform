# SPDX-License-Identifier: GPL-2.0-only
"""Compare two independently verified components. No hardware admission verdict."""
import argparse
import base64
import hashlib
import json
import time
from pathlib import Path
from wsgiref.simple_server import make_server

from cryptography.hazmat.primitives import serialization

import reference as ref
from reference import require, sha
from sep_stage1 import manifest, verifier as stage1
from verifier import ReleaseReference, Verifier

GATES = {"authenticity", "freshness", "provenance", "non_forgeability", "discrimination"}


def device_challenge(nonce, key, composite):
    """Proposed v1 binding for the combined UKI profile with its pinned P-256 AK."""
    require(len(nonce) == len(composite) == 32, "binding input")
    spki = key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)
    return sha(b"Aurora/EL2/AK-Binding/v1\0" + nonce + sha(spki) + composite)


def check_image(directory, channel, release_id):
    """Check the exact Stage 1 bytes with independent channel pins and release ID."""
    require(channel in ("stable", "beta", "nightly", "edge"), "channel")
    root = directory / "stage1"
    raw = (root / "manifest.json").read_bytes()
    checked = manifest.verify_hybrid_manifest(
        raw, trusted_keys=root / "keys.json", require_channel=channel)
    require(checked.valid and checked.verified_classical and checked.verified_pq
            and not checked.errors and checked.manifest is not None, "hybrid Stage 1 release")
    release = checked.manifest
    require(release.release_id == release_id, "release mismatch")
    # Manifest signatures cover the payload. Derive each ASIG frame from
    # verified material and compare its exact used length with the declaration.
    records = release.signatures.signatures
    require([r.alg for r in records] == ["ed25519", "ml-dsa-87"], "distribution signature order")
    frames = {}
    for record in records:
        key, signature = record.raw_public_key(), record.raw_signature()
        require(key, "embedded public key")
        frame = manifest.encode_signature_record(record.alg, key, signature)
        decoded = manifest.decode_signature_record(frame)
        require(decoded.alg == record.alg and decoded.record_size == record.record_size
                and decoded.pubkey_der == key and decoded.signature == signature,
                "distribution signature record")
        frames[record.alg] = sha(frame).hex()
    image = (root / "stage1.macho").read_bytes()
    require(hashlib.sha384(image).hexdigest() == release.stage1_sha384, "Stage 1 image")
    return release, image, sha(raw), frames


def preflight(directory, channel, release_id, *, with_reference):
    """Read only the selected public image inputs and optional lab reference."""
    release, _, digest, frames = check_image(directory, channel, release_id)
    receipt = {"channel": channel, "stage1_sha384": release.stage1_sha384,
               "manifest_sha256": digest.hex(), "asig_sha256": frames,
               "lab_reference": "unchecked",
               "hardware_admission": False}
    end = release.expires_at.timestamp()
    if with_reference:
        reference = ReleaseReference(directory)
        require(reference.profile == ref.UKI_PROFILE, "combined UKI profile required")
        require(reference.release == release_id, "reference release mismatch")
        end = min(end, reference.expires)
        receipt["lab_reference"] = "matched"
    require(release.issued_at.timestamp() <= time.time() < end, "release window")
    receipt["expires"] = int(end)
    return receipt


class Stage1Service(Verifier):
    """One operator-enrolled device and release. The client supplies only live evidence."""

    def __init__(self, directory, *, channel):
        super().__init__(directory)
        require(self.profile == ref.UKI_PROFILE, "combined UKI profile required")
        release, image, _, _ = check_image(directory, channel, self.release)
        self.start = release.issued_at.timestamp()
        self.expires = min(self.expires, release.expires_at.timestamp())
        root = directory / "stage1"

        # These are private, per-enrolment inputs. Never load pins or a device identity
        # from the quote request. Neither certificate expiry exception is enabled.
        enrolled = ref.json_object((root / "device.json").read_bytes())
        require(enrolled["osks_oracle_confirmed_safe"] is True, "unconfirmed device assurance")
        identity = {k: enrolled[k] for k in ("expected_ecid", "expected_chip", "expected_bord")}
        require(all(type(n) is int and n >= 0 for n in identity.values())
                and identity["expected_ecid"] > 0, "device identity")
        if release.chip_id is not None:
            require(release.chip_id == identity["expected_chip"], "release chip")
        if release.board_id is not None:
            require(release.board_id == identity["expected_bord"], "release board")
        fuos = (root / "fuos.im4m").read_bytes()
        self.coih = hashlib.sha384(fuos).digest()
        require(sha(self.coih) == ref.digest(self.policy["stage1-coih-sha256"]), "PCR 0 policy")
        if release.approved_coih_sha384 is not None:
            require(self.coih.hex() == release.approved_coih_sha384, "approved coih")
        prefix = (root / "prefix.bin").read_bytes()
        payp = (root / "payp.bin").read_bytes()
        if release.approved_im4p_sha384 is not None:
            require(hashlib.sha384(prefix + image + payp).hexdigest()
                    == release.approved_im4p_sha384, "approved IM4P")
        self.inputs = dict(
            device_cert_kind="dcrt",
            device_cert_chain_ders=[(root / name).read_bytes() for name in ("leaf.der", "issuer.der")],
            trust_anchors=stage1.load_trust_anchors(root / "roots.json"),
            local_policy_im4m=(root / "localpolicy.im4m").read_bytes(),
            approved_stage1_macho=image, fuos_im4m=fuos, im4p_prefix=prefix, im4p_payp=payp,
            expected_coih=self.coih, allow_expired_leaf=False, allow_expired_oic_leaf=False,
            osks_oracle_confirmed_safe=True, **identity)

    def challenge(self):
        require(self.start <= time.time() < self.expires, "release window")
        return super().challenge()

    def appraise(self, obj):
        nonce, composite = self.verify_request(obj, extra_fields=("attestation_der",))
        expected = device_challenge(nonce, self.key, composite)
        evidence = base64.b64decode(obj["attestation_der"], validate=True)
        require(evidence and len(evidence) <= 65536, "device response size")
        try:
            result = stage1.verify_stage1_attestation(
                attestation_der=evidence, expected_nonce=expected, **self.inputs)
        except Exception:
            # The provider's diagnostic messages can include private device data.
            raise ValueError("Stage 1 verification failed") from None
        require(result.accepted and result.verdict == stage1.Verdict.ACCEPT and not result.errors
                and set(result.gates) == GATES and all(v is True for v in result.gates.values()),
                "Stage 1 gates")
        policy = result.details.get("local_policy", {})
        require(policy.get("coih") == self.coih.hex() and
                policy.get("coih_sha256") == self.policy["stage1-coih-sha256"], "Stage 1 event")
        require(self.start <= time.time() < self.expires, "release window")
        # The digest is public. A match alone cannot establish exclusive
        # monitor control of the device proof and quote key.
        return {"verdict": "REJECT", "stage1": "verified", "quote": "verified",
                "reason": "quote-key-binding-unproven"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pins", type=Path)
    parser.add_argument("--channel", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-image", metavar="RELEASE", help="check Stage 1 offline and exit")
    mode.add_argument("--check-release", metavar="RELEASE",
                      help="also check the combined lab reference offline and exit")
    args = parser.parse_args(argv)
    if args.check_image is not None or args.check_release is not None:
        full = args.check_release is not None
        try:
            receipt = preflight(args.pins, args.channel,
                                args.check_release if full else args.check_image,
                                with_reference=full)
        except Exception:
            # Provider exceptions may contain private paths or enrollment data.
            parser.exit(1, "Release preflight failed\n")
        print(json.dumps(receipt, sort_keys=True))
        return
    with make_server("127.0.0.1", 8099, Stage1Service(args.pins, channel=args.channel)) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
