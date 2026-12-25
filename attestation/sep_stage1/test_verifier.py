#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Self-contained unit & integration test suite for SEP Stage 1 attestation verifier
and hybrid post-quantum release manifest verification.

Zero external Python dependencies (Python 3 stdlib + system ``openssl`` CLI).
All cryptographic fixtures use freshly generated ephemeral ECDSA / Ed25519 / ML-DSA-87
keypairs and synthetic device identifiers.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

if __package__:
    from . import manifest as mf
    from . import verifier as va
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from sep_stage1 import manifest as mf  # type: ignore[no-redef]
    from sep_stage1 import verifier as va  # type: ignore[no-redef]


# Synthetic test identifiers (never real hardware identifiers)
TEST_ECID_A = 0x0001020304050607
TEST_ECID_B = 0x0011223344556677
TEST_CHIP_A = 0x9001
TEST_CHIP_B = 0x9002
TEST_BORD_A = 0x10
TEST_BORD_B = 0x20


# ---------------------------------------------------------------------------
# OpenSSL-backed synthetic PKI & IMG4/SEP fixture builders
# ---------------------------------------------------------------------------


def _gen_ec_key(curve: str = "prime256v1") -> Tuple[bytes, bytes]:
    """Return (priv_pem, spki_der)."""
    with tempfile.TemporaryDirectory(prefix="sep-test-key-") as td:
        priv = os.path.join(td, "priv.pem")
        pub = os.path.join(td, "pub.der")
        subprocess.run(
            ["openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", priv],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", priv, "-pubout", "-outform", "DER", "-out", pub],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return Path(priv).read_bytes(), Path(pub).read_bytes()


def _gen_pkey(algorithm: str, *, pub_der: bool = False) -> Tuple[bytes, bytes]:
    """Return (priv_pem, pub_pem_or_der) via openssl genpkey (e.g. ED25519, ML-DSA-87)."""
    with tempfile.TemporaryDirectory(prefix="sep-test-pkey-") as td:
        priv = os.path.join(td, "priv.pem")
        pub = os.path.join(td, "pub.out")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", algorithm, "-out", priv],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cmd = ["openssl", "pkey", "-in", priv, "-pubout", "-out", pub]
        if pub_der:
            cmd.extend(["-outform", "DER"])
        subprocess.run(
            cmd,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return Path(priv).read_bytes(), Path(pub).read_bytes()


def _sign_ecdsa(priv_pem: bytes, data: bytes, hash_name: str = "sha256") -> bytes:
    with tempfile.TemporaryDirectory(prefix="sep-test-sig-") as td:
        priv = os.path.join(td, "priv.pem")
        Path(priv).write_bytes(priv_pem)
        proc = subprocess.run(
            ["openssl", "dgst", f"-{hash_name}", "-sign", priv],
            input=data,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return proc.stdout


def _sign_rawin(priv_pem: bytes, data: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="sep-test-rawsig-") as td:
        priv = os.path.join(td, "priv.pem")
        msg = os.path.join(td, "msg.bin")
        sig = os.path.join(td, "sig.bin")
        Path(priv).write_bytes(priv_pem)
        Path(msg).write_bytes(data)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", msg, "-out", sig],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return Path(sig).read_bytes()


def _der_seq(*parts: bytes) -> bytes:
    return va.encode_der_tlv(0, True, 0x10, b"".join(parts))


def _der_set(*parts: bytes) -> bytes:
    return va.encode_der_tlv(0, True, 0x11, b"".join(parts))


def _der_oct(b: bytes) -> bytes:
    return va.encode_der_tlv(0, False, 0x04, b)


def _der_ia5(s: str) -> bytes:
    return va.encode_der_tlv(0, False, 0x16, s.encode("ascii"))


def _der_utf8(s: str) -> bytes:
    return va.encode_der_tlv(0, False, 0x0C, s.encode("utf-8"))


def _der_bool(v: bool) -> bytes:
    return va.encode_der_tlv(0, False, 0x01, b"\xff" if v else b"\x00")


def _der_bitstr(b: bytes) -> bytes:
    return va.encode_der_tlv(0, False, 0x03, b"\x00" + b)


def _der_ctx(tag: int, inner: bytes) -> bytes:
    return va.encode_der_tlv(2, True, tag, inner)


def _der_priv_4cc(tag4: bytes, inner: bytes) -> bytes:
    return va.encode_der_tlv(3, True, int.from_bytes(tag4, "big"), inner)


def _der_dn(cn: str) -> bytes:
    atv = _der_seq(va.encode_der_oid("2.5.4.3"), _der_utf8(cn))
    return _der_seq(_der_set(atv))


def _der_gentime(dt: datetime.datetime) -> bytes:
    return va.encode_der_tlv(0, False, 0x18, dt.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def _der_ext(oid: str, val_der: bytes, critical: bool = False) -> bytes:
    parts = [va.encode_der_oid(oid)]
    if critical:
        parts.append(_der_bool(True))
    parts.append(_der_oct(val_der))
    return _der_seq(*parts)


def _der_4cc_prop(tag4: bytes, val_tlv: bytes) -> bytes:
    return _der_priv_4cc(tag4, _der_seq(_der_ia5(tag4.decode("ascii")), val_tlv))


def _make_dak_role_ext(purpose: int = va.CERT_PURPOSE_DAK, dak_flag: int = 1) -> bytes:
    return _der_ext(
        va.OID_EXT_KEY_USAGE_ATTR,
        _der_seq(
            _der_ctx(10, va.encode_der_int(purpose)),
            _der_ctx(1201, va.encode_der_int(dak_flag)),
            _der_ctx(5, _der_oct(b"ssca")),
        ),
    )


def _make_oic_role_exts(ecid: int, chip: int, bord: int) -> List[bytes]:
    kua = _der_ext(
        va.OID_EXT_KEY_USAGE_ATTR,
        _der_seq(
            _der_ctx(10, va.encode_der_int(va.CERT_PURPOSE_OIK)),
            _der_ctx(1201, va.encode_der_int(0)),
            _der_ctx(5, _der_oct(b"ssca")),
        ),
    )
    img4 = _der_ext(
        va.OID_EXT_IMG4_CONSTRAINTS,
        _der_seq(
            _der_priv_4cc(
                b"MANP",
                _der_seq(
                    _der_ia5("MANP"),
                    _der_set(
                        _der_4cc_prop(b"ECID", va.encode_der_int(ecid)),
                        _der_4cc_prop(b"CHIP", va.encode_der_int(chip)),
                        _der_4cc_prop(b"BORD", va.encode_der_int(bord)),
                    ),
                ),
            )
        ),
    )
    return [kua, img4]


def _make_x509_cert(
    *,
    subject_cn: str,
    issuer_cn: str,
    subject_spki: bytes,
    issuer_priv_pem: bytes,
    sig_alg_oid: str = va.OID_ECDSA_SHA256,
    hash_name: str = "sha256",
    not_before: datetime.datetime,
    not_after: datetime.datetime,
    is_ca: bool = False,
    aki_hex: Optional[str] = None,
    extra_exts: Optional[List[bytes]] = None,
    serial: int = 1,
) -> bytes:
    sig_alg = _der_seq(va.encode_der_oid(sig_alg_oid))
    exts: List[bytes] = []
    bc = _der_seq(_der_bool(True)) if is_ca else _der_seq()
    exts.append(_der_ext(va.OID_EXT_BASIC_CONSTRAINTS, bc, critical=True))
    if is_ca:
        # keyCertSign (bit 5 -> 0x04; 2 unused trailing bits so bit 5 is clean)
        exts.append(_der_ext(va.OID_EXT_KEY_USAGE, va.encode_der_tlv(0, False, 0x03, b"\x02\x04"), critical=True))
    ski_bytes = bytes.fromhex(va.spki_skid(subject_spki))
    exts.append(_der_ext(va.OID_EXT_SKI, _der_oct(ski_bytes)))
    if aki_hex:
        exts.append(_der_ext(va.OID_EXT_AKI, _der_seq(va.encode_der_tlv(2, False, 0, bytes.fromhex(aki_hex)))))
    if extra_exts:
        exts.extend(extra_exts)

    tbs = _der_seq(
        _der_ctx(0, va.encode_der_int(2)),  # v3
        va.encode_der_int(serial),
        sig_alg,
        _der_dn(issuer_cn),
        _der_seq(_der_gentime(not_before), _der_gentime(not_after)),
        _der_dn(subject_cn),
        subject_spki,
        _der_ctx(3, _der_seq(*exts)),
    )
    sig = _sign_ecdsa(issuer_priv_pem, tbs, hash_name=hash_name)
    return _der_seq(tbs, sig_alg, _der_bitstr(sig))


def _build_im4p(macho: bytes, desc: str = "aurora-stage1-test") -> Tuple[bytes, bytes, bytes]:
    """Return (im4p_prefix, macho, im4p_payp) forming a valid IM4P 'fuos' SEQUENCE."""
    payp_tlv = _der_seq(_der_ia5("PAYP"), _der_set(_der_4cc_prop(b"kcbf", va.encode_der_int(0))))
    inner_before_payload = _der_ia5("IM4P") + _der_ia5("fuos") + _der_ia5(desc)
    oct_header = b"\x04" + va.encode_der_length(len(macho))
    total_body_len = len(inner_before_payload) + len(oct_header) + len(macho) + len(payp_tlv)
    seq_header = b"\x30" + va.encode_der_length(total_body_len)
    im4p_prefix = seq_header + inner_before_payload + oct_header
    return im4p_prefix, macho, payp_tlv


def _build_im4m(
    *,
    ecid: int,
    chip: int,
    bord: int,
    coih: Optional[bytes],
    fuos_dgst: Optional[bytes],
    oik_priv_pem: bytes,
    oic_chain_ders: List[bytes],
    lpnh: bytes = b"\x11" * 48,
    sdom: Optional[int] = 1,
    cpro: Optional[bool] = True,
    csec: Optional[bool] = True,
    hrlp: Optional[bool] = None,
    extra_manp_props: Optional[List[bytes]] = None,
    extra_fuos_props: Optional[List[bytes]] = None,
) -> bytes:
    manp_items = [
        _der_4cc_prop(b"BORD", va.encode_der_int(bord)),
        _der_4cc_prop(b"CHIP", va.encode_der_int(chip)),
        _der_4cc_prop(b"ECID", va.encode_der_int(ecid)),
        _der_4cc_prop(b"lpnh", _der_oct(lpnh)),
    ]
    if sdom is not None:
        manp_items.append(_der_4cc_prop(b"SDOM", va.encode_der_int(sdom)))
    if cpro is not None:
        manp_items.append(_der_4cc_prop(b"CPRO", _der_bool(cpro)))
    if csec is not None:
        manp_items.append(_der_4cc_prop(b"CSEC", _der_bool(csec)))
    # LocalPolicy manifests carry hrlp=True; fuos.im4m omits hrlp unless explicitly requested.
    include_hrlp = (fuos_dgst is None) if hrlp is None else hrlp
    if include_hrlp is not False:
        manp_items.append(_der_4cc_prop(b"hrlp", _der_bool(bool(include_hrlp))))
    if coih is not None:
        manp_items.append(_der_4cc_prop(b"coih", _der_oct(coih)))
    if extra_manp_props:
        manp_items.extend(extra_manp_props)
    manp_entry = _der_priv_4cc(b"MANP", _der_seq(_der_ia5("MANP"), _der_set(*manp_items)))

    manb_entries = [manp_entry]
    if fuos_dgst is not None:
        fuos_items = [
            _der_4cc_prop(b"DGST", _der_oct(fuos_dgst)),
            _der_4cc_prop(b"EKEY", _der_bool(True)),
        ]
        if extra_fuos_props:
            fuos_items.extend(extra_fuos_props)
        manb_entries.append(_der_priv_4cc(b"fuos", _der_seq(_der_ia5("fuos"), _der_set(*fuos_items))))
    manb_set = _der_set(_der_priv_4cc(b"MANB", _der_seq(_der_ia5("MANB"), _der_set(*manb_entries))))
    sig = _sign_ecdsa(oik_priv_pem, manb_set, hash_name="sha384")
    certs_seq = _der_seq(*oic_chain_ders)
    return _der_seq(_der_ia5("IM4M"), va.encode_der_int(0), manb_set, _der_oct(sig), certs_seq)


def _build_attest_blob(
    *,
    signer_priv_pem: bytes,
    declared_spki: bytes,
    pka_flags: int,
    pka_slots: Dict[int, bytes],
    sig_alg_oid: Optional[str] = None,
    hash_name: Optional[str] = None,
    unsigned: bool = False,
    pka_tag4: bytes = b"ssca",
) -> bytes:
    hdr8 = pka_tag4 + pka_flags.to_bytes(4, "little")
    slot_nodes = [_der_ctx(0, _der_oct(hdr8))]
    for tag, val in sorted(pka_slots.items()):
        slot_nodes.append(_der_ctx(tag, _der_oct(val)))
    if unsigned:
        sig_alg = _der_seq(va.encode_der_oid(va.OID_UNSIGNED_SELF_BLOB))
        return _der_seq(va.encode_der_int(2), sig_alg, declared_spki, *slot_nodes)
    curve_hash, preimage = va.build_attest_blob_preimage(declared_spki, hdr8, pka_slots)
    eff_hash = hash_name or curve_hash
    if sig_alg_oid is None:
        sig_alg_oid = va.OID_ECDSA_SHA384 if eff_hash == "sha384" else va.OID_ECDSA_SHA256
    sig_alg = _der_seq(va.encode_der_oid(sig_alg_oid))
    sig = _sign_ecdsa(signer_priv_pem, preimage, hash_name=eff_hash)
    return _der_seq(va.encode_der_int(2), sig_alg, _der_bitstr(sig), declared_spki, *slot_nodes)


def _build_oskc2_v0(
    *,
    outer_signer_priv: bytes,
    osk_blob: bytes,
    self_blob: bytes,
    nonce: bytes,
    aa_blob: Optional[bytes] = None,
    extra_meta: Optional[List[bytes]] = None,
    purpose: int = 2,
    os_type: int = 3,
    sig_alg_oid: str = va.OID_ECDSA_SHA256,
    hash_name: str = "sha256",
) -> bytes:
    meta_items = [
        _der_ctx(1, _der_oct(nonce)),
        _der_ctx(10, va.encode_der_int(purpose)),
        _der_ctx(14, va.encode_der_int(os_type)),
    ]
    if extra_meta:
        meta_items.extend(extra_meta)
    meta = _der_seq(*meta_items)
    tbs_elems = [va.encode_der_int(1), meta, osk_blob, self_blob]
    if aa_blob is not None:
        tbs_elems.append(_der_ctx(0, aa_blob))
    tbs_req = _der_seq(*tbs_elems)
    sig_alg = _der_seq(va.encode_der_oid(sig_alg_oid))
    sig = _sign_ecdsa(outer_signer_priv, tbs_req, hash_name=hash_name)
    return _der_seq(tbs_req, sig_alg, _der_bitstr(sig))


def _build_attest_v3(*, aa_blob: bytes, nonce: bytes) -> bytes:
    inner_0 = _der_ctx(0, _der_seq(va.encode_der_int(1), _der_oct(b"meta"), aa_blob))
    nonce_1 = _der_ctx(1, _der_oct(nonce))
    items_raw = inner_0 + nonce_1
    digest = hashlib.sha256(items_raw).digest()
    body = _der_seq(va.encode_der_int(3), _der_oct(digest), inner_0, nonce_1)
    return _der_seq(va.encode_der_int(3), body)


# ---------------------------------------------------------------------------
# 1. Trust Anchor Loading, Fail-Closed Behavior & TBPM Tests
# ---------------------------------------------------------------------------


class TestIM4PFraming(unittest.TestCase):
    # LZFSE stored block containing four synthetic bytes and the end marker.
    stream = b"bvx-" + (4).to_bytes(4, "little") + b"test" + b"bvx$"
    pair = _der_seq(va.encode_der_int(1), va.encode_der_int(4))
    prop = _der_4cc_prop(b"kcbf", va.encode_der_int(0))
    payp = _der_seq(_der_ia5("PAYP"), _der_set(prop))

    @staticmethod
    def frame(payload, tail):
        whole = _der_seq(_der_ia5("IM4P"), _der_ia5("fuos"), _der_ia5("test"),
                         _der_oct(payload), tail)
        return whole[:len(whole) - len(payload) - len(tail)], hashlib.sha384(whole).hexdigest()

    def test_approved_payloads(self):
        for payload, tail in ((b"macho", b""), (b"macho", self.payp),
                              (self.stream, self.pair), (self.stream, self.pair + _der_ctx(0, self.payp))):
            with self.subTest(tail=tail):
                prefix, digest = self.frame(payload, tail)
                ok, info, errors = va.verify_im4p_stage1_digest(prefix, payload, tail, digest)
                self.assertTrue(ok, errors)
                self.assertEqual(info.get("has_payp", False), bool(tail and tail != self.pair))
                if payload == self.stream:
                    self.assertEqual(info["im4p_uncompressed_size"], 4)

    def test_invalid_metadata_even_with_matching_digest(self):
        integer = va.encode_der_int
        wrapped = _der_ctx(0, self.payp)
        for tail in (
            _der_seq(integer(1)), _der_seq(integer(1), integer(4), integer(0)),
            _der_seq(integer(1), integer(1 << 32)),
            _der_seq(integer(2), integer(4)), _der_seq(integer(1), _der_oct(b"1")),
            _der_seq(integer(1), b"\x02\x01\xff"), _der_seq(integer(1), b"\x02\x02\x00\x04"),
            _der_seq(integer(1), integer(0)), _der_seq(integer(1), integer(va._MAX_STAGE1_UNCOMPRESSED_SIZE + 1)),
            self.pair + self.pair, self.pair + self.payp, wrapped + self.pair,
            self.pair + _der_ctx(1, self.payp), self.pair + _der_ctx(0, self.payp * 2),
            self.pair + _der_ctx(0, _der_seq(_der_ia5("KBAG"), _der_set())),
            self.pair + _der_ctx(0, _der_seq(_der_ia5("PAYP"), _der_set(self.prop, self.prop))),
            self.pair + _der_ctx(0, _der_seq(_der_ia5("PAYP"), _der_set(_der_4cc_prop(b"kcbf", _der_bool(True))))),
            self.pair + wrapped * 2,
        ):
            with self.subTest(tail=tail):
                prefix, digest = self.frame(self.stream, tail)
                ok, _, errors = va.verify_im4p_stage1_digest(prefix, self.stream, tail, digest)
                self.assertFalse(ok, errors)

    def test_tampered_stream_or_suffix(self):
        tail = self.pair + _der_ctx(0, self.payp)
        prefix, digest = self.frame(self.stream, tail)
        for payload, suffix in ((self.stream.replace(b"test", b"evil"), tail),
                                (self.stream, tail[:-1] + b"\x01")):
            ok, _, errors = va.verify_im4p_stage1_digest(prefix, payload, suffix, digest)
            self.assertFalse(ok)
            self.assertTrue(any("SHA-384" in e for e in errors), errors)


class TestTrustAnchorsAndTBPM(unittest.TestCase):
    def test_load_trust_anchors_from_json_and_directory(self) -> None:
        root_priv, root_spki = _gen_ec_key("secp384r1")
        sep_priv, sep_spki = _gen_ec_key("secp384r1")
        now = datetime.datetime(2026, 12, 15, tzinfo=datetime.timezone.utc)
        sep_cert_der = _make_x509_cert(
            subject_cn="Test SEP Root CA",
            issuer_cn="Test SEP Root CA",
            subject_spki=sep_spki,
            issuer_priv_pem=sep_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=now - datetime.timedelta(days=1),
            not_after=now + datetime.timedelta(days=365),
            is_ca=True,
        )

        with tempfile.TemporaryDirectory(prefix="sep-anchors-") as td:
            d = Path(td)
            (d / "baa_user_root_ca.pem").write_bytes(va.spki_der_to_pem(root_spki))
            (d / "sep_root_ca.der").write_bytes(sep_cert_der)

            dir_anchors = va.load_trust_anchors(d)
            self.assertEqual(set(dir_anchors.keys()), {"baa_user_root_ca", "sep_root_ca"})
            self.assertEqual(dir_anchors["baa_user_root_ca"].skid, va.spki_skid(root_spki))
            self.assertEqual(dir_anchors["sep_root_ca"].skid, va.spki_skid(sep_spki))

            bundle_path = d / "bundle.json"
            bundle_path.write_text(
                json.dumps(
                    {
                        "roots": {
                            "baa_user_root_ca": {
                                "name": "Test BAA User Root CA",
                                "spki_pem": va.spki_der_to_pem(root_spki).decode("ascii"),
                                "skid": va.spki_skid(root_spki),
                            },
                            "sep_root_ca": {
                                "name": "Test SEP Root CA",
                                "path": "sep_root_ca.der",
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            json_anchors = va.load_trust_anchors(bundle_path)
            self.assertEqual(json_anchors["baa_user_root_ca"].spki_der, va.normalize_spki_der(root_spki))
            self.assertEqual(json_anchors["sep_root_ca"].spki_der, va.normalize_spki_der(sep_spki))

            # Mismatched SKID in bundle MUST fail closed
            bad_bundle = d / "bad.json"
            bad_bundle.write_text(
                json.dumps(
                    {
                        "roots": {
                            "baa_user_root_ca": {
                                "spki_der_hex": root_spki.hex(),
                                "skid": "00" * 20,
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                va.load_trust_anchors(bad_bundle)

    def test_missing_or_empty_trust_anchors_fails_closed(self) -> None:
        _, spki = _gen_ec_key("prime256v1")
        priv, _ = _gen_ec_key("prime256v1")
        now = datetime.datetime(2026, 12, 15, tzinfo=datetime.timezone.utc)
        cert = _make_x509_cert(
            subject_cn="leaf",
            issuer_cn="leaf",
            subject_spki=spki,
            issuer_priv_pem=priv,
            not_before=now - datetime.timedelta(days=1),
            not_after=now + datetime.timedelta(days=10),
        )
        res_none = va.verify_x509_chain([cert], ("baa_user_root_ca",), trust_anchors=None, now=now)
        self.assertFalse(res_none.valid)
        self.assertTrue(any("no trust anchors" in e.lower() for e in res_none.errors))

        res_empty = va.verify_x509_chain([cert], ("baa_user_root_ca",), trust_anchors={}, now=now)
        self.assertFalse(res_empty.valid)
        self.assertTrue(any("empty" in e.lower() for e in res_empty.errors))

    def test_tbpm_excludes_manx_tags_and_includes_coih(self) -> None:
        oik_priv, oik_spki = _gen_ec_key("secp384r1")
        now = datetime.datetime(2026, 12, 15, tzinfo=datetime.timezone.utc)
        dummy_cert = _make_x509_cert(
            subject_cn="oic",
            issuer_cn="oic",
            subject_spki=oik_spki,
            issuer_priv_pem=oik_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=now - datetime.timedelta(days=1),
            not_after=now + datetime.timedelta(days=30),
        )
        coih_a = b"\xaa" * 48
        coih_b = b"\xbb" * 48
        im1 = va.parse_im4m(
            _build_im4m(
                ecid=TEST_ECID_A,
                chip=TEST_CHIP_A,
                bord=TEST_BORD_A,
                coih=coih_a,
                fuos_dgst=None,
                oik_priv_pem=oik_priv,
                oic_chain_ders=[dummy_cert],
                lpnh=b"\x01" * 48,
            )
        )
        im2 = va.parse_im4m(
            _build_im4m(
                ecid=TEST_ECID_B,
                chip=TEST_CHIP_A,
                bord=TEST_BORD_A,
                coih=coih_a,
                fuos_dgst=None,
                oik_priv_pem=oik_priv,
                oic_chain_ders=[dummy_cert],
                lpnh=b"\x02" * 48,
            )
        )
        im3 = va.parse_im4m(
            _build_im4m(
                ecid=TEST_ECID_A,
                chip=TEST_CHIP_A,
                bord=TEST_BORD_A,
                coih=coih_b,
                fuos_dgst=None,
                oik_priv_pem=oik_priv,
                oic_chain_ders=[dummy_cert],
                lpnh=b"\x01" * 48,
            )
        )
        self.assertEqual(im1.tbpm, im2.tbpm)
        self.assertNotEqual(im1.tbpm, im3.tbpm)


# ---------------------------------------------------------------------------
# 2. All 6 Decisive PoC Verdicts, Uncertified OSK Gate & Cert Chain Hygiene
# ---------------------------------------------------------------------------


class TestStage1PoCVerdictsAndHardGates(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime.datetime(2026, 12, 15, 12, 0, tzinfo=datetime.timezone.utc)
        self.sep_root_priv, self.sep_root_spki = _gen_ec_key("secp384r1")
        self.baa_root_priv, self.baa_root_spki = _gen_ec_key("secp384r1")
        self.trust_anchors = {
            "sep_root_ca": {
                "name": "Test SEP Root CA",
                "skid": va.spki_skid(self.sep_root_spki),
                "spki_der": self.sep_root_spki,
            },
            "baa_user_root_ca": {
                "name": "Test Attestation User Root CA",
                "skid": va.spki_skid(self.baa_root_spki),
                "spki_der": self.baa_root_spki,
            },
        }

        self.ucrt_sub_priv, self.ucrt_sub_spki = _gen_ec_key("prime256v1")
        self.ucrt_sub_der = _make_x509_cert(
            subject_cn="Test UCRT Sub CA",
            issuer_cn="Test SEP Root CA",
            subject_spki=self.ucrt_sub_spki,
            issuer_priv_pem=self.sep_root_priv,
            sig_alg_oid=va.OID_ECDSA_SHA256,
            hash_name="sha256",
            not_before=self.now - datetime.timedelta(days=365),
            not_after=self.now + datetime.timedelta(days=1000),
            is_ca=True,
            aki_hex=va.spki_skid(self.sep_root_spki),
            extra_exts=[_der_ext(va.OID_EXT_UCRT_SUBCA, _der_ia5("ucrt"), critical=True)],
        )

        self.baa_sub_priv, self.baa_sub_spki = _gen_ec_key("secp384r1")
        self.baa_sub_der = _make_x509_cert(
            subject_cn="Test Attestation User Sub CA",
            issuer_cn="Test Attestation User Root CA",
            subject_spki=self.baa_sub_spki,
            issuer_priv_pem=self.baa_root_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=365),
            not_after=self.now + datetime.timedelta(days=1000),
            is_ca=True,
            aki_hex=va.spki_skid(self.baa_root_spki),
        )

        self.dev_a = self._provision_device(ecid=TEST_ECID_A, chip=TEST_CHIP_A, bord=TEST_BORD_A)
        self.dev_b = self._provision_device(ecid=TEST_ECID_B, chip=TEST_CHIP_A, bord=TEST_BORD_A)

        self.official_stage1 = b"\xcf\xfa\xed\xfe" + b"AURORA-S1-OFFICIAL-ENFORCING-TEST" * 64
        self.modified_stage1 = b"\xcf\xfa\xed\xfe" + b"AURORA-S1-MODIFIED-LOCAL-TEST-BIN" * 64

    def _provision_device(self, ecid: int, chip: int, bord: int) -> Dict[str, Any]:
        uik_priv, uik_spki = _gen_ec_key("prime256v1")
        oik_priv, oik_spki = _gen_ec_key("secp384r1")
        dev_props = _der_set(
            _der_4cc_prop(b"CHIP", va.encode_der_int(chip)),
            _der_4cc_prop(b"ECID", va.encode_der_int(ecid)),
            _der_4cc_prop(b"BORD", va.encode_der_int(bord)),
        )
        ucrt_leaf = _make_x509_cert(
            subject_cn=f"{chip:08x}-{ecid:016x}",
            issuer_cn="Test UCRT Sub CA",
            subject_spki=uik_spki,
            issuer_priv_pem=self.ucrt_sub_priv,
            not_before=self.now - datetime.timedelta(days=10),
            not_after=self.now - datetime.timedelta(days=3),
            aki_hex=va.spki_skid(self.ucrt_sub_spki),
            extra_exts=[_der_ext(va.OID_EXT_DEVICE_PROPS, dev_props)],
        )
        oic_leaf = _make_x509_cert(
            subject_cn=f"oic-{ecid:016x}",
            issuer_cn="Test Attestation User Sub CA",
            subject_spki=oik_spki,
            issuer_priv_pem=self.baa_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=10),
            not_after=self.now - datetime.timedelta(days=7),
            aki_hex=va.spki_skid(self.baa_sub_spki),
            extra_exts=_make_oic_role_exts(ecid, chip, bord),
        )
        return {
            "ecid": ecid,
            "chip": chip,
            "bord": bord,
            "uik_priv": uik_priv,
            "uik_spki": uik_spki,
            "oik_priv": oik_priv,
            "oik_spki": oik_spki,
            "ucrt_chain": [ucrt_leaf, self.ucrt_sub_der],
            "oic_chain": [oic_leaf, self.baa_sub_der],
        }

    def _make_boot_bundle(self, dev: Dict[str, Any], stage1_bytes: bytes, nonce: bytes) -> Dict[str, bytes]:
        prefix, macho, payp = _build_im4p(stage1_bytes)
        fuos_dgst = hashlib.sha384(prefix + macho + payp).digest()
        fuos_im4m = _build_im4m(
            ecid=dev["ecid"],
            chip=dev["chip"],
            bord=dev["bord"],
            coih=None,
            fuos_dgst=fuos_dgst,
            oik_priv_pem=dev["oik_priv"],
            oic_chain_ders=dev["oic_chain"],
        )
        coih = hashlib.sha384(fuos_im4m).digest()
        lpol_im4m = _build_im4m(
            ecid=dev["ecid"],
            chip=dev["chip"],
            bord=dev["bord"],
            coih=coih,
            fuos_dgst=None,
            oik_priv_pem=dev["oik_priv"],
            oic_chain_ders=dev["oic_chain"],
        )
        tbpm = va.parse_im4m(lpol_im4m).tbpm
        slot10 = nonce + (b"\x00" * (48 - len(nonce)))
        osk_blob = _build_attest_blob(
            signer_priv_pem=dev["uik_priv"],
            declared_spki=dev["uik_spki"],
            pka_flags=0x42000,  # useNonce | useTBMAP
            pka_tag4=b"ssca",
            pka_slots={10: slot10, 14: tbpm},
        )
        self_blob = _build_attest_blob(
            signer_priv_pem=dev["uik_priv"],
            declared_spki=dev["uik_spki"],
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            unsigned=True,
        )
        att_der = _build_oskc2_v0(
            outer_signer_priv=dev["uik_priv"],
            osk_blob=osk_blob,
            self_blob=self_blob,
            nonce=nonce,
        )
        return {
            "lpol": lpol_im4m,
            "fuos": fuos_im4m,
            "prefix": prefix,
            "payp": payp,
            "tbpm": tbpm,
            "coih": coih,
            "att": att_der,
        }

    def test_verdict_1_accept_official_stage1(self) -> None:
        nonce = os.urandom(32)
        b = self._make_boot_bundle(self.dev_a, self.official_stage1, nonce)
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dev_a["ucrt_chain"],
            device_cert_kind="ucrt",
            attestation_der=b["att"],
            expected_nonce=nonce,
            local_policy_im4m=b["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=b["fuos"],
            im4p_prefix=b["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=b["payp"],
            expected_ecid=self.dev_a["ecid"],
            now=self.now,
            allow_expired_leaf=True,
        )
        self.assertTrue(res.accepted, res.to_dict())
        self.assertEqual(res.verdict, va.Verdict.ACCEPT)
        self.assertTrue(all(res.gates.values()), res.gates)
        self.assertEqual(
            res.details["local_policy"]["coih_sha256"],
            hashlib.sha256(b["coih"]).hexdigest(),
        )

    def test_verdict_2_reject_modified_locally_authorized_stage1(self) -> None:
        nonce = os.urandom(32)
        b = self._make_boot_bundle(self.dev_a, self.modified_stage1, nonce)
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dev_a["ucrt_chain"],
            device_cert_kind="ucrt",
            attestation_der=b["att"],
            expected_nonce=nonce,
            local_policy_im4m=b["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=b["fuos"],
            im4p_prefix=b["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=b["payp"],
            expected_ecid=self.dev_a["ecid"],
            now=self.now,
            allow_expired_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_UNAPPROVED_STAGE1)
        self.assertFalse(res.gates["discrimination"])

    def test_verdict_3_reject_replayed_local_policy(self) -> None:
        nonce = os.urandom(32)
        b_booted = self._make_boot_bundle(self.dev_a, self.modified_stage1, nonce)
        b_official = self._make_boot_bundle(self.dev_a, self.official_stage1, nonce)
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dev_a["ucrt_chain"],
            device_cert_kind="ucrt",
            attestation_der=b_booted["att"],
            expected_nonce=nonce,
            local_policy_im4m=b_official["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=b_official["fuos"],
            im4p_prefix=b_official["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=b_official["payp"],
            expected_ecid=self.dev_a["ecid"],
            now=self.now,
            allow_expired_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_TBPM_MISMATCH)
        self.assertFalse(res.gates["provenance"])

    def test_verdict_4_reject_wrong_nonce_replay(self) -> None:
        old_nonce = b"\x01" * 32
        fresh_nonce = b"\x02" * 32
        b = self._make_boot_bundle(self.dev_a, self.official_stage1, old_nonce)
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dev_a["ucrt_chain"],
            device_cert_kind="ucrt",
            attestation_der=b["att"],
            expected_nonce=fresh_nonce,
            local_policy_im4m=b["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=b["fuos"],
            im4p_prefix=b["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=b["payp"],
            expected_ecid=self.dev_a["ecid"],
            now=self.now,
            allow_expired_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_NONCE_MISMATCH)
        self.assertFalse(res.gates["freshness"])

    def test_verdict_5_reject_self_signed_attacker_root(self) -> None:
        nonce = os.urandom(32)
        b = self._make_boot_bundle(self.dev_a, self.official_stage1, nonce)
        evil_root_priv, evil_root_spki = _gen_ec_key("secp384r1")
        evil_uik_priv, evil_uik_spki = _gen_ec_key("prime256v1")
        evil_root_cert = _make_x509_cert(
            subject_cn="Test SEP Root CA",
            issuer_cn="Test SEP Root CA",
            subject_spki=evil_root_spki,
            issuer_priv_pem=evil_root_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=365),
            is_ca=True,
        )
        evil_leaf = _make_x509_cert(
            subject_cn=f"{TEST_CHIP_A:08x}-{TEST_ECID_A:016x}",
            issuer_cn="Test SEP Root CA",
            subject_spki=evil_uik_spki,
            issuer_priv_pem=evil_root_priv,
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=7),
        )
        evil_osk = _build_attest_blob(
            signer_priv_pem=evil_uik_priv,
            declared_spki=evil_uik_spki,
            pka_flags=0x42000,
            pka_tag4=b"ssca",
            pka_slots={10: nonce + (b"\x00" * (48 - len(nonce))), 14: b["tbpm"]},
        )
        evil_att = _build_oskc2_v0(
            outer_signer_priv=evil_uik_priv,
            osk_blob=evil_osk,
            self_blob=_build_attest_blob(
                signer_priv_pem=evil_uik_priv,
                declared_spki=evil_uik_spki,
                pka_flags=0,
                pka_tag4=b"sks ",
                pka_slots={},
                unsigned=True,
            ),
            nonce=nonce,
        )
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=[evil_leaf, evil_root_cert],
            device_cert_kind="ucrt",
            attestation_der=evil_att,
            expected_nonce=nonce,
            local_policy_im4m=b["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=b["fuos"],
            im4p_prefix=b["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=b["payp"],
            expected_ecid=self.dev_a["ecid"],
            now=self.now,
            allow_expired_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_UNTRUSTED_CERT_CHAIN)

    def test_verdict_6_reject_genuine_attestation_from_another_device(self) -> None:
        nonce = os.urandom(32)
        b_dev_b = self._make_boot_bundle(self.dev_b, self.official_stage1, nonce)
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dev_b["ucrt_chain"],
            device_cert_kind="ucrt",
            attestation_der=b_dev_b["att"],
            expected_nonce=nonce,
            local_policy_im4m=b_dev_b["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=b_dev_b["fuos"],
            im4p_prefix=b_dev_b["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=b_dev_b["payp"],
            expected_ecid=self.dev_a["ecid"],
            now=self.now,
            allow_expired_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_DEVICE_BINDING_MISMATCH)

    def test_hard_gate_rejects_uncertified_osk_signing_tbpm(self) -> None:
        nonce = os.urandom(32)
        b = self._make_boot_bundle(self.dev_a, self.official_stage1, nonce)
        osk_priv, osk_spki = _gen_ec_key("prime256v1")
        osk_blob = _build_attest_blob(
            signer_priv_pem=osk_priv,
            declared_spki=osk_spki,
            pka_flags=0x42000,
            pka_tag4=b"ssca",
            pka_slots={10: nonce + (b"\x00" * (48 - len(nonce))), 14: b["tbpm"]},
        )
        self_blob = _build_attest_blob(
            signer_priv_pem=self.dev_a["uik_priv"],
            declared_spki=self.dev_a["uik_spki"],
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
        )
        att_uncert_osk = _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_blob,
            self_blob=self_blob,
            nonce=nonce,
        )
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dev_a["ucrt_chain"],
            device_cert_kind="ucrt",
            attestation_der=att_uncert_osk,
            expected_nonce=nonce,
            local_policy_im4m=b["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=b["fuos"],
            im4p_prefix=b["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=b["payp"],
            expected_ecid=self.dev_a["ecid"],
            now=self.now,
            allow_expired_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_UNCERTIFIED_OSK_CHAIN_BREAK)
        self.assertFalse(res.gates["authenticity"])
        self.assertTrue(res.details["attestation"]["self_blob"]["spki_matches_certified_leaf"])
        self.assertFalse(res.details["attestation"]["osk_blob"]["spki_matches_certified_leaf"])

    def test_hard_gate_rejects_certified_leaf_signing_outer_over_uncertified_osk(self) -> None:
        nonce = os.urandom(32)
        b = self._make_boot_bundle(self.dev_a, self.official_stage1, nonce)
        osk_priv, osk_spki = _gen_ec_key("prime256v1")
        osk_blob = _build_attest_blob(
            signer_priv_pem=osk_priv,
            declared_spki=osk_spki,
            pka_flags=0x42000,
            pka_tag4=b"ssca",
            pka_slots={10: nonce + (b"\x00" * (48 - len(nonce))), 14: b["tbpm"]},
        )
        self_blob = _build_attest_blob(
            signer_priv_pem=self.dev_a["uik_priv"],
            declared_spki=self.dev_a["uik_spki"],
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
        )
        att_uik_over_osk = _build_oskc2_v0(
            outer_signer_priv=self.dev_a["uik_priv"],
            osk_blob=osk_blob,
            self_blob=self_blob,
            nonce=nonce,
        )
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dev_a["ucrt_chain"],
            device_cert_kind="ucrt",
            attestation_der=att_uik_over_osk,
            expected_nonce=nonce,
            local_policy_im4m=b["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=b["fuos"],
            im4p_prefix=b["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=b["payp"],
            expected_ecid=self.dev_a["ecid"],
            now=self.now,
            allow_expired_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_UNCERTIFIED_OSK_CHAIN_BREAK)
        self.assertFalse(res.gates["authenticity"])

    def test_header_v3_simple_attestation_parse_and_verify(self) -> None:
        nonce = os.urandom(32)
        b = self._make_boot_bundle(self.dev_a, self.official_stage1, nonce)
        aa_blob = _build_attest_blob(
            signer_priv_pem=self.dev_a["uik_priv"],
            declared_spki=self.dev_a["uik_spki"],
            pka_flags=0x42000,
            pka_tag4=b"sks ",
            pka_slots={10: nonce + (b"\x00" * (48 - len(nonce))), 14: b["tbpm"]},
        )
        att_v3 = _build_attest_v3(aa_blob=aa_blob, nonce=nonce)
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dev_a["ucrt_chain"],
            device_cert_kind="ucrt",
            attestation_der=att_v3,
            expected_nonce=nonce,
            local_policy_im4m=b["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=b["fuos"],
            im4p_prefix=b["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=b["payp"],
            expected_ecid=self.dev_a["ecid"],
            now=self.now,
            allow_expired_leaf=True,
        )
        self.assertTrue(res.accepted, res.to_dict())
        self.assertEqual(res.details["attestation"]["header_version"], 3)

    def test_gate_4_rejects_when_osks_oracle_not_safe(self) -> None:
        nonce = os.urandom(32)
        b = self._make_boot_bundle(self.dev_a, self.official_stage1, nonce)
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dev_a["ucrt_chain"],
            device_cert_kind="ucrt",
            attestation_der=b["att"],
            expected_nonce=nonce,
            local_policy_im4m=b["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=b["fuos"],
            im4p_prefix=b["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=b["payp"],
            osks_oracle_confirmed_safe=False,
            now=self.now,
            allow_expired_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_ORACLE_FORGEABLE)
        self.assertFalse(res.gates["non_forgeability"])

    def test_subca_expiry_and_critical_extensions_strictly_enforced(self) -> None:
        # 1. Expired Sub CA MUST be rejected even with allow_expired_leaf=True
        exp_sub = _make_x509_cert(
            subject_cn="Test UCRT Sub CA",
            issuer_cn="Test SEP Root CA",
            subject_spki=self.ucrt_sub_spki,
            issuer_priv_pem=self.sep_root_priv,
            not_before=self.now - datetime.timedelta(days=365),
            not_after=self.now - datetime.timedelta(days=1),
            is_ca=True,
            aki_hex=va.spki_skid(self.sep_root_spki),
            extra_exts=[_der_ext(va.OID_EXT_UCRT_SUBCA, _der_ia5("ucrt"), critical=True)],
        )
        chain_res = va.verify_x509_chain(
            [self.dev_a["ucrt_chain"][0], exp_sub],
            ("sep_root_ca",),
            trust_anchors=self.trust_anchors,
            now=self.now,
            allow_expired_leaf=True,
            require_ucrt_subca_ext=True,
        )
        self.assertFalse(chain_res.valid)
        self.assertTrue(any("EXPIRED" in e for e in chain_res.errors))

        # 2. Unknown critical extension MUST be rejected
        bad_crit_leaf = _make_x509_cert(
            subject_cn="bad-crit",
            issuer_cn="Test UCRT Sub CA",
            subject_spki=self.dev_a["uik_spki"],
            issuer_priv_pem=self.ucrt_sub_priv,
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=7),
            aki_hex=va.spki_skid(self.ucrt_sub_spki),
            extra_exts=[_der_ext("1.2.3.4.5.6.7", _der_ia5("mystery"), critical=True)],
        )
        bad_res = va.verify_x509_chain(
            [bad_crit_leaf, self.ucrt_sub_der],
            ("sep_root_ca",),
            trust_anchors=self.trust_anchors,
            now=self.now,
            allow_expired_leaf=False,
            require_ucrt_subca_ext=True,
        )
        self.assertFalse(bad_res.valid)
        self.assertTrue(any("Unrecognized critical" in e for e in bad_res.errors))

        # 3. Strict mode rejects expired leaf, while allow_expired_leaf=True accepts with audit warning
        strict_leaf_res = va.verify_x509_chain(
            self.dev_a["ucrt_chain"],
            ("sep_root_ca",),
            trust_anchors=self.trust_anchors,
            now=self.now,
            allow_expired_leaf=False,
            require_ucrt_subca_ext=True,
        )
        self.assertFalse(strict_leaf_res.valid)
        self.assertTrue(strict_leaf_res.policy_audit["leaf_expired"])


# ---------------------------------------------------------------------------
# 3. 2x2 Gate 5 Discrimination Matrix + 7 Formal Hardening Invariants
# ---------------------------------------------------------------------------


class _OskaDakFixtureMixin:
    """Shared synthetic 10-year factory DAK + 3-day OIC PKI fixture for oska_dak Header v0."""

    def setUp(self) -> None:
        self.now = datetime.datetime(2026, 12, 15, 12, 0, tzinfo=datetime.timezone.utc)
        self.ecid = TEST_ECID_A
        self.chip = TEST_CHIP_A
        self.bord = TEST_BORD_A

        self.baa_root_priv, self.baa_root_spki = _gen_ec_key("secp384r1")
        self.trust_anchors = {
            "baa_user_root_ca": {
                "name": "Test Attestation User Root CA",
                "skid": va.spki_skid(self.baa_root_spki),
                "spki_der": self.baa_root_spki,
            }
        }
        self.factory_sub_priv, self.factory_sub_spki = _gen_ec_key("secp384r1")
        self.factory_sub_der = _make_x509_cert(
            subject_cn="Test Attestation Factory Sub CA",
            issuer_cn="Test Attestation User Root CA",
            subject_spki=self.factory_sub_spki,
            issuer_priv_pem=self.baa_root_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=365),
            not_after=self.now + datetime.timedelta(days=2000),
            is_ca=True,
            aki_hex=va.spki_skid(self.baa_root_spki),
        )
        # 10-year factory DAK leaf cert (strictly unexpired)
        self.dak_priv, self.dak_spki = _gen_ec_key("secp384r1")
        self.dcrt_leaf = _make_x509_cert(
            subject_cn=f"sik-{self.chip:08x}-{self.ecid:016x}-FACTORYDAK",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.dak_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=120),
            not_after=self.now + datetime.timedelta(days=3500),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[_make_dak_role_ext()],
        )
        self.dcrt_chain = [self.dcrt_leaf, self.factory_sub_der]

        # OIC leaf (3-day install-time cert, expired at self.now to test independent OIC policy)
        self.oik_priv, self.oik_spki = _gen_ec_key("secp384r1")
        self.oic_leaf = _make_x509_cert(
            subject_cn=f"oic-{self.ecid:016x}",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.oik_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=100),
            not_after=self.now - datetime.timedelta(days=97),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=_make_oic_role_exts(self.ecid, self.chip, self.bord),
        )
        self.oic_chain = [self.oic_leaf, self.factory_sub_der]

        self.official_stage1 = b"\xcf\xfa\xed\xfe" + b"AURORA-S1-OFFICIAL-RELEASE-ENFORCING" * 64
        self.modified_stage1 = b"\xcf\xfa\xed\xfe" + b"AURORA-S1-LOCAL-MODIFIED-KERNEL-TEST" * 64
        self.nonce = os.urandom(32)

        self.official_bundle = self._make_oska_dak_bundle(self.official_stage1, self.nonce)
        self.modified_bundle = self._make_oska_dak_bundle(self.modified_stage1, self.nonce)

    def _make_oska_dak_bundle(
        self,
        stage1_bytes: bytes,
        nonce: bytes,
        *,
        csr_meta: Optional[List[bytes]] = None,
        dak_priv: Optional[bytes] = None,
        dak_spki: Optional[bytes] = None,
        oik_priv: Optional[bytes] = None,
        oic_chain: Optional[List[bytes]] = None,
        ecid: Optional[int] = None,
        chip: Optional[int] = None,
        bord: Optional[int] = None,
        aon_security: int = 0x0800002F,
    ) -> Dict[str, bytes]:
        eff_ecid = self.ecid if ecid is None else ecid
        eff_chip = self.chip if chip is None else chip
        eff_bord = self.bord if bord is None else bord
        eff_dak_priv = self.dak_priv if dak_priv is None else dak_priv
        eff_dak_spki = self.dak_spki if dak_spki is None else dak_spki
        eff_oik_priv = self.oik_priv if oik_priv is None else oik_priv
        eff_oic_chain = self.oic_chain if oic_chain is None else oic_chain

        prefix, macho, payp = _build_im4p(stage1_bytes)
        fuos_dgst = hashlib.sha384(prefix + macho + payp).digest()
        fuos_im4m = _build_im4m(
            ecid=eff_ecid,
            chip=eff_chip,
            bord=eff_bord,
            coih=None,
            fuos_dgst=fuos_dgst,
            oik_priv_pem=eff_oik_priv,
            oic_chain_ders=eff_oic_chain,
        )
        coih = hashlib.sha384(fuos_im4m).digest()
        lpol_im4m = _build_im4m(
            ecid=eff_ecid,
            chip=eff_chip,
            bord=eff_bord,
            coih=coih,
            fuos_dgst=None,
            oik_priv_pem=eff_oik_priv,
            oic_chain_ders=eff_oic_chain,
        )
        tbpm = va.parse_im4m(lpol_im4m).tbpm
        slot7_tbpm = b"tbpm" + tbpm[::-1]
        slot6_illb = b"illb" + (b"\x42" * 48)
        slot2_sepi = b"sepi" + (b"\x24" * 48)
        slot3_chip_ecid = (
            eff_chip.to_bytes(4, "big")
            + (b"\x00" * 8)
            + eff_ecid.to_bytes(8, "big")
        )
        slot10_nonce_padded = nonce + (b"\x00" * (48 - len(nonce)))

        osk_priv, osk_spki = _gen_ec_key("secp384r1")
        ref_priv, ref_spki = _gen_ec_key("prime256v1")

        # 1. oskBlob: P-384 OSK signed by P-384 DAK with SHA-384 over PKA_DIGEST_SLOT_ORDER preimage
        osk_blob = _build_attest_blob(
            signer_priv_pem=eff_dak_priv,
            declared_spki=osk_spki,
            pka_flags=0x000078D8,
            pka_tag4=b"ssca",
            pka_slots={
                2: slot2_sepi,
                3: slot3_chip_ecid,
                4: b"\x11",
                6: slot6_illb,
                7: slot7_tbpm,
                8: aon_security.to_bytes(4, "little"),
                9: (0xFFFFFFFF).to_bytes(4, "little"),
                10: slot10_nonce_padded,
            },
            sig_alg_oid=va.OID_ECDSA_SHA384,
        )
        # 2. aaBlob: P-256 refkey signed by P-384 DAK with SHA-256 (attested key's curve)
        aa_blob = _build_attest_blob(
            signer_priv_pem=eff_dak_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            sig_alg_oid=va.OID_ECDSA_SHA384,
        )
        # 3. selfBlob: P-256 refkey self-signed with SHA-256
        self_blob = _build_attest_blob(
            signer_priv_pem=ref_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            sig_alg_oid=va.OID_ECDSA_SHA256,
        )
        # 4. outer tbsRequest: signed by certified P-384 OSK with SHA-384
        _, dak_pub_raw = va.spki_ec_point(eff_dak_spki)
        att_der = _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_blob,
            self_blob=self_blob,
            aa_blob=aa_blob,
            nonce=nonce,
            extra_meta=[
                *(csr_meta or []),
                _der_ctx(8, _der_oct(slot6_illb)),
                _der_ctx(9, _der_oct(slot7_tbpm)),
                _der_ctx(13, _der_oct(hashlib.sha256(dak_pub_raw).digest())),
                _der_ctx(18, va.encode_der_int(eff_bord)),
            ],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        return {
            "att": att_der,
            "lpol": lpol_im4m,
            "fuos": fuos_im4m,
            "prefix": prefix,
            "payp": payp,
            "tbpm": tbpm,
            "coih": coih,
        }


# Independent wire fixtures use the M4 v0 field layout with synthetic identities.
_CSR_UUID = bytes.fromhex("ebf955d9c5655d26a59babedaafdcc7f")
_REPLAY = bytes.fromhex(
    "08a6354964e93222800717ec2c9485ed7a6caa044c9868a8aff90e0e6bea49a7"
    "b81242f5d160353555407ee523856d00"
)


def _csr_slot(digest=_REPLAY, flags=6, uuid=_CSR_UUID):
    raw = uuid + bytes([flags]) + bytes(range(20)) + bytes([len(digest)]) + digest.ljust(48, b"\0")
    return _der_seq(b"\x80\x01\x00", va.encode_der_tlv(2, False, 1, raw))


def _csr_meta(*slots):
    return _der_ctx(11, _der_oct(_der_seq(*slots)))


def _mbl(flags=6, names=(b"stage2", b"linux"), verdict=1, kinds=None):
    data = bytearray()
    hashes = []
    for seq, name in enumerate(names):
        sha = hashlib.sha384(name).digest()
        fields = struct.pack("<IIII", seq, kinds[seq] if kinds else seq + 1, verdict, len(name))
        data.extend(fields + sha + name.ljust(64, b"\0"))
        hashes.append(hashlib.sha384(b"AURORA-MBL-V1\0" + fields[4:12] + name + b"\0" + sha).digest())
    return (struct.pack("<8sIIII", b"AURMBL01", 1, len(names), flags, 88 + len(data))
            + _CSR_UUID + hashlib.sha384(b"".join(hashes)).digest() + data)


class TestMeasuredBootWire(unittest.TestCase):
    def test_streaming_replay_known_answer(self):
        log = va.parse_measured_boot_log(_mbl())
        self.assertEqual(log.final_digest, _REPLAY)
        self.assertEqual(log.slot_uuid, va.AURORA_MEASURED_BOOT_SLOT_UUID)
        self.assertEqual([e.component for e in log.entries], ["stage2", "linux"])

    def test_bad_framing_sequence_name_and_replay(self):
        good = _mbl()
        for bad in (b"", good[:-1], good + b"\0", _mbl(names=()), _mbl(names=(b"",)),
                    _mbl(names=(b"a" * 64,)), _mbl(names=(b"\x80",)), _mbl(names=(b"a\0b",))):
            with self.assertRaises(ValueError):
                va.parse_measured_boot_log(bad)
        for offset in (0, 8, 12, 20, 40, 88, 92, 96, 104, 152, 215, 216):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                va.parse_measured_boot_log(good[:offset] + bytes([good[offset] ^ 1]) + good[offset + 1:])

    def test_event_type_and_global_name_uniqueness(self):
        self.assertEqual(va.parse_measured_boot_log(_mbl(kinds=(1, 9))).entries[1].event_type, 9)
        for blob in (_mbl(kinds=(0, 1)), _mbl(kinds=(1, 10)), _mbl(names=(b"a", b"b", b"a"))):
            with self.assertRaises(ValueError):
                va.parse_measured_boot_log(blob)

    def test_short_non_aurora_digests_require_zero_padding(self):
        other = _csr_slot(b"x" * 32, uuid=bytes(16))
        out = va.ParsedSepAttestation(0, b"")
        va._extract_context_params([va.parse_der(_csr_meta(other, _csr_slot()))], out)
        self.assertEqual(out.parsed_sealed_hashes[0].digest, b"x" * 32)
        for meta in (_csr_meta(other[:-1] + b"\x01"), _csr_meta(other, _csr_slot(), other),
                     _csr_meta(_csr_slot(b"x" * 47))):
            with self.assertRaises(va.DerError):
                va._extract_context_params([va.parse_der(meta)], va.ParsedSepAttestation(0, b""))

    def test_strict_der_and_duplicate_slots(self):
        entry = _csr_slot()
        field = entry[2:]
        for meta in (
            _der_ctx(11, _der_seq(entry)), va.encode_der_tlv(2, False, 11, _der_seq(entry)),
            _der_ctx(11, _der_oct(_der_seq(entry)) + _der_oct(b"")),
            _der_ctx(11, _der_oct(_der_seq(entry) + b"\0")), _der_ctx(11, _der_oct(_der_oct(entry))),
            _csr_meta(entry, entry), _csr_meta(_der_oct(field)), _csr_meta(_der_seq(field + b"\x05\0")),
            _csr_meta(_der_seq(field[:3])), _csr_meta(_der_seq(b"\x80\x02\0\0" + field[3:])),
            _csr_meta(_der_seq(b"\x80\x01\x01" + field[3:])), _csr_meta(_der_seq(b"\x02" + field[1:])),
            _csr_meta(_der_seq(field[:3] + b"\xa1" + field[4:])),
            _csr_meta(_der_seq(field[:4] + b"\x55" + field[5:-1])),
            _csr_meta(_der_seq(field[:42] + b"\x31" + field[43:])),
            _der_ctx(7, va.encode_der_int(1 << 64)), _der_ctx(7, b"\x02\x01\xff"),
            _der_ctx(7, _der_oct(b"\x01\0")), _der_ctx(7, b"\x02\x01\x01" * 2),
        ):
            with self.subTest(meta=meta[:16]), self.assertRaises(va.DerError):
                va._extract_context_params([va.parse_der(meta)], va.ParsedSepAttestation(0, b""))


class TestMeasuredBootAttestation(_OskaDakFixtureMixin, unittest.TestCase):
    def _bundle(self, slot, options=0x2000000000000100):
        return self._make_oska_dak_bundle(
            self.official_stage1, self.nonce,
            csr_meta=[_der_ctx(7, va.encode_der_int(options)),
                      _csr_meta(_csr_slot(bytes(48), 0, bytes(16)), slot)],
        )

    def _check(self, bundle, **kwargs):
        args = dict(
            device_cert_chain_ders=self.dcrt_chain, device_cert_kind="dcrt", attestation_der=bundle["att"],
            expected_nonce=self.nonce, local_policy_im4m=bundle["lpol"], trust_anchors=self.trust_anchors,
            expected_coih=bundle["coih"], expected_ecid=self.ecid, now=self.now,
            allow_expired_oic_leaf=True,
            event_log_bytes=_mbl(), expected_components={"linux": hashlib.sha384(b"linux").digest()},
            required_verdicts={"linux": 1}, require_sealed_hashes_bound=True,
        )
        args.update(kwargs)
        return va.verify_stage1_attestation(**args)

    def test_signed_ro_and_locked_ratchet(self):
        for flags in (0x00, 0x06):
            bundle = self._bundle(_csr_slot(flags=flags))
            parsed = va.parse_sep_attestation(bundle["att"])
            self.assertEqual(parsed.parsed_sealed_hashes[1].cdhash, bytes(range(20)))
            self.assertEqual(parsed.params["keyOptions"], 0x2000000000000100)
            result = self._check(bundle, event_log_bytes=_mbl(flags), expected_event_log_digest=_REPLAY)
            self.assertTrue(result.accepted, result.errors)
            self.assertTrue(result.gates["measured_boot"])
            self.assertTrue(result.details["measured_boot"]["sealed_hashes_bound"])

    def test_missing_wrong_and_unlocked_slot(self):
        for flags in (0x02, 0x04, 0x08, 0x0e, 0xff):
            result = self._check(self._bundle(_csr_slot(flags=flags)), event_log_bytes=_mbl(flags))
            self.assertEqual(result.verdict, va.Verdict.REJECT_CSR_UNLOCKED)
        for bundle in (self.official_bundle, self._bundle(_csr_slot(uuid=b"a" * 16)),
                       self._bundle(_csr_slot(b"x" * 32))):
            self.assertEqual(self._check(bundle).verdict, va.Verdict.REJECT_CSR_INVALID)

    def test_key_binding_is_explicit(self):
        bundle = self._bundle(_csr_slot(), options=0x2000000000000000)
        self.assertEqual(self._check(bundle).verdict, va.Verdict.REJECT_CSR_INVALID)
        self.assertTrue(self._check(bundle, require_sealed_hashes_bound=False).accepted)

    def test_policy_and_log_substitution(self):
        bundle = self._bundle(_csr_slot())
        for kwargs in (
            dict(event_log_bytes=None), dict(event_log_bytes=_mbl(0)),
            dict(event_log_bytes=_mbl()[:24] + bytes(16) + _mbl()[40:]),
            dict(event_log_bytes=_mbl(verdict=2)), dict(event_log_bytes=_mbl()[:-1]),
            dict(required_verdicts={"linux": 0}), dict(required_verdicts={"linux": True}),
            dict(expected_components={"linux": bytes(48)}), dict(expected_event_log_digest=bytes(48)),
            dict(expected_components={}, required_verdicts={}), dict(required_verdicts=None),
            dict(expected_components={"absent": bytes(48)}, required_verdicts={"absent": 1}),
        ):
            with self.subTest(keys=list(kwargs)):
                self.assertFalse(self._check(bundle, **kwargs).accepted)
        duplicate = _mbl(names=(b"linux", b"linux"))
        result = self._check(self._bundle(_csr_slot(duplicate[40:88])), event_log_bytes=duplicate)
        self.assertEqual(result.verdict, va.Verdict.REJECT_CSR_EVENT_LOG_MISMATCH)

    def test_subset_and_complete_approved_replay(self):
        approved = [
            va.MblEntry(1, 1, "stage2", hashlib.sha384(b"stage2").digest()),
            va.MblEntry(2, 1, "linux", hashlib.sha384(b"linux").digest()),
        ]
        bundle = self._bundle(_csr_slot())
        self.assertTrue(self._check(bundle, expected_event_sequence=approved, expected_event_log_digest=_REPLAY).accepted)
        self.assertFalse(self._check(bundle, expected_event_sequence=approved,
                                     expected_event_log_digest=bytes(48)).accepted)
        # Python compares True equal to 1, but a policy must use numeric event fields.
        for kind, verdict in ((True, 1), (1, True)):
            first = va.MblEntry(kind, verdict, "stage2", approved[0].component_sha384)
            result = self._check(bundle, expected_event_sequence=[first, approved[1]])
            self.assertEqual(result.verdict, va.Verdict.REJECT_CSR_EVENT_LOG_MISMATCH)
        # Independently signed, internally consistent logs all satisfy the Linux subset.
        for log in (_mbl(names=(b"linux", b"stage2"), kinds=(2, 1)),
                    _mbl(names=(b"stage2", b"linux", b"extra")),
                    _mbl(names=(b"linux",), kinds=(2,)), _mbl(kinds=(9, 2))):
            bundle = self._bundle(_csr_slot(log[40:88]))
            self.assertTrue(self._check(bundle, event_log_bytes=log).accepted)
            for policy in (dict(expected_event_log_digest=_REPLAY), dict(expected_event_sequence=approved)):
                result = self._check(bundle, event_log_bytes=log, **policy)
                self.assertEqual(result.verdict, va.Verdict.REJECT_CSR_EVENT_LOG_MISMATCH)
        duplicate = _mbl(names=(b"stage2", b"stage2", b"linux"))
        result = self._check(self._bundle(_csr_slot(duplicate[40:88])), event_log_bytes=duplicate)
        self.assertEqual(result.verdict, va.Verdict.REJECT_CSR_EVENT_LOG_MISMATCH)

    def test_cli_measured_boot_requires_both_log_and_policy(self):
        bundle = self._bundle(_csr_slot())
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "baa_user_root_ca.pem").write_bytes(va.spki_der_to_pem(self.baa_root_spki))
            (root / "cert").write_bytes(b"".join(self.dcrt_chain))
            (root / "att").write_bytes(bundle["att"])
            (root / "lpol").write_bytes(bundle["lpol"])
            (root / "log").write_bytes(_mbl())
            args = [
                "verify", "--trust-anchors", td, "--cert", str(root / "cert"),
                "--attest", str(root / "att"), "--lpol", str(root / "lpol"),
                "--nonce-hex", self.nonce.hex(), "--expected-coih-hex", bundle["coih"].hex(),
                "--now", "2026-12-15T12:00:00Z", "--allow-expired-oic-leaf",
            ]
            log = ["--measured-boot-log", str(root / "log")]
            policy = ["--require-component", "linux:1:" + hashlib.sha384(b"linux").hexdigest(),
                      "--require-sealed-hashes-bound", "--expected-event-log-digest", _REPLAY.hex()]
            for extra, expected in ((log, False), (policy, False), (log + policy, True)):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = va.main(args + extra)
                result = json.loads(buf.getvalue())
                self.assertEqual(rc, 0 if expected else 1, result["errors"])
                self.assertEqual(result["gates"]["measured_boot"], expected)

    def test_cannot_bypass_nonce_or_osk(self):
        bundle = self._bundle(_csr_slot())
        self.assertEqual(self._check(bundle, expected_nonce=bytes(range(32))).verdict,
                         va.Verdict.REJECT_NONCE_MISMATCH)
        changed = bundle["att"].replace(_REPLAY, bytes(48))
        self.assertEqual(self._check(bundle, attestation_der=changed).verdict, va.Verdict.REJECT_SIGNATURE_INVALID)


class TestGate5DiscriminationMatrix2x2(_OskaDakFixtureMixin, unittest.TestCase):
    """Full 2x2 Gate 5 Discrimination Matrix using 4-signature oska_dak Header v0 chains."""

    def test_matrix_cell_1_booted_official_submitted_official_accept(self) -> None:
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=self.official_bundle["fuos"],
            im4p_prefix=self.official_bundle["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=self.official_bundle["payp"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertTrue(res.accepted, res.to_dict())
        self.assertEqual(res.verdict, va.Verdict.ACCEPT)
        self.assertTrue(all(res.gates.values()), res.gates)
        sigs = res.details["attestation"]["ecdsa_signatures"]
        self.assertTrue(sigs["all_present_verified"])
        self.assertEqual(res.details["attestation"]["osk_blob"]["preimage_len"], 337)
        self.assertEqual(res.details["attestation"]["osk_blob"]["digest_hash"], "sha384")
        self.assertEqual(res.details["attestation"]["aa_blob"]["preimage_len"], 72)
        self.assertEqual(res.details["attestation"]["aa_blob"]["digest_hash"], "sha256")
        self.assertEqual(res.details["device_cert"]["cert_binding_mode"], "factory_cert_and_oskblob_ecid")

    def test_matrix_cell_2_booted_modified_submitted_modified_reject_unapproved_stage1(self) -> None:
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.modified_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.modified_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=self.modified_bundle["fuos"],
            im4p_prefix=self.modified_bundle["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=self.modified_bundle["payp"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_UNAPPROVED_STAGE1)
        self.assertTrue(res.gates["authenticity"])
        self.assertTrue(res.gates["freshness"])
        self.assertTrue(res.gates["provenance"])
        self.assertFalse(res.gates["discrimination"])

    def test_matrix_cell_3_booted_modified_submitted_official_reject_tbpm_mismatch(self) -> None:
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.modified_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=self.official_bundle["fuos"],
            im4p_prefix=self.official_bundle["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=self.official_bundle["payp"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_TBPM_MISMATCH)
        self.assertTrue(res.gates["authenticity"])
        self.assertTrue(res.gates["freshness"])
        self.assertFalse(res.gates["provenance"])

    def test_matrix_cell_4_booted_official_submitted_modified_reject_tbpm_mismatch(self) -> None:
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.modified_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=self.modified_bundle["fuos"],
            im4p_prefix=self.modified_bundle["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=self.modified_bundle["payp"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_TBPM_MISMATCH)
        self.assertTrue(res.gates["authenticity"])
        self.assertTrue(res.gates["freshness"])
        self.assertFalse(res.gates["provenance"])

    def test_tampered_byte_in_oskblob_or_meta_rejected(self) -> None:
        raw = self.official_bundle["att"]
        idx_first = raw.index(b"tbpm")
        idx_second = raw.index(b"tbpm", idx_first + 4)

        tampered_osk = bytearray(raw)
        tampered_osk[idx_second + 8] ^= 0x01
        res_osk = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=bytes(tampered_osk),
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_osk.accepted)
        self.assertEqual(res_osk.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertFalse(res_osk.details["attestation"]["osk_blob"]["sig_verified_by_certified_leaf"])

        tampered_meta = bytearray(raw)
        tampered_meta[idx_first + 8] ^= 0x01
        res_meta = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=bytes(tampered_meta),
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_meta.accepted)
        self.assertEqual(res_meta.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertTrue(res_meta.details["attestation"]["osk_blob"]["sig_verified_by_certified_leaf"])
        self.assertFalse(res_meta.details["attestation"]["outer_sig_verified_by_osk"])


class TestFormalOracleHardeningInvariants(_OskaDakFixtureMixin, unittest.TestCase):
    """Adversarial tests covering all 7 formal hardening invariants."""

    def _build_custom_oska_dak(
        self,
        *,
        nonce: Optional[bytes] = None,
        osk_curve: str = "secp384r1",
        osk_sig_alg_oid: str = va.OID_ECDSA_SHA384,
        outer_sig_alg_oid: str = va.OID_ECDSA_SHA384,
        outer_hash_name: str = "sha384",
        osk_tag4: bytes = b"ssca",
        osk_hdr_override: Optional[bytes] = None,
        osk_flags: int = 0x000078D8,
        osk_slots_override: Optional[Dict[int, bytes]] = None,
        osk_extra_nodes: Optional[List[bytes]] = None,
        osk_blob_version: int = 2,
        aa_tag4: bytes = b"sks ",
        aa_hdr_override: Optional[bytes] = None,
        aa_flags: int = 0,
        aa_slots: Optional[Dict[int, bytes]] = None,
        aa_different_spki: bool = False,
        meta_illb_override: Optional[bytes] = None,
        meta_aa_pub_digest_override: Optional[bytes] = None,
        aon_security: int = 0x0800002F,
        aon_mask: int = 0xFFFFFFFF,
        slot10_override: Optional[bytes] = None,
    ) -> bytes:
        eff_nonce = self.nonce if nonce is None else nonce
        tbpm = self.official_bundle["tbpm"]
        slot2_sepi = b"sepi" + (b"\x24" * 48)
        slot3_chip_ecid = self.chip.to_bytes(4, "big") + (b"\x00" * 8) + self.ecid.to_bytes(8, "big")
        slot6_illb = b"illb" + (b"\x42" * 48)
        slot7_tbpm = b"tbpm" + tbpm[::-1]
        if slot10_override is not None:
            slot10 = slot10_override
        elif len(eff_nonce) <= 48:
            slot10 = eff_nonce + (b"\x00" * (48 - len(eff_nonce)))
        else:
            slot10 = eff_nonce[:48]

        slots: Dict[int, bytes] = (
            dict(osk_slots_override)
            if osk_slots_override is not None
            else {
                2: slot2_sepi,
                3: slot3_chip_ecid,
                4: b"\x11",
                6: slot6_illb,
                7: slot7_tbpm,
                8: aon_security.to_bytes(4, "little"),
                9: aon_mask.to_bytes(4, "little"),
                10: slot10,
            }
        )

        osk_priv, osk_spki = _gen_ec_key(osk_curve)
        ref_priv, ref_spki = _gen_ec_key("prime256v1")
        _, other_ref_spki = _gen_ec_key("prime256v1")

        hdr8 = osk_hdr_override if osk_hdr_override is not None else (osk_tag4 + osk_flags.to_bytes(4, "little"))
        osk_slot_nodes = [_der_ctx(0, _der_oct(hdr8))]
        for tag, val in sorted(slots.items()):
            osk_slot_nodes.append(_der_ctx(tag, _der_oct(val)))
        if osk_extra_nodes:
            osk_slot_nodes.extend(osk_extra_nodes)
        osk_hash, osk_pre = va.build_attest_blob_preimage(osk_spki, hdr8, slots)
        osk_sig = _sign_ecdsa(self.dak_priv, osk_pre, hash_name=osk_hash)
        osk_blob = _der_seq(
            va.encode_der_int(osk_blob_version),
            _der_seq(va.encode_der_oid(osk_sig_alg_oid)),
            _der_bitstr(osk_sig),
            osk_spki,
            *osk_slot_nodes,
        )

        aa_spki = other_ref_spki if aa_different_spki else ref_spki
        aa_hdr8 = aa_hdr_override if aa_hdr_override is not None else (aa_tag4 + aa_flags.to_bytes(4, "little"))
        eff_aa_slots = aa_slots or {}
        aa_slot_nodes = [_der_ctx(0, _der_oct(aa_hdr8))]
        for tag, val in sorted(eff_aa_slots.items()):
            aa_slot_nodes.append(_der_ctx(tag, _der_oct(val)))
        aa_hash, aa_pre = va.build_attest_blob_preimage(aa_spki, aa_hdr8, eff_aa_slots)
        aa_sig = _sign_ecdsa(self.dak_priv, aa_pre, hash_name=aa_hash)
        aa_blob = _der_seq(
            va.encode_der_int(2),
            _der_seq(va.encode_der_oid(va.OID_ECDSA_SHA384)),
            _der_bitstr(aa_sig),
            aa_spki,
            *aa_slot_nodes,
        )

        self_blob = _build_attest_blob(
            signer_priv_pem=ref_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            sig_alg_oid=va.OID_ECDSA_SHA256,
        )

        _, dak_pub_raw = va.spki_ec_point(self.dak_spki)
        meta13 = (
            meta_aa_pub_digest_override
            if meta_aa_pub_digest_override is not None
            else hashlib.sha256(dak_pub_raw).digest()
        )
        meta8 = meta_illb_override if meta_illb_override is not None else slot6_illb
        return _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_blob,
            self_blob=self_blob,
            aa_blob=aa_blob,
            nonce=eff_nonce,
            extra_meta=[
                _der_ctx(8, _der_oct(meta8)),
                _der_ctx(9, _der_oct(slot7_tbpm)),
                _der_ctx(13, _der_oct(meta13)),
                _der_ctx(18, va.encode_der_int(self.bord)),
            ],
            sig_alg_oid=outer_sig_alg_oid,
            hash_name=outer_hash_name,
        )

    def _verify(self, att_der: bytes, nonce: Optional[bytes] = None) -> va.VerificationResult:
        return va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=att_der,
            expected_nonce=self.nonce if nonce is None else nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=self.official_bundle["fuos"],
            im4p_prefix=self.official_bundle["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=self.official_bundle["payp"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )

    def test_invariant_1_domain_prefix_blocks_p384_aablob_as_oskblob_substitution(self) -> None:
        att_sks_in_osk = self._build_custom_oska_dak(osk_tag4=b"sks ")
        res1 = self._verify(att_sks_in_osk)
        self.assertFalse(res1.accepted)
        self.assertEqual(res1.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertTrue(any("domain prefix" in e.lower() for e in res1.errors), res1.errors)

        att_short_hdr = self._build_custom_oska_dak(osk_hdr_override=b"ssca")
        res2 = self._verify(att_short_hdr)
        self.assertFalse(res2.accepted)
        self.assertEqual(res2.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

        att_bad_aa_prefix = self._build_custom_oska_dak(aa_tag4=b"ssca")
        res3 = self._verify(att_bad_aa_prefix)
        self.assertFalse(res3.accepted)
        self.assertEqual(res3.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertTrue(any("aablob" in e.lower() and "domain prefix" in e.lower() for e in res3.errors), res3.errors)

    def test_invariant_2_hw_measurements_exclusively_from_osk_blob(self) -> None:
        tbpm = self.official_bundle["tbpm"]
        slot10 = self.nonce + (b"\x00" * 16)
        att = self._build_custom_oska_dak(
            osk_flags=0,
            osk_slots_override={},
            aa_flags=0x42000,
            aa_slots={10: slot10, 14: tbpm},
        )
        parsed = va.parse_sep_attestation(att)
        self.assertIsNone(parsed.tbpm_bytes)
        self.assertIsNone(parsed.nonce_slot_bytes)
        res = self._verify(att)
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertTrue(any("missing required oska_dak pka flags" in e.lower() for e in res.errors), res.errors)

        aa_v3 = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=self.dak_spki,
            pka_flags=0x42000,
            pka_tag4=b"sks ",
            pka_slots={10: slot10, 14: tbpm},
        )
        res_v3 = self._verify(_build_attest_v3(aa_blob=aa_v3, nonce=self.nonce))
        self.assertFalse(res_v3.accepted)
        self.assertEqual(res_v3.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

    def test_invariant_3_curve_alg_and_version_pinning_for_oska_dak(self) -> None:
        res_p256 = self._verify(
            self._build_custom_oska_dak(
                osk_curve="prime256v1",
                osk_sig_alg_oid=va.OID_ECDSA_SHA256,
                outer_sig_alg_oid=va.OID_ECDSA_SHA256,
                outer_hash_name="sha256",
            )
        )
        self.assertFalse(res_p256.accepted)
        self.assertEqual(res_p256.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

        res_osk_alg = self._verify(self._build_custom_oska_dak(osk_sig_alg_oid=va.OID_ECDSA_SHA256))
        self.assertFalse(res_osk_alg.accepted)
        self.assertEqual(res_osk_alg.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

        res_outer_alg = self._verify(
            self._build_custom_oska_dak(outer_sig_alg_oid=va.OID_ECDSA_SHA256, outer_hash_name="sha256")
        )
        self.assertFalse(res_outer_alg.accepted)
        self.assertEqual(res_outer_alg.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

        res_ver = self._verify(self._build_custom_oska_dak(osk_blob_version=1))
        self.assertFalse(res_ver.accepted)
        self.assertEqual(res_ver.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

    def test_invariant_4_preimage_injectivity_and_boundary_shifting_rejected(self) -> None:
        res_dup = self._verify(self._build_custom_oska_dak(osk_extra_nodes=[_der_ctx(4, _der_oct(b"\x11"))]))
        self.assertFalse(res_dup.accepted)
        self.assertEqual(res_dup.verdict, va.Verdict.REJECT_PARSE_ERROR)
        self.assertTrue(any("duplicate" in e.lower() for e in res_dup.errors), res_dup.errors)

        res_unk = self._verify(self._build_custom_oska_dak(osk_extra_nodes=[_der_ctx(15, _der_oct(b"\xaa"))]))
        self.assertFalse(res_unk.accepted)
        self.assertEqual(res_unk.verdict, va.Verdict.REJECT_PARSE_ERROR)
        self.assertTrue(any("unknown context tag" in e.lower() for e in res_unk.errors), res_unk.errors)

        res_bij = self._verify(self._build_custom_oska_dak(osk_flags=0x000178D8))
        self.assertFalse(res_bij.accepted)
        self.assertEqual(res_bij.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertTrue(any("bijection" in e.lower() for e in res_bij.errors), res_bij.errors)

        # 1-byte delimiter-free boundary-shifting attack (identical 337 B preimage + valid DAK sig!)
        tbpm = self.official_bundle["tbpm"]
        slot6 = b"illb" + (b"\x42" * 48)
        slot7 = b"tbpm" + tbpm[::-1]
        shifted_slots = {
            2: b"sepi" + (b"\x24" * 48),
            3: self.chip.to_bytes(4, "big") + (b"\x00" * 8) + self.ecid.to_bytes(8, "big"),
            4: b"\x11",
            6: slot6[:-1],           # 51 B
            7: slot6[-1:] + slot7,   # 53 B (identical concatenated bytes!)
            8: (0x0800002F).to_bytes(4, "little"),
            9: (0xFFFFFFFF).to_bytes(4, "little"),
            10: self.nonce + (b"\x00" * 16),
        }
        res_shifted = self._verify(self._build_custom_oska_dak(osk_slots_override=shifted_slots))
        self.assertTrue(res_shifted.details["attestation"]["osk_blob"]["sig_verified_by_certified_leaf"])
        self.assertEqual(res_shifted.details["attestation"]["osk_blob"]["preimage_len"], 337)
        self.assertFalse(res_shifted.accepted)
        self.assertEqual(res_shifted.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertTrue(any("slot [6] length must be exactly 52" in e for e in res_shifted.errors), res_shifted.errors)

    def test_invariant_5_strictly_little_endian_pka_flags(self) -> None:
        be_hdr8 = b"ssca" + (0x000078D8).to_bytes(4, "big")
        self.assertEqual(va._parse_pka_header_mask(be_hdr8), 0xD8780000)
        res_be = self._verify(self._build_custom_oska_dak(osk_hdr_override=be_hdr8))
        self.assertFalse(res_be.accepted)
        self.assertEqual(res_be.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

    def test_invariant_6_header_v0_cross_checks_and_aon_audit(self) -> None:
        res_illb = self._verify(self._build_custom_oska_dak(meta_illb_override=b"illb" + (b"\x99" * 48)))
        self.assertFalse(res_illb.accepted)
        self.assertEqual(res_illb.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertFalse(res_illb.details["attestation"]["hardware_measurements"]["meta_seal_data_a_matches_slot6"])

        res_m13 = self._verify(self._build_custom_oska_dak(meta_aa_pub_digest_override=b"\xaa" * 32))
        self.assertFalse(res_m13.accepted)
        self.assertEqual(res_m13.verdict, va.Verdict.REJECT_DEVICE_BINDING_MISMATCH)
        self.assertFalse(res_m13.details["attestation"]["meta_aa_pub_digest_matches_cert_leaf"])

        res_spki = self._verify(self._build_custom_oska_dak(aa_different_spki=True))
        self.assertFalse(res_spki.accepted)
        self.assertEqual(res_spki.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertFalse(res_spki.details["attestation"]["aa_blob_spki_matches_self_blob"])

        res_mask = self._verify(self._build_custom_oska_dak(aon_mask=0xFFFFFFFE))
        self.assertFalse(res_mask.accepted)
        self.assertEqual(res_mask.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

        res_aon = self._verify(self._build_custom_oska_dak(aon_security=0x0800002F, aon_mask=0xFFFFFFFF))
        self.assertTrue(res_aon.accepted, res_aon.to_dict())
        self.assertEqual(res_aon.details["attestation"]["hardware_measurements"]["aon_security_hex"], "0x0800002f")
        self.assertTrue(res_aon.details["attestation"]["hardware_measurements"]["custom_os_code"])

    def test_invariant_7_nonce_entropy_floor_and_48b_slot10_zero_padding(self) -> None:
        short_nonce = b"\x11" * 8
        res_short = self._verify(self._build_custom_oska_dak(nonce=short_nonce), nonce=short_nonce)
        self.assertFalse(res_short.accepted)
        self.assertEqual(res_short.verdict, va.Verdict.REJECT_NONCE_MISMATCH)

        long_nonce = b"\x22" * 49
        res_long = self._verify(self._build_custom_oska_dak(nonce=long_nonce), nonce=long_nonce)
        self.assertFalse(res_long.accepted)
        self.assertEqual(res_long.verdict, va.Verdict.REJECT_NONCE_MISMATCH)

        nonce16 = os.urandom(16)
        res_16 = self._verify(self._build_custom_oska_dak(nonce=nonce16), nonce=nonce16)
        self.assertTrue(res_16.accepted, res_16.to_dict())

        res_32slot = self._verify(self._build_custom_oska_dak(slot10_override=self.nonce))
        self.assertFalse(res_32slot.accepted)
        self.assertEqual(res_32slot.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

        bad_pad = self.nonce + (b"\x00" * 15) + b"\x01"
        res_badpad = self._verify(self._build_custom_oska_dak(slot10_override=bad_pad))
        self.assertFalse(res_badpad.accepted)
        self.assertEqual(res_badpad.verdict, va.Verdict.REJECT_NONCE_MISMATCH)


# ---------------------------------------------------------------------------
# 4. Factory & Online-BAA dcrt Binding Modes + Cross-Device Isolation + CLI
# ---------------------------------------------------------------------------


class TestDcrtBindingModesAndCrossDevice(_OskaDakFixtureMixin, unittest.TestCase):
    """Test both factory-cert and online-BAA dcrt ECID binding modes and cross-device rejection."""

    def setUp(self) -> None:
        super().setUp()
        # Provision Device B with online-BAA dcrt (CN == SHA-256(97 B uncompressed DAK pubkey),
        # no ECID in cert CN; device ECID bound via DAK-signed oskBlob[3]).
        self.baa_dak_priv, self.baa_dak_spki = _gen_ec_key("secp384r1")
        _, baa_pub_raw = va.spki_ec_point(self.baa_dak_spki)
        baa_cn = hashlib.sha256(baa_pub_raw).hexdigest()
        self.baa_dcrt_leaf = _make_x509_cert(
            subject_cn=baa_cn,
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.baa_dak_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[_make_dak_role_ext()],
        )
        self.baa_dcrt_chain = [self.baa_dcrt_leaf, self.factory_sub_der]

        self.dev_b_oik_priv, self.dev_b_oik_spki = _gen_ec_key("secp384r1")
        self.dev_b_oic_leaf = _make_x509_cert(
            subject_cn=f"oic-{TEST_ECID_B:016x}",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.dev_b_oik_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=_make_oic_role_exts(TEST_ECID_B, TEST_CHIP_B, TEST_BORD_B),
        )
        self.dev_b_oic_chain = [self.dev_b_oic_leaf, self.factory_sub_der]

        self.dev_b_bundle = self._make_oska_dak_bundle(
            self.official_stage1,
            self.nonce,
            dak_priv=self.baa_dak_priv,
            dak_spki=self.baa_dak_spki,
            oik_priv=self.dev_b_oik_priv,
            oic_chain=self.dev_b_oic_chain,
            ecid=TEST_ECID_B,
            chip=TEST_CHIP_B,
            bord=TEST_BORD_B,
        )

    def test_online_baa_dcrt_binding_accepts_and_checks_cn(self) -> None:
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.baa_dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.dev_b_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.dev_b_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            fuos_im4m=self.dev_b_bundle["fuos"],
            im4p_prefix=self.dev_b_bundle["prefix"],
            approved_stage1_macho=self.official_stage1,
            im4p_payp=self.dev_b_bundle["payp"],
            expected_ecid=TEST_ECID_B,
            expected_chip=TEST_CHIP_B,
            expected_bord=TEST_BORD_B,
            now=self.now,
            allow_expired_leaf=False,
        )
        self.assertTrue(res.accepted, res.to_dict())
        self.assertEqual(res.details["device_cert"]["cert_binding_mode"], "online_baa_dak_oskblob_ecid")
        self.assertEqual(res.details["device_cert"]["bound_ecid"], hex(TEST_ECID_B))

        # Wrong CN on an online-BAA cert without ECID MUST fail closed
        bad_cn_leaf = _make_x509_cert(
            subject_cn="00" * 32,
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.baa_dak_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[_make_dak_role_ext()],
        )
        res_bad_cn = va.verify_stage1_attestation(
            device_cert_chain_ders=[bad_cn_leaf, self.factory_sub_der],
            device_cert_kind="dcrt",
            attestation_der=self.dev_b_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.dev_b_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.dev_b_bundle["coih"],
            expected_ecid=TEST_ECID_B,
            now=self.now,
            allow_expired_leaf=False,
        )
        self.assertFalse(res_bad_cn.accepted)
        self.assertEqual(res_bad_cn.verdict, va.Verdict.REJECT_DEVICE_BINDING_MISMATCH)

    def test_cross_device_isolation_both_ways_factory_vs_online_baa(self) -> None:
        # Device B (online-BAA) presented as enrolled Device A -> REJECT
        res_b_as_a = va.verify_stage1_attestation(
            device_cert_chain_ders=self.baa_dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.dev_b_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.dev_b_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.dev_b_bundle["coih"],
            expected_ecid=TEST_ECID_A,
            now=self.now,
            allow_expired_leaf=False,
        )
        self.assertFalse(res_b_as_a.accepted)
        self.assertEqual(res_b_as_a.verdict, va.Verdict.REJECT_DEVICE_BINDING_MISMATCH)

        # Device A (factory) presented as enrolled Device B -> REJECT
        res_a_as_b = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=TEST_ECID_B,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_a_as_b.accepted)
        self.assertEqual(res_a_as_b.verdict, va.Verdict.REJECT_DEVICE_BINDING_MISMATCH)

    def test_cli_verify_with_trust_anchors_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sep-cli-") as td:
            d = Path(td)
            anchors_dir = d / "anchors"
            anchors_dir.mkdir()
            (anchors_dir / "baa_user_root_ca.pem").write_bytes(va.spki_der_to_pem(self.baa_root_spki))
            (d / "dcrt.der").write_bytes(b"".join(self.baa_dcrt_chain))
            (d / "att.bin").write_bytes(self.dev_b_bundle["att"])
            (d / "lpol.im4m").write_bytes(self.dev_b_bundle["lpol"])
            (d / "fuos.im4m").write_bytes(self.dev_b_bundle["fuos"])
            (d / "prefix.bin").write_bytes(self.dev_b_bundle["prefix"])
            (d / "payp.bin").write_bytes(self.dev_b_bundle["payp"])
            (d / "stage1.bin").write_bytes(self.official_stage1)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = va.main(
                    [
                        "verify",
                        "--trust-anchors",
                        str(anchors_dir),
                        "--cert",
                        str(d / "dcrt.der"),
                        "--cert-kind",
                        "dcrt",
                        "--attest",
                        str(d / "att.bin"),
                        "--nonce-hex",
                        self.nonce.hex(),
                        "--lpol",
                        str(d / "lpol.im4m"),
                        "--fuos",
                        str(d / "fuos.im4m"),
                        "--im4p-prefix",
                        str(d / "prefix.bin"),
                        "--im4p-payp",
                        str(d / "payp.bin"),
                        "--stage1",
                        str(d / "stage1.bin"),
                        "--expected-ecid",
                        hex(TEST_ECID_B),
                        "--now",
                        "2026-12-15T12:00:00Z",
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            out = json.loads(buf.getvalue())
            self.assertTrue(out["accepted"])
            self.assertEqual(out["verdict"], "ACCEPT")


# ---------------------------------------------------------------------------
# 5. Hybrid Post-Quantum Release Manifest Schema & Strict-AND Verifier Tests
# ---------------------------------------------------------------------------


class TestHybridPQReleaseManifest(unittest.TestCase):
    """Tests for ``aurora-stage1-manifest-v1`` strict classical-AND-PQ verification."""

    def setUp(self) -> None:
        self.now = datetime.datetime(2026, 12, 15, 12, 0, tzinfo=datetime.timezone.utc)
        self.stage1_bytes = b"\xcf\xfa\xed\xfe" + b"AURORA-S1-HYBRID-PQ-TEST" * 64
        self.stage1_sha384 = hashlib.sha384(self.stage1_bytes).hexdigest()
        self.coih_sha384 = hashlib.sha384(b"synthetic-fuos-im4m").hexdigest()

        # Real classical Ed25519 + ECDSA P-384 keys via OpenSSL (works on OpenSSL 3.0+)
        self.ed_priv, self.ed_pub = _gen_pkey("ED25519")
        self.ed_pub_der = mf.canonical_spki_der(self.ed_pub)
        self.ec_priv, self.ec_spki = _gen_ec_key("secp384r1")
        self.ec_pub = va.spki_der_to_pem(self.ec_spki)

        # Deterministic mock ML-DSA-87 verifier backend with valid canonical FIPS 204 SPKI DER
        # (OID 2.16.840.1.101.3.4.3.19, absent params, 2592-byte public key) and exact 4627 B sigs.
        self.pq_secret = b"synthetic-mldsa87-test-secret-key"
        self.pq_pub_der = _der_seq(
            _der_seq(va.encode_der_oid(mf.OID_ML_DSA_87)),
            _der_bitstr(b"\x5a" * 2592),
        )
        self.pq_pub_pem = mf.pubkey_bytes_to_pem(self.pq_pub_der)

    def _mock_mldsa87_sign(self, msg: bytes) -> bytes:
        mac = hmac.new(self.pq_secret, b"ml-dsa-87:" + msg, hashlib.sha384).digest()
        return mac + (b"\xa5" * (4627 - len(mac)))

    def _mock_mldsa87_verify(self, alg: str, pub_pem: bytes, msg: bytes, sig: bytes) -> bool:
        if alg != "ml-dsa-87" or mf.canonical_spki_der(pub_pem) != self.pq_pub_der:
            return False
        expected = self._mock_mldsa87_sign(msg)
        return hmac.compare_digest(expected, sig)

    def _base_payload(self) -> Dict[str, Any]:
        return {
            "schema_version": mf.MANIFEST_SCHEMA_VERSION,
            "channel": "stable",
            "release_id": "stage1-2026.12.15-rc1",
            "stage1_sha384": self.stage1_sha384,
            "approved_coih_sha384": self.coih_sha384,
            "issued_at": "2026-12-15T00:00:00Z",
            "expires_at": "2027-01-15T00:00:00Z",
        }

    def _trusted_keys(self) -> List[mf.TrustedSigningKey]:
        return [
            mf.TrustedSigningKey(key_id="release-ed25519-01", alg="ed25519", pubkey_pem=self.ed_pub),
            mf.TrustedSigningKey(key_id="release-ecdsa-01", alg="ecdsa-p384", pubkey_pem=self.ec_pub),
            mf.TrustedSigningKey(key_id="release-mldsa87-01", alg="ml-dsa-87", pubkey_pem=self.pq_pub_pem),
        ]

    def test_hybrid_and_ed25519_plus_mldsa87_accepts(self) -> None:
        doc = self._base_payload()
        msg = mf.canonical_manifest_bytes(doc)
        ed_sig = _sign_rawin(self.ed_priv, msg)
        pq_sig = self._mock_mldsa87_sign(msg)
        doc["signatures"] = [
            {"alg": "ed25519", "key_id": "release-ed25519-01", "sig_b64": base64.b64encode(ed_sig).decode("ascii")},
            {"alg": "ml-dsa-87", "key_id": "release-mldsa87-01", "sig_b64": base64.b64encode(pq_sig).decode("ascii")},
        ]
        res = mf.verify_hybrid_manifest(
            doc,
            trusted_keys=self._trusted_keys(),
            now=self.now,
            require_channel="stable",
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertTrue(res.valid, res.errors)
        self.assertEqual(res.verified_classical, ["ed25519:release-ed25519-01"])
        self.assertEqual(res.verified_pq, ["ml-dsa-87:release-mldsa87-01"])

    def test_hybrid_and_ecdsa_p384_plus_mldsa87_accepts(self) -> None:
        doc = self._base_payload()
        msg = mf.canonical_manifest_bytes(doc)
        ec_sig = _sign_ecdsa(self.ec_priv, msg, hash_name="sha384")
        pq_sig = self._mock_mldsa87_sign(msg)
        doc["signatures"] = [
            {"alg": "ecdsa-p384", "key_id": "release-ecdsa-01", "sig_b64": base64.b64encode(ec_sig).decode("ascii")},
            {"alg": "ml-dsa-87", "key_id": "release-mldsa87-01", "sig_b64": base64.b64encode(pq_sig).decode("ascii")},
        ]
        res = mf.verify_hybrid_manifest(
            doc,
            trusted_keys=self._trusted_keys(),
            now=self.now,
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertTrue(res.valid, res.errors)
        self.assertEqual(res.verified_classical, ["ecdsa-p384:release-ecdsa-01"])
        self.assertEqual(res.verified_pq, ["ml-dsa-87:release-mldsa87-01"])

    def test_strict_and_rejects_classical_only_or_pq_only_or_tampered(self) -> None:
        doc = self._base_payload()
        msg = mf.canonical_manifest_bytes(doc)
        ed_sig = _sign_rawin(self.ed_priv, msg)
        pq_sig = self._mock_mldsa87_sign(msg)

        # 1. Classical only (missing ML-DSA-87) -> MUST FAIL CLOSED
        doc_classical_only = dict(doc)
        doc_classical_only["signatures"] = [
            {"alg": "ed25519", "key_id": "release-ed25519-01", "sig_b64": base64.b64encode(ed_sig).decode("ascii")},
        ]
        r1 = mf.verify_hybrid_manifest(
            doc_classical_only,
            trusted_keys=self._trusted_keys(),
            now=self.now,
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertFalse(r1.valid)
        self.assertTrue(any("post-quantum" in e.lower() for e in r1.errors), r1.errors)

        # 2. PQ only (missing classical) -> MUST FAIL CLOSED
        doc_pq_only = dict(doc)
        doc_pq_only["signatures"] = [
            {"alg": "ml-dsa-87", "key_id": "release-mldsa87-01", "sig_b64": base64.b64encode(pq_sig).decode("ascii")},
        ]
        r2 = mf.verify_hybrid_manifest(
            doc_pq_only,
            trusted_keys=self._trusted_keys(),
            now=self.now,
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertFalse(r2.valid)
        self.assertTrue(any("classical" in e.lower() for e in r2.errors), r2.errors)

        # 3. Valid classical + corrupted ML-DSA-87 -> MUST FAIL CLOSED
        bad_pq = bytes([pq_sig[0] ^ 0xFF]) + pq_sig[1:]
        doc_bad_pq = dict(doc)
        doc_bad_pq["signatures"] = [
            {"alg": "ed25519", "key_id": "release-ed25519-01", "sig_b64": base64.b64encode(ed_sig).decode("ascii")},
            {"alg": "ml-dsa-87", "key_id": "release-mldsa87-01", "sig_b64": base64.b64encode(bad_pq).decode("ascii")},
        ]
        r3 = mf.verify_hybrid_manifest(
            doc_bad_pq,
            trusted_keys=self._trusted_keys(),
            now=self.now,
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertFalse(r3.valid)
        self.assertTrue(any("signature verification failed" in e.lower() for e in r3.errors), r3.errors)

        # 4. Tampered payload field -> MUST FAIL CLOSED
        doc_tampered = dict(doc)
        doc_tampered["channel"] = "testing"
        doc_tampered["signatures"] = [
            {"alg": "ed25519", "key_id": "release-ed25519-01", "sig_b64": base64.b64encode(ed_sig).decode("ascii")},
            {"alg": "ml-dsa-87", "key_id": "release-mldsa87-01", "sig_b64": base64.b64encode(pq_sig).decode("ascii")},
        ]
        r4 = mf.verify_hybrid_manifest(
            doc_tampered,
            trusted_keys=self._trusted_keys(),
            now=self.now,
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertFalse(r4.valid)
        self.assertTrue(any("signature verification failed" in e.lower() for e in r4.errors), r4.errors)

        # 5. Expired manifest -> MUST FAIL CLOSED
        doc_expired = dict(doc)
        doc_expired["signatures"] = [
            {"alg": "ed25519", "key_id": "release-ed25519-01", "sig_b64": base64.b64encode(ed_sig).decode("ascii")},
            {"alg": "ml-dsa-87", "key_id": "release-mldsa87-01", "sig_b64": base64.b64encode(pq_sig).decode("ascii")},
        ]
        r5 = mf.verify_hybrid_manifest(
            doc_expired,
            trusted_keys=self._trusted_keys(),
            now=datetime.datetime(2027, 2, 1, tzinfo=datetime.timezone.utc),
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertFalse(r5.valid)
        self.assertTrue(any("expired" in e.lower() for e in r5.errors), r5.errors)

    def test_sha384_hash_pinned_keys_and_unpinned_self_consistent_key_rejected(self) -> None:
        # Vital-region trust store: pins ONLY 48-byte SHA-384 hashes (zero raw key bytes stored!)
        hash_only_trust_store = {
            "keys": [
                {
                    "key_id": "vital-ed25519-01",
                    "alg": "ed25519",
                    "trusted_key_sha384": mf.pubkey_sha384(self.ed_pub),
                },
                {
                    "key_id": "vital-mldsa87-01",
                    "alg": "ml-dsa-87",
                    "trusted_key_sha384": mf.pubkey_sha384(self.pq_pub_pem),
                },
            ]
        }
        doc = self._base_payload()
        msg = mf.canonical_manifest_bytes(doc)
        ed_sig = _sign_rawin(self.ed_priv, msg)
        pq_sig = self._mock_mldsa87_sign(msg)

        # 1. Valid hash-pinned manifest carrying full raw SPKI DER public_key_b64 + record_size (<= 8 KiB) -> ACCEPT
        doc_pinned = dict(doc)
        doc_pinned["signatures"] = [
            {
                "alg": "ed25519",
                "key_id": "vital-ed25519-01",
                "public_key_b64": base64.b64encode(self.ed_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(ed_sig).decode("ascii"),
                "record_size": mf.SIGNATURE_RECORD_HEADER_SIZE + len(self.ed_pub_der) + len(ed_sig),
            },
            {
                "alg": "ml-dsa-87",
                "key_id": "vital-mldsa87-01",
                "public_key_b64": base64.b64encode(self.pq_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
                "record_size": mf.SIGNATURE_RECORD_HEADER_SIZE + len(self.pq_pub_der) + len(pq_sig),
            },
        ]
        r_ok = mf.verify_hybrid_manifest(
            doc_pinned,
            trusted_keys=hash_only_trust_store,
            now=self.now,
            require_channel="stable",
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertTrue(r_ok.valid, r_ok.errors)

        # 2. Unpinned attacker keypair with valid self-consistent signature (even reusing trusted key_id!)
        #    MUST fail closed on SHA-384 pin check BEFORE trusting the signature!
        evil_ed_priv, evil_ed_pub_der = _gen_pkey("ED25519", pub_der=True)
        evil_ed_sig = _sign_rawin(evil_ed_priv, msg)
        doc_unpinned = dict(doc)
        doc_unpinned["signatures"] = [
            {
                "alg": "ed25519",
                "key_id": "vital-ed25519-01",
                "public_key_b64": base64.b64encode(evil_ed_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(evil_ed_sig).decode("ascii"),
            },
            {
                "alg": "ml-dsa-87",
                "key_id": "vital-mldsa87-01",
                "public_key_b64": base64.b64encode(self.pq_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
            },
        ]
        r_unpinned = mf.verify_hybrid_manifest(
            doc_unpinned,
            trusted_keys=hash_only_trust_store,
            now=self.now,
            require_channel="stable",
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertFalse(r_unpinned.valid)
        self.assertTrue(any("unpinned public key sha-384" in e.lower() for e in r_unpinned.errors), r_unpinned.errors)

        # 3. Hash-pinned key without public_key_b64 -> MUST FAIL CLOSED
        doc_missing_pub = dict(doc)
        doc_missing_pub["signatures"] = [
            {"alg": "ed25519", "key_id": "vital-ed25519-01", "sig_b64": base64.b64encode(ed_sig).decode("ascii")},
            {"alg": "ml-dsa-87", "key_id": "vital-mldsa87-01", "sig_b64": base64.b64encode(pq_sig).decode("ascii")},
        ]
        r_missing = mf.verify_hybrid_manifest(
            doc_missing_pub,
            trusted_keys=hash_only_trust_store,
            now=self.now,
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertFalse(r_missing.valid)
        self.assertTrue(any("requires public_key_b64" in e.lower() for e in r_missing.errors), r_missing.errors)

        # 4. Oversized boot-time signature record (> 8 KiB) -> MUST FAIL CLOSED
        doc_oversized = dict(doc)
        doc_oversized["signatures"] = [
            {
                "alg": "ed25519",
                "key_id": "vital-ed25519-01",
                "public_key_b64": base64.b64encode(self.ed_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(ed_sig).decode("ascii"),
                "record_size": mf.MAX_BOOT_SIGNATURE_RECORD_BYTES + 1,
            },
            {
                "alg": "ml-dsa-87",
                "key_id": "vital-mldsa87-01",
                "public_key_b64": base64.b64encode(self.pq_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
            },
        ]
        r_over = mf.verify_hybrid_manifest(
            doc_oversized,
            trusted_keys=hash_only_trust_store,
            now=self.now,
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertFalse(r_over.valid)
        self.assertTrue(any("record_size" in e.lower() for e in r_over.errors), r_over.errors)

    @unittest.skipUnless(mf.openssl_supports_ml_dsa_87(), "requires OpenSSL 3.5+ native ML-DSA-87")
    def test_native_openssl_fips204_mldsa87_plus_ed25519_end_to_end(self) -> None:
        # Use DER SPKI bytes so ML-DSA-87 (~2.6 KiB pubkey + 4627 B sig = ~7.2 KiB) fits within 8 KiB record cap
        mldsa_priv, mldsa_pub_der = _gen_pkey("ML-DSA-87", pub_der=True)
        ed_priv, ed_pub_der = _gen_pkey("ED25519", pub_der=True)
        doc = self._base_payload()
        msg = mf.canonical_manifest_bytes(doc)
        ed_sig = _sign_rawin(ed_priv, msg)
        pq_sig = _sign_rawin(mldsa_priv, msg)
        self.assertEqual(len(ed_sig), 64)
        self.assertEqual(len(pq_sig), 4627)  # FIPS 204 ML-DSA-87 signature size
        self.assertLessEqual(len(mldsa_pub_der) + len(pq_sig), mf.MAX_BOOT_SIGNATURE_RECORD_BYTES)

        doc["signatures"] = [
            {
                "alg": "ed25519",
                "key_id": "release-ed25519-01",
                "public_key_b64": base64.b64encode(ed_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(ed_sig).decode("ascii"),
                "record_size": mf.SIGNATURE_RECORD_HEADER_SIZE + len(ed_pub_der) + len(ed_sig),
            },
            {
                "alg": "ml-dsa-87",
                "key_id": "release-mldsa87-native",
                "public_key_b64": base64.b64encode(mldsa_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
                "record_size": mf.SIGNATURE_RECORD_HEADER_SIZE + len(mldsa_pub_der) + len(pq_sig),
            },
        ]
        # Pin BOTH keys strictly by 48-byte SHA-384 hash (vital-region mode)
        keys = [
            mf.TrustedSigningKey(
                key_id="release-ed25519-01",
                alg="ed25519",
                pubkey_sha384=mf.pubkey_sha384(ed_pub_der),
            ),
            mf.TrustedSigningKey(
                key_id="release-mldsa87-native",
                alg="ml-dsa-87",
                pubkey_sha384=mf.pubkey_sha384(mldsa_pub_der),
            ),
        ]
        # Verify using native OpenSSL CLI (no custom callback!)
        res = mf.verify_hybrid_manifest(doc, trusted_keys=keys, now=self.now, require_channel="stable")
        self.assertTrue(res.valid, res.errors)
        self.assertEqual(res.verified_classical, ["ed25519:release-ed25519-01"])
        self.assertEqual(res.verified_pq, ["ml-dsa-87:release-mldsa87-native"])

        # Flip 1 bit in real FIPS 204 ML-DSA-87 signature -> MUST FAIL CLOSED
        bad_pq = bytearray(pq_sig)
        bad_pq[100] ^= 0x01
        doc["signatures"][1]["sig_b64"] = base64.b64encode(bytes(bad_pq)).decode("ascii")
        res_bad = mf.verify_hybrid_manifest(doc, trusted_keys=keys, now=self.now, require_channel="stable")
        self.assertFalse(res_bad.valid)
        self.assertTrue(any("signature verification failed" in e.lower() for e in res_bad.errors), res_bad.errors)

    def test_finding_2_spki_oid_pinning_rejects_wrong_algorithm_keys(self) -> None:
        # 1. Trying to pin an Ed25519 key under alg="ml-dsa-87" MUST be rejected at key-load time
        with self.assertRaises(ValueError):
            mf.load_trusted_signing_keys(
                [mf.TrustedSigningKey(key_id="bad-pq", alg="ml-dsa-87", pubkey_pem=self.ed_pub)]
            )

        # 2. Trying to pass an Ed25519 key + valid Ed25519 sig as alg="ml-dsa-87" via hash-pinning
        #    MUST fail closed on SPKI AlgorithmIdentifier OID check BEFORE OpenSSL/verifier!
        ed2_priv, ed2_pub_der = _gen_pkey("ED25519", pub_der=True)
        doc = self._base_payload()
        msg = mf.canonical_manifest_bytes(doc)
        ed1_sig = _sign_rawin(self.ed_priv, msg)
        ed2_sig = _sign_rawin(ed2_priv, msg)
        doc["signatures"] = [
            {"alg": "ed25519", "key_id": "k-ed", "sig_b64": base64.b64encode(ed1_sig).decode("ascii")},
            {
                "alg": "ml-dsa-87",
                "key_id": "k-fake-pq",
                "public_key_b64": base64.b64encode(ed2_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(ed2_sig).decode("ascii"),
            },
        ]
        keys = [
            mf.TrustedSigningKey(key_id="k-ed", alg="ed25519", pubkey_pem=self.ed_pub),
            mf.TrustedSigningKey(
                key_id="k-fake-pq",
                alg="ml-dsa-87",
                pubkey_sha384=mf.pubkey_sha384(ed2_pub_der),
            ),
        ]
        res = mf.verify_hybrid_manifest(doc, trusted_keys=keys, now=self.now)
        self.assertFalse(res.valid)
        self.assertTrue(any("algorithmidentifier mismatch" in e.lower() for e in res.errors), res.errors)

        # 3. Direct openssl_verify_signature rejects Ed25519 key under ml-dsa-87 and P-256 under ecdsa-p384
        self.assertFalse(mf.openssl_verify_signature("ml-dsa-87", self.ed_pub, msg, ed1_sig))
        p256_priv, p256_spki = _gen_ec_key("prime256v1")
        p256_sig = _sign_ecdsa(p256_priv, msg, hash_name="sha384")
        self.assertFalse(mf.openssl_verify_signature("ecdsa-p384", va.spki_der_to_pem(p256_spki), msg, p256_sig))

    def test_finding_3_pem_vs_der_canonical_spki_sha384_match(self) -> None:
        ed_priv, ed_pub_der = _gen_pkey("ED25519", pub_der=True)
        ed_pub_pem_lf = mf.pubkey_bytes_to_pem(ed_pub_der)
        ed_pub_pem_crlf = ed_pub_pem_lf.replace(b"\n", b"\r\n") + b"\r\n"

        expected_sha = hashlib.sha384(ed_pub_der).hexdigest()
        self.assertEqual(mf.pubkey_sha384(ed_pub_der), expected_sha)
        self.assertEqual(mf.pubkey_sha384(ed_pub_pem_lf), expected_sha)
        self.assertEqual(mf.pubkey_sha384(ed_pub_pem_crlf), expected_sha)

        # Trust store loaded from PEM file MUST verify a manifest carrying raw SPKI DER bytes
        doc = self._base_payload()
        msg = mf.canonical_manifest_bytes(doc)
        ed_sig = _sign_rawin(ed_priv, msg)
        pq_sig = self._mock_mldsa87_sign(msg)
        doc["signatures"] = [
            {
                "alg": "ed25519",
                "key_id": "pem-pinned-ed",
                "public_key_b64": base64.b64encode(ed_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(ed_sig).decode("ascii"),
            },
            {
                "alg": "ml-dsa-87",
                "key_id": "pem-pinned-pq",
                "public_key_b64": base64.b64encode(self.pq_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
            },
        ]
        with tempfile.TemporaryDirectory(prefix="sep-pem-store-") as td:
            d = Path(td)
            (d / "ed.pem").write_bytes(ed_pub_pem_crlf)
            (d / "pq.pem").write_bytes(self.pq_pub_pem.replace(b"\n", b"\r\n"))
            store_path = d / "keys.json"
            store_path.write_text(
                json.dumps(
                    {
                        "keys": [
                            {"key_id": "pem-pinned-ed", "alg": "ed25519", "path": "ed.pem"},
                            {"key_id": "pem-pinned-pq", "alg": "ml-dsa-87", "path": "pq.pem"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            res = mf.verify_hybrid_manifest(
                doc,
                trusted_keys=store_path,
                now=self.now,
                verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
            )
            self.assertTrue(res.valid, res.errors)

    def test_finding_4_spoofed_key_id_duplicate_key_and_duplicate_json_keys_rejected(self) -> None:
        doc = self._base_payload()
        msg = mf.canonical_manifest_bytes(doc)
        ed_sig = _sign_rawin(self.ed_priv, msg)
        pq_sig = self._mock_mldsa87_sign(msg)

        # 1. Spoofed key_id label carrying a genuinely pinned key -> MUST FAIL CLOSED
        doc_spoof = dict(doc)
        doc_spoof["signatures"] = [
            {
                "alg": "ed25519",
                "key_id": "spoofed-key-id",
                "public_key_b64": base64.b64encode(mf.canonical_spki_der(self.ed_pub)).decode("ascii"),
                "sig_b64": base64.b64encode(ed_sig).decode("ascii"),
            },
            {
                "alg": "ml-dsa-87",
                "key_id": "release-mldsa87-01",
                "public_key_b64": base64.b64encode(self.pq_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
            },
        ]
        r_spoof = mf.verify_hybrid_manifest(
            doc_spoof,
            trusted_keys=self._trusted_keys(),
            now=self.now,
            verifiers={"ml-dsa-87": self._mock_mldsa87_verify},
        )
        self.assertFalse(r_spoof.valid)
        self.assertTrue(any("key_id mismatch" in e.lower() for e in r_spoof.errors), r_spoof.errors)

        # 2. Duplicate SHA-384 pin under two key_ids in trust store -> MUST FAIL CLOSED
        with self.assertRaises(ValueError):
            mf.load_trusted_signing_keys(
                [
                    mf.TrustedSigningKey(key_id="k1", alg="ed25519", pubkey_pem=self.ed_pub),
                    mf.TrustedSigningKey(key_id="k2", alg="ed25519", pubkey_sha384=mf.pubkey_sha384(self.ed_pub)),
                ]
            )

        # 3. Duplicate JSON keys in raw manifest JSON -> MUST FAIL CLOSED
        raw_dup_json = (
            '{"schema_version":"aurora-stage1-manifest-v1","channel":"stable","channel":"dev",'
            f'"release_id":"r1","stage1_sha384":"{self.stage1_sha384}",'
            '"issued_at":"2026-12-15T00:00:00Z","expires_at":"2027-01-15T00:00:00Z","signatures":[]}'
        )
        r_dup_json = mf.verify_hybrid_manifest(raw_dup_json, trusted_keys=self._trusted_keys(), now=self.now)
        self.assertFalse(r_dup_json.valid)
        self.assertTrue(any("duplicate json key" in e.lower() for e in r_dup_json.errors), r_dup_json.errors)


# ---------------------------------------------------------------------------
# 6. Security Review Parser-Differential & Fail-Closed Regression Tests
# ---------------------------------------------------------------------------


class TestSecurityReviewHardeningRegressions(_OskaDakFixtureMixin, unittest.TestCase):
    """Adversarial regression tests for Gate 5 fail-closed and DER/X.509/IM4M/SEP parser strictness."""

    def test_finding_1_gate5_fails_closed_without_fuos_or_expected_coih(self) -> None:
        res = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            # Neither fuos/IM4P nor expected_coih supplied -> MUST FAIL CLOSED!
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res.accepted)
        self.assertEqual(res.verdict, va.Verdict.REJECT_UNAPPROVED_STAGE1)
        self.assertFalse(res.gates["discrimination"])

    def test_finding_5_canonical_der_x509_time_dup_ext_tbs_sig_and_extraneous_cert(self) -> None:
        # 5a. Non-minimal DER lengths -> DerError
        with self.assertRaises(va.DerError):
            va.parse_der(b"\x04\x81\x05hello")  # long-form length for len < 128
        with self.assertRaises(va.DerError):
            va.parse_der(b"\x04\x82\x00\x05hello")  # leading-zero length octet

        # 5b. Non-minimal DER high-tag encodings -> DerError
        with self.assertRaises(va.DerError):
            va.parse_der(b"\x3f\x80\x20\x00")  # leading zero 7-bit group
        with self.assertRaises(va.DerError):
            va.parse_der(b"\x3f\x10\x00")  # high-tag for tag < 31

        # 5c. Non-minimal DER INTEGER encodings -> DerError
        with self.assertRaises(va.DerError):
            va.parse_der(b"\x02\x02\x00\x01").as_int()
        with self.assertRaises(va.DerError):
            va.parse_der(b"\x02\x02\xff\x80").as_int()

        # 5d. Malformed X.509 time (missing trailing 'Z', wrong length) -> DerError
        bad_utc = va.Asn1Node(0, False, 0x17, b"\x17\x0c261215120000", b"261215120000")
        with self.assertRaises(va.DerError):
            va._parse_x509_time(bad_utc)
        bad_gen = va.Asn1Node(0, False, 0x18, b"\x18\x0e20261215120000", b"20261215120000")
        with self.assertRaises(va.DerError):
            va._parse_x509_time(bad_gen)

        # 5e. Duplicate X.509 extension OID -> DerError
        _, leaf_spki = _gen_ec_key("secp384r1")
        dup_ext_cert = _make_x509_cert(
            subject_cn="dup-ext",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=leaf_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=10),
            extra_exts=[
                _der_ext("1.2.3.4.5.9", _der_ia5("v1"), critical=True),
                _der_ext("1.2.3.4.5.9", _der_ia5("v2"), critical=False),
            ],
        )
        with self.assertRaises(va.DerError):
            va.parse_x509(dup_ext_cert)

        # 5f. RFC 5280 s4.1.1.2: tbs.signature != outer signatureAlgorithm -> DerError
        parsed_valid = va.parse_der(self.dcrt_leaf).children()
        mismatched_outer_alg = _der_seq(va.encode_der_oid(va.OID_ECDSA_SHA256))
        mismatched_cert = _der_seq(parsed_valid[0].raw, mismatched_outer_alg, parsed_valid[2].raw)
        with self.assertRaises(va.DerError):
            va.parse_x509(mismatched_cert)

        # 5g. Extraneous unchained intermediate CA cert in chain -> REJECTED
        extra_priv, extra_spki = _gen_ec_key("secp384r1")
        extraneous_ca = _make_x509_cert(
            subject_cn="Unrelated Sub CA",
            issuer_cn="Unrelated Root CA",
            subject_spki=extra_spki,
            issuer_priv_pem=extra_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=365),
            is_ca=True,
        )
        chain_res = va.verify_x509_chain(
            [self.dcrt_leaf, self.factory_sub_der, extraneous_ca],
            ("baa_user_root_ca",),
            trust_anchors=self.trust_anchors,
            now=self.now,
        )
        self.assertFalse(chain_res.valid)
        self.assertTrue(any("extraneous" in e.lower() for e in chain_res.errors), chain_res.errors)

    def test_finding_6_im4m_duplicate_manp_duplicate_4cc_and_structure_checks(self) -> None:
        # 6a. Duplicate 4CC property (ECID) inside MANP -> DerError
        dup_manp = _der_priv_4cc(
            b"MANP",
            _der_seq(
                _der_ia5("MANP"),
                _der_set(
                    _der_4cc_prop(b"ECID", va.encode_der_int(TEST_ECID_A)),
                    _der_4cc_prop(b"ECID", va.encode_der_int(TEST_ECID_B)),
                ),
            ),
        )
        manb_dup_prop = _der_set(_der_priv_4cc(b"MANB", _der_seq(_der_ia5("MANB"), _der_set(dup_manp))))
        im4m_dup_prop = _der_seq(
            _der_ia5("IM4M"), va.encode_der_int(0), manb_dup_prop, _der_oct(b"\x00"), _der_seq()
        )
        with self.assertRaises(va.DerError):
            va.parse_im4m(im4m_dup_prop)

        # 6b. Duplicate MANP block inside MANB -> DerError
        manp_one = _der_priv_4cc(
            b"MANP",
            _der_seq(_der_ia5("MANP"), _der_set(_der_4cc_prop(b"ECID", va.encode_der_int(TEST_ECID_A)))),
        )
        manb_dup_manp = _der_set(_der_priv_4cc(b"MANB", _der_seq(_der_ia5("MANB"), _der_set(manp_one, manp_one))))
        im4m_dup_manp = _der_seq(
            _der_ia5("IM4M"), va.encode_der_int(0), manb_dup_manp, _der_oct(b"\x00"), _der_seq()
        )
        with self.assertRaises(va.DerError):
            va.parse_im4m(im4m_dup_manp)

        # 6c. IM4M version != 0 -> DerError
        manb_ok = _der_set(_der_priv_4cc(b"MANB", _der_seq(_der_ia5("MANB"), _der_set(manp_one))))
        im4m_bad_ver = _der_seq(_der_ia5("IM4M"), va.encode_der_int(1), manb_ok, _der_oct(b"\x00"), _der_seq())
        with self.assertRaises(va.DerError):
            va.parse_im4m(im4m_bad_ver)

        # 6d. Mismatched outer vs inner 4CC tag -> DerError
        mismatched_4cc = _der_priv_4cc(b"ECID", _der_seq(_der_ia5("CHIP"), va.encode_der_int(TEST_ECID_A)))
        manp_mismatch = _der_priv_4cc(b"MANP", _der_seq(_der_ia5("MANP"), _der_set(mismatched_4cc)))
        manb_mismatch = _der_set(_der_priv_4cc(b"MANB", _der_seq(_der_ia5("MANB"), _der_set(manp_mismatch))))
        im4m_mismatch = _der_seq(
            _der_ia5("IM4M"), va.encode_der_int(0), manb_mismatch, _der_oct(b"\x00"), _der_seq()
        )
        with self.assertRaises(va.DerError):
            va.parse_im4m(im4m_mismatch)

    def test_finding_7_duplicate_context_params_and_duplicate_aablob_rejected(self) -> None:
        osk_priv, osk_spki = _gen_ec_key("secp384r1")
        ref_priv, ref_spki = _gen_ec_key("prime256v1")
        osk_blob = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=osk_spki,
            pka_flags=0x00002000,
            pka_tag4=b"ssca",
            pka_slots={10: self.nonce + (b"\x00" * 16)},
        )
        self_blob = _build_attest_blob(
            signer_priv_pem=ref_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
        )
        aa_blob = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
        )

        # 7a. Duplicate context parameter [1] (nonce) -> DerError
        att_dup_nonce = _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_blob,
            self_blob=self_blob,
            aa_blob=aa_blob,
            nonce=self.nonce,
            extra_meta=[_der_ctx(1, _der_oct(b"\xff" * 32))],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        with self.assertRaises(va.DerError):
            va.parse_sep_attestation(att_dup_nonce)

        # 7b. Duplicate [0] aaBlob in Header v0 tbsRequest -> DerError
        meta = _der_seq(_der_ctx(1, _der_oct(self.nonce)))
        tbs_dup_aa = _der_seq(va.encode_der_int(1), meta, osk_blob, self_blob, _der_ctx(0, aa_blob), _der_ctx(0, aa_blob))
        sig_alg = _der_seq(va.encode_der_oid(va.OID_ECDSA_SHA384))
        sig = _sign_ecdsa(osk_priv, tbs_dup_aa, hash_name="sha384")
        att_dup_aa = _der_seq(tbs_dup_aa, sig_alg, _der_bitstr(sig))
        with self.assertRaises(va.DerError):
            va.parse_sep_attestation(att_dup_aa)

    def test_review10_finding_2_cross_cert_role_confusion_and_fuos_oic_ecid(self) -> None:
        # 2a. OIC certificate presented as device dcrt -> REJECT_UNTRUSTED_CERT_CHAIN
        res_oic_as_dcrt = va.verify_stage1_attestation(
            device_cert_chain_ders=self.oic_chain,
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=True,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_oic_as_dcrt.accepted)
        self.assertEqual(res_oic_as_dcrt.verdict, va.Verdict.REJECT_UNTRUSTED_CERT_CHAIN)
        self.assertTrue(any("purpose tag" in e.lower() for e in res_oic_as_dcrt.errors), res_oic_as_dcrt.errors)

        # 2b. Non-DAK BAA certificate (purpose=13 / sdak, or missing 8.5) presented as dcrt -> REJECT
        non_dak_leaf = _make_x509_cert(
            subject_cn=f"sik-{self.chip:08x}-{self.ecid:016x}-NONDAK",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.dak_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=30),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[_make_dak_role_ext(purpose=13, dak_flag=1)],
        )
        res_nondak = va.verify_stage1_attestation(
            device_cert_chain_ders=[non_dak_leaf, self.factory_sub_der],
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_nondak.accepted)
        self.assertEqual(res_nondak.verdict, va.Verdict.REJECT_UNTRUSTED_CERT_CHAIN)

        # 2c. DAK cert used to sign LocalPolicy IM4M (instead of OIC) -> REJECT_LOCAL_POLICY_INVALID
        lpol_signed_by_dak = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=self.official_bundle["coih"],
            fuos_dgst=None,
            oik_priv_pem=self.dak_priv,
            oic_chain_ders=self.dcrt_chain,
        )
        res_dak_lpol = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=lpol_signed_by_dak,
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_dak_lpol.accepted)
        self.assertEqual(res_dak_lpol.verdict, va.Verdict.REJECT_LOCAL_POLICY_INVALID)
        self.assertTrue(any("oic leaf has invalid" in e.lower() for e in res_dak_lpol.errors), res_dak_lpol.errors)

        # 2d. fuos.im4m signed by a DIFFERENT device's OIC (ECID mismatch on fuos OIC) -> REJECT_DEVICE_BINDING_MISMATCH
        other_oik_priv, other_oik_spki = _gen_ec_key("secp384r1")
        other_oic_leaf = _make_x509_cert(
            subject_cn=f"oic-{TEST_ECID_B:016x}",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=other_oik_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=30),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=_make_oic_role_exts(TEST_ECID_B, self.chip, self.bord),
        )
        prefix, macho, payp = _build_im4p(self.official_stage1)
        fuos_dgst = hashlib.sha384(prefix + macho + payp).digest()
        # 2d(i). fuos MANP claims TEST_ECID_A, while its OIC 6.1.15 binds TEST_ECID_B -> caught by OIC 6.1.15 check
        fuos_mismatch_oic = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=None,
            fuos_dgst=fuos_dgst,
            oik_priv_pem=other_oik_priv,
            oic_chain_ders=[other_oic_leaf, self.factory_sub_der],
        )
        _, _, sig_ok_mm, errs_mm = va.verify_im4m(fuos_mismatch_oic, trust_anchors=self.trust_anchors, now=self.now)
        self.assertFalse(sig_ok_mm)
        self.assertTrue(any("oic constraint violation" in e.lower() and "ecid" in e.lower() for e in errs_mm), errs_mm)

        # 2d(ii). Genuine Device B fuos.im4m (OIC + MANP both bound to TEST_ECID_B) spliced into Device A's LocalPolicy
        # -> verify_im4m succeeds, Step G catches fuos.im4m OIC ECID mismatch -> REJECT_DEVICE_BINDING_MISMATCH!
        fuos_wrong_oic = _build_im4m(
            ecid=TEST_ECID_B,
            chip=self.chip,
            bord=self.bord,
            coih=None,
            fuos_dgst=fuos_dgst,
            oik_priv_pem=other_oik_priv,
            oic_chain_ders=[other_oic_leaf, self.factory_sub_der],
        )
        coih_wrong = hashlib.sha384(fuos_wrong_oic).digest()
        lpol_for_wrong_fuos = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=coih_wrong,
            fuos_dgst=None,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=self.oic_chain,
        )
        tbpm_wrong = va.parse_im4m(lpol_for_wrong_fuos).tbpm
        slot7 = b"tbpm" + tbpm_wrong[::-1]
        slot6 = b"illb" + (b"\x42" * 48)
        slot2 = b"sepi" + (b"\x24" * 48)
        slot3 = self.chip.to_bytes(4, "big") + (b"\x00" * 8) + self.ecid.to_bytes(8, "big")
        osk_priv, osk_spki = _gen_ec_key("secp384r1")
        ref_priv, ref_spki = _gen_ec_key("prime256v1")
        osk_blob = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=osk_spki,
            pka_flags=0x000078D8,
            pka_tag4=b"ssca",
            pka_slots={
                2: slot2,
                3: slot3,
                4: b"\x11",
                6: slot6,
                7: slot7,
                8: (0x0800002F).to_bytes(4, "little"),
                9: (0xFFFFFFFF).to_bytes(4, "little"),
                10: self.nonce + (b"\x00" * 16),
            },
            sig_alg_oid=va.OID_ECDSA_SHA384,
        )
        aa_blob = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            sig_alg_oid=va.OID_ECDSA_SHA384,
        )
        self_blob = _build_attest_blob(
            signer_priv_pem=ref_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            sig_alg_oid=va.OID_ECDSA_SHA256,
        )
        _, dak_pub_raw = va.spki_ec_point(self.dak_spki)
        att_wrong_fuos = _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_blob,
            self_blob=self_blob,
            aa_blob=aa_blob,
            nonce=self.nonce,
            extra_meta=[
                _der_ctx(8, _der_oct(slot6)),
                _der_ctx(9, _der_oct(slot7)),
                _der_ctx(13, _der_oct(hashlib.sha256(dak_pub_raw).digest())),
                _der_ctx(18, va.encode_der_int(self.bord)),
            ],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        res_fuos_oic = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=att_wrong_fuos,
            expected_nonce=self.nonce,
            local_policy_im4m=lpol_for_wrong_fuos,
            trust_anchors=self.trust_anchors,
            fuos_im4m=fuos_wrong_oic,
            im4p_prefix=prefix,
            approved_stage1_macho=self.official_stage1,
            im4p_payp=payp,
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_fuos_oic.accepted)
        self.assertEqual(res_fuos_oic.verdict, va.Verdict.REJECT_DEVICE_BINDING_MISMATCH)
        self.assertTrue(any("fuos.im4m oic ecid" in e.lower() for e in res_fuos_oic.errors), res_fuos_oic.errors)

    def test_review10_finding_3_manp_downgrade_tags_aon_security_and_im4p_framing(self) -> None:
        # 3a. LocalPolicy with permissive downgrade tag smb2=True -> REJECT_LOCAL_POLICY_INVALID
        manp_items = [
            _der_4cc_prop(b"BORD", va.encode_der_int(self.bord)),
            _der_4cc_prop(b"CHIP", va.encode_der_int(self.chip)),
            _der_4cc_prop(b"ECID", va.encode_der_int(self.ecid)),
            _der_4cc_prop(b"SDOM", va.encode_der_int(1)),
            _der_4cc_prop(b"CPRO", _der_bool(True)),
            _der_4cc_prop(b"CSEC", _der_bool(True)),
            _der_4cc_prop(b"lpnh", _der_oct(b"\x11" * 48)),
            _der_4cc_prop(b"hrlp", _der_bool(True)),
            _der_4cc_prop(b"smb2", _der_bool(True)),
            _der_4cc_prop(b"coih", _der_oct(self.official_bundle["coih"])),
        ]
        manp_entry = _der_priv_4cc(b"MANP", _der_seq(_der_ia5("MANP"), _der_set(*manp_items)))
        manb_set = _der_set(_der_priv_4cc(b"MANB", _der_seq(_der_ia5("MANB"), _der_set(manp_entry))))
        sig = _sign_ecdsa(self.oik_priv, manb_set, hash_name="sha384")
        lpol_smb2 = _der_seq(_der_ia5("IM4M"), va.encode_der_int(0), manb_set, _der_oct(sig), _der_seq(*self.oic_chain))
        res_smb2 = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=lpol_smb2,
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_smb2.accepted)
        self.assertEqual(res_smb2.verdict, va.Verdict.REJECT_LOCAL_POLICY_INVALID)
        self.assertTrue(any("disallowed security-downgrade tag" in e.lower() for e in res_smb2.errors), res_smb2.errors)

        # 3b. Disallowed hw_aon_security value (0x00000000) -> REJECT_LOCAL_POLICY_INVALID
        res_aon = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
            allowed_aon_security_values=frozenset({0x08000000}),
        )
        self.assertFalse(res_aon.accepted)
        self.assertEqual(res_aon.verdict, va.Verdict.REJECT_LOCAL_POLICY_INVALID)
        self.assertTrue(any("aonsecurity" in e.lower() for e in res_aon.errors), res_aon.errors)

        # 3c. Reject KBAG and extra data after a bare PAYP
        macho = self.official_stage1
        kbag_5th = _der_oct(b"\xde\xad\xbe\xef")
        im4p_kbag = _der_seq(_der_ia5("IM4P"), _der_ia5("fuos"), _der_ia5("desc"), _der_oct(macho), kbag_5th)
        dgst_kbag = hashlib.sha384(im4p_kbag).hexdigest()
        idx_m = im4p_kbag.index(macho)
        ok_kbag, _, errs_kbag = va.verify_im4p_stage1_digest(
            im4p_kbag[:idx_m], macho, im4p_kbag[idx_m + len(macho) :], dgst_kbag
        )
        self.assertFalse(ok_kbag)
        self.assertTrue(any("payp" in e.lower() for e in errs_kbag), errs_kbag)

        im4p_6 = _der_seq(_der_ia5("IM4P"), _der_ia5("fuos"), _der_ia5("desc"), _der_oct(macho), _der_seq(_der_ia5("PAYP"), _der_set()), _der_oct(b"\x00"))
        dgst_6 = hashlib.sha384(im4p_6).hexdigest()
        idx_m6 = im4p_6.index(macho)
        ok_6, _, errs_6 = va.verify_im4p_stage1_digest(im4p_6[:idx_m6], macho, im4p_6[idx_m6 + len(macho) :], dgst_6)
        self.assertFalse(ok_6)
        self.assertTrue(any("after bare PAYP" in e for e in errs_6), errs_6)

    def test_review10_finding_4_unfixed_pka_slot_rejected_and_slot12_boardid_checked(self) -> None:
        tbpm = self.official_bundle["tbpm"]
        base_slots = {
            2: b"sepi" + (b"\x24" * 48),
            3: self.chip.to_bytes(4, "big") + (b"\x00" * 8) + self.ecid.to_bytes(8, "big"),
            4: b"\x11",
            6: b"illb" + (b"\x42" * 48),
            7: b"tbpm" + tbpm[::-1],
            8: (0x0800002F).to_bytes(4, "little"),
            9: (0xFFFFFFFF).to_bytes(4, "little"),
            10: self.nonce + (b"\x00" * 16),
        }
        # 4a. Unfixed slot [11] (useSEPImage4, 0x8000) -> MUST fail closed for preimage injectivity
        slots_11 = dict(base_slots)
        slots_11[11] = b"\xaa" * 16
        osk_priv, osk_spki = _gen_ec_key("secp384r1")
        ref_priv, ref_spki = _gen_ec_key("prime256v1")
        osk_11 = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=osk_spki,
            pka_flags=0x000078D8 | 0x00008000,
            pka_tag4=b"ssca",
            pka_slots=slots_11,
            sig_alg_oid=va.OID_ECDSA_SHA384,
        )
        aa_blob = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            sig_alg_oid=va.OID_ECDSA_SHA384,
        )
        self_blob = _build_attest_blob(
            signer_priv_pem=ref_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            sig_alg_oid=va.OID_ECDSA_SHA256,
        )
        _, dak_pub_raw = va.spki_ec_point(self.dak_spki)
        att_11 = _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_11,
            self_blob=self_blob,
            aa_blob=aa_blob,
            nonce=self.nonce,
            extra_meta=[
                _der_ctx(8, _der_oct(base_slots[6])),
                _der_ctx(9, _der_oct(base_slots[7])),
                _der_ctx(13, _der_oct(hashlib.sha256(dak_pub_raw).digest())),
            ],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        res_11 = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=att_11,
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_11.accepted)
        self.assertEqual(res_11.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertTrue(any("no fixed wire length" in e.lower() for e in res_11.errors), res_11.errors)

        # 4b. Fixed slot [12] (boardID, 0x10000) mismatched vs LocalPolicy BORD -> REJECT_DEVICE_BINDING_MISMATCH
        slots_12_bad = dict(base_slots)
        slots_12_bad[12] = (TEST_BORD_B).to_bytes(4, "little")
        osk_12 = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=osk_spki,
            pka_flags=0x000078D8 | 0x00010000,
            pka_tag4=b"ssca",
            pka_slots=slots_12_bad,
            sig_alg_oid=va.OID_ECDSA_SHA384,
        )
        att_12 = _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_12,
            self_blob=self_blob,
            aa_blob=aa_blob,
            nonce=self.nonce,
            extra_meta=[
                _der_ctx(8, _der_oct(base_slots[6])),
                _der_ctx(9, _der_oct(base_slots[7])),
                _der_ctx(13, _der_oct(hashlib.sha256(dak_pub_raw).digest())),
            ],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        res_12 = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=att_12,
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_12.accepted)
        self.assertEqual(res_12.verdict, va.Verdict.REJECT_DEVICE_BINDING_MISMATCH)
        self.assertTrue(any("slot [12] boardid" in e.lower() for e in res_12.errors), res_12.errors)

    def test_review10_finding_5_unsigned_holder_mandatory_v0_fields_and_blob_sig_alg_pinning(self) -> None:
        tbpm = self.official_bundle["tbpm"]
        base_slots = {
            2: b"sepi" + (b"\x24" * 48),
            3: self.chip.to_bytes(4, "big") + (b"\x00" * 8) + self.ecid.to_bytes(8, "big"),
            4: b"\x11",
            6: b"illb" + (b"\x42" * 48),
            7: b"tbpm" + tbpm[::-1],
            8: (0x0800002F).to_bytes(4, "little"),
            9: (0xFFFFFFFF).to_bytes(4, "little"),
            10: self.nonce + (b"\x00" * 16),
        }
        osk_priv, osk_spki = _gen_ec_key("secp384r1")
        ref_priv, ref_spki = _gen_ec_key("prime256v1")
        _, dak_pub_raw = va.spki_ec_point(self.dak_spki)
        osk_ok = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=osk_spki,
            pka_flags=0x000078D8,
            pka_tag4=b"ssca",
            pka_slots=base_slots,
            sig_alg_oid=va.OID_ECDSA_SHA384,
        )
        self_ok = _build_attest_blob(
            signer_priv_pem=ref_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            sig_alg_oid=va.OID_ECDSA_SHA256,
        )
        aa_ok = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            sig_alg_oid=va.OID_ECDSA_SHA384,
        )

        # 5a. Unsigned tbpm_holder (OID 2.5.8) even when outer is signed by cert_leaf -> MUST REJECT
        unsigned_osk = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=self.dak_spki,
            pka_flags=0x000078D8,
            pka_tag4=b"ssca",
            pka_slots=base_slots,
            unsigned=True,
        )
        att_unsigned = _build_oskc2_v0(
            outer_signer_priv=self.dak_priv,
            osk_blob=unsigned_osk,
            self_blob=self_ok,
            aa_blob=aa_ok,
            nonce=self.nonce,
            extra_meta=[
                _der_ctx(8, _der_oct(base_slots[6])),
                _der_ctx(9, _der_oct(base_slots[7])),
                _der_ctx(13, _der_oct(hashlib.sha256(dak_pub_raw).digest())),
            ],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        res_uns = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=att_unsigned,
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_uns.accepted)
        self.assertEqual(res_uns.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

        # 5b. Omitted aaBlob in dcrt Header v0 -> MUST REJECT
        att_no_aa = _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_ok,
            self_blob=self_ok,
            aa_blob=None,
            nonce=self.nonce,
            extra_meta=[
                _der_ctx(8, _der_oct(base_slots[6])),
                _der_ctx(9, _der_oct(base_slots[7])),
                _der_ctx(13, _der_oct(hashlib.sha256(dak_pub_raw).digest())),
            ],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        res_no_aa = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=att_no_aa,
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_no_aa.accepted)
        self.assertEqual(res_no_aa.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertTrue(any("missing required aablob" in e.lower() for e in res_no_aa.errors), res_no_aa.errors)

        # 5c. Omitted meta[8] in dcrt Header v0 -> MUST REJECT
        att_no_m8 = _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_ok,
            self_blob=self_ok,
            aa_blob=aa_ok,
            nonce=self.nonce,
            extra_meta=[
                _der_ctx(9, _der_oct(base_slots[7])),
                _der_ctx(13, _der_oct(hashlib.sha256(dak_pub_raw).digest())),
            ],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        res_no_m8 = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=att_no_m8,
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_no_m8.accepted)
        self.assertEqual(res_no_m8.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)
        self.assertTrue(any("missing required meta[8]" in e.lower() for e in res_no_m8.errors), res_no_m8.errors)

        # 5d. aaBlob signed by P-384 DAK but declaring ecdsa-with-SHA256 sig_alg_oid -> MUST REJECT
        aa_wrong_alg = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=ref_spki,
            pka_flags=0,
            pka_tag4=b"sks ",
            pka_slots={},
            sig_alg_oid=va.OID_ECDSA_SHA256,
        )
        att_aa_alg = _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_ok,
            self_blob=self_ok,
            aa_blob=aa_wrong_alg,
            nonce=self.nonce,
            extra_meta=[
                _der_ctx(8, _der_oct(base_slots[6])),
                _der_ctx(9, _der_oct(base_slots[7])),
                _der_ctx(13, _der_oct(hashlib.sha256(dak_pub_raw).digest())),
            ],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        res_aa_alg = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=att_aa_alg,
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_aa_alg.accepted)
        self.assertEqual(res_aa_alg.verdict, va.Verdict.REJECT_SIGNATURE_INVALID)

    def test_review10_finding_6_der_x509_ecdsa_canonicality_and_naive_now(self) -> None:
        # 6a. sig_alg_hash_name fails closed on SHA-1 and unknown OIDs
        with self.assertRaises(va.DerError):
            va.sig_alg_hash_name("1.2.840.10045.4.1")  # ecdsa-with-SHA1
        with self.assertRaises(va.DerError):
            va.sig_alg_hash_name("1.2.3.4.5.999")

        # 6b. Non-canonical DER BOOLEAN (0x01) rejected
        with self.assertRaises(va.DerError):
            va.parse_der(b"\x01\x01\x01").as_bool()

        # 6c. Root-arc-2 OID with second arc >= 40 round-trips cleanly & rejects leading 0x80
        oid_2_999 = "2.999.1.42"
        enc_oid = va.encode_der_oid(oid_2_999)
        self.assertEqual(va.parse_der(enc_oid).as_oid(), oid_2_999)
        with self.assertRaises(va.DerError):
            va.parse_der(b"\x06\x03\x2a\x80\x01").as_oid()

        # 6d. KeyUsage BIT STRING unused bits validation
        with self.assertRaises(va.DerError):
            va.parse_der(b"\x03\x02\x08\x00").as_bit_string_with_unused()  # unused > 7
        with self.assertRaises(va.DerError):
            va.parse_der(b"\x03\x02\x02\x01").as_bit_string_with_unused()  # trailing unused bit set

        # 6e. Inverted validity (notBefore > notAfter) -> DerError
        _, spki = _gen_ec_key("secp384r1")
        inv_cert = _make_x509_cert(
            subject_cn="inv",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now + datetime.timedelta(days=5),
            not_after=self.now - datetime.timedelta(days=5),
        )
        with self.assertRaises(va.DerError):
            va.parse_x509(inv_cert)

        # 6f. require_ucrt_subca_ext with NO intermediate fails closed
        res_no_sub = va.verify_x509_chain(
            [self.dcrt_leaf],
            ("baa_user_root_ca",),
            trust_anchors=self.trust_anchors,
            now=self.now,
            require_ucrt_subca_ext=True,
        )
        self.assertFalse(res_no_sub.valid)
        self.assertTrue(any("no" in e.lower() or "none present" in e.lower() for e in res_no_sub.errors), res_no_sub.errors)

        # 6g. Missing MANP in IM4M -> DerError
        manb_no_manp = _der_set(_der_priv_4cc(b"MANB", _der_seq(_der_ia5("MANB"), _der_set())))
        im4m_no_manp = _der_seq(_der_ia5("IM4M"), va.encode_der_int(0), manb_no_manp, _der_oct(b"\x00"), _der_seq())
        with self.assertRaises(va.DerError):
            va.parse_im4m(im4m_no_manp)

        # 6h. Naive datetime rejected in verify_x509_chain & verify_stage1_attestation
        naive_now = datetime.datetime(2026, 12, 15, 12, 0)
        res_naive_chain = va.verify_x509_chain(
            self.dcrt_chain, ("baa_user_root_ca",), trust_anchors=self.trust_anchors, now=naive_now
        )
        self.assertFalse(res_naive_chain.valid)
        self.assertTrue(any("timezone-aware" in e.lower() for e in res_naive_chain.errors), res_naive_chain.errors)

        res_naive_att = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            now=naive_now,
        )
        self.assertFalse(res_naive_att.accepted)
        self.assertEqual(res_naive_att.verdict, va.Verdict.REJECT_PARSE_ERROR)

        # 6i. Canonical ECDSA DER signature validation
        good_sig = _der_seq(va.encode_der_int(12345), va.encode_der_int(67890))
        self.assertTrue(va.validate_canonical_ecdsa_sig_der(good_sig, max_coord_bytes=32))
        self.assertFalse(va.validate_canonical_ecdsa_sig_der(good_sig + b"\x00", max_coord_bytes=32))
        self.assertFalse(va.validate_canonical_ecdsa_sig_der(_der_seq(va.encode_der_int(0), va.encode_der_int(1))))
        self.assertFalse(va.validate_canonical_ecdsa_sig_der(_der_seq(b"\x02\x02\x00\x01", va.encode_der_int(1))))

    def test_review10_findings_10_11_binary_record_codec_and_manifest_hardening(self) -> None:
        ed_priv, ed_pub_der = _gen_pkey("ED25519", pub_der=True)
        pq_pub_der = _der_seq(_der_seq(va.encode_der_oid(mf.OID_ML_DSA_87)), _der_bitstr(b"\x5a" * 2592))
        pq_sig = b"\x33" * mf.ML_DSA_87_SIG_LEN

        # 10a. Canonical 8 KiB binary signature record encode/decode round-trip & padding checks
        rec = mf.encode_signature_record("ml-dsa-87", pq_pub_der, pq_sig)
        self.assertEqual(len(rec), mf.MAX_BOOT_SIGNATURE_RECORD_BYTES)
        parsed_rec = mf.decode_signature_record(rec)
        self.assertEqual(parsed_rec.alg, "ml-dsa-87")
        self.assertEqual(parsed_rec.pubkey_der, pq_pub_der)
        self.assertEqual(parsed_rec.signature, pq_sig)
        self.assertEqual(parsed_rec.record_size, mf.SIGNATURE_RECORD_HEADER_SIZE + len(pq_pub_der) + len(pq_sig))

        # Non-zero trailing padding byte MUST fail closed
        bad_pad = bytearray(rec)
        bad_pad[-1] = 0x01
        with self.assertRaises(ValueError):
            mf.decode_signature_record(bytes(bad_pad))

        # Wrong total size (!= 8192) or bad magic MUST fail closed
        with self.assertRaises(ValueError):
            mf.decode_signature_record(rec[:-1])
        with self.assertRaises(ValueError):
            mf.decode_signature_record(b"NOPE" + rec[4:])

        # 10b. Unconditional 8 KiB check even when record_size is omitted
        base_doc = {
            "schema_version": mf.MANIFEST_SCHEMA_VERSION,
            "channel": "stable",
            "release_id": "stage1-2026.12.15-r1",
            "stage1_sha384": hashlib.sha384(b"s1").hexdigest(),
            "security_version": 5,
            "chip_id": 0x9001,
            "board_id": 0x10,
            "issued_at": "2026-12-15T00:00:00Z",
            "expires_at": "2027-01-15T00:00:00Z",
        }
        msg = mf.canonical_manifest_bytes(base_doc)
        ed_sig = _sign_rawin(ed_priv, msg)
        keys = [
            mf.TrustedSigningKey(key_id="k-ed", alg="ed25519", pubkey_sha384=mf.pubkey_sha384(ed_pub_der)),
            mf.TrustedSigningKey(key_id="k-pq", alg="ml-dsa-87", pubkey_sha384=mf.pubkey_sha384(pq_pub_der)),
        ]
        pq_cb = lambda alg, pub, m, s: alg == "ml-dsa-87" and s == pq_sig

        # Reject oversized signature (> 8 KiB) even when record_size is omitted
        doc_oversig_no_rec = dict(base_doc)
        doc_oversig_no_rec["signatures"] = [
            {
                "alg": "ed25519",
                "key_id": "k-ed",
                "public_key_b64": base64.b64encode(ed_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(ed_sig).decode("ascii"),
            },
            {
                "alg": "ml-dsa-87",
                "key_id": "k-pq",
                "public_key_b64": base64.b64encode(pq_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(b"\x44" * 6000).decode("ascii"),
            },
        ]
        r_oversig = mf.verify_hybrid_manifest(
            doc_oversig_no_rec, trusted_keys=keys, now=self.now, verifiers={"ml-dsa-87": pq_cb}
        )
        self.assertFalse(r_oversig.valid)
        self.assertTrue(any("8192b ceiling" in e.lower() for e in r_oversig.errors), r_oversig.errors)

        # Reject PEM inside public_key_b64
        doc_pem = dict(base_doc)
        doc_pem["signatures"] = [
            {
                "alg": "ed25519",
                "key_id": "k-ed",
                "public_key_b64": base64.b64encode(mf.pubkey_bytes_to_pem(ed_pub_der)).decode("ascii"),
                "sig_b64": base64.b64encode(ed_sig).decode("ascii"),
            },
            {
                "alg": "ml-dsa-87",
                "key_id": "k-pq",
                "public_key_b64": base64.b64encode(pq_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
            },
        ]
        r_pem = mf.verify_hybrid_manifest(doc_pem, trusted_keys=keys, now=self.now, verifiers={"ml-dsa-87": pq_cb})
        self.assertFalse(r_pem.valid)
        self.assertTrue(any("raw spki der" in e.lower() for e in r_pem.errors), r_pem.errors)

        # 11a. NaN / float / non-Z timestamp / naive now all fail closed
        raw_nan = '{"schema_version":"aurora-stage1-manifest-v1","security_version":NaN}'
        r_nan = mf.verify_hybrid_manifest(raw_nan, trusted_keys=keys, now=self.now)
        self.assertFalse(r_nan.valid)
        self.assertTrue(any("non-standard json constant" in e.lower() for e in r_nan.errors), r_nan.errors)

        raw_float = '{"schema_version":"aurora-stage1-manifest-v1","security_version":1.5}'
        r_flt = mf.verify_hybrid_manifest(raw_float, trusted_keys=keys, now=self.now)
        self.assertFalse(r_flt.valid)
        self.assertTrue(any("floating-point" in e.lower() for e in r_flt.errors), r_flt.errors)

        doc_non_z = dict(base_doc, issued_at="2026-12-15T00:00:00+00:00", signatures=[])
        r_nonz = mf.verify_hybrid_manifest(doc_non_z, trusted_keys=keys, now=self.now)
        self.assertFalse(r_nonz.valid)
        self.assertTrue(any("canonical utc" in e.lower() for e in r_nonz.errors), r_nonz.errors)

        doc_ok = dict(base_doc)
        doc_ok["signatures"] = [
            {
                "alg": "ed25519",
                "key_id": "k-ed",
                "public_key_b64": base64.b64encode(ed_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(ed_sig).decode("ascii"),
            },
            {
                "alg": "ml-dsa-87",
                "key_id": "k-pq",
                "public_key_b64": base64.b64encode(pq_pub_der).decode("ascii"),
                "sig_b64": base64.b64encode(pq_sig).decode("ascii"),
            },
        ]
        # Naive now rejected
        r_naive = mf.verify_hybrid_manifest(
            doc_ok, trusted_keys=keys, now=datetime.datetime(2026, 12, 15, 12, 0), verifiers={"ml-dsa-87": pq_cb}
        )
        self.assertFalse(r_naive.valid)
        self.assertTrue(any("timezone-aware" in e.lower() for e in r_naive.errors), r_naive.errors)

        # Anti-rollback security_version & chip_id / board_id binding & max TTL
        r_ok = mf.verify_hybrid_manifest(
            doc_ok,
            trusted_keys=keys,
            now=self.now,
            min_security_version=5,
            require_chip_id=0x9001,
            require_board_id=0x10,
            verifiers={"ml-dsa-87": pq_cb},
        )
        self.assertTrue(r_ok.valid, r_ok.errors)

        r_rollback = mf.verify_hybrid_manifest(
            doc_ok, trusted_keys=keys, now=self.now, min_security_version=6, verifiers={"ml-dsa-87": pq_cb}
        )
        self.assertFalse(r_rollback.valid)
        self.assertTrue(any("security_version" in e.lower() for e in r_rollback.errors), r_rollback.errors)

        r_ttl = mf.verify_hybrid_manifest(
            doc_ok, trusted_keys=keys, now=self.now, max_ttl_seconds=3600, verifiers={"ml-dsa-87": pq_cb}
        )
        self.assertFalse(r_ttl.valid)
        self.assertTrue(any("ttl" in e.lower() for e in r_ttl.errors), r_ttl.errors)

        # Conflicting hash pin aliases rejected
        with self.assertRaises(ValueError):
            mf.load_trusted_signing_keys(
                {
                    "keys": [
                        {
                            "key_id": "k-bad",
                            "alg": "ed25519",
                            "pubkey_sha384": "00" * 48,
                            "trusted_key_sha384": "11" * 48,
                        }
                    ]
                }
            )

    def test_review10_nonblocking_cli_exit_codes_and_error_handling(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sep-cli-nb-") as td:
            d = Path(td)
            anchors = d / "anchors"
            anchors.mkdir()
            (anchors / "baa_user_root_ca.pem").write_bytes(va.spki_der_to_pem(self.baa_root_spki))
            (d / "dcrt.der").write_bytes(b"".join(self.dcrt_chain))
            (d / "subca_only.der").write_bytes(self.factory_sub_der)
            (d / "att.bin").write_bytes(self.official_bundle["att"])
            (d / "lpol.im4m").write_bytes(self.official_bundle["lpol"])
            (d / "bad_fuos.im4m").write_bytes(self.modified_bundle["fuos"])

            # 1. verify-lpol --fuos returns non-zero when fuos does not match lpol.coih
            buf1 = io.StringIO()
            with redirect_stdout(buf1):
                rc1 = va.main(
                    [
                        "verify-lpol",
                        str(d / "lpol.im4m"),
                        "--trust-anchors",
                        str(anchors),
                        "--fuos",
                        str(d / "bad_fuos.im4m"),
                        "--allow-expired-leaf",
                        "--now",
                        "2026-12-15T12:00:00Z",
                    ]
                )
            self.assertEqual(rc1, 1, buf1.getvalue())
            self.assertFalse(json.loads(buf1.getvalue())["valid"])

            # 2. verify-cert --kind oic rejects a dcrt certificate
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = va.main(
                    [
                        "verify-cert",
                        str(d / "dcrt.der"),
                        "--trust-anchors",
                        str(anchors),
                        "--kind",
                        "oic",
                        "--now",
                        "2026-12-15T12:00:00Z",
                    ]
                )
            self.assertEqual(rc2, 1, buf2.getvalue())

            # 3. parse-attest --cert with CA-only cert returns exit 1 cleanly (no IndexError)
            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc3 = va.main(["parse-attest", str(d / "att.bin"), "--cert", str(d / "subca_only.der")])
            self.assertEqual(rc3, 1, buf3.getvalue())
            self.assertIn("no non-ca leaf", buf3.getvalue().lower())


# ---------------------------------------------------------------------------
# 8. Pass 3 Parser-Hardening Regression Tests (All 5 Blockers + Follow-Ups)
# ---------------------------------------------------------------------------


class TestReview10Pass3ParserHardening(_OskaDakFixtureMixin, unittest.TestCase):
    """Dedicated regressions for Pass 3 parser-hardening findings."""

    def test_blocker_1_asn1_index_error_reproducers_raise_der_error(self) -> None:
        # 1a. parse_attest_blob empty AlgorithmIdentifier SEQUENCE -> DerError (never IndexError)
        blob_empty_alg = bytes.fromhex("300730003000030100")
        with self.assertRaises(va.DerError):
            va.parse_attest_blob(va.parse_der(blob_empty_alg), "oskBlob")

        # 1b. parse_sep_attestation Header v0 empty sig_alg SEQUENCE -> DerError (never IndexError)
        v0_empty_sig_alg = bytes.fromhex("30080201003000030100")
        with self.assertRaises(va.DerError):
            va.parse_sep_attestation(v0_empty_sig_alg)
        res_v0 = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=v0_empty_sig_alg,
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            now=self.now,
        )
        self.assertFalse(res_v0.accepted)
        self.assertEqual(res_v0.verdict, va.Verdict.REJECT_PARSE_ERROR)

        # 1c. Empty constructed [1] inside [11] sealedHashes in Header v0 meta -> DerError (never IndexError)
        empty_sealed_entry = _der_seq(_der_ctx(0, va.encode_der_int(0)), va.encode_der_tlv(2, True, 1, b""))
        sealed_meta = _der_ctx(11, _der_seq(empty_sealed_entry))
        att_sealed = _build_oskc2_v0(
            outer_signer_priv=self.dak_priv,
            osk_blob=va.parse_der(self.official_bundle["att"]).children()[0].children()[1].children()[1].children()[1].raw
            if False
            else _build_attest_blob(
                signer_priv_pem=self.dak_priv,
                declared_spki=self.dak_spki,
                pka_flags=0,
                pka_tag4=b"ssca",
                pka_slots={},
                sig_alg_oid=va.OID_ECDSA_SHA384,
            ),
            self_blob=_build_attest_blob(
                signer_priv_pem=self.dak_priv,
                declared_spki=self.dak_spki,
                pka_flags=0,
                pka_tag4=b"sks ",
                pka_slots={},
                sig_alg_oid=va.OID_ECDSA_SHA384,
            ),
            aa_blob=None,
            nonce=self.nonce,
            extra_meta=[sealed_meta],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        with self.assertRaises(va.DerError):
            va.parse_sep_attestation(att_sealed)

    def test_blocker_2_non_ascii_utf8_ct_eq_and_octet_digest_enforcement(self) -> None:
        # 2a. Non-OCTET-STRING (UTF8String with non-ASCII bytes) in IM4M coih -> DerError
        bad_coih_lpol = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=None,
            fuos_dgst=None,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=self.oic_chain,
            extra_manp_props=[_der_4cc_prop(b"coih", _der_utf8("é" * 16))],
        )
        with self.assertRaises(va.DerError):
            va.parse_im4m(bad_coih_lpol)

        res_bad_coih = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=bad_coih_lpol,
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            now=self.now,
        )
        self.assertFalse(res_bad_coih.accepted)
        self.assertEqual(res_bad_coih.verdict, va.Verdict.REJECT_LOCAL_POLICY_INVALID)

        # 2b. Non-OCTET-STRING in fuos DGST -> DerError
        manp_entry = _der_priv_4cc(
            b"MANP",
            _der_seq(
                _der_ia5("MANP"),
                _der_set(
                    _der_4cc_prop(b"BORD", va.encode_der_int(self.bord)),
                    _der_4cc_prop(b"CHIP", va.encode_der_int(self.chip)),
                    _der_4cc_prop(b"ECID", va.encode_der_int(self.ecid)),
                    _der_4cc_prop(b"SDOM", va.encode_der_int(1)),
                    _der_4cc_prop(b"CPRO", _der_bool(True)),
                    _der_4cc_prop(b"CSEC", _der_bool(True)),
                ),
            ),
        )
        bad_fuos_obj = _der_priv_4cc(
            b"fuos",
            _der_seq(_der_ia5("fuos"), _der_set(_der_4cc_prop(b"DGST", _der_utf8("é" * 16)))),
        )
        manb_set = _der_set(_der_priv_4cc(b"MANB", _der_seq(_der_ia5("MANB"), _der_set(manp_entry, bad_fuos_obj))))
        sig = _sign_ecdsa(self.oik_priv, manb_set, hash_name="sha384")
        bad_fuos = _der_seq(_der_ia5("IM4M"), va.encode_der_int(0), manb_set, _der_oct(sig), _der_seq(*self.oic_chain))
        with self.assertRaises(va.DerError):
            va.parse_im4m(bad_fuos)

        # 2c. Non-ASCII CN in online-BAA dcrt -> clean REJECT_DEVICE_BINDING_MISMATCH (never TypeError)
        baa_priv, baa_spki = _gen_ec_key("secp384r1")
        unicode_cn_leaf = _make_x509_cert(
            subject_cn="é" * 32,
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=baa_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[_make_dak_role_ext()],
        )
        bundle = self._make_oska_dak_bundle(
            self.official_stage1,
            self.nonce,
            dak_priv=baa_priv,
            dak_spki=baa_spki,
        )
        res_uni = va.verify_stage1_attestation(
            device_cert_chain_ders=[unicode_cn_leaf, self.factory_sub_der],
            device_cert_kind="dcrt",
            attestation_der=bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_uni.accepted)
        self.assertEqual(res_uni.verdict, va.Verdict.REJECT_DEVICE_BINDING_MISMATCH)

    def test_blocker_3_manp_policy_fuos_manp_ucrt_aon_payp_set_and_oic_constraints(self) -> None:
        # 3a. LocalPolicy missing SDOM / wrong SDOM / missing CPRO / disallowed iuob -> REJECT_LOCAL_POLICY_INVALID
        for label, kw in [
            ("missing_sdom", {"sdom": None}),
            ("wrong_sdom", {"sdom": 0}),
            ("missing_cpro", {"cpro": None}),
            ("missing_csec", {"csec": None}),
            ("missing_hrlp", {"hrlp": False}),
            ("disallowed_iuob", {"extra_manp_props": [_der_4cc_prop(b"iuob", _der_bool(True))]}),
            ("disallowed_apmv", {"extra_manp_props": [_der_4cc_prop(b"apmv", _der_bool(True))]}),
        ]:
            bad_lpol = _build_im4m(
                ecid=self.ecid,
                chip=self.chip,
                bord=self.bord,
                coih=self.official_bundle["coih"],
                fuos_dgst=None,
                oik_priv_pem=self.oik_priv,
                oic_chain_ders=self.oic_chain,
                **kw,
            )
            res = va.verify_stage1_attestation(
                device_cert_chain_ders=self.dcrt_chain,
                device_cert_kind="dcrt",
                attestation_der=self.official_bundle["att"],
                expected_nonce=self.nonce,
                local_policy_im4m=bad_lpol,
                trust_anchors=self.trust_anchors,
                expected_coih=self.official_bundle["coih"],
                expected_ecid=self.ecid,
                now=self.now,
                allow_expired_leaf=False,
                allow_expired_oic_leaf=True,
            )
            self.assertFalse(res.accepted, f"{label} should be rejected")
            self.assertEqual(res.verdict, va.Verdict.REJECT_LOCAL_POLICY_INVALID, f"{label}: {res.to_dict()}")

        # 3b. Genuine CustomOS policy flags (smb0, smb1, sip2, sip3) MUST pass LocalPolicy check
        custom_os_lpol = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=self.official_bundle["coih"],
            fuos_dgst=None,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=self.oic_chain,
            extra_manp_props=[
                _der_4cc_prop(b"smb0", _der_bool(True)),
                _der_4cc_prop(b"smb1", _der_bool(True)),
                _der_4cc_prop(b"sip2", _der_bool(True)),
                _der_4cc_prop(b"sip3", _der_bool(True)),
            ],
        )
        _, custom_chain, custom_lpol_ok, custom_lpol_errs = va.verify_im4m(
            custom_os_lpol, trust_anchors=self.trust_anchors, now=self.now, allow_expired_leaf=True
        )
        self.assertTrue(custom_chain.valid and custom_lpol_ok and not custom_lpol_errs, custom_lpol_errs)
        self.assertIsNone(
            va._validate_im4m_manp_security_policy(
                va.parse_im4m(custom_os_lpol),
                label="LocalPolicy",
                disallowed_tags=va.DEFAULT_DISALLOWED_MANP_TAGS,
                allowed_sdom_values=va.DEFAULT_ALLOWED_SDOM_VALUES,
                require_hrlp=True,
            ),
        )

        # 3c. fuos.im4m MANP security policy (SDOM=0 or disallowed rpro=True) -> REJECT_LOCAL_POLICY_INVALID
        prefix, macho, payp = _build_im4p(self.official_stage1)
        dgst = hashlib.sha384(prefix + macho + payp).digest()
        bad_fuos = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=None,
            fuos_dgst=dgst,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=self.oic_chain,
            sdom=0,
        )
        bad_fuos_coih = hashlib.sha384(bad_fuos).digest()
        lpol_for_bad_fuos = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=bad_fuos_coih,
            fuos_dgst=None,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=self.oic_chain,
        )
        tbpm_bad_fuos = va.parse_im4m(lpol_for_bad_fuos).tbpm
        osk_priv, osk_spki = _gen_ec_key("secp384r1")
        ref_priv, ref_spki = _gen_ec_key("prime256v1")
        _, dak_pub_raw = va.spki_ec_point(self.dak_spki)
        slot6 = b"illb" + (b"\x42" * 48)
        slot7 = b"tbpm" + tbpm_bad_fuos[::-1]
        osk_b = _build_attest_blob(
            signer_priv_pem=self.dak_priv,
            declared_spki=osk_spki,
            pka_flags=0x000078D8,
            pka_tag4=b"ssca",
            pka_slots={
                2: b"sepi" + (b"\x24" * 48),
                3: self.chip.to_bytes(4, "big") + (b"\x00" * 8) + self.ecid.to_bytes(8, "big"),
                4: b"\x11",
                6: slot6,
                7: slot7,
                8: (0x0800002F).to_bytes(4, "little"),
                9: (0xFFFFFFFF).to_bytes(4, "little"),
                10: self.nonce + (b"\x00" * 16),
            },
            sig_alg_oid=va.OID_ECDSA_SHA384,
        )
        aa_b = _build_attest_blob(
            signer_priv_pem=self.dak_priv, declared_spki=ref_spki, pka_flags=0, pka_tag4=b"sks ", pka_slots={}, sig_alg_oid=va.OID_ECDSA_SHA384
        )
        self_b = _build_attest_blob(
            signer_priv_pem=ref_priv, declared_spki=ref_spki, pka_flags=0, pka_tag4=b"sks ", pka_slots={}, sig_alg_oid=va.OID_ECDSA_SHA256
        )
        att_bad_fuos = _build_oskc2_v0(
            outer_signer_priv=osk_priv,
            osk_blob=osk_b,
            self_blob=self_b,
            aa_blob=aa_b,
            nonce=self.nonce,
            extra_meta=[
                _der_ctx(8, _der_oct(slot6)),
                _der_ctx(9, _der_oct(slot7)),
                _der_ctx(13, _der_oct(hashlib.sha256(dak_pub_raw).digest())),
            ],
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
        )
        res_bad_fuos = va.verify_stage1_attestation(
            device_cert_chain_ders=self.dcrt_chain,
            device_cert_kind="dcrt",
            attestation_der=att_bad_fuos,
            expected_nonce=self.nonce,
            local_policy_im4m=lpol_for_bad_fuos,
            trust_anchors=self.trust_anchors,
            fuos_im4m=bad_fuos,
            im4p_prefix=prefix,
            approved_stage1_macho=macho,
            im4p_payp=payp,
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_bad_fuos.accepted)
        self.assertEqual(res_bad_fuos.verdict, va.Verdict.REJECT_LOCAL_POLICY_INVALID)
        self.assertTrue(any("fuos.im4m manp" in e.lower() and "sdom" in e.lower() for e in res_bad_fuos.errors), res_bad_fuos.errors)

        # 3d. Corrupt IM4P PAYP SET (31 02 FF FF) -> MUST fail closed
        corrupt_payp = _der_seq(_der_ia5("PAYP"), bytes.fromhex("3102ffff"))
        im4p_corrupt = _der_seq(_der_ia5("IM4P"), _der_ia5("fuos"), _der_ia5("desc"), _der_oct(macho), corrupt_payp)
        dgst_corrupt = hashlib.sha384(im4p_corrupt).hexdigest()
        idx_c = im4p_corrupt.index(macho)
        ok_c, _, errs_c = va.verify_im4p_stage1_digest(
            im4p_corrupt[:idx_c], macho, im4p_corrupt[idx_c + len(macho) :], dgst_corrupt
        )
        self.assertFalse(ok_c)
        self.assertTrue(
            any("im4p framing validation failed" in e.lower() or "payp" in e.lower() for e in errs_c),
            errs_c,
        )

        # 3e. OIC critical 1.2.840.113635.100.6.1.15 constraints: MANB-wrapped accepted;
        #     MANP violation, OBJP violation, and unknown OBJC section all rejected!
        kua_oic = _der_ext(
            va.OID_EXT_KEY_USAGE_ATTR,
            _der_seq(_der_ctx(10, va.encode_der_int(va.CERT_PURPOSE_OIK)), _der_ctx(1201, va.encode_der_int(0))),
        )
        manp_c = _der_priv_4cc(
            b"MANP",
            _der_seq(
                _der_ia5("MANP"),
                _der_set(
                    _der_4cc_prop(b"ECID", va.encode_der_int(self.ecid)),
                    _der_4cc_prop(b"CHIP", va.encode_der_int(self.chip)),
                    _der_4cc_prop(b"BORD", va.encode_der_int(self.bord)),
                    _der_4cc_prop(b"SDOM", va.encode_der_int(1)),
                    _der_4cc_prop(b"CPRO", _der_bool(True)),
                    _der_4cc_prop(b"lpnh", bytes.fromhex("a0020500")),  # required
                    _der_4cc_prop(b"AMNM", bytes.fromhex("a1020500")),  # forbidden
                ),
            ),
        )
        objp_c = _der_priv_4cc(
            b"OBJP",
            _der_seq(
                _der_ia5("OBJP"),
                _der_set(
                    _der_4cc_prop(b"DGST", bytes.fromhex("a0020500")),  # required
                    _der_4cc_prop(b"EPRO", bytes.fromhex("a1020500")),  # forbidden
                ),
            ),
        )
        manb_wrapped_ext = _der_ext(
            va.OID_EXT_IMG4_CONSTRAINTS,
            _der_set(_der_priv_4cc(b"MANB", _der_seq(_der_ia5("MANB"), _der_set(manp_c, objp_c)))),
            critical=True,
        )
        oic_manb = _make_x509_cert(
            subject_cn=f"oic-{self.ecid:016x}",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.oik_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[kua_oic, manb_wrapped_ext],
        )
        fuos_ok_manb = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=None,
            fuos_dgst=dgst,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=[oic_manb, self.factory_sub_der],
        )
        _, chain_mb, ok_mb, errs_mb = va.verify_im4m(fuos_ok_manb, trust_anchors=self.trust_anchors, now=self.now)
        self.assertTrue(chain_mb.valid and ok_mb and not errs_mb, errs_mb)

        # Violate OBJP forbidden EPRO=True -> MUST fail closed
        fuos_epro = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=None,
            fuos_dgst=dgst,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=[oic_manb, self.factory_sub_der],
            extra_fuos_props=[_der_4cc_prop(b"EPRO", _der_bool(True))],
        )
        _, _, ok_epro, errs_epro = va.verify_im4m(fuos_epro, trust_anchors=self.trust_anchors, now=self.now)
        self.assertFalse(ok_epro)
        self.assertTrue(any("oic constraint violation" in e.lower() and "epro" in e.lower() for e in errs_epro), errs_epro)

        # Violate MANP SDOM constraint (OIC pins SDOM=1, IM4M has SDOM=2) -> MUST fail closed
        fuos_sdom2 = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=None,
            fuos_dgst=dgst,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=[oic_manb, self.factory_sub_der],
            sdom=2,
        )
        _, _, ok_sd2, errs_sd2 = va.verify_im4m(fuos_sdom2, trust_anchors=self.trust_anchors, now=self.now)
        self.assertFalse(ok_sd2)
        self.assertTrue(any("oic constraint violation" in e.lower() and "sdom" in e.lower() for e in errs_sd2), errs_sd2)

        # Unsupported OBJC section inside critical 6.1.15 -> DerError on parse_x509
        objc_ext = _der_ext(
            va.OID_EXT_IMG4_CONSTRAINTS,
            _der_set(manp_c, _der_priv_4cc(b"OBJC", _der_seq(_der_ia5("OBJC"), _der_set()))),
            critical=True,
        )
        oic_objc = _make_x509_cert(
            subject_cn=f"oic-{self.ecid:016x}",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.oik_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[kua_oic, objc_ext],
        )
        with self.assertRaises(va.DerError):
            va.parse_x509(oic_objc)

        # 3f. ucrt with explicit allowed_aon_security_values MUST NOT skip check
        sep_root_priv, sep_root_spki = _gen_ec_key("secp384r1")
        sep_sub_priv, sep_sub_spki = _gen_ec_key("secp384r1")
        ucrt_priv, ucrt_spki = _gen_ec_key("secp384r1")
        sep_sub_der = _make_x509_cert(
            subject_cn="Test SEP Sub CA",
            issuer_cn="Test SEP Root CA",
            subject_spki=sep_sub_spki,
            issuer_priv_pem=sep_root_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            is_ca=True,
            aki_hex=va.spki_skid(sep_root_spki),
            extra_exts=[_der_ext(va.OID_EXT_UCRT_SUBCA, _der_ia5("ucrt"), critical=True)],
        )
        ucrt_leaf = _make_x509_cert(
            subject_cn=f"{self.ecid:016X}-{self.chip:04X}-{self.bord:02X}",
            issuer_cn="Test SEP Sub CA",
            subject_spki=ucrt_spki,
            issuer_priv_pem=sep_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            aki_hex=va.spki_skid(sep_sub_spki),
        )
        anchors_with_sep = dict(self.trust_anchors)
        anchors_with_sep["sep_root_ca"] = va.TrustAnchor(
            root_id="sep_root_ca",
            name="Test SEP Root CA",
            spki_der=sep_root_spki,
            skid=va.spki_skid(sep_root_spki),
        )
        ucrt_bundle = self._make_oska_dak_bundle(
            self.official_stage1,
            self.nonce,
            dak_priv=ucrt_priv,
            dak_spki=ucrt_spki,
        )
        res_ucrt_aon = va.verify_stage1_attestation(
            device_cert_chain_ders=[ucrt_leaf, sep_sub_der],
            device_cert_kind="ucrt",
            attestation_der=ucrt_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=ucrt_bundle["lpol"],
            trust_anchors=anchors_with_sep,
            expected_coih=ucrt_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
            allowed_aon_security_values=frozenset({0x08000000}),
        )
        self.assertFalse(res_ucrt_aon.accepted)
        self.assertEqual(res_ucrt_aon.verdict, va.Verdict.REJECT_LOCAL_POLICY_INVALID)
        self.assertTrue(any("aonsecurity" in e.lower() for e in res_ucrt_aon.errors), res_ucrt_aon.errors)

    def test_blocker_4_hex_newline_bypass_and_deep_json_recursion_dos(self) -> None:
        ed_priv, ed_pub_der = _gen_pkey("ED25519", pub_der=True)
        pq_pub_der = _der_seq(_der_seq(va.encode_der_oid(mf.OID_ML_DSA_87)), _der_bitstr(b"\x5a" * 2592))
        keys = [
            mf.TrustedSigningKey(key_id="k-ed", alg="ed25519", pubkey_pem=mf.pubkey_bytes_to_pem(ed_pub_der)),
            mf.TrustedSigningKey(key_id="k-pq", alg="ml-dsa-87", pubkey_pem=mf.pubkey_bytes_to_pem(pq_pub_der)),
        ]

        # 4a. Trailing newline in 96-hex SHA-384 or UTC timestamp MUST fail closed
        with self.assertRaises(ValueError):
            mf._validate_sha384_hex("a" * 96 + "\n", "stage1_sha384")
        with self.assertRaises(ValueError):
            mf._parse_utc_z_timestamp("2026-12-15T00:00:00Z\n", "issued_at")
        with self.assertRaises(ValueError):
            mf.load_trusted_signing_keys(
                {"keys": [{"key_id": "k-nl", "alg": "ed25519", "pubkey_sha384": "a" * 96 + "\n"}]}
            )

        # 4b. 1500-deep nested JSON string -> clean reject (never uncaught RecursionError)
        deep_raw = '{"schema_version":"aurora-stage1-manifest-v1","extra":' + ("[" * 1500) + "0" + ("]" * 1500) + "}"
        r_deep_str = mf.verify_hybrid_manifest(deep_raw, trusted_keys=keys, now=self.now)
        self.assertFalse(r_deep_str.valid)
        self.assertTrue(any("nesting depth" in e.lower() for e in r_deep_str.errors), r_deep_str.errors)

        # 4c. 100-deep nested Mapping passed directly -> clean reject (never RecursionError)
        nested: Any = 0
        for _ in range(100):
            nested = [nested]
        r_deep_map = mf.verify_hybrid_manifest(
            {
                "schema_version": mf.MANIFEST_SCHEMA_VERSION,
                "channel": "stable",
                "release_id": "r1",
                "stage1_sha384": "a" * 96,
                "issued_at": "2026-12-15T00:00:00Z",
                "expires_at": "2027-01-15T00:00:00Z",
                "extra": nested,
                "signatures": [],
            },
            trusted_keys=keys,
            now=self.now,
        )
        self.assertFalse(r_deep_map.valid)
        self.assertTrue(any("nesting depth" in e.lower() for e in r_deep_map.errors), r_deep_map.errors)

    def test_blocker_5_pem_pinned_record_size_exact_enforcement(self) -> None:
        ed_priv, ed_pub_der = _gen_pkey("ED25519", pub_der=True)
        pq_pub_der = _der_seq(_der_seq(va.encode_der_oid(mf.OID_ML_DSA_87)), _der_bitstr(b"\x5a" * 2592))
        pq_sig = b"\x33" * mf.ML_DSA_87_SIG_LEN
        pq_cb = lambda alg, pub, m, s: alg == "ml-dsa-87" and s == pq_sig
        pem_keys = [
            mf.TrustedSigningKey(key_id="k-ed", alg="ed25519", pubkey_pem=mf.pubkey_bytes_to_pem(ed_pub_der)),
            mf.TrustedSigningKey(key_id="k-pq", alg="ml-dsa-87", pubkey_pem=mf.pubkey_bytes_to_pem(pq_pub_der)),
        ]
        base = {
            "schema_version": mf.MANIFEST_SCHEMA_VERSION,
            "channel": "stable",
            "release_id": "stage1-pem-size",
            "stage1_sha384": hashlib.sha384(b"stage1").hexdigest(),
            "issued_at": "2026-12-15T00:00:00Z",
            "expires_at": "2027-01-15T00:00:00Z",
        }
        msg = mf.canonical_manifest_bytes(base)
        ed_sig = _sign_rawin(ed_priv, msg)
        ed_exact = mf.SIGNATURE_RECORD_HEADER_SIZE + len(ed_pub_der) + len(ed_sig)
        pq_exact = mf.SIGNATURE_RECORD_HEADER_SIZE + len(pq_pub_der) + len(pq_sig)

        # 5a. PEM-pinned with exact record_size (omitting public_key_b64) -> ACCEPT
        doc_exact = dict(base)
        doc_exact["signatures"] = [
            {"alg": "ed25519", "key_id": "k-ed", "sig_b64": base64.b64encode(ed_sig).decode("ascii"), "record_size": ed_exact},
            {"alg": "ml-dsa-87", "key_id": "k-pq", "sig_b64": base64.b64encode(pq_sig).decode("ascii"), "record_size": pq_exact},
        ]
        r_ex = mf.verify_hybrid_manifest(doc_exact, trusted_keys=pem_keys, now=self.now, verifiers={"ml-dsa-87": pq_cb})
        self.assertTrue(r_ex.valid, r_ex.errors)

        # 5b. PEM-pinned ML-DSA-87 under-reporting record_size=4647 (omitting pubkey length) -> REJECT
        doc_under = dict(base)
        doc_under["signatures"] = [
            {"alg": "ed25519", "key_id": "k-ed", "sig_b64": base64.b64encode(ed_sig).decode("ascii"), "record_size": ed_exact},
            {"alg": "ml-dsa-87", "key_id": "k-pq", "sig_b64": base64.b64encode(pq_sig).decode("ascii"), "record_size": 4647},
        ]
        r_un = mf.verify_hybrid_manifest(doc_under, trusted_keys=pem_keys, now=self.now, verifiers={"ml-dsa-87": pq_cb})
        self.assertFalse(r_un.valid)
        self.assertTrue(any("exact binary record size" in e.lower() for e in r_un.errors), r_un.errors)

        # 5c. PEM-pinned Ed25519 inflating record_size=8192 -> REJECT
        doc_over = dict(base)
        doc_over["signatures"] = [
            {"alg": "ed25519", "key_id": "k-ed", "sig_b64": base64.b64encode(ed_sig).decode("ascii"), "record_size": 8192},
            {"alg": "ml-dsa-87", "key_id": "k-pq", "sig_b64": base64.b64encode(pq_sig).decode("ascii"), "record_size": pq_exact},
        ]
        r_ov = mf.verify_hybrid_manifest(doc_over, trusted_keys=pem_keys, now=self.now, verifiers={"ml-dsa-87": pq_cb})
        self.assertFalse(r_ov.valid)
        self.assertTrue(any("exact binary record size" in e.lower() for e in r_ov.errors), r_ov.errors)

    def test_nonblocking_trust_anchors_nan_and_manifest_null_fields(self) -> None:
        # 1. NaN in load_trust_anchors JSON rejected
        with tempfile.TemporaryDirectory(prefix="sep-ta-nan-") as td:
            p = Path(td) / "anchors.json"
            p.write_text('{"roots":{"x":{"spki_der_hex":NaN}}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                va.load_trust_anchors(p)

        # 2. JSON null for key_id or alg rejected (never coerced to "None")
        with self.assertRaises(ValueError):
            mf.load_trusted_signing_keys({"keys": [{"key_id": None, "alg": "ed25519", "pubkey_sha384": "a" * 96}]})
        with self.assertRaises(ValueError):
            mf.load_trusted_signing_keys({"keys": [{"key_id": "k1", "alg": None, "pubkey_sha384": "a" * 96}]})

        # 3. Explicit null on known optional manifest fields rejected
        base_doc = {
            "schema_version": mf.MANIFEST_SCHEMA_VERSION,
            "channel": "stable",
            "release_id": "r1",
            "stage1_sha384": "a" * 96,
            "issued_at": "2026-12-15T00:00:00Z",
            "expires_at": "2027-01-15T00:00:00Z",
            "signatures": [{"alg": "ed25519", "key_id": "k1", "sig_b64": base64.b64encode(b"\x01" * 64).decode("ascii")}],
        }
        for null_field in ("approved_coih_sha384", "security_version", "chip_id", "board_id"):
            d_null = dict(base_doc)
            d_null[null_field] = None
            with self.assertRaises(ValueError):
                mf.parse_hybrid_manifest(d_null)
        d_sig_null = dict(base_doc)
        d_sig_null["signatures"] = [
            {"alg": "ed25519", "key_id": "k1", "sig_b64": base64.b64encode(b"\x01" * 64).decode("ascii"), "record_size": None}
        ]
        with self.assertRaises(ValueError):
            mf.parse_hybrid_manifest(d_sig_null)

    def test_pass4_bug1_typed_img4_constraints_no_sentinel_collision_or_type_confusion(self) -> None:
        kua_oic = _der_ext(
            va.OID_EXT_KEY_USAGE_ATTR,
            _der_seq(_der_ctx(10, va.encode_der_int(va.CERT_PURPOSE_OIK)), _der_ctx(1201, va.encode_der_int(0))),
        )

        def _make_oic_with_manp(manp_props: List[bytes], *, critical: bool = True) -> bytes:
            ext = _der_ext(
                va.OID_EXT_IMG4_CONSTRAINTS,
                _der_set(_der_priv_4cc(b"MANP", _der_seq(_der_ia5("MANP"), _der_set(*manp_props)))),
                critical=critical,
            )
            return _make_x509_cert(
                subject_cn=f"oic-{self.ecid:016x}",
                issuer_cn="Test Attestation Factory Sub CA",
                subject_spki=self.oik_spki,
                issuer_priv_pem=self.factory_sub_priv,
                sig_alg_oid=va.OID_ECDSA_SHA384,
                hash_name="sha384",
                not_before=self.now - datetime.timedelta(days=1),
                not_after=self.now + datetime.timedelta(days=2),
                aki_hex=va.spki_skid(self.factory_sub_spki),
                extra_exts=[kua_oic, ext],
            )

        # 1a(i). Sentinel collision: PIN1 = OCTET STRING(b"\xa0\x02\x05\x00") MUST NOT behave like REQUIRED!
        oic_pin_a0 = _make_oic_with_manp(
            [
                _der_4cc_prop(b"ECID", va.encode_der_int(self.ecid)),
                _der_4cc_prop(b"PIN1", _der_oct(b"\xa0\x02\x05\x00")),
            ]
        )
        im4m_pin_int = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=self.official_bundle["coih"],
            fuos_dgst=None,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=[oic_pin_a0, self.factory_sub_der],
            extra_manp_props=[_der_4cc_prop(b"PIN1", va.encode_der_int(99999))],
        )
        _, _, ok_a0, errs_a0 = va.verify_im4m(im4m_pin_int, trust_anchors=self.trust_anchors, now=self.now)
        self.assertFalse(ok_a0)
        self.assertTrue(any("pin1" in e.lower() and "octets" in e.lower() for e in errs_a0), errs_a0)

        # 1a(ii). Sentinel collision inverse: PIN1 = OCTET STRING(b"\xa1\x02\x05\x00") MUST NOT behave like FORBIDDEN!
        oic_pin_a1 = _make_oic_with_manp(
            [
                _der_4cc_prop(b"ECID", va.encode_der_int(self.ecid)),
                _der_4cc_prop(b"PIN1", _der_oct(b"\xa1\x02\x05\x00")),
            ]
        )
        im4m_pin_a1_match = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=self.official_bundle["coih"],
            fuos_dgst=None,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=[oic_pin_a1, self.factory_sub_der],
            extra_manp_props=[_der_4cc_prop(b"PIN1", _der_oct(b"\xa1\x02\x05\x00"))],
        )
        _, ch_a1, ok_a1, errs_a1 = va.verify_im4m(im4m_pin_a1_match, trust_anchors=self.trust_anchors, now=self.now)
        self.assertTrue(ch_a1.valid and ok_a1 and not errs_a1, errs_a1)

        # 1b. Unrecognized predicate [2] EXPLICIT INTEGER(7) (a2 03 02 01 07) inside critical 6.1.15 -> DerError!
        oic_unknown_pred = _make_oic_with_manp(
            [
                _der_4cc_prop(b"ECID", va.encode_der_int(self.ecid)),
                _der_4cc_prop(b"UNKN", bytes.fromhex("a203020107")),
            ]
        )
        with self.assertRaises(va.DerError):
            va.parse_x509(oic_unknown_pred)

        # 1c. ASN.1 type confusion: HASH = OCTET STRING(deadbeef) vs IM4M IA5String("DEADBEEF") -> REJECT!
        oic_hash_oct = _make_oic_with_manp(
            [
                _der_4cc_prop(b"ECID", va.encode_der_int(self.ecid)),
                _der_4cc_prop(b"HASH", _der_oct(bytes.fromhex("deadbeef"))),
            ]
        )
        im4m_hash_ia5 = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=self.official_bundle["coih"],
            fuos_dgst=None,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=[oic_hash_oct, self.factory_sub_der],
            extra_manp_props=[_der_4cc_prop(b"HASH", _der_ia5("DEADBEEF"))],
        )
        _, _, ok_tc, errs_tc = va.verify_im4m(im4m_hash_ia5, trust_anchors=self.trust_anchors, now=self.now)
        self.assertFalse(ok_tc)
        self.assertTrue(any("hash" in e.lower() and "str=" in e.lower() and "octets=" in e.lower() for e in errs_tc), errs_tc)

        # Case-sensitive STR comparison: IA5String("Hello") != IA5String("hello")
        oic_str = _make_oic_with_manp(
            [
                _der_4cc_prop(b"ECID", va.encode_der_int(self.ecid)),
                _der_4cc_prop(b"TEXT", _der_ia5("Hello")),
            ]
        )
        im4m_str_lower = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=self.official_bundle["coih"],
            fuos_dgst=None,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=[oic_str, self.factory_sub_der],
            extra_manp_props=[_der_4cc_prop(b"TEXT", _der_ia5("hello"))],
        )
        _, _, ok_cs, errs_cs = va.verify_im4m(im4m_str_lower, trust_anchors=self.trust_anchors, now=self.now)
        self.assertFalse(ok_cs)
        self.assertTrue(any("text" in e.lower() for e in errs_cs), errs_cs)

        # 1d. Non-ASCII 4CC tag bytes rejected with DerError (no \ufffd collision)
        non_ascii_tag = b"\xff\xfeAB"
        non_ascii_set = _der_set(
            va.encode_der_tlv(
                3,
                True,
                int.from_bytes(non_ascii_tag, "big"),
                _der_seq(va.encode_der_tlv(0, False, 0x16, non_ascii_tag), va.encode_der_int(1)),
            )
        )
        with self.assertRaises(va.DerError):
            va._decode_4cc_dict(va.parse_der(non_ascii_set))

    def test_pass4_bug2_critical_6_1_15_enforced_on_oic_intermediates_and_device_certs(self) -> None:
        kua_oic = _der_ext(
            va.OID_EXT_KEY_USAGE_ATTR,
            _der_seq(_der_ctx(10, va.encode_der_int(va.CERT_PURPOSE_OIK)), _der_ctx(1201, va.encode_der_int(0))),
        )
        crit_sdom2_ext = _der_ext(
            va.OID_EXT_IMG4_CONSTRAINTS,
            _der_set(
                _der_priv_4cc(
                    b"MANP",
                    _der_seq(
                        _der_ia5("MANP"),
                        _der_set(_der_4cc_prop(b"SDOM", va.encode_der_int(2))),
                    ),
                )
            ),
            critical=True,
        )

        # 2a. Standalone verify_x509_chain rejects critical 6.1.15 by default (RFC 5280)
        oic_crit_leaf = _make_x509_cert(
            subject_cn=f"oic-{self.ecid:016x}",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.oik_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[kua_oic, crit_sdom2_ext],
        )
        standalone_res = va.verify_x509_chain(
            [oic_crit_leaf, self.factory_sub_der],
            ("baa_user_root_ca",),
            trust_anchors=self.trust_anchors,
            now=self.now,
        )
        self.assertFalse(standalone_res.valid)
        self.assertTrue(any("1.2.840.113635.100.6.1.15" in e for e in standalone_res.errors), standalone_res.errors)

        # 2b. OIC intermediate Sub CA carrying a violated critical 6.1.15 constraint -> verify_im4m REJECTS!
        sub_priv, sub_spki = _gen_ec_key("secp384r1")
        sub_with_sdom2 = _make_x509_cert(
            subject_cn="Test OIC Constrained Sub CA",
            issuer_cn="Test Attestation User Root CA",
            subject_spki=sub_spki,
            issuer_priv_pem=self.baa_root_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=30),
            is_ca=True,
            aki_hex=va.spki_skid(self.baa_root_spki),
            extra_exts=[crit_sdom2_ext],
        )
        leaf_under_sub = _make_x509_cert(
            subject_cn=f"oic-{self.ecid:016x}",
            issuer_cn="Test OIC Constrained Sub CA",
            subject_spki=self.oik_spki,
            issuer_priv_pem=sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            aki_hex=va.spki_skid(sub_spki),
            extra_exts=_make_oic_role_exts(self.ecid, self.chip, self.bord),
        )
        im4m_sdom1 = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=self.official_bundle["coih"],
            fuos_dgst=None,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=[leaf_under_sub, sub_with_sdom2],
            sdom=1,
        )
        _, _, ok_sub_v, errs_sub_v = va.verify_im4m(im4m_sdom1, trust_anchors=self.trust_anchors, now=self.now)
        self.assertFalse(ok_sub_v)
        self.assertTrue(any("sub ca" in e.lower() and "sdom" in e.lower() for e in errs_sub_v), errs_sub_v)

        # Satisfying the Sub CA's critical 6.1.15 (SDOM=2) -> verify_im4m ACCEPTS!
        im4m_sdom2 = _build_im4m(
            ecid=self.ecid,
            chip=self.chip,
            bord=self.bord,
            coih=self.official_bundle["coih"],
            fuos_dgst=None,
            oik_priv_pem=self.oik_priv,
            oic_chain_ders=[leaf_under_sub, sub_with_sdom2],
            sdom=2,
        )
        _, ch_sub_ok, ok_sub_ok, errs_sub_ok = va.verify_im4m(im4m_sdom2, trust_anchors=self.trust_anchors, now=self.now)
        self.assertTrue(ch_sub_ok.valid and ok_sub_ok and not errs_sub_ok, errs_sub_ok)

        # 2c. dcrt intermediate Sub CA carrying critical 6.1.15 -> verify_stage1_attestation REJECTS!
        dcrt_under_crit_sub = _make_x509_cert(
            subject_cn=f"sik-{self.chip:08X}-{self.ecid:016X}-TEST",
            issuer_cn="Test OIC Constrained Sub CA",
            subject_spki=self.dak_spki,
            issuer_priv_pem=sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=30),
            aki_hex=va.spki_skid(sub_spki),
            extra_exts=[_make_dak_role_ext()],
        )
        res_dcrt_sub = va.verify_stage1_attestation(
            device_cert_chain_ders=[dcrt_under_crit_sub, sub_with_sdom2],
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_dcrt_sub.accepted)
        self.assertEqual(res_dcrt_sub.verdict, va.Verdict.REJECT_UNTRUSTED_CERT_CHAIN)

        # 2d. Online-BAA dcrt leaf carrying critical 6.1.15 -> REJECT_UNTRUSTED_CERT_CHAIN!
        _, dak_pub_raw = va.spki_ec_point(self.dak_spki)
        baa_with_6115 = _make_x509_cert(
            subject_cn=hashlib.sha256(dak_pub_raw).hexdigest(),
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.dak_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=30),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[_make_dak_role_ext(), crit_sdom2_ext],
        )
        res_baa_6115 = va.verify_stage1_attestation(
            device_cert_chain_ders=[baa_with_6115, self.factory_sub_der],
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_baa_6115.accepted)
        self.assertEqual(res_baa_6115.verdict, va.Verdict.REJECT_UNTRUSTED_CERT_CHAIN)

        # 2e. ucrt leaf carrying critical 6.1.15 -> REJECT_UNTRUSTED_CERT_CHAIN!
        sep_root_priv, sep_root_spki = _gen_ec_key("secp384r1")
        sep_sub_priv, sep_sub_spki = _gen_ec_key("secp384r1")
        sep_sub_der = _make_x509_cert(
            subject_cn="Test SEP Sub CA",
            issuer_cn="Test SEP Root CA",
            subject_spki=sep_sub_spki,
            issuer_priv_pem=sep_root_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            is_ca=True,
            aki_hex=va.spki_skid(sep_root_spki),
            extra_exts=[_der_ext(va.OID_EXT_UCRT_SUBCA, _der_ia5("ucrt"), critical=True)],
        )
        ucrt_crit_6115 = _make_x509_cert(
            subject_cn=f"{self.ecid:016X}-{self.chip:04X}-{self.bord:02X}",
            issuer_cn="Test SEP Sub CA",
            subject_spki=self.dak_spki,
            issuer_priv_pem=sep_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=2),
            aki_hex=va.spki_skid(sep_sub_spki),
            extra_exts=[crit_sdom2_ext],
        )
        anchors_with_sep = dict(self.trust_anchors)
        anchors_with_sep["sep_root_ca"] = va.TrustAnchor(
            root_id="sep_root_ca",
            name="Test SEP Root CA",
            spki_der=sep_root_spki,
            skid=va.spki_skid(sep_root_spki),
        )
        res_ucrt_6115 = va.verify_stage1_attestation(
            device_cert_chain_ders=[ucrt_crit_6115, sep_sub_der],
            device_cert_kind="ucrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=anchors_with_sep,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_ucrt_6115.accepted)
        self.assertEqual(res_ucrt_6115.verdict, va.Verdict.REJECT_UNTRUSTED_CERT_CHAIN)

        # 2f. Factory dcrt leaf carrying critical 6.1.15: satisfied -> ACCEPT, violated (SDOM=2) -> REJECT!
        factory_ok_ext = _der_ext(
            va.OID_EXT_IMG4_CONSTRAINTS,
            _der_set(
                _der_priv_4cc(
                    b"MANP",
                    _der_seq(
                        _der_ia5("MANP"),
                        _der_set(
                            _der_4cc_prop(b"ECID", va.encode_der_int(self.ecid)),
                            _der_4cc_prop(b"CHIP", va.encode_der_int(self.chip)),
                            _der_4cc_prop(b"BORD", va.encode_der_int(self.bord)),
                            _der_4cc_prop(b"SDOM", va.encode_der_int(1)),
                            _der_4cc_prop(b"CPRO", _der_bool(True)),
                            _der_4cc_prop(b"CSEC", _der_bool(True)),
                            _der_4cc_prop(b"lpnh", bytes.fromhex("a0020500")),
                            _der_4cc_prop(b"rpnh", _der_oct(b"\x00" * 48)),
                        ),
                    ),
                )
            ),
            critical=True,
        )
        factory_dcrt_ok = _make_x509_cert(
            subject_cn=f"sik-{self.chip:08X}-{self.ecid:016X}-TEST",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.dak_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=30),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[_make_dak_role_ext(), factory_ok_ext],
        )
        res_fac_ok = va.verify_stage1_attestation(
            device_cert_chain_ders=[factory_dcrt_ok, self.factory_sub_der],
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertTrue(res_fac_ok.accepted, res_fac_ok.to_dict())

        factory_bad_ext = _der_ext(
            va.OID_EXT_IMG4_CONSTRAINTS,
            _der_set(
                _der_priv_4cc(
                    b"MANP",
                    _der_seq(
                        _der_ia5("MANP"),
                        _der_set(
                            _der_4cc_prop(b"ECID", va.encode_der_int(self.ecid)),
                            _der_4cc_prop(b"SDOM", va.encode_der_int(2)),
                        ),
                    ),
                )
            ),
            critical=True,
        )
        factory_dcrt_bad = _make_x509_cert(
            subject_cn=f"sik-{self.chip:08X}-{self.ecid:016X}-TEST",
            issuer_cn="Test Attestation Factory Sub CA",
            subject_spki=self.dak_spki,
            issuer_priv_pem=self.factory_sub_priv,
            sig_alg_oid=va.OID_ECDSA_SHA384,
            hash_name="sha384",
            not_before=self.now - datetime.timedelta(days=1),
            not_after=self.now + datetime.timedelta(days=30),
            aki_hex=va.spki_skid(self.factory_sub_spki),
            extra_exts=[_make_dak_role_ext(), factory_bad_ext],
        )
        res_fac_bad = va.verify_stage1_attestation(
            device_cert_chain_ders=[factory_dcrt_bad, self.factory_sub_der],
            device_cert_kind="dcrt",
            attestation_der=self.official_bundle["att"],
            expected_nonce=self.nonce,
            local_policy_im4m=self.official_bundle["lpol"],
            trust_anchors=self.trust_anchors,
            expected_coih=self.official_bundle["coih"],
            expected_ecid=self.ecid,
            now=self.now,
            allow_expired_leaf=False,
            allow_expired_oic_leaf=True,
        )
        self.assertFalse(res_fac_bad.accepted)
        self.assertEqual(res_fac_bad.verdict, va.Verdict.REJECT_LOCAL_POLICY_INVALID)
        self.assertTrue(any("factory dcrt" in e.lower() and "sdom" in e.lower() for e in res_fac_bad.errors), res_fac_bad.errors)


if __name__ == "__main__":
    unittest.main(verbosity=2)
