# SPDX-License-Identifier: MIT
"""Hybrid post-quantum release-manifest schema, 8 KiB binary record codec, and strict-AND verifier.

Implements ``aurora-stage1-manifest-v1`` for algorithm-agile release metadata verification:
- Canonical JSON signing payload with explicit domain separation (rejecting duplicate keys,
  floats, NaN/Infinity, and non-Z timestamps).
- Strict ``AND`` policy: BOTH a pinned classical signature (``ed25519`` or ``ecdsa-p384``)
  AND a pinned FIPS 204 post-quantum signature (``ml-dsa-87``) MUST verify.
- Strict SPKI ``AlgorithmIdentifier`` OID pinning + exact signature format/length checks
  BEFORE invoking OpenSSL or any custom verifier callback.
- Boot-time vital-region 48-byte ``SHA-384`` key-hash pinning over canonical SPKI DER
  bytes (``pubkey_sha384``), ensuring PEM-loaded trust stores match raw SPKI DER
  ``public_key_b64`` records and C/Rust boot-time binary pins byte-for-byte.
- Unconditional 8 KiB (8192 B) signature record bound and canonical binary 8 KiB record
  codec (``encode_signature_record`` / ``decode_signature_record``) validating header
  magic/version/algorithm/lengths and all-zero trailing padding.
- Optional anti-rollback ``security_version``, ``chip_id``/``board_id`` binding, and
  maximum manifest TTL enforcement.
- Zero external Python dependencies (Python 3 stdlib + system ``openssl`` CLI).
"""

from __future__ import annotations

import base64
import datetime
import functools
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .verifier import (
    DerError,
    OID_EC_PUBLIC_KEY,
    OID_SECP384R1,
    parse_der,
    validate_canonical_ecdsa_sig_der,
)


MANIFEST_SCHEMA_VERSION = "aurora-stage1-manifest-v1"
MANIFEST_SIGNING_DOMAIN_PREFIX = b"aurora-stage1-manifest-v1\n"

CLASSICAL_ALGS = frozenset({"ed25519", "ecdsa-p384"})
PQ_ALGS = frozenset({"ml-dsa-65", "ml-dsa-87"})
SUPPORTED_ALGS = CLASSICAL_ALGS | PQ_ALGS

# Strict SPKI AlgorithmIdentifier OIDs
OID_ED25519 = "1.3.101.112"
OID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
OID_ML_DSA_87 = "2.16.840.1.101.3.4.3.19"

# Exact FIPS 204 / RFC 8410 raw public-key and signature lengths
ED25519_PK_LEN = 32
ED25519_SIG_LEN = 64
ML_DSA_65_PK_LEN = 1952
ML_DSA_65_SIG_LEN = 3309
ML_DSA_87_PK_LEN = 2592
ML_DSA_87_SIG_LEN = 4627

# Canonical 8 KiB binary boot-time signature record framing
MAX_BOOT_SIGNATURE_RECORD_BYTES = 8192
SIGNATURE_RECORD_MAGIC = b"ASIG"
SIGNATURE_RECORD_VERSION = 1
SIGNATURE_RECORD_HEADER_FMT = "<4sHHIII"
SIGNATURE_RECORD_HEADER_SIZE = struct.calcsize(SIGNATURE_RECORD_HEADER_FMT)  # 20 bytes
SIGNATURE_RECORD_ALG_TO_ID: Dict[str, int] = {
    "ed25519": 1,
    "ecdsa-p384": 2,
    "ml-dsa-87": 3,
    "ml-dsa-65": 4,
}
SIGNATURE_RECORD_ID_TO_ALG: Dict[int, str] = {v: k for k, v in SIGNATURE_RECORD_ALG_TO_ID.items()}

# Stage 1 Aura boot-time signature records (AURSIG01 alg=1 Ed25519, AURSIG02 alg=2 Ed25519 + ML-DSA-65)
AURA_SIG_ALG_ED25519 = 1
AURA_SIG_ALG_HYBRID_MLDSA65 = 2
AURA_SIG_MAGIC_V1 = b"AURSIG01"
AURA_SIG_MAGIC_V2 = b"AURSIG02"
AURA_SIG_DOMAIN_V1 = b"AURA-SIG-V1\x00\x00\x00\x00\x00"
AURA_SIG_DOMAIN_V2 = b"AURA-SIG-V2\x00\x00\x00\x00\x00"
AURA_KEY_DOMAIN_V2 = b"AURA-KEY-V2\x00"
AURA_SIG_HEADER_FMT = "<8sIIIIQ8s"
AURA_SIG_HEADER_LEN = struct.calcsize(AURA_SIG_HEADER_FMT)  # 40 bytes
AURA_SIG_BODY_V1_LEN = AURA_SIG_HEADER_LEN + ED25519_SIG_LEN  # 104 bytes
AURA_SIG_BODY_V2_LEN = AURA_SIG_HEADER_LEN + ED25519_SIG_LEN + ML_DSA_65_SIG_LEN  # 3413 bytes
AURA_SIG_RECORD_TAG = b"aura_sig"
AURA_SIG_FORM_MASK = 0xF
AURA_SIG_FORM_PAYLOADS = 1
AURA_SIG_FORM_IMAGE = 2

_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_ML_DSA_65_SPKI_PREFIX = bytes.fromhex("308207b2300b0609608648016503040312038207a100")

# Default maximum manifest TTL (90 days)
DEFAULT_MAX_MANIFEST_TTL_SECONDS = 90 * 86400

# Maximum permitted JSON nesting depth (prevents RecursionError DoS on hostile inputs)
MAX_JSON_DEPTH = 32

_HEX96_RE = re.compile(r"\A[0-9a-f]{96}\Z")
_UTC_Z_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_PEM_PUBKEY_RE = re.compile(
    rb"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----",
    re.DOTALL,
)

# Callback signature: (alg, pubkey_pem_bytes, canonical_message_bytes, signature_bytes) -> bool
SignatureVerifierFn = Callable[[str, bytes, bytes, bytes], bool]


def _ct_eq_str(a: str, b: str) -> bool:
    """Constant-time string comparison safe for arbitrary Unicode strings."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not permitted: {token!r}")


def _reject_json_float(token: str) -> Any:
    raise ValueError(f"Floating-point JSON numbers are not permitted in canonical manifests: {token!r}")


def _validate_json_values_and_depth(obj: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iteratively reject floating-point values, non-string dict keys, and excessive nesting depth."""
    stack: List[Tuple[Any, int, str]] = [(obj, 0, "$")]
    while stack:
        cur, depth, path = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds maximum permitted limit ({max_depth}) at {path}")
        if isinstance(cur, float):
            raise ValueError(f"Floating-point value not permitted at {path}")
        if isinstance(cur, dict):
            next_depth = depth + 1
            if next_depth > max_depth and cur:
                raise ValueError(f"JSON nesting depth exceeds maximum permitted limit ({max_depth}) at {path}")
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise ValueError(f"Non-string JSON object key at {path}")
                stack.append((v, next_depth, f"{path}.{k}"))
        elif isinstance(cur, (list, tuple)):
            next_depth = depth + 1
            if next_depth > max_depth and cur:
                raise ValueError(f"JSON nesting depth exceeds maximum permitted limit ({max_depth}) at {path}")
            for i, item in enumerate(cur):
                stack.append((item, next_depth, f"{path}[{i}]"))


def _json_loads_strict(text: str) -> Any:
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
            parse_float=_reject_json_float,
        )
    except RecursionError as exc:
        raise ValueError(f"JSON nesting depth exceeds maximum permitted limit ({MAX_JSON_DEPTH})") from exc
    _validate_json_values_and_depth(parsed)
    return parsed


def canonical_spki_der(pubkey_bytes: bytes) -> bytes:
    """Canonicalize a PEM or DER SubjectPublicKeyInfo into raw canonical DER bytes.

    Rejects non-PUBLIC-KEY PEM blocks, multiple PEM blocks, trailing garbage,
    and non-canonical DER encodings so PEM and DER inputs always hash identically.
    """
    if not pubkey_bytes:
        raise ValueError("Empty public key bytes")
    if b"-----BEGIN " in pubkey_bytes:
        matches = list(_PEM_PUBKEY_RE.finditer(pubkey_bytes))
        if len(matches) != 1:
            raise ValueError("Expected exactly one PEM PUBLIC KEY block")
        before = pubkey_bytes[: matches[0].start()].strip()
        after = pubkey_bytes[matches[0].end() :].strip()
        if before or after:
            raise ValueError("Unexpected extra data outside PEM PUBLIC KEY block")
        body = b"".join(matches[0].group(1).split())
        if not body:
            raise ValueError("Empty PEM PUBLIC KEY body")
        try:
            der = base64.b64decode(body, validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 in PEM PUBLIC KEY: {exc}") from exc
    else:
        der = bytes(pubkey_bytes)

    try:
        seq = parse_der(der)
    except DerError as exc:
        raise ValueError(f"Invalid canonical SPKI DER: {exc}") from exc
    if seq.tag_class != 0 or not seq.constructed or seq.tag != 0x10:
        raise ValueError("SPKI must be a DER SEQUENCE")
    return seq.raw


def validate_spki_for_algorithm(alg: str, pubkey_bytes: bytes) -> bytes:
    """Validate that ``pubkey_bytes`` is a canonical SPKI matching ``alg``'s exact OID.

    Returns the canonical raw SPKI DER bytes on success; raises ``ValueError`` otherwise.
    """
    alg_norm = alg.lower()
    if alg_norm not in SUPPORTED_ALGS:
        raise ValueError(f"Unsupported algorithm: {alg!r}")

    der = canonical_spki_der(pubkey_bytes)
    try:
        seq = parse_der(der)
        ch = seq.children()
        if len(ch) != 2:
            raise ValueError(f"SPKI must have 2 elements, got {len(ch)}")
        alg_seq, key_bits_node = ch
        if alg_seq.tag_class != 0 or not alg_seq.constructed or alg_seq.tag != 0x10:
            raise ValueError("SPKI AlgorithmIdentifier is not a SEQUENCE")
        if key_bits_node.tag_class != 0 or key_bits_node.constructed or key_bits_node.tag != 0x03:
            raise ValueError("SPKI subjectPublicKey is not a primitive BIT STRING")
        key_bits = key_bits_node.as_bit_string()

        alg_ch = alg_seq.children()
        if not (1 <= len(alg_ch) <= 2):
            raise ValueError(f"SPKI AlgorithmIdentifier has invalid element count ({len(alg_ch)})")
        if alg_ch[0].tag_class != 0 or alg_ch[0].constructed or alg_ch[0].tag != 0x06:
            raise ValueError("SPKI AlgorithmIdentifier[0] is not a primitive OID")
        alg_oid = alg_ch[0].as_oid()

        if alg_norm == "ed25519":
            if alg_oid != OID_ED25519 or len(alg_ch) != 1:
                raise ValueError(
                    f"SPKI AlgorithmIdentifier mismatch for ed25519: got OID {alg_oid} "
                    f"(params={len(alg_ch) - 1}), expected {OID_ED25519} with absent parameters"
                )
            if len(key_bits) != 32:
                raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(key_bits)}")
        elif alg_norm == "ml-dsa-65":
            if alg_oid != OID_ML_DSA_65 or len(alg_ch) != 1:
                raise ValueError(
                    f"SPKI AlgorithmIdentifier mismatch for ml-dsa-65: got OID {alg_oid} "
                    f"(params={len(alg_ch) - 1}), expected {OID_ML_DSA_65} with absent parameters"
                )
            if len(key_bits) != ML_DSA_65_PK_LEN:
                raise ValueError(f"ML-DSA-65 public key must be {ML_DSA_65_PK_LEN} bytes, got {len(key_bits)}")
        elif alg_norm == "ml-dsa-87":
            if alg_oid != OID_ML_DSA_87 or len(alg_ch) != 1:
                raise ValueError(
                    f"SPKI AlgorithmIdentifier mismatch for ml-dsa-87: got OID {alg_oid} "
                    f"(params={len(alg_ch) - 1}), expected {OID_ML_DSA_87} with absent parameters"
                )
            if len(key_bits) != ML_DSA_87_PK_LEN:
                raise ValueError(f"ML-DSA-87 public key must be {ML_DSA_87_PK_LEN} bytes, got {len(key_bits)}")
        elif alg_norm == "ecdsa-p384":
            if alg_oid != OID_EC_PUBLIC_KEY or len(alg_ch) != 2:
                raise ValueError(
                    f"SPKI AlgorithmIdentifier mismatch for ecdsa-p384: got OID {alg_oid} "
                    f"(params={len(alg_ch) - 1}), expected {OID_EC_PUBLIC_KEY} + {OID_SECP384R1}"
                )
            if alg_ch[1].tag_class != 0 or alg_ch[1].constructed or alg_ch[1].tag != 0x06:
                raise ValueError("SPKI EC curve parameter is not a primitive OID")
            curve_oid = alg_ch[1].as_oid()
            if curve_oid != OID_SECP384R1:
                raise ValueError(
                    f"SPKI EC curve mismatch for ecdsa-p384: got {curve_oid}, expected {OID_SECP384R1}"
                )
            if len(key_bits) != 97 or key_bits[0] != 0x04:
                raise ValueError(
                    f"ECDSA P-384 public key must be 97-byte uncompressed point (0x04 || X || Y), "
                    f"got len={len(key_bits)}"
                )
    except DerError as exc:
        raise ValueError(f"Malformed SPKI DER for {alg_norm}: {exc}") from exc

    return der


def validate_signature_format(alg: str, signature: bytes) -> None:
    """Validate exact raw signature length / DER canonicality for ``alg``."""
    alg_norm = alg.lower()
    if alg_norm == "ed25519":
        if len(signature) != ED25519_SIG_LEN:
            raise ValueError(f"Ed25519 signature must be exactly {ED25519_SIG_LEN} bytes (got {len(signature)}B)")
    elif alg_norm == "ml-dsa-65":
        if len(signature) != ML_DSA_65_SIG_LEN:
            raise ValueError(f"ML-DSA-65 signature must be exactly {ML_DSA_65_SIG_LEN} bytes (got {len(signature)}B)")
    elif alg_norm == "ml-dsa-87":
        if len(signature) != ML_DSA_87_SIG_LEN:
            raise ValueError(f"ML-DSA-87 signature must be exactly {ML_DSA_87_SIG_LEN} bytes (got {len(signature)}B)")
    elif alg_norm == "ecdsa-p384":
        if not validate_canonical_ecdsa_sig_der(signature, max_coord_bytes=48):
            raise ValueError("ECDSA P-384 signature is not a valid canonical DER SEQUENCE { INTEGER r, INTEGER s }")
    else:
        raise ValueError(f"Unsupported signature algorithm: {alg!r}")


def pubkey_sha384(pubkey_bytes: bytes) -> str:
    """Compute canonical 96-hex SHA-384 pin over canonical SPKI DER bytes.

    Both PEM and raw DER inputs are canonicalized to exact SPKI DER bytes before
    hashing so trust-store pins match boot-time binary SHA-384 pins byte-for-byte.
    """
    return hashlib.sha384(canonical_spki_der(pubkey_bytes)).hexdigest()


def pubkey_bytes_to_pem(pubkey_bytes: bytes) -> bytes:
    """Return canonical PEM-encoded SubjectPublicKeyInfo from PEM or DER bytes."""
    der = canonical_spki_der(pubkey_bytes)
    b64 = base64.encodebytes(der)
    return b"-----BEGIN PUBLIC KEY-----\n" + b64 + b"-----END PUBLIC KEY-----\n"


# ---------------------------------------------------------------------------
# Canonical 8 KiB Binary Boot-Time Signature Record Codec
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BinarySignatureRecord:
    """Decoded fixed-size 8 KiB binary signature record."""

    alg: str
    record_size: int
    pubkey_der: bytes
    signature: bytes

    @property
    def pubkey_sha384(self) -> str:
        return hashlib.sha384(self.pubkey_der).hexdigest()


def encode_signature_record(alg: str, pubkey_bytes: bytes, signature: bytes) -> bytes:
    """Encode a canonical 8 KiB zero-padded binary boot-time signature record.

    Layout (little-endian):
      [0:4]   magic       = b"ASIG"
      [4:6]   version     = 1 (u16)
      [6:8]   alg_id      = 1 (ed25519) | 2 (ecdsa-p384) | 3 (ml-dsa-87) (u16)
      [8:12]  record_size = 20 + len(spki_der) + len(signature) <= 8192 (u32)
      [12:16] pub_len     = len(spki_der) (u32)
      [16:20] sig_len     = len(signature) (u32)
      [20 : 20+pub_len]                       canonical SPKI DER bytes
      [20+pub_len : record_size]              raw/DER signature bytes
      [record_size : 8192]                    mandatory all-zero padding
    """
    alg_norm = alg.lower()
    if alg_norm not in SIGNATURE_RECORD_ALG_TO_ID:
        raise ValueError(f"Unsupported binary record algorithm: {alg!r}")
    spki_der = validate_spki_for_algorithm(alg_norm, pubkey_bytes)
    validate_signature_format(alg_norm, signature)

    record_size = SIGNATURE_RECORD_HEADER_SIZE + len(spki_der) + len(signature)
    if record_size > MAX_BOOT_SIGNATURE_RECORD_BYTES:
        raise ValueError(
            f"Binary signature record ({record_size}B) exceeds {MAX_BOOT_SIGNATURE_RECORD_BYTES}B limit"
        )
    header = struct.pack(
        SIGNATURE_RECORD_HEADER_FMT,
        SIGNATURE_RECORD_MAGIC,
        SIGNATURE_RECORD_VERSION,
        SIGNATURE_RECORD_ALG_TO_ID[alg_norm],
        record_size,
        len(spki_der),
        len(signature),
    )
    pad = b"\x00" * (MAX_BOOT_SIGNATURE_RECORD_BYTES - record_size)
    return header + spki_der + signature + pad


def decode_signature_record(buf: bytes) -> BinarySignatureRecord:
    """Strictly parse and validate a fixed-size 8 KiB binary signature record."""
    if len(buf) != MAX_BOOT_SIGNATURE_RECORD_BYTES:
        raise ValueError(
            f"Binary signature record must be exactly {MAX_BOOT_SIGNATURE_RECORD_BYTES} bytes (got {len(buf)}B)"
        )
    magic, version, alg_id, record_size, pub_len, sig_len = struct.unpack_from(
        SIGNATURE_RECORD_HEADER_FMT, buf, 0
    )
    if magic != SIGNATURE_RECORD_MAGIC:
        raise ValueError(f"Invalid binary signature record magic: {magic!r}")
    if version != SIGNATURE_RECORD_VERSION:
        raise ValueError(f"Unsupported binary signature record version: {version}")
    alg = SIGNATURE_RECORD_ID_TO_ALG.get(alg_id)
    if alg is None:
        raise ValueError(f"Unknown binary signature record alg_id: {alg_id}")
    if pub_len == 0 or sig_len == 0:
        raise ValueError("Binary signature record pub_len and sig_len must be non-zero")
    expected_size = SIGNATURE_RECORD_HEADER_SIZE + pub_len + sig_len
    if record_size != expected_size or record_size > MAX_BOOT_SIGNATURE_RECORD_BYTES:
        raise ValueError(
            f"Binary signature record size mismatch: header={record_size}, "
            f"expected={expected_size}, max={MAX_BOOT_SIGNATURE_RECORD_BYTES}"
        )
    trailing = buf[record_size:]
    if any(b != 0 for b in trailing):
        raise ValueError("Binary signature record contains non-zero trailing padding bytes")

    pub_start = SIGNATURE_RECORD_HEADER_SIZE
    sig_start = pub_start + pub_len
    pub_bytes = bytes(buf[pub_start:sig_start])
    sig_bytes = bytes(buf[sig_start:record_size])
    if b"-----BEGIN" in pub_bytes:
        raise ValueError("Binary signature record public key must be raw canonical SPKI DER")
    validated_der = validate_spki_for_algorithm(alg, pub_bytes)
    validate_signature_format(alg, sig_bytes)
    return BinarySignatureRecord(
        alg=alg,
        record_size=record_size,
        pubkey_der=validated_der,
        signature=sig_bytes,
    )


# ---------------------------------------------------------------------------
# Manifest Dataclasses & Strict Parsers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SignatureEntry:
    """Single signature record inside a hybrid manifest."""

    alg: str
    key_id: str
    sig_b64: str
    public_key_b64: Optional[str] = None
    record_size: Optional[int] = None

    def raw_signature(self) -> bytes:
        try:
            sig = base64.b64decode(self.sig_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 in signature ({self.alg}/{self.key_id}): {exc}") from exc
        if not sig:
            raise ValueError(f"Empty signature bytes ({self.alg}/{self.key_id})")
        return sig

    def raw_public_key(self) -> Optional[bytes]:
        if self.public_key_b64 is None:
            return None
        try:
            pub = base64.b64decode(self.public_key_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 in public_key_b64 ({self.alg}/{self.key_id}): {exc}") from exc
        if not pub:
            raise ValueError(f"Empty public_key_b64 bytes ({self.alg}/{self.key_id})")
        if b"-----BEGIN" in pub:
            raise ValueError(f"public_key_b64 ({self.alg}/{self.key_id}) must carry raw SPKI DER, not PEM")
        return pub

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "alg": self.alg,
            "key_id": self.key_id,
            "sig_b64": self.sig_b64,
        }
        if self.public_key_b64 is not None:
            out["public_key_b64"] = self.public_key_b64
        if self.record_size is not None:
            out["record_size"] = self.record_size
        return out


@dataclass(frozen=True)
class SignatureBundle:
    """Ordered bundle of classical and post-quantum signatures."""

    signatures: Tuple[SignatureEntry, ...]

    def to_list(self) -> List[Dict[str, Any]]:
        return [s.to_dict() for s in self.signatures]


@dataclass(frozen=True)
class TrustedSigningKey:
    """Operator-pinned release signing key (by full PEM/DER, 48-byte SHA-384 SPKI hash, or both)."""

    key_id: str
    alg: str
    pubkey_pem: Optional[bytes] = None
    pubkey_sha384: Optional[str] = None


@dataclass(frozen=True)
class HybridManifest:
    """Validated ``aurora-stage1-manifest-v1`` release manifest."""

    schema_version: str
    channel: str
    release_id: str
    stage1_sha384: str
    issued_at: datetime.datetime
    expires_at: datetime.datetime
    signatures: SignatureBundle
    approved_coih_sha384: Optional[str] = None
    approved_im4p_sha384: Optional[str] = None
    security_version: Optional[int] = None
    chip_id: Optional[int] = None
    board_id: Optional[int] = None
    extra_fields: Dict[str, Any] = field(default_factory=dict)

    def to_payload_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "schema_version": self.schema_version,
            "channel": self.channel,
            "release_id": self.release_id,
            "stage1_sha384": self.stage1_sha384,
            "issued_at": _format_utc(self.issued_at),
            "expires_at": _format_utc(self.expires_at),
        }
        if self.approved_coih_sha384 is not None:
            payload["approved_coih_sha384"] = self.approved_coih_sha384
        if self.approved_im4p_sha384 is not None:
            payload["approved_im4p_sha384"] = self.approved_im4p_sha384
        if self.security_version is not None:
            payload["security_version"] = self.security_version
        if self.chip_id is not None:
            payload["chip_id"] = self.chip_id
        if self.board_id is not None:
            payload["board_id"] = self.board_id
        for k, v in self.extra_fields.items():
            if k not in payload and k != "signatures":
                payload[k] = v
        return payload

    def to_dict(self) -> Dict[str, Any]:
        doc = self.to_payload_dict()
        doc["signatures"] = self.signatures.to_list()
        return doc


@dataclass
class ManifestVerifyResult:
    valid: bool
    manifest: Optional[HybridManifest]
    verified_classical: List[str] = field(default_factory=list)
    verified_pq: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "release_id": self.manifest.release_id if self.manifest else None,
            "channel": self.manifest.channel if self.manifest else None,
            "stage1_sha384": self.manifest.stage1_sha384 if self.manifest else None,
            "approved_coih_sha384": self.manifest.approved_coih_sha384 if self.manifest else None,
            "approved_im4p_sha384": self.manifest.approved_im4p_sha384 if self.manifest else None,
            "security_version": self.manifest.security_version if self.manifest else None,
            "chip_id": self.manifest.chip_id if self.manifest else None,
            "board_id": self.manifest.board_id if self.manifest else None,
            "verified_classical": self.verified_classical,
            "verified_pq": self.verified_pq,
            "errors": self.errors,
        }


def _format_utc(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc_z_timestamp(value: Any, field_name: str) -> datetime.datetime:
    """Strictly parse canonical ``YYYY-MM-DDTHH:MM:SSZ`` UTC timestamps (no offsets/subseconds)."""
    if not isinstance(value, str) or _UTC_Z_RE.fullmatch(value) is None:
        raise ValueError(f"{field_name} must use canonical UTC 'YYYY-MM-DDTHH:MM:SSZ' format: {value!r}")
    try:
        dt = datetime.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(f"Invalid UTC timestamp for {field_name}: {value!r}") from exc
    return dt.astimezone(datetime.timezone.utc)


def _validate_sha384_hex(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or _HEX96_RE.fullmatch(value) is None:
        raise ValueError(f"{field_name} must be 96 lowercase hex characters (SHA-384)")
    return value


def _validate_non_negative_int(value: Any, field_name: str) -> int:
    if not _is_strict_int(value) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")
    return value


def canonical_manifest_bytes(doc: Mapping[str, Any]) -> bytes:
    """Return the domain-separated canonical JSON bytes covered by manifest signatures."""
    payload = {k: v for k, v in doc.items() if k != "signatures"}
    _validate_json_values_and_depth(payload)
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return MANIFEST_SIGNING_DOMAIN_PREFIX + encoded


@functools.lru_cache(maxsize=1)
def _openssl_signature_algorithms_text() -> str:
    try:
        proc = subprocess.run(
            ["openssl", "list", "-signature-algorithms"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError:
        return ""
    if proc.returncode != 0:
        return ""
    return proc.stdout.decode("utf-8", errors="ignore").upper()


@functools.lru_cache(maxsize=1)
def openssl_supports_ml_dsa_65() -> bool:
    """Return True if the system OpenSSL CLI advertises FIPS 204 ML-DSA-65 support."""
    text = _openssl_signature_algorithms_text()
    return "ML-DSA-65" in text or "MLDSA65" in text


@functools.lru_cache(maxsize=1)
def openssl_supports_ml_dsa_87() -> bool:
    """Return True if the system OpenSSL CLI advertises FIPS 204 ML-DSA-87 support."""
    text = _openssl_signature_algorithms_text()
    return "ML-DSA-87" in text or "MLDSA87" in text


def openssl_verify_signature(alg: str, pubkey_pem: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a classical (ed25519, ecdsa-p384) or FIPS 204 (ml-dsa-65, ml-dsa-87) signature via OpenSSL.

    Strictly validates SPKI AlgorithmIdentifier OID + exact signature format/length BEFORE
    invoking OpenSSL. Returns False cleanly if OpenSSL is unavailable.
    """
    alg_norm = alg.lower()
    if alg_norm not in SUPPORTED_ALGS:
        return False
    if alg_norm == "ml-dsa-65" and not openssl_supports_ml_dsa_65():
        return False
    if alg_norm == "ml-dsa-87" and not openssl_supports_ml_dsa_87():
        return False

    try:
        validated_der = validate_spki_for_algorithm(alg_norm, pubkey_pem)
        validate_signature_format(alg_norm, signature)
    except ValueError:
        return False
    canonical_pem = pubkey_bytes_to_pem(validated_der)

    with tempfile.TemporaryDirectory(prefix="sep-manifest-verify-") as td:
        pub_path = os.path.join(td, "pub.pem")
        sig_path = os.path.join(td, "sig.bin")
        msg_path = os.path.join(td, "msg.bin")
        Path(pub_path).write_bytes(canonical_pem)
        Path(sig_path).write_bytes(signature)

        try:
            if alg_norm == "ecdsa-p384":
                proc = subprocess.run(
                    ["openssl", "dgst", "-sha384", "-verify", pub_path, "-signature", sig_path],
                    input=message,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                return proc.returncode == 0

            Path(msg_path).write_bytes(message)
            proc = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    pub_path,
                    "-rawin",
                    "-in",
                    msg_path,
                    "-sigfile",
                    sig_path,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            return proc.returncode == 0
        except OSError:
            return False


def load_trusted_signing_keys(
    source: Union[Path, str, Sequence[TrustedSigningKey], Mapping[str, Any]],
) -> Dict[Tuple[str, str], TrustedSigningKey]:
    """Load operator-pinned release signing keys keyed by ``(alg, key_id)``.

    Supports full PEM/DER keys AND vital-region 48-byte SHA-384 SPKI-DER pins
    (``pubkey_sha384`` / ``trusted_key_sha384`` / ``key_id_sha384``, rejecting
    conflicting aliases). Strictly validates SPKI OIDs and enforces 1-to-1 binding
    between ``(alg, pubkey_sha384)`` and ``key_id``.
    """
    out: Dict[Tuple[str, str], TrustedSigningKey] = {}
    seen_alg_hashes: set[Tuple[str, str]] = set()

    def _add(k: TrustedSigningKey) -> None:
        alg_norm = k.alg.lower()
        if alg_norm not in SUPPORTED_ALGS:
            raise ValueError(f"Unsupported signing key algorithm {k.alg!r} for key_id={k.key_id!r}")
        if not k.key_id:
            raise ValueError("Signing key_id must be non-empty")
        if k.pubkey_pem is None and k.pubkey_sha384 is None:
            raise ValueError(f"Trusted key {k.key_id!r} must specify pubkey_pem and/or pubkey_sha384")
        pin_hash: Optional[str] = None
        if k.pubkey_sha384 is not None:
            pin_hash = _validate_sha384_hex(k.pubkey_sha384, f"pubkey_sha384({k.key_id})")
        norm_pem: Optional[bytes] = None
        if k.pubkey_pem is not None:
            validated_der = validate_spki_for_algorithm(alg_norm, k.pubkey_pem)
            computed = hashlib.sha384(validated_der).hexdigest()
            if pin_hash is not None and not _ct_eq_str(pin_hash, computed):
                raise ValueError(
                    f"Trusted key {k.key_id!r} pubkey_sha384 mismatch: declared {pin_hash} != computed {computed}"
                )
            pin_hash = computed
            norm_pem = pubkey_bytes_to_pem(validated_der)

        assert pin_hash is not None
        pair = (alg_norm, k.key_id)
        if pair in out:
            raise ValueError(f"Duplicate trusted signing key for {pair}")
        alg_hash = (alg_norm, pin_hash)
        if alg_hash in seen_alg_hashes:
            raise ValueError(f"Duplicate trusted signing key SHA-384 pin for {alg_norm}: {pin_hash}")
        seen_alg_hashes.add(alg_hash)
        out[pair] = TrustedSigningKey(
            key_id=k.key_id,
            alg=alg_norm,
            pubkey_pem=norm_pem,
            pubkey_sha384=pin_hash,
        )

    if isinstance(source, (Path, str)):
        p = Path(source)
        data = _json_loads_strict(p.read_text(encoding="utf-8"))
        base_dir: Optional[Path] = p.parent
        entries = data["keys"] if isinstance(data, dict) and "keys" in data else data
    elif isinstance(source, Mapping):
        base_dir = None
        entries = source["keys"] if "keys" in source else list(source.values())
    else:
        base_dir = None
        entries = source

    if not isinstance(entries, Iterable):
        raise ValueError("Trusted signing keys definition must be a list or object with 'keys'")

    for item in entries:
        if isinstance(item, TrustedSigningKey):
            _add(item)
            continue
        if not isinstance(item, Mapping):
            raise TypeError(f"Invalid signing key entry: {type(item).__name__}")
        raw_key_id = item.get("key_id")
        if not isinstance(raw_key_id, str) or not raw_key_id:
            raise ValueError("Signing key 'key_id' must be a non-empty string")
        raw_alg = item.get("alg")
        if not isinstance(raw_alg, str) or not raw_alg:
            raise ValueError(f"Signing key 'alg' must be a non-empty string for key_id={raw_key_id!r}")
        key_id = raw_key_id
        alg = raw_alg.lower()
        pem: Optional[bytes] = None
        if "pubkey_pem" in item:
            val = item["pubkey_pem"]
            if val is None:
                raise ValueError(f"Signing key 'pubkey_pem' must not be null for key_id={key_id!r}")
            if isinstance(val, (bytes, bytearray)):
                pem = bytes(val)
            elif isinstance(val, str):
                pem = val.encode("ascii")
            else:
                raise ValueError(f"Signing key 'pubkey_pem' must be bytes or string for key_id={key_id!r}")
        elif "path" in item:
            val = item["path"]
            if val is None or not isinstance(val, (str, Path)):
                raise ValueError(f"Signing key 'path' must be a path string for key_id={key_id!r}")
            kp = Path(val)
            if base_dir is not None and not kp.is_absolute():
                kp = base_dir / kp
            pem = kp.read_bytes()

        alias_vals: List[Tuple[str, str]] = []
        for alias in ("pubkey_sha384", "trusted_key_sha384", "key_id_sha384"):
            if alias in item:
                aval = item[alias]
                if not isinstance(aval, str):
                    raise ValueError(f"Signing key {alias!r} must be a SHA-384 hex string for key_id={key_id!r}")
                alias_vals.append((alias, aval.lower()))
        pin_str: Optional[str] = None
        if alias_vals:
            pin_str = alias_vals[0][1]
            for alias_name, alias_val in alias_vals[1:]:
                if not _ct_eq_str(pin_str, alias_val):
                    raise ValueError(
                        f"Conflicting SHA-384 pin aliases on key {key_id!r}: "
                        f"{alias_vals[0][0]} != {alias_name}"
                    )
        _add(TrustedSigningKey(key_id=key_id, alg=alg, pubkey_pem=pem, pubkey_sha384=pin_str))

    return out


def parse_hybrid_manifest(raw: Union[Mapping[str, Any], bytes, str, Path]) -> Tuple[HybridManifest, bytes]:
    """Parse and structurally validate an ``aurora-stage1-manifest-v1`` document.

    Rejects duplicate JSON keys, floats, NaN/Infinity, non-Z timestamps, PEM inside
    ``public_key_b64``, and any signature record exceeding 8 KiB (even when ``record_size``
    is omitted). Returns ``(HybridManifest, canonical_bytes_to_verify)``.
    """
    if isinstance(raw, Path):
        doc = _json_loads_strict(raw.read_text(encoding="utf-8"))
    elif isinstance(raw, (bytes, bytearray)):
        doc = _json_loads_strict(bytes(raw).decode("utf-8"))
    elif isinstance(raw, str):
        doc = _json_loads_strict(raw)
    elif isinstance(raw, Mapping):
        doc = dict(raw)
        _validate_json_values_and_depth(doc)
    else:
        raise TypeError(f"Unsupported manifest input type: {type(raw).__name__}")

    if not isinstance(doc, dict):
        raise ValueError("Manifest root must be a JSON object")

    schema_version = doc.get("schema_version")
    if schema_version != MANIFEST_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported manifest schema_version {schema_version!r} (expected {MANIFEST_SCHEMA_VERSION!r})"
        )

    channel = doc.get("channel")
    if not isinstance(channel, str) or not channel.strip():
        raise ValueError("Manifest 'channel' must be a non-empty string")
    release_id = doc.get("release_id")
    if not isinstance(release_id, str) or not release_id.strip():
        raise ValueError("Manifest 'release_id' must be a non-empty string")

    for opt_field in (
        "approved_coih_sha384",
        "approved_im4p_sha384",
        "security_version",
        "chip_id",
        "board_id",
    ):
        if opt_field in doc and doc[opt_field] is None:
            raise ValueError(f"Manifest optional field {opt_field!r} must not be null (omit instead)")

    stage1_sha384 = _validate_sha384_hex(doc.get("stage1_sha384"), "stage1_sha384")
    approved_coih_sha384: Optional[str] = None
    if "approved_coih_sha384" in doc:
        approved_coih_sha384 = _validate_sha384_hex(doc["approved_coih_sha384"], "approved_coih_sha384")
    approved_im4p_sha384: Optional[str] = None
    if "approved_im4p_sha384" in doc:
        approved_im4p_sha384 = _validate_sha384_hex(doc["approved_im4p_sha384"], "approved_im4p_sha384")

    security_version: Optional[int] = None
    if "security_version" in doc:
        security_version = _validate_non_negative_int(doc["security_version"], "security_version")
    chip_id: Optional[int] = None
    if "chip_id" in doc:
        chip_id = _validate_non_negative_int(doc["chip_id"], "chip_id")
    board_id: Optional[int] = None
    if "board_id" in doc:
        board_id = _validate_non_negative_int(doc["board_id"], "board_id")

    issued_at = _parse_utc_z_timestamp(doc.get("issued_at"), "issued_at")
    expires_at = _parse_utc_z_timestamp(doc.get("expires_at"), "expires_at")
    if expires_at <= issued_at:
        raise ValueError("Manifest expires_at must be strictly after issued_at")

    raw_sigs = doc.get("signatures")
    if not isinstance(raw_sigs, list) or not raw_sigs:
        raise ValueError("Manifest 'signatures' must be a non-empty list")

    entries: List[SignatureEntry] = []
    seen_pairs: set[Tuple[str, str]] = set()
    for idx, entry in enumerate(raw_sigs):
        if not isinstance(entry, dict):
            raise ValueError(f"Signature entry [{idx}] must be an object")
        alg = entry.get("alg")
        key_id = entry.get("key_id")
        sig_b64 = entry.get("sig_b64")
        if "public_key_b64" in entry and entry["public_key_b64"] is None:
            raise ValueError(f"Signature entry [{idx}] 'public_key_b64' must not be null (omit instead)")
        if "record_size" in entry and entry["record_size"] is None:
            raise ValueError(f"Signature entry [{idx}] 'record_size' must not be null (omit instead)")
        pub_b64 = entry.get("public_key_b64")
        rec_size = entry.get("record_size")
        if not isinstance(alg, str) or not alg:
            raise ValueError(f"Signature entry [{idx}] missing 'alg'")
        alg_norm = alg.lower()
        if not isinstance(key_id, str) or not key_id:
            raise ValueError(f"Signature entry [{idx}] missing 'key_id'")
        if not isinstance(sig_b64, str) or not sig_b64:
            raise ValueError(f"Signature entry [{idx}] missing 'sig_b64'")
        if pub_b64 is not None and (not isinstance(pub_b64, str) or not pub_b64):
            raise ValueError(f"Signature entry [{idx}] invalid 'public_key_b64'")
        if rec_size is not None:
            if not _is_strict_int(rec_size):
                raise ValueError(f"Signature entry [{idx}] 'record_size' must be an integer")
            if rec_size <= 0 or rec_size > MAX_BOOT_SIGNATURE_RECORD_BYTES:
                raise ValueError(
                    f"Signature entry [{idx}] 'record_size' ({rec_size}) outside 1..{MAX_BOOT_SIGNATURE_RECORD_BYTES}B"
                )
        pair = (alg_norm, key_id)
        if pair in seen_pairs:
            raise ValueError(f"Duplicate signature entry for {pair}")
        seen_pairs.add(pair)
        sig_obj = SignatureEntry(
            alg=alg_norm,
            key_id=key_id,
            sig_b64=sig_b64,
            public_key_b64=pub_b64,
            record_size=rec_size,
        )
        raw_sig = sig_obj.raw_signature()
        raw_pub = sig_obj.raw_public_key()
        min_record_bytes = SIGNATURE_RECORD_HEADER_SIZE + len(raw_sig) + (len(raw_pub) if raw_pub is not None else 0)
        if min_record_bytes > MAX_BOOT_SIGNATURE_RECORD_BYTES:
            raise ValueError(
                f"Signature entry [{idx}] serialized size ({min_record_bytes}B including "
                f"{SIGNATURE_RECORD_HEADER_SIZE}B header) exceeds {MAX_BOOT_SIGNATURE_RECORD_BYTES}B ceiling"
            )
        if rec_size is not None:
            if raw_pub is not None and rec_size != min_record_bytes:
                raise ValueError(
                    f"Signature entry [{idx}] 'record_size' ({rec_size}B) != exact binary record size "
                    f"({min_record_bytes}B = header + pub + sig)"
                )
            if raw_pub is None and rec_size < min_record_bytes:
                raise ValueError(
                    f"Signature entry [{idx}] 'record_size' ({rec_size}B) smaller than required "
                    f"{min_record_bytes}B (header + sig)"
                )
        entries.append(sig_obj)

    known_keys = {
        "schema_version",
        "channel",
        "release_id",
        "stage1_sha384",
        "approved_coih_sha384",
        "approved_im4p_sha384",
        "security_version",
        "chip_id",
        "board_id",
        "issued_at",
        "expires_at",
        "signatures",
    }
    extra = {k: v for k, v in doc.items() if k not in known_keys}
    manifest = HybridManifest(
        schema_version=schema_version,
        channel=channel,
        release_id=release_id,
        stage1_sha384=stage1_sha384,
        issued_at=issued_at,
        expires_at=expires_at,
        signatures=SignatureBundle(tuple(entries)),
        approved_coih_sha384=approved_coih_sha384,
        approved_im4p_sha384=approved_im4p_sha384,
        security_version=security_version,
        chip_id=chip_id,
        board_id=board_id,
        extra_fields=extra,
    )
    return manifest, canonical_manifest_bytes(doc)


def verify_hybrid_manifest(
    raw_manifest: Union[Mapping[str, Any], bytes, str, Path],
    *,
    trusted_keys: Union[Path, str, Sequence[TrustedSigningKey], Mapping[str, Any]],
    now: Optional[datetime.datetime] = None,
    require_channel: Optional[str] = None,
    min_security_version: Optional[int] = None,
    require_chip_id: Optional[int] = None,
    require_board_id: Optional[int] = None,
    max_ttl_seconds: Optional[int] = DEFAULT_MAX_MANIFEST_TTL_SECONDS,
    verifiers: Optional[Mapping[str, SignatureVerifierFn]] = None,
) -> ManifestVerifyResult:
    """Verify an ``aurora-stage1-manifest-v1`` manifest under strict hybrid ``AND`` policy.

    Verification fails closed unless ALL of the following hold:
    1. ``now`` (if supplied) is timezone-aware (naive datetimes are rejected).
    2. Manifest parses cleanly with no duplicate JSON keys, floats, NaN/Infinity, or non-Z
       timestamps, valid digests, valid UTC window (``issued_at <= now < expires_at``), and
       ``expires_at - issued_at <= max_ttl_seconds``.
    3. Optional channel, monotonic ``security_version >= min_security_version``, ``chip_id``,
       and ``board_id`` constraints match.
    4. Every signature entry resolves strictly to a pinned ``(alg, key_id)`` key in
       ``trusted_keys``; no spoofed ``key_id`` labels or duplicate keys across signature
       entries are permitted; every signature fits within the 8 KiB boot-time ceiling.
    5. Every signature's public key passes SPKI ``AlgorithmIdentifier`` OID pinning, exact
       signature length/canonicality checks, and canonical SPKI-DER ``SHA-384`` pin matching
       BEFORE signature verification is attempted.
    6. Every signature entry verifies cleanly over the domain-separated canonical manifest
       bytes, AND BOTH at least one pinned classical signature (``ed25519`` / ``ecdsa-p384``)
       AND at least one pinned FIPS 204 post-quantum signature (``ml-dsa-87``) verify.
    """
    errors: List[str] = []
    verified_classical: List[str] = []
    verified_pq: List[str] = []

    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        return ManifestVerifyResult(False, None, [], [], ["'now' datetime must be timezone-aware (UTC)"])

    try:
        key_map = load_trusted_signing_keys(trusted_keys)
    except (OSError, ValueError, TypeError, RecursionError, json.JSONDecodeError) as exc:
        return ManifestVerifyResult(False, None, [], [], [f"Failed to load trusted signing keys: {exc}"])

    if not key_map:
        return ManifestVerifyResult(False, None, [], [], ["Trusted signing key set is empty"])

    pinned_by_alg: Dict[str, List[TrustedSigningKey]] = {}
    for tk in key_map.values():
        pinned_by_alg.setdefault(tk.alg, []).append(tk)

    try:
        manifest, canonical_msg = parse_hybrid_manifest(raw_manifest)
    except (OSError, ValueError, TypeError, RecursionError, json.JSONDecodeError) as exc:
        return ManifestVerifyResult(False, None, [], [], [f"Manifest parse error: {exc}"])

    check_now = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc)
    if check_now < manifest.issued_at:
        errors.append(
            f"Manifest not valid yet (issued_at={_format_utc(manifest.issued_at)}, now={_format_utc(check_now)})"
        )
    if check_now >= manifest.expires_at:
        errors.append(
            f"Manifest expired (expires_at={_format_utc(manifest.expires_at)}, now={_format_utc(check_now)})"
        )
    if max_ttl_seconds is not None:
        ttl = (manifest.expires_at - manifest.issued_at).total_seconds()
        if ttl > max_ttl_seconds:
            errors.append(f"Manifest TTL ({int(ttl)}s) exceeds maximum allowed ({max_ttl_seconds}s)")

    if require_channel is not None and manifest.channel != require_channel:
        errors.append(f"Manifest channel mismatch: got {manifest.channel!r}, expected {require_channel!r}")
    if min_security_version is not None:
        if manifest.security_version is None or manifest.security_version < min_security_version:
            errors.append(
                f"Manifest security_version ({manifest.security_version}) < required minimum ({min_security_version})"
            )
    if require_chip_id is not None and manifest.chip_id != require_chip_id:
        errors.append(f"Manifest chip_id ({manifest.chip_id}) != required ({require_chip_id})")
    if require_board_id is not None and manifest.board_id != require_board_id:
        errors.append(f"Manifest board_id ({manifest.board_id}) != required ({require_board_id})")

    custom_verifiers = {k.lower(): v for k, v in (verifiers or {}).items()}
    seen_pub_hashes: set[str] = set()

    for sig in manifest.signatures.signatures:
        if sig.alg not in SUPPORTED_ALGS:
            errors.append(f"Unsupported signature algorithm {sig.alg!r} (key_id={sig.key_id!r})")
            continue

        raw_pub = sig.raw_public_key()
        tkey = key_map.get((sig.alg, sig.key_id))

        if raw_pub is not None:
            try:
                validated_der = validate_spki_for_algorithm(sig.alg, raw_pub)
            except ValueError as exc:
                errors.append(f"Invalid SPKI for {sig.alg}/{sig.key_id}: {exc}")
                continue
            actual_pub_hash = hashlib.sha384(validated_der).hexdigest()

            pinned_match: Optional[TrustedSigningKey] = None
            for cand in pinned_by_alg.get(sig.alg, []):
                if cand.pubkey_sha384 is not None and _ct_eq_str(cand.pubkey_sha384, actual_pub_hash):
                    pinned_match = cand
                    break
            if pinned_match is None:
                errors.append(
                    f"Unpinned public key SHA-384 ({actual_pub_hash}) for {sig.alg}/{sig.key_id}"
                )
                continue
            if pinned_match.key_id != sig.key_id:
                errors.append(
                    f"Signature key_id mismatch for {sig.alg}: got {sig.key_id!r}, "
                    f"pinned key_id for SHA-384 {actual_pub_hash} is {pinned_match.key_id!r}"
                )
                continue
            if tkey is None or tkey.pubkey_sha384 is None or not _ct_eq_str(tkey.pubkey_sha384, actual_pub_hash):
                errors.append(
                    f"Public key SHA-384 mismatch for {sig.alg}/{sig.key_id}: got {actual_pub_hash}"
                )
                continue
            if actual_pub_hash in seen_pub_hashes:
                errors.append(f"Duplicate signing public key SHA-384 ({actual_pub_hash}) across signature entries")
                continue
            seen_pub_hashes.add(actual_pub_hash)
            verify_pub_pem = pubkey_bytes_to_pem(validated_der)
        else:
            if tkey is None:
                errors.append(f"Untrusted signing key ({sig.alg}/{sig.key_id})")
                continue
            if tkey.pubkey_pem is None:
                errors.append(
                    f"Hash-pinned signing key ({sig.alg}/{sig.key_id}) requires public_key_b64 in signature record"
                )
                continue
            try:
                validated_der = validate_spki_for_algorithm(sig.alg, tkey.pubkey_pem)
            except ValueError as exc:
                errors.append(f"Invalid pinned SPKI for {sig.alg}/{sig.key_id}: {exc}")
                continue
            actual_pub_hash = hashlib.sha384(validated_der).hexdigest()
            if actual_pub_hash in seen_pub_hashes:
                errors.append(f"Duplicate signing public key SHA-384 ({actual_pub_hash}) across signature entries")
                continue
            seen_pub_hashes.add(actual_pub_hash)
            verify_pub_pem = pubkey_bytes_to_pem(validated_der)

        raw_sig = sig.raw_signature()
        try:
            validate_signature_format(sig.alg, raw_sig)
        except ValueError as exc:
            errors.append(f"Invalid signature format for {sig.alg}/{sig.key_id}: {exc}")
            continue

        actual_record_bytes = SIGNATURE_RECORD_HEADER_SIZE + len(validated_der) + len(raw_sig)
        if actual_record_bytes > MAX_BOOT_SIGNATURE_RECORD_BYTES:
            errors.append(
                f"Signature record for {sig.alg}/{sig.key_id} ({actual_record_bytes}B including "
                f"{SIGNATURE_RECORD_HEADER_SIZE}B header) exceeds {MAX_BOOT_SIGNATURE_RECORD_BYTES}B ceiling"
            )
            continue
        if sig.record_size is not None and sig.record_size != actual_record_bytes:
            errors.append(
                f"Signature record_size ({sig.record_size}B) for {sig.alg}/{sig.key_id} does not match "
                f"exact binary record size ({actual_record_bytes}B)"
            )
            continue

        fn = custom_verifiers.get(sig.alg)
        if fn is not None:
            ok = bool(fn(sig.alg, verify_pub_pem, canonical_msg, raw_sig))
        else:
            if sig.alg == "ml-dsa-65" and not openssl_supports_ml_dsa_65():
                errors.append(
                    "System OpenSSL lacks ML-DSA-65 support and no custom 'ml-dsa-65' verifier callback was supplied"
                )
                continue
            if sig.alg == "ml-dsa-87" and not openssl_supports_ml_dsa_87():
                errors.append(
                    "System OpenSSL lacks ML-DSA-87 support and no custom 'ml-dsa-87' verifier callback was supplied"
                )
                continue
            ok = openssl_verify_signature(sig.alg, verify_pub_pem, canonical_msg, raw_sig)

        if not ok:
            errors.append(f"Signature verification failed for {sig.alg}/{sig.key_id}")
            continue

        tag = f"{sig.alg}:{sig.key_id}"
        if sig.alg in CLASSICAL_ALGS:
            verified_classical.append(tag)
        elif sig.alg in PQ_ALGS:
            verified_pq.append(tag)

    # Strict hybrid AND policy: BOTH classical and FIPS 204 PQ (ml-dsa-65 / ml-dsa-87) MUST verify.
    if not verified_classical:
        errors.append("Hybrid AND policy failed: no verified classical signature (ed25519 or ecdsa-p384)")
    if not verified_pq:
        errors.append("Hybrid AND policy failed: no verified post-quantum signature (ml-dsa-65 or ml-dsa-87)")

    return ManifestVerifyResult(
        valid=(len(errors) == 0),
        manifest=manifest,
        verified_classical=verified_classical,
        verified_pq=verified_pq,
        errors=errors,
    )


# ---------------------------------------------------------------------------
# Stage 1 Aura Signature Record (AURSIG01 alg=1 / AURSIG02 alg=2) Verifier
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuraSigRecord:
    """Decoded Stage 1 ``AURSIG01`` (alg=1) or hybrid ``AURSIG02`` (alg=2) record body."""

    version: int
    alg: int
    security_version: int
    flags: int
    covered_len: int
    key_id: bytes
    header_bytes: bytes
    ed25519_sig: bytes
    mldsa65_sig: Optional[bytes] = None

    @property
    def is_pq_hybrid(self) -> bool:
        return self.alg == AURA_SIG_ALG_HYBRID_MLDSA65

    @property
    def alg_name(self) -> str:
        return "ed25519+ml-dsa-65" if self.alg == AURA_SIG_ALG_HYBRID_MLDSA65 else "ed25519"

    @property
    def key_id_hex(self) -> str:
        return self.key_id.hex()


def aura_key_id(ed25519_pub: bytes, mldsa65_pub: Optional[bytes] = None) -> bytes:
    """Compute the 8-byte Aura key ID (classical Ed25519 or domain-separated hybrid V2)."""
    if len(ed25519_pub) != ED25519_PK_LEN:
        raise ValueError(f"Ed25519 raw public key must be {ED25519_PK_LEN} bytes (got {len(ed25519_pub)}B)")
    if mldsa65_pub is None:
        return hashlib.sha256(ed25519_pub).digest()[:8]
    if len(mldsa65_pub) != ML_DSA_65_PK_LEN:
        raise ValueError(f"ML-DSA-65 raw public key must be {ML_DSA_65_PK_LEN} bytes (got {len(mldsa65_pub)}B)")
    return hashlib.sha256(AURA_KEY_DOMAIN_V2 + ed25519_pub + mldsa65_pub).digest()[:8]


def aura_sig_signing_message(record: AuraSigRecord, payload_sha256: bytes) -> bytes:
    """Build the 88-byte signed message ``DOMAIN || header[40] || SHA-256(covered)[32]``."""
    if len(payload_sha256) != 32:
        raise ValueError(f"payload_sha256 must be 32 bytes (got {len(payload_sha256)}B)")
    domain = AURA_SIG_DOMAIN_V2 if record.alg == AURA_SIG_ALG_HYBRID_MLDSA65 else AURA_SIG_DOMAIN_V1
    return domain + record.header_bytes + payload_sha256


def parse_aura_sig_record(buf: bytes) -> AuraSigRecord:
    """Parse an ``AURSIG01`` (alg=1) or ``AURSIG02`` (alg=2) record body or ``aura_sig`` envelope."""
    body = bytes(buf)
    if body.startswith(AURA_SIG_RECORD_TAG):
        if len(body) < 12:
            raise ValueError("Truncated aura_sig record envelope")
        rec_size = struct.unpack_from("<I", body, 8)[0]
        if rec_size != len(body) or rec_size < 12 + AURA_SIG_BODY_V1_LEN:
            raise ValueError(f"Invalid aura_sig envelope size ({rec_size}B vs {len(body)}B)")
        body = body[12:]
        if body.startswith(AURA_SIG_MAGIC_V2):
            expected_body = AURA_SIG_BODY_V2_LEN
        elif body.startswith(AURA_SIG_MAGIC_V1):
            expected_body = AURA_SIG_BODY_V1_LEN
        else:
            raise ValueError(f"Unknown aura_sig body magic: {body[:8]!r}")
        if len(body) < expected_body:
            raise ValueError(f"Truncated aura_sig body ({len(body)}B < {expected_body}B)")
        if any(body[expected_body:]):
            raise ValueError("Non-zero trailing padding in aura_sig envelope")
        body = body[:expected_body]

    if len(body) < AURA_SIG_HEADER_LEN:
        raise ValueError(f"Truncated Aura signature header ({len(body)}B)")
    magic, version, alg, secver, flags, covered_len, key_id = struct.unpack_from(AURA_SIG_HEADER_FMT, body, 0)
    header_bytes = body[:AURA_SIG_HEADER_LEN]
    if magic == AURA_SIG_MAGIC_V1:
        if version != 1 or alg != AURA_SIG_ALG_ED25519 or len(body) != AURA_SIG_BODY_V1_LEN:
            raise ValueError("Invalid AURSIG01 header or body length")
        return AuraSigRecord(
            version=version,
            alg=alg,
            security_version=secver,
            flags=flags,
            covered_len=covered_len,
            key_id=key_id,
            header_bytes=header_bytes,
            ed25519_sig=body[AURA_SIG_HEADER_LEN:AURA_SIG_BODY_V1_LEN],
            mldsa65_sig=None,
        )
    if magic == AURA_SIG_MAGIC_V2:
        if version != 2 or alg != AURA_SIG_ALG_HYBRID_MLDSA65 or len(body) != AURA_SIG_BODY_V2_LEN:
            raise ValueError("Invalid AURSIG02 header or body length")
        return AuraSigRecord(
            version=version,
            alg=alg,
            security_version=secver,
            flags=flags,
            covered_len=covered_len,
            key_id=key_id,
            header_bytes=header_bytes,
            ed25519_sig=body[AURA_SIG_HEADER_LEN : AURA_SIG_HEADER_LEN + ED25519_SIG_LEN],
            mldsa65_sig=body[AURA_SIG_HEADER_LEN + ED25519_SIG_LEN : AURA_SIG_BODY_V2_LEN],
        )
    raise ValueError(f"Unsupported Aura signature magic: {magic!r}")


def verify_aura_sig_record(
    record_bytes: bytes,
    covered_bytes_or_sha256: bytes,
    *,
    ed25519_pub: bytes,
    mldsa65_pub: Optional[bytes] = None,
    covered_len: Optional[int] = None,
    require_pq: bool = False,
    min_security_version: int = 0,
    expected_form: Optional[int] = None,
    is_digest: bool = False,
    verifiers: Optional[Mapping[str, SignatureVerifierFn]] = None,
) -> AuraSigRecord:
    """Verify an ``AURSIG01`` (alg=1) or hybrid ``AURSIG02`` (alg=2) record strictly fail-closed."""
    if not _is_strict_int(min_security_version) or min_security_version < 0:
        raise ValueError("min_security_version must be a non-negative integer")
    rec = parse_aura_sig_record(record_bytes)
    if require_pq and not rec.is_pq_hybrid:
        raise ValueError("Classic alg=1 (AURSIG01) signature rejected under require_pq policy")
    if expected_form is not None and (rec.flags & AURA_SIG_FORM_MASK) != expected_form:
        raise ValueError(
            f"Aura signature form mismatch: flags=0x{rec.flags:x}, expected form {expected_form}"
        )

    if is_digest:
        payload_sha256 = bytes(covered_bytes_or_sha256)
        if covered_len is not None and rec.covered_len != covered_len:
            raise ValueError(f"Aura signature covered_len ({rec.covered_len}) != expected ({covered_len})")
    else:
        if rec.covered_len != len(covered_bytes_or_sha256):
            raise ValueError(
                f"Aura signature covered_len ({rec.covered_len}) != payload length ({len(covered_bytes_or_sha256)})"
            )
        payload_sha256 = hashlib.sha256(covered_bytes_or_sha256).digest()

    expected_kid = aura_key_id(ed25519_pub, mldsa65_pub if rec.is_pq_hybrid else None)
    if not hmac.compare_digest(rec.key_id, expected_kid):
        raise ValueError(
            f"Aura signature key_id mismatch: got {rec.key_id.hex()}, expected {expected_kid.hex()}"
        )

    msg = aura_sig_signing_message(rec, payload_sha256)
    custom = {k.lower(): v for k, v in (verifiers or {}).items()}

    ed_pem = pubkey_bytes_to_pem(_ED25519_SPKI_PREFIX + ed25519_pub)
    ed_fn = custom.get("ed25519")
    ed_ok = bool(ed_fn("ed25519", ed_pem, msg, rec.ed25519_sig)) if ed_fn else openssl_verify_signature(
        "ed25519", ed_pem, msg, rec.ed25519_sig
    )
    if not ed_ok:
        raise ValueError("Ed25519 signature verification failed")

    if rec.is_pq_hybrid:
        if mldsa65_pub is None or rec.mldsa65_sig is None:
            raise ValueError("ML-DSA-65 public key and signature required for AURSIG02")
        pq_pem = pubkey_bytes_to_pem(_ML_DSA_65_SPKI_PREFIX + mldsa65_pub)
        pq_fn = custom.get("ml-dsa-65")
        if pq_fn is not None:
            pq_ok = bool(pq_fn("ml-dsa-65", pq_pem, msg, rec.mldsa65_sig))
        else:
            if not openssl_supports_ml_dsa_65():
                raise ValueError(
                    "System OpenSSL lacks ML-DSA-65 support and no custom 'ml-dsa-65' verifier callback was supplied"
                )
            pq_ok = openssl_verify_signature("ml-dsa-65", pq_pem, msg, rec.mldsa65_sig)
        if not pq_ok:
            raise ValueError("ML-DSA-65 signature verification failed")

    if rec.security_version < min_security_version:
        raise ValueError(
            f"Aura signature rollback: security_version ({rec.security_version}) < minimum ({min_security_version})"
        )
    return rec
