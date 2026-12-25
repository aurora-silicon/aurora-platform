#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Standalone offline verifier and DER/ASN.1 parser for SEP Stage 1 attestation.

Zero external Python dependencies (Python 3 stdlib + system ``openssl`` CLI for ECDSA).

Implements:
- Runtime-configured pinned root trust anchors (``--trust-anchors`` / ``trust_anchors``).
  No proprietary root certificate bytes are embedded in source; client-supplied roots are
  NEVER trusted, and verification fails closed if no trust anchors are configured.
- Strict DER/ASN.1 X.509 certificate chain verification with:
  * Explicit leaf expiry policy (``allow_expired_leaf``; Sub CA validity ALWAYS enforced)
  * Explicit critical extension enforcement (including ``1.2.840.113635.100.6.44 == "ucrt"``)
  * Device property extraction (``ECID``, ``CHIP``, ``BORD``)
- IMG4 ``LocalPolicy`` + ``fuos.im4m`` + ``IM4P`` Stage 1 digest chain verification and
  bit-exact ``TBPM`` recomputation (excluding the 8 volatile ``manx`` tags).
- Raw ``oskc2`` / ``oska`` / ``osc`` / ``oa`` ASN.1 response parser (header v0 & v3,
  ``oskBlob``, ``selfBlob``, ``aaBlob``, PKA flags & slots ``[1]..[14]``, context params
  ``[0]..[22]``) enforcing:
  * Strict 4-byte domain separation prefixes (``"ssca"`` for ``oskBlob``, ``"sks "`` for
    ``aaBlob`` / ``selfBlob``)
  * Hardware measurement extraction exclusively from ``oskBlob`` in Header v0
  * Exact ``PKA_DIGEST_SLOT_ORDER`` preimage ordering and curve-selected ECDSA digest
    (``SHA-384`` for P-384, ``SHA-256`` for P-256)
  * Strict bitmask-to-slot bijection, exact fixed slot lengths, and strict little-endian
    PKA flags parsing
  * Header v0 cross-checks (``meta[8]``, ``meta[9]``, ``meta[13]``, ``aaBlob == selfBlob``)
  * Both factory ``dcrt`` and online-BAA ``dcrt`` ECID binding modes
  * Fail-closed ``REJECT_UNCERTIFIED_OSK_CHAIN_BREAK`` if ``TBPM`` + ``nonce`` are not
    cryptographically authenticated by a root-certified device key
  * Caller freshness nonce entropy bounds (16..48 B) and exact 48 B zero-padded slot ``[10]``
- All 5 Stage 1 verification gates and the 2x2 Gate 5 Discrimination Matrix.

Security note on Gate #4 (``non_forgeability``): ``osks`` refusal and tampered-``d``
invariance checks provide strong experimental evidence against the tested attack vectors,
not an exhaustive proof against every possible opaque firmware operation.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import enum
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple, Union


# ---------------------------------------------------------------------------
# 1. Wire-Format Constants & OIDs (Zero Hardcoded Proprietary Root Keys)
# ---------------------------------------------------------------------------

# Standard trust-anchor identifiers referenced by certificate chain checks.
# Concrete SPKIs MUST be supplied at runtime via `trust_anchors` / `--trust-anchors`.
ROOT_ID_SEP = "sep_root_ca"
ROOT_ID_BAA_USER = "baa_user_root_ca"
ROOT_ID_BAA_SYSTEM = "baa_system_root_ca"
ROOT_ID_BAA_SEP_APP = "baa_sep_app_root_ca"

# Exact 8 volatile/per-unit MANP tags excluded when computing TBPM over a LocalPolicy IM4M.
TBPM_MANX_EXCLUDED_TAGS = frozenset(
    {b"BNCH", b"ECID", b"lpnh", b"ronh", b"rpnh", b"snon", b"snuf", b"srvn"}
)

# Standard X.509 / ECDSA / certificate extension OIDs
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_SECP256R1 = "1.2.840.10045.3.1.7"
OID_SECP384R1 = "1.3.132.0.34"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4"
OID_UNSIGNED_SELF_BLOB = "2.5.8"

OID_EXT_KEY_USAGE = "2.5.29.15"
OID_EXT_SKI = "2.5.29.14"
OID_EXT_BASIC_CONSTRAINTS = "2.5.29.19"
OID_EXT_AKI = "2.5.29.35"
OID_EXT_UCRT_SUBCA = "1.2.840.113635.100.6.44"
OID_EXT_IMG4_CONSTRAINTS = "1.2.840.113635.100.6.1.15"
OID_EXT_SCRT_IM4M = "1.2.840.113635.100.6.8"
OID_EXT_DEVICE_PROPS = "1.2.840.113635.100.10.1"
OID_EXT_LOCK_FLAGS = "1.2.840.113635.100.10.2"
OID_EXT_HW_PROPS = "1.2.840.113635.100.8.4"
OID_EXT_KEY_USAGE_ATTR = "1.2.840.113635.100.8.5"
OID_EXT_OS_INFO = "1.2.840.113635.100.8.7"
OID_EXT_PLATFORM = "1.2.840.113635.100.8.12"
OID_EXT_BAA_ATTR = "1.2.840.113635.100.6.17"

KNOWN_CRITICAL_EXTENSIONS = frozenset(
    {
        OID_EXT_KEY_USAGE,
        OID_EXT_BASIC_CONSTRAINTS,
        OID_EXT_UCRT_SUBCA,
    }
)

# PKA header bitmask flags (wire-format little-endian u32 in [0][4:8])
PKA_FLAGS: Dict[int, str] = {
    0x0000_0002: "attestationOnly",
    0x0000_0004: "useCompleteSeed",
    0x0000_0008: "useSealData",
    0x0000_0010: "useECID",
    0x0000_0020: "useGID",
    0x0000_0040: "oskOnly",
    0x0000_0080: "useChipRev",
    0x0000_0100: "sidpOnly",
    0x0000_0200: "useSealDataSEP",
    0x0000_0400: "keepPKAEntropy",
    0x0000_0800: "useSealDataAP",
    0x0000_1000: "useAONSecurity",
    0x0000_2000: "useNonce",
    0x0000_4000: "useECP384",
    0x0000_8000: "useSEPImage4",
    0x0001_0000: "useBoardID",
    0x0002_0000: "useFuseBits",
    0x0004_0000: "useTBMAP",
}

PKA_SLOT_NAMES: Dict[int, str] = {
    1: "slot2_completeSeed",
    2: "slot3_sealData",
    3: "slot5_ecid",
    4: "slot6_chipRev",
    5: "slot4_sealDataSEP",
    6: "slot9_sealDataAP_A",
    7: "slot10_sealDataAP_B",
    8: "slot7_aonSecurity_A",
    9: "slot8_aonSecurity_B",
    10: "slot11_nonce",
    11: "slot12_sepImage4",
    12: "slot13_boardID",
    13: "slot14_fuseBits",
    14: "slot15_useTBMAP",
}

# Canonical wire-format PKA digest preimage slot concatenation order.
# Note: this is NOT DER tag order — [5] precedes [3],[4], and [8],[9] precede [6],[7].
PKA_DIGEST_SLOT_ORDER: Tuple[int, ...] = (0, 1, 2, 5, 3, 4, 8, 9, 6, 7, 10, 11, 12, 13, 14)

# Exact PKA flags bitmask-to-slot bijection (closes delimiter-free concatenation ambiguity).
PKA_FLAG_TO_SLOTS: Dict[int, Tuple[int, ...]] = {
    0x0000_0004: (1,),       # useCompleteSeed -> [1]
    0x0000_0008: (2,),       # useSealData -> [2]
    0x0000_0010: (3,),       # useECID -> [3]
    0x0000_0080: (4,),       # useChipRev -> [4]
    0x0000_0200: (5,),       # useSealDataSEP -> [5]
    0x0000_0800: (6, 7),     # useSealDataAP -> [6], [7]
    0x0000_1000: (8, 9),     # useAONSecurity -> [8], [9]
    0x0000_2000: (10,),      # useNonce -> [10]
    0x0000_8000: (11,),      # useSEPImage4 -> [11]
    0x0001_0000: (12,),      # useBoardID -> [12]
    0x0002_0000: (13,),      # useFuseBits -> [13]
    0x0004_0000: (14,),      # useTBMAP -> [14]
}

KNOWN_PKA_FLAGS_MASK: int = 0
for _fbit in PKA_FLAGS:
    KNOWN_PKA_FLAGS_MASK |= _fbit

# Mandatory PKA flags for oska_dak (skt=9, skg=2) oskBlob:
# useSealData | useECID | oskOnly | useChipRev | useSealDataAP | useAONSecurity | useNonce | useECP384
OSK_REQUIRED_PKA_FLAGS: int = 0x0000_78D8

# Exact fixed byte lengths for all permitted hardware PKA slots.
# Any slot tag not present in this map is rejected fail-closed so no two distinct
# slot partitionings can ever share the same delimiter-free SHA-384/SHA-256 preimage.
PKA_FIXED_SLOT_LENGTHS: Dict[int, int] = {
    2: 52,   # b"sepi" + 48 B
    3: 20,   # u32 BE CHIP + 8 B zero + u64 BE ECID
    4: 1,    # ChipRev
    6: 52,   # b"illb" + 48 B
    7: 52,   # b"tbpm" + 48 B
    8: 4,    # AONSecurity (u32 LE)
    9: 4,    # AONSecurity mask (u32 LE, must be 0xffffffff)
    10: 48,  # caller nonce zero-padded to exact 48 B
    12: 4,   # boardID (u32 LE)
    14: 48,  # useTBMAP (48 B)
}

# Exact 4-byte domain prefixes in [0] pka_header_raw[0:4] (closes P-384 aaBlob-as-oskBlob substitution).
PKA_DOMAIN_PREFIX_OSK: bytes = b"ssca"
PKA_DOMAIN_PREFIX_SKS: bytes = b"sks "

# AONSecurity (slot [8], 4-byte LE u32) bit 27 indicates custom-OS code execution.
AON_SECURITY_CUSTOM_OS_BIT = 27

# Default allowed AONSecurity values for custom-OS Stage 1 attestation (dcrt).
# 0x0800002f: bit 27 (custom-OS) + production security fuses enforced.
DEFAULT_ALLOWED_AON_SECURITY_VALUES = frozenset({0x0800002F})

# Default LocalPolicy / fuos MANP downgrade tags rejected fail-closed unless explicitly permitted.
# Note: `smb0`, `smb1`, `sip2`, and `sip3` appear legitimately on unmodified custom-OS Stage 1
# LocalPolicies (reduced-security custom-OS boot mode) and are therefore not blocked by default;
# callers enforcing stricter full-security policies may supply a tighter `disallowed_manp_tags`.
DEFAULT_DISALLOWED_MANP_TAGS = frozenset(
    {
        "smb2",
        "sip0",
        "sip1",
        "kdlv",
        "auxp",
        "auxk",
        "uamf",
        "AMNM",
        "iuob",
        "iuou",
        "apmv",
        "rpro",
        "hrst",
    }
)

# Default allowed Image4 Security Domain (SDOM) values (1 = Darwin / silicon production domain).
DEFAULT_ALLOWED_SDOM_VALUES = frozenset({1})

# Typed IMG4 4CC value / certificate constraint representation inside 1.2.840.113635.100.6.1.15.
@dataclass(frozen=True)
class Img4Constraint:
    """Typed ASN.1 value or predicate inside IMG4 4CC dictionaries / 1.2.840.113635.100.6.1.15.

    ``kind`` is one of ``"REQUIRED"`` ([0] EXPLICIT NULL), ``"FORBIDDEN"`` ([1] EXPLICIT NULL),
    ``"INT"``, ``"BOOL"``, ``"OCTETS"``, ``"STR"``, or (in IM4M payloads only) ``"RAW"``.
    """

    kind: str
    value: Any = None

    def to_legacy(self) -> Any:
        if self.kind == "REQUIRED":
            return "a0020500"
        if self.kind == "FORBIDDEN":
            return "a1020500"
        if self.kind in ("OCTETS", "RAW"):
            return self.value.hex()
        return self.value


IMG4_CONSTRAINT_REQUIRED = Img4Constraint("REQUIRED", None)
IMG4_CONSTRAINT_FORBIDDEN = Img4Constraint("FORBIDDEN", None)

# Volatile non-ECID manx nonce tags whose concrete default pin in a factory dcrt's 6.1.15
# (e.g. factory default rpnh = 00*48) differs from the live OIC-signed LocalPolicy nonce hash.
# ECID and all REQUIRED/FORBIDDEN predicates are ALWAYS enforced even on factory dcrt leaves;
# on OIC chains in verify_im4m(), ALL tags (including volatile manx tags) are enforced verbatim.
DCRT_VOLATILE_MANX_NONCE_TAGS = frozenset({"rpnh", "lpnh", "ronh", "BNCH", "snon", "snuf", "srvn"})

# Binary digest 4CC tags in IM4M/IM4P that MUST be encoded as primitive OCTET STRING (0x04).
IM4M_OCTET_DIGEST_TAGS = frozenset({"coih", "DGST"})

# Certificate role attribute constants in extension 1.2.840.113635.100.8.5
CERT_PURPOSE_OIK = 3
CERT_PURPOSE_DAK = 4

# Strict UTC ISO-8601 timestamp format for CLI --now parsing
_STRICT_UTC_Z_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


def _ct_eq_str(a: str, b: str) -> bool:
    """Constant-time string comparison safe on arbitrary Unicode/non-ASCII strings."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {val!r} is not permitted")


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_aware_datetime(dt: datetime.datetime, label: str = "now") -> datetime.datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"{label} must be a timezone-aware datetime (UTC)")
    return dt.astimezone(datetime.timezone.utc)


def _parse_cli_utc_now(raw: str) -> datetime.datetime:
    if not _STRICT_UTC_Z_RE.fullmatch(raw):
        raise ValueError(f"Expected strict UTC timestamp YYYY-MM-DDTHH:MM:SSZ, got {raw!r}")
    return datetime.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)

# Minimum/maximum caller freshness nonce entropy bounds (bytes).
NONCE_MIN_LEN = 16
NONCE_MAX_LEN = 48

ATTEST_PARAM_TAGS: Dict[int, str] = {
    0: "img4m",
    1: "nonce",
    2: "identity",
    3: "keyACL",
    4: "keyClass",
    5: "keyClient",
    6: "keyType",
    7: "keyOptions",
    8: "sealDataA",
    9: "sealDataB",
    10: "purpose",
    11: "sealedHashes",
    12: "asmf",
    13: "aaPubDigest",
    14: "osType",
    15: "restrictedExecutionModeState",
    16: "developerModeState",
    17: "ephemeralDataModeState",
    18: "boardID",
    20: "keyAccessDomain",
    22: "remoteSessionVersion",
}

ATTEST_PURPOSES: Dict[int, str] = {
    1: "sik",
    2: "uik",
    3: "oik",
    4: "dak",
    5: "cik",
    6: "cs",
    7: "haven",
    8: "asmf",
    9: "ltk",
    10: "anonymous",
    11: "bak",
    12: "gbak",
    13: "sdak",
    14: "exi",
    15: "dcik",
    16: "aik",
    17: "pbik",
    18: "sek",
}

ATTEST_OS_TYPES: Dict[int, str] = {
    0: "none",
    1: "ios",
    2: "watchos",
    3: "macos",
    4: "bridgeos",
    5: "tvos",
    6: "visionos",
    7: "rtkit",
}


# ---------------------------------------------------------------------------
# 2. Verdicts & Errors
# ---------------------------------------------------------------------------


class DerError(ValueError):
    """Malformed DER/ASN.1 structure."""


class Verdict(str, enum.Enum):
    ACCEPT = "ACCEPT"
    REJECT_UNAPPROVED_STAGE1 = "REJECT_UNAPPROVED_STAGE1"
    REJECT_LOCAL_POLICY_INVALID = "REJECT_LOCAL_POLICY_INVALID"
    REJECT_TBPM_MISMATCH = "REJECT_TBPM_MISMATCH"
    REJECT_NONCE_MISMATCH = "REJECT_NONCE_MISMATCH"
    REJECT_UNTRUSTED_CERT_CHAIN = "REJECT_UNTRUSTED_CERT_CHAIN"
    REJECT_DEVICE_BINDING_MISMATCH = "REJECT_DEVICE_BINDING_MISMATCH"
    REJECT_UNCERTIFIED_OSK_CHAIN_BREAK = "REJECT_UNCERTIFIED_OSK_CHAIN_BREAK"
    REJECT_SIGNATURE_INVALID = "REJECT_SIGNATURE_INVALID"
    REJECT_ORACLE_FORGEABLE = "REJECT_ORACLE_FORGEABLE"
    REJECT_CSR_INVALID = "REJECT_CSR_INVALID"
    REJECT_CSR_UNLOCKED = "REJECT_CSR_UNLOCKED"
    REJECT_CSR_EVENT_LOG_MISMATCH = "REJECT_CSR_EVENT_LOG_MISMATCH"
    REJECT_PARSE_ERROR = "REJECT_PARSE_ERROR"


# ---------------------------------------------------------------------------
# 3. Strict Pure-Python DER / ASN.1 Parser & Encoder
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Asn1Node:
    tag_class: int  # 0=UNIVERSAL, 1=APPLICATION, 2=CONTEXT, 3=PRIVATE
    constructed: bool
    tag: int
    raw: bytes  # full TLV bytes
    value: bytes  # content octets only

    def children(self) -> List["Asn1Node"]:
        if not self.constructed:
            raise DerError("Cannot iterate children of primitive ASN.1 node")
        return parse_der_sequence_body(self.value)

    def as_int(self) -> int:
        if not self.value:
            raise DerError("Empty INTEGER")
        if len(self.value) > 1:
            if self.value[0] == 0x00 and (self.value[1] & 0x80) == 0:
                raise DerError("Non-minimal DER INTEGER (redundant leading 0x00)")
            if self.value[0] == 0xFF and (self.value[1] & 0x80) != 0:
                raise DerError("Non-minimal DER INTEGER (redundant leading 0xff)")
        return int.from_bytes(self.value, "big", signed=True)

    def as_uint(self) -> int:
        v = self.as_int()
        if v < 0:
            raise DerError(f"Expected non-negative INTEGER, got {v}")
        return v

    def as_bool(self) -> bool:
        if len(self.value) != 1 or self.value[0] not in (0x00, 0xFF):
            raise DerError(f"Non-canonical DER BOOLEAN value: {self.value.hex()}")
        return self.value[0] == 0xFF

    def as_oid(self) -> str:
        if not self.value:
            raise DerError("Empty OID")
        subids: List[int] = []
        pos = 0
        n = len(self.value)
        while pos < n:
            if self.value[pos] == 0x80:
                raise DerError("Non-minimal DER OID base-128 subidentifier (leading 0x80)")
            val = 0
            count = 0
            while True:
                if pos >= n:
                    raise DerError("Truncated OID arc")
                b = self.value[pos]
                pos += 1
                count += 1
                if count > 16:
                    raise DerError("OID subidentifier too large")
                val = (val << 7) | (b & 0x7F)
                if not (b & 0x80):
                    break
            subids.append(val)
        first = subids[0]
        if first < 80:
            parts = [first // 40, first % 40] + subids[1:]
        else:
            parts = [2, first - 80] + subids[1:]
        return ".".join(str(p) for p in parts)

    def as_bit_string_with_unused(self) -> Tuple[bytes, int]:
        if not self.value:
            raise DerError("Empty BIT STRING")
        unused = self.value[0]
        if unused > 7:
            raise DerError(f"Invalid BIT STRING unused bits count: {unused}")
        payload = self.value[1:]
        if not payload and unused != 0:
            raise DerError("Empty BIT STRING with non-zero unused bits")
        if unused > 0 and (payload[-1] & ((1 << unused) - 1)) != 0:
            raise DerError("Non-canonical DER BIT STRING with non-zero trailing unused bits")
        return payload, unused

    def as_bit_string(self) -> bytes:
        payload, unused = self.as_bit_string_with_unused()
        if unused != 0:
            raise DerError("Unsupported BIT STRING with non-zero unused bits")
        return payload

    def as_str(self) -> str:
        return self.value.decode("utf-8", errors="strict")


def parse_der_at(buf: bytes, pos: int = 0) -> Tuple[Asn1Node, int]:
    n = len(buf)
    if pos >= n:
        raise DerError("Unexpected EOF reading ASN.1 tag")
    start = pos
    b0 = buf[pos]
    pos += 1
    tag_class = (b0 >> 6) & 0x03
    constructed = bool(b0 & 0x20)
    tag = b0 & 0x1F
    if tag == 0x1F:
        tag = 0
        count = 0
        while True:
            if pos >= n:
                raise DerError("Truncated high-tag-number ASN.1 tag")
            b = buf[pos]
            pos += 1
            count += 1
            if count == 1 and (b & 0x7F) == 0:
                raise DerError("Non-minimal DER high-tag encoding (leading zero)")
            if count > 8:
                raise DerError("ASN.1 tag too large")
            tag = (tag << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
        if tag < 0x1F:
            raise DerError(f"Non-minimal DER high-tag number ({tag} < 31)")
    if pos >= n:
        raise DerError("Unexpected EOF reading ASN.1 length")
    lb = buf[pos]
    pos += 1
    if lb < 0x80:
        length = lb
    elif lb == 0x80:
        raise DerError("Indefinite-length BER not permitted in strict DER")
    else:
        num_octets = lb & 0x7F
        if num_octets > 4 or pos + num_octets > n:
            raise DerError("Invalid DER length octets")
        if buf[pos] == 0x00:
            raise DerError("Non-minimal DER length encoding (leading zero)")
        length = int.from_bytes(buf[pos : pos + num_octets], "big")
        if length < 0x80:
            raise DerError(f"Non-minimal DER length encoding (long form for length {length} < 128)")
        pos += num_octets
    val_end = pos + length
    if val_end > n:
        raise DerError(f"ASN.1 length {length} exceeds buffer ({n - pos} remaining)")
    return Asn1Node(tag_class, constructed, tag, buf[start:val_end], buf[pos:val_end]), val_end


def parse_der(buf: bytes) -> Asn1Node:
    node, end = parse_der_at(buf, 0)
    if end != len(buf):
        raise DerError(f"Trailing {len(buf) - end} bytes after DER element")
    return node


def parse_der_sequence_body(body: bytes) -> List[Asn1Node]:
    out: List[Asn1Node] = []
    pos = 0
    while pos < len(body):
        node, pos = parse_der_at(body, pos)
        out.append(node)
    return out


def encode_der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    n = (length.bit_length() + 7) // 8
    return bytes([0x80 | n]) + length.to_bytes(n, "big")


def encode_der_tlv(tag_class: int, constructed: bool, tag: int, value: bytes) -> bytes:
    first = (tag_class << 6) | (0x20 if constructed else 0)
    if tag < 0x1F:
        tag_bytes = bytes([first | tag])
    else:
        chunks = []
        t = tag
        while t:
            chunks.append(t & 0x7F)
            t >>= 7
        chunks.reverse()
        enc = bytes([c | 0x80 for c in chunks[:-1]] + [chunks[-1]])
        tag_bytes = bytes([first | 0x1F]) + enc
    return tag_bytes + encode_der_length(len(value)) + value


def encode_der_int(v: int) -> bytes:
    if v == 0:
        raw = b"\x00"
    elif v > 0:
        n = (v.bit_length() + 7) // 8
        raw = v.to_bytes(n, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    else:
        n = (v.bit_length() + 8) // 8
        raw = v.to_bytes(n, "big", signed=True)
    return encode_der_tlv(0, False, 0x02, raw)


def _encode_oid_subid(v: int) -> bytes:
    if v < 0:
        raise DerError(f"Negative OID arc: {v}")
    if v == 0:
        return b"\x00"
    chunks = []
    while v:
        chunks.append(v & 0x7F)
        v >>= 7
    chunks.reverse()
    return bytes([c | 0x80 for c in chunks[:-1]] + [chunks[-1]])


def encode_der_oid(oid: str) -> bytes:
    try:
        parts = [int(x) for x in oid.split(".")]
    except ValueError as e:
        raise DerError(f"Invalid OID: {oid}") from e
    if len(parts) < 2:
        raise DerError(f"Invalid OID: {oid}")
    if parts[0] not in (0, 1, 2):
        raise DerError(f"Invalid OID root arc: {oid}")
    if parts[0] < 2 and not (0 <= parts[1] < 40):
        raise DerError(f"Invalid OID second arc for root {parts[0]}: {oid}")
    if parts[1] < 0:
        raise DerError(f"Negative OID second arc: {oid}")
    out = bytearray(_encode_oid_subid(parts[0] * 40 + parts[1]))
    for p in parts[2:]:
        out.extend(_encode_oid_subid(p))
    return encode_der_tlv(0, False, 0x06, bytes(out))


# ---------------------------------------------------------------------------
# 4. ECDSA Signature Verification via System OpenSSL (Zero Python Crypto Deps)
# ---------------------------------------------------------------------------


def spki_der_to_pem(spki_der: bytes) -> bytes:
    b64 = base64.encodebytes(spki_der)
    return b"-----BEGIN PUBLIC KEY-----\n" + b64 + b"-----END PUBLIC KEY-----\n"


def spki_ec_point(spki_der: bytes) -> Tuple[str, bytes]:
    """Return (curve_oid, raw_uncompressed_point) from a DER SubjectPublicKeyInfo.

    Strictly restricts curves to {secp256r1, secp384r1} and validates uncompressed point format.
    """
    seq = parse_der(spki_der)
    if seq.tag_class != 0 or not seq.constructed or seq.tag != 0x10:
        raise DerError("SPKI is not a SEQUENCE")
    ch = seq.children()
    if len(ch) != 2:
        raise DerError("SPKI must have 2 elements")
    if ch[0].tag_class != 0 or not ch[0].constructed or ch[0].tag != 0x10:
        raise DerError("SPKI AlgorithmIdentifier must be a SEQUENCE")
    alg_ch = ch[0].children()
    if len(alg_ch) != 2:
        raise DerError("SPKI AlgorithmIdentifier must have exactly 2 elements")
    if alg_ch[0].tag_class != 0 or alg_ch[0].constructed or alg_ch[0].tag != 0x06:
        raise DerError("SPKI algorithm OID must be a primitive OID")
    if alg_ch[0].as_oid() != OID_EC_PUBLIC_KEY:
        raise DerError("SPKI is not ecPublicKey")
    # Curve OID may be direct OID or [0] EXPLICIT OID (in attest blobs)
    curve_node = alg_ch[1]
    if curve_node.tag_class == 2 and curve_node.constructed and curve_node.tag == 0:
        curve_children = curve_node.children()
        if len(curve_children) != 1:
            raise DerError("SPKI [0] curve wrapper must contain exactly 1 OID")
        curve_node = curve_children[0]
    if curve_node.tag_class != 0 or curve_node.constructed or curve_node.tag != 0x06:
        raise DerError("SPKI curve parameter must be a primitive OID")
    curve_oid = curve_node.as_oid()
    if curve_oid == OID_SECP384R1:
        expected_len = 97
    elif curve_oid == OID_SECP256R1:
        expected_len = 65
    else:
        raise DerError(f"Unsupported EC curve OID in SPKI: {curve_oid}")
    if ch[1].tag_class != 0 or ch[1].constructed or ch[1].tag != 0x03:
        raise DerError("SPKI subjectPublicKey must be a primitive BIT STRING")
    point = ch[1].as_bit_string()
    if len(point) != expected_len or point[0] != 0x04:
        raise DerError(
            f"Expected uncompressed EC point of length {expected_len} starting with 0x04, "
            f"got len={len(point)} prefix={point[:1].hex()}"
        )
    return curve_oid, point


def normalize_spki_der(spki_der: bytes) -> bytes:
    """Normalize attest-blob SPKI (which may wrap curve OID in [0]) to standard X.509 SPKI."""
    curve_oid, point = spki_ec_point(spki_der)
    alg = encode_der_tlv(
        0,
        True,
        0x10,
        encode_der_oid(OID_EC_PUBLIC_KEY) + encode_der_oid(curve_oid),
    )
    bitstr = encode_der_tlv(0, False, 0x03, b"\x00" + point)
    return encode_der_tlv(0, True, 0x10, alg + bitstr)


def spki_skid(spki_der: bytes) -> str:
    _, point = spki_ec_point(spki_der)
    return hashlib.sha1(point).hexdigest()


def spki_sha256(spki_der: bytes) -> str:
    return hashlib.sha256(normalize_spki_der(spki_der)).hexdigest()


def sig_alg_hash_name(sig_alg_oid: str, curve_oid: Optional[str] = None) -> str:
    """Map an ECDSA signature algorithm OID strictly to its hash algorithm name.

    Fails closed (raises ``DerError``) on unknown or weak OIDs such as SHA-1.
    """
    _ = curve_oid  # Signature OID must explicitly name a strong SHA-2 hash; never infer.
    if sig_alg_oid == OID_ECDSA_SHA256:
        return "sha256"
    if sig_alg_oid == OID_ECDSA_SHA384:
        return "sha384"
    if sig_alg_oid == OID_ECDSA_SHA512:
        return "sha512"
    raise DerError(f"Unsupported or weak signature algorithm OID: {sig_alg_oid}")


def expected_ecdsa_sig_alg_oid_for_curve(curve_oid: str) -> str:
    """Return the required ECDSA signature algorithm OID for a signer curve."""
    if curve_oid == OID_SECP384R1:
        return OID_ECDSA_SHA384
    if curve_oid == OID_SECP256R1:
        return OID_ECDSA_SHA256
    raise DerError(f"Unsupported EC curve OID for signature algorithm pinning: {curve_oid}")


def validate_canonical_ecdsa_sig_der(
    sig_der: bytes, *, max_coord_bytes: Optional[int] = None
) -> bool:
    """Validate that ``sig_der`` is a canonical DER ECDSA ``SEQUENCE { INTEGER r, INTEGER s }``.

    Rejects trailing bytes, non-minimal DER lengths/integers, non-positive r/s,
    and coordinates exceeding ``max_coord_bytes`` when specified.
    """
    try:
        seq = parse_der(sig_der)
        if seq.tag_class != 0 or not seq.constructed or seq.tag != 0x10:
            return False
        ch = seq.children()
        if len(ch) != 2:
            return False
        for coord in ch:
            if coord.tag_class != 0 or coord.constructed or coord.tag != 0x02:
                return False
            val = coord.as_int()
            if val <= 0:
                return False
            if max_coord_bytes is not None and val.bit_length() > max_coord_bytes * 8:
                return False
        return True
    except DerError:
        return False


def openssl_ecdsa_verify(
    spki_der: bytes, data: bytes, sig_der: bytes, hash_name: str = "sha256"
) -> bool:
    """Verify an ECDSA signature using system OpenSSL CLI against normalized SPKI."""
    if hash_name not in ("sha256", "sha384", "sha512"):
        return False
    try:
        curve_oid, _ = spki_ec_point(spki_der)
        max_coord = 48 if curve_oid == OID_SECP384R1 else 32
        if not validate_canonical_ecdsa_sig_der(sig_der, max_coord_bytes=max_coord):
            return False
        pem = spki_der_to_pem(normalize_spki_der(spki_der))
    except DerError:
        return False

    with tempfile.TemporaryDirectory(prefix="sep-verify-") as td:
        pub_path = os.path.join(td, "pub.pem")
        sig_path = os.path.join(td, "sig.der")
        with open(pub_path, "wb") as f:
            f.write(pem)
        with open(sig_path, "wb") as f:
            f.write(sig_der)
        try:
            proc = subprocess.run(
                ["openssl", "dgst", f"-{hash_name}", "-verify", pub_path, "-signature", sig_path],
                input=data,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        except OSError:
            return False
        return proc.returncode == 0


# ---------------------------------------------------------------------------
# 5. Runtime Trust-Anchor Loader (SPKI PEM/DER Directory or JSON Bundle)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustAnchor:
    """Pinned root CA public key loaded from operator-controlled config/disk."""

    root_id: str
    spki_der: bytes
    skid: str
    name: str = ""


TrustAnchorSource = Union[Path, str, Mapping[str, Any]]


def _decode_pem_block(raw: bytes, label: bytes) -> Optional[bytes]:
    pattern = (
        rb"-----BEGIN "
        + re.escape(label)
        + rb"-----(.*?)-----END "
        + re.escape(label)
        + rb"-----"
    )
    m = re.search(pattern, raw, re.DOTALL)
    if not m:
        return None
    body = b"".join(m.group(1).split())
    return base64.b64decode(body) if body else None


def _extract_spki_from_bytes(raw: bytes) -> bytes:
    """Extract normalized DER SubjectPublicKeyInfo from PEM/DER SPKI or X.509 certificate."""
    pub_der = _decode_pem_block(raw, b"PUBLIC KEY")
    if pub_der is not None:
        return normalize_spki_der(pub_der)
    cert_der = _decode_pem_block(raw, b"CERTIFICATE")
    if cert_der is not None:
        return normalize_spki_der(parse_x509(cert_der).spki_der)
    # Try raw DER SPKI first, then raw DER X.509 certificate
    try:
        return normalize_spki_der(raw)
    except DerError:
        return normalize_spki_der(parse_x509(raw).spki_der)


def _coerce_anchor(root_id: str, entry: Any, base_dir: Optional[Path] = None) -> TrustAnchor:
    if isinstance(entry, TrustAnchor):
        norm = normalize_spki_der(entry.spki_der)
        computed = spki_skid(norm)
        if entry.skid and not _ct_eq_str(entry.skid.lower(), computed):
            raise ValueError(f"Trust anchor {root_id!r} SKID mismatch: {entry.skid} != {computed}")
        return TrustAnchor(root_id=root_id, spki_der=norm, skid=computed, name=entry.name)

    if isinstance(entry, (bytes, bytearray)):
        norm = _extract_spki_from_bytes(bytes(entry))
        return TrustAnchor(root_id=root_id, spki_der=norm, skid=spki_skid(norm))

    if isinstance(entry, (Path, str)):
        p = Path(entry)
        if base_dir is not None and not p.is_absolute():
            p = base_dir / p
        norm = _extract_spki_from_bytes(p.read_bytes())
        return TrustAnchor(root_id=root_id, spki_der=norm, skid=spki_skid(norm))

    if not isinstance(entry, Mapping):
        raise TypeError(f"Unsupported trust anchor definition for {root_id!r}: {type(entry).__name__}")

    name = str(entry.get("name", ""))
    spki_der: Optional[bytes] = None
    if "spki_der" in entry and entry["spki_der"] is not None:
        raw_val = entry["spki_der"]
        spki_der = bytes(raw_val) if isinstance(raw_val, (bytes, bytearray)) else bytes.fromhex(str(raw_val))
        spki_der = normalize_spki_der(spki_der)
    elif "spki_der_hex" in entry:
        spki_der = normalize_spki_der(bytes.fromhex(str(entry["spki_der_hex"])))
    elif "spki_der_b64" in entry:
        spki_der = normalize_spki_der(base64.b64decode(str(entry["spki_der_b64"]), validate=True))
    elif "spki_pem" in entry:
        spki_der = _extract_spki_from_bytes(str(entry["spki_pem"]).encode("ascii"))
    elif "cert_pem" in entry:
        spki_der = _extract_spki_from_bytes(str(entry["cert_pem"]).encode("ascii"))
    elif "cert_der_b64" in entry:
        spki_der = _extract_spki_from_bytes(base64.b64decode(str(entry["cert_der_b64"]), validate=True))
    elif "cert_der_hex" in entry:
        spki_der = _extract_spki_from_bytes(bytes.fromhex(str(entry["cert_der_hex"])))
    elif "path" in entry:
        p = Path(str(entry["path"]))
        if base_dir is not None and not p.is_absolute():
            p = base_dir / p
        spki_der = _extract_spki_from_bytes(p.read_bytes())
    else:
        raise ValueError(
            f"Trust anchor {root_id!r} must provide one of spki_der, spki_der_hex, spki_der_b64, "
            "spki_pem, cert_pem, cert_der_b64, cert_der_hex, or path"
        )

    computed_skid = spki_skid(spki_der)
    declared_skid = entry.get("skid")
    if declared_skid is not None and not _ct_eq_str(str(declared_skid).lower(), computed_skid):
        raise ValueError(
            f"Trust anchor {root_id!r} SKID mismatch: declared {declared_skid!r} != computed {computed_skid!r}"
        )
    return TrustAnchor(root_id=root_id, spki_der=spki_der, skid=computed_skid, name=name)


def load_trust_anchors(source: TrustAnchorSource) -> Dict[str, TrustAnchor]:
    """Load pinned root trust anchors from a mapping, JSON bundle file, or directory.

    Supported formats:
    - Python mapping ``{root_id: TrustAnchor | bytes | Path | dict}`` (or ``{"roots": {...}}``)
    - JSON bundle file ``{"roots": {"baa_user_root_ca": {"spki_pem": ... | "path": ...}}}``
    - Directory containing ``trust-anchors.json`` and/or ``<root_id>.pem`` / ``<root_id>.der``
      SPKI or X.509 certificate files.
    """
    anchors: Dict[str, TrustAnchor] = {}

    if isinstance(source, Mapping):
        table = source["roots"] if "roots" in source and isinstance(source["roots"], Mapping) else source
        for rid, entry in table.items():
            anchors[str(rid)] = _coerce_anchor(str(rid), entry)
        return anchors

    path = Path(source)
    if not path.exists():
        raise FileNotFoundError(f"Trust anchor path does not exist: {path}")

    if path.is_file():
        if path.suffix.lower() == ".json":
            data = json.loads(
                path.read_text(encoding="utf-8"),
                object_pairs_hook=_reject_duplicate_json_keys,
                parse_constant=_reject_json_constant,
            )
            if not isinstance(data, dict):
                raise ValueError(f"Trust anchor JSON must be an object: {path}")
            table = data["roots"] if "roots" in data and isinstance(data["roots"], dict) else data
            for rid, entry in table.items():
                anchors[str(rid)] = _coerce_anchor(str(rid), entry, base_dir=path.parent)
            return anchors
        anchors[path.stem] = _coerce_anchor(path.stem, path)
        return anchors

    if path.is_dir():
        bundle = path / "trust-anchors.json"
        if bundle.is_file():
            anchors.update(load_trust_anchors(bundle))
        for child in sorted(path.iterdir()):
            if child.is_file() and child.suffix.lower() in (".pem", ".der"):
                anchors[child.stem] = _coerce_anchor(child.stem, child)
        return anchors

    raise ValueError(f"Unsupported trust anchor path: {path}")


def _resolve_trust_anchors(
    trust_anchors: Optional[TrustAnchorSource],
) -> Tuple[Optional[Dict[str, TrustAnchor]], Optional[str]]:
    if trust_anchors is None:
        return None, "No trust anchors configured; pass trust_anchors / --trust-anchors"
    try:
        resolved = load_trust_anchors(trust_anchors)
    except (OSError, ValueError, TypeError, DerError, json.JSONDecodeError) as e:
        return None, f"Failed to load trust anchors: {e}"
    if not resolved:
        return None, "Configured trust anchor store is empty"
    return resolved, None


# ---------------------------------------------------------------------------
# 6. X.509 Certificate Parser & Strict Offline Chain Validator
# ---------------------------------------------------------------------------


@dataclass
class X509Extension:
    oid: str
    critical: bool
    value: bytes


@dataclass
class X509Cert:
    raw_der: bytes
    tbs_der: bytes
    sig_alg_oid: str
    sig_der: bytes
    serial: int
    issuer_der: bytes
    issuer_dn: Dict[str, str]
    subject_der: bytes
    subject_dn: Dict[str, str]
    not_before: datetime.datetime
    not_after: datetime.datetime
    spki_der: bytes
    curve_oid: str
    extensions: Dict[str, X509Extension]
    is_ca: bool
    path_len: Optional[int]
    key_cert_sign: bool
    ski: Optional[str]
    aki: Optional[str]
    device_props: Dict[str, Any] = field(default_factory=dict)
    img4_constraints: Dict[str, Any] = field(default_factory=dict)
    img4_obj_constraints: Dict[str, Any] = field(default_factory=dict)
    img4_manp_typed: Dict[str, Img4Constraint] = field(default_factory=dict)
    img4_obj_typed: Dict[str, Img4Constraint] = field(default_factory=dict)
    key_usage_attrs: Dict[int, Any] = field(default_factory=dict)
    platform_attrs: Dict[int, Any] = field(default_factory=dict)


def _parse_x509_time(node: Asn1Node) -> datetime.datetime:
    try:
        s = node.value.decode("ascii")
    except UnicodeDecodeError as e:
        raise DerError(f"Non-ASCII X.509 time value: {e}") from e
    if node.tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
        if len(s) != 13 or not s.endswith("Z") or not s[:12].isdigit():
            raise DerError(f"Invalid UTCTime format: {s!r}")
        yy = int(s[0:2])
        year = 1900 + yy if yy >= 50 else 2000 + yy
        try:
            return datetime.datetime(
                year,
                int(s[2:4]),
                int(s[4:6]),
                int(s[6:8]),
                int(s[8:10]),
                int(s[10:12]),
                tzinfo=datetime.timezone.utc,
            )
        except ValueError as e:
            raise DerError(f"Invalid UTCTime value {s!r}: {e}") from e
    if node.tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
        if len(s) != 15 or not s.endswith("Z") or not s[:14].isdigit():
            raise DerError(f"Invalid GeneralizedTime format: {s!r}")
        try:
            return datetime.datetime(
                int(s[0:4]),
                int(s[4:6]),
                int(s[6:8]),
                int(s[8:10]),
                int(s[10:12]),
                int(s[12:14]),
                tzinfo=datetime.timezone.utc,
            )
        except ValueError as e:
            raise DerError(f"Invalid GeneralizedTime value {s!r}: {e}") from e
    raise DerError(f"Unsupported X.509 time tag {node.tag:#x}")


_DN_OID_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
}


def _parse_dn(node: Asn1Node) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for rdn in node.children():
        for atv in rdn.children():
            ch = atv.children()
            if len(ch) == 2:
                oid = ch[0].as_oid()
                name = _DN_OID_NAMES.get(oid, oid)
                out[name] = ch[1].value.decode("utf-8", errors="replace")
    return out


def _decode_4cc_typed_dict(
    set_node: Asn1Node,
    *,
    allow_predicates: bool = False,
    require_octet_digests: bool = False,
) -> Dict[str, Img4Constraint]:
    """Decode IMG4-style 4CC SET of [PRIVATE 4CC] -> SEQUENCE { IA5String(4CC), value } into typed values."""
    if set_node.tag_class != 0 or not set_node.constructed or set_node.tag != 0x11:
        raise DerError("Expected constructed SET for IMG4 4CC dictionary")
    props: Dict[str, Img4Constraint] = {}
    for entry in set_node.children():
        if entry.tag_class != 3 or not entry.constructed:
            raise DerError(
                f"Expected constructed PRIVATE 4CC tag in IMG4 dictionary, got class={entry.tag_class} tag={entry.tag}"
            )
        try:
            tag_4cc = entry.tag.to_bytes(4, "big")
        except OverflowError as e:
            raise DerError(f"IMG4 PRIVATE tag out of 4-byte range: {entry.tag}") from e
        try:
            key = tag_4cc.decode("ascii", errors="strict")
        except UnicodeDecodeError as e:
            raise DerError(f"Non-ASCII IMG4 4CC tag bytes: {tag_4cc!r}") from e
        if key in props:
            raise DerError(f"Duplicate 4CC property tag {key!r} in IMG4 dictionary")
        inner = entry.children()
        if len(inner) != 1 or inner[0].tag_class != 0 or not inner[0].constructed or inner[0].tag != 0x10:
            raise DerError(f"Malformed 4CC entry {key!r}: expected single inner SEQUENCE")
        seq_ch = inner[0].children()
        if len(seq_ch) != 2:
            raise DerError(f"Malformed 4CC entry {key!r}: expected 2 SEQUENCE elements, got {len(seq_ch)}")
        if seq_ch[0].tag_class != 0 or seq_ch[0].constructed or seq_ch[0].tag != 0x16:
            raise DerError(f"Malformed 4CC entry {key!r}: tag name must be primitive IA5String")
        if seq_ch[0].value != tag_4cc:
            raise DerError(f"4CC tag mismatch: outer {tag_4cc!r} != inner {seq_ch[0].value!r}")
        val = seq_ch[1]
        if require_octet_digests and key in IM4M_OCTET_DIGEST_TAGS:
            if val.tag_class != 0 or val.constructed or val.tag != 0x04:
                raise DerError(f"IMG4 digest tag {key!r} must be primitive OCTET STRING (0x04)")
        if val.tag_class == 0 and not val.constructed and val.tag == 0x02:
            props[key] = Img4Constraint("INT", val.as_int())
        elif val.tag_class == 0 and not val.constructed and val.tag == 0x01:
            props[key] = Img4Constraint("BOOL", val.as_bool())
        elif val.tag_class == 0 and not val.constructed and val.tag == 0x04:
            props[key] = Img4Constraint("OCTETS", val.value)
        elif val.tag_class == 0 and not val.constructed and val.tag in (0x16, 0x13):
            try:
                text = val.value.decode("ascii", errors="strict")
            except UnicodeDecodeError as e:
                raise DerError(f"Malformed ASCII string in IMG4 property {key!r}") from e
            props[key] = Img4Constraint("STR", text)
        elif val.tag_class == 0 and not val.constructed and val.tag == 0x0C:
            try:
                text = val.value.decode("utf-8", errors="strict")
            except UnicodeDecodeError as e:
                raise DerError(f"Malformed UTF-8 string in IMG4 property {key!r}") from e
            props[key] = Img4Constraint("STR", text)
        elif allow_predicates and val.tag_class == 2 and val.constructed and val.tag in (0, 1):
            pred_ch = val.children()
            if (
                len(pred_ch) != 1
                or pred_ch[0].tag_class != 0
                or pred_ch[0].constructed
                or pred_ch[0].tag != 0x05
                or pred_ch[0].value != b""
            ):
                raise DerError(
                    f"Malformed IMG4 constraint predicate [{val.tag}] on {key!r}: expected EXPLICIT NULL"
                )
            props[key] = IMG4_CONSTRAINT_REQUIRED if val.tag == 0 else IMG4_CONSTRAINT_FORBIDDEN
        elif allow_predicates:
            raise DerError(
                f"Unrecognized ASN.1 value/predicate in IMG4 constraint {key!r}: "
                f"class={val.tag_class} constructed={val.constructed} tag={val.tag}"
            )
        else:
            props[key] = Img4Constraint("RAW", val.raw)
    return props


def _decode_4cc_dict(set_node: Asn1Node, *, require_octet_digests: bool = False) -> Dict[str, Any]:
    """Decode IMG4-style 4CC SET into legacy JSON-friendly Python values."""
    typed = _decode_4cc_typed_dict(
        set_node,
        allow_predicates=False,
        require_octet_digests=require_octet_digests,
    )
    return {k: v.to_legacy() for k, v in typed.items()}


def _decode_context_tagged_attrs(ext_val: bytes, ext_name: str) -> Dict[int, Any]:
    """Decode SEQUENCE of [tag] EXPLICIT <primitive> certificate attribute extensions (8.5 / 8.12)."""
    root = parse_der(ext_val)
    if root.tag_class != 0 or not root.constructed or root.tag != 0x10:
        raise DerError(f"Extension {ext_name} must be a DER SEQUENCE")
    attrs: Dict[int, Any] = {}
    for ch in root.children():
        if ch.tag_class != 2:
            raise DerError(f"Extension {ext_name} contains non-context entry (class={ch.tag_class})")
        if ch.tag in attrs:
            raise DerError(f"Extension {ext_name} contains duplicate context tag [{ch.tag}]")
        if ch.constructed:
            inner_list = ch.children()
            if len(inner_list) != 1:
                raise DerError(f"Extension {ext_name} tag [{ch.tag}] must wrap exactly 1 element")
            inner = inner_list[0]
        else:
            inner = ch
        if inner.tag_class == 0 and not inner.constructed and inner.tag == 0x02:
            attrs[ch.tag] = inner.as_int()
        elif inner.tag_class == 0 and not inner.constructed and inner.tag == 0x01:
            attrs[ch.tag] = inner.as_bool()
        elif inner.tag_class == 0 and not inner.constructed and inner.tag == 0x04:
            attrs[ch.tag] = inner.value
        else:
            attrs[ch.tag] = inner.value
    return attrs


def _decode_ucrt_device_props(ext_val: bytes) -> Dict[str, Any]:
    """Decode 1.2.840.113635.100.10.1 (ucrt hardware identity extension)."""
    root = parse_der(ext_val)
    if root.tag_class == 0 and root.constructed and root.tag == 0x11:
        return _decode_4cc_dict(root)
    if root.tag_class == 0 and root.constructed and root.tag == 0x10:
        for ch in root.children():
            if ch.tag_class == 0 and ch.constructed and ch.tag == 0x11:
                return _decode_4cc_dict(ch)
    return {}


def _decode_img4_constraints(
    ext_val: bytes,
) -> Tuple[Dict[str, Img4Constraint], Dict[str, Img4Constraint]]:
    """Strictly decode 1.2.840.113635.100.6.1.15 (Image4 manifest & object constraints).

    Supports both top-level ``SET/SEQUENCE { [MANP], [OBJP]? }`` and ``MANB``-wrapped
    ``[MANB] -> SEQUENCE { IA5String('MANB'), SET { [MANP], [OBJP]? } }``.
    Fails closed (raises ``DerError``) if ``MANP`` is missing/empty, duplicated, or if
    any unrecognized constraint section, ASN.1 tag, or context predicate is present.
    """
    root = parse_der(ext_val)
    if root.tag_class != 0 or not root.constructed or root.tag not in (0x10, 0x11):
        raise DerError("IMG4 constraints extension must be a constructed SET or SEQUENCE")
    top_nodes = root.children()
    if not top_nodes:
        raise DerError("IMG4 constraints extension is empty")

    # Optional MANB wrapper
    section_nodes = top_nodes
    if (
        len(top_nodes) == 1
        and top_nodes[0].tag_class == 3
        and top_nodes[0].constructed
        and top_nodes[0].tag == int.from_bytes(b"MANB", "big")
    ):
        manb_inner = top_nodes[0].children()
        if len(manb_inner) != 1 or manb_inner[0].tag_class != 0 or not manb_inner[0].constructed or manb_inner[0].tag != 0x10:
            raise DerError("Malformed MANB wrapper in IMG4 constraints extension")
        manb_ch = manb_inner[0].children()
        if len(manb_ch) != 2 or manb_ch[0].tag_class != 0 or manb_ch[0].constructed or manb_ch[0].tag != 0x16 or manb_ch[0].value != b"MANB":
            raise DerError("Malformed MANB SEQUENCE in IMG4 constraints extension")
        if manb_ch[1].tag_class != 0 or not manb_ch[1].constructed or manb_ch[1].tag != 0x11:
            raise DerError("MANB body in IMG4 constraints extension must be a SET")
        section_nodes = manb_ch[1].children()

    manp_constraints: Dict[str, Img4Constraint] = {}
    obj_constraints: Dict[str, Img4Constraint] = {}
    saw_manp = False
    saw_objp = False
    for n in section_nodes:
        if n.tag_class != 3 or not n.constructed:
            raise DerError(f"IMG4 constraints extension contains unexpected non-PRIVATE section (class={n.tag_class}, tag={n.tag})")
        try:
            tag_4cc = n.tag.to_bytes(4, "big")
        except OverflowError as e:
            raise DerError(f"IMG4 constraints PRIVATE tag out of 4-byte range: {n.tag}") from e
        n_ch = n.children()
        if len(n_ch) != 1 or n_ch[0].tag_class != 0 or not n_ch[0].constructed or n_ch[0].tag != 0x10:
            raise DerError(f"Malformed {tag_4cc!r} wrapper in IMG4 constraints extension")
        seq_ch = n_ch[0].children()
        if len(seq_ch) != 2 or seq_ch[0].tag_class != 0 or seq_ch[0].constructed or seq_ch[0].tag != 0x16 or seq_ch[0].value != tag_4cc:
            raise DerError(f"Malformed {tag_4cc!r} SEQUENCE in IMG4 constraints extension")
        if tag_4cc == b"MANP":
            if saw_manp:
                raise DerError("IMG4 constraints extension contains duplicate MANP section")
            saw_manp = True
            manp_constraints = _decode_4cc_typed_dict(
                seq_ch[1], allow_predicates=True, require_octet_digests=False
            )
        elif tag_4cc == b"OBJP":
            if saw_objp:
                raise DerError("IMG4 constraints extension contains duplicate OBJP section")
            saw_objp = True
            obj_constraints = _decode_4cc_typed_dict(
                seq_ch[1], allow_predicates=True, require_octet_digests=False
            )
        else:
            raise DerError(f"Unsupported IMG4 constraints section {tag_4cc!r}")

    if not saw_manp or not manp_constraints:
        raise DerError("IMG4 constraints extension missing non-empty MANP constraints")
    return manp_constraints, obj_constraints


def parse_x509(der: bytes) -> X509Cert:
    cert = parse_der(der)
    if cert.tag_class != 0 or not cert.constructed or cert.tag != 0x10:
        raise DerError("X.509 certificate is not a SEQUENCE")
    c_ch = cert.children()
    if len(c_ch) != 3:
        raise DerError("X.509 certificate must have 3 elements")
    tbs, sig_alg_node, sig_bits = c_ch
    if tbs.tag_class != 0 or not tbs.constructed or tbs.tag != 0x10:
        raise DerError("X.509 tbsCertificate is not a SEQUENCE")
    if sig_alg_node.tag_class != 0 or not sig_alg_node.constructed or sig_alg_node.tag != 0x10:
        raise DerError("X.509 signatureAlgorithm is not a SEQUENCE")
    sig_alg_ch = sig_alg_node.children()
    if not sig_alg_ch or sig_alg_ch[0].tag_class != 0 or sig_alg_ch[0].constructed or sig_alg_ch[0].tag != 0x06:
        raise DerError("X.509 signatureAlgorithm missing OID")
    sig_alg_oid = sig_alg_ch[0].as_oid()
    if sig_bits.tag_class != 0 or sig_bits.constructed or sig_bits.tag != 0x03:
        raise DerError("X.509 signatureValue must be a primitive BIT STRING")
    sig_der = sig_bits.as_bit_string()

    tbs_ch = tbs.children()
    if not tbs_ch:
        raise DerError("Empty X.509 tbsCertificate")
    idx = 0
    if tbs_ch[0].tag_class == 2 and tbs_ch[0].constructed and tbs_ch[0].tag == 0:
        ver_ch = tbs_ch[0].children()
        if len(ver_ch) != 1 or ver_ch[0].tag_class != 0 or ver_ch[0].tag != 0x02:
            raise DerError("Malformed X.509 [0] version")
        _ = ver_ch[0].as_int()
        idx = 1  # explicit v3 version
    if len(tbs_ch) < idx + 6:
        raise DerError(f"X.509 tbsCertificate too short ({len(tbs_ch)} elements)")
    serial = tbs_ch[idx].as_int()
    tbs_sig_alg_node = tbs_ch[idx + 1]
    if tbs_sig_alg_node.raw != sig_alg_node.raw:
        raise DerError("X.509 tbsCertificate.signature does not match outer signatureAlgorithm")
    issuer_node = tbs_ch[idx + 2]
    validity_node = tbs_ch[idx + 3]
    if validity_node.tag_class != 0 or not validity_node.constructed or validity_node.tag != 0x10:
        raise DerError("X.509 validity is not a SEQUENCE")
    validity_ch = validity_node.children()
    if len(validity_ch) != 2:
        raise DerError("X.509 validity must contain exactly 2 timestamps")
    not_before = _parse_x509_time(validity_ch[0])
    not_after = _parse_x509_time(validity_ch[1])
    if not_before > not_after:
        raise DerError(
            f"X.509 validity inverted: notBefore ({not_before.isoformat()}) > notAfter ({not_after.isoformat()})"
        )
    subject_node = tbs_ch[idx + 4]
    spki_node = tbs_ch[idx + 5]
    curve_oid, _ = spki_ec_point(spki_node.raw)

    extensions: Dict[str, X509Extension] = {}
    is_ca = False
    path_len: Optional[int] = None
    key_cert_sign = False
    ski: Optional[str] = None
    aki: Optional[str] = None
    device_props: Dict[str, Any] = {}
    img4_constraints: Dict[str, Any] = {}
    img4_obj_constraints: Dict[str, Any] = {}
    img4_manp_typed: Dict[str, Img4Constraint] = {}
    img4_obj_typed: Dict[str, Img4Constraint] = {}
    key_usage_attrs: Dict[int, Any] = {}
    platform_attrs: Dict[int, Any] = {}

    saw_ext_block = False
    for extra in tbs_ch[idx + 6 :]:
        if extra.tag_class == 2 and extra.constructed and extra.tag == 3:
            if saw_ext_block:
                raise DerError("X.509 certificate contains duplicate [3] extensions block")
            saw_ext_block = True
            extra_ch = extra.children()
            if len(extra_ch) != 1 or extra_ch[0].tag_class != 0 or not extra_ch[0].constructed or extra_ch[0].tag != 0x10:
                raise DerError("X.509 [3] extensions wrapper must contain a single SEQUENCE")
            ext_seq = extra_ch[0]
            for ext_node in ext_seq.children():
                if ext_node.tag_class != 0 or not ext_node.constructed or ext_node.tag != 0x10:
                    raise DerError("X.509 extension entry must be a SEQUENCE")
                ech = ext_node.children()
                if len(ech) not in (2, 3):
                    raise DerError(f"X.509 extension entry must have 2 or 3 elements, got {len(ech)}")
                if ech[0].tag_class != 0 or ech[0].constructed or ech[0].tag != 0x06:
                    raise DerError("X.509 extension extnID must be a primitive OID")
                oid = ech[0].as_oid()
                if oid in extensions:
                    raise DerError(f"X.509 certificate contains duplicate extension OID {oid}")
                if len(ech) == 3:
                    if ech[1].tag_class != 0 or ech[1].constructed or ech[1].tag != 0x01:
                        raise DerError(f"X.509 extension {oid} critical flag must be a primitive BOOLEAN")
                    crit = ech[1].as_bool()
                    val_node = ech[2]
                else:
                    crit = False
                    val_node = ech[1]
                if val_node.tag_class != 0 or val_node.constructed or val_node.tag != 0x04:
                    raise DerError(f"X.509 extension {oid} extnValue must be a primitive OCTET STRING")
                val = val_node.value
                extensions[oid] = X509Extension(oid=oid, critical=crit, value=val)

                if oid == OID_EXT_BASIC_CONSTRAINTS:
                    bc_root = parse_der(val)
                    if bc_root.tag_class != 0 or not bc_root.constructed or bc_root.tag != 0x10:
                        raise DerError("BasicConstraints must be a DER SEQUENCE")
                    bc_ch = bc_root.children()
                    if len(bc_ch) > 2:
                        raise DerError("BasicConstraints has too many elements")
                    if bc_ch and bc_ch[0].tag_class == 0 and not bc_ch[0].constructed and bc_ch[0].tag == 0x01:
                        is_ca = bc_ch[0].as_bool()
                    if len(bc_ch) >= 2 and bc_ch[1].tag_class == 0 and not bc_ch[1].constructed and bc_ch[1].tag == 0x02:
                        path_len = bc_ch[1].as_uint()
                elif oid == OID_EXT_KEY_USAGE:
                    ku_node = parse_der(val)
                    if ku_node.tag_class != 0 or ku_node.constructed or ku_node.tag != 0x03:
                        raise DerError("KeyUsage extension must be a primitive BIT STRING")
                    ku_bytes, _unused = ku_node.as_bit_string_with_unused()
                    # Bit 5 (MSB-first = 0x04) is keyCertSign
                    key_cert_sign = bool(ku_bytes[0] & 0x04) if ku_bytes else False
                elif oid == OID_EXT_SKI:
                    ski_node = parse_der(val)
                    if ski_node.tag_class != 0 or ski_node.constructed or ski_node.tag != 0x04:
                        raise DerError("SubjectKeyIdentifier must be a primitive OCTET STRING")
                    ski = ski_node.value.hex()
                elif oid == OID_EXT_AKI:
                    aki_root = parse_der(val)
                    if aki_root.tag_class != 0 or not aki_root.constructed or aki_root.tag != 0x10:
                        raise DerError("AuthorityKeyIdentifier must be a DER SEQUENCE")
                    for ak in aki_root.children():
                        if ak.tag_class == 2 and not ak.constructed and ak.tag == 0:
                            aki = ak.value.hex()
                elif oid == OID_EXT_DEVICE_PROPS:
                    device_props = _decode_ucrt_device_props(val)
                elif oid == OID_EXT_IMG4_CONSTRAINTS:
                    img4_manp_typed, img4_obj_typed = _decode_img4_constraints(val)
                    img4_constraints = {k: v.to_legacy() for k, v in img4_manp_typed.items()}
                    img4_obj_constraints = {k: v.to_legacy() for k, v in img4_obj_typed.items()}
                elif oid == OID_EXT_KEY_USAGE_ATTR:
                    key_usage_attrs = _decode_context_tagged_attrs(val, OID_EXT_KEY_USAGE_ATTR)
                elif oid == OID_EXT_PLATFORM:
                    platform_attrs = _decode_context_tagged_attrs(val, OID_EXT_PLATFORM)

    return X509Cert(
        raw_der=der,
        tbs_der=tbs.raw,
        sig_alg_oid=sig_alg_oid,
        sig_der=sig_der,
        serial=serial,
        issuer_der=issuer_node.raw,
        issuer_dn=_parse_dn(issuer_node),
        subject_der=subject_node.raw,
        subject_dn=_parse_dn(subject_node),
        not_before=not_before,
        not_after=not_after,
        spki_der=spki_node.raw,
        curve_oid=curve_oid,
        extensions=extensions,
        is_ca=is_ca,
        path_len=path_len,
        key_cert_sign=key_cert_sign,
        ski=ski,
        aki=aki,
        device_props=device_props,
        img4_constraints=img4_constraints,
        img4_obj_constraints=img4_obj_constraints,
        img4_manp_typed=img4_manp_typed,
        img4_obj_typed=img4_obj_typed,
        key_usage_attrs=key_usage_attrs,
        platform_attrs=platform_attrs,
    )


def load_pem_certs(pem_bytes: bytes) -> List[bytes]:
    certs: List[bytes] = []
    for m in re.finditer(
        rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
        pem_bytes,
        re.DOTALL,
    ):
        body = b"".join(m.group(1).split())
        if body:
            certs.append(base64.b64decode(body))
    return certs


def load_der_certs(der_bytes: bytes) -> List[bytes]:
    certs: List[bytes] = []
    pos = 0
    n = len(der_bytes)
    while pos < n:
        node, pos = parse_der_at(der_bytes, pos)
        certs.append(node.raw)
    return certs


def cert_ecid_chip_bord(cert: X509Cert) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    ecid = cert.device_props.get("ECID")
    chip = cert.device_props.get("CHIP")
    bord = cert.device_props.get("BORD")
    if not _is_strict_int(ecid):
        ecid = cert.img4_constraints.get("ECID")
    if not _is_strict_int(chip):
        chip = cert.img4_constraints.get("CHIP")
    if not _is_strict_int(bord):
        bord = cert.img4_constraints.get("BORD")
    if not _is_strict_int(chip):
        chip = cert.platform_attrs.get(1500)
    if not _is_strict_int(bord):
        bord = cert.platform_attrs.get(1012)
    # Fallback to CN="<CHIP>-<ECID>" (e.g. "00009001-0001020304050607", "sik-00009001-0001020304050607-...")
    # or single-ECID OIC CN (e.g. "oic-0001020304050607").
    cn = cert.subject_dn.get("CN", "")
    if (not _is_strict_int(ecid) or not _is_strict_int(chip)) and "-" in cn:
        parts = cn.split("-")
        hex8 = [p for p in parts if len(p) == 8 and all(c in "0123456789abcdefABCDEF" for c in p)]
        hex16 = [p for p in parts if len(p) == 16 and all(c in "0123456789abcdefABCDEF" for c in p)]
        if not _is_strict_int(chip) and hex8:
            chip = int(hex8[0], 16)
        if not _is_strict_int(ecid) and hex16:
            ecid = int(hex16[0], 16)
    return (
        int(ecid) if _is_strict_int(ecid) else None,
        int(chip) if _is_strict_int(chip) else None,
        int(bord) if _is_strict_int(bord) else None,
    )


def _check_cert_role_dcrt(cert: X509Cert) -> Optional[str]:
    """Verify leaf certificate explicitly carries the SEP DAK attestation role."""
    if OID_EXT_KEY_USAGE_ATTR not in cert.extensions:
        return f"Device dcrt leaf missing required key-usage attribute extension {OID_EXT_KEY_USAGE_ATTR}"
    purpose = cert.key_usage_attrs.get(10)
    if not _is_strict_int(purpose) or purpose != CERT_PURPOSE_DAK:
        return (
            f"Device dcrt leaf has invalid key-usage purpose tag [10]={purpose!r} "
            f"(expected {CERT_PURPOSE_DAK} for DAK; OIC and non-DAK BAA certificates are rejected)"
        )
    dak_flag = cert.key_usage_attrs.get(1201)
    if not _is_strict_int(dak_flag) or dak_flag != 1:
        return f"Device dcrt leaf missing required DAK capability flag [1201]=1 (got {dak_flag!r})"
    return None


def _check_cert_role_oic(cert: X509Cert) -> Optional[str]:
    """Verify leaf certificate explicitly carries the Image4 OIC signer role."""
    if OID_EXT_KEY_USAGE_ATTR not in cert.extensions:
        return f"OIC leaf missing required key-usage attribute extension {OID_EXT_KEY_USAGE_ATTR}"
    purpose = cert.key_usage_attrs.get(10)
    if not _is_strict_int(purpose) or purpose != CERT_PURPOSE_OIK:
        return (
            f"OIC leaf has invalid key-usage purpose tag [10]={purpose!r} "
            f"(expected {CERT_PURPOSE_OIK} for OIK; DAK and non-OIC BAA certificates are rejected)"
        )
    dak_flag = cert.key_usage_attrs.get(1201)
    if dak_flag is not None and (not _is_strict_int(dak_flag) or dak_flag != 0):
        return f"OIC leaf has unexpected DAK capability flag [1201]={dak_flag!r} (expected 0)"
    if OID_EXT_IMG4_CONSTRAINTS not in cert.extensions:
        return f"OIC leaf missing required Image4 constraints extension {OID_EXT_IMG4_CONSTRAINTS}"
    return None


@dataclass
class ChainVerifyResult:
    valid: bool
    pinned_root_id: Optional[str]
    leaf: Optional[X509Cert]
    intermediates: List[X509Cert]
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    policy_audit: Dict[str, Any] = field(default_factory=dict)


def _check_critical_extensions(
    cert: X509Cert,
    is_ucrt_subca: bool = False,
    *,
    allow_critical_img4_constraints: bool = False,
) -> List[str]:
    errs: List[str] = []
    for oid, ext in cert.extensions.items():
        if not ext.critical:
            continue
        if oid == OID_EXT_IMG4_CONSTRAINTS:
            if not allow_critical_img4_constraints:
                errs.append(
                    f"Critical extension {OID_EXT_IMG4_CONSTRAINTS} is not permitted on this certificate "
                    f"without explicit IM4M constraint enforcement"
                )
        elif oid not in KNOWN_CRITICAL_EXTENSIONS:
            errs.append(f"Unrecognized critical X.509 extension {oid}")
        elif oid == OID_EXT_UCRT_SUBCA:
            try:
                node = parse_der(ext.value)
                tag_str = node.value.decode("ascii", errors="strict")
            except (DerError, UnicodeDecodeError):
                errs.append(f"Malformed critical extension {oid}")
                continue
            if is_ucrt_subca and not _ct_eq_str(tag_str, "ucrt"):
                errs.append(f"Critical extension {oid} expected 'ucrt', got {tag_str!r}")
    return errs


def verify_x509_chain(
    cert_ders: Sequence[bytes],
    allowed_root_ids: Sequence[str],
    *,
    trust_anchors: Optional[TrustAnchorSource],
    now: Optional[datetime.datetime] = None,
    allow_expired_leaf: bool = False,
    require_ucrt_subca_ext: bool = False,
    allow_critical_img4_constraints_on_leaf: bool = False,
    allow_critical_img4_constraints_on_ca: bool = False,
) -> ChainVerifyResult:
    """Strictly verify an X.509 certificate chain up to a configured pinned root SPKI.

    ``cert_ders`` may be ordered leaf-first or intermediate-first (as in IM4M cert chains).
    Any self-signed root included in ``cert_ders`` is NEVER trusted on its own; the top
    intermediate (or leaf) MUST verify cryptographically under one of ``allowed_root_ids``
    present in ``trust_anchors``. Fails closed when ``trust_anchors`` is omitted or empty.
    """
    errors: List[str] = []
    warnings: List[str] = []
    if now is not None:
        try:
            check_now = _validate_aware_datetime(now, "now")
        except ValueError as e:
            return ChainVerifyResult(False, None, None, [], [str(e)], warnings, {})
    else:
        check_now = datetime.datetime.now(datetime.timezone.utc)

    audit: Dict[str, Any] = {
        "checked_at_utc": check_now.isoformat(),
        "allow_expired_leaf": allow_expired_leaf,
        "leaf_expired": False,
        "allowed_roots": list(allowed_root_ids),
    }

    anchors, anchor_err = _resolve_trust_anchors(trust_anchors)
    if anchors is None:
        return ChainVerifyResult(False, None, None, [], [anchor_err or "No trust anchors configured"], warnings, audit)

    if not cert_ders:
        return ChainVerifyResult(False, None, None, [], ["Empty certificate chain"], warnings, audit)

    try:
        parsed = [parse_x509(d) for d in cert_ders]
    except DerError as e:
        return ChainVerifyResult(False, None, None, [], [f"Certificate DER parse error: {e}"], warnings, audit)

    # Identify leaf (non-CA certificate) and intermediates (drop any untrusted self-signed root)
    leaves = [c for c in parsed if not c.is_ca]
    if len(leaves) != 1:
        return ChainVerifyResult(
            False, None, None, [], [f"Expected exactly 1 non-CA leaf cert, found {len(leaves)}"], warnings, audit
        )
    leaf = leaves[0]
    ca_pool = [c for c in parsed if c is not leaf and c.subject_der != c.issuer_der]

    # Order chain from leaf upward
    chain: List[X509Cert] = [leaf]
    remaining = list(ca_pool)
    while remaining:
        cur = chain[-1]
        matched = None
        for cand in remaining:
            if cand.subject_der == cur.issuer_der:
                if cur.aki and cand.ski and not _ct_eq_str(cur.aki, cand.ski):
                    continue
                matched = cand
                break
        if matched is None:
            break
        chain.append(matched)
        remaining.remove(matched)

    intermediates = chain[1:]
    if remaining:
        errors.append(
            f"Certificate chain contains {len(remaining)} extraneous unchained intermediate certificate(s)"
        )

    if require_ucrt_subca_ext and not intermediates:
        errors.append(
            f"Expected intermediate Sub CA carrying critical ucrt extension {OID_EXT_UCRT_SUBCA}, but none present"
        )

    # 1. Check leaf validity & critical extensions
    errors.extend(
        _check_critical_extensions(
            leaf,
            is_ucrt_subca=False,
            allow_critical_img4_constraints=allow_critical_img4_constraints_on_leaf,
        )
    )
    if check_now < leaf.not_before:
        errors.append(f"Leaf certificate not valid yet (notBefore={leaf.not_before.isoformat()})")
    if check_now > leaf.not_after:
        audit["leaf_expired"] = True
        if allow_expired_leaf:
            warnings.append(
                f"Leaf certificate expired on {leaf.not_after.isoformat()} "
                "(permitted by explicit offline allow_expired_leaf policy; Sub CA/Root validity enforced)"
            )
        else:
            errors.append(
                f"Leaf certificate expired on {leaf.not_after.isoformat()} "
                "(strict mode; pass allow_expired_leaf=True for persisted offline ucrt/OIC certs)"
            )

    # 2. Check each intermediate CA's constraints, validity (ALWAYS enforced), and critical exts
    for depth, ca in enumerate(intermediates):
        if not ca.is_ca:
            errors.append(f"Intermediate cert {ca.subject_dn} lacks BasicConstraints CA:TRUE")
        if OID_EXT_KEY_USAGE in ca.extensions and not ca.key_cert_sign:
            errors.append(f"Intermediate cert {ca.subject_dn} lacks KeyUsage keyCertSign")
        if ca.path_len is not None and depth > ca.path_len:
            errors.append(f"Intermediate cert {ca.subject_dn} violates pathLenConstraint={ca.path_len}")
        if check_now < ca.not_before:
            errors.append(f"Sub CA {ca.subject_dn} not valid yet (notBefore={ca.not_before.isoformat()})")
        if check_now > ca.not_after:
            errors.append(f"Sub CA {ca.subject_dn} EXPIRED on {ca.not_after.isoformat()}")
        is_ucrt_sub = require_ucrt_subca_ext and (depth == 0)
        errors.extend(
            _check_critical_extensions(
                ca,
                is_ucrt_subca=is_ucrt_sub,
                allow_critical_img4_constraints=allow_critical_img4_constraints_on_ca,
            )
        )
        if is_ucrt_sub:
            uext = ca.extensions.get(OID_EXT_UCRT_SUBCA)
            if uext is None:
                errors.append(f"Expected critical ucrt extension {OID_EXT_UCRT_SUBCA} on {ca.subject_dn}")
            elif not uext.critical:
                errors.append(f"ucrt Sub CA extension {OID_EXT_UCRT_SUBCA} on {ca.subject_dn} must be critical")
            else:
                try:
                    unode = parse_der(uext.value)
                    ustr = unode.value.decode("ascii", errors="strict")
                except (DerError, UnicodeDecodeError):
                    ustr = ""
                if not _ct_eq_str(ustr, "ucrt"):
                    errors.append(f"ucrt Sub CA extension {OID_EXT_UCRT_SUBCA} expected 'ucrt', got {ustr!r}")

    # 3. Verify cryptographic signatures along the chain: chain[i] signed by chain[i+1]
    for i in range(len(chain) - 1):
        child = chain[i]
        parent = chain[i + 1]
        if child.issuer_der != parent.subject_der:
            errors.append(f"Issuer/Subject mismatch at depth {i}")
        try:
            hname = sig_alg_hash_name(child.sig_alg_oid, parent.curve_oid)
        except DerError as e:
            errors.append(f"Invalid signature algorithm at chain depth {i} ({child.subject_dn}): {e}")
            continue
        if not openssl_ecdsa_verify(parent.spki_der, child.tbs_der, child.sig_der, hname):
            errors.append(f"ECDSA signature verification failed at chain depth {i} ({child.subject_dn})")

    # 4. Anchor top of chain against configured PINNED trust anchors ONLY
    top = chain[-1]
    matched_root_id: Optional[str] = None
    for rid in allowed_root_ids:
        anchor = anchors.get(rid)
        if anchor is None:
            continue
        if top.aki and anchor.skid and not _ct_eq_str(top.aki, anchor.skid):
            continue
        try:
            root_curve, _ = spki_ec_point(anchor.spki_der)
            hname = sig_alg_hash_name(top.sig_alg_oid, root_curve)
        except DerError as e:
            errors.append(f"Invalid top certificate signature algorithm ({top.subject_dn}): {e}")
            break
        if openssl_ecdsa_verify(anchor.spki_der, top.tbs_der, top.sig_der, hname):
            matched_root_id = rid
            break

    if matched_root_id is None:
        errors.append(
            f"Top certificate ({top.subject_dn}, AKI={top.aki}) did not verify against any configured trust anchor "
            f"({list(allowed_root_ids)})"
        )

    audit["pinned_root_id"] = matched_root_id
    return ChainVerifyResult(
        valid=(len(errors) == 0),
        pinned_root_id=matched_root_id,
        leaf=leaf,
        intermediates=intermediates,
        errors=errors,
        warnings=warnings,
        policy_audit=audit,
    )


# ---------------------------------------------------------------------------
# 7. IMG4 / LocalPolicy / fuos.im4m / IM4P / TBPM Parser & Verifier
# ---------------------------------------------------------------------------


@dataclass
class Im4mParsed:
    raw_der: bytes
    manb_raw_der: bytes  # exact SET bytes signed by OIK
    manp_props: Dict[str, Any]
    manp_entries_raw: List[Tuple[bytes, bytes]]  # (4cc_bytes, inner_seq_tlv_bytes)
    objects: Dict[str, Dict[str, Any]]
    signature_der: bytes
    cert_ders: List[bytes]
    tbpm: bytes  # 48-byte SHA-384 TBPM
    manp_typed: Dict[str, Img4Constraint] = field(default_factory=dict)
    objects_typed: Dict[str, Dict[str, Img4Constraint]] = field(default_factory=dict)


def compute_tbpm_from_manp_entries(manp_entries_raw: Sequence[Tuple[bytes, bytes]]) -> bytes:
    """Compute canonical 48-byte SHA-384 TBPM over LocalPolicy MANP entries.

    - For each MANP entry ``[PRIVATE 4CC] SEQUENCE { IA5String(4CC), value }``:
      * If 4CC is in the 8-tag ``manx`` exclusion set (``BNCH``, ``ECID``, ``lpnh``, ``ronh``,
        ``rpnh``, ``snon``, ``snuf``, ``srvn``), update SHA-384 with the 4-byte little-endian
        u32 representation of the 4CC tag (reversed ASCII bytes).
      * Otherwise (including ``coih``), update SHA-384 with the full inner SEQUENCE TLV bytes.
    """
    h = hashlib.sha384()
    for tag_4cc, seq_tlv in manp_entries_raw:
        if tag_4cc in TBPM_MANX_EXCLUDED_TAGS:
            tag_u32 = int.from_bytes(tag_4cc, "big")
            h.update(tag_u32.to_bytes(4, "little"))
        else:
            h.update(seq_tlv)
    return h.digest()


def parse_im4m(der: bytes) -> Im4mParsed:
    root = parse_der(der)
    if root.tag_class != 0 or not root.constructed or root.tag != 0x10:
        raise DerError("IM4M is not a SEQUENCE")
    elems = root.children()
    if len(elems) != 5:
        raise DerError(f"IM4M expected 5 elements, got {len(elems)}")
    if elems[0].tag_class != 0 or elems[0].constructed or elems[0].tag != 0x16 or elems[0].value != b"IM4M":
        raise DerError(f"Expected IA5String 'IM4M', got {elems[0].value!r}")
    if elems[1].tag_class != 0 or elems[1].constructed or elems[1].tag != 0x02 or elems[1].as_int() != 0:
        raise DerError("IM4M version must be INTEGER 0")

    manb_set = elems[2]
    sig_oct = elems[3]
    certs_seq = elems[4]
    if manb_set.tag_class != 0 or not manb_set.constructed or manb_set.tag != 0x11:
        raise DerError("IM4M MANB wrapper must be a DER SET")
    if sig_oct.tag_class != 0 or sig_oct.constructed or sig_oct.tag != 0x04:
        raise DerError("IM4M signature must be a primitive OCTET STRING")
    if certs_seq.tag_class != 0 or not certs_seq.constructed or certs_seq.tag != 0x10:
        raise DerError("IM4M certificate chain must be a DER SEQUENCE")

    manb_priv_list = manb_set.children()
    if len(manb_priv_list) != 1 or manb_priv_list[0].tag_class != 3 or not manb_priv_list[0].constructed or manb_priv_list[0].tag != int.from_bytes(b"MANB", "big"):
        raise DerError("IM4M missing MANB private tag")
    manb_priv_ch = manb_priv_list[0].children()
    if len(manb_priv_ch) != 1 or manb_priv_ch[0].tag_class != 0 or not manb_priv_ch[0].constructed or manb_priv_ch[0].tag != 0x10:
        raise DerError("Malformed MANB private wrapper")
    manb_seq = manb_priv_ch[0]
    manb_seq_ch = manb_seq.children()
    if len(manb_seq_ch) != 2 or manb_seq_ch[0].value != b"MANB":
        raise DerError("Malformed MANB SEQUENCE")

    manp_props: Dict[str, Any] = {}
    manp_typed: Dict[str, Img4Constraint] = {}
    manp_entries_raw: List[Tuple[bytes, bytes]] = []
    objects: Dict[str, Dict[str, Any]] = {}
    objects_typed: Dict[str, Dict[str, Img4Constraint]] = {}
    saw_manp = False

    for item in manb_seq_ch[1].children():
        if item.tag_class != 3 or not item.constructed:
            raise DerError(
                f"IM4M MANB contains unexpected non-PRIVATE element (class={item.tag_class}, tag={item.tag})"
            )
        try:
            tag_4cc = item.tag.to_bytes(4, "big")
        except OverflowError as e:
            raise DerError(f"IM4M MANB PRIVATE tag out of 4-byte range: {item.tag}") from e
        inner_list = item.children()
        if len(inner_list) != 1 or inner_list[0].tag_class != 0 or not inner_list[0].constructed or inner_list[0].tag != 0x10:
            raise DerError(f"IM4M MANB entry {tag_4cc!r} must wrap a single SEQUENCE")
        inner_ch = inner_list[0].children()
        if len(inner_ch) != 2:
            raise DerError(f"IM4M MANB entry {tag_4cc!r} expected 2 elements, got {len(inner_ch)}")
        if inner_ch[0].value != tag_4cc:
            raise DerError(f"IM4M MANB 4CC mismatch: outer {tag_4cc!r} != inner {inner_ch[0].value!r}")
        dict_set = inner_ch[1]
        if tag_4cc == b"MANP":
            if saw_manp:
                raise DerError("IM4M MANB contains duplicate MANP block")
            saw_manp = True
            manp_typed = _decode_4cc_typed_dict(dict_set, allow_predicates=False, require_octet_digests=True)
            manp_props = {k: v.to_legacy() for k, v in manp_typed.items()}
            for p_entry in dict_set.children():
                if p_entry.tag_class == 3 and p_entry.constructed:
                    p_tag = p_entry.tag.to_bytes(4, "big")
                    p_ch = p_entry.children()
                    if len(p_ch) != 1:
                        raise DerError(f"Malformed MANP entry {p_tag!r}: expected single inner SEQUENCE")
                    manp_entries_raw.append((p_tag, p_ch[0].raw))
        else:
            try:
                obj_key = tag_4cc.decode("ascii", errors="strict")
            except UnicodeDecodeError as e:
                raise DerError(f"Non-ASCII IM4M MANB object tag bytes: {tag_4cc!r}") from e
            if obj_key in objects:
                raise DerError(f"IM4M MANB contains duplicate object tag {obj_key!r}")
            obj_typed = _decode_4cc_typed_dict(dict_set, allow_predicates=False, require_octet_digests=True)
            objects_typed[obj_key] = obj_typed
            objects[obj_key] = {k: v.to_legacy() for k, v in obj_typed.items()}

    if not saw_manp:
        raise DerError("IM4M MANB missing required MANP block")

    cert_ders = [c.raw for c in certs_seq.children()]
    tbpm = compute_tbpm_from_manp_entries(manp_entries_raw)
    return Im4mParsed(
        raw_der=der,
        manb_raw_der=manb_set.raw,
        manp_props=manp_props,
        manp_entries_raw=manp_entries_raw,
        objects=objects,
        signature_der=sig_oct.value,
        cert_ders=cert_ders,
        tbpm=tbpm,
        manp_typed=manp_typed,
        objects_typed=objects_typed,
    )


def _enforce_img4_constraints(
    cert: X509Cert,
    im4m: Im4mParsed,
    *,
    scope_label: str = "OIC",
    skip_volatile_manx_concrete_values: bool = False,
) -> List[str]:
    """Enforce all parsed typed OID 1.2.840.113635.100.6.1.15 MANP & OBJP constraints against an IM4M."""
    errs: List[str] = []

    def _check_dict(
        constraints: Mapping[str, Img4Constraint],
        actual: Mapping[str, Img4Constraint],
        scope: str,
        *,
        is_manp: bool,
    ) -> None:
        for tag, expected in sorted(constraints.items()):
            if expected.kind == "REQUIRED":
                if tag not in actual:
                    errs.append(f"{scope_label} constraint violation ({scope}): required tag {tag!r} missing from IM4M")
                continue
            if expected.kind == "FORBIDDEN":
                if tag in actual:
                    errs.append(f"{scope_label} constraint violation ({scope}): forbidden tag {tag!r} present in IM4M")
                continue
            if (
                skip_volatile_manx_concrete_values
                and is_manp
                and tag in DCRT_VOLATILE_MANX_NONCE_TAGS
                and expected.kind == "OCTETS"
            ):
                continue
            if tag not in actual:
                errs.append(f"{scope_label} constraint violation ({scope}): constrained tag {tag!r} missing from IM4M")
                continue
            val = actual[tag]
            if expected.kind == "INT":
                matched = val.kind == "INT" and _is_strict_int(val.value) and val.value == expected.value
            elif expected.kind == "BOOL":
                matched = val.kind == "BOOL" and isinstance(val.value, bool) and (val.value is expected.value)
            elif expected.kind == "OCTETS":
                matched = (
                    val.kind == "OCTETS"
                    and isinstance(val.value, bytes)
                    and hmac.compare_digest(val.value, expected.value)
                )
            elif expected.kind == "STR":
                matched = (
                    val.kind == "STR"
                    and isinstance(val.value, str)
                    and _ct_eq_str(val.value, expected.value)
                )
            else:
                errs.append(
                    f"{scope_label} constraint violation ({scope}): unsupported constraint kind {expected.kind!r} on {tag!r}"
                )
                continue
            if not matched:
                errs.append(
                    f"{scope_label} constraint violation ({scope}): tag {tag!r} "
                    f"({val.kind}={val.to_legacy()!r}) != {scope_label} constraint "
                    f"({expected.kind}={expected.to_legacy()!r})"
                )

    if cert.img4_manp_typed:
        _check_dict(cert.img4_manp_typed, im4m.manp_typed, "MANP", is_manp=True)
    if cert.img4_obj_typed:
        for obj_name, obj_props in sorted(im4m.objects_typed.items()):
            _check_dict(cert.img4_obj_typed, obj_props, f"OBJP:{obj_name}", is_manp=False)
    return errs


def verify_im4m(
    im4m_der: bytes,
    *,
    trust_anchors: Optional[TrustAnchorSource],
    now: Optional[datetime.datetime] = None,
    allow_expired_leaf: bool = False,
    allowed_root_ids: Sequence[str] = (ROOT_ID_BAA_USER,),
    require_oic_role: bool = True,
) -> Tuple[Optional[Im4mParsed], ChainVerifyResult, bool, List[str]]:
    errors: List[str] = []
    try:
        parsed = parse_im4m(im4m_der)
    except DerError as e:
        empty_chain = ChainVerifyResult(False, None, None, [], [str(e)])
        return None, empty_chain, False, [f"IM4M parse error: {e}"]

    chain_res = verify_x509_chain(
        parsed.cert_ders,
        allowed_root_ids,
        trust_anchors=trust_anchors,
        now=now,
        allow_expired_leaf=allow_expired_leaf,
        allow_critical_img4_constraints_on_leaf=True,
        allow_critical_img4_constraints_on_ca=True,
    )
    if not chain_res.valid or chain_res.leaf is None:
        errors.extend(chain_res.errors)
        return parsed, chain_res, False, errors

    if require_oic_role:
        role_err = _check_cert_role_oic(chain_res.leaf)
        if role_err:
            errors.append(role_err)
            return parsed, chain_res, False, errors

    # Enforce 1.2.840.113635.100.6.1.15 across EVERY cert in [leaf, *intermediates] carrying it.
    for depth_idx, cert_in_chain in enumerate([chain_res.leaf, *chain_res.intermediates]):
        if OID_EXT_IMG4_CONSTRAINTS in cert_in_chain.extensions:
            label = "OIC" if depth_idx == 0 else f"OIC Sub CA[{depth_idx}]"
            constraint_errs = _enforce_img4_constraints(cert_in_chain, parsed, scope_label=label)
            if constraint_errs:
                errors.extend(constraint_errs)
                return parsed, chain_res, False, errors

    hname = "sha384" if chain_res.leaf.curve_oid == OID_SECP384R1 else "sha256"
    sig_ok = openssl_ecdsa_verify(chain_res.leaf.spki_der, parsed.manb_raw_der, parsed.signature_der, hname)
    if not sig_ok:
        errors.append("IM4M MANB signature failed verification under OIC leaf public key")
    return parsed, chain_res, sig_ok, errors


# Allow room for Aura's 128 MiB execute window, 16 MiB slot and alignment.
_MAX_STAGE1_UNCOMPRESSED_SIZE = 256 << 20


def _validate_im4p_tail(tail: List[Asn1Node], info: Dict[str, Any]) -> None:
    if not tail:
        return
    if tail[0].raw[0] != 0x30:
        raise DerError("Expected IM4P compression or PAYP SEQUENCE")
    fields = tail[0].children()
    if len(fields) != 2:
        raise DerError("IM4P compression or PAYP must have two fields")

    compressed = fields[0].raw[0] == 0x02
    if compressed:
        if fields[0].raw != encode_der_int(1) or fields[1].raw[0] != 0x02:
            raise DerError("Expected IM4P compression algorithm 1 and INTEGER size")
        if len(fields[1].value) > 4:
            raise DerError("IM4P uncompressed size exceeds 32 bits")
        size = fields[1].as_uint()
        if not 0 < size <= _MAX_STAGE1_UNCOMPRESSED_SIZE:
            raise DerError("IM4P uncompressed size out of range")
        info["im4p_uncompressed_size"] = size
        if len(tail) == 1:
            return
        if tail[1].raw[0] != 0xA0:
            raise DerError("Compressed IM4P requires explicit [0] around PAYP")
        payp = parse_der(tail[1].value)  # exactly one enclosed object
        if payp.raw[0] != 0x30:
            raise DerError("Expected PAYP SEQUENCE inside [0]")
        fields = payp.children()
    elif len(tail) != 1:
        raise DerError("Unexpected element after bare PAYP")

    if len(fields) != 2 or fields[0].raw[0] != 0x16 or fields[0].value != b"PAYP":
        raise DerError("Expected canonical PAYP SEQUENCE")
    props = _decode_4cc_dict(fields[1])
    if compressed and any(not _is_strict_int(v) or v < 0 for v in props.values()):
        raise DerError("Expected unsigned INTEGER properties in compressed IM4P PAYP")
    info["has_payp"] = True


def verify_im4p_stage1_digest(
    im4p_prefix: bytes,
    approved_stage1_macho: bytes,
    im4p_payp: bytes,
    expected_fuos_dgst_hex: str,
) -> Tuple[bool, Dict[str, Any], List[str]]:
    """Verify SHA-384(im4p_prefix || approved_stage1_macho || im4p_payp) == fuos.DGST
    and validate the IM4P 'fuos' framing. For compressed objects the approved
    bytes are the exact LZFSE stream. No decoding or recompression is performed."""
    errors: List[str] = []
    info: Dict[str, Any] = {}
    full_im4p = im4p_prefix + approved_stage1_macho + im4p_payp
    computed_dgst = hashlib.sha384(full_im4p).hexdigest()
    info["computed_fuos_dgst"] = computed_dgst
    info["expected_fuos_dgst"] = expected_fuos_dgst_hex.lower()

    try:
        seq = parse_der(full_im4p)
        if seq.tag_class != 0 or not seq.constructed or seq.tag != 0x10:
            errors.append("Reassembled IM4P is not a DER SEQUENCE")
        else:
            ch = seq.children()
            if len(ch) not in (4, 5, 6):
                errors.append(f"IM4P must contain 4 to 6 elements (got {len(ch)})")
            else:
                for idx, field_name in ((0, "magic"), (1, "type"), (2, "description")):
                    if ch[idx].tag_class != 0 or ch[idx].constructed or ch[idx].tag != 0x16:
                        errors.append(f"IM4P {field_name} element [{idx}] must be primitive IA5String")
                if ch[0].value != b"IM4P":
                    errors.append(f"IM4P magic mismatch: {ch[0].value!r}")
                if ch[1].value != b"fuos":
                    errors.append(f"IM4P type expected 'fuos', got {ch[1].value!r}")
                if not ch[2].value.isascii():
                    raise DerError("Non-ASCII IM4P description")
                info["im4p_description"] = ch[2].value.decode("ascii")
                if (
                    ch[3].tag_class != 0
                    or ch[3].constructed
                    or ch[3].tag != 0x04
                    or not hmac.compare_digest(ch[3].value, approved_stage1_macho)
                ):
                    errors.append("IM4P payload OCTET STRING does not match approved_stage1_macho")
                if not approved_stage1_macho or len(im4p_payp) != sum(len(n.raw) for n in ch[4:]):
                    raise DerError("Invalid IM4P payload boundary")
                _validate_im4p_tail(ch[4:], info)
    except DerError as e:
        errors.append(f"IM4P framing validation failed: {e}")

    if not _ct_eq_str(computed_dgst, expected_fuos_dgst_hex.lower()):
        errors.append("Stage 1 IM4P SHA-384 digest does not match fuos.im4m fuos.DGST")

    return (len(errors) == 0), info, errors


# ---------------------------------------------------------------------------
# 8. Raw SEP `oskc2` / `oska` / `osc` / `oa` ASN.1 Attestation Response Parser
# ---------------------------------------------------------------------------


@dataclass
class ParsedAttestBlob:
    role: str  # "oskBlob" | "selfBlob" | "aaBlob"
    blob_version: int
    sig_alg_oid: str
    signature_der: Optional[bytes]
    spki_der: Optional[bytes]
    spki_sha256: Optional[str]
    curve_oid: Optional[str]
    pka_header_raw: Optional[bytes]
    pka_flags: int
    pka_flag_names: List[str]
    pka_slots: Dict[int, bytes]  # context tag [1]..[14] -> raw bytes
    tbs_signed_bytes: bytes  # exact PKA_DIGEST_SLOT_ORDER preimage
    digest_hash_name: Optional[str] = None  # "sha384" (P-384) or "sha256" (P-256)
    signature_verified_by_self_spki: Optional[bool] = None
    signature_verified_by_certified_leaf: Optional[bool] = None
    spki_matches_certified_leaf: bool = False


AURORA_MEASURED_BOOT_SLOT_UUID = bytes.fromhex("ebf955d9c5655d26a59babedaafdcc7f")
RKO_SEALED_HASHES_BOUND = 0x100
_MBL_HEADER = struct.Struct("<8sIIII16s48s")
_MBL_ENTRY = struct.Struct("<IIII48s64s")


@dataclass(frozen=True)
class ParsedSealedHash:
    uuid: bytes
    flags: int
    cdhash: bytes
    digest: bytes

    @property
    def is_locked(self) -> bool:
        return self.flags in (0x00, 0x06)


class _InvalidSealedHash(DerError):
    """A v0 slot violates the measured boot digest profile."""


def _parse_sealed_hashes(octets: Asn1Node, out: "ParsedSepAttestation") -> None:
    """[11] EXPLICIT OCTET STRING containing a DER SEQUENCE OF v0 slots."""
    if octets.raw[0] != 0x04:
        raise DerError("Expected primitive OCTET STRING in meta[11]")
    slots = parse_der(octets.value)
    if slots.raw[0] != 0x30:
        raise DerError("Expected sealedHashes SEQUENCE")
    seen = set()
    for entry in slots.children():
        if entry.raw[0] != 0x30:
            raise DerError("Expected sealedHashes entry SEQUENCE")
        fields = entry.children()
        if len(fields) != 2 or fields[0].raw != b"\x80\x01\x00" or fields[1].raw[0] != 0x81:
            raise DerError("Expected sealedHashes v0 implicit [0] INTEGER and [1] OCTET STRING")
        raw = fields[1].value
        if len(raw) != 86 or raw[37] > 48:
            raise DerError("Invalid sealedHashes value or digest length")
        uuid, digest_len = raw[:16], raw[37]
        if uuid == AURORA_MEASURED_BOOT_SLOT_UUID and digest_len != 48:
            raise _InvalidSealedHash("Aurora slot requires a 48-byte SHA-384 digest")
        if any(raw[38 + digest_len:]):
            raise _InvalidSealedHash("Nonzero sealedHashes digest padding")
        if uuid in seen:
            raise DerError("Duplicate sealedHashes UUID")
        seen.add(uuid)
        out.sealed_hashes.append((uuid, raw[16:]))
        out.parsed_sealed_hashes.append(ParsedSealedHash(uuid, raw[16], raw[17:37], raw[38:38 + digest_len]))


@dataclass(frozen=True)
class MblEntry:
    event_type: int
    verdict: int
    component: str
    component_sha384: bytes


@dataclass(frozen=True)
class ParsedMeasuredBootLog:
    slot_uuid: bytes
    slot_flags: int
    final_digest: bytes
    entries: Tuple[MblEntry, ...]


STAGE1_SIG_ALG_NONE = 0
STAGE1_SIG_ALG_ED25519 = 1
STAGE1_SIG_ALG_HYBRID_MLDSA65 = 2
STAGE1_SIG_ALG_NAMES: Dict[int, str] = {
    STAGE1_SIG_ALG_NONE: "none",
    STAGE1_SIG_ALG_ED25519: "ed25519",
    STAGE1_SIG_ALG_HYBRID_MLDSA65: "ed25519+ml-dsa-65",
}
_STAGE1_ALG_TOKENS: Dict[str, int] = {
    "0": STAGE1_SIG_ALG_NONE,
    "none": STAGE1_SIG_ALG_NONE,
    "1": STAGE1_SIG_ALG_ED25519,
    "ed25519": STAGE1_SIG_ALG_ED25519,
    "aursig01": STAGE1_SIG_ALG_ED25519,
    "2": STAGE1_SIG_ALG_HYBRID_MLDSA65,
    "ed25519+ml-dsa-65": STAGE1_SIG_ALG_HYBRID_MLDSA65,
    "hybrid-mldsa65": STAGE1_SIG_ALG_HYBRID_MLDSA65,
    "aursig02": STAGE1_SIG_ALG_HYBRID_MLDSA65,
}
SECBOOT_VERDICT_TO_CODE: Dict[str, int] = {
    "verified": 0,
    "bad-format": 1,
    "unknown-key": 2,
    "bad-signature": 3,
    "rollback": 4,
    "unsigned": 5,
    "measured": 6,
    "test-key": 7,
}
_PREV_STAGE_LABEL_RE = re.compile(r"\Aprev-stage-[0-9]+\Z")
_HEX16_RE = re.compile(r"\A[0-9a-f]{16}\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_UINT_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z")


@dataclass(frozen=True)
class PrevStageEvidence:
    """Parsed ``chosen/aurora,measure-N`` (``prev-stage-N``) hand-off evidence string."""

    stage: str
    policy: str
    component: str
    verdict: str
    verdict_code: int
    key_id: str
    security_version: int
    sha256: str
    sig_alg: int
    alg_explicit: bool
    raw: str

    @property
    def is_pq_hybrid(self) -> bool:
        return self.sig_alg == STAGE1_SIG_ALG_HYBRID_MLDSA65

    @property
    def sig_alg_name(self) -> str:
        return STAGE1_SIG_ALG_NAMES[self.sig_alg]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage": self.stage,
            "policy": self.policy,
            "component": self.component,
            "verdict": self.verdict,
            "verdict_code": self.verdict_code,
            "key_id": self.key_id,
            "security_version": self.security_version,
            "sha256": self.sha256,
            "sig_alg": self.sig_alg,
            "sig_alg_name": self.sig_alg_name,
            "alg_explicit": self.alg_explicit,
            "pq_verified": self.is_pq_hybrid and self.verdict_code == 0,
        }


def parse_prev_stage_evidence(raw: Union[str, bytes]) -> PrevStageEvidence:
    """Parse a 7-field (b21/b22) or 8-field (b23 PQ-tagged) ``prev-stage-N`` evidence string."""
    if isinstance(raw, (bytes, bytearray)):
        if b"\x00" in raw:
            raise ValueError("prev-stage evidence must not contain NUL bytes")
        try:
            text = bytes(raw).decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("prev-stage evidence must be ASCII") from exc
    elif isinstance(raw, str):
        if "\x00" in raw or not raw.isascii():
            raise ValueError("prev-stage evidence must be NUL-free ASCII")
        text = raw
    else:
        raise ValueError("prev-stage evidence must be str or bytes")

    fields = text.split(";")
    if len(fields) not in (7, 8):
        raise ValueError(f"Expected 7 or 8 semicolon-separated prev-stage fields, got {len(fields)}")
    stage, policy, component, verdict, key_id, secver_s, sha256_s = fields[:7]
    if not stage or not all(32 < ord(ch) < 127 for ch in stage):
        raise ValueError(f"Invalid prev-stage stage field: {stage!r}")
    if policy not in ("off", "audit", "enforce"):
        raise ValueError(f"Invalid prev-stage policy field: {policy!r}")
    if component != "next-stage":
        raise ValueError(f"Unexpected prev-stage component: {component!r}")
    verdict_code = SECBOOT_VERDICT_TO_CODE.get(verdict)
    if verdict_code is None:
        raise ValueError(f"Unknown prev-stage verdict: {verdict!r}")
    if _HEX16_RE.fullmatch(key_id) is None:
        raise ValueError(f"Invalid prev-stage key_id: {key_id!r}")
    if _UINT_RE.fullmatch(secver_s) is None:
        raise ValueError(f"Invalid prev-stage security_version: {secver_s!r}")
    secver = int(secver_s, 10)
    if secver >= (1 << 32):
        raise ValueError(f"prev-stage security_version out of uint32 range: {secver}")
    if _HEX64_RE.fullmatch(sha256_s) is None:
        raise ValueError(f"Invalid prev-stage sha256: {sha256_s!r}")

    unsigned_verdict = verdict in ("unsigned", "measured")
    if len(fields) == 7:
        alg_explicit = False
        if unsigned_verdict:
            if key_id != "0" * 16:
                raise ValueError("Unsigned/measured prev-stage evidence must have all-zero key_id")
            sig_alg = STAGE1_SIG_ALG_NONE
        else:
            sig_alg = STAGE1_SIG_ALG_ED25519
    else:
        alg_explicit = True
        alg_tok = fields[7].lower()
        if alg_tok not in _STAGE1_ALG_TOKENS:
            raise ValueError(f"Unknown prev-stage signature algorithm: {fields[7]!r}")
        sig_alg = _STAGE1_ALG_TOKENS[alg_tok]
        if unsigned_verdict:
            if sig_alg != STAGE1_SIG_ALG_NONE or key_id != "0" * 16:
                raise ValueError("Unsigned/measured prev-stage evidence cannot declare a signing algorithm or key_id")
        elif sig_alg == STAGE1_SIG_ALG_NONE:
            raise ValueError(f"Signed verdict {verdict!r} cannot declare alg=none")

    return PrevStageEvidence(
        stage=stage,
        policy=policy,
        component=component,
        verdict=verdict,
        verdict_code=verdict_code,
        key_id=key_id,
        security_version=secver,
        sha256=sha256_s,
        sig_alg=sig_alg,
        alg_explicit=alg_explicit,
        raw=text,
    )


def parse_measured_boot_log(blob: bytes) -> ParsedMeasuredBootLog:
    """Check AURMBL01 framing and replay. Only the signed SEP slot authenticates the result."""
    if len(blob) < _MBL_HEADER.size:
        raise ValueError("Truncated AURMBL01 header")
    magic, version, count, flags, total, uuid, digest = _MBL_HEADER.unpack_from(blob)
    if magic != b"AURMBL01" or version != 1 or not count:
        raise ValueError("Invalid AURMBL01 magic, version or count")
    if total != len(blob) or total != _MBL_HEADER.size + count * _MBL_ENTRY.size:
        raise ValueError("Invalid AURMBL01 total length")
    replay = hashlib.sha384()
    entries = []
    names = set()
    for i in range(count):
        # data_len describes the source component. It is unsigned and never used for appraisal.
        seq, kind, verdict, _, sha, padded = _MBL_ENTRY.unpack_from(blob, _MBL_HEADER.size + i * _MBL_ENTRY.size)
        if seq != i:
            raise ValueError("Invalid AURMBL01 sequence")
        if not 1 <= kind <= 9:
            raise ValueError("Unknown AURMBL01 event type")
        name, nul, padding = padded.partition(b"\0")
        if not name or not nul or any(padding) or not name.isascii():
            raise ValueError("Invalid AURMBL01 component name or padding")
        if name in names:
            raise ValueError("Duplicate AURMBL01 component name")
        names.add(name)
        event = b"AURORA-MBL-V1\0" + struct.pack("<II", kind, verdict) + name + nul + sha
        replay.update(hashlib.sha384(event).digest())
        entries.append(MblEntry(kind, verdict, name.decode("ascii"), sha))
    if not hmac.compare_digest(replay.digest(), digest):
        raise ValueError("AURMBL01 replay disagrees with header")
    return ParsedMeasuredBootLog(uuid, flags, digest, tuple(entries))


def _appraise_log(
    blob: bytes, slot: ParsedSealedHash, components: Mapping[str, bytes], verdicts: Mapping[str, int],
    expected_event_sequence: Optional[Sequence[MblEntry]] = None,
    *,
    prev_stage_evidence: Optional[Mapping[str, Union[str, bytes]]] = None,
    require_pq_stage1: bool = False,
    min_stage2_security_version: Optional[int] = None,
    allowed_stage1_key_ids: Optional[Collection[str]] = None,
) -> Dict[str, Any]:
    log = parse_measured_boot_log(blob)
    if log.slot_uuid != slot.uuid or log.slot_flags != slot.flags or not hmac.compare_digest(log.final_digest, slot.digest):
        raise ValueError("AURMBL01 UUID, flags or digest disagree with signed meta[11]")
    if not components or components.keys() != verdicts.keys():
        raise ValueError("Require a digest and verdict for each expected component")
    if expected_event_sequence is not None and (
        not isinstance(expected_event_sequence, Sequence)
        or tuple(expected_event_sequence) != log.entries
        or any(not _is_strict_int(entry.event_type) or not _is_strict_int(entry.verdict)
               or not isinstance(entry.component_sha384, bytes) for entry in expected_event_sequence)
    ):
        raise ValueError("Unexpected measured boot event sequence")
    by_name = {entry.component: entry for entry in log.entries}
    for name, expected in components.items():
        if name not in by_name:
            raise ValueError(f"Missing {name!r} measurement")
        if not isinstance(expected, bytes) or not hmac.compare_digest(by_name[name].component_sha384, expected):
            raise ValueError(f"Unexpected SHA-384 for {name!r}")
        if not _is_strict_int(verdicts[name]) or by_name[name].verdict != verdicts[name]:
            raise ValueError(f"Unexpected verdict for {name!r}")

    if min_stage2_security_version is not None:
        if not _is_strict_int(min_stage2_security_version) or not (0 <= min_stage2_security_version < (1 << 32)):
            raise ValueError("min_stage2_security_version must be a uint32 integer")

    allowed_key_id_set: Optional[frozenset[str]] = None
    if allowed_stage1_key_ids is not None:
        if isinstance(allowed_stage1_key_ids, (str, bytes)) or not isinstance(allowed_stage1_key_ids, Collection):
            raise ValueError("allowed_stage1_key_ids must be a non-empty collection of 16-hex key IDs")
        norm_kids: List[str] = []
        for kid in allowed_stage1_key_ids:
            if not isinstance(kid, str) or _HEX16_RE.fullmatch(kid.lower()) is None:
                raise ValueError(f"Invalid Stage 1 key_id in allowlist: {kid!r}")
            norm_kids.append(kid.lower())
        if not norm_kids:
            raise ValueError("allowed_stage1_key_ids must be non-empty")
        allowed_key_id_set = frozenset(norm_kids)

    mbl_prev_labels = sorted(
        (name for name in by_name if _PREV_STAGE_LABEL_RE.fullmatch(name)),
        key=lambda s: int(s.split("-")[-1]),
    )

    parsed_prev: Dict[str, PrevStageEvidence] = {}
    if prev_stage_evidence is not None:
        if not isinstance(prev_stage_evidence, Mapping):
            raise ValueError("prev_stage_evidence must be a mapping of prev-stage-N labels to raw strings")
        for label, raw_ev in prev_stage_evidence.items():
            if not isinstance(label, str) or _PREV_STAGE_LABEL_RE.fullmatch(label) is None:
                raise ValueError(f"Invalid prev-stage evidence label: {label!r}")
            if label not in by_name:
                raise ValueError(f"prev-stage evidence supplied for absent AURMBL01 entry {label!r}")
            ev = parse_prev_stage_evidence(raw_ev)
            ev_sha384 = hashlib.sha384(ev.raw.encode("ascii")).digest()
            if not hmac.compare_digest(ev_sha384, by_name[label].component_sha384):
                raise ValueError(f"SHA-384 mismatch binding {label!r} evidence to AURMBL01")
            if ev.verdict_code != by_name[label].verdict:
                raise ValueError(
                    f"Verdict mismatch binding {label!r} evidence ({ev.verdict_code}) "
                    f"to AURMBL01 ({by_name[label].verdict})"
                )
            parsed_prev[label] = ev

    need_prev_policy = bool(
        require_pq_stage1
        or min_stage2_security_version is not None
        or allowed_key_id_set is not None
    )
    if need_prev_policy:
        if "prev-stage-0" not in by_name:
            raise ValueError("Stage 1 PQ/rollback/key policy requires prev-stage-0 measurement in AURMBL01")
        missing_ev = [lbl for lbl in mbl_prev_labels if lbl not in parsed_prev]
        if missing_ev:
            raise ValueError(f"Missing authenticated prev-stage evidence for: {', '.join(missing_ev)}")
        for lbl in mbl_prev_labels:
            ev = parsed_prev[lbl]
            if require_pq_stage1:
                if ev.verdict_code != 0:
                    raise ValueError(
                        f"PQ Stage 1 policy rejected {lbl!r} with non-verified verdict {ev.verdict!r}"
                    )
                if not ev.is_pq_hybrid:
                    raise ValueError(
                        f"PQ Stage 1 policy rejected classic/unauthenticated {lbl!r} "
                        f"(sig_alg={ev.sig_alg}/{ev.sig_alg_name}; require alg=2 ed25519+ml-dsa-65)"
                    )
            if min_stage2_security_version is not None and ev.security_version < min_stage2_security_version:
                raise ValueError(
                    f"Stage 1 rollback rejected on {lbl!r}: security_version ({ev.security_version}) "
                    f"< minimum ({min_stage2_security_version})"
                )
            if allowed_key_id_set is not None and ev.key_id not in allowed_key_id_set:
                raise ValueError(f"Stage 1 key_id {ev.key_id!r} on {lbl!r} is not in allowed_stage1_key_ids")

    stage1_entry = by_name.get("stage1-info")
    all_prev_covered = bool(mbl_prev_labels) and all(lbl in parsed_prev for lbl in mbl_prev_labels)
    ordered_prev = [parsed_prev[lbl] for lbl in mbl_prev_labels if lbl in parsed_prev]
    eff_alg = min((ev.sig_alg for ev in ordered_prev), default=None) if all_prev_covered else None
    stage1_info: Dict[str, Any] = {
        "present": stage1_entry is not None,
        "verdict": stage1_entry.verdict if stage1_entry is not None else None,
        "sha384": stage1_entry.component_sha384.hex() if stage1_entry is not None else None,
        "prev_stage_labels": mbl_prev_labels,
        "prev_stage_count": len(mbl_prev_labels),
        "prev_stage_evidence_verified": all_prev_covered,
        "sig_alg": eff_alg,
        "sig_alg_name": STAGE1_SIG_ALG_NAMES[eff_alg] if eff_alg is not None else None,
        "pq_verified": bool(
            all_prev_covered and ordered_prev and all(ev.is_pq_hybrid and ev.verdict_code == 0 for ev in ordered_prev)
        ),
        "pq_policy_required": bool(require_pq_stage1),
        "min_security_version": min((ev.security_version for ev in ordered_prev), default=None),
        "key_ids": [ev.key_id for ev in ordered_prev],
        "policies": [ev.policy for ev in ordered_prev],
    }

    result: Dict[str, Any] = {
        "slot_uuid": slot.uuid.hex(),
        "flags": slot.flags,
        "digest": slot.digest.hex(),
        "event_count": len(log.entries),
        "checked_components": list(components),
        "stage1_info": stage1_info,
    }
    if parsed_prev:
        result["prev_stages"] = {lbl: parsed_prev[lbl].to_dict() for lbl in sorted(parsed_prev)}
    return result


@dataclass
class ParsedSepAttestation:
    header_version: int  # 0 (full certificate request / collection) or 3 (simple)
    raw_der: bytes
    outer_tbs_der: Optional[bytes] = None
    outer_sig_alg_oid: Optional[str] = None
    outer_signature_der: Optional[bytes] = None
    outer_sig_verified_by_osk: Optional[bool] = None
    outer_sig_verified_by_certified_leaf: Optional[bool] = None
    v3_digest_ok: Optional[bool] = None
    subject_or_meta_raw: Optional[bytes] = None
    osk_blob: Optional[ParsedAttestBlob] = None
    self_blob: Optional[ParsedAttestBlob] = None
    aa_blob: Optional[ParsedAttestBlob] = None
    params: Dict[str, Any] = field(default_factory=dict)
    raw_params: Dict[int, bytes] = field(default_factory=dict)
    tbpm_bytes: Optional[bytes] = None  # 48-byte big-endian TBPM matching recomputed LocalPolicy TBPM
    tbpm_source: Optional[str] = None
    tbpm_raw_slot7: Optional[bytes] = None  # raw 52-byte b"tbpm" + reversed(TBPM) from slot [7]
    tbpm_slot14_bytes: Optional[bytes] = None  # 48-byte TBPM from slot [14] (useTBMAP) if present
    meta_seal_data_a_matches_slot6: Optional[bool] = None
    meta_seal_data_b_matches_slot7: Optional[bool] = None
    hw_illb_raw: Optional[bytes] = None  # 48-byte raw from slot [6] (b"illb" + 48 B)
    hw_sepi_raw: Optional[bytes] = None  # 48-byte raw from slot [2] (b"sepi" + 48 B)
    hw_chip: Optional[int] = None  # u32 BE from slot [3][0:4]
    hw_ecid: Optional[int] = None  # u64 BE from slot [3][12:20]
    hw_chip_rev: Optional[int] = None  # from slot [4]
    hw_board_id: Optional[int] = None  # u32 LE from slot [12] if present
    hw_aon_security: Optional[int] = None  # u32 LE from slot [8]
    hw_aon_security_mask: Optional[int] = None  # u32 LE from slot [9]
    hw_custom_os_code: Optional[bool] = None  # bit 27 of hw_aon_security
    nonce_bytes: Optional[bytes] = None
    nonce_slot_bytes: Optional[bytes] = None
    sealed_hashes: List[Tuple[bytes, bytes]] = field(default_factory=list)
    parsed_sealed_hashes: List[ParsedSealedHash] = field(default_factory=list)


def build_attest_blob_preimage(
    spki_der: bytes,
    pka_header_raw: Optional[bytes],
    pka_slots: Dict[int, bytes],
) -> Tuple[str, bytes]:
    """Construct the canonical wire-format PKA digest preimage for an attest blob.

    1. Extract uncompressed EC public key from ``spki_der`` (P-256 or P-384) and strip the
       leading ``0x04`` uncompressed point tag -> raw ``X || Y`` (96 B for P-384, 64 B for P-256).
    2. Concatenate present context tags ``[0]..[14]`` in ``PKA_DIGEST_SLOT_ORDER``
       (NOT DER tag order):
       ``pub_xy || [0] || [1] || [2] || [5] || [3] || [4] || [8] || [9] || [6] || [7] || [10] || [11] || [12] || [13] || [14]``
       using the inner ``OCTET STRING`` value bytes of each present tag.
    3. Digest algorithm is selected strictly by the attested blob's own ``spki`` curve:
       ``sha384`` for P-384 (``1.3.132.0.34``), ``sha256`` for P-256 (``1.2.840.10045.3.1.7``).
    """
    curve_oid, point = spki_ec_point(spki_der)
    if curve_oid == OID_SECP384R1:
        expected_len = 97  # 0x04 + 96B (X || Y)
        hash_name = "sha384"
    elif curve_oid == OID_SECP256R1:
        expected_len = 65  # 0x04 + 64B (X || Y)
        hash_name = "sha256"
    else:
        raise DerError(f"Unsupported attest blob EC curve OID: {curve_oid}")

    if len(point) != expected_len or point[0] != 0x04:
        raise DerError(
            f"Expected uncompressed EC point of length {expected_len} starting with 0x04, "
            f"got len={len(point)} prefix={point[:1].hex()}"
        )

    parts: List[bytes] = [point[1:]]
    for tag in PKA_DIGEST_SLOT_ORDER:
        if tag == 0:
            if pka_header_raw is not None:
                parts.append(pka_header_raw)
        elif tag in pka_slots:
            parts.append(pka_slots[tag])
    return hash_name, b"".join(parts)


def _decode_pka_flags(mask: int) -> List[str]:
    return [name for bit, name in sorted(PKA_FLAGS.items()) if mask & bit]


def _parse_pka_header_mask(hdr8: bytes) -> int:
    """Parse strictly little-endian u32 PKA flags bitmask from 8-byte [0] PKA header."""
    if len(hdr8) != 8:
        return 0
    return int.from_bytes(hdr8[4:8], "little")


def parse_attest_blob(node: Asn1Node, role: str) -> ParsedAttestBlob:
    """Parse an inner attest blob SEQUENCE.

    Strictly rejects duplicate context tags, unknown context tags outside [0]..[14],
    non-context trailing elements, and malformed OCTET STRING wrappers.
    """
    if node.tag_class != 0 or not node.constructed or node.tag != 0x10:
        raise DerError(f"{role} is not a SEQUENCE")
    ch = node.children()
    if len(ch) < 3:
        raise DerError(f"{role} too short ({len(ch)} elements)")

    blob_version = ch[0].as_int()
    if ch[1].constructed:
        alg_ch = ch[1].children()
        if not alg_ch or alg_ch[0].tag_class != 0 or alg_ch[0].constructed or alg_ch[0].tag != 0x06:
            raise DerError(f"{role} signatureAlgorithm missing OID")
        sig_alg_oid = alg_ch[0].as_oid()
    else:
        if ch[1].tag_class != 0 or ch[1].tag != 0x06:
            raise DerError(f"{role} signatureAlgorithm must be OID or AlgorithmIdentifier SEQUENCE")
        sig_alg_oid = ch[1].as_oid()

    idx = 2
    signature_der: Optional[bytes] = None
    if idx < len(ch) and ch[idx].tag_class == 0 and ch[idx].tag == 0x03:
        signature_der = ch[idx].as_bit_string()
        idx += 1

    spki_der: Optional[bytes] = None
    spki_hash: Optional[str] = None
    curve_oid: Optional[str] = None
    if idx < len(ch) and ch[idx].tag_class == 0 and ch[idx].constructed and ch[idx].tag == 0x10:
        spki_der = ch[idx].raw
        try:
            curve_oid, _ = spki_ec_point(spki_der)
            spki_hash = spki_sha256(spki_der)
        except DerError:
            pass
        idx += 1

    pka_header_raw: Optional[bytes] = None
    pka_flags = 0
    pka_slots: Dict[int, bytes] = {}
    for item in ch[idx:]:
        if item.tag_class != 2:
            raise DerError(
                f"{role} contains unexpected non-context ASN.1 tag (class={item.tag_class}, tag={item.tag})"
            )
        if item.tag < 0 or item.tag > 14:
            raise DerError(f"{role} contains unknown context tag [{item.tag}] (permitted: [0]..[14])")
        if item.constructed:
            inner_list = item.children()
            if (
                len(inner_list) != 1
                or inner_list[0].tag_class != 0
                or inner_list[0].tag != 0x04
                or inner_list[0].constructed
            ):
                raise DerError(f"{role} context tag [{item.tag}] must wrap a single primitive OCTET STRING")
            val = inner_list[0].value
        else:
            val = item.value

        if item.tag == 0:
            if pka_header_raw is not None:
                raise DerError(f"{role} contains duplicate context tag [0]")
            pka_header_raw = val
            pka_flags = _parse_pka_header_mask(val)
        else:
            if item.tag in pka_slots:
                raise DerError(f"{role} contains duplicate context tag [{item.tag}]")
            pka_slots[item.tag] = val

    digest_hash_name: Optional[str] = None
    tbs_signed_bytes = b""
    if blob_version == 2 and spki_der is not None:
        try:
            digest_hash_name, tbs_signed_bytes = build_attest_blob_preimage(
                spki_der, pka_header_raw, pka_slots
            )
        except DerError:
            digest_hash_name = None
            tbs_signed_bytes = b""

    return ParsedAttestBlob(
        role=role,
        blob_version=blob_version,
        sig_alg_oid=sig_alg_oid,
        signature_der=signature_der,
        spki_der=spki_der,
        spki_sha256=spki_hash,
        curve_oid=curve_oid,
        pka_header_raw=pka_header_raw,
        pka_flags=pka_flags,
        pka_flag_names=_decode_pka_flags(pka_flags),
        pka_slots=pka_slots,
        tbs_signed_bytes=tbs_signed_bytes,
        digest_hash_name=digest_hash_name,
    )


def _extract_context_params(nodes: Sequence[Asn1Node], out: ParsedSepAttestation) -> None:
    """Parse [0]..[22] attestation context parameter tags (strictly rejecting duplicates)."""
    for item in nodes:
        if item.tag_class != 2:
            continue
        tag = item.tag
        if tag in out.raw_params:
            raise DerError(f"Duplicate attestation context parameter tag [{tag}]")
        if tag in (7, 11):
            if not item.constructed:
                raise DerError(f"Expected explicit meta[{tag}]")
            inner = parse_der(item.value)
        elif item.constructed:
            ich = item.children()
            inner = ich[0] if ich else item
        else:
            inner = item
        out.raw_params[tag] = inner.value
        name = ATTEST_PARAM_TAGS.get(tag, f"tag_{tag}")

        if tag == 1:  # nonce
            out.nonce_bytes = inner.value
            out.params[name] = inner.value.hex()
        elif tag == 10:  # purpose
            pv = inner.as_int() if inner.tag_class == 0 and inner.tag == 0x02 else int.from_bytes(inner.value, "big")
            out.params[name] = ATTEST_PURPOSES.get(pv, pv)
        elif tag == 14:  # osType
            ov = inner.as_int() if inner.tag_class == 0 and inner.tag == 0x02 else int.from_bytes(inner.value, "big")
            out.params[name] = ATTEST_OS_TYPES.get(ov, ov)
        elif tag == 7:
            if inner.raw[0] != 0x02:
                raise DerError("Expected explicit meta[7] keyOptions INTEGER")
            options = inner.as_uint()
            if options.bit_length() > 64:
                raise DerError("Oversized keyOptions")
            out.params[name] = options
        elif tag == 11:
            _parse_sealed_hashes(inner, out)
            out.params[name] = [
                {"uuid": sh.uuid.hex(), "flags": sh.flags, "cdhash": sh.cdhash.hex(),
                 "digest": sh.digest.hex(), "locked": sh.is_locked}
                for sh in out.parsed_sealed_hashes
            ]
        elif inner.tag_class == 0 and inner.tag == 0x02:
            out.params[name] = inner.as_int()
        elif inner.tag_class == 0 and inner.tag == 0x01:
            out.params[name] = inner.as_bool()
        else:
            out.params[name] = inner.value.hex()


def parse_sep_attestation(der: bytes) -> ParsedSepAttestation:
    """Parse raw ``oskc2`` / ``oska`` / ``osc`` ASN.1 attestation response (header v0 or v3)."""
    root = parse_der(der)
    if root.tag_class != 0 or not root.constructed or root.tag != 0x10:
        raise DerError("Attestation response is not an ASN.1 SEQUENCE")
    ch = root.children()
    if len(ch) < 2:
        raise DerError("Attestation response SEQUENCE too short")

    # Header version 3: SEQUENCE { INTEGER(3), body SEQUENCE { INTEGER(3), digest(32B), [0]..[31] } }
    if ch[0].tag_class == 0 and ch[0].tag == 0x02 and ch[0].as_int() == 3:
        body = ch[1]
        bch = body.children()
        if len(bch) < 2:
            raise DerError("Header v3 body too short")
        inner_ver = bch[0].as_int()
        if inner_ver != 3:
            raise DerError(f"Expected header v3 inner version 3, got {inner_ver}")
        digest_oct = bch[1].value
        items = bch[2:]
        items_raw = b"".join(x.raw for x in items)
        v3_digest_ok = hmac.compare_digest(hashlib.sha256(items_raw).digest(), digest_oct)

        res = ParsedSepAttestation(
            header_version=3,
            raw_der=der,
            v3_digest_ok=v3_digest_ok,
        )
        other_items: List[Asn1Node] = []
        for it in items:
            if it.tag_class == 2 and it.tag == 0 and it.constructed:
                inner_nodes = it.children()
                if len(inner_nodes) == 1 and inner_nodes[0].tag_class == 0 and inner_nodes[0].tag == 0x10:
                    sub = inner_nodes[0].children()
                    if len(sub) >= 3 and sub[0].tag_class == 0 and sub[0].tag == 0x02:
                        if res.aa_blob is not None:
                            raise DerError("Duplicate [0] aaBlob container in Header v3 attestation")
                        res.subject_or_meta_raw = sub[1].raw
                        res.aa_blob = parse_attest_blob(sub[2], "aaBlob")
                        if len(sub) > 3:
                            _extract_context_params(sub[3:], res)
                        continue
                other_items.append(it)
            else:
                other_items.append(it)
        _extract_context_params(other_items, res)
    else:
        # Header version 0: SEQUENCE { tbsRequest, sigAlg, signature }
        if len(ch) != 3:
            raise DerError(f"Header v0 expected 3 elements (tbs, sigAlg, sig), got {len(ch)}")
        tbs_node, sig_alg_node, sig_bits = ch
        if sig_alg_node.constructed:
            alg_ch = sig_alg_node.children()
            if not alg_ch or alg_ch[0].tag_class != 0 or alg_ch[0].constructed or alg_ch[0].tag != 0x06:
                raise DerError("Header v0 outer signatureAlgorithm missing OID")
            sig_alg_oid = alg_ch[0].as_oid()
        else:
            if sig_alg_node.tag_class != 0 or sig_alg_node.tag != 0x06:
                raise DerError("Header v0 outer signatureAlgorithm must be OID or AlgorithmIdentifier SEQUENCE")
            sig_alg_oid = sig_alg_node.as_oid()
        sig_der = sig_bits.as_bit_string()

        tbs_ch = tbs_node.children()
        if len(tbs_ch) < 4:
            raise DerError(f"Header v0 tbsRequest too short ({len(tbs_ch)} elements)")
        req_ver = tbs_ch[0].as_int()
        if req_ver != 1:
            raise DerError(f"Header v0 expected tbsRequest version 1, got {req_ver}")

        res = ParsedSepAttestation(
            header_version=0,
            raw_der=der,
            outer_tbs_der=tbs_node.raw,
            outer_sig_alg_oid=sig_alg_oid,
            outer_signature_der=sig_der,
            subject_or_meta_raw=tbs_ch[1].raw,
            osk_blob=parse_attest_blob(tbs_ch[2], "oskBlob"),
            self_blob=parse_attest_blob(tbs_ch[3], "selfBlob"),
        )

        if tbs_ch[1].constructed:
            _extract_context_params(tbs_ch[1].children(), res)

        if 11 in res.raw_params and tbs_ch[1].raw[0] != 0x30:
            raise DerError("Expected Header v0 metadata SEQUENCE for sealedHashes")
        for extra in tbs_ch[4:]:
            if extra.tag_class == 2 and extra.tag in (7, 11):
                raise DerError("keyOptions and sealedHashes must be inside Header v0 metadata")
            if extra.tag_class == 2 and extra.tag == 0 and extra.constructed:
                inner = extra.children()
                if inner and inner[0].tag_class == 0 and inner[0].constructed and inner[0].tag == 0x10:
                    if res.aa_blob is not None:
                        raise DerError("Duplicate [0] aaBlob in Header v0 tbsRequest")
                    res.aa_blob = parse_attest_blob(inner[0], "aaBlob")
                    continue
            _extract_context_params([extra], res)

    # Extract hardware measurements EXCLUSIVELY from the authoritative hardware blob:
    # - Header v0: EXCLUSIVELY `res.osk_blob` (NEVER fall back to `aa_blob` or `self_blob`)
    # - Header v3: `res.aa_blob` (sole blob in Header v3 envelope)
    hw_blob = res.osk_blob if res.header_version == 0 else res.aa_blob
    if hw_blob is not None:
        if 2 in hw_blob.pka_slots:
            s2 = hw_blob.pka_slots[2]
            if len(s2) == 52 and s2[:4] == b"sepi":
                res.hw_sepi_raw = s2[4:]
        if 3 in hw_blob.pka_slots:
            s3 = hw_blob.pka_slots[3]
            if len(s3) == 20:
                res.hw_chip = int.from_bytes(s3[0:4], "big")
                res.hw_ecid = int.from_bytes(s3[12:20], "big")
        if 4 in hw_blob.pka_slots:
            s4 = hw_blob.pka_slots[4]
            if len(s4) == 1:
                res.hw_chip_rev = s4[0]
        if 6 in hw_blob.pka_slots:
            s6 = hw_blob.pka_slots[6]
            if len(s6) == 52 and s6[:4] == b"illb":
                res.hw_illb_raw = s6[4:]
        if 7 in hw_blob.pka_slots:
            s7 = hw_blob.pka_slots[7]
            if len(s7) == 52 and s7[:4] == b"tbpm":
                res.tbpm_raw_slot7 = s7
                res.tbpm_bytes = s7[4:][::-1]
                res.tbpm_source = f"{hw_blob.role}.pka_slot_10_sealDataAP_B"
        if 8 in hw_blob.pka_slots:
            s8 = hw_blob.pka_slots[8]
            if len(s8) == 4:
                aon_val = int.from_bytes(s8, "little")
                res.hw_aon_security = aon_val
                res.hw_custom_os_code = bool(aon_val & (1 << AON_SECURITY_CUSTOM_OS_BIT))
        if 9 in hw_blob.pka_slots:
            s9 = hw_blob.pka_slots[9]
            if len(s9) == 4:
                res.hw_aon_security_mask = int.from_bytes(s9, "little")
        if 12 in hw_blob.pka_slots:
            s12 = hw_blob.pka_slots[12]
            if len(s12) == 4:
                res.hw_board_id = int.from_bytes(s12, "little")
        if 14 in hw_blob.pka_slots:
            s14 = hw_blob.pka_slots[14]
            if len(s14) == 48:
                res.tbpm_slot14_bytes = s14
                if res.tbpm_bytes is None:
                    res.tbpm_bytes = s14
                    res.tbpm_source = f"{hw_blob.role}.pka_slot_15_useTBMAP"
        if 10 in hw_blob.pka_slots:
            res.nonce_slot_bytes = hw_blob.pka_slots[10]

        if 6 in hw_blob.pka_slots and 8 in res.raw_params:
            res.meta_seal_data_a_matches_slot6 = hmac.compare_digest(res.raw_params[8], hw_blob.pka_slots[6])
        if res.tbpm_raw_slot7 is not None and 9 in res.raw_params:
            res.meta_seal_data_b_matches_slot7 = hmac.compare_digest(res.raw_params[9], res.tbpm_raw_slot7)

    return res


# Convenience aliases
parse_attestation = parse_sep_attestation
parse_sks_attestation = parse_sep_attestation


# ---------------------------------------------------------------------------
# 9. End-to-End Stage 1 Attestation Verifier (5 Gates + 2x2 Matrix)
# ---------------------------------------------------------------------------


@dataclass
class VerificationResult:
    accepted: bool
    verdict: Verdict
    gates: Dict[str, bool]
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "accepted": self.accepted,
            "verdict": self.verdict.value,
            "gates": self.gates,
            "errors": self.errors,
            "warnings": self.warnings,
            "details": self.details,
        }


def _verify_attest_blob_signatures(
    blob: Optional[ParsedAttestBlob],
    certified_leaf_spki: Optional[bytes],
    certified_leaf_sha256: Optional[str],
) -> None:
    if blob is None:
        return
    if (
        certified_leaf_sha256 is not None
        and blob.spki_sha256 is not None
        and _ct_eq_str(blob.spki_sha256, certified_leaf_sha256)
    ):
        blob.spki_matches_certified_leaf = True
    if blob.signature_der is None:
        return
    if blob.sig_alg_oid == OID_UNSIGNED_SELF_BLOB:
        return
    if blob.blob_version != 2 or not blob.tbs_signed_bytes or blob.digest_hash_name is None:
        if certified_leaf_spki is not None:
            blob.signature_verified_by_certified_leaf = False
        if blob.spki_der is not None:
            blob.signature_verified_by_self_spki = False
        return
    # Digest algorithm is selected strictly by the attested blob's own SPKI curve:
    # SHA-384 for P-384, SHA-256 for P-256.
    # In addition, blob.sig_alg_oid is strictly pinned to the SIGNER's curve OID.
    hname = blob.digest_hash_name
    if certified_leaf_spki is not None:
        try:
            leaf_curve, _ = spki_ec_point(certified_leaf_spki)
            expected_leaf_alg = expected_ecdsa_sig_alg_oid_for_curve(leaf_curve)
        except DerError:
            expected_leaf_alg = ""
        if blob.sig_alg_oid != expected_leaf_alg:
            blob.signature_verified_by_certified_leaf = False
        else:
            blob.signature_verified_by_certified_leaf = openssl_ecdsa_verify(
                certified_leaf_spki, blob.tbs_signed_bytes, blob.signature_der, hname
            )
    if blob.spki_der is not None:
        try:
            self_curve, _ = spki_ec_point(blob.spki_der)
            expected_self_alg = expected_ecdsa_sig_alg_oid_for_curve(self_curve)
        except DerError:
            expected_self_alg = ""
        if blob.sig_alg_oid != expected_self_alg:
            blob.signature_verified_by_self_spki = False
        else:
            blob.signature_verified_by_self_spki = openssl_ecdsa_verify(
                blob.spki_der, blob.tbs_signed_bytes, blob.signature_der, hname
            )


def _hardware_measurements_summary(att: ParsedSepAttestation) -> Dict[str, Any]:
    return {
        "tbpm_source": att.tbpm_source,
        "tbpm_hex": att.tbpm_bytes.hex() if att.tbpm_bytes else None,
        "meta_seal_data_a_matches_slot6": att.meta_seal_data_a_matches_slot6,
        "meta_seal_data_b_matches_slot7": att.meta_seal_data_b_matches_slot7,
        "illb_raw_hex": att.hw_illb_raw.hex() if att.hw_illb_raw else None,
        "illb_be_hex": att.hw_illb_raw[::-1].hex() if att.hw_illb_raw else None,
        "sepi_raw_hex": att.hw_sepi_raw.hex() if att.hw_sepi_raw else None,
        "sepi_be_hex": att.hw_sepi_raw[::-1].hex() if att.hw_sepi_raw else None,
        "chip": hex(att.hw_chip) if att.hw_chip is not None else None,
        "ecid": hex(att.hw_ecid) if att.hw_ecid is not None else None,
        "chip_rev": hex(att.hw_chip_rev) if att.hw_chip_rev is not None else None,
        "board_id": hex(att.hw_board_id) if att.hw_board_id is not None else None,
        "aon_security_hex": f"0x{att.hw_aon_security:08x}" if att.hw_aon_security is not None else None,
        "aon_security_mask_hex": (
            f"0x{att.hw_aon_security_mask:08x}" if att.hw_aon_security_mask is not None else None
        ),
        "custom_os_code": att.hw_custom_os_code,
    }


def _validate_attest_blob_structure(
    blob: ParsedAttestBlob,
    *,
    expected_prefix: bytes,
    require_oska_dak_flags: bool = False,
) -> Optional[str]:
    """Enforce formal domain-separation & preimage-injectivity invariants on an attest blob."""
    if blob.blob_version != 2:
        return f"{blob.role} blobVersion must be 2 (got {blob.blob_version})"
    if blob.pka_header_raw is None or len(blob.pka_header_raw) != 8:
        actual_len = 0 if blob.pka_header_raw is None else len(blob.pka_header_raw)
        return f"{blob.role} [0] PKA header must be exactly 8 bytes (got {actual_len}B)"
    if not hmac.compare_digest(blob.pka_header_raw[:4], expected_prefix):
        return (
            f"{blob.role} [0] domain prefix mismatch: expected {expected_prefix!r}, "
            f"got {blob.pka_header_raw[:4]!r}"
        )
    if (blob.pka_flags & ~KNOWN_PKA_FLAGS_MASK) != 0:
        return f"{blob.role} [0] contains unknown PKA flags bits: {hex(blob.pka_flags)}"
    if require_oska_dak_flags and (blob.pka_flags & OSK_REQUIRED_PKA_FLAGS) != OSK_REQUIRED_PKA_FLAGS:
        return (
            f"{blob.role} missing required oska_dak PKA flags bits: "
            f"got {hex(blob.pka_flags)}, required mask {hex(OSK_REQUIRED_PKA_FLAGS)}"
        )

    expected_slots: set[int] = set()
    for flag_bit, slot_tags in PKA_FLAG_TO_SLOTS.items():
        if blob.pka_flags & flag_bit:
            expected_slots.update(slot_tags)
    actual_slots = set(blob.pka_slots.keys())
    if actual_slots != expected_slots:
        return (
            f"{blob.role} PKA flags ({hex(blob.pka_flags)}) <-> slot bijection violated: "
            f"expected slots {sorted(expected_slots)}, got {sorted(actual_slots)}"
        )

    for tag, val in sorted(blob.pka_slots.items()):
        exp_len = PKA_FIXED_SLOT_LENGTHS.get(tag)
        if exp_len is None:
            return (
                f"{blob.role} slot [{tag}] ({PKA_SLOT_NAMES.get(tag, 'unknown')}) has no fixed wire length "
                "and is rejected fail-closed to preserve PKA preimage injectivity"
            )
        if len(val) != exp_len:
            return f"{blob.role} slot [{tag}] length must be exactly {exp_len} bytes (got {len(val)}B)"
        if tag == 2 and val[:4] != b"sepi":
            return f"{blob.role} slot [2] missing 'sepi' 4-byte tag prefix"
        if tag == 3 and val[4:12] != b"\x00" * 8:
            return f"{blob.role} slot [3] CHIP+ECID reserved bytes [4:12] must be zero"
        if tag == 6 and val[:4] != b"illb":
            return f"{blob.role} slot [6] missing 'illb' 4-byte tag prefix"
        if tag == 7 and val[:4] != b"tbpm":
            return f"{blob.role} slot [7] missing 'tbpm' 4-byte tag prefix"
        if tag == 9 and int.from_bytes(val, "little") != 0xFFFFFFFF:
            return (
                f"{blob.role} slot [9] AONSecurity mask must be 0xffffffff "
                f"(got 0x{int.from_bytes(val, 'little'):08x})"
            )
    return None


def _ecdsa_signatures_summary(att: ParsedSepAttestation) -> Dict[str, Any]:
    osk_ok = att.osk_blob.signature_verified_by_certified_leaf if att.osk_blob else None
    aa_ok = att.aa_blob.signature_verified_by_certified_leaf if att.aa_blob else None
    self_ok: Optional[bool]
    if att.self_blob is None:
        self_ok = None
    elif att.self_blob.sig_alg_oid == OID_UNSIGNED_SELF_BLOB:
        self_ok = None
    else:
        self_ok = att.self_blob.signature_verified_by_self_spki
    outer_ok = att.outer_sig_verified_by_osk if att.header_version == 0 else None
    present = [v for v in (osk_ok, aa_ok, self_ok, outer_ok) if v is not None]
    return {
        "osk_blob_by_cert_leaf": osk_ok,
        "aa_blob_by_cert_leaf": aa_ok,
        "self_blob_by_self_spki": self_ok,
        "outer_tbs_by_osk_spki": outer_ok,
        "all_present_verified": bool(present) and all(present),
    }


def _validate_im4m_manp_security_policy(
    im4m: Im4mParsed,
    *,
    label: str,
    disallowed_tags: Collection[str],
    allowed_sdom_values: Collection[int],
    require_hrlp: bool,
) -> Optional[str]:
    """Enforce fail-closed MANP security-tag & Security Domain policy on LocalPolicy / fuos.im4m."""
    for bad_tag in sorted(disallowed_tags):
        if bad_tag in im4m.manp_props and im4m.manp_props[bad_tag] is not False:
            return (
                f"{label} MANP contains disallowed security-downgrade tag "
                f"{bad_tag!r}={im4m.manp_props[bad_tag]!r}"
            )
    sdom = im4m.manp_props.get("SDOM")
    if not _is_strict_int(sdom) or sdom not in allowed_sdom_values:
        return (
            f"{label} MANP Security Domain (SDOM) must be in {sorted(allowed_sdom_values)} "
            f"(got {sdom!r})"
        )
    req_true_tags = ("CPRO", "CSEC", "hrlp") if require_hrlp else ("CPRO", "CSEC")
    for req_true_tag in req_true_tags:
        if req_true_tag not in im4m.manp_props or im4m.manp_props[req_true_tag] is not True:
            return (
                f"{label} MANP missing or invalid required security tag "
                f"{req_true_tag!r} (expected True, got {im4m.manp_props.get(req_true_tag)!r})"
            )
    return None


def verify_stage1_attestation(
    *,
    device_cert_chain_ders: Sequence[bytes],
    device_cert_kind: str,  # "ucrt" or "dcrt"
    attestation_der: bytes,
    expected_nonce: bytes,
    local_policy_im4m: bytes,
    trust_anchors: Optional[TrustAnchorSource],
    fuos_im4m: Optional[bytes] = None,
    im4p_prefix: Optional[bytes] = None,
    approved_stage1_macho: Optional[bytes] = None,
    im4p_payp: bytes = b"",
    expected_coih: Optional[bytes] = None,
    expected_ecid: Optional[int] = None,
    expected_chip: Optional[int] = None,
    expected_bord: Optional[int] = None,
    osks_oracle_confirmed_safe: bool = True,
    now: Optional[datetime.datetime] = None,
    allow_expired_leaf: bool = False,
    allow_expired_oic_leaf: Optional[bool] = None,
    disallowed_manp_tags: Optional[Collection[str]] = None,
    allowed_aon_security_values: Optional[Collection[int]] = None,
    allowed_sdom_values: Optional[Collection[int]] = None,
    event_log_bytes: Optional[bytes] = None,
    expected_event_log_digest: Optional[bytes] = None,
    expected_event_sequence: Optional[Sequence[MblEntry]] = None,
    expected_components: Optional[Mapping[str, bytes]] = None,
    required_verdicts: Optional[Mapping[str, int]] = None,
    require_sealed_hashes_bound: bool = False,
    prev_stage_evidence: Optional[Mapping[str, Union[str, bytes]]] = None,
    require_pq_stage1: bool = False,
    min_stage2_security_version: Optional[int] = None,
    allowed_stage1_key_ids: Optional[Collection[str]] = None,
) -> VerificationResult:
    """Verify a SEP Stage 1 attestation end-to-end against all 5 verification gates.

    Passing a measured boot log or policy also requires the signed Aurora CSR slot,
    a log and a nonempty subset policy with matching digest and verdict keys.
    Add expected_event_log_digest or expected_event_sequence to constrain every
    event and its position. All supplied policy constraints must match.

    Hard security invariants:
    1. NEVER trusts any client-provided root certificate — chains MUST anchor at operator-
       supplied pinned roots in ``trust_anchors`` (``sep_root_ca`` for ``ucrt``,
       ``baa_user_root_ca`` / ``baa_system_root_ca`` for ``dcrt``, and ``baa_user_root_ca``
       for ``OIC``). Fails closed if ``trust_anchors`` is omitted or empty.
    2. NEVER accepts an attestation whose ``TBPM`` + ``nonce`` are signed only by an
       uncertified OSK/PKA public key. In ``oska_dak`` (``skt=9, skg=2``) Header v0
       responses, ``dcrt`` (DAK) directly signs ``oskBlob`` (certifying ``oskBlob.spki``
       together with its hardware measurements), ``dcrt`` signs ``aaBlob``, ``selfBlob``
       self-signs, and certified ``oskBlob.spki`` signs outer ``tbsRequest``. If
       ``oskBlob.sig`` does not verify under the root-certified leaf key, verification fails
       closed with ``REJECT_UNCERTIFIED_OSK_CHAIN_BREAK`` or ``REJECT_SIGNATURE_INVALID``.
    3. Recomputes ``TBPM`` from ``LocalPolicy`` and checks exact equality with hardware-signed
       ``tbpm`` in slot ``[7]`` (cross-checked with ``meta[9]``) and/or slot ``[14]``.
    4. Gate #4 (``non_forgeability``): ``osks`` refusal and tampered-``d`` invariance checks
       provide strong experimental evidence against the tested vectors, not an exhaustive
       proof against every possible firmware operation.
    5. Gate #5 (``discrimination``): verifies ``LocalPolicy.coih == SHA-384(fuos.im4m)`` and
       ``fuos.im4m.fuos.DGST == SHA-384(im4p_prefix || approved_stage1_macho || im4p_payp)``
       (or ``LocalPolicy.coih == expected_coih``), rejecting locally authorized modified
       Stage 1 binaries on the same physical device.
    6. Checks ``ECID`` (and ``CHIP``/``BORD``) consistency across device cert, hardware
       slot ``[3]`` (``CHIP+ECID``), ``LocalPolicy``, optional ``fuos.im4m``, and optional
       ``expected_ecid``, rejecting cross-device replay.
    """
    gates = {
        "authenticity": False,
        "freshness": False,
        "provenance": False,
        "non_forgeability": bool(osks_oracle_confirmed_safe),
        "discrimination": False,
    }
    if (
        event_log_bytes is not None or expected_event_log_digest is not None
        or expected_event_sequence is not None
        or expected_components is not None or required_verdicts is not None or require_sealed_hashes_bound
        or prev_stage_evidence is not None or require_pq_stage1
        or min_stage2_security_version is not None or allowed_stage1_key_ids is not None
    ):
        gates["measured_boot"] = False
    errors: List[str] = []
    warnings: List[str] = []
    details: Dict[str, Any] = {
        "non_forgeability_note": (
            "osks refusal and tampered-d invariance tests provide strong experimental evidence "
            "against the tested attacks, not an exhaustive proof against every possible SEP operation."
        )
    }

    def fail(verdict: Verdict, msg: str) -> VerificationResult:
        errors.append(msg)
        return VerificationResult(
            accepted=False,
            verdict=verdict,
            gates=gates,
            errors=errors,
            warnings=warnings,
            details=details,
        )

    if now is not None:
        try:
            now = _validate_aware_datetime(now, "now")
        except ValueError as e:
            return fail(Verdict.REJECT_PARSE_ERROR, str(e))

    anchors, anchor_err = _resolve_trust_anchors(trust_anchors)
    if anchors is None:
        return fail(Verdict.REJECT_UNTRUSTED_CERT_CHAIN, anchor_err or "No trust anchors configured")

    # ---- Step A: Verify device certificate chain (ucrt or dcrt) against pinned trust anchors ----
    if device_cert_kind == "ucrt":
        allowed_roots: Tuple[str, ...] = (ROOT_ID_SEP,)
        req_ucrt_ext = True
    elif device_cert_kind == "dcrt":
        allowed_roots = (ROOT_ID_BAA_USER, ROOT_ID_BAA_SYSTEM)
        req_ucrt_ext = False
    else:
        return fail(Verdict.REJECT_PARSE_ERROR, f"Unsupported device_cert_kind: {device_cert_kind!r}")

    dev_chain = verify_x509_chain(
        device_cert_chain_ders,
        allowed_roots,
        trust_anchors=anchors,
        now=now,
        allow_expired_leaf=allow_expired_leaf,
        require_ucrt_subca_ext=req_ucrt_ext,
        # Factory dcrt (sik-...) leaves may carry critical 6.1.15 (enforced below against LocalPolicy/fuos);
        # ucrt leaves and ALL dcrt/ucrt intermediate Sub CAs NEVER permit critical 6.1.15.
        allow_critical_img4_constraints_on_leaf=(device_cert_kind == "dcrt"),
        allow_critical_img4_constraints_on_ca=False,
    )
    warnings.extend(dev_chain.warnings)
    details["device_cert_policy_audit"] = dev_chain.policy_audit
    if not dev_chain.valid or dev_chain.leaf is None:
        errors.extend(dev_chain.errors)
        return fail(
            Verdict.REJECT_UNTRUSTED_CERT_CHAIN,
            f"Device {device_cert_kind} certificate chain failed pinned root verification",
        )

    cert_leaf = dev_chain.leaf
    if device_cert_kind == "dcrt":
        role_err = _check_cert_role_dcrt(cert_leaf)
        if role_err:
            return fail(Verdict.REJECT_UNTRUSTED_CERT_CHAIN, role_err)
        if OID_EXT_IMG4_CONSTRAINTS in cert_leaf.extensions:
            # Only factory dcrt leaves (binding ECID in both CN and 6.1.15) may carry 6.1.15;
            # online-BAA dcrt leaves MUST NOT carry 6.1.15.
            cn_val = cert_leaf.subject_dn.get("CN", "")
            has_factory_cn_ecid = (
                re.search(r"-[0-9A-Fa-f]{16}(?:-|$)", cn_val) is not None
                or re.search(r"(?:ECID[:=])([0-9A-Fa-f]{1,16})", cn_val) is not None
            )
            ecid_c = cert_leaf.img4_manp_typed.get("ECID")
            if not has_factory_cn_ecid or ecid_c is None or ecid_c.kind != "INT":
                return fail(
                    Verdict.REJECT_UNTRUSTED_CERT_CHAIN,
                    f"Non-factory dcrt leaf must not carry Image4 constraints extension {OID_EXT_IMG4_CONSTRAINTS}",
                )
    elif device_cert_kind == "ucrt":
        if cert_leaf.key_usage_attrs.get(10) == CERT_PURPOSE_OIK or OID_EXT_IMG4_CONSTRAINTS in cert_leaf.extensions:
            return fail(
                Verdict.REJECT_UNTRUSTED_CERT_CHAIN,
                "Certificate carries OIC/Image4 constraints extension and cannot be used as device ucrt",
            )

    cert_leaf_spki = normalize_spki_der(cert_leaf.spki_der)
    cert_leaf_sha256 = spki_sha256(cert_leaf_spki)
    cert_ecid, cert_chip, cert_bord = cert_ecid_chip_bord(cert_leaf)
    details["device_cert"] = {
        "kind": device_cert_kind,
        "pinned_root": dev_chain.pinned_root_id,
        "subject": cert_leaf.subject_dn,
        "not_before": cert_leaf.not_before.isoformat(),
        "not_after": cert_leaf.not_after.isoformat(),
        "spki_sha256": cert_leaf_sha256,
        "ecid": hex(cert_ecid) if cert_ecid is not None else None,
        "chip": hex(cert_chip) if cert_chip is not None else None,
        "bord": hex(cert_bord) if cert_bord is not None else None,
    }

    # ---- Step B: Parse raw SEP attestation response & verify ECDSA chain ----
    try:
        att = parse_sep_attestation(attestation_der)
    except _InvalidSealedHash as e:
        return fail(Verdict.REJECT_CSR_INVALID, str(e))
    except DerError as e:
        return fail(Verdict.REJECT_PARSE_ERROR, f"Failed to parse SEP attestation ASN.1: {e}")

    if att.header_version == 3 and att.v3_digest_ok is False:
        return fail(Verdict.REJECT_SIGNATURE_INVALID, "Header v3 inner SHA-256 digest mismatch")

    _verify_attest_blob_signatures(att.osk_blob, cert_leaf_spki, cert_leaf_sha256)
    _verify_attest_blob_signatures(att.self_blob, cert_leaf_spki, cert_leaf_sha256)
    _verify_attest_blob_signatures(att.aa_blob, cert_leaf_spki, cert_leaf_sha256)

    if att.header_version == 0 and att.outer_tbs_der and att.outer_signature_der and att.outer_sig_alg_oid:
        try:
            hname_outer = sig_alg_hash_name(att.outer_sig_alg_oid)
        except DerError as e:
            return fail(Verdict.REJECT_SIGNATURE_INVALID, f"Invalid outer attestation signature algorithm: {e}")
        try:
            expected_cert_outer_alg = expected_ecdsa_sig_alg_oid_for_curve(cert_leaf.curve_oid)
        except DerError:
            expected_cert_outer_alg = ""
        if att.outer_sig_alg_oid == expected_cert_outer_alg:
            att.outer_sig_verified_by_certified_leaf = openssl_ecdsa_verify(
                cert_leaf_spki, att.outer_tbs_der, att.outer_signature_der, hname_outer
            )
        else:
            att.outer_sig_verified_by_certified_leaf = False

        if att.osk_blob and att.osk_blob.spki_der and att.osk_blob.curve_oid:
            try:
                expected_osk_outer_alg = expected_ecdsa_sig_alg_oid_for_curve(att.osk_blob.curve_oid)
            except DerError:
                expected_osk_outer_alg = ""
            if att.outer_sig_alg_oid == expected_osk_outer_alg:
                att.outer_sig_verified_by_osk = openssl_ecdsa_verify(
                    att.osk_blob.spki_der, att.outer_tbs_der, att.outer_signature_der, hname_outer
                )
            else:
                att.outer_sig_verified_by_osk = False

    def _blob_summary(b: Optional[ParsedAttestBlob]) -> Optional[Dict[str, Any]]:
        if b is None:
            return None
        return {
            "role": b.role,
            "blob_version": b.blob_version,
            "sig_alg_oid": b.sig_alg_oid,
            "curve_oid": b.curve_oid,
            "digest_hash": b.digest_hash_name,
            "preimage_len": len(b.tbs_signed_bytes),
            "spki_sha256": b.spki_sha256,
            "spki_matches_certified_leaf": b.spki_matches_certified_leaf,
            "sig_verified_by_self_spki": b.signature_verified_by_self_spki,
            "sig_verified_by_certified_leaf": b.signature_verified_by_certified_leaf,
            "pka_flags_hex": hex(b.pka_flags),
            "pka_flags": b.pka_flag_names,
            "pka_slots": {PKA_SLOT_NAMES.get(k, f"slot_{k}"): v.hex() for k, v in sorted(b.pka_slots.items())},
        }

    details["attestation"] = {
        "header_version": att.header_version,
        "outer_sig_verified_by_osk": att.outer_sig_verified_by_osk,
        "outer_sig_verified_by_certified_leaf": att.outer_sig_verified_by_certified_leaf,
        "ecdsa_signatures": _ecdsa_signatures_summary(att),
        "hardware_measurements": _hardware_measurements_summary(att),
        "osk_blob": _blob_summary(att.osk_blob),
        "self_blob": _blob_summary(att.self_blob),
        "aa_blob": _blob_summary(att.aa_blob),
        "params": att.params,
        "tbpm_source": att.tbpm_source,
        "tbpm_hex": att.tbpm_bytes.hex() if att.tbpm_bytes else None,
        "nonce_param_hex": att.nonce_bytes.hex() if att.nonce_bytes else None,
        "nonce_slot_hex": att.nonce_slot_bytes.hex() if att.nonce_slot_bytes else None,
    }

    if att.header_version == 0:
        if att.outer_sig_verified_by_osk is not True and att.outer_sig_verified_by_certified_leaf is not True:
            return fail(Verdict.REJECT_SIGNATURE_INVALID, "Outer attestation request ECDSA signature invalid")

    # ---- Formal Hardening Invariants (Domain Separation, Curve/Alg Pinning, Preimage Injectivity) ----
    if device_cert_kind == "dcrt" and att.header_version != 0:
        return fail(Verdict.REJECT_SIGNATURE_INVALID, f"dcrt attestation requires Header v0 (got v{att.header_version})")

    if att.header_version == 0:
        if att.osk_blob is None:
            return fail(Verdict.REJECT_PARSE_ERROR, "Header v0 attestation missing oskBlob")
        osk_err = _validate_attest_blob_structure(
            att.osk_blob,
            expected_prefix=PKA_DOMAIN_PREFIX_OSK,
            require_oska_dak_flags=(device_cert_kind == "dcrt"),
        )
        if osk_err:
            return fail(Verdict.REJECT_SIGNATURE_INVALID, osk_err)

        if att.aa_blob is not None:
            aa_err = _validate_attest_blob_structure(att.aa_blob, expected_prefix=PKA_DOMAIN_PREFIX_SKS)
            if aa_err:
                return fail(Verdict.REJECT_SIGNATURE_INVALID, aa_err)

        if att.self_blob is not None and att.self_blob.pka_header_raw is not None:
            self_err = _validate_attest_blob_structure(att.self_blob, expected_prefix=PKA_DOMAIN_PREFIX_SKS)
            if self_err:
                return fail(Verdict.REJECT_SIGNATURE_INVALID, self_err)

        if device_cert_kind == "dcrt":
            if att.aa_blob is None:
                return fail(
                    Verdict.REJECT_SIGNATURE_INVALID,
                    "oska_dak Header v0 attestation missing required aaBlob",
                )
            if 8 not in att.raw_params:
                return fail(
                    Verdict.REJECT_SIGNATURE_INVALID,
                    "oska_dak Header v0 attestation missing required meta[8] (sealDataA / illb)",
                )
            if 9 not in att.raw_params:
                return fail(
                    Verdict.REJECT_TBPM_MISMATCH,
                    "oska_dak Header v0 attestation missing required meta[9] (sealDataB / tbpm)",
                )
            if att.osk_blob.curve_oid != OID_SECP384R1:
                return fail(
                    Verdict.REJECT_SIGNATURE_INVALID,
                    f"oska_dak oskBlob curve must be P-384 ({OID_SECP384R1}), got {att.osk_blob.curve_oid}",
                )
            if att.osk_blob.sig_alg_oid != OID_ECDSA_SHA384:
                return fail(
                    Verdict.REJECT_SIGNATURE_INVALID,
                    f"oska_dak oskBlob sigAlg must be ecdsa-with-SHA384 ({OID_ECDSA_SHA384}), got {att.osk_blob.sig_alg_oid}",
                )
            if att.outer_sig_alg_oid != OID_ECDSA_SHA384:
                return fail(
                    Verdict.REJECT_SIGNATURE_INVALID,
                    f"oska_dak outer sigAlg must be ecdsa-with-SHA384 ({OID_ECDSA_SHA384}), got {att.outer_sig_alg_oid}",
                )
            allowed_aon_set = (
                DEFAULT_ALLOWED_AON_SECURITY_VALUES
                if allowed_aon_security_values is None
                else frozenset(allowed_aon_security_values)
            )
            if att.hw_aon_security is None or att.hw_aon_security not in allowed_aon_set:
                actual_aon = f"0x{att.hw_aon_security:08x}" if att.hw_aon_security is not None else "None"
                allowed_fmt = sorted(f"0x{v:08x}" for v in allowed_aon_set)
                return fail(
                    Verdict.REJECT_LOCAL_POLICY_INVALID,
                    f"Hardware AONSecurity slot [8] value {actual_aon} is not in allowed policy set {allowed_fmt}",
                )
    else:
        if att.aa_blob is None:
            return fail(Verdict.REJECT_PARSE_ERROR, "Header v3 attestation missing aaBlob")
        aa_err = _validate_attest_blob_structure(att.aa_blob, expected_prefix=PKA_DOMAIN_PREFIX_SKS)
        if aa_err:
            return fail(Verdict.REJECT_SIGNATURE_INVALID, aa_err)

    # Enforce explicit allowed_aon_security_values policy on ucrt as well when supplied by caller.
    if device_cert_kind == "ucrt" and allowed_aon_security_values is not None:
        allowed_aon_set = frozenset(allowed_aon_security_values)
        if att.hw_aon_security is None or att.hw_aon_security not in allowed_aon_set:
            actual_aon = f"0x{att.hw_aon_security:08x}" if att.hw_aon_security is not None else "None"
            allowed_fmt = sorted(f"0x{v:08x}" for v in allowed_aon_set)
            return fail(
                Verdict.REJECT_LOCAL_POLICY_INVALID,
                f"Hardware AONSecurity slot [8] value {actual_aon} is not in allowed policy set {allowed_fmt}",
            )

    # HARD GATE: Hardware measurements come EXCLUSIVELY from `att.osk_blob` in Header v0.
    tbpm_holder: Optional[ParsedAttestBlob] = att.osk_blob if att.header_version == 0 else att.aa_blob
    if tbpm_holder is None or att.tbpm_bytes is None:
        return fail(
            Verdict.REJECT_TBPM_MISMATCH,
            "Attestation missing hardware TBPM measurement in authoritative blob "
            "(oskBlob slot [7] sealDataAP_B or slot [14] useTBMAP)",
        )

    if att.tbpm_raw_slot7 is not None and att.tbpm_slot14_bytes is not None:
        if not hmac.compare_digest(att.tbpm_raw_slot7[4:][::-1], att.tbpm_slot14_bytes):
            return fail(
                Verdict.REJECT_TBPM_MISMATCH,
                "Conflicting hardware TBPM between PKA slot [7] (sealDataAP_B) and slot [14] (useTBMAP)",
            )

    if att.meta_seal_data_a_matches_slot6 is False or (
        device_cert_kind == "dcrt" and att.meta_seal_data_a_matches_slot6 is not True
    ):
        return fail(
            Verdict.REJECT_SIGNATURE_INVALID,
            "Attestation meta[8] (sealDataA / illb) does not match oskBlob slot [6]",
        )
    if att.meta_seal_data_b_matches_slot7 is False or (
        device_cert_kind == "dcrt" and att.meta_seal_data_b_matches_slot7 is not True
    ):
        return fail(
            Verdict.REJECT_TBPM_MISMATCH,
            "Attestation meta[9] (sealDataB / tbpm) does not match oskBlob slot [7]",
        )

    # Header v0 cross-checks (meta[13] == SHA-256(cert_leaf_pub_raw), aaBlob.spki == selfBlob.spki)
    if att.header_version == 0:
        _, cert_leaf_pub_raw = spki_ec_point(cert_leaf_spki)
        cert_leaf_pub_raw_sha256 = hashlib.sha256(cert_leaf_pub_raw).digest()
        if 13 in att.raw_params:
            aa_pub_digest_ok = hmac.compare_digest(att.raw_params[13], cert_leaf_pub_raw_sha256)
            details["attestation"]["meta_aa_pub_digest_matches_cert_leaf"] = aa_pub_digest_ok
            if not aa_pub_digest_ok:
                return fail(
                    Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                    "Attestation meta[13] (aaPubDigest) != SHA-256(cert_leaf uncompressed public key)",
                )
        elif device_cert_kind == "dcrt":
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                "oska_dak attestation missing required meta[13] (aaPubDigest)",
            )

        if att.aa_blob is not None and att.self_blob is not None:
            spki_match = (
                att.aa_blob.spki_der is not None
                and att.self_blob.spki_der is not None
                and hmac.compare_digest(att.aa_blob.spki_der, att.self_blob.spki_der)
            )
            details["attestation"]["aa_blob_spki_matches_self_blob"] = spki_match
            if not spki_match:
                return fail(
                    Verdict.REJECT_SIGNATURE_INVALID,
                    "Header v0 aaBlob.spki_der does not match selfBlob.spki_der",
                )

    # Check if the root-certified device leaf key directly authenticates `tbpm_holder`.
    holder_signed_by_cert_leaf = tbpm_holder.signature_verified_by_certified_leaf is True
    outer_signed_by_cert_leaf = att.outer_sig_verified_by_certified_leaf is True
    holder_key_is_cert_leaf = tbpm_holder.spki_matches_certified_leaf

    if holder_signed_by_cert_leaf:
        if att.header_version == 0:
            if att.osk_blob is not None and att.outer_sig_verified_by_osk is not True:
                return fail(
                    Verdict.REJECT_SIGNATURE_INVALID,
                    "Outer tbsRequest ECDSA signature did not verify under certified oskBlob.spki",
                )
            if att.aa_blob is not None:
                if att.aa_blob.signature_der is None or att.aa_blob.signature_verified_by_certified_leaf is not True:
                    return fail(
                        Verdict.REJECT_SIGNATURE_INVALID,
                        "aaBlob ECDSA signature did not verify under certified device key",
                    )
            if att.self_blob is not None and att.self_blob.sig_alg_oid != OID_UNSIGNED_SELF_BLOB:
                if att.self_blob.signature_der is None or att.self_blob.signature_verified_by_self_spki is not True:
                    return fail(
                        Verdict.REJECT_SIGNATURE_INVALID,
                        "selfBlob ECDSA signature did not verify under selfBlob.spki",
                    )
        gates["authenticity"] = True
    elif outer_signed_by_cert_leaf and holder_key_is_cert_leaf:
        if (
            tbpm_holder.signature_der is None
            or tbpm_holder.sig_alg_oid == OID_UNSIGNED_SELF_BLOB
            or tbpm_holder.signature_verified_by_self_spki is not True
        ):
            return fail(
                Verdict.REJECT_SIGNATURE_INVALID,
                f"{tbpm_holder.role} inner signature missing, unsigned, or invalid",
            )
        if att.header_version == 0:
            if att.aa_blob is not None and att.aa_blob.signature_verified_by_certified_leaf is not True:
                return fail(Verdict.REJECT_SIGNATURE_INVALID, "aaBlob ECDSA signature invalid")
            if att.self_blob is not None and att.self_blob.sig_alg_oid != OID_UNSIGNED_SELF_BLOB:
                if att.self_blob.signature_verified_by_self_spki is not True:
                    return fail(Verdict.REJECT_SIGNATURE_INVALID, "selfBlob ECDSA signature invalid")
        gates["authenticity"] = True
    else:
        if tbpm_holder.signature_verified_by_self_spki is False:
            return fail(Verdict.REJECT_SIGNATURE_INVALID, f"{tbpm_holder.role} ECDSA signature invalid")
        return fail(
            Verdict.REJECT_UNCERTIFIED_OSK_CHAIN_BREAK,
            f"Hard gate failed: TBPM is in {tbpm_holder.role} (key={tbpm_holder.spki_sha256}), "
            f"which is NOT signed by or identical to the certified {device_cert_kind} leaf "
            f"(key={cert_leaf_sha256}). Uncertified OSK/PKA keys without verified hardware "
            "provenance and root chain are rejected.",
        )

    # ---- Step C: Gate #2 Freshness — verify caller challenge nonce & entropy floor ----
    if not isinstance(expected_nonce, (bytes, bytearray)):
        return fail(Verdict.REJECT_NONCE_MISMATCH, "Expected server nonce must be bytes")
    expected_nonce = bytes(expected_nonce)
    if not (NONCE_MIN_LEN <= len(expected_nonce) <= NONCE_MAX_LEN):
        return fail(
            Verdict.REJECT_NONCE_MISMATCH,
            f"Expected server nonce length must be {NONCE_MIN_LEN}..{NONCE_MAX_LEN} bytes (got {len(expected_nonce)}B)",
        )

    if att.nonce_bytes is None:
        return fail(Verdict.REJECT_NONCE_MISMATCH, "Attestation missing meta[1] caller nonce")
    if not hmac.compare_digest(att.nonce_bytes, expected_nonce):
        return fail(
            Verdict.REJECT_NONCE_MISMATCH,
            f"Attestation meta[1] nonce ({att.nonce_bytes.hex()}) != expected server nonce ({expected_nonce.hex()})",
        )

    slot10 = tbpm_holder.pka_slots.get(10)
    if slot10 is None:
        return fail(
            Verdict.REJECT_NONCE_MISMATCH,
            f"Certified {tbpm_holder.role} missing hardware PKA slot [10] nonce",
        )
    if len(slot10) != 48:
        return fail(
            Verdict.REJECT_NONCE_MISMATCH,
            f"Hardware PKA slot [10] nonce length must be exactly 48 bytes (got {len(slot10)}B)",
        )
    expected_slot10 = expected_nonce + (b"\x00" * (48 - len(expected_nonce)))
    if not hmac.compare_digest(slot10, expected_slot10):
        return fail(
            Verdict.REJECT_NONCE_MISMATCH,
            f"Hardware PKA slot [10] nonce ({slot10.hex()}) != zero-padded expected server nonce ({expected_nonce.hex()})",
        )
    gates["freshness"] = True

    # ---- Step D: Gate #4 Non-forgeability (osks oracle gate) ----
    if not osks_oracle_confirmed_safe:
        return fail(
            Verdict.REJECT_ORACLE_FORGEABLE,
            "Signing key failed non-oracle gate (osks can forge equivalent evidence)",
        )

    # ---- Step E: Verify LocalPolicy IM4M signature + OIC chain + MANP security policy + TBPM ----
    oic_allow_expired = allow_expired_leaf if allow_expired_oic_leaf is None else allow_expired_oic_leaf
    lpol, lpol_chain, lpol_sig_ok, lpol_errs = verify_im4m(
        local_policy_im4m,
        trust_anchors=anchors,
        now=now,
        allow_expired_leaf=oic_allow_expired,
        allowed_root_ids=(ROOT_ID_BAA_USER,),
        require_oic_role=True,
    )
    warnings.extend(lpol_chain.warnings)
    details["local_policy_policy_audit"] = lpol_chain.policy_audit
    if lpol is None or not lpol_chain.valid or not lpol_sig_ok:
        errors.extend(lpol_errs)
        return fail(Verdict.REJECT_LOCAL_POLICY_INVALID, "LocalPolicy IM4M failed OIC chain or MANB signature check")

    # Enforce LocalPolicy MANP security-tag & Security Domain policy (fail closed)
    disallowed_set = (
        DEFAULT_DISALLOWED_MANP_TAGS if disallowed_manp_tags is None else frozenset(disallowed_manp_tags)
    )
    allowed_sdom_set = (
        DEFAULT_ALLOWED_SDOM_VALUES if allowed_sdom_values is None else frozenset(allowed_sdom_values)
    )
    lpol_policy_err = _validate_im4m_manp_security_policy(
        lpol,
        label="LocalPolicy",
        disallowed_tags=disallowed_set,
        allowed_sdom_values=allowed_sdom_set,
        require_hrlp=True,
    )
    if lpol_policy_err:
        return fail(Verdict.REJECT_LOCAL_POLICY_INVALID, lpol_policy_err)

    # If a factory dcrt leaf carries 1.2.840.113635.100.6.1.15 (critical or non-critical),
    # explicitly enforce its MANP/OBJP constraints against LocalPolicy (RFC 5280 critical compliance).
    if device_cert_kind == "dcrt" and OID_EXT_IMG4_CONSTRAINTS in cert_leaf.extensions:
        dcrt_constraint_errs = _enforce_img4_constraints(
            cert_leaf,
            lpol,
            scope_label="Factory dcrt",
            skip_volatile_manx_concrete_values=True,
        )
        if dcrt_constraint_errs:
            errors.extend(dcrt_constraint_errs)
            return fail(
                Verdict.REJECT_LOCAL_POLICY_INVALID,
                "LocalPolicy violated factory dcrt Image4 constraints (1.2.840.113635.100.6.1.15)",
            )

    lpol_coih = lpol.manp_props.get("coih")
    coih_sha256: Optional[str] = None
    if isinstance(lpol_coih, str):
        try:
            coih_sha256 = hashlib.sha256(bytes.fromhex(lpol_coih)).hexdigest()
        except ValueError:
            coih_sha256 = None

    details["local_policy"] = {
        "tbpm_computed": lpol.tbpm.hex(),
        "coih": lpol_coih,
        "coih_sha256": coih_sha256,
        "ecid": hex(lpol.manp_props["ECID"]) if _is_strict_int(lpol.manp_props.get("ECID")) else None,
        "chip": hex(lpol.manp_props["CHIP"]) if _is_strict_int(lpol.manp_props.get("CHIP")) else None,
        "bord": hex(lpol.manp_props["BORD"]) if _is_strict_int(lpol.manp_props.get("BORD")) else None,
    }

    # Gate #3 Provenance / Current Boot Binding: hardware-signed TBPM == recomputed TBPM(LocalPolicy)
    if not hmac.compare_digest(att.tbpm_bytes, lpol.tbpm):
        return fail(
            Verdict.REJECT_TBPM_MISMATCH,
            f"Hardware-attested TBPM ({att.tbpm_bytes.hex()}) != recomputed LocalPolicy TBPM ({lpol.tbpm.hex()})",
        )
    gates["provenance"] = True

    # ---- Step F: Device Binding (ECID / CHIP / BORD across cert, DAK-signed slot [3]/[12], LocalPolicy, OIC) ----
    lpol_ecid = lpol.manp_props.get("ECID")
    lpol_chip = lpol.manp_props.get("CHIP")
    lpol_bord = lpol.manp_props.get("BORD")

    if not _is_strict_int(lpol_ecid):
        return fail(Verdict.REJECT_DEVICE_BINDING_MISMATCH, "Missing or invalid integer ECID in LocalPolicy")
    if lpol_chip is not None and not _is_strict_int(lpol_chip):
        return fail(Verdict.REJECT_DEVICE_BINDING_MISMATCH, "Invalid non-integer CHIP in LocalPolicy")
    if lpol_bord is not None and not _is_strict_int(lpol_bord):
        return fail(Verdict.REJECT_DEVICE_BINDING_MISMATCH, "Invalid non-integer BORD in LocalPolicy")

    if device_cert_kind == "dcrt" and att.hw_ecid is None:
        return fail(
            Verdict.REJECT_DEVICE_BINDING_MISMATCH,
            "oska_dak attestation missing hardware ECID in DAK-signed oskBlob slot [3]",
        )

    if cert_ecid is not None:
        if cert_ecid != lpol_ecid:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"ECID mismatch between device cert ({hex(cert_ecid)}) and LocalPolicy ({hex(lpol_ecid)})",
            )
        if att.hw_ecid is not None and att.hw_ecid != cert_ecid:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"Hardware slot [3] ECID ({hex(att.hw_ecid)}) != device cert ECID ({hex(cert_ecid)})",
            )
        bound_ecid = cert_ecid
        cert_binding_mode = "factory_cert_and_oskblob_ecid"
    else:
        # Online-BAA dcrt.der: CN == SHA-256(97 B uncompressed DAK pubkey), no ECID in cert CN;
        # device ECID is cryptographically bound via DAK-signed oskBlob slot [3].
        if device_cert_kind != "dcrt":
            return fail(Verdict.REJECT_DEVICE_BINDING_MISMATCH, "Missing ECID in device cert")
        if att.hw_ecid is None:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                "Missing ECID in both device cert and hardware oskBlob slot [3]",
            )
        _, cert_leaf_pub_raw_for_cn = spki_ec_point(cert_leaf_spki)
        expected_baa_cn = hashlib.sha256(cert_leaf_pub_raw_for_cn).hexdigest()
        actual_cn = cert_leaf.subject_dn.get("CN", "").lower()
        if not _ct_eq_str(actual_cn, expected_baa_cn):
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"Online-BAA dcrt CN ({actual_cn!r}) != SHA-256(cert_leaf_pub_raw) ({expected_baa_cn!r})",
            )
        if att.hw_ecid != lpol_ecid:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"Hardware slot [3] ECID ({hex(att.hw_ecid)}) != LocalPolicy ECID ({hex(lpol_ecid)})",
            )
        bound_ecid = att.hw_ecid
        cert_binding_mode = "online_baa_dak_oskblob_ecid"

    details["device_cert"]["cert_binding_mode"] = cert_binding_mode
    details["device_cert"]["bound_ecid"] = hex(bound_ecid)

    if expected_ecid is not None and bound_ecid != expected_ecid:
        return fail(
            Verdict.REJECT_DEVICE_BINDING_MISMATCH,
            f"Attestation ECID ({hex(bound_ecid)}) != expected enrolled device ECID ({hex(expected_ecid)})",
        )
    if cert_chip is not None and lpol_chip is not None and cert_chip != lpol_chip:
        return fail(Verdict.REJECT_DEVICE_BINDING_MISMATCH, f"CHIP mismatch: cert={hex(cert_chip)}, lpol={hex(lpol_chip)}")
    if att.hw_chip is not None and cert_chip is not None and att.hw_chip != cert_chip:
        return fail(
            Verdict.REJECT_DEVICE_BINDING_MISMATCH,
            f"Hardware slot [3] CHIP ({hex(att.hw_chip)}) != device cert CHIP ({hex(cert_chip)})",
        )
    if att.hw_chip is not None and lpol_chip is not None and att.hw_chip != lpol_chip:
        return fail(
            Verdict.REJECT_DEVICE_BINDING_MISMATCH,
            f"Hardware slot [3] CHIP ({hex(att.hw_chip)}) != LocalPolicy CHIP ({hex(lpol_chip)})",
        )
    bound_chip = att.hw_chip if att.hw_chip is not None else cert_chip
    if expected_chip is not None and bound_chip != expected_chip:
        return fail(Verdict.REJECT_DEVICE_BINDING_MISMATCH, f"CHIP ({bound_chip}) != expected ({expected_chip})")
    if cert_bord is not None and lpol_bord is not None and cert_bord != lpol_bord:
        return fail(Verdict.REJECT_DEVICE_BINDING_MISMATCH, f"BORD mismatch: cert={hex(cert_bord)}, lpol={hex(lpol_bord)}")
    meta_bord = att.params.get("boardID")
    meta_bord_int = meta_bord if _is_strict_int(meta_bord) else None
    if meta_bord_int is not None and cert_bord is not None and meta_bord_int != cert_bord:
        return fail(
            Verdict.REJECT_DEVICE_BINDING_MISMATCH,
            f"Attestation meta[18] boardID ({hex(meta_bord_int)}) != device cert BORD ({hex(cert_bord)})",
        )
    if meta_bord_int is not None and lpol_bord is not None and meta_bord_int != lpol_bord:
        return fail(
            Verdict.REJECT_DEVICE_BINDING_MISMATCH,
            f"Attestation meta[18] boardID ({hex(meta_bord_int)}) != LocalPolicy BORD ({hex(lpol_bord)})",
        )
    if att.hw_board_id is not None:
        if cert_bord is not None and att.hw_board_id != cert_bord:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"Hardware slot [12] boardID ({hex(att.hw_board_id)}) != device cert BORD ({hex(cert_bord)})",
            )
        if lpol_bord is not None and att.hw_board_id != lpol_bord:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"Hardware slot [12] boardID ({hex(att.hw_board_id)}) != LocalPolicy BORD ({hex(lpol_bord)})",
            )
        if meta_bord_int is not None and att.hw_board_id != meta_bord_int:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"Hardware slot [12] boardID ({hex(att.hw_board_id)}) != meta[18] boardID ({hex(meta_bord_int)})",
            )
    bound_bord = (
        att.hw_board_id
        if att.hw_board_id is not None
        else (cert_bord if cert_bord is not None else (meta_bord_int if meta_bord_int is not None else lpol_bord))
    )
    if expected_bord is not None and bound_bord != expected_bord:
        return fail(Verdict.REJECT_DEVICE_BINDING_MISMATCH, f"BORD ({bound_bord}) != expected ({expected_bord})")

    # Fail-closed OIC ECID/CHIP/BORD binding on LocalPolicy OIC leaf
    if lpol_chain.leaf is None:
        return fail(Verdict.REJECT_LOCAL_POLICY_INVALID, "LocalPolicy OIC leaf missing")
    oic_ecid, oic_chip, oic_bord = cert_ecid_chip_bord(lpol_chain.leaf)
    if oic_ecid is None:
        return fail(
            Verdict.REJECT_DEVICE_BINDING_MISMATCH,
            "LocalPolicy OIC certificate missing required ECID binding",
        )
    if oic_ecid != bound_ecid:
        return fail(
            Verdict.REJECT_DEVICE_BINDING_MISMATCH,
            f"LocalPolicy OIC ECID ({hex(oic_ecid)}) != bound device ECID ({hex(bound_ecid)})",
        )
    if oic_chip is not None and bound_chip is not None and oic_chip != bound_chip:
        return fail(
            Verdict.REJECT_DEVICE_BINDING_MISMATCH,
            f"LocalPolicy OIC CHIP ({hex(oic_chip)}) != bound device CHIP ({hex(bound_chip)})",
        )
    if oic_bord is not None and bound_bord is not None and oic_bord != bound_bord:
        return fail(
            Verdict.REJECT_DEVICE_BINDING_MISMATCH,
            f"LocalPolicy OIC BORD ({hex(oic_bord)}) != bound device BORD ({hex(bound_bord)})",
        )

    # ---- Step G & H: Gate #5 Discrimination — fuos.im4m + IM4P Stage 1 digest and/or expected coih ----
    has_any_fuos = any(x is not None for x in (fuos_im4m, im4p_prefix, approved_stage1_macho))

    if expected_coih is not None:
        if not isinstance(lpol_coih, str):
            return fail(Verdict.REJECT_LOCAL_POLICY_INVALID, "LocalPolicy MANP missing coih property")
        if not _ct_eq_str(lpol_coih.lower(), expected_coih.hex().lower()):
            return fail(
                Verdict.REJECT_UNAPPROVED_STAGE1,
                f"LocalPolicy.MANP.coih ({lpol_coih}) != expected approved coih ({expected_coih.hex()})",
            )
        if not has_any_fuos:
            gates["discrimination"] = True

    if has_any_fuos:
        if fuos_im4m is None or im4p_prefix is None or approved_stage1_macho is None:
            return fail(
                Verdict.REJECT_PARSE_ERROR,
                "fuos_im4m, im4p_prefix, and approved_stage1_macho must all be provided together",
            )
        if not isinstance(lpol_coih, str):
            return fail(Verdict.REJECT_LOCAL_POLICY_INVALID, "LocalPolicy MANP missing coih property")
        fuos_hash = hashlib.sha384(fuos_im4m).hexdigest()
        if not _ct_eq_str(fuos_hash, lpol_coih.lower()):
            return fail(
                Verdict.REJECT_LOCAL_POLICY_INVALID,
                f"SHA-384(fuos.im4m) ({fuos_hash}) != LocalPolicy.MANP.coih ({lpol_coih})",
            )

        fuos, fuos_chain, fuos_sig_ok, fuos_errs = verify_im4m(
            fuos_im4m,
            trust_anchors=anchors,
            now=now,
            allow_expired_leaf=oic_allow_expired,
            allowed_root_ids=(ROOT_ID_BAA_USER,),
            require_oic_role=True,
        )
        warnings.extend(fuos_chain.warnings)
        if fuos is None or not fuos_chain.valid or not fuos_sig_ok or fuos_chain.leaf is None:
            errors.extend(fuos_errs)
            return fail(Verdict.REJECT_LOCAL_POLICY_INVALID, "fuos.im4m failed OIC chain or MANB signature check")

        # Enforce MANP security-tag & Security Domain policy on fuos.im4m as well
        fuos_policy_err = _validate_im4m_manp_security_policy(
            fuos,
            label="fuos.im4m",
            disallowed_tags=disallowed_set,
            allowed_sdom_values=allowed_sdom_set,
            require_hrlp=False,
        )
        if fuos_policy_err:
            return fail(Verdict.REJECT_LOCAL_POLICY_INVALID, fuos_policy_err)

        # Enforce factory dcrt OBJP constraints (if present) against fuos.im4m objects as well
        if device_cert_kind == "dcrt" and cert_leaf.img4_obj_typed:
            fuos_obj_errs = _enforce_img4_constraints(
                X509Cert(
                    raw_der=cert_leaf.raw_der,
                    tbs_der=cert_leaf.tbs_der,
                    sig_alg_oid=cert_leaf.sig_alg_oid,
                    signature_der=cert_leaf.signature_der,
                    serial=cert_leaf.serial,
                    issuer_der=cert_leaf.issuer_der,
                    subject_der=cert_leaf.subject_der,
                    issuer_dn=cert_leaf.issuer_dn,
                    subject_dn=cert_leaf.subject_dn,
                    not_before=cert_leaf.not_before,
                    not_after=cert_leaf.not_after,
                    spki_der=cert_leaf.spki_der,
                    curve_oid=cert_leaf.curve_oid,
                    is_ca=cert_leaf.is_ca,
                    path_len=cert_leaf.path_len,
                    key_usage_bits=cert_leaf.key_usage_bits,
                    ski=cert_leaf.ski,
                    aki=cert_leaf.aki,
                    img4_obj_typed=cert_leaf.img4_obj_typed,
                ),
                fuos,
                scope_label="Factory dcrt",
            )
            if fuos_obj_errs:
                errors.extend(fuos_obj_errs)
                return fail(
                    Verdict.REJECT_LOCAL_POLICY_INVALID,
                    "fuos.im4m violated factory dcrt Image4 OBJP constraints (1.2.840.113635.100.6.1.15)",
                )

        # Fail-closed OIC ECID/CHIP/BORD binding on fuos.im4m OIC leaf
        fuos_oic_ecid, fuos_oic_chip, fuos_oic_bord = cert_ecid_chip_bord(fuos_chain.leaf)
        if fuos_oic_ecid is None:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                "fuos.im4m OIC certificate missing required ECID binding",
            )
        if fuos_oic_ecid != bound_ecid:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"fuos.im4m OIC ECID ({hex(fuos_oic_ecid)}) != bound device ECID ({hex(bound_ecid)})",
            )
        if fuos_oic_chip is not None and bound_chip is not None and fuos_oic_chip != bound_chip:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"fuos.im4m OIC CHIP ({hex(fuos_oic_chip)}) != bound device CHIP ({hex(bound_chip)})",
            )
        if fuos_oic_bord is not None and bound_bord is not None and fuos_oic_bord != bound_bord:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"fuos.im4m OIC BORD ({hex(fuos_oic_bord)}) != bound device BORD ({hex(bound_bord)})",
            )

        fuos_ecid = fuos.manp_props.get("ECID")
        fuos_chip = fuos.manp_props.get("CHIP")
        fuos_bord = fuos.manp_props.get("BORD")
        if not _is_strict_int(fuos_ecid) or fuos_ecid != bound_ecid:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"fuos.im4m ECID ({hex(fuos_ecid) if _is_strict_int(fuos_ecid) else None}) != bound device ECID ({hex(bound_ecid)})",
            )
        if fuos_chip is not None and not _is_strict_int(fuos_chip):
            return fail(Verdict.REJECT_DEVICE_BINDING_MISMATCH, "Invalid non-integer CHIP in fuos.im4m")
        if fuos_bord is not None and not _is_strict_int(fuos_bord):
            return fail(Verdict.REJECT_DEVICE_BINDING_MISMATCH, "Invalid non-integer BORD in fuos.im4m")
        if fuos_chip is not None and lpol_chip is not None and fuos_chip != lpol_chip:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"CHIP mismatch: fuos={hex(fuos_chip)}, lpol={hex(lpol_chip)}",
            )
        if fuos_bord is not None and lpol_bord is not None and fuos_bord != lpol_bord:
            return fail(
                Verdict.REJECT_DEVICE_BINDING_MISMATCH,
                f"BORD mismatch: fuos={hex(fuos_bord)}, lpol={hex(lpol_bord)}",
            )

        fuos_obj = fuos.objects.get("fuos")
        if not fuos_obj or not isinstance(fuos_obj.get("DGST"), str):
            return fail(Verdict.REJECT_LOCAL_POLICY_INVALID, "fuos.im4m missing fuos.DGST object")

        im4p_ok, im4p_info, im4p_errs = verify_im4p_stage1_digest(
            im4p_prefix, approved_stage1_macho, im4p_payp, fuos_obj["DGST"]
        )
        details["stage1_im4p"] = im4p_info
        if not im4p_ok:
            errors.extend(im4p_errs)
            return fail(
                Verdict.REJECT_UNAPPROVED_STAGE1,
                "Booted Stage 1 binary does not match the approved official Stage 1 release digest",
            )
        gates["discrimination"] = True
    elif expected_coih is None:
        return fail(
            Verdict.REJECT_UNAPPROVED_STAGE1,
            "Stage 1 discrimination required: supply either "
            "(fuos_im4m, im4p_prefix, approved_stage1_macho) or expected_coih",
        )

    # Step I: bind the untrusted log to the very same DAK-certified, nonce-checked request.
    if "measured_boot" in gates:
        if device_cert_kind != "dcrt" or not holder_signed_by_cert_leaf or not att.outer_sig_verified_by_osk:
            return fail(Verdict.REJECT_CSR_INVALID, "Measured boot requires oska(DAK) and certified OSK")
        slot = next((sh for sh in att.parsed_sealed_hashes if sh.uuid == AURORA_MEASURED_BOOT_SLOT_UUID), None)
        if slot is None or len(slot.digest) != 48:
            return fail(Verdict.REJECT_CSR_INVALID, "Missing Aurora meta[11] slot or invalid SHA-384 length")
        if not slot.is_locked:
            return fail(Verdict.REJECT_CSR_UNLOCKED, "Unlocked or noncanonical Aurora slot flags")
        if expected_event_log_digest is not None and (
            not isinstance(expected_event_log_digest, bytes)
            or not hmac.compare_digest(expected_event_log_digest, slot.digest)
        ):
            return fail(Verdict.REJECT_CSR_EVENT_LOG_MISMATCH, "Unapproved measured boot digest")
        bound = bool(att.params.get("keyOptions", 0) & RKO_SEALED_HASHES_BOUND)
        if require_sealed_hashes_bound and not bound:
            return fail(Verdict.REJECT_CSR_INVALID, "Missing keyOptions bit 8 (sealed hashes bound) in meta[7]")
        if event_log_bytes is None or expected_components is None or required_verdicts is None:
            return fail(Verdict.REJECT_CSR_INVALID, "Measured boot requires a log and component digest/verdict policy")
        try:
            appraisal = _appraise_log(
                event_log_bytes,
                slot,
                expected_components,
                required_verdicts,
                expected_event_sequence,
                prev_stage_evidence=prev_stage_evidence,
                require_pq_stage1=require_pq_stage1,
                min_stage2_security_version=min_stage2_security_version,
                allowed_stage1_key_ids=allowed_stage1_key_ids,
            )
        except ValueError as exc:
            return fail(Verdict.REJECT_CSR_EVENT_LOG_MISMATCH, str(exc))
        details["measured_boot"] = dict(appraisal, sealed_hashes_bound=bound)
        gates["measured_boot"] = True

    return VerificationResult(
        accepted=True,
        verdict=Verdict.ACCEPT,
        gates=gates,
        errors=[],
        warnings=warnings,
        details=details,
    )


# ---------------------------------------------------------------------------
# 10. CLI Entrypoint (Inspect & Verify Offline)
# ---------------------------------------------------------------------------


def _load_certs_from_file(path: Path) -> List[bytes]:
    raw = path.read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in raw:
        return load_pem_certs(raw)
    return load_der_certs(raw)


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Standalone offline verifier for SEP Stage 1 attestation")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_cert = sub.add_parser("verify-cert", help="Verify a ucrt/dcrt/OIC cert chain offline")
    p_cert.add_argument("cert_path", type=Path)
    p_cert.add_argument("--trust-anchors", type=Path, required=True, help="Trust anchor directory or JSON bundle")
    p_cert.add_argument("--kind", choices=["ucrt", "dcrt", "oic"], default="dcrt")
    p_cert.add_argument("--allow-expired-leaf", action="store_true")
    p_cert.add_argument("--now", default=None, help="Override verification UTC time (YYYY-MM-DDTHH:MM:SSZ)")

    p_lpol = sub.add_parser("verify-lpol", help="Verify LocalPolicy IM4M offline and compute TBPM")
    p_lpol.add_argument("lpol_path", type=Path)
    p_lpol.add_argument("--trust-anchors", type=Path, required=True, help="Trust anchor directory or JSON bundle")
    p_lpol.add_argument("--fuos", type=Path, default=None)
    p_lpol.add_argument("--allow-expired-leaf", action="store_true")
    p_lpol.add_argument("--now", default=None, help="Override verification UTC time (YYYY-MM-DDTHH:MM:SSZ)")

    p_att = sub.add_parser("parse-attest", help="Parse a raw oskc2/oska/osc ASN.1 attestation blob")
    p_att.add_argument("blob_path", type=Path)
    p_att.add_argument("--cert", type=Path, default=None, help="Optional ucrt/dcrt file to check signer binding")

    p_full = sub.add_parser("verify", help="Run full Stage 1 attestation verification against all 5 gates")
    p_full.add_argument("--trust-anchors", type=Path, required=True, help="Trust anchor directory or JSON bundle")
    p_full.add_argument("--cert", type=Path, required=True, help="Device ucrt or dcrt certificate chain")
    p_full.add_argument("--cert-kind", choices=["ucrt", "dcrt"], default="dcrt")
    p_full.add_argument("--attest", type=Path, required=True, help="Raw SEP attestation ASN.1 blob")
    p_full.add_argument("--nonce-hex", required=True, help="Expected server freshness nonce (hex)")
    p_full.add_argument("--measured-boot-log", type=Path, help="AURMBL01 log for oska(DAK) appraisal")
    p_full.add_argument("--expected-event-log-digest", help="Pin the complete approved SHA-384 replay (hex)")
    p_full.add_argument("--require-component", action="append", metavar="NAME:VERDICT:SHA384",
                        help="Required component, numeric verdict and approved SHA-384 hex (repeatable)")
    p_full.add_argument("--require-sealed-hashes-bound", action="store_true", help="Require keyOptions bit 8")
    p_full.add_argument("--prev-stage-evidence", action="append", metavar="LABEL=VALUE",
                        help="Raw prev-stage-N evidence string authenticated against AURMBL01 SHA-384 (repeatable)")
    p_full.add_argument("--require-pq-stage1", action="store_true",
                        help="Require hybrid alg=2 (Ed25519 + ML-DSA-65) verified prev-stage-N evidence")
    p_full.add_argument("--min-stage2-security-version", type=int, default=None,
                        help="Minimum Stage 1->Stage 2 security_version required on prev-stage-N evidence")
    p_full.add_argument("--allowed-stage1-key-id", action="append", metavar="HEX16",
                        help="Allowlisted 16-hex Stage 1 key_id for prev-stage-N evidence (repeatable)")
    p_full.add_argument("--lpol", type=Path, required=True, help="LocalPolicy IM4M")
    p_full.add_argument("--fuos", type=Path, default=None, help="Optional fuos.im4m (pair with --im4p-prefix & --stage1)")
    p_full.add_argument("--im4p-prefix", type=Path, default=None)
    p_full.add_argument("--stage1", type=Path, default=None, help="Approved Stage 1 payload (Mach-O or exact LZFSE stream)")
    p_full.add_argument("--im4p-payp", type=Path, default=None,
                        help="Complete DER suffix after the payload, including compression metadata")
    p_full.add_argument("--expected-coih-hex", default=None, help="Expected LocalPolicy.MANP.coih SHA-384 hex")
    p_full.add_argument("--expected-ecid", default=None, help="Expected device ECID (hex, e.g. 0x...)")
    p_full.add_argument("--allow-expired-leaf", action="store_true", help="Allow expired device leaf cert")
    p_full.add_argument(
        "--allow-expired-oic-leaf",
        action="store_true",
        help="Allow expired install-time OIC leaf on LocalPolicy/fuos while keeping device cert strict unexpired",
    )
    p_full.add_argument("--now", default=None, help="Override verification UTC time (YYYY-MM-DDTHH:MM:SSZ)")

    args = p.parse_args(argv)

    cli_now: Optional[datetime.datetime] = None
    if getattr(args, "now", None) is not None:
        try:
            cli_now = _parse_cli_utc_now(args.now)
        except ValueError as e:
            print(json.dumps({"valid": False, "error": str(e)}, indent=2))
            return 1

    if args.cmd == "verify-cert":
        ders = _load_certs_from_file(args.cert_path)
        if args.kind == "ucrt":
            roots: Tuple[str, ...] = (ROOT_ID_SEP,)
        elif args.kind == "oic":
            roots = (ROOT_ID_BAA_USER,)
        else:
            roots = (ROOT_ID_BAA_USER, ROOT_ID_BAA_SYSTEM)
        res = verify_x509_chain(
            ders,
            roots,
            trust_anchors=args.trust_anchors,
            now=cli_now,
            allow_expired_leaf=args.allow_expired_leaf,
            require_ucrt_subca_ext=(args.kind == "ucrt"),
            allow_critical_img4_constraints_on_leaf=(args.kind in ("dcrt", "oic")),
            allow_critical_img4_constraints_on_ca=(args.kind == "oic"),
        )
        if res.valid and res.leaf is not None:
            role_err: Optional[str] = None
            if args.kind == "dcrt":
                role_err = _check_cert_role_dcrt(res.leaf)
            elif args.kind == "oic":
                role_err = _check_cert_role_oic(res.leaf)
            if role_err:
                res.errors.append(role_err)
                res.valid = False
        ecid, chip, bord = cert_ecid_chip_bord(res.leaf) if res.leaf else (None, None, None)
        print(
            json.dumps(
                {
                    "valid": res.valid,
                    "pinned_root_id": res.pinned_root_id,
                    "ecid": hex(ecid) if ecid is not None else None,
                    "chip": hex(chip) if chip is not None else None,
                    "bord": hex(bord) if bord is not None else None,
                    "spki_sha256": spki_sha256(res.leaf.spki_der) if res.leaf else None,
                    "errors": res.errors,
                    "warnings": res.warnings,
                    "policy_audit": res.policy_audit,
                },
                indent=2,
            )
        )
        return 0 if res.valid else 1

    if args.cmd == "verify-lpol":
        lpol, chain, sig_ok, errs = verify_im4m(
            args.lpol_path.read_bytes(),
            trust_anchors=args.trust_anchors,
            now=cli_now,
            allow_expired_leaf=args.allow_expired_leaf,
        )
        out: Dict[str, Any] = {
            "valid": bool(lpol and chain.valid and sig_ok),
            "sig_ok": sig_ok,
            "pinned_root": chain.pinned_root_id,
            "tbpm": lpol.tbpm.hex() if lpol else None,
            "coih": lpol.manp_props.get("coih") if lpol else None,
            "ecid": hex(lpol.manp_props["ECID"]) if lpol and _is_strict_int(lpol.manp_props.get("ECID")) else None,
            "errors": errs,
            "warnings": chain.warnings,
        }
        if args.fuos and lpol:
            fuos_bytes = args.fuos.read_bytes()
            fuos, fchain, fsig, ferrs = verify_im4m(
                fuos_bytes,
                trust_anchors=args.trust_anchors,
                now=cli_now,
                allow_expired_leaf=args.allow_expired_leaf,
            )
            fuos_coih_match = _ct_eq_str(
                hashlib.sha384(fuos_bytes).hexdigest(),
                str(lpol.manp_props.get("coih", "")).lower(),
            )
            fuos_sig_ok = bool(fuos and fchain.valid and fsig)
            out["fuos_coih_match"] = fuos_coih_match
            out["fuos_sig_ok"] = fuos_sig_ok
            out["fuos_dgst"] = fuos.objects.get("fuos", {}).get("DGST") if fuos else None
            out["fuos_errors"] = ferrs
            out["valid"] = bool(out["valid"] and fuos_coih_match and fuos_sig_ok)
        print(json.dumps(out, indent=2))
        return 0 if out["valid"] else 1

    if args.cmd == "parse-attest":
        try:
            att = parse_sep_attestation(args.blob_path.read_bytes())
        except DerError as e:
            print(json.dumps({"valid": False, "error": f"Failed to parse attestation: {e}"}, indent=2))
            return 1
        cert_spki: Optional[bytes] = None
        csha: Optional[str] = None
        leaf_curve: Optional[str] = None
        if args.cert:
            try:
                ders = _load_certs_from_file(args.cert)
                parsed_certs = [parse_x509(d) for d in ders]
            except DerError as e:
                print(json.dumps({"valid": False, "error": f"Failed to parse certificate: {e}"}, indent=2))
                return 1
            non_ca = [c for c in parsed_certs if not c.is_ca]
            if not non_ca:
                print(
                    json.dumps(
                        {"valid": False, "error": "Certificate file contains no non-CA leaf certificate"},
                        indent=2,
                    )
                )
                return 1
            leaf = non_ca[0]
            cert_spki = normalize_spki_der(leaf.spki_der)
            csha = spki_sha256(cert_spki)
            leaf_curve = leaf.curve_oid
        _verify_attest_blob_signatures(att.osk_blob, cert_spki, csha)
        _verify_attest_blob_signatures(att.self_blob, cert_spki, csha)
        _verify_attest_blob_signatures(att.aa_blob, cert_spki, csha)
        if cert_spki and att.header_version == 0 and att.outer_tbs_der and att.outer_signature_der and att.outer_sig_alg_oid:
            try:
                h_outer = sig_alg_hash_name(att.outer_sig_alg_oid, leaf_curve)
            except DerError:
                h_outer = ""
            att.outer_sig_verified_by_certified_leaf = (
                openssl_ecdsa_verify(cert_spki, att.outer_tbs_der, att.outer_signature_der, h_outer)
                if h_outer
                else False
            )
        if (
            att.header_version == 0
            and att.outer_tbs_der
            and att.outer_signature_der
            and att.outer_sig_alg_oid
            and att.osk_blob
            and att.osk_blob.spki_der
        ):
            try:
                h_osk = sig_alg_hash_name(att.outer_sig_alg_oid, att.osk_blob.curve_oid)
            except DerError:
                h_osk = ""
            att.outer_sig_verified_by_osk = (
                openssl_ecdsa_verify(att.osk_blob.spki_der, att.outer_tbs_der, att.outer_signature_der, h_osk)
                if h_osk
                else False
            )
        print(
            json.dumps(
                {
                    "header_version": att.header_version,
                    "v3_digest_ok": att.v3_digest_ok,
                    "ecdsa_signatures": _ecdsa_signatures_summary(att),
                    "hardware_measurements": _hardware_measurements_summary(att),
                    "outer_sig_verified_by_osk": att.outer_sig_verified_by_osk,
                    "outer_sig_verified_by_certified_leaf": att.outer_sig_verified_by_certified_leaf,
                    "tbpm_source": att.tbpm_source,
                    "tbpm_hex": att.tbpm_bytes.hex() if att.tbpm_bytes else None,
                    "nonce_param_hex": att.nonce_bytes.hex() if att.nonce_bytes else None,
                    "nonce_slot_hex": att.nonce_slot_bytes.hex() if att.nonce_slot_bytes else None,
                    "params": att.params,
                    "osk_blob": None
                    if not att.osk_blob
                    else {
                        "curve_oid": att.osk_blob.curve_oid,
                        "digest_hash": att.osk_blob.digest_hash_name,
                        "preimage_len": len(att.osk_blob.tbs_signed_bytes),
                        "spki_sha256": att.osk_blob.spki_sha256,
                        "spki_matches_certified_leaf": att.osk_blob.spki_matches_certified_leaf,
                        "sig_verified_by_self_spki": att.osk_blob.signature_verified_by_self_spki,
                        "sig_verified_by_certified_leaf": att.osk_blob.signature_verified_by_certified_leaf,
                        "pka_flags_hex": hex(att.osk_blob.pka_flags),
                        "pka_flags": att.osk_blob.pka_flag_names,
                        "pka_slots": {
                            PKA_SLOT_NAMES.get(k, f"slot_{k}"): v.hex()
                            for k, v in sorted(att.osk_blob.pka_slots.items())
                        },
                    },
                    "self_blob": None
                    if not att.self_blob
                    else {
                        "curve_oid": att.self_blob.curve_oid,
                        "digest_hash": att.self_blob.digest_hash_name,
                        "preimage_len": len(att.self_blob.tbs_signed_bytes),
                        "spki_sha256": att.self_blob.spki_sha256,
                        "spki_matches_certified_leaf": att.self_blob.spki_matches_certified_leaf,
                        "sig_verified_by_self_spki": att.self_blob.signature_verified_by_self_spki,
                        "sig_verified_by_certified_leaf": att.self_blob.signature_verified_by_certified_leaf,
                        "pka_flags": att.self_blob.pka_flag_names,
                    },
                    "aa_blob": None
                    if not att.aa_blob
                    else {
                        "curve_oid": att.aa_blob.curve_oid,
                        "digest_hash": att.aa_blob.digest_hash_name,
                        "preimage_len": len(att.aa_blob.tbs_signed_bytes),
                        "spki_sha256": att.aa_blob.spki_sha256,
                        "spki_matches_certified_leaf": att.aa_blob.spki_matches_certified_leaf,
                        "sig_verified_by_self_spki": att.aa_blob.signature_verified_by_self_spki,
                        "sig_verified_by_certified_leaf": att.aa_blob.signature_verified_by_certified_leaf,
                        "pka_flags": att.aa_blob.pka_flag_names,
                    },
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "verify":
        components = {}
        verdicts = {}
        expected_digest = None
        if args.expected_event_log_digest is not None:
            if not re.fullmatch(r"[0-9a-fA-F]{96}", args.expected_event_log_digest):
                p.error("--expected-event-log-digest requires a SHA-384 hex digest")
            expected_digest = bytes.fromhex(args.expected_event_log_digest)
        for requirement in args.require_component or []:
            try:
                name, verdict, digest = requirement.split(":")
                if not name or name in components:
                    raise ValueError("empty or duplicate component")
                components[name] = bytes.fromhex(digest)
                verdicts[name] = int(verdict, 0)
            except ValueError as exc:
                p.error(f"invalid --require-component: {exc}")
        prev_ev: Dict[str, str] = {}
        for item in args.prev_stage_evidence or []:
            label, sep, val = item.partition("=")
            if not sep or not label or label in prev_ev:
                p.error("invalid --prev-stage-evidence (expected unique LABEL=VALUE)")
            prev_ev[label] = val
        res = verify_stage1_attestation(
            device_cert_chain_ders=_load_certs_from_file(args.cert),
            device_cert_kind=args.cert_kind,
            attestation_der=args.attest.read_bytes(),
            event_log_bytes=args.measured_boot_log.read_bytes() if args.measured_boot_log else None,
            expected_event_log_digest=expected_digest,
            expected_components=components or None,
            required_verdicts=verdicts or None,
            require_sealed_hashes_bound=args.require_sealed_hashes_bound,
            prev_stage_evidence=prev_ev or None,
            require_pq_stage1=args.require_pq_stage1,
            min_stage2_security_version=args.min_stage2_security_version,
            allowed_stage1_key_ids=args.allowed_stage1_key_id or None,
            expected_nonce=bytes.fromhex(args.nonce_hex),
            local_policy_im4m=args.lpol.read_bytes(),
            trust_anchors=args.trust_anchors,
            fuos_im4m=args.fuos.read_bytes() if args.fuos else None,
            im4p_prefix=args.im4p_prefix.read_bytes() if args.im4p_prefix else None,
            approved_stage1_macho=args.stage1.read_bytes() if args.stage1 else None,
            im4p_payp=args.im4p_payp.read_bytes() if args.im4p_payp else b"",
            expected_coih=bytes.fromhex(args.expected_coih_hex) if args.expected_coih_hex else None,
            expected_ecid=int(args.expected_ecid, 16) if args.expected_ecid else None,
            now=cli_now,
            allow_expired_leaf=args.allow_expired_leaf,
            allow_expired_oic_leaf=(True if args.allow_expired_oic_leaf else None),
        )
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.accepted else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
