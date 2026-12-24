# SEP Stage 1 Hardware Attestation Verifier & Interface

This package provides the standalone, zero-dependency Python verifier, hybrid post-quantum release-manifest schema, and machine-checked Tamarin Prover formal security model for **Stage 1 SEP DAK (`oska`) hardware remote attestation**.

It establishes the hardware root of trust underneath the downstream `TPM_GUEST` verifier (`../verifier.py`), binding a fresh server challenge and a specific hardware silicon identity (`ECID`) directly to the exact `LocalPolicy` (`TBPM`), `fuos.im4m` (`coih`), and approved Stage 1 Mach-O binary booted by the platform boot loader.

## 1. Architecture & Downstream Integration

```text
Operator-Pinned Root Trust Anchor (loaded at runtime via --trust-anchors)
  └─ Sub CA (Factory Sub CA3 or User Sub CA2; validity ALWAYS enforced)
       └─ Device Attestation Key cert (dcrt, P-384 DAK)
            ├── SIGNS oskBlob (ECDSA-SHA384 over PKA_DIGEST_SLOT_ORDER preimage):
            │     • [0] "ssca" || 0x000078d8_le (strict LE PKA flags)
            │     • [2] "sepi" || 48 B SEP measurement
            │     • [3] CHIP (u32 BE) || 8 B zero || ECID (u64 BE)
            │     • [4] ChipRev (1 B)
            │     • [8]/[9] AONSecurity (u32 LE) & mask (0xffffffff)
            │     • [6] "illb" || 48 B boot manifest hash
            │     • [7] "tbpm" || 48 B hardware-latched TBPM (reversed byte order)
            │     • [10] 16..48 B server nonce (0x00-padded to exact 48 B)
            ├── SIGNS aaBlob  (ECDSA-SHA256 over refkey_xy || "sks \0\0\0\0")
            └── Certified oskBlob.spki SIGNS outer Header v0 tbsRequest (ECDSA-SHA384)
                  │
                  ▼  TBPM == compute_tbpm(LocalPolicy IM4M)
            LocalPolicy IM4M (OIC-signed, bound to ECID)
              └─ MANP.coih == SHA-384(fuos.im4m)
                   └─ fuos.im4m (OIC-signed, bound to ECID)
                        └─ fuos.DGST == SHA-384(im4p_prefix || approved_stage1_macho || im4p_payp)
```

To link Stage 1 hardware attestation with the downstream `TPM_GUEST` verifier (`../verifier.py`), compare `result.details["local_policy"]["coih_sha256"]` (`SHA-256` over the raw `MANP.coih` bytes) against `policy.json`'s `stage1-coih-sha256` pin.

## 2. Wire Format & Formal Hardening Invariants

The verifier enforces all 7 formal hardening invariants against adversarial or malformed blobs:

1. **Domain separation (`"ssca"` vs `"sks "`):** `[0]` must be exactly 8 bytes; `oskBlob` requires prefix `b"ssca"` (`PKA_DOMAIN_PREFIX_OSK`) while `aaBlob`/`selfBlob` require `b"sks "` (`PKA_DOMAIN_PREFIX_SKS`). This blocks substituting a DAK-signed P-384 `aaBlob` as an `oskBlob`.
2. **Authoritative hardware blob only & mandatory Header v0 fields:** In Header v0, hardware measurements (`TBPM`, `ECID`, `CHIP`, `sepi`, `illb`, `AONSecurity`, slot `[10]` nonce, optional slot `[12]` `boardID`) are extracted exclusively from `oskBlob` (never falling back to `aaBlob` or `selfBlob`). For `dcrt`, Header v0 is required along with mandatory `aaBlob`, `meta[8]`, `meta[9]`, and `meta[13]`, and unsigned `tbpm_holder` blobs (`OID 2.5.8`) are forbidden.
3. **Curve-selected digest, algorithm pinning & canonical ECDSA:** Preimage digest algorithm is selected strictly by the attested blob's own SPKI curve (`SHA-384` for P-384, `SHA-256` for P-256). Every blob's `sig_alg_oid` is pinned to the **signer's** curve (`ecdsa-with-SHA384` for P-384 signers, `ecdsa-with-SHA256` for P-256 signers), weak/unknown signature OIDs fail closed, and ECDSA DER signatures are checked for canonical `SEQUENCE { INTEGER r, INTEGER s }` before invoking OpenSSL.
4. **Preimage injectivity (`PKA_DIGEST_SLOT_ORDER`):** Context tags `[0]..[14]` are concatenated in exact wire order `(0, 1, 2, 5, 3, 4, 8, 9, 6, 7, 10, 11, 12, 13, 14)` (not DER tag order). Duplicate or unknown context tags, bitmask-to-slot bijection mismatches (`PKA_FLAG_TO_SLOTS`), any unfixed/unexpected PKA slot tag outside `PKA_FIXED_SLOT_LENGTHS`, and any deviation from exact fixed slot lengths (closing 1-byte boundary-shifting attacks) are rejected fail-closed.
5. **Strict little-endian PKA flags & `AONSecurity` policy:** `[0][4:8]` is parsed strictly as little-endian `u32`; unknown flag bits are rejected, `OSK_REQUIRED_PKA_FLAGS` (`0x000078d8`) is mandatory for `dcrt`, and hardware `AONSecurity` slot `[8]` must match `allowed_aon_security_values` (default `{0x0800002f}` on `dcrt`, and enforced on `ucrt` as well whenever explicitly supplied).
6. **Certificate role separation, OIC `6.1.15` constraints & `IM4M`/`IM4P` security policy:** Extension `1.2.840.113635.100.8.5` strictly separates `dcrt` (`[10] == 4`, `[1201] == 1`) from `OIC` (`[10] == 3`, `[1201]` absent or `0` + required `1.2.840.113635.100.6.1.15`), rejecting OIC-as-`dcrt`, DAK-as-OIC, and non-DAK BAA certificates. Typed `1.2.840.113635.100.6.1.15` constraints (`MANP` + `OBJP`, including `MANB`-wrapped forms) distinguish `REQUIRED` (`[0] NULL`), `FORBIDDEN` (`[1] NULL`), `INT`, `BOOL`, `OCTETS`, and `STR` (failing closed on unknown ASN.1 tags/predicates), are enforced across **every** certificate in the IM4M chain (`[leaf, *intermediates]`) and on factory `dcrt` leaves carrying `6.1.15`, and are rejected when critical on `ucrt`, `dcrt` intermediate Sub CAs, online-BAA `dcrt`, or standalone `verify_x509_chain()` calls. Both `LocalPolicy` and `fuos.im4m` OIC certificates MUST carry a verified `ECID` matching `bound_ecid`. Both `LocalPolicy` and `fuos.im4m` `MANP` enforce `SDOM in {1}`, `CPRO == True`, `CSEC == True` (plus `hrlp == True` on `LocalPolicy`), require primitive `OCTET STRING` (`0x04`) for binary digests (`coih`, `DGST`), and reject permissive security-downgrade tags (`smb2`, `sip0`, `sip1`, `kdlv`, `auxp`, `auxk`, `uamf`, `AMNM`, `iuob`, `iuou`, `apmv`, `rpro`, `hrst`; standard CustomOS policy flags `smb0`/`smb1`/`sip2`/`sip3` are permitted).

   For uncompressed `IM4P`, pass the approved Mach-O and optional bare `PAYP`.
   For compressed `IM4P`, `--stage1` must supply the independently approved,
   byte-exact LZFSE stream. Pass the complete suffix to `--im4p-payp`, including
   the algorithm (1), declared size (1 byte through 256 MiB) and optional
   `[0]`-wrapped `PAYP`. The verifier authenticates the whole DER object and
   checks the framing. It does not decode the stream or verify its expanded
   length. Approving a raw Mach-O alone cannot authorize a compressed stream.
7. **Nonce entropy floor, zero-padding & stateful replay protection:** Caller nonces must be `16..48` bytes, match `meta[1]`, and match hardware slot `[10]` exact 48-byte zero-padded representation. Because `verifier.py` is stateless, single-use nonce issuance/consumption MUST be enforced by the calling attestation server.
8. **Canonical `TBPM` calculation:** `compute_tbpm_from_manp_entries` hashes each `MANP` entry's inner SEQUENCE TLV bytes with SHA-384, substituting the 4-byte little-endian tag value for the 8 volatile `manx` tags (`BNCH`, `ECID`, `lpnh`, `ronh`, `rpnh`, `snon`, `snuf`, `srvn`).

## 3. Trust-Anchor Configuration (Zero Embedded Root Keys)

No proprietary root certificate bytes or SPKIs are committed in this repository. Operators supply pinned root trust anchors at runtime via `--trust-anchors <dir-or-json>` (CLI) or `trust_anchors=...` (Python API). Client-supplied self-signed roots are **never** trusted, and verification **fails closed** (`REJECT_UNTRUSTED_CERT_CHAIN`) if no trust anchors are configured.

### Directory Layout

Place pinned root SPKI or X.509 certificate files (`.pem` or `.der`) named after their anchor IDs:

```text
/etc/aurora-attestation/trust-anchors/
  baa_user_root_ca.pem       # SPKI PEM or X.509 cert PEM/DER for dcrt & OIC chains
  baa_system_root_ca.pem     # Optional secondary root for system dcrt chains
  sep_root_ca.pem            # Optional root for ucrt chains
```

### JSON Bundle Format (`trust-anchors.json`)

```json
{
  "roots": {
    "baa_user_root_ca": {
      "name": "Device Attestation User Root CA",
      "spki_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
      "skid": "<optional 40-hex SHA-1 SKID verified on load>"
    },
    "sep_root_ca": {
      "name": "SEP Root CA",
      "path": "sep_root_ca.pem"
    }
  }
}
```

Supported entry fields: `spki_pem`, `spki_der_hex`, `spki_der_b64`, `cert_pem`, `cert_der_b64`, `cert_der_hex`, or `path` (relative to the JSON file). If `skid` is present, it is checked against `SHA-1(uncompressed_point)` on load.

### Device Binding Modes & Certificate Expiry Policy

- **Factory `dcrt` (`factory_cert_and_oskblob_ecid`):** ECID appears in the device certificate and MUST match both DAK-signed `oskBlob[3]` and `LocalPolicy.ECID`. Verifies with strict `allow_expired_leaf=False`.
- **Online-BAA `dcrt` (`online_baa_dak_oskblob_ecid`):** Certificate CN equals `SHA-256(97 B uncompressed DAK public key)` with no ECID in CN; hardware ECID is cryptographically bound via DAK-signed `oskBlob[3]` and cross-checked against `LocalPolicy.ECID` and `expected_ecid`.
- **Leaf vs Sub CA expiry:** Intermediate Sub CA validity is **always** strictly enforced. Leaf expiry on persisted install-time OIC certificates can be controlled independently via `allow_expired_oic_leaf` while keeping `dcrt` strict (`allow_expired_leaf=False`).

## 4. Python API & JSON Output Schema

```python
from pathlib import Path
from sep_stage1 import Verdict, load_trust_anchors, verify_stage1_attestation

anchors = load_trust_anchors(Path("/etc/aurora-attestation/trust-anchors"))
result = verify_stage1_attestation(
    device_cert_chain_ders=dcrt_chain_ders,
    device_cert_kind="dcrt",
    attestation_der=oska_dak_bytes,
    expected_nonce=server_nonce_32b,
    local_policy_im4m=local_policy_bytes,
    trust_anchors=anchors,
    fuos_im4m=fuos_im4m_bytes,
    im4p_prefix=im4p_prefix_bytes,
    approved_stage1_macho=approved_stage1_bytes,
    im4p_payp=im4p_payp_bytes,
    expected_ecid=enrolled_ecid,
    allow_expired_leaf=False,
    allow_expired_oic_leaf=True,
)
assert result.accepted and result.verdict == Verdict.ACCEPT
```

`result.to_dict()` emits a stable JSON structure:

```json
{
  "accepted": true,
  "verdict": "ACCEPT",
  "gates": {
    "authenticity": true,
    "freshness": true,
    "provenance": true,
    "non_forgeability": true,
    "discrimination": true
  },
  "errors": [],
  "warnings": [],
  "details": {
    "device_cert": {
      "kind": "dcrt",
      "pinned_root": "baa_user_root_ca",
      "cert_binding_mode": "factory_cert_and_oskblob_ecid",
      "bound_ecid": "0x1020304050607",
      "spki_sha256": "..."
    },
    "local_policy": {
      "tbpm_computed": "<96 hex SHA-384>",
      "coih": "<96 hex SHA-384>",
      "coih_sha256": "<64 hex SHA-256 matching policy.json stage1-coih-sha256>",
      "ecid": "0x1020304050607",
      "chip": "0x9001",
      "bord": "0x10"
    },
    "attestation": {
      "header_version": 0,
      "ecdsa_signatures": {
        "osk_blob_by_cert_leaf": true,
        "aa_blob_by_cert_leaf": true,
        "self_blob_by_self_spki": true,
        "outer_tbs_by_osk_spki": true,
        "all_present_verified": true
      },
      "hardware_measurements": {
        "tbpm_hex": "...",
        "chip": "0x9001",
        "ecid": "0x1020304050607",
        "aon_security_hex": "0x0800002f",
        "aon_security_mask_hex": "0xffffffff",
        "custom_os_code": true
      }
    }
  }
}
```

## 5. Five Verification Gates & 2x2 Gate 5 Discrimination Matrix

| Gate | Requirement | Reject Verdicts |
| --- | --- | --- |
| **1. `authenticity`** | Device cert chain anchors at configured pinned root; DAK signs `oskBlob` (`"ssca"`) + `aaBlob` (`"sks "`); `selfBlob` self-signs; certified `oskBlob.spki` signs outer `tbsRequest`. Never accepts an uncertified OSK. | `REJECT_UNTRUSTED_CERT_CHAIN`, `REJECT_UNCERTIFIED_OSK_CHAIN_BREAK`, `REJECT_SIGNATURE_INVALID` |
| **2. `freshness`** | Server single-use nonce (`16..48 B`) matches both `meta[1]` and DAK-signed hardware PKA slot `[10]` (exact 48 B zero-padded). | `REJECT_NONCE_MISMATCH` |
| **3. `provenance`** | OIC-signed `LocalPolicy` verifies under pinned root, device `ECID`/`CHIP`/`BORD` match across all artifacts, and recomputed `TBPM(LocalPolicy)` equals hardware-signed `oskBlob[7]` (`TBPM`). | `REJECT_LOCAL_POLICY_INVALID`, `REJECT_TBPM_MISMATCH`, `REJECT_DEVICE_BINDING_MISMATCH` |
| **4. `non_forgeability`** | Signing key class passed non-oracle gate (`osks` refusal & tampered-`d` invariance). *Scope note: live `osks` refusal and tampered-`d` invariance provide strong experimental evidence against the tested vectors, not an exhaustive proof over every possible opaque firmware operation.* | `REJECT_ORACLE_FORGEABLE` |
| **5. `discrimination`** | `LocalPolicy.coih == SHA-384(fuos.im4m)` and `fuos.DGST == SHA-384(im4p_prefix || approved_stage1_macho || im4p_payp)` (or `LocalPolicy.coih == expected_coih`). Fails closed if neither is supplied. | `REJECT_UNAPPROVED_STAGE1`, `REJECT_LOCAL_POLICY_INVALID` |

### 2x2 Gate 5 Discrimination Matrix

| Booted Stage 1 (Hardware-Latched `TBPM`) | Submitted `LocalPolicy` / `fuos.im4m` | Required Verdict |
| --- | --- | --- |
| Official approved Stage 1 | Official `LocalPolicy` | **`ACCEPT`** (all 5 gates pass) |
| Modified locally authorized Stage 1 | Modified `LocalPolicy` | **`REJECT_UNAPPROVED_STAGE1`** (Gate 5 fails) |
| Modified locally authorized Stage 1 | Official `LocalPolicy` (substitution) | **`REJECT_TBPM_MISMATCH`** (Gate 3 fails) |
| Official approved Stage 1 | Modified `LocalPolicy` | **`REJECT_TBPM_MISMATCH`** (Gate 3 fails) |

## 6. Hybrid Post-Quantum Release Manifest & Transport Spec

Stage 1 release metadata (`manifest.py`) and attestation transport adopt **hybrid post-quantum security from day one** (strict classical `AND` FIPS 204/203 PQ):

### 6.1 Release Manifest Schema (`aurora-stage1-manifest-v1`) & Vital-Region SHA-384 Key Pinning

Because constrained boot-time vital regions have tight space budgets (where embedding raw ~2.6 KiB `ML-DSA-87` public keys is impractical), the boot-time / verifier trust store pins trusted keys by their **48-byte `SHA-384` hash** (`pubkey_sha384` / `trusted_key_sha384`), while each signature record carries the full public key (`public_key_b64`) alongside explicit `alg`, `sig_b64`, and optional `record_size` (`<= 8192` bytes for 8 KiB binary boot-time signature records):

```json
{
  "schema_version": "aurora-stage1-manifest-v1",
  "channel": "stable",
  "release_id": "stage1-2026.12.15-rc1",
  "stage1_sha384": "<96 lowercase hex SHA-384 of official Stage 1 Mach-O>",
  "approved_coih_sha384": "<optional 96 lowercase hex SHA-384 LocalPolicy.coih>",
  "approved_im4p_sha384": "<optional 96 lowercase hex SHA-384 fuos.DGST>",
  "security_version": 1,
  "chip_id": 36865,
  "board_id": 16,
  "issued_at": "2026-12-15T00:00:00Z",
  "expires_at": "2027-01-15T00:00:00Z",
  "signatures": [
    {
      "alg": "ed25519",
      "key_id": "release-ed25519-01",
      "public_key_b64": "<base64 raw SPKI DER public key>",
      "sig_b64": "<base64 classical signature (64 B)>",
      "record_size": 128
    },
    {
      "alg": "ml-dsa-87",
      "key_id": "release-mldsa87-01",
      "public_key_b64": "<base64 raw ML-DSA-87 SPKI DER (2614 B)>",
      "sig_b64": "<base64 FIPS 204 ML-DSA-87 signature (4627 B)>",
      "record_size": 7261
    }
  ]
}
```

- **Key-pinning & SPKI OID verification (fail closed BEFORE signature check):** Trust-store pins (`pubkey_sha384` / `trusted_key_sha384` / `key_id_sha384`; conflicting aliases are rejected) canonicalize PEM or DER inputs to raw SPKI DER bytes before hashing with SHA-384 so Python trust stores match boot-time binary pins byte-for-byte. Inside manifests, `public_key_b64` MUST carry raw SPKI DER (PEM is rejected). Every public key's SPKI `AlgorithmIdentifier` OID (and curve OID / key length) is strictly verified against `alg` (`ed25519` = `1.3.101.112`, `ml-dsa-87` = `2.16.840.1.101.3.4.3.19`, `ecdsa-p384` = `1.2.840.10045.2.1` + `1.3.132.0.34`) before calling OpenSSL or any custom verifier callback. Spoofed `key_id` labels, duplicate `(alg, key_id)` pairs or duplicate public-key `SHA-384` pins across entries, duplicate JSON keys, floats/`NaN`/`Infinity`, excessive JSON nesting (`> MAX_JSON_DEPTH = 32`), explicit `null` on optional fields, trailing newlines in hex/timestamp fields, non-`Z` timestamps, and unpinned self-consistent keypairs all fail closed immediately.
- **Unconditional 8 KiB boot-time signature record bound & canonical binary framing:** Every signature entry (whether carrying inline `public_key_b64` or resolved via a PEM-pinned trust entry) unconditionally enforces `actual = 20 + len(spki_der) + len(raw_sig) <= 8192` (`MAX_BOOT_SIGNATURE_RECORD_BYTES`) even when `record_size` is omitted, and if `record_size` is supplied it MUST equal `actual` exactly. `encode_signature_record()` / `decode_signature_record()` implement the fixed 8 KiB binary record format:
  ```text
  [0..4)   magic        = "ASIG" (4 B)
  [4..6)   version      = 1      (u16 LE)
  [6..8)   alg_id       = 1=ed25519 | 2=ecdsa-p384 | 3=ml-dsa-87 (u16 LE)
  [8..12)  record_size  = 20 + pub_len + sig_len (u32 LE, <= 8192)
  [12..16) pub_len      = len(spki_der) (u32 LE)
  [16..20) sig_len      = len(signature) (u32 LE)
  [20..)   spki_der || signature || 0x00 * (8192 - record_size)
  ```
  `decode_signature_record()` verifies magic, version, exact length equation, SPKI OID, signature format, and all-zero trailing padding `[record_size : 8192]`. For `ML-DSA-87`: `20 + 2614 + 4627 = 7261 B <= 8192 B` (931 B headroom).
- **Anti-rollback, TTL cap & target binding:** Optional `security_version` (non-negative int checked against `min_security_version`), `chip_id` / `board_id` (`require_chip_id` / `require_board_id`), and `max_ttl_seconds` (default 90 days) guard against manifest rollback and indefinite validity windows.
- **Canonical signing preimage:** `b"aurora-stage1-manifest-v1\n"` concatenated with compact sorted-key ASCII JSON (`separators=(",", ":")`, `sort_keys=True`, `ensure_ascii=True`) of all fields except `"signatures"`.
- **Strict `AND` policy (`verify_hybrid_manifest`):** Verification fails closed unless **both** a pinned classical signature (`ed25519` or `ecdsa-p384`) **and** a pinned FIPS 204 post-quantum signature (`ml-dsa-87`) verify cleanly within `[issued_at, expires_at)` against a timezone-aware `now`. Any invalid or untrusted signature entry fails verification immediately.
- **Algorithm-agile backend:** Uses system OpenSSL natively for `ed25519`, `ecdsa-p384` (with canonical DER signature validation), and (on OpenSSL 3.5+) FIPS 204 `ml-dsa-87`, and accepts a `verifiers={"ml-dsa-87": fn}` callback for HSMs, external PQ libraries, or OpenSSL 3.0 runtimes. Fails closed if OpenSSL lacks `ML-DSA-87` and no PQ callback is supplied.

### 6.2 Hybrid PQ Attestation Transport (`ML-KEM-1024 + X25519`)

To protect `dcrt` certificates, `ECID`s, and boot measurements against harvest-now-decrypt-later (HNDL) interception on the wire:

- **Transport channel:** Terminate challenge/response RPCs over hybrid PQ TLS 1.3 (`X25519MLKEM1024` / `X25519MLKEM768` per NIST FIPS 203) or an application-layer hybrid HPKE envelope (`ML-KEM-1024 + X25519` KEM + `HKDF-SHA384` + `AES-256-GCM`).
- **Phase 1 downstream Attestation Key roadmap:** While SEP hardware DAK (`dcrt`) is fixed to ECDSA P-384 in ROM/hardware, Phase 1 binds the downstream Stage 2 -> U-Boot -> UKI -> IMA quote chain to hardware-attested Stage 1 via an EL2/monitor-isolated **hybrid PQ Attestation Key (`ML-DSA-87` FIPS 204 + `ECDSA P-384`)** whose public key digest is bound into the Stage 1 hardware attestation session.

## 7. Formal Security Proof & Local Tests

- **Machine-checked formal proof:** See [`formal/FORMAL_PROOF.md`](formal/FORMAL_PROOF.md) for the Tamarin Prover Dolev-Yao model (`8/8` lemmas verified across factory + online-BAA `dcrt`, adversary non-DAK BAA certs, and multi-boot reboot latch-clear transitions, `0` warnings, `3/3` negative mutation sanity checks falsified with explicit attack traces, and explicit TCB/server-nonce boundary).
- **Run tests (zero external Python deps):**
  ```bash
  cd attestation
  python3 -m unittest sep_stage1.test_verifier -v
  ```
- **CLI offline verification:**
  ```bash
  python3 attestation/sep_stage1/verifier.py verify \
    --trust-anchors /path/to/trust-anchors \
    --cert /path/to/dcrt.der --cert-kind dcrt \
    --attest /path/to/oska_dak.bin \
    --nonce-hex <hex> \
    --lpol /path/to/local_policy.im4m \
    --fuos /path/to/fuos.im4m \
    --im4p-prefix /path/to/im4p_prefix.bin \
    --stage1 /path/to/stage1.macho \
    --allow-expired-oic-leaf
  ```
