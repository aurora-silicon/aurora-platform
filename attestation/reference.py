# SPDX-License-Identifier: GPL-2.0-only
"""Offline CoRIM preparation and verification for a single pinned lab release."""
import argparse
import hashlib
import json
import re
import time
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

PROFILE = "https://aurorasilicon.org/attestation/lab/p1b/1"
COMBINED_PROFILE = "https://aurorasilicon.org/attestation/lab/combined-ima/1"
UKI_PROFILE = "https://aurorasilicon.org/attestation/lab/combined-ima/2"
SEP_CSR_PROFILE = "https://aurorasilicon.org/attestation/sep-csr/1"
COMBINED_PROFILES = (COMBINED_PROFILE, UKI_PROFILE)
FIELDS = {"stage2", "uboot", "uki-authenticode", "db-der"}
SEP_CSR_FIELDS = {"stage1-info", "secboot-policy", "dtb", "kernel", "cmdline"}
# cmdline is optional: Stage 2 records it only when /chosen/bootargs exists at Stage 2
# time. On U-Boot/GRUB boots the command line is set later, so the real log has no
# cmdline event; the kernel, initramfs and command line then come from the UEFI/UKI
# (TPM_GUEST) event log. The signed CoRIM still pins the exact component set, so a
# release that lists cmdline requires it, and one that omits it rejects an added one.
SEP_CSR_CORE_FIELDS = {"stage1-info", "secboot-policy"}
_SEP_CSR_STD_ONLY = {"dtb", "kernel", "initramfs"}
_SEP_CSR_ESP_ONLY = {"esp-dtb", "esp-kernel", "esp-initramfs"}
_SEP_CSR_COMMON_OPT = {"u-boot", "uki", "payloads", "cmdline"}
_PREV_STAGE_RE = re.compile(r"^prev-stage-[0-9]+$")
SEP_CSR_SLOT_UUID = "ebf955d9c5655d26a59babedaafdcc7f"
STAGE1_SIG_ALG_ED25519 = 1
STAGE1_SIG_ALG_HYBRID_MLDSA65 = 2
_STAGE1_POLICY_KEYS = {"min_alg", "require_pq", "min_security_version", "allowed_key_ids"}
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
SHA256_ALG_ID = 1
SHA384_ALG_ID = 7
MAX_SECBOOT_VERDICT = 7
TAG = cbor2.CBORTag


def require(condition, message):
    if not condition:
        raise ValueError(message)


def json_object(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON member")
        return result

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(obj, dict), "expected JSON object")
    return obj


def sha(data):
    return hashlib.sha256(data).digest()


def encode(value):
    return cbor2.dumps(value, canonical=True)


def public(pem):
    key = serialization.load_pem_public_key(pem)
    require(isinstance(key, ec.EllipticCurvePublicKey)
            and isinstance(key.curve, ec.SECP256R1), "expected P-256")
    return key


def digest(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value),
            "expected lowercase SHA-256")
    return bytes.fromhex(value)


def digest384(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{96}", value),
            "expected lowercase SHA-384")
    return bytes.fromhex(value)


def _check_verdicts(verdicts, keys):
    require(isinstance(verdicts, dict) and set(verdicts) == set(keys),
            "verdicts must match component keys")
    out = {}
    for k, v in verdicts.items():
        require(type(v) is int and 0 <= v <= MAX_SECBOOT_VERDICT,
                f"invalid secboot verdict for {k}")
        out[k] = v
    return out


def _check_stage1_policy(policy):
    """Validate optional Stage 1 PQ/rollback policy block for sep-csr/1 CoRIMs."""
    require(isinstance(policy, dict) and bool(policy), "stage1_policy must be a non-empty object")
    require(set(policy) <= _STAGE1_POLICY_KEYS, "unknown stage1_policy keys")

    min_alg = policy.get("min_alg")
    require_pq = policy.get("require_pq")
    if min_alg is not None:
        require(type(min_alg) is int and min_alg in (STAGE1_SIG_ALG_ED25519, STAGE1_SIG_ALG_HYBRID_MLDSA65),
                "invalid stage1_policy.min_alg")
    if require_pq is not None:
        require(type(require_pq) is bool, "invalid stage1_policy.require_pq")
    if min_alg is not None and require_pq is not None:
        require(require_pq == (min_alg == STAGE1_SIG_ALG_HYBRID_MLDSA65),
                "conflicting stage1_policy min_alg and require_pq")
    if min_alg is None and require_pq is not None:
        min_alg = STAGE1_SIG_ALG_HYBRID_MLDSA65 if require_pq else STAGE1_SIG_ALG_ED25519
    elif min_alg is not None and require_pq is None:
        require_pq = min_alg == STAGE1_SIG_ALG_HYBRID_MLDSA65
    elif min_alg is None and require_pq is None:
        min_alg = STAGE1_SIG_ALG_ED25519
        require_pq = False

    out = {"min_alg": min_alg, "require_pq": require_pq}
    if "min_security_version" in policy:
        sv = policy["min_security_version"]
        require(type(sv) is int and 0 <= sv < (1 << 32), "invalid stage1_policy.min_security_version")
        out["min_security_version"] = sv
    if "allowed_key_ids" in policy:
        kids = policy["allowed_key_ids"]
        require(isinstance(kids, list) and bool(kids), "invalid stage1_policy.allowed_key_ids")
        norm = []
        for kid in kids:
            require(isinstance(kid, str) and _HEX16_RE.fullmatch(kid),
                    "stage1_policy.allowed_key_ids entries must be 16 lowercase hex chars")
            norm.append(kid)
        require(len(norm) == len(set(norm)), "duplicate stage1_policy.allowed_key_ids")
        out["allowed_key_ids"] = sorted(norm)
    return out


def is_sep_csr_component_set(keys):
    names = set(keys)
    if not (SEP_CSR_CORE_FIELDS <= names):
        return False
    for name in names:
        if not isinstance(name, str):
            return False
        if (name not in SEP_CSR_CORE_FIELDS
                and name not in _SEP_CSR_STD_ONLY
                and name not in _SEP_CSR_ESP_ONLY
                and name not in _SEP_CSR_COMMON_OPT
                and not _PREV_STAGE_RE.fullmatch(name)):
            return False
    has_std = {"dtb", "kernel"} <= names
    has_esp = {"esp-dtb", "esp-kernel"} <= names
    has_uboot = "u-boot" in names and not ({"kernel", "esp-kernel"} & names)
    if has_std:
        return not (_SEP_CSR_ESP_ONLY & names)
    if has_esp:
        return not (_SEP_CSR_STD_ONLY & names)
    if has_uboot:
        return not ({"initramfs", "esp-initramfs"} & names) and not ({"dtb", "esp-dtb"} <= names)
    return False


def profile(values):
    if is_sep_csr_component_set(values):
        return SEP_CSR_PROFILE
    if set(values) == FIELDS:
        return PROFILE
    if set(values) == FIELDS | {"ima-inventory", "event-log"}:
        return COMBINED_PROFILE
    if set(values) == FIELDS | {"ima-inventory", "event-log", "uki-pcr11"}:
        return UKI_PROFILE
    require(set(values) == FIELDS | {"ima-inventory"}, "incomplete component list")
    return PROFILE.replace("/p1b/", "/p1b-ima/")


def parts(manifest, signer):
    require(isinstance(manifest, dict) and "values" in manifest
            and isinstance(manifest["values"], dict), "manifest keys")
    uri = profile(manifest["values"])
    if uri == SEP_CSR_PROFILE:
        base_keys = {"release", "expires", "values", "verdicts"}
        extra_keys = set(manifest) - base_keys
        require(base_keys <= set(manifest) and extra_keys <= {"stage1_policy"}, "manifest keys")
    else:
        require(set(manifest) == {"release", "expires", "values"}, "manifest keys")
    name, end, values = (manifest[k] for k in ("release", "expires", "values"))
    require(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9._-]{1,120}", name),
            "release")
    require(type(end) is int and time.time() < end < 2**40, "expiry")
    key = public(signer)
    kid = sha(key.public_bytes(serialization.Encoding.DER,
                               serialization.PublicFormat.SubjectPublicKeyInfo))
    # draft-ietf-rats-corim-12, inline COSE_Sign1; SHA-256 alg ID 1, SHA-384 alg ID 7.
    meta = {0: {0: "Aurora lab"}}
    protected = encode({1: -7, 3: "application/rim+cbor", 4: kid, 8: encode(meta)})
    stage1_policy = None
    if uri == SEP_CSR_PROFILE:
        verdicts = _check_verdicts(manifest["verdicts"], values)
        if "stage1_policy" in manifest:
            stage1_policy = _check_stage1_policy(manifest["stage1_policy"])
        claims = [
            {0: k, 1: {2: [[SHA384_ALG_ID, digest384(values[k])]],
                       4: TAG(560, verdicts[k].to_bytes(4, "little"))}}
            for k in sorted(values)
        ]
        env = {0: {1: "Aurora Silicon", 2: "Apple SEP CSR AURMBL01"},
               1: TAG(37, bytes.fromhex(SEP_CSR_SLOT_UUID))}
    else:
        claims = [{0: k, 1: {2: [[SHA256_ALG_ID, digest(values[k])]]}}
                  for k in sorted(values)]
        model = "TPM_GUEST combined log" if uri in COMBINED_PROFILES else "TPM_GUEST P1b"
        env = {0: {1: "Aurora Silicon", 2: model}}
    comid = {1: {0: name}, 4: {0: [[env, claims]]}}
    if stage1_policy is not None:
        # Canonical extension map signed inside CoMID (omitted for b21/b22 CoRIMs for exact wire compat).
        policy_cbor = {0: stage1_policy["min_alg"], 1: stage1_policy["require_pq"]}
        if "min_security_version" in stage1_policy:
            policy_cbor[2] = stage1_policy["min_security_version"]
        if "allowed_key_ids" in stage1_policy:
            policy_cbor[3] = [bytes.fromhex(k) for k in stage1_policy["allowed_key_ids"]]
        comid[5] = policy_cbor
    payload = encode(TAG(501, {0: name, 1: [TAG(506, encode(comid))],
                               3: TAG(32, uri), 4: {1: TAG(1, end)}}))
    return protected, payload


def signing_input(manifest, signer):
    protected, body = parts(manifest, signer)
    return encode(["Signature1", protected, b"", body])


def assemble(manifest, signer, signature):
    require(len(signature) == 64, "expected raw ES256 r || s")
    r, s = (int.from_bytes(signature[i:i+32], "big") for i in (0, 32))
    public(signer).verify(utils.encode_dss_signature(r, s),
                          signing_input(manifest, signer), ec.ECDSA(hashes.SHA256()))
    protected, body = parts(manifest, signer)
    return encode(TAG(18, [protected, {}, body, signature]))


def check(manifest, signer, signed):
    # Compare the entire canonical object to the trusted release descriptor.
    # No general CBOR or certificate parsing of network input.
    require(len(signed) >= 64 and assemble(manifest, signer, signed[-64:]) == signed,
            "wrong CoRIM")
    uri = profile(manifest["values"])
    parse = digest384 if uri == SEP_CSR_PROFILE else digest
    return {k: parse(v) for k, v in manifest["values"].items()}


def check_sep_csr(manifest, signer, signed):
    """Verify a signed sep-csr/1 CoRIM and return (sha384_components, verdicts)."""
    components, verdicts, _ = check_sep_csr_policy(manifest, signer, signed)
    return components, verdicts


def check_sep_csr_policy(manifest, signer, signed):
    """Verify a signed sep-csr/1 CoRIM and return (sha384_components, verdicts, stage1_policy)."""
    components = check(manifest, signer, signed)
    require(profile(components) == SEP_CSR_PROFILE, "expected SEP CSR profile")
    verdicts = _check_verdicts(manifest["verdicts"], components)
    stage1_policy = (_check_stage1_policy(manifest["stage1_policy"])
                     if "stage1_policy" in manifest else None)
    return components, verdicts, stage1_policy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("public_key", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--signature", type=Path, help="64-byte HSM output")
    args = parser.parse_args()
    manifest = json_object(args.manifest.read_bytes())
    signer = args.public_key.read_bytes()
    if args.signature:
        result = assemble(manifest, signer, args.signature.read_bytes())
    else:
        result = signing_input(manifest, signer)
    with args.output.open("xb") as out:
        out.write(result)


if __name__ == "__main__":
    main()
