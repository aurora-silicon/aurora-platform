# SPDX-License-Identifier: GPL-2.0-only
"""Reference HTTP verifier service for native-EL2 SEP CSR measured boot.

Pairs a signed ``https://aurorasilicon.org/attestation/sep-csr/1`` SHA-384 CoRIM
(``reference.py``) with ``sep_stage1.verifier.verify_stage1_attestation()``
over a minimal single-use challenge/response WSGI API:

  GET  /health          -> 200 {"status": "ok", ...} or 503 {"status": "expired", ...}
  POST /challenge       -> 200 {"challenge": "<64-hex>", "expires": <unix>, "release": "..."}
  POST /sep-csr-attest  -> 200 {"decision": "ACCEPT", ...}
                        or 403 {"decision": "REJECT", "reason": "...", ...}
                        or 400 {"decision": "REJECT", "reason": "..."}
"""
import argparse
import base64
import hashlib
import heapq
import hmac
import ipaddress
import json
import os
import secrets
import threading
import time
from pathlib import Path
from wsgiref.simple_server import make_server

import reference as ref
from reference import require
from sep_stage1 import verifier as sep_verifier

MAX_BODY = 2 << 20
CHALLENGE_TTL = 120
MAX_USED_NONCES = 4096
MAX_USED_NONCES_PER_PEER = 64
_CHALLENGE_MAC_DOMAIN = b"aurora-sep-csr-challenge-v1\0"
MAX_SECBOOT_POLICY = 512
FORKED_REASON = "service was created in another process; run one worker process"
SECBOOT_VERIFIED = 0
SECBOOT_MEASURED = 6
_UNSIGNED_ESP_COMPONENTS = frozenset({"esp-dtb", "esp-kernel", "esp-initramfs"})
_MEASURED_OK_IN_ENFORCING = frozenset({"cmdline"})
# Format and vocabulary emitted by aura/src/secboot.c (secboot_export_fdt,
# policy_name, flavour_name):
#   snprintf(pol, sizeof(pol), "stage=%s;policy=%s;state=%s;flavour=%s",
#            stage_name, policy_name(), state, flavour_name)
# Only state=verified proves both that Stage 1 enforced and verified Stage 2
# (prev_verified) and that Stage 2 enforced and verified every handed-off payload
# (mine); state=partial means an earlier stage did not verify Stage 2.
SECBOOT_POLICY_FORMAT = "stage={stage};policy={policy};state={state};flavour={flavour}"
SECBOOT_VALID_FLAVOURS = ("secure", "dev")
# A policy with any other field is a format this verifier does not know: refuse it
# rather than ignore the field. Extend this only with an explicitly versioned format.
SECBOOT_POLICY_FIELDS = ("stage", "policy", "state", "flavour")
_CANONICAL_ENFORCING_POLICIES: dict[bytes, str] = {
    hashlib.sha384(policy.encode("ascii")).digest(): policy
    for policy in (
        SECBOOT_POLICY_FORMAT.format(stage="stage2", policy="enforce", state="verified", flavour=flavour)
        for flavour in SECBOOT_VALID_FLAVOURS
    )
}


def parse_secboot_policy(raw: str) -> dict[str, str]:
    """Parse a semicolon-separated Stage 2 secboot-policy string."""
    require(isinstance(raw, str) and bool(raw), "secboot_policy must be a non-empty string")
    require(len(raw) <= MAX_SECBOOT_POLICY, "secboot_policy too long")
    require(raw.isascii() and all(32 < ord(ch) < 127 for ch in raw), "secboot_policy must be printable ASCII")
    fields: dict[str, str] = {}
    for item in raw.split(";"):
        key, sep, val = item.partition("=")
        require(bool(sep) and bool(key) and bool(val), f"malformed secboot_policy entry {item!r}")
        require(key not in fields, f"duplicate secboot_policy key {key!r}")
        fields[key] = val
    for req_key in SECBOOT_POLICY_FIELDS:
        require(req_key in fields, f"secboot_policy missing required key {req_key!r}")
    unknown = sorted(set(fields) - set(SECBOOT_POLICY_FIELDS))
    require(not unknown, f"unsupported secboot_policy fields: {unknown}")
    return fields


def _evaluate_boot_policy(
    components: dict[str, bytes],
    verdicts: dict[str, int],
    *,
    secboot_policy_evidence: str | None = None,
) -> tuple[bool, dict[str, str] | None, str]:
    """Check whether hardware-quoted AURMBL01 components and verdicts prove an enforcing verified boot."""
    policy_digest = components.get("secboot-policy")
    if policy_digest is None or "secboot-policy" not in verdicts:
        return False, None, "missing secboot-policy measurement"
    if "stage1-info" not in components or "stage1-info" not in verdicts:
        return False, None, "missing stage1-info measurement"

    policy_fields: dict[str, str] | None = None
    if secboot_policy_evidence is not None:
        policy_fields = parse_secboot_policy(secboot_policy_evidence)
        ev_digest = hashlib.sha384(secboot_policy_evidence.encode("ascii")).digest()
        require(
            hmac.compare_digest(ev_digest, policy_digest),
            "secboot_policy evidence does not match quoted secboot-policy SHA-384",
        )
    elif policy_digest in _CANONICAL_ENFORCING_POLICIES:
        policy_fields = parse_secboot_policy(_CANONICAL_ENFORCING_POLICIES[policy_digest])

    if verdicts["secboot-policy"] != SECBOOT_VERIFIED:
        return False, policy_fields, f"secboot-policy verdict is {verdicts['secboot-policy']} (require 0/verified)"
    if verdicts["stage1-info"] != SECBOOT_VERIFIED:
        return False, policy_fields, f"stage1-info verdict is {verdicts['stage1-info']} (require 0/verified)"
    if policy_fields is None:
        return (
            False,
            None,
            "secboot-policy digest does not match a recognized enforcing verified policy",
        )
    if (
        policy_fields.get("stage") != "stage2"
        or policy_fields.get("policy") != "enforce"
        or policy_fields.get("state") != "verified"
        or policy_fields.get("flavour") not in SECBOOT_VALID_FLAVOURS
    ):
        return (
            False,
            policy_fields,
            f"secboot-policy is not enforcing+verified "
            f"(stage={policy_fields.get('stage')!r}, policy={policy_fields.get('policy')!r}, "
            f"state={policy_fields.get('state')!r}, flavour={policy_fields.get('flavour')!r})",
        )

    for name in sorted(verdicts):
        verdict = verdicts[name]
        if name in _UNSIGNED_ESP_COMPONENTS:
            return False, policy_fields, f"unsigned direct-ESP component {name!r} is not enforcing"
        if name in _MEASURED_OK_IN_ENFORCING:
            if verdict not in (SECBOOT_VERIFIED, SECBOOT_MEASURED):
                return False, policy_fields, f"{name!r} verdict is {verdict} (require 0/verified or 6/measured)"
        elif verdict != SECBOOT_VERIFIED:
            return False, policy_fields, f"component {name!r} verdict is {verdict} (require 0/verified)"

    return True, policy_fields, "enforcing"


def _is_loopback_peer(peer: str) -> bool:
    """Return True for IPv4/IPv6 loopback peers (including IPv4-mapped loopback)."""
    if not peer:
        return False
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def _json_object(raw: bytes) -> dict:
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON member")
        return result

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(obj, dict), "expected JSON object")
    return obj


class SepCsrVerifierService:
    """Stateless-policy, single-use-nonce HTTP verifier for SEP CSR boots."""

    def __init__(
        self,
        release_dir: Path,
        *,
        trust_anchors_path: Path | None = None,
        trust_anchors=None,
        require_sealed_hashes_bound: bool = True,
        require_exact_components: bool = True,
        allow_expired_leaf: bool = False,
        allow_expired_oic_leaf: bool = False,
        allow_measured_only: bool = False,
        now=None,
        challenge_ttl: int = CHALLENGE_TTL,
        max_used_nonces: int = MAX_USED_NONCES,
        max_used_nonces_per_peer: int = MAX_USED_NONCES_PER_PEER,
    ):
        self.release_dir = Path(release_dir)
        manifest = _json_object((self.release_dir / "manifest.json").read_bytes())
        publisher = (self.release_dir / "publisher.pem").read_bytes()
        corim = (self.release_dir / "release.cbor").read_bytes()
        self.components, self.verdicts = ref.check_sep_csr(manifest, publisher, corim)
        self.release = manifest["release"]
        self.expires = manifest["expires"]

        if trust_anchors is not None:
            self.trust_anchors = trust_anchors
        else:
            require(trust_anchors_path is not None, "trust_anchors required")
            self.trust_anchors = sep_verifier.load_trust_anchors(Path(trust_anchors_path))
        self.require_sealed_hashes_bound = require_sealed_hashes_bound
        self.require_exact_components = require_exact_components
        self.allow_expired_leaf = allow_expired_leaf
        self.allow_expired_oic_leaf = allow_expired_oic_leaf
        require(type(allow_measured_only) is bool, "allow_measured_only must be bool")
        self.allow_measured_only = allow_measured_only
        self.now = now
        require(type(challenge_ttl) is int and challenge_ttl > 0, "invalid challenge TTL")
        self.challenge_ttl = challenge_ttl
        require(type(max_used_nonces) is int and max_used_nonces > 0, "invalid max_used_nonces")
        require(
            type(max_used_nonces_per_peer) is int and 0 < max_used_nonces_per_peer <= max_used_nonces,
            "invalid max_used_nonces_per_peer",
        )
        self.max_used_nonces = max_used_nonces
        self.max_used_nonces_per_peer = max_used_nonces_per_peer

        # Optional per-release operator pins (approved Stage 1 Mach-O / COIH / device identity /
        # complete event-log digest / extra Stage 2 AURMBL01 components such as prev-stage-0 or initramfs).
        pins_path = self.release_dir / "stage1_pins.json"
        raw_pins = _json_object(pins_path.read_bytes()) if pins_path.exists() else {}
        require(isinstance(raw_pins, dict), "stage1_pins.json must be an object")
        allowed_pin_keys = {
            "expected_coih",
            "expected_ecid",
            "expected_chip",
            "expected_bord",
            "expected_event_log_digest",
            "allowed_aon_security_values",
            "extra_components",
            "secboot_policy",
        }
        unknown_keys = set(raw_pins) - allowed_pin_keys
        require(not unknown_keys, f"unknown stage1_pins keys: {sorted(unknown_keys)}")

        self.verify_pins: dict = {}
        for hex_key in ("expected_coih", "expected_event_log_digest"):
            if hex_key in raw_pins:
                val = raw_pins[hex_key]
                require(isinstance(val, str) and len(val) == 96, f"bad {hex_key}")
                self.verify_pins[hex_key] = bytes.fromhex(val)
        for int_key in ("expected_ecid", "expected_chip", "expected_bord"):
            if int_key in raw_pins:
                val = raw_pins[int_key]
                require(type(val) is int and val >= 0, f"bad {int_key}")
                if int_key == "expected_ecid":
                    require(val > 0, "expected_ecid must be positive")
                self.verify_pins[int_key] = val
        if "allowed_aon_security_values" in raw_pins:
            raw_aon = raw_pins["allowed_aon_security_values"]
            require(
                isinstance(raw_aon, list) and len(raw_aon) > 0,
                "allowed_aon_security_values must be a non-empty list",
            )
            require(
                all(type(val) is int and 0 <= val <= 0xFFFFFFFF for val in raw_aon),
                "bad allowed_aon_security_values entry",
            )
            aon_set = frozenset(raw_aon)
            require(len(aon_set) == len(raw_aon), "duplicate allowed_aon_security_values entry")
            if aon_set - sep_verifier.DEFAULT_ALLOWED_AON_SECURITY_VALUES:
                require(
                    "expected_chip" in self.verify_pins,
                    "non-default allowed_aon_security_values requires expected_chip",
                )
            self.verify_pins["allowed_aon_security_values"] = aon_set

        extra_pins = raw_pins.get("extra_components", {})
        require(isinstance(extra_pins, dict), "extra_components must be an object")
        for comp_name, spec in extra_pins.items():
            require(isinstance(comp_name, str) and comp_name not in self.components, f"bad extra component {comp_name!r}")
            require(isinstance(spec, dict), f"extra component {comp_name!r} must be an object")
            digest_hex = spec.get("sha384")
            verdict_val = spec.get("verdict")
            require(isinstance(digest_hex, str) and len(digest_hex) == 96, f"bad sha384 for {comp_name!r}")
            require(
                isinstance(verdict_val, int) and not isinstance(verdict_val, bool) and 0 <= verdict_val <= 7,
                f"bad verdict for {comp_name!r}",
            )
            self.components[comp_name] = bytes.fromhex(digest_hex)
            self.verdicts[comp_name] = verdict_val

        self.pinned_secboot_policy: str | None = None
        if "secboot_policy" in raw_pins:
            raw_pol = raw_pins["secboot_policy"]
            parse_secboot_policy(raw_pol)
            require(
                hmac.compare_digest(
                    hashlib.sha384(raw_pol.encode("ascii")).digest(),
                    self.components["secboot-policy"],
                ),
                "secboot_policy pin does not match CoRIM secboot-policy SHA-384",
            )
            self.pinned_secboot_policy = raw_pol

        self.enforcing_policy, self.secboot_policy, self.policy_reason = _evaluate_boot_policy(
            self.components,
            self.verdicts,
            secboot_policy_evidence=self.pinned_secboot_policy,
        )
        if not self.enforcing_policy and not self.allow_measured_only:
            raise ValueError(
                f"release CoRIM does not satisfy enforcing verified boot policy: {self.policy_reason}"
            )

        stage1_path = self.release_dir / "stage1.macho"
        self.approved_stage1_macho = stage1_path.read_bytes() if stage1_path.exists() else None

        # The challenge key and the used-challenge cache belong to this process.
        # A forked copy would accept a challenge another copy already used.
        self._owner_pid = os.getpid()
        self._challenge_key = secrets.token_bytes(32)
        self._release_binding = hashlib.sha256(self.release.encode("utf-8")).digest()
        self._lock = threading.Lock()
        self._used: dict[bytes, tuple[int, str | None]] = {}
        self._used_heap: list[tuple[int, bytes]] = []
        self._used_by_peer: dict[str, int] = {}

    def _forked(self) -> bool:
        return os.getpid() != self._owner_pid

    def _challenge_tag(self, body: bytes) -> bytes:
        return hmac.new(
            self._challenge_key,
            _CHALLENGE_MAC_DOMAIN + self._release_binding + body,
            hashlib.sha256,
        ).digest()[:12]

    def _prune_used_locked(self, mono_ms: int) -> None:
        # Prune strictly by monotonic expiry so backward wall-clock steps cannot reopen replay.
        while self._used_heap and self._used_heap[0][0] <= mono_ms:
            _, old_nonce = heapq.heappop(self._used_heap)
            entry = self._used.pop(old_nonce, None)
            if entry is not None:
                _, old_peer = entry
                if old_peer is not None:
                    rem = self._used_by_peer.get(old_peer, 0) - 1
                    if rem > 0:
                        self._used_by_peer[old_peer] = rem
                    else:
                        self._used_by_peer.pop(old_peer, None)

    def issue_challenge(self) -> dict:
        require(not self._forked(), FORKED_REASON)
        elapsed, now = time.monotonic(), time.time()
        require(now < self.expires, "release CoRIM expired")
        exp = min(now + self.challenge_ttl, float(self.expires))
        ttl = exp - now
        require(ttl > 0, "release CoRIM expired")
        wall_exp_ms = int(exp * 1000)
        mono_exp_ms = int((elapsed + ttl) * 1000)
        require(
            0 < wall_exp_ms < (1 << 48) and 0 < mono_exp_ms < (1 << 48),
            "challenge clock out of range",
        )
        # Stateless 32-byte authenticated challenge: wall_exp_ms (6B) || mono_exp_ms (6B)
        # || random (8B) || truncated HMAC-SHA256 (12B).
        body = wall_exp_ms.to_bytes(6, "big") + mono_exp_ms.to_bytes(6, "big") + secrets.token_bytes(8)
        nonce = body + self._challenge_tag(body)
        return {
            "challenge": nonce.hex(),
            "expires": int(exp),
            "release": self.release,
            "profile": ref.SEP_CSR_PROFILE,
        }

    def _verify_challenge(self, nonce: bytes) -> tuple[int, int] | None:
        if len(nonce) != 32:
            return None
        body, tag = nonce[:20], nonce[20:]
        if not hmac.compare_digest(tag, self._challenge_tag(body)):
            return None
        return int.from_bytes(body[:6], "big"), int.from_bytes(body[6:12], "big")

    def _consume_nonce(self, nonce: bytes, *, peer: str = "") -> tuple[int, str]:
        # Before the lock: another thread may have held it at the fork.
        if self._forked():
            return 503, FORKED_REASON
        parsed = self._verify_challenge(nonce)
        if parsed is None:
            return 403, "unknown or replayed challenge"
        wall_exp_ms, mono_exp_ms = parsed
        with self._lock:
            now_ms = int(time.time() * 1000)
            mono_ms = int(time.monotonic() * 1000)
            self._prune_used_locked(mono_ms)
            if wall_exp_ms <= now_ms or mono_exp_ms <= mono_ms:
                return 403, "unknown or replayed challenge"
            if nonce in self._used:
                return 403, "unknown or replayed challenge"
            # Skip the per-peer cap for loopback peers (127.0.0.0/8, ::1, ::ffff:127.0.0.0/104)
            # so a reverse proxy forwarding many clients over 127.0.0.1 is bounded by the global
            # replay cache rather than max_used_nonces_per_peer for everyone; X-Forwarded-For is
            # never trusted.
            peer_key = None if _is_loopback_peer(peer) else peer
            if peer_key is not None:
                peer_count = self._used_by_peer.get(peer_key, 0)
                if peer_count >= self.max_used_nonces_per_peer:
                    return 429, "peer challenge limit reached"
            if len(self._used) >= self.max_used_nonces:
                return 429, "challenge replay cache full"
            self._used[nonce] = (mono_exp_ms, peer_key)
            heapq.heappush(self._used_heap, (mono_exp_ms, nonce))
            if peer_key is not None:
                self._used_by_peer[peer_key] = peer_count + 1
            return 0, ""

    def appraise(self, body: dict, *, peer: str = "") -> tuple[int, dict]:
        try:
            require(isinstance(body, dict), "JSON object required")
            nonce_hex = body.get("challenge")
            require(isinstance(nonce_hex, str) and len(nonce_hex) == 64, "bad challenge")
            nonce = bytes.fromhex(nonce_hex)
        except ValueError as exc:
            return 400, {"decision": "REJECT", "reason": str(exc)}

        # Always consume the nonce first so replays fail closed even after malformed submissions.
        err_status, err_reason = self._consume_nonce(nonce, peer=peer)
        if err_status:
            return err_status, {"decision": "REJECT", "reason": err_reason}

        if time.time() >= self.expires:
            return 403, {"decision": "REJECT", "reason": "release CoRIM expired"}

        try:
            def b64_from(src: dict, key: str) -> bytes:
                val = src.get(key)
                require(isinstance(val, str), f"{key} must be base64 string")
                return base64.b64decode(val, validate=True)

            chain_b64 = body.get("device_cert_chain")
            require(isinstance(chain_b64, list) and len(chain_b64) >= 1, "missing cert chain")
            require(all(isinstance(c, str) for c in chain_b64), "cert chain entries must be strings")
            chain = [base64.b64decode(c, validate=True) for c in chain_b64]
            cert_kind = body.get("device_cert_kind", "dcrt")
            require(cert_kind in ("dcrt", "ucrt"), "invalid device_cert_kind")

            # Accept either the flat wire schema or a direct `aurora-attest-collect --sep-csr --include-blobs`
            # `sep_csr` report object (`oska_dak_b64`, `booted_local_policy_b64`, `measured_boot_log_b64`).
            if "sep_csr" in body:
                csr_obj = body.get("sep_csr")
                require(isinstance(csr_obj, dict) and csr_obj.get("collected") is True, "sep_csr not collected")
                attest_der = b64_from(csr_obj, "oska_dak_b64")
                local_policy = b64_from(csr_obj, "booted_local_policy_b64")
                mbl_bytes = b64_from(csr_obj, "measured_boot_log_b64")
                submitted_policy_ev = body.get("secboot_policy_evidence")
                inner_policy_ev = csr_obj.get("secboot_policy_evidence")
                if submitted_policy_ev is None:
                    submitted_policy_ev = inner_policy_ev
                require(
                    inner_policy_ev is None or inner_policy_ev == submitted_policy_ev,
                    "conflicting secboot_policy_evidence",
                )
            else:
                attest_der = b64_from(body, "attestation")
                local_policy = b64_from(body, "local_policy")
                mbl_bytes = b64_from(body, "measured_boot_log")
                submitted_policy_ev = body.get("secboot_policy_evidence")
            if submitted_policy_ev is not None:
                require(isinstance(submitted_policy_ev, str), "secboot_policy_evidence must be string")
            fuos_im4m = b64_from(body, "fuos_im4m") if body.get("fuos_im4m") is not None else None
            im4p_prefix = b64_from(body, "im4p_prefix") if body.get("im4p_prefix") is not None else None
            im4p_payp = b64_from(body, "im4p_payp") if body.get("im4p_payp") is not None else b""
        except Exception as exc:
            return 400, {"decision": "REJECT", "reason": f"malformed evidence: {exc}"}

        # Closed component-set check before invoking full cryptographic appraisal.
        parsed_mbl = None
        if self.require_exact_components:
            try:
                parsed_mbl = sep_verifier.parse_measured_boot_log(mbl_bytes)
                seen_names = [e.component for e in parsed_mbl.entries]
                if len(seen_names) != len(set(seen_names)) or set(seen_names) != set(self.components):
                    return 403, {
                        "decision": "REJECT",
                        "reason": "unpinned or duplicate AURMBL01 component set",
                    }
            except ValueError as exc:
                return 403, {"decision": "REJECT", "reason": str(exc)}

        res = sep_verifier.verify_stage1_attestation(
            device_cert_chain_ders=chain,
            device_cert_kind=cert_kind,
            attestation_der=attest_der,
            expected_nonce=nonce,
            local_policy_im4m=local_policy,
            trust_anchors=self.trust_anchors,
            fuos_im4m=fuos_im4m,
            im4p_prefix=im4p_prefix,
            approved_stage1_macho=self.approved_stage1_macho,
            im4p_payp=im4p_payp,
            event_log_bytes=mbl_bytes,
            expected_components=self.components,
            required_verdicts=self.verdicts,
            require_sealed_hashes_bound=self.require_sealed_hashes_bound,
            allow_expired_leaf=self.allow_expired_leaf,
            allow_expired_oic_leaf=self.allow_expired_oic_leaf,
            now=self.now,
            **self.verify_pins,
        )

        if time.time() >= self.expires:
            return 403, {"decision": "REJECT", "reason": "release CoRIM expired"}

        if (
            res.accepted
            and res.verdict == sep_verifier.Verdict.ACCEPT
            and res.gates.get("measured_boot") is True
            and not res.errors
        ):
            if parsed_mbl is None:
                parsed_mbl = sep_verifier.parse_measured_boot_log(mbl_bytes)
            log_components = {e.component: e.component_sha384 for e in parsed_mbl.entries}
            log_verdicts = {e.component: e.verdict for e in parsed_mbl.entries}
            policy_ev = submitted_policy_ev if submitted_policy_ev is not None else self.pinned_secboot_policy
            try:
                enforcing_ok, policy_fields, policy_reason = _evaluate_boot_policy(
                    log_components,
                    log_verdicts,
                    secboot_policy_evidence=policy_ev,
                )
            except ValueError as exc:
                return 403, {
                    "decision": "REJECT",
                    "release": self.release,
                    "reason": str(exc),
                }
            # Only the release decides whether ACCEPT is possible. A submitted policy string can
            # explain a policy digest the release left unexplained, but must not upgrade it.
            if enforcing_ok and not self.enforcing_policy:
                enforcing_ok, policy_reason = False, f"release is not enforcing: {self.policy_reason}"
            if enforcing_ok:
                return 200, {
                    "decision": "ACCEPT",
                    "enforcing_policy_verified": True,
                    "boot_policy": "enforcing",
                    "secboot_policy": policy_fields,
                    "release": self.release,
                    "profile": ref.SEP_CSR_PROFILE,
                    "checked_components": sorted(self.components),
                    "sealed_hashes_bound_required": self.require_sealed_hashes_bound,
                    "measured_boot": res.details.get("measured_boot", {}),
                }
            if self.allow_measured_only:
                resp_payload = {
                    "decision": "MEASURED_ONLY",
                    "enforcing_policy_verified": False,
                    "boot_policy": "measured_only",
                    "policy_detail": policy_reason,
                    "release": self.release,
                    "profile": ref.SEP_CSR_PROFILE,
                    "checked_components": sorted(self.components),
                    "sealed_hashes_bound_required": self.require_sealed_hashes_bound,
                    "measured_boot": res.details.get("measured_boot", {}),
                }
                if policy_fields is not None:
                    resp_payload["secboot_policy"] = policy_fields
                return 200, resp_payload
            return 403, {
                "decision": "REJECT",
                "release": self.release,
                "reason": f"non-enforcing boot policy: {policy_reason}",
            }
        return 403, {
            "decision": "REJECT",
            "release": self.release,
            "verdict": str(res.verdict),
            "reason": "; ".join(res.errors) if res.errors else str(res.verdict),
            "errors": list(res.errors),
        }

    def app(self, environ, start_response):
        method = environ.get("REQUEST_METHOD", "")
        path = environ.get("PATH_INFO", "")
        if self._forked():
            status, payload = 503, {"status": "unavailable", "decision": "REJECT", "reason": FORKED_REASON}
        elif method == "GET" and path == "/health":
            live = time.time() < self.expires
            status = 200 if live else 503
            payload = {
                "status": "ok" if live else "expired",
                "release": self.release,
                "profile": ref.SEP_CSR_PROFILE,
                "expires": self.expires,
                "boot_policy": "enforcing" if self.enforcing_policy else "measured_only",
                "enforcing_policy_required": not self.allow_measured_only,
            }
        elif method == "POST" and path == "/challenge":
            try:
                status, payload = 200, self.issue_challenge()
            except ValueError as exc:
                status, payload = 403, {"decision": "REJECT", "reason": str(exc)}
        elif method == "POST" and path == "/sep-csr-attest":
            try:
                length = int(environ.get("CONTENT_LENGTH") or "0")
                require(0 < length <= MAX_BODY, "body size out of bounds")
                raw = environ["wsgi.input"].read(length)
                require(len(raw) == length, "truncated body")
                body = _json_object(raw)
            except Exception as exc:
                status, payload = 400, {"decision": "REJECT", "reason": f"bad request: {exc}"}
            else:
                peer = environ.get("REMOTE_ADDR") or ""
                status, payload = self.appraise(body, peer=peer)
        else:
            status, payload = 404, {"decision": "REJECT", "reason": "not found"}

        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        reasons = {
            200: "200 OK",
            400: "400 Bad Request",
            403: "403 Forbidden",
            404: "404 Not Found",
            429: "429 Too Many Requests",
            503: "503 Service Unavailable",
        }
        start_response(reasons[status], [("Content-Type", "application/json"), ("Content-Length", str(len(data))), ("Cache-Control", "no-store")])
        return [data]


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("release_dir", type=Path)
    p.add_argument("--trust-anchors", type=Path, required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8089)
    p.add_argument("--require-sealed-hashes-bound", action="store_true", default=True,
                   help="Require the attested key to bind sealed hashes (default)")
    p.add_argument(
        "--allow-expired-leaf",
        action="store_true",
        help="Allow expired device leaf certificate (Sub CA validity still enforced)",
    )
    p.add_argument(
        "--allow-expired-oic-leaf",
        action="store_true",
        help="Allow expired LocalPolicy OIC leaf certificate (Sub CA validity still enforced)",
    )
    p.add_argument(
        "--allow-measured-only",
        action="store_true",
        help="Allow non-enforcing measured-only releases (returns MEASURED_ONLY, never ACCEPT)",
    )
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    svc = SepCsrVerifierService(
        args.release_dir,
        trust_anchors_path=args.trust_anchors,
        require_sealed_hashes_bound=args.require_sealed_hashes_bound,
        allow_expired_leaf=args.allow_expired_leaf,
        allow_expired_oic_leaf=args.allow_expired_oic_leaf,
        allow_measured_only=args.allow_measured_only,
    )
    with make_server(args.host, args.port, svc.app) as httpd:
        httpd.serve_forever()


if __name__ == "__main__":
    main()
