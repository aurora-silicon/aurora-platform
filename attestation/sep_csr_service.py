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
import json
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
MAX_PENDING_CHALLENGES = 1024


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
        now=None,
        challenge_ttl: int = CHALLENGE_TTL,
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
        self.now = now
        require(type(challenge_ttl) is int and challenge_ttl > 0, "invalid challenge TTL")
        self.challenge_ttl = challenge_ttl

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
        stage1_path = self.release_dir / "stage1.macho"
        self.approved_stage1_macho = stage1_path.read_bytes() if stage1_path.exists() else None

        self._lock = threading.Lock()
        self._pending: dict[bytes, tuple[float, float]] = {}

    def _prune_locked(self, now: float, elapsed: float) -> None:
        expired = [k for k, (wall, deadline) in self._pending.items()
                   if wall <= now or deadline <= elapsed]
        for k in expired:
            del self._pending[k]

    def issue_challenge(self) -> dict:
        nonce = secrets.token_bytes(32)
        with self._lock:
            elapsed, now = time.monotonic(), time.time()
            require(now < self.expires, "release CoRIM expired")
            exp = min(now + self.challenge_ttl, float(self.expires))
            self._prune_locked(now, elapsed)
            require(len(self._pending) < MAX_PENDING_CHALLENGES, "challenge queue full")
            require(nonce not in self._pending, "challenge collision")
            self._pending[nonce] = (exp, elapsed + (exp - now))
        return {
            "challenge": nonce.hex(),
            "expires": int(exp),
            "release": self.release,
            "profile": ref.SEP_CSR_PROFILE,
        }

    def _consume_nonce(self, nonce: bytes) -> bool:
        with self._lock:
            self._prune_locked(time.time(), time.monotonic())
            return self._pending.pop(nonce, None) is not None

    def appraise(self, body: dict) -> tuple[int, dict]:
        try:
            require(isinstance(body, dict), "JSON object required")
            nonce_hex = body.get("challenge")
            require(isinstance(nonce_hex, str) and len(nonce_hex) == 64, "bad challenge")
            nonce = bytes.fromhex(nonce_hex)
        except ValueError as exc:
            return 400, {"decision": "REJECT", "reason": str(exc)}

        # Always consume the nonce first so replays fail closed even after malformed submissions.
        if not self._consume_nonce(nonce):
            return 403, {"decision": "REJECT", "reason": "unknown or replayed challenge"}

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
            else:
                attest_der = b64_from(body, "attestation")
                local_policy = b64_from(body, "local_policy")
                mbl_bytes = b64_from(body, "measured_boot_log")
            fuos_im4m = b64_from(body, "fuos_im4m") if body.get("fuos_im4m") is not None else None
            im4p_prefix = b64_from(body, "im4p_prefix") if body.get("im4p_prefix") is not None else None
            im4p_payp = b64_from(body, "im4p_payp") if body.get("im4p_payp") is not None else b""
        except Exception as exc:
            return 400, {"decision": "REJECT", "reason": f"malformed evidence: {exc}"}

        # Closed component-set check before invoking full cryptographic appraisal.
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
            return 200, {
                "decision": "ACCEPT",
                "release": self.release,
                "profile": ref.SEP_CSR_PROFILE,
                "checked_components": sorted(self.components),
                "sealed_hashes_bound_required": self.require_sealed_hashes_bound,
                "measured_boot": res.details.get("measured_boot", {}),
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
        if method == "GET" and path == "/health":
            live = time.time() < self.expires
            status = 200 if live else 503
            payload = {
                "status": "ok" if live else "expired",
                "release": self.release,
                "profile": ref.SEP_CSR_PROFILE,
                "expires": self.expires,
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
                status, payload = self.appraise(body)
        else:
            status, payload = 404, {"decision": "REJECT", "reason": "not found"}

        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        reasons = {
            200: "200 OK",
            400: "400 Bad Request",
            403: "403 Forbidden",
            404: "404 Not Found",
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
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    svc = SepCsrVerifierService(
        args.release_dir,
        trust_anchors_path=args.trust_anchors,
        require_sealed_hashes_bound=args.require_sealed_hashes_bound,
        allow_expired_leaf=args.allow_expired_leaf,
        allow_expired_oic_leaf=args.allow_expired_oic_leaf,
    )
    with make_server(args.host, args.port, svc.app) as httpd:
        httpd.serve_forever()


if __name__ == "__main__":
    main()
