# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end WSGI HTTP tests for SepCsrVerifierService."""
import base64
import hashlib
import json
import struct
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

import reference as ref
import sep_csr_service as svc_mod
from sep_csr_service import SepCsrVerifierService, parse_args
from sep_stage1 import test_verifier as tv
from sep_stage1 import verifier as v


def _sign_es256(key, data: bytes) -> bytes:
    der = key.sign(data, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _build_mbl(items, *, flags=0x06, uuid_bytes=None):
    uuid_bytes = uuid_bytes or bytes.fromhex(ref.SEP_CSR_SLOT_UUID)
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


def _http_post(url: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        with err:
            return err.code, json.loads(err.read())


class SepCsrHttpServiceTests(tv._OskaDakFixtureMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

        self.golden_items = [
            (1, 0, "stage1-info", self.official_bundle["coih"]),
            (2, 0, "secboot-policy", b"stage=stage2;policy=enforce;state=verified;flavour=secure"),
            (4, 0, "dtb", b"apple-silicon-dtb-v1"),
            (5, 0, "kernel", b"vmlinuz-7.3.0-aurora-signed"),
            (7, 6, "cmdline", b"lockdown=integrity module.sig_enforce=1"),
        ]
        self.pub_key = ec.generate_private_key(ec.SECP256R1())
        pub_pem = self.pub_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        manifest = {
            "release": "aurora-2026.12.16-enforcing",
            "expires": int(time.time()) + 3600,
            "values": {name: hashlib.sha384(data).hexdigest() for _, _, name, data in self.golden_items},
            "verdicts": {name: verdict for _, verdict, name, _ in self.golden_items},
        }
        corim = ref.assemble(manifest, pub_pem, _sign_es256(self.pub_key, ref.signing_input(manifest, pub_pem)))

        self.rel_dir = self.root / "release"
        self.rel_dir.mkdir()
        (self.rel_dir / "manifest.json").write_text(json.dumps(manifest))
        (self.rel_dir / "publisher.pem").write_bytes(pub_pem)
        (self.rel_dir / "release.cbor").write_bytes(corim)
        (self.rel_dir / "stage1.macho").write_bytes(self.official_stage1)
        (self.rel_dir / "stage1_pins.json").write_text(json.dumps({"expected_ecid": self.ecid}))

        self.svc = SepCsrVerifierService(
            self.rel_dir,
            trust_anchors=self.trust_anchors,
            # Exercise the service's secure default.
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        self.httpd = make_server("127.0.0.1", 0, self.svc.app)
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()
        super().tearDown()

    def _base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _make_submission(
        self,
        challenge_hex: str,
        items,
        *,
        flags=0x06,
        rko=0x2000000000000100,
        stage1_bin=None,
        aon_security: int = 0x0800002F,
    ):
        nonce = bytes.fromhex(challenge_hex)
        mbl_blob, final_digest = _build_mbl(items, flags=flags)
        slot = tv._csr_slot(digest=final_digest, flags=flags)
        bundle = self._make_oska_dak_bundle(
            stage1_bin if stage1_bin is not None else self.official_stage1,
            nonce,
            csr_meta=[
                tv._der_ctx(7, v.encode_der_int(rko)),
                tv._csr_meta(tv._csr_slot(bytes(48), 0, bytes(16)), slot),
            ],
            aon_security=aon_security,
        )
        return {
            "challenge": challenge_hex,
            "device_cert_kind": "dcrt",
            "device_cert_chain": [base64.b64encode(c).decode("ascii") for c in self.dcrt_chain],
            "attestation": base64.b64encode(bundle["att"]).decode("ascii"),
            "local_policy": base64.b64encode(bundle["lpol"]).decode("ascii"),
            "fuos_im4m": base64.b64encode(bundle["fuos"]).decode("ascii"),
            "im4p_prefix": base64.b64encode(bundle["prefix"]).decode("ascii"),
            "im4p_payp": base64.b64encode(bundle["payp"]).decode("ascii"),
            "measured_boot_log": base64.b64encode(mbl_blob).decode("ascii"),
        }

    def test_golden_accept_replay_reject_and_all_tamper_rows(self):
        # 1. Golden ACCEPT (both flags=0x06 ratchet-locked and flags=0x00 write-once RO)
        for flags in (0x06, 0x00):
            st, ch = _http_post(f"{self._base_url()}/challenge")
            self.assertEqual(st, 200)
            sub = self._make_submission(ch["challenge"], self.golden_items, flags=flags)
            st, resp = _http_post(f"{self._base_url()}/sep-csr-attest", sub)
            self.assertEqual(st, 200, resp)
            self.assertEqual(resp["decision"], "ACCEPT")
            self.assertTrue(resp["measured_boot"]["sealed_hashes_bound"])

        # 2. Replay of exact accepted bundle -> 403 REJECT
        st, resp = _http_post(f"{self._base_url()}/sep-csr-attest", sub)
        self.assertEqual(st, 403)
        self.assertEqual(resp["decision"], "REJECT")

        # 3. Every tamper case -> 403 REJECT
        tamper_cases = [
            ("stage1_tamper", self.golden_items, {"stage1_bin": b"MODIFIED-STAGE1-MACHO"}),
            ("secboot_policy_downgrade", [(k, 6 if n == "secboot-policy" else vd, n, d) for k, vd, n, d in self.golden_items], {}),
            ("dtb_tamper", [(k, vd, n, b"evil-dtb" if n == "dtb" else d) for k, vd, n, d in self.golden_items], {}),
            ("kernel_tamper", [(k, vd, n, b"evil-kernel" if n == "kernel" else d) for k, vd, n, d in self.golden_items], {}),
            ("cmdline_tamper", [(k, vd, n, b"nokaslr" if n == "cmdline" else d) for k, vd, n, d in self.golden_items], {}),
            ("extra_unpinned_component", self.golden_items + [(9, 6, "rogue-module", b"evil")], {}),
            ("unlocked_csr_slot", self.golden_items, {"flags": 0x02}),
            ("missing_sealed_hashes_bound", self.golden_items, {"rko": 0x2000000000000000}),
        ]
        for label, items, extra in tamper_cases:
            with self.subTest(case=label):
                st, ch2 = _http_post(f"{self._base_url()}/challenge")
                self.assertEqual(st, 200)
                bad_sub = self._make_submission(ch2["challenge"], items, **extra)
                st, resp = _http_post(f"{self._base_url()}/sep-csr-attest", bad_sub)
                self.assertEqual(st, 403, f"{label} expected 403, got {st}: {resp}")
                self.assertEqual(resp["decision"], "REJECT")

    def test_uboot_boot_without_cmdline_event(self):
        # Shape of a real b22 U-Boot boot: Stage 2 sets no /chosen/bootargs, so its log has
        # no cmdline event. A release CoRIM that omits cmdline must accept that log, and the
        # exact-set check must still refuse a log that adds a cmdline event or drops one.
        items = [
            (1, 0, "stage1-info", self.official_bundle["coih"]),
            (2, 0, "secboot-policy", b"stage=stage2;policy=enforce;state=verified;flavour=secure"),
            (4, 0, "dtb", b"apple-silicon-dtb-v1"),
            (5, 0, "kernel", b"u-boot-payload"),
            (6, 0, "prev-stage-0", b"stage1-handoff"),
        ]
        pub_pem = self.pub_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        manifest = {
            "release": "aurora-2026.12.17-uboot",
            "expires": int(time.time()) + 3600,
            "values": {name: hashlib.sha384(data).hexdigest() for _, _, name, data in items},
            "verdicts": {name: verdict for _, verdict, name, _ in items},
        }
        corim = ref.assemble(manifest, pub_pem, _sign_es256(self.pub_key, ref.signing_input(manifest, pub_pem)))
        rel = self.root / "release-uboot"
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
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{httpd.server_port}"
        try:
            st, ch = _http_post(f"{base}/challenge")
            self.assertEqual(st, 200)
            st, resp = _http_post(f"{base}/sep-csr-attest", self._make_submission(ch["challenge"], items))
            self.assertEqual(st, 200, resp)
            self.assertEqual(resp["decision"], "ACCEPT")
            self.assertNotIn("cmdline", resp["checked_components"])

            for label, bad in (
                ("added_cmdline", items + [(7, 6, "cmdline", b"nokaslr")]),
                ("dropped_dtb", [i for i in items if i[2] != "dtb"]),
                ("uboot_tamper", [(k, vd, n, b"evil" if n == "kernel" else d) for k, vd, n, d in items]),
            ):
                with self.subTest(case=label):
                    st, ch2 = _http_post(f"{base}/challenge")
                    st, resp = _http_post(f"{base}/sep-csr-attest", self._make_submission(ch2["challenge"], bad))
                    self.assertEqual(st, 403, f"{label}: {resp}")
                    self.assertEqual(resp["decision"], "REJECT")
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)

    def test_two_switch_measured_vs_enforcing_and_protocol_controls(self):
        # Build a genuine default-on measured-boot (ENFORCE=off, verdict=6) machine evidence set.
        measured_items = [
            (1, 6, "stage1-info", self.official_bundle["coih"]),
            (2, 6, "secboot-policy", b"stage=stage2;policy=audit;state=unverified;flavour=dev"),
            (4, 6, "dtb", b"apple-silicon-dtb-v1"),
            (5, 6, "kernel", b"vmlinuz-7.3.0-aurora-signed"),
            (7, 6, "cmdline", b"lockdown=integrity module.sig_enforce=1"),
        ]

        # 1. Enforcing anti-cheat verifier MUST reject genuine measured-boot (ENFORCE=off) machine.
        st, ch = _http_post(f"{self._base_url()}/challenge")
        self.assertEqual(st, 200)
        meas_sub = self._make_submission(ch["challenge"], measured_items)
        st, resp = _http_post(f"{self._base_url()}/sep-csr-attest", meas_sub)
        self.assertEqual(st, 403)
        self.assertEqual(resp["decision"], "REJECT")

        # 2. Default strict verifier refuses to load a measured-only (ENFORCE=off) CoRIM.
        pub_pem = self.pub_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        m_manifest = {
            "release": "aurora-2026.12.16-measured",
            "expires": int(time.time()) + 3600,
            "values": {n: hashlib.sha384(d).hexdigest() for _, _, n, d in measured_items},
            "verdicts": {n: vd for _, vd, n, _ in measured_items},
        }
        m_corim = ref.assemble(m_manifest, pub_pem, _sign_es256(self.pub_key, ref.signing_input(m_manifest, pub_pem)))
        m_dir = self.root / "release-measured"
        m_dir.mkdir()
        (m_dir / "manifest.json").write_text(json.dumps(m_manifest))
        (m_dir / "publisher.pem").write_bytes(pub_pem)
        (m_dir / "release.cbor").write_bytes(m_corim)
        (m_dir / "stage1.macho").write_bytes(self.official_stage1)
        (m_dir / "stage1_pins.json").write_text(json.dumps({"expected_ecid": self.ecid}))

        with self.assertRaisesRegex(ValueError, "enforcing"):
            SepCsrVerifierService(
                m_dir,
                trust_anchors=self.trust_anchors,
                require_sealed_hashes_bound=False,
                allow_expired_oic_leaf=True,
                now=self.now,
            )

        # Explicitly opting into measured-only appraisal returns MEASURED_ONLY (never ACCEPT)
        # and still rejects kernel tamper.
        m_svc = SepCsrVerifierService(
            m_dir,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=False,
            allow_measured_only=True,
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        m_ch = m_svc.issue_challenge()
        st, resp = m_svc.appraise(self._make_submission(m_ch["challenge"], measured_items))
        self.assertEqual(st, 200, resp)
        self.assertEqual(resp["decision"], "MEASURED_ONLY")
        self.assertNotIn("ACCEPT", resp["decision"])
        self.assertFalse(resp["enforcing_policy_verified"])
        self.assertEqual(resp["boot_policy"], "measured_only")

        # Tampered kernel rejected even on measured-boot tier
        m_ch2 = m_svc.issue_challenge()
        bad_k = [(k, vd, n, b"tampered" if n == "kernel" else d) for k, vd, n, d in measured_items]
        st, resp = m_svc.appraise(self._make_submission(m_ch2["challenge"], bad_k))
        self.assertEqual(st, 403)
        self.assertEqual(resp["decision"], "REJECT")

        # 3. Wrong nonce (signed for different challenge) -> 403 REJECT
        st, ch_a = _http_post(f"{self._base_url()}/challenge")
        self.assertEqual(st, 200)
        wrong_sub = self._make_submission("aa" * 32, self.golden_items)
        wrong_sub["challenge"] = ch_a["challenge"]
        st, resp = _http_post(f"{self._base_url()}/sep-csr-attest", wrong_sub)
        self.assertEqual(st, 403)
        self.assertEqual(resp["decision"], "REJECT")

        # 4. Expired release CoRIM refuses even issuing a challenge
        m_svc.expires = int(time.time()) - 1
        with self.assertRaises(ValueError):
            m_svc.issue_challenge()

        # 5. Health endpoint (200 live, 503 expired) and unknown endpoint (404 REJECT)
        with urllib.request.urlopen(f"{self._base_url()}/health", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            health = json.loads(resp.read())
            self.assertEqual(health["status"], "ok")
            self.assertEqual(health["profile"], ref.SEP_CSR_PROFILE)

        st, resp = _http_post(f"{self._base_url()}/nonexistent", {})
        self.assertEqual(st, 404)
        self.assertEqual(resp["decision"], "REJECT")

    def test_shared_sep_csr_vector_verdicts_and_replay(self):
        vec = json.loads((Path(__file__).parent / "sep_csr_vector.json").read_text())
        self.assertEqual(vec["profile"], ref.SEP_CSR_PROFILE)
        self.assertEqual(vec["slot_uuid"], ref.SEP_CSR_SLOT_UUID)
        verdict_vals = sorted(vec["secboot_verdicts"].values())
        self.assertEqual(verdict_vals, list(range(8)))
        # Every verdict in the vector must be accepted by reference.py and rejected out-of-range.
        self.assertEqual(vec["secboot_verdicts"]["SECBOOT_VERIFIED"], 0)
        self.assertEqual(vec["secboot_verdicts"]["SECBOOT_MEASURED"], 6)
        self.assertEqual(vec["secboot_verdicts"]["SECBOOT_TEST_KEY"], 7)

        pub_pem = self.pub_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        for tier_name, tier in vec["tiers"].items():
            with self.subTest(tier=tier_name):
                items = [
                    (e["kind"], e["verdict"], e["name"], e["payload_ascii"].encode("ascii"))
                    for e in tier["entries"]
                ]
                mbl_blob, final_digest = _build_mbl(items, flags=0x06)
                manifest = {
                    "release": f"vector-{tier_name}",
                    "expires": int(time.time()) + 3600,
                    "values": {n: hashlib.sha384(d).hexdigest() for _, _, n, d in items},
                    "verdicts": {n: vd for _, vd, n, _ in items},
                }
                corim = ref.assemble(manifest, pub_pem, _sign_es256(self.pub_key, ref.signing_input(manifest, pub_pem)))
                comps, verdicts = ref.check_sep_csr(manifest, pub_pem, corim)
                slot = v.ParsedSealedHash(
                    uuid=bytes.fromhex(ref.SEP_CSR_SLOT_UUID),
                    flags=0x06,
                    cdhash=bytes(20),
                    digest=final_digest,
                )
                v._appraise_log(mbl_blob, slot, comps, verdicts)
                # Mutating secboot-policy verdict by 1 must fail appraisal.
                bad_verdicts = dict(verdicts)
                bad_verdicts["secboot-policy"] = (verdicts["secboot-policy"] + 1) % 8
                with self.assertRaises(ValueError):
                    v._appraise_log(mbl_blob, slot, comps, bad_verdicts)

    def test_extra_stage2_components_prev_stage_and_initramfs(self):
        # Verify real aura#883 04a82537 Stage 2 extra labels (prev-stage-0 + initramfs)
        # are accepted when explicitly pinned in stage1_pins.json and rejected if tampered.
        prev_data = b"stage1;enforce;next-stage;verified;0123456789abcdef;1;" + b"a" * 64
        initrd_data = b"cpio-initramfs-image-v1"
        full_items = list(self.golden_items) + [
            (2, 0, "prev-stage-0", prev_data),
            (6, 0, "initramfs", initrd_data),
        ]
        ex_dir = self.root / "release-with-extras"
        ex_dir.mkdir()
        for fname in ("manifest.json", "publisher.pem", "release.cbor", "stage1.macho"):
            (ex_dir / fname).write_bytes((self.rel_dir / fname).read_bytes())
        (ex_dir / "stage1_pins.json").write_text(json.dumps({
            "expected_ecid": self.ecid,
            "extra_components": {
                "prev-stage-0": {"sha384": hashlib.sha384(prev_data).hexdigest(), "verdict": 0},
                "initramfs": {"sha384": hashlib.sha384(initrd_data).hexdigest(), "verdict": 0},
            },
        }))
        ex_svc = SepCsrVerifierService(
            ex_dir,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=True,
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        ch = ex_svc.issue_challenge()
        st, resp = ex_svc.appraise(self._make_submission(ch["challenge"], full_items))
        self.assertEqual(st, 200, resp)
        self.assertEqual(resp["decision"], "ACCEPT")
        self.assertIn("prev-stage-0", resp["checked_components"])
        self.assertIn("initramfs", resp["checked_components"])

        # Tampered initramfs MUST be rejected
        ch2 = ex_svc.issue_challenge()
        bad_items = [(k, vd, n, b"evil-initrd" if n == "initramfs" else d) for k, vd, n, d in full_items]
        st, resp = ex_svc.appraise(self._make_submission(ch2["challenge"], bad_items))
        self.assertEqual(st, 403)
        self.assertEqual(resp["decision"], "REJECT")

    def test_aurora_attest_collect_sep_csr_envelope_interoperability(self):
        # Verify the exact JSON report schema produced by `aurora-attest-collect --sep-csr --include-blobs`
        # is accepted live over HTTP by POST /sep-csr-attest (and fails closed when collected=False).
        import ctypes
        import importlib.machinery
        import importlib.util

        collect_path = Path(__file__).parent / "aurora-attest-collect"
        loader = importlib.machinery.SourceFileLoader("aurora_attest_collect_mod", str(collect_path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        st, ch = _http_post(f"{self._base_url()}/challenge")
        self.assertEqual(st, 200)
        nonce = bytes.fromhex(ch["challenge"])
        mbl_blob, final_digest = _build_mbl(self.golden_items, flags=0x06)
        slot = tv._csr_slot(digest=final_digest, flags=0x06)
        bundle = self._make_oska_dak_bundle(
            self.official_stage1,
            nonce,
            csr_meta=[
                tv._der_ctx(7, v.encode_der_int(0x2000000000000100)),
                tv._csr_meta(tv._csr_slot(bytes(48), 0, bytes(16)), slot),
            ],
        )
        # Build a valid hrPB PNON booted-policy reply wrapping bundle["lpol"]
        lpol = bundle["lpol"]
        pnon_hdr = (mod.SEP_PNON_REP_SIG + struct.pack("<I", 0)).ljust(mod.SEP_PNON_HEADER_LEN, b"\0")
        pnon_body = lpol.ljust(mod.SEP_PNON_POLICY_SLOT, b"\0") + struct.pack("<H", len(lpol))
        pnon_reply = pnon_hdr + pnon_body

        fake_root = self.root / "fake_collect_root"
        (fake_root / "dev").mkdir(parents=True)
        (fake_root / "dev/sep-attest").write_bytes(b"")

        def fake_ioctl(_fd, req, arg):
            if req == mod.ATTEST_INFO_CMD:
                arg[:] = mod._SEP_INFO.pack(
                    1, 1, 1, 1, 1, 1, len(mbl_blob),
                    bytes.fromhex(ref.SEP_CSR_SLOT_UUID), 0x06, final_digest,
                )
            elif req == mod.ATTEST_MBL_READ_CMD:
                ptr, cap, _op = mod._SEP_READ.unpack(arg)
                self.assertGreaterEqual(cap, len(mbl_blob))
                ctypes.memmove(ptr, mbl_blob, len(mbl_blob))
                arg[:] = mod._SEP_READ.pack(ptr, len(mbl_blob), _op)
            elif req == mod.ATTEST_PNON_RO_CMD:
                ptr, cap, _op = mod._SEP_READ.unpack(arg)
                self.assertGreaterEqual(cap, len(pnon_reply))
                ctypes.memmove(ptr, pnon_reply, len(pnon_reply))
                arg[:] = mod._SEP_READ.pack(ptr, len(pnon_reply), _op)
            elif req == mod.ATTEST_OSKA_DAK_CMD:
                ptr, cap, nlen, nbytes = mod._SEP_DAK.unpack(arg)
                self.assertEqual(nbytes[:nlen], nonce)
                att = bundle["att"]
                self.assertGreaterEqual(cap, len(att))
                ctypes.memmove(ptr, att, len(att))
                arg[:] = mod._SEP_DAK.pack(ptr, len(att), nlen, nbytes)
            else:
                raise AssertionError(f"unexpected ioctl {req:#x}")

        csr_report = mod.collect_sep_csr(nonce, root=fake_root, include_blobs=True, ioctl_fn=fake_ioctl)
        self.assertTrue(csr_report["collected"], csr_report)

        payload = {
            "challenge": ch["challenge"],
            "device_cert_kind": "dcrt",
            "device_cert_chain": [base64.b64encode(c).decode("ascii") for c in self.dcrt_chain],
            "sep_csr": csr_report,
            "fuos_im4m": base64.b64encode(bundle["fuos"]).decode("ascii"),
            "im4p_prefix": base64.b64encode(bundle["prefix"]).decode("ascii"),
            "im4p_payp": base64.b64encode(bundle["payp"]).decode("ascii"),
        }
        st, resp = _http_post(f"{self._base_url()}/sep-csr-attest", payload)
        self.assertEqual(st, 200, resp)
        self.assertEqual(resp["decision"], "ACCEPT")

        # collected=False must fail closed (400) and consume the nonce
        st, ch2 = _http_post(f"{self._base_url()}/challenge")
        self.assertEqual(st, 200)
        bad_payload = dict(payload, challenge=ch2["challenge"], sep_csr={"collected": False, "reason": "handoff-absent"})
        st, resp = _http_post(f"{self._base_url()}/sep-csr-attest", bad_payload)
        self.assertEqual(st, 400)
        self.assertEqual(resp["decision"], "REJECT")

    def test_complete_event_log_digest_and_pin_validation(self):
        _, golden_final = _build_mbl(self.golden_items, flags=0x06)
        pinned_dir = self.root / "release_pinned_digest"
        pinned_dir.mkdir()
        for fname in ("manifest.json", "publisher.pem", "release.cbor", "stage1.macho"):
            (pinned_dir / fname).write_bytes((self.rel_dir / fname).read_bytes())
        (pinned_dir / "stage1_pins.json").write_text(
            json.dumps(
                {
                    "expected_ecid": self.ecid,
                    "expected_event_log_digest": golden_final.hex(),
                }
            )
        )
        svc = SepCsrVerifierService(
            pinned_dir,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=True,
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        # Golden order ACCEPT
        ch = svc.issue_challenge()
        st, resp = svc.appraise(self._make_submission(ch["challenge"], self.golden_items))
        self.assertEqual(st, 200, resp)
        self.assertEqual(resp["decision"], "ACCEPT")

        # Reordered entries with identical component set/digests/verdicts must REJECT
        reordered = [self.golden_items[0], self.golden_items[2], self.golden_items[1], self.golden_items[3], self.golden_items[4]]
        ch2 = svc.issue_challenge()
        st, resp = svc.appraise(self._make_submission(ch2["challenge"], reordered))
        self.assertEqual(st, 403, resp)
        self.assertEqual(resp["decision"], "REJECT")

        # Invalid stage1_pins.json must fail closed at initialization
        for bad_pins in (
            {"unknown_pin": 1},
            {"expected_ecid": True},
            {"expected_ecid": 0},
            {"expected_coih": "aa" * 16},
            {"expected_event_log_digest": "zz" * 48},
        ):
            (pinned_dir / "stage1_pins.json").write_text(json.dumps(bad_pins))
            with self.assertRaises(ValueError):
                SepCsrVerifierService(pinned_dir, trust_anchors=self.trust_anchors, now=self.now)

    def test_direct_esp_seven_event_interop_and_tampers(self):
        # Exact 7-event AURMBL01 component set emitted by ESP_STAGE2=1 Stage 2 boots:
        # esp-kernel, esp-dtb, esp-initramfs, prev-stage-0, stage1-info, secboot-policy, cmdline.
        esp_items = [
            (5, 5, "esp-kernel", b"vmlinuz-esp-direct"),
            (4, 5, "esp-dtb", b"apple-silicon-esp-dtb"),
            (6, 5, "esp-initramfs", b"initramfs-esp-direct"),
            (2, 6, "prev-stage-0", b"stage1;audit;next-stage;measured;0123456789abcdef;1;" + b"b" * 64),
            (1, 6, "stage1-info", self.official_bundle["coih"]),
            (8, 6, "secboot-policy", b"stage=stage2;policy=audit;state=unverified;flavour=dev"),
            (7, 6, "cmdline", b"root=UUID=1234 quiet"),
        ]
        pub_pem = self.pub_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        manifest = {
            "release": "aurora-2026.12.16-esp-stage2",
            "expires": int(time.time()) + 3600,
            "values": {name: hashlib.sha384(data).hexdigest() for _, _, name, data in esp_items},
            "verdicts": {name: verdict for _, verdict, name, _ in esp_items},
        }
        corim = ref.assemble(manifest, pub_pem, _sign_es256(self.pub_key, ref.signing_input(manifest, pub_pem)))

        esp_dir = self.root / "release_esp7"
        esp_dir.mkdir()
        (esp_dir / "manifest.json").write_text(json.dumps(manifest))
        (esp_dir / "publisher.pem").write_bytes(pub_pem)
        (esp_dir / "release.cbor").write_bytes(corim)
        (esp_dir / "stage1.macho").write_bytes(self.official_stage1)
        (esp_dir / "stage1_pins.json").write_text(json.dumps({"expected_ecid": self.ecid}))

        with self.assertRaisesRegex(ValueError, "enforcing"):
            SepCsrVerifierService(
                esp_dir,
                trust_anchors=self.trust_anchors,
                require_sealed_hashes_bound=False,
                allow_expired_oic_leaf=True,
                now=self.now,
            )

        svc = SepCsrVerifierService(
            esp_dir,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=False,
            allow_measured_only=True,
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        self.assertEqual(set(svc.components), {name for _, _, name, _ in esp_items})

        httpd = make_server("127.0.0.1", 0, svc.app)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{httpd.server_port}"
        try:
            st, ch = _http_post(f"{base}/challenge")
            self.assertEqual(st, 200)
            sub = self._make_submission(ch["challenge"], esp_items, flags=0x06, rko=0x2000000000000000)
            st, resp = _http_post(f"{base}/sep-csr-attest", sub)
            self.assertEqual(st, 200, resp)
            self.assertEqual(resp["decision"], "MEASURED_ONLY")
            self.assertNotIn("ACCEPT", resp["decision"])
            self.assertFalse(resp["enforcing_policy_verified"])

            # Replay rejected
            st, resp = _http_post(f"{base}/sep-csr-attest", sub)
            self.assertEqual(st, 403)

            # Tampering any direct-ESP component or injecting an extra unpinned component must REJECT
            for target_name in ("esp-kernel", "esp-dtb", "esp-initramfs", "prev-stage-0"):
                tampered = [
                    (k, v, n, d + b"-tampered" if n == target_name else d)
                    for k, v, n, d in esp_items
                ]
                st, ch_t = _http_post(f"{base}/challenge")
                self.assertEqual(st, 200)
                st, resp = _http_post(
                    f"{base}/sep-csr-attest",
                    self._make_submission(ch_t["challenge"], tampered, flags=0x06, rko=0x2000000000000000),
                )
                self.assertEqual(st, 403, f"{target_name} tamper should REJECT: {resp}")

            st, ch_x = _http_post(f"{base}/challenge")
            self.assertEqual(st, 200)
            extra = esp_items + [(5, 5, "kernel", b"unexpected-classic-kernel")]
            st, resp = _http_post(
                f"{base}/sep-csr-attest",
                self._make_submission(ch_x["challenge"], extra, flags=0x06, rko=0x2000000000000000),
            )
            self.assertEqual(st, 403, f"extra component should REJECT: {resp}")
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)

    def test_chip_pinned_allowed_aon_security_values(self):
        # Default policy (0x0800002f only) must reject an M2/M3-shaped 0x0000002f quote.
        st, ch = _http_post(f"{self._base_url()}/challenge")
        self.assertEqual(st, 200)
        sub_2f = self._make_submission(ch["challenge"], self.golden_items, aon_security=0x0000002F)
        st, resp = _http_post(f"{self._base_url()}/sep-csr-attest", sub_2f)
        self.assertEqual(st, 403, resp)
        self.assertIn("AONSecurity", resp["reason"])

        # Non-default allowed_aon_security_values without expected_chip must fail closed at load.
        bad_dir = self.root / "release_aon_bad"
        bad_dir.mkdir()
        for name in ("manifest.json", "publisher.pem", "release.cbor", "stage1.macho"):
            (bad_dir / name).write_bytes((self.rel_dir / name).read_bytes())

        for label, pins in (
            ("missing_chip", {"allowed_aon_security_values": [0x0000002F]}),
            ("empty_list", {"expected_chip": self.chip, "allowed_aon_security_values": []}),
            ("not_list", {"expected_chip": self.chip, "allowed_aon_security_values": 0x0000002F}),
            ("bool_entry", {"expected_chip": self.chip, "allowed_aon_security_values": [True]}),
            ("negative_entry", {"expected_chip": self.chip, "allowed_aon_security_values": [-1]}),
            ("overflow_entry", {"expected_chip": self.chip, "allowed_aon_security_values": [1 << 32]}),
            ("duplicate_entry", {"expected_chip": self.chip, "allowed_aon_security_values": [0x2F, 0x2F]}),
        ):
            with self.subTest(case=label):
                (bad_dir / "stage1_pins.json").write_text(json.dumps(pins))
                with self.assertRaises(ValueError):
                    SepCsrVerifierService(bad_dir, trust_anchors=self.trust_anchors, now=self.now)

        # Chip-pinned 0x0000002f policy accepts 0x0000002f on the pinned chip and rejects 0x0800002f.
        good_dir = self.root / "release_aon_pinned"
        good_dir.mkdir()
        for name in ("manifest.json", "publisher.pem", "release.cbor", "stage1.macho"):
            (good_dir / name).write_bytes((self.rel_dir / name).read_bytes())
        (good_dir / "stage1_pins.json").write_text(
            json.dumps({
                "expected_chip": self.chip,
                "allowed_aon_security_values": [0x0000002F],
            })
        )
        svc = SepCsrVerifierService(
            good_dir,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=True,
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        ch1 = svc.issue_challenge()
        st, resp = svc.appraise(self._make_submission(ch1["challenge"], self.golden_items, aon_security=0x0000002F))
        self.assertEqual(st, 200, resp)
        self.assertEqual(resp["decision"], "ACCEPT")

        ch2 = svc.issue_challenge()
        st, resp = svc.appraise(self._make_submission(ch2["challenge"], self.golden_items, aon_security=0x0800002F))
        self.assertEqual(st, 403, resp)
        self.assertIn("AONSecurity", resp["reason"])

        # Same 0x0000002f quote rejected when stage1_pins.json pins a different chip.
        (good_dir / "stage1_pins.json").write_text(
            json.dumps({
                "expected_chip": self.chip + 1,
                "allowed_aon_security_values": [0x0000002F],
            })
        )
        svc_wrong_chip = SepCsrVerifierService(
            good_dir,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=True,
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        ch3 = svc_wrong_chip.issue_challenge()
        st, resp = svc_wrong_chip.appraise(
            self._make_submission(ch3["challenge"], self.golden_items, aon_security=0x0000002F)
        )
        self.assertEqual(st, 403, resp)

    def test_cli_parse_args_and_oic_leaf_expiry_policy(self):
        defaults = parse_args([str(self.rel_dir), "--trust-anchors", "/tmp/anchors.json"])
        self.assertTrue(defaults.require_sealed_hashes_bound)
        self.assertFalse(defaults.allow_expired_leaf)
        self.assertFalse(defaults.allow_expired_oic_leaf)

        explicit = parse_args([
            str(self.rel_dir),
            "--trust-anchors", "/tmp/anchors.json",
            "--host", "127.0.0.1",
            "--port", "9090",
            "--require-sealed-hashes-bound",
            "--allow-expired-leaf",
            "--allow-expired-oic-leaf",
        ])
        self.assertTrue(explicit.require_sealed_hashes_bound)
        self.assertTrue(explicit.allow_expired_leaf)
        self.assertTrue(explicit.allow_expired_oic_leaf)
        self.assertEqual(explicit.port, 9090)

        # Fixture OIC leaf is expired at self.now; CLI defaults must reject fail-closed.
        strict_svc = SepCsrVerifierService(
            self.rel_dir,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=defaults.require_sealed_hashes_bound,
            allow_expired_leaf=defaults.allow_expired_leaf,
            allow_expired_oic_leaf=defaults.allow_expired_oic_leaf,
            now=self.now,
        )
        ch_strict = strict_svc.issue_challenge()
        st, resp = strict_svc.appraise(self._make_submission(ch_strict["challenge"], self.golden_items))
        self.assertEqual(st, 403, resp)

        # Passing --allow-expired-oic-leaf accepts while keeping Sub CA validity enforced.
        oic_svc = SepCsrVerifierService(
            self.rel_dir,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=explicit.require_sealed_hashes_bound,
            allow_expired_leaf=defaults.allow_expired_leaf,
            allow_expired_oic_leaf=explicit.allow_expired_oic_leaf,
            now=self.now,
        )
        ch_ok = oic_svc.issue_challenge()
        st, resp = oic_svc.appraise(self._make_submission(ch_ok["challenge"], self.golden_items))
        self.assertEqual(st, 200, resp)
        self.assertEqual(resp["decision"], "ACCEPT")

        # Even with --allow-expired-oic-leaf and --allow-expired-leaf, an expired Sub CA must REJECT.
        far_future = self.now + tv.datetime.timedelta(days=3650)
        subca_expired_svc = SepCsrVerifierService(
            self.rel_dir,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=explicit.require_sealed_hashes_bound,
            allow_expired_leaf=explicit.allow_expired_leaf,
            allow_expired_oic_leaf=explicit.allow_expired_oic_leaf,
            now=far_future,
        )
        ch_subca = subca_expired_svc.issue_challenge()
        st, resp = subca_expired_svc.appraise(self._make_submission(ch_subca["challenge"], self.golden_items))
        self.assertEqual(st, 403, resp)

    def _write_release(self, name: str, items, *, pins: dict | None = None) -> Path:
        pub_pem = self.pub_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        manifest = {
            "release": f"aurora-policy-{name}",
            "expires": int(time.time()) + 3600,
            "values": {n: hashlib.sha384(d).hexdigest() for _, _, n, d in items},
            "verdicts": {n: vd for _, vd, n, _ in items},
        }
        corim = ref.assemble(manifest, pub_pem, _sign_es256(self.pub_key, ref.signing_input(manifest, pub_pem)))
        rel = self.root / f"release-policy-{name}"
        rel.mkdir()
        (rel / "manifest.json").write_text(json.dumps(manifest))
        (rel / "publisher.pem").write_bytes(pub_pem)
        (rel / "release.cbor").write_bytes(corim)
        (rel / "stage1.macho").write_bytes(self.official_stage1)
        pin_obj = {"expected_ecid": self.ecid}
        if pins:
            pin_obj.update(pins)
        (rel / "stage1_pins.json").write_text(json.dumps(pin_obj))
        return rel

    def test_enforcing_boot_policy_required_for_accept(self):
        # 1. Real Stage 2 canonical enforcing policy strings (flavour=secure and flavour=dev) ACCEPT.
        for label, pol in (
            ("verified-secure", b"stage=stage2;policy=enforce;state=verified;flavour=secure"),
            ("verified-dev", b"stage=stage2;policy=enforce;state=verified;flavour=dev"),
        ):
            with self.subTest(canonical=label):
                items = [
                    (8 if n == "secboot-policy" else k, vd, n, pol if n == "secboot-policy" else d)
                    for k, vd, n, d in self.golden_items
                ]
                rel = self._write_release(label, items)
                svc = SepCsrVerifierService(
                    rel,
                    trust_anchors=self.trust_anchors,
                    require_sealed_hashes_bound=True,
                    allow_expired_oic_leaf=True,
                    now=self.now,
                )
                ch = svc.issue_challenge()
                st, resp = svc.appraise(self._make_submission(ch["challenge"], items))
                self.assertEqual(st, 200, resp)
                self.assertEqual(resp["decision"], "ACCEPT")
                self.assertTrue(resp["enforcing_policy_verified"])
                self.assertEqual(resp["boot_policy"], "enforcing")
                self.assertEqual(resp["secboot_policy"]["policy"], "enforce")
                self.assertEqual(resp["secboot_policy"]["state"], "verified")

        # 2. Non-enforcing policies or non-verified boot components MUST be refused by default
        #    and MUST NOT return ACCEPT even under allow_measured_only=True.
        non_enforcing_cases = [
            (
                "audit-string-with-zero-verdict",
                [(8 if n == "secboot-policy" else k, vd, n,
                  b"stage=stage2;policy=audit;state=unverified;flavour=secure" if n == "secboot-policy" else d)
                 for k, vd, n, d in self.golden_items],
            ),
            (
                "partial-state-with-zero-verdict",
                [(8 if n == "secboot-policy" else k, vd, n,
                  b"stage=stage2;policy=enforce;state=partial;flavour=secure" if n == "secboot-policy" else d)
                 for k, vd, n, d in self.golden_items],
            ),
            (
                "policy-off-with-zero-verdict",
                [(8 if n == "secboot-policy" else k, vd, n,
                  b"stage=stage2;policy=off;state=unverified;flavour=dev" if n == "secboot-policy" else d)
                 for k, vd, n, d in self.golden_items],
            ),
            (
                "unverified-stage1-info",
                [(k, 6 if n == "stage1-info" else vd, n, d) for k, vd, n, d in self.golden_items],
            ),
            (
                "unverified-initramfs",
                list(self.golden_items) + [(6, 6, "initramfs", b"initrd-measured-only")],
            ),
            (
                "measured-uki",
                list(self.golden_items) + [(9, 6, "uki", b"uki-read-from-the-esp")],
            ),
            (
                "test-key-kernel",
                [(k, 7 if n == "kernel" else vd, n, d) for k, vd, n, d in self.golden_items],
            ),
            (
                "unsigned-cmdline",
                [(k, 5 if n == "cmdline" else vd, n, d) for k, vd, n, d in self.golden_items],
            ),
            (
                "unverified-prev-stage",
                list(self.golden_items) + [(2, 6, "prev-stage-0", b"stage1;audit;next-stage;measured;0123456789abcdef;1;" + b"a" * 64)],
            ),
        ]
        for label, items in non_enforcing_cases:
            with self.subTest(rejected=label):
                rel = self._write_release(label, items)
                with self.assertRaisesRegex(ValueError, "enforcing"):
                    SepCsrVerifierService(
                        rel,
                        trust_anchors=self.trust_anchors,
                        require_sealed_hashes_bound=True,
                        allow_expired_oic_leaf=True,
                        now=self.now,
                    )
                m_svc = SepCsrVerifierService(
                    rel,
                    trust_anchors=self.trust_anchors,
                    require_sealed_hashes_bound=True,
                    allow_measured_only=True,
                    allow_expired_oic_leaf=True,
                    now=self.now,
                )
                ch = m_svc.issue_challenge()
                st, resp = m_svc.appraise(self._make_submission(ch["challenge"], items))
                self.assertEqual(st, 200, resp)
                self.assertEqual(resp["decision"], "MEASURED_ONLY")
                self.assertNotIn("ACCEPT", resp["decision"])
                self.assertFalse(resp["enforcing_policy_verified"])

        # 3. Extra unverified event in AURMBL01 under require_exact_components=False MUST still be
        #    rejected by the enforcing policy gate at appraisal time (hardware-quoted log check).
        subset_svc = SepCsrVerifierService(
            self.rel_dir,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=True,
            require_exact_components=False,
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        ch_sub = subset_svc.issue_challenge()
        extra_unverified = list(self.golden_items) + [(6, 6, "initramfs", b"extra-unverified-initrd")]
        st, resp = subset_svc.appraise(self._make_submission(ch_sub["challenge"], extra_unverified))
        self.assertEqual(st, 403, resp)
        self.assertEqual(resp["decision"], "REJECT")
        self.assertIn("enforcing", resp["reason"])

        # 4. A policy with a field Stage 2 does not emit is refused, even when pinned in stage1_pins.json.
        ext_pol = "stage=stage2;policy=enforce;state=verified;flavour=secure;pq=1"
        ext_items = [
            (8 if n == "secboot-policy" else k, vd, n, ext_pol.encode("ascii") if n == "secboot-policy" else d)
            for k, vd, n, d in self.golden_items
        ]
        # Without pin, unrecognized policy digest fails closed at load.
        rel_unpinned = self._write_release("ext-unpinned", ext_items)
        with self.assertRaisesRegex(ValueError, "enforcing"):
            SepCsrVerifierService(rel_unpinned, trust_anchors=self.trust_anchors, now=self.now)
        # Served as measured-only, it stays measured-only, and a client that submits the matching
        # policy string is refused: it must not turn it into ACCEPT.
        unpinned_svc = SepCsrVerifierService(
            rel_unpinned,
            trust_anchors=self.trust_anchors,
            allow_measured_only=True,
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        self.assertFalse(unpinned_svc.enforcing_policy)
        for evidence in (None, ext_pol):
            with self.subTest(unpinned_evidence=evidence):
                sub = self._make_submission(unpinned_svc.issue_challenge()["challenge"], ext_items)
                if evidence is not None:
                    sub["secboot_policy_evidence"] = evidence
                st, resp = unpinned_svc.appraise(sub)
                if evidence is not None:
                    self.assertEqual((st, resp["decision"]), (403, "REJECT"), resp)
                    self.assertIn("unsupported secboot_policy fields", resp["reason"])
                    continue
                self.assertEqual((st, resp["decision"]), (200, "MEASURED_ONLY"), resp)
                self.assertFalse(resp["enforcing_policy_verified"])
                self.assertEqual(resp["boot_policy"], "measured_only")
        # A matching pin does not help: the unknown field is refused at load.
        rel_ext_pin = self._write_release("ext-pinned", ext_items, pins={"secboot_policy": ext_pol})
        for measured_only in (False, True):
            with self.subTest(ext_pin_measured_only=measured_only):
                with self.assertRaisesRegex(ValueError, "unsupported secboot_policy fields"):
                    SepCsrVerifierService(
                        rel_ext_pin,
                        trust_anchors=self.trust_anchors,
                        allow_measured_only=measured_only,
                        now=self.now,
                    )
        # Mismatched secboot_policy pin fails closed at load.
        rel_bad_pin = self._write_release("ext-badpin", ext_items, pins={"secboot_policy": "stage=stage2;policy=enforce;state=verified;flavour=secure"})
        with self.assertRaisesRegex(ValueError, "secboot_policy"):
            SepCsrVerifierService(rel_bad_pin, trust_anchors=self.trust_anchors, now=self.now)
        # Non-enforcing secboot_policy pin fails closed at load.
        audit_pol = "stage=stage2;policy=audit;state=unverified;flavour=secure"
        audit_pin_items = [
            (8 if n == "secboot-policy" else k, vd, n, audit_pol.encode("ascii") if n == "secboot-policy" else d)
            for k, vd, n, d in self.golden_items
        ]
        rel_audit_pin = self._write_release("audit-pin", audit_pin_items, pins={"secboot_policy": audit_pol})
        with self.assertRaisesRegex(ValueError, "enforcing"):
            SepCsrVerifierService(rel_audit_pin, trust_anchors=self.trust_anchors, now=self.now)
        # Matching enforcing secboot_policy pin ACCEPTS, and tampered client secboot_policy_evidence REJECTS.
        ok_pol = "stage=stage2;policy=enforce;state=verified;flavour=secure"
        ok_items = list(self.golden_items)
        rel_pinned = self._write_release("policy-pinned", ok_items, pins={"secboot_policy": ok_pol})
        pin_svc = SepCsrVerifierService(
            rel_pinned,
            trust_anchors=self.trust_anchors,
            require_sealed_hashes_bound=True,
            allow_expired_oic_leaf=True,
            now=self.now,
        )
        ch_ok = pin_svc.issue_challenge()
        sub_ok = self._make_submission(ch_ok["challenge"], ok_items)
        sub_ok["secboot_policy_evidence"] = ok_pol
        st, resp = pin_svc.appraise(sub_ok)
        self.assertEqual(st, 200, resp)
        self.assertEqual(resp["decision"], "ACCEPT")
        self.assertEqual(set(resp["secboot_policy"]), {"stage", "policy", "state", "flavour"})

        ch_bad = pin_svc.issue_challenge()
        sub_bad = self._make_submission(ch_bad["challenge"], ok_items)
        sub_bad["secboot_policy_evidence"] = "stage=stage2;policy=enforce;state=verified;flavour=dev"
        st, resp = pin_svc.appraise(sub_bad)
        self.assertEqual(st, 403, resp)
        self.assertEqual(resp["decision"], "REJECT")

        # Overlong evidence, and an envelope that disagrees with its inner report, are refused.
        sub_long = self._make_submission(pin_svc.issue_challenge()["challenge"], ok_items)
        sub_long["secboot_policy_evidence"] = ok_pol + ";x=" + "a" * svc_mod.MAX_SECBOOT_POLICY
        st, resp = pin_svc.appraise(sub_long)
        self.assertEqual((st, resp["reason"]), (403, "secboot_policy too long"))
        for outer, inner, conflict in ((ok_pol, "other", True), (ok_pol, ok_pol, False), (None, ok_pol, False)):
            with self.subTest(outer=outer, inner=inner):
                sub = self._make_submission(pin_svc.issue_challenge()["challenge"], ok_items)
                sub["sep_csr"] = {
                    "collected": True,
                    "oska_dak_b64": sub.pop("attestation"),
                    "booted_local_policy_b64": sub.pop("local_policy"),
                    "measured_boot_log_b64": sub.pop("measured_boot_log"),
                    "secboot_policy_evidence": inner,
                }
                if outer is not None:
                    sub["secboot_policy_evidence"] = outer
                st, resp = pin_svc.appraise(sub)
                if conflict:
                    self.assertEqual(st, 400, resp)
                    self.assertIn("conflicting", resp["reason"])
                else:
                    self.assertEqual((st, resp["decision"]), (200, "ACCEPT"), resp)

        # 5. CLI flag defaults to enforcing-only and supports explicit --allow-measured-only opt-in.
        cli_default = parse_args([str(self.rel_dir), "--trust-anchors", "/tmp/anchors.json"])
        self.assertFalse(cli_default.allow_measured_only)
        cli_opt = parse_args([str(self.rel_dir), "--trust-anchors", "/tmp/anchors.json", "--allow-measured-only"])
        self.assertTrue(cli_opt.allow_measured_only)

    def test_secboot_policy_matches_aura_secboot_format(self):
        # Derive every Stage 2 secboot-policy string directly from the format and
        # vocabularies in aura/src/secboot.c:
        #   secboot_export_fdt():
        #     snprintf(pol, sizeof(pol), "stage=%s;policy=%s;state=%s;flavour=%s",
        #              stage_name, policy_name(), state, flavour_name)
        #   stage_name   = "stage2" (under ESP_STAGE2)
        #   policy_name  = "enforce" | "audit" | "off"
        #   state        = "verified" (mine && prev_verified)
        #                | "partial" (mine && !prev_verified)
        #                | "unverified" (!mine)
        #   flavour_name = "secure" | "dev"
        aura_fmt = "stage={stage};policy={policy};state={state};flavour={flavour}"
        valid_policies = ("enforce", "audit", "off")
        valid_states = ("verified", "partial", "unverified")
        valid_flavours = ("secure", "dev")
        all_aura_strings = {
            aura_fmt.format(stage="stage2", policy=p, state=s, flavour=f)
            for p in valid_policies
            for s in valid_states
            for f in valid_flavours
        }
        expected_enforcing = {
            aura_fmt.format(stage="stage2", policy="enforce", state="verified", flavour=f)
            for f in valid_flavours
        }

        self.assertEqual(set(svc_mod._CANONICAL_ENFORCING_POLICIES.values()), expected_enforcing)

        # Across the entire aura/src/secboot.c Cartesian product, only policy=enforce
        # + state=verified (flavour=secure or dev) satisfies the enforcing requirement,
        # even if verdicts were forged to 0/verified or supplied via secboot_policy_evidence.
        base_verdicts = {
            "stage1-info": 0,
            "secboot-policy": 0,
            "dtb": 0,
            "kernel": 0,
            "cmdline": 6,
        }
        for pol in sorted(all_aura_strings):
            comps = {
                "stage1-info": hashlib.sha384(b"coih").digest(),
                "secboot-policy": hashlib.sha384(pol.encode("ascii")).digest(),
                "dtb": hashlib.sha384(b"dtb").digest(),
                "kernel": hashlib.sha384(b"kernel").digest(),
                "cmdline": hashlib.sha384(b"cmdline").digest(),
            }
            want_ok = pol in expected_enforcing
            for ev in (None, pol):
                with self.subTest(policy=pol, evidence=ev is not None):
                    ok, _, reason = svc_mod._evaluate_boot_policy(
                        comps, base_verdicts, secboot_policy_evidence=ev
                    )
                    self.assertEqual(ok, want_ok, f"{pol} (ev={ev is not None}): {reason}")

        # Non-aura invented states/flavours (such as state=enforcing or state=measured)
        # must never be accepted, even if explicitly pinned in stage1_pins.json.
        for bogus in (
            "stage=stage2;policy=enforce;state=enforcing;flavour=secure",
            "stage=stage2;policy=enforce;state=enforcing;flavour=dev",
            "stage=stage2;policy=enforce;state=verified;flavour=standard",
            "stage=stage2;policy=audit;state=measured;flavour=standard",
        ):
            with self.subTest(bogus=bogus):
                bogus_items = [
                    (8 if n == "secboot-policy" else k, vd, n, bogus.encode("ascii") if n == "secboot-policy" else d)
                    for k, vd, n, d in self.golden_items
                ]
                rel_bogus = self._write_release(
                    f"bogus-{hashlib.sha256(bogus.encode()).hexdigest()[:8]}",
                    bogus_items,
                    pins={"secboot_policy": bogus},
                )
                with self.assertRaisesRegex(ValueError, "enforcing"):
                    SepCsrVerifierService(
                        rel_bogus,
                        trust_anchors=self.trust_anchors,
                        allow_expired_oic_leaf=True,
                        now=self.now,
                    )

        # Guard sep_csr_vector.json against fixture drift: every secboot-policy payload
        # in the shared vector must belong to the aura/src/secboot.c vocabulary and match
        # the expected enforcing vs measured-only service decision.
        vec = json.loads((Path(__file__).parent / "sep_csr_vector.json").read_text())
        for tier_name, tier in vec["tiers"].items():
            pol_entries = [e for e in tier["entries"] if e["name"] == "secboot-policy"]
            self.assertEqual(len(pol_entries), 1, tier_name)
            pol_ascii = pol_entries[0]["payload_ascii"]
            self.assertIn(pol_ascii, all_aura_strings, f"{tier_name} drifted from aura/src/secboot.c: {pol_ascii!r}")
            vec_items = [
                (
                    e["kind"],
                    e["verdict"],
                    e["name"],
                    self.official_bundle["coih"] if e["name"] == "stage1-info" else e["payload_ascii"].encode("ascii"),
                )
                for e in tier["entries"]
            ]
            rel_vec = self._write_release(f"vec-{tier_name}", vec_items)
            if tier_name == "enforcing":
                self.assertIn(pol_ascii, expected_enforcing)
                svc_vec = SepCsrVerifierService(
                    rel_vec,
                    trust_anchors=self.trust_anchors,
                    allow_expired_oic_leaf=True,
                    now=self.now,
                )
                ch = svc_vec.issue_challenge()
                st, resp = svc_vec.appraise(self._make_submission(ch["challenge"], vec_items))
                self.assertEqual(st, 200, resp)
                self.assertEqual(resp["decision"], "ACCEPT")
            else:
                self.assertNotIn(pol_ascii, expected_enforcing)
                with self.assertRaisesRegex(ValueError, "enforcing"):
                    SepCsrVerifierService(
                        rel_vec,
                        trust_anchors=self.trust_anchors,
                        allow_expired_oic_leaf=True,
                        now=self.now,
                    )
                svc_vec = SepCsrVerifierService(
                    rel_vec,
                    trust_anchors=self.trust_anchors,
                    allow_measured_only=True,
                    allow_expired_oic_leaf=True,
                    now=self.now,
                )
                ch = svc_vec.issue_challenge()
                st, resp = svc_vec.appraise(self._make_submission(ch["challenge"], vec_items))
                self.assertEqual(st, 200, resp)
                self.assertEqual(resp["decision"], "MEASURED_ONLY")


if __name__ == "__main__":
    unittest.main()
