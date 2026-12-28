# SPDX-License-Identifier: GPL-2.0-only
import base64
import ctypes
import errno
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from contextlib import redirect_stdout
from unittest.mock import patch
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "attestation/aurora-attest-collect"


def _load_collector():
    loader = importlib.machinery.SourceFileLoader("aurora_attest_collect", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


COL = _load_collector()


def _make_tpms(nonce: bytes, pcr_digest: bytes, sel: bytes | None = None) -> bytes:
    if sel is None:
        sel = COL.AURORA_ATTEST_PCR_SELECT
    return (
        struct.pack(">IH", 0xFF544347, 0x8018)
        + struct.pack(">H", 4)
        + b"\xaa\xbb\xcc\xdd"
        + struct.pack(">H", len(nonce))
        + nonce
        + bytes(25)
        + sel
        + struct.pack(">H", len(pcr_digest))
        + pcr_digest
    )


def _make_sig(r_len: int = 32, s_len: int = 32) -> bytes:
    return (
        struct.pack(">HH", 0x0018, 0x000B)
        + struct.pack(">H", r_len)
        + (b"\x11" * r_len)
        + struct.pack(">H", s_len)
        + (b"\x22" * s_len)
    )


class AttestCollectTests(unittest.TestCase):
    def test_abi_struct_sizes_and_ioctls(self):
        self.assertEqual(ctypes.sizeof(COL.AuroraAttestInfo), 16)
        self.assertEqual(ctypes.sizeof(COL.AuroraAttestReq), 104)
        self.assertEqual(COL.AURORA_ATTEST_IOC_MAGIC, 0xB9)
        self.assertEqual(COL.AURORA_ATTEST_IOC_INFO, COL._ior(0xB9, 0x01, 16))
        self.assertEqual(COL.AURORA_ATTEST_IOC_COLLECT, COL._iowr(0xB9, 0x02, 104))
        self.assertEqual(ctypes.sizeof(COL.SepKeyInfo), 16)
        self.assertEqual(ctypes.sizeof(COL.SepSyskeyPub), 152)
        self.assertEqual(ctypes.sizeof(COL.SepSyskeyCert), 16352)
        self.assertLessEqual(ctypes.sizeof(COL.SepSyskeyCert), 16383)
        self.assertEqual(ctypes.sizeof(COL.SepPnonXfer), 32)
        self.assertEqual(COL.SEP_PNON_IOC_XFER, 0xC0205001)

    def test_monitor_binding_v1_public_vector(self):
        # Public arithmetic test vector from aurora-platform#89 (vector.json).
        nonce = bytes(range(32))
        spki = bytes.fromhex(
            "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        )
        pcrs = (0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 14)
        composite = hashlib.sha256(b"".join(bytes([i]) * 32 for i in pcrs)).digest()
        self.assertEqual(
            composite.hex(),
            "f99ae5bd8afc876798109bd03603b945ebd34002f8e4ebfbbad77d835968158e",
        )
        got_d = COL.compute_binding_d(nonce, spki, composite)
        self.assertEqual(
            got_d.hex(),
            "4a3b83272c965a453d6ead56aac7297ba6b2b124c188be326dafa76a0168b0ef",
        )
        with self.assertRaises(ValueError):
            COL.compute_binding_d(bytes(32), spki, composite)

    def test_bundle_unpack_and_negative_cases(self):
        nonce = bytes(range(1, 33))
        comp = bytes([0x42]) * 32
        tpms = _make_tpms(nonce, comp)
        sig = _make_sig()
        dev = b"\x30\x04\x05\x00\x05\x00"
        raw = struct.pack("<III", len(tpms), len(sig), len(dev)) + tpms + sig + dev
        got_t, got_s, got_d = COL.unpack_monitor_bundle(raw)
        self.assertEqual((got_t, got_s, got_d), (tpms, sig, dev))
        self.assertEqual(COL.parse_tpms_quote(got_t, expected_nonce=nonce)["pcr_digest"], comp)
        self.assertEqual(COL.validate_tpmt_ecdsa_sig(got_s)["r_len"], 32)

        # Trailing byte rejected
        with self.assertRaises(ValueError):
            COL.unpack_monitor_bundle(raw + b"\x00")
        # Zero component rejected
        with self.assertRaises(ValueError):
            COL.unpack_monitor_bundle(struct.pack("<III", 0, len(sig), len(dev)) + sig + dev)
        # Wrong nonce rejected
        with self.assertRaises(ValueError):
            COL.parse_tpms_quote(tpms, expected_nonce=bytes([0xFF]) * 32)
        # Wrong PCR selection rejected
        bad_sel = _make_tpms(nonce, comp, sel=bytes(10))
        with self.assertRaises(ValueError):
            COL.parse_tpms_quote(bad_sel, expected_nonce=nonce)

    def test_der_sequence_length_validation(self):
        self.assertEqual(COL.check_der_sequence_length(b"\x30\x02\x05\x00"), 4)
        self.assertEqual(COL.check_der_sequence_length(b"\x30\x81\x80" + b"\x00" * 128), 131)
        # Non-minimal length encoding rejected
        self.assertIsNone(COL.check_der_sequence_length(b"\x30\x81\x02\x05\x00"))
        # Indefinite length rejected
        self.assertIsNone(COL.check_der_sequence_length(b"\x30\x80\x00\x00"))
        # Trailing garbage rejected
        self.assertIsNone(COL.check_der_sequence_length(b"\x30\x02\x05\x00\xff"))

    def test_mock_monitor_collect_and_prereq_refusal(self):
        nonce = bytes(range(32))
        spki = bytes.fromhex(
            "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        )
        comp = bytes.fromhex("f99ae5bd8afc876798109bd03603b945ebd34002f8e4ebfbbad77d835968158e")
        tpms = _make_tpms(nonce, comp)
        sig = _make_sig()
        dev = b"\x30\x04\x05\x00\x05\x00"

        def fake_ioctl_ok(fd, req_code, arg):
            if req_code == COL.AURORA_ATTEST_IOC_INFO:
                arg.version = 1
                arg.page_size = 16384
                arg.max_bundle = COL.AURORA_ATTEST_BUNDLE_MAX
                arg.flags = 0
                return 0
            if req_code == COL.AURORA_ATTEST_IOC_COLLECT:
                ctypes.memmove(arg.tpms_ptr, tpms, len(tpms))
                arg.tpms_len = len(tpms)
                ctypes.memmove(arg.sig_ptr, sig, len(sig))
                arg.sig_len = len(sig)
                ctypes.memmove(arg.device_ptr, dev, len(dev))
                arg.device_len = len(dev)
                return 0
            raise AssertionError(f"unexpected ioctl {req_code:#x}")

        def fake_ioctl_ak_spki(fd, req_code, arg):
            if req_code == COL.AURORA_ATTEST_IOC_INFO:
                arg.version = 1
                arg.page_size = 16384
                arg.max_bundle = COL.AURORA_ATTEST_BUNDLE_MAX
                arg.flags = COL.AURORA_ATTEST_INFO_F_AK_SPKI
                return 0
            if req_code == COL.AURORA_ATTEST_IOC_COLLECT:
                ctypes.memmove(arg.tpms_ptr, tpms, len(tpms))
                arg.tpms_len = len(tpms)
                ctypes.memmove(arg.sig_ptr, sig, len(sig))
                arg.sig_len = len(sig)
                ctypes.memmove(arg.device_ptr, dev, len(dev))
                arg.device_len = len(dev)
                self.assertEqual(arg.ak_spki_cap, COL.AURORA_ATTEST_AK_SPKI_MAX)
                ctypes.memmove(arg.ak_spki_ptr, spki, len(spki))
                arg.ak_spki_len = len(spki)
                return 0
            raise AssertionError(f"unexpected ioctl {req_code:#x}")

        def fake_ioctl_bad_flags(fd, req_code, arg):
            arg.version = 1
            arg.page_size = 16384
            arg.max_bundle = COL.AURORA_ATTEST_BUNDLE_MAX
            arg.flags = 0x2
            return 0

        def fake_ioctl_prereq(fd, req_code, arg):
            if req_code == COL.AURORA_ATTEST_IOC_INFO:
                arg.version = 1
                arg.page_size = 16384
                arg.max_bundle = COL.AURORA_ATTEST_BUNDLE_MAX
                return 0
            raise OSError(errno.EOPNOTSUPP, "prerequisites unmet")

        def fake_ioctl_info_refused(fd, req_code, arg):
            raise OSError(errno.EOPNOTSUPP, "monitor ABI unavailable")

        def fake_ioctl_overflow(fd, req_code, arg):
            if req_code == COL.AURORA_ATTEST_IOC_INFO:
                arg.version = 1
                arg.page_size = 16384
                arg.max_bundle = COL.AURORA_ATTEST_BUNDLE_MAX
                return 0
            arg.tpms_len = COL.AURORA_ATTEST_TPMS_MAX + 1
            return 0

        with tempfile.TemporaryDirectory() as td:
            dev_node = Path(td) / "aurora-attest"
            dev_node.write_bytes(b"")
            res = COL.collect_monitor_attest(
                nonce, dev_path=dev_node, ak_spki_der=spki, include_blobs=True, ioctl_fn=fake_ioctl_ok
            )
            self.assertTrue(res["collected"])
            self.assertEqual(
                res["binding_d"],
                "4a3b83272c965a453d6ead56aac7297ba6b2b124c188be326dafa76a0168b0ef",
            )
            self.assertEqual(base64.b64decode(res["tpms_b64"]), tpms)

            res_spki = COL.collect_monitor_attest(
                nonce, dev_path=dev_node, include_blobs=True, ioctl_fn=fake_ioctl_ak_spki
            )
            self.assertTrue(res_spki["collected"])
            self.assertEqual(res_spki["info"]["flags"], COL.AURORA_ATTEST_INFO_F_AK_SPKI)
            self.assertEqual(res_spki["ak_spki_len"], len(spki))
            self.assertEqual(base64.b64decode(res_spki["ak_spki_b64"]), spki)
            self.assertEqual(
                res_spki["binding_d"],
                "4a3b83272c965a453d6ead56aac7297ba6b2b124c188be326dafa76a0168b0ef",
            )

            with self.assertRaises(RuntimeError):
                COL.collect_monitor_attest(nonce, dev_path=dev_node, ioctl_fn=fake_ioctl_bad_flags)

            refused = COL.collect_monitor_attest(nonce, dev_path=dev_node, ioctl_fn=fake_ioctl_prereq)
            self.assertTrue(refused["available"])
            self.assertFalse(refused["collected"])
            self.assertEqual(refused["errno"], errno.EOPNOTSUPP)

            info_err = COL.collect_monitor_attest(
                nonce, dev_path=dev_node, ioctl_fn=fake_ioctl_info_refused
            )
            self.assertTrue(info_err["available"])
            self.assertFalse(info_err["collected"])
            self.assertEqual(info_err["reason"], "info-failed")
            self.assertEqual(info_err["errno"], errno.EOPNOTSUPP)

            with self.assertRaises(ValueError):
                COL.collect_monitor_attest(nonce, dev_path=dev_node, ioctl_fn=fake_ioctl_overflow)

            # Unreadable device node produces structured refusal instead of traceback
            no_perm = Path(td) / "no-perm"
            no_perm.write_bytes(b"")
            no_perm.chmod(0)
            try:
                if os.geteuid() != 0:
                    denied = COL.collect_monitor_attest(nonce, dev_path=no_perm)
                    self.assertFalse(denied["available"])
                    self.assertEqual(denied["reason"], "open-failed")
                    self.assertEqual(denied["errno"], errno.EACCES)
            finally:
                no_perm.chmod(0o600)

    def test_mock_sep_syskeys_collect(self):
        def fake_sep_ioctl(fd, req_code, arg):
            if req_code == COL.SEP_KEY_IOC_INFO:
                arg.version = 4
                arg.features = 0xE7
                return 0
            if req_code == COL.SEP_KEY_IOC_SYSKEY_PUB:
                n = 65 if arg.system_key_type == 2 else 97
                arg.pub_len = n
                arg.public_key[0] = 0x04
                for i in range(1, n):
                    arg.public_key[i] = (arg.system_key_type + i) & 0xFF
                return 0
            if req_code == COL.SEP_KEY_IOC_SYSKEY_CERT:
                if arg.system_key_type == 6:
                    raise OSError(errno.EKEYREJECTED, "no OIK oskc2")
                body = bytes([0xAA]) * 200
                blob = b"\x30\x81\xc8" + body
                arg.cert_len = len(blob)
                for i, b in enumerate(blob):
                    arg.cert[i] = b
                return 0
            raise AssertionError(f"unexpected ioctl {req_code:#x}")

        with tempfile.TemporaryDirectory() as td:
            dev_node = Path(td) / "sep-key"
            dev_node.write_bytes(b"")
            res = COL.collect_sep_syskeys(
                dev_path=dev_node,
                cert_salt=bytes(range(32)),
                include_certs=True,
                include_blobs=False,
                ioctl_fn=fake_sep_ioctl,
            )
            self.assertTrue(res["has_syskey_info"])
            self.assertTrue(all(v["uncompressed_ec"] for v in res["public_keys"].values()))
            self.assertTrue(res["cert_requests"]["DAK"]["der_sequence_valid"])
            self.assertEqual(res["cert_requests"]["OIK"]["errno"], errno.EKEYREJECTED)
            # Raw blobs and stable per-device key digests omitted by default
            self.assertNotIn("sha256", res["public_keys"]["SIK"])
            self.assertNotIn("public_key_b64", res["public_keys"]["SIK"])
            self.assertNotIn("sha256", res["cert_requests"]["DAK"])
            self.assertNotIn("cert_b64", res["cert_requests"]["DAK"])

            # Explicit --include-blobs includes digests and raw base64 payloads
            with_blobs = COL.collect_sep_syskeys(
                dev_path=dev_node,
                cert_salt=bytes(range(32)),
                include_certs=True,
                include_blobs=True,
                ioctl_fn=fake_sep_ioctl,
            )
            self.assertIn("sha256", with_blobs["public_keys"]["SIK"])
            self.assertIn("public_key_b64", with_blobs["public_keys"]["SIK"])
            self.assertIn("sha256", with_blobs["cert_requests"]["DAK"])
            self.assertIn("cert_b64", with_blobs["cert_requests"]["DAK"])

            # INFO ioctl failure returns structured refusal
            def fake_sep_info_err(fd, req_code, arg):
                raise OSError(errno.EOPNOTSUPP, "unsupported")

            err_res = COL.collect_sep_syskeys(dev_path=dev_node, ioctl_fn=fake_sep_info_err)
            self.assertEqual(err_res["reason"], "info-failed")
            self.assertEqual(err_res["errno"], errno.EOPNOTSUPP)

            # Returned pub_len exceeding buffer cap raises ValueError
            def fake_sep_pub_overflow(fd, req_code, arg):
                if req_code == COL.SEP_KEY_IOC_INFO:
                    arg.version = 4
                    arg.features = 0xE7
                    return 0
                arg.pub_len = COL.SEP_KEY_SYSKEY_PUB_MAX + 1
                return 0

            with self.assertRaises(ValueError):
                COL.collect_sep_syskeys(dev_path=dev_node, ioctl_fn=fake_sep_pub_overflow)

    def test_boot_posture_enforcing_vs_dev(self):
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            for rel, txt in (
                ("sys/firmware/aurora/boot_security/stage1_flavour", "secure\n"),
                ("sys/firmware/aurora/boot_security/state", "verified\n"),
                ("sys/firmware/aurora/boot_security/uefi_secure_boot", "enforcing\n"),
                ("sys/firmware/aurora/boot_security/advisory", "0\n"),
                ("sys/firmware/aurora/boot_security/measurements", "stage1 ok\nstage2 ok\n"),
                ("sys/kernel/security/lsm", "lockdown,capability,bpf\n"),
                ("sys/kernel/security/lockdown", "none [integrity] confidentiality\n"),
                ("proc/sys/kernel/kexec_load_disabled", "1\n"),
                ("sys/module/module/parameters/sig_enforce", "Y\n"),
            ):
                p = r / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(txt, encoding="utf-8")
            posture = COL.collect_boot_posture(r)
            self.assertTrue(posture["enforcing_posture_met"])
            self.assertEqual(posture["boot_security"]["measurement_lines"], 2)

            # Non-kernel string "on" or "audit" must NOT satisfy enforcing posture
            (r / "sys/firmware/aurora/boot_security/uefi_secure_boot").write_text(
                "on\n", encoding="utf-8"
            )
            self.assertFalse(COL.collect_boot_posture(r)["enforcing_posture_met"])
            (r / "sys/firmware/aurora/boot_security/uefi_secure_boot").write_text(
                "enforcing\n", encoding="utf-8"
            )

            # Advisory=1 must NOT satisfy enforcing posture
            (r / "sys/firmware/aurora/boot_security/advisory").write_text("1\n", encoding="utf-8")
            self.assertFalse(COL.collect_boot_posture(r)["enforcing_posture_met"])
            (r / "sys/firmware/aurora/boot_security/advisory").write_text("0\n", encoding="utf-8")

            # Flip lockdown to none -> enforcing_posture_met becomes False
            (r / "sys/kernel/security/lockdown").write_text("[none] integrity\n", encoding="utf-8")
            self.assertFalse(COL.collect_boot_posture(r)["enforcing_posture_met"])

    def test_cli_exit_codes_and_monitor_gating(self):
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                # Posture-only exits 0
                self.assertEqual(COL.main(["--root", str(r)]), 0)
                # Explicit --monitor when device absent exits non-zero
                self.assertEqual(
                    COL.main(["--root", str(r), "--monitor", "--nonce", "01" * 32]), 1
                )
                # Explicit --sep-syskeys when device absent exits non-zero
                self.assertEqual(COL.main(["--root", str(r), "--sep-syskeys"]), 1)
                # Explicit --sep-pnon when device absent exits non-zero
                self.assertEqual(COL.main(["--root", str(r), "--sep-pnon"]), 1)
                # --nonce without --monitor does NOT trigger monitor collection
                buf.truncate(0)
                buf.seek(0)
                self.assertEqual(COL.main(["--root", str(r), "--nonce", "01" * 32]), 0)
            out = json.loads(buf.getvalue())
            self.assertNotIn("monitor_attest", out)
            self.assertNotIn("sep_pnon", out)

    def test_sep_pnon_parsers_and_negative_cases(self):
        # Only strictly read-only header-only ops are buildable.
        for op in (
            COL.SEP_PNON_OP_BLESSED_LOCAL,
            COL.SEP_PNON_OP_OIC,
            COL.SEP_PNON_OP_BOOTED_POLICY,
        ):
            req = COL.build_pnon_read_request(op)
            self.assertEqual(len(req), 32)
            self.assertEqual(req[:4], b"hcPB")
            self.assertEqual(struct.unpack_from("<I", req, 4)[0], op)
            self.assertEqual(req[8:], bytes(24))
        for forbidden in (0x02, 0x03, 0x04, 0x13, 0x4E, 0x52):
            with self.assertRaises(ValueError):
                COL.build_pnon_read_request(forbidden)

        def _reply(status: int, body: bytes) -> bytes:
            return struct.pack("<4sI24s", b"hrPB", status, bytes(24)) + body

        # Blessed digest (0x0E)
        dig = bytes(range(48))
        self.assertEqual(COL.parse_pnon_blessed_digest(_reply(0, dig)), dig)
        with self.assertRaises(ValueError):
            COL.parse_pnon_blessed_digest(_reply(0, dig[:-1]))
        with self.assertRaises(ValueError):
            COL.parse_pnon_blessed_digest(_reply(1, dig))
        with self.assertRaises(ValueError):
            COL.parse_pnon_blessed_digest(b"hcPB" + bytes(28) + dig)

        # OIC (0x26): u16 LE length + payload
        oic_der = b"\x30\x04\x05\x00\x05\x00"
        oic_body = struct.pack("<H", len(oic_der)) + oic_der + bytes(16)
        self.assertEqual(COL.parse_pnon_oic(_reply(0, oic_body)), oic_der)
        for bad in (b"", struct.pack("<H", 0), struct.pack("<H", 0x1001) + bytes(0x1001), struct.pack("<H", 8) + b"\x30\x00"):
            with self.assertRaises(ValueError):
                COL.parse_pnon_oic(_reply(0, bad))

        # Booted LocalPolicy (0x36): fixed 0x4000 slot + u16 LE length at +0x4000
        pol_der = b"\x30\x06\x04\x04IM4M"
        pol_body = pol_der + bytes(COL.SEP_PNON_POLICY_SLOT - len(pol_der)) + struct.pack("<H", len(pol_der))
        self.assertEqual(COL.parse_pnon_booted_policy(_reply(0, pol_body)), pol_der)
        for bad_len in (0, COL.SEP_PNON_POLICY_SLOT + 1):
            bad_body = bytes(COL.SEP_PNON_POLICY_SLOT) + struct.pack("<H", bad_len)
            with self.assertRaises(ValueError):
                COL.parse_pnon_booted_policy(_reply(0, bad_body))
        with self.assertRaises(ValueError):
            COL.parse_pnon_booted_policy(_reply(0, bytes(COL.SEP_PNON_POLICY_SLOT)))

    def test_sep_pnon_collector_mock_and_redaction(self):
        dig = bytes(range(10, 58))
        oic_der = b"\x30\x04\x05\x00\x05\x00"
        pol_der = b"\x30\x06\x04\x04IM4M"

        def _reply(body: bytes) -> bytes:
            return struct.pack("<4sI24s", b"hrPB", 0, bytes(24)) + body

        oic_rep = _reply(struct.pack("<H", len(oic_der)) + oic_der + bytes(32))
        pol_rep = _reply(
            pol_der + bytes(COL.SEP_PNON_POLICY_SLOT - len(pol_der)) + struct.pack("<H", len(pol_der))
        )
        dig_rep = _reply(dig)

        with tempfile.TemporaryDirectory() as td:
            dev_node = Path(td) / "sep-pnon"
            dev_node.write_bytes(b"")

            def fake_pnon_ioctl(fd, req_code, arg):
                self.assertEqual(req_code, COL.SEP_PNON_IOC_XFER)
                self.assertEqual(arg.req_len, 32)
                self.assertEqual(arg.rep_cap, COL.SEP_PNON_OOL_CAP)
                req = ctypes.string_at(arg.req_ptr, arg.req_len)
                self.assertEqual(req[:4], b"hcPB")
                op = struct.unpack_from("<I", req, 4)[0]
                payload = {
                    COL.SEP_PNON_OP_BLESSED_LOCAL: dig_rep,
                    COL.SEP_PNON_OP_OIC: oic_rep,
                    COL.SEP_PNON_OP_BOOTED_POLICY: pol_rep,
                }[op]
                ctypes.memmove(arg.rep_ptr, payload, len(payload))
                arg.kind = COL.SEP_PNON_KIND_REPLY
                arg.rep_len_or_status = len(payload)
                return 0

            res = COL.collect_sep_pnon(dev_path=dev_node, include_blobs=False, ioctl_fn=fake_pnon_ioctl)
            self.assertTrue(res["available"])
            for k, expected_len in (("blessed_local", 48), ("oic", len(oic_der)), ("booted_local_policy", len(pol_der))):
                q = res["queries"][k]
                self.assertTrue(q["ok"])
                self.assertEqual(q["len"], expected_len)
                self.assertNotIn("sha256", q)
                self.assertNotIn("digest_hex", q)
                self.assertNotIn("oic_der_b64", q)
                self.assertNotIn("policy_im4m_b64", q)
            self.assertTrue(res["queries"]["oic"]["der_sequence_valid"])
            self.assertTrue(res["queries"]["booted_local_policy"]["der_sequence_valid"])

            with_blobs = COL.collect_sep_pnon(dev_path=dev_node, include_blobs=True, ioctl_fn=fake_pnon_ioctl)
            self.assertEqual(with_blobs["queries"]["blessed_local"]["digest_hex"], dig.hex())
            self.assertEqual(
                base64.b64decode(with_blobs["queries"]["oic"]["oic_der_b64"]),
                oic_der,
            )
            self.assertEqual(
                base64.b64decode(with_blobs["queries"]["booted_local_policy"]["policy_im4m_b64"]),
                pol_der,
            )

            # Older kernel returning EPERM on 0x26/0x36 records structured errno without aborting 0x0E
            def fake_pnon_pre_6449(fd, req_code, arg):
                req = ctypes.string_at(arg.req_ptr, arg.req_len)
                op = struct.unpack_from("<I", req, 4)[0]
                if op != COL.SEP_PNON_OP_BLESSED_LOCAL:
                    raise OSError(errno.EPERM, "Operation not permitted")
                ctypes.memmove(arg.rep_ptr, dig_rep, len(dig_rep))
                arg.kind = COL.SEP_PNON_KIND_REPLY
                arg.rep_len_or_status = len(dig_rep)
                return 0

            partial = COL.collect_sep_pnon(dev_path=dev_node, ioctl_fn=fake_pnon_pre_6449)
            self.assertTrue(partial["queries"]["blessed_local"]["ok"])
            self.assertFalse(partial["queries"]["oic"]["ok"])
            self.assertEqual(partial["queries"]["oic"]["errno"], errno.EPERM)
            self.assertFalse(partial["queries"]["booted_local_policy"]["ok"])
            self.assertEqual(partial["queries"]["booted_local_policy"]["errno"], errno.EPERM)

            # Enclave refusal reports structured kind/status
            def fake_pnon_refused(fd, req_code, arg):
                arg.kind = COL.SEP_PNON_KIND_REFUSED
                arg.rep_len_or_status = 7
                return 0

            refused = COL.collect_sep_pnon(dev_path=dev_node, ioctl_fn=fake_pnon_refused)
            self.assertFalse(refused["queries"]["oic"]["ok"])
            self.assertEqual(refused["queries"]["oic"]["kind_name"], "refused")
            self.assertEqual(refused["queries"]["oic"]["status"], 7)

            # Overflow reply_len raises ValueError
            def fake_pnon_overflow(fd, req_code, arg):
                arg.kind = COL.SEP_PNON_KIND_REPLY
                arg.rep_len_or_status = COL.SEP_PNON_OOL_CAP + 1
                return 0

            with self.assertRaises(ValueError):
                COL.collect_sep_pnon(dev_path=dev_node, ioctl_fn=fake_pnon_overflow)


class SepCsrCollectTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.device = self.root / "dev/sep-attest"
        self.device.parent.mkdir()
        self.device.touch()
        self.path = self.root / "sys/bus/platform/devices/test.sep/measured_boot_log"
        self.path.parent.mkdir(parents=True)
        self.uuid = bytes.fromhex("ebf955d9c5655d26a59babedaafdcc7f")
        self.nonce = bytes(range(32))
        self.der = b"\x30\x05\x04\x03abc"
        self.calls = []
        self.policy = b"test-policy"
        self.reply = (b"hrPB" + bytes(28) + self.policy.ljust(0x4000, b"\0")
                      + struct.pack("<H", len(self.policy)))
        self.make_log()

    def make_log(self, flags=6):
        component = hashlib.sha384(b"test").digest()
        event = hashlib.sha384(b"AURORA-MBL-V1\0" + struct.pack("<II", 1, 1) + b"linux\0" + component)
        digest = hashlib.sha384(event.digest()).digest()
        self.log = (struct.pack("<8sIIII16s48s", b"AURMBL01", 1, 1, flags, 216, self.uuid, digest)
                    + struct.pack("<IIII48s64s", 0, 1, 1, 4, component, b"linux"))
        self.path.write_bytes(self.log)
        self.info = bytearray(struct.pack("<7I16sI48s", 1, 1, 1, 1, 1, int(flags in (0, 6)),
                                          216, self.uuid, flags, digest))

    def ioctl(self, fd, code, arg):
        self.calls.append(code)
        if code == 0x80604100:
            self.assertEqual(len(arg), 96)
            arg[:] = self.info
            return 0
        if code in (0xC0104102, 0xC0104103):
            ptr, cap, selector = struct.unpack("<QII", arg)
            if code == 0xC0104102:
                self.assertEqual(selector, 0x36)
                data = self.reply
            else:
                self.assertEqual(selector, 0)
                data = self.log[:cap]
            self.assertLessEqual(len(data), cap)
            ctypes.memmove(ptr, data, len(data))
            struct.pack_into("<I", arg, 8, len(data))
            return 0
        self.assertEqual(code, 0xC0404101)
        ptr, cap, n, salt = struct.unpack("<QII48s", arg)
        self.assertEqual(n, len(self.nonce))
        self.assertEqual(salt, self.nonce.ljust(48, b"\0"))
        self.assertLessEqual(len(self.der), cap)
        ctypes.memmove(ptr, self.der, len(self.der))
        struct.pack_into("<I", arg, 8, len(self.der))
        return 0

    def collect(self, **kw):
        return COL.collect_sep_csr(self.nonce, root=self.root, ioctl_fn=kw.pop("ioctl_fn", self.ioctl), **kw)

    def test_fresh_read_only_request_and_privacy(self):
        for n, flags in ((16, 0), (24, 6), (32, 6)):
            self.make_log(flags)
            self.nonce = bytes(range(n))
            out = self.collect()
            self.assertTrue(out["collected"])
            self.assertEqual(self.calls[-4:], [0x80604100, 0xC0104103, 0xC0104102, 0xC0404101])
            self.assertNotIn("_b64", json.dumps(out))
            self.assertNotIn(self.log[40:88].hex(), json.dumps(out))
            raw = self.collect(include_blobs=True)
            self.assertEqual(base64.b64decode(raw["oska_dak_b64"]), self.der)
            self.assertEqual(base64.b64decode(raw["measured_boot_log_b64"]), self.log)
            self.assertEqual(base64.b64decode(raw["booted_local_policy_b64"]), self.policy)

    def test_cli_json_refusal(self):
        self.device.unlink()
        for nonce, reason in ((self.nonce.hex(), "device-absent"), ("not-hex", "invalid-nonce"),
                              ("00" * 32, "invalid-nonce"), ("ff" * 33, "invalid-nonce"),
                              ("ff" * 48, "invalid-nonce"), ("aa" * 15, "invalid-nonce"),
                              (None, "invalid-nonce")):
            out = io.StringIO()
            with redirect_stdout(out):
                args = ["--root", str(self.root), "--sep-csr"]
                if nonce:
                    args.extend(["--nonce", nonce])
                self.assertEqual(COL.main(args), 1)
            result = json.loads(out.getvalue())["sep_csr"]
            self.assertFalse(result["collected"])
            self.assertEqual(result["reason"], reason)

    def test_combined_nonce_checked_before_dispatch(self):
        args = ["--root", str(self.root), "--monitor", "--sep-csr"]
        with patch.object(COL, "collect_monitor_attest") as monitor, patch.object(COL, "collect_sep_csr") as csr:
            for nonce in (None, "not-hex", "00" * 32, "01" * 16, "01" * 31, "01" * 33, "01" * 48):
                out = io.StringIO()
                with redirect_stdout(out):
                    self.assertEqual(COL.main(args + (["--nonce", nonce] if nonce else [])), 1)
                for key in ("monitor_attest", "sep_csr"):
                    self.assertEqual(json.loads(out.getvalue())[key]["reason"], "invalid-nonce")
            monitor.assert_not_called()
            csr.assert_not_called()
            monitor.return_value = csr.return_value = {"collected": True}
            with redirect_stdout(io.StringIO()):
                self.assertEqual(COL.main(args + ["--nonce", self.nonce.hex()]), 0)
            for collector in (monitor, csr):
                self.assertEqual(collector.call_args.args, (self.nonce,))

    def test_unsupported_or_incomplete_info(self):
        for off, value, reason in ((0, 2, "unsupported-abi"), (4, 0, "machine-key-unavailable"),
                                   (12, 0, "machine-key-unavailable"), (16, 0, "handoff-absent"),
                                   (20, 0, "unlocked-slot"), (24, 0xffffffff, "invalid-log-size"),
                                   (28, 0, "invalid-slot")):
            self.make_log()
            struct.pack_into("<I", self.info, off, value)
            self.assertEqual(self.collect()["reason"], reason)
        for flags in (2, 4, 8, 0x0e, 0xff):
            self.make_log(flags)
            struct.pack_into("<I", self.info, 20, 1)
            self.assertEqual(self.collect()["reason"], "unlocked-slot")
        self.make_log(0)
        struct.pack_into("<I", self.info, 20, 0)
        self.assertEqual(self.collect()["reason"], "unlocked-slot")
        self.assertNotIn(COL.ATTEST_OSKA_DAK_CMD, self.calls)

    def test_ioctl_only_log_and_unavailable_pnon(self):
        self.path.unlink()
        struct.pack_into("<I", self.info, 8, 0)
        out = self.collect(include_blobs=True)
        self.assertTrue(out["collected"])
        self.assertEqual(base64.b64decode(out["measured_boot_log_b64"]), self.log)
        self.assertNotIn("booted_local_policy_b64", out)
        self.assertNotIn(COL.ATTEST_PNON_RO_CMD, self.calls)
        original = self.log
        for data in (original[:-1], original + b"\0", original[:40] + bytes(48) + original[88:]):
            self.log = data
            self.assertEqual(self.collect()["reason"], "log-info-mismatch")

    def test_sysfs_consistency(self):
        for data in (self.log[:-1], self.log + b"\0", self.log[:40] + bytes(48) + self.log[88:],
                     self.log[:88] + bytes(128)):
            self.path.write_bytes(data)
            self.assertEqual(self.collect()["reason"], "log-info-mismatch")
        second = self.path.parent.parent / "other/measured_boot_log"
        second.parent.mkdir()
        second.write_bytes(self.log)
        self.assertEqual(self.collect()["reason"], "ambiguous-log")
        self.assertNotIn(COL.ATTEST_OSKA_DAK_CMD, self.calls)

    def test_invalid_read_responses(self):
        for code, op in ((0xC0104103, "measured-boot-log"), (0xC0104102, "pnon-booted-policy")):
            def overflow(fd, cmd, arg):
                self.ioctl(fd, cmd, arg)
                if cmd == code:
                    struct.pack_into("<I", arg, 8, 0xffffffff)

            self.assertEqual(self.collect(ioctl_fn=overflow)["reason"], f"invalid-{op}-response")
        self.reply = b"hrPB" + bytes(28)
        self.assertEqual(self.collect()["reason"], "invalid-pnon-booted-policy-response")
        self.assertNotIn(COL.ATTEST_OSKA_DAK_CMD, self.calls)

    def test_ioctl_errors_and_bad_lengths(self):
        def refused(fd, code, arg):
            if code == COL.ATTEST_INFO_CMD:
                return self.ioctl(fd, code, arg)
            raise OSError(errno.EPERM, "refused")

        def overflow(fd, code, arg):
            self.ioctl(fd, code, arg)
            if code == COL.ATTEST_OSKA_DAK_CMD:
                struct.pack_into("<I", arg, 8, 0xffffffff)

        self.assertEqual(self.collect(ioctl_fn=refused)["errno"], errno.EPERM)
        self.assertEqual(self.collect(ioctl_fn=overflow)["reason"], "invalid-oska-response")
        self.der = b"\x30\x03\x04\x02"
        self.assertEqual(self.collect()["reason"], "invalid-oska-response")


if __name__ == "__main__":
    unittest.main()
