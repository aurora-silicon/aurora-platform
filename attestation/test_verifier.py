# SPDX-License-Identifier: GPL-2.0-only
"""Local HTTP exercise with ephemeral software keys and a synthetic event log."""
import base64
import http.client
import json
import runpy
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from wsgiref.simple_server import make_server

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

import reference as ref
import verifier as v
from reference import sha


def pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


def sign(key, data):
    der = key.sign(data, ec.ECDSA(hashes.SHA256()))
    return b"".join(i.to_bytes(32, "big") for i in utils.decode_dss_signature(der))


def variable(name, value):
    return bytes(16) + struct.pack("<QQ", len(name), len(value)) + name.encode("utf-16-le") + value


def event(index, kind, body, digest=None):
    header = struct.pack("<IIIH", index, kind, 1, 11)
    return header + (digest or sha(body)) + struct.pack("<I", len(body)) + body


def header():
    spec = b"Spec ID Event03\0" + bytes(8) + struct.pack("<IHHB", 1, 11, 32, 0)
    return struct.pack("<II20sI", 0, 3, bytes(20), len(spec)) + spec


def log():
    return (header() + event(7, 0x80000001, variable("SecureBoot", b"\x01"))
            + event(4, 0x80000003, b"uki")
            + event(7, 0x800000e0, variable("db", bytes(16) + b"db"))
            + event(9, 6, b"cmdline"))


def ima_fixture(change, aggregate=None):
    def field(value):
        return struct.pack("<I", len(value)) + value
    data = b""
    state = bytes(32)
    inventory = []
    for name in ("boot_aggregate", "/lib/modules/test.ko"):
        value = sha(name.encode() + (b"!" if change == b"module" and name.endswith(".ko") else b""))
        if name == "boot_aggregate" and aggregate is not None:
            value = aggregate
        inventory.append([name, value.hex()])
        template = field(b"sha256:\0" + value) + field(name.encode() + b"\0")
        data += struct.pack("<I", 10) + sha(template) + field(b"ima-ng") + field(template)
        state = sha(state + sha(template))
    return json.dumps(inventory).encode(), data, state


def pcr_digest(change, ima=False):
    # Independent expected PCRs for the fixture. No call into the verifier.
    def extend(prev, label):
        return sha(prev + sha(label + (b"!" if label == change else b"")))
    zero = bytes(32)
    bank = [zero] * 24
    bank[0] = bytes(31) + b"\x03"
    for name in (b"stage1", b"stage2", b"uboot"):
        bank[0] = extend(bank[0], name)
    bank[4] = extend(zero, b"uki")
    bank[7] = extend(extend(zero, variable("SecureBoot", b"\1")),
                     variable("db", bytes(16) + b"db"))
    bank[9] = extend(zero, b"cmdline")
    if ima:
        return sha(b"".join(bank[:8] + [bank[9], ima_fixture(change)[2], bank[12], bank[14]]))
    return sha(b"".join(bank[:8] + [bank[9], bank[12], bank[14]]))


def combined_fixture(change=None, *, pcr11=False, coih=b"stage1"):
    # Construct the quote independently of the service's event parser.
    bank = [bytes(32)] * 24
    bank[0] = bytes(31) + b"\x03"
    records = [header(), event(0, 3, b"StartupLocality\0\x03", bytes(32))]
    for pcr, kind, label in [
        (0, 7, coih), (0, 7, b"stage2"), (0, 0x8000000a, b"uboot"),
        (1, 10, b"dt"), (7, 0x80000001, variable("SecureBoot", b"\1")),
        (4, 0x80000003, b"uki"), (1, 0x8000000c, b"boot option"),
        (7, 4, bytes(4)), (7, 0x800000e0, variable("db", bytes(16) + b"db")),
        (9, 6, b"cmdline"),
    ]:
        digest = sha(label + (b"!" if label == change else b""))
        records.append(event(pcr, kind, label, digest))
        bank[pcr] = sha(bank[pcr] + digest)
    inventory, ima, bank[10] = ima_fixture(change, sha(b"".join(bank[:10])))
    selected = bank[:8] + [bank[9], bank[10], bank[12], bank[14]]
    if pcr11:
        records.append(event(11, 13, b"section"))
        value = sha(bytes(32) + sha(b"section"))
        if change == b"extra extension":
            value = sha(value + sha(change))
        selected.insert(10, value)
    return b"".join(records), inventory, ima, sha(b"".join(selected))


class ServiceFixture(unittest.TestCase):
    pcr11 = False
    coih = b"stage1"
    combined = False
    use_ima = False

    def service(self, root):
        return v.Verifier(root)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        self.ak = ec.generate_private_key(ec.SECP256R1())
        publisher = ec.generate_private_key(ec.SECP256R1())
        self.pub = pem(publisher)
        values = dict(zip(("stage2", "uboot", "db-der", "uki-authenticode"),
                          [sha(n).hex() for n in (b"stage2", b"uboot", b"db", b"uki")]))
        if self.combined:
            firmware, inventory, _, _ = combined_fixture(pcr11=self.pcr11, coih=self.coih)
            if self.pcr11:
                values["uki-pcr11"] = sha(bytes(32) + sha(b"section")).hex()
            values["event-log"] = sha(firmware).hex()
            policy = {"stage1-coih-sha256": sha(self.coih).hex(), "device-tree": sha(b"dt").hex()}
        else:
            policy = {"stage1-coih-sha256": sha(b"stage1").hex(), "pcr1": bytes(32).hex(),
                      "event-log": sha(log()).hex()}
            inventory = ima_fixture(None)[0]
        if self.use_ima:
            values["ima-inventory"] = sha(inventory).hex()
            (root / "inventory.json").write_bytes(inventory)
        self.manifest = {"release": "fixture", "expires": int(time.time())+3600, "values": values}
        raw = sign(publisher, ref.signing_input(self.manifest, self.pub))
        self.signed = ref.assemble(self.manifest, self.pub, raw)
        (root / "release.cbor").write_bytes(self.signed)
        (root / "manifest.json").write_text(json.dumps(self.manifest))
        (root / "policy.json").write_text(json.dumps(policy))
        (root / "ak.pem").write_bytes(pem(self.ak))
        (root / "publisher.pem").write_bytes(self.pub)
        self.app = self.service(root)
        self.server = make_server("127.0.0.1", 0, self.app)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def post(self, path, data=b""):
        # Allow OpenSSL subprocesses time to run on shared CI hosts. The
        # server still enforces the original 60-second challenge lifetime.
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=30)
        try:
            conn.request("POST", path, data)
            response = conn.getresponse()
            result = json.loads(response.read())
            self.assertEqual(response.status, 400 if result.get("verdict") == "REJECT" else 200)
            return result
        finally:
            conn.close()

    def bundle(self, change=None, key=None, mask=v.SELECT, suffix=b""):
        nonce = bytes.fromhex(self.post("/challenge")["nonce"])
        if self.combined:
            firmware, _, ima, digest = combined_fixture(change, pcr11=self.pcr11, coih=self.coih)
        else:
            firmware, ima, digest = log(), ima_fixture(change)[1], pcr_digest(change, self.app.ima)
        if self.app.ima and mask == v.SELECT:
            mask = bytes.fromhex("00000001000b03ff5e00" if self.pcr11 else "00000001000b03ff5600")
        message = (struct.pack(">IHHH", 0xff544347, 0x8018, 0, 32) + nonce
                   + bytes(25) + mask + b"\0 " + digest + suffix)
        raw = sign(key or self.ak, message)
        sig = b"\0\x18\0\x0b\0 " + raw[:32] + b"\0 " + raw[32:]
        obj = {name: base64.b64encode(value).decode()
               for name, value in [("msg", message), ("sig", sig), ("log", firmware)]}
        if self.app.ima:
            obj["ima"] = base64.b64encode(ima).decode()
        return json.dumps(dict(obj, nonce=nonce.hex())).encode()


class IMATest(ServiceFixture):
    use_ima = True

    def test_ima(self):
        self.assertEqual(self.post("/quote", self.bundle())["verdict"], "ACCEPT")
        self.assertEqual(self.post("/quote", self.bundle(b"module"))["verdict"], "REJECT")
        body = json.loads(self.bundle())
        del body["ima"]
        self.assertEqual(self.post("/quote", json.dumps(body))["verdict"], "REJECT")
        body = json.loads(self.bundle(b"module"))
        body["ima"] = base64.b64encode(ima_fixture(None)[1]).decode()
        self.assertEqual(self.post("/quote", json.dumps(body))["verdict"], "REJECT")


class ServiceTest(ServiceFixture):
    def test_accept_then_replay(self):
        body = self.bundle()
        self.assertEqual(self.post("/quote", body)["verdict"], "ACCEPT")
        self.assertEqual(self.post("/quote", body)["verdict"], "REJECT")

    def test_measured_changes(self):
        for change in (b"stage1", b"stage2", b"uboot", b"uki", b"cmdline"):
            with self.subTest(change=change):
                self.assertEqual(self.post("/quote", self.bundle(change))["verdict"], "REJECT")

    def test_enrolment_and_framing(self):
        key = ec.generate_private_key(ec.SECP256R1())
        for body in (self.bundle(key=key), self.bundle(suffix=b"!"),
                     self.bundle(mask=v.SELECT[:-2]+b"\0\0"), b"{}"):
            self.assertEqual(self.post("/quote", body)["verdict"], "REJECT")

    def test_expiry_and_log(self):
        body = json.loads(self.bundle())
        body["log"] = base64.b64encode(log()[:-1]).decode()
        self.assertEqual(self.post("/quote", json.dumps(body))["verdict"], "REJECT")
        body = self.bundle()
        self.app.expires = 0
        self.assertEqual(self.post("/quote", body)["verdict"], "REJECT")

    def test_references(self):
        for wrong in (self.signed[:-1], b"\x00"+self.signed[1:], self.signed+b"\0"):
            with self.assertRaises((InvalidSignature, ValueError)):
                ref.check(self.manifest, self.pub, wrong)
        self.manifest["values"]["stage2"] = bytes(32).hex()
        with self.assertRaises(InvalidSignature):
            ref.check(self.manifest, self.pub, self.signed)


class CombinedTest(ServiceFixture):
    combined = True
    use_ima = True

    def test_combined_http(self):
        body = self.bundle()
        self.assertEqual(self.post("/quote", body),
                         {"verdict": "ACCEPT", "profile": ref.COMBINED_PROFILE,
                          "release": "fixture"})
        self.assertEqual(self.post("/quote", body)["verdict"], "REJECT")
        for change in (b"stage1", b"stage2", b"uboot", b"uki", b"cmdline", b"module", b"dt"):
            with self.subTest(change=change):
                self.assertEqual(self.post("/quote", self.bundle(change))["verdict"], "REJECT")

    def test_combined_policy(self):
        policy = self.root / "policy.json"
        for wrong in ({"pcr1": bytes(32).hex()}, dict(self.app.policy, pcr1=bytes(32).hex()),
                      self.app.policy | {"device-tree": "invalid"}):
            policy.write_text(json.dumps(wrong))
            with self.assertRaises(ValueError):
                v.Verifier(self.root)
        values = self.manifest["values"]
        del values["event-log"]
        with self.assertRaises(InvalidSignature):
            ref.check(self.manifest, self.pub, self.signed)
        values["event-log"] = bytes(32).hex()
        del values["ima-inventory"]
        with self.assertRaises(ValueError):
            ref.profile(values)

    def test_combined_structure(self):
        # Keep the log commitment in sync to exercise the semantic checks.
        firmware, inventory, ima, _ = combined_fixture()
        early = event(0, 7, b"stage1")
        separator = event(7, 4, bytes(4))
        locality = event(0, 3, b"StartupLocality\0\x03", bytes(32))
        for bad, reason in [
            (log(), "startup locality"),
            (firmware.replace(locality, locality[:-1] + b"\0"), "startup locality"),
            (firmware.replace(early, b""), "early measurement"),
            (firmware + early, "unexpected early event"),
            (firmware + locality, "unexpected early event"),
            (firmware + event(10, 6, b"unexpected"), "firmware used IMA PCR"),
            (firmware.replace(separator, b""), "early signing authority"),
            (firmware + separator, "PCR 7 separator"),
            (firmware + event(7, 0x80000001, b"late"), "late Secure Boot variable"),
            (firmware[:-1], "truncated field"),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                values = self.app.values | {"event-log": sha(bad)}
                v.replay(bad, self.app.policy, values, ima, inventory)

    def test_combined_bindings(self):
        firmware, inventory, ima, _ = combined_fixture()
        for name in ("stage1-coih-sha256", "device-tree", "stage2", "uboot"):
            policy, values = self.app.policy.copy(), self.app.values.copy()
            if name in policy:
                policy[name] = bytes(32).hex()
            else:
                values[name] = bytes(32)
            with self.subTest(pin=name), self.assertRaisesRegex(ValueError, "early measurement"):
                v.replay(firmware, policy, values, ima, inventory)
        wrong, wrong_ima, _ = ima_fixture(None, bytes(32))
        values = self.app.values | {"ima-inventory": sha(wrong)}
        with self.assertRaisesRegex(ValueError, "IMA boot aggregate"):
            v.replay(firmware, self.app.policy, values, wrong_ima, wrong)


class UKITest(ServiceFixture):
    combined = True
    use_ima = True
    pcr11 = True

    def test_client_selection(self):
        select = runpy.run_path(str(Path(__file__).with_name("aurora-quote")))["selection"]
        challenge = self.post("/challenge")
        self.assertEqual(select(challenge, True, True), "sha256:0,1,2,3,4,5,6,7,9,10,11,12,14")
        self.assertEqual(select({"ima": True}, True, False), "sha256:0,1,2,3,4,5,6,7,9,10,12,14")
        self.assertEqual(select({"ima": False}, False, False), "sha256:0,1,2,3,4,5,6,7,9,12,14")
        for old in ({"ima": True}, {"ima": True, "pcr11": 1}, {"ima": False, "pcr11": True}):
            with self.assertRaises(SystemExit):
                select(old, True, True)
        with self.assertRaises(SystemExit):
            select(challenge, True, False)

    def test_signed_selection(self):
        self.assertIs(self.post("/challenge")["pcr11"], True)
        body = self.bundle()
        self.assertEqual(self.post("/quote", body),
                         {"verdict": "ACCEPT", "profile": ref.UKI_PROFILE, "release": "fixture"})
        self.assertEqual(self.post("/quote", body)["verdict"], "REJECT")
        # Keep the approved log and all other PCRs constant.
        self.assertEqual(self.post("/quote", self.bundle(b"extra extension"))["verdict"], "REJECT")
        older = bytes.fromhex("00000001000b03ff5600")
        self.assertEqual(self.post("/quote", self.bundle(mask=older))["verdict"], "REJECT")

    def test_signed_pin(self):
        firmware, inventory, ima, _ = combined_fixture(pcr11=True)
        values = self.app.values | {"uki-pcr11": bytes(32)}
        with self.assertRaisesRegex(ValueError, "UKI PCR 11"):
            v.replay(firmware, self.app.policy, values, ima, inventory)
        firmware, _, _, _ = combined_fixture()
        values["event-log"] = sha(firmware)
        with self.assertRaisesRegex(ValueError, "UKI PCR 11"):
            v.replay(firmware, self.app.policy, values, ima, inventory)
        del self.manifest["values"]["uki-pcr11"]
        with self.assertRaises(InvalidSignature):
            ref.check(self.manifest, self.pub, self.signed)
