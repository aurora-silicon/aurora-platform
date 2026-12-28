# SPDX-License-Identifier: GPL-2.0-only
"""Pinned TPM_GUEST quote appraisal. One pre-enrolled AK per verifier instance."""
import argparse
import base64
import json
import secrets
import struct
import threading
import time
from pathlib import Path
from wsgiref.simple_server import make_server

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

import reference as ref
from reference import require, sha

PCRS = (0, 1, 2, 3, 4, 5, 6, 7, 9, 12, 14)
IMA_PCRS = tuple(sorted(PCRS + (10,)))
UKI_PCRS = tuple(sorted(IMA_PCRS + (11,)))


def quote_selection(values):
    if ref.profile(values) == ref.UKI_PROFILE:
        return UKI_PCRS
    return IMA_PCRS if "ima-inventory" in values else PCRS


def select(pcrs):
    return struct.pack(">IHB", 1, 11, 3) + sum(1 << p for p in pcrs).to_bytes(3, "little")


SELECT = select(PCRS)
MAX_BODY = 2 << 20


class Reader:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0

    def take(self, size):
        self.pos += size
        require(self.pos <= len(self.data), "truncated field")
        return bytes(self.data[self.pos-size:self.pos])

    def unpack(self, fmt):
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))

    def sized(self):
        return self.take(self.unpack(">H")[0])

    def done(self):
        return self.pos == len(self.data)


def quote(key, nonce, message, signature, pcrs=PCRS):
    sig = Reader(signature)
    require(sig.unpack(">HH") == (0x18, 11), "signature scheme")
    pair = [sig.sized(), sig.sized()]
    require(sig.done() and all(1 <= len(v) <= 32 for v in pair), "signature width")
    der = utils.encode_dss_signature(*(int.from_bytes(v, "big") for v in pair))
    key.verify(der, message, ec.ECDSA(hashes.SHA256()))
    msg = Reader(message)
    require(msg.unpack(">IH") == (0xff544347, 0x8018), "quote header")
    msg.sized()  # qualifiedSigner is not an enrolment credential.
    require(len(nonce) == 32 and msg.sized() == nonce, "nonce")
    msg.take(25)  # clock, counters, safe and firmware version
    require(msg.take(len(SELECT)) == select(pcrs), "PCR selection")
    result = msg.sized()
    require(msg.done() and len(result) == 32, "quote length")
    return result


def events(raw, *, include_no_action=False):
    data = Reader(raw)
    require(data.unpack("<II") == (0, 3) and data.take(20) == bytes(20), "log header")
    spec = Reader(data.take(data.unpack("<I")[0]))
    require(spec.take(16) == b"Spec ID Event03\0", "Spec ID")
    spec.take(8)
    require(spec.unpack("<IHH") == (1, 11, 32), "expected SHA-256-only log")
    spec.take(spec.unpack("B")[0])
    require(spec.done(), "Spec ID length")
    while not data.done():
        pcr, kind, count, alg = data.unpack("<IIIH")
        require(pcr < 24 and (count, alg) == (1, 11), "event bank")
        digest = data.take(32)
        body = data.take(data.unpack("<I")[0])
        if kind != 3 or include_no_action:
            yield pcr, kind, digest, body


def combined_events(log, policy, values):
    """Check Aura's locality and early measurements before the EFI events."""
    stream = events(log, include_no_action=True)
    require(next(stream, None) == (0, 3, bytes(32), b"StartupLocality\0\x03"),
            "startup locality")
    prefix = (
        (0, 7, ref.digest(policy["stage1-coih-sha256"])),
        (0, 7, values["stage2"]),
        (0, 0x8000000a, values["uboot"]),
        (1, 10, ref.digest(policy["device-tree"])),
    )
    for expected in prefix:
        entry = next(stream, None)
        require(entry and entry[:3] == expected, "early measurement")
        yield entry

    separator = False
    for entry in stream:
        pcr, kind, digest, body = entry
        require(kind != 3 and (pcr, kind) not in ((0, 7), (0, 0x8000000a), (1, 10)),
                "unexpected early event")
        require(pcr != 10, "firmware used IMA PCR")
        if pcr == 7:
            if kind == 4:
                require(not separator and body == bytes(4) and sha(body) == digest,
                        "PCR 7 separator")
                separator = True
            elif kind == 0x80000001:
                require(not separator, "late Secure Boot variable")
            elif kind == 0x800000e0:
                require(separator, "early signing authority")
        yield entry


def ima_pcr(raw, inventory):
    """Replay Linux binary_runtime_measurements_sha256 for a fixed ima-ng list."""
    data = Reader(raw)
    state = bytes(32)
    count = 0
    while not data.done():
        require(data.unpack("<I") == (10,), "IMA PCR")
        digest = data.take(32)
        require(data.take(data.unpack("<I")[0]) == b"ima-ng", "IMA template")
        template = data.take(data.unpack("<I")[0])
        require(sha(template) == digest, "IMA template digest")
        fields = Reader(template)
        claim = fields.take(fields.unpack("<I")[0])
        name = fields.take(fields.unpack("<I")[0])
        require(fields.done() and claim.startswith(b"sha256:\x00") and len(claim) == 40,
                "IMA file digest")
        require(name.endswith(b"\x00") and b"\x00" not in name[:-1], "IMA name")
        require(count < len(inventory) and
                inventory[count] == [name[:-1].decode(), claim[8:].hex()], "IMA inventory")
        count += 1
        state = sha(state + digest)
    require(count == len(inventory) and count >= 2 and
            inventory[0][0] == "boot_aggregate" and
            any(entry[0].endswith((".ko", ".ko.xz", ".ko.zst", ".ko.gz"))
                for entry in inventory[1:]), "incomplete IMA evidence")
    return state


def replay(log, policy, values, ima=None, inventory=None):
    combined = ref.profile(values) in ref.COMBINED_PROFILES
    expected_log = values["event-log"] if combined else ref.digest(policy["event-log"])
    require(sha(log) == expected_log, "unapproved log")
    bank = [bytes(32)] * 24
    bank[0] = bytes(31) + b"\x03"
    if combined:
        stream = combined_events(log, policy, values)
    else:
        # Only P1b omits the pre-UEFI extensions from its firmware log.
        for value in (ref.digest(policy["stage1-coih-sha256"]), values["stage2"], values["uboot"]):
            bank[0] = sha(bank[0] + value)
        stream = events(log)
    images, secure, authorities = [], [], []
    for pcr, kind, digest, body in stream:
        if pcr == 4 and kind == 0x80000003:
            images.append(digest)
        if pcr == 7 and kind in (0x80000001, 0x800000e0):
            require(sha(body) == digest, "variable digest")
            var = Reader(body)
            var.take(16)
            length, size = var.unpack("<QQ")
            name = var.take(2 * length).decode("utf-16-le")
            value = var.take(size)
            require(var.done(), "variable length")
            if kind == 0x800000e0:
                require(name == "db" and len(value) > 16, "expected db authority")
                authorities.append(sha(value[16:]))
            elif name == "SecureBoot":
                secure.append(value)
        bank[pcr] = sha(bank[pcr] + digest)
    require(images == [values["uki-authenticode"]], "UKI")
    require(secure == [b"\x01"] and authorities == [values["db-der"]], "Secure Boot")
    if not combined:
        # Only the legacy profile requires a terminal PCR1 pin.
        bank[1] = ref.digest(policy["pcr1"])
    if "uki-pcr11" in values:
        require(bank[11] != bytes(32) and bank[11] == values["uki-pcr11"], "UKI PCR 11")
    if "ima-inventory" in values:
        require(ima is not None and inventory is not None, "IMA required")
        require(sha(inventory) == values["ima-inventory"], "inventory commitment")
        expected = json.loads(inventory)
        require(isinstance(expected, list), "inventory list")
        if combined:
            aggregate = sha(b"".join(bank[:10])).hex()
            require(expected and expected[0] == ["boot_aggregate", aggregate],
                    "IMA boot aggregate")
        bank[10] = ima_pcr(ima, expected)
    return sha(b"".join(bank[i] for i in quote_selection(values)))


class ReleaseReference:
    """Signed release inputs, independent of the enrolled device and quote key."""

    def __init__(self, directory):
        def read(name):
            return (directory / name).read_bytes()

        manifest = ref.json_object(read("manifest.json"))
        self.values = ref.check(manifest, read("publisher.pem"), read("release.cbor"))
        self.profile = ref.profile(self.values)
        require(self.profile != ref.SEP_CSR_PROFILE, "TPM_GUEST verifier rejects SEP CSR profile")
        self.ima = "ima-inventory" in self.values
        self.inventory = read("inventory.json") if self.ima else None
        if self.ima:
            require(sha(self.inventory) == self.values["ima-inventory"], "inventory commitment")
        self.release = manifest["release"]
        self.expires = manifest["expires"]


class Verifier(ReleaseReference):
    def __init__(self, directory):
        super().__init__(directory)
        self.policy = ref.json_object((directory / "policy.json").read_bytes())
        if self.profile in ref.COMBINED_PROFILES:
            require(isinstance(self.policy, dict) and
                    set(self.policy) == {"stage1-coih-sha256", "device-tree"},
                    "combined log policy")
            for pin in self.policy.values():
                ref.digest(pin)
        self.key = ref.public((directory / "ak.pem").read_bytes())
        self.pending = {}
        self.lock = threading.Lock()

    def challenge(self):
        with self.lock:
            require(time.time() < self.expires, "expired release")
            now = time.monotonic()
            self.pending = {n: exp for n, exp in self.pending.items() if exp > now}
            require(len(self.pending) < 256, "busy")
            nonce = secrets.token_bytes(32)
            require(nonce not in self.pending, "challenge collision")
            self.pending[nonce] = now + 60
            return nonce

    def verify_request(self, obj, *, extra_fields=()):
        """Consume N before decoding evidence. Return only authenticated quote inputs."""
        require(isinstance(obj, dict) and "nonce" in obj, "nonce")
        nonce = ref.digest(obj["nonce"])
        with self.lock:
            require(self.pending.pop(nonce, 0) > time.monotonic(), "expired or used")
        require(time.time() < self.expires, "expired release")
        fields = ("msg", "sig", "log", "ima") if self.ima else ("msg", "sig", "log")
        require(set(obj) == {"nonce", *fields, *extra_fields}, "fields")
        message, signature, log, *ima = (base64.b64decode(obj[k], validate=True) for k in fields)
        signed = quote(self.key, nonce, message, signature, quote_selection(self.values))
        require(signed == replay(log, self.policy, self.values, *ima, inventory=self.inventory),
                "PCR mismatch")
        require(time.time() < self.expires, "expired release")
        return nonce, signed

    def appraise(self, obj):
        self.verify_request(obj)
        return {"verdict": "ACCEPT", "profile": self.profile, "release": self.release}

    def __call__(self, env, start):
        status, result = "400 Bad Request", {"verdict": "REJECT"}
        try:
            length = int(env.get("CONTENT_LENGTH") or "0")
            require(env["REQUEST_METHOD"] == "POST" and 0 <= length <= MAX_BODY, "request")
            if env["PATH_INFO"] == "/challenge" and length == 0:
                result = {"nonce": self.challenge().hex(), "release": self.release, "ima": self.ima}
                if self.profile == ref.UKI_PROFILE:
                    result["pcr11"] = True
            else:
                require(env["PATH_INFO"] == "/quote" and length, "path")
                raw = env["wsgi.input"].read(length)
                require(len(raw) == length, "truncated body")
                obj = ref.json_object(raw)
                result = self.appraise(obj)
            if result.get("verdict") != "REJECT":
                status = "200 OK"
        except (InvalidSignature, ValueError, TypeError, RecursionError, OverflowError):
            pass
        start(status, [("Content-Type", "application/json"), ("Cache-Control", "no-store")])
        return [json.dumps(result).encode()]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pins", type=Path)
    args = parser.parse_args()
    with make_server("127.0.0.1", 8099, Verifier(args.pins)) as server:
        server.serve_forever()
