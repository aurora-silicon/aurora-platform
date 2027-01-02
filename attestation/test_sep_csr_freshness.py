# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic SEP CSR challenge lifecycle tests."""
import io
import json
import os
import signal
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import sep_csr_service as service
import test_sep_csr_service as fixtures


class FreshnessTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.SepCsrHttpServiceTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.svc = self.fixture.svc

    def submission(self):
        challenge = self.svc.issue_challenge()["challenge"]
        return self.fixture._make_submission(challenge, self.fixture.golden_items)

    def test_deadlines(self):
        now = int(time.time())
        self.svc.challenge_ttl = 10
        for wall, elapsed, expected in ((-30, 10, 403), (10, 1, 403), (9, 9, 200)):
            with self.subTest(wall=wall), patch.object(service, "time") as clock:
                clock.time.return_value = now
                clock.monotonic.return_value = 100
                body = self.submission()
                clock.time.return_value += wall
                clock.monotonic.return_value += elapsed
                self.assertEqual(self.svc.appraise(body)[0], expected)
                self.assertEqual(self.svc.appraise(body)[0], 403)
        self.svc.expires = now + 2
        with patch.object(service, "time") as clock:
            clock.time.return_value = now
            clock.monotonic.return_value = 100
            body = self.submission()
            clock.time.return_value -= 5
            clock.monotonic.return_value += 2
            self.assertEqual(self.svc.appraise(body)[0], 403)

    def test_expiry_during_appraisal(self):
        body = self.submission()
        verify = service.sep_verifier.verify_stage1_attestation

        def finish(*args, **kwargs):
            result = verify(*args, **kwargs)
            self.assertTrue(result.accepted)
            self.svc.expires = int(time.time())
            return result

        with patch.object(service.sep_verifier, "verify_stage1_attestation", finish):
            self.assertEqual(self.svc.appraise(body)[0], 403)

    def test_one_use(self):
        body = self.submission()
        barrier = threading.Barrier(8, timeout=5)

        def send(_):
            barrier.wait()
            return self.svc.appraise(body)[0]

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sorted(pool.map(send, range(8))), [200] + [403]*7)

    def in_child(self, work):
        """Run work() in a forked child and return its JSON result."""
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                signal.alarm(20)
                os.write(write_fd, json.dumps(work()).encode())
            finally:
                os._exit(0)
        os.close(write_fd)
        with os.fdopen(read_fd, "rb") as pipe:
            raw = pipe.read()
        os.waitpid(pid, 0)
        self.assertTrue(raw, "child gave no result")
        return json.loads(raw)

    def request(self, method, path, body=None):
        raw = json.dumps(body or {}).encode()
        env = {"REQUEST_METHOD": method, "PATH_INFO": path,
               "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw)}
        status = []
        reply = self.svc.app(env, lambda code, _headers: status.append(int(code.split()[0])))
        return status[0], json.loads(reply[0])

    def test_forked_worker_refuses(self):
        # Pre-fork WSGI servers copy the service into each worker.
        body = self.submission()
        for _ in range(2):
            status, reply = self.in_child(lambda: self.svc.appraise(body))
            self.assertEqual((status, reply["decision"]), (503, "REJECT"))
        for method, path in (("GET", "/health"), ("POST", "/challenge"),
                             ("POST", "/sep-csr-attest")):
            with self.subTest(path=path):
                status, reply = self.in_child(lambda: self.request(method, path, body))
                self.assertEqual(status, 503)
                self.assertNotIn("challenge", reply)

        # The process that created the service still works, once per challenge.
        self.assertEqual(self.svc.appraise(body)[0], 200)
        self.assertEqual(self.svc.appraise(body)[0], 403)
        self.assertEqual(self.in_child(lambda: self.svc.appraise(body))[0], 503)

    def test_fork_while_locked_does_not_hang(self):
        body = self.submission()
        with self.svc._lock:
            self.assertEqual(self.in_child(lambda: self.svc.appraise(body))[0], 503)

    def test_service_created_in_worker_accepts(self):
        def work():
            self.svc = service.SepCsrVerifierService(
                self.fixture.rel_dir,
                trust_anchors=self.fixture.trust_anchors,
                require_sealed_hashes_bound=True,
                allow_expired_oic_leaf=True,
                now=self.fixture.now,
            )
            body = self.submission()
            return [self.svc.appraise(body)[0], self.svc.appraise(body)[0]]

        self.assertEqual(self.in_child(work), [200, 403])

    def test_json(self):
        body = self.submission()
        good = json.dumps(body).encode()
        for raw in (b'{"challenge":"bad",' + good[1:],
                    b'{"nested":{"x":1,"x":2},' + good[1:],
                    good.decode().encode("utf-16")):
            env = {"REQUEST_METHOD":"POST", "PATH_INFO":"/sep-csr-attest",
                   "CONTENT_LENGTH":str(len(raw)), "wsgi.input":io.BytesIO(raw)}
            status = []
            headers_seen = []
            reply = self.svc.app(env, lambda code, headers: (status.append(code), headers_seen.extend(headers)))
            self.assertEqual(status, ["400 Bad Request"])
            self.assertIn(("Cache-Control", "no-store"), headers_seen)
            self.assertEqual(json.loads(reply[0])["decision"], "REJECT")
        self.assertEqual(self.svc.appraise(body)[0], 200)

    def test_challenge_flood_does_not_starve_peers(self):
        # Issuing far more than 1024 challenges must allocate no pending queue state
        # and must not prevent another client from completing attestation.
        for _ in range(1500):
            issued = self.svc.issue_challenge()
            self.assertEqual(len(issued["challenge"]), 64)
        self.assertEqual(len(self.svc._used), 0)

        # Forged, tampered, and cross-instance challenges fail closed without allocating state.
        valid_ch = self.svc.issue_challenge()["challenge"]
        tampered = bytearray.fromhex(valid_ch)
        tampered[0] ^= 0x01
        other_svc = service.SepCsrVerifierService(
            self.fixture.rel_dir,
            trust_anchors=self.fixture.trust_anchors,
            require_sealed_hashes_bound=True,
            allow_expired_oic_leaf=True,
            now=self.fixture.now,
        )
        other_ch = other_svc.issue_challenge()["challenge"]
        for bad_ch in ("ab" * 32, tampered.hex(), other_ch):
            st, resp = self.svc.appraise(self.fixture._make_submission(bad_ch, self.fixture.golden_items))
            self.assertEqual(st, 403, resp)
            self.assertEqual(resp["decision"], "REJECT")
        self.assertEqual(len(self.svc._used), 0)

        # Legitimate challenge still succeeds after flood and forged attempts.
        st, resp = self.svc.appraise(self.fixture._make_submission(valid_ch, self.fixture.golden_items))
        self.assertEqual(st, 200, resp)
        self.assertEqual(resp["decision"], "ACCEPT")

    def test_per_peer_and_global_replay_cache_bounds_without_reuse(self):
        svc = service.SepCsrVerifierService(
            self.fixture.rel_dir,
            trust_anchors=self.fixture.trust_anchors,
            require_sealed_hashes_bound=True,
            allow_expired_oic_leaf=True,
            now=self.fixture.now,
            challenge_ttl=10,
            max_used_nonces=4,
            max_used_nonces_per_peer=2,
        )

        def wsgi_post(path: str, payload: dict, remote_addr: str) -> tuple[int, dict]:
            raw = json.dumps(payload).encode("utf-8")
            env = {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": path,
                "CONTENT_LENGTH": str(len(raw)),
                "REMOTE_ADDR": remote_addr,
                "wsgi.input": io.BytesIO(raw),
            }
            status = []
            reply = svc.app(env, lambda code, _headers: status.append(int(code.split()[0])))
            return status[0], json.loads(reply[0])

        now = int(time.time())
        with patch.object(service, "time") as clock:
            clock.time.return_value = now
            clock.monotonic.return_value = 100.0

            # Peer A consumes its per-peer quota (2).
            peer_a_first = None
            for _ in range(2):
                st, ch = wsgi_post("/challenge", {}, "192.0.2.10")
                self.assertEqual(st, 200)
                sub = self.fixture._make_submission(ch["challenge"], self.fixture.golden_items)
                if peer_a_first is None:
                    peer_a_first = sub
                st, resp = wsgi_post("/sep-csr-attest", sub, "192.0.2.10")
                self.assertEqual(st, 200, resp)
                self.assertEqual(resp["decision"], "ACCEPT")

            # Peer A's 3rd submission hits the per-peer limit (429) without evicting used nonces.
            st, ch3 = wsgi_post("/challenge", {}, "192.0.2.10")
            self.assertEqual(st, 200)
            st, resp = wsgi_post(
                "/sep-csr-attest",
                self.fixture._make_submission(ch3["challenge"], self.fixture.golden_items),
                "192.0.2.10",
            )
            self.assertEqual(st, 429, resp)
            self.assertEqual(resp["decision"], "REJECT")

            # Replay of Peer A's first accepted submission still fails closed with 403.
            st, resp = wsgi_post("/sep-csr-attest", peer_a_first, "192.0.2.10")
            self.assertEqual(st, 403, resp)

            # Peer B is unaffected by Peer A's flood and completes 2 attestations.
            for _ in range(2):
                st, ch_b = wsgi_post("/challenge", {}, "192.0.2.20")
                self.assertEqual(st, 200)
                st, resp = wsgi_post(
                    "/sep-csr-attest",
                    self.fixture._make_submission(ch_b["challenge"], self.fixture.golden_items),
                    "192.0.2.20",
                )
                self.assertEqual(st, 200, resp)
                self.assertEqual(resp["decision"], "ACCEPT")

            # Global replay cache is now at capacity (4); Peer C fails closed (429) with bounded memory.
            self.assertEqual(len(svc._used), 4)
            st, ch_c = wsgi_post("/challenge", {}, "192.0.2.30")
            self.assertEqual(st, 200)
            st, resp = wsgi_post(
                "/sep-csr-attest",
                self.fixture._make_submission(ch_c["challenge"], self.fixture.golden_items),
                "192.0.2.30",
            )
            self.assertEqual(st, 429, resp)
            self.assertEqual(len(svc._used), 4)
            self.assertEqual(len(svc._used_by_peer), 2)

            # Wall-clock step forward then backward while monotonic is still within TTL must NOT
            # prune used nonces or permit replay.
            clock.time.return_value = now + 60
            clock.monotonic.return_value = 105.0
            st, resp = wsgi_post("/sep-csr-attest", peer_a_first, "192.0.2.10")
            self.assertEqual(st, 403, resp)
            clock.time.return_value = now + 5
            st, resp = wsgi_post("/sep-csr-attest", peer_a_first, "192.0.2.10")
            self.assertEqual(st, 403, resp)
            self.assertEqual(len(svc._used), 4)

            # Once monotonic passes TTL, expired used nonces prune and fresh submissions succeed,
            # while previously issued challenges remain permanently expired.
            clock.monotonic.return_value = 110.0
            st, resp = wsgi_post("/sep-csr-attest", peer_a_first, "192.0.2.10")
            self.assertEqual(st, 403, resp)
            self.assertEqual(len(svc._used), 0)
            self.assertEqual(len(svc._used_by_peer), 0)

            st, ch_fresh = wsgi_post("/challenge", {}, "192.0.2.10")
            self.assertEqual(st, 200)
            st, resp = wsgi_post(
                "/sep-csr-attest",
                self.fixture._make_submission(ch_fresh["challenge"], self.fixture.golden_items),
                "192.0.2.10",
            )
            self.assertEqual(st, 200, resp)
            self.assertEqual(resp["decision"], "ACCEPT")

    def test_loopback_proxy_many_clients_and_xff_ignored(self):
        # Default listener is 127.0.0.1, where a reverse proxy forwards many distinct
        # clients over one loopback REMOTE_ADDR. Loopback peers skip the 64-per-peer cap
        # while remaining bounded by the global replay cache, and X-Forwarded-For is
        # never trusted.
        svc = service.SepCsrVerifierService(
            self.fixture.rel_dir,
            trust_anchors=self.fixture.trust_anchors,
            require_sealed_hashes_bound=True,
            allow_expired_oic_leaf=True,
            now=self.fixture.now,
            challenge_ttl=30,
            max_used_nonces=80,
        )

        def wsgi_post(
            target_svc,
            path: str,
            payload: dict,
            remote_addr: str | None,
            *,
            xff: str | None = None,
        ) -> tuple[int, dict]:
            raw = json.dumps(payload).encode("utf-8")
            env = {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": path,
                "CONTENT_LENGTH": str(len(raw)),
                "wsgi.input": io.BytesIO(raw),
            }
            if remote_addr is not None:
                env["REMOTE_ADDR"] = remote_addr
            if xff is not None:
                env["HTTP_X_FORWARDED_FOR"] = xff
            status = []
            reply = target_svc.app(env, lambda code, _headers: status.append(int(code.split()[0])))
            return status[0], json.loads(reply[0])

        now = int(time.time())
        with patch.object(service, "time") as clock:
            clock.time.return_value = now
            clock.monotonic.return_value = 500.0

            # 72 distinct clients (> default MAX_USED_NONCES_PER_PEER=64) behind 127.0.0.1 all ACCEPT.
            first_sub = None
            for i in range(72):
                xff = f"198.51.100.{i + 1}"
                st, ch = wsgi_post(svc, "/challenge", {}, "127.0.0.1", xff=xff)
                self.assertEqual(st, 200)
                sub = self.fixture._make_submission(ch["challenge"], self.fixture.golden_items)
                if first_sub is None:
                    first_sub = sub
                st, resp = wsgi_post(svc, "/sep-csr-attest", sub, "127.0.0.1", xff=xff)
                self.assertEqual(st, 200, f"client {i}: {resp}")
                self.assertEqual(resp["decision"], "ACCEPT")

            self.assertEqual(len(svc._used), 72)
            self.assertEqual(len(svc._used_by_peer), 0)

            # IPv6 loopback (::1) and IPv4-mapped loopback (::ffff:127.0.0.1) also fill up to global cap (80).
            for addr in ("::1", "::1", "::1", "::1", "::ffff:127.0.0.1", "::ffff:127.0.0.1", "::ffff:127.0.0.1", "::ffff:127.0.0.1"):
                st, ch = wsgi_post(svc, "/challenge", {}, addr)
                self.assertEqual(st, 200)
                st, resp = wsgi_post(
                    svc,
                    "/sep-csr-attest",
                    self.fixture._make_submission(ch["challenge"], self.fixture.golden_items),
                    addr,
                )
                self.assertEqual(st, 200, f"{addr}: {resp}")
                self.assertEqual(resp["decision"], "ACCEPT")

            # Global replay cache cap (80) still holds for loopback peers with zero early eviction.
            self.assertEqual(len(svc._used), 80)
            st, ch_over = wsgi_post(svc, "/challenge", {}, "127.0.0.1")
            self.assertEqual(st, 200)
            st, resp = wsgi_post(
                svc,
                "/sep-csr-attest",
                self.fixture._make_submission(ch_over["challenge"], self.fixture.golden_items),
                "127.0.0.1",
            )
            self.assertEqual(st, 429, resp)
            self.assertEqual(resp["decision"], "REJECT")
            self.assertEqual(len(svc._used), 80)

            # Replaying an accepted loopback submission still fails closed with 403.
            st, resp = wsgi_post(svc, "/sep-csr-attest", first_sub, "127.0.0.1")
            self.assertEqual(st, 403, resp)

            # Non-loopback peers (including IPv4-mapped non-loopback and missing REMOTE_ADDR)
            # remain strictly capped per peer and cannot bypass the limit via X-Forwarded-For.
            direct_svc = service.SepCsrVerifierService(
                self.fixture.rel_dir,
                trust_anchors=self.fixture.trust_anchors,
                require_sealed_hashes_bound=True,
                allow_expired_oic_leaf=True,
                now=self.fixture.now,
                challenge_ttl=30,
                max_used_nonces=10,
                max_used_nonces_per_peer=2,
            )
            for remote_addr, spoofed_xffs in (
                ("192.0.2.10", ("127.0.0.1", "127.0.0.1", "198.51.100.99")),
                ("::ffff:192.0.2.20", ("::1", "127.0.0.1", "127.0.0.1")),
                (None, ("127.0.0.1", "127.0.0.1", "127.0.0.1")),
            ):
                with self.subTest(remote_addr=remote_addr):
                    for idx, xff in enumerate(spoofed_xffs):
                        st, ch = wsgi_post(direct_svc, "/challenge", {}, remote_addr, xff=xff)
                        self.assertEqual(st, 200)
                        st, resp = wsgi_post(
                            direct_svc,
                            "/sep-csr-attest",
                            self.fixture._make_submission(ch["challenge"], self.fixture.golden_items),
                            remote_addr,
                            xff=xff,
                        )
                        expected = 200 if idx < 2 else 429
                        self.assertEqual(st, expected, f"remote={remote_addr} idx={idx}: {resp}")

    def test_pins_and_manifest(self):
        for name in ("manifest.json", "stage1_pins.json"):
            path = self.fixture.rel_dir / name
            original = path.read_bytes()
            key = next(iter(json.loads(original)))
            path.write_bytes(b'{' + json.dumps(key).encode() + b':null,' + original[1:])
            with self.assertRaisesRegex(ValueError, "duplicate JSON member"):
                service.SepCsrVerifierService(self.fixture.rel_dir, trust_anchors=self.fixture.trust_anchors)
            path.write_bytes(original)
        for bad_ttl in (0, -1, True, 1.5, "60"):
            with self.assertRaisesRegex(ValueError, "invalid challenge TTL"):
                service.SepCsrVerifierService(
                    self.fixture.rel_dir,
                    trust_anchors=self.fixture.trust_anchors,
                    challenge_ttl=bad_ttl,
                )
        for bad_cap in (
            {"max_used_nonces": 0},
            {"max_used_nonces": True},
            {"max_used_nonces_per_peer": 0},
            {"max_used_nonces_per_peer": False},
            {"max_used_nonces": 4, "max_used_nonces_per_peer": 5},
        ):
            with self.assertRaises(ValueError):
                service.SepCsrVerifierService(
                    self.fixture.rel_dir,
                    trust_anchors=self.fixture.trust_anchors,
                    **bad_cap,
                )
