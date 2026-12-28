# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic SEP CSR challenge lifecycle tests."""
import io
import json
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

    def test_challenge_capacity(self):
        with patch.object(service, "MAX_PENDING_CHALLENGES", 2), patch.object(service, "time") as clock:
            clock.time.return_value = int(time.time())
            clock.monotonic.return_value = 100
            first = self.svc.issue_challenge()["challenge"]
            with patch.object(service.secrets, "token_bytes", return_value=bytes.fromhex(first)):
                with self.assertRaisesRegex(ValueError, "collision"):
                    self.svc.issue_challenge()
            self.svc.issue_challenge()
            with self.assertRaisesRegex(ValueError, "queue full"):
                self.svc.issue_challenge()
            clock.monotonic.return_value += self.svc.challenge_ttl
            self.svc.issue_challenge()
            self.assertEqual(len(self.svc._pending), 1)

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
