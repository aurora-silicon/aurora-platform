# SPDX-License-Identifier: MIT
"""Only synthetic routes and local sockets. Never access a board or its locks."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import multiprocessing
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch

if __package__:
    from . import deadman, lab
else:
    import deadman
    import lab

BOARD = "j473"
NONCE = "a" * 16
OTHER = "b" * 16


class StateTests(unittest.TestCase):
    def setUp(self):
        self.route = Mock()
        self.route.ready.return_value = True
        self.observation = deadman.Observation(BOARD, NONCE, 10, 10, 610, True, True, True, True)
        self.route.observe.return_value = self.observation
        self.timer = deadman.Reservation(BOARD, self.route)
        clock = patch.object(deadman, "elapsed", return_value=10)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def ask(self, action):
        return self.timer.request(action, BOARD, NONCE)

    def test_clean(self):
        self.assertEqual(self.ask("status"), f"idle {BOARD} {NONCE}")
        self.assertIsNone(self.ask("complete"))
        self.assertEqual(self.ask("arm600"), f"arm600 {BOARD} {NONCE}")
        self.route.ready.assert_called_once_with(BOARD, NONCE)
        self.assertIsNone(self.ask("arm600"))
        self.assertEqual(self.ask("status"), f"status {BOARD} {NONCE}")
        self.assertIsNone(self.ask("launch"))
        self.assertIsNone(self.ask("complete"))
        self.assertEqual(self.ask("prepare"), f"prepare {BOARD} {NONCE}")
        self.assertIsNone(self.ask("prepare"))
        self.assertIsNone(self.ask("complete"))
        self.assertEqual(self.ask("status"), f"status {BOARD} {NONCE}")
        self.clock.return_value = 129.99
        self.assertEqual(self.ask("launch"), f"launch {BOARD} {NONCE}")
        self.assertIsNone(self.ask("launch"))
        self.assertEqual(self.route.ready.call_args_list, [call(BOARD, NONCE)] * 3)
        self.assertEqual(self.timer.deadline, 610)
        self.clock.return_value = 609.99
        self.assertEqual(self.ask("status"), f"status {BOARD} {NONCE}")
        self.assertEqual(self.ask("complete"), f"complete {BOARD} {NONCE}")
        self.clock.return_value = 610
        self.timer.expire()
        self.assertIsNone(self.ask("complete"))
        self.assertIsNone(self.ask("arm600"))
        self.assertEqual(self.ask("status"), f"idle {BOARD} {NONCE}")
        self.route.recover_if_pending.assert_not_called()

    def test_prepare_and_launch_require_fresh_readiness_and_remaining_time(self):
        for action in ("prepare", "launch"):
            for result, start, duration in ((False, 11, 0), (1, 11, 0), (True, 11, 10),
                                            (True, 129, 1), (True, 311, 0), (OSError, 11, 0)):
                with self.subTest(action=action, result=result, start=start, duration=duration):
                    self.clock.return_value = 10
                    self.route.ready = Mock(return_value=True)
                    self.timer = deadman.Reservation(BOARD, self.route)
                    self.ask("arm600")
                    if action == "launch":
                        self.assertIsNotNone(self.ask("prepare"))

                    def check(board, nonce):
                        self.clock.return_value += duration
                        if result is OSError:
                            raise OSError("peer unavailable")
                        return result

                    self.clock.return_value = start
                    self.route.ready.side_effect = check
                    if result is OSError:
                        with self.assertRaises(OSError):
                            self.ask(action)
                    else:
                        self.assertIsNone(self.ask(action))
                    self.route.ready.side_effect = None
                    self.route.ready.reset_mock()
                    for request in ("arm600", "prepare", "launch", "complete", "status"):
                        self.assertIsNone(self.ask(request))
                    self.route.ready.assert_not_called()
                    self.assertEqual(self.timer.deadline, 610)
                    self.assertIsNotNone(self.ask("cancel"))
                    self.assertEqual(self.ask("status"), f"idle {BOARD} {NONCE}")
                    self.clock.return_value = 610
                    self.timer.expire()
                    self.route.observe.assert_not_called()

    def test_expiry_stays_active_after_marker_or_lost_launch_reply(self):
        for phase in ("prepared", "blocked", "launched"):
            with self.subTest(phase=phase):
                self.clock.return_value = 10
                self.route.reset_mock()
                self.route.ready.return_value = True
                self.timer = deadman.Reservation(BOARD, self.route)
                self.ask("arm600")
                self.ask("prepare")
                if phase != "prepared":
                    self.route.ready.return_value = phase == "launched"
                    self.ask("launch")
                self.assertEqual(self.timer.state, phase)
                self.clock.return_value = 610
                self.assertIsNone(self.ask("complete"))
                self.route.recover_if_pending.assert_called_once_with(BOARD, NONCE, 910)
                self.assertIsNone(self.ask("launch"))
                self.assertIsNotNone(self.ask("cancel"))

    def test_timeout_consumed_even_when_route_fails(self):
        self.route.recover_if_pending.side_effect = OSError()
        self.ask("arm600")
        self.clock.return_value = 610
        with self.assertLogs(level="ERROR"):
            self.assertIsNone(self.ask("complete"))
        self.timer.expire()
        self.assertIsNone(self.ask("status"))
        self.assertIsNone(self.ask("arm600"))
        self.route.recover_if_pending.assert_called_once_with(BOARD, NONCE, 910)
        for _ in range(2):
            self.assertEqual(self.ask("cancel"), f"cancel {BOARD} {NONCE}")
            self.assertEqual(self.ask("status"), f"idle {BOARD} {NONCE}")
            self.assertIsNone(self.ask("complete"))

    def test_no_late_reset_after_pause(self):
        self.ask("arm600")
        self.clock.return_value = 910
        with self.assertLogs(level="ERROR"):
            self.timer.expire()
        self.route.recover_if_pending.assert_not_called()
        self.assertIsNone(self.ask("complete"))

    def test_old_arm_and_short_timeouts_refused(self):
        self.assertIsNone(self.ask("arm"))
        self.route.ready.assert_not_called()
        with self.assertRaises(TypeError):
            deadman.Reservation(BOARD, self.route, 300)

    def test_wait_for_start_and_last_reply_then_recheck(self):
        self.ask("arm600")
        for t in (310, 430, 609.999):
            self.clock.return_value = t
            self.timer.expire()
        self.route.observe.assert_not_called()
        for check, silent, deadline in ((610, 40, 640), (640, 85, 685)):
            self.clock.return_value = check
            self.route.observe.return_value = replace(self.observation, started=40, silent_since=silent,
                                                      checked_at=check)
            self.timer.expire()
            self.assertEqual(self.timer.deadline, deadline)
            self.clock.return_value = deadline - 0.001
            self.assertIsNone(self.ask("status"))
            self.timer.expire()
            self.route.recover_if_pending.assert_not_called()
        self.clock.return_value = 685
        self.route.observe.return_value = replace(self.observation, started=40, silent_since=85, checked_at=685)
        self.timer.expire()
        self.timer.expire()
        self.route.recover_if_pending.assert_called_once_with(BOARD, NONCE, 910)
        self.assertIsNone(self.ask("complete"))

    def test_ineligible_or_stale_observation_consumes_timeout(self):
        changes = [dict(board="j615"), dict(nonce=OTHER), dict(started=9), dict(started=12),
                   dict(checked_at=609), dict(checked_at=611), dict(silent_since=310),
                   dict(silent_since=float("nan")), dict(checked_at=True), dict(started=None),
                   dict(pending=False), dict(host_key_absent=False), dict(normal_saved_entry=False),
                   dict(exclusive_locks=False), dict(host_key_absent=1)]
        for change in changes:
            with self.subTest(**change):
                self.timer = deadman.Reservation(BOARD, self.route)
                self.clock.return_value = 10
                self.ask("arm600")
                self.route.observe.return_value = replace(self.observation, **change)
                self.clock.return_value = 610
                with self.assertLogs(level="ERROR"):
                    self.timer.expire()
                self.route.observe.return_value = self.observation
                self.timer.expire()
                self.assertIsNone(self.ask("complete"))
                self.route.recover_if_pending.assert_not_called()

    def test_observation_loss_or_change_while_waiting(self):
        first = replace(self.observation, started=15, silent_since=40)
        for change in (None, dict(started=16), dict(silent_since=39), dict(pending=False),
                       dict(host_key_absent=False), dict(exclusive_locks=False), dict(normal_saved_entry=False)):
            with self.subTest(change=change):
                self.timer = deadman.Reservation(BOARD, self.route)
                self.clock.return_value = 10
                self.ask("arm600")
                self.route.observe.return_value = first
                self.clock.return_value = 610
                self.timer.expire()
                self.route.observe.return_value = change and replace(first, checked_at=640, **change)
                self.clock.return_value = 640
                with self.assertLogs(level="ERROR"):
                    self.timer.expire()
                self.route.recover_if_pending.assert_not_called()

    def test_slow_observation_refuses_recovery(self):
        def delayed(board, nonce):
            self.clock.return_value = 620
            return self.observation

        self.route.observe.side_effect = delayed
        self.ask("arm600")
        self.clock.return_value = 610
        with self.assertLogs(level="ERROR"):
            self.timer.expire()
        self.route.recover_if_pending.assert_not_called()

    def test_cancel_while_waiting_for_silence(self):
        self.ask("arm600")
        self.clock.return_value = 610
        self.route.observe.return_value = replace(self.observation, silent_since=40)
        self.timer.expire()
        self.assertIsNone(self.ask("complete"))
        self.assertIsNotNone(self.ask("cancel"))
        self.clock.return_value = 640
        self.timer.expire()
        self.route.recover_if_pending.assert_not_called()

    def test_busy_board(self):
        self.ask("arm600")
        for action in ("arm600", "prepare", "launch", "complete", "cancel", "status"):
            for board, nonce in (("j615", NONCE), (BOARD, OTHER), (BOARD, NONCE + "\n")):
                self.assertIsNone(self.timer.request(action, board, nonce))
        self.assertIsNotNone(self.ask("prepare"))
        self.assertIsNotNone(self.ask("launch"))
        self.assertIsNotNone(self.ask("complete"))

    def test_cancel_in_flight_arm(self):
        self.assertIsNotNone(self.ask("cancel"))
        self.assertIsNone(self.ask("arm600"))
        self.assertIsNone(self.ask("complete"))
        self.route.ready.assert_not_called()

    def test_cancel_before_expiry(self):
        self.ask("arm600")
        self.assertIsNotNone(self.ask("cancel"))
        self.clock.return_value = 610
        self.timer.expire()
        self.assertIsNone(self.ask("complete"))
        self.route.recover_if_pending.assert_not_called()

    def test_slow_readiness_cannot_arm(self):
        def delayed(board, nonce):
            self.clock.return_value += 11
            return True

        self.route.ready.side_effect = delayed
        self.assertIsNone(self.ask("arm600"))
        self.assertIsNone(self.ask("complete"))
        self.assertIsNotNone(self.ask("cancel"))

    def test_missing_recovery_callback(self):
        self.route.recover_if_pending = None
        with self.assertRaises(ValueError):
            deadman.Reservation(BOARD, self.route)

    def test_unqualified_route(self):
        self.route.ready.return_value = None
        self.assertIsNone(self.ask("arm600"))
        self.assertIsNone(self.ask("complete"))
        self.assertIsNotNone(self.ask("cancel"))
        self.route.recover_if_pending.assert_not_called()
        self.route.observe = None
        with self.assertRaises(ValueError):
            deadman.Reservation(BOARD, self.route)
        with self.assertRaises(ValueError):
            deadman.Reservation("other", self.route)


class OfflineRoute:
    def __init__(self, events):
        self.events = events

    def ready(self, board, nonce):
        return True

    def observe(self, board, nonce):
        now = deadman.elapsed()
        return deadman.Observation(board, nonce, now - 600, now - 600, now, True, True, True, True)

    def recover_if_pending(self, board, nonce, until):
        self.events.send((board, nonce))


def serve_with_clock(endpoint, timer, advance):
    # Advance only the synthetic supervisor's clock after arm acknowledgement.
    original = deadman.elapsed
    with patch.object(deadman, "elapsed", lambda: original() + (600 if advance.is_set() else 0)):
        deadman.serve(endpoint, timer)


class ProcessTests(unittest.TestCase):
    def launch(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        # Keep the socket name short for the AF_UNIX path limit.
        self.endpoint = Path(directory.name) / "s"
        ctx = multiprocessing.get_context("spawn")
        events, sink = ctx.Pipe(duplex=False)
        self.addCleanup(events.close)
        self.addCleanup(sink.close)
        timer = deadman.Reservation(BOARD, OfflineRoute(sink))
        self.advance = ctx.Event()
        worker = ctx.Process(target=serve_with_clock, args=(self.endpoint, timer, self.advance))
        worker.start()
        self.addCleanup(worker.join, 3)
        self.addCleanup(worker.terminate)
        deadline = time.monotonic() + 4
        while not self.endpoint.exists():
            self.assertTrue(worker.is_alive() and time.monotonic() < deadline)
            time.sleep(0.02)
        return events

    def ask(self, action):
        return deadman.exchange(self.endpoint, action, BOARD, NONCE)

    def test_stale_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            endpoint = Path(tmp) / "used"
            endpoint.write_text("retain")
            with self.assertRaises(OSError):
                deadman.serve(endpoint, deadman.Reservation(BOARD, Mock()))
            self.assertEqual(endpoint.read_text(), "retain")

    def test_cannot_launch_or_complete_twice(self):
        events = self.launch()
        self.ask("arm600")
        with self.assertRaises(ValueError):
            self.ask("launch")
        self.ask("prepare")
        with self.assertRaises(ValueError):
            self.ask("complete")

        def claim(action):
            try:
                return self.ask(action)
            except ValueError:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            for action in ("launch", "complete"):
                results = list(pool.map(claim, [action] * 4))
                self.assertCountEqual(results, [f"{action} {BOARD} {NONCE}", None, None, None])
        self.assertFalse(events.poll())
        self.assertEqual(self.ask("status"), f"idle {BOARD} {NONCE}")

    def test_controller_expires_without_runner(self):
        events = self.launch()
        self.ask("arm600")
        self.ask("prepare")
        self.ask("launch")
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as stalled:
            stalled.connect(str(self.endpoint))
            self.advance.set()
            self.assertTrue(events.poll(4))
        self.assertEqual(events.recv(), (BOARD, NONCE))
        for action in ("complete", "status", "arm600", "prepare", "launch"):
            with self.assertRaises(ValueError):
                self.ask(action)
        self.ask("cancel")
        self.assertEqual(self.ask("status"), f"idle {BOARD} {NONCE}")
        self.assertFalse(events.poll())

    def test_real_runner_protocol(self):
        events = self.launch()
        wrapper = self.endpoint.with_name("adapter")
        wrapper.write_text(f"""#!{sys.executable} -B
import sys
sys.path.insert(0, {str(Path(deadman.__file__).parent)!r})
from deadman import exchange
print(exchange({str(self.endpoint)!r}, *sys.argv[1:]))
""")
        wrapper.chmod(0o700)
        digest = lab.sha(wrapper.read_bytes())

        def guard(action, idle=False):
            return lab.guard(wrapper, action, BOARD, NONCE, digest, idle=idle)

        guard("status", True)
        guard("arm")
        guard("status")
        guard("prepare")
        guard("launch")
        self.assertEqual(guard("complete"), dict(sha256=digest, completion=f"complete {BOARD} {NONCE}",
                                                 idle=f"idle {BOARD} {NONCE}"))
        with self.assertRaises(subprocess.CalledProcessError):
            guard("complete")
        self.assertFalse(events.poll())

    def test_serve_refuses_socket_directory_owned_by_other_user(self):
        route = Mock()
        reservation = deadman.Reservation(BOARD, route)
        fake_stat = type("St", (), {"st_mode": 0o700, "st_uid": os.getuid() + 1})()
        with patch.object(Path, "stat", return_value=fake_stat):
            with self.assertRaisesRegex(ValueError, "owned by this user"):
                deadman.serve(Path("/tmp/unused/deadman.sock"), reservation)
