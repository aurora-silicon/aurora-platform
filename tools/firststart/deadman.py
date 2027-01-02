# SPDX-License-Identifier: MIT
"""One reservation in an independent lab process. No board actuator is supplied."""

from dataclasses import dataclass
import logging
import os
from pathlib import Path
import re
import select
import socket
import time


def elapsed():
    # Include suspend in elapsed time. Never extend a trial after clock corrections.
    return time.clock_gettime(time.CLOCK_BOOTTIME)


# The runner's 420 s return poll can end before a cable restart is legal.
# A failed poll retains the locks and leaves this independent timer running.
SILENCE_SECONDS = 600
RESERVATION_SECONDS = 900
# Leave the 420 s poll plus a minute for launch and return checks.
MIN_REMAINING_SECONDS = 480
ARMED_STATES = ("armed", "prepared", "launched")


@dataclass(frozen=True)
class Observation:
    """Independent evidence for one cable restart. All times use CLOCK_BOOTTIME."""

    board: str
    nonce: str
    started: float
    silent_since: float
    checked_at: float
    pending: bool
    host_key_absent: bool
    normal_saved_entry: bool
    exclusive_locks: bool


class Reservation:
    """Single-owner state. Only the controller event loop may call these methods."""

    def __init__(self, board, route):
        if board not in ("j316s", "j473", "j615"):
            raise ValueError("invalid trial board")
        if not all(callable(getattr(route, key, None)) for key in ("ready", "observe", "recover_if_pending")):
            raise ValueError("incomplete recovery route")
        self.board = board
        self.route = route
        self.armed_at = None
        self.previous = None
        self.nonce = None
        self.state = "idle"
        self.deadline = None

    def check_observation(self, obs, begin, now, until):
        if type(obs) is not Observation or (obs.board, obs.nonce) != (self.board, self.nonce):
            raise ValueError("missing or mismatched trial observation")
        if any(v is not True for v in (obs.pending, obs.host_key_absent, obs.normal_saved_entry, obs.exclusive_locks)):
            raise ValueError("trial or reset eligibility unconfirmed")
        times = obs.started, obs.silent_since, obs.checked_at
        if (any(type(v) not in (int, float) for v in times)
                or not self.armed_at <= obs.started <= obs.silent_since <= obs.checked_at
                or not begin <= obs.checked_at <= now < until or now - begin >= 10):
            raise ValueError("invalid or stale recovery observation")
        if self.previous and (self.previous.started != obs.started
                              or self.previous.silent_since > obs.silent_since):
            raise ValueError("trial changed or silence clock reversed")

    def expire(self):
        if self.state not in (*ARMED_STATES, "blocked", "waiting") or elapsed() < self.deadline:
            return
        # No more clean completion, even if the route refuses or fails.
        # Only a positive observation can schedule another eligibility check.
        self.state = "expired"
        until = self.armed_at + RESERVATION_SECONDS
        try:
            begin = elapsed()
            if begin >= until:
                raise TimeoutError("recovery window closed")
            obs = self.route.observe(self.board, self.nonce)
            now = elapsed()
            self.check_observation(obs, begin, now, until)
            # Arming happens before writing the trial and requesting a reboot.
            # Count from independent evidence of the actual start or last reply.
            earliest = obs.silent_since + SILENCE_SECONDS
            if earliest >= until:
                raise TimeoutError("silence interval exceeds recovery window")
            if obs.checked_at < earliest:
                self.previous = obs
                self.deadline = earliest
                self.state = "waiting"
                return
            self.route.recover_if_pending(self.board, self.nonce, until)
        except Exception:
            logging.exception("recovery failed, no retry")

    def _ready_at(self):
        # Each call must revalidate the target and peer locks, board identity
        # and independent reset path for this specific reservation.
        begin = elapsed()
        ready = self.route.ready(self.board, self.nonce)
        now = elapsed()
        return now if ready is True and 0 <= now - begin < 10 else None

    def request(self, action, board, nonce):
        self.expire()
        if (board != self.board or not re.fullmatch("[0-9a-f]{16}", nonce)
                or self.nonce not in (None, nonce)):
            return None
        if action == "status":
            if self.state in ("expired", "waiting", "blocked"):
                return None
            if self.state not in ARMED_STATES:
                action = "idle"
        elif action == "arm600" and self.state == "idle":
            self.nonce = nonce
            self.state = "refused"
            self.armed_at = self._ready_at()
            if self.armed_at is None:
                return None
            self.deadline = self.armed_at + SILENCE_SECONDS
            self.state = "armed"
        elif (action, self.state) in (("prepare", "armed"), ("launch", "prepared")):
            # Consume the check even if ready() raises. A marker may already
            # exist, so keep the independent timer until cancel or expiry.
            self.state = "blocked"
            now = self._ready_at()
            if now is None or self.deadline - now <= MIN_REMAINING_SECONDS:
                return None
            self.state = "prepared" if action == "prepare" else "launched"
        elif action == "complete" and self.state == "launched":
            self.state = "completed"
        elif action == "cancel":
            # Also close an arm whose request was lost before delivery.
            self.nonce = nonce
            self.state = "cancelled"
        else:
            return None
        return f"{action} {board} {nonce}"


def serve(endpoint, reservation):
    """Run on the independent supervisor. Refuse to reuse even a stale socket."""
    parent = Path(endpoint).parent.stat()
    if parent.st_mode & 0o077 or parent.st_uid != os.getuid():
        raise ValueError("controller requires a private socket directory owned by this user")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        old_umask = os.umask(0o077)
        try:
            server.bind(str(endpoint))
        finally:
            os.umask(old_umask)
        server.listen()
        server.setblocking(False)
        while True:
            reservation.expire()
            if not select.select([server], [], [], 0.1)[0]:
                continue
            try:
                client, _ = server.accept()
            except (BlockingIOError, ConnectionAbortedError):
                continue
            with client:
                # A stuck or disconnected client must not stop the timer.
                client.settimeout(0.1)
                try:
                    raw = client.recv(129)
                    if len(raw) > 128:
                        continue
                    parts = raw.decode("ascii").split(" ")
                    if len(parts) == 3 and (reply := reservation.request(*parts)):
                        client.sendall(reply.encode("ascii"))
                except (OSError, UnicodeError):
                    continue
                except Exception:
                    logging.exception("controller refused request")


def exchange(endpoint, action, board, nonce):
    """For the fixed site wrapper used by lab.py. Propagate errors as nonzero exits."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(15)
        client.connect(str(endpoint))
        client.sendall(f"{action} {board} {nonce}".encode("ascii"))
        reply = client.recv(129)
        if not reply or len(reply) > 128:
            raise ValueError("controller refused request")
        return reply.decode("ascii")
