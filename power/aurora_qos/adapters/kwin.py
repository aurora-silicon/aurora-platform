# SPDX-License-Identifier: MIT
"""KWin 6 compositor adapter with pure-stdlib AF_UNIX D-Bus observer.

Runs a dropped-privilege pure-stdlib D-Bus name-owner helper that authenticates
with EXTERNAL SASL, owns `org.aurorasilicon.QosObserver`, resolves the unique
bus owner of `org.kde.KWin`, validates every incoming `Snapshot` METHOD_CALL's
sender against `org.kde.KWin`'s unique bus name, replies with METHOD_RETURN (or
AccessDenied ERROR to spoofed callers), and streams verified snapshots to the
daemon over stdout.
"""

from __future__ import annotations

import errno
import json
import os
import select
import socket
import stat
import struct
import subprocess
import sys
import time
from typing import Any, Callable

from ..pipewire import make_drop_privs_preexec
from ..state import is_pid_owned_by_uid
from .base import CompositorAdapter, DesktopSnapshot, WindowInfo

DEFAULT_KWIN_OBSERVER_SCRIPT = "/usr/share/aurora/qos/kwin-observer.js"
KWIN_SCRIPT_PLUGIN_NAME = "aurora-qos-observer"
KWIN_OBSERVER_BUS_NAME = "org.aurorasilicon.QosObserver"
KWIN_OBSERVER_PATH = "/Observer"
KWIN_OBSERVER_IFACE = "org.aurorasilicon.QosObserver"
KWIN_BUS_NAME = "org.kde.KWin"

# D-Bus wire protocol constants (freedesktop D-Bus specification)
DBUS_MSG_METHOD_CALL = 1
DBUS_MSG_METHOD_RETURN = 2
DBUS_MSG_ERROR = 3
DBUS_MSG_SIGNAL = 4

DBUS_FLAG_NO_REPLY_EXPECTED = 0x01

DBUS_HDR_PATH = 1
DBUS_HDR_INTERFACE = 2
DBUS_HDR_MEMBER = 3
DBUS_HDR_ERROR_NAME = 4
DBUS_HDR_REPLY_SERIAL = 5
DBUS_HDR_DESTINATION = 6
DBUS_HDR_SENDER = 7
DBUS_HDR_SIGNATURE = 8
DBUS_HDR_UNIX_FDS = 9

DBUS_NAME_FLAG_ALLOW_REPLACEMENT = 0x01
DBUS_NAME_FLAG_REPLACE_EXISTING = 0x02
DBUS_NAME_FLAG_DO_NOT_QUEUE = 0x04

DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER = 1
DBUS_REQUEST_NAME_REPLY_ALREADY_OWNER = 4

MAX_DBUS_BODY = 4 * 1024 * 1024
MAX_DBUS_FIELDS = 65536
KWIN_STARTUP_GRACE_SECONDS = 3.0
MAX_POLL_READ_ITERS = 32
MAX_POLL_READ_BYTES = 1024 * 1024
TRUSTED_KWIN_SYMLINK_PREFIXES = ("/nix/store/",)


def _align(offset: int, boundary: int) -> int:
    rem = offset % boundary
    return 0 if rem == 0 else boundary - rem


def _pad(buf: bytearray, boundary: int) -> None:
    p = _align(len(buf), boundary)
    if p:
        buf.extend(b"\x00" * p)


def _marshal_string(buf: bytearray, value: str) -> None:
    _pad(buf, 4)
    raw = value.encode("utf-8")
    buf.extend(struct.pack("<I", len(raw)))
    buf.extend(raw)
    buf.append(0)


def _marshal_signature(buf: bytearray, sig: str) -> None:
    raw = sig.encode("ascii")
    buf.append(len(raw))
    buf.extend(raw)
    buf.append(0)


def _marshal_header_field(buf: bytearray, code: int, sig: str, value: Any) -> None:
    _pad(buf, 8)
    buf.append(code)
    _marshal_signature(buf, sig)
    if sig in ("s", "o"):
        _marshal_string(buf, str(value))
    elif sig == "g":
        _marshal_signature(buf, str(value))
    elif sig == "u":
        _pad(buf, 4)
        buf.extend(struct.pack("<I", int(value)))
    else:
        raise ValueError(f"unsupported D-Bus header signature: {sig!r}")


def pack_dbus_message(
    msg_type: int,
    serial: int,
    fields: list[tuple[int, str, Any]],
    body: bytes = b"",
    flags: int = 0,
) -> bytes:
    """Serialize a little-endian D-Bus wire message."""
    hdr_fields = bytearray()
    for code, sig, val in fields:
        _marshal_header_field(hdr_fields, code, sig, val)
    hdr = bytearray(
        struct.pack(
            "<BBBBIII",
            ord("l"),
            msg_type,
            flags,
            1,
            len(body),
            serial,
            len(hdr_fields),
        )
    )
    hdr.extend(hdr_fields)
    _pad(hdr, 8)
    hdr.extend(body)
    return bytes(hdr)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("unexpected EOF on D-Bus socket")
        buf.extend(chunk)
    return bytes(buf)


def _decode_body_strings(body: bytes, endian: str, count: int) -> list[str]:
    pos = 0
    out: list[str] = []
    for _ in range(count):
        pos += _align(pos, 4)
        if pos + 4 > len(body):
            raise ValueError("truncated D-Bus string length")
        slen = struct.unpack_from(endian + "I", body, pos)[0]
        pos += 4
        if pos + slen + 1 > len(body):
            raise ValueError("truncated D-Bus string payload")
        out.append(body[pos : pos + slen].decode("utf-8", errors="replace"))
        pos += slen + 1
    return out


def _decode_body_uint32(body: bytes, endian: str) -> int:
    if len(body) < 4:
        raise ValueError("truncated D-Bus uint32 body")
    return int(struct.unpack_from(endian + "I", body, 0)[0])


def read_dbus_message(sock: socket.socket) -> dict[str, Any]:
    """Read and decode a single D-Bus wire message from sock."""
    fixed = _recv_exact(sock, 16)
    endian_byte = fixed[0]
    if endian_byte == ord("l"):
        endian = "<"
    elif endian_byte == ord("B"):
        endian = ">"
    else:
        raise ValueError(f"invalid D-Bus endianness byte: {endian_byte!r}")

    msg_type, flags, version, body_len, serial, fields_len = struct.unpack(endian + "BBBIII", fixed[1:16])
    if version != 1:
        raise ValueError(f"unsupported D-Bus protocol version: {version}")
    if fields_len > MAX_DBUS_FIELDS or body_len > MAX_DBUS_BODY:
        raise ValueError(f"D-Bus message exceeds limits (fields={fields_len}, body={body_len})")

    header_pad = _align(16 + fields_len, 8)
    rest = _recv_exact(sock, fields_len + header_pad + body_len)
    fields_data = rest[:fields_len]
    body = rest[fields_len + header_pad :]

    headers: dict[int, Any] = {}
    pos = 0
    while pos < fields_len:
        pos += _align(pos, 8)
        if pos >= fields_len:
            break
        code = fields_data[pos]
        pos += 1
        if pos >= fields_len:
            break
        sig_len = fields_data[pos]
        pos += 1
        if pos + sig_len + 1 > fields_len:
            break
        sig = fields_data[pos : pos + sig_len].decode("ascii", errors="replace")
        pos += sig_len + 1

        if sig in ("s", "o"):
            pos += _align(pos, 4)
            if pos + 4 > fields_len:
                break
            slen = struct.unpack_from(endian + "I", fields_data, pos)[0]
            pos += 4
            if pos + slen + 1 > fields_len:
                break
            val: Any = fields_data[pos : pos + slen].decode("utf-8", errors="replace")
            pos += slen + 1
        elif sig == "g":
            if pos >= fields_len:
                break
            glen = fields_data[pos]
            pos += 1
            if pos + glen + 1 > fields_len:
                break
            val = fields_data[pos : pos + glen].decode("ascii", errors="replace")
            pos += glen + 1
        elif sig in ("u", "b"):
            pos += _align(pos, 4)
            if pos + 4 > fields_len:
                break
            val = int(struct.unpack_from(endian + "I", fields_data, pos)[0])
            pos += 4
        elif sig == "i":
            pos += _align(pos, 4)
            if pos + 4 > fields_len:
                break
            val = int(struct.unpack_from(endian + "i", fields_data, pos)[0])
            pos += 4
        elif sig == "y":
            if pos >= fields_len:
                break
            val = fields_data[pos]
            pos += 1
        elif sig in ("q", "n"):
            pos += _align(pos, 2)
            if pos + 2 > fields_len:
                break
            fmt = "H" if sig == "q" else "h"
            val = int(struct.unpack_from(endian + fmt, fields_data, pos)[0])
            pos += 2
        elif sig in ("t", "x", "d"):
            pos += _align(pos, 8)
            if pos + 8 > fields_len:
                break
            fmt = {"t": "Q", "x": "q", "d": "d"}[sig]
            val = struct.unpack_from(endian + fmt, fields_data, pos)[0]
            pos += 8
        else:
            break
        headers[code] = val

    return {
        "type": msg_type,
        "flags": flags,
        "serial": serial,
        "endian": endian,
        "headers": headers,
        "body": body,
    }


def _read_sasl_line(sock: socket.socket) -> bytes:
    buf = bytearray()
    while len(buf) < 4096:
        b = sock.recv(1)
        if not b:
            raise ConnectionError("EOF during D-Bus SASL handshake")
        buf.extend(b)
        if buf.endswith(b"\r\n"):
            return bytes(buf[:-2])
    raise ValueError("D-Bus SASL line too long")


class DbusKWinObserver:
    """Zero-dependency pure-stdlib AF_UNIX D-Bus name-owner for KWin snapshots."""

    def __init__(
        self,
        bus_path: str,
        *,
        uid: int | None = None,
        timeout: float = 3.0,
    ):
        self.bus_path = bus_path
        self.uid = os.geteuid() if uid is None else uid
        self._timeout = timeout
        self._sock: socket.socket | None = None
        self._serial: int = 0
        self.unique_name: str | None = None
        self.kwin_owner: str | None = None
        self.name_lost: bool = False

    def _next_serial(self) -> int:
        self._serial += 1
        return self._serial

    def _send_method_call(
        self,
        dest: str,
        path: str,
        iface: str,
        member: str,
        sig: str = "",
        body: bytes = b"",
    ) -> dict[str, Any]:
        assert self._sock is not None
        serial = self._next_serial()
        fields: list[tuple[int, str, Any]] = [
            (DBUS_HDR_PATH, "o", path),
            (DBUS_HDR_INTERFACE, "s", iface),
            (DBUS_HDR_MEMBER, "s", member),
            (DBUS_HDR_DESTINATION, "s", dest),
        ]
        if sig:
            fields.append((DBUS_HDR_SIGNATURE, "g", sig))
        self._sock.sendall(pack_dbus_message(DBUS_MSG_METHOD_CALL, serial, fields, body=body))

        while True:
            msg = read_dbus_message(self._sock)
            if msg["type"] in (DBUS_MSG_METHOD_RETURN, DBUS_MSG_ERROR):
                if msg["headers"].get(DBUS_HDR_REPLY_SERIAL) == serial:
                    return msg
            else:
                # Handle interleaved signals (e.g. NameAcquired / NameOwnerChanged) cleanly.
                self.handle_message(msg)

    def _send_reply(self, reply_serial: int, destination: str | None) -> None:
        if self._sock is None:
            return
        fields: list[tuple[int, str, Any]] = [(DBUS_HDR_REPLY_SERIAL, "u", reply_serial)]
        if destination:
            fields.append((DBUS_HDR_DESTINATION, "s", destination))
        self._sock.sendall(
            pack_dbus_message(DBUS_MSG_METHOD_RETURN, self._next_serial(), fields)
        )

    def _send_error(self, reply_serial: int, destination: str | None, error_name: str) -> None:
        if self._sock is None:
            return
        fields: list[tuple[int, str, Any]] = [
            (DBUS_HDR_ERROR_NAME, "s", error_name),
            (DBUS_HDR_REPLY_SERIAL, "u", reply_serial),
        ]
        if destination:
            fields.append((DBUS_HDR_DESTINATION, "s", destination))
        self._sock.sendall(
            pack_dbus_message(DBUS_MSG_ERROR, self._next_serial(), fields)
        )

    def connect(self) -> bool:
        self.close()
        self.name_lost = False
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self._timeout)
        try:
            sock.connect(self.bus_path)
            uid_hex = str(self.uid).encode("ascii").hex().encode("ascii")
            sock.sendall(b"\x00AUTH EXTERNAL " + uid_hex + b"\r\n")
            resp = _read_sasl_line(sock)
            if not resp.startswith(b"OK "):
                sock.close()
                return False
            sock.sendall(b"BEGIN\r\n")
            self._sock = sock

            # 1. Hello -> acquire unique bus name.
            hello = self._send_method_call(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "Hello",
            )
            if hello["type"] != DBUS_MSG_METHOD_RETURN:
                self.close()
                return False
            self.unique_name = _decode_body_strings(hello["body"], hello["endian"], 1)[0]

            # 2. RequestName("org.aurorasilicon.QosObserver") so KWin callDBus never gets ServiceUnknown.
            req_body = bytearray()
            _marshal_string(req_body, KWIN_OBSERVER_BUS_NAME)
            _pad(req_body, 4)
            req_body.extend(
                struct.pack(
                    "<I",
                    DBUS_NAME_FLAG_ALLOW_REPLACEMENT
                    | DBUS_NAME_FLAG_REPLACE_EXISTING
                    | DBUS_NAME_FLAG_DO_NOT_QUEUE,
                )
            )
            req_reply = self._send_method_call(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "RequestName",
                sig="su",
                body=bytes(req_body),
            )
            if req_reply["type"] != DBUS_MSG_METHOD_RETURN:
                self.close()
                return False
            rc = _decode_body_uint32(req_reply["body"], req_reply["endian"])
            if rc not in (DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER, DBUS_REQUEST_NAME_REPLY_ALREADY_OWNER):
                self.close()
                return False

            # 3. Watch NameOwnerChanged for org.kde.KWin so restarts update kwin_owner dynamically.
            rule = (
                "type='signal',sender='org.freedesktop.DBus',"
                "interface='org.freedesktop.DBus',member='NameOwnerChanged',"
                f"arg0='{KWIN_BUS_NAME}'"
            )
            match_body = bytearray()
            _marshal_string(match_body, rule)
            self._send_method_call(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "AddMatch",
                sig="s",
                body=bytes(match_body),
            )

            # 4. GetNameOwner("org.kde.KWin") to strictly validate incoming Snapshot senders.
            owner_body = bytearray()
            _marshal_string(owner_body, KWIN_BUS_NAME)
            owner_reply = self._send_method_call(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "GetNameOwner",
                sig="s",
                body=bytes(owner_body),
            )
            if owner_reply["type"] == DBUS_MSG_METHOD_RETURN:
                self.kwin_owner = _decode_body_strings(owner_reply["body"], owner_reply["endian"], 1)[0]
            else:
                self.kwin_owner = None

            sock.settimeout(None)
            return True
        except (OSError, ValueError):
            self.close()
            return False

    def handle_message(self, msg: dict[str, Any]) -> str | None:
        """Process one decoded D-Bus message; return Snapshot payload if sender == kwin_owner."""
        headers = msg["headers"]
        mtype = msg["type"]

        if (
            mtype == DBUS_MSG_SIGNAL
            and headers.get(DBUS_HDR_SENDER) == "org.freedesktop.DBus"
            and headers.get(DBUS_HDR_INTERFACE) == "org.freedesktop.DBus"
        ):
            member = headers.get(DBUS_HDR_MEMBER)
            if member == "NameOwnerChanged":
                try:
                    name, _old_owner, new_owner = _decode_body_strings(msg["body"], msg["endian"], 3)
                except ValueError:
                    return None
                if name == KWIN_BUS_NAME:
                    self.kwin_owner = new_owner or None
                return None
            if member == "NameLost":
                try:
                    (lost_name,) = _decode_body_strings(msg["body"], msg["endian"], 1)
                except ValueError:
                    return None
                if lost_name == KWIN_OBSERVER_BUS_NAME:
                    self.name_lost = True
                    self.close()
                    raise ConnectionError(f"lost D-Bus name {KWIN_OBSERVER_BUS_NAME}")
                return None

        if mtype != DBUS_MSG_METHOD_CALL:
            return None

        sender = headers.get(DBUS_HDR_SENDER)
        iface = headers.get(DBUS_HDR_INTERFACE, "")
        member = headers.get(DBUS_HDR_MEMBER, "")
        path = headers.get(DBUS_HDR_PATH, "")
        no_reply = bool(msg["flags"] & DBUS_FLAG_NO_REPLY_EXPECTED)

        if iface == KWIN_OBSERVER_IFACE and member == "Snapshot" and path == KWIN_OBSERVER_PATH:
            if not self.kwin_owner or sender != self.kwin_owner:
                if not no_reply:
                    self._send_error(
                        msg["serial"],
                        sender,
                        "org.freedesktop.DBus.Error.AccessDenied",
                    )
                return None
            if headers.get(DBUS_HDR_SIGNATURE) != "s":
                if not no_reply:
                    self._send_error(
                        msg["serial"],
                        sender,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                    )
                return None
            try:
                payload = _decode_body_strings(msg["body"], msg["endian"], 1)[0]
            except ValueError:
                if not no_reply:
                    self._send_error(
                        msg["serial"],
                        sender,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                    )
                return None
            if not no_reply:
                self._send_reply(msg["serial"], sender)
            return payload

        if iface == "org.freedesktop.DBus.Peer" and member == "Ping":
            if not no_reply:
                self._send_reply(msg["serial"], sender)
            return None

        if not no_reply:
            self._send_error(
                msg["serial"],
                sender,
                "org.freedesktop.DBus.Error.UnknownMethod",
            )
        return None

    def recv_once(self) -> str | None:
        if self._sock is None:
            raise ConnectionError("D-Bus observer is not connected")
        msg = read_dbus_message(self._sock)
        return self.handle_message(msg)

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self.unique_name = None
        self.kwin_owner = None


def run_dbus_observer(bus_path: str) -> int:
    """Subprocess entrypoint: own org.aurorasilicon.QosObserver and stream verified KWin snapshots."""
    obs = DbusKWinObserver(bus_path)
    if not obs.connect():
        return 1
    try:
        sys.stdout.write(json.dumps({"ready": True, "kwin_owner": obs.kwin_owner}) + "\n")
        sys.stdout.flush()
        while True:
            payload = obs.recv_once()
            if payload is not None:
                sys.stdout.write(json.dumps({"snapshot": payload}) + "\n")
                sys.stdout.flush()
    except (OSError, ValueError, KeyboardInterrupt):
        return 0
    finally:
        obs.close()


def verify_kwin_script_path(
    path: str,
    require_root: bool = True,
    *,
    trusted_symlink_prefixes: tuple[str, ...] = TRUSTED_KWIN_SYMLINK_PREFIXES,
) -> bool:
    """Verify the static KWin observer JS is a regular non-writable file (or NixOS /nix/store symlink)."""
    try:
        st_link = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISREG(st_link.st_mode):
        if require_root and st_link.st_uid != 0:
            return False
        if st_link.st_mode & 0o022:
            return False
        return True
    if stat.S_ISLNK(st_link.st_mode):
        if require_root and st_link.st_uid != 0:
            return False
        resolved = os.path.realpath(path)
        if not any(resolved.startswith(prefix) for prefix in trusted_symlink_prefixes):
            return False
        try:
            st_target = os.stat(resolved)
            st_followed = os.stat(path)
        except OSError:
            return False
        if not stat.S_ISREG(st_target.st_mode):
            return False
        if require_root and st_target.st_uid != 0:
            return False
        if st_target.st_mode & 0o022:
            return False
        if (st_target.st_dev, st_target.st_ino) != (st_followed.st_dev, st_followed.st_ino):
            return False
        return True
    return False


def parse_kwin_payload(
    payload: str | dict,
    compositor_pid: int | None = None,
    *,
    expected_uid: int | None = None,
    proc_root: str = "/proc",
) -> DesktopSnapshot | None:
    """Parse JSON snapshot payload emitted by aurora-qos-observer.js."""
    if isinstance(payload, str):
        try:
            data = json.loads(payload)
        except (ValueError, RecursionError):
            return None
    elif isinstance(payload, dict):
        data = payload
    else:
        return None

    if not isinstance(data, dict):
        return None
    raw_windows = data.get("windows")
    if not isinstance(raw_windows, list):
        return None

    windows: list[WindowInfo] = []
    focused_pid: int | None = None
    for item in raw_windows:
        if not isinstance(item, dict):
            continue
        pid = item.get("pid")
        if not isinstance(pid, int) or pid <= 0:
            continue
        if expected_uid is not None and not is_pid_owned_by_uid(pid, expected_uid, proc_root=proc_root):
            continue
        focused = bool(item.get("focused", False))
        if focused:
            focused_pid = pid
        pinned = bool(item.get("pinned", False))
        visible = focused or bool(item.get("visible", False))
        windows.append(
            WindowInfo(
                window_id=str(item.get("id", f"pid:{pid}")),
                pid=pid,
                app_id=str(item.get("app_id") or "").lower(),
                focused=focused,
                visible=visible,
                pinned=pinned,
                workspace=str(item.get("workspace", "")),
                title=str(item.get("title", "")),
            )
        )

    return DesktopSnapshot(
        adapter="kwin",
        compositor_pid=compositor_pid,
        compositor_name="kwin_wayland",
        windows=tuple(windows),
        has_visibility=True,
        focused_pid=focused_pid,
        timestamp=time.monotonic(),
    )


def _extract_observer_line(line: str) -> tuple[str, Any] | None:
    """Parse a JSON line emitted by the dropped-privilege D-Bus observer helper."""
    try:
        msg = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(msg, dict):
        return None
    if msg.get("ready") is True:
        return ("ready", msg.get("kwin_owner"))
    snap = msg.get("snapshot")
    if isinstance(snap, str):
        return ("snapshot", snap)
    return None


class KWinAdapter(CompositorAdapter):
    name = "kwin"
    has_visibility = True

    def __init__(
        self,
        uid: int,
        gid: int,
        runtime_dir: str,
        *,
        script_path: str = DEFAULT_KWIN_OBSERVER_SCRIPT,
        require_root_script: bool = True,
        compositor_pid: int | None = None,
        proc_root: str = "/proc",
        startup_grace: float = KWIN_STARTUP_GRACE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        run_fn=subprocess.run,
        popen_fn=subprocess.Popen,
    ):
        self.uid = uid
        self.gid = gid
        self.runtime_dir = runtime_dir
        self.script_path = script_path
        self._require_root_script = require_root_script
        self.compositor_pid = compositor_pid
        self.proc_root = proc_root
        self._startup_grace = max(0.0, float(startup_grace))
        self._clock = clock
        self._run = run_fn
        self._popen = popen_fn

        self._monitor_proc: subprocess.Popen | None = None
        self._buf: bytearray = bytearray()
        self._latest: DesktopSnapshot | None = None
        self._script_id: int | None = None
        self._observer_ready: bool = False
        self._connected_at: float = 0.0

    def _user_env(self) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin:/run/current-system/sw/bin",
            "XDG_RUNTIME_DIR": self.runtime_dir,
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={self.runtime_dir}/bus",
        }

    def _call_user_busctl(self, args: list[str], timeout: float = 3.0):
        return self._run(
            ["busctl", "--user", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=self._user_env(),
            preexec_fn=make_drop_privs_preexec(self.uid, self.gid),
        )

    def _observer_cmd(self) -> list[str]:
        pkg_parent = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
        bus_path = os.path.join(self.runtime_dir, "bus")
        code = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "from aurora_qos.adapters.kwin import run_dbus_observer; "
            "raise SystemExit(run_dbus_observer(sys.argv[2]))"
        )
        return [sys.executable, "-I", "-c", code, pkg_parent, bus_path]

    def _wait_observer_ready(self, timeout: float = 1.5) -> bool:
        deadline = time.monotonic() + timeout
        while not self._observer_ready:
            rem = deadline - time.monotonic()
            if rem <= 0 or self._monitor_proc is None:
                return self._observer_ready
            self.poll_events(timeout=min(rem, 0.1))
            if self._monitor_proc is None:
                return False
        return True

    def connect(self) -> bool:
        self.close()
        self.name_lost = False
        if not verify_kwin_script_path(self.script_path, require_root=self._require_root_script):
            return False

        # Start dropped-privilege pure-stdlib D-Bus name-owner BEFORE loading script so
        # org.aurorasilicon.QosObserver is owned before KWin emits its initial snapshot.
        try:
            proc = self._popen(
                self._observer_cmd(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=self._user_env(),
                close_fds=True,
                preexec_fn=make_drop_privs_preexec(self.uid, self.gid),
            )
        except OSError:
            return False

        if proc.stdout is None:
            proc.kill()
            proc.wait()
            return False

        try:
            os.set_blocking(proc.stdout.fileno(), False)
        except OSError:
            pass
        self._monitor_proc = proc
        self._observer_ready = False

        # Wait briefly for the helper to own org.aurorasilicon.QosObserver (if alive).
        if not self._wait_observer_ready(timeout=1.5):
            # If the helper exited immediately, abort cleanly.
            if self._monitor_proc is None or self._monitor_proc.poll() is not None:
                self.close()
                return False

        # Unload any stale instance, then load and run the static observer script.
        try:
            self._call_user_busctl(
                ["call", KWIN_BUS_NAME, "/Scripting", "org.kde.kwin.Scripting", "unloadScript", "s", KWIN_SCRIPT_PLUGIN_NAME]
            )
            res = self._call_user_busctl(
                [
                    "call",
                    KWIN_BUS_NAME,
                    "/Scripting",
                    "org.kde.kwin.Scripting",
                    "loadScript",
                    "ss",
                    self.script_path,
                    KWIN_SCRIPT_PLUGIN_NAME,
                ]
            )
        except (OSError, subprocess.TimeoutExpired):
            self.close()
            return False

        if res.returncode != 0:
            self.close()
            return False

        # Expected busctl reply: "i <script_id>"
        parts = (res.stdout or "").strip().split()
        if len(parts) < 2 or parts[0] != "i":
            self.close()
            return False
        try:
            script_id = int(parts[1])
        except ValueError:
            self.close()
            return False
        if script_id < 0:
            self.close()
            return False

        try:
            run_res = self._call_user_busctl(
                ["call", KWIN_BUS_NAME, f"/Scripting/Script{script_id}", "org.kde.kwin.Script", "run"]
            )
        except (OSError, subprocess.TimeoutExpired):
            self.close()
            return False

        if run_res.returncode != 0:
            self.close()
            return False

        self._script_id = script_id
        self._connected_at = self._clock()
        self.poll_events(timeout=min(0.2, self._startup_grace) if self._startup_grace > 0 else 0.0)
        return True

    def fileno(self) -> int | None:
        if self._monitor_proc is not None and self._monitor_proc.stdout is not None:
            return self._monitor_proc.stdout.fileno()
        return None

    def is_waiting_for_initial_snapshot(self) -> bool:
        """True while observer helper is alive and within cold-start grace awaiting first snapshot."""
        if self._monitor_proc is None or self._latest is not None:
            return False
        if self._monitor_proc.poll() is not None:
            return False
        return (self._clock() - self._connected_at) < self._startup_grace

    def poll_events(self, timeout: float = 0.0) -> bool:
        fd = self.fileno()
        if fd is None:
            return False
        if timeout > 0:
            try:
                rlist, _, _ = select.select([fd], [], [], timeout)
            except (InterruptedError, ValueError, OSError):
                rlist = []
            if not rlist:
                return False

        updated = False
        total_bytes = 0
        iters = 0
        while iters < MAX_POLL_READ_ITERS and total_bytes < MAX_POLL_READ_BYTES:
            iters += 1
            read_size = min(65536, MAX_POLL_READ_BYTES - total_bytes)
            try:
                chunk = os.read(fd, read_size)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                self.close()
                return False
            if not chunk:
                self.close()
                return False
            total_bytes += len(chunk)
            self._buf.extend(chunk)
            if len(self._buf) > MAX_DBUS_BODY:
                self._buf.clear()
                return False

        while b"\n" in self._buf:
            idx = self._buf.index(b"\n")
            line = bytes(self._buf[:idx]).decode("utf-8", errors="replace").strip()
            del self._buf[: idx + 1]
            if not line:
                continue
            parsed = _extract_observer_line(line)
            if parsed is None:
                continue
            kind, val = parsed
            if kind == "ready":
                self._observer_ready = True
            elif kind == "snapshot":
                snap = parse_kwin_payload(
                    val,
                    compositor_pid=self.compositor_pid,
                    expected_uid=self.uid,
                    proc_root=self.proc_root,
                )
                if snap is not None:
                    self._latest = snap
                    updated = True

        return updated

    def snapshot(self) -> DesktopSnapshot | None:
        if self._monitor_proc is None:
            return None
        self.poll_events(timeout=0.0)
        if self._monitor_proc is None or self._monitor_proc.poll() is not None:
            self.close()
            return None
        return self._latest

    def close(self) -> None:
        if self._script_id is not None:
            try:
                self._call_user_busctl(
                    [
                        "call",
                        KWIN_BUS_NAME,
                        "/Scripting",
                        "org.kde.kwin.Scripting",
                        "unloadScript",
                        "s",
                        KWIN_SCRIPT_PLUGIN_NAME,
                    ],
                    timeout=1.5,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
            self._script_id = None

        proc, self._monitor_proc = self._monitor_proc, None
        if proc is not None:
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except OSError:
                pass
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
        self._buf.clear()
        self._latest = None
        self._observer_ready = False
        self._connected_at = 0.0
