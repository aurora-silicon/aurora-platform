import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "power") not in sys.path:
    sys.path.insert(0, str(ROOT / "power"))

from aurora_qos.adapters.fallback import CgroupFallbackAdapter
from aurora_qos.adapters.gnome import GnomeAdapter, parse_gnome_windows
from aurora_qos.adapters.hyprland import HyprlandAdapter
from aurora_qos.adapters.kwin import (
    DBUS_HDR_DESTINATION,
    DBUS_HDR_ERROR_NAME,
    DBUS_HDR_INTERFACE,
    DBUS_HDR_MEMBER,
    DBUS_HDR_PATH,
    DBUS_HDR_REPLY_SERIAL,
    DBUS_HDR_SENDER,
    DBUS_HDR_SIGNATURE,
    DBUS_MSG_ERROR,
    DBUS_MSG_METHOD_CALL,
    DBUS_MSG_METHOD_RETURN,
    DBUS_MSG_SIGNAL,
    DbusKWinObserver,
    KWinAdapter,
    KWIN_BUS_NAME,
    KWIN_OBSERVER_BUS_NAME,
    KWIN_OBSERVER_IFACE,
    KWIN_OBSERVER_PATH,
    _marshal_string,
    pack_dbus_message,
    parse_kwin_payload,
    read_dbus_message,
    verify_kwin_script_path,
)
from aurora_qos.adapters.niri import NiriAdapter
from aurora_qos.adapters.sway import (
    IPC_EVENT_MASK,
    IPC_GET_TREE,
    IPC_SUBSCRIBE,
    SwayAdapter,
    _walk_sway_tree,
    pack_i3_ipc,
    recv_i3_ipc,
)
from aurora_qos.enforcer import TIER_FOCUSED, TIER_HIDDEN, TIER_NEUTRAL, classify_apps
from aurora_qos.pipewire import (
    AudioClient,
    IncrementalJsonStreamParser,
    PipeWireMonitor,
    PipeWireState,
    StreamParseError,
    _load_prctl,
    drop_privileges_and_bind_parent,
    make_drop_privs_preexec,
    resolve_audio_client,
)


def _write_fake_proc_uids(proc_root: Path, pid_to_uid: dict[int, int]) -> None:
    for pid, uid in pid_to_uid.items():
        pdir = proc_root / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(f"Name:\tapp\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="utf-8")


class HyprlandAdapterTests(unittest.TestCase):
    def test_hyprland_mock_sockets_visibility_and_events(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sock_dir = Path(tmp)
            cmd_path = sock_dir / ".socket.sock"
            evt_path = sock_dir / ".socket2.sock"

            clients_payload = [
                {
                    "address": "0x1",
                    "pid": 1001,
                    "class": "firefox",
                    "workspace": {"id": 1, "name": "1"},
                    "mapped": True,
                    "hidden": False,
                    "pinned": False,
                    "title": "Browser",
                },
                {
                    "address": "0x2",
                    "pid": 1002,
                    "class": "kitty",
                    "workspace": {"id": 2, "name": "2"},
                    "mapped": True,
                    "hidden": False,
                    "pinned": False,
                    "title": "Hidden Terminal",
                },
                {
                    "address": "0x3",
                    "pid": 1003,
                    "class": "mpv",
                    "workspace": {"id": 2, "name": "2"},
                    "mapped": True,
                    "hidden": False,
                    "pinned": True,
                    "title": "PiP",
                },
            ]
            active_payload = {"address": "0x1", "pid": 1001}
            monitors_payload = [{"id": 0, "activeWorkspace": {"id": 1, "name": "1"}, "specialWorkspace": {"id": 0}}]

            cmd_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cmd_srv.bind(str(cmd_path))
            cmd_srv.listen(8)
            evt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            evt_srv.bind(str(evt_path))
            evt_srv.listen(4)

            stop = threading.Event()
            evt_clients = []
            evt_connected = threading.Event()

            def serve_cmd():
                cmd_srv.settimeout(0.1)
                while not stop.is_set():
                    try:
                        conn, _ = cmd_srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        conn.settimeout(0.5)
                        try:
                            req = conn.recv(256).decode("utf-8")
                        except OSError:
                            continue
                        if req == "j/clients":
                            conn.sendall(json.dumps(clients_payload).encode("utf-8"))
                        elif req == "j/activewindow":
                            conn.sendall(json.dumps(active_payload).encode("utf-8"))
                        elif req == "j/monitors":
                            conn.sendall(json.dumps(monitors_payload).encode("utf-8"))

            def serve_evt():
                evt_srv.settimeout(0.1)
                while not stop.is_set():
                    try:
                        conn, _ = evt_srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    evt_clients.append(conn)
                    evt_connected.set()

            t1 = threading.Thread(target=serve_cmd, daemon=True)
            t2 = threading.Thread(target=serve_evt, daemon=True)
            t1.start()
            t2.start()

            try:
                fake_proc = sock_dir / "proc"
                uid = os.getuid()
                _write_fake_proc_uids(fake_proc, {1001: uid, 1002: uid, 1003: uid, 1004: 0})
                clients_payload.append({
                    "address": "0x4",
                    "pid": 1004,  # spoofed root PID -> must be rejected!
                    "class": "sshd",
                    "workspace": {"id": 2, "name": "2"},
                    "mapped": True,
                    "hidden": False,
                    "pinned": False,
                    "title": "Spoofed Root",
                })
                adapter = HyprlandAdapter(expected_uid=uid, socket_dir=str(sock_dir), proc_root=str(fake_proc))
                self.assertTrue(adapter.connect())
                self.assertEqual(adapter.compositor_pid, os.getpid())

                snap = adapter.snapshot()
                self.assertIsNotNone(snap)
                self.assertTrue(snap.has_visibility)
                self.assertEqual(snap.focused_pid, 1001)
                by_pid = {w.pid: w for w in snap.windows}
                self.assertNotIn(1004, by_pid)
                self.assertTrue(by_pid[1001].focused and by_pid[1001].visible)
                self.assertFalse(by_pid[1002].visible)
                self.assertTrue(by_pid[1003].pinned and by_pid[1003].visible)

                # Send focus change event over .socket2.sock, once the server thread has accepted it.
                self.assertTrue(evt_connected.wait(5.0))
                evt_clients[0].sendall(b"activewindowv2>>0x2\n")
                self.assertTrue(adapter.poll_events(timeout=0.5))
                adapter.close()
            finally:
                stop.set()
                for c in evt_clients:
                    c.close()
                cmd_srv.close()
                evt_srv.close()
                t1.join(timeout=1.0)
                t2.join(timeout=1.0)

    def test_hyprland_rejects_symlink_socket(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sock_dir = Path(tmp)
            real = sock_dir / "real.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(real))
            srv.listen(1)
            try:
                os.symlink(str(real), str(sock_dir / ".socket.sock"))
                os.symlink(str(real), str(sock_dir / ".socket2.sock"))
                adapter = HyprlandAdapter(expected_uid=os.getuid(), socket_dir=str(sock_dir))
                self.assertFalse(adapter.connect())
            finally:
                srv.close()

    def test_hyprland_closes_evt_sock_if_second_socket_connect_fails(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sock_dir = Path(tmp)
            evt_path = sock_dir / ".socket2.sock"
            evt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            evt_srv.bind(str(evt_path))
            evt_srv.listen(2)
            created_socks: list[socket.socket] = []

            from aurora_qos.adapters import hyprland as hypr_mod

            real_connect = hypr_mod.connect_verified_unix_socket

            def spy_connect(path, *args, **kwargs):
                s, pid = real_connect(path, *args, **kwargs)
                created_socks.append(s)
                return s, pid

            try:
                # Only .socket2.sock exists; .socket.sock is missing so 2nd connect fails!
                adapter = HyprlandAdapter(expected_uid=os.getuid(), socket_dir=str(sock_dir))
                with mock.patch.object(hypr_mod, "connect_verified_unix_socket", side_effect=spy_connect):
                    self.assertFalse(adapter.connect())
                self.assertEqual(len(created_socks), 1)
                self.assertEqual(created_socks[0].fileno(), -1)
            finally:
                evt_srv.close()


class SwayAdapterTests(unittest.TestCase):
    def test_sway_binary_i3_ipc(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sock_path = Path(tmp) / "sway-ipc.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(8)
            stop = threading.Event()
            event_conns = []

            tree_payload = {
                "type": "root",
                "nodes": [
                    {
                        "type": "output",
                        "nodes": [
                            {
                                "type": "workspace",
                                "name": "1",
                                "visible": True,
                                "focused": True,
                                "nodes": [
                                    {"id": 10, "type": "con", "pid": 2001, "app_id": "foot", "focused": True, "visible": True},
                                    {"id": 11, "type": "con", "pid": 2002, "window_properties": {"class": "XTerm"}, "focused": False, "visible": True},
                                ],
                                "floating_nodes": [],
                            },
                            {
                                "type": "workspace",
                                "name": "2",
                                "visible": False,
                                "focused": False,
                                "nodes": [
                                    {"id": 12, "type": "con", "pid": 2003, "app_id": "org.mozilla.firefox", "focused": False, "visible": False},
                                ],
                                "floating_nodes": [
                                    {"id": 13, "type": "floating_con", "pid": 2004, "app_id": "mpv", "focused": False, "sticky": True},
                                ],
                            },
                        ],
                    }
                ],
            }

            def serve():
                srv.settimeout(0.1)
                while not stop.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        msg_type, _payload = recv_i3_ipc(conn)
                    except Exception:
                        conn.close()
                        continue
                    if msg_type == IPC_SUBSCRIBE:
                        conn.sendall(pack_i3_ipc(IPC_SUBSCRIBE, b'{"success": true}'))
                        event_conns.append(conn)
                    elif msg_type == IPC_GET_TREE:
                        conn.sendall(pack_i3_ipc(IPC_GET_TREE, json.dumps(tree_payload).encode("utf-8")))
                        conn.close()
                    else:
                        conn.close()

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            try:
                fake_proc = Path(tmp) / "proc"
                uid = os.getuid()
                _write_fake_proc_uids(fake_proc, {2001: uid, 2002: uid, 2003: uid, 2004: uid})
                adapter = SwayAdapter(expected_uid=uid, socket_path=str(sock_path), proc_root=str(fake_proc))
                self.assertTrue(adapter.connect())
                snap = adapter.snapshot()
                self.assertIsNotNone(snap)
                self.assertTrue(snap.has_visibility)
                self.assertEqual(snap.focused_pid, 2001)
                by_pid = {w.pid: w for w in snap.windows}
                self.assertTrue(by_pid[2001].focused and by_pid[2001].visible)
                self.assertEqual(by_pid[2002].app_id, "xterm")
                self.assertTrue(by_pid[2002].visible and not by_pid[2002].focused)
                self.assertFalse(by_pid[2003].visible)
                self.assertTrue(by_pid[2004].pinned and by_pid[2004].visible)

                # Push binary i3-ipc window event.
                event_conns[0].sendall(pack_i3_ipc(IPC_EVENT_MASK | 3, b'{"change":"focus"}'))
                self.assertTrue(adapter.poll_events(timeout=0.5))
                adapter.close()
            finally:
                stop.set()
                for c in event_conns:
                    c.close()
                srv.close()
                th.join(timeout=1.0)

    def test_sway_deeply_nested_tree_does_not_hit_recursion_error(self):
        node: dict = {"type": "con", "pid": 2099, "app_id": "deep", "focused": False, "visible": True}
        for _ in range(150):
            node = {"type": "con", "nodes": [node]}
        out = []
        _walk_sway_tree(node, workspace_name="1", workspace_visible=True, out=out)
        self.assertEqual(out, [])


class NiriAdapterTests(unittest.TestCase):
    def test_niri_ndjson_protocol(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sock_path = Path(tmp) / "niri.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(8)
            stop = threading.Event()
            stream_conns = []

            def serve():
                srv.settimeout(0.1)
                while not stop.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    line = conn.recv(4096).decode("utf-8").strip()
                    if line == '"EventStream"':
                        conn.sendall(b'{"Ok":"Handled"}\n')
                        stream_conns.append(conn)
                    elif line == '"Windows"':
                        resp = {
                            "Ok": {
                                "Windows": [
                                    {"id": 1, "pid": 3001, "app_id": "Alacritty", "workspace_id": 10, "is_focused": True},
                                    {"id": 2, "pid": 3002, "app_id": "chromium", "workspace_id": 20, "is_focused": False},
                                ]
                            }
                        }
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        conn.close()
                    elif line == '"Workspaces"':
                        resp = {
                            "Ok": {
                                "Workspaces": [
                                    {"id": 10, "is_active": True, "is_focused": True},
                                    {"id": 20, "is_active": False, "is_focused": False},
                                ]
                            }
                        }
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        conn.close()
                    else:
                        conn.close()

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            try:
                fake_proc = Path(tmp) / "proc"
                uid = os.getuid()
                _write_fake_proc_uids(fake_proc, {3001: uid, 3002: uid})
                adapter = NiriAdapter(expected_uid=uid, socket_path=str(sock_path), proc_root=str(fake_proc))
                self.assertTrue(adapter.connect())
                snap = adapter.snapshot()
                self.assertIsNotNone(snap)
                self.assertTrue(snap.has_visibility)
                by_pid = {w.pid: w for w in snap.windows}
                self.assertTrue(by_pid[3001].focused and by_pid[3001].visible)
                self.assertEqual(by_pid[3001].app_id, "alacritty")
                self.assertFalse(by_pid[3002].visible)

                stream_conns[0].sendall(b'{"WindowFocusChanged":{"id":2}}\n')
                self.assertTrue(adapter.poll_events(timeout=0.5))
                adapter.close()
            finally:
                stop.set()
                for c in stream_conns:
                    c.close()
                srv.close()
                th.join(timeout=1.0)


class KWinGnomeFallbackTests(unittest.TestCase):
    def test_kwin_payload_parsing_and_script_verification(self):
        payload = json.dumps({
            "windows": [
                {"id": "w1", "pid": 4001, "app_id": "konsole", "focused": True, "visible": True, "pinned": False},
                {"id": "w2", "pid": 4002, "app_id": "firefox", "focused": False, "visible": False, "pinned": False},
            ]
        })
        snap = parse_kwin_payload(payload, compositor_pid=500)
        self.assertIsNotNone(snap)
        self.assertEqual(snap.adapter, "kwin")
        self.assertTrue(snap.has_visibility)
        self.assertEqual(snap.focused_pid, 4001)
        by_pid = {w.pid: w for w in snap.windows}
        self.assertTrue(by_pid[4001].focused)
        self.assertFalse(by_pid[4002].visible)

        with tempfile.TemporaryDirectory() as tmp:
            js = Path(tmp) / "observer.js"
            js.write_text("// ok\n", encoding="utf-8")
            os.chmod(js, 0o644)
            self.assertTrue(verify_kwin_script_path(str(js), require_root=False))
            os.chmod(js, 0o664)
            self.assertFalse(verify_kwin_script_path(str(js), require_root=False))

            # Symlink to untrusted location is rejected; symlink to trusted NixOS store prefix is accepted!
            nix_dir = Path(tmp) / "nix_store"
            nix_dir.mkdir()
            nix_js = nix_dir / "kwin-observer.js"
            nix_js.write_text("// nix\n", encoding="utf-8")
            os.chmod(nix_js, 0o444)
            link_path = Path(tmp) / "link.js"
            os.symlink(str(nix_js), link_path)
            # Default prefix is /nix/store/ -> rejected for temp path.
            self.assertFalse(verify_kwin_script_path(str(link_path), require_root=False))
            # Trusted prefix matching resolved path -> accepted!
            self.assertTrue(
                verify_kwin_script_path(
                    str(link_path),
                    require_root=False,
                    trusted_symlink_prefixes=(str(nix_dir.resolve()) + os.sep,),
                )
            )
            # Writable target behind trusted symlink -> rejected!
            os.chmod(nix_js, 0o664)
            self.assertFalse(
                verify_kwin_script_path(
                    str(link_path),
                    require_root=False,
                    trusted_symlink_prefixes=(str(nix_dir.resolve()) + os.sep,),
                )
            )

        js_src = (ROOT / "power" / "kwin" / "aurora-qos-observer.js").read_text(encoding="utf-8")
        self.assertIn("minimizedChanged", js_src)
        self.assertIn("desktopsChanged", js_src)

        # Deeply nested JSON returns None cleanly instead of RecursionError.
        self.assertIsNone(parse_kwin_payload("[" * 2000 + "]" * 2000))

    def test_kwin_pure_stdlib_dbus_observer_owns_name_and_validates_kwin_sender(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            bus_path = Path(tmp) / "bus"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(bus_path))
            srv.listen(2)

            kwin_owner = ":1.12"
            spoof_sender = ":1.99"
            replies_seen: list[dict] = []
            valid_payload = json.dumps({
                "windows": [
                    {"id": "w1", "pid": 4100, "app_id": "konsole", "focused": True, "visible": True},
                ]
            })
            spoof_payload = json.dumps({
                "windows": [
                    {"id": "w9", "pid": 9999, "app_id": "evil", "focused": True, "visible": True},
                ]
            })

            def mock_broker():
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(2.0)
                    # SASL EXTERNAL handshake (read byte-by-byte so pipelined D-Bus messages stay intact)
                    def read_line():
                        b = bytearray()
                        while not b.endswith(b"\r\n"):
                            ch = conn.recv(1)
                            assert ch
                            b.extend(ch)
                        return bytes(b)

                    auth = read_line()
                    assert auth.startswith(b"\x00AUTH EXTERNAL ")
                    conn.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
                    begin = read_line()
                    assert begin == b"BEGIN\r\n"

                    # Handle Hello, RequestName, AddMatch, GetNameOwner
                    for _ in range(4):
                        msg = read_dbus_message(conn)
                        member = msg["headers"].get(DBUS_HDR_MEMBER)
                        serial = msg["serial"]
                        body = bytearray()
                        if member == "Hello":
                            _marshal_string(body, ":1.50")
                            sig = "s"
                        elif member == "RequestName":
                            body.extend(struct.pack("<I", 1))
                            sig = "u"
                        elif member == "AddMatch":
                            sig = ""
                        elif member == "GetNameOwner":
                            _marshal_string(body, kwin_owner)
                            sig = "s"
                        else:
                            raise AssertionError(f"unexpected call {member}")
                        fields = [(DBUS_HDR_REPLY_SERIAL, "u", serial), (DBUS_HDR_DESTINATION, "s", ":1.50")]
                        if sig:
                            fields.append((DBUS_HDR_SIGNATURE, "g", sig))
                        conn.sendall(pack_dbus_message(DBUS_MSG_METHOD_RETURN, serial + 100, fields, body=bytes(body)))

                    # 1. Deliver spoofed Snapshot call from :1.99 -> must get AccessDenied ERROR!
                    b_spoof = bytearray()
                    _marshal_string(b_spoof, spoof_payload)
                    conn.sendall(
                        pack_dbus_message(
                            DBUS_MSG_METHOD_CALL,
                            501,
                            [
                                (DBUS_HDR_PATH, "o", KWIN_OBSERVER_PATH),
                                (DBUS_HDR_INTERFACE, "s", KWIN_OBSERVER_IFACE),
                                (DBUS_HDR_MEMBER, "s", "Snapshot"),
                                (DBUS_HDR_DESTINATION, "s", ":1.50"),
                                (DBUS_HDR_SENDER, "s", spoof_sender),
                                (DBUS_HDR_SIGNATURE, "g", "s"),
                            ],
                            body=bytes(b_spoof),
                        )
                    )
                    replies_seen.append(read_dbus_message(conn))

                    # 2. Deliver authentic Snapshot call from org.kde.KWin (:1.12) -> must get METHOD_RETURN!
                    b_valid = bytearray()
                    _marshal_string(b_valid, valid_payload)
                    conn.sendall(
                        pack_dbus_message(
                            DBUS_MSG_METHOD_CALL,
                            502,
                            [
                                (DBUS_HDR_PATH, "o", KWIN_OBSERVER_PATH),
                                (DBUS_HDR_INTERFACE, "s", KWIN_OBSERVER_IFACE),
                                (DBUS_HDR_MEMBER, "s", "Snapshot"),
                                (DBUS_HDR_DESTINATION, "s", ":1.50"),
                                (DBUS_HDR_SENDER, "s", kwin_owner),
                                (DBUS_HDR_SIGNATURE, "g", "s"),
                            ],
                            body=bytes(b_valid),
                        )
                    )
                    replies_seen.append(read_dbus_message(conn))

            th = threading.Thread(target=mock_broker, daemon=True)
            th.start()
            try:
                obs = DbusKWinObserver(str(bus_path), uid=os.getuid(), timeout=2.0)
                self.assertTrue(obs.connect())
                self.assertEqual(obs.unique_name, ":1.50")
                self.assertEqual(obs.kwin_owner, kwin_owner)

                # First message is spoofed -> ignored (returns None).
                self.assertIsNone(obs.recv_once())
                # Second message is from real org.kde.KWin -> accepted!
                got = obs.recv_once()
                self.assertEqual(got, valid_payload)
                obs.close()
            finally:
                th.join(timeout=2.0)
                srv.close()

            self.assertEqual(len(replies_seen), 2)
            self.assertEqual(replies_seen[0]["type"], DBUS_MSG_ERROR)
            self.assertEqual(replies_seen[0]["headers"].get(DBUS_HDR_ERROR_NAME), "org.freedesktop.DBus.Error.AccessDenied")
            self.assertEqual(replies_seen[1]["type"], DBUS_MSG_METHOD_RETURN)
            self.assertEqual(replies_seen[1]["headers"].get(DBUS_HDR_REPLY_SERIAL), 502)

    def test_kwin_observer_rejects_spoofed_name_owner_changed_and_handles_name_lost(self):
        obs = DbusKWinObserver("/tmp/unused-bus")
        obs.kwin_owner = ":1.12"

        # 1. Spoofed unicast NameOwnerChanged from a non-bus peer (:1.99) MUST be ignored!
        spoof_noc_body = bytearray()
        _marshal_string(spoof_noc_body, KWIN_BUS_NAME)
        _marshal_string(spoof_noc_body, ":1.12")
        _marshal_string(spoof_noc_body, ":1.99")
        obs.handle_message({
            "type": DBUS_MSG_SIGNAL,
            "flags": 0,
            "serial": 1,
            "endian": "<",
            "headers": {
                DBUS_HDR_SENDER: ":1.99",
                DBUS_HDR_INTERFACE: "org.freedesktop.DBus",
                DBUS_HDR_MEMBER: "NameOwnerChanged",
            },
            "body": bytes(spoof_noc_body),
        })
        self.assertEqual(obs.kwin_owner, ":1.12")

        # Subsequent Snapshot from :1.99 is STILL rejected!
        snap_body = bytearray()
        _marshal_string(snap_body, '{"windows":[]}')
        self.assertIsNone(
            obs.handle_message({
                "type": DBUS_MSG_METHOD_CALL,
                "flags": 0x01,  # NO_REPLY_EXPECTED
                "serial": 2,
                "endian": "<",
                "headers": {
                    DBUS_HDR_SENDER: ":1.99",
                    DBUS_HDR_PATH: KWIN_OBSERVER_PATH,
                    DBUS_HDR_INTERFACE: KWIN_OBSERVER_IFACE,
                    DBUS_HDR_MEMBER: "Snapshot",
                    DBUS_HDR_SIGNATURE: "s",
                },
                "body": bytes(snap_body),
            })
        )

        # 2. Authentic NameOwnerChanged from org.freedesktop.DBus updates kwin_owner.
        real_noc_body = bytearray()
        _marshal_string(real_noc_body, KWIN_BUS_NAME)
        _marshal_string(real_noc_body, ":1.12")
        _marshal_string(real_noc_body, ":1.44")
        obs.handle_message({
            "type": DBUS_MSG_SIGNAL,
            "flags": 0,
            "serial": 3,
            "endian": "<",
            "headers": {
                DBUS_HDR_SENDER: "org.freedesktop.DBus",
                DBUS_HDR_INTERFACE: "org.freedesktop.DBus",
                DBUS_HDR_MEMBER: "NameOwnerChanged",
            },
            "body": bytes(real_noc_body),
        })
        self.assertEqual(obs.kwin_owner, ":1.44")

        # 3. Spoofed NameLost from non-bus peer is ignored.
        nl_body = bytearray()
        _marshal_string(nl_body, KWIN_OBSERVER_BUS_NAME)
        obs.handle_message({
            "type": DBUS_MSG_SIGNAL,
            "flags": 0,
            "serial": 4,
            "endian": "<",
            "headers": {
                DBUS_HDR_SENDER: ":1.99",
                DBUS_HDR_INTERFACE: "org.freedesktop.DBus",
                DBUS_HDR_MEMBER: "NameLost",
            },
            "body": bytes(nl_body),
        })
        self.assertFalse(obs.name_lost)

        # 4. Authentic NameLost from org.freedesktop.DBus closes observer and raises ConnectionError.
        with self.assertRaises(ConnectionError):
            obs.handle_message({
                "type": DBUS_MSG_SIGNAL,
                "flags": 0,
                "serial": 5,
                "endian": "<",
                "headers": {
                    DBUS_HDR_SENDER: "org.freedesktop.DBus",
                    DBUS_HDR_INTERFACE: "org.freedesktop.DBus",
                    DBUS_HDR_MEMBER: "NameLost",
                },
                "body": bytes(nl_body),
            })
        self.assertTrue(obs.name_lost)

    def test_kwin_cold_start_grace_prevents_reconnect_loop_when_snapshot_delayed(self):
        from aurora_qos.config import QosConfig
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor, PowerState

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            js = base / "observer.js"
            js.write_text("// ok\n", encoding="utf-8")
            os.chmod(js, 0o644)
            fake_proc = base / "proc"
            uid = os.getuid()
            _write_fake_proc_uids(fake_proc, {4200: uid})

            now = [100.0]
            r_fd, w_fd = os.pipe()
            os.write(w_fd, b'{"ready": true, "kwin_owner": ":1.12"}\n')
            load_calls = [0]

            def fake_run(cmd, **_kwargs):
                if "loadScript" in cmd:
                    load_calls[0] += 1
                    return subprocess.CompletedProcess(cmd, 0, stdout="i 7\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            class FakeProc:
                def __init__(self, rfd):
                    self.stdout = os.fdopen(rfd, "rb", buffering=0)
                    self._dead = False

                def poll(self):
                    return 0 if self._dead else None

                def terminate(self):
                    self._dead = True

                def wait(self, timeout=None):
                    return 0

            adapter = KWinAdapter(
                uid,
                os.getgid(),
                str(base),
                script_path=str(js),
                require_root_script=False,
                proc_root=str(fake_proc),
                startup_grace=3.0,
                clock=lambda: now[0],
                run_fn=fake_run,
                popen_fn=lambda *a, **kw: FakeProc(r_fd),
            )
            self.assertTrue(adapter.connect())
            self.assertEqual(load_calls[0], 1)
            self.assertTrue(adapter.is_waiting_for_initial_snapshot())

            selected = [0]

            def fake_select(_cfg, _sess):
                selected[0] += 1
                return adapter

            session = UserSession(uid=uid, gid=os.getgid(), runtime_dir=str(base), app_slice_dir=None, background_slice_dir=None)
            daemon = QosDaemon(
                QosConfig(compositor_rt="off"),
                state_path=str(base / "state.json"),
                status_path=str(base / "status.json"),
                cpu_root=str(base / "no-cpu"),
                proc_root=str(fake_proc),
                cgroup_root=str(base / "cg"),
                power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
                session_discoverer=lambda: session,
                adapter_selector=fake_select,
                persist_state=False,
                clock=lambda: now[0],
            )
            try:
                # 0.5 s after connect (> old 0.2 s wait, < 3.0 s grace): MUST stay connected without closing/reloading!
                now[0] = 100.5
                self.assertFalse(daemon.step())
                self.assertIs(daemon.adapter, adapter)
                self.assertEqual(selected[0], 1)
                self.assertEqual(load_calls[0], 1)

                # Delayed initial snapshot arrives at +0.8 s -> processed cleanly on next step!
                snap_payload = json.dumps({
                    "windows": [{"id": "w1", "pid": 4200, "app_id": "konsole", "focused": True, "visible": True}]
                })
                os.write(w_fd, (json.dumps({"snapshot": snap_payload}) + "\n").encode("utf-8"))
                now[0] = 100.8
                self.assertTrue(daemon.step())
                self.assertFalse(adapter.is_waiting_for_initial_snapshot())
                self.assertEqual(selected[0], 1)
            finally:
                try:
                    os.close(w_fd)
                except OSError:
                    pass
                daemon.shutdown()

    def test_kwin_graceful_fallback_when_scripting_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            js = Path(tmp) / "observer.js"
            js.write_text("// ok\n", encoding="utf-8")
            os.chmod(js, 0o644)

            def fake_run(cmd, **_kwargs):
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="ServiceUnknown")

            class FakeProc:
                def __init__(self):
                    self.r, self.w = os.pipe()
                    os.write(self.w, b'{"ready": true, "kwin_owner": ":1.12"}\n')
                    self.stdout = os.fdopen(self.r, "rb", buffering=0)

                def poll(self):
                    return None

                def terminate(self):
                    os.close(self.w)

                def wait(self, timeout=None):
                    return 0

            adapter = KWinAdapter(
                os.getuid(),
                os.getgid(),
                tmp,
                script_path=str(js),
                require_root_script=False,
                run_fn=fake_run,
                popen_fn=lambda *a, **kw: FakeProc(),
            )
            self.assertFalse(adapter.connect())

    def test_gnome_observer_then_introspect_is_hidden_poll_interval_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_proc = Path(tmp) / "proc"
            uid = os.getuid()
            _write_fake_proc_uids(fake_proc, {5001: uid, 5002: uid, 5003: 0})

            # 1. Observer unavailable, Introspect succeeds (uses GNOME Shell's "is-hidden" key).
            calls = []
            now = [100.0]
            introspect_reply = json.dumps({
                "type": "a{ta{sv}}",
                "data": [
                    {
                        "100": {
                            "pid": {"type": "u", "data": 5001},
                            "wm-class": {"type": "s", "data": "org.gnome.Ptyxis"},
                            "has-focus": {"type": "b", "data": True},
                            "is-hidden": {"type": "b", "data": False},
                        },
                        "101": {
                            "pid": {"type": "u", "data": 5002},
                            "wm-class": {"type": "s", "data": "firefox"},
                            "has-focus": {"type": "b", "data": False},
                            "is-hidden": {"type": "b", "data": True},
                        },
                        "102": {
                            "pid": {"type": "u", "data": 5003},  # spoofed root PID -> rejected!
                            "wm-class": {"type": "s", "data": "sshd"},
                            "has-focus": {"type": "b", "data": False},
                            "is-hidden": {"type": "b", "data": True},
                        },
                    }
                ],
            })

            def run_introspect(cmd, **_kwargs):
                calls.append(cmd)
                if "org.aurorasilicon.QosObserver1" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="ServiceUnknown")
                return subprocess.CompletedProcess(cmd, 0, stdout=introspect_reply, stderr="")

            r_fd, w_fd = os.pipe()

            class FakeMonitor:
                def __init__(self, rfd):
                    self.stdout = os.fdopen(rfd, "rb", buffering=0)
                    self._dead = False

                def poll(self):
                    return 0 if self._dead else None

                def terminate(self):
                    self._dead = True

                def wait(self, timeout=None):
                    return 0

            adapter = GnomeAdapter(
                uid,
                os.getgid(),
                "/tmp",
                proc_root=str(fake_proc),
                poll_interval=2.0,
                clock=lambda: now[0],
                run_fn=run_introspect,
                popen_fn=lambda *a, **kw: FakeMonitor(r_fd),
            )
            self.assertTrue(adapter.connect())
            self.assertEqual(len(calls), 2)

            # Within 2.0 s idle interval without WindowsChanged signal -> cached snapshot, zero extra busctl forks!
            now[0] = 100.5
            snap = adapter.snapshot()
            self.assertEqual(len(calls), 2)
            self.assertIsNotNone(snap)
            self.assertTrue(snap.has_visibility)
            by_pid = {w.pid: w for w in snap.windows}
            self.assertNotIn(5003, by_pid)
            self.assertTrue(by_pid[5001].focused and by_pid[5001].visible)
            self.assertFalse(by_pid[5002].visible)

            # WindowsChanged signal triggers immediate refresh even within < 2.0 s!
            os.write(w_fd, b'{"member":"WindowsChanged"}\n')
            now[0] = 100.8
            adapter.snapshot()
            self.assertEqual(len(calls), 3)

            # Advancing >= 2.0 s also triggers refresh.
            now[0] = 103.0
            adapter.snapshot()
            self.assertEqual(len(calls), 4)
            os.close(w_fd)
            adapter.close()

            # Legacy "hidden" fallback still works too.
            legacy = parse_gnome_windows({"1": {"pid": 5002, "hidden": True}}, expected_uid=uid, proc_root=str(fake_proc))
            self.assertIsNotNone(legacy)
            self.assertFalse(legacy.windows[0].visible)

            # 2. Both return AccessDenied -> silent graceful fallback (connect() == False).
            def run_denied(cmd, **_kwargs):
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="AccessDenied")

            denied_adapter = GnomeAdapter(uid, os.getgid(), "/tmp", proc_root=str(fake_proc), run_fn=run_denied, popen_fn=None)
            self.assertFalse(denied_adapter.connect())

    def test_gnome_poll_events_caps_bytes_and_iterations(self):
        uid = os.getuid()
        r_fd, w_fd = os.pipe()

        class FakeMonitor:
            def __init__(self, rfd):
                self.stdout = os.fdopen(rfd, "rb", buffering=0)
                self._dead = False

            def poll(self):
                return 0 if self._dead else None

            def terminate(self):
                self._dead = True

            def wait(self, timeout=None):
                return 0

        try:
            adapter = GnomeAdapter(
                uid,
                os.getgid(),
                "/tmp",
                max_poll_bytes=256,
                max_poll_iters=3,
                run_fn=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout='{"windows":[]}', stderr=""),
                popen_fn=lambda *a, **kw: FakeMonitor(r_fd),
            )
            self.assertTrue(adapter.connect())
            read_calls = [0]

            def endless_read(_fd, size):
                read_calls[0] += 1
                return b"x" * min(size, 64)

            with mock.patch("aurora_qos.adapters.gnome.os.read", side_effect=endless_read):
                self.assertTrue(adapter.poll_events(timeout=0.0))
            self.assertEqual(read_calls[0], 3)
            adapter.close()
        finally:
            try:
                os.close(w_fd)
            except OSError:
                pass

    def test_cgroup_fallback_has_visibility_false_and_never_demotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            app_slice = Path(tmp) / "app.slice"
            scope_busy = app_slice / "app-browser.scope"
            scope_idle = app_slice / "app-editor.scope"
            scope_busy.mkdir(parents=True)
            scope_idle.mkdir(parents=True)
            (scope_busy / "cpu.stat").write_text("usage_usec 100000\n", encoding="utf-8")
            (scope_idle / "cpu.stat").write_text("usage_usec 100000\n", encoding="utf-8")

            adapter = CgroupFallbackAdapter(
                app_slice_dir=str(app_slice),
                burst_usec_threshold=50_000,
                input_active_fn=lambda: True,
                gpu_active_fn=lambda cg: cg == str(scope_busy),
            )
            self.assertFalse(adapter.has_visibility)
            self.assertTrue(adapter.connect())

            # First snapshot establishes baseline.
            snap1 = adapter.snapshot()
            self.assertFalse(snap1.has_visibility)
            self.assertEqual(snap1.active_cgroups, ())

            # Busy scope burns 120 ms CPU, idle scope burns 0.
            (scope_busy / "cpu.stat").write_text("usage_usec 220000\n", encoding="utf-8")
            snap2 = adapter.snapshot()
            self.assertFalse(snap2.has_visibility)
            self.assertEqual(snap2.active_cgroups, (str(scope_busy),))

            # Classify with fallback snapshot: busy scope is Tier 1, NEVER any Tier 3.
            cls = classify_apps(
                snap2,
                pid_to_cgroup={6001: str(scope_busy), 6002: str(scope_idle)},
                cgroup_to_pids={str(scope_busy): [6001], str(scope_idle): [6002]},
                tier0_check=lambda _p: False,
            )
            self.assertEqual(cls.pid_tiers[6001], TIER_FOCUSED)
            self.assertNotIn(TIER_HIDDEN, cls.pid_tiers.values())
            self.assertNotIn(TIER_HIDDEN, cls.cgroup_tiers.values())


class PipeWireTests(unittest.TestCase):
    def test_incremental_json_parser_utf8_and_guards(self):
        parser = IncrementalJsonStreamParser(max_bytes=128)
        msg = json.dumps([{"id": 1, "name": "café"}], ensure_ascii=False).encode("utf-8")
        # Split right in the middle of a multi-byte UTF-8 sequence.
        idx = msg.index("é".encode("utf-8")) + 1
        self.assertEqual(parser.feed(msg[:idx]), [])
        docs = parser.feed(msg[idx:] + b"\n" + msg)
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0][0]["name"], "café")

        # Garbage leading token raises StreamParseError.
        with self.assertRaises(StreamParseError):
            parser.feed(b"NOT_JSON")
        parser.reset()

        # Exceeding max_bytes raises StreamParseError.
        with self.assertRaises(StreamParseError):
            parser.feed(b'["' + b"a" * 200)
        parser.reset()

        # Deeply nested JSON raises StreamParseError instead of RecursionError.
        big_parser = IncrementalJsonStreamParser(max_bytes=65536)
        with self.assertRaises(StreamParseError):
            big_parser.feed(b"[" * 500 + b"]" * 500)

    def test_pipewire_sec_pid_flatpak_resolution_and_removal(self):
        st = PipeWireState()
        st.apply_dump([
            {
                "id": 10,
                "type": "PipeWire:Interface:Client",
                "info": {
                    "props": {
                        "application.process.id": 2,  # sandbox PID inside Flatpak
                        "pipewire.sec.pid": 8888,     # real host PID
                    }
                },
            },
            {
                "id": 20,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "running",
                    "props": {
                        "media.class": "Stream/Output/Audio",
                        "client.id": 10,
                        "application.process.id": 2,
                    },
                },
            },
            {
                "id": 21,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "suspended",
                    "props": {
                        "media.class": "Stream/Output/Audio",
                        "application.process.id": 9999,
                    },
                },
            },
        ])
        self.assertEqual(st.active_audio_clients(), {AudioClient(8888)})

        # Object removal clears active PID.
        st.apply_dump([{"id": 20, "info": None}])
        self.assertEqual(st.active_audio_clients(), set())

    def test_pulseaudio_client_is_not_taken_for_pipewire_pulse(self):
        def stream(node_id, props):
            return [
                {
                    "id": node_id + 1,
                    "type": "PipeWire:Interface:Client",
                    "info": {
                        "props": {"client.api": "pipewire-pulse", "pipewire.sec.pid": 500, **props}
                    },
                },
                {
                    "id": node_id,
                    "type": "PipeWire:Interface:Node",
                    "info": {
                        "state": "running",
                        "props": {
                            "media.class": "Stream/Output/Audio",
                            "client.id": node_id + 1,
                            "client.api": "pipewire-pulse",
                            **props,
                        },
                    },
                },
            ]

        st = PipeWireState()
        st.apply_dump(
            stream(10, {"application.process.id": 4000, "application.process.binary": "browser"})
            + stream(20, {"application.process.id": 2, "application.process.binary": "player"})
            + stream(30, {})
        )
        host = AudioClient(4000, reported=True, binary="browser", connection=11)
        sandboxed = AudioClient(2, reported=True, binary="player", connection=21)
        self.assertEqual(st.active_audio_clients(), {host, sandboxed})

        # What the stream does not say, or not as a number, the client does.
        for on_stream in (
            {"application.process.id": 4000},
            {"application.process.id": "", "application.process.binary": "browser"},
            {"application.process.id": "?"},
        ):
            with self.subTest(on_stream=on_stream):
                split = PipeWireState()
                split.apply_dump(
                    stream(10, {"application.process.id": 4000, "application.process.binary": "browser"})
                )
                node_props = split.nodes[10]["props"]
                del node_props["application.process.id"], node_props["application.process.binary"]
                node_props.update(on_stream)
                self.assertEqual(split.active_audio_clients(), {host})

        with tempfile.TemporaryDirectory() as td:
            proc = Path(td)

            def process(pid, program, ns_pids, uid=1000):
                (proc / str(pid)).mkdir()
                (proc / str(pid) / "exe").symlink_to(f"/app/bin/{program}")
                (proc / str(pid) / "status").write_text(
                    f"Name:\t{program}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
                    f"NSpid:\t{ns_pids}\n",
                    encoding="utf-8",
                )

            process(2, "kthreadd", "2", uid=0)
            process(500, "pipewire", "500")
            process(4000, "browser", "4000")
            process(5000, "bwrap", "5000\t1")
            process(5001, "player", "5001\t2")
            process(6001, "editor", "6001\t2")
            process(7001, "player", "7001\t2", uid=1001)

            def resolve(client):
                return resolve_audio_client(client, 1000, proc_root=str(proc))

            self.assertEqual(resolve(host), {4000})
            self.assertEqual(resolve(sandboxed), {5001})
            # Without a matching program every candidate of the user is kept.
            self.assertEqual(resolve(AudioClient(2, reported=True)), {5001, 6001})
            # A host process that calls itself differently is still found.
            self.assertEqual(resolve(AudioClient(4000, reported=True, binary="x")), {4000})
            self.assertEqual(resolve(AudioClient(9, reported=True, binary="x")), frozenset())
            # A program that ended or cannot be read has no name. That is no match for a missing one.
            process(8001, "gone", "8001\t2")
            (proc / "8001" / "exe").unlink()
            self.assertEqual(resolve(AudioClient(2, reported=True)), {5001, 6001, 8001})
            self.assertEqual(resolve(AudioClient(2, reported=True, binary="x")), {5001, 6001, 8001})
            self.assertEqual(resolve(sandboxed), {5001})
            # The same number on the host does not hide the one in the sandbox.
            process(9001, "player", "9001\t4000")
            self.assertEqual(resolve(host), {4000})
            self.assertEqual(resolve(AudioClient(4000, reported=True, binary="player")), {9001})
            self.assertEqual(resolve(AudioClient(4000, reported=True)), {4000, 9001})
            # An update replaced the file while the program was running.
            process(9002, "old (deleted)", "9002\t3")
            process(9003, "other", "9003\t3")
            for binary in ("old", "old (deleted)"):
                self.assertEqual(resolve(AudioClient(3, reported=True, binary=binary)), {9002})
            # A number that PipeWire itself determined is only checked for its owner.
            self.assertEqual(resolve(AudioClient(500)), {500})
            self.assertEqual(resolve(AudioClient(7001)), frozenset())

    def test_second_sandbox_with_the_same_number_and_name(self):
        def dump(node_id, client_id, serial, state="running"):
            client = {"client.api": "pipewire-pulse", "object.serial": serial}
            node = {
                "media.class": "Stream/Output/Audio",
                "client.id": client_id,
                "client.api": "pipewire-pulse",
                "application.process.id": 2,
                "application.process.binary": "player",
            }
            return [
                {"id": client_id, "type": "PipeWire:Interface:Client", "info": {"props": client}},
                {"id": node_id, "type": "PipeWire:Interface:Node", "info": {"state": state, "props": node}},
            ]

        with tempfile.TemporaryDirectory() as td:
            proc = Path(td)

            def process(pid):
                (proc / str(pid)).mkdir()
                (proc / str(pid) / "exe").symlink_to("/app/bin/player")
                (proc / str(pid) / "status").write_text(
                    f"Name:\tplayer\nUid:\t1000\t1000\t1000\t1000\nNSpid:\t{pid}\t2\n", encoding="utf-8"
                )

            mon = PipeWireMonitor(1000, 1000, "/tmp", proc_root=str(proc))
            process(5001)
            mon._state.apply_dump(dump(10, 11, 100))
            self.assertEqual(mon._resolve_active_pids(), {5001})
            process(6001)
            mon._state.apply_dump(dump(20, 21, 200))
            self.assertEqual(mon._resolve_active_pids(), {5001, 6001})
            # The number of the connection is used again at once, the serial is not.
            process(7001)
            mon._state.apply_dump([{"id": 20, "info": None}, {"id": 21, "info": None}])
            mon._state.apply_dump(dump(20, 21, 300))
            self.assertEqual(mon._resolve_active_pids(), {5001, 6001, 7001})
            # What plays already is not searched for again.
            with mock.patch("aurora_qos.pipewire.resolve_audio_client", side_effect=AssertionError):
                mon._state.apply_dump(dump(20, 21, 300))
                self.assertEqual(mon._resolve_active_pids(), {5001, 6001, 7001})

    def test_audio_client_is_looked_up_once_per_stream(self):
        looked_up = []

        def resolve(client, _uid, _proc_root):
            looked_up.append(client.pid)
            return frozenset({client.pid} if client.pid == 4000 else ())

        def dump(state, *pids):
            return [
                {
                    "id": pid,
                    "type": "PipeWire:Interface:Node",
                    "info": {
                        "state": state,
                        "props": {
                            "media.class": "Stream/Output/Audio",
                            "client.api": "pipewire-pulse",
                            "application.process.id": pid,
                        },
                    },
                }
                for pid in pids
            ]

        mon = PipeWireMonitor(1000, 1000, "/tmp")
        with mock.patch("aurora_qos.pipewire.resolve_audio_client", resolve):
            for _ in range(3):
                mon._state.apply_dump(dump("running", 4000, 9))
                self.assertEqual(mon._resolve_active_pids(), {4000})
            # Process 9 does not exist. That is not searched for again at every event.
            self.assertEqual(sorted(looked_up), [9, 4000])
            mon._state.apply_dump(dump("suspended", 9))
            self.assertEqual(mon._resolve_active_pids(), {4000})
            mon._state.apply_dump(dump("running", 9))
            self.assertEqual(mon._resolve_active_pids(), {4000})
            self.assertEqual(sorted(looked_up), [9, 9, 4000])

            # A new connection starts from nothing: the numbers can belong to other processes now.
            popen = mock.Mock()
            popen.return_value.stdout.fileno.return_value = -1
            mon._popen = popen
            self.assertTrue(mon.start())
            mon._state.apply_dump(dump("running", 4000))
            self.assertEqual(mon._resolve_active_pids(), {4000})
            self.assertEqual(sorted(looked_up), [9, 9, 4000, 4000])

    def test_privilege_drop_order(self):
        order = []
        orig_geteuid = os.geteuid
        try:
            os.geteuid = lambda: 0
            drop_privileges_and_bind_parent(
                1000,
                1000,
                parent_pid=1234,
                setgroups_fn=lambda g: order.append(("setgroups", g)),
                setresgid_fn=lambda r, e, s: order.append(("setresgid", r, e, s)),
                setresuid_fn=lambda r, e, s: order.append(("setresuid", r, e, s)),
                prctl_fn=lambda opt, arg, *_: (order.append(("prctl", opt, arg)), 0)[1],
                getppid_fn=lambda: (order.append(("getppid",)), 1234)[1],
                exit_fn=lambda code: order.append(("exit", code)),
            )
        finally:
            os.geteuid = orig_geteuid
        self.assertEqual(
            [item[0] for item in order],
            ["setgroups", "setresgid", "setresuid", "prctl", "getppid"],
        )

    def test_pipewire_eof_grace_period_and_uid_filtering(self):
        now = [100.0]
        r_fd, w_fd = os.pipe()

        class FakeProc:
            def __init__(self, rfd):
                self.stdout = os.fdopen(rfd, "rb", buffering=0)
                self._dead = False

            def poll(self):
                return 0 if self._dead else None

            def terminate(self):
                self._dead = True

            def wait(self, timeout=None):
                return 0

        with tempfile.TemporaryDirectory() as tmp:
            fake_proc = Path(tmp) / "proc"
            uid = os.getuid()
            _write_fake_proc_uids(fake_proc, {7777: uid, 7778: 0, 7779: uid + 1})

            mon = PipeWireMonitor(
                uid,
                os.getgid(),
                "/tmp",
                proc_root=str(fake_proc),
                eof_grace_seconds=5.0,
                clock=lambda: now[0],
                popen_fn=lambda *a, **kw: FakeProc(r_fd),
            )
            self.assertTrue(mon.start(now=now[0]))
            dump = json.dumps([
                {
                    "id": 50,
                    "type": "PipeWire:Interface:Node",
                    "info": {
                        "state": "running",
                        "props": {"media.class": "Stream/Output/Audio", "pipewire.sec.pid": 7777},
                    },
                },
                {
                    "id": 51,
                    "type": "PipeWire:Interface:Node",
                    "info": {
                        "state": "running",
                        "props": {"media.class": "Stream/Output/Audio", "pipewire.sec.pid": 7778},
                    },
                },
                {
                    "id": 52,
                    "type": "PipeWire:Interface:Node",
                    "info": {
                        "state": "running",
                        "props": {"media.class": "Stream/Output/Audio", "pipewire.sec.pid": 7779},
                    },
                },
            ]).encode("utf-8")
            os.write(w_fd, dump + b"\n")
            self.assertTrue(mon.poll_read(now=now[0]))
            # Only session-owned PID 7777 is accepted; root (7778) and other UID (7779) are rejected!
            self.assertEqual(mon.active_pids(now=now[0]), frozenset({7777}))

            # Close writer -> EOF triggers 5 s grace.
            os.close(w_fd)
            mon.poll_read(now=101.0)
            # Still preserved at +3 s (within 5 s grace).
            self.assertEqual(mon.active_pids(now=104.0), frozenset({7777}))
            # Cleared after > 5 s grace.
            self.assertEqual(mon.active_pids(now=106.5), frozenset())
            mon.close()

    def test_pipewire_poll_read_caps_and_bounded_state_tables(self):
        # 1. PipeWireState strictly bounds clients and nodes tables.
        st = PipeWireState(max_entries=16)
        st.apply_dump([
            {"id": i, "type": "PipeWire:Interface:Client", "info": {"props": {"pipewire.sec.pid": 1000 + i}}}
            for i in range(1, 51)
        ])
        st.apply_dump([
            {
                "id": 100 + i,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "running",
                    "props": {"media.class": "Stream/Output/Audio", "client.id": i},
                },
            }
            for i in range(1, 51)
        ])
        self.assertLessEqual(len(st.clients), 16)
        self.assertLessEqual(len(st.nodes), 16)
        # Most recent client/node (50 -> pid 1050) is retained and active!
        self.assertIn(AudioClient(1050), st.active_audio_clients())

        # 2. PipeWireMonitor.poll_read() caps iterations/bytes even under an endless JSON stream!
        r_fd, w_fd = os.pipe()

        class FakeProc:
            def __init__(self, rfd):
                self.stdout = os.fdopen(rfd, "rb", buffering=0)
                self._dead = False

            def poll(self):
                return 0 if self._dead else None

            def terminate(self):
                self._dead = True

            def wait(self, timeout=None):
                return 0

        try:
            mon = PipeWireMonitor(
                os.getuid(),
                os.getgid(),
                "/tmp",
                max_poll_bytes=512,
                max_poll_iters=4,
                popen_fn=lambda *a, **kw: FakeProc(r_fd),
            )
            self.assertTrue(mon.start(now=1.0))
            reads = [0]

            def endless_json_read(_fd, size):
                reads[0] += 1
                return b"[]\n" * min(10, max(1, size // 3))

            with mock.patch("aurora_qos.pipewire.os.read", side_effect=endless_json_read):
                mon.poll_read(now=1.0)
            self.assertLessEqual(reads[0], 4)
            mon.close()
        finally:
            try:
                os.close(w_fd)
            except OSError:
                pass

    def test_prctl_cached_before_fork_no_find_library_and_rejects_uid_zero(self):
        src = (ROOT / "power" / "aurora_qos" / "pipewire.py").read_text(encoding="utf-8")
        self.assertNotIn("find_library", src)

        fn1 = _load_prctl()
        fn2 = _load_prctl()
        self.assertIs(fn1, fn2)

        # make_drop_privs_preexec pre-loads prctl in parent; ctypes.CDLL is never called in child!
        preexec = make_drop_privs_preexec(1000, 1000, parent_pid=os.getppid())
        with mock.patch("aurora_qos.pipewire.ctypes.CDLL", side_effect=AssertionError("CDLL after fork!")):
            # Calling preexec as non-root exercises prctl_fn directly without dropping UID.
            if os.geteuid() != 0:
                preexec()

        # Dropping from root to uid <= 0 MUST raise ValueError in both helpers!
        with mock.patch("aurora_qos.pipewire.os.geteuid", return_value=0):
            with self.assertRaises(ValueError):
                make_drop_privs_preexec(0, 0)
            with self.assertRaises(ValueError):
                drop_privileges_and_bind_parent(0, 0, parent_pid=1234, prctl_fn=lambda *_: 0)
            with self.assertRaises(ValueError):
                drop_privileges_and_bind_parent(-1, 1000, parent_pid=1234, prctl_fn=lambda *_: 0)

    def test_niri_connect_preserves_trailing_events_after_ack(self):
        import time
        from aurora_qos.adapters.niri import NiriAdapter

        with tempfile.TemporaryDirectory() as td:
            sock_path = os.path.join(td, "niri.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sock_path)
            srv.listen(4)

            def serve_once():
                conn, _ = srv.accept()
                try:
                    _ = conn.recv(4096)
                    # Send EventStream ACK and an immediate first event in one write().
                    conn.sendall(
                        b'{"Ok":"Handled"}\n{"WindowFocusChanged":{"id":42}}\n'
                    )
                    time.sleep(0.2)
                finally:
                    conn.close()

            t = threading.Thread(target=serve_once, daemon=True)
            t.start()
            adapter = NiriAdapter(socket_path=sock_path, expected_uid=os.getuid(), timeout=1.0)
            try:
                self.assertTrue(adapter.connect())
                self.assertIn(b"WindowFocusChanged", bytes(adapter._evt_buf))
                self.assertTrue(adapter.poll_events(timeout=0.0))
            finally:
                adapter.close()
                t.join(timeout=2.0)
                srv.close()


if __name__ == "__main__":
    unittest.main()
