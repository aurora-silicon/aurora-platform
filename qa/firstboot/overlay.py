# SPDX-License-Identifier: MIT
"""Initramfs overlay cpio builder for non-invasive first-boot QA telemetry."""

from __future__ import annotations

from pathlib import Path
import os
import platform
import stat
import subprocess


def _pad4(n: int) -> bytes:
    rem = n % 4
    return b"\x00" * (4 - rem) if rem else b""


def build_newc_cpio(entries: list[tuple[str, bytes | str, int]]) -> bytes:
    """Build an uncompressed SVR4 newc cpio archive from (path, content_or_link, mode).

    If mode has S_IFLNK set, content_or_link is the symlink target string.
    If mode has S_IFDIR set, content_or_link is ignored.
    Otherwise mode is a regular file.
    """
    chunks: list[bytes] = []
    # Collect parent directories automatically in sorted order.
    seen_dirs: set[str] = set()
    normalized: list[tuple[str, bytes, int]] = []

    for raw_path, payload, mode in entries:
        rel = raw_path.lstrip("/")
        parts = rel.split("/")
        for depth in range(1, len(parts)):
            d = "/".join(parts[:depth])
            if d not in seen_dirs:
                seen_dirs.add(d)
                normalized.append((d, b"", stat.S_IFDIR | 0o755))
        if stat.S_ISDIR(mode):
            if rel not in seen_dirs:
                seen_dirs.add(rel)
                normalized.append((rel, b"", mode))
        else:
            data = payload.encode("utf-8") if isinstance(payload, str) else payload
            normalized.append((rel, data, mode))

    ino = 100
    for path_str, data, mode in normalized:
        ino += 1
        name_bytes = path_str.encode("utf-8") + b"\x00"
        nlink = 2 if stat.S_ISDIR(mode) else 1
        filesize = 0 if stat.S_ISDIR(mode) else len(data)
        header = (
            f"070701"
            f"{ino:08x}"
            f"{mode:08x}"
            f"{0:08x}"  # uid
            f"{0:08x}"  # gid
            f"{nlink:08x}"
            f"{0:08x}"  # mtime
            f"{filesize:08x}"
            f"{0:08x}"  # devmajor
            f"{0:08x}"  # devminor
            f"{0:08x}"  # rdevmajor
            f"{0:08x}"  # rdevminor
            f"{len(name_bytes):08x}"
            f"{0:08x}"  # check
        ).encode("ascii")
        chunks.append(header)
        chunks.append(name_bytes)
        chunks.append(_pad4(len(header) + len(name_bytes)))
        if filesize:
            chunks.append(data)
            chunks.append(_pad4(filesize))

    trailer_name = b"TRAILER!!!\x00"
    trailer = (
        "070701"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00000001"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        "00000000"
        f"{len(trailer_name):08x}"
        "00000000"
    ).encode("ascii")
    chunks.append(trailer)
    chunks.append(trailer_name)
    chunks.append(_pad4(len(trailer) + len(trailer_name)))
    return b"".join(chunks)


INITRD_ATTACH_SH = r'''#!/bin/sh
set -u
export PATH=/usr/lib/aurora-qa/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
for _nixbin in /nix/store/*-util-linux-*/bin /nix/store/*-kmod-*/bin; do
  [ -d "$_nixbin" ] && PATH="$PATH:$_nixbin"
done
export PATH

get_arg() {
  key="$1"
  for tok in $(cat /proc/cmdline); do
    case "$tok" in
      "${key}="*) printf '%s\n' "${tok#*=}"; return 0 ;;
    esac
  done
  return 1
}

fail_safe_reboot() {
  msg="$1"
  echo "aurora-qa-attach: FATAL: $msg (rebooting back to production OS)" > /dev/kmsg 2>/dev/null || true
  echo "aurora-qa-attach: FATAL: $msg" >&2
  if [ -n "${backing_dir:-}" ] && [ -d "$backing_dir" ]; then
    printf '%s\n' "$msg" > "$backing_dir/attach-error.log" 2>/dev/null || true
    sync 2>/dev/null || true
  fi
  umount /run/aurora-qa/backing 2>/dev/null || true
  sync 2>/dev/null || true
  echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
  echo b > /proc/sysrq-trigger 2>/dev/null || true
  sleep 10
  exit 1
}

backing_uuid=$(get_arg aurora.qa.backing_uuid) || exit 0
backing_path=$(get_arg aurora.qa.backing_path) || exit 0
backing_opts=$(get_arg aurora.qa.backing_opts || true)
ram_copy=$(get_arg aurora.qa.ram_copy || echo 0)
backing_dir=""

echo "aurora-qa-attach: mounting backing UUID=$backing_uuid path=$backing_path ram_copy=$ram_copy" >&2
for mod in loop btrfs ext4 vfat nls_cp437 nls_iso8859-1 mmc_block sdhci_pci; do
  modprobe "$mod" 2>/dev/null || true
done
if [ ! -d /sys/module/loop ]; then
  for k in /usr/lib/aurora-qa/modules/loop.ko /usr/lib/aurora-qa/modules/loop.ko.*; do
    [ -f "$k" ] || continue
    mkdir -p /run/aurora-qa
    case "$k" in
      *.zst) zstd -dc "$k" > /run/aurora-qa/loop.ko 2>/dev/null && insmod /run/aurora-qa/loop.ko max_part=15 2>/dev/null || true ;;
      *.xz)  xz -dc "$k" > /run/aurora-qa/loop.ko 2>/dev/null && insmod /run/aurora-qa/loop.ko max_part=15 2>/dev/null || true ;;
      *.gz)  gzip -dc "$k" > /run/aurora-qa/loop.ko 2>/dev/null && insmod /run/aurora-qa/loop.ko max_part=15 2>/dev/null || true ;;
      *)     insmod "$k" max_part=15 2>/dev/null || true ;;
    esac
    [ -d /sys/module/loop ] && break
  done
  udevadm settle --timeout=10 2>/dev/null || true
fi

udevadm settle --timeout=30 2>/dev/null || true
dev="/dev/disk/by-uuid/$backing_uuid"
i=0
while [ ! -b "$dev" ] && [ "$i" -lt 60 ]; do
  sleep 0.5
  i=$((i + 1))
done
if [ ! -b "$dev" ]; then
  fail_safe_reboot "backing device $dev did not appear"
fi

mkdir -p /run/aurora-qa/backing
if [ -n "$backing_opts" ]; then
  mount -o "rw,$backing_opts" "$dev" /run/aurora-qa/backing || fail_safe_reboot "mount $dev ($backing_opts) failed"
else
  mount -o rw "$dev" /run/aurora-qa/backing || fail_safe_reboot "mount $dev failed"
fi

img="/run/aurora-qa/backing/$backing_path"
backing_dir=$(dirname "$img")
if [ ! -f "$img" ]; then
  fail_safe_reboot "image $img missing"
fi

target_img="$img"
if [ "$ram_copy" = "1" ]; then
  mkdir -p /run/aurora-qa/ram
  mount -t tmpfs -o size=24G tmpfs /run/aurora-qa/ram || fail_safe_reboot "tmpfs mount failed"
  cp --sparse=always "$img" /run/aurora-qa/ram/disk.img || fail_safe_reboot "ram copy failed"
  target_img=/run/aurora-qa/ram/disk.img
  umount /run/aurora-qa/backing || true
  backing_dir=""
fi

loop_err=""
if ! loop=$(losetup --find --show --partscan --sector-size 4096 "$target_img" 2>/run/aurora-qa/losetup.err); then
  loop_err=$(tr '\n' ' ' < /run/aurora-qa/losetup.err 2>/dev/null || true)
  fail_safe_reboot "losetup --sector-size 4096 $target_img failed (which=$(command -v losetup || true), sysmod=$([ -d /sys/module/loop ] && echo yes || echo no)): $loop_err"
fi
echo "aurora-qa-attach: attached $target_img -> $loop" >&2
udevadm settle --timeout=30 2>/dev/null || true

esp_part="${loop}p1"
i=0
while [ ! -b "$esp_part" ] && [ "$i" -lt 40 ]; do
  sleep 0.25
  i=$((i + 1))
done
esp_partuuid=$(blkid -c /dev/null -s PARTUUID -o value "$esp_part" 2>/dev/null || true)
if [ -z "$esp_partuuid" ]; then
  fail_safe_reboot "failed to read PARTUUID of $esp_part"
fi
printf '%s\000' "$esp_partuuid" > /run/aurora-qa/esp-partuuid
printf '%s\n' "$loop" > /run/aurora-qa/loop-dev
echo "aurora-qa-attach: isolated aurora-initrd-root to $esp_part ($esp_partuuid)" >&2
'''


SILENCE_LUA = r'''-- Aurora first-boot QA: every output stays muted at 30 %, for every user.
cutils = require ("common-utils")
log = Log.open_topic ("s-aurora-qa")

local function mute (node, why)
  local n = tonumber (node.properties ["audio.channels"]) or 2
  for p in node:iterate_params ("Props") do
    local props = cutils.parseParam (p, "Props")
    if props and type (props.channelVolumes) == "table" and #props.channelVolumes > 0 then
      if why == "changed" and props.mute == true then
        return
      end
      n = #props.channelVolumes
    end
  end
  local vols = {}
  for i = 1, n do
    vols [i] = 0.027
  end
  node:set_param ("Props", Pod.Object {
    "Spa:Pod:Object:Param:Props", "Props",
    mute = true,
    channelVolumes = Pod.Array ({ "Spa:Float", table.unpack (vols) }),
  })
  log:warning (node, "aurora-qa: muted " .. tostring (node.properties ["node.name"]) .. " (" .. why .. ")")
end

SimpleEventHook {
  name = "node/aurora-qa-mute",
  after = { "node/restore-stream", "node/aurora-speaker-default" },
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "node-added" },
      Constraint { "media.class", "=", "Audio/Sink" },
    },
  },
  execute = function (event)
    mute (event:get_subject (), "added")
  end
}:register ()

SimpleEventHook {
  name = "node/aurora-qa-keep-muted",
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "node-params-changed" },
      Constraint { "event.subject.param-id", "=", "Props" },
      Constraint { "media.class", "=", "Audio/Sink" },
    },
  },
  execute = function (event)
    mute (event:get_subject (), "changed")
  end
}:register ()
'''

SILENCE_CONF = '''wireplumber.components = [
    {
        name = node/aurora-qa-mute.lua, type = script/lua,
        provides = hooks.aurora.qa-mute
        before = [ support.standard-event-source ]
    }
]
wireplumber.profiles = {
    main = { hooks.aurora.qa-mute = required }
}
'''

# Runs before the display manager, which does not start if this fails.
SILENCE_SH = r'''#!/bin/sh
set -eu
export PATH=/run/current-system/sw/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
q=/run/aurora-qa
store=/nix/store
# NixOS: programs read these files from the read-only store. Put an editable copy
# over a store directory until the next boot.
editable() {
  [ -d "$1" ] || return 0
  d=$(readlink -f "$1")
  case "$d" in "$store"/*) ;; *) return 0 ;; esac
  c=$q/store/$(printf %s "$d" | cksum | cut -d' ' -f1)
  mkdir -p "$c"
  cp -a "$d/." "$c/"
  chmod -R u+w "$c"
  mount --bind "$c" "$d"
}
schemas=/usr/share/glib-2.0/schemas
scripts=/usr/share/wireplumber/scripts/node
sounds=/usr/share/sounds
if [ -d "$store" ]; then
  mkdir -p "$q/bin" "$q/no-sounds"
  for f in "$store"/*-python3-3*/bin/python3; do ln -sf "$f" "$q/bin/python3"; done
  PATH=$q/bin:$PATH
  scripts=$(echo "$store"/*-wireplumber-*/share/wireplumber/scripts/node)
  schemas=$(echo "$store"/*-gnome-gsettings-overrides/share/gsettings-schemas/*/glib-2.0/schemas)
  sounds=
  chmod 000 "$q/no-sounds"
  for d in "$store"/*/share/sounds; do
    [ ! -d "$d" ] || [ -L "$d" ] || mount --bind "$q/no-sounds" "$d"
  done
  for d in /etc/pipewire /etc/pipewire/pipewire.conf.d $scripts; do editable "$d"; done
  if [ -d "$schemas" ]; then
    export NIX_GSETTINGS_OVERRIDES_DIR="$schemas"
    editable "$schemas"
  fi
fi
command -v python3 >/dev/null
command -v pw-dump >/dev/null
mkdir -p /etc/wireplumber/wireplumber.conf.d $scripts
# No network speakers: a mistake there would play in somebody's room.
mkdir -p /etc/pipewire/pipewire.conf.d
printf 'context.properties = {\n    module.raop = false\n}\n' > /etc/pipewire/pipewire.conf.d/90-aurora-qa-raop-off.conf
chmod -R u=rwX,go=rX /etc/pipewire
cp "$q/silence.conf" /etc/wireplumber/wireplumber.conf.d/99-zz-aurora-qa-mute.conf
for d in $scripts; do
  cp "$q/silence.lua" "$d/aurora-qa-mute.lua"
  chmod 644 "$d/aurora-qa-mute.lua"
done
# GNOME's event sounds, off as the schema default: distros name their dconf databases differently.
if [ -e "$schemas/org.gnome.desktop.sound.gschema.xml" ]; then
  printf '[org.gnome.desktop.sound]\nevent-sounds=false\n' > "$schemas/zzz-aurora-qa.gschema.override"
  for c in glib-compile-schemas /usr/lib/*/glib-2.0/glib-compile-schemas /usr/libexec/glib-2.0/glib-compile-schemas \
    "$store"/*-glib-2*/bin/glib-compile-schemas; do
    command -v "$c" >/dev/null || continue
    "$c" "$schemas"
    break
  done
  chmod 644 "$schemas/zzz-aurora-qa.gschema.override" "$schemas/gschemas.compiled"
  [ "$(GSETTINGS_BACKEND=memory gsettings get org.gnome.desktop.sound event-sounds)" = false ]
fi
chmod -R u=rwX,go=rX /etc/wireplumber
if command -v restorecon >/dev/null; then restorecon -RF /etc/pipewire /etc/wireplumber /usr/share/wireplumber /usr/share/glib-2.0/schemas; fi
# Sound themes: unreadable for every user, whatever a program asks for.
[ -z "$sounds" ] || chmod 000 "$sounds"
touch "$q/silent"
'''

# Follows every user's PipeWire. A stream linked to a running, unmuted output ends
# the boot, and so does a network speaker. A new output is unmuted for a few ms
# until WirePlumber mutes it; WirePlumber links streams only after that.
SILENCE_WATCH_PY = r'''import glob, json, os, subprocess, threading, time
RUN = "/run/aurora-qa"
lock = threading.Lock()


def say(text):
    with lock, open(RUN + "/audio-watch.txt", "a") as f:
        f.write("%.2f %s\n" % (time.monotonic(), text))


def loud(text):
    say(text)
    open(RUN + "/unmuted", "w").close()
    subprocess.run(["systemctl", "--no-block", "stop", "display-manager.service"])


def check(sock, nodes, batch):
    for obj in batch:
        if obj.get("info") is None:
            nodes.pop(obj.get("id"), None)
            continue
        info = obj["info"]
        if "input-node-id" in info:
            nodes[obj["id"]] = {"into": info["input-node-id"], "from": info.get("output-node-id")}
            continue
        node = nodes.setdefault(obj["id"], {})
        props = info.get("props") or {}
        for key, name in (("class", "media.class"), ("name", "node.name")):
            if name in props:
                node[key] = props[name]
        if "state" in info:
            node["state"] = info["state"]
        for p in (info.get("params") or {}).get("Props") or []:
            if "mute" in p:
                node["mute"], node["vol"] = p["mute"], p.get("channelVolumes")
        if node.get("class") not in ("Audio/Sink", "Stream/Output/Audio"):
            continue
        now = (node.get("state"), node.get("mute"), node.get("vol"))
        if now != node.get("said"):
            node["said"] = now
            say("%s %s %s state=%s mute=%s vol=%s" % (sock, node["class"], node.get("name"), *now))
    for node in nodes.values():
        if node.get("class") == "Audio/Sink" and str(node.get("name")).startswith("raop_sink."):
            return loud("NETWORK OUTPUT %s %s" % (sock, node["name"]))
    for link in [n for n in nodes.values() if "into" in n]:
        node = nodes.get(link["into"]) or {}
        if node.get("class") == "Audio/Sink" and node.get("state") == "running" and node.get("mute") is not True:
            source = (nodes.get(link["from"]) or {}).get("name")
            loud("UNMUTED %s %s played by %s" % (sock, node.get("name"), source))
            return


def follow(sock):
    say("follow " + sock)
    proc = subprocess.Popen(["pw-dump", "-m", "-N"], stdout=subprocess.PIPE, text=True,
                            env=dict(os.environ, PIPEWIRE_REMOTE=sock))
    nodes, buf, dec = {}, "", json.JSONDecoder()
    for line in proc.stdout:
        buf += line
        if line.rstrip() == "]" or line.rstrip() == "[]":
            check(sock, nodes, dec.decode(buf))
            buf = ""
    say("end %s rc=%s" % (sock, proc.wait()))


if __name__ == "__main__":
    live = {}
    while True:
        for sock in glob.glob("/run/user/*/pipewire-0"):
            if sock not in live or not live[sock].is_alive():
                live[sock] = threading.Thread(target=follow, args=(sock,), daemon=True)
                live[sock].start()
        time.sleep(0.2)
'''


# A virtual mouse that sweeps across every screen. It never clicks.
POINTER_PY = r'''import fcntl, os, struct, sys, time
UI_SET_EVBIT, UI_SET_KEYBIT, UI_SET_RELBIT = 0x40045564, 0x40045565, 0x40045566
UI_DEV_CREATE, UI_DEV_DESTROY, UI_DEV_SETUP = 0x5501, 0x5502, 0x405C5503
EV_SYN, EV_KEY, EV_REL, BTN_LEFT = 0, 1, 2, 0x110
fd = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK)
for ev in (EV_KEY, EV_REL):
    fcntl.ioctl(fd, UI_SET_EVBIT, ev)
fcntl.ioctl(fd, UI_SET_KEYBIT, BTN_LEFT)  # without a button this is not a mouse
for axis in (0, 1):
    fcntl.ioctl(fd, UI_SET_RELBIT, axis)
fcntl.ioctl(fd, UI_DEV_SETUP, struct.pack("HHHH80sI", 3, 0x1209, 0x0001, 1, b"Aurora QA pointer", 0))
fcntl.ioctl(fd, UI_DEV_CREATE)
time.sleep(1.5)
end, side = time.monotonic() + float(sys.argv[1]), 1
while time.monotonic() < end:
    for step in range(120):
        for event in ((EV_REL, 0, side * 40), (EV_REL, 1, 8 if step % 40 < 20 else -8), (EV_SYN, 0, 0)):
            os.write(fd, struct.pack("llHHi", 0, 0, *event))
        time.sleep(0.01)
    side = -side
fcntl.ioctl(fd, UI_DEV_DESTROY)
'''


INITRD_STAGE_SH = r'''#!/bin/sh
set -eu
export PATH=/usr/lib/aurora-qa/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

get_arg() {
  key="$1"
  for tok in $(cat /proc/cmdline); do
    case "$tok" in
      "${key}="*) printf '%s\n' "${tok#*=}"; return 0 ;;
    esac
  done
  return 1
}

mkdir -p /run/aurora-qa
initrd_result=$(systemctl show aurora-initrd-root.service -p Result --value 2>/dev/null || echo unknown)
initrd_sub=$(systemctl show aurora-initrd-root.service -p SubState --value 2>/dev/null || echo unknown)
ply_ping="no"
if command -v plymouth >/dev/null 2>&1 && plymouth --ping 2>/dev/null; then
  ply_ping="yes"
fi
splash_msg=""
if [ -r /run/aurora-root/splash-message ]; then
  splash_msg=$(cat /run/aurora-root/splash-message 2>/dev/null || true)
fi
journalctl -u aurora-initrd-root.service --no-pager > /run/aurora-qa/initrd-root.journal 2>/dev/null || true
cat > /run/aurora-qa/initrd-meta.env <<EOF
INITRD_ROOT_RESULT=$initrd_result
INITRD_ROOT_SUBSTATE=$initrd_sub
INITRD_PLYMOUTH_PING=$ply_ping
INITRD_UPTIME=$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0)
EOF
printf '%s' "$splash_msg" > /run/aurora-qa/initrd-splash-message.txt

# Check for power-cut injection right after initrd-root (before switch-root).
pcut=$(get_arg aurora.qa.powercut || true)
if [ "$pcut" = "post-initrd" ]; then
  echo "aurora-qa: injecting hard powercut (post-initrd)" > /dev/kmsg 2>/dev/null || true
  echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
  echo o > /proc/sysrq-trigger 2>/dev/null || true
  sleep 5
fi

# Install runtime collector + watchdog into /run/systemd/system (survives switch-root,
# never modifies a single byte of root.img).
cp /usr/lib/aurora-qa/collector.sh /run/aurora-qa/collector.sh
chmod 0755 /run/aurora-qa/collector.sh
cp /usr/lib/aurora-qa/pointer.py /run/aurora-qa/pointer.py

budget=$(get_arg aurora.qa.budget || echo 300)
watchdog=$((budget + 60))

mkdir -p /run/systemd/system/multi-user.target.wants /run/systemd/system/timers.target.wants
cat > /run/systemd/system/aurora-qa-collector.service <<'EOF'
[Unit]
Description=Aurora First-Boot QA Telemetry Collector
After=local-fs.target
ConditionKernelCommandLine=aurora.qa=1

[Service]
Type=simple
ExecStart=/bin/sh /run/aurora-qa/collector.sh
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
ln -sf ../aurora-qa-collector.service /run/systemd/system/multi-user.target.wants/aurora-qa-collector.service

# aurora.qa.silent=1: nothing may be heard. No silence, no display manager.
if [ "$(get_arg aurora.qa.silent || echo 0)" = 1 ]; then
  for f in silence.sh silence.lua silence.conf silence-watch.py; do
    cp "/usr/lib/aurora-qa/$f" "/run/aurora-qa/$f"
  done
  cat > /run/systemd/system/aurora-qa-silence.service <<'EOF'
[Unit]
Description=Aurora First-Boot QA: keep this Mac silent
After=local-fs.target
Before=display-manager.service systemd-user-sessions.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh /run/aurora-qa/silence.sh
EOF
  cat > /run/systemd/system/aurora-qa-audio-watch.service <<'EOF'
[Unit]
Description=Aurora First-Boot QA: record every audio output
After=aurora-qa-silence.service
Requires=aurora-qa-silence.service

[Service]
Environment=PATH=/run/aurora-qa/bin:/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=/usr/bin/env python3 -I /run/aurora-qa/silence-watch.py
EOF
  for u in display-manager.service systemd-user-sessions.service; do
    mkdir -p "/run/systemd/system/$u.d"
    printf '[Unit]\nRequires=aurora-qa-silence.service aurora-qa-audio-watch.service\nAfter=aurora-qa-silence.service aurora-qa-audio-watch.service\n' \
      > "/run/systemd/system/$u.d/99-aurora-qa-silence.conf"
  done
fi

cat > /run/systemd/system/aurora-qa-watchdog.service <<'EOF'
[Unit]
Description=Aurora First-Boot QA Hard Watchdog
ConditionKernelCommandLine=aurora.qa=1

[Service]
Type=oneshot
ExecStart=/bin/sh /run/aurora-qa/collector.sh --watchdog
EOF

cat > /run/systemd/system/aurora-qa-watchdog.timer <<EOF
[Unit]
Description=Aurora First-Boot QA Hard Watchdog Timer
ConditionKernelCommandLine=aurora.qa=1

[Timer]
OnBootSec=${watchdog}s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF
ln -sf ../aurora-qa-watchdog.timer /run/systemd/system/timers.target.wants/aurora-qa-watchdog.timer
'''


COLLECTOR_SH = r'''#!/bin/sh
set -u
export PATH=/run/aurora-qa/bin:/run/current-system/sw/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

WATCHDOG_MODE=0
if [ "${1:-}" = "--watchdog" ]; then
  WATCHDOG_MODE=1
fi

get_arg() {
  key="$1"
  for tok in $(cat /proc/cmdline); do
    case "$tok" in
      "${key}="*) printf '%s\n' "${tok#*=}"; return 0 ;;
    esac
  done
  return 1
}

BUDGET=$(get_arg aurora.qa.budget || echo 300)
ACTION=$(get_arg aurora.qa.action || echo poweroff)
PCUT=$(get_arg aurora.qa.powercut || true)
EXPECT_ROOT=$(get_arg aurora.qa.expect_root || true)
EXPECT_BOOT=$(get_arg aurora.qa.expect_boot || true)
EXPECT_ESP=$(get_arg aurora.qa.expect_esp || true)
ORIG_ROOT_BYTES=$(get_arg aurora.qa.orig_root_bytes || echo 0)
BOOT_NUM=$(get_arg aurora.qa.boot_num || echo 1)

mkdir -p /run/aurora-qa

if [ "$WATCHDOG_MODE" = "0" ] && [ "$PCUT" = "mid-firstboot" ]; then
  # Wait for aurora-firstboot to start, then let it run 3 s before cutting power.
  for _ in $(seq 1 60); do
    st=$(systemctl is-active aurora-firstboot.service 2>/dev/null || true)
    if [ "$st" = "activating" ] || [ "$st" = "active" ]; then
      sleep 3
      break
    fi
    sleep 0.5
  done
  echo "aurora-qa: injecting hard powercut (mid-firstboot)" > /dev/kmsg 2>/dev/null || true
  echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
  echo o > /proc/sysrq-trigger 2>/dev/null || true
  sleep 5
fi

PLYMOUTH_SEEN=0
if [ -r /run/aurora-qa/initrd-meta.env ]; then
  . /run/aurora-qa/initrd-meta.env
  if [ "${INITRD_PLYMOUTH_PING:-no}" = "yes" ]; then
    PLYMOUTH_SEEN=1
  fi
fi

START_MONO=$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)
REACHED_GRAPHICAL=0
DM_ACTIVE=0
FIRSTBOOT_DONE=0
OOBE_MODE=""
OOBE_READY=0
PLY_SAMPLES=0

if [ "$WATCHDOG_MODE" = "0" ]; then
  while true; do
    NOW_MONO=$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)
    if command -v plymouth >/dev/null 2>&1 && plymouth --ping 2>/dev/null; then
      PLYMOUTH_SEEN=1
      PLY_SAMPLES=$((PLY_SAMPLES + 1))
    fi

    fb_state=$(systemctl show aurora-firstboot.service -p ActiveState --value 2>/dev/null || echo inactive)
    if [ "$fb_state" != "activating" ]; then
      FIRSTBOOT_DONE=1
    else
      FIRSTBOOT_DONE=0
      # Distros without a graphical OOBE (e.g. Omarchy, -minimal) run aurora-firstboot's
      # interactive text wizard on tty1 before display-manager.service starts.
      # aurora-firstboot logs via logger -t aurora-firstboot, so query tag OR unit separately.
      if { journalctl -b -t aurora-firstboot --no-pager 2>/dev/null; journalctl -b -u aurora-firstboot.service --no-pager 2>/dev/null; } | grep -q 'first-boot mode: text'; then
        OOBE_MODE="text"
        # A payload without aurora_install_ids never writes install-ids.applied.
        if [ -r /boot/aurora/install-ids.applied ] || grep -qw 'aurora.qa.install_ids=0' /proc/cmdline; then
          cur_root_b=$(df -B1 --output=size / 2>/dev/null | tail -n 1 | tr -dc '0-9' || echo 0)
          if [ "$BOOT_NUM" != "1" ] || [ "${ORIG_ROOT_BYTES:-0}" = "0" ] || [ "${cur_root_b:-0}" -gt $((ORIG_ROOT_BYTES + 134217728)) ]; then
            OOBE_READY=1
            sleep 4
            break
          fi
        fi
      fi
    fi

    g_active=$(systemctl is-active graphical.target 2>/dev/null || true)
    dm_active=$(systemctl is-active display-manager.service 2>/dev/null || true)
    if [ "$g_active" = "active" ]; then
      REACHED_GRAPHICAL=1
    fi
    if [ "$dm_active" = "active" ]; then
      DM_ACTIVE=1
    fi

    if [ "$REACHED_GRAPHICAL" = "1" ] && [ "$DM_ACTIVE" = "1" ] && [ "$FIRSTBOOT_DONE" = "1" ]; then
      # Give DM 4 seconds to settle and start greeter processes.
      sleep 4
      break
    fi

    if [ "$NOW_MONO" -ge "$BUDGET" ]; then
      break
    fi
    sleep 2
  done
fi

# Collect complete ground-truth telemetry.
OUT_DIR=/run/aurora-qa/collect
mkdir -p "$OUT_DIR"

BOOT_SECS=$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0)
KERNEL_REL=$(uname -r 2>/dev/null || echo unknown)
PAGE_SIZE=$(getconf PAGESIZE 2>/dev/null || echo 0)
SELINUX_MODE=$(getenforce 2>/dev/null || echo none)

ROOT_SRC=$(findmnt -n -o SOURCE / 2>/dev/null | sed 's/\[.*\]//' || true)
BOOT_SRC=$(findmnt -n -o SOURCE /boot 2>/dev/null || true)
ESP_SRC=$(findmnt -n -o SOURCE /boot/efi 2>/dev/null || true)

ROOT_UUID=$(blkid -c /dev/null -s UUID -o value "$ROOT_SRC" 2>/dev/null || findmnt -n -o UUID / 2>/dev/null || true)
BOOT_UUID=$(blkid -c /dev/null -s UUID -o value "$BOOT_SRC" 2>/dev/null || findmnt -n -o UUID /boot 2>/dev/null || true)
ESP_SERIAL=$(blkid -c /dev/null -s UUID -o value "$ESP_SRC" 2>/dev/null | tr '[:lower:]' '[:upper:]' || true)

ROOT_BYTES=$(df -B1 --output=size / 2>/dev/null | tail -n 1 | tr -dc '0-9' || echo 0)
[ -n "$ROOT_BYTES" ] || ROOT_BYTES=0

FB_RESULT=$(systemctl show aurora-firstboot.service -p Result --value 2>/dev/null || echo unknown)
FB_SUB=$(systemctl show aurora-firstboot.service -p SubState --value 2>/dev/null || echo unknown)
GROWFS_RESULT=$(systemctl show systemd-growfs-root.service -p Result --value 2>/dev/null || echo unknown)
if [ "$GROWFS_RESULT" = "unknown" ] || [ -z "$GROWFS_RESULT" ]; then
  GROWFS_RESULT=$(systemctl show 'systemd-growfs@-.service' -p Result --value 2>/dev/null || echo unknown)
fi

DM_UNIT=$(readlink -f /etc/systemd/system/display-manager.service 2>/dev/null || echo none)
DM_STATE=$(systemctl is-active display-manager.service 2>/dev/null || echo inactive)
G_STATE=$(systemctl is-active graphical.target 2>/dev/null || echo inactive)

# GNOME images ship aurora-topbar on in every shell a new install shows (GDM
# greeter, GNOME Initial Setup, the user session) and for new users. Record
# what each running gnome-shell reports and what dconf gives a new user; the
# host fails GNOME rows on these fields.
TOPBAR_UUID="aurora-topbar@aurorasilicon.org"
TOPBAR_DIR=""
TOPBAR_SHELLS=""
TOPBAR_FIRST_ENABLED=""
TOPBAR_FIRST_DISABLE_USER=""
TOPBAR_USER_ENABLED=""
TOPBAR_USER_DISABLE_USER=""
for d in /usr/share/gnome-shell/extensions /run/current-system/sw/share/gnome-shell/extensions; do
  [ -r "$d/$TOPBAR_UUID/metadata.json" ] && { TOPBAR_DIR="$d/$TOPBAR_UUID"; break; }
done
topbar_env() {
  tr '\0' '\n' < "/proc/$1/environ" 2>/dev/null | sed -n "s/^$2=//p" | head -n 1
}
# gdm (greeter), initial-setup (GNOME Initial Setup) or user.
topbar_mode() {
  m=$(tr '\0' '\n' < "/proc/$1/cmdline" 2>/dev/null | sed -n 's/^--mode=//p' | head -n 1)
  [ -n "$m" ] || m=$(topbar_env "$1" GNOME_SHELL_SESSION_MODE)
  if [ -z "$m" ]; then
    case "$(topbar_env "$1" XDG_SESSION_CLASS)" in greeter) m=gdm ;; *) m=user ;; esac
  fi
  echo "$m"
}
# Run a command as the owner of shell $1, with that shell's session environment.
topbar_as_shell() {
  pid=$1; shift
  uid=$(stat -c %u "/proc/$pid" 2>/dev/null) || return 1
  gid=$(stat -c %g "/proc/$pid" 2>/dev/null) || return 1
  # One NAME=value per line; values with spaces would split, and these have none.
  vars=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null |
    grep -E '^(DBUS_SESSION_BUS_ADDRESS|XDG_[A-Z_]+|DCONF_PROFILE|(NIX_)?GSETTINGS_[A-Z_]+|HOME|PATH|GIO_[A-Z_]+)=[^ ]*$' || true)
  set -f
  # shellcheck disable=SC2086
  setpriv --reuid="$uid" --regid="$gid" --clear-groups env -i $vars "$@" 2>>"$OUT_DIR/topbar.err"
  rc=$?
  set +f
  return $rc
}
topbar_state() {
  # GNOME Shell's ExtensionState: 1 = ACTIVE (GNOME 45+).
  topbar_as_shell "$1" gdbus call --session --timeout 5 --dest org.gnome.Shell \
    --object-path /org/gnome/Shell --method org.gnome.Shell.Extensions.GetExtensionInfo "$TOPBAR_UUID" \
    | sed -n "s/.*'state': <\([0-9.]*\)>.*/\1/p" | head -n 1 | cut -d. -f1
}
# NixOS starts gnome-shell through a wrapper, under a cut-off name.
shell_pids() { pgrep "$@" -x 'gnome-shell|\.gnome-shell-wr' 2>/dev/null; }
# Every running gnome-shell as mode:user:state in TOPBAR_SHELLS.
topbar_scan() {
  # A shell enables extensions a moment after it maps; give them 20 s.
  n=0
  while :; do
    TOPBAR_SHELLS=""; all=1; first=""
    for p in $(shell_pids); do
      st=$(topbar_state "$p" || true)
      [ "$st" = 1 ] || all=0
      mode=$(topbar_mode "$p")
      [ -n "$first" ] || [ "$mode" = user ] || first=$p
      TOPBAR_SHELLS="$TOPBAR_SHELLS${TOPBAR_SHELLS:+,}$mode:$(stat -c %U "/proc/$p" 2>/dev/null):${st:-none}"
    done
    [ "$all" = 1 ] && break
    n=$((n + 1)); [ "$n" -ge 20 ] && break
    sleep 1
  done
}

# aurora.qa.login=1 (GNOME): once boot 1 has shown Initial Setup, add a throwaway
# user on the disposable disk and log it in, as Initial Setup does for a new user.
# The next boot must show the greeter and have speaker protection again.
QA_USER=fbqa
LOGIN=$(get_arg aurora.qa.login || echo 0)
LOGIN_RESULT=off
TOPBAR_GREETER_SHELLS=""
qa_silent() {
  # Set by silence.sh; the watcher writes unmuted and must still be running.
  [ -e /run/aurora-qa/silent ] && [ ! -e /run/aurora-qa/unmuted ] &&
    [ "$(systemctl is-active aurora-qa-audio-watch.service 2>/dev/null)" = active ]
}
qa_add_login() {
  # No silence, no login.
  qa_silent && useradd -m "$QA_USER"
}
qa_autologin_off() {
  for f in /etc/gdm/custom.conf /etc/gdm3/custom.conf /etc/gdm3/daemon.conf; do
    [ ! -f "$f" ] || sed -i '/^AutomaticLogin/d' "$f"
  done
}
qa_autologin() {
  qa_silent || return 1
  conf=""
  for f in /etc/gdm/custom.conf /etc/gdm3/custom.conf /etc/gdm3/daemon.conf; do
    [ -f "$f" ] && { conf=$f; break; }
  done
  [ -n "$conf" ] || return 1
  if [ -L "$conf" ]; then
    # NixOS: a link into the read-only store, which the next boot puts back.
    { cat "$conf"; grep -q '^\[daemon\]' "$conf" || printf '[daemon]\n'; } > /run/aurora-qa/gdm.conf
    rm -f "$conf" && cat /run/aurora-qa/gdm.conf > "$conf"
  fi
  grep -q '^\[daemon\]' "$conf" || return 1
  sed '/^\[daemon\]/a InitialSetupEnable=false\nAutomaticLoginEnable=true\nAutomaticLogin='"$QA_USER" \
    "$conf" > /run/aurora-qa/gdm.conf && cat /run/aurora-qa/gdm.conf > "$conf"
  # GDM logs in automatically only on its first start in a boot.
  systemctl stop display-manager.service
  rm -f /run/gdm/*ran-once* /run/gdm3/*ran-once*
  systemctl start display-manager.service
}
qa_has_session() {
  for p in $(shell_pids -u "$QA_USER"); do return 0; done
  return 1
}
if [ "$WATCHDOG_MODE" = 0 ] && [ "$LOGIN" = 1 ] && [ "$BOOT_NUM" = 1 ]; then
  topbar_scan
  TOPBAR_GREETER_SHELLS=$TOPBAR_SHELLS
  LOGIN_RESULT=refused
  # Log in when a quick person would: about 90 s after the start.
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 90 ]; do sleep 1; done
  if qa_add_login && qa_autologin; then
    LOGIN_RESULT=no-session
    n=0
    while [ "$n" -lt 120 ]; do
      qa_has_session && { LOGIN_RESULT=session; break; }
      n=$((n + 1)); sleep 1
    done
  fi
fi

# Network: wait (bounded) for a default route with a global address, then record
# who manages it. Wi-Fi gets 90 s to join a network saved in macOS; the VM always has a NIC.
NET_ROUTE=""
NET_ADDRS=""
for _ in $(seq 1 45); do
  NET_ROUTE=$(ip -o route show default 2>/dev/null | head -n 1 || true)
  NET_ADDRS=$(ip -o addr show scope global 2>/dev/null | awk '{print $2"="$4}' | paste -sd, - || true)
  [ -n "$NET_ROUTE" ] && [ -n "$NET_ADDRS" ] && break
  [ "$WATCHDOG_MODE" = "1" ] && break
  sleep 2
done
NET_MANAGER=none
for u in NetworkManager.service systemd-networkd.service iwd.service connman.service; do
  if [ "$(systemctl is-active "$u" 2>/dev/null)" = "active" ]; then
    NET_MANAGER="${u%.service}"
    break
  fi
done
NET_NM_STATE=$(nmcli -t -f STATE general 2>/dev/null | head -n 1 || true)
BT_ADAPTERS=$(ls /sys/class/bluetooth 2>/dev/null | grep -E '^hci[0-9]+$' | paste -sd, - || true)
NET_IFACES=$(ls /sys/class/net 2>/dev/null | grep -v '^lo$' | paste -sd, - || true)

# The greeter can appear while the transient ID rebuild is still writing
# /boot. Keep BOOT_SECS at readiness, then let the writer finish within the
# original budget. An absent or failed unit must not stall other profiles.
wait_for_id_rebuild() {
  [ "$WATCHDOG_MODE" = 0 ] && [ -z "$PCUT" ] || return 0
  while [ -e "$1" ]; do
    now=$(cut -d. -f1 /proc/uptime) || return 0
    [ "$now" -lt "$BUDGET" ] || return 0
    case "$(systemctl is-active aurora-initrd-ids.service 2>/dev/null)" in
      active|activating|reloading) sleep 1 ;;
      *) return 0 ;;
    esac
  done
}
wait_for_id_rebuild /var/lib/aurora/firstboot/ids-changed

# aurora.qa.speakers=1: a fresh image fetches this Mac's speaker tuning after
# login is up, which takes minutes. Stay up until that unit has finished, then
# give speakerguardd up to 120 s to start. BOOT_SECS is already taken. Stop 90 s
# before the budget so that the report is written before the watchdog fires.
SG_WAIT=off
SG_WAIT_SECS=0
wait_for_speakers() {
  [ "$WATCHDOG_MODE" = 0 ] && [ -z "$PCUT" ] || return 0
  [ "$(get_arg aurora.qa.speakers || echo 0)" = 1 ] || return 0
  up=$(systemctl show aurora-speaker-upgrade.service -p LoadState --value 2>/dev/null || true)
  [ "$up" = loaded ] || { SG_WAIT=no-unit; return 0; }
  t0=$(cut -d. -f1 /proc/uptime)
  SG_WAIT=timeout
  done_at=""
  while :; do
    now=$(cut -d. -f1 /proc/uptime)
    SG_WAIT_SECS=$((now - t0))
    if [ -z "$done_at" ]; then
      # The exit time stays 0 until the unit has run in this boot.
      x=$(systemctl show aurora-speaker-upgrade.service -p ExecMainExitTimestampMonotonic --value 2>/dev/null || true)
      [ "${x:-0}" = 0 ] || { done_at=$now; SG_WAIT=finished; }
    fi
    if [ -n "$done_at" ]; then
      [ "$(systemctl is-active speakerguardd-v2.service 2>/dev/null)" != active ] || return 0
      [ $((now - done_at)) -lt 120 ] || return 0
    fi
    [ "$now" -lt $((BUDGET - 90)) ] || return 0
    sleep 2
  done
}
wait_for_speakers
SG_UPGRADE_RC=$(systemctl show aurora-speaker-upgrade.service -p ExecMainStatus --value 2>/dev/null || true)
SG_INTERFACE=$(head -c 40 /var/lib/aurora-speaker-upgrade/interface 2>/dev/null | tr -d '\n' || true)

AUDIO_SILENT=off
if [ "$(get_arg aurora.qa.silent || echo 0)" = 1 ]; then
  AUDIO_SILENT=no
  qa_silent && AUDIO_SILENT=yes
fi
# Move the pointer on a real screen: a display engine that refuses the pointer
# layer refuses the whole frame, and nothing but the kernel log shows it.
POINTER_REFUSED=""
refused_frames() { journalctl -k -b --no-pager 2>/dev/null | grep -c 'swap failed!'; }
if [ "$WATCHDOG_MODE" = 0 ] && [ -z "$PCUT" ] && [ "$DM_ACTIVE" = 1 ] && get_arg aurora.qa.backing_uuid >/dev/null &&
  grep -qx connected /sys/class/drm/card*-*/status 2>/dev/null && command -v python3 >/dev/null; then
  modprobe uinput 2>/dev/null || true
  before=$(refused_frames)
  if python3 -I /run/aurora-qa/pointer.py 8; then
    sleep 1
    POINTER_REFUSED=$(($(refused_frames) - before))
  fi
fi

FAILED_UNITS=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | paste -sd, - || true)
SG_UNIT="speakerguardd-v2.service"
if ! systemctl cat speakerguardd-v2.service >/dev/null 2>&1; then
  SG_UNIT="speakerguardd.service"
fi
SG_STATE=$(systemctl is-active "$SG_UNIT" 2>/dev/null) || SG_STATE="${SG_STATE:-inactive}"
SG_RESULT=$(systemctl show "$SG_UNIT" -p Result --value 2>/dev/null || echo unknown)
SG_SUB=$(systemctl show "$SG_UNIT" -p SubState --value 2>/dev/null || echo unknown)
SG_LOG=$(journalctl -b -u speakerguardd-v2.service -u speakerguardd-v2-provision.service -u aurora-speaker-upgrade.service -u speakerguardd.service --no-pager -n 20 2>/dev/null | tr '\n' ' ' | cut -c1-1200 || true)
DRM_ENABLED=$(grep -l '^enabled$' /sys/class/drm/card*-*/enabled 2>/dev/null | paste -sd, - || true)
DM_PROCS=$(ps -eo comm= 2>/dev/null | grep -E '^(sddm|plasmalogin|plasma-login|gdm|gdm3|gdm-wayland|greetd|kwin_wayland|gnome-shell|Hyprland|plasma-setup|gnome-initial-setup)$' | sort -u | paste -sd, - || true)

# Top bar: helpers are above, next to the login step.
first=""
if [ -n "$(shell_pids)" ]; then
  topbar_scan
  [ -z "$TOPBAR_GREETER_SHELLS" ] || TOPBAR_SHELLS="$TOPBAR_GREETER_SHELLS,$TOPBAR_SHELLS"
  [ -n "$first" ] || first=$(shell_pids | head -n 1)
  if [ -n "$first" ]; then
    TOPBAR_FIRST_ENABLED=$(topbar_as_shell "$first" gsettings get org.gnome.shell enabled-extensions | tr -d '\n' || true)
    TOPBAR_FIRST_DISABLE_USER=$(topbar_as_shell "$first" gsettings get org.gnome.shell disable-user-extensions | tr -d '\n' || true)
  fi
  # A new user: no dconf user database yet, so the defaults and system dbs decide.
  t=$(mktemp -d /run/aurora-qa/topbar-user.XXXXXX) || t=""
  if [ -n "$t" ] && command -v gsettings >/dev/null 2>&1; then
    u=$(id -u nobody 2>/dev/null || echo 65534)
    chown "$u" "$t" 2>/dev/null || true
    # Only the schema search path comes from the shell (NixOS keeps schemas off /usr).
    h=$( [ -n "$first" ] && topbar_env "$first" HOME )
    dirs=$( [ -n "$first" ] && topbar_env "$first" XDG_DATA_DIRS | tr ':' '\n' | grep -v "^${h:-/nonexistent}" | paste -sd: - )
    # ... and its path to the distribution's defaults, which a greeter may not have.
    nixg=$( [ -n "$first" ] && topbar_env "$first" NIX_GSETTINGS_OVERRIDES_DIR )
    [ -n "$nixg" ] || nixg=$(sed -n 's/^export NIX_GSETTINGS_OVERRIDES_DIR="\{0,1\}\([^" ]*\)"\{0,1\}$/\1/p' /etc/set-environment 2>/dev/null | head -n 1)
    topbar_new_user() {
      setpriv --reuid="$u" --regid="$u" --clear-groups env -i HOME="$t" XDG_CONFIG_HOME="$t" \
        XDG_RUNTIME_DIR="$t" PATH="$PATH" ${dirs:+XDG_DATA_DIRS="$dirs"} \
        ${nixg:+NIX_GSETTINGS_OVERRIDES_DIR="$nixg"} \
        gsettings get org.gnome.shell "$1" 2>>"$OUT_DIR/topbar.err" | tr -d '\n'
    }
    TOPBAR_USER_ENABLED=$(topbar_new_user enabled-extensions || true)
    TOPBAR_USER_DISABLE_USER=$(topbar_new_user disable-user-extensions || true)
  fi
  [ -n "$t" ] && rm -rf "$t"
fi
TOPBAR_FIRST_MODE=$([ -n "$first" ] && topbar_mode "$first")

IDS_APPLIED=""
if [ -r /boot/aurora/install-ids.applied ]; then
  IDS_APPLIED=$(tr '\n' ';' < /boot/aurora/install-ids.applied | sed 's/;$//')
fi
IDS_CHANGED_EXISTS="no"
[ -e /var/lib/aurora/firstboot/ids-changed ] && IDS_CHANGED_EXISTS="yes"

PLY_JOURNAL=$(journalctl -b -u plymouth-start.service -u aurora-initrd-root.service --no-pager 2>/dev/null | grep -iE 'plymouth|splash|first-time setup|UUID' | head -n 40 || true)
if [ -n "$PLY_JOURNAL" ]; then
  PLYMOUTH_SEEN=1
fi
if journalctl -b -u plymouth-start.service --no-pager 2>/dev/null | grep -qi 'Started.*Plymouth'; then
  PLYMOUTH_SEEN=1
fi

journalctl -b --no-pager > "$OUT_DIR/journal.log" 2>/dev/null || true
dmesg > "$OUT_DIR/dmesg.log" 2>/dev/null || true
systemctl list-units --all --no-pager > "$OUT_DIR/units.txt" 2>/dev/null || true
findmnt --all > "$OUT_DIR/findmnt.txt" 2>/dev/null || true
blkid > "$OUT_DIR/blkid.txt" 2>/dev/null || true
systemd-analyze time > "$OUT_DIR/systemd-analyze.txt" 2>/dev/null || true
systemd-analyze blame --no-pager | head -n 40 >> "$OUT_DIR/systemd-analyze.txt" 2>/dev/null || true
[ -r /run/aurora-qa/initrd-root.journal ] && cp /run/aurora-qa/initrd-root.journal "$OUT_DIR/initrd-root.journal" || true
[ -r /run/aurora-qa/audio-watch.txt ] && cp /run/aurora-qa/audio-watch.txt "$OUT_DIR/audio-watch.txt" || true
[ -r /run/aurora-qa/spinner.txt ] && cp /run/aurora-qa/spinner.txt "$OUT_DIR/spinner.txt" || true
for s in /sys/class/drm/*/status; do
  [ -r "$s" ] && echo "$s $(cat "$s")"
done > "$OUT_DIR/drm-connectors.txt" 2>/dev/null || true
if grep -q 'ftrace=function' /proc/cmdline 2>/dev/null; then
  for t in /sys/kernel/tracing/trace /sys/kernel/debug/tracing/trace; do
    [ -r "$t" ] && { cp "$t" "$OUT_DIR/ftrace.txt" || true; break; }
  done
fi

# Serialize structured JSON using python3 if available, else minimal safe JSON.
export WATCHDOG_MODE BOOT_NUM BOOT_SECS KERNEL_REL PAGE_SIZE SELINUX_MODE
export ROOT_SRC BOOT_SRC ESP_SRC ROOT_UUID BOOT_UUID ESP_SERIAL ROOT_BYTES ORIG_ROOT_BYTES
export EXPECT_ROOT EXPECT_BOOT EXPECT_ESP
export FB_RESULT FB_SUB GROWFS_RESULT DM_UNIT DM_STATE G_STATE FAILED_UNITS DRM_ENABLED DM_PROCS
export OOBE_MODE OOBE_READY
export AUDIO_SILENT POINTER_REFUSED LOGIN_RESULT TOPBAR_DIR TOPBAR_SHELLS TOPBAR_FIRST_MODE TOPBAR_FIRST_ENABLED TOPBAR_FIRST_DISABLE_USER
export TOPBAR_USER_ENABLED TOPBAR_USER_DISABLE_USER
export SG_STATE SG_RESULT SG_SUB SG_LOG SG_WAIT SG_WAIT_SECS SG_UPGRADE_RC SG_INTERFACE
export NET_ROUTE NET_ADDRS NET_MANAGER NET_NM_STATE NET_IFACES BT_ADAPTERS
export IDS_APPLIED IDS_CHANGED_EXISTS PLYMOUTH_SEEN PLY_SAMPLES
export INITRD_ROOT_RESULT="${INITRD_ROOT_RESULT:-unknown}"
export INITRD_PLYMOUTH_PING="${INITRD_PLYMOUTH_PING:-no}"
export INITRD_UPTIME="${INITRD_UPTIME:-0}"

if command -v python3 >/dev/null 2>&1; then
  python3 - "$OUT_DIR/qa-report.json" <<'PY'
import json, os, sys
from pathlib import Path

e = os.environ
failed = [u for u in e.get("FAILED_UNITS", "").split(",") if u]
orig_b = int(e.get("ORIG_ROOT_BYTES") or 0)
root_b = int(e.get("ROOT_BYTES") or 0)
initrd_msg = ""
p_msg = Path("/run/aurora-qa/initrd-splash-message.txt")
if p_msg.is_file():
    initrd_msg = p_msg.read_text(errors="replace").strip()

initrd_log = ""
p_log = Path("/run/aurora-qa/initrd-root.journal")
if p_log.is_file():
    initrd_log = p_log.read_text(errors="replace")

report = {
    "boot_num": int(e.get("BOOT_NUM") or 1),
    "watchdog_triggered": e.get("WATCHDOG_MODE") == "1",
    "boot_seconds": float(e.get("BOOT_SECS") or 0),
    "initrd_seconds": float(e.get("INITRD_UPTIME") or 0),
    "kernel_release": e.get("KERNEL_REL", ""),
    "page_size": int(e.get("PAGE_SIZE") or 0),
    "selinux_mode": e.get("SELINUX_MODE", ""),
    "root_source": e.get("ROOT_SRC", ""),
    "root_uuid": e.get("ROOT_UUID", "").lower(),
    "boot_source": e.get("BOOT_SRC", ""),
    "boot_uuid": e.get("BOOT_UUID", "").lower(),
    "esp_source": e.get("ESP_SRC", ""),
    "esp_serial": e.get("ESP_SERIAL", "").upper(),
    "orig_root_bytes": orig_b,
    "root_size_bytes": root_b,
    "root_grew": (orig_b > 0 and root_b > orig_b + 128 * 1024 * 1024),
    "expect_root_uuid": e.get("EXPECT_ROOT", "").lower(),
    "expect_boot_uuid": e.get("EXPECT_BOOT", "").lower(),
    "expect_esp_serial": e.get("EXPECT_ESP", "").upper(),
    "aurora_initrd_root_result": e.get("INITRD_ROOT_RESULT", ""),
    "aurora_firstboot_result": e.get("FB_RESULT", ""),
    "aurora_firstboot_substate": e.get("FB_SUB", ""),
    "oobe_mode": e.get("OOBE_MODE", ""),
    "oobe_ready": e.get("OOBE_READY") == "1",
    "growfs_result": e.get("GROWFS_RESULT", ""),
    "ids_applied": e.get("IDS_APPLIED", ""),
    "ids_changed_pending": e.get("IDS_CHANGED_EXISTS") == "yes",
    "graphical_target_active": e.get("G_STATE") == "active",
    "display_manager_unit": e.get("DM_UNIT", ""),
    "display_manager_active": e.get("DM_STATE") == "active",
    "display_manager_procs": [x for x in e.get("DM_PROCS", "").split(",") if x],
    "login": e.get("LOGIN_RESULT", ""),
    "audio_silent": e.get("AUDIO_SILENT", ""),
    "pointer_refused_frames": int(e["POINTER_REFUSED"]) if e.get("POINTER_REFUSED") else None,
    "topbar": {
        "installed": bool(e.get("TOPBAR_DIR")),
        "shells": [x for x in e.get("TOPBAR_SHELLS", "").split(",") if x],
        "first_screen_mode": e.get("TOPBAR_FIRST_MODE", ""),
        "first_screen_enabled_extensions": e.get("TOPBAR_FIRST_ENABLED", ""),
        "first_screen_disable_user_extensions": e.get("TOPBAR_FIRST_DISABLE_USER", ""),
        "new_user_enabled_extensions": e.get("TOPBAR_USER_ENABLED", ""),
        "new_user_disable_user_extensions": e.get("TOPBAR_USER_DISABLE_USER", ""),
    },
    "drm_connectors_enabled": [x for x in e.get("DRM_ENABLED", "").split(",") if x],
    "plymouth_seen": e.get("PLYMOUTH_SEEN") == "1",
    "plymouth_initrd_ping": e.get("INITRD_PLYMOUTH_PING") == "yes",
    "plymouth_samples": int(e.get("PLY_SAMPLES") or 0),
    "plymouth_initrd_message": initrd_msg,
    "initrd_root_log_excerpt": initrd_log[-4000:],
    "speakerguardd_state": e.get("SG_STATE", ""),
    "speakerguardd_result": e.get("SG_RESULT", ""),
    "speakerguardd_substate": e.get("SG_SUB", ""),
    "speakerguardd_log_excerpt": e.get("SG_LOG", ""),
    "speaker_upgrade_wait": e.get("SG_WAIT", ""),
    "speaker_upgrade_wait_seconds": int(e.get("SG_WAIT_SECS") or 0),
    "speaker_upgrade_exit_status": e.get("SG_UPGRADE_RC", ""),
    "speaker_interface": e.get("SG_INTERFACE", ""),
    "failed_units": failed,
    "net_interfaces": [x for x in e.get("NET_IFACES", "").split(",") if x],
    "net_default_route": e.get("NET_ROUTE", ""),
    "net_global_addrs": [x for x in e.get("NET_ADDRS", "").split(",") if x],
    "bluetooth_adapters": [x for x in e.get("BT_ADAPTERS", "").split(",") if x],
    "net_manager": e.get("NET_MANAGER", "none"),
    "net_nm_state": e.get("NET_NM_STATE", ""),
    "network_up": bool(e.get("NET_ROUTE")) and bool(e.get("NET_ADDRS")),
}

Path(sys.argv[1]).write_text(json.dumps(report, indent=2) + "\n")
PY
else
  cat > "$OUT_DIR/qa-report.json" <<EOF
{"boot_num":$BOOT_NUM,"watchdog_triggered":$([ "$WATCHDOG_MODE" = "1" ] && echo true || echo false),"boot_seconds":$BOOT_SECS,"kernel_release":"$KERNEL_REL","page_size":$PAGE_SIZE,"root_uuid":"$ROOT_UUID","boot_uuid":"$BOOT_UUID","esp_serial":"$ESP_SERIAL","root_size_bytes":$ROOT_BYTES,"orig_root_bytes":$ORIG_ROOT_BYTES,"graphical_target_active":$([ "$G_STATE" = "active" ] && echo true || echo false),"display_manager_active":$([ "$DM_STATE" = "active" ] && echo true || echo false),"failed_units_raw":"$FAILED_UNITS","plymouth_seen":$([ "$PLYMOUTH_SEEN" = "1" ] && echo true || echo false),"network_up":$([ -n "$NET_ROUTE" ] && [ -n "$NET_ADDRS" ] && echo true || echo false),"net_manager":"$NET_MANAGER","net_interfaces_raw":"$NET_IFACES","net_global_addrs_raw":"$NET_ADDRS"}
EOF
fi

# Persist artifacts to AURORA_QA_OUT partition (p4 on the disposable disk).
QA_PART=$(blkid -c /dev/null -t LABEL=AURORA_QA_OUT -o device 2>/dev/null | head -n 1 || true)
if [ -n "$QA_PART" ] && [ -b "$QA_PART" ]; then
  mkdir -p /run/aurora-qa/out
  if mount "$QA_PART" /run/aurora-qa/out 2>/dev/null; then
    cp -a "$OUT_DIR/." /run/aurora-qa/out/ || true
    sync
    umount /run/aurora-qa/out || true
  fi
fi

# Emit framed JSON to serial console (for VM capture).
for cons in /dev/ttyAMA0 /dev/console; do
  if [ -w "$cons" ]; then
    {
      printf '\n===AURORA_QA_REPORT_BEGIN===\n'
      cat "$OUT_DIR/qa-report.json"
      printf '===AURORA_QA_REPORT_END===\n'
    } > "$cons" 2>/dev/null || true
    break
  fi
done

if [ "$WATCHDOG_MODE" = 0 ] && [ "$LOGIN" = 1 ] && [ "$BOOT_NUM" = 1 ]; then
  qa_autologin_off
fi

sync
sleep 1
if [ "$ACTION" = "reboot" ]; then
  systemctl --no-block reboot || reboot -f
elif [ "$ACTION" = "poweroff" ]; then
  systemctl --no-block poweroff || poweroff -f
fi
'''


ATTACH_UNIT = """[Unit]
Description=Attach disposable Aurora First-Boot QA disk image
DefaultDependencies=no
ConditionKernelCommandLine=aurora.qa.backing_uuid
After=systemd-udevd.service systemd-udev-trigger.service
Before=aurora-initrd-root.service cryptsetup-pre.target initrd-root-device.target sysroot.mount

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/lib/aurora-qa/initrd-attach.sh
StandardOutput=journal+console
StandardError=journal+console
"""


STAGE_UNIT = """[Unit]
Description=Stage Aurora First-Boot QA telemetry collector across switch-root
DefaultDependencies=no
ConditionKernelCommandLine=aurora.qa=1
After=aurora-initrd-root.service
# initrd-cleanup.service isolates to the switch-root target and stops this unit
# mid-run; without a collector a healthy boot is graded as a hang.
Before=initrd-cleanup.service initrd-switch-root.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/lib/aurora-qa/initrd-stage.sh
StandardOutput=journal+console
StandardError=journal+console
"""


INITRD_WATCHDOG_SH = r'''#!/bin/sh
set -u
echo "aurora-qa: initrd hard watchdog triggered (rebooting back to production OS)" > /dev/kmsg 2>/dev/null || true
if [ -d /run/aurora-qa/backing ]; then
  bpath=""
  for tok in $(cat /proc/cmdline); do
    case "$tok" in
      aurora.qa.backing_path=*) bpath="${tok#*=}" ;;
    esac
  done
  if [ -n "$bpath" ]; then
    bdir=$(dirname "/run/aurora-qa/backing/$bpath")
    if [ -d "$bdir" ]; then
      {
        echo "aurora-qa: initrd hard watchdog / emergency reboot"
        systemctl --failed --no-legend --plain 2>/dev/null || true
        journalctl -b --no-pager -n 120 2>/dev/null || true
      } > "$bdir/initrd-watchdog.log" 2>/dev/null || true
      sync 2>/dev/null || true
    fi
  fi
fi
umount /run/aurora-qa/backing 2>/dev/null || true
sync 2>/dev/null || true
echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
echo b > /proc/sysrq-trigger 2>/dev/null || true
sleep 5
reboot -f 2>/dev/null || true
'''


INITRD_WATCHDOG_SERVICE = """[Unit]
Description=Aurora First-Boot QA Initrd Hard Watchdog
DefaultDependencies=no
ConditionKernelCommandLine=aurora.qa=1

[Service]
Type=oneshot
ExecStart=/usr/lib/aurora-qa/initrd-watchdog.sh
"""


INITRD_WATCHDOG_TIMER = """[Unit]
Description=Aurora First-Boot QA Initrd Hard Watchdog Timer
DefaultDependencies=no
ConditionKernelCommandLine=aurora.qa=1

[Timer]
OnBootSec=180s
AccuracySec=5s
"""


EMERGENCY_REBOOT_DROPIN = """[Unit]
ConditionKernelCommandLine=aurora.qa=1

[Service]
ExecStart=
ExecStart=/usr/lib/aurora-qa/initrd-watchdog.sh
"""


SPINNER_UNIT = """[Unit]
Description=Sample the boot splash pixels for Aurora First-Boot QA
DefaultDependencies=no
IgnoreOnIsolate=yes
ConditionKernelCommandLine=aurora.qa=1

[Service]
Type=simple
KillMode=none
ExecStartPre=/bin/mkdir -p /run/aurora-qa
# argv[0] starts with '@' so systemd leaves it running across switch-root.
ExecStart=@/usr/lib/aurora-qa/bin/aurora-qa-spinner @aurora-qa-spinner /run/aurora-qa/spinner.txt
"""


def build_spinner_sampler(out_path: Path) -> Path:
    """Compile the static arm64 splash sampler that a lab Mac's initramfs runs."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cc = "aarch64-linux-gnu-gcc" if platform.machine() != "aarch64" else "gcc"
    source = Path(__file__).with_name("spinner-sample.c")
    subprocess.run([cc, "-O2", "-Wall", "-static", "-o", str(out_path), str(source)], check=True)
    return out_path


def build_qa_overlay_cpio(
    out_path: Path,
    *,
    hw_mode: bool = False,
    inject_initrd_root: Path | None = None,
    extra_modules: list[Path] | None = None,
    extra_bins: list[Path] | None = None,
    extra_files: list[tuple[str, Path]] | None = None,
) -> Path:
    """Write the initramfs QA overlay cpio to out_path.

    Places units under usr/lib/systemd/system/ so distros where
    etc/systemd/system is a symlink (e.g. NixOS initrd) keep all native units.
    When hw_mode=True (real lab Mac), statically pins aurora-initrd-root to
    /run/aurora-qa/esp-partuuid so a failed attach fails safe and never
    touches the Mac's installed ESP/NVMe partitions.
    """
    file_exec = stat.S_IFREG | 0o755
    file_ro = stat.S_IFREG | 0o644
    symlink = stat.S_IFLNK | 0o777

    entries: list[tuple[str, bytes | str, int]] = [
        ("usr/lib/aurora-qa/initrd-attach.sh", INITRD_ATTACH_SH, file_exec),
        ("usr/lib/aurora-qa/initrd-stage.sh", INITRD_STAGE_SH, file_exec),
        ("usr/lib/aurora-qa/collector.sh", COLLECTOR_SH, file_exec),
        ("usr/lib/aurora-qa/pointer.py", POINTER_PY, file_ro),
        ("usr/lib/aurora-qa/silence.sh", SILENCE_SH, file_exec),
        ("usr/lib/aurora-qa/silence.lua", SILENCE_LUA, file_ro),
        ("usr/lib/aurora-qa/silence.conf", SILENCE_CONF, file_ro),
        ("usr/lib/aurora-qa/silence-watch.py", SILENCE_WATCH_PY, file_ro),
        ("usr/lib/systemd/system/aurora-qa-attach.service", ATTACH_UNIT, file_ro),
        ("usr/lib/systemd/system/aurora-qa-stage.service", STAGE_UNIT, file_ro),
        (
            "usr/lib/systemd/system/initrd.target.wants/aurora-qa-attach.service",
            "../aurora-qa-attach.service",
            symlink,
        ),
        (
            "usr/lib/systemd/system/initrd.target.wants/aurora-qa-stage.service",
            "../aurora-qa-stage.service",
            symlink,
        ),
    ]
    if extra_modules:
        for mod in extra_modules:
            if mod and mod.is_file():
                entries.append((f"usr/lib/aurora-qa/modules/{mod.name}", mod.read_bytes(), file_ro))
    if extra_bins:
        for b in extra_bins:
            if b and b.is_file():
                entries.append((f"usr/lib/aurora-qa/bin/{b.name}", b.read_bytes(), file_exec))
    if any(b and b.name == "aurora-qa-spinner" for b in extra_bins or []):
        entries.append(("usr/lib/systemd/system/aurora-qa-spinner.service", SPINNER_UNIT, file_ro))
        entries.append(("usr/lib/systemd/system/initrd.target.wants/aurora-qa-spinner.service",
                        "../aurora-qa-spinner.service", symlink))
        entries.append(("usr/lib/systemd/system/sysinit.target.wants/aurora-qa-spinner.service",
                        "../aurora-qa-spinner.service", symlink))
    if hw_mode:
        hw_dropin = (
            "[Unit]\n"
            "Requires=aurora-qa-attach.service\n"
            "After=aurora-qa-attach.service\n"
            "\n"
            "[Service]\n"
            "Environment=AURORA_ESP_PROPERTY=/run/aurora-qa/esp-partuuid\n"
        )
        entries.extend(
            [
                ("usr/lib/aurora-qa/initrd-watchdog.sh", INITRD_WATCHDOG_SH, file_exec),
                ("usr/lib/systemd/system/aurora-qa-initrd-watchdog.service", INITRD_WATCHDOG_SERVICE, file_ro),
                ("usr/lib/systemd/system/aurora-qa-initrd-watchdog.timer", INITRD_WATCHDOG_TIMER, file_ro),
                (
                    "usr/lib/systemd/system/initrd.target.wants/aurora-qa-initrd-watchdog.timer",
                    "../aurora-qa-initrd-watchdog.timer",
                    symlink,
                ),
                (
                    "usr/lib/systemd/system/emergency.service.d/99-aurora-qa-reboot.conf",
                    EMERGENCY_REBOOT_DROPIN,
                    file_ro,
                ),
            ]
        )
        entries.append(
            ("usr/lib/systemd/system/aurora-initrd-root.service.d/99-aurora-qa.conf", hw_dropin, file_ro)
        )
    if inject_initrd_root is not None:
        entries.append(("usr/lib/aurora/aurora-initrd-root", inject_initrd_root.read_bytes(), file_exec))
        inject_dropin = (
            "[Service]\n"
            "ExecStart=\n"
            "ExecStart=/usr/lib/aurora/aurora-initrd-root\n"
        )
        entries.append(
            ("usr/lib/systemd/system/aurora-initrd-root.service.d/98-qa-inject.conf", inject_dropin, file_ro)
        )

    for dest, src in extra_files or []:
        rel = dest.lstrip("/")
        if not rel or ".." in Path(rel).parts:
            raise ValueError(f"invalid initrd file destination: {dest!r}")
        mode = file_exec if os.access(src, os.X_OK) else file_ro
        entries.append((rel, src.read_bytes(), mode))

    data = build_newc_cpio(entries)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(data)
    return out_path


def concat_initrd(base_initrd: Path, overlay_cpio: Path, out_path: Path) -> Path:
    """Concatenate an unmodified payload initrd with the QA overlay cpio."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as out:
        with base_initrd.open("rb") as inp:
            while True:
                buf = inp.read(4 * 1024 * 1024)
                if not buf:
                    break
                out.write(buf)
        # Pad base initrd to 4-byte boundary so Linux initramfs unpacker sees the next cpio cleanly.
        rem = out.tell() % 4
        if rem:
            out.write(b"\x00" * (4 - rem))
        out.write(overlay_cpio.read_bytes())
    return out_path
