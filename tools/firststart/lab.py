#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""One image chain from an already provisioned, disposable internal installation.

The default lab stub consumes aura-try and loads the image's configured raw
Stage 1. Its target is the dedicated installation, never the lab menu. No
partitioning, bless changes, host GRUB entries, or fallback to a host kernel.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import struct
import subprocess
import sys
import time
from uuid import UUID as Guid
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from qa.firstboot import delivery, hw_runner as hw
from tools.firststart import deadman, prestart
from qa.firstboot.delivery import filesystem_uuid
from qa.firstboot.receipt import require_firmware
if __package__:
    from . import chain, uboot
    from .matrix import loader_version
    from .stage2 import payload as loader_payload
else:
    import chain
    import uboot
    from matrix import loader_version
    from stage2 import payload as loader_payload

# Eligible lab boards and their lock alias sets.
HOSTS = {
    "j316s": ("m1pro", "m1pro-linux", "j316s", "j316s-linux"),
    "j473": ("j473", "j473-linux", "m2mini", "m2mm"),
    "j615": ("j615", "j615-linux"),
}
SWARM = Path(os.environ["AURORA_SWARM_DIR"]) if os.environ.get("AURORA_SWARM_DIR") else None
LANE = os.environ.get("AURORA_LOCK_LANE", "FIRSTBOOT-QA")
UUID = r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}"
MAGIC = b"AURORA-S1-CFG01\0"
EFI = "EFI/BOOT/BOOTAA64.EFI"
INSTALL_CONF = "format=1\nencrypt=0\nlane=testing\n"


def swarm_dir(args=None):
    base = getattr(args, "swarm_dir", None) if args is not None else None
    if base is None:
        base = SWARM
    if base is None:
        raise hw.BootSafetyRefusal("set --swarm-dir or AURORA_SWARM_DIR for lab locks and prestart checker")
    return Path(base)


def lock_lane(args=None):
    lane = getattr(args, "lock_lane", None) if args is not None else None
    lane = LANE if lane is None else lane
    if not isinstance(lane, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", lane):
        raise ValueError("invalid lock lane name")
    return lane


def prestart_checker(args, swarm):
    explicit = getattr(args, "prestart_checker", None) if args is not None else None
    if explicit is not None:
        return Path(explicit)
    env = os.environ.get("AURORA_PRESTART_CHECKER")
    if env:
        return Path(env)
    return swarm / "tools/prestart-check.sh"


def target_host(args, board):
    return getattr(args, "host", None) or HOSTS[board][0]


def pacing_hosts(board, host):
    return tuple(dict.fromkeys((host, board, *HOSTS[board])))


def decode_guest_log(raw):
    """Decode structured guest header strictly and tolerate non-UTF-8 kernel bytes."""
    marker = re.search(rb"(?m)^--- (?:dmesg|kernel journal [0-9a-f]{32})\n", raw)
    if not marker:
        return raw.decode()
    head, body = raw[:marker.end()], raw[marker.end():]
    return head.decode() + body.decode("utf-8", errors="replace")


def valid_uuid(value):
    return isinstance(value, str) and bool(re.fullmatch(UUID, value)) and Guid(value).int != 0


def valid_serial(value):
    return isinstance(value, str) and bool(re.fullmatch("[A-F0-9]{4}-[A-F0-9]{4}", value)) and value != "0000-0000"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def configure(image, esp, path):
    """Fill only the common-raw-v1 installer block. Keep the executable intact."""
    if (not valid_uuid(esp) or image.count(MAGIC) != 1
            or not image.endswith(b"STACKBOT") or path not in ("m1n1/boot.bin", "m1n1/boot-ctxr.bin")):
        raise ValueError("invalid Stage 1 template or target")
    offset = image.index(MAGIC) + len(MAGIC)
    if image[offset:offset + 244] != struct.pack("<I", 1) + bytes(240):
        raise ValueError("Stage 1 template is already configured or unsupported")
    body = struct.pack("<II40s192s", 1, 0, esp.encode(), b";" + path.encode())
    return image[:offset] + body + struct.pack("<I", zlib.crc32(body)) + image[offset + 244:]


def limine_kernel(files):
    """Only one distinct unified kernel can supply image 1 on this lab path."""
    return chain.unified_kernel(files)


def image_plan(archive, board, esp):
    """Measure the ZIP itself, including boot.img, and all bootable ESP inputs."""
    if board not in HOSTS:
        raise ValueError("ineligible lab board")
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        with zipfile.ZipFile(stream) as z:
            names = z.namelist()
            if len(set(names)) != len(names) or "root.img" not in names:
                raise ValueError("expected a complete image ZIP with unique members")
            loader = f"esp/m1n1/boot-{board}.bin"
            confined = f"esp/m1n1/boot-ctxr-{board}.bin"
            target = "m1n1/boot-ctxr.bin" if confined in names else "m1n1/boot.bin"
            template = z.read("esp/aurora/stage1.bin")
            stage1 = configure(template, esp, target)
            stage2 = z.read(loader)
            trees, uboot = loader_payload(stage2, board)
            files = {target: sha(stage2)}
            if confined in names and sha(z.read(confined)) != files[target]:
                raise ValueError("confined and normal Stage 2 differ")
            for name in names:
                rel = name.removeprefix("esp/")
                if (not name.startswith("esp/") or name.endswith("/")
                        or not (rel.lower() == "limine.conf" or rel.lower().startswith(("efi/", "aurora/limine/")))):
                    continue
                if (not re.fullmatch(r"[a-zA-Z0-9._/ +~-]+", rel)
                        or any(not part or part.endswith((" ", ".")) for part in rel.split("/"))
                        or rel.lower() in {name.lower() for name in files}):
                    raise ValueError("unsupported or ambiguous ESP path")
                files[rel] = sha(z.read(name))
            menu = "limine" if "limine.conf" in files else "grub"
            config = "limine.conf" if menu == "limine" else "grub.cfg"
            if EFI not in files or not any(f.lower().endswith(config) for f in files):
                raise ValueError("missing image menu")
            if menu == "limine":
                limine_kernel(files)
            root_uuid = filesystem_uuid(z, "root.img")
            boot_uuid = filesystem_uuid(z, "boot.img")
            if root_uuid == boot_uuid:
                raise ValueError("same boot and root filesystem")
            with z.open("boot.img") as boot:
                boot_hash = hashlib.file_digest(boot, "sha256").hexdigest()
            boot_size = z.getinfo("boot.img").file_size
            if not 0 < boot_size <= 2**31:
                raise ValueError("invalid boot image size")
    return stage1, dict(payload_sha256=digest, boot_sha256=files[target], menu=menu,
                        menu_sha256=files[EFI], stage1_sha256=sha(stage1), board=board,
                        stage1_template_sha256=sha(template), stage1=loader_version(stage1),
                        stage2=loader_version(stage2),
                        root_uuid=root_uuid, boot_uuid=boot_uuid,
                        dtb_sha256=sorted({sha(t) for t in trees}), uboot_sha256=sha(uboot),
                        files=files, boot_size=boot_size, boot_img_sha256=boot_hash)


@contextmanager
def locks(board, recovery, nonce, *, swarm=None, lane=None, host=None):
    swarm = swarm_dir() if swarm is None else Path(swarm)
    lane = lock_lane() if lane is None else lane
    held = []
    try:
        for name in HOSTS[board]:
            try:
                subprocess.run(["zsh", swarm / "lock.sh", "take", name, lane, f"internal SSD first start {nonce}"],
                               check=True, timeout=10, stdout=subprocess.PIPE, text=True)
            except subprocess.TimeoutExpired:
                try:
                    require_locks([name], nonce, swarm=swarm, lane=lane)
                    held.append(name)
                except hw.BootSafetyRefusal:
                    pass
                raise
            except subprocess.CalledProcessError as exc:
                if exc.stdout:
                    print(exc.stdout.strip(), file=sys.stderr)
                raise
            held.append(name)
        require_locks(held, nonce, swarm=swarm, lane=lane)
        yield host or HOSTS[board][0]
    finally:
        if recovery:
            print(f"RECOVERY PENDING for {board}, keeping locks {held} until recovery is verified. "
                  f"See {recovery[0]}", file=sys.stderr)
        else:
            release(held, nonce, swarm=swarm, lane=lane)


def parse(text):
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key in fields:
            raise ValueError("invalid or duplicate lab observation")
        fields[key] = value
    return fields


# aurora-bless returns a display name, including a success exit status
# for an unresolved target. Require one unambiguous, marked candidate.
# Store only the digest so volume names stay off the evidence path.
SELECTION = r"""
qa_firststart_selection() {
    local current next listing line name matches=0 marked=0
    local pattern='^([* ])[1-9][0-9]*[)] (.+)$'
    current=$(aurora-bless --get-boot) || return 1
    next=$(aurora-bless --next --get-boot) || return 1
    [[ "$current" = "$next" && "$current" != "No boot target set" &&
       "$current" =~ [^[:space:]] && ! "$current" =~ [[:cntrl:]] ]] || return 1
    listing=$(aurora-bless --list-volumes) || return 1
    while IFS= read -r line; do
        [[ "$line" =~ $pattern ]] || return 1
        name=${BASH_REMATCH[2]}
        if [[ ${BASH_REMATCH[1]} = '*' ]]; then
            [[ "$name" = "$current" ]] || return 1
            (( marked += 1 ))
        fi
        if [[ "$name" = "$current" ]]; then (( matches += 1 )); fi
    done <<< "$listing"
    (( marked == 1 && matches == 1 )) || return 1
    printf '%s\n' "$current" | sha256sum | cut -d' ' -f1
}
"""


def selection(info):
    value = info.get("boot_selection_sha256")
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("missing firmware boot selection")
    return value


UNMOUNTED = r"""
qa_firststart_unmounted() {
    local mounts
    mounts=$(lsblk -nro MOUNTPOINTS "$1") && [[ -z "$mounts" ]]
}
"""


INVENTORY = UNMOUNTED + r"""set -euo pipefail
[[ $(tr '\0' '\n' </proc/device-tree/compatible | head -1) = apple,$board ]]
sh -s -- /proc/device-tree/chosen <<'FIRMWARE'
""" + (HERE / "lab-firmware.sh").read_text() + r"""FIRMWARE
refuse() { echo "$*" >&2; exit 2; }
""" + SELECTION + r"""
selected=$(qa_firststart_selection) || refuse "missing, ambiguous or different default and next boot targets"
printf 'boot_selection_sha256=%s\n' "$selected"
prod=$(findmnt -nro SOURCE /boot/efi) || refuse "production ESP not mounted"
[[ "$prod" =~ ^/dev/nvme0n1p[0-9]+$ ]] || refuse "production ESP not on internal SSD"
[[ $(findmnt -nro TARGET /boot/efi) = /boot/efi ]] || refuse "expected /boot/efi mount"
running_esp=$(tr -d '\0' </proc/device-tree/chosen/aurora,efi-system-partition) ||
    refuse "missing running ESP identity"
[[ "$running_esp" = "$(lsblk -ndo PARTUUID "$prod")" ]] || refuse "mounted ESP differs from running ESP"
[[ ! -e /proc/device-tree/chosen/aurora,trial ]] || refuse "already in a trial"
[[ -d /boot/efi/m1n1 ]] || refuse "missing production trial directory"
for b in /sys/class/power_supply/*; do
    [[ -f "$b/type" && $(cat "$b/type") = Battery ]] || continue
    # Peripherals also expose a Battery on AC-powered desktops.
    [[ -r "$b/scope" && $(cat "$b/scope") = Device ]] && continue
    [[ $(cat "$b/capacity") -ge 40 ]] || refuse "battery under 40%"
done
for label in ESP BOOT ROOT; do
    dev=$(lsblk -nrpo NAME,PARTLABEL /dev/nvme0n1 | awk -v l="QA-FIRSTSTART-$label" '$2==l {print $1}')
    [[ "$dev" =~ ^/dev/nvme0n1p[0-9]+$ && "$dev" != "$prod" ]] ||
        { echo "no unique dedicated QA-FIRSTSTART-$label" >&2; exit 2; }
    qa_firststart_unmounted "$dev" || refuse "cannot verify unmounted QA-FIRSTSTART-$label"
    part=$(lsblk -ndo PARTUUID "$dev")
    owner=$(lsblk -nrpo NAME,PARTUUID | awk -v u="$part" 'tolower($2)==tolower(u) {print $1}')
    [[ "$owner" = "$dev" ]]
    owner=$(readlink -f "/dev/disk/by-partuuid/$part")
    [[ "$owner" = "$dev" ]]
    fs=$(lsblk -ndo UUID "$dev")
    if [[ -n $fs ]]; then
        owner=$(lsblk -nrpo NAME,UUID | awk -v u="$fs" 'tolower($2)==tolower(u) {print $1}')
        [[ "$owner" = "$dev" ]]
    elif [[ $preparation != 1 ]]; then
        refuse "unformatted dedicated QA-FIRSTSTART-$label"
    fi
    if [[ "$label" = ESP ]]; then
        size=$(lsblk -bdno SIZE "$dev")
        printf 'esp_bytes=%s\n' "$size"
    fi
    printf '%s_uuid=%s\n' "$label" "$fs"
    printf '%s=%s\n' "$label" "$part"
done
printf 'outer_stage1=%s\n' "$(tr -d '\0' </proc/device-tree/chosen/aurora,aura-stage1-version)"
printf 'production=%s\n' "$(lsblk -ndo PARTUUID "$prod")"
root_source=$(findmnt -nro SOURCE /)
host_root_uuid=$(findmnt -nro UUID /)
host_root_type=$(findmnt -nro FSTYPE /)
host_root_path=$(findmnt -nro FSROOT /)
printf 'root_source=%s\nhost_root_uuid=%s\nhost_root_type=%s\nhost_root_path=%s\n' \
    "$root_source" "$host_root_uuid" "$host_root_type" "$host_root_path"
printf 'loader=%s\n' "$(sha256sum /boot/efi/EFI/BOOT/BOOTAA64.EFI)"
printf 'boot_id=%s\n' "$(cat /proc/sys/kernel/random/boot_id)"
"""


def check_host_root(info):
    """The same source path can refer to a different filesystem after a reboot."""
    identity = info.get("host_root_uuid")
    path = info.get("host_root_path")
    if (not info.get("root_source") or not valid_uuid(identity)
            or identity in (info.get("BOOT_uuid"), info.get("ROOT_uuid"))
            or not info.get("host_root_type") or not isinstance(path, str) or not path.startswith("/")):
        raise ValueError("missing or inconsistent production root identity")


def inventory(host, board, *, announce=False, preparation=False):
    result = hw._ssh(host, f"board={board}\npreparation={int(preparation)}\n" + INVENTORY, check=False)
    info = parse(result.stdout)
    if result.returncode and not {"system_firmware", "stub_firmware"} <= info.keys():
        raise hw.BootSafetyRefusal(result.stderr.strip() or "cannot read firmware")
    require_firmware(info)
    if announce:
        print(f"system firmware: {info['system_firmware']}", flush=True)
        print(f"stub firmware: {info['stub_firmware']}", flush=True)
    if result.returncode:
        raise hw.BootSafetyRefusal(result.stderr.strip() or "lab storage or power preflight failed")
    selection(info)
    ids = [info[name] for name in ("ESP", "BOOT", "ROOT", "production")]
    if len(set(ids)) != 4 or not all(valid_uuid(v) for v in ids):
        raise ValueError("expected four separate internal partitions")
    size = info.get("esp_bytes", "")
    if not re.fullmatch("[1-9][0-9]*", size) or int(size) % 4096:
        raise ValueError("missing or unaligned lab ESP size")
    if not info.get("outer_stage1"):
        raise ValueError("missing installed Stage 1 identity")
    if not preparation:
        if not valid_uuid(info.get("BOOT_uuid")) or not valid_uuid(info.get("ROOT_uuid")):
            raise ValueError("missing or invalid test filesystem UUID")
        if not valid_serial(info.get("ESP_uuid")):
            raise ValueError("missing or invalid ESP serial")
    check_host_root(info)
    if not valid_uuid(info.get("boot_id")) or not info.get("loader"):
        raise ValueError("missing boot or EFI observation")
    return info


def check_blank_slots(board, before, plan, devices):
    """Compare a staged plan with an unformatted reservation. Never authorize writes."""
    labels = ("ESP", "BOOT", "ROOT")
    if plan["scope"] != "offline-provisioning" or plan["board"] != board:
        raise ValueError("different board or missing staging plan")
    if any(before[key + "_uuid"] for key in labels):
        raise ValueError("expected unformatted trial partitions")
    ids = plan["install_ids"]
    fixed = ids is None
    part = plan if fixed else ids
    serial = plan["fixed_esp_serial"] if fixed else ids["esp_serial"]
    partitions = [plan["esp_partuuid"], part["boot_partuuid"], part["root_partuuid"]]
    originals = [plan["boot_uuid"], plan["root_uuid"]]
    if (not valid_serial(serial) or not all(valid_uuid(v) for v in partitions + originals)
            or len(set(partitions + originals)) != 5 or partitions != [before[key] for key in labels]):
        raise ValueError("different or invalid reserved partition identities")
    wanted = {serial, *originals}
    if not fixed:
        initial = dict(before, ESP_uuid=serial, BOOT_uuid=originals[0], ROOT_uuid=originals[1])
        rotated = read_install_ids("".join(f"{key}={value}\n" for key, value in ids.items()),
                                   initial, image_esp_serial=plan["image_esp_serial"])
        wanted.update(rotated.values())
    if (not isinstance(devices, list) or not all(isinstance(row, dict) for row in devices)
            or len({row["name"] for row in devices}) != len(devices)):
        raise ValueError("incomplete or ambiguous device inventory")
    existing = set()
    for row in devices:
        for key in ("uuid", "partuuid"):
            value = row[key]
            if value is not None:
                if not isinstance(value, str) or not value:
                    raise ValueError("invalid device identifier")
                existing.add(value.casefold())
    if any(value.casefold() in existing for value in wanted):
        raise ValueError("proposed installation ID already present")
    minimum = [chain.menu.esp_length(plan["esp_blocks"]) * 4096,
               plan["sizes"]["boot.img"], plan["sizes"]["root.img"]]
    prior = 0
    for label, guid, size in zip(labels, partitions, minimum):
        target, = (row for row in devices if row["partlabel"] == "QA-FIRSTSTART-" + label)
        match = re.fullmatch(r"/dev/nvme0n1p([1-9][0-9]*)", target["name"])
        if (not match or int(match[1]) <= prior or target["partuuid"] != guid
                or sum((row["partuuid"] or "").casefold() == guid for row in devices) != 1
                or target["uuid"] is not None or target["fstype"] is not None
                or target["mountpoints"] != [None] or type(size) is not int or size <= 0 or size % 4096
                or type(target["size"]) is not int or target["size"] < size or target["size"] % 4096
                or (label == "ESP" and str(target["size"]) != before["esp_bytes"])):
            raise ValueError("incorrect, occupied or undersized trial partition " + label)
        prior = int(match[1])


def installer_ids(meta, archive, plan):
    """Use the exact installer layout. Only Ubuntu currently preserves image IDs."""
    entry, = meta["os_list"]
    loader = entry["aurora_stage2"]
    board = plan["board"]
    if (entry["package"] != archive.name or entry["aurora_stage1"]["kind"] != "common-raw-v1"
            or board + "ap" not in entry["aurora_stage1"]["qualified_machines"]
            or loader["kind"] != "board-file-v1"
            or loader["board_members"][board + "ap"] != f"esp/m1n1/boot-{board}.bin"):
        raise ValueError("installer metadata differs from the ZIP or board")
    if "aurora_install_ids" not in entry:
        serial = delivery.fixed_esp_serial(entry)
        if serial is None:
            raise ValueError("missing install-ids metadata for this layout")
        plan["fixed_esp_serial"] = serial
        return None
    ids = entry["aurora_install_ids"]
    if (not isinstance(ids, dict) or ids.get("kind") != "install-ids-v1" or not valid_serial(ids.get("esp_serial"))
            or ids.get("boot_uuid") != plan["boot_uuid"] or ids.get("root_uuid") != plan["root_uuid"]):
        raise ValueError("installer metadata differs from the ZIP or board")
    plan["image_esp_serial"] = ids["esp_serial"]
    return ids


def check_metadata(args, plan):
    """Never infer permission to skip ID rotation from a missing file on disk."""
    out = getattr(args, "out", None)
    if out is not None and Path(out).parent.is_dir():
        raw = delivery.verify_signature(args.catalog, args.catalog_key, Path(out).parent)
    else:
        with tempfile.TemporaryDirectory(prefix="firststart-sig-") as scratch:
            raw = delivery.verify_signature(args.catalog, args.catalog_key, Path(scratch))
    record = delivery.measure(raw, args.models, args.archive)
    model, = (row for row in json.loads(raw)["models"] if row["deviceIdentifier"] == "apple," + args.board)
    data = args.metadata.read_bytes()
    if (record["payload_sha256"] != plan["payload_sha256"]
            or "sha256:" + sha(data) != model["metadataDigest"]):
        raise ValueError("installer metadata or ZIP differs from signed delivery")
    meta = json.loads(data)
    if meta["os_list"][0]["installation_profile"] != record["profile"]:
        raise ValueError("installer metadata profile differs from signed delivery")
    installer_ids(meta, args.archive, plan)
    blocks = delivery.installer_esp_blocks(raw, data, record, args.archive, boot_size=plan["boot_size"])
    plan.update(metadata_sha256=sha(data), catalog_sha256=record["catalog_sha256"], esp_blocks=blocks)


def read_install_ids(text, before, *, image_esp_serial=None):
    """The image initramfs writes to these partition IDs before the guest runs."""
    if "\r" in text:
        raise ValueError("unexpected carriage return in install-ids")
    ids = parse(text)
    expected = dict(format="1", boot_partuuid=before["BOOT"], root_partuuid=before["ROOT"],
                    image_boot_uuid=before["BOOT_uuid"], image_root_uuid=before["ROOT_uuid"],
                    esp_serial=before["ESP_uuid"])
    serial = ids.get("image_esp_serial")
    changed = {"BOOT_uuid": ids.get("boot_uuid"), "ROOT_uuid": ids.get("root_uuid")}
    if (ids.keys() != expected.keys() | {"image_esp_serial", "boot_uuid", "root_uuid"}
            or any(ids.get(k) != v for k, v in expected.items())
            or (image_esp_serial is not None and serial != image_esp_serial)
            or not valid_serial(serial) or not valid_serial(before["ESP_uuid"]) or serial == before["ESP_uuid"]
            or not all(valid_uuid(v) for v in changed.values()) or len(set(changed.values())) != 2
            or set(changed.values()) & set(before.values())):
        raise ValueError("install-ids must name the reserved partitions and fresh filesystem UUIDs")
    return changed


def expected_return(before, plan):
    # Only the test filesystems change IDs. GPT and all host identities are fixed.
    installed = plan["installed"]
    original = dict(BOOT_uuid=plan["boot_uuid"], ROOT_uuid=plan["root_uuid"])
    if (not isinstance(installed, dict) or installed.keys() != original.keys()
            or any(before.get(k) != v for k, v in original.items())):
        raise ValueError("inconsistent original or installed filesystem IDs")
    if "fixed_esp_serial" in plan:
        if installed != original or plan["fixed_esp_serial"] != before["ESP_uuid"]:
            raise ValueError("fixed installer IDs changed")
    elif (not all(valid_uuid(v) for v in installed.values()) or len(set(installed.values())) != 2
          or set(installed.values()) & set(before.values())):
        raise ValueError("expected two fresh installer UUIDs")
    return {**before, **installed}


def check_measurements(guest, plan):
    """Check what each loader actually handed to the next stage on the nested trial."""
    grub = uboot.shim_grub(plan["files"])
    roles = ("stage1/next-stage", "stage1/next-stage", "stage2/dtb", "stage2/kernel")
    roles += ("u-boot/efi-image",) * (3 if grub else 2)
    if {k for k in guest if k.startswith("measurement")} != {f"measurement{i}" for i in range(len(roles))}:
        raise ValueError("missing or extra loader measurement")
    values = []
    for i, role in enumerate(roles):
        label, _, digest = guest[f"measurement{i}"].rpartition("/")
        if label != role or not re.fullmatch("[a-f0-9]{64}", digest) or digest == "0" * 64:
            raise ValueError(f"invalid loader measurement {i}")
        values.append(digest)
    stub, board, dtb, loader, menu = values[:5]
    kernel = values[-1]
    if (stub != plan["stage1_sha256"] or board != plan["boot_sha256"] or dtb not in plan["dtb_sha256"]
            or loader != plan["uboot_sha256"] or menu != plan["menu_sha256"]
            or menu != plan["files"].get(EFI) or kernel in values[:-1]):
        raise ValueError("loader measurement differs from the delivery")
    if grub:
        # U-Boot measures shim twice. The GRUB digest comes from the verified ESP.
        if plan["menu"] != "grub" or values[5] != menu or kernel == grub:
            raise ValueError("unexpected shim or kernel measurement")
        return loader, menu, grub, kernel
    if plan["menu"] == "limine" and limine_kernel(plan["files"]) != kernel:
        raise ValueError("unified kernel measurement differs from the delivery")
    return loader, menu, kernel


def guest_command(guest, plan):
    encoded = guest.get("bootargs_hex")
    if not isinstance(encoded, str) or not re.fullmatch(r"[a-f0-9]+", encoded):
        raise ValueError("missing or invalid guest kernel command")
    return chain.check_root({"bootargs": bytes.fromhex(encoded)}, plan)


def validate_guest(log, plan, before, after, trial, release, *, prestart_proof=None):
    check_host_root(before)
    check_host_root(after)
    header, sep, body = log.partition("\n--- ")
    source, _, dmesg = body.partition("\n")
    guest = parse(header)
    expected = dict(board="apple," + plan["board"], trial=trial, esp=before["ESP"],
                    root=before["ROOT"], root_type="btrfs", root_path="/root",
                    kernel=release, efi=plan["menu_sha256"],
                    system_firmware=before["system_firmware"], stub_firmware=before["stub_firmware"])
    expected["root_uuid"] = plan["installed"]["ROOT_uuid"]
    if not sep or any(guest.get(k) != v for k, v in expected.items()):
        raise ValueError("wrong test system or boot path")
    kernel = check_measurements(guest, plan)[-1]
    command = guest_command(guest, plan)
    if prestart_proof is not None and (kernel, command) != (
            prestart_proof.get("kernel"), prestart_proof.get("command_sha256")):
        raise ValueError("guest kernel or command differs from the prestart model")
    # The trial Stage 1 inherits chosen variables from the installed stub.
    # The outer version wins, then the trial's configured ESP wins. Identify
    # the inner loader by the measured file, spent marker and selected ESP.
    if guest.get("stage1") != before["outer_stage1"] or guest.get("stage2") != plan["stage2"]:
        raise ValueError("missing loader handoff")
    if (not valid_uuid(guest.get("boot_id")) or
            len({guest["boot_id"], before["boot_id"], after["boot_id"]}) != 3):
        raise ValueError("need three distinct boots")
    for key, value in expected_return(before, plan).items():
        if key != "boot_id" and after.get(key) != value:
            raise ValueError("production state changed: " + key)
    journal = "kernel journal " + guest["boot_id"].replace("-", "")
    if (source not in ("dmesg", journal) or not dmesg.endswith("--- complete\n")
            or re.search(r"(?m)^--- (?:dmesg|kernel journal|complete)\b", dmesg[:-len("--- complete\n")])
            or f"Linux version {release} " not in dmesg
            or not re.search(r"(?i)efi: .*U-Boot", dmesg)
            or re.search(r"(?i)SError Interrupt|Kernel panic|Oops:|AURORA_UBOOT_BOOT: fallback|aurora\.qa=", dmesg)):
        raise ValueError("missing EFI/kernel evidence or failed boot")
    return guest


def check_cleanup(record, guest, log):
    expected = f"esp-clean-v1 {guest['trial']} {guest['boot_id']} {sha(log)}\n".encode()
    if record != expected:
        raise ValueError("missing or mismatched guest ESP cleanup record")


MOUNT_POINT = r"""set -euo pipefail
m=$(mktemp -d /run/firststart.XXXXXXXX)
cleanup() { if mountpoint -q "$m"; then umount "$m"; fi; rmdir "$m"; }
trap cleanup EXIT
"""

MOUNT = MOUNT_POINT + r"""mount -t vfat -o ro,nosuid,nodev,noexec /dev/disk/by-partuuid/"$esp" "$m"
"""


# Require the same disposable Btrfs root the guest has to observe.
MOUNT_ROOT = r"""
[[ "$(lsblk -ndo FSTYPE "$root")" = btrfs ]]
mount -t btrfs -o ro,nosuid,nodev,noexec,nologreplay,subvol=root "$root" "$m"
[[ "$(findmnt -nro UUID "$m")" = "$root_uuid" && "$(findmnt -nro FSROOT "$m")" = /root ]]
"""


CLEANUP_RECORD = r"""
for dir in etc etc/aurora-firststart; do
    [[ -d "$m/$dir" && ! -L "$m/$dir" ]]
done
note="$m/etc/aurora-firststart/esp-clean"
pending="$note.pending"
qa_firststart_record() {
    [[ -f "$1" && ! -L "$1" ]] && [[ "$(stat -c '%u:%g:%a:%h' "$1")" = 0:0:600:1 ]]
}
"""


def mounted_marker_guard(plan):
    """Catch a second GRUB locator even when its filesystem UUID is different."""
    if plan["menu"] == "limine":
        return ""
    if plan["menu"] != "grub" or not valid_uuid(plan["boot_uuid"]):
        raise ValueError("invalid boot marker identity")
    return f"marker=aurora-boot-{plan['boot_uuid']}\n" + r"""
set -euo pipefail
mounts=$(findmnt -nro SOURCE,FSROOT,TARGET)
seen_esp=0
while read -r source subtree volume; do
    [[ "$source" =~ ^/dev/nvme0n1p[0-9]+$ && "$subtree" == / ]] || continue
    # Raw findmnt uses hex escapes for unusual paths. Never guess a path.
    [[ -n "$volume" && "$volume" != *\\* ]]
    if [[ "$volume" == /boot/efi ]]; then seen_esp=1; fi
    for directory in "$volume/grub" "$volume/grub2"; do
        [[ -d "$directory" ]] || continue
        duplicate=$(LC_ALL=C find -H "$directory" -maxdepth 1 -iname "$marker" -print -quit)
        if [[ -n "$duplicate" ]]; then
            echo "duplicate GRUB Boot marker on $source" >&2
            exit 2
        fi
    done
done <<<"$mounts"
[[ "$seen_esp" = 1 ]]
"""


def _private_mount_ns(script):
    """Run mount-using remote checks in a private mount namespace so a dropped SSH session cannot strand a mount."""
    if "\nFIRSTSTART_UNSHARE\n" in "\n" + script + "\n":
        raise ValueError("unexpected namespace sentinel in remote script")
    return "unshare --mount --propagation private bash <<'FIRSTSTART_UNSHARE'\n" + script + "\nFIRSTSTART_UNSHARE\n"


def check_target(host, before, plan):
    # No writes to the trial partitions. The installer has already staged
    # the root observer. Insist on the exact service, boot and EFI bytes.
    if before["ROOT_uuid"] != plan["root_uuid"] or before["BOOT_uuid"] != plan["boot_uuid"]:
        raise ValueError("boot or root filesystem differs from the ZIP")
    script = f"esp={before['ESP']}\n" + MOUNT + mounted_marker_guard(plan) + """
[[ ! -e "$m/first-start.log" && ! -e "$m/aura-try" && ! -e "$m/uboot.env" && ! -e "$m/ubootefi.var" ]]
[[ ! -e "$m/startup.nsh" && ! -e "$m/extlinux/extlinux.conf" && ! -e "$m/boot.scr" ]]
stale=$(find "$m" -type f -iname 'grub-*.env' -print -quit)
[[ -z "$stale" ]]
"""
    fixed = "fixed_esp_serial" in plan
    if fixed:
        if plan["fixed_esp_serial"] != before["ESP_uuid"]:
            raise ValueError("ESP serial differs from signed partition metadata")
        script += '[[ ! -e "$m/aurora/install-ids" ]]\n'
    else:
        script += """
[[ -f "$m/aurora/install-ids" && $(stat -c %s "$m/aurora/install-ids") -lt 1024 ]]
# Check on the host before SSH text decoding can normalize CRLF.
awk '/\\r/ {exit 1}' "$m/aurora/install-ids"
cat "$m/aurora/install-ids"
# Neither new ID may already belong to a filesystem on this machine.
lsblk -nrpo NAME,UUID | awk -F'[= ]+' 'NR==FNR {if ($1=="boot_uuid"||$1=="root_uuid") ids[tolower($2)]=1; next}
    tolower($2) in ids {exit 1}' "$m/aurora/install-ids" -
"""
    script += f'[[ $(sha256sum "$m/omarchy/install.conf" | cut -d" " -f1) = {sha(INSTALL_CONF.encode())} ]]\n'
    for name, digest in plan["files"].items():
        script += f'[[ $(sha256sum "$m"/{shlex.quote(name)} | cut -d" " -f1) = {digest} ]]\n'
    script += f"""
umount "$m"
boot=/dev/disk/by-partuuid/{before['BOOT']}
[[ $(head -c {plan['boot_size']} "$boot" | sha256sum | cut -d" " -f1) = {plan['boot_img_sha256']} ]]
root=/dev/disk/by-partuuid/{before['ROOT']}
root_uuid={before['ROOT_uuid']}
""" + MOUNT_ROOT + CLEANUP_RECORD + f"""
[[ ! -e "$note" && ! -L "$note" ]]
qa_firststart_record "$pending"
[[ "$(stat -c %s "$pending")" = 0 ]]
for dir in usr usr/local usr/local/lib usr/local/lib/systemd usr/local/lib/systemd/system; do
    [[ -d "$m/$dir" && ! -L "$m/$dir" ]]
done
for file in payload.sha256 observe firmware; do
    path="$m/etc/aurora-firststart/$file"
    [[ -f "$path" && ! -L "$path" ]]
done
[[ $(cat "$m/etc/aurora-firststart/payload.sha256") = {plan['payload_sha256']} ]]
[[ $(sha256sum "$m/etc/aurora-firststart/observe" | cut -d" " -f1) = {sha((HERE / 'lab-observer.sh').read_bytes())} ]]
[[ $(sha256sum "$m/etc/aurora-firststart/firmware" | cut -d" " -f1) = {sha((HERE / 'lab-firmware.sh').read_bytes())} ]]
units="$m/usr/local/lib/systemd/system"
unit="$units/lab-guest.service"
[[ -f "$unit" && ! -L "$unit" ]]
[[ -d "$units/sysinit.target.wants" && ! -L "$units/sysinit.target.wants" ]]
[[ "$(readlink "$units/sysinit.target.wants/lab-guest.service")" = ../lab-guest.service ]]
[[ $(sha256sum "$unit" | cut -d" " -f1) = {sha((HERE / 'lab-guest.service').read_bytes())} ]]
# A mask or a local replacement can suppress the observer and its reboot.
# Resolve persistent guest overrides inside this root. Skip source comments.
# systemd 262 reports disabled for a vendor wants link under /usr/local.
# Check both the unit and the resolved dependency inside the guest root.
for prefix in "" sysinit.target.wants/; do
    systemd-analyze --root="$m" cat-config systemd/system{{,.control,.attached}}/"$prefix"lab-{{guest,}}.service |
        sed '/^#/d; /^$/d' | cmp - <(sed '/^#/d; /^$/d' "$unit")
done
"""
    text = hw._ssh(host, _private_mount_ns(script), timeout=150).stdout
    if fixed:
        if text:
            raise ValueError("unexpected install-ids on fixed-ID image")
        plan["installed"] = dict(BOOT_uuid=plan["boot_uuid"], ROOT_uuid=plan["root_uuid"])
    else:
        plan["installed"] = read_install_ids(text, before, image_esp_serial=plan.get("image_esp_serial"))
        plan["image_esp_serial"] = parse(text)["image_esp_serial"]


def installed_limine(archive, before, plan):
    """Predict the initrd's selector rewrite from the verified original bytes."""
    with zipfile.ZipFile(archive) as z:
        return rewritten_limine(z.read("esp/limine.conf"), before, plan)


def rewritten_limine(source, before, plan):
    if sha(source) != plan["files"]["limine.conf"]:
        raise ValueError("changed Limine configuration")
    after = expected_return(before, plan)
    if "fixed_esp_serial" not in plan:
        if (not valid_serial(plan.get("image_esp_serial")) or not valid_serial(after["ESP_uuid"])
                or plan["image_esp_serial"] == after["ESP_uuid"]):
            raise ValueError("invalid Limine ESP serial change")
        # Match aurora_ids_rewrite_file, including its substitution order.
        for key, value in (("boot_uuid", "BOOT_uuid"), ("root_uuid", "ROOT_uuid"),
                           ("image_esp_serial", "ESP_uuid")):
            source = re.sub(re.escape(plan[key].encode()), after[value].encode(), source, flags=re.I)
    return sha(source)


def read_guest(host, after, plan):
    # Only an initramfs rotating the IDs writes a marker on the disposable Boot.
    # Recheck its contents from the returned OS, independently of guest output.
    script = production_guard(after) + f"esp={after['ESP']}\n" + MOUNT
    if plan.get("menu") == "limine":
        expected = plan.get("installed_limine_sha256")
        if not isinstance(expected, str) or not re.fullmatch("[a-f0-9]{64}", expected):
            raise ValueError("missing expected Limine configuration")
        script += f'''
[[ -f "$m/limine.conf" && ! -L "$m/limine.conf" ]]
[[ $(sha256sum "$m/limine.conf" | cut -d" " -f1) = {expected} ]]
'''
    script += f'''
base64 -w0 "$m/first-start.log"
umount "$m"
mount -t ext4 -o ro,noload,nosuid,nodev,noexec /dev/disk/by-partuuid/{after['BOOT']} "$m"
[[ ! -L "$m/aurora" && ! -L "$m/aurora/install-ids.applied" ]]
'''
    if "fixed_esp_serial" in plan:
        script += '[[ ! -e "$m/aurora/install-ids.applied" ]]\n'
    else:
        script += f'''
printf 'boot_uuid=%s\\nroot_uuid=%s\\n' {after['BOOT_uuid']} {after['ROOT_uuid']} | cmp - "$m/aurora/install-ids.applied"
'''
    # The SSH helper uses text mode. Preserve CRLF and hash the exact ESP bytes.
    return base64.b64decode(hw._ssh(host, _private_mount_ns(script)).stdout, validate=True)


def read_cleanup(host, after):
    script = production_guard(after) + UNMOUNTED + MOUNT_POINT + f"""
root=/dev/disk/by-partuuid/{after['ROOT']}
root_uuid={after['ROOT_uuid']}
qa_firststart_unmounted "$root"
""" + MOUNT_ROOT + CLEANUP_RECORD + r"""
[[ ! -e "$pending" && ! -L "$pending" ]]
qa_firststart_record "$note"
size=$(stat -c %s "$note")
[[ "$size" -lt 256 ]]
base64 -w0 "$note"
"""
    return base64.b64decode(hw._ssh(host, _private_mount_ns(script)).stdout, validate=True)


def production_guard(expected):
    # The controller exchange can outlive the boot that passed inventory.
    # Check in the same shell that changes trial files or requests a reboot.
    return SELECTION + f"""set -euo pipefail
selected=$(qa_firststart_selection)
boot_id=$(cat /proc/sys/kernel/random/boot_id)
mountpoint=$(findmnt -nro TARGET /boot/efi)
prod=$(findmnt -nro SOURCE /boot/efi)
partition=$(lsblk -ndo PARTUUID "$prod")
[[ "$selected" = {selection(expected)} && "$boot_id" = {shlex.quote(expected['boot_id'])} &&
   "$mountpoint" = /boot/efi && "$partition" = {shlex.quote(expected['production'])} ]] ||
    {{ echo "production changed before trial file operation" >&2; exit 2; }}
"""


def startup_guard(pre, plan):
    slot = "/boot/efi/" + pre["stage2_slot"]
    partitions = pre["trial_partitions"]
    uuids = pre["trial_uuids"]
    if len(partitions) != 3 or len(uuids) != 3:
        raise ValueError("missing trial partition identities")
    pairs = [value for pair in zip(partitions, uuids) for value in pair]
    fresh = [plan["installed"][key] for key in ("BOOT_uuid", "ROOT_uuid")
             if plan["installed"][key] not in uuids]
    return hw.GRUB_HOST + production_guard(pre) + mounted_marker_guard(plan) + UNMOUNTED + f"""
# Recheck identities, uniqueness and mount state after the controller exchange.
partitions=$(lsblk -nrpo NAME,PARTUUID)
filesystems=$(lsblk -nrpo NAME,UUID)
set -- {shlex.join(pairs)}
while (( $# )); do
    part=$1
    fs=$2
    shift 2
    link=/dev/disk/by-partuuid/$part
    dev=$(readlink -f "$link")
    [[ "$dev" =~ ^/dev/nvme0n1p[0-9]+$ ]]
    owner=$(awk -v id="$part" 'tolower($2)==tolower(id) {{ print $1 }}' <<<"$partitions")
    [[ "$owner" = "$dev" ]]
    owner=$(awk -v id="$fs" 'tolower($2)==tolower(id) {{ print $1 }}' <<<"$filesystems")
    [[ "$owner" = "$dev" ]]
    qa_firststart_unmounted "$link" || exit 2
done
for fs in {shlex.join(fresh)}; do
    owner=$(awk -v id="$fs" 'tolower($2)==tolower(id) {{ print $1 }}' <<<"$filesystems")
    [[ -z "$owner" ]]
done
next_entry=$(qa_env next_entry)
# Bash normally clears errexit inside command substitutions. The host
# helper prints its fallback even if its saved_entry read failed.
saved=$(
    set -e
    qa_saved
)
[[ -z "$next_entry" && "$saved" = {shlex.quote(pre['saved_entry'])} ]]
[[ "$(sha256sum {shlex.quote(slot)} | cut -d' ' -f1)" = {pre['stage2_sha']} ]]
"""


def arm(host, pre, plan, trial):
    # A unique file on the production ESP, then the normal consume-before-
    # boot marker. Do not change the default stub, boot.bin or GRUB state.
    remote = "/boot/efi/" + trial
    script = startup_guard(pre, plan) + f"""
[[ "$(sha256sum /run/{Path(trial).name} | cut -d' ' -f1)" = {plan['stage1_sha256']} ]]
[[ -d /boot/efi/m1n1 && ! -e /boot/efi/aura-try && ! -e {remote} ]]
set -C
cat /run/{Path(trial).name} > {remote}
sync -f {remote}
[[ "$(sha256sum {remote} | cut -d' ' -f1)" = {plan['stage1_sha256']} ]]
printf 'armed\\n%s\\n' {trial} > /boot/efi/aura-try
sync -f /boot/efi/aura-try
printf 'armed\\n%s\\n' {trial} | cmp - /boot/efi/aura-try
"""
    hw._ssh(host, script)


def reboot_trial(host, pre, plan, trial, nonce=None):
    # An independent reset may have consumed the marker while the controller
    # confirmed its deadline. Never request a second reboot on that boot.
    if nonce is None:
        match = re.fullmatch(r"m1n1/fs-([0-9a-f]{16})\.bin", trial)
        nonce = match[1] if match else ""
    sentinel = f"FIRSTSTART_REBOOT_REQUESTED {nonce}"
    script = startup_guard(pre, plan) + f"""
[[ "$(sha256sum /boot/efi/{trial} | cut -d' ' -f1)" = {plan['stage1_sha256']} ]]
printf 'armed\\n%s\\n' {trial} | cmp - /boot/efi/aura-try
printf '%s\\n' {shlex.quote(sentinel)}
systemctl --no-block reboot
"""
    return hw._ssh(host, script, timeout=15, check=False)


def finish(host, expected, plan, trial):
    return hw._ssh(host, production_guard(expected) + f"""
f=/boot/efi/{trial}
m=/boot/efi/aura-try
if [[ -e "$m" || -e "$f" ]]; then
    [[ -f "$f" && "$(sha256sum "$f" | cut -d' ' -f1)" = {plan['stage1_sha256']} ]]
    if [[ -e "$m" ]]; then
        state=$(head -1 "$m")
        [[ "$state" = armed || "$state" = spent ]]
        printf '%s\\n%s\\n' "$state" {trial} | cmp - "$m"
        rm -- "$m"
        echo "$state"
    fi
    # A previous cleanup may have removed the marker but failed to flush it.
    sync -f /boot/efi
    rm -- "$f"
fi
# Retry this flush even if both names are already absent.
sync -f /boot/efi
rm -f -- /run/{Path(trial).name}
""").stdout.strip()


def guard(controller, action, board, nonce, digest, *, idle=False):
    """The stock first start cannot carry QA's watchdog.open_timeout override.

    Require a separate, already provisioned lab deadman. It must only reset
    this board if the test is still running, and must expire after one try.
    """
    program = controller.resolve(strict=True)
    if sha(program.read_bytes()) != digest:
        raise hw.BootSafetyRefusal("deadman executable changed")
    # Old controllers arm a 300 s reset. They must reject this verb before
    # starting any timer, even if the runner later loses its connection.
    if action == "arm":
        action = "arm600"
    command = [program, action, board, nonce]
    reply = subprocess.run(command, timeout=18, check=True, capture_output=True, text=True)
    expected = "idle" if idle else action
    if reply.stdout.strip() != f"{expected} {board} {nonce}":
        raise hw.BootSafetyRefusal("missing deadman acknowledgement")
    if action in ("complete", "cancel"):
        # Cancellation is idempotent and cannot establish an unassisted
        # return. Only the controller can atomically disarm a live timer
        # while excluding expiry or a competing reset of this board.
        checked = guard(controller, "status", board, nonce, digest, idle=True)
        if action == "complete":
            return dict(sha256=digest, completion=reply.stdout.strip(), idle=checked)
    return reply.stdout.strip()


def require_locks(held, nonce, *, swarm=None, lane=None):
    """A lane name alone cannot distinguish two trials by the same runner."""
    swarm = swarm_dir() if swarm is None else Path(swarm)
    lane = lock_lane() if lane is None else lane
    for name in held:
        try:
            owner = (swarm / "locks" / name / "owner").read_text().rstrip("\n")
        except (OSError, UnicodeError) as exc:
            raise hw.BootSafetyRefusal(f"cannot read original reservation for {name}") from exc
        if not re.fullmatch(rf"{re.escape(lane)} [0-9]{{2}}:[0-9]{{2}} internal SSD first start {nonce}", owner):
            raise hw.BootSafetyRefusal(f"missing original reservation for {name}")


def release(held, nonce, *, swarm=None, lane=None):
    swarm = swarm_dir() if swarm is None else Path(swarm)
    lane = lock_lane() if lane is None else lane
    require_locks(held, nonce, swarm=swarm, lane=lane)
    failures = []
    for name in reversed(held):
        require_locks([name], nonce, swarm=swarm, lane=lane)
        result = subprocess.run(["zsh", swarm / "lock.sh", "release", name, lane], timeout=10, check=False)
        if result.returncode:
            failures.append(name)
    if failures:
        raise hw.BootSafetyRefusal(f"could not release locks {failures}")


def restored_system(pre, restored, after):
    keys = ("stage2_sha", "stage2_slot", "saved_entry", "uname", "selinux", "compatible", "stage2_version")
    return restored["boot_id"] == after["boot_id"] and all(restored[k] == pre[k] for k in keys)


def verify_restored(host, pre, after, check_locks):
    check_locks()
    restored = hw._preflight_mac(host)
    check_locks()
    # The initial return poll can precede a failed unit. Check again after
    # cleanup, on this same boot, and propagate errors from systemctl.
    failed = hw._ssh(host, f"""set -eo pipefail
[[ "$(cat /proc/sys/kernel/random/boot_id)" = {shlex.quote(after['boot_id'])} ]]
systemctl --failed --no-legend --plain | wc -l
""")
    check_locks()
    if failed.stdout.strip() != "0" or not restored_system(pre, restored, after):
        raise ValueError("production restoration incomplete")
    return restored


def record_abnormal(host, out, *, board=None):
    # An abrupt exit can skip the ordinary exception handler. Account for
    # that case before releasing reservations without charging the same
    # interrupted boot twice against the shared hourly limit.
    recorded = out / "abnormal.json"
    if not recorded.exists():
        aliases = pacing_hosts(board, host) if board else (host,)
        for alias in aliases:
            hw.record_abnormal_return(alias)
        recorded.write_text(json.dumps(dict(host=host, aliases=list(aliases),
                                            recorded_at=datetime.now(timezone.utc).isoformat())))


def check_all_pacing(board, host, soc=None):
    for alias in pacing_hosts(board, host):
        hw.check_pacing(alias)
    if soc:
        spacing = hw.restart_spacing_for(soc)
        if spacing > 0:
            wait = max(hw.restart_wait_seconds(alias, spacing) for alias in pacing_hosts(board, host))
            if wait > 0:
                time.sleep(wait)


def record_restarts(board, host):
    for alias in pacing_hosts(board, host):
        hw.record_restart(alias)


def recover(args):
    """Close an interrupted run under its original reservations. Never boot or issue a pass."""
    board, out = args.board, args.out
    swarm = swarm_dir(args)
    lane = lock_lane(args)
    with (out / "before.json").open("rb") as journal:
        fcntl.flock(journal, fcntl.LOCK_EX | fcntl.LOCK_NB)
        saved = json.load(journal)
        pre, before, plan, trial = (saved[k] for k in ("pre", "before", "plan", "trial"))
        path = re.fullmatch(r"m1n1/fs-([0-9a-f]{16})\.bin", trial)
        if (not path or plan["board"] != board or (out / "lab.json").exists()
                or not re.fullmatch("[0-9a-f]{64}", plan["stage1_sha256"])
                or sha((out / Path(trial).name).read_bytes()) != plan["stage1_sha256"]
                or saved["controller_sha256"] != sha(args.deadman.read_bytes())):
            raise ValueError("wrong or completed trial, loader or recovery controller")
        check_host_root(before)
        if selection(pre) != selection(before):
            raise ValueError("inconsistent saved firmware boot selection")
        nonce = path[1]
        require_locks(HOSTS[board], nonce, swarm=swarm, lane=lane)
        host = target_host(args, board)
        # Allow unreadable/blank disposable UUIDs (e.g. watchdog reset mid-rotation)
        # so recovery can still disarm the controller and clean up the production ESP.
        after = inventory(host, board, announce=True, preparation=True)
        disposable_warnings = []
        for key, value in before.items():
            if key == "boot_id":
                continue
            # Either test filesystem could have been changed or left blank mid-rotation.
            allowed = {value}
            if key in ("ROOT_uuid", "BOOT_uuid"):
                allowed.add(plan["installed"][key])
                if after.get(key) == "":
                    disposable_warnings.append(f"{key}: unreadable/blank after interrupted rotation")
                    continue
            if after.get(key) not in allowed:
                raise ValueError("wrong production or disposable installation: " + key)
        require_locks(HOSTS[board], nonce, swarm=swarm, lane=lane)
        guard(args.deadman, "cancel", board, nonce, saved["controller_sha256"])
        require_locks(HOSTS[board], nonce, swarm=swarm, lane=lane)
        marker = finish(host, after, plan, trial)
        restored = verify_restored(host, pre, after, lambda: require_locks(HOSTS[board], nonce, swarm=swarm, lane=lane))
        record_abnormal(host, out, board=board)
        record = dict(status="recovered-without-pass", after=after, marker=marker, restored=restored)
        if disposable_warnings:
            record["disposable_warnings"] = disposable_warnings
        (out / "recovered.json").write_text(json.dumps(record, indent=2) + "\n")
        release(HOSTS[board], nonce, swarm=swarm, lane=lane)
        print(f"{board}: recovery verified, no trial receipt")


def run(args):
    board = args.board
    swarm = swarm_dir(args)
    lane = lock_lane(args)
    recovery = []
    nonce = secrets.token_hex(8)

    def check_locks():
        require_locks(HOSTS[board], nonce, swarm=swarm, lane=lane)

    with ExitStack() as stack:
        host = stack.enter_context(locks(board, recovery, nonce, swarm=swarm, lane=lane,
                                         host=target_host(args, board)))
        check_all_pacing(board, host)
        check_locks()
        before = inventory(host, board, announce=True, preparation=args.inventory)
        if args.inventory:
            if getattr(args, "provision", None):
                plan = json.loads((args.provision / "provision.json").read_bytes())
                check_locks()
                listing = hw._ssh(host, "lsblk -bJlp -o NAME,PARTLABEL,PARTUUID,UUID,SIZE,MOUNTPOINTS,FSTYPE")
                check_blank_slots(board, before, plan, json.loads(listing.stdout)["blockdevices"])
                if guard_script := mounted_marker_guard(plan):
                    check_locks()
                    hw._ssh(host, guard_script)
                check_locks()
                if inventory(host, board, preparation=True) != before:
                    raise hw.BootSafetyRefusal("inventory changed during plan comparison")
                print(f"{board}: blank reservations match proposed IDs and sizes at inventory time")
            print(f"{board}: dedicated ESP, boot and root present")
            print(f"esp_bytes={before['esp_bytes']}")
            for label in ("ESP", "BOOT", "ROOT"):
                print(f"{label}={before[label]}")
            return
        check_locks()
        pre = dict(hw._preflight_mac(host), boot_selection_sha256=selection(before),
                   production=before["production"],
                   trial_partitions=[before[key] for key in ("ESP", "BOOT", "ROOT")],
                   trial_uuids=[before[key + "_uuid"] for key in ("ESP", "BOOT", "ROOT")])
        soc = hw.check_soc_eligible(pre["compatible"])
        if pre["boot_id"] != before["boot_id"]:
            raise hw.BootSafetyRefusal("host changed during inventory")
        stage1, plan = image_plan(args.archive, board, before["ESP"])
        if args.payload_sha256 is not None and args.payload_sha256.removeprefix("sha256:") != plan["payload_sha256"]:
            raise ValueError("archive does not match the authenticated catalog")
        if getattr(args, "metadata", None):
            check_metadata(args, plan)
            if int(before["esp_bytes"]) != 4096 * plan["esp_blocks"]:
                print(f"{board}: dedicated ESP is {before['esp_bytes']} bytes, "
                      f"installer specifies {4096 * plan['esp_blocks']} bytes", flush=True)
        check_locks()
        check_target(host, before, plan)
        if plan["menu"] == "limine":
            plan["installed_limine_sha256"] = installed_limine(args.archive, before, plan)
        if not args.execute:
            print(f"{board}: preflight only, no trial armed")
            return
        # Refuse a stale model before any controller or trial file is staged.
        # The shared check repeats selection with the controller armed.
        prestart.selection(args.out.parent, plan, args.kernel_release)
        args.out.mkdir(mode=0o700)
        if plan["menu"] == "limine":
            with zipfile.ZipFile(args.archive) as z:
                original = z.read("esp/limine.conf")
            if sha(original) != plan["files"]["limine.conf"]:
                raise ValueError("changed original Limine configuration")
            (args.out / "limine.conf").write_bytes(original)
        trial = f"m1n1/fs-{nonce}.bin"
        local = args.out / Path(trial).name
        local.write_bytes(stage1)
        journal = stack.enter_context((args.out / "before.json").open("x"))
        fcntl.flock(journal, fcntl.LOCK_EX | fcntl.LOCK_NB)
        controller_sha256 = sha(args.deadman.read_bytes())
        json.dump(dict(plan=plan, before=before, pre=pre, trial=trial,
                       controller_sha256=controller_sha256), journal)
        journal.flush()
        os.fsync(journal.fileno())
        check_all_pacing(board, host, soc=soc)
        check_locks()
        if inventory(host, board) != before:
            raise hw.BootSafetyRefusal("host changed before trial")
        check_locks()
        if not restored_system(pre, hw._preflight_mac(host), before):
            raise hw.BootSafetyRefusal("host changed before trial")

        def rollback():
            check_locks()
            # An interrupted arm or refused reboot can coincide with an
            # independent reset. Automatic rollback requires the original boot.
            if not recovery:
                # The transfer failed before the controller or ESP was touched.
                hw._ssh(host, f"rm -f -- /run/{local.name}")
                return
            if inventory(host, board) != before:
                raise hw.BootSafetyRefusal("production changed before trial rollback")
            check_locks()
            finish(host, before, plan, trial)
            check_locks()
            guard(args.deadman, "cancel", board, nonce, controller_sha256)
            verify_restored(host, pre, before, check_locks)
            recovery.clear()

        # An echo-only controller cannot demonstrate an idle -> armed transition.
        guard(args.deadman, "status", board, nonce, controller_sha256, idle=True)
        try:
            check_locks()
            hw._scp_to(local, host, "/run/" + local.name, timeout=60)
            check_locks()
            recovery.append(args.out / "before.json")
            guard(args.deadman, "arm", board, nonce, controller_sha256)
            guard(args.deadman, "status", board, nonce, controller_sha256)
            check_locks()
            checked = prestart.run(host, args, before, plan, prestart_checker(args, swarm),
                                   startup_guard(pre, plan), MOUNT_ROOT)
            # An armed timer alone says nothing about the remaining recovery
            # window or the current availability of the independent route.
            check_locks()
            started = deadman.elapsed()
            prepared = guard(args.deadman, "prepare", board, nonce, controller_sha256)
            check_locks()
            if deadman.elapsed() - started >= 12:
                raise hw.BootSafetyRefusal("stale prepare acknowledgement")
            arm(host, pre, plan, trial)
            check_locks()
            guard(args.deadman, "status", board, nonce, controller_sha256)
            started = deadman.elapsed()
            launched = guard(args.deadman, "launch", board, nonce, controller_sha256)
            check_locks()
            record_restarts(board, host)
            check_locks()
            if deadman.elapsed() - started >= 12:
                raise hw.BootSafetyRefusal("stale launch acknowledgement")
        except (Exception, KeyboardInterrupt):
            rollback()
            raise
        try:
            reboot = reboot_trial(host, pre, plan, trial, nonce)
        except (Exception, KeyboardInterrupt):
            record_abnormal(host, args.out, board=board)
            raise
        sentinel = f"FIRSTSTART_REBOOT_REQUESTED {nonce}"
        if reboot.returncode not in (0, 255) or sentinel not in reboot.stdout.splitlines():
            try:
                rollback()
            except (Exception, KeyboardInterrupt):
                record_abnormal(host, args.out, board=board)
                raise
            raise RuntimeError("reboot request refused")
        try:
            # The connection can close as systemctl starts the reboot, so
            # require the pre-reboot sentinel before accepting exit 255.
            state = hw._wait_return_to_production(host, pre["boot_id"], pre["uname"],
                                                   timeout_sec=420, before_poll=check_locks)
            check_locks()
            after = inventory(host, board)
            # Only disarm the controller and remove the trial files once the
            # returned host matches the journal and the boot seen by the poll.
            expected = expected_return(before, plan)
            expected["boot_id"] = state["boot_id"]
            if after != expected or after["boot_id"] == before["boot_id"]:
                raise ValueError("production restoration failed before controller completion")
            check_locks()
            controller = guard(args.deadman, "complete", board, nonce, controller_sha256)
            controller.update(prepare=prepared, launch=launched)
            check_locks()
            marker = finish(host, after, plan, trial)
            restored = verify_restored(host, pre, after, check_locks)
            if marker != "spent" or state.get("next") or state.get("failed") != "0":
                raise ValueError("trial consumption or restoration failed")
            check_locks()
            recovery.clear()
            log = read_guest(host, after, plan)
            (args.out / "guest.log").write_bytes(log)
            returned = dict(after=after, marker=marker, restored=restored, controller=controller, prestart=checked)
            if plan["menu"] == "limine":
                returned["installed_limine_sha256"] = plan["installed_limine_sha256"]
            (args.out / "after.json").write_text(json.dumps(returned))
            guest = validate_guest(decode_guest_log(log), plan, before, after, trial, args.kernel_release,
                                   prestart_proof=checked)
            check_locks()
            record = read_cleanup(host, after)
            (args.out / "esp-clean").write_bytes(record)
            check_cleanup(record, guest, log)
        except (Exception, KeyboardInterrupt):
            record_abnormal(host, args.out, board=board)
            raise
        row = {k: plan[k] for k in ("board", "payload_sha256", "stage1_template_sha256",
                                    "stage1_sha256", "boot_sha256",
                                    "menu", "menu_sha256")}
        row.update(lab=getattr(args, "lab", None) or "ryan-lab", status="pass", kernel_release=args.kernel_release,
                   system_firmware=before["system_firmware"], stub_firmware=before["stub_firmware"],
                   stage2=plan["stage2"], observed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   root_type=guest["root_type"], root_path=guest["root_path"],
                   esp_clean_sha256=sha(record), internal_ssd=True, one_shot=True, watchdog=True,
                   returned=True, stages=["stage2", "u-boot", "menu", "kernel"], log_sha256=sha(log))
        check_locks()
        (args.out / "lab.json").write_text(json.dumps(row, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board", required=True, choices=HOSTS)
    parser.add_argument("--host", help="SSH host alias for the board (defaults to the first board alias)")
    parser.add_argument("--lab", choices=("ryan-lab", "dj-lab"), default="ryan-lab",
                        help="lab identifier recorded in lab.json")
    parser.add_argument("--swarm-dir", type=Path, help="lab lock directory (or set AURORA_SWARM_DIR)")
    parser.add_argument("--lock-lane", help="lock owner lane name (or set AURORA_LOCK_LANE)")
    parser.add_argument("--prestart-checker", type=Path,
                        help="path to prestart-check.sh (or set AURORA_PRESTART_CHECKER)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--inventory", action="store_true", help="read-only check for a dedicated installation")
    mode.add_argument("--recover", action="store_true", help="reconcile an interrupted trial, never boot or pass")
    mode.add_argument("--execute", action="store_true", help="arm exactly one trial after all checks")
    parser.add_argument("--deadman", type=Path, help="independent lab recovery controller")
    parser.add_argument("--prestart-unit", help="qualified site deadman for the shared prestart check")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--provision", type=Path, help="compare blank inventory with a lab_stage output directory")
    for item in ("catalog", "catalog-key", "models", "metadata"):
        parser.add_argument("--" + item, type=Path)
    parser.add_argument("--payload-sha256", help="authenticated catalog payloadDigest")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--kernel-release")
    args = parser.parse_args()
    signed = (args.catalog, args.catalog_key, args.models, args.metadata)
    if any(signed) and not all(signed):
        parser.error("supply --catalog, --catalog-key, --models and --metadata together")
    if args.provision and not args.inventory:
        parser.error("--provision requires --inventory")
    if args.recover and (not args.out or not args.deadman):
        parser.error("--recover requires the original --out and --deadman")
    if not args.recover and not args.inventory and not args.archive:
        parser.error("--archive is required for image preflight")
    if args.execute and not args.prestart_unit:
        parser.error("--execute requires --prestart-unit")
    if args.execute and (not args.out or not args.kernel_release or not args.deadman or not args.payload_sha256):
        parser.error("--execute requires --out, --kernel-release, --deadman and --payload-sha256")
    try:
        if args.recover:
            recover(args)
        else:
            run(args)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"REFUSE {args.board}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
