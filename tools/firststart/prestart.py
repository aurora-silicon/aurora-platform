# SPDX-License-Identifier: MIT
"""Run the shared prestart check against the reserved guest, before any ESP write."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import shlex

from qa.firstboot import hw_runner as hw


def digest(data):
    return hashlib.sha256(data).hexdigest()


NIX_SYSTEM = r"/nix/store/[0-9a-df-np-sv-z]{32}-nixos-system-[a-zA-Z0-9+._-]+"


def selected_system(command):
    words = command.removesuffix(b"\0").decode("ascii").split()
    if "--" in words:
        words = words[:words.index("--")]
    if "root=fstab" not in words:
        return None
    init = [word[5:] for word in words if word.startswith("init=")]
    if len(init) != 1 or not re.fullmatch(NIX_SYSTEM + "/init", init[0]):
        raise ValueError("cannot identify the selected NixOS system")
    return init[0].removesuffix("/init")


def selection(root, plan, release, *, with_details=False):
    """Use the direct image start for this board. Never scan the production boot."""
    from tools.firststart import audit, chain
    disk = audit.read(root / "chain/disk.json")
    source = root / "delivery.json"
    delivery = {}
    if source.exists():
        delivery = audit.read(source)
        if delivery["payload_sha256"] != plan["payload_sha256"]:
            raise ValueError("different model delivery")
    audit.check_model_layout(root, delivery, plan)
    rows = audit.read(root / "chain/chain.json")["emulation"]
    fields = ("payload_sha256", "boot_img_sha256", "boot_size", "root_uuid", "menu")
    if any(disk[k] != plan[k] for k in fields):
        raise ValueError("prestart needs this delivery's Boot filesystem and menu")
    choices = set()
    for row in rows:
        if row["board"] != plan["board"]:
            continue
        cpu = row["cpu_variant"]
        if (not re.fullmatch(r"[0-9]+c-[0-9]+g", cpu) or row["variant"] != "default"
                or row.get("kernel_release") != release or row["boot_sha256"] != plan["boot_sha256"]
                or row["menu_sha256"] != plan["menu_sha256"]):
            raise ValueError("wrong or incomplete prestart model")
        key = f"{row['board']}-{cpu}"
        stage = audit.read(root / "matrix" / (key + ".json"))
        audit.check_record(root, stage, row, disk)
        folder = root / "chain" / key
        last = audit.read(folder / "uboot.json")
        if ("stage1_run" not in stage or last["status"] != "PASS" or last["kernel_release"] != release
                or stage["stage1_run"]["template_sha256"] != plan["stage1_template_sha256"]):
            raise ValueError("prestart needs the original loader and a direct Linux start")
        loaded = chain.check_linux(folder, last, stage, disk, include_command=True,
                                   handoff=root / "matrix" / key / "handoff.dtb")
        system = selected_system(chain.saved_chosen((folder / "linux.dtb").read_bytes())["bootargs"])
        measured, command = loaded[-2:]
        if plan["menu"] == "limine":
            if measured != chain.unified_kernel(plan["files"]):
                raise ValueError("wrong unified kernel")
            choices.add((measured, None, system, command))
        else:
            audit.check_initrd(last, measured, {})
            choices.add((measured, last["initrd_sha256"], system, command))
    if len(choices) != 1:
        raise ValueError("no unique guest kernel, initrd and command for prestart")
    choice = choices.pop()
    return choice if with_details else choice[:2]


# The guest's Btrfs root and Boot or ESP are mounted independently, read-only.
# Use a separate mount namespace so a lost SSH session cannot strand a mount.
_MOUNTS = r"""
set -euo pipefail
umask 077
d=$(mktemp -d /run/firststart-check.XXXXXXXX)
cleanup() {
    for p in "$d/media" "$d/root"; do
        if mountpoint -q "$p"; then umount "$p" || exit 1; fi
    done
    rm -f -- "$d/vmlinuz" "$d/initrd"
    rmdir "$d/media" "$d/root" "$d"
}
trap cleanup EXIT
mkdir "$d/media" "$d/root"
m="$d/root"
"""

_FILES = r"""
# Absolute Nix links are relative to the guest. Never dereference them on
# the running host. Only the booted system can select a module store path.
if [[ -n "${nix_system:-}" ]]; then
    store='/nix/store/[0-9a-df-np-sv-z]{32}-[A-Za-z0-9+._-]+'
    sys=$m$nix_system
    [[ "$(realpath -e "$sys")" = "$sys" && -d "$sys" ]]
    image_link=$(readlink "$sys/kernel")
    [[ $image_link =~ ^$store/Image$ ]]
    [[ "$(realpath -e "$m$image_link")" = "$m$image_link" ]]
    [[ "$(sha256sum "$m$image_link" | cut -d' ' -f1)" = "$image" ]]
    module_link=$(readlink "$sys/kernel-modules")
    [[ $module_link =~ ^$store$ ]]
    parent=$m$module_link/lib/modules
    [[ "$(realpath -e "$parent")" = "$parent" && -d "$parent" ]]
    if [[ -L "$parent/$release" ]]; then
        target=$(readlink "$parent/$release")
        [[ $target = */lib/modules/"$release" ]]
        base=${target%/lib/modules/"$release"}
        [[ $base =~ ^$store$ ]]
        modules=$m$target
    else
        modules=$parent/$release
    fi
    [[ ! -e "$parent/lib" && $(realpath -e "$modules") = "$modules" ]]
    [[ -s "$modules/modules.dep" && ! -L "$modules/modules.dep" ]]
else
    modules=$m/usr/lib/modules/$release
fi
[[ ! -e "$m/usr/lib/modules/lib/modules" ]]
[[ $(realpath -e "$modules") = "$modules" && -d "$modules" ]]
[[ -s "$modules/modules.order" && ! -L "$modules/modules.order" ]]
cfg=/dev/null
for path in "$d/media/config-$release" "$modules/config"; do
    if [[ -f "$path" && "$(realpath -e "$path")" = "$path" ]]; then cfg=$path; break; fi
done
# Use exact measured files, even if other kernels or fallback initrds are present.
lookup() {
    local match
    match=$(find "$d/media" -xdev -type f -exec sha256sum -- {} + |
        awk -v sum="$1" '$1==sum {print substr($0,67); n++} END {exit n!=1}')
    [[ "$match" = "$d/media/"* && -s "$match" && "$(realpath -e "$match")" = "$match" ]] || return 1
    printf '%s' "$match"
}
kernel=$(lookup "$image")
if [[ "$ramdisk" = uki ]]; then
    python3 -IB - "$kernel" "$d" <<'FIRSTSTART_UKI'
from pathlib import Path
import struct, sys
src, dest = map(Path, sys.argv[1:])
data = src.read_bytes()
pos, = struct.unpack_from("<I", data, 60)
if data[:2] != b"MZ" or data[pos:pos+4] != b"PE\0\0":
    raise ValueError("bad unified kernel")
count, = struct.unpack_from("<H", data, pos+6)
size, = struct.unpack_from("<H", data, pos+20)
wanted = {b".linux": "vmlinuz", b".initrd": "initrd"}
for i in range(count):
    offset = pos + 24 + size + i*40
    name, length, _, raw, start = struct.unpack_from("<8sIIII", data, offset)
    name = name.rstrip(b"\0")
    if name not in wanted:
        continue
    if not 0 < (length or raw) <= raw or start+raw > len(data):
        raise ValueError("truncated section")
    with (dest / wanted[name]).open("xb") as output:
        output.write(data[start:start+(length or raw)])
FIRSTSTART_UKI
    kernel=$d/vmlinuz
    initrd=$d/initrd
else
    initrd=$(lookup "$ramdisk")
fi
[[ -s "$kernel" && -s "$initrd" ]]
"""


def script(before, release, unit, pair, checker, mount_root, system=None):
    import uuid
    if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+~-]*", release)
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.(timer|service)", unit)
            or unit == "aurora-qa-initrd-watchdog.timer"):
        raise ValueError("expected guest release and qualified site deadman unit")
    if "\nFIRSTSTART_SHARED_CHECK\n" in "\n" + checker + "\n":
        raise ValueError("prestart checker contains reserved heredoc delimiter")
    if system is not None and not re.fullmatch(NIX_SYSTEM, system):
        raise ValueError("invalid NixOS system path")
    image, initrd = pair
    for value in (image, initrd) if initrd is not None else (image,):
        if not re.fullmatch("[0-9a-f]{64}", value):
            raise ValueError("invalid prestart input hash")
    media, fs = ("ESP", "vfat") if initrd is None else ("BOOT", "ext4")
    options = "ro,nosuid,nodev,noexec" + (",noload" if fs == "ext4" else "")
    body = _MOUNTS + f"""
root=/dev/disk/by-partuuid/{uuid.UUID(before['ROOT'])}
root_uuid={uuid.UUID(before['ROOT_uuid'])}
release={release}
nix_system={system or ""}
unit={unit}
image={image}
ramdisk={initrd or "uki"}
mount -t {fs} -o {options} /dev/disk/by-partuuid/{uuid.UUID(before[media])} "$d/media"
""" + mount_root + _FILES
    # Run the exact local prestart checker via stdin. Disable host config autodetection.
    body += """
bash -s -- --krel "$release" --modules-dir "$modules" --vmlinuz "$kernel" \\
    --initrd "$initrd" --config "$cfg" --deadman "$unit" <<'FIRSTSTART_SHARED_CHECK'
""" + checker + "\nFIRSTSTART_SHARED_CHECK\n"
    return "unshare --mount --propagation private bash -c " + shlex.quote(body) + "\n"


def verify(folder, proof, release):
    raw = (folder / "prestart.log").read_bytes()
    lines = raw.decode().splitlines()
    result = [line for line in lines if line.startswith("PRESTART_CHECK=")]
    if (not isinstance(proof, dict) or len(result) != 1 or lines[-1] != result[0]
            or not re.fullmatch(r"PRESTART_CHECK=GO krel=" + re.escape(release)
                                + r" initrd=/run/firststart-check\.[^ /]+/[^ ]+ deadman="
                                + re.escape(proof["unit"]) + r" selinux=\S+", result[0])
            or proof["log_sha256"] != digest(raw)
            or proof["checker_sha256"] != digest((folder / "prestart-check.sh").read_bytes())):
        raise ValueError("shared prestart check missing, changed or refused")


def run(host, args, before, plan, checker_path, guard, mount_root):
    checker = checker_path.read_bytes()
    kernel, initrd, system, command = selection(args.out.parent, plan, args.kernel_release, with_details=True)
    pair = kernel, initrd
    unit = args.prestart_unit
    cmd = script(before, args.kernel_release, unit, pair, checker.decode(), mount_root, system)
    (args.out / "prestart-check.sh").write_bytes(checker)
    result = hw._ssh(host, guard + cmd, timeout=90, check=False)
    raw = result.stdout.encode()
    (args.out / "prestart.log").write_bytes(raw)
    (args.out / "prestart.stderr").write_text(result.stderr)
    if result.returncode or checker_path.read_bytes() != checker:
        raise hw.BootSafetyRefusal("shared prestart check failed or changed")
    proof = dict(unit=unit, checker_sha256=digest(checker), log_sha256=digest(raw),
                 kernel=kernel, initrd=initrd, nix_system=system, command_sha256=command)
    verify(args.out, proof, args.kernel_release)
    return proof
