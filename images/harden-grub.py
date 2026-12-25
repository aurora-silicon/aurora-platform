#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Keep GRUB's filesystem lookups on the disk it started from.

U-Boot on Apple Silicon exposes every NVMe namespace as a disk, and probing
the extra namespaces can wedge U-Boot's NVMe queue. GRUB's `search` falls back
to probing every filesystem on every disk when its hints miss, so a missing or
stale UUID turns into a whole-system scan. Fedora's `--root-dev-only` no longer
prevents that (since its CVE-2023-4001 rework it only checks USB duplicates).

The EFI stub therefore locates the boot filesystem itself, on the startup disk
only, before any UUID lookup.
A UUID-named marker on a separate Boot survives its filesystem UUID change.
The stub exports the partition to the main configuration. Neither performs
a Boot UUID search that could miss during first boot and scan other disks.
Arch layouts with /boot on Root can still probe the unchanged filesystem.
"""
import argparse
import errno
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

MARKER = "# Aurora: look for this installation only on the disk GRUB started from."
PREAMBLE = f"""\
{MARKER}
# $root starts on that disk; the EFI partition is where GRUB was loaded from
# ($cmdpath upstream, $fw_path in Fedora's GRUB).
regexp --set=1:aurora_esp '^\\(([^)]+)\\)' "$cmdpath"
if [ -z "$aurora_esp" ]; then regexp --set=1:aurora_esp '^\\(([^)]+)\\)' "$fw_path"; fi
regexp --set=1:aurora_disk '^([^,]+),' "$root"
if [ -z "$aurora_disk" ]; then regexp --set=1:aurora_disk '^([^,]+),' "$aurora_esp"; fi
"""
PARTITIONS = " ".join(str(number) for number in range(1, 129))
UUID = r"[0-9A-Fa-f][0-9A-Fa-f-]{3,}"
SEARCH = re.compile(rf"^(?P<indent>[ \t]*)search\b(?=[^\n]*--fs-uuid)(?P<args>[^\n]*?)\s(?P<uuid>{UUID})[ \t]*$",
                    re.MULTILINE)
VARIABLE = re.compile(r"--set(?:=|\s+)(\w+)")


def marker_name(boot_uuid):
    return f"aurora-boot-{boot_uuid.lower()}"


def stub(boot_uuid, grub_dir, locate, prepare=""):
    """EFI/<vendor>/grub.cfg: find /boot on the startup disk, then hand off."""
    return f"""{PREAMBLE}set aurora_boot=
{prepare}if [ -n "$aurora_disk" ]; then
  for aurora_number in {PARTITIONS}; do
{locate}
  done
fi
if [ -n "$aurora_boot" ]; then
  set root="$aurora_boot"
  export aurora_boot
  set prefix=($root){grub_dir}
  export prefix
  configfile ($root){grub_dir}/grub.cfg
else
  echo "Aurora cannot find its boot filesystem ({boot_uuid}) on the disk it started from."
  echo "Other disks are not searched. Reinstall Aurora or repair its boot partition."
fi
"""


def fedora_stub(boot_uuid, grub_dir):
    # During conversion the old stub must distinguish two copies of the
    # image. Read only the staged marker ID from this ESP, never install-ids
    # as GRUB commands. A broken handoff must not select the other copy.
    prepare = f"""set aurora_marker={grub_dir}/{marker_name(boot_uuid)}
set aurora_env="($aurora_esp)/aurora/grub-{boot_uuid.lower()}.env"
if [ -n "$aurora_esp" ]; then
  if test -f "$aurora_env"; then
    set aurora_install_boot=
    load_env --file="$aurora_env" aurora_install_boot
    if regexp '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' "$aurora_install_boot"; then
      set aurora_marker={grub_dir}/aurora-boot-$aurora_install_boot
    else
      set aurora_disk=
    fi
  fi
fi
"""
    # test -f is silent on empty slots and foreign filesystems.
    locate = """    if test -f "($aurora_disk,gpt$aurora_number)$aurora_marker"; then
      if [ -n "$aurora_boot" ]; then
        echo "Multiple Boot partitions have the same Aurora marker."
        set aurora_boot=
        break
      fi
      set aurora_boot="$aurora_disk,gpt$aurora_number"
    fi"""
    return stub(boot_uuid, grub_dir, locate, prepare)


def arch_stub(boot_uuid, grub_dir):
    if grub_dir != "/boot/grub":
        return fedora_stub(boot_uuid, grub_dir)
    locate = f"""    if test -d "($aurora_disk,gpt$aurora_number){grub_dir}"; then
      probe --set=aurora_uuid --fs-uuid "($aurora_disk,gpt$aurora_number)"
      if [ "$aurora_uuid" = "{boot_uuid.lower()}" ]; then
        set aurora_boot="$aurora_disk,gpt$aurora_number"
        break
      fi
    fi"""
    return stub(boot_uuid, grub_dir, locate)


def lookup(indent, variable, uuid):
    return f'{indent}search --no-floppy --fs-uuid --set={variable} --hint="${{aurora_disk}}," {uuid}'


def harden_main(text, efi_uuid, boot_uuid=None):
    """Hint every UUID lookup; the EFI partition comes from where GRUB started."""
    already_hardened = MARKER in text
    count = 0

    def replace(match):
        nonlocal count
        found = VARIABLE.search(match["args"])
        if not found:
            return match[0]
        variable, uuid, indent = found[1], match["uuid"], match["indent"]
        count += 1
        if boot_uuid and uuid.lower() == boot_uuid.lower():
            return f'{indent}set {variable}="$aurora_boot"'
        if already_hardened:
            return match[0]
        if efi_uuid and uuid.lower() == efi_uuid.lower():
            return (f'{indent}set {variable}="$aurora_esp"\n'
                    f'{indent}if [ -z "${variable}" ]; then\n'
                    f'{lookup(indent + "  ", variable, uuid)}\n'
                    f'{indent}fi')
        return lookup(indent, variable, uuid)

    text = SEARCH.sub(replace, text)
    return PREAMBLE + text if count and not already_hardened else text


def write_if_changed(path, text, changed):
    try:
        existing = os.lstat(path)
    except FileNotFoundError:
        existing = None
    else:
        if stat.S_ISLNK(existing.st_mode):
            raise SystemExit(f"Refusing to replace a symbolic link: {path}")
        if path.read_text() == text:
            return

    fd, staged_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    staged = Path(staged_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            staged_stat = os.fstat(handle.fileno())
            if existing is not None:
                if (staged_stat.st_uid, staged_stat.st_gid) != (existing.st_uid, existing.st_gid):
                    try:
                        os.fchown(handle.fileno(), existing.st_uid, existing.st_gid)
                    except PermissionError:
                        pass
                try:
                    label = os.getxattr(path, "security.selinux", follow_symlinks=False)
                except OSError:
                    label = None
                if label is not None:
                    try:
                        staged_label = os.getxattr(handle.fileno(), "security.selinux")
                    except OSError:
                        staged_label = None
                    if staged_label != label:
                        try:
                            os.setxattr(handle.fileno(), "security.selinux", label)
                        except OSError:
                            pass
                mode = stat.S_IMODE(existing.st_mode)
            else:
                mode = 0o644
            if stat.S_IMODE(staged_stat.st_mode) != mode:
                try:
                    os.fchmod(handle.fileno(), mode)
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.ENOSYS, errno.EOPNOTSUPP):
                        raise
        replace_loader(staged, path)
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    changed.append(path)


def replace_loader(built, core):
    """Replace a boot file so that a power cut leaves the old or the new one."""
    with open(built, "rb") as staged:
        os.fsync(staged.fileno())
        # Keep the old file allocated until both the directory entry and the
        # moved inode are on disk: on VFAT that entry could otherwise still
        # point at freed clusters. The directory goes first, so that built's
        # old name is gone from the disk before core points at its clusters;
        # two names for one file would let the next run overwrite the live
        # boot file.
        try:
            previous = os.open(core, os.O_PATH | os.O_NOFOLLOW)
        except FileNotFoundError:
            previous = None
        if previous is not None and stat.S_ISLNK(os.fstat(previous).st_mode):
            os.close(previous)
            raise SystemExit(f"Refusing to replace a symbolic link: {core}")
        directory = None
        try:
            directory = os.open(core.parent, os.O_RDONLY | os.O_DIRECTORY)
            os.replace(built, core)
            os.fsync(directory)
            os.fsync(staged.fileno())
        finally:
            if directory is not None:
                os.close(directory)
            if previous is not None:
                os.close(previous)


def harden(root, flavor, boot_uuid, efi_uuid, boot_is_root=False, mkimage=None, modules_dir=None):
    changed = []
    boot = root / "boot"
    grub_name = "grub2" if flavor == "fedora" else "grub"
    # GRUB paths are relative to the filesystem that holds /boot.
    grub_dir = f"/boot/{grub_name}" if boot_is_root else f"/{grub_name}"
    main = boot / grub_name / "grub.cfg"
    if flavor == "fedora" or not boot_is_root:
        write_if_changed(boot / grub_name / marker_name(boot_uuid), "", changed)
    if flavor == "fedora":
        stubs = [path for path in sorted((boot / "efi/EFI").glob("*/grub.cfg"))
                 if "configfile" in path.read_text()]
        if not stubs:
            raise SystemExit("No EFI GRUB stub configuration was found")
        for path in stubs:
            write_if_changed(path, fedora_stub(boot_uuid, grub_dir), changed)
    else:
        core = boot / "efi/EFI/BOOT/BOOTAA64.EFI"
        if not core.is_file():
            raise SystemExit("The removable GRUB core image is missing")
        write_if_changed(core.with_name("grub.cfg"), arch_stub(boot_uuid, grub_dir), changed)
        # grub-install embeds a lookup that falls back to every disk. This core
        # runs the stub next to it instead; the main configuration's modules
        # still load from the boot filesystem once the stub hands off.
        modules = ["normal", "configfile", "part_gpt", "part_msdos", "fat", "ext2", "probe",
                   "regexp", "loadenv", "search", "search_fs_uuid", "test", "echo", "linux"]
        # The core is built next to the live one and replaces it only when its
        # bytes differ (grub-mkimage is reproducible): Debian reapplies this
        # after every update-grub, and an interrupted write would leave the
        # Mac without a boot loader.
        built = core.with_name(core.name + ".new")
        if mkimage:
            # A GRUB outside the target (NixOS keeps it in the store).
            command = [mkimage, f"--directory={modules_dir}", f"--output={built}"]
        else:
            command = ["chroot", str(root), "grub-mkimage", "--directory=/usr/lib/grub/arm64-efi",
                       "--output=/boot/efi/EFI/BOOT/" + built.name]
        subprocess.run([*command, "--format=arm64-efi", "--prefix=/EFI/BOOT", *modules], check=True)
        if built.read_bytes() == core.read_bytes():
            built.unlink()
        else:
            replace_loader(built, core)
            changed.append(core)
    if main.is_file():
        write_if_changed(main, harden_main(main.read_text(), efi_uuid, boot_uuid), changed)
    return changed


def mounted_uuid(path):
    return subprocess.check_output(["findmnt", "-nro", "UUID", "--target", str(path)], text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("root", type=Path, nargs="?", default=Path("/"),
                        help="image or system root holding /boot and /boot/efi")
    parser.add_argument("--flavor", choices=("fedora", "arch"), required=True)
    parser.add_argument("--boot-uuid", help="filesystem UUID holding /boot (default: detect)")
    parser.add_argument("--efi-uuid", help="EFI partition UUID (default: detect)")
    parser.add_argument("--grub-mkimage", help="grub-mkimage to run directly instead of in a chroot")
    parser.add_argument("--grub-modules", help="arm64-efi module directory for --grub-mkimage")
    parser.add_argument("--boot-on-root", action="store_true",
                        help="/boot is a directory of the root filesystem, not its own partition")
    args = parser.parse_args()
    root = args.root.resolve()
    boot_uuid = args.boot_uuid or mounted_uuid(root / "boot")
    efi_uuid = args.efi_uuid or mounted_uuid(root / "boot/efi")
    boot_on_root = args.boot_on_root or (args.boot_uuid is None and
                                         mounted_uuid(root / "boot") == mounted_uuid(root))
    if bool(args.grub_mkimage) != bool(args.grub_modules):
        parser.error("--grub-mkimage and --grub-modules go together")
    for path in harden(root, args.flavor, boot_uuid, efi_uuid, boot_on_root,
                       args.grub_mkimage, args.grub_modules):
        print(f"GRUB lookups confined to the startup disk: {path}")


if __name__ == "__main__":
    main()
