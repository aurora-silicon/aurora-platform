# SPDX-License-Identifier: MIT
"""Payload fetch, inspection, and 4K-sector GPT test-disk assembly."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import uuid
import zipfile

SECTOR_SIZE = 4096
MIB = 1024 * 1024
GIB = 1024 * MIB

# Default distro release repositories and profile prefixes.
KNOWN_PROFILES: dict[str, tuple[str, str]] = {
    "debian-kde": ("aurora-silicon/debian-aurora", "payload-debian-kde-"),
    "debian-gnome": ("aurora-silicon/debian-aurora", "payload-debian-gnome-"),
    "debian-minimal": ("aurora-silicon/debian-aurora", "payload-debian-minimal-"),
    "fedora-kde": ("aurora-silicon/fedora-aurora", "payload-fedora-kde-"),
    "fedora-gnome": ("aurora-silicon/fedora-aurora", "payload-fedora-gnome-"),
    "fedora-minimal": ("aurora-silicon/fedora-aurora", "payload-fedora-minimal-"),
    "arch-kde": ("aurora-silicon/alarm-aurora", "payload-arch-kde-"),
    "arch-gnome": ("aurora-silicon/alarm-aurora", "payload-arch-gnome-"),
    "arch-minimal": ("aurora-silicon/alarm-aurora", "payload-arch-minimal-"),
    "omarchy-hyprland": ("aurora-silicon/omarchy-aurora", "payload-omarchy-hyprland-"),
    "nixos-kde": ("aurora-silicon/nixos-aurora", "payload-nixos-kde-"),
    "nixos-gnome": ("aurora-silicon/nixos-aurora", "payload-nixos-gnome-"),
    "nixos-minimal": ("aurora-silicon/nixos-aurora", "payload-nixos-minimal-"),
    "ubuntu-gnome": ("aurora-silicon/ubuntu-aurora", "payload-ubuntu-gnome-"),
    "ubuntu-minimal": ("aurora-silicon/ubuntu-aurora", "payload-ubuntu-minimal-"),
}


@dataclass(frozen=True)
class PayloadInfo:
    profile: str
    payload_dir: Path
    esp_dir: Path
    boot_img: Path
    root_img: Path
    image_esp_serial: str
    image_boot_uuid: str
    image_root_uuid: str
    orig_root_bytes: int
    layout_kind: str
    release_tag: str = ""
    repo: str = ""
    # The payload declares aurora_install_ids: its first boot gives the
    # installation its own IDs. Without it the installer keeps the image's IDs.
    has_install_ids: bool = True


@dataclass(frozen=True)
class BootArtifacts:
    kernel: Path
    initrd: Path
    cmdline: str
    bootloader: str


@dataclass(frozen=True)
class TestDisk:
    path: Path
    esp_partuuid: str
    boot_partuuid: str
    root_partuuid: str
    qa_partuuid: str
    esp_serial: str
    boot_uuid: str
    root_uuid: str
    image_esp_serial: str
    image_boot_uuid: str
    image_root_uuid: str
    orig_root_bytes: int
    root_part_bytes: int
    install_ids: bool = True


def run_cmd(
    args: list[str],
    *,
    capture: bool = False,
    check: bool = True,
    input_text: str | None = None,
    sudo: bool = False,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = (["sudo", "-n"] if sudo and os.geteuid() != 0 else []) + [str(a) for a in args]
    proc = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        check=False,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        if capture:
            import sys
            if proc.stderr:
                print(proc.stderr, file=sys.stderr)
            if proc.stdout:
                print(proc.stdout[-2000:], file=sys.stderr)
        raise subprocess.CalledProcessError(
            proc.returncode, proc.args, output=proc.stdout, stderr=proc.stderr
        )
    return proc


def latest_release_tag(repo: str, tag_prefix: str) -> str:
    """Return the newest release tag in repo matching tag_prefix."""
    proc = run_cmd(
        ["gh", "release", "list", "-R", repo, "--limit", "30", "--json", "tagName"],
        capture=True,
        timeout=60,
    )
    releases = json.loads(proc.stdout)
    for item in releases:
        tag = item.get("tagName", "")
        if tag.startswith(tag_prefix):
            return tag
    raise RuntimeError(f"No release matching prefix {tag_prefix!r} in {repo}")


CATALOG_REPO = "aurora-silicon/aurora-distributions"
CATALOG_CHANNELS = ("testing", "rc", "stable")


def catalog_path(profile: str, channel: str) -> str:
    """Path of a profile's served catalog for channel in aurora-distributions.

    Nightly (testing) is the profile's root catalog.json; Beta (rc) and Stable
    live under channels/<channel>/.
    """
    if channel not in CATALOG_CHANNELS:
        raise ValueError(f"unknown channel {channel!r}; known: {', '.join(CATALOG_CHANNELS)}")
    base = f"site/installer/Profiles/{profile}"
    return f"{base}/catalog.json" if channel == "testing" else f"{base}/channels/{channel}/catalog.json"


def tag_from_catalog(catalog: dict, repo: str, profile: str, channel: str) -> str:
    """Return the single release tag every enabled model of catalog points at."""
    got = catalog.get("channel")
    if got != channel:
        raise RuntimeError(f"{profile} catalog says channel {got!r}, expected {channel!r}")
    _, prefix = KNOWN_PROFILES[profile]
    marker = f"https://github.com/{repo}/releases/download/"
    tags = set()
    for model in catalog.get("models", []):
        if model.get("status") != "enabled":
            continue
        url = (model.get("payloadArtifact") or {}).get("sourceURL", "")
        if not url.startswith(marker):
            raise RuntimeError(f"{profile} {channel} payload {url!r} is not a {repo} release")
        tags.add(url[len(marker):].split("/", 1)[0])
    if not tags:
        raise RuntimeError(f"{profile} {channel} catalog has no enabled model")
    if len(tags) != 1:
        raise RuntimeError(f"{profile} {channel} catalog mixes payload tags: {', '.join(sorted(tags))}")
    tag = tags.pop()
    if not tag.startswith(prefix):
        raise RuntimeError(f"{profile} {channel} catalog tag {tag!r} lacks prefix {prefix!r}")
    return tag


def catalog_release_tag(profile: str, channel: str = "testing", ref: str = "main") -> str:
    """Release tag the served channel catalog installs for profile (what ships)."""
    repo, _ = KNOWN_PROFILES[profile]
    proc = run_cmd(
        [
            "gh", "api", "-H", "Accept: application/vnd.github.raw+json",
            f"repos/{CATALOG_REPO}/contents/{catalog_path(profile, channel)}?ref={ref}",
        ],
        capture=True,
        timeout=60,
    )
    return tag_from_catalog(json.loads(proc.stdout), repo, profile, channel)


class IncompleteRelease(RuntimeError):
    """The payload release is not fully published yet (assets still uploading)."""


def verify_sha256sums(directory: Path) -> None:
    """Check every downloaded file against SHA256SUMS. A release without SHA256SUMS,
    or one whose listed zip parts are missing, is still being published."""
    sums_file = directory / "SHA256SUMS"
    if not sums_file.is_file():
        raise IncompleteRelease(f"{directory}: no SHA256SUMS (release still being published?)")
    for raw_line in sums_file.read_text().splitlines():
        line = raw_line.strip()
        if not line:
            continue
        expected, name = re.split(r"\s+\*?", line, maxsplit=1)
        target = directory / name
        if not target.is_file():
            assembled = directory / name.split(".part", 1)[0]
            if ".zip" in name and not (".part" in name and assembled.is_file()):
                raise IncompleteRelease(f"{directory}: {name} is listed in SHA256SUMS but was not downloaded")
            continue
        digest = hashlib.sha256()
        with target.open("rb") as fh:
            for chunk in iter(lambda: fh.read(4 * MIB), b""):
                digest.update(chunk)
        actual = digest.hexdigest()
        if actual.lower() != expected.lower():
            raise ValueError(f"SHA-256 mismatch for {target}: expected {expected}, got {actual}")


def download_and_extract_payload(
    repo: str,
    tag: str,
    dest_dir: Path,
    *,
    keep_zip: bool = False,
) -> Path:
    """Download a split GitHub release payload, verify SHA256SUMS, and extract."""
    dest_dir = dest_dir.resolve()
    extracted = dest_dir / "extracted"
    marker = extracted / ".extracted-ok"
    if marker.is_file() and (extracted / "boot.img").is_file() and (extracted / "root.img").is_file():
        return dest_dir

    dest_dir.mkdir(parents=True, exist_ok=True)
    # A cached download without SHA256SUMS came from a release that was still being
    # published (12-21: a corrupt zip); start over.
    if not (dest_dir / "SHA256SUMS").is_file():
        for stale in list(dest_dir.glob("*.zip")) + list(dest_dir.glob("*.zip.part*")):
            stale.unlink(missing_ok=True)
    # Download metadata and split zip parts if not already present.
    if not list(dest_dir.glob("*.zip.part00")) and not list(dest_dir.glob("*.zip")):
        run_cmd(
            [
                "gh",
                "release",
                "download",
                tag,
                "-R",
                repo,
                "-D",
                str(dest_dir),
                "-p",
                "SHA256SUMS",
                "-p",
                "installer-data-*.json",
                "-p",
                "image-build.json",
                "-p",
                "*.zip*",
                "--clobber",
            ],
            timeout=1800,
        )
    verify_sha256sums(dest_dir)

    zips = sorted(dest_dir.glob("*.zip"))
    if zips:
        zip_path = zips[0]
    else:
        parts = sorted(dest_dir.glob("*.zip.part*"))
        if not parts:
            raise FileNotFoundError(f"No payload zip or zip.part* found in {dest_dir}")
        zip_name = parts[0].name.split(".part", 1)[0]
        zip_path = dest_dir / zip_name
        with zip_path.open("wb") as out:
            for part in parts:
                with part.open("rb") as inp:
                    shutil.copyfileobj(inp, out, length=8 * MIB)
        # Reclaim split part files once concatenated.
        if not keep_zip:
            for part in parts:
                part.unlink(missing_ok=True)

    extracted.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(extracted)

    if not keep_zip:
        zip_path.unlink(missing_ok=True)

    if shutil.which("fallocate"):
        for img in extracted.glob("*.img"):
            run_cmd(["fallocate", "--dig-holes", str(img)], check=False)

    marker.write_text(f"{repo}@{tag}\n")
    return dest_dir


def _find_extracted_root(base_dir: Path) -> Path:
    for candidate in (base_dir, base_dir / "extracted", base_dir / "x"):
        if (candidate / "boot.img").is_file() and (candidate / "root.img").is_file():
            return candidate
    raise FileNotFoundError(f"Could not locate boot.img and root.img under {base_dir}")


def inspect_payload(
    base_dir: Path,
    *,
    repo: str = "",
    release_tag: str = "",
) -> PayloadInfo:
    """Inspect an extracted payload directory and return its metadata."""
    base_dir = base_dir.resolve()
    root = _find_extracted_root(base_dir)
    esp_dir = root / "esp"
    boot_img = root / "boot.img"
    root_img = root / "root.img"
    if not esp_dir.is_dir():
        raise FileNotFoundError(f"Missing esp/ directory in {root}")

    installer_jsons = sorted(base_dir.glob("installer-data-*.json")) or sorted(
        base_dir.parent.glob("installer-data-*.json")
    )
    profile = ""
    layout_kind = ""
    image_esp_serial = ""
    image_boot_uuid = ""
    image_root_uuid = ""
    has_install_ids = False

    if installer_jsons:
        data = json.loads(installer_jsons[0].read_text())
        entry = data["os_list"][0]
        profile = entry.get("installation_profile", "")
        layout_kind = entry.get("layout_kind", "")
        ids = entry.get("aurora_install_ids") or {}
        has_install_ids = bool(ids)
        image_esp_serial = str(ids.get("esp_serial", "")).upper()
        image_boot_uuid = str(ids.get("boot_uuid", "")).lower()
        image_root_uuid = str(ids.get("root_uuid", "")).lower()
        if not image_esp_serial:
            for part in entry.get("partitions", []):
                vol = part.get("volume_id", "")
                if vol.startswith("0x") and len(vol) == 10:
                    raw = vol[2:].upper()
                    image_esp_serial = f"{raw[:4]}-{raw[4:]}"
                    break

    if not image_boot_uuid:
        image_boot_uuid = run_cmd(
            ["blkid", "-c", "/dev/null", "-s", "UUID", "-o", "value", str(boot_img)],
            capture=True,
        ).stdout.strip().lower()
    if not image_root_uuid:
        image_root_uuid = run_cmd(
            ["blkid", "-c", "/dev/null", "-s", "UUID", "-o", "value", str(root_img)],
            capture=True,
        ).stdout.strip().lower()
    if not image_esp_serial:
        raise ValueError(f"Could not determine image_esp_serial for {base_dir}")
    if not profile:
        profile = base_dir.name

    return PayloadInfo(
        profile=profile,
        payload_dir=base_dir,
        esp_dir=esp_dir,
        boot_img=boot_img,
        root_img=root_img,
        image_esp_serial=image_esp_serial,
        image_boot_uuid=image_boot_uuid,
        image_root_uuid=image_root_uuid,
        orig_root_bytes=root_img.stat().st_size,
        layout_kind=layout_kind,
        release_tag=release_tag,
        repo=repo,
        has_install_ids=has_install_ids,
    )


def default_bls_entry(names: list[str], grubenv: str | None = None) -> str:
    """The boot entry GRUB would start: the saved default, else the newest version."""
    for line in (grubenv or "").splitlines():
        saved = line.removeprefix("saved_entry=").strip()
        if saved != line.strip() and f"{saved}.conf" in names:
            return f"{saved}.conf"
    return max(names, key=lambda n: [(1, int(c), "") if c.isdigit() else (0, 0, c)
                                     for c in re.findall(r"\d+|[a-zA-Z]+", n.removesuffix(".conf"))])


def _debugfs_cat(ext4_source: Path, inner_path: str) -> str | None:
    proc = run_cmd(["debugfs", "-R", f"cat {inner_path}", str(ext4_source)], capture=True, check=False)
    if proc.returncode != 0 or not proc.stdout:
        return None
    return proc.stdout


def _debugfs_ls_names(ext4_source: Path, inner_dir: str) -> list[str]:
    proc = run_cmd(["debugfs", "-R", f"ls -p {inner_dir}", str(ext4_source)], capture=True, check=False)
    if proc.returncode != 0:
        return []
    names: list[str] = []
    for line in proc.stdout.splitlines():
        parts = line.split("/")
        if len(parts) >= 6:
            name = parts[5]
            if name and name not in (".", ".."):
                names.append(name)
    return sorted(names)


def _debugfs_dump(ext4_source: Path, inner_path: str, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    run_cmd(["debugfs", "-R", f"dump {inner_path} {out_path}", str(ext4_source)], capture=True)
    if not out_path.is_file() or out_path.stat().st_size == 0:
        raise FileNotFoundError(f"debugfs failed to extract {inner_path} from {ext4_source}")


def parse_bls_entry(text: str) -> tuple[str, str, str]:
    """Parse a BLS loader entry into (linux_path, initrd_path, options)."""
    linux_path = ""
    initrd_path = ""
    options = ""
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("linux "):
            toks = [t for t in s.split()[1:] if not t.startswith("$")]
            if toks:
                linux_path = toks[0]
        elif s.startswith("initrd ") and not initrd_path:
            toks = [t for t in s.split()[1:] if not t.startswith("$")]
            if toks:
                initrd_path = toks[0]
        elif s.startswith("options "):
            toks = [t for t in s.split()[1:] if not t.startswith("$")]
            options = " ".join(toks)
    if not linux_path or not initrd_path:
        raise ValueError("Incomplete BLS entry: missing linux or initrd")
    return linux_path.lstrip("/"), initrd_path.lstrip("/"), options


def parse_grub_cfg(text: str) -> tuple[str, str, str]:
    """Parse the first non-recovery GRUB menuentry into (linux, initrd, options)."""
    in_entry = False
    is_recovery = False
    linux_path = ""
    options = ""
    initrd_path = ""
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("menuentry "):
            in_entry = True
            is_recovery = "recovery" in s.lower() or "rescue" in s.lower()
            linux_path = ""
            options = ""
            initrd_path = ""
            continue
        if not in_entry or is_recovery:
            continue
        m_linux = re.match(r"^(?:linux|linuxefi)\s+(\S+)(?:\s+(.*))?$", s)
        if m_linux and not linux_path:
            linux_path = re.sub(r"^\([^)]*\)", "", m_linux.group(1)).lstrip("/")
            options = (m_linux.group(2) or "").strip()
            continue
        m_initrd = re.match(r"^(?:initrd|initrdefi)\s+(\S+)", s)
        if m_initrd and not initrd_path:
            initrd_path = re.sub(r"^\([^)]*\)", "", m_initrd.group(1)).lstrip("/")
            if linux_path and initrd_path:
                return linux_path, initrd_path, options
    raise ValueError("No bootable non-recovery menuentry found in grub.cfg")


def parse_limine_conf(text: str) -> tuple[str, str, str]:
    """Parse the first Linux entry in limine.conf into (kernel, initrd, cmdline)."""
    kernel = ""
    initrd = ""
    cmdline = ""
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("kernel_path:") or s.startswith("path:"):
            val = s.split(":", 1)[1].strip().split("#", 1)[0].strip()
            val = re.sub(r"^[a-z0-9()+_-]+:/+", "", val)
            if not kernel:
                kernel = val.lstrip("/")
        elif s.startswith("module_path:"):
            val = s.split(":", 1)[1].strip().split("#", 1)[0].strip()
            val = re.sub(r"^[a-z0-9()+_-]+:/+", "", val)
            if not initrd:
                initrd = val.lstrip("/")
        elif s.startswith("cmdline:") or s.startswith("kernel_cmdline:"):
            if not cmdline:
                cmdline = s.split(":", 1)[1].strip()
    if not kernel:
        raise ValueError("No kernel/UKI path found in limine.conf")
    return kernel, initrd, cmdline


def extract_uki(uki_path: Path, out_dir: Path) -> tuple[Path, Path, str]:
    """Extract .linux, .initrd, and .cmdline sections from an EFI PE/COFF UKI."""
    import struct

    out_dir.mkdir(parents=True, exist_ok=True)
    kernel_out = out_dir / "vmlinuz"
    initrd_out = out_dir / "initrd.img"
    cmdline_out = out_dir / "cmdline.txt"

    data = uki_path.read_bytes()
    if len(data) < 0x40 or data[0:2] != b"MZ":
        raise ValueError(f"{uki_path} is not a PE/COFF executable")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"{uki_path} missing PE signature")
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_table = pe_off + 24 + opt_size

    sections: dict[str, bytes] = {}
    for idx in range(num_sections):
        off = sec_table + idx * 40
        raw_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        virt_size, _virt_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        size = min(virt_size, raw_size) if virt_size > 0 else raw_size
        if raw_name in (".linux", ".initrd", ".cmdline"):
            sections[raw_name] = data[raw_ptr : raw_ptr + size]

    for req in (".linux", ".initrd"):
        if req not in sections or not sections[req]:
            raise ValueError(f"UKI {uki_path} missing required section {req}")

    kernel_out.write_bytes(sections[".linux"])
    initrd_out.write_bytes(sections[".initrd"])
    cmdline_bytes = sections.get(".cmdline", b"")
    cmdline_out.write_bytes(cmdline_bytes)
    cmdline = cmdline_bytes.decode("utf-8", errors="replace").replace("\x00", "").strip()
    return kernel_out, initrd_out, cmdline


def extract_boot_artifacts(
    boot_source: Path,
    out_dir: Path,
    *,
    esp_dir: Path | None = None,
    fallback_root_uuid: str = "",
) -> BootArtifacts:
    """Extract kernel, initrd, and cmdline from an ext4 Boot image or partition."""
    out_dir.mkdir(parents=True, exist_ok=True)
    kernel_out = out_dir / "vmlinuz"
    initrd_out = out_dir / "initrd.img"

    # 1. Try BLS loader/entries/*.conf (Fedora, ALARM BLS, etc.)
    bls_entries = [
        name
        for name in _debugfs_ls_names(boot_source, "loader/entries")
        if name.endswith(".conf") and "rescue" not in name.lower()
    ]
    if bls_entries:
        grubenv = _debugfs_cat(boot_source, "grub2/grubenv") or _debugfs_cat(boot_source, "grub/grubenv")
        bls_text = _debugfs_cat(boot_source, f"loader/entries/{default_bls_entry(bls_entries, grubenv)}")
        if bls_text:
            k_rel, i_rel, cmdline = parse_bls_entry(bls_text)
            _debugfs_dump(boot_source, k_rel, kernel_out)
            _debugfs_dump(boot_source, i_rel, initrd_out)
            return BootArtifacts(kernel_out, initrd_out, cmdline, "bls")

    # 2. Try GRUB (Debian, NixOS, ALARM GRUB)
    for grub_rel in ("grub/grub.cfg", "grub2/grub.cfg"):
        grub_text = _debugfs_cat(boot_source, grub_rel)
        if grub_text:
            try:
                k_rel, i_rel, cmdline = parse_grub_cfg(grub_text)
                _debugfs_dump(boot_source, k_rel, kernel_out)
                _debugfs_dump(boot_source, i_rel, initrd_out)
                return BootArtifacts(kernel_out, initrd_out, cmdline, "grub")
            except ValueError:
                pass

    # 3. Try Limine (Omarchy / ALARM Limine UKI or standalone kernel+initrd)
    if esp_dir is not None:
        limine_cfg = esp_dir / "limine.conf"
        if not limine_cfg.is_file():
            limine_cfg = esp_dir / "EFI/limine/limine.conf"
        if limine_cfg.is_file():
            k_rel, i_rel, cmdline = parse_limine_conf(limine_cfg.read_text())
            if k_rel.endswith(".efi") and (esp_dir / k_rel).is_file():
                k_path, i_path, uki_cmd = extract_uki(esp_dir / k_rel, out_dir)
                return BootArtifacts(k_path, i_path, cmdline or uki_cmd, "limine-uki")
            if k_rel and i_rel:
                _debugfs_dump(boot_source, k_rel, kernel_out)
                _debugfs_dump(boot_source, i_rel, initrd_out)
                return BootArtifacts(kernel_out, initrd_out, cmdline, "limine")

    # 4. Fallback: scan Boot root directory for vmlinuz* + initramfs*/initrd*
    top_names = _debugfs_ls_names(boot_source, ".")
    k_cands = [n for n in top_names if n.startswith(("vmlinuz", "Image"))]
    i_cands = [
        n
        for n in top_names
        if n.startswith(("initrd", "initramfs")) and "fallback" not in n and "rescue" not in n
    ]
    if k_cands and i_cands:
        _debugfs_dump(boot_source, k_cands[0], kernel_out)
        _debugfs_dump(boot_source, i_cands[0], initrd_out)
        cmdline = (
            f"root=UUID={fallback_root_uuid} ro rootflags=subvol=root quiet loglevel=3 splash"
            if fallback_root_uuid
            else "ro rootflags=subvol=root quiet loglevel=3 splash"
        )
        return BootArtifacts(kernel_out, initrd_out, cmdline, "fallback")

    # 5. Last resort: check for any UKI .efi under esp/EFI/Linux
    if esp_dir is not None:
        ukis = sorted((esp_dir / "EFI/Linux").glob("*.efi")) if (esp_dir / "EFI/Linux").is_dir() else []
        if ukis:
            k_path, i_path, uki_cmd = extract_uki(ukis[0], out_dir)
            return BootArtifacts(k_path, i_path, uki_cmd, "uki-scan")

    raise RuntimeError(f"Could not locate kernel/initrd in {boot_source}")


def new_fat_serial(exclude: str) -> tuple[str, str]:
    """Generate a fresh FAT32 serial as (8-hex-no-dash, XXXX-XXXX) != exclude."""
    excl = exclude.upper().replace("-", "")
    while True:
        raw = secrets.token_hex(4).upper()
        if raw != excl and raw != "00000000":
            return raw, f"{raw[:4]}-{raw[4:]}"


def new_uuid(exclude: set[str]) -> str:
    while True:
        val = str(uuid.uuid4()).lower()
        if val not in exclude:
            return val


def render_install_ids(
    *,
    image_esp_serial: str,
    esp_serial: str,
    image_boot_uuid: str,
    image_root_uuid: str,
    boot_partuuid: str,
    root_partuuid: str,
    boot_uuid: str,
    root_uuid: str,
) -> str:
    return (
        "format=1\n"
        f"image_esp_serial={image_esp_serial.upper()}\n"
        f"esp_serial={esp_serial.upper()}\n"
        f"image_boot_uuid={image_boot_uuid.lower()}\n"
        f"image_root_uuid={image_root_uuid.lower()}\n"
        f"boot_partuuid={boot_partuuid.lower()}\n"
        f"root_partuuid={root_partuuid.lower()}\n"
        f"boot_uuid={boot_uuid.lower()}\n"
        f"root_uuid={root_uuid.lower()}\n"
    )


def _align_up(value: int, step: int) -> int:
    return ((value + step - 1) // step) * step


def _os_root_in(top: Path) -> Path:
    """The OS root inside a mounted root filesystem: the top level or the one
    subvolume holding etc/os-release."""
    candidates = [top / name for name in ("", "root", "@", "@root", "rootfs")]
    found = [c for c in candidates if (c / "etc/os-release").exists() or (c / "usr/lib/os-release").exists()]
    if len(found) != 1:
        raise ValueError(f"cannot pick the OS root in the root image (candidates with os-release: {found})")
    return found[0]


def _selinux_label(path: Path) -> str:
    """The path's SELinux label as setfattr takes it (0s... base64), or "" without one."""
    proc = run_cmd(
        ["getfattr", "--absolute-names", "-e", "base64", "-n", "security.selinux", str(path)],
        capture=True,
        check=False,
        sudo=True,
    )
    for line in (proc.stdout or "").splitlines():
        if line.startswith("security.selinux="):
            return line.split("=", 1)[1].strip()
    return ""


def _copy_root_files(part: str, mnt: Path, root_files: list[tuple[str, Path]]) -> None:
    fstype = run_cmd(["blkid", "-s", "TYPE", "-o", "value", part], capture=True, sudo=True).stdout.strip()
    opts = ["-o", "subvolid=5"] if fstype == "btrfs" else []
    run_cmd(["mount", *opts, part, str(mnt)], sudo=True)
    try:
        os_root = _os_root_in(mnt)
        for dest, src in root_files:
            rel = dest.lstrip("/")
            if not rel or ".." in Path(rel).parts:
                raise ValueError(f"invalid root file destination: {dest!r}")
            target = os_root / rel
            missing = [d for d in reversed(target.parents) if d.is_relative_to(os_root) and not d.exists()]
            for d in missing:  # e.g. a unit's drop-in folder; it takes its parent's label
                label = _selinux_label(d.parent)
                run_cmd(["install", "-d", "-m", "0755", "-o", "root", "-g", "root", str(d)], sudo=True)
                if label:
                    run_cmd(["setfattr", "-n", "security.selinux", "-v", label, str(d)], sudo=True)
            mode = "0755" if os.access(src, os.X_OK) else "0644"
            # Keep the SELinux label the image gives this path (the replaced file's, or
            # its directory's): systemd may not run an unlabeled file in enforcing mode.
            label = _selinux_label(target) or _selinux_label(target.parent)
            run_cmd(["install", "-m", mode, "-o", "root", "-g", "root", str(src), str(target)], sudo=True)
            if label:
                run_cmd(["setfattr", "-n", "security.selinux", "-v", label, str(target)], sudo=True)
        run_cmd(["sync"], sudo=True)
    finally:
        run_cmd(["umount", str(mnt)], sudo=True, check=False)


def _wait_for_block_nodes(loop_dev: str, nodes: tuple[str, ...], timeout: float = 30.0) -> None:
    """Wait for the loop device's partition nodes. With two runs building disks at
    once, udev can lag after partprobe and mkfs then fails on a missing node."""
    deadline = time.monotonic() + timeout
    while True:
        missing = [n for n in nodes if not Path(n).exists()]
        if not missing:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"partition nodes did not appear: {', '.join(missing)}")
        run_cmd(["partx", "-u", loop_dev], sudo=True, check=False)
        run_cmd(["udevadm", "settle", "--timeout=5"], sudo=True, check=False)
        time.sleep(0.5)


def build_test_disk(
    info: PayloadInfo,
    disk_path: Path,
    *,
    grow_mib: int = 2048,
    encrypt: bool = False,
    qa_out_mib: int = 64,
    root_files: list[tuple[str, Path]] | None = None,
) -> TestDisk:
    """Assemble a 4096-byte-sector GPT test disk matching aurora-installer.

    root_files (DEST, SRC) replace or add files in the payload's root
    filesystem before the first boot, e.g. a fixed tool from a PR. DEST is a
    path in the installed OS; its parent directory must already exist.
    """
    disk_path = disk_path.resolve()
    disk_path.parent.mkdir(parents=True, exist_ok=True)
    if disk_path.exists():
        disk_path.unlink()

    esp_bytes = sum(p.stat().st_size for p in info.esp_dir.rglob("*") if p.is_file())
    esp_mib = max(512, (_align_up(esp_bytes, 64 * MIB) // MIB) + 256)
    boot_mib = max(1024, _align_up(info.boot_img.stat().st_size, MIB) // MIB)
    root_base_mib = _align_up(info.root_img.stat().st_size, MIB) // MIB
    root_mib = root_base_mib + grow_mib
    # Reserve 4 MiB header/alignment slack + 4 MiB trailing GPT backup slack.
    total_mib = 4 + esp_mib + boot_mib + root_mib + qa_out_mib + 4

    with disk_path.open("wb") as fh:
        fh.truncate(total_mib * MIB)

    used_uuids = {info.image_boot_uuid.lower(), info.image_root_uuid.lower()}
    if info.has_install_ids:
        esp_serial_raw, esp_serial = new_fat_serial(info.image_esp_serial)
        boot_uuid = new_uuid(used_uuids)
        used_uuids.add(boot_uuid)
        root_uuid = new_uuid(used_uuids)
        used_uuids.add(root_uuid)
    else:
        # As aurora-installer does (NativeOSPartitions): a payload without
        # aurora_install_ids keeps the image's ESP serial, Boot and Root UUIDs,
        # because its first boot does not rewrite them.
        esp_serial = info.image_esp_serial.upper()
        esp_serial_raw = esp_serial.replace("-", "")
        boot_uuid = info.image_boot_uuid.lower()
        root_uuid = info.image_root_uuid.lower()

    esp_partuuid = new_uuid(used_uuids)
    used_uuids.add(esp_partuuid)
    boot_partuuid = new_uuid(used_uuids)
    used_uuids.add(boot_partuuid)
    root_partuuid = new_uuid(used_uuids)
    used_uuids.add(root_partuuid)
    qa_partuuid = new_uuid(used_uuids)

    loop_dev = run_cmd(
        ["losetup", "--find", "--show", "--partscan", "--sector-size", str(SECTOR_SIZE), str(disk_path)],
        capture=True,
        sudo=True,
    ).stdout.strip()
    mnt = Path(tempfile.mkdtemp(prefix="aurora-qa-mnt-"))
    mounted = False
    try:
        sfdisk_script = (
            "label: gpt\n"
            f'size={esp_mib}M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid={esp_partuuid}, name="EFI - AUROR"\n'
            f'size={boot_mib}M, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid={boot_partuuid}, name="AURORA_BOOT"\n'
            f'size={root_mib}M, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid={root_partuuid}, name="AURORA_ROOT"\n'
            f'size={qa_out_mib}M, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid={qa_partuuid}, name="AURORA_QA_OUT"\n'
        )
        for attempt in range(5):  # the disk node can still be busy from the read-only look at the image just before
            try:
                run_cmd(["sfdisk", "--wipe", "always", loop_dev], input_text=sfdisk_script, sudo=True, capture=True)
                break
            except subprocess.CalledProcessError as err:
                print(f"[firstboot-qa] sfdisk on {loop_dev} failed: {(err.stderr or '').strip()[-400:]}", flush=True)
                if attempt == 4:
                    raise
                run_cmd(["udevadm", "settle", "--timeout=30"], sudo=True, check=False)
                time.sleep(3)
        run_cmd(["partprobe", loop_dev], sudo=True, check=False)
        run_cmd(["udevadm", "settle", "--timeout=30"], sudo=True, check=False)

        p1, p2, p3, p4 = (f"{loop_dev}p{i}" for i in (1, 2, 3, 4))
        _wait_for_block_nodes(loop_dev, (p1, p2, p3, p4))

        # 1. Format and populate ESP with fresh serial + aurora/install-ids + install.conf.
        run_cmd(
            ["mkfs.vfat", "-F", "32", "-S", str(SECTOR_SIZE), "-i", esp_serial_raw, "-n", "EFI-AURORA", p1],
            sudo=True,
            capture=True,
        )
        run_cmd(["mount", p1, str(mnt)], sudo=True)
        mounted = True
        run_cmd(["cp", "-r", "--no-preserve=ownership,mode", f"{info.esp_dir}/.", str(mnt)], sudo=True)
        run_cmd(["mkdir", "-p", str(mnt / "aurora"), str(mnt / "omarchy")], sudo=True)

        install_ids_text = render_install_ids(
            image_esp_serial=info.image_esp_serial,
            esp_serial=esp_serial,
            image_boot_uuid=info.image_boot_uuid,
            image_root_uuid=info.image_root_uuid,
            boot_partuuid=boot_partuuid,
            root_partuuid=root_partuuid,
            boot_uuid=boot_uuid,
            root_uuid=root_uuid,
        )
        if info.has_install_ids:
            run_cmd(
                ["tee", str(mnt / "aurora/install-ids")],
                input_text=install_ids_text,
                sudo=True,
                capture=True,
            )
        install_conf = f"format=1\nencrypt={'1' if encrypt else '0'}\n"
        run_cmd(
            ["tee", str(mnt / "omarchy/install.conf")],
            input_text=install_conf,
            sudo=True,
            capture=True,
        )
        run_cmd(["sync"], sudo=True)
        run_cmd(["umount", str(mnt)], sudo=True)
        mounted = False

        # 2. Write Boot and Root partition images verbatim (preserving image UUIDs).
        run_cmd(
            ["dd", f"if={info.boot_img}", f"of={p2}", "bs=4M", "conv=fsync", "status=none"],
            sudo=True,
        )
        run_cmd(
            ["dd", f"if={info.root_img}", f"of={p3}", "bs=4M", "conv=sparse,fsync", "status=none"],
            sudo=True,
        )

        if root_files:
            _copy_root_files(p3, mnt, root_files)

        # 3. Format AURORA_QA_OUT ext4 partition for crash-proof guest telemetry.
        run_cmd(["mkfs.ext4", "-q", "-F", "-L", "AURORA_QA_OUT", p4], sudo=True, capture=True)
        run_cmd(["sync"], sudo=True)
    finally:
        if mounted:
            run_cmd(["umount", str(mnt)], sudo=True, check=False)
        shutil.rmtree(mnt, ignore_errors=True)
        run_cmd(["losetup", "-d", loop_dev], sudo=True, check=False)

    return TestDisk(
        path=disk_path,
        esp_partuuid=esp_partuuid,
        boot_partuuid=boot_partuuid,
        root_partuuid=root_partuuid,
        qa_partuuid=qa_partuuid,
        esp_serial=esp_serial,
        boot_uuid=boot_uuid,
        root_uuid=root_uuid,
        image_esp_serial=info.image_esp_serial,
        image_boot_uuid=info.image_boot_uuid,
        image_root_uuid=info.image_root_uuid,
        orig_root_bytes=info.orig_root_bytes,
        root_part_bytes=root_mib * MIB,
        install_ids=info.has_install_ids,
    )


def read_qa_out_partition(disk_path: Path, dest_dir: Path) -> dict | None:
    """Extract all files written to p4 (AURORA_QA_OUT) of a test disk."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    loop_dev = run_cmd(
        ["losetup", "--find", "--show", "--partscan", "--sector-size", str(SECTOR_SIZE), str(disk_path)],
        capture=True,
        sudo=True,
    ).stdout.strip()
    mnt = Path(tempfile.mkdtemp(prefix="aurora-qa-out-"))
    mounted = False
    try:
        run_cmd(["udevadm", "settle", "--timeout=15"], sudo=True, check=False)
        p4 = f"{loop_dev}p4"
        run_cmd(["mount", "-o", "ro", p4, str(mnt)], sudo=True)
        mounted = True
        for item in mnt.iterdir():
            if item.name == "lost+found":
                continue
            target = dest_dir / item.name
            if item.is_dir():
                if target.exists():
                    shutil.rmtree(target)
                shutil.copytree(item, target)
            else:
                shutil.copy2(item, target)
        report_file = dest_dir / "qa-report.json"
        if report_file.is_file():
            return json.loads(report_file.read_text())
        return None
    finally:
        if mounted:
            run_cmd(["umount", str(mnt)], sudo=True, check=False)
        shutil.rmtree(mnt, ignore_errors=True)
        run_cmd(["losetup", "-d", loop_dev], sudo=True, check=False)


def _read_text_sudo(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except PermissionError:
        return run_cmd(["cat", str(path)], capture=True, sudo=True).stdout


def _copy_file_sudo(src: Path, dst: Path) -> None:
    try:
        shutil.copy2(src, dst)
    except PermissionError:
        run_cmd(["cp", "-f", str(src), str(dst)], sudo=True)
        run_cmd(["chown", f"{os.getuid()}:{os.getgid()}", str(dst)], sudo=True)
        run_cmd(["chmod", "0644", str(dst)], sudo=True)


def _path_exists_sudo(path: Path) -> bool:
    # Path.is_file() returns False (it does not raise) when a parent directory is
    # unreadable, e.g. NixOS's root-only /boot/grub (0700); ask as root then.
    try:
        if path.is_file():
            return True
    except PermissionError:
        pass
    return run_cmd(["test", "-f", str(path)], sudo=True, check=False).returncode == 0


def _dir_exists_sudo(path: Path) -> bool:
    try:
        if path.is_dir():
            return True
    except PermissionError:
        pass
    return run_cmd(["test", "-d", str(path)], sudo=True, check=False).returncode == 0


def _list_dir_sudo(path: Path) -> list[Path]:
    try:
        return sorted(path.iterdir())
    except PermissionError:
        out = run_cmd(["ls", "-1A", str(path)], capture=True, sudo=True, check=False).stdout
        return [path / name for name in sorted(out.splitlines()) if name]


def inspect_disk_post_boot(disk_path: Path, out_boot_dir: Path) -> tuple[dict, BootArtifacts]:
    """Read live blkid/btrfs state and updated boot artifacts from a test disk."""
    loop_dev = run_cmd(
        ["losetup", "--find", "--show", "--partscan", "--sector-size", str(SECTOR_SIZE), str(disk_path)],
        capture=True,
        sudo=True,
    ).stdout.strip()
    esp_mnt = Path(tempfile.mkdtemp(prefix="aurora-qa-esp-"))
    boot_mnt = Path(tempfile.mkdtemp(prefix="aurora-qa-boot-"))
    esp_mounted = False
    boot_mounted = False
    try:
        run_cmd(["udevadm", "settle", "--timeout=15"], sudo=True, check=False)
        p1, p2, p3 = f"{loop_dev}p1", f"{loop_dev}p2", f"{loop_dev}p3"
        esp_serial = run_cmd(
            ["blkid", "-c", "/dev/null", "-s", "UUID", "-o", "value", p1], capture=True, sudo=True
        ).stdout.strip().upper()
        boot_uuid = run_cmd(
            ["blkid", "-c", "/dev/null", "-s", "UUID", "-o", "value", p2], capture=True, sudo=True
        ).stdout.strip().lower()
        root_uuid = run_cmd(
            ["blkid", "-c", "/dev/null", "-s", "UUID", "-o", "value", p3], capture=True, sudo=True
        ).stdout.strip().lower()
        root_fstype = run_cmd(
            ["blkid", "-c", "/dev/null", "-s", "TYPE", "-o", "value", p3], capture=True, sudo=True
        ).stdout.strip()

        btrfs_super = {}
        if root_fstype == "btrfs":
            sup = run_cmd(
                ["btrfs", "inspect-internal", "dump-super", p3], capture=True, sudo=True, check=False
            ).stdout
            for field in ("fsid", "metadata_uuid", "flags", "total_bytes"):
                m = re.search(rf"^{field}\s+(\S+)", sup, re.MULTILINE)
                if m:
                    btrfs_super[field] = m.group(1)

        run_cmd(["mount", "-o", "ro", p1, str(esp_mnt)], sudo=True)
        esp_mounted = True
        run_cmd(["mount", "-o", "ro", p2, str(boot_mnt)], sudo=True)
        boot_mounted = True
        applied_path = boot_mnt / "aurora/install-ids.applied"
        ids_applied = _read_text_sudo(applied_path) if _path_exists_sudo(applied_path) else ""

        # Boot 2 boots the kernel and initrd Boot 1 left on the disk's own Boot/ESP.
        artifacts = extract_boot_artifacts_from_mounts(boot_mnt, esp_mnt, out_boot_dir, root_uuid)
        state = {
            "esp_serial": esp_serial,
            "boot_uuid": boot_uuid,
            "root_uuid": root_uuid,
            "root_fstype": root_fstype,
            "btrfs_super": btrfs_super,
            "ids_applied": ids_applied,
        }
        return state, artifacts
    finally:
        if boot_mounted:
            run_cmd(["umount", str(boot_mnt)], sudo=True, check=False)
        if esp_mounted:
            run_cmd(["umount", str(esp_mnt)], sudo=True, check=False)
        shutil.rmtree(boot_mnt, ignore_errors=True)
        shutil.rmtree(esp_mnt, ignore_errors=True)
        run_cmd(["losetup", "-d", loop_dev], sudo=True, check=False)


def extract_boot_artifacts_from_mounts(
    boot_mnt: Path,
    esp_mnt: Path,
    out_dir: Path,
    fallback_root_uuid: str = "",
) -> BootArtifacts:
    """Extract kernel, initrd, and cmdline from mounted Boot + ESP trees."""
    out_dir.mkdir(parents=True, exist_ok=True)
    kernel_out = out_dir / "vmlinuz"
    initrd_out = out_dir / "initrd.img"

    entries_dir = boot_mnt / "loader/entries"
    if _dir_exists_sudo(entries_dir):
        bls = [
            p for p in _list_dir_sudo(entries_dir)
            if p.name.endswith(".conf") and "rescue" not in p.name.lower()
        ]
        if bls:
            envs = [boot_mnt / d / "grubenv" for d in ("grub2", "grub")]
            grubenv = next((_read_text_sudo(e) for e in envs if _path_exists_sudo(e)), None)
            chosen = default_bls_entry([p.name for p in bls], grubenv)
            k_rel, i_rel, cmdline = parse_bls_entry(_read_text_sudo(entries_dir / chosen))
            _copy_file_sudo(boot_mnt / k_rel, kernel_out)
            _copy_file_sudo(boot_mnt / i_rel, initrd_out)
            return BootArtifacts(kernel_out, initrd_out, cmdline, "bls")

    for grub_rel in ("grub/grub.cfg", "grub2/grub.cfg"):
        cfg = boot_mnt / grub_rel
        if _path_exists_sudo(cfg):
            try:
                k_rel, i_rel, cmdline = parse_grub_cfg(_read_text_sudo(cfg))
                _copy_file_sudo(boot_mnt / k_rel, kernel_out)
                _copy_file_sudo(boot_mnt / i_rel, initrd_out)
                return BootArtifacts(kernel_out, initrd_out, cmdline, "grub")
            except ValueError:
                pass

    for limine_rel in ("limine.conf", "EFI/limine/limine.conf"):
        cfg = esp_mnt / limine_rel
        if _path_exists_sudo(cfg):
            k_rel, i_rel, cmdline = parse_limine_conf(_read_text_sudo(cfg))
            if k_rel.endswith(".efi") and _path_exists_sudo(esp_mnt / k_rel):
                uki_tmp = out_dir / "boot.efi"
                _copy_file_sudo(esp_mnt / k_rel, uki_tmp)
                k_path, i_path, uki_cmd = extract_uki(uki_tmp, out_dir)
                uki_tmp.unlink(missing_ok=True)
                return BootArtifacts(k_path, i_path, cmdline or uki_cmd, "limine-uki")
            if k_rel and i_rel:
                k_src = esp_mnt / k_rel if _path_exists_sudo(esp_mnt / k_rel) else boot_mnt / k_rel
                i_src = esp_mnt / i_rel if _path_exists_sudo(esp_mnt / i_rel) else boot_mnt / i_rel
                _copy_file_sudo(k_src, kernel_out)
                _copy_file_sudo(i_src, initrd_out)
                return BootArtifacts(kernel_out, initrd_out, cmdline, "limine")

    boot_entries = _list_dir_sudo(boot_mnt)
    k_cands = [p for p in boot_entries if p.name.startswith(("vmlinuz", "Image"))]
    i_cands = [
        p
        for p in boot_entries
        if p.name.startswith(("initrd", "initramfs")) and "fallback" not in p.name and "rescue" not in p.name
    ]
    if k_cands and i_cands:
        _copy_file_sudo(k_cands[0], kernel_out)
        _copy_file_sudo(i_cands[0], initrd_out)
        cmdline = (
            f"root=UUID={fallback_root_uuid} ro rootflags=subvol=root quiet loglevel=3 splash"
            if fallback_root_uuid
            else "ro rootflags=subvol=root quiet loglevel=3 splash"
        )
        return BootArtifacts(kernel_out, initrd_out, cmdline, "fallback")

    raise RuntimeError(f"Could not locate kernel/initrd in mounted {boot_mnt}")


def inject_btrfs_changing_fsid_v2(disk_path: Path) -> None:
    """Simulate a power cut mid-btrfstune -M by setting CHANGING_FSID_V2 on p3."""
    loop_dev = run_cmd(
        ["losetup", "--find", "--show", "--partscan", "--sector-size", str(SECTOR_SIZE), str(disk_path)],
        capture=True,
        sudo=True,
    ).stdout.strip()
    try:
        run_cmd(["udevadm", "settle", "--timeout=15"], sudo=True, check=False)
        p3 = f"{loop_dev}p3"
        # Leave the filesystem as an interrupted btrfstune -M would: set
        # BTRFS_SUPER_FLAG_CHANGING_FSID_V2 (1 << 36) in every superblock copy and
        # recompute each copy's checksum with the filesystem's own csum_type.
        py_patch = r'''
import hashlib, struct, sys

dev = sys.argv[1]
CHANGING_FSID_V2 = 1 << 36
SUPER_OFFSETS = (65536, 67108864, 274877906944)

def crc32c_btrfs(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if (crc & 1) else 0)
    return crc ^ 0xFFFFFFFF

with open(dev, "r+b") as fh:
    fh.seek(0, 2)
    size = fh.tell()
    patched = 0
    for off in SUPER_OFFSETS:
        if off + 4096 > size:
            continue
        fh.seek(off)
        buf = bytearray(fh.read(4096))
        if buf[0x40:0x48] != b"_BHRfS_M":
            continue
        csum_type = struct.unpack_from("<H", buf, 0xC4)[0]
        flags = struct.unpack_from("<Q", buf, 0x38)[0]
        flags |= CHANGING_FSID_V2
        struct.pack_into("<Q", buf, 0x38, flags)
        body = bytes(buf[0x20:0x1000])
        if csum_type == 0:  # CRC32C (Castagnoli)
            csum = struct.pack("<I", crc32c_btrfs(body)) + b"\x00" * 28
        elif csum_type == 2:  # SHA256
            csum = hashlib.sha256(body).digest()
        elif csum_type == 3:  # BLAKE2b-256
            csum = hashlib.blake2b(body, digest_size=32).digest()
        else:
            raise SystemExit(f"Unsupported btrfs csum_type={csum_type}")
        buf[0x00:0x20] = csum
        fh.seek(off)
        fh.write(buf)
        patched += 1
    fh.flush()
if patched == 0:
    raise SystemExit("No btrfs superblock found")
print(f"Patched {patched} superblock(s) with CHANGING_FSID_V2")
'''
        run_cmd(["python3", "-c", py_patch, p3], sudo=True, capture=True)
        # Verify btrfs inspect-internal dump-super accepts the checksum cleanly!
        sup = run_cmd(["btrfs", "inspect-internal", "dump-super", p3], capture=True, sudo=True).stdout
        if "CHANGING_FSID_V2" not in sup:
            raise RuntimeError("Failed to set CHANGING_FSID_V2 on btrfs superblock")
    finally:
        run_cmd(["losetup", "-d", loop_dev], sudo=True, check=False)


def _module_for_kernel(modules: list[Path], kernel: Path | None) -> Path:
    """The one of modules that kernel can load; an updated system holds several kernels.

    NixOS names the module folder of two builds of one version alike, so the
    module's own vermagic decides and the folder name is only the fallback.
    """
    if kernel is not None and len(modules) > 1:
        found = re.search(rb"Linux version (\S+) ", kernel.read_bytes())
        release = found.group(1) if found else b""
        for module in modules if release else []:
            if b"vermagic=" + release + b" " in module.read_bytes():
                return module
        for module in modules if release else []:
            if f"/lib/modules/{release.decode()}/" in str(module):
                return module
    return modules[0]


def extract_hw_helpers(root_img: Path, out_dir: Path, kernel: Path | None = None) -> tuple[Path | None, Path | None]:
    """Extract loop.ko* and util-linux losetup from root.img for real-Mac initrds.

    ALARM/Omarchy (mkinitcpio) ship busybox losetup (no --sector-size/--partscan)
    and omit loop.ko; NixOS (modules-shrunk) omits loop.ko. Bundling the payload's
    own loop.ko and util-linux losetup into the QA overlay lets real-Mac one-shot
    boots attach the 4K-sector disposable disk cleanly across every distro.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    mnt = Path(tempfile.mkdtemp(prefix="aurora-qa-loopmod-"))
    mounted = False
    loop_dst: Path | None = None
    losetup_dst: Path | None = None
    try:
        # Two mounts that pick the same free loop device at once: one gets EBUSY. Try again;
        # a real Mac must not be restarted into an initrd without these helpers.
        for attempt in range(6):
            try:
                run_cmd(["mount", "-o", "ro,loop", str(root_img), str(mnt)], sudo=True)
                break
            except Exception:
                if attempt == 5:
                    raise RuntimeError(f"cannot mount {root_img} to read the loop helpers; the Mac was not restarted")
                time.sleep(2)
        mounted = True
        mod_patterns = (
            "usr/lib/modules/*/kernel/drivers/block/loop.ko*",
            "root/usr/lib/modules/*/kernel/drivers/block/loop.ko*",
            "lib/modules/*/kernel/drivers/block/loop.ko*",
            "root/lib/modules/*/kernel/drivers/block/loop.ko*",
            "nix/store/*linux-aurora*/lib/modules/*/kernel/drivers/block/loop.ko*",
            "root/nix/store/*linux-aurora*/lib/modules/*/kernel/drivers/block/loop.ko*",
        )
        for pat in mod_patterns:
            matches = sorted(mnt.glob(pat))
            if matches:
                src = _module_for_kernel(matches, kernel)
                loop_dst = out_dir / src.name
                _copy_file_sudo(src, loop_dst)
                break
        losetup_cands = (
            "usr/bin/losetup",
            "root/usr/bin/losetup",
            "usr/sbin/losetup",
            "root/usr/sbin/losetup",
        )
        for rel in losetup_cands:
            cand = mnt / rel
            if _path_exists_sudo(cand):
                tmp_bin = out_dir / "losetup"
                _copy_file_sudo(cand, tmp_bin)
                data = tmp_bin.read_bytes()
                if len(data) > 40000 and b"sector-size" in data:
                    tmp_bin.chmod(0o755)
                    losetup_dst = tmp_bin
                    break
                tmp_bin.unlink(missing_ok=True)
        return loop_dst, losetup_dst
    except Exception:
        if not mounted:
            raise
        return loop_dst, losetup_dst
    finally:
        if mounted:
            run_cmd(["umount", str(mnt)], sudo=True, check=False)
        shutil.rmtree(mnt, ignore_errors=True)


def extract_loop_module(root_img: Path, out_dir: Path) -> Path | None:
    loop_dst, _ = extract_hw_helpers(root_img, out_dir)
    return loop_dst
