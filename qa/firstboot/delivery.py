# SPDX-License-Identifier: MIT
"""Read a single signed delivery, including held boards, without network access."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from uuid import UUID

from .payload import KNOWN_PROFILES


def installer_metadata(raw, metadata):
    """All signed model rows must describe this installer, including held boards."""
    digest = "sha256:" + hashlib.sha256(metadata).hexdigest()
    rows = json.loads(raw)["models"]
    if not rows or any(model.get("metadataDigest") != digest for model in rows):
        raise ValueError("installer metadata differs from signed delivery")
    entry, = json.loads(metadata)["os_list"]
    return entry


def installer_esp_blocks(raw, metadata, record, archive, *, boot_size=None):
    """Use the EFI size from this ZIP's signed metadata, in 4K blocks."""
    entry = installer_metadata(raw, metadata)
    return partition_blocks(entry, record["profile"], archive, boot_size=boot_size)


def fixed_esp_serial(entry):
    """The Ubuntu installer preserves the FAT volume ID instead of rotating IDs."""
    if "aurora_install_ids" in entry or entry.get("installation_profile") not in ("ubuntu-gnome", "ubuntu-minimal"):
        return None
    if entry.get("layout_kind") != "ubuntu-btrfs-v1":
        raise ValueError("invalid Ubuntu partition metadata")
    esp, boot, root = entry["partitions"]
    volume = esp.get("volume_id", "")
    if (esp.get("type") != "EFI" or esp.get("format") != "fat" or esp.get("source") != "esp"
            or boot.get("image") != "boot.img" or root.get("image") != "root.img"
            or not isinstance(volume, str) or not re.fullmatch(r"0x[0-9a-fA-F]{8}", volume) or int(volume, 16) == 0):
        raise ValueError("invalid Ubuntu partition metadata")
    return (volume[2:6] + "-" + volume[6:]).upper()


def partition_blocks(entry, profile, archive, *, boot_size=None):
    """Read the ESP length after matching the installer metadata digest."""
    esp, boot, root = entry["partitions"]
    size = esp.get("size")
    if (entry.get("installation_profile") != profile or entry.get("package") != archive.name
            or esp.get("type") != "EFI" or esp.get("format") != "fat" or esp.get("source") != "esp"
            or boot.get("image") != "boot.img" or root.get("image") != "root.img"
            or not isinstance(size, str) or not re.fullmatch("[1-9][0-9]*B", size)
            or int(size[:-1]) % 4096):
        raise ValueError("wrong installer package or partition layout")
    if boot_size is not None and boot.get("size") != f"{boot_size}B":
        raise ValueError("installer Boot size differs from boot.img")
    blocks = int(size[:-1]) // 4096
    if not 65536 < blocks <= (2 << 30) // 4096:
        raise ValueError("unsupported FAT32 ESP length")
    return blocks


def filesystem_uuid(z, member):
    """Read ext4 or btrfs identity without mounting the image or starting a VM."""
    with z.open(member) as stream:
        header = stream.read(65536 + 72)
    if header[1080:1082] == b"\x53\xef":
        uuid = UUID(bytes=header[1128:1144])
    elif header[65600:65608] == b"_BHRfS_M":
        uuid = UUID(bytes=header[65568:65584])
    else:
        raise ValueError(f"unknown filesystem on {member}")
    if not uuid.int:
        raise ValueError(f"empty UUID on {member}")
    return str(uuid)


def verify_signature(catalog: Path, key: Path, scratch: Path) -> bytes:
    """Verify the bytes we parse using the pinned distributions Ed25519 key."""
    public = key.read_bytes()
    signature = catalog.with_name(catalog.name + ".sig").read_bytes()
    if len(public) != 32 or len(signature) != 64:
        raise ValueError("expected a raw Ed25519 catalog key and detached signature")
    raw = catalog.read_bytes()
    with tempfile.TemporaryDirectory(dir=scratch) as work:
        # SubjectPublicKeyInfo, id-Ed25519, as used by adopt-delivery.
        directory = Path(work)
        (directory / "public.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + public)
        (directory / "catalog").write_bytes(raw)
        (directory / "sig").write_bytes(signature)
        process = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
             "-inkey", "public.der", "-rawin", "-in", "catalog", "-sigfile", "sig"],
            cwd=directory, capture_output=True, timeout=30,
        )
        if process.returncode:
            raise ValueError("catalog signature verification failed")
    return raw


def measure(raw: bytes, models: Path, archive: Path) -> dict:
    """Match every signed board to one ZIP and check parts in a single pass."""
    catalog = json.loads(raw)
    rows = catalog["models"]
    supported = json.loads(models.read_bytes())["supported"]
    if (catalog.get("schemaVersion") != 5 or not rows
            or sorted(row["deviceIdentifier"] for row in rows) != sorted(supported)
            or len(set(supported)) != len(supported)):
        raise ValueError("signed board inventory differs from the reviewed models")
    profile = rows[0]["installationProfile"]
    if profile not in KNOWN_PROFILES:
        raise ValueError("unknown signed installation profile")
    repo, prefix = KNOWN_PROFILES[profile]
    artifact = rows[0]["payloadArtifact"]
    expected = rows[0]["payloadDigest"]
    for row in rows:
        if (row["installationProfile"] != profile or row["payloadArtifact"] != artifact
                or row["payloadDigest"] != expected):
            raise ValueError("catalog mixes deliveries across models")
    # Check the same release identity as the promotion gate before running
    # the model matrix, including split deliveries and held boards.
    if "parts" in artifact:
        pieces = artifact["parts"]
        if not isinstance(pieces, list) or not pieces or any(not isinstance(p, dict) for p in pieces):
            raise ValueError("invalid signed payload parts")
    else:
        pieces = []
    release = re.compile(r"https://github\.com/([\w.-]+/[\w.-]+)/releases/download/([^/?#]+)/[^/?#]+")

    def source(piece):
        url = piece.get("sourceURL") if isinstance(piece, dict) else None
        match = release.fullmatch(url) if isinstance(url, str) else None
        return match.groups() if match else None

    # Offline QA must be able to measure a held ZIP before any offer is enabled.
    origin = source(artifact)
    if not origin or origin[0] != repo or not origin[1].startswith(prefix):
        raise ValueError("invalid signed payload release URL")
    tag = origin[1]
    for piece in pieces:
        if source(piece) != origin:
            raise ValueError("missing or mixed signed payload release URLs")
    size = artifact["sizeBytes"]
    if type(size) is not int or size <= 0 or archive.stat().st_size != size:
        raise ValueError("ZIP length differs from the signed delivery")
    parts = artifact.get("parts", [{"sizeBytes": size, "sha256": expected}])
    digest = hashlib.sha256()
    with archive.open("rb") as stream:
        for index, part in enumerate(parts):
            remaining = part["sizeBytes"]
            if type(remaining) is not int or remaining <= 0:
                raise ValueError(f"invalid part {index} length")
            part_hash = hashlib.sha256()
            while remaining:
                block = stream.read(min(4 << 20, remaining))
                if not block:
                    raise ValueError(f"short ZIP part {index}")
                remaining -= len(block)
                digest.update(block)
                part_hash.update(block)
            if "sha256:" + part_hash.hexdigest() != part["sha256"]:
                raise ValueError(f"wrong ZIP part {index}")
        if stream.read(1) or "sha256:" + digest.hexdigest() != expected:
            raise ValueError("ZIP differs from the signed delivery")
    result = dict(profile=profile, repository=repo, tag=tag, payload_sha256=digest.hexdigest(),
                  catalog_sha256=hashlib.sha256(raw).hexdigest(), models=len(rows), parts=len(parts))
    # A 65-model refresh publishes only metadata. The original tag still
    # identifies every byte of the tested ZIP, including the split parts.
    refresh = tag + "-models65"
    if all(source(row.get("metadataArtifact")) == (repo, refresh) for row in rows):
        result["metadata_tag"] = refresh
    return result
