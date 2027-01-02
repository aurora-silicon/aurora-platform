#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare a board-specific lab installation as ordinary files, entirely offline."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

if __package__:
    from . import lab
else:
    import lab
from qa.firstboot import delivery
from qa.firstboot.firststart import observer_overlay
from qa.firstboot.payload import new_fat_serial, new_uuid, render_install_ids

GIB = 1 << 30


def sparse_copy(source, path, size):
    """Copy exactly one uncompressed filesystem and check all bytes including holes."""
    digest = hashlib.sha256()
    with path.open("xb") as dest:
        while data := source.read(1 << 20):
            digest.update(data)
            if data.count(0) == len(data):
                dest.seek(len(data), 1)
            else:
                dest.write(data)
        if dest.tell() != size:
            raise ValueError(f"short copy of {path.name}")
        dest.truncate()
    with path.open("rb") as check:
        if hashlib.file_digest(check, "sha256").digest() != digest.digest():
            raise ValueError(f"readback mismatch for {path.name}")
    return digest.hexdigest()


def install_ids(meta, archive, plan, esp, boot, root):
    """Mirror fresh install IDs. Never infer a write destination from an image."""
    partids = {esp, boot, root}
    imageids = {plan["root_uuid"], plan["boot_uuid"]}
    if len(partids) != 3 or partids & imageids or not all(lab.valid_uuid(x) for x in partids):
        raise ValueError("need three separate reserved partition IDs")
    ids = lab.installer_ids(meta, archive, plan)
    if ids is None:
        return None
    _, serial = new_fat_serial(ids["esp_serial"])
    boot_uuid = new_uuid(partids | imageids)
    root_uuid = new_uuid(partids | imageids | {boot_uuid})
    return render_install_ids(image_esp_serial=ids["esp_serial"], esp_serial=serial,
                              image_boot_uuid=plan["boot_uuid"], image_root_uuid=plan["root_uuid"],
                              boot_partuuid=boot, root_partuuid=root, boot_uuid=boot_uuid, root_uuid=root_uuid)


def stage(archive, digest, board, esp, boot, root, metadata, metadata_digest, out, *, profile):
    """Never mount a filesystem, open a block device or arm a trial."""
    if not archive.is_file():
        raise ValueError("expected an ordinary delivery ZIP")
    stage1, plan = lab.image_plan(archive, board, esp)
    if plan["payload_sha256"] != digest.removeprefix("sha256:"):
        raise ValueError("archive does not match the authenticated catalog")
    meta = metadata.read_bytes()
    if lab.sha(meta) != metadata_digest.removeprefix("sha256:"):
        raise ValueError("installer metadata does not match the authenticated catalog")
    installer = json.loads(meta)
    entry, = installer["os_list"]
    if not isinstance(entry, dict) or entry.get("installation_profile") != profile:
        raise ValueError("installer metadata profile differs from signed delivery")
    ids = install_ids(installer, archive, plan, esp, boot, root)
    plan.update(install_ids=lab.parse(ids) if ids is not None else None, metadata_sha256=lab.sha(meta))
    plan["esp_blocks"] = delivery.partition_blocks(entry, profile, archive, boot_size=plan["boot_size"])
    with archive.open("rb") as stream, zipfile.ZipFile(stream) as z:
        sizes = {name: z.getinfo(name).file_size for name in ("boot.img", "root.img")}
        if any(size % 4096 for size in sizes.values()):
            raise ValueError("expected 4K-aligned filesystems")
        # Allow full allocation, including input which turns out not to be sparse.
        floor = 60 if out.parent.stat().st_dev == Path("/").stat().st_dev else 20
        if shutil.disk_usage(out.parent).free <= sum(sizes.values()) + (floor + 1) * GIB:
            raise ValueError("insufficient free space for both filesystems and disk reserve")
        out.mkdir(mode=0o700)
        for relative, expected in plan["files"].items():
            source = (f"esp/m1n1/boot-{board}.bin" if relative.startswith("m1n1/")
                      else "esp/" + relative)
            target = out / "esp" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(source) as data:
                if sparse_copy(data, target, z.getinfo(source).file_size) != expected:
                    raise ValueError(f"content changed in {source}")
        for name, size in sizes.items():
            with z.open(name) as data:
                measured = sparse_copy(data, out / name, size)
            if name == "boot.img" and measured != plan["boot_img_sha256"]:
                raise ValueError("boot.img changed during staging")
            if name == "root.img":
                plan["root_img_sha256"] = measured
        stream.seek(0)
        if hashlib.file_digest(stream, "sha256").hexdigest() != plan["payload_sha256"]:
            raise ValueError("ZIP changed during staging")
    for name, content in (("aurora/install-ids", ids), ("omarchy/install.conf", lab.INSTALL_CONF)):
        if content is None:
            continue
        path = out / "esp" / name
        path.parent.mkdir(exist_ok=True)
        with path.open("x") as file:
            file.write(content)
    observer_overlay(out / "guest-overlay", plan["payload_sha256"])
    (out / "configured-stage1.bin").write_bytes(stage1)
    if ids is None:
        # Fixed-ID images have no install-ids file to carry the GPT identities.
        plan.update(boot_partuuid=boot, root_partuuid=root)
    plan.update(scope="offline-provisioning", esp_partuuid=esp, sizes=sizes)
    # This is the completion marker. Interrupted or failed staging leaves none.
    with (out / "provision.json").open("x") as manifest:
        json.dump(plan, manifest, sort_keys=True, indent=2)
        manifest.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board", required=True, choices=lab.HOSTS)
    parser.add_argument("--esp-partuuid", required=True, help="reserved test ESP's GPT partition UUID")
    parser.add_argument("--boot-partuuid", required=True)
    parser.add_argument("--root-partuuid", required=True)
    parser.add_argument("--metadata", type=Path, required=True, help="delivery installer-data JSON")
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--catalog-key", type=Path, required=True)
    parser.add_argument("--models", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new directory on private storage")
    args = parser.parse_args()
    try:
        if not args.archive.is_file():
            raise ValueError("expected an ordinary delivery ZIP")
        raw = delivery.verify_signature(args.catalog, args.catalog_key, args.out.parent)
        record = delivery.measure(raw, args.models, args.archive)
        delivery.installer_metadata(raw, args.metadata.read_bytes())
        model, = (row for row in json.loads(raw)["models"]
                  if row["deviceIdentifier"] == "apple," + args.board)
        stage(args.archive, record["payload_sha256"], args.board, args.esp_partuuid, args.boot_partuuid,
              args.root_partuuid, args.metadata, model["metadataDigest"], args.out, profile=record["profile"])
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"REFUSE {args.board}: {exc}", file=sys.stderr)
        return 1
    print("Offline staging only. Review provision.json before using the disposable installation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
