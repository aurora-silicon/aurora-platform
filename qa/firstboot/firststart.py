# SPDX-License-Identifier: MIT
"""Run image emulation offline, independently of any SSH-capable QA runner."""

import fcntl
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from uuid import uuid4
import zipfile

TOOLS = Path(__file__).resolve().parents[2] / "tools/firststart"


def stage_loaders(archive, directory):
    """Extract just the exact image loaders. chain.py independently reopens the ZIP."""
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        if len(set(names)) != len(names) or not {"boot.img", "root.img", "esp/aurora/stage1.bin"} <= set(names):
            raise ValueError("expected a complete payload ZIP")
        for name in names:
            if name == "esp/aurora/stage1.bin" or re.fullmatch(r"esp/m1n1/boot[-a-z0-9]*\.bin", name):
                target = directory / name.removeprefix("esp/")
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(name) as src, target.open("xb") as dest:
                    shutil.copyfileobj(src, dest, 4 << 20)


def observer_overlay(directory, digest):
    """Produce files for a disposable guest root. Never mount or change a disk."""
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("missing ZIP identity")
    directory.mkdir(mode=0o700)
    config = directory / "etc/aurora-firststart"
    config.mkdir(parents=True)
    (config / "payload.sha256").write_text(digest + "\n")
    (config / "esp-clean.pending").touch(mode=0o600, exist_ok=False)
    shutil.copyfile(TOOLS / "lab-observer.sh", config / "observe")
    shutil.copyfile(TOOLS / "lab-firmware.sh", config / "firmware")
    units = directory / "usr/local/lib/systemd/system"
    wants = units / "sysinit.target.wants"
    wants.mkdir(parents=True)
    shutil.copyfile(TOOLS / "lab-guest.service", units / "lab-guest.service")
    (wants / "lab-guest.service").symlink_to("../lab-guest.service")


def require_disk_tools():
    # Check before spending the full matrix runtime on a host that cannot
    # assemble the virtual boot drive.
    missing = [cmd for cmd in ("sfdisk", "mkfs.fat", "mmd", "mcopy") if not shutil.which(cmd)]
    if missing:
        raise ValueError("missing virtual disk tools on PATH: " + ", ".join(missing))


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def manifest(out):
    """Private checkpoint for a finished batch. Reject incomplete or changed attempts."""
    files = {}
    for path in sorted(out.rglob("*")):
        if path == out / "progress.json":
            continue
        if path.is_symlink():
            raise ValueError("unexpected link in batch output")
        if path.is_file():
            files[str(path.relative_to(out))] = file_digest(path)
    return files


def runner_sources():
    """Keep the loader, observer and QA implementation stable across batches."""
    files = {}
    for directory in (TOOLS, Path(__file__).resolve().parent):
        for path in directory.iterdir():
            if path.suffix in (".py", ".sh", ".service") and not path.name.startswith("test_"):
                files[f"{directory.name}/{path.name}"] = file_digest(path)
    return files


def batch_inputs(args, payload, record):
    """Bind the private board files and both symbol sources, including the default."""
    from tools.firststart import matrix

    models = args.models.read_bytes()
    boards = {case["board"] for case in matrix.cases(json.loads(models))}
    raw = args.fwabi.parent / "tmp/rawall"
    symbols = args.symbols or args.fwabi / "aura-b23.2"
    stub = getattr(args, "stage1_symbols", None)
    return dict(payload=payload, delivery=record, release=args.kernel_release, runner=runner_sources(),
                models=hashlib.sha256(models).hexdigest(), fwabi=str(args.fwabi.resolve()),
                adts={board: file_digest(raw / f"{board}ap.bin") for board in boards},
                model_files={p.name: file_digest(p) for p in (args.fwabi / "tool").iterdir()
                             if p.suffix in (".py", ".json")},
                symbols=file_digest(symbols / "build/aura-raw.elf"),
                reference=file_digest(symbols / "build/aura.bin"),
                stub=file_digest(stub / "build/aura-raw.elf") if stub else None)


def run(args):
    out = args.out.resolve()
    count = getattr(args, "batch_size", None)
    if count is None:
        out.mkdir(parents=True, mode=0o700)
        return execute(args, out, None)
    if count < 1:
        raise ValueError("--batch-size must be positive")
    fresh = not out.exists()
    if fresh:
        out.mkdir(parents=True, mode=0o700)
    with (out / "progress.json").open("x+" if fresh else "r+") as checkpoint:
        fcntl.flock(checkpoint, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return execute(args, out, checkpoint)


def execute(args, out, checkpoint):
    record = None
    if shutil.disk_usage(out).free < 8 * (1 << 30):
        raise ValueError("need 8 GiB scratch for the boot files")
    geometry = []
    metadata = getattr(args, "metadata", None)
    if metadata and not getattr(args, "catalog", None):
        raise ValueError("--metadata requires --catalog and --catalog-key")
    if getattr(args, "catalog", None):
        from . import delivery
        raw = delivery.verify_signature(args.catalog, args.catalog_key, out)
        record = delivery.measure(raw, args.models, args.archive)
        digest = record["payload_sha256"]
        if metadata:
            data = metadata.read_bytes()
            entry = delivery.installer_metadata(raw, data)
            try:
                with zipfile.ZipFile(args.archive) as z:
                    boot_size = z.getinfo("boot.img").file_size
            except zipfile.BadZipFile as exc:
                raise ValueError("expected a complete payload ZIP") from exc
            blocks = delivery.partition_blocks(entry, record["profile"], args.archive, boot_size=boot_size)
            record.update(esp_blocks=blocks, metadata_sha256=hashlib.sha256(data).hexdigest())
            geometry = ["--esp-blocks", str(blocks)]
            serial = delivery.fixed_esp_serial(entry)
            if serial is not None:
                record["fixed_esp_serial"] = serial
                geometry.extend(["--esp-serial", serial])
    else:
        digest = file_digest(args.archive)
        if digest != args.payload_sha256.removeprefix("sha256:"):
            raise ValueError("ZIP differs from the requested catalog digest")
    require_disk_tools()
    common = [args.fwabi / "venv/bin/python", "-B"]
    machine = ["--fwabi", args.fwabi, "--models", args.models, "--jobs", str(args.jobs), *geometry]
    phase, offset, partition = "matrix", 0, str(uuid4())
    previous = out / "matrix/matrix.json"
    final = out / "chain/chain.json"
    if checkpoint:
        inputs = batch_inputs(args, digest, record)
        contents = checkpoint.read()
        if contents:
            state = json.loads(contents)
            phase, offset, partition = state["phase"], state["offset"], state["partition"]
            if (phase not in ("matrix", "chain") or type(offset) is not int or offset < 0
                    or inputs != state["inputs"] or state["files"] != manifest(out)
                    or previous.exists() != (phase == "chain") or final.exists()):
                raise ValueError("changed or completed first-start batch")
        elif any(p != Path(checkpoint.name) for p in out.iterdir()):
            raise ValueError("incomplete first-start batch")
        machine.extend(["--batch", str(offset), str(args.batch_size)])

        def finish():
            checkpoint.seek(0)
            checkpoint.write(json.dumps(dict(phase="finished", offset=0, partition=partition)) + "\n")
            checkpoint.truncate()

        def pending(next_phase, start):
            state = dict(phase=next_phase, offset=start, partition=partition,
                         inputs=inputs, files=manifest(out))
            checkpoint.seek(0)
            checkpoint.write(json.dumps(state, sort_keys=True) + "\n")
            checkpoint.truncate()
            print(f"First start incomplete. Next phase {next_phase}, offset {start}.", file=sys.stderr)
            return 3

    def run_phase(command):
        result = subprocess.run(command)
        if checkpoint and inputs["runner"] != runner_sources():
            raise ValueError("first-start sources changed during the batch, use a fresh directory")
        return result

    if phase == "matrix":
        if record and not offset:
            (out / "delivery.json").write_text(json.dumps(record, indent=2) + "\n")
        with tempfile.TemporaryDirectory(dir=out) as temp:
            stage_loaders(args.archive, Path(temp))
            command = [*common, TOOLS / "matrix.py", *machine, "--esp", temp, "--out", out / "matrix",
                       "--esp-partuuid", partition]
            if args.symbols:
                command.extend(["--symbols", args.symbols])
            if getattr(args, "stage1_symbols", None):
                command.extend(["--stage1-symbols", args.stage1_symbols])
            first = run_phase(command)
        if checkpoint and first.returncode == 3 and not previous.exists():
            return pending(phase, offset + args.batch_size)
        if not previous.is_file():
            return 1
        # Keep collecting diagnostics after a real Stage 1 or 2 stop.
        if checkpoint:
            result = json.loads(previous.read_bytes())
            if (result.get("error") or not result.get("rows")
                    or (first.returncode, result.get("status")) not in ((0, "PASS"), (1, "FAIL"))):
                return 1
            if not any(row.get("outcome") == "U-Boot entered" for row in result["rows"]):
                finish()
                print("No U-Boot handoff to continue.", file=sys.stderr)
                return 1
            return pending("chain", 0)
        matrix_passed = first.returncode == 0
    else:
        matrix_passed = json.loads(previous.read_bytes()).get("status") == "PASS"
    last = run_phase([*common, TOOLS / "chain.py", *machine, "--archive", args.archive,
                      "--matrix", out / "matrix", "--out", out / "chain",
                      "--kernel-release", args.kernel_release])
    if checkpoint and last.returncode == 3 and not final.exists():
        return pending(phase, offset + args.batch_size)
    if not final.is_file():
        if checkpoint:
            finish()
        return 1
    report = json.loads(final.read_bytes())
    if checkpoint:
        finish()
    if not matrix_passed or last.returncode or report.get("status") != "pass":
        return 1
    if report["payload_sha256"] != digest:
        raise ValueError("image changed during execution")
    observer_overlay(out / "guest-overlay", digest)
    return 0
