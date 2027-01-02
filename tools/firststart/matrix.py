#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise a supported-models catalog against an extracted ESP with FWABI.

Use the FWABI venv. Every configured CPU/GPU combination per board, plus
independent J700 reader and encoder choices. Output is private. An all-green
matrix proves component execution up to the first U-Boot branch only.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from uuid import UUID


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def loader_version(image):
    versions = set(re.findall(rb"##aura_ver##([A-Za-z0-9_.+-]{1,64})\x00", image))
    if len(versions) != 1:
        raise ValueError("expected one Aura version in each loader")
    return versions.pop().decode()


def cases(models):
    if models.get("schema_version") != 1 or not isinstance(models.get("supported"), list):
        raise ValueError("expected a supported-models v1 catalog")
    supported = models["supported"]
    if not supported or any(not isinstance(name, str) or not re.fullmatch(
            "apple,[jk][0-9]{3}[a-z]{0,2}", name) for name in supported):
        raise ValueError("empty or malformed supported models")
    if len(set(supported)) != len(supported):
        raise ValueError("duplicate model")
    rows = []
    for model in sorted(supported):
        board = model.split(",")[1]
        if board == "j700":
            for reader in ("noreader", "reader"):
                for encoder in ("ave1", "ave"):
                    rows.append(dict(board=board, reader=reader, encoder=encoder))
        else:
            rows.append(dict(board=board))
    # Start the slowest FWABI display paths first, keeping short rows for
    # idle workers as long-running cases finish.
    slow = {"j700", "j775d", "k114c", "k114s", "k116c", "k116s"}
    return sorted(rows, key=lambda case: case["board"] not in slow)


def boot_file(esp, board, requires_ctxr):
    base = esp / "m1n1"
    if base.is_symlink():
        raise ValueError("unexpected link for ESP m1n1 directory")
    regular = base / f"boot-{board}.bin"
    alias = base / f"boot-ctxr-{board}.bin"
    expected = digest(regular)
    if requires_ctxr or alias.exists() or alias.is_symlink():
        if digest(alias) != expected:
            raise ValueError(f"CTXR differs from regular payload for {board}")
    return regular, expected


def expand(rows, variants):
    for row in rows:
        choices = sorted(variants(row["board"]))
        if not choices or len(choices) != len(set(choices)):
            raise ValueError(f"missing or duplicate variants for {row['board']}")
        for variant in choices:
            if not re.fullmatch(r"[1-9][0-9]*c-[1-9][0-9]*g", variant):
                raise ValueError(f"bad variant {variant!r}")
            yield dict(row, cpu_variant=variant)


def key_for(case):
    return "-".join(case[k] for k in ("board", "reader", "encoder", "cpu_variant") if k in case)


def profile(case):
    return f"{case['reader']}-{case['encoder']}" if "reader" in case else "default"


def check_trees(rows):
    # GPU-only changes can be modeled by MMIO with an identical ADT.
    identities, boards, sources = {}, {}, {}
    for row in rows:
        board, raw = row["board"], row.get("raw_adt_sha256")
        if (not isinstance(raw, str) or not re.fullmatch("[a-f0-9]{64}", raw)
                or sources.setdefault(board, raw) != raw
                or boards.setdefault(raw, board) != board):
            raise ValueError(f"{board}: missing, inconsistent or reused raw ADT")
        identity = row["board"], row["variant"], row["cpu_variant"].split("-")[0]
        if identities.setdefault(row["adt_sha256"], identity) != identity:
            raise ValueError("reused modeled ADT for a different machine")


def needs_ctxr(chip):
    return 0x8130 <= chip <= 0x8fff or 0x6040 <= chip <= 0x6fff


def prepare(args, rows, ids, variants):
    jobs = []
    generic = args.esp / "m1n1/boot-ctxr.bin"
    if generic.exists() or generic.is_symlink():
        if digest(generic) != digest(args.esp / "m1n1/boot.bin"):
            raise ValueError("generic CTXR differs from regular payload")
    for row in expand(rows, variants):
        board = row["board"]
        chip = ids[board][0]
        # Match fill.py's execute-window model for post-M3 parts.
        ctxr = needs_ctxr(chip)
        image, expected = boot_file(args.esp, board, ctxr)
        adt = args.fwabi.parent / "tmp/rawall" / f"{board}ap.bin"
        adt_hash = digest(adt.resolve(strict=True))  # the private ADT index is symlinks
        jobs.append((row, image, expected, adt_hash))
    return jobs


def run(args, case, image, expected, adt_hash):
    key = key_for(case)
    case = dict(case)
    case["variant"] = case.pop("cpu_variant")
    folder = args.out / key
    cmd = [sys.executable, "-B", str(Path(__file__).with_name("stage2.py")),
           "--fwabi", str(args.fwabi), "--boot", str(image), "--out", str(folder)]
    for field, value in case.items():
        cmd.extend(["--" + field, value])
    if getattr(args, "esp_serial", None) is not None:
        cmd.extend(["--esp-serial", args.esp_serial])
    if getattr(args, "esp_blocks", None) is not None:
        cmd.extend(["--esp-blocks", str(args.esp_blocks)])
    if getattr(args, "stage1_symbols", None):
        cmd.extend(["--stage1-symbols", str(args.stage1_symbols)])
    if args.symbols:
        cmd.extend(["--symbols", str(args.symbols)])
    if args.esp_partuuid:
        cmd.extend(["--esp-partuuid", str(args.esp_partuuid)])
        cmd.extend(["--stage1-version", args.stage1_version])
    result = dict(case, status="FAIL", case=key)
    try:
        with (args.out / f"{key}.err").open("xb") as err:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=err, timeout=480)
        if not proc.stdout.strip():
            with (args.out / f"{key}.err").open("rb") as stream:
                stream.seek(max(0, os.fstat(stream.fileno()).st_size - 2048))
                tail = stream.read()
            if b"wrong symbol map for " in tail and b"supply matching --symbols" in tail:
                raise ValueError(f"Stage 2 symbol mismatch, supply matching --symbols (see {key}.err)")
            raise ValueError(f"no Stage 2 report, exit {proc.returncode} (see {key}.err)")
        record = json.loads(proc.stdout)
        if not isinstance(record, dict):
            raise ValueError("invalid Stage 2 report")
        result.update(record)
        if bool(getattr(args, "stage1_symbols", None)) != ("stage1_run" in record):
            raise ValueError("different starting stage")
        if record["outcome"].startswith("Stage 1 stopped"):
            raise ValueError(record["outcome"])
        result["log_sha256"] = digest(folder / "stage2.log")
        if proc.returncode != 0 or record["outcome"] != "U-Boot entered":
            raise ValueError("emulation did not reach U-Boot")
        if record["scope"] != "fwabi-uboot-entry" or any(record[k] != v for k, v in case.items()):
            raise ValueError("wrong component or case")
        if args.esp_partuuid and record["esp_partuuid"] != str(args.esp_partuuid):
            raise ValueError("wrong Stage 1 ESP")
        if record["boot_sha256"] != expected or record["raw_adt_sha256"] != adt_hash:
            raise ValueError("boot or ADT identity mismatch")
        if (record["uboot_sha256"] != digest(folder / "u-boot.bin") or
                record["handoff_sha256"] != digest(folder / "handoff.dtb")):
            raise ValueError("handoff file mismatch")
        if not re.fullmatch("[a-f0-9]{64}", record["adt_sha256"]):
            raise ValueError("missing modeled ADT identity")
        if record["first_branch"] <= record["entry"]:
            raise ValueError("no first branch")
        if record["regressions"] != []:
            raise ValueError("handoff regression")
        result["status"] = "PASS"
    except (OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired) as exc:
        result.update(status="FAIL", error=str(exc))
    result["cpu_variant"] = case["variant"]
    result["variant"] = profile(case)
    (args.out / f"{key}.json").write_text(json.dumps(result, sort_keys=True) + "\n")
    return result


def batch_window(args, cases, rows):
    """Load exactly the completed prefix. The QA runner checks the file manifest."""
    if not args.batch:
        return slice(None), False
    start, count = args.batch
    if not 0 <= start < len(cases) or count < 1:
        raise ValueError("invalid batch bounds")
    expected = {key_for(case) for case in cases[:start]}
    saved = {p.stem for p in args.out.glob("*.json") if p.name != "disk.json"}
    if len(expected) != start or saved != expected:
        raise ValueError("completed cases differ from batch offset")
    for case in cases[:start]:
        row = json.loads((args.out / (key_for(case) + ".json")).read_bytes())
        if (row["board"], row["cpu_variant"], row["variant"]) != (
                case["board"], case["cpu_variant"], profile(case)):
            raise ValueError("different board or variant in earlier batch")
        rows.append(row)
    return slice(start, start + count), start + count < len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("fwabi", "models", "esp", "out"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--symbols", type=Path)
    parser.add_argument("--esp-serial")
    parser.add_argument("--esp-blocks", type=int)
    parser.add_argument("--stage1-symbols", type=Path)
    parser.add_argument("--esp-partuuid", type=UUID)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--batch", type=int, nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 1 <= args.jobs <= 12:
        parser.error("jobs must be in 1..12")
    if args.stage1_symbols and not args.esp_partuuid:
        parser.error("--stage1-symbols requires --esp-partuuid")
    if args.out.resolve().is_relative_to(args.esp.resolve()):
        parser.error("write outside the ESP")
    os.umask(0o077)
    args.out.mkdir(parents=True, mode=0o700, exist_ok=bool(args.batch and args.batch[0]))
    report = dict(scope="fwabi-uboot-entry", status="FAIL", rows=[])
    try:
        raw = args.models.read_bytes()
        report["models_sha256"] = hashlib.sha256(raw).hexdigest()
        rows = cases(json.loads(raw))
        if args.esp_partuuid:
            args.stage1_version = loader_version((args.esp / "aurora/stage1.bin").read_bytes())
        os.environ.pop("VARIANTS", None)
        sys.path.insert(0, str(args.fwabi / "tool"))
        import fill
        jobs = prepare(args, rows, fill.IDS, fill.variants)
        window, more = batch_window(args, [job[0] for job in jobs], report["rows"])
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = [pool.submit(run, args, *job) for job in jobs[window]]
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                report["rows"].append(result)
                print(result["case"], result["status"], result.get("error", ""), file=sys.stderr, flush=True)
        if more:
            return 3
        report["rows"].sort(key=lambda row: row["case"])
        if len(report["rows"]) == len(jobs) and all(row["status"] == "PASS" for row in report["rows"]):
            check_trees(report["rows"])
            report["status"] = "PASS"
    except (OSError, ImportError, ValueError, KeyError, TypeError, AttributeError) as exc:
        report["error"] = str(exc)
    (args.out / "matrix.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(dict(status=report["status"], scope=report["scope"],
                          rows=len(report["rows"]), error=report.get("error"))))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
