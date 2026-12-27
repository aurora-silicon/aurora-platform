#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Render one private TSV row per board, including every failed case."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import sys

if __package__:
    from . import chain, matrix
else:
    import chain
    import matrix


def stop_detail(root, record, state):
    """Describe known loader stops only when the retained transcript agrees."""
    key = record["case"]
    if not re.fullmatch("[a-z0-9-]+", key):
        raise ValueError("invalid first-start case")
    outcome = record.get("outcome", "")
    if outcome.startswith("Stage 1 stopped"):
        source = record["stage1_run"]
        path = root / "matrix" / key / "direct.log"
    elif outcome == "U-Boot entered":
        path = root / "chain" / key / "uboot.log"
        detail = path.with_suffix(".json")
        if not detail.is_file():
            return state
        source = json.loads(detail.read_bytes())
        if any(source.get(k) != record[k] for k in ("board", "entry", "uboot_sha256", "handoff_sha256")):
            raise ValueError(f"mismatched U-Boot stop for {key}")
    else:
        source = record
        path = root / "matrix" / key / "stage2.log"
    if "log_sha256" not in source:
        return state
    log = path.read_bytes()
    if hashlib.sha256(log).hexdigest() != source["log_sha256"]:
        raise ValueError(f"changed stop transcript for {key}")
    if outcome == "U-Boot entered":
        reason = chain.uboot.terminal_error(log)
        if reason and source.get("status") == "FAIL" and state.endswith(reason):
            if source.get("nvme_reads") == source.get("nvme_writes") == 0 and source.get("menu_seen") is False:
                return reason + " before NVMe I/O"
            return reason
    elif outcome in ("Stage 1 stopped (direct: reboot)", "reboot"):
        match = re.search(rb"Unsupported (T[0-9]{4}) CPU topology\r?\n+--- end: reboot,", log)
        if match:
            state += " (unsupported " + match[1].decode() + " CPU topology)"
            if source.get("blocks_read") == 0 and source.get("esp_reads") == [0, 0]:
                state += " before ESP read"
    elif outcome == "proxy (no next stage)":
        match = re.search(rb"FDT: live RTKit: no node for alias ([a-z0-9-]+)\r?\n"
                          rb".*?Failed to prepare FDT!.*?Running proxy.*?--- end: proxy ", log, re.S)
        if match:
            state += " (missing " + match[1].decode() + " alias during FDT preparation)"
    return state


def check_unmeasured(record, row, first, last):
    """Recognize only the failure pair emitted when matrix.run got no stage report."""
    fields = {"board", "case", "cpu_variant", "variant", "error", "status"}
    if record["board"] == "j700":
        fields.update(("reader", "encoder"))
    if (first.get("status") != "FAIL" or last.get("status") != "fail"
            or record.keys() != fields or record["status"] != "FAIL"
            or not isinstance(record["error"], str) or not record["error"].strip()
            or not re.fullmatch("[jk][0-9]{3}[a-z]{0,2}", record["board"])
            or not re.fullmatch("[1-9][0-9]*c-[1-9][0-9]*g", record["cpu_variant"])
            or (record["board"] == "j700" and (record["reader"] not in ("reader", "noreader")
                                               or record["encoder"] not in ("ave", "ave1")))
            or record["variant"] != matrix.profile(record)
            or row.get("status") != "fail" or row.get("stages") != []
            or row.keys() != {"board", "cpu_variant", "variant", "payload_sha256",
                              "menu", "menu_sha256", "status", "stages", "error"}
            or not isinstance(row["error"], str) or not row["error"].strip()):
        raise ValueError("invalid unmeasured first-start case")


def render(root, *, diagnose=False):
    first = json.loads((root / "matrix/matrix.json").read_bytes())
    last = json.loads((root / "chain/chain.json").read_bytes())
    disk = json.loads((root / "chain/disk.json").read_bytes())
    rows = {(r["board"], r["cpu_variant"], r["variant"]): r for r in last["emulation"]}
    if not rows or len(rows) != len(last["emulation"]):
        raise ValueError("no cases or duplicate cases")
    measured = []
    boards = defaultdict(list)
    for record in first["rows"]:
        key = record["case"]
        case = record["board"], record["cpu_variant"], record["variant"]
        row = rows.pop(case)
        if row["payload_sha256"] != last["payload_sha256"] or matrix.key_for(record) != key:
            raise ValueError(f"inconsistent {key}")
        if "outcome" not in record:
            check_unmeasured(record, row, first, last)
            state = f"unmeasured (see {key}.err)"
            boards[case[0]].append((key[len(case[0]) + 1:], False, False, False, state))
            continue
        measured.append(record)
        reached = row["stages"] == chain.STAGES
        entered = record.get("outcome") == "U-Boot entered"
        if reached:
            out = root / "chain" / key
            obs = json.loads((out / "uboot.json").read_bytes())
            if disk["menu_sha256"] != row["menu_sha256"] or disk["payload_sha256"] != row["payload_sha256"]:
                raise ValueError(f"different disk for {key}")
            chain.check_continuation(obs, record, disk, last["kernel_release"], out / "uboot.log")
        ok = row["status"] == "pass"
        if ok and (not reached or not entered or record["status"] != "PASS" or record["regressions"]):
            raise ValueError(f"false pass for {key}")
        if ok:
            state = "pass"
        elif not entered:
            reason = record["outcome"]
            state = reason if reason.startswith("Stage 1 stopped") else "Stage 2 " + reason
        elif reached and record["regressions"]:
            state = "printk with " + ",".join(record["regressions"])
        else:
            detail = root / "chain" / key / "uboot.json"
            state = row.get("error", "failed")
            if detail.is_file():
                state = json.loads(detail.read_bytes()).get("error", state)
        if diagnose and not ok and not reached:
            state = stop_detail(root, record, state)
        boards[case[0]].append((key[len(case[0]) + 1:], entered, reached, ok, state))
    if rows:
        raise ValueError("chain has rows outside the Stage 2 matrix")
    if diagnose:
        matrix.check_trees(measured)
    yield "board\tcases\tU-Boot\tprintk\tpassed\tresult\tconfigurations"
    for board, entries in sorted(boards.items()):
        counts = [sum(r[i] for r in entries) for i in range(1, 4)]
        result = "PASS" if counts[-1] == len(entries) else "FAIL"
        details = " | ".join(f"{key} {state}" for key, *_, state in sorted(entries))
        yield "\t".join(map(str, (board, len(entries), *counts, result, details)))


def verified(root):
    """Audit the reported passes even when a loader stop prevents receipt export."""
    if not __package__:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from tools.firststart import audit

    delivery = audit.read(root / "delivery.json")
    first = audit.read(root / "matrix/matrix.json")
    last = audit.read(root / "chain/chain.json")
    disk = audit.read(root / "chain/disk.json")
    rows = last["emulation"]
    if (delivery.get("scope") == "diagnostic only" or last.get("scope") != "image-first-start"
            or not delivery.get("profile") or not last.get("kernel_release")
            or last["payload_sha256"] != delivery["payload_sha256"]
            or disk["payload_sha256"] != last["payload_sha256"]):
        raise ValueError("expected one direct delivery and its image matrix")
    audit.check_coverage(first["rows"])
    audit.check_coverage(rows)
    audit.check_direct_disk(disk)
    lines = list(render(root, diagnose=True))
    records = {(r["board"], r["cpu_variant"], r["variant"]): r for r in rows}
    loaded, initrds = {}, {}
    passed = 0
    for stage in first["rows"]:
        row = records[stage["board"], stage["cpu_variant"], stage["variant"]]
        if row["status"] == "fail":
            continue
        audit.check_pass(root, stage, row, disk, last["kernel_release"], delivery["profile"], loaded, initrds)
        passed += 1
    complete = first["status"] == "PASS" and last["status"] == "pass" and passed == len(rows)
    return lines, passed, len(rows), complete


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--diagnose", action="store_true", help="check ADT coverage and identify known loader stops")
    parser.add_argument("--verify-passes", action="store_true",
                        help="diagnose and recheck raw evidence for each pass, exit 1 on a held matrix")
    args = parser.parse_args()
    if args.verify_passes:
        try:
            lines, passed, total, complete = verified(args.root)
        except (OSError, KeyError, TypeError, ValueError) as exc:
            parser.exit(2, f"first-start verification failed: {exc}\n")
        print("\n".join(lines))
        print(f"Verified {passed}/{total} emulation passes. Lab return still required.", file=sys.stderr)
        sys.exit(0 if complete else 1)
    print("\n".join(render(args.root, diagnose=args.diagnose)))
