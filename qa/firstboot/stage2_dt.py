# SPDX-License-Identifier: MIT
"""Offline check of every board's device tree in a payload's aura Stage 2.

aura (1.0.0b22 on) attaches to the Secure Enclave for a tree that carries
aurora,sep-handoff-version, through the DMA window the tree declares for the
SEP's DART. On M2 Pro/Max/Ultra a tree without that window makes it stop with
"Failed to prepare FDT!" before the system starts (aura#956, linux#7407). The
lab has none of those Macs, so read the trees instead.

U-Boot, in the same image, stops with "Unsupported SoC" on a chip it has no
memory map for, so every tree's chip must also be named in U-Boot.

Usage: python3 -m qa.firstboot.stage2_dt <boot.bin | directory of .dtb files>...
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
import re
import struct
import sys
import zlib

FDT_MAGIC = b"\xd0\x0d\xfe\xed"
HANDOFF = "aurora,sep-handoff-version"
T602X = ("apple,t6020", "apple,t6021", "apple,t6022")
T602X_BOARDS = tuple(f"apple,{b}" for b in "j180d j414c j414s j416c j416s j474s j475c j475d".split())
T602X_RANGE = [0x4000, 0xFFFF0000]
T602X_OFFSET = [0x100_0000_0000]
# Without a window aura assumes 32-bit addresses behind a first-generation DART
# and 1 TiB behind any later one. T6032 relies on the latter; the other M3
# Pro/Max/Ultra trees declare the same address.
FIRST_GENERATION_DARTS = ("apple,t8103-dart", "apple,t6000-dart")
DEFAULT_WINDOW_SOCS = ("apple,t6032",)

GZIP_MAGIC = b"\x1f\x8b\x08"
SOC = re.compile(rb"apple,t\d{4}(?=\0)")

Node = tuple[str, dict[str, bytes]]


def device_trees(blob: bytes) -> Iterator[bytes]:
    """Yield the flattened device trees embedded in a Stage 2 image."""
    at = 0
    while (at := blob.find(FDT_MAGIC, at)) >= 0:
        header = blob[at : at + 24]
        if len(header) == 24:
            size, structs, strings, _, version = struct.unpack(">5I", header[4:])
            if version == 17 and at + size <= len(blob) and 40 <= structs < size and strings < size:
                yield blob[at : at + size]
                at += size
                continue
        at += 4


def nodes(tree: bytes) -> list[Node]:
    at, strings = struct.unpack(">2I", tree[8:16])
    path: list[str] = []
    stack: list[Node] = []
    found: list[Node] = []
    while True:
        (token,) = struct.unpack(">I", tree[at : at + 4])
        at += 4
        if token == 1:
            end = tree.index(b"\0", at)
            path.append(tree[at:end].decode())
            stack.append(("/".join(path) or "/", {}))
            found.append(stack[-1])
            at = (end + 4) & ~3
        elif token == 2:
            path.pop()
            stack.pop()
        elif token == 3:
            length, name = struct.unpack(">2I", tree[at : at + 8])
            at += 8
            key = tree[strings + name : tree.index(b"\0", strings + name)].decode()
            stack[-1][1][key] = tree[at : at + length]
            at = (at + length + 3) & ~3
        elif token == 9:
            return found
        elif token != 4:
            raise ValueError(f"unexpected device tree token {token}")


def uboot_socs(blob: bytes) -> set[str] | None:
    """Return the chips the U-Boot of a Stage 2 image names, None without a U-Boot."""
    at = 0
    while (at := blob.find(GZIP_MAGIC, at)) >= 0:
        try:
            data = zlib.decompressobj(31).decompress(memoryview(blob)[at:])
        except zlib.error:
            data = b""
        if b"U-Boot 20" in data:
            return {soc.decode() for soc in SOC.findall(data)}
        at += len(GZIP_MAGIC)
    return None


def _strings(value: bytes | None) -> list[str]:
    return value.rstrip(b"\0").decode().split("\0") if value else []


def _cells(value: bytes | None, width: int) -> list[int]:
    return [int.from_bytes(value[i : i + width], "big") for i in range(0, len(value), width)] if value else []


def tree_soc(tree: bytes) -> str:
    """Return the chip a device tree is for, such as "apple,t6032"."""
    socs = SOC.findall(nodes(tree)[0][1].get("compatible", b""))
    return socs[-1].decode() if socs else ""


def check_tree(tree: bytes) -> tuple[str, str]:
    """Return (board, problem); problem is empty when Stage 2 can use the tree."""
    found = nodes(tree)
    compatible = _strings(found[0][1].get("compatible"))
    board = compatible[0] if compatible else ""
    by_phandle = {_cells(props["phandle"], 4)[0]: props for _, props in found if "phandle" in props}
    for _, sep in found:
        if HANDOFF not in sep:
            continue
        dart = by_phandle.get((_cells(sep.get("iommus"), 4) or [0])[0], {})
        window = _cells(sep.get("apple,dma-range") or dart.get("apple,dma-range"), 8)
        offset = _cells(sep.get("apple,dma-offset") or dart.get("apple,dma-offset"), 8)
        if any(soc in compatible for soc in T602X):
            if window != T602X_RANGE or offset != T602X_OFFSET:
                return board, "wrong or no DMA window for the SEP"
        elif (
            not window
            and not any(d in _strings(dart.get("compatible")) for d in FIRST_GENERATION_DARTS)
            and not any(soc in compatible for soc in DEFAULT_WINDOW_SOCS)
        ):
            return board, "no DMA window for the SEP"
        break
    return board, ""


def check_blobs(blobs: list[bytes]) -> list[str]:
    """Return the problems in all trees of one image or package, one per line."""
    seen: set[str] = set()
    problems: dict[str, set[str]] = {}
    for blob in blobs:
        supported = uboot_socs(blob)
        for tree in device_trees(blob):
            try:
                board, problem = check_tree(tree)
                soc = tree_soc(tree)
            except (IndexError, ValueError, struct.error) as exc:
                board, problem = "unreadable device tree", str(exc)
                soc = ""
            seen.add(board)
            if problem:
                problems.setdefault(problem, set()).add(board)
            if supported is not None and soc and soc not in supported:
                problems.setdefault(f"U-Boot does not support {soc.removeprefix('apple,')}", set()).add(board)
    missing = [b for b in T602X_BOARDS if b not in seen]
    if missing:
        problems["no device tree in Stage 2"] = set(missing)
    return [f"{p}: {', '.join(sorted(b.removeprefix('apple,') for b in bs))}" for p, bs in sorted(problems.items())]


def check_payload(esp_dir: Path) -> dict:
    """Return a result phase for the Stage 2 on a payload's ESP."""
    image = esp_dir / "m1n1/boot.bin"
    if image.is_file():
        blob = image.read_bytes()
        failures = check_blobs([blob]) + ([] if uboot_socs(blob) else ["no U-Boot found in Stage 2"])
    else:
        failures = ["no m1n1/boot.bin on the ESP"]
    return {"passed": not failures, "failures": failures}


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    failed = False
    for arg in argv:
        path = Path(arg)
        files = sorted(path.rglob("*.dtb")) if path.is_dir() else [path]
        failures = check_blobs([f.read_bytes() for f in files])
        failed |= bool(failures)
        print(f"{arg}: {'FAIL' if failures else 'PASS'}")
        for line in failures:
            print(f"  {line}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
