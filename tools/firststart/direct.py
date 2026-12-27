# SPDX-License-Identifier: MIT
"""Execute the unarmed image Stage 1 on the selected FWABI model."""

from pathlib import Path
import re
import struct
import tempfile
from types import SimpleNamespace

if __package__:
    from . import lab, matrix, menu, stage2, trial
else:
    import lab
    import matrix
    import menu
    import stage2
    import trial


def disk(work, guid, target, boot, *, blocks=trial.SIZE, serial=None):
    """One disposable ESP with the installed filename and no trial marker."""
    path = work / "disk"
    start, size, block = trial.START, blocks, trial.BLOCK
    with path.open("xb") as f:
        f.truncate((start * 2 + size) * block)
    table = f"label: gpt\nstart={start}, size={size}, type=U, uuid={guid}\n"
    trial.run("sfdisk", "--no-tell-kernel", "--sector-size", "4096", path, stdin=table.encode())
    trial.run("mkfs.fat", "-a", "-F32", "-S4096", "-s1", *menu.fat_options(serial), "--offset", str(start), path, str(size * 4))
    part = f"{path}@@{start * block}"
    trial.run("mmd", "-i", part, "::/m1n1")
    trial.run("mcopy", "-i", part, "-", "::/" + target, stdin=boot)
    if trial.run("mcopy", "-i", part, "::/" + target, "-") != boot:
        raise ValueError("wrong direct Stage 2 file on FAT")
    if serial is not None:
        menu.check_fat_serial(path, start, serial)
    return path


def check(row, variables, guid, version, digest):
    """Require one direct transition to this payload and no trial or fallback."""
    lines = variables.splitlines()

    def one(name):
        prefix = b"chosen.aurora," + name + b"="
        values = [v[len(prefix):] for v in lines if v.startswith(prefix)]
        if len(values) != 1:
            raise ValueError("missing or ambiguous direct Stage 1 variable")
        return values[0]

    measured = one(b"measure-0").split(b";")
    if (row["step"] != "direct" or row["trial"] is not False or row["marker_history"]
            or type(row["entry"]) is not int or row["entry"] <= trial.ENTRY
            or row["entry"] % 16384 != trial.ENTRY
            or not isinstance(row["esp_reads"], list) or len(row["esp_reads"]) != 2
            or any(type(x) is not int for x in row["esp_reads"]) or row["esp_reads"][1]
            or row["esp_reads"][0] * trial.BLOCK < row["target_size"] or row["target_size"] <= 0
            or row["target_sha256"] != digest or row["variables_sha256"] != lab.sha(variables)
            or one(b"efi-system-partition") != guid.encode() or one(b"aura-stage1-version") != version.encode()
            or any(v.startswith(b"chosen.aurora,trial=") for v in lines)
            or sum(v.startswith(b"chosen.aurora,measure-") for v in lines) != 1
            or len(measured) != 7 or measured[0] != b"stage1" or measured[2] != b"next-stage"
            or measured[-1] != digest.encode()):
        raise ValueError("unexpected direct Stage 1 handoff")


def check_capture(folder, stage, meta, *, esp=None):
    """Bind a direct Stage 1 transition to the same board, firmware and installed bytes."""
    row = stage["stage1_run"]
    guid = meta["esp_partuuid"]
    variables = folder / "direct.vars"
    command = folder / "direct.cmdline"
    log = folder / "direct.log"
    target = "m1n1/boot.bin"
    alias = f"boot-ctxr-{stage['board']}.bin"
    if alias in meta["board_files"]:
        if meta["board_files"][alias] != stage["boot_sha256"]:
            raise ValueError("different CTXR Stage 2")
        target = "m1n1/boot-ctxr.bin"
    if row.get("esp_serial") != meta.get("esp_serial"):
        raise ValueError("different ESP serials at Stage 1 and U-Boot")
    if row.get("esp_blocks", trial.SIZE) != meta.get("esp_blocks", trial.SIZE):
        raise ValueError("different ESP sizes at Stage 1 and U-Boot")
    if (row["target"] != target or row["adt_sha256"] != stage["adt_sha256"]
            or row["template_sha256"] != meta["esp_files_sha256"]["aurora/stage1.bin"]
            or any(not re.fullmatch("[a-f0-9]{64}", row[key]) for key in ("elf_sha256", "source_sha256"))
            or row["log_sha256"] != matrix.digest(log) or row["variables_sha256"] != matrix.digest(variables)
            or row["command_sha256"] != matrix.digest(command) or b"aura-trial" in command.read_bytes().split()
            or stage2.firmware_pair(log.read_text(errors="replace")) != stage["firmware"]):
        raise ValueError("changed direct Stage 1 evidence")
    if esp is not None:
        raw = (esp / "aurora/stage1.bin").read_bytes()
        if (lab.sha(lab.configure(raw, guid, target)) != row["source_sha256"]
                or (esp / f"m1n1/boot-{stage['board']}.bin").stat().st_size != row["target_size"]):
            raise ValueError("different configured Stage 1 or Stage 2 size")
    check(row, variables.read_bytes(), guid, meta["stage1_version"], stage["boot_sha256"])


def set_dram(cpu, address, model):
    """Populate the revision 3 boot_args field left zero by FWABI.

    Aurora src/xnuboot.h puts mem_size_actual after rv3.boot_flags.
    Inferring it relative to a fixed 32 GiB base gives an enormous map
    when DRAM starts at 1 TiB, particularly costly on T8140.
    """
    revision, version, _, _, phys, usable = struct.unpack("<HHIQQQ", cpu.mem_read(address, 32))
    offset = address + 0x478
    actual, = struct.unpack("<Q", cpu.mem_read(offset, 8))
    size = model["mem"]
    if ((revision, version) != (3, 2) or actual not in (0, size)
            or phys != model["phys"] or phys + usable != model["end"]
            or not model["dram"] <= phys < model["end"] <= model["dram"] + size):
        raise ValueError("inconsistent model DRAM and boot arguments")
    if not actual:
        cpu.mem_write(offset, struct.pack("<Q", size))
    return size


def execute(emu, args, raw_adt, boot, report):
    """Execute the configured image stub on the same board model as Stage 2."""
    esp = args.boot.parent.parent
    guid = str(args.esp_partuuid)
    raw = (esp / "aurora/stage1.bin").read_bytes()
    if matrix.loader_version(raw) != args.stage1_version:
        raise ValueError("wrong Stage 1 version")
    regular, digest = matrix.boot_file(esp, args.board, matrix.needs_ctxr(emu.fill.IDS[args.board][0]))
    if regular != args.boot or digest != lab.sha(boot):
        raise ValueError("wrong direct Stage 2 payload")
    alias = esp / "m1n1" / f"boot-ctxr-{args.board}.bin"
    target = "m1n1/boot-ctxr.bin" if alias.exists() else "m1n1/boot.bin"
    elf = trial.stage1_elf(emu, args.stage1_symbols, raw)
    stub = lab.configure(raw, guid, target)
    inputs = SimpleNamespace(symbols=args.stage1_symbols, fwabi=args.fwabi, board=args.board,
                             variant=args.variant, out=args.out)
    row = report["stage1_run"] = dict(template_sha256=lab.sha(raw), elf_sha256=lab.sha(elf),
                                      target=target, target_size=len(boot))

    def prepare(cpu, address, model):
        size = set_dram(cpu, address, model)
        if row.setdefault("dram_size", size) != size:
            raise ValueError("changed model DRAM across loader stages")

    with tempfile.TemporaryDirectory(dir=args.out) as work:
        blocks = getattr(args, "esp_blocks", None)
        blocks = trial.SIZE if blocks is None else menu.esp_length(blocks)
        if blocks != trial.SIZE:
            row["esp_blocks"] = blocks
        serial = getattr(args, "esp_serial", None)
        path = disk(Path(work), guid, target, boot, blocks=blocks, serial=serial)
        if serial is not None:
            row["esp_serial"] = serial
        with path.open("rb") as f:
            hw = trial.Storage(f, "no-marker", elf, prepare=prepare, sizes=(blocks, 0))
            try:
                row.update(hw.boot(emu, inputs, stub, boot, "direct", raw_adt=raw_adt))
            finally:
                row.update(esp_reads=hw.esp_reads, blocks_read=hw.reads, marker_history=hw.history)
                if (args.out / "direct.log").exists():
                    row["log_sha256"] = matrix.digest(args.out / "direct.log")
    check(row, hw.variables, guid, args.stage1_version, digest)
    (args.out / "direct.cmdline").write_bytes(hw.cmdline)
    return trial.recorded_handoff(hw.cmdline, hw.variables, prepare=prepare)
