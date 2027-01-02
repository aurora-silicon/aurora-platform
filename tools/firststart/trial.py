#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline check of Stage 1 marker spending, nested loader and next boot.

Model the NVMe block interface. The image's own code selects the GPT
partition and FAT file, spends the marker and performs the chainload.
"""
import argparse
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from uuid import UUID, uuid4
import zipfile

if __package__:
    from . import chain, lab, matrix, stage2
else:
    import chain
    import lab
    import matrix
    import stage2

from qa.firstboot import delivery
from qa.firstboot.payload import render_install_ids

BLOCK = 4096
START = chain.menu.ESP_START
SIZE = chain.menu.ESP_BLOCKS
ENTRY = 0x800
RUN_BASE = 0x820


def run(*args, stdin=None):
    return subprocess.run(args, check=True, input=stdin, stdout=subprocess.PIPE, timeout=60).stdout


def disk(work, ids, target, boot, trial, stub, *, guest_blocks=SIZE):
    image = work / "disk"
    with image.open("xb") as f:
        f.truncate((START * 2 + SIZE + guest_blocks) * BLOCK)
    table = "label: gpt\n"
    for i, part in enumerate(ids):
        table += f"start={START + i * SIZE}, size={guest_blocks if i else SIZE}, type=U, uuid={part}\n"
    run("sfdisk", "--no-tell-kernel", "--sector-size", "4096", image, stdin=table.encode())
    for i in range(2):
        start = START + i * SIZE
        run("mkfs.fat", "-a", "-F32", "-S4096", "-s1", "--offset", str(start), image, str((guest_blocks if i else SIZE) * 4))
    populate(image, target, boot, trial, stub)
    return image


def populate(image, target, boot, trial, stub, *, staged=False):
    for i in range(1 if staged else 2):
        part = f"{image}@@{(START + i * SIZE) * BLOCK}"
        run("mmd", "-i", part, "::/m1n1")
        run("mcopy", "-i", part, "-", "::/" + target, stdin=boot)
        if i == 0:
            run("mcopy", "-i", part, "-", "::/" + trial, stdin=stub)
            run("mcopy", "-i", part, "-", "::/aura-try", stdin=f"armed\n{trial}\n".encode())


def esp_blocks(first, count, index, sizes=(SIZE, SIZE)):
    """Count only the part of a multi-block read inside this ESP."""
    start = START + index * sizes[0]
    return max(0, min(first + count, start + sizes[index]) - max(first, start))


def stage1_elf(emu, build, raw):
    """Check the debug symbols against the unconfigured ZIP template."""
    elf = (build / "build/aura-raw.elf").read_bytes()
    symbols = emu.ELFFile(io.BytesIO(elf))
    for name in (".init", ".text"):
        part = symbols.get_section_by_name(name)
        at = part["sh_addr"]
        if raw[at:at + part["sh_size"]] != part.data():
            raise ValueError("Stage 1 symbol ELF does not match image code")
    return elf


def check_bytes(actual, expected):
    # AURA raw chainload is allowed to populate only the run_base header field.
    if (len(actual) != len(expected) or expected[ENTRY+8:ENTRY+16] != b"AURALOAD"
            or expected[RUN_BASE:RUN_BASE+8] != bytes(8)
            or actual[:RUN_BASE] != expected[:RUN_BASE] or actual[RUN_BASE+8:] != expected[RUN_BASE+8:]):
        raise ValueError("unexpected image at chainload entry")


class Storage:
    """Only permit the transition of the synthetic marker to spent."""

    MAGIC = None

    def __init__(self, image, trial, elf, *, prepare=None, sizes=(SIZE, SIZE)):
        self.sizes = sizes
        self.prepare = prepare
        self.image = image
        self.marker = f"armed\n{trial}\n".encode()
        self.history = []
        self.elf = elf

    def payload(self):
        return self.variables + bytes(64)

    def install(self, on, ret, x, cpu, model, sym, state, need, stop):
        from unicorn import UC_HOOK_BLOCK
        if self.prepare:
            on("_start", lambda: self.prepare(cpu, x(0), model))
        elif self.cmdline:
            on("_start", lambda: cpu.mem_write(x(0) + 0x6c, self.cmdline + b"\0"))

        def read(count):
            if x(0) != 1 or not 0 < count <= 256:
                return ret(0)
            data = os.pread(self.image.fileno(), count * BLOCK, x(1) * BLOCK)
            if len(data) != count * BLOCK:
                return ret(0)
            need(x(2), len(data))
            cpu.mem_write(x(2), data)
            self.reads += count
            for i in range(2):
                self.esp_reads[i] += esp_blocks(x(1), count, i, self.sizes)
            if self.history and self.history[-1][0] == "flush":
                self.history.append(("read", x(1)))
            ret(1)

        def write():
            sector = x(1)
            old = os.pread(self.image.fileno(), BLOCK, sector * BLOCK)
            new = bytes(cpu.mem_read(x(2), BLOCK))
            if (x(0) != 1 or self.history or not START <= sector < START + self.sizes[0]
                    or not old.startswith(self.marker) or new != b"spent" + old[5:]):
                return stop("unexpected trial write")
            if os.pwrite(self.image.fileno(), new, sector * BLOCK) != BLOCK:
                return stop("short write")
            self.history.append(("write", sector))
            ret(1)

        def flush():
            os.fsync(self.image.fileno())
            self.history.append(("flush", None))
            ret(1)

        def block(uc, pc, size, _):
            if pc % 16384 != ENTRY or bytes(uc.mem_read(pc + 8, 8)) != b"AURALOAD":
                return
            base = pc - ENTRY
            check_bytes(bytes(uc.mem_read(base, len(self.expected))), self.expected)
            self.variables = bytes(uc.mem_read(base + len(self.expected), 2048)).split(b"\0", 1)[0]
            self.cmdline = bytes(uc.mem_read(x(0) + 0x6c, 1024)).split(b"\0", 1)[0]
            self.entry = pc
            stop("chainload entered")

        on("nvme_read", lambda: read(1))
        on("nvme_read_blocks", lambda: read(x(3)))
        on("nvme_write", write)
        on("nvme_flush", flush)
        on("nvme_io_failed", lambda: ret(0))
        on("nvme_sart_var", lambda: ret(0))
        on("stage1_recovery_window", lambda: ret(0))
        on("mmu_shutdown", lambda: cpu.hook_add(UC_HOOK_BLOCK, block))

    def boot(self, emu, args, source, expected, step, *, raw_adt=None):
        if step != "inner":
            self.variables = self.cmdline = b""
        self.expected = expected
        self.esp_reads = [0, 0]
        self.reads = self.entry = 0
        adt = args.fwabi.parent / "tmp/rawall" / (args.board + "ap.bin")

        def inputs(name, mode):
            if name == str(args.symbols / "build/aura-raw.elf"):
                return io.BytesIO(self.elf)
            if name == str(args.symbols / "build/aura.bin"):
                return io.BytesIO(source)
            if raw_adt is not None and name == adt:
                return io.BytesIO(raw_adt)
            if name == "no-dtb":
                return io.BytesIO()
            return open(name, mode)

        emu.open = inputs
        emu.NEXT = True
        emu.stage1 = self
        reason, *_ = emu.run(str(args.symbols), adt, "no-dtb", str(args.out / step),
                             limit=150, variant=args.variant)
        if reason != "chainload entered" or not self.entry or not self.reads:
            raise ValueError(f"{step}: {reason}")
        (args.out / (step + ".vars")).write_bytes(self.variables)
        if step == "inner":
            self.inner_command = self.cmdline
            self.inner_vars = self.variables
        return dict(step=step, source_sha256=lab.sha(source), target_sha256=lab.sha(expected),
                    entry=self.entry, blocks_read=self.reads, esp_reads=self.esp_reads,
                    marker_history=list(self.history),
                    trial=b"aura-trial" in self.cmdline.split(), command_sha256=lab.sha(self.cmdline),
                    variables_sha256=lab.sha(self.variables), log_sha256=matrix.digest(args.out / (step + ".log")))


def check(hw, row, host, guest, trial, version):
    events = hw.history
    if len(events) != 3 or events != [("write", events[0][1]), ("flush", None), ("read", events[0][1])]:
        raise ValueError("expected one spent marker and readback")
    selected = int(row["step"] == "inner")
    if row["esp_reads"][selected] * BLOCK < len(hw.expected) or row["esp_reads"][1-selected]:
        raise ValueError("image was not read from the selected ESP")
    # The inner stub inherits the outer ESP and stub measurement before
    # adding its own ESP and the board payload. A return must carry neither
    # the trial ESP nor an inherited measurement.
    if row["step"] not in ("outer", "inner", "return") or host == guest:
        raise ValueError("unexpected Stage 1 transition")
    lines = hw.variables.splitlines()

    def values(key):
        prefix = b"chosen.aurora," + key + b"="
        return [line[len(prefix):] for line in lines if line.startswith(prefix)]

    expected = row["step"] != "return"
    ids = [host.encode(), guest.encode()] if selected else [host.encode()]
    if (row["trial"] is not expected or values(b"efi-system-partition") != ids
            or values(b"trial") != ([trial.encode()] if expected else [])
            or values(b"aura-stage1-version") != [version.encode()] * len(ids)):
        raise ValueError("trial, loader version or ESP selection differs")
    digests = [row["target_sha256"]]
    if selected:
        digests.insert(0, row["source_sha256"])
    prefix = b"chosen.aurora,measure-"
    records = [line[len(prefix):] for line in lines if line.startswith(prefix)]
    if len(records) != len(digests):
        raise ValueError("missing or extra Stage 1 measurement")
    for index, (record, digest) in enumerate(zip(records, digests)):
        number, _, value = record.partition(b"=")
        fields = value.split(b";")
        if (number != str(index).encode() or len(fields) != 7 or fields[0] != b"stage1"
                or fields[2] != b"next-stage" or fields[-1] != digest.encode()):
            raise ValueError("incorrect Stage 1 measurement")


def check_firmware(report, pair):
    if report.setdefault("firmware", pair) != pair:
        raise ValueError("firmware changed during the modeled trial")


def check_menu(result, disk, stub, boot, *, boot_size=None):
    """The first ESP also has this EFI application. Its digest alone is ambiguous."""
    first, end = disk["esp_first_lba"], disk["boot_first_lba"]
    if (first != START + SIZE or end != first + chain.menu.esp_length(disk.get("esp_blocks", SIZE))
            or not first <= result["menu_first_lba"] <= result["menu_last_lba"] < end):
        raise ValueError("EFI menu read outside the trial ESP")
    # GRUB may update grubenv in boot.img. Keep the complete write set
    # inside the trial ESP and boot partition, excluding the backup GPT.
    if boot_size is not None and (boot_size <= 0 or boot_size % BLOCK):
        raise ValueError("invalid boot partition length")
    if any(lba < first or (boot_size is not None and lba >= end + boot_size // BLOCK)
           for lba in result["written_lbas"]):
        raise ValueError("guest attempted to write outside the trial installation")
    shim = bool(chain.uboot.shim_grub(disk.get("esp_files_sha256", {})))
    if shim and not first <= result["grub_first_lba"] <= result["grub_last_lba"] < end:
        raise ValueError("GRUB read outside the trial ESP")
    if len(result["measurements"]) != 6 + int(shim) or result["measurements"][:2] != [stub, boot]:
        raise ValueError("Linux did not receive both trial Stage 1 measurements")


def recorded_handoff(command, variables, *, prepare=None):
    """Carry the measured command line and ordered variables into a fresh model."""
    class RecordedHandoff(stage2.Handoff):
        def payload(self):
            return variables

        def install(self, on, ret, x, cpu, model, *rest):
            def start():
                if prepare:
                    prepare(cpu, x(0), model)
                cpu.mem_write(x(0) + 0x6c, command + b"\0")

            on("_start", start)
            return super().install(on, ret, x, cpu, model, *rest)

    return RecordedHandoff


def continue_trial(args, report, command, variables, tmp, disk):
    handoff = args.out / "handoff"
    out = args.out / "menu"
    inner = report["rows"][1]
    name = f"boot-{args.board}.bin"
    if (disk["payload_sha256"] != report["payload_sha256"]
            or disk["board_files"][name] != inner["target_sha256"]
            or lab.sha(command) != inner["command_sha256"]
            or lab.sha(variables) != inner["variables_sha256"]):
        raise ValueError("trial or delivery changed")
    (args.out / "disk.json").write_text(json.dumps(disk, indent=2) + "\n")
    inputs = SimpleNamespace(boot=Path(tmp) / "payload/esp/m1n1" / name, board=args.board,
                             variant=args.variant, fwabi=args.fwabi, esp_partuuid=report["trial_esp"],
                             stage1_version=disk["stage1_version"], limit=420, adt=None,
                             out=handoff, symbols=args.stage2_symbols)
    row, code = stage2.execute(inputs, handoff_type=recorded_handoff(command, variables))
    handoff.with_suffix(".json").write_text(json.dumps(row, indent=2) + "\n")
    if code or row["regressions"]:
        raise ValueError("trial did not reach U-Boot cleanly")
    check_firmware(report, row["firmware"])
    import fdt
    tree = fdt.load((handoff / "handoff.dtb").read_bytes())
    props = next(n["p"] for path, n, _ in fdt.walk(tree) if path == "/chosen")
    if props.get("aurora,trial") != report["trial"].encode() + b"\0":
        raise ValueError("trial path did not survive Stage 2")
    subprocess.run([sys.executable, "-B", Path(__file__).with_name("uboot.py"),
                    "--disk", Path(tmp) / "disk", "--handoff", handoff, "--out", out,
                    "--kernel-release", args.kernel_release, "--fwabi", args.fwabi,
                    "--menu-sha256", disk["menu_sha256"], *chain.grub_args(disk),
                    "--timeout", "210"], check=True, timeout=240)
    last = json.loads((out / "uboot.json").read_bytes())
    chain.check_continuation(last, row, disk, args.kernel_release, out / "uboot.log")
    chain.check_linux(out, last, row, disk, nested=True, handoff=handoff / "handoff.dtb")
    boot_size = (Path(tmp) / "payload/boot.img").stat().st_size
    check_menu(last, disk, inner["source_sha256"], inner["target_sha256"], boot_size=boot_size)
    report.update(dual_esp=True, scope="modeled-trial-through-printk", menu=disk["menu"],
                  menu_entry=last["menu_entry"], kernel_release=args.kernel_release,
                  handoff_sha256=row["handoff_sha256"])


def staged_esp(folder, archive, metadata, board, blocks):
    """Rebuild the expected file list from the ZIP before using any staged files."""
    folder = folder.resolve(strict=True)
    raw = (folder / "provision.json").read_bytes()
    saved = json.loads(raw)
    guid = saved["esp_partuuid"]
    stage1, plan = lab.image_plan(archive, board, guid)
    data = metadata.read_bytes()
    meta = json.loads(data)
    ids = lab.installer_ids(meta, archive, plan)
    entry, = meta["os_list"]
    expected = delivery.partition_blocks(entry, entry["installation_profile"], archive,
                                         boot_size=plan["boot_size"])
    if (saved.get("scope") != "offline-provisioning" or saved.get("metadata_sha256") != lab.sha(data)
            or saved.get("esp_blocks") != blocks or blocks != expected
            or any(saved.get(k) != v for k, v in plan.items())
            or matrix.digest(folder / "configured-stage1.bin") != lab.sha(stage1)
            or matrix.digest(folder / "boot.img") != plan["boot_img_sha256"]):
        raise ValueError("trial differs from the staged image or installer")
    files = dict(plan["files"])
    files["omarchy/install.conf"] = lab.sha(lab.INSTALL_CONF.encode())
    if ids is None:
        if saved["install_ids"] is not None:
            raise ValueError("unexpected rotated IDs for fixed installation")
        boot, root = saved.get("boot_partuuid"), saved.get("root_partuuid")
        if (not lab.valid_uuid(boot) or not lab.valid_uuid(root)
                or len({guid, boot, root, plan["boot_uuid"], plan["root_uuid"]}) != 5):
            raise ValueError("missing or invalid fixed installation partition IDs")
        serial = plan["fixed_esp_serial"]
    else:
        text = (folder / "esp/aurora/install-ids").read_bytes()
        files["aurora/install-ids"] = lab.sha(text)
        values = lab.parse(text.decode())
        boot, root, serial = (values[k] for k in ("boot_partuuid", "root_partuuid", "esp_serial"))
        if (values != saved["install_ids"] or not lab.valid_uuid(boot) or not lab.valid_uuid(root)
                or len({guid, boot, root, plan["boot_uuid"], plan["root_uuid"]}) != 5):
            raise ValueError("trial partition IDs differ from the staged installation")
        before = dict(ESP=guid, BOOT=boot, ROOT=root, ESP_uuid=serial,
                      BOOT_uuid=plan["boot_uuid"], ROOT_uuid=plan["root_uuid"])
        lab.read_install_ids(text.decode(), before, image_esp_serial=ids["esp_serial"])
        if text != render_install_ids(**{k: v for k, v in values.items() if k != "format"}).encode():
            raise ValueError("different install-ids encoding from the provisioner")
    return SimpleNamespace(path=folder / "esp", partuuid=guid, boot_partuuid=boot, serial=serial,
                           files=files, stage1=stage1, digest=lab.sha(raw), boot_sha256=plan["boot_img_sha256"])


def check_staged_disk(path, meta, staged, stub):
    """Read back the FAT32 serial and GPT BOOT ID from the assembled two-ESP disk."""
    if (staged.stage1 != stub or staged.boot_sha256 != meta["boot_img_sha256"]
            or staged.files != meta["esp_files_sha256"]):
        raise ValueError("trial boot files changed during assembly")
    with path.open("rb") as disk:
        disk.seek(meta["esp_first_lba"] * BLOCK + 67)
        serial = disk.read(4)
        disk.seek(2 * BLOCK + 2 * 128 + 16)
        boot = disk.read(16)
    if serial != int(staged.serial.replace("-", ""), 16).to_bytes(4, "little"):
        raise ValueError("staged FAT serial mismatch")
    if boot != UUID(staged.boot_partuuid).bytes_le:
        raise ValueError("staged BOOT partition ID mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("archive", "symbols", "fwabi", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--payload-sha256", required=True)
    parser.add_argument("--board", required=True, choices=lab.HOSTS)
    parser.add_argument("--variant", required=True)
    parser.add_argument("--esp-blocks", type=int, default=SIZE, help="4K sectors in the guest ESP")
    parser.add_argument("--stage2-symbols", type=Path, help="also boot the image through Linux")
    parser.add_argument("--kernel-release")
    parser.add_argument("--provision", type=Path, help="rehearse the ESP prepared by lab_stage.py")
    parser.add_argument("--metadata", type=Path, help="same installer JSON used for --provision")
    args = parser.parse_args()
    if bool(args.stage2_symbols) != bool(args.kernel_release):
        parser.error("supply both --stage2-symbols and --kernel-release")
    if bool(args.provision) != bool(args.metadata) or (args.provision and not args.stage2_symbols):
        parser.error("use --provision and --metadata together with a full trial through Linux")
    guest_blocks = chain.menu.esp_length(args.esp_blocks)
    os.umask(0o077)
    args.out.mkdir(mode=0o700)
    for key in ("NEXT", "NVBAD", "SHOWW", "VARIANTS", "LIMIT"):
        os.environ.pop(key, None)
    os.environ["SINK"] = "1"
    sys.path.insert(0, str(args.fwabi / "tool"))
    import emu
    staged = None
    if args.provision:
        staged = staged_esp(args.provision, args.archive, args.metadata, args.board, guest_blocks)
    ids = [str(uuid4()), staged.partuuid if staged else str(uuid4())]
    trial = f"m1n1/fs-{secrets.token_hex(8)}.bin"
    digest = matrix.digest(args.archive)
    if digest != args.payload_sha256.removeprefix("sha256:"):
        raise ValueError("wrong ZIP")
    with zipfile.ZipFile(args.archive) as z:
        raw = z.read("esp/aurora/stage1.bin")
        boot = z.read(f"esp/m1n1/boot-{args.board}.bin")
        alias = f"esp/m1n1/boot-ctxr-{args.board}.bin"
        target = "m1n1/boot.bin"
        if alias in z.namelist():
            if z.read(alias) != boot:
                raise ValueError("different CTXR payload")
            target = "m1n1/boot-ctxr.bin"
    elf = stage1_elf(emu, args.symbols, raw)
    stubs = [lab.configure(raw, guid, target) for guid in ids]
    report = dict(scope="modeled-stage1-trial-only", board=args.board, variant=args.variant,
                  payload_sha256=digest, stage1_sha256=lab.sha(raw), elf_sha256=lab.sha(elf),
                  host_esp=ids[0], trial_esp=ids[1], trial=trial, rows=[],
                  host_esp_blocks=SIZE, guest_esp_blocks=guest_blocks,
                  stage1_version=matrix.loader_version(raw))
    with tempfile.TemporaryDirectory(dir=args.out) as work:
        tmp = Path(work)
        if args.stage2_symbols:
            meta = chain.disk_from_archive(args.archive, tmp, ids[1], host_partuuid=ids[0],
                                           esp_blocks=guest_blocks, staged=staged)
            path = tmp / "disk"
            if staged:
                check_staged_disk(path, meta, staged, stubs[1])
                report.update(provision_sha256=staged.digest, esp_serial=staged.serial,
                              boot_partuuid=staged.boot_partuuid)
            populate(path, target, boot, trial, stubs[1], staged=bool(staged))
        else:
            path = disk(tmp, ids, target, boot, trial, stubs[1], guest_blocks=guest_blocks)
        with path.open("r+b") as f:
            hw = Storage(f, trial, elf, sizes=(SIZE, guest_blocks))

            def step(name, src, dest):
                row = hw.boot(emu, args, src, dest, name)
                report["rows"].append(row)
                check(hw, row, ids[0], ids[1], trial, report["stage1_version"])
                log = (args.out / (name + ".log")).read_text(errors="replace")
                check_firmware(report, stage2.firmware_pair(log))
                print(name, row, flush=True)

            step("outer", stubs[0], stubs[1])
            step("inner", stubs[1], boot)
            fill = emu.fill.fill
            try:
                if args.stage2_symbols:
                    continue_trial(args, report, hw.inner_command, hw.inner_vars, tmp, meta)
            finally:
                emu.fill.fill = fill
                step("return", stubs[0], boot)
    (args.out / "trial.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
