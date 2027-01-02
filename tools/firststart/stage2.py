#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run an ESP boot file with the private FWABI machine model, up to image U-Boot.

One board per process. Keep all output private, including the handed-off tree.
This test observes loader execution. The machine model supplies peripherals and
does not prove that actual hardware responds to a driver's register accesses.
"""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import sys
import zlib
from uuid import UUID


def sha(data):
    return hashlib.sha256(data).hexdigest()


def payload(image, board):
    """Find the image's embedded tree and U-Boot, independently of the CPU."""
    trees = []
    for magic in re.finditer(b"\xd0\r\xfe\xed", image):
        pos = magic.start()
        if pos + 40 > len(image):
            continue
        size, offset, strings = struct.unpack_from(">III", image, pos + 4)
        if not (40 <= offset < strings < size <= len(image) - pos):
            continue
        candidate = image[pos:pos + size]
        if b"apple," + board.encode() + b"\0" in candidate:
            trees.append(candidate)
    if not trees:
        raise ValueError("image lacks requested board tree")
    for magic in re.finditer(b"\x1f\x8b\x08", image):
        decomp = zlib.decompressobj(31)
        try:
            data = decomp.decompress(image[magic.start():], 16 << 20)
        except zlib.error:
            continue
        if decomp.eof and data[56:60] == b"ARMd" and b"U-Boot 20" in data:
            return trees, data
    raise ValueError("image lacks a complete gzip U-Boot payload")


def measured_tree(trees, log):
    matches = re.findall(r"secboot: dtb measured (0x[0-9a-f]+) bytes sha256 ([0-9a-f]{16,64})", log)
    if len(matches) != 1:
        raise ValueError("missing or ambiguous Stage 2 DTB measurement")
    size, prefix = matches[0]
    unique = {sha(b) for b in trees if len(b) == int(size, 16) and sha(b).startswith(prefix)}
    if len(unique) != 1:
        raise ValueError("Stage 2 did not measure a matching embedded DTB")
    return unique.pop()


def firmware_pair(log, props=None):
    """Match the two version lines against the loader's chosen properties."""
    result = {}
    for label, field, index in (("System", "system", 1), ("OS", "os", 2)):
        lines = [line.split(label + " FW version: ", 1)[1] for line in log.splitlines()
                 if label + " FW version: " in line]
        match = (re.fullmatch(r"([^\s()]+) \(([mi]Boot-[0-9]+(?:\.[0-9]+)+)\)", lines[0])
                 if len(lines) == 1 else None)
        if not match:
            raise ValueError(f"missing or ambiguous {label} firmware version")
        version, raw = match.groups()
        result[field + "_label"] = version
        result[f"iboot{index}"] = raw
        if props is None:
            continue
        for suffix, value in ((f"{field}-fw-version", version), (f"iboot{index}-version", raw)):
            found = [props[prefix + suffix] for prefix in ("aurora,", "asahi,") if prefix + suffix in props]
            if not found or any(v != value.encode() + b"\0" for v in found):
                raise ValueError(f"{suffix} differs between Stage 2 and the handoff")
    return result


def set_system_version(props, value):
    """Change one model input while keeping the stub version and ADT layout."""
    if not re.fullmatch(r"[mi]Boot-[0-9]+(?:\.[0-9]+)+", value):
        raise ValueError("expected a raw system iBoot identifier")
    original = props.get("system-firmware-version", b"")
    encoded = value.encode() + b"\0"
    if not original.endswith(b"\0") or len(encoded) > len(original):
        raise ValueError("system iBoot identifier does not fit this model")
    props["system-firmware-version"] = encoded.ljust(len(original), b"\0")


def select_j700(tree, reader, encoder):
    """Vary reader and encoder independently, including the second encoder alone."""
    groups = (":j700_has_mesa_", ":j700_no_mesa_")
    keep = groups[reader == "noreader"]

    def select(node):
        children = []
        for child in node.kids:
            select(child)
            if child.name.startswith(keep):
                children.extend(child.kids)
                node.props.update({k: v for k, v in child.props.items()
                                   if k not in ("name", "AAPL,phandle")})
            elif not child.name.startswith(groups):
                children.append(child)
        node.kids = children

    select(tree)
    if bool(tree.path("/arm-io/spi2/mesa")) != (reader == "reader"):
        raise ValueError("reader selection failed")
    arm = tree.path("/arm-io")
    other = "ave" if encoder == "ave1" else "ave1"
    arm.kids = [n for n in arm.kids if n.name not in (other, "dart-" + other)]
    if not arm.kid(encoder) or not arm.kid("dart-" + encoder):
        raise ValueError("requested encoder missing from ADT")


def hook_prefix(data, offset):
    """Compare six AArch64 instructions while allowing link-time relocations."""
    words = list(struct.unpack_from("<6I", data, offset))
    for i, word in enumerate(words):
        if word & 0x7C000000 == 0x14000000:  # B or BL
            words[i] &= 0xFC000000
        elif word & 0x1F000000 == 0x10000000:  # ADR or ADRP
            words[i] &= 0x9F00001F
        elif word & 0x7F000000 == 0x11000000 or word & 0x3B000000 == 0x39000000:
            words[i] &= 0xFFC003FF  # ADD or load/store immediate
    return words


def check_symbols(emu, symbols, image, report):
    """Refuse hooks at offsets from a mismatched compiler or Stage 2 revision.

    A distro may ship just aura.bin. Rebuilding the same source for symbols
    can change the Rust library and linker relocations. Never substitute that
    rebuilt executable for the one in the ESP.
    """
    raw = (symbols / "build/aura-raw.elf").read_bytes()
    elf = emu.ELFFile(io.BytesIO(raw))
    offsets = {}
    for symbol in elf.get_section_by_name(".symtab").iter_symbols():
        if symbol["st_shndx"] != "SHN_UNDEF":
            offsets.setdefault(symbol.name, []).append(symbol["st_value"])
    reference = (symbols / "build/aura.bin").read_bytes()
    if offsets["_payload_start"] != [len(reference)] or len(reference) >= len(image):
        raise ValueError("wrong Stage 2 payload offset")
    for section in (".init", ".text"):
        part = elf.get_section_by_name(section)
        start = part["sh_addr"]
        if reference[start:start + part["sh_size"]] != part.data():
            raise ValueError("symbol ELF and reference binary disagree")
    report["symbols_sha256"] = sha(raw)
    report["stage2_sha256"] = sha(image[:len(reference)])
    report["symbol_match"] = "exact" if image.startswith(reference) else "hook-offsets"

    def check(name):
        for offset in offsets.get(name, []):
            if hook_prefix(image, offset) != hook_prefix(reference, offset):
                raise ValueError(f"wrong symbol map for {name}, supply matching --symbols")

    for name in ("_start", "mmu_shutdown", "mcc_enable_cache", "smp_start_secondaries",
                 "smp_start_cpu", "smp_start_t8152", "smp_kernel_park"):
        check(name)
    original_assume = emu.fill.assume

    def assume(on, *args):
        def checked_on(name, callback):
            check(name)
            on(name, callback)
        original_assume(checked_on, *args)

    emu.fill.assume = assume
    return raw


def j700_banks(tree, regs):
    # Keep the first two register bases per encoder before selecting the
    # modeled hardware. Remaining ranges describe auxiliary windows.
    banks = {name: {addr for addr, _ in regs(tree, tree.path("/arm-io/dart-" + name))[:2]}
             for name in ("ave", "ave1")}
    if len(banks["ave"] | banks["ave1"]) != 4:
        raise ValueError("expected two distinct pairs of J700 DART banks")
    return banks


def j700_diagnostics(nodes, encoder_address, reader, encoder, dart_addresses=None):
    """Inspect the handed-off tree and count tunables without copying values."""
    diagnostics = []
    d = dict(regressions=diagnostics, reader_enabled=False)
    codecs = []
    by_phandle = {}
    banks = set()
    for _, node, enabled in nodes:
        props = node["p"]
        compatibles = props.get("compatible", b"").split(b"\0")
        if b"apple,mesa-fingerprint" in compatibles and enabled:
            d["reader_enabled"] = True
        if b"apple,t8140-ave" in compatibles:
            address = int.from_bytes(props["reg"][:8], "big")
            if address == encoder_address:
                codecs.append((enabled, props))
            elif enabled:
                diagnostics.append("absent-encoder-enabled")
        if "phandle" in props:
            ref = int.from_bytes(props["phandle"], "big")
            if ref in by_phandle or len(props["phandle"]) != 4 or ref in (0, 0xffffffff):
                diagnostics.append("invalid-or-duplicate-phandle")
            by_phandle[ref] = (enabled, props)
        if dart_addresses is not None and b"apple,t8140-dart" in compatibles:
            # Linux probes enabled DARTs independently of their codec. A stale
            # or missing iommus edge must not hide a live, absent encoder bank.
            address = int.from_bytes(props.get("reg", b"")[:8], "big")
            if address in banks:
                diagnostics.append("duplicate-dart-bank")
            banks.add(address)
            if enabled and address in dart_addresses["ave" if encoder == "ave1" else "ave1"]:
                diagnostics.append("absent-encoder-dart-enabled")
    if d["reader_enabled"] != (reader == "reader"):
        diagnostics.append("reader-mismatch")
    if len(codecs) != 1:
        diagnostics.append("encoder-description-missing-or-ambiguous")
        return d
    d["encoder_enabled"], codec = codecs[0]
    iommus = codec.get("iommus", b"")
    if len(iommus) % 8:
        diagnostics.append("malformed-encoder-iommus")
        return d
    refs = {p for p, _ in struct.iter_unpack(">II", iommus)}
    referenced_banks = set()
    d["active_encoder_darts"] = 0
    d["encoder_dart_tunables"] = []
    for ref in sorted(refs):
        active, props = by_phandle.get(ref, (False, {}))
        if props.get("#iommu-cells") != (1).to_bytes(4, "big"):
            diagnostics.append("unresolved-encoder-dart")
            continue
        if b"apple,t8140-dart" in props.get("compatible", b"").split(b"\0"):
            referenced_banks.add(int.from_bytes(props.get("reg", b"")[:8], "big"))
        if active:
            d["active_encoder_darts"] += 1
            length = len(props.get("apple,tunable", b""))
            if length % 12:
                diagnostics.append("malformed-encoder-dart-tunables")
            d["encoder_dart_tunables"].append(length // 12)
    if len(refs) != 2 or d["active_encoder_darts"] != 2 * d["encoder_enabled"]:
        diagnostics.append("encoder-dart-state-mismatch")
    if dart_addresses is not None and (len(referenced_banks) != 2
            or referenced_banks != dart_addresses[encoder]):
        diagnostics.append("wrong-encoder-dart-banks")
    if encoder == "ave1" and any(d["encoder_dart_tunables"]):
        # Detect the known hazardous handoff. This is not an emulated SError.
        diagnostics.append("j700-ave1-active-dart-tunables")
    elif encoder == "ave1" and (d["encoder_enabled"] or d["active_encoder_darts"]):
        diagnostics.append("j700-ave1-not-disabled")
    if encoder == "ave" and not d["encoder_enabled"]:
        diagnostics.append("j700-working-encoder-disabled")
    return d


class Handoff:
    """FWABI NEXT plug-in. Leave the image unchanged and watch the real jump."""

    MAGIC = None

    def __init__(self, uboot, chosen):
        self.chosen = chosen
        self.uboot = uboot
        self.observed = {}

    def payload(self):
        # emu.py normally appends a fake kernel in its default mode.
        return b"".join(f"chosen.{k}={v}\n".encode() for k, v in self.chosen.items())

    def install(self, on, ret, x, cpu, model, sym, state, need, stop):
        from unicorn import UC_HOOK_BLOCK

        def block(cpu, pc, size, unused):
            if self.observed:
                entry = self.observed["entry"]
                if not entry < pc < entry + len(self.uboot):
                    stop("unexpected U-Boot branch")
                    return
                self.observed["first_branch"] = pc
                stop("U-Boot entered")
                return
            if pc % (2 << 20) or cpu.mem_read(pc, 64) != self.uboot[:64]:
                return
            if cpu.mem_read(pc, len(self.uboot)) != self.uboot:
                stop("U-Boot differs at entry")
                return
            fdt = x(0)
            if cpu.mem_read(fdt, 4) != b"\xd0\r\xfe\xed" or any(x(i) for i in (1, 2, 3)):
                stop("bad handoff registers")
                return
            size = struct.unpack(">I", cpu.mem_read(fdt + 4, 4))[0]
            if not 40 < size <= 16 << 20:
                stop("bad handoff FDT size")
                return
            state["fdt"] = fdt
            self.observed.update(entry=pc, x0=fdt)

        # The final shutdown precedes the indirect jump. Avoid block tracing
        # decompression, framebuffer painting and the rest of early startup.
        on("mmu_shutdown", lambda: cpu.hook_add(UC_HOOK_BLOCK, block))


def execute(args, *, handoff_type=Handoff):
    args.out.mkdir(mode=0o700)
    image = args.boot.read_bytes()
    trees, uboot = payload(image, args.board)
    adt_path = args.adt or args.fwabi.parent / "tmp/rawall" / (args.board + "ap.bin")
    raw = adt_path.read_bytes()
    symbols = args.symbols or args.fwabi / "aura-b23.2"
    for key in ("NEXT", "NVBAD", "SHOWW", "VARIANTS", "LIMIT"):
        os.environ.pop(key, None)
    os.environ["SINK"] = "1"
    sys.path.insert(0, str(args.fwabi / "tool"))
    import emu
    import fdt

    chosen = {}
    if args.esp_partuuid:
        chosen["aurora,aura-stage1-version"] = args.stage1_version
        chosen["aurora,efi-system-partition"] = str(args.esp_partuuid)
    handoff = handoff_type(uboot, chosen)
    emu.NEXT = True
    emu.stage1 = handoff
    if args.board == "j700":
        # The FWABI default removes ave1 unconditionally, after parsing.
        emu.fill.LIVE_OMITTED["j700"] = set()
    original_fill = emu.fill.fill
    report = dict(scope="fwabi-uboot-entry", regressions=[],
                  board=args.board, boot_sha256=sha(image), raw_adt_sha256=sha(raw),
                  uboot_sha256=sha(uboot), variant=args.variant)

    system_iboot = getattr(args, "system_iboot", None)
    if system_iboot is not None:
        report["scope"] = "diagnostic-version-input"
        report["system_iboot_override"] = system_iboot
    encoder_address = None
    dart_addresses = {}

    def fill(t, **kwargs):
        nonlocal encoder_address
        if t.props["target-type"].split(b"\0")[0].decode().lower() != args.board:
            raise ValueError("wrong ADT")
        if args.board == "j700":
            dart_addresses.update(j700_banks(t, emu.fill.regs))
            select_j700(t, args.reader, args.encoder)
            report.update(reader=args.reader, encoder=args.encoder)
        model = original_fill(t, **kwargs)
        if args.board == "j700":
            encoder_address = model["reg0"]("/arm-io/" + args.encoder)[0][0]
        original_place = model["place"]

        def place(t, locations):
            original_place(t, locations)
            if system_iboot is not None:
                baseline = sha(emu.A.build(t))
                if report.setdefault("baseline_adt_sha256", baseline) != baseline:
                    raise ValueError("different baseline ADTs across loader stages")
                set_system_version(t.path("/chosen").props, system_iboot)
            report["adt_sha256"] = sha(emu.A.build(t))

        model["place"] = place
        return model

    emu.fill.fill = fill
    if getattr(args, "stage1_symbols", None):
        if __package__:
            from . import direct
        else:
            import direct
        try:
            measured = direct.execute(emu, args, raw, image, report)
        except (OSError, ValueError) as exc:
            report["outcome"] = f"Stage 1 stopped ({exc})"
            if (args.out / "direct.log").is_file():
                try:
                    report["firmware"] = firmware_pair((args.out / "direct.log").read_text(errors="replace"))
                except ValueError as error:
                    report["firmware_error"] = str(error)
            return report, 1
        report["stage1_run"]["adt_sha256"] = report.pop("adt_sha256")
        handoff = measured(uboot, chosen)
        emu.stage1 = handoff
    elf = check_symbols(emu, symbols, image, report)
    # Use the reference build ONLY for hook locations. Feed emu.py the exact
    # image bytes in lieu of its stand-alone Stage 2 and no extra DTB.
    def inputs(name, mode):
        if name == str(symbols / "build/aura-raw.elf"):
            return io.BytesIO(elf)
        if name == str(symbols / "build/aura.bin"):
            return io.BytesIO(image)
        if name == "embedded-dtb":
            return io.BytesIO()
        if name == adt_path:
            return io.BytesIO(raw)
        return open(name, mode)

    emu.open = inputs
    reason, log, dtb, _, _ = emu.run(str(symbols), adt_path, "embedded-dtb",
                                    str(args.out / "stage2"), limit=args.limit,
                                    variant=args.variant)
    report.update(handoff.observed, outcome=reason)
    if "stage1_run" in report:
        if report["stage1_run"]["adt_sha256"] != report["adt_sha256"]:
            raise ValueError("Stage 1 and Stage 2 modeled different ADTs")
        if firmware_pair((args.out / "direct.log").read_text(errors="replace")) != firmware_pair(log):
            raise ValueError("firmware changed between Stage 1 and Stage 2")
    if reason != "U-Boot entered" or not dtb or "first_branch" not in handoff.observed:
        try:
            report["firmware"] = firmware_pair(log)
        except ValueError as exc:
            report["firmware_error"] = str(exc)
        return report, 1
    # Some boards ship two trees selected by the OS firmware profile.
    report["dtb_sha256"] = measured_tree(trees, log)
    root = fdt.load(dtb)
    if b"apple," + args.board.encode() not in root["p"]["compatible"].split(b"\0"):
        raise ValueError("handoff board mismatch")
    if args.board == "j700":
        report.update(j700_diagnostics(fdt.walk(root), encoder_address, args.reader, args.encoder,
                                       dart_addresses))
    props, = [n["p"] for path, n, _ in fdt.walk(root) if path == "/chosen"]
    report["firmware"] = firmware_pair(log, props)
    if system_iboot is not None and report["firmware"]["iboot1"] != system_iboot:
        raise ValueError("system iBoot identifier did not reach the loader")
    if chosen:
        for name, value in chosen.items():
            if props.get(name) != value.encode() + b"\0":
                raise ValueError("missing or wrong Stage 1 variable in handoff: " + name)
        report.update(esp_partuuid=str(args.esp_partuuid), stage1_version=args.stage1_version)
    (args.out / "stage2.dtb").rename(args.out / "handoff.dtb")
    (args.out / "u-boot.bin").write_bytes(uboot)
    report["handoff_sha256"] = sha(dtb)
    return report, 0


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("fwabi", "boot", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--board", required=True)
    parser.add_argument("--adt", type=Path)
    parser.add_argument("--system-iboot", help="diagnostic only, substitute one system version string")
    parser.add_argument("--esp-partuuid", type=UUID)
    parser.add_argument("--esp-serial")
    parser.add_argument("--esp-blocks", type=int)
    parser.add_argument("--stage1-symbols", type=Path)
    parser.add_argument("--stage1-version", default="1.0.0b23")
    parser.add_argument("--symbols", type=Path)
    parser.add_argument("--variant")
    parser.add_argument("--reader", choices=("reader", "noreader"), default="reader")
    parser.add_argument("--encoder", choices=("ave", "ave1"), default="ave")
    parser.add_argument("--limit", type=int, default=420)
    args = parser.parse_args(argv)
    if not re.fullmatch("[jk][0-9]{3}[a-z]{0,2}", args.board):
        parser.error("invalid board")
    if not re.fullmatch("[a-zA-Z0-9_.+-]{1,64}", args.stage1_version):
        parser.error("invalid Stage 1 version")
    if args.stage1_symbols and (not args.esp_partuuid or args.adt):
        parser.error("direct Stage 1 requires --esp-partuuid and the indexed ADT")
    if not 1 <= args.limit <= 540:
        parser.error("limit must be between 1 and 540 seconds")
    return args


def main():
    report, result = execute(parse_args())
    print(json.dumps(report, sort_keys=True))
    return result


if __name__ == "__main__":
    sys.exit(main())
