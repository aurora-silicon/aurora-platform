# SPDX-License-Identifier: MIT
"""Recheck the private files before the QA CLI exports their hashes."""

import hashlib
import json
from pathlib import Path
import re

from qa.firstboot.receipt import first_start_directories

from . import chain, direct, lab, matrix, report, stage2, uboot

# Same byte limit as aurora-distributions/scripts/firstboot_qa_gate.py.
MAX_RECEIPT_BYTES = 2 * 1024 * 1024


def read(path):
    return json.loads(path.read_bytes())


def check_lab(folder, row, *, image_root=None, model=None):
    saved = read(folder / "before.json")
    returned = read(folder / "after.json")
    plan, before, after = saved["plan"], saved["before"], returned["after"]
    if image_root is not None and plan.get("root_uuid") != image_root:
        raise ValueError("lab and model used different original root images")
    fields = ("board", "boot_sha256", "payload_sha256", "stage1_sha256", "stage1_template_sha256",
              "stage2", "menu", "menu_sha256")
    trial = saved["trial"]
    match = re.fullmatch(r"m1n1/fs-([a-f0-9]{16})\.bin", trial)
    digest = saved.get("controller_sha256")
    if not match or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("missing trial or recovery controller identity")
    target = f"{plan['board']} {match[1]}"
    controller = dict(sha256=digest, prepare=f"prepare {target}", launch=f"launch {target}",
                      completion=f"complete {target}", idle=f"idle {target}")
    if (returned.get("controller") != controller
            or any(row[key] != plan[key] for key in fields)
            or any(row[key] != before[key] for key in ("system_firmware", "stub_firmware"))
            or matrix.digest(folder / Path(trial).name) != plan["stage1_sha256"]
            or saved["pre"]["boot_id"] != before["boot_id"]
            or lab.selection(saved["pre"]) != lab.selection(before)
            or lab.selection(after) != lab.selection(before)
            or returned["marker"] != "spent"
            or not lab.restored_system(saved["pre"], returned["restored"], after)
            or (folder / "recovered.json").exists() or (folder / "abnormal.json").exists()):
        raise ValueError("lab evidence does not show this trial returning to the saved host")
    guest = (folder / "guest.log").read_bytes()
    if hashlib.sha256(guest).hexdigest() != row["log_sha256"]:
        raise ValueError("lab guest log changed")
    proof = returned.get("prestart")
    lab.prestart.verify(folder, proof, row["kernel_release"])
    values = lab.validate_guest(lab.decode_guest_log(guest), plan, before, after, trial, row["kernel_release"],
                                prestart_proof=proof)
    record = folder / "esp-clean"
    if record.is_symlink() or not record.is_file():
        raise ValueError("missing guest ESP cleanup record")
    cleanup = record.read_bytes()
    lab.check_cleanup(cleanup, values, guest)
    if lab.sha(cleanup) != row.get("esp_clean_sha256"):
        raise ValueError("lab ESP cleanup digest changed")
    if any(row.get(k) != values[k] for k in ("root_type", "root_path")):
        raise ValueError("lab receipt differs from the observed root mount")
    if model is not None and lab.prestart.selection(
            model, plan, row["kernel_release"], with_details=True) != (
            proof["kernel"], proof["initrd"], proof.get("nix_system"), proof.get("command_sha256")):
        raise ValueError("prestart and model used different kernel, initrd or command")
    return (*lab.check_measurements(values, plan), lab.guest_command(values, plan))


def check_record(root, stage, row, disk):
    """Recheck a successful continuation against its own raw records."""
    key = matrix.key_for(stage)
    if not re.fullmatch(r"[a-z0-9-]+", key):
        raise ValueError("invalid first-start case")
    folder = root / "matrix" / key
    out = root / "chain" / key
    source = folder.with_suffix(".json")
    log = folder / "stage2.log"
    if (stage["case"] != key or stage["scope"] != "fwabi-uboot-entry"
            or stage["status"] != "PASS" or stage["outcome"] != "U-Boot entered"
            or stage["first_branch"] <= stage["entry"] or stage["regressions"]
            or stage["variant"] != matrix.profile(stage)
            or stage != read(source) or row != read(out.with_suffix(".json"))
            or row["status"] != "pass" or row["stages"] != chain.STAGES
            or row["payload_sha256"] != disk["payload_sha256"] or row["menu"] != disk["menu"]
            or any(stage[k] != row[k] for k in ("board", "variant", "cpu_variant", "regressions"))
            or any(stage[k] != row[k] for k in ("boot_sha256", "uboot_sha256", "adt_sha256", "handoff_sha256"))
            or stage["boot_sha256"] != disk["board_files"][f"boot-{stage['board']}.bin"]
            or stage["esp_partuuid"] != disk["esp_partuuid"] or stage["stage1_version"] != disk["stage1_version"]
            or matrix.digest(log) != stage["log_sha256"]
            or matrix.digest(folder / "handoff.dtb") != stage["handoff_sha256"]
            or matrix.digest(folder / "u-boot.bin") != stage["uboot_sha256"]):
        raise ValueError(f"changed first-start record or handoff for {key}")
    if "stage1_run" in stage:
        direct.check_capture(folder, stage, disk)
    # Older captures have both version lines only in the raw log.
    chosen = chain.saved_chosen((folder / "handoff.dtb").read_bytes())
    firmware = stage2.firmware_pair(log.read_text(errors="replace"), chosen)
    if ("system_iboot_override" in stage or "baseline_adt_sha256" in stage
            or stage.get("firmware", firmware) != firmware):
        raise ValueError(f"substituted or conflicting firmware evidence for {key}")
    files = (source, log, out / "uboot.log", out / "uboot.json")
    combined = "".join(matrix.digest(file) for file in files)
    if hashlib.sha256(combined.encode()).hexdigest() != row["log_sha256"]:
        raise ValueError(f"changed first-start transcripts for {key}")


def check_initrd(record, kernel, observed):
    """Require one consistent Linux EFI initrd per kernel in a GRUB delivery."""
    size, digest = record.get("initrd_size"), record.get("initrd_sha256")
    if (type(size) is not int or not 0 < size <= 512 << 20
            or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)
            or digest in (kernel, "0" * 64)
            or observed.setdefault(kernel, (size, digest)) != (size, digest)):
        raise ValueError("missing or inconsistent Linux EFI initrd")


def check_direct_disk(disk):
    if "menu_bytes" not in disk or "host_esp" in disk:
        raise ValueError("need direct EFI transfer lengths from the delivery")
    if disk.get("menu") == "limine" and "uki_bytes" not in disk:
        raise ValueError("need unified kernel EFI transfer evidence from Limine")


def check_pass(root, stage, row, disk, release, profile, loaded, initrds):
    """Verify one passing row after report.render has checked its EFI transfer and printk."""
    shim = uboot.shim_grub(disk["esp_files_sha256"])
    check_record(root, stage, row, disk)
    if row.get("kernel_release") != release or row.get("menu_sha256") != disk["menu_sha256"]:
        raise ValueError("wrong kernel release or menu in first-start record")
    folder = root / "chain" / stage["case"]
    last_boot = read(folder / "uboot.json")
    if ("stage1_run" not in stage
            or row.get("stage1_template_sha256") != stage["stage1_run"]["template_sha256"]):
        raise ValueError("missing or mismatched direct Stage 1 evidence")
    if (type(row.get("linux_cpu_count")) is not int
            or row["linux_cpu_count"] != last_boot.get("linux_cpu_count")):
        raise ValueError("missing or mismatched Linux CPU count")
    if stage["board"] == "j700":
        uboot.check_j700_handoff(last_boot.get("linux_j700"), stage)
    selection = chain.check_linux(folder, last_boot, stage, disk, profile=profile,
                                  handoff=root / "matrix" / stage["case"] / "handoff.dtb",
                                  include_command=True)
    if shim or disk.get("menu") == "grub":
        check_initrd(last_boot, selection[-2], initrds)
    if loaded.setdefault(stage["board"], selection) != selection:
        raise ValueError("different boot images or arguments across variants of the same board")


def check_emulation(root, rows, payload, *, profile=None):
    first = read(root / "matrix/matrix.json")
    last = read(root / "chain/chain.json")
    disk = read(root / "chain/disk.json")
    if (not rows or first["status"] != "PASS" or len(first["rows"]) != len(rows)
            or last["status"] != "pass" or last["emulation"] != rows
            or last["payload_sha256"] != payload or disk["payload_sha256"] != payload):
        raise ValueError("no passing loader matrix for this delivery")
    if len({"stage1_run" in stage for stage in first["rows"]}) != 1:
        raise ValueError("mixed direct Stage 1 and Stage 2 runs")
    matrix.check_trees(first["rows"])
    check_direct_disk(disk)
    # Independently recheck the measured EFI entry and formatted Linux records.
    list(report.render(root))
    records = {(r["board"], r["cpu_variant"], r["variant"]): r for r in rows}
    loaded, initrds, handoffs = {}, {}, {}
    for stage in first["rows"]:
        row = records.pop((stage["board"], stage["cpu_variant"], stage["variant"]))
        check_pass(root, stage, row, disk, last["kernel_release"], profile, loaded, initrds)
        identity = (row["board"], row["cpu_variant"].split("-", 1)[0], row["variant"])
        if handoffs.setdefault(row["handoff_sha256"], identity) != identity:
            raise ValueError("reused handoff_sha256 across boards or variants")
    if records:
        raise ValueError("unmatched emulation records")
    return loaded, disk.get("root_uuid")


# Update together with aurora-distributions/scripts/first_start.py and its
# reviewed FWABI inventory. Partial runs remain useful in the private report.
FWABI_PAIRS_SHA256 = "64a9c18f9f1aa5a349b0fec2cd43c92e7def6270443a63e6d354cc72b81cdeba"


def check_coverage(rows):
    pairs = sorted({(row["board"], row["cpu_variant"]) for row in rows})
    encoded = json.dumps(pairs, separators=(",", ":")).encode("ascii")
    if hashlib.sha256(encoded).hexdigest() != FWABI_PAIRS_SHA256:
        raise ValueError("incomplete or changed board and CPU/GPU inventory")
    variants = ("reader-ave", "reader-ave1", "noreader-ave", "noreader-ave1")
    wanted = {(board, cpu, variant) for board, cpu in pairs
              for variant in (variants if board == "j700" else ("default",))}
    actual = {(row["board"], row["cpu_variant"], row["variant"]) for row in rows}
    if wanted != actual or len(actual) != len(rows):
        raise ValueError("expected each variant once, including all four J700 cases")


def export(path, receipt, inputs, *, reviewed=False):
    """Never overwrite a prior receipt or use it as the result of a retry."""
    if path.exists() or path.is_symlink():
        raise ValueError("receipt already exists, use a fresh --out path")
    check_sources(receipt, inputs, reviewed=reviewed)
    # A full delivery set includes 1,545 model rows plus lab and family evidence.
    raw = (json.dumps(receipt, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ValueError(f"receipt exceeds release limit ({len(raw)} bytes, maximum {MAX_RECEIPT_BYTES})")
    with path.open("xb") as handle:
        handle.write(raw)


def check_model_layout(root, delivery, plan):
    """Compare the signed geometry before controller arm and again on export."""
    # A model run without --metadata uses the default ESP. The trial
    # can still identify a different signed installer for the same ZIP.
    fields = ("esp_blocks", "catalog_sha256", "metadata_sha256")
    model_layout = "esp_blocks" in delivery or "metadata_sha256" in delivery
    if not model_layout and not any(key in plan for key in fields):
        return
    if not all(plan.get(key) for key in fields):
        raise ValueError("missing signed installer layout in lab plan")
    if model_layout and not all(delivery.get(key) for key in fields):
        raise ValueError("incomplete signed installer layout in model")
    disk = read(root / "chain/disk.json")
    blocks = chain.menu.esp_length(delivery.get("esp_blocks", plan["esp_blocks"]))
    if (disk.get("esp_serial") != plan.get("fixed_esp_serial")
            or delivery.get("fixed_esp_serial") != plan.get("fixed_esp_serial")):
        raise ValueError("model and lab differ in fixed ESP serial")
    if (disk.get("esp_blocks", chain.menu.ESP_BLOCKS) != blocks
            or any(key in delivery and delivery[key] != plan[key] for key in fields)
            or any(plan.get(k) != disk[k] for k in ("boot_size", "boot_img_sha256"))):
        raise ValueError("model and lab differ in installer metadata or boot image")
    metadata = plan["metadata_sha256"]
    if not isinstance(metadata, str) or not re.fullmatch("[0-9a-f]{64}", metadata):
        raise ValueError("invalid signed installer metadata digest")
    return metadata


def check_layout(root, delivery):
    """Return the signed installer digest after matching the model to the trial."""
    saved = read(root / "lab/before.json")
    plan = saved["plan"]
    metadata = check_model_layout(root, delivery, plan)
    if metadata is None:
        return
    # The reserved lab ESP can be larger or smaller than the installer ESP.
    # Keep its actual capacity in the journal and require it to survive the return.
    size = saved["before"].get("esp_bytes", "")
    if (not isinstance(size, str) or not re.fullmatch("[1-9][0-9]*", size) or int(size) % 4096
            or read(root / "lab/after.json")["after"].get("esp_bytes") != size):
        raise ValueError("missing or changed lab ESP size")
    return metadata


def grub_files(manifest):
    """Compare original EFI files without board-specific or first-boot state."""
    if not isinstance(manifest, dict):
        raise ValueError("missing GRUB file inventory")
    files = {name: digest for name, digest in manifest.items() if name.lower().startswith("efi/")}
    if (lab.EFI not in files or len({name.lower() for name in files}) != len(files)
            or not any(name.lower().endswith("/grub.cfg") for name in files)
            or any(not isinstance(d, str) or not re.fullmatch("[0-9a-f]{64}", d) or d == "0"*64
                   for d in files.values())):
        raise ValueError("invalid GRUB configurations or EFI files")
    return files


def check_menu(root):
    """Match both original ESP selections and the expected post-install rewrite."""
    disk = read(root / "chain/disk.json")
    folder = root / "lab"
    saved = read(folder / "before.json")
    plan = saved["plan"]
    if disk["menu"] != plan["menu"]:
        raise ValueError("lab and model EFI menus differ")
    if plan["menu"] == "grub":
        # An identical GRUB executable can follow a different Boot marker
        # or load different configuration through a vendor directory.
        files = grub_files(disk.get("esp_files_sha256"))
        if (files != grub_files(plan.get("files")) or files[lab.EFI] != disk.get("menu_sha256")
                or plan.get("menu_sha256") != disk["menu_sha256"]):
            raise ValueError("lab and model GRUB configurations or EFI files differ")
        return
    if plan["menu"] != "limine":
        raise ValueError("unexpected EFI menu")
    files = chain.limine_files(disk["esp_files_sha256"])
    if (files != chain.limine_files(plan["files"]) or "limine.conf" not in files
            or files.get(lab.EFI) != disk["menu_sha256"]
            or any(not isinstance(d, str) or not re.fullmatch("[0-9a-f]{64}", d) for d in files.values())):
        raise ValueError("lab and model Limine configurations or EFI files differ")
    expected = lab.rewritten_limine((folder / "limine.conf").read_bytes(), saved["before"], plan)
    if (plan.get("installed_limine_sha256") != expected
            or read(folder / "after.json").get("installed_limine_sha256") != expected):
        raise ValueError("missing or changed Limine configuration after the lab trial")


def check_delivery(root, profile, entry, *, reviewed=False):
    """Match the original delivery before attaching evidence to a profile."""
    path = root / "delivery.json"
    if not path.exists() and not reviewed:
        return {}
    if not path.is_file():
        raise ValueError(f"{profile}: reviewed QA needs a catalog run with delivery.json")
    delivery = read(path)
    if not isinstance(delivery, dict) or delivery.get("scope") == "diagnostic only":
        raise ValueError(f"{profile}: diagnostic delivery cannot qualify")
    proof = entry["first_start"]
    tag = delivery.get("tag")
    if not isinstance(tag, str) or not tag:
        raise ValueError(f"{profile}: missing signed release tag")
    tags = {tag}
    if delivery.get("metadata_tag") == tag + "-models65":
        tags.add(delivery["metadata_tag"])
    if (delivery.get("profile") != profile
            or delivery.get("payload_sha256") != proof["payload_sha256"]
            or delivery.get("repository") != entry["repository"] or entry["tag"] not in tags):
        raise ValueError(f"{profile}: signed delivery differs from the QA results")
    if reviewed:
        # The input catalog can differ from the later Testing envelope.
        # Match its digest to the lab plan in check_model_layout, leaving
        # testing_catalog_sha256 for the release tools to check independently.
        digest = delivery.get("catalog_sha256")
        boards = {row["board"] for row in proof["emulation"]}
        if (not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)
                or type(delivery.get("models")) is not int or delivery["models"] != len(boards)
                or type(delivery.get("parts")) is not int or delivery["parts"] <= 0):
            raise ValueError(f"{profile}: incomplete catalog run in delivery.json")
    return delivery


def check_sources(receipt, inputs, *, reviewed=False):
    """Recheck each pairing and attach the installer digest for signed trials."""
    for profile, root in first_start_directories(receipt, inputs).items():
        entry = receipt["profiles"][profile]
        proof = entry["first_start"]
        delivery = check_delivery(root, profile, entry, reviewed=reviewed)
        metadata = check_layout(root, delivery)
        if reviewed and metadata is None:
            raise ValueError(f"{profile}: reviewed QA needs a matching signed installer trial")
        check_coverage(proof["emulation"])
        loaded, image_root = check_emulation(root, proof["emulation"], proof["payload_sha256"],
                                             profile=profile)
        observed = check_lab(root / "lab", proof["lab"], image_root=image_root, model=root)
        check_menu(root)
        if loaded.get(proof["lab"]["board"]) != observed:
            raise ValueError(f"{profile}: lab and model differ in U-Boot, EFI menu, kernel or boot arguments")
        if metadata is not None:
            proof["metadata_sha256"] = metadata
        else:
            proof.pop("metadata_sha256", None)
