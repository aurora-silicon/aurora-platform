# SPDX-License-Identifier: MIT
"""Build the schema-1 first-boot QA receipt that channel adoption and Beta
promotion take (aurora-distributions scripts/firstboot_qa_gate.py).

One entry per profile, bound to its payload repository and tag, with a record
for every required chip family. A family passes when a QA run of that exact
payload passed on a Mac of that family. Every other family becomes a known gap
(a GitHub issue URL and a release note are required), so the receipt never
claims coverage it does not have.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import re
from typing import Iterable

REQUIRED_CHIP_FAMILIES = ("M1", "M2", "M3", "M4", "M5", "A18 Pro", "M6")
# Match the A18 Pro family row in aurora-distributions/scripts/firstboot_qa_gate.py.
NEO_REQUIRED_BOOLEANS = ("backlight_sysfs", "external_dp", "wifi", "input", "speakers_granted")
ISSUE_URL_RE = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(?:issues|pull)/[0-9]+")

# SSH host alias (as recorded in hw-qa-result.json) -> (board, chip family).
LAB_HOSTS = {
    "m1pro": ("j316s", "M1"),
    "j316s": ("j316s", "M1"),
    "m2": ("j413", "M2"),
    "j413": ("j413", "M2"),
    "j473": ("j473", "M2"),
    "j615": ("j615", "M3"),
    "j713": ("j713", "M4"),
    "j713-linux": ("j713", "M4"),
    "j616s": ("j616s", "M4"),
    "k114s": ("k114s", "M5"),
    "k114s-ubuntu": ("k114s", "M5"),
    "neo-dev": ("j700", "A18 Pro"),
    "j700": ("j700", "A18 Pro"),
}


# Why a family has no hardware row, when that is known ahead of the run.
FAMILY_GAP_REASON = {
    "M6": "no M6 Mac in either lab",
}
VM_NOTE = ("first boot verified in a 16K-page aarch64 VM: install ID change, login screen or setup "
           "wizard up, network up, no failed units, second boot")


def _result_key(result: dict) -> tuple[str, str, str]:
    profile = result.get("profile", "")
    repo = result.get("repo") or ""
    if not repo and profile:
        from .payload import KNOWN_PROFILES

        repo = KNOWN_PROFILES.get(profile, ("", ""))[0]
    key = (profile, repo, result.get("release_tag", ""))
    if not all(key):
        raise ValueError(f"{result.get('mode')} result for {result.get('host', 'vm')} lacks profile/repo/release_tag")
    return key


def _not_tested(result: dict) -> list[str]:
    return [n for phase in (result.get("phases") or {}).values() for n in phase.get("not_tested") or []]


def _picture_unseen(result: dict) -> bool:
    return any("picture on screen" in n for n in _not_tested(result))


def _failure_note(result: dict) -> str:
    for phase in ("stage2_device_trees", "boot1", "boot2"):
        failures = result.get("phases", {}).get(phase, {}).get("failures") or []
        if failures:
            return str(failures[0])
    return "first-boot QA did not pass"


def build_receipt(
    results: Iterable[dict],
    *,
    lab: str,
    gap_issue: str,
    evidence: str,
) -> dict:
    """Return a schema-1 receipt from hw-qa-result.json and vm-qa-result.json dicts.

    A VM run never passes a chip family (it is not a Mac). It is recorded in the
    known-gap notes, and a failing VM run refuses the receipt for that profile.
    """
    if not ISSUE_URL_RE.fullmatch(gap_issue or ""):
        raise ValueError(f"--gap-issue must be a GitHub issue or pull URL (got {gap_issue!r})")
    if not evidence.strip():
        raise ValueError("--evidence must name where the QA results live")
    runs: dict[tuple[str, str, str], dict[str, list[dict]]] = {}
    vm_runs: dict[tuple[str, str, str], list[dict]] = {}
    for result in results:
        if result.get("mode") == "vm":
            key = _result_key(result)
            vm_runs.setdefault(key, []).append(result)
            runs.setdefault(key, {})
            continue
        if result.get("mode") != "hw":
            continue
        host = result.get("host", "")
        if host not in LAB_HOSTS:
            raise ValueError(f"unknown lab host {host!r}; add it to LAB_HOSTS")
        _, family = LAB_HOSTS[host]
        key = _result_key(result)
        runs.setdefault(key, {}).setdefault(family, []).append(result)

    profiles: dict[str, dict] = {}
    for (profile, repo, tag), by_family in sorted(runs.items()):
        if profile in profiles:
            raise ValueError(f"{profile}: results for two payloads ({profiles[profile]['tag']}, {tag}); pass one")
        vm = vm_runs.get((profile, repo, tag), [])
        failed_vm = [r for r in vm if not r.get("passed")]
        if failed_vm:
            # A profile that does not first-boot in the VM blocks the release; it is not a known gap.
            raise ValueError(f"{profile} {tag}: VM first-boot QA failed ({_failure_note(failed_vm[0])}); "
                             "fix the image, a failing profile cannot ship as a known gap")
        vm_note = f"; {VM_NOTE}" if vm else ""
        vm_warnings = [w for r in vm for ph in (r.get("phases") or {}).values() for w in (ph.get("warnings") or [])]
        if any("spinner animation not captured" in w for w in vm_warnings):
            vm_note += ("; the boot splash spinner was not captured animating in the VM (TCG-only; "
                        "hardware check pending)")
        families: dict[str, dict] = {}
        for family in REQUIRED_CHIP_FAMILIES:
            family_runs = by_family.get(family, [])
            passed = sorted((r for r in family_runs if r.get("passed")),
                            key=lambda r: (_picture_unseen(r), len(_not_tested(r))))
            if passed:
                board = LAB_HOSTS[passed[0]["host"]][0]
                skipped = _not_tested(passed[0])
                note = f"{evidence} (not tested: {'; '.join(skipped)})" if skipped else evidence
                families[family] = {"status": "pass", "lab": lab, "board": board, "evidence": note}
                if _picture_unseen(passed[0]):
                    # Nobody saw a desktop there: never claim a pass for it.
                    families[family] = _gap(lab, board, note, gap_issue,
                                            f"both boots worked on {board}, but the picture was not checked: "
                                            "that Mac has no screen" + vm_note)
                if family == "A18 Pro":
                    # The Neo checks are not measured by this harness yet: never claim them.
                    families[family] = _gap(lab, board, evidence, gap_issue,
                                            "MacBook Neo display/backlight/DP/Wi-Fi/input/speaker checks "
                                            "are not recorded by first-boot QA yet" + vm_note)
                continue
            if family_runs:
                board = LAB_HOSTS[family_runs[0]["host"]][0]
                note = f"first-boot QA on {board}: {_failure_note(family_runs[0])}"
            else:
                board = "none"
                note = f"no {family} Mac in first-boot QA for this payload"
                if family in FAMILY_GAP_REASON:
                    note += f" ({FAMILY_GAP_REASON[family]})"
            families[family] = _gap(lab, board, evidence, gap_issue, note + vm_note)
        profiles[profile] = {"repository": repo, "tag": tag, "families": families}
    if not profiles:
        raise ValueError("no QA results given")
    return {"schema": 1, "profiles": profiles}


def _gap(lab: str, board: str, evidence: str, issue: str, note: str) -> dict:
    return {"status": "known-gap", "lab": lab, "board": board, "evidence": evidence,
            "issue": issue, "release_note": note}


def load_results(paths: Iterable[Path]) -> list[dict]:
    return [json.loads(Path(p).read_text()) for p in paths]


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate QA receipt field: {key}")
        result[key] = value
    return result


def load_base_receipt(path: Path) -> dict:
    """Read reviewed family evidence intact. Release validates the independent Neo checks."""
    from tools.firststart.audit import MAX_RECEIPT_BYTES

    def nonempty(value):
        return isinstance(value, str) and bool(value.strip())

    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_RECEIPT_BYTES:
        raise ValueError(f"expected a nonempty regular QA receipt within the release size limit: {path}")
    data = json.loads(path.read_bytes(), object_pairs_hook=_unique_fields)
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1:
        raise ValueError("expected QA receipt schema 1")
    if "scope" in data and not nonempty(data["scope"]):
        raise ValueError("invalid QA receipt scope")
    neo = data.get("neo", {})
    if not isinstance(neo, dict) or not all(isinstance(half, dict) for half in neo.values()):
        raise ValueError("invalid Neo records")
    profiles = data.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError("expected reviewed QA profiles")
    for profile, entry in profiles.items():
        if not nonempty(profile) or not isinstance(entry, dict):
            raise ValueError("invalid QA profile")
        if "first_start" in entry:
            raise ValueError(f"{profile}: base receipt already contains first_start")
        if not all(nonempty(entry.get(key)) for key in ("repository", "tag")):
            raise ValueError(f"{profile}: expected reviewed repository and tag")
        # Promotion compares this optional hash with the served Testing bytes.
        # The original delivery can have a different catalog digest.
        testing = entry.get("testing_catalog_sha256")
        if testing is not None and (not isinstance(testing, str) or not re.fullmatch("[a-f0-9]{64}", testing)):
            raise ValueError(f"{profile}: invalid testing_catalog_sha256")
        families = entry.get("families")
        if not isinstance(families, dict) or not set(REQUIRED_CHIP_FAMILIES).issubset(families):
            raise ValueError(f"{profile}: incomplete QA families")
        for family, row in families.items():
            if (not isinstance(row, dict) or row.get("status") not in ("pass", "known-gap")
                    or row.get("lab") not in ("ryan-lab", "dj-lab")
                    or not all(nonempty(row.get(key)) for key in ("board", "evidence"))):
                raise ValueError(f"{profile}/{family}: invalid QA family record")
            if family == "A18 Pro":
                if row.get("display_driver") == "simpledrm":
                    raise ValueError(f"{profile}/{family}: simpledrm is ineligible even for a known gap")
                if row["status"] == "pass":
                    if row.get("display_driver") != "appledrm":
                        raise ValueError(f"{profile}/{family}: pass requires appledrm")
                    for flag in NEO_REQUIRED_BOOLEANS:
                        if row.get(flag) is not True:
                            raise ValueError(f"{profile}/{family}: pass requires {flag} to be true")
            if row["status"] == "known-gap" and (
                    not nonempty(row.get("release_note")) or not nonempty(row.get("issue"))
                    or not ISSUE_URL_RE.fullmatch(row["issue"])):
                raise ValueError(f"{profile}/{family}: expected a gap issue and release note")
    return data


def require_firmware(row: dict) -> None:
    for key in ("system_firmware", "stub_firmware"):
        value = row.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"(?:[mi]Boot-)?[0-9]+(?:\.[0-9]+)+", value):
            raise ValueError(f"missing or invalid {key}")


def first_start_directories(receipt: dict, inputs: list[str]) -> dict[str, Path]:
    """Require a private run directory for every profile on attachment and export."""
    if not receipt.get("profiles"):
        raise ValueError("missing first-start profiles")
    selected = {}
    for item in inputs:
        profile, sep, dirname = item.partition("=")
        if not sep or not dirname or profile in selected or profile not in receipt["profiles"]:
            raise ValueError(f"expected one --first-start PROFILE=DIRECTORY per profile, got {item!r}")
        selected[profile] = Path(dirname)
    if selected.keys() != receipt["profiles"].keys():
        raise ValueError("missing first-start inputs for some profiles")
    return selected


def attach_first_start(receipt: dict, inputs: list[str], *, lab: str) -> None:
    """Attach only complete, matched image starts. The release gate independently
    checks the mandatory case set, ZIP digest, families and catalog identity.
    """
    seen_logs = {}
    for profile, directory in first_start_directories(receipt, inputs).items():
        chain = json.loads((directory / "chain/chain.json").read_bytes())
        payload = chain.get("payload_sha256")
        release = chain.get("kernel_release")
        if (chain.get("scope") != "image-first-start" or chain.get("status") != "pass"
                or not re.fullmatch(r"[0-9a-f]{64}", payload or "")
                or not isinstance(release, str) or not re.fullmatch(r"[A-Za-z0-9_.+~-]{1,128}", release)
                or not chain.get("emulation")):
            raise ValueError(f"{profile}: missing full emulation or lab evidence")
        hardware = json.loads((directory / "lab/lab.json").read_bytes())
        if hardware.get("lab") != lab:
            raise ValueError(f"{profile}: missing full emulation or lab evidence")
        cleanup = hardware.get("esp_clean_sha256")
        if not isinstance(cleanup, str) or not re.fullmatch("[0-9a-f]{64}", cleanup):
            raise ValueError(f"{profile}: missing or invalid ESP cleanup digest")
        require_firmware(hardware)
        if hardware.get("root_type") != "btrfs" or hardware.get("root_path") != "/root":
            raise ValueError(f"{profile}: missing or wrong guest root mount")
        version = hardware.get("stage2")
        if (not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", version)
                or version.lower() == "unknown"):
            raise ValueError(f"{profile}: missing Stage 2 version")
        observed = hardware.get("observed_at")
        if (not isinstance(observed, str) or not observed.endswith("+00:00")
                or datetime.fromisoformat(observed).isoformat(timespec="seconds") != observed):
            raise ValueError(f"{profile}: expected UTC observation time")
        rows = chain["emulation"]
        template = hardware.get("stage1_template_sha256")
        if not isinstance(template, str) or not re.fullmatch(r"[0-9a-f]{64}", template):
            raise ValueError(f"{profile}: missing lab Stage 1 template")
        configured = hardware.get("stage1_sha256")
        if (not isinstance(configured, str) or not re.fullmatch("[0-9a-f]{64}", configured)
                or configured == template):
            raise ValueError(f"{profile}: expected Stage 1 configured for the trial ESP")
        if hardware.get("regressions", []) != []:
            raise ValueError(f"{profile}: expected a clean lab observation")
        for row in rows:
            count = row.get("linux_cpu_count")
            variant = row.get("cpu_variant")
            if (row.get("stage1_template_sha256") != template or type(count) is not int or count <= 0
                    or not isinstance(variant, str) or not re.fullmatch(rf"{count}c-[1-9][0-9]*g", variant)):
                raise ValueError(f"{profile}: expected matching Stage 1 template and Linux CPU count")
        identity = ("menu", "menu_sha256", "boot_sha256")
        if not any(row.get("board") == hardware.get("board")
                   and all(row.get(k) and row[k] == hardware.get(k) for k in identity) for row in rows):
            raise ValueError(f"{profile}: wrong image on lab Mac")
        profile_logs = set()
        for kind, row in [("emulation", r) for r in rows] + [("lab", hardware)]:
            if (row.get("status") != "pass" or row.get("payload_sha256") != payload
                    or row.get("kernel_release") != release or row.get("regressions")
                    or row.get("stages") != ["stage2", "u-boot", "menu", "kernel"]):
                raise ValueError(f"{profile}: failed, mismatched or partial image start")
            log_hash = row.get("log_sha256")
            if not isinstance(log_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", log_hash):
                raise ValueError(f"{profile}: missing or invalid log_sha256")
            if log_hash in profile_logs:
                raise ValueError(f"{profile}: reused log_sha256")
            profile_logs.add(log_hash)
            fields = ("board", "stage1_template_sha256", "boot_sha256", "menu", "menu_sha256", "kernel_release")
            if kind == "emulation":
                fields += ("cpu_variant", "variant", "adt_sha256", "handoff_sha256", "uboot_sha256")
            else:
                fields += ("lab", "stage1_sha256", "stage2", "system_firmware", "stub_firmware",
                           "observed_at", "esp_clean_sha256")
            capture = (payload, kind, *(row.get(k) for k in fields))
            if seen_logs.setdefault(log_hash, capture) != capture:
                raise ValueError(f"{profile}: reused log_sha256 across different first-start measurements")
        if any(hardware.get(k) is not True for k in ("internal_ssd", "one_shot", "watchdog", "returned")):
            raise ValueError(f"{profile}: incomplete hardware recovery evidence")
        receipt["profiles"][profile]["first_start"] = {
            "schema": 1, "payload_sha256": payload, "emulation": rows, "lab": hardware,
        }
