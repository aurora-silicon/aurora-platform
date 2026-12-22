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

import json
from pathlib import Path
import re
from typing import Iterable

REQUIRED_CHIP_FAMILIES = ("M1", "M2", "M3", "M4", "M5", "A18 Pro", "M6")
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
    for phase in ("stage2_device_trees", "boot1", "update", "boot2"):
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
