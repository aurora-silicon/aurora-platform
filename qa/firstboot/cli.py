# SPDX-License-Identifier: MIT
"""CLI entrypoint for Aurora First-Boot QA (VM + Real Mac legs + Matrix report)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .hw_runner import run_hw_qa
from .payload import (
    KNOWN_PROFILES,
    download_and_extract_payload,
    inspect_payload,
    catalog_release_tag,
    latest_release_tag,
)
from .vm_runner import run_vm_qa


def _resolve_payload(args: argparse.Namespace, work_dir: Path):
    if args.payload_dir:
        return inspect_payload(
            Path(args.payload_dir),
            repo=args.repo or "",
            release_tag=args.tag or "",
        )
    repo = args.repo
    tag = args.tag
    if args.profile:
        if args.profile not in KNOWN_PROFILES:
            raise SystemExit(f"Unknown profile {args.profile!r}; known: {', '.join(sorted(KNOWN_PROFILES))}")
        default_repo, prefix = KNOWN_PROFILES[args.profile]
        repo = repo or default_repo
        if not tag:
            if args.channel == "latest":
                tag = latest_release_tag(repo, prefix)
            else:
                tag = catalog_release_tag(args.profile, args.channel)
            print(f"selected {tag} ({args.channel})", file=sys.stderr)
    if not repo or not tag:
        raise SystemExit("Provide either --payload-dir or --profile (or --repo + --tag)")
    cache_dir = Path(args.cache_dir) / tag if args.cache_dir else work_dir / "payload"
    extracted = download_and_extract_payload(repo, tag, cache_dir, keep_zip=False)
    return inspect_payload(extracted, repo=repo, release_tag=tag)


def format_matrix_markdown(results: list[dict]) -> str:
    """Render a concise Markdown matrix (profile x target x pass/fail x timings)."""
    lines = [
        "| Profile | Target | Release | Result | Boot 1 | Boot 2 | Power-cut | Notes |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for res in results:
        profile = res.get("profile", "?")
        target = res.get("host") if res.get("mode") == "hw" else f"qemu-aarch64 ({res.get('phases', {}).get('boot1', {}).get('acceleration', 'tcg')})"
        tag = res.get("release_tag") or "local"
        verdict = "PASS" if res.get("passed") else "FAIL"
        phases = res.get("phases", {})

        def fmt_phase(name: str) -> str:
            p = phases.get(name)
            if not p:
                return "—"
            rep = p.get("report") or {}
            secs = rep.get("boot_seconds") or p.get("wall_seconds") or 0
            mark = "PASS" if p.get("passed") else "FAIL"
            return f"{mark} ({secs:.1f}s)"

        b1 = fmt_phase("boot1")
        b2 = fmt_phase("boot2")
        pc_keys = [k for k in phases if k.startswith("powercut_") and not phases[k].get("not_applicable")]
        pc_na = [k for k in phases if k.startswith("powercut_") and phases[k].get("not_applicable")]
        if pc_keys:
            pc_passed = sum(1 for k in pc_keys if phases[k].get("passed"))
            pc = f"{'PASS' if pc_passed == len(pc_keys) else 'FAIL'} ({pc_passed}/{len(pc_keys)})"
            if pc_na:
                pc += f", {len(pc_na)} n/a"
        else:
            pc = "—"
        notes: list[str] = []
        b1_rep = (phases.get("boot1") or {}).get("report") or {}
        if b1_rep.get("page_size"):
            notes.append(f"{b1_rep['page_size'] // 1024}K")
        if b1_rep.get("kernel_release"):
            notes.append(b1_rep["kernel_release"])
        if phases.get("boot1", {}).get("unique_nonblank_frames"):
            notes.append(f"plymouth={phases['boot1']['unique_nonblank_frames']}f")
        for pname, pval in phases.items():
            for fail in pval.get("failures") or []:
                notes.append(f"{pname}: {fail}")
        notes = notes[:4] + [f"NOT TESTED {n}" for p in phases.values() for n in p.get("not_tested") or []]
        lines.append(f"| `{profile}` | `{target}` | `{tag}` | **{verdict}** | {b1} | {b2} | {pc} | {'; '.join(notes)} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aurora-firstboot-qa")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def add_payload_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--payload-dir", help="Already-extracted payload directory")
        p.add_argument("--profile", help=f"Distro profile ({', '.join(sorted(KNOWN_PROFILES))})")
        p.add_argument("--repo", help="GitHub repo (default from --profile)")
        p.add_argument("--tag", help="GitHub release tag (default: the one --channel serves)")
        p.add_argument(
            "--channel",
            default="testing",
            choices=["testing", "rc", "stable", "latest"],
            help="Without --tag, test what this installer channel serves (testing = Nightly; "
            "default), or 'latest' for the newest matching release",
        )
        p.add_argument("--cache-dir", help="Directory to cache downloaded payloads")
        p.add_argument("--work-dir", required=True, help="Output/work directory")
        p.add_argument("--inject-initrd-root", help="Overlay an aurora-initrd-root script for PR testing")
        p.add_argument(
            "--initrd-file",
            action="append",
            default=[],
            metavar="DEST=SRC",
            help="Add SRC to the initrd overlay at DEST (repeatable), e.g. a unit drop-in from a fix PR",
        )
        p.add_argument(
            "--root-file",
            action="append",
            default=[],
            metavar="DEST=SRC",
            help="Put SRC at DEST in the payload root before boot 1 (repeatable), e.g. a fixed tool from a PR",
        )
        p.add_argument("--encrypt", action="store_true", help="Enable LUKS encryption in install.conf")

    p_vm = sub.add_parser("vm", help="Run the QEMU aarch64 16K-page VM first-boot QA suite")
    add_payload_args(p_vm)
    p_vm.add_argument("--budget", type=int, default=420, help="Per-boot timeout budget in seconds")
    p_vm.add_argument("--smp", type=int, default=4, help="QEMU vCPU count")
    p_vm.add_argument("--memory-mb", type=int, default=4096, help="QEMU RAM in MiB")
    p_vm.add_argument("--no-powercut", action="store_true", help="Skip power-cut injection phases")
    p_vm.add_argument(
        "--extra-cmdline",
        default="",
        help="Harness-only kernel arguments for every VM boot, e.g. systemd.default_device_timeout_sec=300",
    )
    p_vm.add_argument(
        "--no-plymouth-animation",
        action="store_true",
        help="Report a missing boot-1 spinner animation as a warning (frame capture under loaded TCG), not a failure",
    )
    p_vm.add_argument("--keep-disks", action="store_true", help="Keep raw test disks after run")

    p_hw = sub.add_parser("hw", help="Run the real-Mac BLS one-shot first-boot QA suite")
    add_payload_args(p_hw)
    p_hw.add_argument("--host", required=True, help="Lab Mac SSH host alias (e.g. j473, j616s, k114s)")
    p_hw.add_argument("--budget", type=int, default=240, help="Per-boot timeout budget in seconds")
    p_hw.add_argument("--ram-copy", action="store_true", help="Copy disposable disk to tmpfs in initrd")
    p_hw.add_argument("--no-boot2", action="store_true", help="Skip second-boot idempotency check")
    p_hw.add_argument(
        "--allow-v2-watchdog",
        action="store_true",
        help="Allow SoCs where the safe one-shot is not fully proven (M4 Pro/Max, M5, A18 Pro)",
    )
    p_hw.add_argument(
        "--cable-reboot-ready",
        action="store_true",
        help="M4 Pro/Max: a neighbour Mac can reboot this one over USB-C if its startup hangs (aura#991)",
    )
    p_hw.add_argument(
        "--allow-host-esp-writers",
        action="store_true",
        help="Do not mask guest units that write the Mac's own system ESP (aurora-wifi-firmware); fix verification only",
    )

    p_start = sub.add_parser("first-start", help="Run the ZIP's loaders, EFI menu and kernel on the FWABI matrix")
    for arg in ("archive", "models", "fwabi", "out"):
        p_start.add_argument("--" + arg, required=True, type=Path)
    source = p_start.add_mutually_exclusive_group(required=True)
    source.add_argument("--payload-sha256", help="Expected ZIP digest from an independently authenticated catalog")
    source.add_argument("--catalog", type=Path, help="Signed delivery JSON with a sibling .sig file")
    p_start.add_argument("--catalog-key", type=Path, help="Trusted aurora-distributions keys/catalog.ed25519.pub")
    p_start.add_argument("--metadata", type=Path, help="Model the ESP size from the signed installer metadata")
    p_start.add_argument("--kernel-release", required=True)
    p_start.add_argument("--symbols", type=Path, help="Matching Stage 2 symbol build")
    p_start.add_argument("--stage1-symbols", type=Path,
                         help="Matching ELF build for the ZIP raw Stage 1 (required for receipt export)")
    p_start.add_argument("--jobs", type=int, choices=range(1, 13), default=4)
    p_start.add_argument("--batch-size", type=int, metavar="N",
                         help="Run at most N cases of one phase, repeating this command until done")

    p_rc = sub.add_parser("receipt", help="Build the schema-1 QA receipt adopt-set/promote-rc take")
    p_rc.add_argument("files", nargs="*", help="hw-qa-result.json / vm-qa-result.json files (one payload per profile)")
    p_rc.add_argument("--base-receipt", type=Path, action="append", metavar="PATH",
                      help="Attach first starts to one reviewed family receipt instead of rebuilding from results")
    p_rc.add_argument("--lab", required=True, choices=["ryan-lab", "dj-lab"])
    p_rc.add_argument("--gap-issue", help="GitHub issue URL tracking the families without a pass (raw results)")
    p_rc.add_argument("--evidence", help="Where the QA results live (raw results)")
    p_rc.add_argument("--first-start", action="append", metavar="PROFILE=DIRECTORY",
                      help="Attach chain/chain.json and lab/lab.json for release (one pair per profile)")
    p_rc.add_argument("--out", required=True, help="Receipt JSON to write")

    p_mat = sub.add_parser("matrix", help="Render a Markdown matrix from *-qa-result.json files")
    p_mat.add_argument("files", nargs="+", help="Paths to vm-qa-result.json / hw-qa-result.json files")
    p_mat.add_argument("--out", help="Optional output markdown file")

    args = parser.parse_args(argv)

    if args.cmd == "first-start":
        from .firststart import run
        if bool(args.catalog) != bool(args.catalog_key):
            parser.error("--catalog and --catalog-key must be supplied together")
        try:
            return run(args)
        except (OSError, KeyError, TypeError, ValueError, RuntimeError) as exc:
            parser.exit(1, f"first-start: {exc}\n")

    if args.cmd == "matrix":
        loaded = [json.loads(Path(f).read_text()) for f in args.files]
        md = format_matrix_markdown(loaded)
        if args.out:
            Path(args.out).write_text(md)
        sys.stdout.write(md)
        return 0

    if args.cmd == "receipt":
        from .receipt import attach_first_start, build_receipt, load_base_receipt, load_results

        reviewed = args.base_receipt is not None
        if reviewed:
            if len(args.base_receipt) != 1 or not args.first_start:
                parser.error("supply one --base-receipt and a --first-start for each profile")
            if args.files or args.gap_issue is not None or args.evidence is not None:
                parser.error("--base-receipt cannot be combined with raw results, --gap-issue or --evidence")
        elif not args.files or args.gap_issue is None or args.evidence is None:
            parser.error("raw QA results require files, --gap-issue and --evidence")
        try:
            if reviewed:
                receipt = load_base_receipt(args.base_receipt[0])
            else:
                receipt = build_receipt(load_results(args.files), lab=args.lab, gap_issue=args.gap_issue,
                                        evidence=args.evidence)
            if args.first_start:
                from tools.firststart.audit import export
                attach_first_start(receipt, args.first_start, lab=args.lab)
                if reviewed:
                    export(Path(args.out), receipt, args.first_start, reviewed=True)
                else:
                    export(Path(args.out), receipt, args.first_start)
            else:
                Path(args.out).write_text(json.dumps(receipt, indent=2) + "\n")
        except (OSError, KeyError, TypeError, ValueError) as exc:
            label = "first-start receipt" if args.first_start else "receipt"
            parser.exit(1, f"{label}: {exc}\n")
        for profile, entry in receipt["profiles"].items():
            passed = [f for f, r in entry["families"].items() if r["status"] == "pass"]
            sys.stdout.write(f"{profile} {entry['tag']}: pass {', '.join(passed) or 'none'}\n")
        return 0

    work_dir = Path(args.work_dir).resolve()
    info = _resolve_payload(args, work_dir)
    inject = Path(args.inject_initrd_root).resolve() if args.inject_initrd_root else None
    initrd_files = []
    for spec in args.initrd_file:
        dest, sep, src = spec.partition("=")
        if not sep or not dest or not src:
            raise SystemExit(f"--initrd-file wants DEST=SRC, got {spec!r}")
        initrd_files.append((dest, Path(src).resolve()))
    root_files = []
    for spec in args.root_file:
        dest, sep, src = spec.partition("=")
        if not sep or not dest or not src:
            raise SystemExit(f"--root-file wants DEST=SRC, got {spec!r}")
        root_files.append((dest, Path(src).resolve()))

    if args.cmd == "vm":
        res = run_vm_qa(
            info,
            work_dir,
            budget=args.budget,
            smp=args.smp,
            memory_mb=args.memory_mb,
            encrypt=args.encrypt,
            run_powercut=not args.no_powercut,
            inject_initrd_root=inject,
            initrd_files=initrd_files,
            root_files=root_files,
            keep_disks=args.keep_disks,
            extra_cmdline=args.extra_cmdline,
            plymouth_animation=not args.no_plymouth_animation,
        )
        sys.stdout.write(format_matrix_markdown([res]))
        return 0 if res["passed"] else 1

    if args.cmd == "hw":
        from .hw_runner import BootSafetyRefusal

        try:
            res = run_hw_qa(
                args.host,
                info,
                work_dir,
                budget=args.budget,
                encrypt=args.encrypt,
                ram_copy=args.ram_copy,
                run_boot2=not args.no_boot2,
                inject_initrd_root=inject,
                initrd_files=initrd_files,
                allow_v2_watchdog=args.allow_v2_watchdog,
                cable_reboot_ready=args.cable_reboot_ready,
                root_files=root_files,
                allow_host_esp_writers=args.allow_host_esp_writers,
            )
        except BootSafetyRefusal as exc:
            sys.stderr.write(f"BOOT-SAFETY refusal: {exc}\n")
            return 5
        sys.stdout.write(format_matrix_markdown([res]))
        return 0 if res["passed"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
