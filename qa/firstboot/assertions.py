# SPDX-License-Identifier: MIT
"""Hard pass/fail assertions for Aurora first-boot QA reports."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path


@dataclass
class AssertionResult:
    passed: bool
    failures: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    not_tested: list[str] = field(default_factory=list)


def is_ppm_nonblank(data: bytes) -> tuple[bool, str]:
    """Return (nonblank, sha256_hex) for a binary P6 PPM screendump."""
    parts = data.split(b"\n", 3)
    if len(parts) < 4 or parts[0] != b"P6":
        return False, ""
    try:
        dims = parts[1].split()
        width, height = int(dims[0]), int(dims[1])
        maximum = int(parts[2])
    except (ValueError, IndexError):
        return False, ""
    if maximum != 255 or width <= 0 or height <= 0:
        return False, ""
    pixels = parts[3]
    if len(pixels) != width * height * 3:
        return False, ""
    # Fast sample-first check before full scan: if all pixels equal the first pixel, blank.
    first = pixels[:3]
    if pixels == first * (width * height):
        return False, hashlib.sha256(pixels).hexdigest()
    return True, hashlib.sha256(pixels).hexdigest()


def evaluate_spinner(samples: Path) -> dict:
    """Judge the pixel samples spinner-sample.c took while the splash was up.

    The screen sampled last decides: motion on the early boot framebuffer must
    not hide a still splash on the real display. With two screens on that
    display the splash may sit on one while the other is still black, so a
    screen that only ever showed black gives way to one on the same card that
    did not. A changing status text also changes pixels, so most neighbouring
    samples must differ, not just a few.
    """
    screens: dict[str, list[tuple[int, str, bool]]] = {}
    last = None
    try:
        lines = samples.read_text(errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        f = line.split()
        if len(f) != 7 or not f[0].isdigit():
            continue
        last = f"{f[1]}/crtc{f[2]}/{f[4]}"
        screens.setdefault(last, []).append((int(f[0]), f[5], f[6] == "1"))
    if last is None:
        return {"animated": False, "reason": "no splash pixels captured", "screen": None}
    black = ""
    if all(blank for _, _, blank in screens[last]):
        card = last.split("/")[0]
        lit = [s for s, shots in screens.items()
               if s.split("/")[0] == card and any(not blank for _, _, blank in shots)]
        if lit:
            black = f"; {last} stayed black"
            last = max(lit, key=lambda s: screens[s][-1][0])
    shots = [(t, h) for t, h, blank in screens[last] if not blank]
    pairs = [(a, b) for a, b in zip(shots, shots[1:]) if b[0] - a[0] <= 1000]
    changed = sum(1 for a, b in pairs if a[1] != b[1])
    run = best = still = 0
    since = shots[0][0] if shots else 0
    for a, b in pairs:
        if a[1] != b[1]:
            run += 1
            since = b[0]
        else:
            run = 0
            still = max(still, b[0] - since)
        best = max(best, run)
    animated = best >= 3 and changed * 2 >= len(pairs)
    # A short splash that moved in every capture we got: too little to call it either way.
    too_few = 2 <= len(shots) <= 3 and changed == len(shots) - 1
    return {
        "animated": animated,
        "too_few": too_few,
        "screen": last,
        "captures": len(shots),
        "changed": changed,
        "longest_still_ms": still,
        "reason": f"{last}: {changed} of {len(pairs)} neighbouring captures differ, longest still {still} ms{black}",
    }


def count_plymouth_redraws(trace: Path) -> int | None:
    """Count plymouthd's framebuffer redraws in a boot-time function trace.

    Information only: plymouth stops calling DIRTYFB when the driver does not
    implement it, so a low count does not mean a still splash. None: no trace.
    """
    try:
        lines = trace.read_text(errors="replace").splitlines()
    except OSError:
        return None
    if not any(line.startswith("# tracer: function") for line in lines):
        return None
    return sum(1 for line in lines
               if line.lstrip().startswith("plymouthd-") and "drm_mode_dirtyfb_ioctl" in line)


TOPBAR_UUID = "aurora-topbar@aurorasilicon.org"


def _strv_has(raw: str, item: str) -> bool:
    """True if a gsettings strv print (['a', 'b'] or @as []) lists item."""
    return f"'{item}'" in raw or f'"{item}"' in raw


def _topbar_failures(report: dict, boot_num: int) -> list[str]:
    """GNOME images ship aurora-topbar on in every shell a new install shows and for new users."""
    tb = report.get("topbar")
    if not isinstance(tb, dict):
        return [f"boot {boot_num}: top bar state not recorded (guest has no python3)"]
    out: list[str] = []
    if not tb.get("installed"):
        out.append(f"boot {boot_num}: top bar extension {TOPBAR_UUID} is not installed")
    shells = [str(x) for x in tb.get("shells") or []]
    if not shells:
        out.append(f"boot {boot_num}: top bar not checked: no gnome-shell running")
    for item in shells:
        mode, user, state = (item.split(":") + ["", "", ""])[:3]
        if state != "1":
            where = {"gdm": "the GDM greeter", "initial-setup": "GNOME Initial Setup"}.get(mode, f"{user}'s session")
            out.append(f"boot {boot_num}: top bar not ACTIVE in {where} (user {user}, state={state or 'none'})")
    first = str(tb.get("first_screen_mode") or "first screen")
    if shells:
        on = str(tb.get("first_screen_enabled_extensions") or "")
        if not _strv_has(on, TOPBAR_UUID):
            out.append(f"boot {boot_num}: top bar not in {first}'s enabled-extensions ({on or 'unreadable'})")
        if str(tb.get("first_screen_disable_user_extensions") or "").strip() != "false":
            out.append(f"boot {boot_num}: {first} disable-user-extensions="
                       f"{tb.get('first_screen_disable_user_extensions') or 'unreadable'}")
        u_on = str(tb.get("new_user_enabled_extensions") or "")
        if not _strv_has(u_on, TOPBAR_UUID):
            out.append(f"boot {boot_num}: top bar not in a new user's enabled-extensions ({u_on or 'unreadable'})")
        if str(tb.get("new_user_disable_user_extensions") or "").strip() != "false":
            out.append(f"boot {boot_num}: new user disable-user-extensions="
                       f"{tb.get('new_user_disable_user_extensions') or 'unreadable'}")
    return out


def evaluate_boot_report(
    report: dict | None,
    *,
    expect_root_uuid: str,
    expect_boot_uuid: str,
    expect_esp_serial: str,
    boot_num: int,
    budget_seconds: float,
    require_grow: bool = True,
    require_16k: bool = True,
    require_graphical: bool = True,
    require_plymouth_animation: bool = False,
    plymouth_unique_frames: int = 0,
    spinner: dict | None = None,
    display_connected: bool | None = None,
    screen_attached: bool = True,
    allow_failed_units: set[str] | None = None,
    require_network: bool = False,
    require_bluetooth: bool = False,
    require_ids_applied: bool = True,
    require_topbar: bool = False,
    require_speakers: bool = False,
    require_login: bool = False,
    require_silent: bool = False,
) -> AssertionResult:
    """Evaluate a single boot's qa-report.json against hard QA invariants."""
    failures: list[str] = []
    warnings: list[str] = []
    not_tested: list[str] = []
    allowed = allow_failed_units or set()

    if report is None:
        return AssertionResult(False, [f"boot {boot_num}: missing qa-report.json (guest did not complete)"])
    # The report partition outlives a boot: a boot that hangs leaves the previous boot's report.
    if "boot_num" in report and str(report["boot_num"]) != str(boot_num):
        return AssertionResult(False, [f"boot {boot_num}: guest did not complete "
                                       f"(only boot {report['boot_num']}'s report is there)"])

    if report.get("watchdog_triggered"):
        failures.append(f"boot {boot_num}: hard watchdog fired before guest reached target")

    boot_secs = float(report.get("boot_seconds") or 0.0)
    if boot_secs <= 0:
        failures.append(f"boot {boot_num}: invalid boot_seconds={boot_secs}")
    elif boot_secs > budget_seconds:
        failures.append(f"boot {boot_num}: exceeded time budget ({boot_secs:.1f}s > {budget_seconds:.1f}s)")

    if require_16k:
        ps = int(report.get("page_size") or 0)
        if ps != 16384:
            failures.append(f"boot {boot_num}: expected 16384-byte pages, observed {ps}")

    if require_graphical:
        text_oobe_ready = report.get("oobe_mode") == "text" and bool(report.get("oobe_ready"))
        if not text_oobe_ready:
            if not report.get("graphical_target_active"):
                failures.append(f"boot {boot_num}: graphical.target not active")

            if not report.get("display_manager_active"):
                failures.append(
                    f"boot {boot_num}: display-manager.service not active (unit={report.get('display_manager_unit')})"
                )

    if require_topbar:
        failures.extend(_topbar_failures(report, boot_num))

    if (report.get("pointer_refused_frames") or 0) > 0:
        failures.append(f"boot {boot_num}: {report['pointer_refused_frames']} frames refused while the pointer moved "
                        "(the pointer is missing on that screen)")

    if require_silent and report.get("audio_silent") != "yes":
        failures.append(f"boot {boot_num}: silence not proven (audio_silent="
                        f"{report.get('audio_silent') or 'not recorded'}); do not run more rows")

    if require_login:
        modes = {str(x).split(":")[0] for x in (report.get("topbar") or {}).get("shells") or []}
        if boot_num == 1:
            if report.get("login") != "session":
                failures.append(f"boot {boot_num}: the QA user's session did not start "
                                f"(login={report.get('login') or 'not recorded'})")
            if not modes - {"gdm", "initial-setup"}:
                failures.append(f"boot {boot_num}: no gnome-shell in the QA user's session")
        elif "gdm" not in modes:
            failures.append(f"boot {boot_num}: the GDM greeter was not seen")

    speakers = str(report.get("speakerguardd_state") or "not recorded")
    if speakers != "active":
        detail = (f"boot {boot_num}: speakerguardd not active (state={speakers}, "
                  f"speaker upgrade={report.get('speaker_upgrade_wait') or 'not recorded'}, "
                  f"exit={report.get('speaker_upgrade_exit_status') or '?'}, "
                  f"interface={report.get('speaker_interface') or 'none'})")
        if require_speakers:
            failures.append(detail)
        elif "speakerguardd_state" in report:
            # The boot ends before a fresh image has fetched its tuning: say so, never imply a pass.
            not_tested.append(f"boot {boot_num}: speaker protection (speakerguardd {speakers} when the boot ended)")

    # The shell collector used without Python writes comma-separated names.
    units = report.get("failed_units") or (report.get("failed_units_raw") or "").split(",")
    failed_units = [u for u in units if u and u not in allowed]
    if failed_units:
        failures.append(f"boot {boot_num}: failed systemd units: {', '.join(failed_units)}")

    # Verify root, boot, and ESP mounted by the NEW per-install IDs.
    got_root = str(report.get("root_uuid") or "").lower()
    got_boot = str(report.get("boot_uuid") or "").lower()
    got_esp = str(report.get("esp_serial") or "").upper()
    if expect_root_uuid and got_root != expect_root_uuid.lower():
        failures.append(
            f"boot {boot_num}: root mounted by UUID={got_root or 'none'}, expected {expect_root_uuid.lower()}"
        )
    if expect_boot_uuid and got_boot != expect_boot_uuid.lower():
        failures.append(
            f"boot {boot_num}: /boot mounted by UUID={got_boot or 'none'}, expected {expect_boot_uuid.lower()}"
        )
    if expect_esp_serial and got_esp != expect_esp_serial.upper():
        failures.append(
            f"boot {boot_num}: /boot/efi mounted by serial={got_esp or 'none'}, expected {expect_esp_serial.upper()}"
        )

    # Check aurora-initrd-root & aurora-firstboot unit outcomes.
    initrd_res = str(report.get("aurora_initrd_root_result") or "")
    if initrd_res not in ("success", ""):
        failures.append(f"boot {boot_num}: aurora-initrd-root.service result={initrd_res!r}")

    fb_res = str(report.get("aurora_firstboot_result") or "")
    if fb_res not in ("success", ""):
        failures.append(f"boot {boot_num}: aurora-firstboot.service result={fb_res!r}")

    # Check install-ids completion marker on Boot.
    ids_applied = str(report.get("ids_applied") or "")
    if require_ids_applied and expect_root_uuid and expect_root_uuid.lower() not in ids_applied.lower():
        failures.append(f"boot {boot_num}: /boot/aurora/install-ids.applied missing new root UUID")

    if require_grow and boot_num == 1:
        grew = report.get("root_grew")
        if grew is None:
            # The fallback collector (guest without python3, e.g. NixOS) records the
            # sizes but not the flag.
            try:
                grew = int(report.get("root_size_bytes") or 0) > int(report.get("orig_root_bytes") or 0) > 0
            except (TypeError, ValueError):
                grew = False
        if not grew:
            failures.append(
                f"boot 1: root filesystem did not grow (orig={report.get('orig_root_bytes')}, "
                f"got={report.get('root_size_bytes')})"
            )

    if boot_num >= 2:
        # Second boot must be idempotent: no re-run of UUID changes.
        initrd_log = str(report.get("initrd_root_log_excerpt") or "")
        if "UUID " in initrd_log and " -> " in initrd_log:
            failures.append(f"boot {boot_num}: not idempotent (aurora-initrd-root re-changed UUIDs)")
        if report.get("ids_changed_pending"):
            warnings.append(f"boot {boot_num}: /var/lib/aurora/firstboot/ids-changed still exists")

    if require_bluetooth and "bluetooth_adapters" in report and not report["bluetooth_adapters"]:
        failures.append(f"boot {boot_num}: no Bluetooth adapter")

    if require_network:
        if "network_up" not in report:
            warnings.append(f"boot {boot_num}: network state not recorded (guest has no python3)")
        elif not report.get("network_up"):
            failures.append(
                f"boot {boot_num}: network not up (no default route with a global address; "
                f"manager={report.get('net_manager')}, interfaces={report.get('net_interfaces')})"
            )

    if not report.get("plymouth_seen"):
        warnings.append(f"boot {boot_num}: plymouth not observed via ping/journal")

    if display_connected is False:
        # The login manager starts on a dark Mac too (linux#7209).
        failures.append(f"boot {boot_num}: no display connected; this Mac's own system drives one")

    if require_graphical and not screen_attached:
        not_tested.append(f"boot {boot_num}: picture on screen (no screen is on this Mac)")

    if spinner is not None:
        # Lab Macs: pixels read back from the screen, on every boot.
        if not require_plymouth_animation or not screen_attached or spinner.get("animated"):
            pass
        elif spinner.get("too_few"):
            not_tested.append(f"boot {boot_num}: boot splash (only {spinner['captures']} captures, all different)")
        else:
            failures.append(f"boot {boot_num}: boot splash spinner does not animate ({spinner.get('reason')})")
    elif require_plymouth_animation and boot_num == 1:
        if plymouth_unique_frames < 2:
            failures.append(
                f"boot 1: plymouth spinner animation not observed (unique non-blank frames={plymouth_unique_frames} < 2)"
            )

    return AssertionResult(passed=(len(failures) == 0), failures=failures, warnings=warnings, not_tested=not_tested)
