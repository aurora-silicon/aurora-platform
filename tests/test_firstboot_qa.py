# SPDX-License-Identifier: MIT
"""Unit tests for the Aurora First-Boot QA harness."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from qa.firstboot.assertions import evaluate_boot_report, is_ppm_nonblank
from qa.firstboot.cli import format_matrix_markdown, main
from qa.firstboot.new_images import last_check, pick_new
from qa.firstboot.overlay import COLLECTOR_SH, INITRD_ATTACH_SH, STAGE_UNIT, build_newc_cpio, build_qa_overlay_cpio
from qa.firstboot.payload import (
    catalog_path,
    extract_uki,
    new_fat_serial,
    parse_bls_entry,
    parse_grub_cfg,
    parse_limine_conf,
    render_install_ids,
    tag_from_catalog,
)


class NewImagesTests(unittest.TestCase):
    """The scheduled VM check must not miss an image and not test old or odd ones."""

    NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)

    def test_newest_published_image_per_profile(self) -> None:
        repo = "aurora-silicon/debian-aurora"
        rel = lambda tag, at, draft=False: {"tagName": tag, "publishedAt": at, "isDraft": draft}
        releases = {repo: [
            rel("payload-debian-kde-9", "2026-12-23T08:00:00Z"),
            rel("payload-debian-kde-10", "2026-12-23T09:00:00Z"),
            rel("payload-debian-gnome-11", "2026-12-22T09:00:00Z"),  # before the last check
            rel("payload-debian-minimal-12", None, draft=True),
            rel("payload-debian-minimal-$(id)", "2026-12-23T09:00:00Z"),
            rel("payload-debian-minimal-edge-13", "2026-12-23T09:00:00Z"),
        ]}
        self.assertEqual(
            pick_new(releases, datetime(2026, 12, 23, tzinfo=timezone.utc)),
            [{"profile": "debian-kde", "repo": repo, "tag": "payload-debian-kde-10"}],
        )

    def _last(self, runs: list[dict], jobs: dict[int, list[dict]]) -> datetime:
        from unittest import mock

        def answer(_api: str, path: str):
            if "/jobs" in path:
                return {"jobs": jobs[int(path.split("/runs/")[1].split("/")[0])]}
            return {"workflow_runs": runs}

        with mock.patch("qa.firstboot.new_images.gh_json", answer):
            return last_check("o/r", "w.yml", self.NOW)

    def test_a_run_that_read_no_list_leaves_no_gap(self) -> None:
        runs = [{"id": 2, "created_at": "2026-12-23T10:00:00Z"}, {"id": 1, "created_at": "2026-12-23T08:00:00Z"}]
        jobs = {2: [{"name": "find", "conclusion": "failure"}], 1: [{"name": "find", "conclusion": "success"}]}
        self.assertEqual(self._last(runs, jobs), datetime(2026, 12, 23, 8, tzinfo=timezone.utc))

    def test_first_run_looks_back_three_days(self) -> None:
        self.assertEqual(self._last([], {}), self.NOW - timedelta(days=3))


class BootSafetyTests(unittest.TestCase):
    """BOOT-SAFETY safe one-shot (traces/boot/20261220-boot-safety): steps 3-5."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        from unittest import mock

        patcher = mock.patch.dict(os.environ, {"AURORA_QA_STATE_DIR": self._tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_cmdline_hands_the_watchdog_to_the_kernel_only(self) -> None:
        from types import SimpleNamespace

        from qa.firstboot.hw_runner import _build_hw_cmdline

        disk = SimpleNamespace(image_root_uuid="r0", root_uuid="r1", boot_uuid="b1", esp_serial="E1",
                               orig_root_bytes=1)
        backing = {"uuid": "u", "relpath": "var/lib/aurora-qa/x/disk.img", "opts": ""}
        line = _build_hw_cmdline("quiet systemd.watchdog_sec=60 panic=30 watchdog.open_timeout=5",
                                 disk, backing, boot_num=1, budget=240)
        tokens = line.split()
        self.assertIn("systemd.watchdog_sec=off", tokens)
        self.assertIn("watchdog.open_timeout=300", tokens)
        self.assertIn("panic=10", tokens)
        for bad in ("systemd.watchdog_sec=60", "panic=30", "watchdog.open_timeout=5"):
            self.assertNotIn(bad, tokens)
        self.assertEqual(sum(t.startswith("panic=") for t in tokens), 1)
        self.assertIn("systemd.mask=aurora-wifi-firmware.service", tokens)
        opted = _build_hw_cmdline("quiet", disk, backing, boot_num=2, budget=240, allow_host_esp_writers=True)
        self.assertNotIn("systemd.mask=aurora-wifi-firmware.service", opted.split())

    def test_cmdline_initrd_failure_reboots_never_powers_off(self) -> None:
        from types import SimpleNamespace

        from qa.firstboot.hw_runner import _build_hw_cmdline

        disk = SimpleNamespace(image_root_uuid="r0", root_uuid="r1", boot_uuid="b1", esp_serial="E1",
                               orig_root_bytes=1)
        backing = {"uuid": "u", "relpath": "var/lib/aurora-qa/x/disk.img", "opts": ""}
        # A base line that would power the Mac off (rd.shell=0, no action) or park it in a shell.
        for base in ("quiet rd.shell=0", "quiet rd.shell=0 rd.emergency=poweroff",
                     "quiet rd.emergency=halt rd.shell", "quiet rdshell rd.break=pre-mount", "quiet"):
            tokens = _build_hw_cmdline(base, disk, backing, boot_num=1, budget=240).split()
            self.assertIn("rd.emergency=reboot", tokens, base)
            self.assertIn("rd.shell=0", tokens, base)
            self.assertEqual([t for t in tokens if t.startswith("rd.emergency=")], ["rd.emergency=reboot"], base)
            self.assertEqual([t for t in tokens if t.startswith(("rd.shell", "rdshell"))], ["rd.shell=0"], base)
            self.assertFalse([t for t in tokens if t.startswith(("rd.break", "rdbreak"))], base)

    def test_soc_eligibility(self) -> None:
        from qa.firstboot.hw_runner import BootSafetyRefusal, check_soc_eligible

        self.assertEqual(check_soc_eligible("apple,j473 apple,t8112 apple,arm-platform"), "t8112")
        self.assertEqual(check_soc_eligible("apple,j713 apple,t8132"), "t8132")
        for compat in ("apple,k114s apple,t6050", "apple,j700 apple,t8140"):
            with self.assertRaises(BootSafetyRefusal):
                check_soc_eligible(compat)
            check_soc_eligible(compat, allow_v2_watchdog=True)
        with self.assertRaisesRegex(BootSafetyRefusal, "cable"):
            check_soc_eligible("apple,j616s apple,t6040", allow_v2_watchdog=True)
        check_soc_eligible("apple,j616s apple,t6040", allow_v2_watchdog=True, cable_reboot_ready=True)
        with self.assertRaises(BootSafetyRefusal):
            check_soc_eligible("apple,j815 apple,t8142", allow_v2_watchdog=True)
        with self.assertRaises(BootSafetyRefusal):
            check_soc_eligible("")

    def test_pacing_cooldown_and_hourly_cap(self) -> None:
        from qa.firstboot.hw_runner import BootSafetyRefusal, check_pacing, record_abnormal_return

        check_pacing("j473", now=1000.0)
        record_abnormal_return("j473", now=1000.0)
        with self.assertRaisesRegex(BootSafetyRefusal, "cooling down"):
            check_pacing("j473", now=1000.0 + 600)
        check_pacing("j473", now=1000.0 + 901)
        record_abnormal_return("j473", now=2000.0)
        with self.assertRaisesRegex(BootSafetyRefusal, "abnormal returns in the last hour"):
            check_pacing("j473", now=2000.0 + 901)
        check_pacing("j473", now=1000.0 + 3601 + 1000)
        check_pacing("j413", now=2000.0)

    def test_abnormal_return_detection(self) -> None:
        from qa.firstboot.hw_runner import _abnormal

        clean = {"trial": {"marker": "spent"}}
        self.assertIsNone(_abnormal(clean, {"ok": 1}, 90.0, 240))
        self.assertIn("no qa-report", _abnormal(clean, None, 90.0, 240))
        self.assertIn("over budget", _abnormal(clean, {"ok": 1}, 400.0, 240))
        self.assertIn("not spent", _abnormal({"trial": {"marker": "armed"}}, {"ok": 1}, 90.0, 240))


class HardwareReportTests(unittest.TestCase):
    REPORT = {"boot_seconds": 10, "page_size": 16384, "root_uuid": "r", "boot_uuid": "b", "esp_serial": "E",
              "graphical_target_active": True, "display_manager_active": True, "root_grew": True,
              "aurora_initrd_root_result": "success", "aurora_firstboot_result": "success",
              "ids_applied": "root_uuid=r", "plymouth_seen": True}

    def test_trace_counts_only_plymouthd_redraws(self) -> None:
        from qa.firstboot.assertions import count_plymouth_redraws

        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "ftrace.txt"
            self.assertIsNone(count_plymouth_redraws(trace))
            trace.write_text("")
            self.assertIsNone(count_plymouth_redraws(trace))
            trace.write_text("# tracer: function\n#\n"
                             "       plymouthd-652     [005] .....     1.067198: drm_mode_dirtyfb_ioctl <-drm_ioctl_kernel\n"
                             "     kwin_wayland-2109   [005] .....     7.1: drm_mode_dirtyfb_ioctl <-drm_ioctl_kernel\n")
            self.assertEqual(count_plymouth_redraws(trace), 1)

    def test_previous_boots_report_never_grades_this_boot(self) -> None:
        from qa.firstboot.hw_runner import _abnormal

        stale = {**self.REPORT, "boot_num": 1}
        kw = dict(expect_root_uuid="r", expect_boot_uuid="b", expect_esp_serial="E", budget_seconds=100,
                  require_grow=False)
        self.assertTrue(evaluate_boot_report(dict(stale), boot_num=1, **kw).passed)
        res = evaluate_boot_report(dict(stale), boot_num=2, **kw)
        self.assertFalse(res.passed)
        self.assertIn("guest did not complete", res.failures[0])
        state = {"trial": {"marker": "spent"}}
        self.assertIsNone(_abnormal(state, stale, 60, 240, 1))
        self.assertIn("no qa-report", _abnormal(state, stale, 60, 240, 2))


class SpinnerPixelTests(unittest.TestCase):
    REPORT = HardwareReportTests.REPORT

    def _judge(self, rows: list[tuple[int, str, str]], blank: int = 0) -> dict:
        from qa.firstboot.assertions import evaluate_spinner

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "spinner.txt"
            path.write_text("# aurora-qa spinner samples, period 150 ms\n" + "".join(
                f"{t} {card} 37 80 1920x1080 {h} {blank}\n" for t, card, h in rows) + "# done\n")
            return evaluate_spinner(path)

    def _boot(self, spinner: dict, boot_num: int = 1, required: bool = True):
        return evaluate_boot_report(dict(self.REPORT), expect_root_uuid="r", expect_boot_uuid="b",
                                    expect_esp_serial="E", boot_num=boot_num, budget_seconds=100,
                                    require_plymouth_animation=required, spinner=spinner)

    def test_moving_spinner_passes_and_one_still_frame_fails_both_boots(self) -> None:
        moving = self._judge([(i * 150, "card1", f"{i % 15:016x}") for i in range(30)])
        still = self._judge([(i * 150, "card1", "00aa") for i in range(30)])
        for boot_num in (1, 2):
            self.assertTrue(self._boot(moving, boot_num).passed)
            res = self._boot(still, boot_num)
            self.assertFalse(res.passed)
            self.assertIn("does not animate", res.failures[0])
        self.assertTrue(self._boot(still, required=False).passed)

    def test_changing_text_over_a_still_spinner_fails(self) -> None:
        self.assertFalse(self._judge([(i * 150, "card1", f"{i // 6}") for i in range(30)])["animated"])

    def test_early_framebuffer_motion_does_not_hide_a_still_display(self) -> None:
        rows = [(i * 150, "card0", str(i)) for i in range(10)] + [(1500 + i * 150, "card1", "aa") for i in range(20)]
        got = self._judge(rows)
        self.assertFalse(got["animated"])
        self.assertTrue(got["screen"].startswith("card1/"))

    def test_nothing_captured_or_blank_fails(self) -> None:
        self.assertIn("no splash pixels", self._judge([])["reason"])
        self.assertFalse(self._judge([(i * 150, "card1", str(i)) for i in range(30)], blank=1)["animated"])

    def test_a_boot_without_a_picture_fails(self) -> None:
        from qa.firstboot.hw_runner import _display_connected

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertIsNone(_display_connected({"displays": "1"}, out))
            conn = out / "drm-connectors.txt"
            conn.write_text("/sys/class/drm/card1-DP-1/status disconnected\n"
                            "/sys/class/drm/card1-HDMI-A-1/status disconnected\n")
            self.assertIsNone(_display_connected({"displays": "0"}, out))
            self.assertIs(_display_connected({"displays": "1"}, out), False)
            conn.write_text("/sys/class/drm/card1-HDMI-A-1/status connected\n")
            self.assertIs(_display_connected({"displays": "1"}, out), True)
        kw = dict(expect_root_uuid="r", expect_boot_uuid="b", expect_esp_serial="E", boot_num=1, budget_seconds=100)
        self.assertIn("no display", evaluate_boot_report(dict(self.REPORT), display_connected=False, **kw).failures[0])
        self.assertTrue(evaluate_boot_report(dict(self.REPORT), display_connected=True, **kw).passed)

    def test_too_little_to_judge_is_not_tested_and_not_a_failure(self) -> None:
        kw = dict(expect_root_uuid="r", expect_boot_uuid="b", expect_esp_serial="E", boot_num=2, budget_seconds=100,
                  require_plymouth_animation=True)
        still = self._judge([(i * 150, "card1", "aa") for i in range(30)])
        no_screen = evaluate_boot_report(dict(self.REPORT), spinner=still, screen_attached=False, **kw)
        self.assertTrue(no_screen.passed)
        self.assertIn("no screen", no_screen.not_tested[0])
        kw["require_plymouth_animation"] = False  # Omarchy: no splash, but still no picture to vouch for
        self.assertEqual(len(evaluate_boot_report(dict(self.REPORT), screen_attached=False, **kw).not_tested), 1)
        self.assertEqual(evaluate_boot_report(dict(self.REPORT), **kw).not_tested, [])
        for count in (2, 3):
            got = self._boot(self._judge([(i * 150, "card1", str(i)) for i in range(count)]))
            self.assertTrue(got.passed)
            self.assertIn(f"only {count} captures", got.not_tested[0])
        for rows in ([], [(0, "card1", "a")], [(i * 150, "card1", "aa") for i in range(3)]):
            got = self._boot(self._judge(rows))
            self.assertFalse(got.passed)
            self.assertEqual(got.not_tested, [])

    def test_images_without_a_splash_are_exempt(self) -> None:
        from qa.firstboot.hw_runner import _shows_spinner
        from qa.firstboot.payload import KNOWN_PROFILES

        without = {p for p in KNOWN_PROFILES if not _shows_spinner(p)}
        self.assertEqual(without, {p for p in KNOWN_PROFILES if p.endswith("-minimal")} | {"omarchy-hyprland"})

    def test_lab_runner_enforces_it(self) -> None:
        source = (Path(__file__).resolve().parents[1] / "qa/firstboot/hw_runner.py").read_text()
        self.assertNotIn("require_plymouth_animation=False", source)
        self.assertEqual(source.count("spinner=b"), 2)


class TopbarTests(unittest.TestCase):
    """GNOME rows: aurora-topbar on in every first-boot shell and for new users."""

    REPORT = HardwareReportTests.REPORT
    ON = {
        "installed": True, "shells": ["gdm:gdm-greeter:1"], "first_screen_mode": "gdm",
        "first_screen_enabled_extensions": "['aurora-topbar@aurorasilicon.org']",
        "first_screen_disable_user_extensions": "false",
        "new_user_enabled_extensions": "['aurora-topbar@aurorasilicon.org']",
        "new_user_disable_user_extensions": "false",
    }

    def _boot(self, topbar, required: bool = True):
        report = dict(self.REPORT)
        if topbar is not None:
            report["topbar"] = topbar
        return evaluate_boot_report(report, expect_root_uuid="r", expect_boot_uuid="b", expect_esp_serial="E",
                                    boot_num=1, budget_seconds=100, require_topbar=required)

    def test_on_everywhere_passes(self) -> None:
        self.assertTrue(self._boot(dict(self.ON)).passed)
        self.assertTrue(self._boot(dict(self.ON, shells=["gdm:gdm:1", "user:user:1"])).passed)

    def test_each_missing_piece_fails_the_row(self) -> None:
        cases = {
            "installed": False,
            "shells": ["gdm:gdm-greeter:2"],
            "first_screen_enabled_extensions": "@as []",
            "first_screen_disable_user_extensions": "true",
            "new_user_enabled_extensions": "['other@example.org']",
            "new_user_disable_user_extensions": "",
        }
        for key, value in cases.items():
            with self.subTest(key=key):
                res = self._boot(dict(self.ON, **{key: value}))
                self.assertFalse(res.passed)
                self.assertEqual(len(res.failures), 1, res.failures)

    def test_initial_setup_shell_without_the_extension_fails(self) -> None:
        # DISPLAY-GEOMETRY 12-22: metadata without "initial-setup" never loads there.
        res = self._boot(dict(self.ON, shells=["initial-setup:gnome-initial-setup:none"],
                              first_screen_mode="initial-setup"))
        self.assertEqual(len(res.failures), 1, res.failures)
        self.assertIn("GNOME Initial Setup", res.failures[0])

    def test_no_shell_or_no_record_fails_only_when_required(self) -> None:
        self.assertIn("no gnome-shell", self._boot(dict(self.ON, shells=[])).failures[0])
        self.assertFalse(self._boot(None).passed)
        self.assertTrue(self._boot(None, required=False).passed)

    def test_collector_saves_cpuinfo_and_sound_cards(self) -> None:
        # Neo rows report hidden SME and the sound cards from the QA boot itself.
        self.assertIn('cp /proc/cpuinfo "$OUT_DIR/cpuinfo.txt"', COLLECTOR_SH)
        self.assertIn('cp /proc/asound/cards "$OUT_DIR/asound-cards.txt"', COLLECTOR_SH)

    def test_collector_checks_every_shell_and_a_new_user(self) -> None:
        for needle in ("org.gnome.Shell.Extensions.GetExtensionInfo", "--mode=", "GNOME_SHELL_SESSION_MODE",
                       "enabled-extensions", "disable-user-extensions", '"topbar": {',
                       # NixOS names its GSettings defaults here; without it they read as empty.
                       "(NIX_)?GSETTINGS_"):
            self.assertIn(needle, COLLECTOR_SH)


class RestartSpacingTests(unittest.TestCase):
    """B13: at most 3 restarts in 10 min on M4 Pro/Max and M5 Pro."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.env = {k: os.environ.get(k) for k in ("AURORA_QA_STATE_DIR", "AURORA_QA_RESTART_SPACING")}
        os.environ["AURORA_QA_STATE_DIR"] = self.tmp.name
        os.environ.pop("AURORA_QA_RESTART_SPACING", None)

    def tearDown(self) -> None:
        for k, v in self.env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def test_spaced_socs_only_unless_overridden(self) -> None:
        from qa.firstboot.hw_runner import RESTART_SPACING_SECONDS, restart_spacing_for

        self.assertGreater(RESTART_SPACING_SECONDS, 600)
        for soc in ("t6040", "t6041", "t6050", "t6051"):
            self.assertEqual(restart_spacing_for(soc), RESTART_SPACING_SECONDS)
        self.assertEqual(restart_spacing_for("t8112"), 0)
        os.environ["AURORA_QA_RESTART_SPACING"] = "120"
        self.assertEqual(restart_spacing_for("t8112"), 120)

    def test_wait_counts_from_the_last_restart_across_rows(self) -> None:
        from qa.firstboot.hw_runner import record_restart, restart_wait_seconds

        self.assertEqual(restart_wait_seconds("mac", 630, now=1000.0), 0.0)
        record_restart("mac", now=1000.0)
        self.assertEqual(restart_wait_seconds("mac", 630, now=1100.0), 530.0)
        self.assertEqual(restart_wait_seconds("mac", 630, now=1700.0), 0.0)
        self.assertEqual(restart_wait_seconds("mac", 0, now=1100.0), 0.0)
        self.assertEqual(restart_wait_seconds("other", 630, now=1100.0), 0.0)
        # A clock step backwards never means more than one spacing of waiting.
        self.assertEqual(restart_wait_seconds("mac", 630, now=0.0), 630.0)

    def test_two_runner_restarts_plus_guest_restarts_stay_three_in_ten_minutes(self) -> None:
        from qa.firstboot.hw_runner import RESTART_SPACING_SECONDS as gap

        # Runner restarts at 0, gap, 2*gap...; each guest restart follows ~90 s later.
        restarts = sorted([i * gap for i in range(4)] + [i * gap + 90 for i in range(4)])
        worst = max(sum(1 for t in restarts if s <= t < s + 600) for s in restarts)
        self.assertLessEqual(worst, 3)

    def _boot_after_wait(self, after_wait: str) -> tuple[list[str], str]:
        from unittest import mock
        from qa.firstboot import hw_runner as hw

        hw.record_restart("mac", now=1000.0)
        steps: list[str] = []

        def ssh(_host, cmd, **_kw):
            check = "boot_id=$(cat" in cmd
            steps.append("check" if check else "arm" if "aura-try" in cmd else "reboot" if "reboot" in cmd else "other")
            return mock.Mock(stdout=after_wait if check else "", returncode=0)

        with (mock.patch.object(hw, "_ssh", ssh), mock.patch.object(hw, "_scp_to"),
              mock.patch.object(hw, "_disarm_trial", return_value={}),
              mock.patch.object(hw, "_wait_return_to_production", return_value={}),
              mock.patch.object(hw.time, "time", return_value=1100.0),
              mock.patch.object(hw.time, "sleep", side_effect=lambda s: steps.append(f"sleep {s:.0f}"))):
            try:
                hw._stage_and_oneshot_boot(
                    host="mac", run_id="r", boot_num=1, kernel_local=Path("k"), initrd_local=Path("i"), cmdline="c",
                    prev_boot_id="old", expect_uname="u", budget=100, stage2_slot="s", stage2_sha="0",
                    restart_spacing=630)
            except hw.BootSafetyRefusal as err:
                return steps, str(err)
        return steps, ""

    def test_waits_and_checks_the_mac_again_before_arming(self) -> None:
        self.assertEqual(self._boot_after_wait("boot_id=old\n"),
                         (["other", "sleep 530", "check", "arm", "reboot"], ""))
        for state, why in (("boot_id=new\n", "restarted during"), ("boot_id=old\nbusy=dnf\n", "dnf started")):
            steps, err = self._boot_after_wait(state)
            self.assertEqual(steps, ["other", "sleep 530", "check"])
            self.assertIn(why, err)


class DefaultBootEntryTests(unittest.TestCase):
    def test_follows_grub_not_the_alphabet(self) -> None:
        from qa.firstboot.payload import default_bls_entry

        names = ["id-7.3.0-10.conf", "id-7.3.0-9.conf"]
        self.assertEqual(default_bls_entry(names), "id-7.3.0-10.conf")
        self.assertEqual(default_bls_entry(names, "# GRUB Environment Block\nsaved_entry=id-7.3.0-9\n"), names[1])
        self.assertEqual(default_bls_entry(names, "saved_entry=gone\n"), names[0])


class HostGrubTests(unittest.TestCase):
    """The one-shot entry on Fedora (BLS) and on Debian and Ubuntu (custom.cfg) hosts."""

    TOOLS = ("bash", "sh", "cat", "sed", "head", "grep", "rm")
    GRUB_CFG = (
        'if [ "${next_entry}" ] ; then\n   set default="${next_entry}"\n   set next_entry=\n'
        '   save_env next_entry\nelse\n   set default="0"\nfi\n'
        "if [ -f  ${config_directory}/custom.cfg ]; then\n  source ${config_directory}/custom.cfg\nfi\n"
    )

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bin = self.root / "bin"
        self.boot = self.root / "boot"
        self.bin.mkdir()
        (self.boot / "grub").mkdir(parents=True)
        (self.boot / "loader/entries").mkdir(parents=True)
        (self.boot / "grub/grub.cfg").write_text(self.GRUB_CFG)
        self.custom = self.boot / "grub/custom.cfg"
        for tool in self.TOOLS:
            (self.bin / tool).symlink_to(shutil.which(tool))
        self.fake("findmnt", 'case "$*" in *FSTYPE*) echo "${FAKE_FS:-ext4}";; *) echo BOOT-UUID;; esac')
        self.fake("grub-mkrelpath", "echo /")
        self.fake("grub-script-check", "exit ${FAKE_CHECK:-0}")

    def fake(self, name, body):
        path = self.bin / name
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)

    def host(self, family, env_block=""):
        self.fake("grub2-editenv" if family == "fedora" else "grub-editenv", f"printf '{env_block}'")

    def sh(self, script, **env):
        return subprocess.run(
            ["bash", "-c", script], text=True, capture_output=True,
            env={"PATH": str(self.bin), "QA_BOOT": str(self.boot), **env},
        )

    def entry(self, **env):
        from qa.firstboot.hw_runner import _entry_script

        return self.sh(_entry_script("arch-kde-1", 1, "root=UUID=abc rw systemd.mask=a.service"), **env)

    def test_fedora_host_gets_a_bls_entry(self):
        self.host("fedora")
        self.assertEqual(self.entry().returncode, 0)
        text = (self.boot / "loader/entries/zzz-firstboot-qa-arch-kde-1-b1.conf").read_text()
        self.assertIn("linux /firstboot-qa-arch-kde-1/vmlinuz\n", text)
        self.assertIn("options root=UUID=abc rw systemd.mask=a.service\n", text)
        self.assertFalse(self.custom.exists())

    def test_ubuntu_host_gets_a_custom_cfg_entry(self):
        self.host("ubuntu")
        proc = self.entry()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = self.custom.read_text()
        self.assertIn("--id 'zzz-firstboot-qa-arch-kde-1-b1'", text)
        self.assertIn("--set=root BOOT-UUID\n", text)
        self.assertIn("linux /firstboot-qa-arch-kde-1/vmlinuz 'root=UUID=abc' 'rw' 'systemd.mask=a.service'\n", text)
        self.assertEqual(list((self.boot / "loader/entries").iterdir()), [])

    def test_ubuntu_owner_custom_cfg_is_never_touched(self):
        from qa.firstboot.hw_runner import GRUB_HOST, GRUB_HOST_CHECK

        self.host("ubuntu")
        self.custom.write_text("# mine\n")
        self.assertIn("exists", self.sh(GRUB_HOST + GRUB_HOST_CHECK).stdout)
        self.assertEqual(self.entry().returncode, 13)
        self.assertEqual(self.sh(GRUB_HOST + 'qa_remove_entries ""').returncode, 0)
        self.assertEqual(self.custom.read_text(), "# mine\n")

    def test_ubuntu_cleanup_removes_only_this_run(self):
        from qa.firstboot.hw_runner import GRUB_HOST

        self.host("ubuntu")
        self.entry()
        self.sh(GRUB_HOST + "qa_remove_entries other-2")
        self.assertTrue(self.custom.exists())
        self.sh(GRUB_HOST + "qa_remove_entries arch-kde-1")
        self.assertFalse(self.custom.exists())

    def test_ubuntu_entry_grub_cannot_read_is_removed(self):
        self.host("ubuntu")
        self.assertEqual(self.entry(FAKE_CHECK="1").returncode, 13)
        self.assertFalse(self.custom.exists())

    def test_ubuntu_host_must_clear_the_one_shot(self):
        from qa.firstboot.hw_runner import GRUB_HOST, GRUB_HOST_CHECK

        self.host("ubuntu")
        self.assertEqual(self.sh("set -euo pipefail\n" + GRUB_HOST + GRUB_HOST_CHECK).returncode, 0)
        self.assertEqual(self.sh(GRUB_HOST + GRUB_HOST_CHECK, FAKE_FS="btrfs").returncode, 7)
        (self.boot / "grub/grub.cfg").write_text('set default="0"\n')
        self.assertEqual(self.sh(GRUB_HOST + GRUB_HOST_CHECK).returncode, 7)

    def test_saved_default_falls_back_to_grub_cfg_only_on_ubuntu(self):
        from qa.firstboot.hw_runner import GRUB_HOST

        self.host("ubuntu", "recordfail=1\\n")
        self.assertEqual(self.sh(GRUB_HOST + "qa_saved").stdout, "grub.cfg default 0\n")
        self.host("ubuntu", "saved_entry=x\\nnext_entry=\\n")
        self.assertEqual(self.sh(GRUB_HOST + "qa_saved; qa_env next_entry").stdout, "x\n\n")
        self.host("fedora")
        self.assertEqual(self.sh(GRUB_HOST + "qa_saved").stdout, "\n")

    def test_unquotable_command_line_is_refused(self):
        from qa.firstboot.hw_runner import _entry_script

        with self.assertRaises(ValueError):
            _entry_script("x", 1, "root='abc'")


class VmCmdlineTests(unittest.TestCase):
    def test_vm_device_timeout_is_raised(self) -> None:
        from types import SimpleNamespace

        from qa.firstboot.vm_runner import _build_vm_cmdline

        disk = SimpleNamespace(image_root_uuid="r0", root_uuid="r1", boot_uuid="b1", esp_serial="E1",
                               orig_root_bytes=1)
        line = _build_vm_cmdline("quiet", disk, boot_num=1, budget=420)
        self.assertIn("systemd.default_device_timeout_sec=300", line.split())
        self.assertIn("aurora.qa.install_ids=1", line.split())
        no_ids = SimpleNamespace(**{**vars(disk), "install_ids": False})
        self.assertIn("aurora.qa.install_ids=0", _build_vm_cmdline("quiet", no_ids, boot_num=1, budget=420).split())


class ReleaseCompletenessTests(unittest.TestCase):
    def test_missing_sums_or_parts_mean_incomplete_release(self) -> None:
        import hashlib

        from qa.firstboot.payload import IncompleteRelease, verify_sha256sums

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "x.zip.part00").write_bytes(b"a")
            with self.assertRaises(IncompleteRelease):
                verify_sha256sums(d)
            h = hashlib.sha256(b"a").hexdigest()
            (d / "SHA256SUMS").write_text(f"{h}  x.zip.part00\n{h}  x.zip.part01\n")
            with self.assertRaisesRegex(IncompleteRelease, "part01"):
                verify_sha256sums(d)
            (d / "x.zip.part01").write_bytes(b"a")
            verify_sha256sums(d)
            for part in d.glob("*.part*"):
                part.unlink()
            (d / "x.zip").write_bytes(b"aa")
            verify_sha256sums(d)


class FallbackReportTests(unittest.TestCase):
    def test_failed_units_from_shell_collector(self) -> None:
        base = dict(boot_seconds=14, page_size=16384, graphical_target_active=True,
                    display_manager_active=True, plymouth_seen=True)
        for raw, expected in [("", True), ("allowed.service", True),
                              ("bad.service", False), ("allowed.service,bad.service", False)]:
            with self.subTest(raw=raw):
                result = evaluate_boot_report(
                    dict(base, failed_units_raw=raw), boot_num=2, budget_seconds=240,
                    expect_root_uuid="", expect_boot_uuid="", expect_esp_serial="",
                    allow_failed_units={"allowed.service"},
                )
                self.assertEqual(result.passed, expected)
                if not expected:
                    self.assertEqual(result.failures, ["boot 2: failed systemd units: bad.service"])

    def test_grow_is_judged_from_sizes_when_the_flag_is_missing(self) -> None:
        base = {"boot_num": 1, "boot_seconds": 83.0, "page_size": 16384, "graphical_target_active": True,
                "display_manager_active": True, "plymouth_seen": True, "failed_units_raw": ""}
        grown = dict(base, orig_root_bytes=24149753856, root_size_bytes=26297237504)
        same = dict(base, orig_root_bytes=24149753856, root_size_bytes=24149753856)
        ok = evaluate_boot_report(grown, expect_root_uuid="", expect_boot_uuid="", expect_esp_serial="",
                                  boot_num=1, budget_seconds=900, require_grow=True, require_ids_applied=False)
        bad = evaluate_boot_report(same, expect_root_uuid="", expect_boot_uuid="", expect_esp_serial="",
                                   boot_num=1, budget_seconds=900, require_grow=True, require_ids_applied=False)
        self.assertFalse([f for f in ok.failures if "did not grow" in f])
        self.assertTrue([f for f in bad.failures if "did not grow" in f])


class MatrixPowercutTests(unittest.TestCase):
    def test_not_applicable_powercut_is_not_counted(self) -> None:
        res = {"mode": "vm", "profile": "nixos-kde", "release_tag": "payload-nixos-kde-1", "passed": True,
               "phases": {"boot1": {"passed": True}, "boot2": {"passed": True},
                          "powercut_changing_fsid_v2": {"passed": True, "not_applicable": "no install IDs"},
                          "powercut_mid_firstboot": {"passed": False}}}
        md = format_matrix_markdown([res])
        self.assertIn("FAIL (0/1), 1 n/a", md)


class ReviewedReceiptTests(unittest.TestCase):
    def setUp(self):
        from qa.firstboot.receipt import build_receipt

        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.base, self.out = self.root / "reviewed.json", self.root / "combined.json"
        self.issue = "https://github.com/aurora-silicon/aurora-platform/issues/1"
        self.result = dict(mode="hw", host="k114s-ubuntu", profile="debian-kde", passed=True,
                           repo="aurora-silicon/debian-aurora", release_tag="payload-debian-kde-1")
        self.data = build_receipt([self.result], lab="dj-lab", gap_issue=self.issue, evidence="reviewed M5 row")
        self.data.update(scope="nightly-adoption", neo={"encoder-0": {"status": "untested"}})
        self.entry = self.data["profiles"]["debian-kde"]
        self.entry["families"]["M1"]["release_note"] = "Reviewed — no M1 yet"
        self.base.write_text(json.dumps(self.data))
        self.args = ["receipt", "--lab", "ryan-lab", "--out", str(self.out)]
        self.review = ["--base-receipt", str(self.base)]
        self.start = ["--first-start", f"debian-kde={self.root}"]
        self.enterContext(redirect_stdout(io.StringIO()))
        self.errors = self.enterContext(redirect_stderr(io.StringIO()))

    def measurements(self):
        row = dict(board="j473", status="pass", stages=["stage2", "u-boot", "menu", "kernel"],
                   kernel_release="test", stage1_template_sha256="d" * 64, payload_sha256="a" * 64,
                   menu="grub", menu_sha256="b" * 64, boot_sha256="c" * 64, log_sha256="1" * 64)
        hardware = dict(row, lab="ryan-lab", internal_ssd=True, one_shot=True, watchdog=True, returned=True,
                        stage1_sha256="e" * 64, root_type="btrfs", root_path="/root", system_firmware="27.3",
                        stub_firmware="27.2", stage2="s2", esp_clean_sha256="7" * 64,
                        log_sha256="2" * 64, observed_at="2026-12-27T05:50:00+00:00")
        chain = dict(scope="image-first-start", status="pass", payload_sha256=row["payload_sha256"],
                     kernel_release="test", emulation=[dict(row, cpu_variant="8c-10g", linux_cpu_count=8)])
        for name, body in (("chain", chain), ("lab", hardware)):
            (self.root / name).mkdir()
            (self.root / name / f"{name}.json").write_text(json.dumps(body))

    def test_attach_preserves_reviewed_family_records_and_independent_checks(self):
        from tools.firststart import audit

        self.measurements()
        before = self.base.read_bytes()
        delivery = dict(profile="debian-kde", repository=self.entry["repository"], tag=self.entry["tag"],
                        payload_sha256="a" * 64, catalog_sha256="9" * 64, models=1, parts=1)
        (self.root / "delivery.json").write_text(json.dumps(delivery))
        # Exercise the real CLI, signed profile matching and export. The raw-file
        # checks have independent fixtures in tools/firststart/test_audit.py.
        with (patch.object(audit, "check_layout", return_value="f" * 64), patch.object(audit, "check_coverage"),
              patch.object(audit, "check_emulation", return_value=({"j473": "boot"}, "root")),
              patch.object(audit, "check_lab", return_value="boot"), patch.object(audit, "check_menu")):
            self.assertEqual(main(self.args + self.review + self.start), 0)
        combined = json.loads(self.out.read_bytes())
        proof = combined["profiles"]["debian-kde"].pop("first_start")
        self.assertEqual(proof["lab"]["lab"], "ryan-lab")
        self.assertEqual(proof["metadata_sha256"], "f" * 64)
        self.assertEqual(combined, self.data)
        self.assertEqual(self.base.read_bytes(), before)

    def test_refuse_missing_delivery_and_reused_output(self):
        self.measurements()
        with self.assertRaises(SystemExit):
            main(self.args + self.review + self.start)
        self.assertIn("delivery", self.errors.getvalue())
        self.assertFalse(self.out.exists())
        stale = dict(profile="debian-kde", repository=self.entry["repository"], tag="payload-debian-kde-0",
                     payload_sha256="a" * 64, catalog_sha256="9" * 64, models=1, parts=1)
        (self.root / "delivery.json").write_text(json.dumps(stale))
        with self.assertRaises(SystemExit):
            main(self.args + self.review + self.start)
        self.assertIn("signed delivery differs", self.errors.getvalue())
        self.assertFalse(self.out.exists())
        self.out.write_bytes(b"prior receipt")
        with self.assertRaises(SystemExit):
            main(self.args + self.review + self.start)
        self.assertIn("already exists", self.errors.getvalue())
        self.assertEqual(self.out.read_bytes(), b"prior receipt")

    def test_refuse_mixed_sources_and_require_each_profile_once(self):
        for extra in ([], self.start * 2, self.start + self.review, self.start + ["raw.json"],
                      self.start + ["--gap-issue", self.issue], self.start + ["--evidence", ""],
                      ["--first-start", f"other={self.root}"]):
            with self.subTest(extra=extra), self.assertRaises(SystemExit):
                main(self.args + self.review + extra)
        self.data["profiles"]["debian-gnome"] = dict(self.entry, tag="payload-debian-gnome-1")
        self.base.write_text(json.dumps(self.data))
        with self.assertRaises(SystemExit):
            main(self.args + self.review + self.start)
        self.assertIn("missing first-start inputs", self.errors.getvalue())
        self.assertFalse(self.out.exists())

    def test_refuse_malformed_and_already_attached_receipts(self):
        from qa.firstboot.receipt import load_base_receipt

        for changes in (dict(first_start=None), dict(tag=" "), dict(repository=[]), dict(families={}),
                        dict(families={**self.entry["families"], "M5": {"status": "fail"}})):
            bad = dict(self.data, profiles={"debian-kde": {**self.entry, **changes}})
            self.base.write_text(json.dumps(bad))
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                load_base_receipt(self.base)
        for changes in (dict(schema=True), dict(profiles={}), dict(scope=1), dict(neo=[])):
            self.base.write_text(json.dumps({**self.data, **changes}))
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                load_base_receipt(self.base)
        self.base.write_text('{"schema":1,"schema":1,"profiles":{}}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            load_base_receipt(self.base)

    def test_reviewed_neo_family_gap_and_pass_are_separate_from_the_two_installs(self):
        from qa.firstboot.receipt import load_base_receipt

        row = self.entry["families"]["A18 Pro"]
        self.assertEqual(row["status"], "known-gap")
        self.assertEqual(load_base_receipt(self.base), self.data)
        row["display_driver"] = "simpledrm"
        self.base.write_text(json.dumps(self.data))
        with self.assertRaisesRegex(ValueError, "simpledrm"):
            load_base_receipt(self.base)
        row.update(status="pass", board="j700", display_driver="appledrm", backlight_sysfs=True,
                   external_dp=True, wifi=True, input=True, speakers_granted=True)
        self.base.write_text(json.dumps(self.data))
        self.assertEqual(load_base_receipt(self.base), self.data)
        for key in ("display_driver", "backlight_sysfs", "external_dp", "wifi", "input", "speakers_granted"):
            for invalid in (None, False, 1):
                with self.subTest(key=key, invalid=invalid), patch.dict(row):
                    if invalid is None:
                        del row[key]
                    else:
                        row[key] = invalid
                    self.base.write_text(json.dumps(self.data))
                    with self.assertRaisesRegex(ValueError, "A18 Pro"):
                        load_base_receipt(self.base)

    def test_reviewed_testing_hash_is_preserved_and_must_be_well_formed(self):
        from qa.firstboot.receipt import load_base_receipt

        self.entry["testing_catalog_sha256"] = "ab" * 32
        self.base.write_text(json.dumps(self.data))
        self.assertEqual(load_base_receipt(self.base), self.data)
        for invalid in (False, [], "", "0" * 63, "a" * 65, "X" * 64, "sha256:" + "0" * 64):
            self.entry["testing_catalog_sha256"] = invalid
            self.base.write_text(json.dumps(self.data))
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "testing_catalog_sha256"):
                load_base_receipt(self.base)

    def test_raw_qa_still_accepts_the_m5_ubuntu_host_and_requires_gap_details(self):
        raw = self.root / "hw-qa-result.json"
        raw.write_text(json.dumps(self.result))
        gap, evidence = ["--gap-issue", self.issue], ["--evidence", "row"]
        for missing in (gap, evidence):
            with self.assertRaises(SystemExit):
                main(self.args + missing + [str(raw)])
        self.assertEqual(main(self.args + gap + evidence + [str(raw)]), 0)
        row = json.loads(self.out.read_bytes())["profiles"]["debian-kde"]["families"]["M5"]
        self.assertEqual((row["board"], row["status"]), ("k114s", "pass"))


class ReceiptTests(unittest.TestCase):
    def test_receipt_passes_only_measured_families(self) -> None:
        from qa.firstboot.receipt import REQUIRED_CHIP_FAMILIES, build_receipt

        def res(host, passed, failures=()):
            return {"mode": "hw", "host": host, "profile": "debian-kde", "repo": "aurora-silicon/debian-aurora",
                    "release_tag": "payload-debian-kde-1", "passed": passed,
                    "phases": {"boot1": {"failures": list(failures)}}}

        issue = "https://github.com/aurora-silicon/aurora-platform/issues/1"
        receipt = build_receipt([res("j473", True), res("j615", False, ["boot 1: failed units: x"]),
                                 res("neo-dev", True)], lab="ryan-lab", gap_issue=issue, evidence="e")
        fam = receipt["profiles"]["debian-kde"]["families"]
        self.assertEqual(set(fam), set(REQUIRED_CHIP_FAMILIES))
        self.assertEqual(fam["M2"]["status"], "pass")
        self.assertEqual(fam["M3"]["status"], "known-gap")
        self.assertIn("failed units", fam["M3"]["release_note"])
        self.assertEqual(fam["A18 Pro"]["status"], "known-gap")
        self.assertEqual(fam["M6"]["board"], "none")
        self.assertEqual(receipt["profiles"]["debian-kde"]["tag"], "payload-debian-kde-1")
        with self.assertRaises(ValueError):
            build_receipt([res("j473", True)], lab="ryan-lab", gap_issue="no", evidence="e")


    def test_a_pass_nobody_saw_is_a_gap_and_a_seen_run_is_preferred(self) -> None:
        from qa.firstboot.receipt import build_receipt

        def run(host, *skipped):
            return {"mode": "hw", "host": host, "profile": "debian-kde", "repo": "aurora-silicon/debian-aurora",
                    "release_tag": "payload-debian-kde-1", "passed": True,
                    "phases": {"boot1": {"failures": [], "not_tested": list(skipped)}}}

        def m2(*runs):
            issue = "https://github.com/aurora-silicon/aurora-platform/issues/1"
            return build_receipt(runs, lab="ryan-lab", gap_issue=issue,
                                 evidence="e")["profiles"]["debian-kde"]["families"]["M2"]

        unseen = run("j473", evaluate_boot_report(
            dict(HardwareReportTests.REPORT), screen_attached=False, expect_root_uuid="r", expect_boot_uuid="b",
            expect_esp_serial="E", boot_num=1, budget_seconds=100).not_tested[0])
        self.assertEqual(m2(unseen)["status"], "known-gap")
        self.assertIn("no screen", m2(unseen)["release_note"])
        seen = m2(unseen, run("j413", "boot 1: boot splash (x)", "boot 2: boot splash (x)"))
        self.assertEqual((seen["status"], seen["board"]), ("pass", "j413"))
        self.assertIn("boot splash", seen["evidence"])

    def test_receipt_records_vm_runs_as_gaps_and_refuses_vm_failures(self) -> None:
        from qa.firstboot.receipt import REQUIRED_CHIP_FAMILIES, build_receipt

        def vm(passed, tag="payload-nixos-kde-7"):
            return {"mode": "vm", "profile": "nixos-kde", "repo": "aurora-silicon/nixos-aurora",
                    "release_tag": tag, "passed": passed,
                    "phases": {"boot1": {"failures": [] if passed else ["boot 1: network not up"]}}}

        issue = "https://github.com/aurora-silicon/aurora-platform/issues/133"
        hw = {"mode": "hw", "host": "j473", "profile": "nixos-kde", "repo": "aurora-silicon/nixos-aurora",
              "release_tag": "payload-nixos-kde-7", "passed": True, "phases": {}}
        receipt = build_receipt([vm(True), hw], lab="ryan-lab", gap_issue=issue, evidence="e")
        fam = receipt["profiles"]["nixos-kde"]["families"]
        self.assertEqual(set(fam), set(REQUIRED_CHIP_FAMILIES))
        self.assertEqual(fam["M2"]["status"], "pass")
        for family in ("M1", "M3", "M4", "M5", "A18 Pro", "M6"):
            self.assertEqual(fam[family]["status"], "known-gap")
            self.assertEqual(fam[family]["issue"], issue)
            self.assertIn("16K-page aarch64 VM", fam[family]["release_note"])
        self.assertIn("no M4 Mac in first-boot QA", fam["M4"]["release_note"])
        self.assertIn("no M6 Mac", fam["M6"]["release_note"])
        only_vm = build_receipt([vm(True)], lab="ryan-lab", gap_issue=issue, evidence="e")
        self.assertTrue(all(r["status"] == "known-gap"
                            for r in only_vm["profiles"]["nixos-kde"]["families"].values()))
        with self.assertRaisesRegex(ValueError, "VM first-boot QA failed"):
            build_receipt([vm(False)], lab="ryan-lab", gap_issue=issue, evidence="e")
        spun = vm(True)
        spun["phases"]["boot1"]["warnings"] = ["boot 1: plymouth spinner animation not captured (unique non-blank frames=1); not required for this run"]
        note = build_receipt([spun], lab="ryan-lab", gap_issue=issue, evidence="e")["profiles"]["nixos-kde"]["families"]["M1"]["release_note"]
        self.assertIn("TCG-only; hardware check pending", note)

    def test_vm_boot_requires_network_when_asked(self) -> None:
        from qa.firstboot.assertions import evaluate_boot_report

        base = {"boot_seconds": 10, "page_size": 16384, "root_uuid": "r", "boot_uuid": "b", "esp_serial": "E",
                "graphical_target_active": True, "display_manager_active": True, "root_grew": True,
                "aurora_initrd_root_result": "success", "aurora_firstboot_result": "success",
                "ids_applied": "root_uuid=r", "plymouth_seen": True}
        kw = dict(expect_root_uuid="r", expect_boot_uuid="b", expect_esp_serial="E", boot_num=2,
                  budget_seconds=100, require_grow=False)
        self.assertTrue(evaluate_boot_report({**base, "network_up": True}, require_network=True, **kw).passed)
        down = evaluate_boot_report({**base, "network_up": False}, require_network=True, **kw)
        self.assertFalse(down.passed)
        self.assertIn("network not up", down.failures[0])
        self.assertTrue(evaluate_boot_report({**base, "network_up": False}, **kw).passed)
        unknown = evaluate_boot_report(dict(base), require_network=True, **kw)
        self.assertTrue(unknown.passed)
        self.assertTrue(any("network state not recorded" in w for w in unknown.warnings))


    def test_payload_without_install_ids_keeps_image_ids(self) -> None:
        import json, tempfile
        from qa.firstboot.payload import inspect_payload
        from qa.firstboot.assertions import evaluate_boot_report

        def payload(entry_extra):
            d = Path(tempfile.mkdtemp())
            (d / "esp").mkdir()
            (d / "boot.img").write_bytes(b"")
            (d / "root.img").write_bytes(b"\0" * 4096)
            entry = {"installation_profile": "nixos-kde", "layout_kind": "nixos-btrfs-v1",
                     "partitions": [{"type": "EFI", "volume_id": "0x1FE07AA4"}], **entry_extra}
            (d / "installer-data-nixos-kde.json").write_text(json.dumps({"os_list": [entry]}))
            from unittest import mock
            blkid = mock.Mock(return_value=mock.Mock(stdout="11111111-2222-3333-4444-555555555555\n"))
            with mock.patch("qa.firstboot.payload.run_cmd", blkid):
                return inspect_payload(d)

        legacy = payload({})
        self.assertFalse(legacy.has_install_ids)
        self.assertEqual(legacy.image_esp_serial, "1FE0-7AA4")
        ids = {"kind": "x", "esp_serial": "1FE0-7AA4", "boot_uuid": "b" * 8 + "-0000-0000-0000-" + "0" * 12,
               "root_uuid": "c" * 8 + "-0000-0000-0000-" + "0" * 12}
        self.assertTrue(payload({"aurora_install_ids": ids}).has_install_ids)

        report = {"boot_seconds": 10, "page_size": 16384, "root_uuid": "r", "boot_uuid": "b", "esp_serial": "E",
                  "graphical_target_active": True, "display_manager_active": True, "plymouth_seen": True}
        kw = dict(expect_root_uuid="r", expect_boot_uuid="b", expect_esp_serial="E", boot_num=2, budget_seconds=100,
                  require_grow=False)
        self.assertFalse(evaluate_boot_report(dict(report), **kw).passed)
        self.assertTrue(evaluate_boot_report(dict(report), require_ids_applied=False, **kw).passed)


    def test_shell_fallback_report_is_checked(self) -> None:
        from qa.firstboot.assertions import evaluate_boot_report

        rep = {"boot_seconds": 80, "page_size": 16384, "root_uuid": "r", "boot_uuid": "b", "esp_serial": "E",
               "root_size_bytes": 26297237504, "orig_root_bytes": 24149753856, "graphical_target_active": True,
               "display_manager_active": True, "failed_units_raw": "", "plymouth_seen": True, "network_up": True}
        kw = dict(expect_root_uuid="r", expect_boot_uuid="b", expect_esp_serial="E", boot_num=1, budget_seconds=900,
                  require_ids_applied=False, require_network=True)
        self.assertTrue(evaluate_boot_report(dict(rep), **kw).passed)
        bad = evaluate_boot_report({**rep, "failed_units_raw": "x.service,y.mount"}, **kw)
        self.assertIn("failed systemd units: x.service, y.mount", bad.failures[0])
        small = evaluate_boot_report({**rep, "root_size_bytes": rep["orig_root_bytes"]}, **kw)
        self.assertTrue(any("did not grow" in f for f in small.failures))

    def test_shell_fallback_emits_install_ids_oobe_and_unit_results(self) -> None:
        import json
        import re
        import subprocess
        from qa.firstboot.assertions import evaluate_boot_report
        from qa.firstboot.overlay import COLLECTOR_SH

        match = re.search(
            r'(?ms)^else\n(.*?)\nfi\n\n# Persist artifacts',
            COLLECTOR_SH,
        )
        self.assertIsNotNone(match, "shell fallback block not found in COLLECTOR_SH")
        fallback_body = match.group(1)

        with tempfile.TemporaryDirectory() as tmp:
            base_env = {
                "PATH": "/usr/bin:/bin",
                "OUT_DIR": tmp,
                "BOOT_NUM": "1",
                "WATCHDOG_MODE": "0",
                "BOOT_SECS": "10.13",
                "KERNEL_REL": "7.3.0-ecd83d78d58a",
                "PAGE_SIZE": "16384",
                "ROOT_UUID": "2b089422-ece4-4830-8908-eddbf5648de6",
                "BOOT_UUID": "17898873-92fa-4650-9480-182c8386089b",
                "ESP_SERIAL": "A51F-A2D4",
                "ROOT_BYTES": "13412335616",
                "ORIG_ROOT_BYTES": "11264851968",
                "INITRD_ROOT_RESULT": "success",
                "FB_RESULT": "success",
                "OOBE_MODE": "text",
                "OOBE_READY": "1",
                "IDS_APPLIED": "boot_uuid=17898873-92fa-4650-9480-182c8386089b;root_uuid=2b089422-ece4-4830-8908-eddbf5648de6",
                "IDS_CHANGED_EXISTS": "no",
                "G_STATE": "inactive",
                "DM_STATE": "inactive",
                "FAILED_UNITS": "",
                "PLYMOUTH_SEEN": "1",
                "NET_ROUTE": "default via 10.1.1.1",
                "NET_ADDRS": "end0=10.1.1.36/24",
                "NET_MANAGER": "NetworkManager",
                "NET_IFACES": "end0,wld0",
            }
            subprocess.run(["sh", "-eu", "-c", fallback_body], env=base_env, check=True)
            report = json.loads((Path(tmp) / "qa-report.json").read_text())
            kw = dict(
                expect_root_uuid="2b089422-ece4-4830-8908-eddbf5648de6",
                expect_boot_uuid="17898873-92fa-4650-9480-182c8386089b",
                expect_esp_serial="A51F-A2D4",
                boot_num=1,
                budget_seconds=240,
                require_ids_applied=True,
                require_graphical=True,
                require_network=True,
            )
            res = evaluate_boot_report(report, **kw)
            self.assertTrue(res.passed, res.failures)
            self.assertFalse(report["ids_changed_pending"])

            # Missing install-ids.applied and failed aurora-firstboot must still fail.
            bad_env = dict(base_env, IDS_APPLIED="", FB_RESULT="exit-code", IDS_CHANGED_EXISTS="yes")
            subprocess.run(["sh", "-eu", "-c", fallback_body], env=bad_env, check=True)
            bad_report = json.loads((Path(tmp) / "qa-report.json").read_text())
            bad_res = evaluate_boot_report(bad_report, **kw)
            self.assertFalse(bad_res.passed)
            self.assertTrue(any("install-ids.applied" in f for f in bad_res.failures))
            self.assertTrue(any("aurora-firstboot.service" in f for f in bad_res.failures))
            self.assertTrue(bad_report["ids_changed_pending"])


class BootConfigParserTests(unittest.TestCase):
    def test_parse_bls_entry(self) -> None:
        sample = """
title Fedora Linux (7.3.0-47.fc45.aurora.aarch64)
version 7.3.0-47.fc45.aurora.aarch64
linux /vmlinuz-7.3.0-47.fc45.aurora.aarch64
initrd /initramfs-7.3.0-47.fc45.aurora.aarch64.img
options root=UUID=11111111-2222-3333-4444-555555555555 ro rootflags=subvol=root rhgb quiet
"""
        k, i, opts = parse_bls_entry(sample)
        self.assertEqual(k, "vmlinuz-7.3.0-47.fc45.aurora.aarch64")
        self.assertEqual(i, "initramfs-7.3.0-47.fc45.aurora.aarch64.img")
        self.assertIn("root=UUID=11111111-2222-3333-4444-555555555555", opts)

    def test_parse_bls_entry_strips_grub_vars(self) -> None:
        sample = """
title Fedora Linux (7.3.0-75.fc44.aurora.aarch64)
linux /vmlinuz-7.3.0-75.fc44.aurora.aarch64
initrd /initramfs-7.3.0-75.fc44.aurora.aarch64.img $tuned_initrd
options root=UUID=11111111-2222-3333-4444-555555555555 ro $tuned_params rhgb quiet
"""
        k, i, opts = parse_bls_entry(sample)
        self.assertEqual(k, "vmlinuz-7.3.0-75.fc44.aurora.aarch64")
        self.assertEqual(i, "initramfs-7.3.0-75.fc44.aurora.aarch64.img")
        self.assertNotIn("$tuned", opts)
        self.assertIn("rhgb quiet", opts)

    def test_extract_uki_pe_coff(self) -> None:
        import struct

        sections_data = [
            (b".linux", b"FAKE_ARM64_KERNEL_BYTES"),
            (b".initrd", b"FAKE_INITRD_CPIO_STREAM"),
            (b".cmdline", b"root=UUID=deadbeef ro quiet\x00"),
        ]
        pe_off = 0x80
        opt_size = 0
        sec_table_off = pe_off + 24 + opt_size
        data_off = 0x200
        buf = bytearray(data_off)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, pe_off)
        buf[pe_off : pe_off + 4] = b"PE\x00\x00"
        struct.pack_into("<H", buf, pe_off + 6, len(sections_data))
        struct.pack_into("<H", buf, pe_off + 20, opt_size)
        for idx, (name, payload) in enumerate(sections_data):
            off = sec_table_off + idx * 40
            buf[off : off + len(name)] = name
            ptr = len(buf)
            buf.extend(payload)
            struct.pack_into("<IIII", buf, off + 8, len(payload), 0, len(payload), ptr)
        with tempfile.TemporaryDirectory() as tmp:
            uki = Path(tmp) / "test.efi"
            uki.write_bytes(buf)
            k, i, cmd = extract_uki(uki, Path(tmp) / "out")
            self.assertEqual(k.read_bytes(), b"FAKE_ARM64_KERNEL_BYTES")
            self.assertEqual(i.read_bytes(), b"FAKE_INITRD_CPIO_STREAM")
            self.assertEqual(cmd, "root=UUID=deadbeef ro quiet")

    def test_parse_grub_cfg_skips_recovery(self) -> None:
        sample = """
menuentry 'Debian GNU/Linux (recovery mode)' {
    linux /vmlinuz-rec root=UUID=deadbeef single
    initrd /initrd-rec
}
menuentry 'Debian GNU/Linux' --class debian {
    set root="$aurora_boot"
    linux /vmlinuz-7.3.0-10-aurora root=UUID=cd2d12a6-bf24-4ab5-864d-120ecbc9fe01 ro rootflags=subvol=root splash
    initrd /initrd.img-7.3.0-10-aurora
}
"""
        k, i, opts = parse_grub_cfg(sample)
        self.assertEqual(k, "vmlinuz-7.3.0-10-aurora")
        self.assertEqual(i, "initrd.img-7.3.0-10-aurora")
        self.assertIn("splash", opts)

    def test_parse_grub_cfg_strips_drive_prefix(self) -> None:
        sample = """
menuentry "NixOS - Default" {
    linux ($drive1)//kernels/abc-linux-aurora-7.3.0-Image init=/nix/store/xyz/init root=UUID=11111111-2222-3333-4444-555555555555 quiet splash
    initrd ($drive1)//kernels/def-initrd-linux-aurora-7.3.0-initrd
}
"""
        k, i, opts = parse_grub_cfg(sample)
        self.assertEqual(k, "kernels/abc-linux-aurora-7.3.0-Image")
        self.assertEqual(i, "kernels/def-initrd-linux-aurora-7.3.0-initrd")
        self.assertIn("init=/nix/store/xyz/init", opts)

    def test_parse_limine_conf_strips_hash(self) -> None:
        sample = """
/Omarchy Aurora
    protocol: linux
    kernel_path: boot():/704aa4d2/linux-aurora/vmlinuz#60235b931565e30d8f7739dab84a46f9
    module_path: boot():/704aa4d2/linux-aurora/initramfs.img#deadbeef1234
    cmdline: root=UUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee rw quiet splash
"""
        k, i, opts = parse_limine_conf(sample)
        self.assertEqual(k, "704aa4d2/linux-aurora/vmlinuz")
        self.assertEqual(i, "704aa4d2/linux-aurora/initramfs.img")
        self.assertIn("quiet splash", opts)

    def test_parse_limine_conf_uki(self) -> None:
        sample = """
/Omarchy Aurora
    protocol: efi_chainload
    path: boot():/EFI/Linux/omarchy-linux-aurora.efi
    cmdline: root=UUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee rw rootflags=subvol=root quiet splash
"""
        k, i, opts = parse_limine_conf(sample)
        self.assertEqual(k, "EFI/Linux/omarchy-linux-aurora.efi")
        self.assertEqual(i, "")
        self.assertIn("root=UUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", opts)


class DeferredInitrdTests(unittest.TestCase):
    def test_bounded_rebuild_wait(self):
        # Run the collector's shell with a fake clock and transient service.
        start = COLLECTOR_SH.index("wait_for_id_rebuild()")
        call = COLLECTOR_SH.index("wait_for_id_rebuild /var/lib/aurora/firstboot/ids-changed")
        self.assertLess(COLLECTOR_SH.index("BOOT_SECS="), start)
        self.assertLess(call, COLLECTOR_SH.index("FAILED_UNITS="))
        self.assertLess(call, COLLECTOR_SH.index('IDS_CHANGED_EXISTS="no"'))
        script = COLLECTOR_SH[start:call] + r"""
set -u
WATCHDOG_MODE=$1 PCUT=$2 BUDGET=12 tick=10
cut() { echo "$tick"; }
systemctl() {
  [ "$*" = "is-active aurora-initrd-ids.service" ] || exit 1
  echo "$state"
}
sleep() {
  tick=$((tick + 1))
  if [ "$tick" -gt 12 ]; then exit 2; fi
  if [ "$clear" = yes ]; then rm -f marker; fi
}
state=$3 clear=$4
if [ "$state" = absent ]; then state=active; else touch marker; fi
wait_for_id_rebuild marker
echo "$tick"
"""
        cases = [
            ("0", "", "active", "yes", 11),
            ("0", "", "activating", "no", 12),
            ("0", "", "failed", "no", 10),
            ("0", "", "inactive", "no", 10),
            ("0", "", "unknown", "no", 10),
            ("0", "", "absent", "no", 10),
            ("1", "", "active", "no", 10),
            ("0", "mid-firstboot", "active", "no", 10),
        ]
        for watchdog, powercut, state, clear, expected in cases:
            with self.subTest(state=state, watchdog=watchdog, powercut=powercut), (
                tempfile.TemporaryDirectory()
            ) as tmp:
                elapsed = subprocess.check_output(
                    ["sh", "-c", script, "test", watchdog, powercut, state, clear],
                    cwd=tmp, text=True, timeout=5,
                )
                self.assertEqual(int(elapsed), expected)


class OverlayCpioTests(unittest.TestCase):
    def test_stage_finishes_before_initrd_cleanup_stops_it(self) -> None:
        before = next(line for line in STAGE_UNIT.splitlines() if line.startswith("Before="))
        self.assertIn("initrd-cleanup.service", before.removeprefix("Before=").split())

    def test_newc_cpio_unpacks_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            fake_mod = t / "loop.ko"
            fake_mod.write_bytes(b"FAKE_LOOP_KO")
            cpio_path = build_qa_overlay_cpio(
                t / "overlay.cpio",
                hw_mode=True,
                extra_modules=[fake_mod],
            )
            out = t / "unpacked"
            out.mkdir()
            proc = subprocess.run(
                ["cpio", "-idmu", "--quiet"],
                input=cpio_path.read_bytes(),
                cwd=out,
                capture_output=True,
                check=True,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertTrue((out / "usr/lib/aurora-qa/initrd-attach.sh").is_file())
            self.assertTrue((out / "usr/lib/aurora-qa/collector.sh").is_file())
            self.assertEqual((out / "usr/lib/aurora-qa/modules/loop.ko").read_bytes(), b"FAKE_LOOP_KO")
            dropin = out / "usr/lib/systemd/system/aurora-initrd-root.service.d/99-aurora-qa.conf"
            self.assertTrue(dropin.is_file())
            self.assertIn("AURORA_ESP_PROPERTY=/run/aurora-qa/esp-partuuid", dropin.read_text())
            want_link = out / "usr/lib/systemd/system/initrd.target.wants/aurora-qa-attach.service"
            self.assertTrue(want_link.is_symlink())
            self.assertEqual(os.readlink(want_link), "../aurora-qa-attach.service")
            # Must not touch etc/systemd/system (symlink in NixOS initrd).
            self.assertFalse((out / "etc/systemd/system").exists())

    def _run_lock_step(self, *, named: bool = True, present: bool = True, lock_ok: bool = True):
        """Run the step of the attach script that locks the Mac's own boot partition, on stand-in files."""
        start = INITRD_ATTACH_SH.index('own=""\n')
        end = INITRD_ATTACH_SH.index('esp_part="${loop}p1"\n')
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "chosen").mkdir()
            (t / "by-partuuid").mkdir()
            if named:
                (t / "chosen/asahi,efi-system-partition").write_bytes(b"ABCD-01\0")
            if present:
                (t / "nvme0n1p4").touch()
                (t / "by-partuuid/abcd-01").symlink_to(t / "nvme0n1p4")
            lock = t / "lock"
            lock.write_text(f'#!/bin/sh\necho "locked $1"\nexit {0 if lock_ok else 1}\n')
            lock.chmod(0o755)
            step = (INITRD_ATTACH_SH[start:end]
                    .replace("/proc/device-tree/chosen", str(t / "chosen"))
                    .replace("/dev/disk/by-partuuid", str(t / "by-partuuid"))
                    .replace("/usr/lib/aurora-qa/bin/aurora-qa-lock-part", str(lock))
                    .replace("[ -b ", "[ -e ").replace("! -b ", "! -e ")
                    .replace("/dev/kmsg", "/dev/stdout").replace("sleep 0.25", ":"))
            proc = subprocess.run(
                ["sh", "-c", 'set -u\nfail_safe_reboot() { echo "REBOOT: $1"; exit 1; }\nblkid() { :; }\n'
                 + step + "echo CONTINUES\n"],
                capture_output=True, text=True, check=False)
            return proc.stdout.replace(str(t), "")

    def test_macs_own_boot_partition_is_locked_before_the_image_starts(self) -> None:
        out = self._run_lock_step()
        self.assertIn("locked /nvme0n1p4", out)
        self.assertIn("CONTINUES", out)

    def test_image_does_not_start_without_the_lock(self) -> None:
        for case in ({"named": False}, {"present": False}, {"lock_ok": False}):
            with self.subTest(case):
                out = self._run_lock_step(**case)
                self.assertIn("REBOOT: ", out)
                self.assertNotIn("CONTINUES", out)

    def test_mac_run_carries_the_lock_tool(self) -> None:
        source = (Path(__file__).resolve().parents[1] / "qa/firstboot/hw_runner.py").read_text()
        self.assertIn('build_partition_lock(work_dir / "hw-modules" / "aurora-qa-lock-part")', source)
        self.assertIn("(losetup_bin, spinner_bin, lock_bin)", source)

    def test_vm_mode_omits_hw_esp_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cpio_path = build_qa_overlay_cpio(t / "overlay-vm.cpio", hw_mode=False)
            out = t / "unpacked"
            out.mkdir()
            subprocess.run(["cpio", "-idmu", "--quiet"], input=cpio_path.read_bytes(), cwd=out, check=True)
            dropin = out / "usr/lib/systemd/system/aurora-initrd-root.service.d/99-aurora-qa.conf"
            self.assertFalse(dropin.exists())

    def test_extra_initrd_files_land_at_dest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dropin = t / "order.conf"
            dropin.write_text("[Unit]\nBefore=initrd.target\n")
            cpio_path = build_qa_overlay_cpio(
                t / "overlay.cpio",
                extra_files=[("/usr/lib/systemd/system/aurora-lib-guard.service.d/50-qa.conf", dropin)],
            )
            out = t / "unpacked"
            out.mkdir()
            subprocess.run(["cpio", "-idmu", "--quiet"], input=cpio_path.read_bytes(), cwd=out,
                           capture_output=True, check=True)
            got = out / "usr/lib/systemd/system/aurora-lib-guard.service.d/50-qa.conf"
            self.assertEqual(got.read_text(), dropin.read_text())
            self.assertEqual(stat.S_IMODE(got.stat().st_mode), 0o644)
            with self.assertRaises(ValueError):
                build_qa_overlay_cpio(t / "bad.cpio", extra_files=[("../etc/x", dropin)])

    def test_os_root_picker(self) -> None:
        from qa.firstboot.payload import _os_root_in

        with tempfile.TemporaryDirectory() as tmp:
            top = Path(tmp)
            (top / "root/etc").mkdir(parents=True)
            (top / "root/etc/os-release").write_text("ID=fedora\n")
            (top / "home").mkdir()
            self.assertEqual(_os_root_in(top), top / "root")
            (top / "etc").mkdir()
            (top / "etc/os-release").write_text("ID=debian\n")
            with self.assertRaises(ValueError):
                _os_root_in(top)

    def test_build_newc_cpio_modes(self) -> None:
        data = build_newc_cpio([("a/b/file.txt", "hello", stat.S_IFREG | 0o644)])
        self.assertTrue(data.startswith(b"070701"))
        self.assertIn(b"TRAILER!!!\x00", data)


class InstallIdsAndAssertionsTests(unittest.TestCase):
    def test_fat_serial_and_install_ids(self) -> None:
        raw, dashed = new_fat_serial("6F26-6CE7")
        self.assertEqual(len(raw), 8)
        self.assertNotEqual(dashed, "6F26-6CE7")
        doc = render_install_ids(
            image_esp_serial="6F26-6CE7",
            esp_serial=dashed,
            image_boot_uuid="49911e8d-b55f-4eac-9f08-a58064dad614",
            image_root_uuid="cd2d12a6-bf24-4ab5-864d-120ecbc9fe01",
            boot_partuuid="11111111-1111-4111-8111-111111111111",
            root_partuuid="22222222-2222-4222-8222-222222222222",
            boot_uuid="33333333-3333-4333-8333-333333333333",
            root_uuid="44444444-4444-4444-8444-444444444444",
        )
        self.assertIn("format=1\n", doc)
        self.assertIn(f"esp_serial={dashed}\n", doc)

    def test_ppm_blank_vs_nonblank(self) -> None:
        blank = b"P6\n2 2\n255\n" + (b"\x00\x00\x00" * 4)
        nonblank = b"P6\n2 2\n255\n" + b"\x00\x00\x00\xff\xff\xff\x00\x00\x00\x00\x00\x00"
        self.assertFalse(is_ppm_nonblank(blank)[0])
        ok, h = is_ppm_nonblank(nonblank)
        self.assertTrue(ok)
        self.assertEqual(len(h), 64)

    def test_evaluate_boot_report_pass_and_fail(self) -> None:
        good = {
            "boot_num": 1,
            "watchdog_triggered": False,
            "boot_seconds": 42.5,
            "page_size": 16384,
            "root_uuid": "44444444-4444-4444-8444-444444444444",
            "boot_uuid": "33333333-3333-4333-8333-333333333333",
            "esp_serial": "ABCD-1234",
            "orig_root_bytes": 15_000_000_000,
            "root_size_bytes": 17_000_000_000,
            "root_grew": True,
            "aurora_initrd_root_result": "success",
            "aurora_firstboot_result": "success",
            "ids_applied": "boot_uuid=33333333-3333-4333-8333-333333333333;root_uuid=44444444-4444-4444-8444-444444444444",
            "graphical_target_active": True,
            "display_manager_active": True,
            "plymouth_seen": True,
            "failed_units": [],
        }
        res = evaluate_boot_report(
            good,
            expect_root_uuid="44444444-4444-4444-8444-444444444444",
            expect_boot_uuid="33333333-3333-4333-8333-333333333333",
            expect_esp_serial="ABCD-1234",
            boot_num=1,
            budget_seconds=240,
            require_plymouth_animation=True,
            plymouth_unique_frames=3,
        )
        self.assertTrue(res.passed, res.failures)

        bad = dict(good, failed_units=["sddm.service"], root_grew=False)
        res_bad = evaluate_boot_report(
            bad,
            expect_root_uuid="44444444-4444-4444-8444-444444444444",
            expect_boot_uuid="33333333-3333-4333-8333-333333333333",
            expect_esp_serial="ABCD-1234",
            boot_num=1,
            budget_seconds=240,
        )
        self.assertFalse(res_bad.passed)
        self.assertEqual(len(res_bad.failures), 2)

        text_oobe = dict(
            good,
            graphical_target_active=False,
            display_manager_active=False,
            oobe_mode="text",
            oobe_ready=True,
        )
        res_text = evaluate_boot_report(
            text_oobe,
            expect_root_uuid="44444444-4444-4444-8444-444444444444",
            expect_boot_uuid="33333333-3333-4333-8333-333333333333",
            expect_esp_serial="ABCD-1234",
            boot_num=1,
            budget_seconds=240,
        )
        self.assertTrue(res_text.passed, res_text.failures)

    def test_matrix_markdown(self) -> None:
        md = format_matrix_markdown(
            [
                {
                    "mode": "vm",
                    "profile": "debian-kde",
                    "release_tag": "payload-debian-kde-50585831965",
                    "passed": True,
                    "phases": {
                        "boot1": {"passed": True, "acceleration": "tcg", "unique_nonblank_frames": 4, "report": {"boot_seconds": 95.2, "page_size": 16384, "kernel_release": "7.3.0-10-aurora"}},
                        "boot2": {"passed": True, "report": {"boot_seconds": 31.0}},
                        "powercut_changing_fsid_v2": {"passed": True, "report": {"boot_seconds": 88.1}},
                    },
                }
            ]
        )
        self.assertIn("| `debian-kde` |", md)
        self.assertIn("**PASS**", md)
        self.assertIn("16K", md)


class RootFileLabelTests(unittest.TestCase):
    """--root-file keeps the image's SELinux label, or enforcing systemd refuses the file."""

    def _copy(self, labels: dict[str, str], dest: str = "/usr/libexec/tool") -> list[list[str]]:
        from unittest import mock

        from qa.firstboot import payload

        calls: list[list[str]] = []
        with tempfile.TemporaryDirectory() as tmp:
            mnt = Path(tmp) / "mnt"
            (mnt / "root/usr/lib").mkdir(parents=True)
            (mnt / "root/usr/lib/os-release").write_text("ID=test\n")
            (mnt / "root/usr/libexec").mkdir()
            src = Path(tmp) / "tool"
            src.write_text("#!/bin/sh\n")

            def fake(cmd, **_kw):
                calls.append(list(cmd))
                out = ""
                if cmd[0] == "blkid":
                    out = "btrfs\n"
                elif cmd[0] == "getfattr":
                    label = labels.get(str(Path(cmd[-1]).relative_to(mnt)))
                    out = f"# file: x\nsecurity.selinux={label}\n" if label else ""
                return subprocess.CompletedProcess(cmd, 0, out, "")

            with mock.patch.object(payload, "run_cmd", fake):
                payload._copy_root_files("/dev/x3", mnt, [(dest, src)])
        return calls

    def test_replaced_file_keeps_its_label_after_the_copy(self) -> None:
        calls = self._copy({"root/usr/libexec/tool": "0sFILE", "root/usr/libexec": "0sDIR"})
        names = [c[0] for c in calls]
        self.assertGreater(names.index("setfattr"), names.index("install"))
        self.assertIn("0sFILE", next(c for c in calls if c[0] == "setfattr"))

    def test_new_file_takes_its_directory_label(self) -> None:
        calls = self._copy({"root/usr/libexec": "0sDIR"})
        self.assertIn("0sDIR", next(c for c in calls if c[0] == "setfattr"))

    def test_missing_folders_are_created_with_their_parents_label(self) -> None:
        calls = self._copy({"root/usr/lib": "0sLIB"}, "/usr/lib/x.service.d/10-probe.conf")
        made = [c for c in calls if c[:2] == ["install", "-d"]]
        self.assertEqual([Path(c[-1]).name for c in made], ["x.service.d"])
        labelled = [c for c in calls if c[0] == "setfattr"]
        self.assertTrue(labelled and "0sLIB" in labelled[0] and labelled[0][-1].endswith("x.service.d"))
        deep = self._copy({}, "/usr/lib/a/b/file")
        self.assertEqual([Path(c[-1]).name for c in deep if c[:2] == ["install", "-d"]], ["a", "b"])

    def test_image_without_labels_is_left_alone(self) -> None:
        self.assertNotIn("setfattr", [c[0] for c in self._copy({})])


if __name__ == "__main__":
    unittest.main()


class CatalogSelectionTests(unittest.TestCase):
    """Without --tag the VM leg tests what the channel catalog serves."""

    REPO = "aurora-silicon/debian-aurora"
    URL = "https://github.com/aurora-silicon/debian-aurora/releases/download/{}/x.zip"

    def _catalog(self, *tags: str, channel: str = "testing", status: str = "enabled") -> dict:
        return {
            "channel": channel,
            "models": [
                {"status": status, "payloadArtifact": {"sourceURL": self.URL.format(t)}} for t in tags
            ],
        }

    def test_paths(self) -> None:
        self.assertEqual(catalog_path("debian-kde", "testing"), "site/installer/Profiles/debian-kde/catalog.json")
        self.assertEqual(
            catalog_path("debian-kde", "rc"), "site/installer/Profiles/debian-kde/channels/rc/catalog.json"
        )
        with self.assertRaises(ValueError):
            catalog_path("debian-kde", "edge")

    def test_single_tag(self) -> None:
        tag = "payload-debian-minimal-50602329423"
        cat = self._catalog(tag, tag)
        self.assertEqual(tag_from_catalog(cat, self.REPO, "debian-minimal", "testing"), tag)

    def test_refusals(self) -> None:
        a, b = "payload-debian-minimal-1", "payload-debian-minimal-2"
        cases = [
            self._catalog(a, b),  # mixed tags
            self._catalog(a, channel="rc"),  # wrong channel
            self._catalog(a, status="disabled"),  # nothing enabled
            self._catalog("payload-debian-kde-1"),  # another profile's payload
        ]
        for cat in cases:
            with self.assertRaises(RuntimeError):
                tag_from_catalog(cat, self.REPO, "debian-minimal", "testing")
        other = {"channel": "testing", "models": [
            {"status": "enabled", "payloadArtifact": {"sourceURL": "https://example.org/a/b.zip"}}]}
        with self.assertRaises(RuntimeError):
            tag_from_catalog(other, self.REPO, "debian-minimal", "testing")


class WorkflowProfilesTests(unittest.TestCase):
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/firstboot-qa.yml"

    def test_payload_profiles_have_separate_concurrency_groups(self) -> None:
        # A matrix calls the workflow once per profile with the same github.run_id.
        block = self.workflow.read_text().split("\nconcurrency:", 1)[1].split("\njobs:", 1)[0]
        group = next(line for line in block.splitlines() if line.strip().startswith("group:"))
        self.assertIn("github.run_id", group)
        self.assertIn("${{ inputs.profile }}", group)
        self.assertIn("github.event.pull_request.number", group)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", block)

    def test_dispatch_options_match_known_profiles(self) -> None:
        from qa.firstboot.payload import KNOWN_PROFILES

        text = self.workflow.read_text()
        block = text.split("workflow_dispatch:", 1)[1].split("options:", 1)[1].split("default:", 1)[0]
        options = [line.strip()[2:] for line in block.splitlines() if line.strip().startswith("- ")]
        self.assertEqual(sorted(options), sorted(KNOWN_PROFILES))


class Stage2DeviceTreeTests(unittest.TestCase):
    """M2 Pro/Max/Ultra stop in Stage 2 without the SEP DART's window (aura#956)."""

    GOOD = "apple,dma-range = /bits/ 64 <0x4000 0xffff0000>; apple,dma-offset = /bits/ 64 <0x10000000000>;"

    @classmethod
    def setUpClass(cls) -> None:
        if not shutil.which("dtc"):
            raise unittest.SkipTest("dtc not installed")

    def _tree(self, board: str, soc: str, dart: str, window: str = "", handoff: bool = True) -> bytes:
        marker = "aurora,sep-handoff-version = <1>;" if handoff else ""
        dts = f"""/dts-v1/;
        / {{ compatible = "apple,{board}", "apple,{soc}", "apple,arm-platform"; #address-cells = <1>; #size-cells = <1>;
            sep_dart: iommu@1000 {{ compatible = {dart}; reg = <0x1000 0x1000>; #iommu-cells = <1>; {window} }};
            sep@2000 {{ compatible = "apple,sep"; reg = <0x2000 0x1000>; iommus = <&sep_dart 0>; {marker} }};
        }};"""
        return subprocess.run(["dtc", "-q", "-I", "dts", "-O", "dtb"], input=dts.encode(),
                              capture_output=True, check=True).stdout

    def _t602x(self, window: str) -> list[bytes]:
        from qa.firstboot.stage2_dt import T602X_BOARDS

        return [self._tree(b.removeprefix("apple,"), "t6021", '"apple,t6020-dart", "apple,t8110-dart"', window)
                for b in T602X_BOARDS]

    def _check(self, trees: list[bytes]) -> dict:
        from qa.firstboot.stage2_dt import check_payload

        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "m1n1").mkdir()
            (Path(td) / "m1n1/boot.bin").write_bytes(b"aura" * 99 + b"\xd0\x0d\xfe\xedjunk" + b"\0\0".join(trees) + b"tail")
            return check_payload(Path(td))

    def test_t602x_needs_the_sep_window(self) -> None:
        self.assertEqual(self._check(self._t602x(self.GOOD)), {"passed": True, "failures": []})
        for window in ("", self.GOOD.replace("0x4000 ", "0x10000004000 "), self.GOOD.split(";")[0] + ";"):
            res = self._check(self._t602x(window))
            self.assertFalse(res["passed"], window)
            self.assertIn("j414c", res["failures"][0])
            self.assertIn("j180d", res["failures"][0])

    def test_other_chips(self) -> None:
        base = self._t602x(self.GOOD)
        second = '"apple,t9999-dart", "apple,t8110-dart"'
        self.assertTrue(self._check([*base, self._tree("j313", "t8103", '"apple,t8103-dart"')])["passed"])
        self.assertTrue(self._check([*base, self._tree("j575d", "t6032", second)])["passed"])
        self.assertTrue(self._check([*base, self._tree("j999", "t9999", second, handoff=False)])["passed"])
        res = self._check([*base, self._tree("j999", "t9999", second)])
        self.assertEqual(res["failures"], ["no DMA window for the SEP: j999"])

    def test_missing_boards_and_image_fail(self) -> None:
        from qa.firstboot.stage2_dt import check_payload

        self.assertEqual(self._check(self._t602x(self.GOOD)[1:])["failures"], ["no device tree in Stage 2: j180d"])
        with tempfile.TemporaryDirectory() as td:
            self.assertFalse(check_payload(Path(td))["passed"])

    def test_receipt_names_the_stage2_failure(self) -> None:
        from qa.firstboot.receipt import _failure_note

        phases = {"stage2_device_trees": {"failures": ["no DMA window"]}, "boot1": {"failures": ["later"]}}
        self.assertEqual(_failure_note({"phases": phases}), "no DMA window")


class HardwareSshResilienceTests(unittest.TestCase):
    def test_sudo_ssh_prepends_sbin_to_path(self) -> None:
        from unittest import mock

        from qa.firstboot.hw_runner import _ssh

        seen: list[str] = []

        def fake_run(cmd, *, input, text, stdout, stderr, check, timeout):
            seen.append(input)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch("qa.firstboot.hw_runner.subprocess.run", side_effect=fake_run):
            _ssh("lab-host", "grub-reboot entry", sudo=True)
            _ssh("lab-host", "uname -r", sudo=False)

        self.assertTrue(seen[0].startswith('export PATH="/usr/sbin:/sbin:$PATH"\n'))
        self.assertIn("grub-reboot entry", seen[0])
        self.assertEqual(seen[1], "uname -r")

    def test_return_poll_checks_reservation_before_every_connection(self) -> None:
        from unittest import mock

        from qa.firstboot import hw_runner as hw

        reservation = mock.Mock(side_effect=[None, hw.BootSafetyRefusal("lost reservation")])
        with (
            mock.patch.object(hw, "_ssh", side_effect=subprocess.TimeoutExpired(["ssh"], 15)) as ssh,
            mock.patch.object(hw.time, "sleep"),
            self.assertRaisesRegex(hw.BootSafetyRefusal, "lost reservation"),
        ):
            hw._wait_return_to_production("lab-host", "old-id", "7.4.0-aurora",
                                          timeout_sec=60, before_poll=reservation)
        self.assertEqual(reservation.call_count, 2)
        ssh.assert_called_once()

    def test_wait_return_survives_ssh_timeout(self) -> None:
        from unittest import mock

        from qa.firstboot.hw_runner import _wait_return_to_production

        calls = 0

        def fake_ssh(host, remote_cmd, *, timeout=60, check=True, sudo=True):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise subprocess.TimeoutExpired(["ssh", host], timeout)
            out = "boot_id=new-id\nuname=7.4.0-aurora\nsaved=0\nnext=\nselinux=none\nfailed=0\n"
            return subprocess.CompletedProcess(["ssh", host], 0, out, "")

        with (
            mock.patch("qa.firstboot.hw_runner._ssh", side_effect=fake_ssh),
            mock.patch("qa.firstboot.hw_runner.time.sleep"),
        ):
            state = _wait_return_to_production("lab-host", "old-id", "7.4.0-aurora", timeout_sec=60)

        self.assertEqual(calls, 2)
        self.assertEqual(state["boot_id"], "new-id")
        self.assertEqual(state["uname"], "7.4.0-aurora")
