import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'cec/aurora-cec'

# A stand-in for cec-ctl that matches v4l-utils behaviour:
# - logs its arguments;
# - answers -x/-l/-L from state files;
# - exits 0 on NACK while printing "Tx, Not Acknowledged" (like real cec-ctl);
# - streams state-change lines for --monitor from $state/monitor (or synthesizes
#   the Initial Event from $state/pa and $state/la).
FAKE_CTL = r'''#!/bin/bash
state=${FAKE_CEC_STATE:?}
echo "$*" >> "$state/calls"
is_monitor=0
for arg in "$@"; do
  case $arg in
    -x) cat "$state/pa" ;;
    -l) [[ -s $state/la ]] && cat "$state/la" ;;
    -L) [[ -s $state/la ]] && cat "$state/la" ;;
    --playback) echo 4 > "$state/la" ;;
    --monitor) is_monitor=1 ;;
    --request-active-source)
      [[ -f $state/hang ]] && sleep 5
      if [[ -s $state/active ]]; then
        printf '    Received from TV (0):\n    ACTIVE_SOURCE (0x82):\n\tphys-addr: %s\n' "$(cat "$state/active")"
      fi ;;
    --give-system-audio-mode-status)
      if [[ -f $state/audio_sys ]]; then
        printf '    Received from Audio System (5):\n    SYSTEM_AUDIO_MODE_STATUS (0x7e):\n\tsys-aud-status: on (0x01)\n'
      else
        printf '\tTx, Not Acknowledged\n'
      fi ;;
    --give-device-power-status)
      if [[ -s $state/tv_power ]]; then
        printf '    Received from TV (0):\n    REPORT_POWER_STATUS (0x90):\n\tpwr-state: %s\n' "$(cat "$state/tv_power")"
      fi ;;
    --image-view-on|--standby|--active-source|--user-control-pressed|--user-control-released)
      if [[ -f $state/nack ]]; then
        printf 'Transmit from Playback Device 1 to TV (4 to 0):\n\tTx, Not Acknowledged\n'
      else
        printf 'Transmit from Playback Device 1 to TV (4 to 0):\n\tSequence: 1 Tx Timestamp: 1.000000s\n'
      fi ;;
  esac
done
if (( is_monitor )); then
  [[ ! -f $state/monitor_fail ]] || exit 27
  if [[ -f $state/monitor ]]; then
    while IFS= read -r line; do
      echo "$line"
    done < "$state/monitor"
  else
    pa=$(cat "$state/pa")
    la=$(cat "$state/la" 2>/dev/null || true)
    if [[ $la =~ ^[0-9]+$ && $la != 15 ]]; then
      mask=$(printf '0x%04x' $((1 << la)))
    else
      mask=0x0000
    fi
    echo "Initial Event: State Change: PA: $pa, LA mask: $mask"
  fi
  [[ ! -f $state/monitor_block ]] || exec sleep 5
fi
exit 0
'''


class AuroraCec(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.state = base / 'state'
        self.state.mkdir()
        (self.state / 'pa').write_text('1.0.0.0\n')
        (self.state / 'la').write_text('')
        self.sysfs = base / 'sys'
        self.dev = base / 'dev'
        self.dev.mkdir()
        self.ctl = base / 'cec-ctl'
        self.ctl.write_text(FAKE_CTL)
        self.ctl.chmod(0o755)
        model = self.sysfs / 'firmware/devicetree/base'
        model.mkdir(parents=True)
        (model / 'model').write_bytes(b'Apple Mac mini (M2 Pro, 2023)\0')

    def tearDown(self):
        self.tmp.cleanup()

    def adapter(self, name, driver):
        parent = self.sysfs / 'devices/platform' / f'{name}.parent'
        (parent / name).mkdir(parents=True)
        drv = self.sysfs / 'bus/platform/drivers' / driver
        drv.mkdir(parents=True, exist_ok=True)
        (parent / 'driver').symlink_to(drv)
        bus = self.sysfs / 'bus/cec/devices'
        bus.mkdir(parents=True, exist_ok=True)
        (bus / name).symlink_to(parent / name)
        (self.dev / name).touch()

    def run_cec(self, *args, wake_wait='1', timeout=20):
        env = dict(os.environ, AURORA_CEC_SYSFS=str(self.sysfs), AURORA_CEC_DEV=str(self.dev),
                   AURORA_CEC_CTL=str(self.ctl), FAKE_CEC_STATE=str(self.state))
        if wake_wait is None:
            env.pop('AURORA_CEC_WAKE_WAIT', None)
        else:
            env['AURORA_CEC_WAKE_WAIT'] = wake_wait
        return subprocess.run(['bash', str(SCRIPT), *args], env=env, capture_output=True,
                              text=True, timeout=timeout)

    def calls(self):
        path = self.state / 'calls'
        return path.read_text().splitlines() if path.exists() else []

    def test_wake_turns_tv_on_and_selects_mac(self):
        self.adapter('cec0', 'apple-dcp')
        r = self.run_cec('wake', 'cec0')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('cec0: TV on, input set to 1.0.0.0', r.stdout)
        calls = self.calls()
        self.assertTrue(any('--playback --osd-name Mac mini' in c for c in calls), calls)
        self.assertTrue(any('--to 0 --image-view-on' in c for c in calls), calls)
        self.assertTrue(any('--to 15 --active-source phys-addr=1.0.0.0' in c for c in calls), calls)

    def test_wake_keeps_existing_configuration(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'la').write_text('8\n')
        self.assertEqual(self.run_cec('wake', 'cec0').returncode, 0)
        self.assertFalse(any('--playback' in c for c in self.calls()))

    def test_no_tv_is_quiet(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'pa').write_text('f.f.f.f\n')
        r = self.run_cec('wake', 'cec0')
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, '', ''))
        self.assertFalse(any('--image-view-on' in c for c in self.calls()))

    def test_wake_without_sink_returns_with_default_wait(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'pa').write_text('f.f.f.f\n')
        (self.state / 'monitor_block').touch()
        r = self.run_cec('wake', 'cec0', wake_wait=None, timeout=2)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, '', ''))
        self.assertFalse(any('--monitor' in c for c in self.calls()))

    def test_explicit_wake_wait_is_bounded(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'pa').write_text('f.f.f.f\n')
        (self.state / 'monitor_block').touch()
        r = self.run_cec('wake', 'cec0', wake_wait='1', timeout=3)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, '', ''))
        self.assertTrue(any('--monitor' in c for c in self.calls()))

    def test_explicit_wake_wait_stops_monitor_after_attach(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'pa').write_text('f.f.f.f\n')
        (self.state / 'monitor').write_text('Event: State Change: PA: 2.0.0.0, LA mask: 0x0010\n')
        (self.state / 'monitor_block').touch()
        r = self.run_cec('wake', 'cec0', wake_wait='5', timeout=2)
        self.assertEqual((r.returncode, r.stdout, r.stderr),
                         (0, 'cec0: TV on, input set to 2.0.0.0\n', ''))

    def test_tv_without_cec_nack_exits_0_and_stays_quiet(self):
        # Stand-in exits 0 and prints "Tx, Not Acknowledged", matching real cec-ctl.
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'nack').touch()
        r = self.run_cec('wake', 'cec0')
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, '', ''))
        self.assertFalse(any('--active-source' in c for c in self.calls()))

    def test_watch_handles_late_hpd_and_hotplug(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'pa').write_text('f.f.f.f\n')
        (self.state / 'monitor').write_text(
            'Initial Event: State Change: PA: f.f.f.f, LA mask: 0x0000\n'
            'Event: State Change: PA: 2.0.0.0, LA mask: 0x0010, Conn Info: card 1, connector 49\n'
            'Event: State Change: PA: 2.0.0.0, LA mask: 0x0010\n'
            'Event: State Change: PA: f.f.f.f, LA mask: 0x0000\n'
            'Event: State Change: PA: 3.0.0.0, LA mask: 0x0010\n'
        )
        r = self.run_cec('watch', 'cec0')
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual(lines, [
            'cec0: TV on, input set to 2.0.0.0',
            'cec0: TV on, input set to 3.0.0.0',
        ])
        calls = self.calls()
        self.assertEqual(sum('--image-view-on' in c for c in calls), 2)
        self.assertTrue(any('phys-addr=2.0.0.0' in c for c in calls))
        self.assertTrue(any('phys-addr=3.0.0.0' in c for c in calls))

    def test_other_adapters_untouched(self):
        self.adapter('cec0', 'pulse8-cec')
        self.assertEqual(self.run_cec('watch', 'cec0').returncode, 0)
        self.assertEqual(self.run_cec('wake', 'cec0').returncode, 0)
        self.assertEqual(self.run_cec('suspend').returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_watch_propagates_monitor_failure(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'monitor_fail').touch()
        r = self.run_cec('watch', 'cec0')
        self.assertEqual(r.returncode, 27, r.stderr)

    def test_no_adapter(self):
        r = self.run_cec('suspend')
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, '', ''))
        self.assertEqual(self.run_cec('wake', 'cec0').returncode, 0)
        self.assertEqual(self.run_cec('watch', 'cec0').returncode, 0)

    def test_suspend_sends_standby(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'la').write_text('4\n')
        r = self.run_cec('suspend')
        self.assertEqual(r.returncode, 0)
        self.assertIn('cec0: TV standby', r.stdout)
        self.assertTrue(any('--to 0 --standby' in c for c in self.calls()))

    def test_suspend_nack_does_not_log_standby(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'la').write_text('4\n')
        (self.state / 'nack').touch()
        r = self.run_cec('suspend')
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, '', ''))

    def test_suspend_leaves_tv_on_for_other_source(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'la').write_text('4\n')
        (self.state / 'active').write_text('2.0.0.0')
        self.assertEqual(self.run_cec('suspend').returncode, 0)
        self.assertFalse(any('--standby' in c for c in self.calls()))

    def test_suspend_is_bounded(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'la').write_text('4\n')
        (self.state / 'hang').touch()
        start = time.monotonic()
        self.assertEqual(self.run_cec('suspend').returncode, 0)
        self.assertLess(time.monotonic() - start, 1.5)

    def test_volume_targets_tv_by_default(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'la').write_text('4\n')
        for verb in ('volume-up', 'volume-down', 'mute'):
            r = self.run_cec(verb)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(f'cec0: {verb} (LA 0)', r.stdout)
        calls = self.calls()
        self.assertTrue(any('--to 0 --user-control-pressed ui-cmd=volume-up' in c for c in calls))
        self.assertTrue(any('--to 0 --user-control-pressed ui-cmd=volume-down' in c for c in calls))
        self.assertTrue(any('--to 0 --user-control-pressed ui-cmd=mute' in c for c in calls))
        self.assertEqual(sum('--to 0 --user-control-released' in c for c in calls), 3)

    def test_volume_targets_audio_system_when_active(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'la').write_text('4\n')
        (self.state / 'audio_sys').touch()
        r = self.run_cec('volume-up', 'cec0')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('cec0: volume-up (LA 5)', r.stdout)
        calls = self.calls()
        self.assertTrue(any('--to 5 --user-control-pressed ui-cmd=volume-up' in c for c in calls))
        self.assertTrue(any('--to 5 --user-control-released' in c for c in calls))

    def test_volume_nack_fails(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'la').write_text('4\n')
        (self.state / 'nack').touch()
        r = self.run_cec('volume-up', 'cec0')
        self.assertNotEqual(r.returncode, 0)

    def test_input_standby_and_status(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'la').write_text('4\n')
        (self.state / 'tv_power').write_text('on (0x00)\n')
        r_in = self.run_cec('input')
        self.assertEqual(r_in.returncode, 0, r_in.stderr)
        self.assertIn('cec0: input set to 1.0.0.0', r_in.stdout)
        r_st = self.run_cec('status')
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertIn('PA=1.0.0.0 LA=4 tv_power=on (0x00) audio_la=0', r_st.stdout)
        r_sb = self.run_cec('standby')
        self.assertEqual(r_sb.returncode, 0, r_sb.stderr)
        self.assertIn('cec0: TV standby', r_sb.stdout)

    def test_input_without_sink_fails_before_transmit(self):
        self.adapter('cec0', 'apple-dcp')
        (self.state / 'pa').write_text('f.f.f.f\n')
        r = self.run_cec('input')
        self.assertEqual(r.returncode, 1)
        self.assertIn('no active HDMI sink', r.stderr)
        self.assertFalse(any('--active-source' in c for c in self.calls()))

    def test_mixed_apple_then_usb_selects_builtin(self):
        self.adapter('cec0', 'apple-dcp')
        self.adapter('cec1', 'pulse8-cec')
        (self.state / 'la').write_text('4\n')
        (self.state / 'tv_power').write_text('on (0x00)\n')

        r_st = self.run_cec('status')
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertIn('cec0: PA=1.0.0.0 LA=4 tv_power=on (0x00) audio_la=0', r_st.stdout)

        r_wk = self.run_cec('wake')
        self.assertEqual(r_wk.returncode, 0, r_wk.stderr)
        self.assertIn('cec0: TV on, input set to 1.0.0.0', r_wk.stdout)

        r_in = self.run_cec('input')
        self.assertEqual(r_in.returncode, 0, r_in.stderr)
        self.assertIn('cec0: input set to 1.0.0.0', r_in.stdout)

        r_vol = self.run_cec('volume-up')
        self.assertEqual(r_vol.returncode, 0, r_vol.stderr)
        self.assertIn('cec0: volume-up (LA 0)', r_vol.stdout)

        r_sb = self.run_cec('standby')
        self.assertEqual(r_sb.returncode, 0, r_sb.stderr)
        self.assertIn('cec0: TV standby', r_sb.stdout)

        r_sp = self.run_cec('suspend')
        self.assertEqual(r_sp.returncode, 0, r_sp.stderr)
        self.assertIn('cec0: TV standby', r_sp.stdout)

        for verb in ('status', 'input', 'standby', 'volume-up'):
            r_usb = self.run_cec(verb, 'cec1')
            self.assertEqual(r_usb.returncode, 1)
            self.assertIn('no apple-dcp CEC adapter', r_usb.stderr)

        self.assertFalse(any('cec1' in c for c in self.calls()), self.calls())

    def test_mixed_usb_then_apple_selects_builtin(self):
        self.adapter('cec0', 'pulse8-cec')
        self.adapter('cec1', 'apple-dcp')
        (self.state / 'la').write_text('4\n')
        (self.state / 'tv_power').write_text('on (0x00)\n')

        r_st = self.run_cec('status')
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertIn('cec1: PA=1.0.0.0 LA=4 tv_power=on (0x00) audio_la=0', r_st.stdout)

        r_usb = self.run_cec('status', 'cec0')
        self.assertEqual(r_usb.returncode, 1)
        self.assertIn('no apple-dcp CEC adapter', r_usb.stderr)
        self.assertFalse(any('cec0' in c for c in self.calls()), self.calls())

    def test_multiple_apple_adapters_default_selection(self):
        self.adapter('cec0', 'apple-dcp')
        self.adapter('cec1', 'apple-dcp')
        (self.state / 'la').write_text('4\n')
        (self.state / 'tv_power').write_text('on (0x00)\n')

        r_st = self.run_cec('status')
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        self.assertIn('cec0: PA=1.0.0.0 LA=4 tv_power=on (0x00) audio_la=0', r_st.stdout)


if __name__ == '__main__':
    unittest.main()
