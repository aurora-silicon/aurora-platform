import importlib.machinery
import importlib.util
from pathlib import Path
import socket
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader('power_modes', str(ROOT / 'power/aurora-power-modes'))
spec = importlib.util.spec_from_loader('power_modes', loader)
pm = importlib.util.module_from_spec(spec)
loader.exec_module(pm)


class Legs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.rt = self.base / 'rt'
        self.rt.write_text('1024\n')
        self.aspm = self.base / 'aspm'
        self.aspm.write_text('[default] performance powersave powersupersave\n')
        self.eas = self.base / 'eas'
        self.eas.write_text('0\n')
        self.no_platform = {'_platform_root': str(self.base / 'no-platform'), 'wifi_ps': 'off'}
        self.legs = {
            'rt_floor': (str(self.rt), {'power-saver': '0', 'balanced.battery': '256'}),
            'aspm': (str(self.aspm), {'power-saver': 'powersupersave', 'balanced.battery': 'powersupersave'}),
            'eas': (str(self.eas), {'power-saver': '1', 'balanced.battery': '1'}),
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_choice_list_baseline(self):
        self.assertEqual(pm.current_value(str(self.aspm)), 'default')

    def test_power_saver_then_back(self):
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            self.assertTrue(leg.start())
        for leg in legs:
            leg.apply('power-saver')
        self.assertEqual(self.rt.read_text(), '0')
        self.assertEqual(self.aspm.read_text(), 'powersupersave')
        self.assertEqual(self.eas.read_text(), '1')
        for leg in legs:
            leg.apply('balanced')
        self.assertEqual(self.rt.read_text(), '1024')
        self.assertEqual(self.aspm.read_text(), 'default')
        self.assertEqual(self.eas.read_text(), '0')

    def test_balanced_battery_and_adapter(self):
        legs = pm.legs_from_config(self.no_platform, self.legs)
        self.assertTrue(any(leg.uses_source for leg in legs))
        for leg in legs:
            self.assertTrue(leg.start())
        # Balanced on AC: all legs stay at boot baseline.
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'adapter'), [])
        self.assertEqual(self.rt.read_text(), '1024\n')
        self.assertEqual(self.aspm.read_text(), '[default] performance powersave powersupersave\n')
        self.assertEqual(self.eas.read_text(), '0\n')
        # Unplug to battery in balanced: RT floor 256, ASPM powersupersave, EAS on.
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'battery'), ['rt_floor', 'aspm', 'eas'])
        self.assertEqual(self.rt.read_text(), '256')
        self.assertEqual(self.aspm.read_text(), 'powersupersave')
        self.assertEqual(self.eas.read_text(), '1')
        # Plug back in: all legs restore to boot baseline.
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'adapter'), ['rt_floor', 'aspm', 'eas'])
        self.assertEqual(self.rt.read_text(), '1024')
        self.assertEqual(self.aspm.read_text(), 'default')
        self.assertEqual(self.eas.read_text(), '0')
        # Desktop (no battery, source=None) in balanced: no writes needed.
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, None), [])

    def test_rt_floor_never_raises_lower_baseline(self):
        self.rt.write_text('0\n')
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'battery'), ['aspm', 'eas'])
        self.assertEqual(self.rt.read_text(), '0\n')
        # Explicit admin override in power-modes.conf is still honored.
        conf = dict(self.no_platform, aspm='off', eas='off', **{'rt_floor.performance': '512'})
        legs = pm.legs_from_config(conf, self.legs)
        legs[0].start()
        self.assertTrue(legs[0].apply('performance', 'adapter'))
        self.assertEqual(self.rt.read_text(), '512')

    def test_untouched_outside_power_saver(self):
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            leg.start()
            self.assertFalse(leg.apply('performance'))  # baseline already in place: no write needed
        self.assertEqual(self.rt.read_text(), '1024\n')
        self.assertEqual(self.eas.read_text(), '0\n')

    def test_end_restores(self):
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            leg.start()
            leg.apply('power-saver')
            leg.end()
        self.assertEqual(self.rt.read_text(), '1024')
        self.assertEqual(self.eas.read_text(), '0')

    def test_restart_after_crash_keeps_the_boot_baseline(self):
        saved = self.base / 'run' / 'baselines.json'
        legs = pm.legs_from_config(self.no_platform, self.legs)
        first = pm.load_baselines(str(saved))
        self.assertEqual(first, {})
        for leg in legs:
            leg.start(first.get(leg.path))
        pm.save_baselines(legs, str(saved), saved=first)
        for leg in legs:
            leg.apply('power-saver')
        # Simulate a restart while eas reads empty (e.g. non-schedutil governor):
        # its saved boot baseline must survive into baselines.json.
        self.eas.write_text('')
        legs = pm.legs_from_config(self.no_platform, self.legs)
        found = pm.load_baselines(str(saved))
        started = [leg for leg in legs if leg.start(found.get(leg.path))]
        self.assertEqual([leg.name for leg in started], ['rt_floor', 'aspm'])
        pm.save_baselines(started, str(saved), saved=found)
        # Next restart sees eas back (still holding power-saver's '1') and keeps baseline '0'.
        self.eas.write_text('1\n')
        legs = pm.legs_from_config(self.no_platform, self.legs)
        found = pm.load_baselines(str(saved))
        for leg in legs:
            self.assertTrue(leg.start(found.get(leg.path)))
        self.assertEqual({leg.name: leg.baseline for leg in legs},
                         {'rt_floor': '1024', 'aspm': 'default', 'eas': '0'})
        for leg in legs:
            leg.apply('balanced')
        self.assertEqual(self.rt.read_text(), '1024')
        self.assertEqual(self.aspm.read_text(), 'default')
        self.assertEqual(self.eas.read_text(), '0')

    def test_without_saved_baselines_the_files_are_read(self):
        self.assertEqual(pm.load_baselines(str(self.base / 'missing.json')), {})
        bad = self.base / 'bad.json'
        bad.write_text('[1, 2]')
        self.assertEqual(pm.load_baselines(str(bad)), {})
        saved = self.base / 'baselines.json'
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            leg.start()
        pm.save_baselines(legs, str(saved))
        pm.drop_baselines(str(saved))
        self.assertFalse(saved.exists())

    def test_clean_stop_preserves_unrestored_baselines(self):
        saved = self.base / 'run' / 'baselines.json'
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            leg.start()
        pm.save_baselines(legs, str(saved))
        for leg in legs:
            leg.apply('power-saver')
        # Simulate crash, then restart while eas transiently reads empty.
        self.eas.write_text('')
        found = pm.load_baselines(str(saved))
        started = [leg for leg in pm.legs_from_config(self.no_platform, self.legs)
                   if leg.start(found.get(leg.path))]
        unrestored = {k: v for k, v in found.items() if k not in {leg.path for leg in started}}
        pm.save_baselines(started, str(saved), saved=found)
        # Clean stop restores active legs and keeps only the unrestored eas baseline.
        for leg in started:
            leg.end()
        pm.drop_baselines(str(saved), keep=unrestored)
        self.assertEqual(self.rt.read_text(), '1024')
        self.assertEqual(self.aspm.read_text(), 'default')
        self.assertEqual(pm.load_baselines(str(saved)), {str(self.eas): '0'})
        # Next start after eas comes back (still holding '1') keeps boot baseline '0'.
        self.eas.write_text('1\n')
        found = pm.load_baselines(str(saved))
        legs = [leg for leg in pm.legs_from_config(self.no_platform, self.legs)
                if leg.start(found.get(leg.path))]
        self.assertEqual({leg.name: leg.baseline for leg in legs},
                         {'rt_floor': '1024', 'aspm': 'default', 'eas': '0'})
        for leg in legs:
            leg.apply('balanced')
        self.assertEqual(self.eas.read_text(), '0')
        # Final clean stop with all legs active removes the file.
        for leg in legs:
            leg.end()
        unrestored = {k: v for k, v in found.items() if k not in {leg.path for leg in legs}}
        pm.drop_baselines(str(saved), keep=unrestored)
        self.assertFalse(saved.exists())

    def test_config_override_and_off(self):
        conf = dict(self.no_platform, aspm='off', eas='off', **{'rt_floor.balanced': '0'})
        legs = pm.legs_from_config(conf, self.legs)
        self.assertEqual([leg.name for leg in legs], ['rt_floor'])
        self.assertFalse(legs[0].uses_source)
        legs[0].start()
        # Unscoped rt_floor.balanced overrides the built-in balanced.battery default.
        legs[0].apply('balanced', 'battery')
        self.assertEqual(self.rt.read_text(), '0')

    def test_config_source_override(self):
        conf = dict(self.no_platform, aspm='off', eas='off', **{'rt_floor.balanced.battery': '0'})
        legs = pm.legs_from_config(conf, self.legs)
        legs[0].start()
        legs[0].apply('balanced', 'battery')
        self.assertEqual(self.rt.read_text(), '0')
        legs[0].apply('balanced', 'adapter')
        self.assertEqual(self.rt.read_text(), '1024')

    def test_missing_or_empty_path_skipped(self):
        empty = self.base / 'empty'
        empty.write_text('')
        legs = pm.legs_from_config(
            self.no_platform,
            {
                'missing': (str(self.base / 'nope'), {'power-saver': '1'}),
                'empty': (str(empty), {'power-saver': '1'}),
            },
        )
        self.assertFalse(legs[0].start())
        self.assertFalse(legs[1].start())


class Platform(unittest.TestCase):
    def test_follows_profile(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            d = root / 'platform-profile-0'
            d.mkdir()
            (d / 'name').write_text('apple-smc\n')
            (d / 'choices').write_text('low-power balanced performance\n')
            (d / 'profile').write_text('balanced\n')
            legs = pm.legs_from_config({'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'wifi_ps': 'off', '_platform_root': str(root)})
            self.assertEqual([leg.name for leg in legs], ['platform:apple-smc'])
            leg = legs[0]
            leg.start()
            self.assertTrue(leg.apply('performance'))
            self.assertEqual((d / 'profile').read_text(), 'performance')
            leg.apply('power-saver')
            self.assertEqual((d / 'profile').read_text(), 'low-power')
            leg.end()
            self.assertEqual((d / 'profile').read_text(), 'balanced')

    def test_missing_choice_keeps_baseline(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / 'p0'
            d.mkdir()
            (d / 'name').write_text('x\n')
            (d / 'choices').write_text('balanced performance\n')
            (d / 'profile').write_text('performance\n')
            leg = pm.platform_legs(t)[0]
            leg.start()
            self.assertFalse(leg.apply('power-saver'))
            self.assertTrue(leg.apply('balanced'))

    def test_shipped_config_keeps_the_defaults(self):
        self.assertEqual(pm.load_config(str(ROOT / 'power/power-modes.conf')), {})

    def test_off(self):
        self.assertEqual(pm.legs_from_config({'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off', 'wifi_ps': 'off'}), [])

    def test_budget_handlers_are_left_to_aurora_power_budget(self):
        with tempfile.TemporaryDirectory() as t:
            for dev, name in (('platform-profile-0', 'apple-clpc'), ('platform-profile-1', 'apple-smc')):
                d = Path(t) / dev
                d.mkdir()
                (d / 'name').write_text(name + '\n')
                (d / 'choices').write_text('low-power balanced performance\n')
                (d / 'profile').write_text('low-power\n')
            legs = pm.legs_from_config({'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'wifi_ps': 'off', '_platform_root': t})
            self.assertEqual([leg.name for leg in legs], ['platform:apple-smc'])

    def test_profile_daemon_that_drives_the_class_owns_it(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / 'platform-profile-0'
            d.mkdir()
            (d / 'name').write_text('apple-smc\n')
            (d / 'choices').write_text('low-power balanced performance\n')
            (d / 'profile').write_text('balanced\n')
            rt = Path(t) / 'rt'
            rt.write_text('1024\n')
            legs = pm.legs_from_config({'aspm': 'off', 'wifi_ps': 'off', '_platform_root': t},
                                       legs={'rt_floor': (str(rt), {'power-saver': '0'})})
            for leg in legs:
                leg.start()
            # tuned-ppd: this daemon writes the handler.
            self.assertEqual(pm.apply_legs(legs, 'power-saver', False), ['rt_floor', 'platform:apple-smc'])
            self.assertEqual((d / 'profile').read_text(), 'low-power')
            # power-profiles-daemon took over and wrote the class itself.
            (d / 'profile').write_text('low-power\n')
            self.assertEqual(pm.apply_legs(legs, 'power-saver', True), [])
            for leg in legs:
                leg.end()
            # Its choice stays at stop; the other legs go back.
            self.assertEqual((d / 'profile').read_text(), 'low-power\n')
            self.assertEqual(rt.read_text(), '1024')

    def test_profiles_property(self):
        tuned = ('{"type":"aa{sv}","data":[{"Profile":{"type":"s","data":"power-saver"},'
                 '"Driver":{"type":"s","data":"tuned"}}]}')
        ppd = ('{"type":"aa{sv}","data":[{"Profile":{"type":"s","data":"power-saver"},'
               '"Driver":{"type":"s","data":"multiple"},"PlatformDriver":{"type":"s","data":"platform_profile"},'
               '"CpuDriver":{"type":"s","data":"intel_pstate"}}]}')
        ppd_old = ('{"type":"aa{sv}","data":[{"Profile":{"type":"s","data":"balanced"},'
                   '"Driver":{"type":"s","data":"platform_profile"}}]}')
        placeholder = ('{"type":"aa{sv}","data":[{"Profile":{"type":"s","data":"balanced"},'
                       '"Driver":{"type":"s","data":"placeholder"}}]}')
        self.assertFalse(pm.profiles_drive_class(tuned))
        self.assertTrue(pm.profiles_drive_class(ppd))
        self.assertTrue(pm.profiles_drive_class(ppd_old))
        self.assertFalse(pm.profiles_drive_class(placeholder))
        for bad in ('', 'not json', '{"data": 3}', '{"data": [1, {"Driver": "x"}]}'):
            self.assertFalse(pm.profiles_drive_class(bad))


class Source(unittest.TestCase):
    def supply(self, root, name, kind, **attrs):
        d = root / name
        d.mkdir()
        (d / 'type').write_text(kind + '\n')
        for k, v in attrs.items():
            (d / k).write_text(v + '\n')

    def test_sources(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            self.assertIsNone(pm.power_source(str(root)))
            self.supply(root, 'hid-mouse', 'Battery', scope='Device')
            self.assertIsNone(pm.power_source(str(root)))
            self.supply(root, 'macsmc-battery', 'Battery')
            self.supply(root, 'macsmc-ac', 'Mains', online='0')
            self.assertEqual(pm.power_source(str(root)), 'battery')
            (root / 'macsmc-ac' / 'online').write_text('1\n')
            self.assertEqual(pm.power_source(str(root)), 'adapter')


class SourceEvents(unittest.TestCase):
    AC = (b'change@/devices/platform/soc/23e400000.smc/macsmc-power/power_supply/macsmc-ac\0'
          b'ACTION=change\0DEVPATH=/devices/platform/soc/23e400000.smc/macsmc-power/power_supply/macsmc-ac\0'
          b'SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=macsmc-ac\0POWER_SUPPLY_TYPE=Mains\0'
          b'POWER_SUPPLY_ONLINE=0\0SEQNUM=4242\0')
    USB = (b'add@/devices/platform/usb-drd1/xhci-hcd.1.auto/usb3/3-1\0ACTION=add\0'
           b'DEVPATH=/devices/platform/usb-drd1/xhci-hcd.1.auto/usb3/3-1\0SUBSYSTEM=usb\0SEQNUM=4243\0')

    def test_only_power_supply_events_count(self):
        self.assertTrue(pm.is_power_supply_event(self.AC))
        self.assertFalse(pm.is_power_supply_event(self.USB))
        self.assertFalse(pm.is_power_supply_event(b'change@/x\0SUBSYSTEM=power_supply_x\0'))

    def test_drain_reads_every_queued_event(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with a, b:
            b.setblocking(False)
            self.assertFalse(pm.drain_power_supply_events(b))
            a.send(self.USB)
            self.assertFalse(pm.drain_power_supply_events(b))
            a.send(self.USB)
            a.send(self.AC)
            a.send(self.USB)
            self.assertTrue(pm.drain_power_supply_events(b))
            self.assertFalse(pm.drain_power_supply_events(b))

    def test_the_kernel_uevent_socket_opens_unprivileged(self):
        sock = pm.uevents()
        self.assertIsNotNone(sock)
        sock.close()


class Schedule(unittest.TestCase):
    def test_never(self):
        s = pm.Scheduler('never')
        self.assertIsNone(s.update('battery', 'balanced'))

    def test_battery_round_trip(self):
        s = pm.Scheduler('battery')
        self.assertIsNone(s.update('adapter', 'performance'))
        self.assertEqual(s.update('battery', 'performance'), 'power-saver')
        self.assertIsNone(s.update('battery', 'power-saver'))
        self.assertEqual(s.update('adapter', 'power-saver'), 'performance')

    def test_user_choice_wins(self):
        s = pm.Scheduler('battery')
        s.update('adapter', 'balanced')
        self.assertEqual(s.update('battery', 'balanced'), 'power-saver')
        self.assertIsNone(s.update('battery', 'balanced'))      # the user went back to balanced on battery
        self.assertIsNone(s.update('adapter', 'balanced'))      # nothing to restore

    def test_user_already_in_power_saver(self):
        s = pm.Scheduler('battery')
        s.update('adapter', 'power-saver')
        self.assertIsNone(s.update('battery', 'power-saver'))
        self.assertIsNone(s.update('adapter', 'power-saver'))   # we did not switch, so we do not switch back

    def test_waits_for_profile_daemon(self):
        s = pm.Scheduler('battery')
        self.assertIsNone(s.update('battery', None))
        self.assertEqual(s.update('battery', 'balanced'), 'power-saver')

    def test_always_and_adapter(self):
        self.assertEqual(pm.Scheduler('always').update(None, 'balanced'), 'power-saver')
        self.assertEqual(pm.Scheduler('adapter').update('adapter', 'balanced'), 'power-saver')
        self.assertIsNone(pm.Scheduler('adapter').update('battery', 'balanced'))


class SecondaryClusters(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.cpu_root = self.base / 'cpu'
        for c in range(6, 18):
            d = self.cpu_root / f'cpu{c}'
            d.mkdir(parents=True)
            (d / 'online').write_text('1\n')
        self.param = self.base / 'cluster_power_down'
        self.param.write_text('Y\n')
        self.debugfs = self.base / 'clusters'
        self.debugfs.write_text(
            'global_enabled: 1\n'
            'cluster 1: state=on ready=1 stopped=0 cpus=6-11 ps=0xf seq=0x100\n'
            'cluster 2: state=on ready=1 stopped=0 cpus=12-17 ps=0x2f seq=0x100\n'
        )
        self.base_conf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off', 'wifi_ps': 'off',
            '_cpu_root': str(self.cpu_root),
            '_cluster_param': str(self.param),
            '_clusters_debugfs': str(self.debugfs),
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_cpulist_and_debugfs(self):
        self.assertEqual(pm.parse_cpulist('6-11'), [6, 7, 8, 9, 10, 11])
        self.assertEqual(pm.parse_cpulist('0, 2-4, 7'), [0, 2, 3, 4, 7])
        self.assertEqual(pm.parse_cpulist(''), [])
        with self.assertRaises(ValueError):
            pm.parse_cpulist('5-2')
        parsed = pm.parse_clusters_debugfs(str(self.debugfs))
        self.assertEqual(parsed[1]['cpus'], list(range(6, 12)))
        self.assertTrue(parsed[1]['ready'])
        self.assertFalse(parsed[1]['stopped'])

    def test_off_by_default(self):
        self.assertEqual(pm.legs_from_config(self.base_conf), [])

    def test_opt_in_round_trip_and_source_scoping(self):
        conf = dict(self.base_conf, **{'secondary_clusters.power-saver.battery': 'offline'})
        legs = pm.legs_from_config(conf)
        self.assertEqual([leg.name for leg in legs], ['cluster:1', 'cluster:2'])
        self.assertTrue(all(leg.uses_source for leg in legs))
        for leg in legs:
            self.assertTrue(leg.start())
        # On AC, stays online.
        self.assertEqual(pm.apply_legs(legs, 'power-saver', False, 'adapter'), [])
        # On battery in power-saver, offlines both clusters.
        self.assertEqual(pm.apply_legs(legs, 'power-saver', False, 'battery'), ['cluster:1', 'cluster:2'])
        for c in range(6, 18):
            self.assertEqual((self.cpu_root / f'cpu{c}' / 'online').read_text().strip(), '0')
        # Back to balanced restores all CPUs.
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'battery'), ['cluster:1', 'cluster:2'])
        for c in range(6, 18):
            self.assertEqual((self.cpu_root / f'cpu{c}' / 'online').read_text().strip(), '1')

    def test_gates_on_param_and_debugfs_and_runtime_disable(self):
        conf = dict(self.base_conf, secondary_clusters='on')
        self.param.write_text('N\n')
        legs = pm.legs_from_config(conf)
        for leg in legs:
            self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs(legs, 'power-saver', False), [])
        # Enable param -> offline works.
        self.param.write_text('Y\n')
        self.assertEqual(pm.apply_legs(legs, 'power-saver', False), ['cluster:1', 'cluster:2'])
        # Disable param at runtime -> next apply restores online instead of staying parked.
        self.param.write_text('N\n')
        self.assertEqual(pm.apply_legs(legs, 'power-saver', False), ['cluster:1', 'cluster:2'])
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        # Missing debugfs (e.g. non-T6050 SoC) -> no cluster legs created even when param=Y.
        self.param.write_text('Y\n')
        self.debugfs.unlink()
        self.assertEqual(pm.legs_from_config(conf), [])

    def test_skips_not_ready_faulted_boot_cpu_and_all_offline(self):
        self.debugfs.write_text(
            'cluster 1: state=on ready=0 stopped=0 cpus=6-11\n'
            'cluster 2: state=faulted ready=1 stopped=0 cpus=12-17\n'
        )
        self.assertEqual(pm.legs_from_config(dict(self.base_conf, secondary_clusters='on')), [])
        # Cluster with missing online file (boot CPU) cannot start.
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-11\n')
        (self.cpu_root / 'cpu6' / 'online').unlink()
        legs = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))
        self.assertFalse(legs[0].start())
        # Cluster already completely offline at boot is left untouched.
        (self.cpu_root / 'cpu6' / 'online').write_text('0\n')
        for c in range(7, 12):
            (self.cpu_root / f'cpu{c}' / 'online').write_text('0\n')
        self.assertFalse(legs[0].start())

    def test_partial_offline_failure_rolls_back(self):
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start())
        # Fail when offlining cpu7.
        orig_write = leg._write_online
        def fail_cpu7(cpu, val):
            if cpu == 7 and val == '0':
                raise OSError('busy')
            return orig_write(cpu, val)
        leg._write_online = fail_cpu7
        self.assertFalse(leg.apply('power-saver'))
        self.assertEqual(leg.applied, 'online')
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((self.cpu_root / 'cpu7' / 'online').read_text().strip(), '1')

    def test_crash_restart_preserves_cpu_baselines_and_preoffline_cpu(self):
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        (self.cpu_root / 'cpu8' / 'online').write_text('0\n')
        saved = self.base / 'run' / 'baselines.json'
        conf = dict(self.base_conf, secondary_clusters='on')
        leg = pm.legs_from_config(conf)[0]
        self.assertTrue(leg.start())
        pm.save_baselines([leg], str(saved))
        self.assertTrue(leg.apply('power-saver'))
        # Simulate crash and restart while all three CPUs are 0.
        found = pm.load_baselines(str(saved))
        leg2 = pm.legs_from_config(conf)[0]
        self.assertTrue(leg2.start(found))
        self.assertEqual(leg2.baseline, 'online')
        self.assertEqual(leg2.applied, 'offline')
        leg2.end()
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((self.cpu_root / 'cpu7' / 'online').read_text().strip(), '1')
        self.assertEqual((self.cpu_root / 'cpu8' / 'online').read_text().strip(), '0')

    def test_resume_reconcile_bounces_one_cpu(self):
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start())
        self.assertTrue(leg.apply('power-saver'))
        writes = []
        orig_write = leg._write_online
        def record(cpu, val):
            writes.append((cpu, val))
            return orig_write(cpu, val)
        leg._write_online = record
        # Already off after s2idle -> no bounce.
        self.debugfs.write_text('cluster 1: state=off ready=1 stopped=1 cpus=6-8\n')
        self.assertFalse(leg.reconcile_after_resume())
        self.assertEqual(writes, [])
        # Woken by deep S2R (state=on, stopped=0) -> bounce cpu6 1 -> 0.
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        self.assertTrue(leg.reconcile_after_resume())
        self.assertEqual(writes, [(6, '1'), (6, '0')])
        self.assertEqual(leg.applied, 'offline')
        # If the offline half of the bounce fails, restore whole cluster.
        def fail_off(cpu, val):
            writes.append((cpu, val))
            if cpu == 6 and val == '0':
                raise OSError('busy')
            return orig_write(cpu, val)
        leg._write_online = fail_off
        writes.clear()
        self.assertTrue(leg.reconcile_after_resume())
        self.assertEqual(leg.applied, 'online')
        for c in (6, 7, 8):
            self.assertEqual((self.cpu_root / f'cpu{c}' / 'online').read_text().strip(), '1')

    def test_sleep_event_state_and_prepare_for_sleep(self):
        self.assertIs(pm.sleep_event_state(
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[false]}}\n'
        ), False)
        self.assertIs(pm.sleep_event_state(
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        ), True)
        self.assertIsNone(pm.sleep_event_state(b'not json'))
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start())
        self.assertTrue(leg.apply('power-saver'))
        self.assertTrue(leg.prepare_for_sleep())
        self.assertEqual(leg.applied, 'online')
        for c in (6, 7, 8):
            self.assertEqual((self.cpu_root / f'cpu{c}' / 'online').read_text().strip(), '1')

    def test_partial_offline_at_start_and_rollback_failure_repaired(self):
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        (self.cpu_root / 'cpu6' / 'online').write_text('0\n')
        saved = {str(self.cpu_root / f'cpu{c}' / 'online'): '1' for c in (6, 7, 8)}
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start(saved))
        self.assertIsNone(leg.applied)
        self.assertTrue(leg.apply('balanced'))
        self.assertEqual(leg.applied, 'online')
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        # Rollback failure sets applied=None so next apply retries.
        orig_write = leg._write_online
        fail = {'on': True}
        def fail_offline_and_rollback(cpu, val):
            if fail['on'] and ((cpu == 7 and val == '0') or (cpu == 6 and val == '1')):
                raise OSError('busy')
            return orig_write(cpu, val)
        leg._write_online = fail_offline_and_rollback
        self.assertFalse(leg.apply('power-saver'))
        self.assertIsNone(leg.applied)
        fail['on'] = False
        self.assertTrue(leg.apply('balanced'))
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')

    def test_restore_orphaned_cpus_and_end_failed_baselines(self):
        (self.cpu_root / 'cpu6' / 'online').write_text('0\n')
        unrestored = {
            str(self.cpu_root / 'cpu6' / 'online'): '1',
            str(self.cpu_root / 'cpu99' / 'online'): '1',
            '/proc/sys/kernel/sched_energy_aware': '0',
        }
        rem = pm.restore_orphaned_cpus(unrestored, cpu_root=str(self.cpu_root))
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertNotIn(str(self.cpu_root / 'cpu6' / 'online'), rem)
        self.assertIn(str(self.cpu_root / 'cpu99' / 'online'), rem)
        self.assertIn('/proc/sys/kernel/sched_energy_aware', rem)
        # end() returns failed CPU baselines so stop() keeps them.
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start())
        self.assertTrue(leg.apply('power-saver'))
        orig_write = leg._write_online
        def fail_cpu7_on(cpu, val):
            if cpu == 7 and val == '1':
                raise OSError('busy')
            return orig_write(cpu, val)
        leg._write_online = fail_cpu7_on
        failed = leg.end()
        self.assertEqual(failed, {str(self.cpu_root / 'cpu7' / 'online'): '1'})

    def test_faulted_cluster_stops_retrying(self):
        import errno
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start())
        self.assertTrue(leg.apply('power-saver'))
        # Transition to faulted in debugfs: want() returns None and does not try to online.
        self.debugfs.write_text('cluster 1: state=faulted ready=1 stopped=0 cpus=6-7\n')
        self.assertIsNone(leg.want('power-saver'))
        self.assertFalse(leg.apply('balanced'))
        # EIO during online also marks faulted and stops retries.
        for c in (6, 7):
            (self.cpu_root / f'cpu{c}' / 'online').write_text('1\n')
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        leg2 = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg2.start())
        self.assertTrue(leg2.apply('power-saver'))
        calls = []
        def fail_eio(cpu, val):
            calls.append((cpu, val))
            raise OSError(errno.EIO, 'io error')
        leg2._write_online = fail_eio
        leg2.apply('balanced')
        n = len(calls)
        self.assertGreater(n, 0)
        leg2.apply('balanced')
        self.assertEqual(len(calls), n)


class WifiPowersave(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.net = self.base / 'net'
        self.net.mkdir()
        self.drivers = self.base / 'drivers'
        self.drivers.mkdir()
        self.states = {}
        self.managed = {}
        self.nm_auto = {}
        self.writes = []

    def tearDown(self):
        self.tmp.cleanup()

    def add_iface(self, name, driver, ps='off', managed=True, nm_auto=True):
        drv_dir = self.drivers / driver
        drv_dir.mkdir(exist_ok=True)
        dev_dir = self.net / name / 'device'
        dev_dir.mkdir(parents=True)
        (self.net / name / 'wireless').mkdir()
        (dev_dir / 'driver').symlink_to(drv_dir)
        self.states[name] = ps
        self.managed[name] = managed
        self.nm_auto[name] = nm_auto

    def make_leg(self, extra=None):
        conf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off',
            '_net_root': str(self.net),
            '_wifi_iw_available': True,
            '_wifi_is_managed': lambda iface: self.managed.get(iface, False),
            '_wifi_get_ps': lambda iface: self.states.get(iface),
            '_wifi_set_ps': self._set_ps,
            '_wifi_nm_allows': lambda iface: self.nm_auto.get(iface, True),
        }
        if extra:
            conf.update(extra)
        legs = pm.legs_from_config(conf)
        self.assertEqual([leg.name for leg in legs], ['wifi_ps'])
        return legs[0]

    def _set_ps(self, iface, state):
        self.writes.append((iface, state))
        self.states[iface] = state
        return True

    def test_profile_and_source_matrix(self):
        self.add_iface('wlan0', 'brcmfmac', ps='on')
        self.add_iface('wlan1', 'apple_centauri_t6050', ps='off')
        self.add_iface('wlan2', 'iwlwifi', ps='off')  # non-Apple driver ignored by default
        self.add_iface('awdl0', 'brcmfmac', ps='off')  # AWDL interface ignored
        leg = self.make_leg()
        self.assertTrue(leg.start())
        self.assertTrue(leg.uses_source)
        # Performance (AC or battery): off on managed Apple radios only.
        self.assertEqual(pm.apply_legs([leg], 'performance', False, 'adapter'), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'off')
        self.assertEqual(self.states['wlan1'], 'off')
        self.assertEqual(self.states['wlan2'], 'off')
        self.assertEqual(leg.applied, 'off')
        self.assertEqual(leg.interfaces, ['wlan0', 'wlan1'])
        # Balanced on AC: stays off.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'adapter'), [])
        # Balanced on battery: turns on.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery'), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        self.assertEqual(self.states['wlan1'], 'on')
        self.assertEqual(leg.applied, 'on')
        # Desktop (no battery, source=None) in balanced: off.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, None), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'off')
        # Power saver on AC or desktop: on.
        self.assertEqual(pm.apply_legs([leg], 'power-saver', False, 'adapter'), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        self.assertEqual(self.states['wlan1'], 'on')
        # Performance on battery: off.
        self.assertEqual(pm.apply_legs([leg], 'performance', False, 'battery'), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'off')
        self.assertEqual(self.states['wlan1'], 'off')
        # Clean stop restores each interface to its own boot baseline.
        self.assertEqual(leg.end(), {})
        self.assertEqual(self.states['wlan0'], 'on')
        self.assertEqual(self.states['wlan1'], 'off')

    def test_nm_override_is_respected(self):
        self.add_iface('wlan0', 'apple_centauri', ps='off', nm_auto=False)
        leg = self.make_leg()
        self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs([leg], 'power-saver', False, 'battery'), [])
        self.assertEqual(self.writes, [])
        self.assertEqual(leg.applied, 'override')

    def test_reconcile_after_nm_connect_and_late_hotplug(self):
        leg = self.make_leg()
        # Starts cleanly even before wlan0 probes (e.g. early boot or deep-sleep reprobe).
        self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery'), [])
        self.assertIsNone(leg.applied)
        self.assertEqual(leg.interfaces, [])
        # Interface appears later with NM default ps=off.
        self.add_iface('wlan0', 'apple_centauri_t6050', ps='off')
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery', reconcile_wifi=True), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        self.assertEqual(leg.interfaces, ['wlan0'])
        self.assertTrue(leg.consume_baselines_dirty())
        self.assertEqual(leg.baselines(), {'wifi_ps:wlan0': 'off'})
        # NetworkManager reconnect flips ps back to off behind our back; reconcile fixes it.
        self.states['wlan0'] = 'off'
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery', reconcile_wifi=True), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')

    def test_config_overrides_and_events(self):
        self.add_iface('wlan0', 'iwlwifi', ps='off')
        leg = self.make_leg({'wifi_ps.drivers': 'all', 'wifi_ps.balanced.adapter': 'on'})
        self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'adapter'), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        # Event parsers for NM activation and net uevents.
        self.assertTrue(pm.nm_device_activated(
            b'{"type":"signal","interface":"org.freedesktop.NetworkManager.Device",'
            b'"member":"StateChanged","payload":{"type":"uuu","data":[100,70,0]}}\n'
        ))
        self.assertFalse(pm.nm_device_activated(
            b'{"type":"signal","interface":"org.freedesktop.NetworkManager.Device",'
            b'"member":"StateChanged","payload":{"type":"uuu","data":[30,20,0]}}\n'
        ))
        self.assertTrue(pm.is_net_event(b'add@/devices/pci/net/wlan0\0ACTION=add\0SUBSYSTEM=net\0'))
        self.assertFalse(pm.is_net_event(b'remove@/devices/pci/net/wlan0\0ACTION=remove\0SUBSYSTEM=net\0'))

    def test_failed_write_retries_and_external_flip_reconciles(self):
        self.add_iface('wlan0', 'brcmfmac', ps='off')
        fail = {'on': True}
        saved_order = []

        def flakey_set(iface, state):
            saved_order.append(('set', iface, state))
            if fail['on']:
                return False
            return self._set_ps(iface, state)

        leg = self.make_leg({'_wifi_set_ps': flakey_set})
        leg._on_baseline = lambda: saved_order.append(('save', dict(leg.baselines())))
        self.assertTrue(leg.start())
        # Failed write clears _last_key and flags _needs_retry so next apply retries without reconcile.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery'), [])
        self.assertTrue(leg._needs_retry)
        self.assertIsNone(leg._last_key)
        fail['on'] = False
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery'), ['wifi_ps'])
        self.assertFalse(leg._needs_retry)
        self.assertEqual(self.states['wlan0'], 'on')
        # External writer (e.g. NM dispatcher) flips state back to off; reconcile restores it.
        self.states['wlan0'] = 'off'
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery', reconcile_wifi=True), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        # Hotplug baseline is saved BEFORE set_ps writes the new state.
        saved_order.clear()
        self.add_iface('wlan1', 'apple_centauri', ps='off')
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery', reconcile_wifi=True), ['wifi_ps'])
        self.assertEqual(saved_order[0][0], 'save')
        self.assertEqual(saved_order[0][1]['wifi_ps:wlan1'], 'off')
        self.assertEqual(saved_order[1], ('set', 'wlan1', 'on'))

    def test_stop_preserves_unreadable_baselines_but_respects_overrides(self):
        for name in ('wlan0', 'wlan1', 'wlan2'):
            self.add_iface(name, 'brcmfmac')
        leg = self.make_leg()
        leg.start()
        leg.apply('power-saver')
        self.nm_auto.update(wlan0=None, wlan1=False)
        self.states['wlan2'] = None
        self.writes.clear()
        self.assertEqual(leg.end(), {'wifi_ps:wlan0': 'off', 'wifi_ps:wlan2': 'off'})
        self.assertEqual(self.writes, [])

    def test_transient_nm_lookup_error_fails_closed_and_retries(self):
        self.add_iface('wlan0', 'brcmfmac', ps='off', nm_auto=None)
        leg = self.make_leg()
        self.assertTrue(leg.start())
        # Transient nmcli timeout (None): do not overwrite, schedule retry.
        self.assertEqual(pm.apply_legs([leg], 'power-saver', False, 'adapter'), [])
        self.assertEqual(self.states['wlan0'], 'off')
        self.assertTrue(leg._needs_retry)
        self.assertIsNone(leg._last_key)
        # Once nmcli recovers and reports default (True), retry succeeds.
        self.nm_auto['wlan0'] = True
        self.assertEqual(pm.apply_legs([leg], 'power-saver', False, 'adapter', reconcile_wifi=True), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        self.assertFalse(leg._needs_retry)


if __name__ == '__main__':
    unittest.main()
