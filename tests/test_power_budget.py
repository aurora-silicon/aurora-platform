import errno
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader('power_budget', str(ROOT / 'power/aurora-power-budget'))
spec = importlib.util.spec_from_loader('power_budget', loader)
pb = importlib.util.module_from_spec(spec)
loader.exec_module(pb)

# Two clusters shaped like a small/large pair; microwatts per CPU per operating point.
E_OPPS = {600000: 26000, 1284000: 88000, 2424000: 351000}
P_OPPS = {660000: 133000, 1704000: 441000, 2400000: 855000, 3204000: 2159000}


def be(value, width):
    return value.to_bytes(width, 'big')


class FakeSystem:
    def __init__(self, base, missing_microwatt=False):
        self.dt = base / 'dt'
        self.sys = base / 'sys'
        for phandle, (table, cpus) in enumerate(((E_OPPS, (0, 1)), (P_OPPS, (2, 3))), start=7):
            node = self.dt / ('opp-table-%d' % phandle)
            node.mkdir(parents=True)
            (node / 'phandle').write_bytes(be(phandle, 4))
            for i, (khz, uw) in enumerate(sorted(table.items())):
                opp = node / ('opp%02d' % i)
                opp.mkdir()
                (opp / 'opp-hz').write_bytes(be(khz * 1000, 8))
                if not missing_microwatt:
                    (opp / 'opp-microwatt').write_bytes(be(uw, 4))
            policy = self.sys / 'cpufreq' / ('policy%d' % cpus[0])
            policy.mkdir(parents=True)
            (policy / 'related_cpus').write_text(' '.join(map(str, cpus)) + '\n')
            (policy / 'cpuinfo_min_freq').write_text('%d\n' % min(table))
            (policy / 'cpuinfo_max_freq').write_text('%d\n' % max(table))
            (policy / 'scaling_max_freq').write_text('%d\n' % max(table))
            (policy / 'scaling_cur_freq').write_text('%d\n' % max(table))
            for cpu in cpus:
                (self.sys / ('cpu%d' % cpu)).mkdir(parents=True, exist_ok=True)
                (self.sys / ('cpu%d' % cpu) / 'cpu_capacity').write_text('%d\n' % (571 if phandle == 7 else 1024))
                of_node = self.sys / ('cpu%d' % cpu) / 'of_node'
                of_node.mkdir(parents=True)
                (of_node / 'operating-points-v2').write_bytes(be(phandle, 4))


class PowerBudgetTests(unittest.TestCase):
    def test_energy_model_comes_from_the_device_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp))
            cl = pb.clusters(str(fake.sys), str(fake.dt))
            self.assertEqual([c.cpus for c in cl], [[0, 1], [2, 3]])
            self.assertEqual(cl[1].opps[-1], (3204000, 2159.0))
            self.assertEqual(cl[0].power(1000000), 88.0)

    def test_no_energy_model_means_no_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp), missing_microwatt=True)
            self.assertIsNone(pb.clusters(str(fake.sys), str(fake.dt)))

    def test_budget_policy_fraction_and_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp))
            cl = pb.clusters(str(fake.sys), str(fake.dt))
            # 0.45 x fmax, interpolated: E 1090.8 MHz between 600 and 1284, P 1441.8 MHz between 660 and 1704.
            e = 26 + (88 - 26) * (1090800 - 600000) / (1284000 - 600000)
            p = 133 + (441 - 133) * (1441800 - 660000) / (1704000 - 660000)
            self.assertAlmostEqual(pb.budget_mw(cl, {}), 2 * e + 2 * p)
            self.assertEqual(pb.budget_mw(cl, {'budget_mw': '1500'}), 1500)
            # Below the table the lowest point's power is used.
            self.assertEqual(pb.budget_mw(cl, {'fraction': '0.2'}), 2 * 26 + 2 * 133)

    def test_ceiling_holds_only_the_biggest_cores(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp))
            cl = pb.clusters(str(fake.sys), str(fake.dt))
            # 0.64 x 3204 MHz = 2050 MHz: the highest P point at or below it is 1704 MHz.
            self.assertEqual(pb.ceilings(cl, {}), [2424000, 1704000])
            self.assertEqual(pb.ceilings(cl, {'ceiling': '1'}), [2424000, 3204000])

    def test_budget_goes_to_the_cheapest_capacity_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp))
            e, p = pb.clusters(str(fake.sys), str(fake.dt))
            self.assertEqual((e.capacity, p.capacity), (571, 1024))
            # Both clusters fully busy: the E cluster keeps its top point, P gives way.
            self.assertEqual(pb.allocate(2 * 351 + 2 * 441, [(e, 2, e.fmax), (p, 2, p.fmax)]), [2424000, 1704000])
            # Nothing affordable above the floor: both stay at their lowest point.
            self.assertEqual(pb.allocate(10, [(e, 2, e.fmax), (p, 2, p.fmax)]), [600000, 660000])
            # A cluster is never raised past what it asks for.
            self.assertEqual(pb.allocate(10000, [(e, 2, 1284000), (p, 2, p.fmax)]), [1284000, 3204000])

    def test_an_idle_cluster_keeps_headroom_for_a_burst(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp))
            e, p = pb.clusters(str(fake.sys), str(fake.dt))
            # P busy and over budget; idle E gets what one CPU can afford from the rest.
            self.assertEqual(pb.allocate(2 * 441 + 351, [(e, 0.0, e.fmin), (p, 2, p.fmax)]), [2424000, 1704000])

    def test_config_parser_ignores_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / 'power-budget.conf'
            conf.write_text('# comment\nbudget_mw = 2500  # watts x1000\nnoise\n')
            self.assertEqual(pb.load_config(str(conf)), {'budget_mw': '2500'})


def handler(root, dev='platform-profile-0', name='apple-clpc',
            choices='low-power balanced performance', profile='balanced'):
    d = Path(root) / dev
    d.mkdir(parents=True)
    (d / 'name').write_text(name + '\n')
    (d / 'choices').write_text(choices + '\n')
    (d / 'profile').write_text(profile + '\n')
    return d / 'profile'


def failing_writes(err):
    """open() for the module under test that refuses every write, as a kernel handler can."""
    real = open

    def fake(path, mode='r', *args, **kwargs):
        if 'w' in mode:
            raise OSError(err, os.strerror(err), path)
        return real(path, mode, *args, **kwargs)
    return fake


class CpuWrites:
    """os.open() and os.write() for the module under test: records cap writes, and refuses them on offline clusters."""

    def __init__(self, offline=()):
        self.offline, self.paths, self.written = set(offline), {}, []
        self.open, self.write = os.open, os.write

    def __enter__(self):
        self.patches = [mock.patch.object(pb.os, 'open', self.fake_open),
                        mock.patch.object(pb.os, 'write', self.fake_write)]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *_):
        for p in self.patches:
            p.stop()

    def fake_open(self, path, flags, *args, **kwargs):
        if Path(path).parent.name in self.offline:     # sysfs refuses the write itself: leave the file alone
            flags &= ~os.O_TRUNC
        fd = self.open(path, flags, *args, **kwargs)
        self.paths[fd] = Path(path).parent.name
        return fd

    def fake_write(self, fd, data):
        name = self.paths.get(fd)
        if name in self.offline:
            raise OSError(errno.EBUSY, os.strerror(errno.EBUSY))
        self.written.append((name, data))
        return self.write(fd, data)


def counting_writes(writes):
    real = open

    def fake(path, mode='r', *args, **kwargs):
        if 'w' in mode:
            writes.append(path)
        return real(path, mode, *args, **kwargs)
    return fake


class KernelHandlerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.logged = []
        patcher = mock.patch.object(pb, 'log', self.logged.append)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def test_only_named_handlers_count(self):
        self.assertEqual(pb.KernelHandlers(str(self.root / 'missing')).devices(), [])
        self.assertEqual(pb.KernelHandlers(str(self.root)).devices(), [])
        handler(self.root, 'platform-profile-0', name='thinkpad-acpi')
        self.assertEqual(pb.KernelHandlers(str(self.root)).devices(), [])
        handler(self.root, 'platform-profile-1')
        self.assertEqual(pb.KernelHandlers(str(self.root)).devices(),
                         [('platform-profile-1', 'apple-clpc', ['low-power', 'balanced', 'performance'])])

    def test_names_come_from_the_choices_file(self):
        apple = 'low-power balanced performance'.split()
        self.assertEqual([pb.platform_value(p, apple) for p in ('power-saver', 'balanced', 'performance')],
                         ['low-power', 'balanced', 'performance'])
        # power-profiles-daemon 0.30's fallback for power-saver.
        self.assertEqual(pb.platform_value('power-saver', ['cool', 'quiet', 'balanced']), 'quiet')
        self.assertIsNone(pb.platform_value('power-saver', ['cool', 'balanced']))
        self.assertIsNone(pb.platform_value('power-saver', ['balanced', 'performance']))
        # A Mac without High Power mode: balanced is the handler's fastest.
        self.assertEqual(pb.platform_value('performance', ['low-power', 'balanced']), 'balanced')
        self.assertIsNone(pb.platform_value('performance', ['low-power']))
        self.assertIsNone(pb.platform_value(None, apple))

    def test_each_profile_reaches_the_handler(self):
        profile = handler(self.root)
        kernel = pb.KernelHandlers(str(self.root))
        self.assertEqual(kernel.hand_over('power-saver'), ({'platform-profile-0': 'low-power'}, 'apple-clpc'))
        self.assertEqual(profile.read_text(), 'low-power')
        self.assertEqual(kernel.hand_over('performance'), ({'platform-profile-0': 'performance'}, None))
        self.assertEqual(profile.read_text(), 'performance')
        self.assertEqual(kernel.hand_over('balanced'), ({'platform-profile-0': 'balanced'}, None))
        self.assertEqual(profile.read_text(), 'balanced')

    def test_performance_lifts_the_ceiling_without_high_power_mode(self):
        profile = handler(self.root, choices='low-power balanced')
        kernel = pb.KernelHandlers(str(self.root))
        self.assertEqual(kernel.hand_over('power-saver'), ({'platform-profile-0': 'low-power'}, 'apple-clpc'))
        self.assertEqual(kernel.hand_over('performance'), ({'platform-profile-0': 'balanced'}, None))
        self.assertEqual(profile.read_text(), 'balanced')
        self.assertEqual(self.logged[-1], 'apple-clpc (platform-profile-0): balanced for performance')

    def test_a_handler_that_holds_the_value_is_not_written(self):
        # power-profiles-daemon writes the class before it announces the profile.
        handler(self.root, profile='low-power')
        writes = []
        with mock.patch.object(pb, 'open', counting_writes(writes), create=True):
            state, held = pb.KernelHandlers(str(self.root)).hand_over('power-saver')
        self.assertEqual((state, held, writes), ({'platform-profile-0': 'low-power'}, 'apple-clpc', []))

    def test_unknown_profile_leaves_the_handler_alone(self):
        profile = handler(self.root, profile='performance')
        kernel = pb.KernelHandlers(str(self.root))
        self.assertEqual(kernel.hand_over(None), ({}, None))
        self.assertEqual(kernel.hand_over('custom'), ({}, None))
        self.assertEqual(profile.read_text(), 'performance\n')

    def test_no_class_device_is_a_no_op(self):
        for root in (self.root / 'missing', self.root):
            self.assertEqual(pb.KernelHandlers(str(root)).hand_over('power-saver'), ({}, None))
        # So the CPU budget applies, as without a handler before.
        self.assertTrue(pb.cap_wanted('power-saver', None, True))

    def test_a_refused_write_leaves_power_saver_to_the_budget(self):
        handler(self.root)
        kernel = pb.KernelHandlers(str(self.root))
        with mock.patch.object(pb, 'open', failing_writes(errno.EOPNOTSUPP), create=True):
            self.assertEqual(kernel.hand_over('power-saver'), ({}, None))
            kernel.hand_over('power-saver')
        self.assertEqual(len([m for m in self.logged if 'cannot set low-power' in m]), 1)
        self.assertTrue(pb.cap_wanted('power-saver', None, True))

    def test_a_handler_without_a_power_saver_choice_does_not_hold_it(self):
        profile = handler(self.root, choices='balanced performance')
        state, held = pb.KernelHandlers(str(self.root)).hand_over('power-saver')
        self.assertEqual((state, held), ({'platform-profile-0': 'balanced'}, None))
        self.assertEqual(profile.read_text(), 'balanced\n')
        self.assertTrue(any('offers nothing for power-saver' in m for m in self.logged))

    def test_each_change_is_logged_once(self):
        handler(self.root)
        kernel = pb.KernelHandlers(str(self.root))
        for p in ('power-saver', 'power-saver', 'balanced', 'balanced', 'power-saver'):
            kernel.hand_over(p)
        self.assertEqual(self.logged, ['apple-clpc (platform-profile-0): low-power for power-saver',
                                       'apple-clpc (platform-profile-0): balanced for balanced',
                                       'apple-clpc (platform-profile-0): low-power for power-saver'])

    def test_stop_puts_balanced_back_where_this_daemon_set_the_handler(self):
        # tuned-ppd: this daemon is the class's only writer.
        profile = handler(self.root)
        kernel = pb.KernelHandlers(str(self.root))
        kernel.hand_over('power-saver')
        kernel.hand_over('power-saver')     # still ours on a repeat
        kernel.release()
        self.assertEqual(profile.read_text(), 'balanced')
        self.assertIn('apple-clpc (platform-profile-0): back to balanced at stop', self.logged)

    def test_stop_leaves_a_value_this_daemon_did_not_write(self):
        # power-profiles-daemon set it before announcing the profile.
        profile = handler(self.root, profile='low-power')
        kernel = pb.KernelHandlers(str(self.root))
        kernel.hand_over('power-saver')
        writes = []
        with mock.patch.object(pb, 'open', counting_writes(writes), create=True):
            kernel.release()
        self.assertEqual((profile.read_text(), writes), ('low-power\n', []))

    def test_stop_leaves_a_handler_someone_changed_since(self):
        profile = handler(self.root)
        kernel = pb.KernelHandlers(str(self.root))
        kernel.hand_over('power-saver')
        profile.write_text('performance\n')
        kernel.release()
        self.assertEqual(profile.read_text(), 'performance\n')

    def test_stop_after_balanced_writes_nothing(self):
        profile = handler(self.root, profile='performance')
        kernel = pb.KernelHandlers(str(self.root))
        kernel.hand_over('balanced')
        writes = []
        with mock.patch.object(pb, 'open', counting_writes(writes), create=True):
            kernel.release()
        self.assertEqual((profile.read_text(), writes), ('balanced', []))

    def test_who_caps(self):
        self.assertTrue(pb.cap_wanted('power-saver', None, True))
        self.assertFalse(pb.cap_wanted('power-saver', 'apple-clpc', True))
        self.assertFalse(pb.cap_wanted('power-saver', None, False))
        self.assertFalse(pb.cap_wanted('balanced', None, True))
        self.assertFalse(pb.cap_wanted(None, None, True))

    def test_idle_status(self):
        self.assertEqual(pb.idle_status('power-saver', 1234.4, {'platform-profile-0': 'low-power'}, 'apple-clpc'),
                         {'profile': 'power-saver', 'capping': False, 'budget_mw': 1234,
                          'kernel_profiles': {'platform-profile-0': 'low-power'},
                          'reason': 'kernel apple-clpc holds power-saver'})
        self.assertEqual(pb.idle_status('balanced', None, {}, None),
                         {'profile': 'balanced', 'capping': False, 'reason': 'no energy model'})

    def test_idle_status_gives_no_energy_model_reason_where_headroom_runs(self):
        for state, capping in (('idle', False), ('watching', False), ('capping', True)):
            self.assertEqual(pb.idle_status('balanced', None, {}, None, {'state': state}),
                             {'profile': 'balanced', 'capping': capping, 'gpu_headroom': {'state': state}})


class Done(Exception):
    pass


class MainLoopTests(unittest.TestCase):
    """main() against a fake class device, fake clusters and a fake busctl monitor."""

    def run_main(self, profiles, with_handler=True, with_model=True, refuse=None, headroom=None, script=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base, missing_microwatt=not with_model)
        classes = base / 'class'
        classes.mkdir()
        profile = handler(classes) if with_handler else None
        seen, logged, status = [], [], []
        self.signals, self.at_exit = {}, []
        queue = list(profiles)
        r, w = os.pipe()
        # One busctl line per profile read after the first, and one more that ends the run.
        os.write(w, b'{}\n' * len(queue))
        os.close(w)
        mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), wait=lambda: None)
        self.addCleanup(mon.stdout.close)

        def active_profile():
            if not queue:
                raise Done()
            p = queue.pop(0)
            if profile is not None:
                seen.append(profile.read_text().strip())
            return p

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        self.budget = pb.budget_mw(real_clusters(str(fake.sys), str(fake.dt)), {}) if with_model else None
        patches = [
            mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))),
            mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))),
            mock.patch.object(pb, 'load_config', dict),
            mock.patch.object(pb, 'gpu_headroom', lambda conf: headroom),
            mock.patch.object(pb.atexit, 'register', self.at_exit.append),
            mock.patch.object(pb, 'active_profile', active_profile),
            mock.patch.object(pb, 'monitor', lambda: mon),
            mock.patch.object(pb, 'log', logged.append),
            mock.patch.object(pb, 'write_status', status.append),
            mock.patch.object(pb.signal, 'signal', self.signals.__setitem__),
            mock.patch.object(pb.signal, 'pause', mock.Mock(side_effect=Done)),
        ]
        if script is not None:
            steps = iter(script)

            def fake_select(fds, *_):
                # A callable runs before a timeout; None is a D-Bus line.
                action = next(steps, None)
                if action is None:
                    return fds, [], []
                action()
                return [], [], []
            patches.append(mock.patch.object(pb.select, 'select', fake_select))
        if refuse:
            patches.append(mock.patch.object(pb, 'open', failing_writes(refuse), create=True))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        with self.assertRaises(Done):
            pb.main()
        if profile is not None:
            seen.append(profile.read_text().strip())
        self.profile = profile
        return seen, logged, status

    def test_tuned_ppd_profiles_reach_the_handler_and_the_kernel_owns_power_saver(self):
        # seen: the handler's profile before each profile read, and at the end.
        seen, logged, status = self.run_main(['balanced', 'power-saver', 'performance', 'balanced'])
        self.assertEqual(seen, ['balanced', 'balanced', 'low-power', 'performance', 'balanced'])
        self.assertFalse(any('CPU budget' in m and 'active' in m for m in logged))
        self.assertIn({'profile': 'power-saver', 'capping': False, 'budget_mw': mock.ANY,
                       'kernel_profiles': {'platform-profile-0': 'low-power'},
                       'reason': 'kernel apple-clpc holds power-saver'}, status)

    def test_sigterm_in_power_saver_puts_the_handler_back_to_balanced(self):
        seen, _, status = self.run_main(['balanced', 'power-saver'])
        self.assertEqual(seen[-1], 'low-power')
        with self.assertRaises(SystemExit):
            self.signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)
        self.assertEqual(self.profile.read_text().strip(), 'balanced')
        self.assertEqual(status[-1], {'profile': None, 'capping': False})

    def test_a_handler_that_refuses_leaves_the_budget_capping(self):
        seen, logged, _ = self.run_main(['balanced', 'power-saver', 'balanced'], refuse=errno.EOPNOTSUPP)
        self.assertEqual(seen, ['balanced'] * 4)
        self.assertEqual([m for m in logged if m.startswith(('power-saver:', 'profile '))],
                         ['power-saver: CPU budget %.0f mW active' % self.budget, 'profile balanced: CPU caps released'])

    def test_without_a_handler_the_budget_is_unchanged(self):
        _, logged, _ = self.run_main(['power-saver', 'balanced'], with_handler=False)
        self.assertEqual([m for m in logged if m.startswith(('power-saver:', 'profile ', 'kernel '))],
                         ['power-saver: CPU budget %.0f mW active' % self.budget, 'profile balanced: CPU caps released'])

    def test_a_handler_without_an_energy_model_still_gets_the_profile(self):
        seen, logged, _ = self.run_main(['power-saver', 'balanced'], with_model=False)
        self.assertEqual(seen, ['balanced', 'low-power', 'balanced'])
        self.assertIn("no device tree energy model for every CPU cluster: power-saver has only the kernel's budget",
                      logged)

    def test_no_handler_and_no_energy_model_idles_as_before(self):
        _, logged, status = self.run_main(['power-saver'], with_handler=False, with_model=False)
        self.assertEqual(status, [{'profile': None, 'capping': False, 'reason': 'no energy model'}])

    def test_headroom_caps_in_balanced_and_leaves_before_power_saver(self):
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M4_LAYOUT)
            headroom = mac.headroom()
            mac.die(86)
            at_switch = []
            # Three saturated samples in balanced, then the switch to power-saver.
            script = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 12)] * 2
            script += [lambda: at_switch.append(mac.caps()), None]
            _, _, status = self.run_main(['balanced', 'power-saver'], with_handler=False, headroom=headroom,
                                         script=script)
            self.assertEqual(at_switch, [{'policy0': pb.UNBOUNDED, 'policy4': 4104000}])
            capping = [s for s in status if s.get('gpu_headroom', {}).get('state') == 'capping']
            self.assertTrue(capping and all(s['capping'] and s['profile'] == 'balanced' for s in capping))
            json.dumps(capping)
            self.assertEqual(mac.caps(), {'policy0': pb.UNBOUNDED, 'policy4': pb.UNBOUNDED})

    def test_headroom_never_runs_in_power_saver(self):
        for with_handler in (True, False):
            headroom = mock.Mock(spec=pb.GpuHeadroom, capping=False)
            ticks = [lambda: None] * (0 if with_handler else 4)
            _, _, status = self.run_main(['power-saver'], with_handler=with_handler, headroom=headroom, script=ticks)
            headroom.begin.assert_not_called()
            headroom.step.assert_not_called()
            self.assertFalse(any('gpu_headroom' in s for s in status))
            self.doCleanups()

    def test_headroom_runs_without_an_energy_model_or_a_handler(self):
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M5_LAYOUT)
            mac.die(86)
            script = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 11)] * 3
            _, _, status = self.run_main(['performance'], with_handler=False, with_model=False,
                                         headroom=mac.headroom(), script=script)
            self.assertEqual(status[-1]['gpu_headroom']['caps_khz'], {'policy12': 4236000})
            self.assertEqual(status[-1]['profile'], 'performance')
            self.assertFalse(any('reason' in s for s in status))

    def test_switching_between_balanced_and_performance_starts_over(self):
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M5_LAYOUT)
            headroom = mac.headroom()
            mac.die(86)
            seen = []

            def look():
                seen.append((mac.caps()['policy12'], headroom.peak))
            dip = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 12)] * 2
            # A D-Bus line that changes nothing keeps the caps.  After the switch the
            # lower state is the highest one performance has seen: no pressure there.
            script = dip + [look, None, look, None] + [lambda: None] * 6 + [look, None]
            _, _, status = self.run_main(['balanced', 'balanced', 'performance'], with_handler=False,
                                         headroom=headroom, script=script)
            self.assertEqual(seen[0], (4428000, 13))
            self.assertEqual(seen[1], (4236000, 13))
            self.assertEqual(seen[2], (pb.UNBOUNDED, 12))
            first = next(s for s in status if s['profile'] == 'performance')
            self.assertEqual((first['capping'], first['gpu_headroom']), (False, {'state': 'idle'}))

    def test_a_refused_release_is_retried_after_leaving_the_profile(self):
        # The kernel handler owns power-saver, so nothing else would touch the cap.
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M5_LAYOUT)
            mac.headroom()
            mac.die(86)
            seen = []

            def look():
                seen.append(mac.caps()['policy12'])
            with CpuWrites() as cpu:
                script = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 12)] * 2
                script += [lambda: cpu.offline.add('policy12'), None, look, cpu.offline.clear, look]
                _, _, status = self.run_main(['balanced', 'power-saver'], headroom=mac.control, script=script)
            self.assertEqual(seen, [4428000, pb.UNBOUNDED])
            states = [(s['capping'], s.get('gpu_headroom')) for s in status if s['profile'] == 'power-saver']
            self.assertEqual(states, [(True, {'state': 'capping', 'caps_khz': {'policy12': 4428000}}), (False, None)])

    def test_a_refused_budget_release_is_retried(self):
        real, made = pb.clusters, []

        def clusters(*args):
            made.extend(real(*args))
            return made
        patcher = mock.patch.object(pb, 'clusters', clusters)
        patcher.start()
        self.addCleanup(patcher.stop)
        with CpuWrites() as cpu:
            script = [lambda: None, lambda: cpu.offline.add('policy2'), None, lambda: None, cpu.offline.clear]
            _, _, status = self.run_main(['power-saver', 'balanced'], with_handler=False, script=script)
        self.assertEqual({c.written for c in made}, {None})
        self.assertEqual([s['capping'] for s in status if s['profile'] == 'balanced'], [True, False])
        self.assertEqual(cpu.written[-1], ('policy2', b'%d' % pb.UNBOUNDED))

    def test_stop_and_failure_drop_the_headroom_caps(self):
        def by_signal():
            with self.assertRaises(SystemExit):
                self.signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)

        def by_failure():
            for f in self.at_exit:
                f()

        for leave in (by_signal, by_failure):
            with tempfile.TemporaryDirectory() as tmp:
                mac = HeadroomMac(Path(tmp), M5_LAYOUT)
                mac.die(86)
                script = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 12)] * 2
                self.run_main(['balanced'], headroom=mac.headroom(), script=script)
                self.assertEqual(mac.caps()['policy12'], 4428000)
                leave()
                self.assertEqual(mac.caps()['policy12'], pb.UNBOUNDED)
            self.doCleanups()

    def test_profile_wait_stays_blocking_without_headroom(self):
        timeouts = []

        def fake_select(fds, _w, _x, timeout):
            timeouts.append(timeout)
            return fds, [], []
        with mock.patch.object(pb.select, 'select', fake_select):
            self.run_main(['balanced', 'performance'])
        self.assertEqual(set(timeouts), {None})


# cpu, count, capacity, operating points (kHz), microwatts per CPU at each point.
M4_LAYOUT = (
    (0, 4, 700, (1020000, 2592000), (60000, 600000)),
    (4, 4, 1024, (1260000, 3624000, 3744000, 3900000, 4104000, 4296000, 4512000),
     (200000, 3000000, 3300000, 3700000, 4300000, 5000000, 6000000)),
)
M5_M_POINTS = (300000, 1992000, 3240000, 3696000, 4044000, 4284000, 4380000)
M5_LAYOUT = (    # no energy model
    (0, 6, 900, M5_M_POINTS, None),
    (6, 6, 900, M5_M_POINTS, None),
    (12, 6, 1024, (300000, 1980000, 3180000, 3648000, 3828000, 3984000, 4236000, 4428000, 4512000, 4608000), None),
)


class HeadroomMac:
    """A Mac's cpufreq, device tree, GPU statistics, power supplies and die sensor as files."""

    def __init__(self, base, layout, battery=True, die='zone'):
        self.base, self.now = base, 0.0
        for name in ('sys', 'dt', 'drm/card1/device', 'drm/card1-eDP-1', 'supply', 'thermal', 'hwmon'):
            (base / name).mkdir(parents=True)
        self.stats = base / 'drm/card1/device/agx_stats'
        self.gpu(0, 0)
        self.supply('macsmc-ac', 'Mains')
        if battery:
            self.supply('macsmc-battery', 'Battery')
        self.temp = None
        if die == 'zone':
            self.sensor('thermal/thermal_zone0', 'type', 'cpu-thermal', 'temp')
            self.temp = self.sensor('thermal/thermal_zone1', 'type', 'macsmc_soc_die', 'temp')
        elif die == 'hwmon':
            self.temp = self.sensor('hwmon/hwmon3', 'name', 'macsmc_soc_die', 'temp1_input')
        for phandle, (first, count, capacity, points, uw) in enumerate(layout, start=1):
            policy = self.policy(first)
            policy.mkdir(parents=True)
            cpus = range(first, first + count)
            for name, value in (('related_cpus', ' '.join(map(str, cpus))), ('cpuinfo_min_freq', points[0]),
                                ('cpuinfo_max_freq', points[-1]), ('scaling_max_freq', pb.UNBOUNDED),
                                ('scaling_available_frequencies', ' '.join(map(str, points)) + ' ')):
                (policy / name).write_text('%s\n' % value)
            for cpu in cpus:
                node = base / 'sys' / ('cpu%d' % cpu) / 'of_node'
                node.mkdir(parents=True)
                (node.parent / 'cpu_capacity').write_text('%d\n' % capacity)
                (node / 'operating-points-v2').write_bytes(be(phandle, 4))
            table = base / 'dt' / ('opp-table-%d' % phandle)
            table.mkdir()
            (table / 'phandle').write_bytes(be(phandle, 4))
            for i, khz in enumerate(points):
                opp = table / ('opp%02d' % i)
                opp.mkdir()
                (opp / 'opp-hz').write_bytes(be(khz * 1000, 8))
                if uw:
                    (opp / 'opp-microwatt').write_bytes(be(uw[i], 4))

    def policy(self, cpu):
        return self.base / 'sys/cpufreq' / ('policy%d' % cpu)

    def supply(self, name, kind, scope=None):
        d = self.base / 'supply' / name
        d.mkdir()
        (d / 'type').write_text(kind + '\n')
        if scope:
            (d / 'scope').write_text(scope + '\n')

    def sensor(self, where, key, name, value):
        d = self.base / where
        d.mkdir()
        (d / key).write_text(name + '\n')
        (d / value).write_text('60000\n')
        return d / value

    def gpu(self, util, pstate, busy_ns=None):
        """None is a value the driver does not have at the moment."""
        text = 'utilisation_status %s\nutil_device_percent %s\n' % (
            ('stale', 'unsupported') if util is None else ('valid', util))
        text += 'pstate_status %s\npstate %s\n' % (('stale', 'stale') if pstate is None else ('valid', pstate))
        text += 'busy_ns %s\n' % ('unsupported' if busy_ns is None else busy_ns)
        self.stats.write_text(text)

    def die(self, celsius):
        self.temp.write_text('%d\n' % (celsius * 1000))

    def headroom(self, **conf):
        b = self.base
        with mock.patch.object(pb, 'log'):
            self.control = pb.gpu_headroom(conf, str(b / 'sys'), str(b / 'dt'), str(b / 'drm'), str(b / 'supply'),
                                           str(b / 'thermal'), str(b / 'hwmon'))
        return self.control

    def run(self, n, util=96, pstate=13, die=None):
        """n samples at the control's own pace."""
        self.gpu(util, pstate)
        if die is not None:
            self.die(die)
        with mock.patch.object(pb, 'log'):
            for _ in range(n):
                self.now += self.control.period
                self.control.step(self.now)

    def caps(self):
        return {p.name: int((p / 'scaling_max_freq').read_text()) for p in (self.base / 'sys/cpufreq').iterdir()}


class HeadroomTests(unittest.TestCase):
    def mac(self, layout=M5_LAYOUT, **kwargs):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return HeadroomMac(Path(tmp.name), layout, **kwargs)

    def started(self, layout=M5_LAYOUT, conf=None, **kwargs):
        mac = self.mac(layout, **kwargs)
        self.assertIsNotNone(mac.headroom(**(conf or {})))
        return mac

    def assertCaps(self, mac, **caps):
        self.assertEqual({k: v for k, v in mac.caps().items() if v != pb.UNBOUNDED}, caps)

    def test_only_a_laptop_with_gpu_statistics(self):
        self.assertIsNotNone(self.mac().headroom())
        desktop = self.mac(battery=False)
        self.assertIsNone(desktop.headroom())
        # A wireless mouse's battery does not make a laptop.
        desktop.supply('hid-00:11:22:33:44:55-battery', 'Battery', scope='Device')
        self.assertIsNone(desktop.headroom())
        self.assertIsNotNone(desktop.headroom(gpu_headroom='on'))
        no_gpu = self.mac()
        no_gpu.stats.unlink()
        self.assertIsNone(no_gpu.headroom(gpu_headroom='on'))

    def test_config_off(self):
        self.assertIsNone(self.mac().headroom(gpu_headroom='off'))

    def test_the_hungriest_clusters_give_way(self):
        def names(mac):
            return [p.name for p in mac.headroom().policies]
        self.assertEqual(names(self.mac(M5_LAYOUT)), ['policy12'])
        self.assertEqual(names(self.mac(M4_LAYOUT)), ['policy4'])
        # The energy model outranks capacity and frequency.
        e, p = M4_LAYOUT
        self.assertEqual(names(self.mac((e[:4] + ((60000, 9000000),), p))), ['policy0'])
        # Without capacities the maximum frequency decides.
        self.assertEqual(names(self.mac(tuple((c, n, 1024, f, u) for c, n, _, f, u in M5_LAYOUT))), ['policy12'])
        # Two clusters of the same cores go together.
        self.assertEqual(names(self.mac(M4_LAYOUT + ((8,) + p[1:],))), ['policy4', 'policy8'])

    def test_hot_die_steps_the_top_cluster_down_to_the_floor(self):
        # The floor is the lowest operating point at or above 0.83 of the maximum.
        for layout, top, first, floor in ((M5_LAYOUT, 'policy12', 4512000, 3828000),
                                          (M4_LAYOUT, 'policy4', 4296000, 3900000)):
            for die in ('zone', 'hwmon'):
                mac = self.started(layout, die=die)
                mac.run(1, die=96)
                self.assertCaps(mac)    # one sample is not enough
                mac.run(1, die=96)
                self.assertCaps(mac, **{top: first})
                mac.run(20, die=96)
                self.assertCaps(mac, **{top: floor})

    def test_a_dropped_state_is_enough_without_a_die_sensor(self):
        mac = self.started(die=None)
        mac.run(3, pstate=13)
        self.assertCaps(mac)
        mac.run(1, pstate=12)
        self.assertCaps(mac, policy12=4512000)
        mac.run(20, pstate=11)
        self.assertCaps(mac, policy12=3828000)
        self.assertEqual(mac.control.status(), {
            'state': 'capping', 'gpu_percent': 96, 'pstate': 11, 'peak_pstate': 13, 'die_celsius': None,
            'caps_khz': {'policy12': 3828000}})

    def test_the_peak_state_is_the_one_seen(self):
        # M4 Max: states 1 to 10 over 16 GPU operating points.  State 10 is full speed.
        mac = self.started(M4_LAYOUT)
        mac.run(10, pstate=10, die=70)
        self.assertCaps(mac)
        # Off (0) and a state the driver cannot vouch for are not drops.
        mac.run(3, pstate=0)
        mac.run(3, pstate=None)
        self.assertCaps(mac)

    def test_no_pressure_no_cap(self):
        mac = self.started()
        mac.run(50, die=89)
        self.assertCaps(mac)
        self.assertEqual(mac.control.status()['state'], 'watching')
        # Hot, but the GPU is not the bottleneck.
        mac = self.started()
        mac.run(50, util=80, die=99)
        self.assertCaps(mac)
        self.assertEqual(mac.control.status(), {'state': 'idle'})

    def test_unsaturated_gpu_releases_at_once(self):
        mac = self.started()
        mac.run(20, die=96)
        mac.run(1, util=40, die=96)
        self.assertCaps(mac, policy12=3828000)
        mac.run(1, util=40, die=96)
        self.assertCaps(mac)
        self.assertEqual(mac.control.period, pb.HEADROOM_IDLE_PERIOD)
        # One low sample between loaded ones changes nothing.
        mac.run(20, die=96)
        for _ in range(5):
            mac.run(1, util=40, die=96)
            mac.run(1, die=96)
        self.assertCaps(mac, policy12=3828000)

    def test_lost_statistics_release(self):
        mac = self.started()
        mac.run(20, die=96)
        mac.run(pb.HEADROOM_MISSING_SAMPLES - 1, util=None)
        self.assertCaps(mac, policy12=3828000)
        mac.stats.unlink()
        mac.control.step(mac.now)
        self.assertCaps(mac)

    def test_recovery_is_gradual_and_needs_a_cool_die(self):
        mac = self.started()
        mac.run(20, die=96)
        # Between the release and the trigger temperature the caps hold.
        mac.run(100, die=86)
        self.assertCaps(mac, policy12=3828000)
        # So they do on a warm die while the state is still low.
        mac.run(100, util=80, pstate=12, die=86)
        self.assertCaps(mac, policy12=3828000)
        # 5 s without pressure per operating point.
        mac.run(10, die=80)
        self.assertCaps(mac, policy12=3828000)
        mac.run(1, die=80)
        self.assertCaps(mac, policy12=3984000)
        mac.run(9, die=80)
        self.assertCaps(mac, policy12=3984000)
        mac.run(1, die=80)
        self.assertCaps(mac, policy12=4236000)
        # New pressure takes one back and restarts the wait.
        mac.run(1, pstate=12, die=85)
        self.assertCaps(mac, policy12=3984000)
        mac.run(60, die=80)
        self.assertCaps(mac)
        self.assertEqual(mac.control.status()['state'], 'watching')

    def test_a_dropped_state_on_a_cool_die_is_not_pressure(self):
        mac = self.started()
        mac.run(3, pstate=13, die=60)
        mac.run(50, util=90, pstate=12, die=60)
        self.assertEqual(mac.control.peak, 13)
        self.assertCaps(mac)
        # The same state on a warm die is.
        mac.run(20, util=90, pstate=12, die=84)
        self.assertCaps(mac, policy12=3828000)
        # Caps go once the die is cool, though the state stays below the peak.
        mac.run(100, util=90, pstate=12, die=60)
        self.assertCaps(mac)

    def test_a_refused_release_is_retried(self):
        mac = self.started()
        mac.run(20, die=96)
        policy = mac.control.policies[0]
        with CpuWrites(offline=['policy12']):
            mac.run(2, util=5)
            for _ in range(3):
                self.assertCaps(mac, policy12=3828000)
                self.assertEqual((policy.written, policy.level > 0), (3828000, True))
                self.assertEqual(mac.control.status(), {'state': 'capping', 'caps_khz': {'policy12': 3828000}})
                mac.run(1, util=5)
        mac.run(1, util=5)
        self.assertCaps(mac)
        self.assertEqual((policy.written, policy.level), (None, 0))
        self.assertEqual(mac.control.status(), {'state': 'idle'})

    def test_a_refused_write_is_logged_once(self):
        policy = pb.Policy(str(self.mac().policy(12)))
        with CpuWrites(offline=['policy12']) as cpu, mock.patch.object(pb, 'log') as log:
            for _ in range(3):
                policy.write(3828000)
            self.assertEqual((policy.written, log.call_count), (None, 1))
            cpu.offline.clear()
            policy.write(3828000)
            cpu.offline.add('policy12')
            for _ in range(3):
                policy.end()
            self.assertEqual((policy.written, log.call_count), (3828000, 2))

    def test_a_signal_during_a_write_leaves_no_cap(self):
        # A handler that drops the caps and exits, as SIGTERM's does, at each system call of a write.
        for call in ('open', 'write', 'close'):
            for khz in (3828000, pb.UNBOUNDED):
                for when in ('before', 'after'):
                    mac = self.mac()
                    policy = pb.Policy(str(mac.policy(12)))
                    policy.write(4236000)
                    real, pending = getattr(os, call), [True]

                    def interrupted(*args):
                        if not pending:
                            return real(*args)
                        pending.clear()
                        if when == 'after':
                            real(*args)
                        policy.end()
                        raise SystemExit
                    with self.subTest(call=call, khz=khz, when=when), mock.patch.object(pb.os, call, interrupted):
                        with self.assertRaises(SystemExit):
                            policy.write(khz)
                        self.assertCaps(mac)

    def test_boost_points_are_steps_too(self):
        mac = self.mac(M4_LAYOUT)
        policy = mac.policy(4)
        (policy / 'scaling_available_frequencies').write_text('1260000 3624000 3744000 3900000 4104000 \n')
        (policy / 'scaling_boost_frequencies').write_text('4296000 4512000 \n')
        mac.headroom()
        self.assertEqual(mac.control.policies[0].ladder, [pb.UNBOUNDED, 4296000, 4104000, 3900000])
        mac.run(2, die=96)
        self.assertCaps(mac, policy4=4296000)

    def test_one_kind_of_cluster_is_left_alone(self):
        e, p = M4_LAYOUT
        for layout in ((p,), (p, (8,) + p[1:])):
            self.assertIsNone(self.mac(layout).headroom(gpu_headroom='on'))

    def test_a_lower_limit_in_force(self):
        # The thermal limit is below the first steps: start under it.
        mac = self.started()
        (mac.policy(12) / 'scaling_max_freq').write_text('4236000\n')
        mac.run(2, die=96)
        self.assertCaps(mac, policy12=3984000)
        # At or below the floor there is nothing to add, and nothing to undo.
        mac = self.started()
        (mac.policy(12) / 'scaling_max_freq').write_text('2000000\n')
        mac.run(20, die=96)
        mac.run(5, util=5)
        self.assertEqual(mac.caps()['policy12'], 2000000)

    def test_config_values(self):
        mac = self.started(conf={'gpu_headroom_floor': '0.9', 'gpu_headroom_temp': '80', 'gpu_headroom_hold': '1'})
        self.assertEqual((mac.control.hot, mac.control.cool, mac.control.hold), (80, 74, 1))
        mac.run(20, die=81)
        self.assertCaps(mac, policy12=4236000)
        # A floor of 1 caps nothing.
        mac = self.started(conf={'gpu_headroom_floor': '1'})
        mac.run(20, die=96)
        self.assertCaps(mac)
        # Nonsense falls back to the defaults.
        control = self.mac().headroom(gpu_headroom='maybe', gpu_headroom_temp='hot', gpu_headroom_hold='nan',
                                      gpu_headroom_release_temp='95', gpu_headroom_floor='83')
        self.assertEqual((control.hot, control.cool, control.hold), (90, 84, 5))
        self.assertEqual(control.policies[0].ladder[-1], 3828000)

    def test_no_frequency_table_goes_straight_to_the_floor(self):
        mac = self.mac()
        (mac.policy(12) / 'scaling_available_frequencies').unlink()
        mac.headroom()
        mac.run(2, die=96)
        self.assertCaps(mac, policy12=3824640)

    def test_busy_time_beats_the_short_utilisation_window(self):
        mac = self.mac()
        gpu = pb.GpuStats(str(mac.base / 'drm'))
        mac.gpu(40, 13, busy_ns=1000000000)
        self.assertEqual(gpu.sample(10.0), (40, 13))    # nothing to average yet
        mac.gpu(40, 13, busy_ns=1480000000)
        self.assertEqual(gpu.sample(10.5), (96, 13))
        mac.gpu(100, 13, busy_ns=1780000000)
        self.assertEqual(gpu.sample(11.0), (60, 13))
        # A counter that restarted gives no average.
        mac.gpu(90, 13, busy_ns=5)
        self.assertEqual(gpu.sample(11.5), (90, 13))

    def test_statistics_without_a_qualified_utilisation(self):
        mac = self.mac()
        gpu = pb.GpuStats(str(mac.base / 'drm'))
        for text in ('unsupported\n', '', 'busy_ns 5\njobs 1\npstate 6\nutil1 100\n'):
            mac.stats.write_text(text)
            self.assertEqual(gpu.sample(1.0), (None, None))

    def test_polling_is_slow_until_the_gpu_is_saturated(self):
        mac = self.started()
        self.assertEqual(mac.control.period, 2.0)
        mac.run(5, util=60)
        self.assertEqual(mac.control.period, 2.0)
        mac.run(1)
        self.assertEqual(mac.control.period, 0.5)


if __name__ == '__main__':
    unittest.main()
