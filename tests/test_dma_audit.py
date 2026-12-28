# SPDX-License-Identifier: MIT
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / 'secboot/aurora-dma-audit'


def _write(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding='utf-8')


def _rel_symlink(link: Path, target: Path):
    link.parent.mkdir(parents=True, exist_ok=True)
    rel = os.path.relpath(target, link.parent)
    link.symlink_to(rel)


class SyntheticSysfs:
    """Builds realistic sysfs/procfs/DT trees under a temporary --root."""

    def __init__(self, base: Path):
        self.base = base
        (base / 'sys/class/iommu').mkdir(parents=True, exist_ok=True)
        (base / 'sys/kernel/iommu_groups').mkdir(parents=True, exist_ok=True)
        (base / 'sys/bus/pci/devices').mkdir(parents=True, exist_ok=True)
        (base / 'sys/bus/pci/drivers').mkdir(parents=True, exist_ok=True)
        (base / 'sys/bus/platform/devices').mkdir(parents=True, exist_ok=True)
        (base / 'sys/bus/platform/drivers').mkdir(parents=True, exist_ok=True)
        (base / 'sys/devices/platform').mkdir(parents=True, exist_ok=True)
        (base / 'sys/devices/pci0000:00').mkdir(parents=True, exist_ok=True)
        (base / 'sys/devices/virtual/devlink').mkdir(parents=True, exist_ok=True)
        dt = base / 'sys/firmware/devicetree/base'
        _write(dt / 'model', b'Aurora Test Machine\x00')
        _write(dt / 'compatible', b'apple,test-board\x00apple,test-soc\x00apple,arm-platform\x00')
        _write(base / 'proc/cmdline', 'quiet iommu.passthrough=0 lockdown=integrity\n')
        _write(base / 'proc/sys/kernel/osrelease', '7.3.0-aurora-test\n')

    def add_iommu(self, name: str, *, dt_node: str = None, dt_props: dict = None) -> Path:
        dev_dir = self.base / 'sys/devices/platform' / name
        ctrl = dev_dir / 'iommu' / f'apple-dart.{name}'
        ctrl.mkdir(parents=True, exist_ok=True)
        _rel_symlink(ctrl / 'device', dev_dir)
        _rel_symlink(self.base / 'sys/class/iommu' / f'apple-dart.{name}', ctrl)
        if dt_node:
            of_dir = self.base / 'sys/firmware/devicetree/base' / dt_node
            of_dir.mkdir(parents=True, exist_ok=True)
            for k, v in (dt_props or {}).items():
                _write(of_dir / k, v)
            _rel_symlink(dev_dir / 'of_node', of_dir)
            _rel_symlink(self.base / 'sys/bus/platform/devices' / name, dev_dir)
        return ctrl

    def add_group(self, gid: int, gtype: str = 'DMA', reserved: str = '') -> Path:
        gdir = self.base / 'sys/kernel/iommu_groups' / str(gid)
        (gdir / 'devices').mkdir(parents=True, exist_ok=True)
        _write(gdir / 'type', gtype + '\n')
        _write(gdir / 'reserved_regions', reserved)
        return gdir

    def add_platform_device(
        self,
        name: str,
        *,
        driver: str = None,
        gid: int = None,
        iommu: str = None,
        parent: Path = None,
        dt_node: str = None,
        dt_props: dict = None,
        drm: bool = False,
        sart_supplier: tuple = None,
    ) -> Path:
        dev_dir = (parent / name) if parent else (self.base / 'sys/devices/platform' / name)
        dev_dir.mkdir(parents=True, exist_ok=True)
        _rel_symlink(self.base / 'sys/bus/platform/devices' / name, dev_dir)
        _rel_symlink(dev_dir / 'subsystem', self.base / 'sys/bus/platform')
        if driver:
            drv_dir = self.base / 'sys/bus/platform/drivers' / driver
            drv_dir.mkdir(parents=True, exist_ok=True)
            _rel_symlink(dev_dir / 'driver', drv_dir)
        if gid is not None:
            gdir = self.base / 'sys/kernel/iommu_groups' / str(gid)
            _rel_symlink(dev_dir / 'iommu_group', gdir)
            _rel_symlink(gdir / 'devices' / name, dev_dir)
        if iommu:
            ctrl = self.base / 'sys/devices/platform' / iommu / 'iommu' / f'apple-dart.{iommu}'
            _rel_symlink(dev_dir / 'iommu', ctrl)
        if dt_node:
            of_dir = self.base / 'sys/firmware/devicetree/base' / dt_node
            of_dir.mkdir(parents=True, exist_ok=True)
            for k, v in (dt_props or {}).items():
                _write(of_dir / k, v)
            _rel_symlink(dev_dir / 'of_node', of_dir)
        if drm:
            (dev_dir / 'drm').mkdir(parents=True, exist_ok=True)
        if sart_supplier:
            sname, sdrv = sart_supplier[:2]
            scompat = sart_supplier[2] if len(sart_supplier) > 2 else None
            sdev = self.base / 'sys/devices/platform' / sname
            sdev.mkdir(parents=True, exist_ok=True)
            if sdrv:
                sdrv_dir = self.base / 'sys/bus/platform/drivers' / sdrv
                sdrv_dir.mkdir(parents=True, exist_ok=True)
                _rel_symlink(sdev / 'driver', sdrv_dir)
            if scompat:
                sof = self.base / 'sys/firmware/devicetree/base/soc' / sname
                sof.mkdir(parents=True, exist_ok=True)
                _write(sof / 'compatible', scompat)
                _rel_symlink(sdev / 'of_node', sof)
            dl = self.base / 'sys/devices/virtual/devlink' / f'platform:{sname}--platform:{name}'
            dl.mkdir(parents=True, exist_ok=True)
            _rel_symlink(dl / 'supplier', sdev)
            _rel_symlink(dev_dir / f'supplier:platform:{sname}', dl)
        return dev_dir

    def add_pci_device(
        self,
        bdf: str,
        *,
        cls: str = '0x028000',
        driver: str = None,
        gid: int = None,
        iommu: str = None,
        untrusted: str = None,
        removable: str = None,
    ) -> Path:
        dev_dir = self.base / 'sys/devices/pci0000:00' / bdf
        dev_dir.mkdir(parents=True, exist_ok=True)
        _rel_symlink(self.base / 'sys/bus/pci/devices' / bdf, dev_dir)
        _rel_symlink(dev_dir / 'subsystem', self.base / 'sys/bus/pci')
        _write(dev_dir / 'class', cls + '\n')
        if driver:
            drv_dir = self.base / 'sys/bus/pci/drivers' / driver
            drv_dir.mkdir(parents=True, exist_ok=True)
            _rel_symlink(dev_dir / 'driver', drv_dir)
        if gid is not None:
            gdir = self.base / 'sys/kernel/iommu_groups' / str(gid)
            _rel_symlink(dev_dir / 'iommu_group', gdir)
            _rel_symlink(gdir / 'devices' / bdf, dev_dir)
        if iommu:
            ctrl = self.base / 'sys/devices/platform' / iommu / 'iommu' / f'apple-dart.{iommu}'
            _rel_symlink(dev_dir / 'iommu', ctrl)
        if untrusted is not None:
            _write(dev_dir / 'untrusted', untrusted + '\n')
        if removable is not None:
            _write(dev_dir / 'removable', removable + '\n')
        return dev_dir

    def populate_clean_baseline(self):
        self.add_iommu('410000000.iommu')
        self.add_iommu('382f00000.iommu')
        self.add_iommu('404c80000.iommu')
        self.add_group(0, 'DMA')
        self.add_group(1, 'DMA', '0x00000000ffffc000 0x00000000ffffffff msi\n')
        self.add_group(2, 'DMA')
        usb = self.add_platform_device(
            '382280000.usb', driver='dwc3-apple', gid=0, iommu='382f00000.iommu',
            dt_node='usb@382280000', dt_props={'compatible': b'apple,dwc3\x00'},
        )
        self.add_platform_device('xhci-hcd.1.auto', driver='xhci-hcd', parent=usb)
        self.add_platform_device(
            '406600000.sep', driver='apple-sep', gid=2, iommu='404c80000.iommu',
            dt_node='sep@406600000', dt_props={'compatible': b'apple,sep\x00'},
        )
        self.add_pci_device('0000:00:00.0', cls='0x060400', driver='pcieport')
        self.add_pci_device(
            '0000:01:00.0', cls='0x028000', driver='brcmfmac', gid=1,
            iommu='410000000.iommu', untrusted='0', removable='fixed',
        )
        self.add_platform_device(
            '44dcc0000.nvme', driver='nvme-apple',
            dt_node='nvme@44dcc0000',
            dt_props={'compatible': b'apple,t6041-nvme-ans2\x00', 'apple,sart': b'\x00\x00\x00\x01'},
            sart_supplier=('40dc50000.sart', 'apple-sart'),
        )
        self.add_platform_device(
            '28a600000.gpu', driver='aurora', drm=True,
            dt_node='gpu@28a600000', dt_props={'compatible': b'apple,agx-t6040\x00'},
        )
        self.add_platform_device(
            '1cb0000000.pcie', driver='pcie-apple',
            dt_node='pcie@1cb0000000',
            dt_props={'device_type': b'pci\x00', 'iommu-map': b'\x00' * 16},
        )
        self.add_platform_device(
            'audio-controller-1', driver='dcp-dp-audio',
            dt_node='audio-1', dt_props={'dmas': b'\x00' * 8},
        )


def _run(root: Path, *extra_args):
    proc = subprocess.run(
        [sys.executable, str(AUDIT), '--root', str(root), *extra_args],
        capture_output=True, text=True, check=False,
    )
    return proc


class DmaAuditTests(unittest.TestCase):
    def test_clean_strict_machine_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            proc = _run(Path(tmp), '--json')
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            report = json.loads(proc.stdout)
            self.assertEqual(report['verdict'], 'PASS')
            self.assertEqual(report['findings'], [])
            self.assertEqual(report['summary']['iommu_groups_total'], 3)
            self.assertEqual(report['summary']['iommu_group_types'], {'DMA': 3})
            self.assertEqual(report['summary']['pci_endpoints_total'], 1)
            self.assertEqual(report['summary']['non_dart_bus_masters'], {
                'bus-bridge': 1,
                'dedicated-mmu': 1,
                'dma-engine-client': 1,
                'inherited-iommu': 1,
                'sart-filtered': 1,
            })

    def test_identity_mtp_bypass_group_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            syn.add_iommu('514800000.iommu')
            syn.add_group(5, 'identity')
            syn.add_platform_device(
                '514600000.mtp', driver='apple-rtkit-helper', gid=5,
                iommu='514800000.iommu',
                dt_node='mtp@514600000',
                dt_props={
                    'compatible': b'apple,t6041-mtp\x00',
                    'apple,rtkit-handoff': b'mtp-live-v1\x00',
                },
            )
            proc = _run(Path(tmp), '--json')
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertEqual(report['verdict'], 'FAIL')
            codes = [f['code'] for f in report['findings']]
            self.assertEqual(codes, ['identity-bypass-group'])
            self.assertIn('mtp-live-v1', report['findings'][0]['detail'])
            self.assertIn('apple-dart.514800000.iommu', report['findings'][0]['detail'])

    def test_narrow_translated_direct_region_passes_and_respects_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            syn.add_iommu('514800000.iommu')
            syn.add_group(
                5, 'DMA',
                '0x00000100fffe0000 0x00000100fffe7fff direct\n'
                '0x00000100fffe8000 0x00000100fffebfff direct\n'
                '0x00000100fffec000 0x00000100fffeffff direct\n',
            )
            syn.add_platform_device(
                '514600000.mtp', driver='apple-rtkit-helper', gid=5,
                iommu='514800000.iommu',
            )
            proc = _run(Path(tmp), '--json')
            self.assertEqual(proc.returncode, 0, proc.stdout)
            report = json.loads(proc.stdout)
            self.assertEqual(report['summary']['direct_reserved_regions'], 3)
            self.assertEqual(report['summary']['direct_reserved_bytes'], 65536)

            # Text output lists the direct regions transparently.
            txt = _run(Path(tmp))
            self.assertEqual(txt.returncode, 0)
            self.assertIn('direct reserved regions: 3 (65536 bytes)', txt.stdout)

            # --max-direct-bytes catches regions exceeding the bound.
            limited = _run(Path(tmp), '--json', '--max-direct-bytes', '16384')
            self.assertEqual(limited.returncode, 1)
            lim_rep = json.loads(limited.stdout)
            self.assertEqual([f['code'] for f in lim_rep['findings']], ['direct-reserved-region-too-large'])

            # --no-direct-regions rejects all direct regions.
            strict = _run(Path(tmp), '--json', '--no-direct-regions')
            self.assertEqual(strict.returncode, 1)
            self.assertEqual(
                [f['code'] for f in json.loads(strict.stdout)['findings']],
                ['direct-reserved-region'] * 3,
            )

    def test_pci_bypass_and_missing_iommu_and_untrusted_dma_fq_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            syn.add_group(10, 'identity')
            syn.add_pci_device('0000:02:00.0', cls='0x028000', driver='brcmfmac', gid=10)
            syn.add_pci_device('0000:03:00.0', cls='0x020000', driver='r8169', gid=None)
            syn.add_group(11, 'DMA-FQ')
            syn.add_pci_device(
                '0000:04:00.0', cls='0x030000', driver='nvidia', gid=11,
                untrusted='1', removable='removable',
            )
            # Even with --allow-dma-fq, untrusted external PCIe endpoints require strict DMA.
            proc = _run(Path(tmp), '--json', '--allow-dma-fq')
            self.assertEqual(proc.returncode, 1)
            codes = sorted(f['code'] for f in json.loads(proc.stdout)['findings'])
            self.assertEqual(codes, [
                'identity-bypass-group',
                'pci-endpoint-identity-bypass',
                'pci-endpoint-no-iommu',
                'pci-untrusted-non-strict',
            ])

    def test_dma_fq_fails_by_default_and_passes_with_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            syn.add_group(9, 'DMA-FQ')
            syn.add_platform_device('521000000.scaler', driver='apple-scaler', gid=9)
            self.assertEqual(_run(Path(tmp)).returncode, 1)
            self.assertEqual(_run(Path(tmp), '--allow-dma-fq').returncode, 0)

    def test_cmdline_passthrough_and_non_strict_fail(self):
        for cmdline, expected_code in (
            ('quiet iommu.passthrough=1\n', 'cmdline-iommu-passthrough'),
            ('quiet iommu=pt\n', 'cmdline-iommu-passthrough'),
            ('quiet iommu=off\n', 'cmdline-iommu-disabled'),
            ('quiet iommu.strict=0\n', 'cmdline-iommu-non-strict'),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                syn = SyntheticSysfs(Path(tmp))
                syn.populate_clean_baseline()
                _write(Path(tmp) / 'proc/cmdline', cmdline)
                proc = _run(Path(tmp), '--json')
                self.assertEqual(proc.returncode, 1, cmdline)
                codes = [f['code'] for f in json.loads(proc.stdout)['findings']]
                self.assertEqual(codes, [expected_code], cmdline)

    def test_missing_platform_iommu_and_unbound_sart_and_unisolated_dma_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            syn.add_platform_device(
                '484000000.ane', driver='apple-ane',
                dt_node='ane@484000000', dt_props={'iommus': b'\x00' * 8},
            )
            syn.add_platform_device(
                '44dce0000.nvme', driver='nvme-apple',
                dt_node='nvme@44dce0000',
                dt_props={'apple,sart': b'\x00\x00\x00\x02'},
                sart_supplier=('40dc60000.sart', None),
            )
            syn.add_platform_device(
                '44dcf0000.nvme', driver='nvme-apple',
                dt_node='nvme@44dcf0000',
                dt_props={'apple,sart': b'\x00\x00\x00\x03'},
            )
            syn.add_platform_device(
                '999000000.mystery', driver='mystery-dma',
                dt_node='mystery@999000000', dt_props={'dma-coherent': b''},
            )
            proc = _run(Path(tmp), '--json')
            self.assertEqual(proc.returncode, 1)
            codes = sorted(f['code'] for f in json.loads(proc.stdout)['findings'])
            self.assertEqual(codes, [
                'platform-device-missing-iommu',
                'sart-supplier-missing',
                'sart-supplier-unbound',
                'unisolated-dma-device',
            ])

    def test_simple_bus_soc_container_with_dma_ranges_passes_as_bus_bridge(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            syn.add_platform_device(
                'soc', driver='simple-pm-bus',
                dt_node='soc',
                dt_props={
                    'compatible': b'simple-bus\x00',
                    'dma-ranges': b'\x00' * 24,
                },
            )
            proc = _run(Path(tmp), '--json')
            self.assertEqual(proc.returncode, 0, proc.stdout)
            report = json.loads(proc.stdout)
            self.assertEqual(report['verdict'], 'PASS')
            self.assertEqual(report['summary']['non_dart_bus_masters']['bus-bridge'], 2)
            soc = next(bm for bm in report['non_dart_bus_masters'] if bm['name'] == 'soc')
            self.assertEqual(soc['classification'], 'bus-bridge')

    def test_child_with_own_iommus_under_grouped_parent_still_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            parent = Path(tmp) / 'sys/devices/platform/382280000.usb'
            syn.add_platform_device(
                '382280000.child-dma', driver='apple-child-dma',
                parent=parent,
                dt_node='child-dma@382280000',
                dt_props={'iommus': b'\x00' * 8},
            )
            proc = _run(Path(tmp), '--json')
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertEqual([f['code'] for f in report['findings']],
                             ['platform-device-missing-iommu'])
            self.assertEqual(report['findings'][0]['target'], 'platform:382280000.child-dma')

    def test_unprobed_dt_iommu_and_unbound_rtkit_handoff_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            # Enabled platform DART that failed to probe (not in /sys/class/iommu).
            syn.add_platform_device(
                '514800000.iommu',
                dt_node='iommu@514800000',
                dt_props={
                    'compatible': b'apple,t6041-dart\x00',
                    '#iommu-cells': b'\x00\x00\x00\x01',
                },
            )
            # Enabled DT-only DART under simple-bus container without platform device.
            soc = Path(tmp) / 'sys/firmware/devicetree/base/soc'
            _write(soc / 'compatible', b'simple-bus\x00')
            _write(soc / 'iommu@515800000' / 'compatible', b'apple,t8122-dart\x00')
            _write(soc / 'iommu@515800000' / '#iommu-cells', b'\x00\x00\x00\x01')
            # Disabled DT DART and dynamic USB4 tunnel DART must NOT trigger false positives.
            _write(soc / 'iommu@516800000' / 'compatible', b'apple,t8122-dart\x00')
            _write(soc / 'iommu@516800000' / '#iommu-cells', b'\x00\x00\x00\x01')
            _write(soc / 'iommu@516800000' / 'status', b'disabled\x00')
            tun = Path(tmp) / 'sys/firmware/devicetree/base/usb4-pcie-tunnel-0/iommu@384000000'
            _write(tun / 'compatible', b'apple,t6040-dart\x00')
            _write(tun / '#iommu-cells', b'\x00\x00\x00\x01')
            # Unbound MTP client carrying apple,rtkit-handoff with no iommu_group.
            syn.add_platform_device(
                '514600000.mtp',
                dt_node='mtp@514600000',
                dt_props={
                    'compatible': b'apple,t6041-mtp\x00',
                    'apple,rtkit-handoff': b'mtp-live-v1\x00',
                },
            )
            proc = _run(Path(tmp), '--json')
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            codes = sorted(f['code'] for f in report['findings'])
            self.assertEqual(codes, [
                'iommu-controller-not-registered',
                'iommu-controller-not-registered',
                'unbound-live-handoff-no-iommu',
            ])
            targets = sorted(f['target'] for f in report['findings'])
            self.assertEqual(targets, [
                'dt:/soc/iommu@515800000',
                'platform:514600000.mtp',
                'platform:514800000.iommu',
            ])

    def test_bypass_sids_reported_on_registered_iommu_controllers(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            syn.add_iommu(
                '384000000.iommu',
                dt_node='iommu@384000000',
                dt_props={
                    'compatible': b'apple,t6040-dart\x00',
                    '#iommu-cells': b'\x00\x00\x00\x01',
                    'apple,bypass-sids': b'\x00\x00\x00\xfd\x00\x00\x00\xff',
                },
            )
            proc = _run(Path(tmp), '--json')
            self.assertEqual(proc.returncode, 0, proc.stdout)
            report = json.loads(proc.stdout)
            self.assertEqual(report['summary']['iommu_controllers_with_bypass_sids'], 1)
            ctrl = next(
                c for c in report['iommu_controllers']
                if c['name'] == 'apple-dart.384000000.iommu'
            )
            self.assertEqual(ctrl['bypass_sids'], [253, 255])
            txt = _run(Path(tmp))
            self.assertEqual(txt.returncode, 0)
            self.assertIn('iommu bypass-sids: apple-dart.384000000.iommu=[253, 255]', txt.stdout)

    def test_generic_iommu_named_sart_supplier_passes_and_unbound_or_dart_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            syn = SyntheticSysfs(Path(tmp))
            syn.populate_clean_baseline()
            # T8132/T8140 DT uses generic node name iommu@<addr> bound to apple-sart.
            syn.add_platform_device(
                '4c5cc0000.nvme', driver='nvme-apple',
                dt_node='nvme@4c5cc0000',
                dt_props={
                    'compatible': b'apple,t8132-nvme-ans2\x00apple,t8103-nvme-ans2\x00',
                    'apple,sart': b'\x00\x00\x00\x04',
                },
                sart_supplier=('485c50000.iommu', 'apple-sart', b'apple,t8132-sart\x00apple,t6000-sart\x00'),
            )
            proc = _run(Path(tmp), '--json')
            self.assertEqual(proc.returncode, 0, proc.stdout)
            report = json.loads(proc.stdout)
            self.assertEqual(report['verdict'], 'PASS')
            self.assertEqual(report['summary']['non_dart_bus_masters']['sart-filtered'], 2)

            # Unbound generic-named SART supplier must still fail closed.
            syn.add_platform_device(
                '4c5cd0000.nvme', driver='nvme-apple',
                dt_node='nvme@4c5cd0000',
                dt_props={'apple,sart': b'\x00\x00\x00\x05'},
                sart_supplier=('485c60000.iommu', None, b'apple,t8132-sart\x00apple,t6000-sart\x00'),
            )
            # Non-SART iommu@ supplier (e.g. apple-dart) must NOT satisfy apple,sart.
            syn.add_platform_device(
                '4c5ce0000.nvme', driver='nvme-apple',
                dt_node='nvme@4c5ce0000',
                dt_props={'apple,sart': b'\x00\x00\x00\x06'},
                sart_supplier=('394800000.iommu', 'apple-dart', b'apple,t8132-dart\x00apple,t8110-dart\x00'),
            )
            proc2 = _run(Path(tmp), '--json')
            self.assertEqual(proc2.returncode, 1)
            codes = sorted(f['code'] for f in json.loads(proc2.stdout)['findings'])
            self.assertEqual(codes, ['sart-supplier-missing', 'sart-supplier-unbound'])

    def test_missing_sysfs_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run(Path(tmp))
            self.assertEqual(proc.returncode, 2)
            self.assertIn('sysfs directory not found', proc.stderr)


if __name__ == '__main__':
    unittest.main()
