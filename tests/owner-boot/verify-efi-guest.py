#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Boot a signed UKI and a disposable dm-verity root in an AArch64 EFI guest."""
from pathlib import Path
import argparse
import os
import shutil
import subprocess
import tempfile

PLATFORM = Path(__file__).resolve().parents[2]


def prepare(work, release, kernel, verity, modules_root):
    initrd = work / 'test.initrd'
    payload = work / 'guest-initrd'
    for name in ('dev', 'proc', 'sys', 'run', 'etc', 'tmp', 'usr/lib', 'usr/lib64', 'usr/bin', 'usr/sbin'):
        (payload / name).mkdir(parents=True)
    for name in ('bin', 'sbin', 'lib', 'lib64'):
        (payload / name).symlink_to('usr/' + name)
    (payload / 'etc/mtab').symlink_to('/proc/self/mounts')
    subprocess.run(['/usr/lib/dracut/dracut-install', '-D', payload, '-l', '-a',
                    'bash', 'mount', 'grep', 'od', 'uname', 'systemctl'], check=True)
    shutil.copyfile(Path(__file__).with_name('efi-guest-init'), payload / 'init')
    (payload / 'init').chmod(0o755)
    helper = Path(__file__).with_name('make-verified-root.sh')
    subprocess.run(['bash', helper, payload, verity, release, modules_root], check=True)
    files = subprocess.check_output(['find', '.', '-print0'], cwd=payload)
    with initrd.open('wb') as out:
        subprocess.run(['cpio', '--null', '-o', '--format=newc'], input=files,
                       cwd=payload, stdout=out, check=True)

    command = [PLATFORM / 'tests/secboot-roundtrip', kernel, initrd, release, work / 'roundtrip',
               '--efi-guest', (work / 'system.hash').read_text().strip()]
    subprocess.run(command, check=True)
    root = work / 'roundtrip/root'
    loader = root / 'boot/efi/EFI/BOOT/BOOTAA64.EFI'
    uki, = (root / 'boot/efi/EFI/Linux').glob('*.efi')
    shutil.copyfile(uki, loader)
    return root


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firmware-tools', type=Path, help='optional extracted python3-virt-firmware RPM root')
    parser.add_argument('--veritysetup', type=Path, default=Path('/usr/bin/veritysetup'))
    parser.add_argument('--modules-root', type=Path, help='directory with extracted kernel and modules')
    parser.add_argument('--release', help='kernel release under the extracted modules directory')
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error('run the test as a regular user')
    if bool(args.modules_root) != bool(args.release):
        parser.error('supply --modules-root and --release together')
    release = args.release or os.uname().release
    if '/' in release or release.startswith('.'):
        parser.error('invalid kernel release')
    modules_root = args.modules_root.resolve() if args.modules_root else Path('/')
    modules = modules_root / 'usr/lib/modules' / release
    kernel = modules / 'vmlinuz'
    if (not modules.resolve().is_relative_to(modules_root)
            or not kernel.resolve().is_relative_to(modules.resolve())
            or not kernel.is_file() or not (modules / 'modules.dep').is_file()):
        parser.error('use matching vmlinuz and depmod index under the modules directory')
    if not __debug__:
        parser.error('assertions are needed for this test')
    with tempfile.TemporaryDirectory(prefix='aurora-offline-', dir='/tmp') as directory:
        work = Path(directory)
        os.environ.clear()
        os.environ.update(PATH='/usr/bin:/bin', HOME=directory, TMPDIR=directory, LANG='C.UTF-8')
        root = prepare(work, release, kernel, args.veritysetup.resolve(), modules_root)
        command = ['bash', Path(__file__).with_name('test-efi-guest.sh'), root, release]
        if args.firmware_tools:
            command.append(args.firmware_tools.resolve())
        subprocess.run(command, check=True)


if __name__ == '__main__':
    main()
