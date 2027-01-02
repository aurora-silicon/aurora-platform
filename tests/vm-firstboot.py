#!/usr/bin/env python3
"""Boot an Aurora distro payload's own kernel, initramfs and root image in QEMU aarch64.

Proves the real first-boot state machine (per-install ID change via
btrfstune -M, config rewrite, tune2fs, in-place LUKS2 conversion, Btrfs grow,
aurora-firstboot initrd rebuild and setup, target reach, second boot) and
injects hard power cuts (SIGKILL) at each first-boot stage to prove recovery.
"""
import argparse
import gzip
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from qa.firstboot.stage2_dt import check_payload as check_stage2_device_trees  # noqa: E402

# The test also boots older images with the original root prompt.
UNLOCK_PROMPT = re.compile(
    r'(?:Aurora disk password|Unlock Aurora root)(?: \([a-z]+ keyboard\))?:|Please enter passphrase',
    re.IGNORECASE,
)

CHANGING_FSID = 1 << 35
CHANGING_FSID_V2 = 1 << 36
BTRFS_SUPER_OFFSET = 0x10000

CHOSEN_ESP_PROPERTIES = (
    'aurora,efi-system-partition',
    'asahi,efi-system-partition',
)

# QMP QKeyCode mapping for sending ASCII strings to tty1 over virtio-keyboard-pci.
SHIFT_MAP = {
    '!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6',
    '&': '7', '*': '8', '(': '9', ')': '0', '_': 'minus', '+': 'equal',
    ':': 'semicolon', '"': 'apostrophe', '<': 'comma', '>': 'dot',
    '?': 'slash', '{': 'bracket_left', '}': 'bracket_right', '|': 'backslash',
    '~': 'grave_accent',
}
PLAIN_MAP = {
    ' ': 'spc', '\n': 'ret', '\r': 'ret', '-': 'minus', '=': 'equal',
    '.': 'dot', ',': 'comma', '/': 'slash', ';': 'semicolon',
    "'": 'apostrophe', '[': 'bracket_left', ']': 'bracket_right',
    '\\': 'backslash', '`': 'grave_accent',
}


def run(cmd, *, capture=False, check=True, input_text=None, sudo=False, env=None, timeout=None):
    argv = [str(c) for c in cmd]
    if sudo and os.geteuid() != 0:
        argv = ['sudo', *argv]
    return subprocess.run(
        argv,
        check=check,
        text=True,
        input=input_text,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        env=env,
        timeout=timeout,
    )


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def set_btrfs_super_flags(path, part_offset, flag_bits):
    """Set bits in the primary Btrfs superblock flags at part_offset + 0x10000."""
    off = part_offset + BTRFS_SUPER_OFFSET
    with open(path, 'r+b') as disk:
        disk.seek(off)
        block = bytearray(disk.read(4096))
        if block[0x40:0x48] != b'_BHRfS_M':
            raise ValueError(f'Missing Btrfs superblock magic at {off:#x}')
        cur_flags = struct.unpack_from('<Q', block, 0x38)[0]
        new_flags = cur_flags | flag_bits
        struct.pack_into('<Q', block, 0x38, new_flags)
        block[0:32] = struct.pack('<I', crc32c(bytes(block[32:]))) + bytes(28)
        disk.seek(off)
        disk.write(block)
        disk.flush()
        os.fsync(disk.fileno())


def arm64_kernel_page_size(kernel_path):
    """Inspect ARM64 Image header flags (bits 2:1) for kernel page size."""
    data = Path(kernel_path).read_bytes()[:64]
    if len(data) >= 64 and data[56:60] == b'ARM\x64':
        flags = struct.unpack_from('<Q', data, 24)[0]
        ps = (flags >> 1) & 0x3
        return {0: 'unspecified', 1: '4K', 2: '16K', 3: '64K'}[ps]
    return 'unknown'


def unwrap_kernel_if_needed(raw_kernel, out_kernel):
    """Ensure out_kernel is a raw ARM64 Image bootable by qemu-system-aarch64 -kernel."""
    data = Path(raw_kernel).read_bytes()
    # Standard uncompressed ARM64 Image has magic "ARM\x64" at offset 56.
    if len(data) >= 64 and data[56:60] == b'ARM\x64':
        shutil.copyfile(raw_kernel, out_kernel)
        return
    # Gzip-compressed Image
    if data[:2] == b'\x1f\x8b':
        Path(out_kernel).write_bytes(gzip.decompress(data))
        return
    # Linux EFI zboot ("zimg" at offset 4, payload offset at 8, size at 12, comp at 24)
    if len(data) >= 32 and data[:2] == b'MZ' and data[4:8] == b'zimg':
        p_off, p_size = struct.unpack_from('<II', data, 8)
        comp = data[24:32].split(b'\x00', 1)[0].decode('ascii', 'replace')
        payload = data[p_off:p_off + p_size]
        if comp == 'gzip':
            Path(out_kernel).write_bytes(gzip.decompress(payload))
            return
        if comp == 'zstd':
            res = subprocess.run(['zstd', '-dc'], input=payload, stdout=subprocess.PIPE, check=True)
            Path(out_kernel).write_bytes(res.stdout)
            return
        if comp == 'lz4':
            res = subprocess.run(['lz4', '-dc'], input=payload, stdout=subprocess.PIPE, check=True)
            Path(out_kernel).write_bytes(res.stdout)
            return
        raise RuntimeError(f'Unsupported zboot compression: {comp}')
    shutil.copyfile(raw_kernel, out_kernel)


def extract_uki_sections(uki_path, out_dir):
    """Extract .linux, .initrd, .cmdline from a PE/COFF Unified Kernel Image."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    data = Path(uki_path).read_bytes()
    if data[:2] != b'MZ':
        raise ValueError(f'{uki_path} is not a PE/UKI binary')
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b'PE\x00\x00':
        raise ValueError(f'{uki_path} missing PE signature')
    num_sections = struct.unpack_from('<H', data, pe_off + 6)[0]
    opt_size = struct.unpack_from('<H', data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    sections = {}
    for i in range(num_sections):
        off = sec_off + i * 40
        name = data[off:off + 8].rstrip(b'\x00').decode('ascii', 'replace')
        vsize, _vaddr, raw_size, raw_ptr = struct.unpack_from('<IIII', data, off + 8)
        size = min(vsize, raw_size) if vsize else raw_size
        sections[name] = data[raw_ptr:raw_ptr + size]
    if '.linux' not in sections or '.initrd' not in sections:
        raise ValueError(f'UKI {uki_path} missing .linux or .initrd (found: {sorted(sections)})')
    raw_k = out_dir / 'uki.linux'
    raw_k.write_bytes(sections['.linux'])
    kernel = out_dir / 'vmlinuz'
    unwrap_kernel_if_needed(raw_k, kernel)
    raw_k.unlink()
    initrd = out_dir / 'initrd.img'
    initrd.write_bytes(sections['.initrd'])
    cmdline = sections.get('.cmdline', b'').decode('utf-8', 'replace').strip('\x00 \r\n')
    return kernel, initrd, cmdline


_SAFE_DEBUGFS_PATH_RE = re.compile(r'^/[A-Za-z0-9._/+:@~-]+$')
_ALLOWED_RELEASE_REPO_RE = re.compile(r'^aurora-silicon/[A-Za-z0-9._-]+$')


def _validate_debugfs_path(path):
    s = str(path)
    if not _SAFE_DEBUGFS_PATH_RE.fullmatch(s) or '/..' in s or '../' in s:
        raise ValueError(f'Unsafe debugfs path: {path!r}')
    return s


def debugfs_ls(boot_img, path, *, sudo=False):
    safe_path = _validate_debugfs_path(path)
    res = run(['debugfs', '-R', f'ls -p {safe_path}', boot_img], capture=True, check=False, sudo=sudo)
    entries = []
    for line in res.stdout.splitlines():
        if line.startswith('/'):
            parts = line.split('/')
            if len(parts) >= 6 and parts[5] not in ('', '.', '..'):
                entries.append(parts[5])
    return entries


def debugfs_cat(boot_img, path, *, sudo=False):
    safe_path = _validate_debugfs_path(path)
    res = run(['debugfs', '-R', f'cat {safe_path}', boot_img], capture=True, check=False, sudo=sudo)
    if res.returncode != 0:
        return None
    return res.stdout


def debugfs_dump(boot_img, src_path, dst_path, *, sudo=False):
    safe_src = _validate_debugfs_path(src_path)
    dst_path = Path(dst_path)
    safe_dst = _validate_debugfs_path(str(dst_path.resolve()))
    dst_path.unlink(missing_ok=True)
    run(['debugfs', '-R', f'dump {safe_src} {safe_dst}', boot_img], capture=True, check=True, sudo=sudo)
    if sudo and os.geteuid() != 0:
        run(['chown', f'{os.getuid()}:{os.getgid()}', dst_path], sudo=True, capture=True)
    if not dst_path.is_file() or dst_path.stat().st_size == 0:
        raise RuntimeError(f'debugfs failed to dump {src_path} from {boot_img}')


def parse_bls_entry(text):
    linux_path = initrd_path = options = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('linux '):
            linux_path = line.split()[1]
        elif line.startswith('initrd '):
            # Ignore trailing GRUB variables such as $tuned_initrd
            initrd_path = line.split()[1]
        elif line.startswith('options '):
            opts_raw = line.split(None, 1)[1].strip()
            options = ' '.join(tok for tok in opts_raw.split() if not tok.startswith('$'))
    return linux_path, initrd_path, options


def parse_grub_cfg(text):
    """Extract first non-recovery menuentry's linux, initrd, and cmdline."""
    def clean_path(path):
        return '/' + re.sub(r'^\([^)]+\)', '', path).lstrip('/')

    in_entry = False
    is_recovery = False
    linux_path = initrd_path = options = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith('menuentry '):
            in_entry = True
            is_recovery = ('recovery' in line.lower() or 'rescue' in line.lower())
            linux_path = initrd_path = options = None
            continue
        if in_entry and line == '}':
            if not is_recovery and linux_path and initrd_path:
                return clean_path(linux_path), clean_path(initrd_path), options or ''
            in_entry = False
            continue
        if in_entry and not is_recovery:
            m = re.match(r'^linux(?:efi)?\s+(\S+)\s*(.*)$', line)
            if m and not linux_path:
                linux_path = m.group(1)
                options = m.group(2).strip()
            m2 = re.match(r'^initrd(?:efi)?\s+(\S+)', line)
            if m2 and not initrd_path:
                initrd_path = m2.group(1)
    # Fallback: scan anywhere for linux + initrd lines
    for raw in text.splitlines():
        line = raw.strip()
        if not linux_path:
            m = re.match(r'^linux(?:efi)?\s+(\S+)\s*(.*)$', line)
            if m:
                linux_path, options = m.group(1), m.group(2).strip()
        if not initrd_path:
            m2 = re.match(r'^initrd(?:efi)?\s+(\S+)', line)
            if m2:
                initrd_path = m2.group(1)
    return (
        clean_path(linux_path) if linux_path else None,
        clean_path(initrd_path) if initrd_path else None,
        options or '',
    )


def parse_limine_conf(text):
    """Extract first entry's kernel_path/path, module_path, cmdline from limine.conf."""
    kpath = mpath = cmdline = None
    in_entry = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('/'):
            if in_entry and kpath:
                break
            in_entry = True
            continue
        if re.match(r'^(?:kernel_path|path)\s*:', line) and not kpath:
            kpath = line.split(':', 1)[1].strip().split('#', 1)[0].strip()
        elif re.match(r'^module_path\s*:', line) and not mpath:
            mpath = line.split(':', 1)[1].strip().split('#', 1)[0].strip()
        elif re.match(r'^cmdline\s*:', line) and not cmdline:
            cmdline = line.split(':', 1)[1].strip()
    return kpath, mpath, cmdline or ''


def extract_boot_artifacts(boot_img, esp_dir, out_dir, *, sudo=False):
    """Discover and extract the distro's own kernel, initramfs and cmdline."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    kernel_out = out_dir / 'vmlinuz'
    initrd_out = out_dir / 'initrd.img'

    # 1. Check BLS entries in boot.img (/loader/entries/*.conf)
    bls_entries = sorted(
        e for e in debugfs_ls(boot_img, '/loader/entries', sudo=sudo)
        if e.endswith('.conf') and 'rescue' not in e.lower() and 'fallback' not in e.lower()
    )
    for entry in bls_entries:
        txt = debugfs_cat(boot_img, f'/loader/entries/{entry}', sudo=sudo)
        if not txt:
            continue
        k, i, opts = parse_bls_entry(txt)
        if k and i:
            raw_k = out_dir / 'kernel.raw'
            debugfs_dump(boot_img, k, raw_k, sudo=sudo)
            unwrap_kernel_if_needed(raw_k, kernel_out)
            raw_k.unlink()
            debugfs_dump(boot_img, i, initrd_out, sudo=sudo)
            return kernel_out, initrd_out, opts or '', f'bls:{entry}'

    # 2. Check GRUB configs in boot.img (/grub/grub.cfg or /grub2/grub.cfg)
    for cfg in ('/grub/grub.cfg', '/grub2/grub.cfg'):
        txt = debugfs_cat(boot_img, cfg, sudo=sudo)
        if txt:
            k, i, opts = parse_grub_cfg(txt)
            if k and i:
                raw_k = out_dir / 'kernel.raw'
                debugfs_dump(boot_img, k, raw_k, sudo=sudo)
                unwrap_kernel_if_needed(raw_k, kernel_out)
                raw_k.unlink()
                debugfs_dump(boot_img, i, initrd_out, sudo=sudo)
                return kernel_out, initrd_out, opts or '', f'grub:{cfg}'

    # 3. Check Limine config in esp/limine.conf or boot.img:/limine.conf
    limine_candidates = []
    if esp_dir:
        for rel in ('limine.conf', 'EFI/limine/limine.conf', 'boot/limine/limine.conf'):
            p = Path(esp_dir) / rel
            if p.is_file():
                limine_candidates.append((f'esp:{rel}', p.read_text()))
    for cfg in ('/limine.conf', '/limine/limine.conf'):
        txt = debugfs_cat(boot_img, cfg, sudo=sudo)
        if txt:
            limine_candidates.append((f'boot:{cfg}', txt))
    for source_name, txt in limine_candidates:
        kpath, mpath, opts = parse_limine_conf(txt)
        if not kpath:
            continue
        # Strip boot():/, boot():// or uuid(...):/ prefix
        clean_k = re.sub(r'^[a-z]+\([^)]*\):/+', '/', kpath)
        clean_k = '/' + clean_k.lstrip('/')
        # Try ESP first if file exists there, else boot.img
        esp_k = (Path(esp_dir) / clean_k.lstrip('/')) if esp_dir else None
        if clean_k.lower().endswith('.efi'):
            uki_file = out_dir / 'uki.efi'
            if esp_k and esp_k.is_file():
                shutil.copyfile(esp_k, uki_file)
            else:
                debugfs_dump(boot_img, clean_k, uki_file, sudo=sudo)
            k_out, i_out, uki_cmd = extract_uki_sections(uki_file, out_dir)
            uki_file.unlink()
            return k_out, i_out, opts or uki_cmd, f'limine-uki:{source_name}'
        if mpath:
            clean_m = '/' + re.sub(r'^[a-z]+\([^)]*\):/+', '/', mpath).lstrip('/')
            raw_k = out_dir / 'kernel.raw'
            if esp_k and esp_k.is_file():
                shutil.copyfile(esp_k, raw_k)
            else:
                debugfs_dump(boot_img, clean_k, raw_k, sudo=sudo)
            unwrap_kernel_if_needed(raw_k, kernel_out)
            raw_k.unlink()
            esp_m = (Path(esp_dir) / clean_m.lstrip('/')) if esp_dir else None
            if esp_m and esp_m.is_file():
                shutil.copyfile(esp_m, initrd_out)
            else:
                debugfs_dump(boot_img, clean_m, initrd_out, sudo=sudo)
            return kernel_out, initrd_out, opts, f'limine:{source_name}'

    # 4. Check for UKI in esp/EFI/Linux/*.efi or boot.img:/EFI/Linux/*.efi
    if esp_dir:
        ukis = sorted((Path(esp_dir) / 'EFI/Linux').glob('*.efi'))
        if ukis:
            k_out, i_out, uki_cmd = extract_uki_sections(ukis[0], out_dir)
            return k_out, i_out, uki_cmd, f'esp-uki:{ukis[0].name}'

    raise RuntimeError(f'Could not locate kernel/initramfs in {boot_img} or {esp_dir}')


def sanitize_cmdline_for_vm(image_cmdline, root_uuid, *, extra_cmdline=''):
    """Keep the image's real cmdline, removing quiet/splash suppression and adding ttyAMA0 logging."""
    tokens = shlex.split(image_cmdline) if image_cmdline else []
    kept = []
    has_root = False
    for tok in tokens:
        if tok in ('quiet', 'splash', 'rhgb'):
            continue
        if tok.startswith(('loglevel=', 'systemd.show_status=', 'console=ttyAMA0')):
            continue
        if tok.startswith('root='):
            has_root = True
        kept.append(tok)
    if not has_root and root_uuid:
        kept.insert(0, f'root=UUID={root_uuid}')
        kept.insert(1, 'rootflags=subvol=root')
        kept.insert(2, 'rw')
    # Ensure both tty0 (for tty1 wizard/vt) and ttyAMA0 (for serial harness) are attached.
    if not any(t.startswith('console=tty0') for t in kept):
        kept.append('console=tty0')
    kept.extend([
        'console=ttyAMA0,115200',
        'systemd.journald.forward_to_console=1',
        'systemd.journald.forward_to_kmsg=1',
        'systemd.log_target=kmsg',
        'systemd.status_unit_format=combined',
        'printk.devkmsg=on',
        'ignore_loglevel',
        'systemd.show_status=true',
        'loglevel=6',
        'sysrq_always_enabled=1',
    ])
    if extra_cmdline:
        kept.extend(shlex.split(extra_cmdline))
    return ' '.join(kept)


def copy_sparse_into(src_path, dst_path, byte_offset):
    chunk_size = 4 * 1024 * 1024
    zero_chunk = bytes(chunk_size)
    with open(src_path, 'rb') as src, open(dst_path, 'r+b') as dst:
        pos = 0
        while True:
            buf = src.read(chunk_size)
            if not buf:
                break
            if buf != (zero_chunk if len(buf) == chunk_size else bytes(len(buf))):
                dst.seek(byte_offset + pos)
                dst.write(buf)
            pos += len(buf)


def build_base_disk(payload_dir, work_dir, *, encrypt=True, grow_mib=1024):
    """Build a 4096-byte-sector GPT raw disk matching aurora-installer's layout."""
    payload_dir = Path(payload_dir)
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    meta_files = sorted(payload_dir.glob('installer-data-*.json'))
    if not meta_files:
        raise FileNotFoundError(f'No installer-data-*.json in {payload_dir}')
    meta = json.loads(meta_files[0].read_text())['os_list'][0]
    profile = meta.get('installation_profile') or meta_files[0].stem.removeprefix('installer-data-')
    unpacked = payload_dir / 'unpacked'
    if not unpacked.is_dir():
        unpacked = payload_dir
    boot_img = unpacked / 'boot.img'
    root_img = unpacked / 'root.img'
    esp_src = unpacked / 'esp'
    if not boot_img.is_file() or not root_img.is_file():
        raise FileNotFoundError(f'Missing boot.img or root.img in {unpacked}')

    image_ids = meta.get('aurora_install_ids')
    actual_boot_uuid = run(['blkid', '-p', '-s', 'UUID', '-o', 'value', boot_img], capture=True).stdout.strip()
    actual_root_uuid = run(['blkid', '-p', '-s', 'UUID', '-o', 'value', root_img], capture=True).stdout.strip()
    efi_part_meta = next((p for p in meta['partitions'] if p['type'] == 'EFI'), None)
    vol_id = (efi_part_meta or {}).get('volume_id', '0x11223344')
    raw_hex = vol_id.lower().removeprefix('0x').zfill(8).upper()
    image_esp_serial = f'{raw_hex[:4]}-{raw_hex[4:]}'

    has_install_ids = bool(image_ids)
    if image_ids:
        image_esp_serial = image_ids['esp_serial'].upper()
        image_boot_uuid = image_ids['boot_uuid']
        image_root_uuid = image_ids['root_uuid']
    else:
        image_boot_uuid = actual_boot_uuid
        image_root_uuid = actual_root_uuid

    if has_install_ids:
        esp_serial_hex = f'{secrets.randbits(32):08X}'
        esp_serial_fmt = f'{esp_serial_hex[:4]}-{esp_serial_hex[4:]}'
        while esp_serial_fmt == image_esp_serial:
            esp_serial_hex = f'{secrets.randbits(32):08X}'
            esp_serial_fmt = f'{esp_serial_hex[:4]}-{esp_serial_hex[4:]}'
    else:
        esp_serial_hex = raw_hex
        esp_serial_fmt = image_esp_serial

    new_boot_uuid = str(uuid.uuid4()) if has_install_ids else image_boot_uuid
    new_root_uuid = str(uuid.uuid4()) if has_install_ids else image_root_uuid
    esp_partuuid = str(uuid.uuid4())
    boot_partuuid = str(uuid.uuid4())
    root_partuuid = str(uuid.uuid4())

    efi_bytes = 512 * 1024 * 1024
    boot_bytes = boot_img.stat().st_size
    root_orig_bytes = root_img.stat().st_size
    root_bytes = root_orig_bytes + grow_mib * 1024 * 1024

    efi_img = work_dir / 'efi.img'
    with open(efi_img, 'wb') as f:
        f.truncate(efi_bytes)
    run(['mkfs.vfat', '-F32', '-S', '4096', '-i', esp_serial_hex, '-n', 'EFI-AURORA', efi_img], capture=True)

    mnt = work_dir / 'efi-mnt'
    mnt.mkdir(exist_ok=True)
    run(['mount', '-o', 'loop', efi_img, mnt], sudo=True)
    try:
        if esp_src.is_dir():
            for dirpath, _dirnames, filenames in os.walk(esp_src):
                rel = Path(dirpath).relative_to(esp_src)
                dst_dir = mnt / rel
                run(['mkdir', '-p', dst_dir], sudo=True)
                for fn in filenames:
                    # Skip 65 per-board Stage 2 blobs (~300 MB) that Linux never reads.
                    if rel == Path('m1n1') and fn != 'boot.bin':
                        continue
                    run(['cp', Path(dirpath) / fn, dst_dir / fn], sudo=True)
        run(['mkdir', '-p', mnt / 'aurora', mnt / 'omarchy'], sudo=True)
        if has_install_ids:
            install_ids_txt = (
                'format=1\n'
                f'image_esp_serial={image_esp_serial}\n'
                f'esp_serial={esp_serial_fmt}\n'
                f'image_boot_uuid={image_boot_uuid}\n'
                f'image_root_uuid={image_root_uuid}\n'
                f'boot_partuuid={boot_partuuid}\n'
                f'root_partuuid={root_partuuid}\n'
                f'boot_uuid={new_boot_uuid}\n'
                f'root_uuid={new_root_uuid}\n'
            )
            run(['tee', mnt / 'aurora/install-ids'], input_text=install_ids_txt, sudo=True, capture=True)
        install_conf = f'format=1\nencrypt={1 if encrypt else 0}\n'
        run(['tee', mnt / 'omarchy/install.conf'], input_text=install_conf, sudo=True, capture=True)
    finally:
        run(['umount', mnt], sudo=True)
    mnt.rmdir()

    sec = 4096
    p1_start = 256
    p1_len = efi_bytes // sec
    p2_start = p1_start + p1_len
    p2_len = boot_bytes // sec
    p3_start = p2_start + p2_len
    p3_len = root_bytes // sec
    total_secs = p3_start + p3_len + 256

    disk_raw = work_dir / 'base.raw'
    with open(disk_raw, 'wb') as f:
        f.truncate(total_secs * sec)
    sfdisk_script = (
        'label: gpt\n'
        'sector-size: 4096\n'
        f'start={p1_start}, size={p1_len}, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid={esp_partuuid}, name="EFI"\n'
        f'start={p2_start}, size={p2_len}, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid={boot_partuuid}, name="Boot"\n'
        f'start={p3_start}, size={p3_len}, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid={root_partuuid}, name="AURORA_ROOT"\n'
    )
    run(['sfdisk', '--sector-size', '4096', disk_raw], input_text=sfdisk_script, capture=True)

    copy_sparse_into(efi_img, disk_raw, p1_start * sec)
    copy_sparse_into(boot_img, disk_raw, p2_start * sec)
    copy_sparse_into(root_img, disk_raw, p3_start * sec)
    efi_img.unlink()

    kernel, initrd, image_cmdline, boot_source = extract_boot_artifacts(boot_img, esp_src, work_dir / 'boot-artifacts')
    page_size = arm64_kernel_page_size(kernel)

    # Generate QEMU virt DTB with /chosen/aurora,efi-system-partition
    dtb = work_dir / 'machine.dtb'
    kvm = os.access('/dev/kvm', os.R_OK | os.W_OK) and os.uname().machine == 'aarch64'
    dump_cmd = [
        'qemu-system-aarch64',
        '-machine', f'virt,gic-version=3,dumpdtb={dtb}',
        '-cpu', 'host' if kvm else 'max',
        '-accel', 'kvm' if kvm else 'tcg',
        '-m', '4096', '-smp', '4',
        '-drive', f'if=none,id=os,format=raw,file={disk_raw}',
        '-device', 'nvme,serial=auroravm,drive=os,logical_block_size=4096,physical_block_size=4096',
        '-device', 'virtio-gpu-pci,xres=1280,yres=800',
        '-device', 'virtio-keyboard-pci',
        '-display', 'none', '-monitor', 'none', '-no-reboot',
    ]
    run(dump_cmd, capture=True)
    for prop in CHOSEN_ESP_PROPERTIES:
        run(['fdtput', '-t', 's', dtb, '/chosen', prop, esp_partuuid], capture=True)

    return {
        'profile': profile,
        'layout_kind': meta.get('layout_kind', ''),
        'has_install_ids': has_install_ids,
        'encrypt': encrypt,
        'kvm': kvm,
        'kernel': str(kernel),
        'initrd': str(initrd),
        'boot_source': boot_source,
        'page_size': page_size,
        'image_cmdline': image_cmdline,
        'dtb': str(dtb),
        'base_raw': str(disk_raw),
        'esp_partuuid': esp_partuuid,
        'boot_partuuid': boot_partuuid,
        'root_partuuid': root_partuuid,
        'image_esp_serial': image_esp_serial,
        'new_esp_serial': esp_serial_fmt,
        'image_boot_uuid': image_boot_uuid,
        'new_boot_uuid': new_boot_uuid,
        'image_root_uuid': image_root_uuid,
        'new_root_uuid': new_root_uuid,
        'p1_offset': p1_start * sec,
        'p1_bytes': efi_bytes,
        'p2_offset': p2_start * sec,
        'p2_bytes': boot_bytes,
        'p3_offset': p3_start * sec,
        'p3_bytes': root_bytes,
        'root_orig_bytes': root_orig_bytes,
    }


def qmp_call(qmp_path, command, arguments=None):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(60)
        sock.connect(str(qmp_path))
        stream = sock.makefile('rwb', buffering=0)
        json.loads(stream.readline())
        for name, params in [('qmp_capabilities', {}), (command, arguments or {})]:
            stream.write(json.dumps({'execute': name, 'arguments': params}).encode() + b'\n')
            while True:
                msg = json.loads(stream.readline())
                if 'error' in msg:
                    raise RuntimeError(f'QMP {name} error: {msg["error"]}')
                if 'return' in msg:
                    break
        return msg['return']


def qmp_send_keys(qmp_path, qcodes, hold_time=100):
    keys = [{'type': 'qcode', 'data': q} for q in qcodes]
    qmp_call(qmp_path, 'send-key', {'keys': keys, 'hold-time': hold_time})


def qmp_send_text(qmp_path, text, char_delay=0.08):
    for ch in text:
        if 'a' <= ch <= 'z' or '0' <= ch <= '9':
            keys = [{'type': 'qcode', 'data': ch}]
        elif 'A' <= ch <= 'Z':
            keys = [{'type': 'qcode', 'data': 'shift'}, {'type': 'qcode', 'data': ch.lower()}]
        elif ch in SHIFT_MAP:
            keys = [{'type': 'qcode', 'data': 'shift'}, {'type': 'qcode', 'data': SHIFT_MAP[ch]}]
        elif ch in PLAIN_MAP:
            keys = [{'type': 'qcode', 'data': PLAIN_MAP[ch]}]
        else:
            raise ValueError(f'Unsupported QMP character: {ch!r}')
        qmp_call(qmp_path, 'send-key', {'keys': keys, 'hold-time': 40})
        time.sleep(char_delay)


_ANSI_RE = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
_FIRSTBOOT_MODE_RE = re.compile(r'first-boot mode:\s*([A-Za-z0-9_-]+)')


def strip_ansi(text):
    return _ANSI_RE.sub('', text)


def parse_firstboot_mode(line):
    m = _FIRSTBOOT_MODE_RE.search(strip_ansi(line))
    return m.group(1) if m else None


def should_request_powerdown(markers):
    """Return True once the guest reached its target and finished firstboot + deferred initrd rebuild."""
    fb_ok = ('firstboot_done' in markers or 'firstboot_start' not in markers)
    initrd_ok = ('initrd_rebuilt' in markers or 'initrd_deferred' not in markers)
    owners_ok = ('owners_done' in markers or 'owners_start' not in markers)
    target_ok = any(k in markers for k in ('display_manager', 'multi_user', 'login_prompt'))
    return target_ok and fb_ok and initrd_ok and owners_ok


def boot_vm(
    info,
    overlay_path,
    serial_log_path,
    *,
    kernel=None,
    initrd=None,
    cmdline=None,
    extra_cmdline='',
    timeout_s=900,
    nice=True,
    cut_on_pattern=None,
    cut_delay_s=0.0,
    drive_wizard=True,
    owner_user='auroravm',
    owner_pass='AuroraVm2026',
    unlock_pass=None,
    settle_s=None,
):
    """Run one QEMU aarch64 boot, collecting markers, timings, and optionally injecting a power cut."""
    if settle_s is None:
        settle_s = 60.0 if info['kvm'] else 180.0
    # Keep QMP UNIX socket path well under the 108-byte sun_path limit.
    qmp_sock = Path(tempfile.gettempdir()) / f'aurora-vm-qmp-{os.getpid()}-{secrets.token_hex(4)}.sock'
    qmp_sock.unlink(missing_ok=True)

    kernel = kernel or info['kernel']
    initrd = initrd or info['initrd']
    tcg_extra = '' if info['kvm'] else 'systemd.default_device_timeout_sec=300'
    combined_extra = ' '.join(p for p in (tcg_extra, extra_cmdline) if p).strip()
    if cmdline is None:
        cmdline = sanitize_cmdline_for_vm(
            info['image_cmdline'], info['image_root_uuid'], extra_cmdline=combined_extra
        )

    cmd = []
    if nice and not info['kvm']:
        cmd.extend(['nice', '-n', '19', 'ionice', '-c3'])
    cmd.extend([
        'qemu-system-aarch64',
        '-machine', 'virt,gic-version=3',
        '-cpu', 'host' if info['kvm'] else 'max',
        '-accel', 'kvm' if info['kvm'] else 'tcg,thread=multi',
        '-m', '4096', '-smp', '4',
        '-dtb', info['dtb'],
        '-kernel', str(kernel),
        '-initrd', str(initrd),
        '-append', cmdline,
        '-drive', f'if=none,id=os,format=qcow2,cache=writeback,file={overlay_path}',
        '-device', 'nvme,serial=auroravm,drive=os,logical_block_size=4096,physical_block_size=4096',
        '-device', 'virtio-gpu-pci,xres=1280,yres=800',
        '-device', 'virtio-keyboard-pci',
        '-display', 'none',
        '-serial', 'stdio',
        '-monitor', 'none',
        '-qmp', f'unix:{qmp_sock},server=on,wait=off',
        '-no-reboot',
    ])

    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.PIPE)
    markers = {}
    firstboot_mode = None
    wizard_stage = 0
    wizard_next_at = None
    unlock_sent = False
    cut_triggered_at = None
    killed_for_cut = False
    emergency_hit = False
    failure_lines = []
    target_reached_at = None
    shutdown_stage = 0
    sysrq_step = 0
    sysrq_next_at = None

    patterns = [
        ('kernel_banner', re.compile(r'Linux version \S+')),
        ('initrd_root_start', re.compile(r'Starting (?:aurora-initrd-root\.service|Prepare and unlock the Aurora root filesystem)')),
        ('btrfs_uuid_done', re.compile(r'aurora-root: Root \S+: UUID ')),
        ('btrfs_resumed', re.compile(r'aurora-root: Root \S+: finished the interrupted')),
        ('ids_rewritten', re.compile(r"aurora-root: replaced the image's IDs in ")),
        ('boot_uuid_done', re.compile(r'aurora-root: Boot \S+: UUID ')),
        ('luks_encrypt_start', re.compile(r'aurora-root: encrypting in place')),
        ('luks_encrypt_resume', re.compile(r'resuming interrupted reencryption|Resuming')),
        ('luks_encrypt_done', re.compile(r'aurora-root: conversion finished in ')),
        ('sysroot_dropin', re.compile(r'aurora-root: sysroot\.mount drop-in What=/dev/mapper/root')),
        ('switch_root', re.compile(r'Switching root\.')),
        ('firstboot_start', re.compile(r'Starting (?:aurora-firstboot\.service|Aurora first-boot setup)')),
        ('initrd_deferred', re.compile(r"the initrd rebuild with this installation's IDs runs after the greeter starts")),
        ('initrd_rebuilt', re.compile(
            r"rebuilt the initrd with this installation's IDs|"
            r"another initrd rebuild already carried this installation's IDs|"
            r"Finished Rebuild the Aurora initrd with this installation's IDs"
        )),
        ('firstboot_done', re.compile(r'Finished (?:aurora-firstboot\.service|Aurora first-boot setup)')),
        ('owners_start', re.compile(r'Starting \S+-owners\.service')),
        ('owners_done', re.compile(r'Finished \S+-owners\.service')),
        ('growfs_done', re.compile(r'Finished (?:systemd-growfs-root\.service|Grow Root File System)|Resize device id')),
        ('display_manager', re.compile(
            r'Started (?:gdm|sddm|plasmalogin|greetd|lightdm|display-manager)\.service|'
            r'Started (?:(?:KDE )?Plasma Login Manager|GNOME Display Manager|Simple Desktop Display Manager|Display Manager|Light Display Manager|Greeter daemon)|'
            r'Reached target (?:graphical\.target|Graphical Interface)'
        )),
        ('multi_user', re.compile(r'Reached target (?:multi-user\.target|Multi-User System)')),
        ('login_prompt', re.compile(r'Started (?:getty@tty1|serial-getty@ttyAMA0|kmsconvt@tty1)\.service|login:')),
        ('power_down_start', re.compile(
            r'Reached target (?:poweroff|reboot|shutdown)\.target|'
            r'systemd-shutdown\[|Starting (?:systemd-poweroff|systemd-reboot)\.service'
        )),
        ('sysrq_sync_done', re.compile(r'Emergency Sync complete')),
        ('sysrq_ro_done', re.compile(r'Emergency Remount complete')),
        ('power_down_done', re.compile(r'reboot: Power down|reboot: Restarting system|System halted')),
    ]
    cut_re = re.compile(cut_on_pattern) if cut_on_pattern else None
    emergency_re = re.compile(
        r'emergency\.target|dracut-emergency\.service|Entering emergency mode|'
        r'aurora-root: This installation|aurora-root: inconsistent|'
        r'aurora-initrd-root\.service: Failed|aurora-firstboot\.service: Failed|'
        r'You are in emergency mode'
    )

    try:
        with open(serial_log_path, 'wb') as logf:
            buf = b''
            deadline = t0 + timeout_s
            while time.monotonic() < deadline:
                now = time.monotonic()
                if cut_triggered_at is not None and now >= cut_triggered_at:
                    proc.kill()
                    proc.wait()
                    killed_for_cut = True
                    markers['power_cut_injected'] = round(now - t0, 2)
                    break

                # Drive tty1 text/desktop-disk wizard via QMP send-key when needed.
                if drive_wizard and cut_re is None and wizard_next_at is not None and now >= wizard_next_at:
                    dt_w = round(now - t0, 2)
                    try:
                        if firstboot_mode == 'text':
                            if wizard_stage == 1:
                                qmp_send_text(qmp_sock, owner_user + '\n')
                                markers['wizard_sent_user'] = dt_w
                                print(f'  [{dt_w:6.1f}s] wizard: sent username', flush=True)
                                wizard_stage = 2
                                wizard_next_at = now + 4.0
                            elif wizard_stage == 2:
                                qmp_send_text(qmp_sock, '\n')  # default hostname [aurora]
                                markers['wizard_sent_host'] = dt_w
                                print(f'  [{dt_w:6.1f}s] wizard: sent hostname', flush=True)
                                wizard_stage = 3
                                wizard_next_at = now + 4.0
                            elif wizard_stage == 3:
                                qmp_send_text(qmp_sock, owner_pass + '\n')
                                markers['wizard_sent_pass1'] = dt_w
                                print(f'  [{dt_w:6.1f}s] wizard: sent password', flush=True)
                                wizard_stage = 4
                                wizard_next_at = now + 4.0
                            elif wizard_stage == 4:
                                qmp_send_text(qmp_sock, owner_pass + '\n')
                                markers['wizard_sent_pass2'] = dt_w
                                print(f'  [{dt_w:6.1f}s] wizard: sent password confirm', flush=True)
                                wizard_stage = 5
                                wizard_next_at = now + 20.0
                            elif wizard_stage >= 5:
                                if 'firstboot_done' not in markers:
                                    qmp_send_text(qmp_sock, '\n')
                                    markers[f'wizard_sent_ack_{wizard_stage - 4}'] = dt_w
                                    wizard_stage += 1
                                    wizard_next_at = now + 15.0 if wizard_stage <= 20 else None
                                else:
                                    wizard_next_at = None
                        elif firstboot_mode in ('desktop', 'preprovisioned-disk'):
                            if wizard_stage == 1:
                                qmp_send_text(qmp_sock, owner_pass + '\n')
                                markers['wizard_sent_disk_pass1'] = dt_w
                                print(f'  [{dt_w:6.1f}s] wizard: sent disk password', flush=True)
                                wizard_stage = 2
                                wizard_next_at = now + 4.0
                            elif wizard_stage == 2:
                                qmp_send_text(qmp_sock, owner_pass + '\n')
                                markers['wizard_sent_disk_pass2'] = dt_w
                                print(f'  [{dt_w:6.1f}s] wizard: sent disk password confirm', flush=True)
                                wizard_stage = 3
                                wizard_next_at = now + 20.0
                            elif wizard_stage >= 3:
                                if 'firstboot_done' not in markers:
                                    qmp_send_text(qmp_sock, '\n')
                                    markers[f'wizard_sent_ack_{wizard_stage - 2}'] = dt_w
                                    wizard_stage += 1
                                    wizard_next_at = now + 15.0 if wizard_stage <= 20 else None
                                else:
                                    wizard_next_at = None
                    except (OSError, TimeoutError, RuntimeError) as exc:
                        print(f'  [{dt_w:6.1f}s] wizard QMP retry after: {exc}', flush=True)
                        wizard_next_at = time.monotonic() + 10.0

                if proc.poll() is not None:
                    rem = proc.stdout.read()
                    if rem:
                        logf.write(rem)
                        logf.flush()
                    break

                r, _, _ = select.select([proc.stdout], [], [], 0.5)
                if r:
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    logf.write(chunk)
                    logf.flush()
                    buf += chunk
                    while b'\n' in buf:
                        line, buf = buf.split(b'\n', 1)
                        txt = strip_ansi(line.decode('utf-8', 'replace')).rstrip('\r')
                        dt = round(time.monotonic() - t0, 2)

                        for name, pat in patterns:
                            if name not in markers and pat.search(txt):
                                markers[name] = dt
                                print(f'  [{dt:6.1f}s] {name}: {txt[:130]}', flush=True)

                        mode_val = parse_firstboot_mode(txt)
                        if mode_val and firstboot_mode is None:
                            firstboot_mode = mode_val
                            markers['firstboot_mode'] = firstboot_mode
                            print(f'  [{dt:6.1f}s] firstboot_mode={firstboot_mode}', flush=True)
                            if drive_wizard and cut_re is None and firstboot_mode in ('text', 'desktop', 'preprovisioned-disk'):
                                wizard_stage = 1
                                wizard_next_at = time.monotonic() + (4.0 if info['kvm'] else 20.0)

                        if unlock_pass and not unlock_sent and UNLOCK_PROMPT.search(txt):
                            time.sleep(1.0)
                            # Send unlock passphrase to both tty1 (QMP) and serial console
                            try:
                                qmp_send_text(qmp_sock, unlock_pass + '\n')
                            except Exception:
                                pass
                            try:
                                proc.stdin.write((unlock_pass + '\n').encode())
                                proc.stdin.flush()
                            except Exception:
                                pass
                            unlock_sent = True
                            markers['sent_unlock_pass'] = dt
                            print(f'  [{dt:6.1f}s] sent unlock passphrase', flush=True)

                        if cut_re and cut_triggered_at is None and cut_re.search(txt):
                            cut_triggered_at = time.monotonic() + cut_delay_s
                            markers['cut_matched'] = dt
                            print(f'  [{dt:6.1f}s] POWER CUT ARMED (+{cut_delay_s}s) on: {txt[:110]}', flush=True)

                        if emergency_re.search(txt):
                            emergency_hit = True
                            failure_lines.append(txt[:200])
                            print(f'  [{dt:6.1f}s] FAILURE: {txt[:150]}', flush=True)

                # Done criteria for non-cut boot: reached target and finished firstboot + deferred initrd!
                if cut_re is None:
                    reached_target = should_request_powerdown(markers)
                    if reached_target and target_reached_at is None:
                        target_reached_at = time.monotonic()
                        markers['target_ready'] = round(target_reached_at - t0, 2)
                        deadline = max(deadline, target_reached_at + settle_s + 10.0)
                    if target_reached_at is not None:
                        since_target = time.monotonic() - target_reached_at
                        pre_shutdown_wait = 3.0 if (info['kvm'] or settle_s <= 60.0) else 8.0
                        # Tier 1: switch away from any graphical VT and send Ctrl+Alt+Del so systemd
                        # runs a full clean reboot.target (exits QEMU cleanly under -no-reboot without
                        # tripping Mac HandlePowerKey=suspend).
                        if shutdown_stage == 0 and since_target >= pre_shutdown_wait:
                            shutdown_stage = 1
                            try:
                                qmp_send_keys(qmp_sock, ['ctrl', 'alt', 'f3'])
                                time.sleep(0.5)
                                qmp_send_keys(qmp_sock, ['ctrl', 'alt', 'delete'])
                            except Exception:
                                pass
                        # Tier 2: if guest ignored Ctrl+Alt+Del, cleanly flush & remount RO via kernel
                        # SysRq (sysrq_always_enabled=1 on VM cmdline) and power off.
                        elif (
                            shutdown_stage == 1
                            and 'power_down_start' not in markers
                            and since_target >= pre_shutdown_wait + (12.0 if info['kvm'] else 25.0)
                        ):
                            shutdown_stage = 2
                            sysrq_step = 1
                            sysrq_next_at = time.monotonic()
                        if sysrq_step > 0 and sysrq_next_at is not None:
                            advance = time.monotonic() >= sysrq_next_at
                            if sysrq_step == 2 and 'sysrq_sync_done' in markers:
                                advance = True
                            elif sysrq_step == 3 and 'sysrq_ro_done' in markers:
                                advance = True
                            if advance:
                                key = {1: 's', 2: 'u', 3: 'o'}.get(sysrq_step)
                                if key:
                                    try:
                                        qmp_send_keys(qmp_sock, ['alt', 'sysrq', key])
                                    except Exception:
                                        pass
                                    sysrq_step += 1
                                    sysrq_next_at = time.monotonic() + (4.0 if info['kvm'] else 10.0) if sysrq_step <= 3 else None
                        # Wait for QEMU to exit cleanly on reboot: Power down / Restarting system.
                        if since_target >= settle_s:
                            break
                    if emergency_hit and len(failure_lines) >= 2:
                        break
    finally:
        clean_poweroff = (proc.poll() is not None) or ('power_down_done' in markers)
        if proc.poll() is None:
            if cut_re is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            else:
                proc.kill()
                proc.wait()
        qmp_sock.unlink(missing_ok=True)

    return {
        'elapsed_s': round(time.monotonic() - t0, 2),
        'markers': markers,
        'firstboot_mode': firstboot_mode,
        'killed_for_cut': killed_for_cut,
        'clean_poweroff': clean_poweroff,
        'emergency': emergency_hit,
        'failures': failure_lines,
    }


def sudo_is_file(path):
    return run(['test', '-f', path], sudo=True, check=False).returncode == 0


def sudo_exists(path):
    return run(['test', '-e', path], sudo=True, check=False).returncode == 0


def sudo_read_text(path):
    r = run(['cat', path], sudo=True, capture=True, check=False)
    return r.stdout if r.returncode == 0 else None


def verify_disk_offline(
    info,
    overlay_path,
    *,
    owner_pass='AuroraVm2026',
    expect_wizard_done=True,
    extract_boot_to=None,
):
    """Attach qcow2 read-only via qemu-nbd (or losetup fallback) + dmsetup and verify UUIDs, LUKS, Btrfs grow, and files."""
    run(['modprobe', 'nbd', 'max_part=0'], sudo=True, check=False)
    run(['modprobe', 'dm_mod'], sudo=True, check=False)
    nbd_dev = None
    nbd_candidates = [
        f'/dev/{p.name}'
        for p in sorted(Path('/sys/block').glob('nbd*'))
        if re.fullmatch(r'nbd[0-9]+', p.name) and not (p / 'pid').exists()
    ]

    prefix = 'aurora-vmv-' + secrets.token_hex(4)
    mappings = []
    mounts = []
    luks_name = None
    loop_dev = None
    tmp_dir = Path(tempfile.mkdtemp(prefix='aurora-vm-verify-'))
    results = {}

    def wait_blk_size(dev, expected):
        end = time.monotonic() + 15
        while time.monotonic() < end:
            r = run(['blockdev', '--getsize64', dev], sudo=True, capture=True, check=False)
            if r.returncode == 0 and r.stdout.strip() == str(expected):
                return
            time.sleep(0.1)
        raise RuntimeError(f'{dev} did not reach expected size {expected}')

    for cand in nbd_candidates:
        r = run(['qemu-nbd', '--read-only', f'--connect={cand}', '--format=qcow2', overlay_path], sudo=True, check=False)
        if r.returncode == 0:
            nbd_dev = cand
            break
    if nbd_dev:
        backing_dev = nbd_dev
    else:
        raw_flat = tmp_dir / 'verify.raw'
        run(['qemu-img', 'convert', '-f', 'qcow2', '-O', 'raw', overlay_path, raw_flat])
        loop_dev = run(
            ['losetup', '--read-only', '--find', '--show', '-b', '4096', raw_flat],
            sudo=True, capture=True,
        ).stdout.strip()
        backing_dev = loop_dev
    try:
        total_size = Path(info['base_raw']).stat().st_size
        wait_blk_size(backing_dev, total_size)
        parts = [
            ('esp', info['p1_offset'], info['p1_bytes']),
            ('boot', info['p2_offset'], info['p2_bytes']),
            ('root', info['p3_offset'], info['p3_bytes']),
        ]
        dev_map = {}
        for label, off, length in parts:
            name = f'{prefix}-{label}'
            table = f'0 {length // 512} linear {backing_dev} {off // 512}'
            run(['dmsetup', '--noudevsync', 'create', name, '--readonly', '--table', table], sudo=True)
            mappings.append(name)
            run(['dmsetup', 'mknodes', name], sudo=True)
            blk = f'/dev/mapper/{name}'
            wait_blk_size(blk, length)
            dev_map[label] = blk

        boot_uuid = run(['blkid', '-p', '-s', 'UUID', '-o', 'value', dev_map['boot']], sudo=True, capture=True).stdout.strip()
        results['boot_uuid'] = boot_uuid
        results['boot_uuid_ok'] = (boot_uuid == info['new_boot_uuid'])

        boot_mnt = tmp_dir / 'boot'
        boot_mnt.mkdir()
        run(['mount', '-o', 'ro,noload', dev_map['boot'], boot_mnt], sudo=True)
        mounts.append(boot_mnt)

        state_file = boot_mnt / 'omarchy/encrypt.state'
        state_txt = sudo_read_text(state_file)
        results['encrypt_state'] = state_txt.strip() if state_txt is not None else None

        is_luks = (run(['cryptsetup', 'isLuks', dev_map['root']], sudo=True, check=False).returncode == 0)
        results['root_is_luks'] = is_luks
        if info['encrypt'] and not is_luks:
            raise AssertionError('Expected Root to be LUKS2 encrypted after first boot')

        if is_luks:
            luks_name = f'{prefix}-luks'
            boot_key = boot_mnt / 'omarchy/luks-key'
            opened = False
            if sudo_is_file(boot_key):
                r = run(['cryptsetup', 'open', '--readonly', '--key-file', boot_key, dev_map['root'], luks_name], sudo=True, check=False)
                opened = (r.returncode == 0)
                if opened:
                    results['unlock_method'] = 'boot_key'
            if not opened and owner_pass:
                r = run(['cryptsetup', 'open', '--readonly', '--key-file=-', dev_map['root'], luks_name],
                        input_text=owner_pass, sudo=True, check=False)
                opened = (r.returncode == 0)
                if opened:
                    results['unlock_method'] = 'owner_pass'
            if not opened:
                raise AssertionError('Could not unlock LUKS2 Root with either boot key or owner password')
            root_btrfs_dev = f'/dev/mapper/{luks_name}'
        else:
            root_btrfs_dev = dev_map['root']

        # Inspect Btrfs superblock
        super_out = run(['btrfs', 'inspect-internal', 'dump-super', root_btrfs_dev], sudo=True, capture=True).stdout
        fields = {}
        for line in super_out.splitlines():
            parts_l = line.split()
            if len(parts_l) >= 2 and parts_l[0] in ('fsid', 'metadata_uuid', 'flags', 'total_bytes', 'dev_item.total_bytes'):
                fields[parts_l[0]] = parts_l[1]
        fsid = fields.get('fsid', '')
        meta_uuid = fields.get('metadata_uuid', '')
        flags = int(fields.get('flags', '0x0'), 16)
        total_bytes = int(fields.get('total_bytes', '0'))

        results['root_fsid'] = fsid
        results['root_metadata_uuid'] = meta_uuid
        results['root_flags'] = hex(flags)
        results['root_total_bytes'] = total_bytes
        results['root_orig_bytes'] = info['root_orig_bytes']
        results['root_uuid_ok'] = (fsid == info['new_root_uuid'])
        results['metadata_uuid_is_image'] = (
            (meta_uuid == info['image_root_uuid']) if info['has_install_ids'] else True
        )
        results['changing_flags_clear'] = ((flags & (CHANGING_FSID | CHANGING_FSID_V2)) == 0)
        results['root_grew'] = (total_bytes > info['root_orig_bytes'])

        chk = run(['btrfs', 'check', '--readonly', root_btrfs_dev], sudo=True, capture=True, check=False)
        results['btrfs_check_ok'] = (chk.returncode == 0)

        root_mnt = tmp_dir / 'root'
        root_mnt.mkdir()
        mounted_root = False
        for opts in ('ro,subvol=root,norecovery', 'ro,subvol=@,norecovery', 'ro,norecovery'):
            r = run(['mount', '-o', opts, root_btrfs_dev, root_mnt], sudo=True, check=False, capture=True)
            if r.returncode == 0:
                mounted_root = True
                break
        if not mounted_root:
            raise RuntimeError(f'Could not mount root Btrfs filesystem {root_btrfs_dev}')
        mounts.append(root_mnt)

        fb = root_mnt / 'var/lib/aurora/firstboot'
        results['ids_changed_cleared'] = not sudo_exists(fb / 'ids-changed')
        results['pending_cleared'] = not sudo_exists(fb / 'pending')
        complete_txt = sudo_read_text(fb / 'complete')
        results['complete_file'] = complete_txt.strip() if complete_txt is not None else None
        results['desktop_marker'] = sudo_is_file(fb / 'desktop')

        fstab_path = root_mnt / 'etc/fstab'
        layout_path = root_mnt / 'etc/aurora/image-layout'
        fstab = sudo_read_text(fstab_path)
        layout = sudo_read_text(layout_path)
        if info['has_install_ids']:
            results['fstab_rewritten'] = (
                (info['new_root_uuid'] in fstab and info['image_root_uuid'] not in fstab)
                if fstab is not None else True
            )
            results['layout_rewritten'] = (
                (f"root_uuid={info['new_root_uuid']}" in layout and
                 f"boot_uuid={info['new_boot_uuid']}" in layout)
                if layout is not None else True
            )
        else:
            results['fstab_rewritten'] = True
            results['layout_rewritten'] = True

        if extract_boot_to is not None:
            esp_mnt = tmp_dir / 'esp'
            esp_mnt.mkdir()
            run(['mount', '-o', f'ro,uid={os.getuid()},gid={os.getgid()}', dev_map['esp'], esp_mnt], sudo=True)
            mounts.append(esp_mnt)
            rk, ri, rcmd, rsrc = extract_boot_artifacts(dev_map['boot'], esp_mnt, extract_boot_to, sudo=True)
            results['rebuilt_boot'] = {
                'kernel': str(rk),
                'initrd': str(ri),
                'cmdline': rcmd,
                'source': rsrc,
                'cmdline_uses_new_root_uuid': (
                    (info['new_root_uuid'] in rcmd and info['image_root_uuid'] not in rcmd)
                    if info['has_install_ids'] and 'root=UUID=' in rcmd else True
                ),
            }

        results['all_ok'] = all([
            results['boot_uuid_ok'],
            results['root_uuid_ok'],
            results['metadata_uuid_is_image'],
            results['changing_flags_clear'],
            results['root_grew'],
            results['btrfs_check_ok'],
            results['ids_changed_cleared'],
            results['fstab_rewritten'],
            results['layout_rewritten'],
            (results['pending_cleared'] if expect_wizard_done else True),
        ])
        return results
    finally:
        for m in reversed(mounts):
            run(['umount', m], sudo=True, check=False)
        if luks_name:
            run(['cryptsetup', 'close', luks_name], sudo=True, check=False)
        for name in reversed(mappings):
            run(['dmsetup', '--noudevsync', 'remove', name], sudo=True, check=False)
        if nbd_dev:
            run(['qemu-nbd', '--disconnect', nbd_dev], sudo=True, check=False)
        if loop_dev:
            run(['losetup', '-d', loop_dev], sudo=True, check=False)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def run_suite(
    payload_dir,
    work_dir,
    *,
    encrypt=True,
    cuts=('id', 'v2', 'luks', 'firstboot'),
    timeout_s=900,
    nice=True,
    extra_cmdline='',
    cleanup_payload_dir=False,
):
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    print(f'=== Building base disk from {payload_dir} ===', flush=True)
    t_prep = time.monotonic()
    unpacked = Path(payload_dir) / 'unpacked'
    stage2 = check_stage2_device_trees((unpacked if unpacked.is_dir() else Path(payload_dir)) / 'esp')
    print(f"Stage 2 device trees: {'PASS' if stage2['passed'] else 'FAIL ' + '; '.join(stage2['failures'])}", flush=True)
    info = build_base_disk(payload_dir, work_dir, encrypt=encrypt)
    if cleanup_payload_dir:
        shutil.rmtree(payload_dir, ignore_errors=True)
    prep_s = round(time.monotonic() - t_prep, 2)
    print(f"Prepared {info['profile']} ({info['boot_source']}, page_size={info['page_size']}, "
          f"install_ids={info['has_install_ids']}, accel={'kvm' if info['kvm'] else 'tcg'}) in {prep_s}s", flush=True)

    report = {
        'profile': info['profile'],
        'layout_kind': info['layout_kind'],
        'boot_source': info['boot_source'],
        'page_size': info['page_size'],
        'acceleration': 'kvm' if info['kvm'] else 'tcg',
        'encrypt': encrypt,
        'has_install_ids': info['has_install_ids'],
        'prep_s': prep_s,
        'scenarios': {'stage2_device_trees': {'pass': stage2['passed'], 'failures': stage2['failures']}},
    }

    def new_overlay(name):
        ov = work_dir / f'{name}.qcow2'
        ov.unlink(missing_ok=True)
        run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'raw', '-b', info['base_raw'], ov], capture=True)
        return ov

    def safe_verify(ov_path, boot_res, *, extract_boot_to=None):
        if boot_res['emergency']:
            return {'all_ok': False, 'error': 'boot entered emergency.target'}
        try:
            return verify_disk_offline(info, ov_path, extract_boot_to=extract_boot_to)
        except Exception as exc:
            return {'all_ok': False, 'error': f'{type(exc).__name__}: {exc}'}

    # 1. Clean uninterrupted first boot
    print(f"\n--- Scenario: clean ({info['profile']}) ---", flush=True)
    ov_clean = new_overlay('clean')
    clean_res = boot_vm(
        info, ov_clean, work_dir / 'clean.serial.log',
        timeout_s=timeout_s, nice=nice, extra_cmdline=extra_cmdline,
    )
    rebuilt_boot_dir = work_dir / 'rebuilt-boot'
    clean_verify = safe_verify(ov_clean, clean_res, extract_boot_to=rebuilt_boot_dir)
    clean_ok = (not clean_res['emergency']) and clean_verify['all_ok'] and any(
        k in clean_res['markers'] for k in ('display_manager', 'multi_user', 'login_prompt')
    )
    report['scenarios']['clean'] = {
        'pass': clean_ok,
        'boot': clean_res,
        'verify': clean_verify,
    }
    print(f"Scenario clean: {'PASS' if clean_ok else 'FAIL'} ({clean_res['elapsed_s']}s) "
          f"verify={clean_verify['all_ok']} clean_poweroff={clean_res['clean_poweroff']}", flush=True)

    # 1b. Second boot check on the completed clean disk using its REBUILT initrd & rewritten cmdline
    if clean_ok:
        print(f"\n--- Scenario: second_boot ({info['profile']}) ---", flush=True)
        rb = clean_verify.get('rebuilt_boot') or {}
        tcg_extra = '' if info['kvm'] else 'systemd.default_device_timeout_sec=300'
        sec_extra = ' '.join(p for p in (tcg_extra, extra_cmdline) if p).strip()
        sec_cmdline = sanitize_cmdline_for_vm(
            rb.get('cmdline') or info['image_cmdline'].replace(info['image_root_uuid'], info['new_root_uuid']),
            info['new_root_uuid'],
            extra_cmdline=sec_extra,
        )
        unlock_pw = 'AuroraVm2026' if clean_verify.get('unlock_method') == 'owner_pass' else None
        sec_res = boot_vm(
            info, ov_clean, work_dir / 'second_boot.serial.log',
            kernel=rb.get('kernel') or info['kernel'],
            initrd=rb.get('initrd') or info['initrd'],
            cmdline=sec_cmdline, timeout_s=360, nice=nice,
            drive_wizard=False, unlock_pass=unlock_pw, settle_s=60.0,
        )
        sec_ok = (not sec_res['emergency']) and any(
            k in sec_res['markers'] for k in ('display_manager', 'multi_user', 'login_prompt')
        )
        report['scenarios']['second_boot'] = {'pass': sec_ok, 'boot': sec_res}
        print(f"Scenario second_boot: {'PASS' if sec_ok else 'FAIL'} ({sec_res['elapsed_s']}s)", flush=True)
    ov_clean.unlink(missing_ok=True)
    shutil.rmtree(rebuilt_boot_dir, ignore_errors=True)

    # 2. Power-cut scenarios (include kernel Btrfs/kmsg fallbacks for Plymouth-active boots)
    cut_specs = {
        'id': (
            'cut_mid_id_change',
            r"aurora-root: Root \S+: UUID |aurora-root: replaced the image's IDs|BTRFS info \(device [^)]+\): first mount of filesystem ",
            0.0,
        ),
        'luks': (
            'cut_mid_luks_reencrypt',
            r'aurora-root: encrypting in place|BTRFS info \(device [^)]+\): resize device \S+ \(devid 1\) from ',
            12.0,
        ),
        'firstboot': ('cut_mid_firstboot', r'Starting (?:aurora-firstboot\.service|Aurora first-boot setup)', 2.0),
    }

    for cut_key in cuts:
        if cut_key == 'v2':
            if not info['has_install_ids']:
                report['scenarios']['cut_mid_btrfstune_v2'] = {'pass': True, 'skipped': 'no aurora_install_ids'}
                continue
            print(f"\n--- Scenario: cut_mid_btrfstune_v2 ({info['profile']}) ---", flush=True)
            # Copy sparse raw to flip CHANGING_FSID_V2 directly on primary superblock
            ov_v2_raw = work_dir / 'cut_v2.raw'
            run(['cp', '--sparse=always', '--reflink=auto', info['base_raw'], ov_v2_raw])
            set_btrfs_super_flags(ov_v2_raw, info['p3_offset'], CHANGING_FSID_V2)
            ov_v2 = work_dir / 'cut_v2.qcow2'
            ov_v2.unlink(missing_ok=True)
            run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'raw', '-b', ov_v2_raw, ov_v2], capture=True)
            res = boot_vm(
                info, ov_v2, work_dir / 'cut_v2.serial.log',
                timeout_s=timeout_s, nice=nice, extra_cmdline=extra_cmdline,
            )
            ver = safe_verify(ov_v2, res)
            ok = (not res['emergency']) and ver['all_ok'] and any(
                k in res['markers'] for k in ('display_manager', 'multi_user', 'login_prompt')
            )
            report['scenarios']['cut_mid_btrfstune_v2'] = {'pass': ok, 'recovery_boot': res, 'verify': ver}
            print(f"Scenario cut_mid_btrfstune_v2: {'PASS' if ok else 'FAIL'} ({res['elapsed_s']}s)", flush=True)
            ov_v2.unlink(missing_ok=True)
            ov_v2_raw.unlink(missing_ok=True)
            continue

        if cut_key not in cut_specs:
            continue
        scen_name, pattern, delay = cut_specs[cut_key]
        if cut_key == 'id' and not info['has_install_ids']:
            report['scenarios'][scen_name] = {'pass': True, 'skipped': 'no aurora_install_ids'}
            continue
        if cut_key == 'luks' and not encrypt:
            report['scenarios'][scen_name] = {'pass': True, 'skipped': 'encrypt=0'}
            continue

        print(f"\n--- Scenario: {scen_name} ({info['profile']}) ---", flush=True)
        ov = new_overlay(scen_name)
        cut_boot = boot_vm(
            info, ov, work_dir / f'{scen_name}.cut.serial.log',
            timeout_s=timeout_s, nice=nice, extra_cmdline=extra_cmdline,
            cut_on_pattern=pattern, cut_delay_s=delay, drive_wizard=False,
        )
        if not cut_boot['killed_for_cut']:
            report['scenarios'][scen_name] = {
                'pass': False,
                'error': 'Power-cut trigger pattern never matched before boot ended',
                'cut_boot': cut_boot,
            }
            print(f"Scenario {scen_name}: FAIL (cut trigger never fired)", flush=True)
            ov.unlink(missing_ok=True)
            continue
        print(f"  Power cut injected at {cut_boot['elapsed_s']}s; booting recovery...", flush=True)
        rec_boot = boot_vm(
            info, ov, work_dir / f'{scen_name}.recovery.serial.log',
            timeout_s=timeout_s, nice=nice, extra_cmdline=extra_cmdline,
        )
        ver = safe_verify(ov, rec_boot)
        ok = (not rec_boot['emergency']) and ver['all_ok'] and any(
            k in rec_boot['markers'] for k in ('display_manager', 'multi_user', 'login_prompt')
        )
        report['scenarios'][scen_name] = {
            'pass': ok,
            'cut_boot': cut_boot,
            'recovery_boot': rec_boot,
            'verify': ver,
        }
        print(f"Scenario {scen_name}: {'PASS' if ok else 'FAIL'} "
              f"(cut={cut_boot['elapsed_s']}s, recovery={rec_boot['elapsed_s']}s)", flush=True)
        ov.unlink(missing_ok=True)

    report['all_pass'] = all(s.get('pass', False) for s in report['scenarios'].values())
    (work_dir / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def unpack_payload_zip(zip_or_part, out_dir, *, unlink_parts=False):
    """Unpack a payload zip (or .zip.part00..N) sparsely into out_dir/unpacked."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    p = Path(zip_or_part)
    if '.zip.part' in p.name:
        base_zip_name = p.name.split('.zip.part')[0] + '.zip'
        parts = sorted(p.parent.glob(base_zip_name + '.part*'))
        combined = out_dir / base_zip_name
        with open(combined, 'wb') as out:
            for part in parts:
                with open(part, 'rb') as inp:
                    shutil.copyfileobj(inp, out, 8 * 1024 * 1024)
                if unlink_parts:
                    part.unlink(missing_ok=True)
        zip_path = combined
        remove_zip = True
    else:
        zip_path = p
        remove_zip = False

    unpacked = out_dir / 'unpacked'
    unpacked.mkdir(exist_ok=True)
    zero_block = bytes(1024 * 1024)
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            if member.is_dir():
                (unpacked / member.filename).mkdir(parents=True, exist_ok=True)
                continue
            # Skip redundant per-board Stage 2 blobs while keeping boot.bin
            if member.filename.startswith('esp/m1n1/boot-') and member.filename.endswith('.bin'):
                continue
            target = unpacked / member.filename
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, open(target, 'wb') as dst:
                if member.filename in ('boot.img', 'root.img'):
                    dst.truncate(member.file_size)
                    pos = 0
                    while True:
                        buf = src.read(1024 * 1024)
                        if not buf:
                            break
                        if buf != (zero_block if len(buf) == 1024 * 1024 else bytes(len(buf))):
                            dst.seek(pos)
                            dst.write(buf)
                        pos += len(buf)
                else:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
    if remove_zip:
        zip_path.unlink(missing_ok=True)
    return out_dir


def download_release(spec, work_dir):
    """Download a GitHub payload release <owner/repo>@<tag> into work_dir/payload."""
    if '@' not in spec:
        raise ValueError(f'Release spec must be <owner/repo>@<tag>: {spec!r}')
    repo, tag = spec.split('@', 1)
    if not _ALLOWED_RELEASE_REPO_RE.fullmatch(repo):
        raise ValueError(f'Release repository must be under aurora-silicon/*: {repo!r}')
    if not re.fullmatch(r'[A-Za-z0-9._-]+', tag):
        raise ValueError(f'Invalid release tag: {tag!r}')
    pdir = Path(work_dir) / 'payload'
    pdir.mkdir(parents=True, exist_ok=True)
    run(['gh', 'release', 'download', tag, '-R', repo, '-D', pdir,
         '-p', 'installer-data-*.json', '-p', '*.zip.part*', '-p', '*.zip', '--clobber'])
    parts = sorted(pdir.glob('*.zip.part00')) or sorted(pdir.glob('*.zip'))
    if not parts:
        raise FileNotFoundError(f'No payload zip downloaded from {spec}')
    unpack_payload_zip(parts[0], pdir, unlink_parts=True)
    return pdir


def main():
    parser = argparse.ArgumentParser(description='QEMU aarch64 16K-page first-boot QA harness')
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument('--payload-dir', help='Directory containing installer-data-*.json and unpacked/{esp,boot.img,root.img}')
    src.add_argument('--release', help='GitHub payload release <owner/repo>@<tag>')
    parser.add_argument('--work-dir', required=True, help='Working directory for disk images, logs, and report.json')
    parser.add_argument('--encrypt', type=int, choices=(0, 1), default=1, help='Set install.conf encrypt=0|1 (default 1)')
    parser.add_argument('--cuts', default='id,v2,luks,firstboot',
                        help='Comma-separated power cuts to inject: id,v2,luks,firstboot or none')
    parser.add_argument('--timeout', type=int, default=900, help='Per-boot timeout in seconds (default 900)')
    parser.add_argument('--extra-cmdline', default='', help='Extra kernel command-line tokens appended only inside the VM')
    parser.add_argument('--no-nice', action='store_true', help='Do not wrap TCG QEMU with nice -n 19 ionice -c3')
    parser.add_argument('--keep-disk', action='store_true', help='Keep base.raw after completion')
    parser.add_argument('--cleanup-payload', action='store_true',
                        help='Delete payload_dir after base.raw is built')
    args = parser.parse_args()

    work_dir = Path(args.work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    if args.release:
        payload_dir = download_release(args.release, work_dir)
    else:
        payload_dir = Path(args.payload_dir).resolve()
        if not (payload_dir / 'unpacked').is_dir() and not (payload_dir / 'root.img').is_file():
            parts = sorted(payload_dir.glob('*.zip.part00')) or sorted(payload_dir.glob('*.zip'))
            if parts:
                unpack_payload_zip(parts[0], payload_dir)

    cuts = () if args.cuts.strip().lower() in ('', 'none') else tuple(c.strip() for c in args.cuts.split(',') if c.strip())
    report = run_suite(
        payload_dir,
        work_dir,
        encrypt=bool(args.encrypt),
        cuts=cuts,
        timeout_s=args.timeout,
        nice=not args.no_nice,
        extra_cmdline=args.extra_cmdline,
        cleanup_payload_dir=bool(args.release or args.cleanup_payload),
    )
    if not args.keep_disk:
        (work_dir / 'base.raw').unlink(missing_ok=True)
    print('\n=== SUMMARY ===')
    print(json.dumps({
        'profile': report['profile'],
        'page_size': report['page_size'],
        'acceleration': report['acceleration'],
        'all_pass': report['all_pass'],
        'scenarios': {k: {'pass': v.get('pass'), 'skipped': v.get('skipped')} for k, v in report['scenarios'].items()},
    }, indent=2))
    sys.exit(0 if report['all_pass'] else 1)


if __name__ == '__main__':
    main()
