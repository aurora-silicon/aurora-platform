# SPDX-License-Identifier: MIT
"""Short offline tests for the QEMU EFI component row."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import menu
else:
    import menu


def record(number: int, text: bytes) -> bytes:
    return number.to_bytes(8, "little") + text + b"\n\0"


def sample() -> bytes:
    return (record(100, menu.CPU) + record(101, b"Linux version 7.4.0-test (builder)")
            + record(102, menu.MODEL) + record(103, b"Kernel command line: quiet console=tty0"))


class MenuTests(unittest.TestCase):
    def test_fixed_fat_serial_requires_little_endian_readback(self):
        self.assertEqual(menu.fat_options("ABCD-1234"), ["-i", "ABCD1234"])
        for serial in ("abcd-1234", "ABCD1234", "0000-0000", "ABCD-1234 "):
            with self.assertRaises(ValueError):
                menu.fat_options(serial)
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk"
            disk.write_bytes(bytes(4096 + 67) + bytes.fromhex("3412cdab"))
            menu.check_fat_serial(disk, 1, "ABCD-1234")
            for start, serial in ((0, "ABCD-1234"), (1, "ABCD-1235"), (2, "ABCD-1234")):
                with self.assertRaises(ValueError):
                    menu.check_fat_serial(disk, start, serial)

    def test_formatted_messages(self):
        messages = menu.first_messages(sample())
        self.assertEqual(messages, [menu.CPU.decode(), "Linux version 7.4.0-test", menu.MODEL.decode()])
        menu.validate_start(messages, "7.4.0-test", b"Loading Linux ...")
        with self.assertRaisesRegex(ValueError, "release mismatch"):
            menu.validate_start(messages, "7.4.0", b"")

    def test_banner_is_not_boot(self):
        for data in (
            sample().replace(b"0000000000", b"%010lx"),
            sample().replace(menu.MODEL, b"Machine model: %s"),
            sample().replace(record(100, menu.CPU), record(97, menu.CPU)),
            sample().split(b"Kernel command line:")[0],
            sample().replace(b"quiet console=tty0", b"\0"),
        ):
            with self.subTest(data=data):
                self.assertFalse(menu.first_messages(data))

    def test_grub_error_even_if_boot_continues(self):
        with self.assertRaisesRegex(ValueError, "menu error"):
            menu.validate_start(menu.first_messages(sample()), "7.4.0-test",
                                b"\x1b[40merror: failure writing sector\r\n")

    def test_no_host_kernel_or_firmware_shortcut(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(menu.subprocess, "Popen") as popen:
            scratch = Path(tmp)
            popen.return_value.poll.return_value = 1
            with patch.object(menu.time, "sleep"), patch.object(menu, "RAM", 4096):
                with self.assertRaisesRegex(RuntimeError, "no formatted kernel messages"):
                    menu.emulate(scratch, scratch / "AAVMF.fd", scratch / "serial.log", 1)
            args = popen.call_args.args[0]
            self.assertEqual(args[args.index("-cpu") + 1], "cortex-a76")
            self.assertIn("file=disk,if=none,format=raw,id=disk", args)
            self.assertEqual(args[args.index("-nic") + 1], "none")
            for option in ("-kernel", "-initrd", "-append", "-dtb"):
                self.assertNotIn(option, args)

    def test_partition_scratch_file_without_kernel_notification(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / "esp"
            (esp / menu.EFI).parent.mkdir(parents=True)
            (esp / menu.EFI).write_bytes(b"EFI")
            (esp / "limine.conf").write_bytes(b"config")
            (root / "boot.img").write_bytes(bytes(4096))
            with patch.object(menu.subprocess, "run", side_effect=OSError("partition failed")) as run:
                with self.assertRaisesRegex(OSError, "partition failed"):
                    menu.build_disk(root, root)
            table = (b"label: gpt\nstart=256, size=131072, type=U\n"
                     b"start=131328, size=1, type=L\n")
            run.assert_called_once_with(("sfdisk", "--no-tell-kernel", "--sector-size", "4096", "disk"),
                                        cwd=root, input=table, check=True, stdout=menu.subprocess.PIPE, timeout=90)

    def test_missing_or_unexpected_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / "esp"
            (esp / "EFI/BOOT").mkdir(parents=True)
            (root / "boot.img").write_bytes(bytes(4096))
            with self.assertRaisesRegex(ValueError, "missing EFI"):
                menu.build_disk(root, root)
            (esp / menu.EFI).write_bytes(b"EFI")
            with self.assertRaisesRegex(ValueError, "no supported"):
                menu.build_disk(root, root)
            (esp / "limine.conf").symlink_to(root / "boot.img")
            with self.assertRaisesRegex(ValueError, "unexpected ESP"):
                menu.build_disk(root, root)


if __name__ == "__main__":
    unittest.main()
