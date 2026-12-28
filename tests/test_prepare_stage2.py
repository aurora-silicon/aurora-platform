import gzip
import hashlib
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load_prepare_stage2():
    spec = importlib.util.spec_from_file_location("prepare_stage2", ROOT / "images/prepare-stage2.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prepare_stage2 = load_prepare_stage2()


def device_tree(compatible):
    """Build a minimal valid FDT blob with a root compatible property."""
    value = b"\0".join(item.encode("ascii") for item in compatible) + b"\0"
    strings = b"compatible\0"
    pad = (-len(value)) & 3
    struct_block = (
        struct.pack(">I", 1) + b"\0\0\0\0"
        + struct.pack(">III", 3, len(value), 0) + value + b"\0" * pad
        + struct.pack(">II", 2, 9)
    )
    header_size = 40
    rsvmap = b"\0" * 16
    struct_offset = header_size + len(rsvmap)
    strings_offset = struct_offset + len(struct_block)
    total = strings_offset + len(strings)
    header = struct.pack(
        ">10I",
        0xD00DFEED, total, struct_offset, strings_offset, header_size,
        17, 16, 0, len(strings), len(struct_block),
    )
    return header + rsvmap + struct_block + strings


class PrepareStage2Tests(unittest.TestCase):
    def test_root_compatible_matches_j_and_k_boards(self):
        for board, chip in (
            ("j700", "t8140"),
            ("j616s", "t6040"),
            ("j714s", "t6050"),
            ("k114s", "t6050"),
            ("k114c", "t6051"),
            ("k116s", "t6050"),
            ("k116c", "t6051"),
        ):
            with self.subTest(board=board):
                blob = device_tree([f"apple,{board}", f"apple,{chip}", "apple,arm-platform"])
                self.assertEqual(prepare_stage2.root_compatible(blob), board)

    def test_root_compatible_ignores_non_board_entries(self):
        for compat in (
            ["apple,t6050", "apple,arm-platform"],
            ["apple,x114s", "apple,arm-platform"],
            ["vendor,k114s", "apple,arm-platform"],
            ["apple,k", "apple,arm-platform"],
        ):
            with self.subTest(compat=compat):
                self.assertIsNone(prepare_stage2.root_compatible(device_tree(compat)))

    def test_prepare_writes_per_board_payloads_for_j_and_k_boards(self):
        aura = b"AURA-STAGE2-HEADER"
        trailer = gzip.compress(b"UBOOT-NEXT-STAGE", mtime=0)
        trees = [
            ("j700", device_tree(["apple,j700", "apple,t8140", "apple,arm-platform"])),
            ("k114s", device_tree(["apple,k114s", "apple,t6050", "apple,arm-platform"])),
            ("k114s", device_tree(["apple,k114s", "apple,t6050", "fixture,variant"])),
            ("k114c", device_tree(["apple,k114c", "apple,t6051", "apple,arm-platform"])),
            ("k116s", device_tree(["apple,k116s", "apple,t6050", "apple,arm-platform"])),
            ("k116c", device_tree(["apple,k116c", "apple,t6051", "apple,arm-platform"])),
            (None, device_tree(["apple,t6050", "apple,arm-platform"])),
        ]
        combined_data = aura + b"".join(blob for _, blob in trees) + trailer

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            aura_path = root / "aura.bin"
            combined_path = root / "boot.bin"
            output = root / "out"
            aura_path.write_bytes(aura)
            combined_path.write_bytes(combined_data)

            manifest = prepare_stage2.prepare(combined_path, aura_path, output)

            self.assertEqual(manifest["deviceTreeCount"], len(trees))
            self.assertEqual(
                sorted(manifest["boards"]),
                ["j700ap", "k114cap", "k114sap", "k116cap", "k116sap"],
            )
            self.assertEqual(manifest["boards"]["k114sap"]["deviceTrees"], 2)
            for board in ("j700", "k114s", "k114c", "k116s", "k116c"):
                payload = (output / f"boot-{board}.bin").read_bytes()
                expected = aura + b"".join(blob for name, blob in trees if name == board) + trailer
                self.assertEqual(payload, expected)
                record = manifest["boards"][board + "ap"]
                self.assertEqual(record["member"], f"esp/m1n1/boot-{board}.bin")
                self.assertEqual(record["bytes"], len(expected))
                self.assertEqual(record["sha256"], hashlib.sha256(expected).hexdigest())


if __name__ == "__main__":
    unittest.main()
