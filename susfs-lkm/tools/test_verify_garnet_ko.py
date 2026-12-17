#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host unit tests for tools/verify_garnet_ko.py."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_garnet_ko as vg  # noqa: E402


class VerifyGarnetKernelTree(unittest.TestCase):
    def make_tree(self, tmp: Path):
        (tmp / "arch/arm64/configs").mkdir(parents=True)
        (tmp / "fs").mkdir()
        (tmp / "android").mkdir()
        (tmp / "Makefile").write_text("VERSION = 5\nPATCHLEVEL = 10\nSUBLEVEL = 269\n", encoding="utf-8")
        (tmp / "arch/arm64/configs/gki_defconfig").write_text(
            "\n".join(vg.REQUIRED_DEFCONFIG_FLAGS) + "\n", encoding="utf-8"
        )
        (tmp / "fs/Makefile").write_text(
            f"subdir-ccflags-y += -DANDROID_GKI_VFS_EXPORT_ONLY={vg.EXPECTED_VFS_NS}\n",
            encoding="utf-8",
        )
        (tmp / "android/abi_gki_aarch64.xml").write_text(
            "<abi-corpus>\n  <elf-symbol name='module_layout' crc='0x7c24b32d'/>\n</abi-corpus>\n",
            encoding="utf-8",
        )

    def test_valid_kernel_tree_passes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.make_tree(root)
            rep = vg.check_kernel_root(root)
            self.assertTrue(rep["ok"], rep)

    def test_missing_lto_flag_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.make_tree(root)
            cfg = root / "arch/arm64/configs/gki_defconfig"
            cfg.write_text(cfg.read_text().replace("CONFIG_LTO_CLANG_FULL=y\n", ""), encoding="utf-8")
            rep = vg.check_kernel_root(root)
            self.assertFalse(rep["ok"])
            self.assertIn("CONFIG_LTO_CLANG_FULL=y", " ".join(rep["errors"]))

    def test_wrong_module_layout_crc_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.make_tree(root)
            xml = root / "android/abi_gki_aarch64.xml"
            xml.write_text(xml.read_text().replace("0x7c24b32d", "0xdeadbeef"), encoding="utf-8")
            rep = vg.check_kernel_root(root)
            self.assertFalse(rep["ok"])
            self.assertIn("module_layout CRC mismatch", " ".join(rep["errors"]))

    def test_actual_kernel_repo_passes_if_present(self):
        kernel_root = Path(__file__).resolve().parents[2]
        if not (kernel_root / "arch/arm64/configs/gki_defconfig").is_file():
            self.skipTest("standalone susfs-lkm tree without parent kernel root")
        rep = vg.check_kernel_root(kernel_root)
        self.assertTrue(rep["ok"], rep)


if __name__ == "__main__":
    unittest.main(verbosity=2)
