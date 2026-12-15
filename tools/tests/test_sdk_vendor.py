# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise SDK ZIP staging and partition selection without downloading Android."""
import runpy
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "fetch-system-image.py"
main = runpy.run_path(str(SCRIPT))["main"]


class SdkVendorTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.output = Path(tmp.name) / "out"
        self.scratch = self.output / "scratch"
        self.scratch.mkdir(parents=True)

    def fetch(self, logical, separate, system=True, keep=True):
        package = self.output.parent / "sdk.zip"
        with zipfile.ZipFile(package, "w") as archive:
            archive.writestr("arm64/build.prop", b"build")
            archive.writestr("arm64/source.properties", b"source")
            if system:
                archive.writestr("arm64/system.img", b"SEV")
            if separate:
                archive.writestr("arm64/vendor.img", b"D")

        def gpt(stream):
            if stream.name.endswith("vendor-disk.img"):
                return {"vendor": (0, 1)}
            return {"super": (0, 3)}

        def unpack(image, dest):
            Path(dest).mkdir(parents=True, exist_ok=True)
            (Path(dest) / "label").write_bytes(Path(image).read_bytes())

        partitions = {"system": [(0, 1)], "system_ext": [(1, 1)]}
        if logical:
            partitions["vendor"] = [(2, 1)]
        argv = ["test", "--zip", str(package), "--out", str(self.output)]
        if keep:
            argv.append("--keep")
        with patch.object(sys, "argv", argv), patch.dict(
                main.__globals__, gpt_partitions=gpt, super_partitions=lambda *_: partitions,
                unpack_fs=unpack, log=lambda *_: None):
            main()
        self.assertEqual((self.output / "rootfs/label").read_bytes(), b"S")
        self.assertEqual((self.output / "rootfs/system_ext/label").read_bytes(), b"E")
        self.assertEqual((self.output / "rootfs/vendor/label").read_bytes(),
                         b"V" if logical else b"D")
        if keep:
            self.assertEqual(list(self.scratch.glob("*-disk.img")), [])
            self.assertTrue((self.scratch / "vendor.img").is_file())
        else:
            self.assertFalse(self.scratch.exists())

    def test_logical_vendor_only(self):
        self.fetch(True, False, keep=False)

    def test_logical_vendor_preferred_when_both_exist(self):
        self.fetch(True, True)

    def test_separate_vendor_only(self):
        self.fetch(False, True)

    def test_missing_vendor_ignores_prior_disk(self):
        (self.scratch / "vendor-disk.img").write_bytes(b"stale")
        with self.assertRaisesRegex(SystemExit, "neither logical vendor nor vendor.img"):
            self.fetch(False, False)

    def test_missing_system_ignores_prior_disk(self):
        (self.scratch / "system-disk.img").write_bytes(b"stale")
        with self.assertRaisesRegex(SystemExit, "missing system.img"):
            self.fetch(True, True, system=False)


if __name__ == "__main__":
    unittest.main()
