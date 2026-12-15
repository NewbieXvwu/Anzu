# SPDX-License-Identifier: GPL-3.0-or-later
"""Local ext4 extraction tests; no system image download is needed."""
import os
import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

unpack_fs = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                               "fetch-system-image.py"))["unpack_fs"]


@unittest.skipUnless(shutil.which("mke2fs") and shutil.which("debugfs"),
                     "requires e2fsprogs")
class Ext4Extraction(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="ext4 test ")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        src = self.base / "src"
        src.mkdir()
        (src / "build.prop").write_text("ro.build.demo=1\n")
        self.image = self.base / "system image.img"
        subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4",
                        "-O", "^metadata_csum,^64bit", "-d", src,
                        self.image, "8192"], check=True)

    def test_output_paths_and_relative_input(self):
        for leaf in ("normal", "root with spaces", "multi word parent/root"):
            with self.subTest(leaf=leaf):
                out = self.base / leaf
                unpack_fs(os.path.relpath(self.image), str(out))
                self.assertEqual((out / "build.prop").read_text(), "ro.build.demo=1\n")

    def test_open_failure_with_zero_exit_status(self):
        out = self.base / "existing"
        (out / "build.prop").mkdir(parents=True)
        with self.assertRaisesRegex(SystemExit, r"debugfs: .*build\.prop"):
            unpack_fs(str(self.image), str(out))


if __name__ == "__main__":
    unittest.main()
