# SPDX-License-Identifier: GPL-3.0-or-later
"""Check both boot-image modes with a successful local producer fixture."""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import make_boot_image as boot

OUTPUTS = ("boot.art", "boot.oat", "boot.vdex")
MARKER = b"concurrent-copying\0false\0"


class BootImageTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for jar in boot.BOOT_JARS:
            path = self.root / "apex" / jar
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()

    def generate(self, guest, *, skip=None, empty=None, marker=True):
        out = self.root / "out"

        def produce(cmd, **kwargs):
            for name in OUTPUTS:
                if name == skip:
                    continue
                data = MARKER if marker and name == "boot.oat" else b"data"
                (out / "arm64" / name).write_bytes(b"" if name == empty else data)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        argv = ["test", "--dex2oat", "dex2oat", "--out", str(out)]
        if guest:
            argv.append("--guest")
        with patch.dict(os.environ, ANZU_IMAGE_ROOTFS=str(self.root)), \
                patch.object(sys, "argv", argv), patch("resource.setrlimit"), \
                patch("subprocess.run", side_effect=produce), \
                contextlib.redirect_stdout(io.StringIO()) as log:
            status = boot.main()
        return status, log.getvalue()

    def test_missing_or_empty_output_names_the_file(self):
        for guest in (False, True):
            for name in OUTPUTS:
                for mode, reason in (("skip", "missing"), ("empty", "empty")):
                    with self.subTest(guest=guest, name=name, mode=mode):
                        status, log = self.generate(guest, **{mode: name})
                        self.assertEqual(status, 1)
                        self.assertIn(f"{reason} {self.root / 'out/arm64' / name}", log)

    def test_complete_outputs_and_guest_marker(self):
        self.assertEqual(self.generate(False, marker=False)[0], 0)
        self.assertEqual(self.generate(True)[0], 0)
        status, log = self.generate(True, marker=False)
        self.assertEqual(status, 1)
        self.assertIn("missing concurrent-copying=false", log)


if __name__ == "__main__":
    unittest.main()
