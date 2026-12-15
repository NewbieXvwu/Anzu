# SPDX-License-Identifier: GPL-3.0-or-later
"""Run with python3 -B art/darwin/tests/test_art_logging.py on Linux or macOS."""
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
import run_dalvikvm as vm
from art_log import run_logged


class ArtLoggingTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_timeout_in_both_drivers(self):
        for jar in vm.BOOT_JARS:
            p = self.root / "apex" / jar
            p.parent.mkdir(exist_ok=True, parents=True)
            p.touch()

        def launch(cmd, **kw):
            if cmd[0] in ("vm", "dex2oat"):
                self.assertTrue(log.exists())
                raise subprocess.TimeoutExpired(cmd, kw["timeout"], output=b"at startup\n")
            return subprocess.CompletedProcess(cmd, 0)

        out = self.root / "out"
        work = self.root / "work"
        gen = ["--dex2oat", "dex2oat", "--out", str(out), "--guest"]
        args = ["--dalvikvm", "vm", "--libart", "libart.dylib", "--lib-dir", "lib",
                "--source", "Hello.java", "--work", str(work), "--image", "boot.art"]
        for module, opts, log in [(boot, gen, out / "dex2oat.log"),
                                  (vm, args, work / "dalvikvm.log")]:
            with self.subTest(log=log.name), \
                    patch.dict(os.environ, ANZU_IMAGE_ROOTFS=str(self.root)), \
                    patch.object(sys, "argv", ["test"] + opts), \
                    patch("resource.setrlimit"), \
                    patch("shutil.which", side_effect=lambda n: n), \
                    patch("subprocess.run", side_effect=launch), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(module.main(), 1)
                self.assertIn("at startup", log.read_text())
                self.assertIn("timed out", log.read_text())

    def test_child_can_see_both_streams_before_exit(self):
        path = self.root / "run.log"
        child = """
import sys, time
from pathlib import Path
log = Path(sys.argv[1])
print('hello', flush=True)
print('diagnostic', file=sys.stderr, end='', flush=True)
deadline = time.monotonic() + 3
while time.monotonic() < deadline:
    data = log.read_text()
    if 'hello' in data and 'diagnostic' in data:
        break
    time.sleep(0.01)
else:
    sys.exit(2)
"""
        run = run_logged([sys.executable, "-c", child, str(path)], path, timeout=5)
        self.assertEqual(run.returncode, 0)
        self.assertEqual(run.stdout, "hello\n")
        self.assertEqual(run.stderr, "diagnostic")
        self.assertIn("exited 0", path.read_text())

    def test_real_timeout_kills_child_and_retains_partial_line(self):
        path = self.root / "run.log"
        child = "import time; print('starting', end='', flush=True); time.sleep(10)"
        run = run_logged([sys.executable, "-c", child], path, timeout=1)
        self.assertEqual(run.returncode, 124)
        self.assertEqual(run.stdout, "starting")
        self.assertIn("starting", path.read_text())
        self.assertIn("timed out", path.read_text())


if __name__ == "__main__":
    unittest.main()
