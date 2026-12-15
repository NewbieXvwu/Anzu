# SPDX-License-Identifier: GPL-3.0-or-later
"""Linux host tests for the two guest root builders. No Android image needed."""
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ART = HERE / "art-root.py"
MINI = HERE / "mini-root.sh"


class RootScanTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.src = Path(tmp.name) / "input"
        self.out = Path(tmp.name) / "out"
        self.libs = self.src / "system/lib64"
        self.libs.mkdir(parents=True)
        self.staged = self.out / "system/lib64"
        self.staged.mkdir(parents=True)
        self.entry = self.libs / "libartpalette-system.so"

    def stage(self, script, scanner="readelf"):
        program = sys.executable if script == ART else "sh"
        return subprocess.run([program, script, self.src, self.out],
                              env=dict(os.environ, READELF=str(scanner)),
                              capture_output=True, text=True)

    def test_named_library_scan_error(self):
        self.entry.touch()
        check = subprocess.run(["readelf", "-dW", self.entry], capture_output=True)
        self.assertNotEqual(check.returncode, 0)
        result = self.stage(ART)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("readelf -dW failed", result.stderr)
        self.assertIn(str(self.staged / self.entry.name), result.stderr)
        self.assertIn("exit ", result.stderr)

    def build(self, name, source, *deps):
        path = self.libs / name
        subprocess.run(["cc", "-nostdlib", "-shared", "-fPIC", f"-Wl,-soname,{name}",
                        "-o", path, "-x", "c", "-", "-L", self.libs, *deps],
                       input=source, text=True, check=True)
        return path

    def test_leaf_and_transitive_dependencies_with_optional_apexes_absent(self):
        leaf = self.build("libleaf.so", "int leaf(void) { return 1; }")
        self.build("libmid.so", "int leaf(void); int mid(void) { return leaf(); }", "-lleaf")
        self.build(self.entry.name, "int mid(void); int entry(void) { return mid(); }", "-lmid")
        self.assertEqual(runpy.run_path(str(ART))["needed"](leaf), [])
        result = self.stage(ART)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("not in the image: com.android.art", result.stderr)
        self.assertEqual(sorted(p.name for p in self.staged.iterdir()),
                         [self.entry.name, "libleaf.so", "libmid.so"])

    def mini_fixture(self):
        (self.src / "apex/com.android.runtime").mkdir(parents=True)
        for field in ("system/build.prop", "system/etc/selinux/plat_service_contexts",
                      "system/etc/selinux/plat_property_contexts"):
            f = self.src / field
            f.parent.mkdir(parents=True, exist_ok=True)
            f.touch()
        (self.src / "system/bin").mkdir()
        for name in "toybox sh servicemanager service getprop setprop linker64".split():
            shutil.copyfile("/bin/true", self.src / "system/bin" / name)
        for name in "ld-android libc libdl libdl_android libm libbinder_ndk".split():
            shutil.copyfile("/bin/true", self.libs / (name + ".so"))

    def test_mini_header_failure(self):
        self.mini_fixture()
        result = self.stage(MINI, "false")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("-lW failed", result.stderr)
        self.assertIn("system/bin/toybox", result.stderr)

    def test_mini_dynamic_failure_after_successful_header(self):
        self.mini_fixture()
        scanner = self.src / "scanner"
        scanner.write_text('#!/bin/sh\n[ "$1" = -lW ] && exit 0\necho broken >&2\nexit 7\n')
        scanner.chmod(0o755)
        result = self.stage(MINI, scanner)
        self.assertEqual(result.returncode, 7)
        self.assertIn("broken", result.stderr)
        self.assertIn("-dW failed", result.stderr)
        self.assertIn("system/bin/toybox", result.stderr)

    def test_mini_success_without_dependencies(self):
        self.mini_fixture()
        result = self.stage(MINI, "true")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.out / "system/bin/toybox").exists())


if __name__ == "__main__":
    unittest.main()
