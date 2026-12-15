# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the aconfig generator through its normal command line."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

GEN = Path(__file__).with_name("gen-aconfig.py").resolve()


class AconfigMergeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        config = self.base / "release_configs/test.textproto"
        config.parent.mkdir()
        config.write_text('name: "test"\naconfig_value_sets: "example-values"\n')
        values = self.base / "aconfig/values/example.flags/flags.textproto"
        values.parent.mkdir(parents=True)
        values.write_text('flag_value { package: "example.flags" name: "first" state: ENABLED }\n')

    def declaration(self, file, name, package="example.flags", fixed="false"):
        path = self.base / file
        path.write_text(f'package: "{package}"\nflag {{ name: "{name}" '
                        f'namespace: "demo" is_fixed_read_only: {fixed} }}\n')
        return path

    def generate(self, output, *paths):
        return subprocess.run([sys.executable, "-B", GEN, "--release-root", self.base,
                               "--release", "test", "--out", self.base / output, *paths],
                              capture_output=True, text=True)

    def test_full_output_in_both_input_orders(self):
        first = self.declaration("a.aconfig", "first")
        second = self.declaration("b.aconfig", "second")
        other = self.declaration("c.aconfig", "first", "other.flags")
        for out, files in [("forward", [first, second, other]),
                           ("reverse", [other, second, first, first])]:
            run = self.generate(out, *files)
            self.assertEqual(run.returncode, 0, run.stderr)
            header = (self.base / out / "example_flags.h").read_text()
            source = (self.base / out / "example_flags.cc").read_text()
            for name, state in [("first", "true"), ("second", "false")]:
                fn = f"bool example_flags_{name}(void)"
                self.assertEqual(header.count(fn + ";"), 1)
                self.assertEqual(source.count(fn + " { return " + state + "; }"), 1)
            self.assertIn("bool other_flags_first(void);",
                          (self.base / out / "other_flags.h").read_text())
        for suffix in ("h", "cc"):
            name = f"example_flags.{suffix}"
            self.assertEqual((self.base / "forward" / name).read_text(),
                             (self.base / "reverse" / name).read_text())

    def test_conflicting_declarations(self):
        first = self.declaration("a.aconfig", "first")
        other = self.declaration("b.aconfig", "first", fixed="true")
        for files in ((first, other), (other, first)):
            run = self.generate("conflict", *files)
            self.assertNotEqual(run.returncode, 0)
            for detail in ("conflicting flag example.flags.first", first.name, other.name):
                self.assertIn(detail, run.stderr)
            self.assertFalse((self.base / "conflict/example_flags.h").exists())


if __name__ == "__main__":
    unittest.main()
