# SPDX-License-Identifier: GPL-3.0-or-later
"""AOSP target-files selections using a local ZIP and the actual extractor."""
import io
import runpy
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "fetch-system-image.py"
fetch = runpy.run_path(str(SCRIPT))["fetch_aosp"]
FILES = {
    "ROOT/init": "init",
    "SYSTEM/build.prop": "system/build.prop",
    "SYSTEM/bin/sh": "system/bin/sh",
    "SYSTEM_EXT/lib/demo": "system_ext/lib/demo",
    "VENDOR/demo": "vendor/demo",
}


class AospOnlyTest(unittest.TestCase):
    def stage(self, selectors, product=False):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as z:
            for path in FILES:
                z.writestr(path, path)
            z.writestr("PRODUCT/optional", b"extra")
            z.writestr("META/unrelated", b"other")
        stream.seek(0)
        stream.fetched = len(stream.getvalue())
        args = SimpleNamespace(build="1", target="t-userdebug",
                               product=product, only=selectors)
        with tempfile.TemporaryDirectory() as folder, patch.dict(
                fetch.__globals__, RemoteFile=lambda *_: stream, log=lambda *_: None):
            root = Path(folder) / "rootfs"
            root.mkdir()
            fetch(args, root)
            selected = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
            build = root.parent / "build.prop"
            self.assertEqual(build.exists(), "system/build.prop" in selected)
            if build.exists():
                self.assertEqual(build.read_bytes(), b"SYSTEM/build.prop")
            return selected

    def test_root_means_all_enabled_trees(self):
        for only in (None, [], ["/"], ["///"], ["/vendor", "/"], ["/", "/system/"]):
            with self.subTest(only=only):
                self.assertEqual(self.stage(only), set(FILES.values()))
        self.assertEqual(self.stage(["/"], product=True),
                         set(FILES.values()) | {"product/optional"})

    def test_ordinary_selectors_respect_component_boundaries(self):
        self.assertEqual(self.stage(["/system/"]), {"system/build.prop", "system/bin/sh"})
        self.assertEqual(self.stage(["system/bin/sh", "/vendor"]), {"system/bin/sh", "vendor/demo"})
        self.assertEqual(self.stage(["/system_ext/lib/"]), {"system_ext/lib/demo"})

    def test_empty_argument_is_not_an_explicit_root(self):
        with self.assertRaisesRegex(SystemExit, "--only expects a path"):
            self.stage([""])


if __name__ == "__main__":
    unittest.main()
