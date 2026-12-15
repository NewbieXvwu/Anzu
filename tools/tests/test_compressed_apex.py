# SPDX-License-Identifier: GPL-3.0-or-later
"""Local ordinary and Android compressed APEX fixtures."""
import io
import runpy
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "fetch-system-image.py"
unpack = runpy.run_path(str(SCRIPT))["unpack_apexes"]


def package(path, name, payload):
    manifest = bytes((10, len(name))) + name.encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as outer:
        outer.writestr("apex_manifest.pb", manifest)
        if path.suffix == ".capex":
            original = io.BytesIO()
            with zipfile.ZipFile(original, "w") as inner:
                inner.writestr("apex_manifest.pb", manifest)
                inner.writestr("apex_payload.img", payload)
            outer.writestr("original_apex", original.getvalue(), zipfile.ZIP_DEFLATED)
        else:
            outer.writestr("apex_payload.img", payload)


class CompressedApexTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def stage(self, wanted):
        calls = []

        def record(src, dst):
            calls.append((Path(dst).name, Path(src).read_bytes()))

        with patch.dict(unpack.__globals__, unpack_fs=record, log=lambda *_: None):
            unpack(self.root, wanted, self.root)
        self.assertEqual(list(self.root.glob("*.img")), [])
        return calls

    def test_named_and_all(self):
        package(self.root / "system/apex/a.capex", "demo", b"compressed")
        package(self.root / "system/apex/b.apex", "other", b"ordinary")
        package(self.root / "vendor/apex/c.capex", "vendor", b"vendor")
        self.assertEqual(self.stage(["demo"]), [("demo", b"compressed")])
        self.assertEqual(self.stage(["all"]), [
            ("demo", b"compressed"), ("other", b"ordinary"), ("vendor", b"vendor")])

    def test_first_name_wins_for_both_archive_types(self):
        for first, second in [("apex", "capex"), ("capex", "apex")]:
            with self.subTest(first=first):
                a = self.root / f"system/apex/a.{first}"
                b = self.root / f"system/apex/b.{second}"
                package(a, "same", b"first")
                package(b, "same", b"second")
                self.assertEqual(self.stage(["all"]), [("same", b"first")])
                a.unlink()
                b.unlink()

    def test_only_selected_original_is_opened(self):
        package(self.root / "system/apex/a.apex", "other", b"selected")
        with zipfile.ZipFile(self.root / "system/apex/b.capex", "w") as outer:
            outer.writestr("apex_manifest.pb", b"\x0a\x04demo")
        self.assertEqual(self.stage(["other"]), [("other", b"selected")])
        with self.assertRaisesRegex(SystemExit, "b.capex: invalid original_apex"):
            self.stage(["demo"])


if __name__ == "__main__":
    unittest.main()
