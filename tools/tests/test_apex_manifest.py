# SPDX-License-Identifier: GPL-3.0-or-later
"""APEX discovery from local manifest and ZIP fixtures."""
import runpy
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

tools = Path(__file__).resolve().parents[1]
image = runpy.run_path(str(tools / "fetch-system-image.py"))
apex_name = image["apex_name"]
unpack = image["unpack_apexes"]
NAME = b"\x0a\x04demo"
VERSION = b"\x10\x01"


class ManifestTest(unittest.TestCase):
    def test_name_and_version_in_both_orders(self):
        self.assertEqual(apex_name(NAME + VERSION), "demo")
        self.assertEqual(apex_name(VERSION + NAME), "demo")

    def test_skip_unrelated_fields(self):
        unknown = [
            b"\x10\xac\x02",                # varint
            b"\x19" + b"1" * 8,             # fixed64
            b"\x82\x01\x04data",            # multi-byte tag, length-delimited
            b"\x23\x0a\x03sub\x24",          # group with its own name
            b"\x2d" + b"2" * 4,             # fixed32
        ]
        self.assertEqual(apex_name(b"".join(unknown) + NAME), "demo")
        self.assertIsNone(apex_name(b"".join(unknown)))

    def test_last_singular_name_wins(self):
        self.assertEqual(apex_name(NAME + b"\x0a\x05other"), "other")

    def test_truncation_is_reported(self):
        for broken in [b"\x80", b"\x0a\x04de", b"\x19", b"\x23", b"\x24"]:
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                apex_name(broken)

    def test_missing_name_identifies_archive_in_both_modes(self):
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d) / "system/apex"
            directory.mkdir(parents=True)
            with zipfile.ZipFile(directory / "sample.apex", "w") as z:
                z.writestr("apex_manifest.pb", VERSION)
            for wanted in [["demo"], ["all"]]:
                with self.subTest(wanted=wanted), self.assertRaisesRegex(
                        SystemExit, "sample.apex: apex_manifest.pb: missing package name"):
                    unpack(d, wanted, d)

    def test_version_first_reaches_unpacker(self):
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d) / "system/apex"
            directory.mkdir(parents=True)
            with zipfile.ZipFile(directory / "sample.apex", "w") as z:
                z.writestr("apex_manifest.pb", VERSION + NAME)
                z.writestr("apex_payload.img", b"payload")
            calls = []

            def unpack_fs(src, dst):
                calls.append((Path(src).read_bytes(), Path(dst)))

            with patch.dict(unpack.__globals__, unpack_fs=unpack_fs):
                unpack(d, ["demo"], d)
            self.assertEqual(calls, [(b"payload", Path(d) / "apex/demo")])


if __name__ == "__main__":
    unittest.main()
