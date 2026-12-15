# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the explicit type inventory without downloading headers."""
import re
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class UapiTypesTest(unittest.TestCase):
    def test_explicit_types_are_exported(self):
        gen = runpy.run_path(str(ROOT / "tools/gen-uapi.py"))
        for module, names in (("uapi", gen["TYPES"]), ("drm", gen["DRM_TYPES"])):
            with self.subTest(module=module):
                source = (ROOT / f"crates/abi/src/{module}.rs").read_text()
                exports = re.findall(r"^pub (?:type|struct|enum|union) (\w+)", source, re.M)
                self.assertEqual(sorted(set(names) - set(exports)), [])


if __name__ == "__main__":
    unittest.main()
