# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the typed arm64 TTY exports against the existing wire values."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class UapiTtyTest(unittest.TestCase):
    def test_typed_requests(self):
        source = (ROOT / "crates/abi/src/uapi.rs").read_text()
        exports = dict(re.findall(r"^pub const (\w+): u32 = (\d+);", source, re.M))
        # The values the terminal mapper used before the bionic re-export.
        expected = {
            "TCGETS2": 0x802C542A, "TCSETS2": 0x402C542B, "TCSETSW2": 0x402C542C,
            "TCSETSF2": 0x402C542D, "TIOCGPTN": 0x80045430, "TIOCSPTLCK": 0x40045431,
        }
        for name, value in expected.items():
            with self.subTest(request=name):
                self.assertIn(name, exports)
                self.assertEqual(int(exports[name]), value)


if __name__ == "__main__":
    unittest.main()
