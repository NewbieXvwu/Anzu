# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the literal positive path filters in the UAPI workflow with PyYAML."""
import unittest
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

WORKFLOW = ".github/workflows/uapi.yml"
ROOT = Path(__file__).resolve().parents[2]


class UapiWorkflowTest(unittest.TestCase):
    def test_generated_outputs_trigger_both_events(self):
        triggers = yaml.load((ROOT / WORKFLOW).read_text(), Loader=yaml.BaseLoader)["on"]
        self.assertEqual(triggers["push"]["branches"], ["main"])
        for event in ("push", "pull_request"):
            paths = triggers[event]["paths"]
            for path in ("tools/gen-uapi.py", "crates/abi/src/uapi.rs",
                         "crates/abi/src/drm.rs", WORKFLOW):
                with self.subTest(event=event, path=path):
                    self.assertTrue(any(fnmatchcase(path, pat) for pat in paths))
            for path in ("README.md", "crates/abi/src/lib.rs", "tools/other.py"):
                with self.subTest(event=event, path=path):
                    self.assertFalse(any(fnmatchcase(path, pat) for pat in paths))


if __name__ == "__main__":
    unittest.main()
