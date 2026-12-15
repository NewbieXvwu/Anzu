# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
from fnmatch import fnmatchcase
import yaml
triggers = yaml.load(Path(".github/workflows/uapi.yml").read_text(),
                     Loader=yaml.BaseLoader)["on"]
outputs = ["tools/gen-uapi.py", "crates/abi/src/uapi.rs", "crates/abi/src/drm.rs"]
missing = [(event, path) for event in ("push", "pull_request") for path in outputs
           if not any(fnmatchcase(path, pat)
                      for pat in triggers[event].get("paths", ["*"]))]
assert not missing, missing
