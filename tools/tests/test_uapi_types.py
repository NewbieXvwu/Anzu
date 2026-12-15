# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import re, runpy
m = runpy.run_path("tools/gen-uapi.py")
for module, names in (("uapi", m["TYPES"]), ("drm", m["DRM_TYPES"])):
    source = Path(f"crates/abi/src/{module}.rs").read_text()
    present = set(re.findall(r"^pub (?:type|struct|enum|union) (\w+)", source, re.M))
    missing = sorted(set(names) - present)
    assert not missing, (module, missing)
