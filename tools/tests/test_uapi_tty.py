# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import re
src = Path("crates/abi/src/uapi.rs").read_text()
expected = "TCGETS2 TCSETS2 TCSETSW2 TCSETSF2 TIOCGPTN TIOCSPTLCK".split()
present = set(re.findall(r"^pub const (\w+)", src, re.M))
missing = sorted(set(expected) - present)
assert not missing, missing
