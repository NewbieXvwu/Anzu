# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import runpy, subprocess, tempfile
mod = runpy.run_path("art/tools/gen-aconfig.py")
with tempfile.TemporaryDirectory() as d:
    out = Path(d)
    mod["generate"]("example.flags", {"feature": True}, {}, out)
    subprocess.run(["c++", "-std=c++23", "-fsyntax-only", "example_flags.cc"],
                   cwd=out, check=True)
    src = '#include "example_flags.h"\nint main(void) { return example_flags_feature(); }\n'
    p = subprocess.run(["cc", "-std=c11", "-fsyntax-only", "-x", "c", "-"],
                       input=src, cwd=out, text=True, capture_output=True)
    assert p.returncode == 0, p.stderr
