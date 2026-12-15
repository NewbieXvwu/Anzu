# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile and link the two faces of an aconfig header without Android inputs."""
import os
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path

GEN = Path(__file__).resolve().with_name("gen-aconfig.py")
generate = runpy.run_path(str(GEN))["generate"]


class AconfigHeaderTest(unittest.TestCase):
    def test_c11_and_cpp23_callers(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            generate("example.flags", {"enabled": True, "disabled": True},
                     {("example.flags", "enabled"): (True, True)}, out)
            (out / "from_c.c").write_text('''#include "example_flags.h"
_Static_assert(EXAMPLE_FLAGS_ENABLED, "enabled");
_Static_assert(!EXAMPLE_FLAGS_DISABLED, "disabled");
int main(void) {
    return !example_flags_enabled() || example_flags_disabled();
}
''')
            (out / "from_cpp.cc").write_text('''#include "example_flags.h"
static_assert(example::flags::enabled() && EXAMPLE_FLAGS_ENABLED);
static_assert(!example::flags::disabled() && !EXAMPLE_FLAGS_DISABLED);
''')
            cc = os.environ.get("CC", "cc")
            cxx = os.environ.get("CXX", "c++")
            for command in (
                [cxx, "-std=c++23", "-Werror", "-c", "example_flags.cc", "from_cpp.cc"],
                [cc, "-std=c11", "-Werror", "-c", "from_c.c"],
                [cxx, "from_c.o", "from_cpp.o", "example_flags.o", "-o", "check"],
                [str(out / "check")],
            ):
                subprocess.run(command, cwd=out, check=True)


if __name__ == "__main__":
    unittest.main()
