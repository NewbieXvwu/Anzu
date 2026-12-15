# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise path resolution in a real child without an Android toolchain."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import run_dalvikvm as vm

# The compiler stand-ins produce the files consumed by the next stage. The
# VM reads every caller path from its actual, different working directory.
TOOL = r'''#!/usr/bin/env python3
import os, sys
from pathlib import Path

args = sys.argv[1:]
tool = Path(sys.argv[0]).name
def arg(prefix):
    return next(a[len(prefix):] for a in args if a.startswith(prefix))

if tool == "javac":
    assert Path(args[-1]).is_file()
    (Path(args[args.index("-d") + 1]) / "Hello.class").touch()
elif tool == "d8":
    assert Path(args[-1]).is_file()
    (Path(args[args.index("--output") + 1]) / "classes.dex").write_bytes(b"dex")
elif tool == "vm":
    assert Path.cwd().name.startswith("art-")
    assert Path(args[args.index("-cp") + 1]).read_bytes() == b"dex"
    assert Path(arg("-XXlib:")).is_file()
    assert Path(arg("-Djava.library.path=")).is_dir()
    assert Path(arg("-Ximage:")).is_file()
    assert all(Path(p).is_file() for p in arg("-Xbootclasspath:").split(":"))
    for name in ("ANZU_IMAGE_ROOTFS", "ANDROID_DATA", "ANDROID_ROOT", "ANDROID_ART_ROOT"):
        assert Path(os.environ[name]).is_dir(), name
    print("Hello from ART on path-fixture: 2 3 5 7 11 13 17 19 23 29")
else:
    sys.exit(2)
'''


class DalvikPathTest(unittest.TestCase):
    def test_caller_relative_absolute_and_path_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tools = base / "bin"
            tools.mkdir()
            for name in ("javac", "d8", "vm", "java"):
                program = tools / name
                program.write_text(TOOL)
                program.chmod(0o755)
            for name in vm.BOOT_JARS:
                jar = base / "img/apex" / name
                jar.parent.mkdir(parents=True, exist_ok=True)
                jar.touch()
            for name in ("libart.dylib", "boot.art", "Hello.java"):
                (base / name).touch()
            script = Path(vm.__file__).resolve()
            env = dict(os.environ, ANZU_IMAGE_ROOTFS="img", ANZU_D8="bin/d8",
                       PATH=f"{tools}{os.pathsep}{os.environ['PATH']}")
            for exe, work in [("bin/vm", "work with spaces"), ("vm", "work"),
                              (str(tools / "vm"), str(base / "absolute"))]:
                with self.subTest(exe=exe, work=work):
                    command = [sys.executable, "-B", script, "--dalvikvm", exe,
                               "--libart", "libart.dylib", "--lib-dir", "bin",
                               "--source", "Hello.java", "--work", work, "--image", "boot.art"]
                    result = subprocess.run(command, env=env, cwd=base, timeout=20,
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("Hello from ART on", (base / work / "dalvikvm.log").read_text())


if __name__ == "__main__":
    unittest.main()
