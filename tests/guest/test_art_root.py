# SPDX-License-Identifier: GPL-3.0-or-later
import runpy, subprocess, tempfile
from pathlib import Path
m = runpy.run_path("tests/guest/art-root.py")
with tempfile.TemporaryDirectory() as tmp:
    lib = Path(tmp) / "libartpalette-system.so"
    lib.touch()
    check = subprocess.run(["readelf", "-dW", lib], capture_output=True)
    assert check.returncode != 0
    try:
        result = m["needed"](lib)
    except (RuntimeError, OSError, SystemExit, subprocess.CalledProcessError):
        pass
    else:
        raise AssertionError(f"failed readelf became a successful dependency list: {result}")

import os, shutil, subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as d:
    src, out = Path(d) / "input", Path(d) / "out"
    (src / "apex/com.android.runtime").mkdir(parents=True)
    for field in ("system/build.prop", "system/etc/selinux/plat_service_contexts",
                  "system/etc/selinux/plat_property_contexts"):
        f = src / field
        f.parent.mkdir(parents=True, exist_ok=True)
        f.touch()
    for name in "toybox sh servicemanager service getprop setprop linker64".split():
        f = src / "system/bin" / name
        f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile("/bin/true", f)
    for name in "ld-android libc libdl libdl_android libm libbinder_ndk".split():
        f = src / "system/lib64" / (name + ".so")
        f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile("/bin/true", f)
    p = subprocess.run(["sh", "tests/guest/mini-root.sh", src, out],
                       env=dict(os.environ, READELF="false"), capture_output=True, text=True)
    assert p.returncode != 0, f"readelf failed, mini-root returned {p.returncode}"
