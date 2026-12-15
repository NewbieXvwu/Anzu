# SPDX-License-Identifier: GPL-3.0-or-later
import os, runpy, subprocess, tempfile
from pathlib import Path
m = runpy.run_path("tools/fetch-system-image.py")
with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    src = base / "src"
    src.mkdir()
    (src / "build.prop").write_text("ro.build.demo=1\n")
    image = base / "system.img"
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-O", "^metadata_csum,^64bit",
                    "-d", src, image, "8192"], check=True)
    for leaf in ("normal", "root with spaces"):
        out = base / leaf
        m["unpack_fs"](str(image), str(out))
        print(leaf, sorted(p.name for p in out.iterdir()))
        assert (out / "build.prop").is_file(), f"{leaf}: missing build.prop"
