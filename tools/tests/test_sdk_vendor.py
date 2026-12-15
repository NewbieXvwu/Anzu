# SPDX-License-Identifier: GPL-3.0-or-later
import io, runpy
from unittest.mock import patch
m = runpy.run_path("tools/fetch-system-image.py")
import sys, tempfile
from pathlib import Path
class Package:
    def __init__(self, *args): pass
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def namelist(self):
        return ["arm64/system.img", "arm64/build.prop", "arm64/source.properties"]
    def open(self, name): return io.BytesIO(b"fixture")
def unpack(image, dest):
    Path(dest).mkdir(exist_ok=True, parents=True)
    (Path(dest) / "ok").touch()

with tempfile.TemporaryDirectory() as d:
    out = Path(d) / "out"
    argv = ["test", "--zip", "fixture.zip", "--out", str(out)]
    partitions = {p: [(0, 1)] for p in ("system", "system_ext", "vendor")}
    with patch.object(sys, "argv", argv), patch("zipfile.ZipFile", Package), \
         patch.dict(m["main"].__globals__,
            {"gpt_partitions": lambda stream: {"super": (0, 7)},
             "super_partitions": lambda *a: partitions, "unpack_fs": unpack}):
        m["main"]()
    assert (out / "rootfs/vendor/ok").exists()
