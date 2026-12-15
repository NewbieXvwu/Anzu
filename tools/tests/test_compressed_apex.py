# SPDX-License-Identifier: GPL-3.0-or-later
import io, runpy
from unittest.mock import patch
m = runpy.run_path("tools/fetch-system-image.py")
import tempfile
from pathlib import Path
class Package:
    def __init__(self, path, *a, **kw): self.compressed = str(path).endswith(".capex")
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def read(self, key):
        if self.compressed and key == "apex_payload.img": raise KeyError(key)
        return {"apex_manifest.pb": b"\x0a\x04demo", "original_apex": b"nested",
                "apex_payload.img": b"payload"}[key]
    def open(self, key): return io.BytesIO(self.read(key))

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    apex = root / "system/apex"
    apex.mkdir(parents=True)
    unpack = m["unpack_apexes"]
    staged = []
    with patch("zipfile.ZipFile", Package), patch.dict(unpack.__globals__,
         {"unpack_fs": lambda src, dest: staged.append(Path(dest).name)}):
        for ext in ("apex", "capex"):
            path = apex / ("demo." + ext)
            path.touch()
            staged.clear()
            unpack(root, ["all"], root)
            path.unlink()
            assert staged == ["demo"], (ext, staged)
