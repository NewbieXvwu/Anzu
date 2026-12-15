# SPDX-License-Identifier: GPL-3.0-or-later
import io, runpy
from unittest.mock import patch
m = runpy.run_path("tools/fetch-system-image.py")
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace as NS
class Remote(io.BytesIO):
    fetched = 0
    def __init__(self, *args): super().__init__(b"")
class Target:
    def __init__(self, f): self.stream = f
    def namelist(self): return ["SYSTEM/build.prop"]
    def infolist(self):
        return [NS(filename="SYSTEM/build.prop", external_attr=0, is_dir=lambda: False)]
    def open(self, entry): return io.BytesIO(b"product=fixture\n")

fetch = m["fetch_aosp"]
with TemporaryDirectory() as tmp, patch("zipfile.ZipFile", Target), \
     patch.dict(fetch.__globals__, {"RemoteFile": Remote}):
    for key, only in (("all", []), ("system", ["/system/"]), ("root", ["/"])):
        root = Path(tmp) / key
        root.mkdir()
        fetch(NS(build="1", target="t-userdebug", only=only, product=False), root)
        assert (root / "system/build.prop").exists(), f"empty root for {only}"
