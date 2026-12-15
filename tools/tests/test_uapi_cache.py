# SPDX-License-Identifier: GPL-3.0-or-later
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import patch
import os, runpy, tempfile
m = runpy.run_path("tools/gen-uapi.py")
fetch = m["fetch"]
barrier = Barrier(2)
replace = os.replace
def together(src, dst):
    barrier.wait(timeout=5)
    return replace(src, dst)
with tempfile.TemporaryDirectory() as d, \
     patch.dict(fetch.__globals__, {"INCLUDES": ("include",),
                 "download_with_retry": lambda url: b"fixture"}), \
     patch("tarfile.open"), patch("os.replace", side_effect=together):
    root = Path(d)
    with ThreadPoolExecutor(2) as pool:
        jobs = [pool.submit(fetch, "testrev", root / str(i), root / "cache")
                for i in range(2)]
    errors = [type(j.exception()).__name__ for j in jobs if j.exception()]
    assert not errors, errors
