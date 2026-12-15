# SPDX-License-Identifier: GPL-3.0-or-later
import runpy
name = runpy.run_path("tools/fetch-system-image.py")["apex_name"]
field = b"\x0a\x04demo"  # name = "demo"
version = b"\x10\x01"   # version = 1
assert name(field + version) == "demo"
result = name(version + field)
assert result == "demo", f"version first: {result!r}"
