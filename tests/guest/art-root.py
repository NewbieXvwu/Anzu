#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Adds what the image's own ART needs to a guest root made by mini-root.sh:
the ART, i18n, time zone data, Conscrypt and statsd APEXes, the system libraries ART loads
with dlopen, and every system library these link against. Nothing under OUT is committed.

    tests/guest/art-root.py ROOTFS OUT
"""
import os
import re
import shutil
import subprocess
import sys

# System libraries ART loads with dlopen.
DLOPENED = ["libartpalette-system.so"]
APEXES = [
    "com.android.art",
    "com.android.i18n",
    "com.android.tzdata",
    "com.android.conscrypt",
    "com.android.os.statsd",
]


def needed(path):
    scanner = os.environ.get("READELF") or "readelf"
    try:
        result = subprocess.run([scanner, "-dW", path], capture_output=True,
                                text=True, errors="replace", env=dict(os.environ, LC_ALL="C"))
    except OSError as exc:
        sys.exit(f"{scanner} -dW failed for {path}: {exc}")
    if result.returncode:
        detail = result.stderr.strip()
        sys.exit(f"{scanner} -dW failed for {path} (exit {result.returncode})"
                 + (f": {detail}" if detail else ""))
    return re.findall(r"\(NEEDED\).*\[(.*)\]", result.stdout)


def is_elf(path):
    with open(path, "rb") as f:
        return f.read(4) == b"\x7fELF"


def main():
    src, out = sys.argv[1], sys.argv[2]
    for apex in APEXES:
        dst = os.path.join(out, "apex", apex)
        # Images can omit optional APEXes. A file selected for scanning,
        # in contrast, must be readable before its dependency list is used.
        if not os.path.isdir(os.path.join(src, "apex", apex)):
            print(f"not in the image: {apex}", file=sys.stderr)
            continue
        if not os.path.isdir(dst):
            shutil.copytree(os.path.join(src, "apex", apex), dst, symlinks=True)
    dirs = [os.path.join("apex", a, "lib64") for a in APEXES]
    dirs += ["apex/com.android.runtime/lib64/bionic", "system/lib64"]
    todo = []
    for apex in APEXES:
        for top, _, files in os.walk(os.path.join(out, "apex", apex)):
            for name in files:
                p = os.path.join(top, name)
                if not os.path.islink(p) and is_elf(p):
                    todo.append(p)
    for lib in DLOPENED:
        there = os.path.join(out, "system/lib64", lib)
        if not os.path.lexists(there):
            shutil.copy2(os.path.realpath(os.path.join(src, "system/lib64", lib)), there)
        todo.append(there)
    seen, missing = set(), set()
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        for lib in needed(p):
            for d in dirs:
                there = os.path.join(out, d, lib)
                if os.path.lexists(there):
                    todo.append(os.path.realpath(there))
                    break
                if d == "system/lib64" and os.path.lexists(os.path.join(src, d, lib)):
                    real = os.path.realpath(os.path.join(src, d, lib))
                    if not real.startswith(os.path.realpath(src) + os.sep):
                        sys.exit(f"{lib} points outside the image")
                    shutil.copy2(real, there)
                    todo.append(there)
                    break
            else:
                missing.add(lib)
    for lib in sorted(missing):
        print(f"not in the image: {lib}", file=sys.stderr)


if __name__ == "__main__":
    main()
