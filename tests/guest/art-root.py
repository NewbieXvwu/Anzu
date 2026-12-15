#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Adds what the image's own ART and app_process64 need to a guest root made
by mini-root.sh: the ART, i18n, time zone data, Conscrypt, statsd and
tethering APEXes, app_process64, system/etc/classpaths/bootclasspath.pb and its
framework jars, the system libraries ART and the framework load with dlopen, and
every system library these link against. Nothing under OUT is committed.

    tests/guest/art-root.py ROOTFS OUT
    tests/guest/art-root.py --bootclasspath ROOT
"""
import glob
import os
import re
import shutil
import subprocess
import sys

# System programs and libraries ART/app_process64 need beyond mini-root.sh.
PROGRAMS = ["system/bin/app_process64"]
# libhwui (from libandroid_runtime) opens libandroid.so for
# AHardwareBuffer_fromHardwareBuffer and aborts without it.
DLOPENED = ["libartpalette-system.so", "libandroid.so"]
APEXES = [
    "com.android.art",
    "com.android.i18n",
    "com.android.tzdata",
    "com.android.conscrypt",
    "com.android.os.statsd",
    # libandroid.so needs libcom.android.tethering.connectivity_native.so.
    "com.android.tethering",
]
BOOTCLASSPATH_PB = "system/etc/classpaths/bootclasspath.pb"


def needed(path):
    out = subprocess.run(["readelf", "-dW", path], capture_output=True, text=True).stdout
    return re.findall(r"\(NEEDED\).*\[(.*)\]", out)


def is_elf(path):
    with open(path, "rb") as f:
        return f.read(4) == b"\x7fELF"


def _read_varint(data, pos):
    val, shift = 0, 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("truncated protobuf varint")


def _skip_field(data, pos, wire):
    if wire == 0:
        _, pos = _read_varint(data, pos)
        return pos
    if wire == 1:
        return pos + 8
    if wire == 2:
        ln, pos = _read_varint(data, pos)
        return pos + ln
    if wire == 5:
        return pos + 4
    raise ValueError(f"unsupported protobuf wire type {wire}")


def parse_bootclasspath_pb(path):
    """Return guest paths from a classpaths/*.pb file with classpath == BOOTCLASSPATH (1)."""
    with open(path, "rb") as f:
        data = f.read()
    jars = []
    pos = 0
    while pos < len(data):
        tag, pos = _read_varint(data, pos)
        field, wire = tag >> 3, tag & 7
        if field == 1 and wire == 2:
            ln, pos = _read_varint(data, pos)
            msg = data[pos : pos + ln]
            pos += ln
            mpos, jar_path, classpath = 0, None, 0
            while mpos < len(msg):
                mtag, mpos = _read_varint(msg, mpos)
                mf, mw = mtag >> 3, mtag & 7
                if mf == 1 and mw == 2:
                    jln, mpos = _read_varint(msg, mpos)
                    jar_path = msg[mpos : mpos + jln].decode("utf-8")
                    mpos += jln
                elif mf == 2 and mw == 0:
                    classpath, mpos = _read_varint(msg, mpos)
                else:
                    mpos = _skip_field(msg, mpos, mw)
            if jar_path and classpath == 1:
                jars.append(jar_path)
        else:
            pos = _skip_field(data, pos, wire)
    return jars


def build_bootclasspath(root):
    """Build BOOTCLASSPATH in derive_classpath order (ART APEX, /system, other APEXes)."""
    pb_files = [
        os.path.join(root, "apex/com.android.art/etc/classpaths/bootclasspath.pb"),
        os.path.join(root, BOOTCLASSPATH_PB),
    ]
    for path in sorted(glob.glob(os.path.join(root, "apex/*/etc/classpaths/bootclasspath.pb"))):
        if path not in pb_files:
            pb_files.append(path)
    seen = set()
    jars = []
    for pb in pb_files:
        if not os.path.isfile(pb):
            continue
        for guest_path in parse_bootclasspath_pb(pb):
            if guest_path in seen:
                continue
            rel = guest_path.lstrip("/")
            if os.path.exists(os.path.join(root, rel)):
                seen.add(guest_path)
                jars.append(guest_path)
    return ":".join(jars)


def copy_from_rootfs(src, out, rel):
    there = os.path.join(out, rel)
    if os.path.lexists(there):
        return there
    src_path = os.path.join(src, rel)
    if not os.path.lexists(src_path):
        return None
    real = os.path.realpath(src_path)
    src_real = os.path.realpath(src)
    if not real.startswith(src_real + os.sep):
        sys.exit(f"{rel} points outside the image")
    os.makedirs(os.path.dirname(there), exist_ok=True)
    shutil.copy2(real, there)
    return there


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--bootclasspath":
        print(build_bootclasspath(sys.argv[2]))
        return
    src, out = sys.argv[1], sys.argv[2]
    for apex in APEXES:
        dst = os.path.join(out, "apex", apex)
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
    for prog in PROGRAMS:
        there = copy_from_rootfs(src, out, prog)
        if there is None:
            print(f"not in the image: {prog}", file=sys.stderr)
        else:
            todo.append(there)
    for lib in DLOPENED:
        there = copy_from_rootfs(src, out, os.path.join("system/lib64", lib))
        if there is None:
            print(f"not in the image: {lib}", file=sys.stderr)
        else:
            todo.append(there)
    bcp_pb = copy_from_rootfs(src, out, BOOTCLASSPATH_PB)
    if bcp_pb is None:
        print(f"not in the image: {BOOTCLASSPATH_PB}", file=sys.stderr)
    else:
        for guest_path in parse_bootclasspath_pb(bcp_pb):
            rel = guest_path.lstrip("/")
            if rel.startswith("system/") and copy_from_rootfs(src, out, rel) is None:
                print(f"not in the image: {rel}", file=sys.stderr)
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
                    there = copy_from_rootfs(src, out, os.path.join(d, lib))
                    todo.append(there)
                    break
            else:
                missing.add(lib)
    for lib in sorted(missing):
        print(f"not in the image: {lib}", file=sys.stderr)


if __name__ == "__main__":
    main()
