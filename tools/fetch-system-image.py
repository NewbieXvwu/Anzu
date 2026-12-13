#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Download an Android emulator system image from Google's SDK repository and
unpack it into a device-like root file system for development.

    tools/fetch-system-image.py --list
    tools/fetch-system-image.py [--package 'system-images;...'] [--out DIR]

The result is DIR/rootfs: the system partition's root (system-as-root), with
system_ext, vendor (and product with --product) under it and the APEXes named
by --apex unpacked at rootfs/apex/<name>, as apexd would mount them. Nothing
under DIR may be committed: Google's images are not redistributable.

Needs Python 3.9+, debugfs (e2fsprogs) and, for an EROFS partition,
fsck.erofs (erofs-utils). Runs on Linux and macOS (brew install e2fsprogs).
"""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

REPO = "https://dl.google.com/android/repository/"
# The SDK manager reads one XML per tag; arm64 16 KB images are under these.
INDEXES = ["sys-img/google_apis/sys-img2-3.xml",
           "sys-img/google_apis_playstore/sys-img2-3.xml",
           "sys-img/android/sys-img2-3.xml"]
DEFAULT_PACKAGE = "system-images;android-37.2;google_apis_ps16k;arm64-v8a"
DEFAULT_APEXES = ["com.android.runtime", "com.android.art", "com.android.i18n"]
SECTOR = 512
# The zip's disk images, renamed so they cannot clash with the partitions
# carved out of them.
DISKS = {"system.img": "system-disk.img", "vendor.img": "vendor-disk.img"}


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def local(tag):
    return tag.rsplit("}", 1)[-1]


def packages():
    """Yield (index, package element) for every remote package."""
    for index in INDEXES:
        with urllib.request.urlopen(REPO + index, timeout=60) as r:
            root = ET.fromstring(r.read())
        for p in root.iter():
            if local(p.tag) == "remotePackage":
                yield index, p


def text(p, name):
    for e in p.iter():
        if local(e.tag) == name:
            return e.text
    return None


def find_package(path):
    for index, p in packages():
        if p.get("path") != path:
            continue
        for a in p.iter():
            if local(a.tag) != "complete":
                continue
            url = text(a, "url")
            base = REPO + index.rsplit("/", 1)[0] + "/"
            return {"url": url if "://" in url else base + url,
                    "sha1": text(a, "checksum"), "size": int(text(a, "size"))}
    raise SystemExit(f"package {path!r} not found in the SDK repository")


def list_packages():
    seen = set()
    for _, p in packages():
        path = p.get("path")
        tags = [text(t, "id") for t in p.iter() if local(t.tag) == "tag"]
        if (path in seen or text(p, "abi") != "arm64-v8a"
                or "page_size_16kb" not in tags):
            continue
        seen.add(path)
        print(f"{path}\tAPI {text(p, 'api-level')}\t{text(p, 'display-name')}")


def download(pkg, dest):
    if os.path.exists(dest) and os.path.getsize(dest) == pkg["size"]:
        log(f"reusing {dest}")
    else:
        log(f"downloading {pkg['url']} ({pkg['size'] / 2**30:.1f} GiB)")
        with urllib.request.urlopen(pkg["url"], timeout=120) as r, open(dest + ".part", "wb") as f:
            shutil.copyfileobj(r, f, 1 << 22)
        os.replace(dest + ".part", dest)
    h = hashlib.sha1()
    with open(dest, "rb") as f:
        for block in iter(lambda: f.read(1 << 22), b""):
            h.update(block)
    if h.hexdigest() != pkg["sha1"]:
        raise SystemExit(f"{dest}: SHA-1 {h.hexdigest()} does not match {pkg['sha1']}")


def gpt_partitions(f):
    """{name: (byte offset, byte size)} from a GPT disk image."""
    f.seek(SECTOR)
    hdr = f.read(92)
    if hdr[:8] != b"EFI PART":
        raise SystemExit("system.img has no GPT")
    entries_lba, count, entry_size = struct.unpack_from("<QII", hdr, 72)
    f.seek(entries_lba * SECTOR)
    parts = {}
    for _ in range(count):
        e = f.read(entry_size)
        if e[:16] == bytes(16):
            continue
        first, last = struct.unpack_from("<QQ", e, 32)
        name = e[56:128].decode("utf-16-le").rstrip("\0")
        parts[name] = (first * SECTOR, (last - first + 1) * SECTOR)
    return parts


def super_partitions(f, base):
    """{name: [(byte offset, byte size)]} of the logical partitions in a
    dynamic-partitions "super" image that starts at `base`."""
    geometry = base + 4096
    f.seek(geometry)
    magic, = struct.unpack("<I", f.read(4))
    if magic != 0x616C4467:
        raise SystemExit("super partition has no LP geometry")
    header_at = geometry + 2 * 4096  # after the primary and backup geometry
    f.seek(header_at)
    h = f.read(256)
    magic, _major, _minor, header_size = struct.unpack_from("<IHHI", h)
    if magic != 0x414C5030:
        raise SystemExit("super partition has no LP metadata")
    tables_size, = struct.unpack_from("<I", h, 44)
    descs = [struct.unpack_from("<III", h, 80 + 12 * i) for i in range(4)]
    f.seek(header_at + header_size)
    tables = f.read(tables_size)

    def rows(i):
        off, n, size = descs[i]
        return [tables[off + k * size: off + (k + 1) * size] for k in range(n)]

    extents = [struct.unpack_from("<QIQ", e) for e in rows(1)]
    parts = {}
    for p in rows(0):
        name = p[:36].rstrip(b"\0").decode()
        _attrs, first, count = struct.unpack_from("<III", p, 36)
        spans = []
        for sectors, kind, target in extents[first:first + count]:
            if kind != 0:  # only linear extents carry data
                raise SystemExit(f"{name}: unsupported extent type {kind}")
            spans.append((base + target * SECTOR, sectors * SECTOR))
        parts[name] = spans
    return parts


def carve(f, spans, dest):
    with open(dest, "wb") as out:
        for off, size in spans:
            f.seek(off)
            while size:
                block = f.read(min(size, 1 << 24))
                if not block:
                    raise SystemExit(f"{dest}: source image ends early")
                out.write(block)
                size -= len(block)


def fs_kind(path):
    with open(path, "rb") as f:
        f.seek(1024)
        sb = f.read(64)
    if struct.unpack_from("<I", sb)[0] == 0xE0F5E1E2:
        return "erofs"
    if struct.unpack_from("<H", sb, 56)[0] == 0xEF53:
        return "ext4"
    return None


def unpack_fs(image, dest):
    os.makedirs(dest, exist_ok=True)
    kind = fs_kind(image)
    if kind == "ext4":
        subprocess.run(["debugfs", "-R", f"rdump / {dest}", image], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1800)
    elif kind == "erofs":
        subprocess.run(["fsck.erofs", f"--extract={dest}", image], check=True, timeout=1800)
    else:
        raise SystemExit(f"{image}: neither ext4 nor EROFS")


def apex_name(manifest):
    """The `name` field (1) of an apex_manifest.pb."""
    i = 0
    while i < len(manifest):
        key = manifest[i]
        i += 1
        if key & 7 != 2:
            break  # every field before `name` in practice is length-delimited
        length, shift = 0, 0
        while True:
            b = manifest[i]
            i += 1
            length |= (b & 0x7F) << shift
            shift += 7
            if b < 0x80:
                break
        if key >> 3 == 1:
            return manifest[i:i + length].decode()
        i += length
    return None


def unpack_apexes(rootfs, wanted, scratch):
    """Unpack each APEX in /system/apex whose manifest name is in `wanted`."""
    found = {}
    apex_dir = os.path.join(rootfs, "system", "apex")
    for file in sorted(os.listdir(apex_dir)):
        if not file.endswith(".apex"):
            continue
        with zipfile.ZipFile(os.path.join(apex_dir, file)) as z:
            name = apex_name(z.read("apex_manifest.pb"))
            if name not in wanted:
                continue
            payload = os.path.join(scratch, name + ".img")
            with z.open("apex_payload.img") as src, open(payload, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 22)
        unpack_fs(payload, os.path.join(rootfs, "apex", name))
        os.remove(payload)
        found[name] = file
        log(f"apex {name} <- {file}")
    for name in sorted(set(wanted) - set(found)):
        log(f"warning: no APEX named {name}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--list", action="store_true", help="list arm64 16 KB packages and exit")
    ap.add_argument("--package", default=DEFAULT_PACKAGE)
    ap.add_argument("--zip", help="use this already downloaded package zip")
    ap.add_argument("--out", default="work/images/" + DEFAULT_PACKAGE.split(";")[1] + "-ps16k")
    ap.add_argument("--apex", action="append", help="APEX to unpack (repeatable); "
                    "default: " + ", ".join(DEFAULT_APEXES))
    ap.add_argument("--product", action="store_true", help="also unpack the product partition")
    ap.add_argument("--keep", action="store_true", help="keep the zip and partition images")
    args = ap.parse_args()

    if args.list:
        list_packages()
        return

    out = os.path.abspath(args.out)
    scratch = os.path.join(out, "scratch")
    rootfs = os.path.join(out, "rootfs")
    if os.path.exists(rootfs):
        raise SystemExit(f"{rootfs} exists; remove it first")
    os.makedirs(scratch, exist_ok=True)

    zip_path = args.zip
    if not zip_path:
        zip_path = os.path.join(scratch, "package.zip")
        download(find_package(args.package), zip_path)

    with zipfile.ZipFile(zip_path) as z:
        for member in z.namelist():
            base = member.split("/", 1)[-1]
            if base in DISKS or base in ("build.prop", "source.properties"):
                dest = os.path.join(scratch, DISKS.get(base, base))
                with z.open(member) as src, open(dest, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 22)
    for meta in ("build.prop", "source.properties"):
        shutil.copy(os.path.join(scratch, meta), os.path.join(out, meta))

    wanted = ["system", "system_ext"] + (["product"] if args.product else [])
    with open(os.path.join(scratch, DISKS["system.img"]), "rb") as f:
        disk = gpt_partitions(f)
        logical = super_partitions(f, disk["super"][0])
        log("logical partitions: " + ", ".join(
            f"{n} {sum(s for _, s in spans) / 2**20:.0f} MiB" for n, spans in logical.items()))
        for name in wanted + (["vendor"] if "vendor" in logical else []):
            carve(f, logical[name], os.path.join(scratch, name + ".img"))
    if "vendor" not in logical:  # older images keep vendor only in vendor.img
        with open(os.path.join(scratch, DISKS["vendor.img"]), "rb") as f:
            carve(f, [gpt_partitions(f)["vendor"]], os.path.join(scratch, "vendor.img"))
    for disk_image in DISKS.values():
        os.remove(os.path.join(scratch, disk_image))
    wanted.append("vendor")

    unpack_fs(os.path.join(scratch, "system.img"), rootfs)
    for name in wanted[1:]:
        dest = os.path.join(rootfs, name)
        if os.path.islink(dest):
            os.remove(dest)
        unpack_fs(os.path.join(scratch, name + ".img"), dest)
        log(f"unpacked {name}")
    unpack_apexes(rootfs, args.apex or DEFAULT_APEXES, scratch)

    if args.keep:
        log(f"kept downloads and partition images in {scratch}")
    else:
        shutil.rmtree(scratch)
    log(f"done: {rootfs}")


if __name__ == "__main__":
    main()
