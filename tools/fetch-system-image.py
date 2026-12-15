#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Download an Android 16 KB arm64 system image and unpack it into a
device-like root file system for development.

    tools/fetch-system-image.py --source aosp [--only PATH]... [--out DIR]
    tools/fetch-system-image.py --list
    tools/fetch-system-image.py [--package 'system-images;...'] [--out DIR]

`--source aosp` reads a pure AOSP build from ci.android.com (the branch,
target and build pinned below): only the files wanted are fetched, by HTTP
range requests into the build's target-files zip. AOSP builds are
redistributable. The default source is a Google emulator image from the SDK
repository, which is not: nothing unpacked from it may be committed or
published.

The result is DIR/rootfs: the root of the system partition (system-as-root),
with system_ext, vendor (and product with --product) under it and the APEXes
named by --apex unpacked at rootfs/apex/<name>, as apexd would mount them.
Nothing under DIR is committed.

Needs Python 3.9+, debugfs (e2fsprogs) and, for an EROFS partition,
fsck.erofs (erofs-utils). Runs on Linux and macOS (brew install e2fsprogs).
"""
import argparse
import collections
import hashlib
import io
import os
import shutil
import stat
import struct
import subprocess
import sys
import time
import urllib.error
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
# ci.android.com: the one public branch that builds the platform, its arm64
# phone target (16 KB-ready userspace) and a build of Android 17.
CI = "https://ci.android.com/builds/submitted/{build}/{target}/latest/raw/{path}"
AOSP_BRANCH = "aosp-android-latest-release"
AOSP_TARGET = "aosp_cf_arm64_only_phone-userdebug"
AOSP_BUILD = "17174557"
# target-files directories and where they go in the root file system. The
# META/*filesystem_config.txt paths are relative to the same root.
AOSP_TREES = {"ROOT/": "", "SYSTEM/": "system/", "SYSTEM_EXT/": "system_ext/",
              "VENDOR/": "vendor/"}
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
    """Read top-level field 1 without assuming a protobuf serialization order."""
    i = 0

    def varint():
        nonlocal i
        value = 0
        for shift in range(0, 64, 7):
            if i == len(manifest):
                raise ValueError("truncated varint")
            byte = manifest[i]
            i += 1
            if shift == 63 and byte > 1:
                break
            value |= (byte & 0x7f) << shift
            if byte < 0x80:
                return value
        raise ValueError("invalid varint")

    name = None
    groups = []
    while i < len(manifest):
        field, wire = divmod(varint(), 8)
        if not 1 <= field < 1 << 29:
            raise ValueError("invalid field number")
        if wire == 0:
            varint()
        elif wire == 1:
            i += 8
        elif wire == 2:
            length = varint()
            end = i + length
            if not groups and field == 1:
                name = manifest[i:end].decode()
            i = end
        elif wire == 3:
            groups.append(field)
        elif wire == 4:
            if not groups or groups.pop() != field:
                raise ValueError("unmatched end group")
        elif wire == 5:
            i += 4
        else:
            raise ValueError("invalid wire type")
        if i > len(manifest):
            raise ValueError("truncated field")
    if groups:
        raise ValueError("unterminated group")
    return name


def unpack_apexes(rootfs, wanted, scratch):
    """Unpack each APEX in /system/apex whose manifest name is in `wanted`;
    with "all", every APEX of every partition. Of APEXes that share a name
    (alternatives a device picks between), the first is unpacked."""
    found = {}
    dirs = ["system", "system_ext", "product", "vendor"] if "all" in wanted else ["system"]
    files = [os.path.join(rootfs, d, "apex", f) for d in dirs
             if os.path.isdir(os.path.join(rootfs, d, "apex"))
             for f in sorted(os.listdir(os.path.join(rootfs, d, "apex")))]
    for path in files:
        file = os.path.relpath(path, rootfs)
        if not file.endswith(".apex"):
            continue
        with zipfile.ZipFile(path) as z:
            try:
                name = apex_name(z.read("apex_manifest.pb"))
            except (KeyError, ValueError) as exc:
                raise SystemExit(f"{file}: apex_manifest.pb: {exc}") from exc
            if not name:
                raise SystemExit(f"{file}: apex_manifest.pb: missing package name")
            if "all" not in wanted and name not in wanted:
                continue
            if name in found:
                log(f"apex {name}: skipping {file}, {found[name]} unpacked")
                continue
            payload = os.path.join(scratch, name + ".img")
            with z.open("apex_payload.img") as src, open(payload, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 22)
        unpack_fs(payload, os.path.join(rootfs, "apex", name))
        os.remove(payload)
        found[name] = file
        log(f"apex {name} <- {file}")
    for name in sorted(set(wanted) - set(found) - {"all"}):
        log(f"warning: no APEX named {name}")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def ci_url(build, target, path):
    """The short-lived signed storage URL ci.android.com redirects to."""
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        opener.open(CI.format(build=build, target=target, path=path), timeout=60)
    except urllib.error.HTTPError as e:
        if e.code in (301, 302, 303, 307, 308):
            return e.headers["Location"]
        raise SystemExit(f"ci.android.com: {path}: HTTP {e.code}")
    raise SystemExit(f"ci.android.com: {path}: no redirect to the artifact")


class RemoteFile(io.RawIOBase):
    """A ci.android.com artifact read with HTTP range requests, in cached
    blocks; zipfile reads it like a local file."""

    BLOCK = 1 << 20
    URL_LIFETIME = 240  # the signed URLs expire after 300 s

    def __init__(self, build, target, path):
        self.where = (build, target, path)
        self.url, self.url_time = None, 0.0
        self.pos = 0
        self.blocks = collections.OrderedDict()
        self.fetched = 0
        _, total = self._get(0, 0)
        self.size = int(total)

    def _get(self, first, last):
        for _ in range(4):
            if self.url is None or time.monotonic() - self.url_time > self.URL_LIFETIME:
                self.url, self.url_time = ci_url(*self.where), time.monotonic()
            req = urllib.request.Request(self.url, headers={"Range": f"bytes={first}-{last}"})
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    data = r.read()
                    total = r.headers["Content-Range"].rsplit("/", 1)[1]
            except urllib.error.HTTPError as e:
                if e.code in (400, 403):  # expired; sign again
                    self.url = None
                    continue
                raise
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                time.sleep(2)
                continue
            self.fetched += len(data)
            return data, total
        raise SystemExit(f"{self.where[2]}: range {first}-{last} failed")

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, offset, whence=os.SEEK_SET):
        self.pos = {os.SEEK_SET: 0, os.SEEK_CUR: self.pos, os.SEEK_END: self.size}[whence] + offset
        return self.pos

    def tell(self):
        return self.pos

    def readinto(self, buf):
        n = min(len(buf), self.size - self.pos)
        if n <= 0:
            return 0
        if n > 4 * self.BLOCK:  # a large member: read it straight through
            data, _ = self._get(self.pos, self.pos + n - 1)
            buf[:len(data)] = data
            self.pos += len(data)
            return len(data)
        done = 0
        while done < n:
            index = self.pos // self.BLOCK
            block = self.blocks.get(index)
            if block is None:
                first = index * self.BLOCK
                block, _ = self._get(first, min(first + self.BLOCK, self.size) - 1)
                self.blocks[index] = block
                if len(self.blocks) > 64:
                    self.blocks.popitem(last=False)
            start = self.pos - index * self.BLOCK
            take = min(n - done, len(block) - start)
            buf[done:done + take] = block[start:start + take]
            done += take
            self.pos += take
        return done


def filesystem_config(z):
    """{path relative to the root: mode} from META/*filesystem_config.txt."""
    modes = {}
    for name in z.namelist():
        if not (name.startswith("META/") and name.endswith("filesystem_config.txt")):
            continue
        for line in z.read(name).decode().splitlines():
            fields = line.split()
            if len(fields) >= 4 and not line.startswith(" "):
                modes[fields[0]] = int(fields[3], 8)
    return modes


def fetch_aosp(args, rootfs):
    """Unpack the wanted part of the AOSP build's target files into rootfs."""
    trees = dict(AOSP_TREES)
    if args.product:
        trees["PRODUCT/"] = "product/"
    artifact = f"{args.target.rsplit('-', 1)[0]}-target_files-{args.build}.zip"
    log(f"reading {artifact} from ci.android.com ({AOSP_BRANCH}, build {args.build})")
    remote = RemoteFile(args.build, args.target, artifact)
    z = zipfile.ZipFile(io.BufferedReader(remote, 1 << 16))
    modes = filesystem_config(z)
    only = [p.strip("/") for p in args.only or []]

    def wanted(path):
        return not only or any(path == p or path.startswith(p + "/") or p.startswith(path + "/")
                               for p in only)

    count = 0
    links = []
    for info in z.infolist():
        tree = next((t for t in trees if info.filename.startswith(t)), None)
        if tree is None:
            continue
        rel = (trees[tree] + info.filename[len(tree):]).rstrip("/")
        if not rel or not wanted(rel):
            continue
        dest = os.path.join(rootfs, rel)
        kind = stat.S_IFMT(info.external_attr >> 16)
        if os.path.islink(dest):  # a root-level link where a partition goes
            os.remove(dest)
        if info.is_dir():
            os.makedirs(dest, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if kind == stat.S_IFLNK:
            links.append((z.read(info).decode(), dest))
            continue
        with z.open(info) as src, open(dest, "wb") as dst:
            shutil.copyfileobj(src, dst, 1 << 22)
        os.chmod(dest, modes.get(rel, 0o644) & 0o777)
        count += 1
    for target, dest in links:
        if not os.path.lexists(dest):
            os.symlink(target, dest)
    for rel, mode in modes.items():  # directories, once their files are in
        dest = os.path.join(rootfs, rel)
        if rel and os.path.isdir(dest) and not os.path.islink(dest):
            os.chmod(dest, mode & 0o777)
    if not only or wanted("system/build.prop"):
        shutil.copy(os.path.join(rootfs, "system", "build.prop"),
                    os.path.join(os.path.dirname(rootfs), "build.prop"))
    log(f"{count} files and {len(links)} links, {remote.fetched / 2**20:.0f} MiB fetched")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--source", choices=["sdk", "aosp"], default="sdk",
                    help="Google's SDK repository (default) or an AOSP build on ci.android.com")
    ap.add_argument("--list", action="store_true", help="list arm64 16 KB SDK packages and exit")
    ap.add_argument("--package", default=DEFAULT_PACKAGE, help="SDK package")
    ap.add_argument("--zip", help="use this already downloaded SDK package zip")
    ap.add_argument("--build", default=AOSP_BUILD, help="ci.android.com build id")
    ap.add_argument("--target", default=AOSP_TARGET, help="ci.android.com target")
    ap.add_argument("--only", action="append", metavar="PATH",
                    help="with --source aosp, fetch only this path in the root (repeatable)")
    ap.add_argument("--out", help="default: work/images/<release>")
    ap.add_argument("--apex", action="append", help="APEX to unpack (repeatable; "
                    "'all' for every one); default: " + ", ".join(DEFAULT_APEXES))
    ap.add_argument("--product", action="store_true", help="also unpack the product partition")
    ap.add_argument("--keep", action="store_true", help="keep the zip and partition images")
    args = ap.parse_args()

    if args.list:
        list_packages()
        return

    if args.out is None:
        args.out = ("work/images/aosp-" + args.build if args.source == "aosp"
                    else "work/images/" + args.package.split(";")[1] + "-ps16k")
    out = os.path.abspath(args.out)
    scratch = os.path.join(out, "scratch")
    rootfs = os.path.join(out, "rootfs")
    if os.path.exists(rootfs):
        raise SystemExit(f"{rootfs} exists; remove it first")
    os.makedirs(scratch, exist_ok=True)

    if args.source == "aosp":
        os.makedirs(rootfs)
        fetch_aosp(args, rootfs)
        if os.path.isdir(os.path.join(rootfs, "system", "apex")):
            unpack_apexes(rootfs, args.apex or DEFAULT_APEXES, scratch)
        shutil.rmtree(scratch)
        log(f"done: {rootfs}")
        return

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
