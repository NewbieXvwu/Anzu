#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fetch the Android sources ART is built from, with Anzu's patches applied.

art/sources.json lists the projects and the AOSP build whose manifest pins
them. The sources come from android.googlesource.com as archives of exact
revisions and land in a Git repository (default work/art-src): one commit
with the pristine sources, then one commit per patch in art/patches.

  fetch-art-sources.py pin              rewrite the revisions in sources.json
                                        from the build's manifest
  fetch-art-sources.py fetch            fetch and patch (skipped when the
                                        tree already matches)
  fetch-art-sources.py export           write the commits after the pristine
                                        one back to art/patches

To change a patch, commit in the tree (amend the patch's own commit, or add
a commit for a new topic), then export.
"""

import argparse
import base64
import hashlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SOURCES = REPO / "art" / "sources.json"
PATCHES = REPO / "art" / "patches"
GOOGLESOURCE = "https://android.googlesource.com"
CI = "https://ci.android.com/builds/submitted"
BASE_TAG = "pristine"
STAMP = ".git/anzu-sources"


def get(url: str, tries: int = 6) -> bytes:
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=600) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if not (e.code == 429 or e.code >= 500) or attempt == tries - 1:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == tries - 1:
                raise
        # Gitiles throttles archive downloads with 503s that last a while; the
        # jitter keeps parallel jobs from retrying in step.
        time.sleep(15 * 2 ** attempt * random.uniform(0.5, 1.5))
    raise AssertionError


def cached_get(url: str, cache) -> bytes:
    # Revisions are pinned, so a download never changes; CI keeps them between
    # runs to spare gitiles, which throttles repeated archive downloads.
    if cache is None:
        return get(url)
    path = Path(cache) / hashlib.sha256(url.encode()).hexdigest()
    if path.exists():
        return path.read_bytes()
    data = get(url)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Atomic, since two runners may share the cache directory.
    tmp = path.with_name(f"{path.name}.{os.getpid()}")
    tmp.write_bytes(data)
    tmp.replace(path)
    return data


def load() -> dict:
    return json.loads(SOURCES.read_text())


def pin(args) -> None:
    sources = load()
    build = args.build or sources["build"]
    url = f"{CI}/{build}/{sources['target']}/latest/raw/manifest_{build}.xml"
    manifest = ET.fromstring(get(url))
    revisions = {p.get("path", p.get("name")): (p.get("name"), p.get("revision"))
                 for p in manifest.iter("project")}
    for path, project in sources["projects"].items():
        if path not in revisions:
            sys.exit(f"{path} is not in the manifest of build {build}")
        project["name"], project["revision"] = revisions[path]
    sources["build"] = build
    SOURCES.write_text(json.dumps(sources, indent=2) + "\n")
    print(f"pinned {len(sources['projects'])} projects to build {build}")


def extract(data: bytes, dest: Path, root: Path) -> int:
    def keep(member: tarfile.TarInfo, path: str):
        if not member.issym():
            return tarfile.data_filter(member, path)
        # Projects link into each other (art's tests into libcore), so a
        # relative link may leave its project but never the tree.
        target = os.path.normpath(dest / os.path.dirname(member.name) / member.linkname)
        if os.path.isabs(member.linkname) or not target.startswith(str(root) + os.sep):
            return None
        return member

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = tar.getmembers()
        tar.extractall(dest, filter=keep)
    return len(members)


def fetch_project(path: str, project: dict, out: Path, cache) -> None:
    base = f"{GOOGLESOURCE}/{project['name']}"
    rev = project["revision"]
    for sub in project.get("paths", [""]):
        dest = out / path / sub
        try:
            data = cached_get(f"{base}/+archive/{rev}{'/' + sub if sub else ''}.tar.gz", cache)
        except urllib.error.HTTPError as e:
            if e.code not in (400, 404) or not sub:
                raise
            # A single file has no archive; gitiles serves it as base64.
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(base64.b64decode(cached_get(f"{base}/+/{rev}/{sub}?format=TEXT",
                                                         cache)))
            print(f"  {path}/{sub}")
            continue
        dest.mkdir(parents=True, exist_ok=True)
        print(f"  {path}/{sub}".rstrip("/") + f": {extract(data, dest, out)} entries, "
              f"{len(data) >> 20} MiB")


def git(out: Path, *argv: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(out), *argv], check=True, **kw)


def patches() -> list:
    return sorted(PATCHES.glob("*.patch")) if PATCHES.is_dir() else []


def digest() -> str:
    h = hashlib.sha256(SOURCES.read_bytes())
    for p in patches():
        h.update(p.name.encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


def identity() -> list:
    # A throwaway tree's commits need an author; nothing here is published.
    return ["-c", "user.name=anzu", "-c", "user.email=anzu@localhost",
            "-c", "commit.gpgsign=false"]


def fetch(args) -> None:
    out = Path(args.out).resolve()
    want = digest()
    stamp = out / STAMP
    if stamp.exists() and stamp.read_text().strip() == want and not args.force:
        print(f"{out} is up to date")
        return
    sources = load()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    print(f"fetching {len(sources['projects'])} projects (build {sources['build']})")
    for path, project in sources["projects"].items():
        if "revision" not in project:
            sys.exit(f"{path} has no revision: run pin first")
        fetch_project(path, project, out, args.download_cache)
    git(out, "init", "-q")
    # Keep every byte as fetched, whatever a project's .gitattributes asks.
    (out / ".git/info/attributes").write_text("* -text\n")
    git(out, "add", "-A")
    git(out, *identity(), "commit", "-q", "-m",
        f"Android sources from build {sources['build']}")
    git(out, "tag", BASE_TAG)
    if patches():
        git(out, *identity(), "am", "-q", "--keep-cr", *map(str, patches()))
    print(f"applied {len(patches())} patches")
    stamp.write_text(want + "\n")


def export(args) -> None:
    out = Path(args.out).resolve()
    PATCHES.mkdir(parents=True, exist_ok=True)
    for p in patches():
        p.unlink()
    git(out, "format-patch", "-q", "--no-signature", "--no-numbered",
        "--zero-commit", "--full-index", "-o", str(PATCHES), f"{BASE_TAG}..HEAD")
    # The date only says when the tree was replayed, not when a topic changed.
    for p in patches():
        lines = p.read_text().splitlines(keepends=True)
        p.write_text("".join(l for l in lines[:8] if not l.startswith("Date: ")) + "".join(lines[8:]))
    (out / STAMP).write_text(digest() + "\n")
    print(f"exported {len(patches())} patches to {PATCHES.relative_to(REPO)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("pin", help="rewrite revisions from the build's manifest")
    p.add_argument("--build", help="another build of the same branch and target")
    p.set_defaults(func=pin)
    for name, func in (("fetch", fetch), ("export", export)):
        p = sub.add_parser(name)
        p.add_argument("--out", default=str(REPO / "work" / "art-src"))
        if name == "fetch":
            p.add_argument("--force", action="store_true", help="fetch even if up to date")
            p.add_argument("--download-cache", help="keep downloads here and reuse them")
        p.set_defaults(func=func)
    args = parser.parse_args()
    os.umask(0o022)
    args.func(args)


if __name__ == "__main__":
    main()
