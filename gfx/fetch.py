#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fetch pinned gfxstream, aemu, and MoltenVK inputs from gfx/sources.json.

Sources are kept out of the repository (under work/gfx-src by default) and
verified against the pinned revisions and SHA-256 hashes in gfx/sources.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

GFX_DIR = Path(__file__).resolve().parent
REPO = GFX_DIR.parent
SOURCES = GFX_DIR / "sources.json"
PATCHES = GFX_DIR / "patches"
STAMP = ".anzu-gfx-stamp"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def inputs_digest() -> str:
    h = hashlib.sha256()
    h.update(SOURCES.read_bytes())
    if PATCHES.exists():
        for patch in sorted(PATCHES.glob("*.patch")):
            h.update(patch.name.encode())
            h.update(b"\0")
            h.update(patch.read_bytes())
    return h.hexdigest()


def run_git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True)


def fetch_git_project(name: str, spec: dict, out_root: Path) -> None:
    dest = out_root / name
    url = spec["url"]
    rev = spec["revision"]

    if not (dest / ".git").is_dir():
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        run_git(dest, "init", "-q")
        run_git(dest, "remote", "add", "origin", url)
    else:
        run_git(dest, "remote", "set-url", "origin", url)

    has_rev = subprocess.run(
        ["git", "-C", str(dest), "cat-file", "-e", f"{rev}^{{commit}}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0
    if not has_rev:
        print(f"fetching {name} @ {rev[:12]} from {url}")
        run_git(dest, "fetch", "--depth", "1", "origin", rev)

    run_git(dest, "checkout", "-q", "--force", rev)
    run_git(dest, "reset", "--hard", "-q", rev)
    run_git(dest, "clean", "-fd", "-q")

    patch_name = spec.get("patch")
    if patch_name:
        patch_path = PATCHES / patch_name
        if not patch_path.is_file():
            sys.exit(f"missing patch file: {patch_path}")
        run_git(dest, "apply", "--check", str(patch_path))
        run_git(dest, "apply", str(patch_path))
        print(f"applied {patch_path.relative_to(REPO)} to {name}")


def download_file(url: str, dest: Path, expected_sha256: str) -> None:
    if dest.is_file() and sha256_file(dest) == expected_sha256:
        print(f"reusing cached {dest.name}")
        return

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    print(f"downloading {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "anzu-gfx-fetch"})
    with urllib.request.urlopen(req) as resp, tmp.open("wb") as out:
        shutil.copyfileobj(resp, out)

    got = sha256_file(tmp)
    if got != expected_sha256:
        tmp.unlink(missing_ok=True)
        sys.exit(
            f"SHA-256 mismatch for {url}: expected {expected_sha256}, got {got}"
        )
    tmp.replace(dest)


def fetch_moltenvk(spec: dict, out_root: Path, download_cache: Path) -> None:
    tag = spec["tag"]
    archive = download_cache / f"MoltenVK-{tag}-macos.tar"
    download_file(spec["url"], archive, spec["sha256"])

    dest = out_root / "moltenvk"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)

    with tarfile.open(archive, "r:*") as tf:
        # Guard against path traversal when extracting upstream archives.
        root_resolved = dest.resolve()
        for member in tf.getmembers():
            target = (dest / member.name).resolve()
            if root_resolved != target and root_resolved not in target.parents:
                sys.exit(f"unsafe path in MoltenVK archive: {member.name}")
        tf.extractall(dest)

    dylib = dest / "MoltenVK" / "MoltenVK" / "dynamic" / "dylib" / "macOS" / "libMoltenVK.dylib"
    if not dylib.is_file():
        sys.exit(f"expected MoltenVK dylib missing after extract: {dylib}")
    print(f"extracted MoltenVK {tag} ({spec['revision'][:12]})")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out",
        default=str(REPO / "work" / "gfx-src"),
        help="destination directory for fetched sources",
    )
    parser.add_argument(
        "--download-cache",
        default=str(REPO / "work" / "gfx-downloads"),
        help="directory for caching downloaded archives",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="re-fetch and re-apply patches even if the stamp matches",
    )
    args = parser.parse_args()

    out_root = Path(args.out).resolve()
    download_cache = Path(args.download_cache).resolve()
    stamp = out_root / STAMP
    want = inputs_digest()

    if not args.force and stamp.is_file() and stamp.read_text().strip() == want:
        print(f"{out_root} is up to date")
        return

    sources = json.loads(SOURCES.read_text())
    out_root.mkdir(parents=True, exist_ok=True)
    for name, spec in sources["git"].items():
        fetch_git_project(name, spec, out_root)
    fetch_moltenvk(sources["moltenvk"], out_root, download_cache)
    stamp.write_text(want + "\n")


if __name__ == "__main__":
    main()
