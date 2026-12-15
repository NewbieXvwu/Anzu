#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit and regression tests for gfx/fetch.py concurrency and stamp safety."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch  # noqa: E402


def make_moltenvk_tar(path: Path, marker: bytes) -> str:
    with tarfile.open(path, "w") as tf:
        info = tarfile.TarInfo(
            "MoltenVK/MoltenVK/dynamic/dylib/macOS/libMoltenVK.dylib"
        )
        info.size = len(marker)
        tf.addfile(info, io.BytesIO(marker))
    return fetch.sha256_file(path)


def init_git_repo(repo_dir: Path, filename: str, contents_list: list[str]) -> list[str]:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo_dir), "init", "-q"], check=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.name", "Anzu Test"], check=True
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.email", "test@anzu.local"],
        check=True,
    )
    revs = []
    for content in contents_list:
        (repo_dir / filename).write_text(content)
        subprocess.run(["git", "-C", str(repo_dir), "add", filename], check=True)
        subprocess.run(
            ["git", "-C", str(repo_dir), "commit", "-q", "-m", content], check=True
        )
        rev = subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True
        ).strip()
        revs.append(rev)
    return revs


class _BarrierStream(io.RawIOBase):
    def __init__(self, payload: bytes, barrier: threading.Barrier, delay: float) -> None:
        self._payload = payload
        self._pos = 0
        self._barrier = barrier
        self._delay = delay
        self._waited = False

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self._pos >= len(self._payload):
            return b""
        if not self._waited:
            self._waited = True
            self._barrier.wait(timeout=5)
            if self._delay:
                time.sleep(self._delay)
        if size < 0:
            size = len(self._payload) - self._pos
        chunk = self._payload[self._pos : self._pos + min(size, 64)]
        self._pos += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FetchTests(unittest.TestCase):
    def test_concurrent_cold_downloads_use_unique_temp_files(self) -> None:
        payload = b"moltenvk-payload-" * 512
        expected = hashlib.sha256(payload).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "dl"
            dest = cache / "MoltenVK-v1.4.2-macos.tar"
            barrier = threading.Barrier(2)
            errors: list[BaseException] = []

            def worker(delay: float) -> None:
                try:
                    fetch.download_file(
                        "https://example.invalid/mvk.tar",
                        dest,
                        expected,
                        opener=lambda _url: _BarrierStream(payload, barrier, delay),
                    )
                except BaseException as exc:  # pragma: no cover - surfaced below
                    errors.append(exc)

            t1 = threading.Thread(target=worker, args=(0.0,))
            t2 = threading.Thread(target=worker, args=(0.05,))
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

            self.assertEqual(errors, [])
            self.assertTrue(dest.is_file())
            self.assertEqual(dest.read_bytes(), payload)
            leftovers = [p.name for p in cache.iterdir() if p != dest]
            self.assertEqual(leftovers, [])

    def test_stamp_invalidated_before_refresh_prevents_mixed_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            revs_g = init_git_repo(upstream / "gfxstream", "ver.txt", ["A", "B"])
            revs_a = init_git_repo(upstream / "aemu", "ver.txt", ["A", "B"])

            tar_a = root / "mvk_a.tar"
            tar_b = root / "mvk_b.tar"
            sha_a = make_moltenvk_tar(tar_a, b"mvk-A")
            sha_b = make_moltenvk_tar(tar_b, b"mvk-B")

            sources_a = root / "sources_a.json"
            sources_b = root / "sources_b.json"
            patches = root / "patches"
            patches.mkdir()

            sources_a.write_text(
                json.dumps(
                    {
                        "git": {
                            "gfxstream": {
                                "url": str(upstream / "gfxstream"),
                                "revision": revs_a[0] if False else revs_g[0],
                            },
                            "aemu": {
                                "url": str(upstream / "aemu"),
                                "revision": revs_a[0],
                            },
                        },
                        "moltenvk": {
                            "tag": "vA",
                            "revision": "revA",
                            "url": "https://example.invalid/a.tar",
                            "sha256": sha_a,
                        },
                    }
                )
            )
            sources_b.write_text(
                json.dumps(
                    {
                        "git": {
                            "gfxstream": {
                                "url": str(upstream / "gfxstream"),
                                "revision": revs_g[1],
                            },
                            "aemu": {
                                "url": str(upstream / "aemu"),
                                "revision": revs_a[1],
                            },
                        },
                        "moltenvk": {
                            "tag": "vB",
                            "revision": "revB",
                            "url": "https://example.invalid/b.tar",
                            "sha256": sha_b,
                        },
                    }
                )
            )

            out_root = root / "out"
            dl_cache = root / "dl"

            # 1. Clean fetch of A succeeds and writes stamp.
            changed = fetch.sync_sources(
                out_root,
                dl_cache,
                sources_path=sources_a,
                patches_dir=patches,
                opener=lambda _u: io.BytesIO(tar_a.read_bytes()),
            )
            self.assertTrue(changed)
            self.assertTrue((out_root / fetch.STAMP).is_file())
            self.assertEqual((out_root / "gfxstream/ver.txt").read_text(), "A")

            # 2. Refresh to B mutates gfxstream/aemu to B, then fails during MoltenVK.
            def failing_open(_u: str):
                raise RuntimeError("network interrupted during B")

            with self.assertRaises(RuntimeError):
                fetch.sync_sources(
                    out_root,
                    dl_cache,
                    sources_path=sources_b,
                    patches_dir=patches,
                    opener=failing_open,
                )

            # Tree has B's git files, and stamp MUST have been invalidated.
            self.assertEqual((out_root / "gfxstream/ver.txt").read_text(), "B")
            self.assertFalse((out_root / fetch.STAMP).exists())

            # 3. Retrying A must NOT trust a stale stamp; it must restore A cleanly.
            changed_retry = fetch.sync_sources(
                out_root,
                dl_cache,
                sources_path=sources_a,
                patches_dir=patches,
                opener=lambda _u: io.BytesIO(tar_a.read_bytes()),
            )
            self.assertTrue(changed_retry)
            self.assertEqual((out_root / "gfxstream/ver.txt").read_text(), "A")
            self.assertEqual((out_root / "aemu/ver.txt").read_text(), "A")
            self.assertTrue((out_root / fetch.STAMP).is_file())


if __name__ == "__main__":
    unittest.main()
