# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline publication races for gen-uapi's shared header cache."""
import io
import os
import runpy
import tarfile
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier, Event
from unittest.mock import patch

GEN = Path(__file__).resolve().parents[1] / "gen-uapi.py"
fetch = runpy.run_path(str(GEN))["fetch"]


def archive():
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as tar:
        header = tarfile.TarInfo("fixture.h")
        content = b"/* header */\n"
        header.size = len(content)
        tar.addfile(header, io.BytesIO(content))
    return stream.getvalue()


class CacheTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cache = self.root / "cache"
        self.entry = self.cache / "testrev/include.tar.gz"
        self.data = archive()
        self.barrier = Barrier(2)
        self.replace = os.replace

    def read_cached(self):
        with patch.dict(fetch.__globals__, INCLUDES=("include",),
                        download_with_retry=lambda url: self.fail("unexpected download")):
            fetch("testrev", self.root / "reader", self.cache)
        self.assertEqual((self.root / "reader/include/fixture.h").read_text(), "/* header */\n")

    def publish(self, replace):
        with patch.dict(fetch.__globals__, INCLUDES=("include",),
                        download_with_retry=lambda url: self.data), \
                patch("os.replace", side_effect=replace), ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(fetch, "testrev", self.root / str(i), self.cache)
                    for i in range(2)]
            return [j.exception() for j in jobs]

    def test_simultaneous_publication(self):
        def together(src, dst):
            self.assertEqual(Path(src).parent, self.entry.parent)
            self.barrier.wait(timeout=5)
            self.replace(src, dst)

        self.assertEqual(self.publish(together), [None, None])
        for i in range(2):
            self.assertEqual((self.root / str(i) / "include/fixture.h").read_text(),
                             "/* header */\n")
        self.assertEqual(list(self.entry.parent.iterdir()), [self.entry])
        self.read_cached()

    def test_interrupted_publish_preserves_completed_entry_and_other_staging_files(self):
        published = Event()
        self.entry.parent.mkdir(parents=True)
        other = self.entry.with_name("unrelated.tmp")
        other.touch()

        def interrupt_one(src, dst):
            if self.barrier.wait(timeout=5) == 0:
                self.replace(src, dst)
                published.set()
            else:
                self.assertTrue(published.wait(timeout=5))
                raise InterruptedError("publication interrupted")

        results = self.publish(interrupt_one)
        self.assertCountEqual([type(r) for r in results], [type(None), InterruptedError])
        self.assertEqual(set(self.entry.parent.iterdir()), {other, self.entry})
        self.read_cached()


if __name__ == "__main__":
    unittest.main()
