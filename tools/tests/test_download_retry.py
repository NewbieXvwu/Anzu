# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline regression tests for interrupted image and UAPI transfers."""
import io
import runpy
import unittest
from http.client import IncompleteRead
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

TOOLS = Path(__file__).resolve().parents[1]
RemoteFile = runpy.run_path(str(TOOLS / "fetch-system-image.py"))["RemoteFile"]
uapi = runpy.run_path(str(TOOLS / "gen-uapi.py"))
URL = "https://example.invalid/artifact"


class Reply(io.BytesIO):
    def __init__(self, data, span="bytes 0-0/4"):
        super().__init__(data)
        self.headers = {"Content-Range": span}


class Drop(Reply):
    def read(self, *args):
        raise IncompleteRead(b"x", 1)


class DownloadTest(unittest.TestCase):
    def setUp(self):
        for name, mock in (
            ("get", patch("urllib.request.urlopen")),
            ("sleep", patch("time.sleep")),
            ("url", patch.dict(RemoteFile._get.__globals__, ci_url=lambda *args: URL)),
        ):
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)

    def test_size_probe_recovers(self):
        self.get.side_effect = [Drop(b""), Reply(b"x")]
        remote = RemoteFile("build", "target", "artifact")
        self.assertEqual(remote.size, 4)
        self.assertEqual(self.get.call_count, 2)

    def test_cached_read_retries_same_range(self):
        self.get.side_effect = [Reply(b"a"), Drop(b""), Reply(b"ab", "bytes 0-3/4"),
                                Reply(b"xxxx", "bytes 1-4/5"), Reply(b"abcd", "bytes 0-3/4")]
        remote = RemoteFile("build", "target", "artifact")
        self.assertEqual(remote.read(4), b"abcd")
        remote.seek(1)
        self.assertEqual(remote.read(2), b"bc")
        self.assertEqual(remote.fetched, 5)  # one-byte size probe plus one block
        ranges = [c.args[0].get_header("Range") for c in self.get.call_args_list]
        self.assertEqual(ranges, ["bytes=0-0"] + ["bytes=0-3"] * 4)

    def test_failed_block_does_not_advance_or_populate_cache(self):
        self.get.side_effect = [Reply(b"a")] + [Drop(b"") for _ in range(4)]
        remote = RemoteFile("build", "target", "artifact")
        with self.assertRaisesRegex(SystemExit, "artifact: range 0-3 failed"):
            remote.read(4)
        self.assertEqual((remote.tell(), remote.fetched, len(remote.blocks)), (0, 1, 0))
        self.assertEqual(self.sleep.call_count, 3)

    def test_direct_read_retries_short_body(self):
        self.get.side_effect = [Reply(b"a", "bytes 0-0/6"), Reply(b"bc", "bytes 1-5/6"),
                                Reply(b"bcdef", "bytes 1-5/6")]
        remote = RemoteFile("build", "target", "artifact")
        remote.BLOCK = 1
        remote.seek(1)
        self.assertEqual(remote.read(5), b"bcdef")
        self.assertEqual(remote.tell(), 6)
        self.assertFalse(remote.blocks)

    def test_generator_recovers_after_drop_and_short_body(self):
        short = Reply(b"x")
        short.headers = {"Content-Length": "2"}
        self.get.side_effect = [Drop(b""), short, io.BytesIO(b"ok")]
        self.assertEqual(uapi["download_with_retry"](URL, tries=3), b"ok")
        self.assertEqual(self.sleep.call_count, 2)

    def test_generator_exhaustion_is_transient(self):
        self.get.side_effect = [Drop(b""), Drop(b"")]
        with self.assertRaises(uapi["TransientFetchError"]) as exc:
            uapi["download_with_retry"](URL, tries=2)
        self.assertIsInstance(exc.exception.__cause__, IncompleteRead)
        self.assertEqual(self.sleep.call_count, 1)

    def test_generator_keeps_permanent_http_error(self):
        self.get.side_effect = HTTPError(URL, 404, "not found", {}, None)
        with self.assertRaises(HTTPError):
            uapi["download_with_retry"](URL)
        self.sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
