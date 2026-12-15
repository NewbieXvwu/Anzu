# SPDX-License-Identifier: GPL-3.0-or-later
import io, runpy
from unittest.mock import patch
m = runpy.run_path("tools/fetch-system-image.py")
from http.client import IncompleteRead

class Reply(io.BytesIO):
    headers = {"Content-Range": "bytes 0-0/4"}
class Drop(Reply):
    def read(self, *args):
        raise IncompleteRead(b"", 1)

R = m["RemoteFile"]
with patch.dict(R._get.__globals__, {"ci_url": lambda *a: "https://example.invalid/file"}), \
     patch("urllib.request.urlopen", side_effect=[Drop(), Reply(b"x")]) as get, \
     patch("time.sleep"):
    remote = R("build", "target", "artifact")
    assert remote.size == 4 and get.call_count == 2

from unittest.mock import patch
from http.client import IncompleteRead
import io, runpy
get = runpy.run_path("tools/gen-uapi.py")["download_with_retry"]
class Drop(io.BytesIO):
    def read(self, *args):
        raise IncompleteRead(b"", 1)
with patch("urllib.request.urlopen", side_effect=[Drop(), io.BytesIO(b"x")]) as request, \
     patch("time.sleep"):
    assert get("https://example.invalid/header", tries=2) == b"x"
    assert request.call_count == 2
