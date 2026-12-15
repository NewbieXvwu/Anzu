# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib, os, subprocess, sys, tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path("art/darwin/tests").resolve()))
import run_dalvikvm as vm
import make_boot_image as boot

def fixture():
    os.environ["ANZU_IMAGE_ROOTFS"] = str(Path("img").resolve())
    for jar in vm.BOOT_JARS:
        p = Path("img/apex") / jar
        p.parent.mkdir(exist_ok=True, parents=True)
        p.touch()

def run(module, argv, launch):
    with patch.object(sys, "argv", ["test"] + argv), \
         patch("resource.setrlimit"), patch("shutil.which", side_effect=lambda n: n), \
         patch("subprocess.run", side_effect=launch):
        return module.main()

gen = ["--dex2oat", "dex2oat", "--out", "out", "--guest"]
def launch(cmd, **kw):
    out = Path("out/arm64")
    (out / "boot.art").touch()
    (out / "boot.vdex").touch()
    (out / "boot.oat").write_bytes(b"concurrent-copying\0false\0")
    return subprocess.CompletedProcess(cmd, 0, "", "")

with tempfile.TemporaryDirectory() as d, contextlib.chdir(d):
    fixture()
    assert run(boot, gen, launch) != 0, "empty boot.art and boot.vdex passed"
