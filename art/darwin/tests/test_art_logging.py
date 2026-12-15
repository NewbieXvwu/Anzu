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

args = ["--dalvikvm", "vm", "--libart", "libart.dylib", "--lib-dir", "lib",
        "--source", "Hello.java", "--work", "work", "--image", "boot.art"]
gen = ["--dex2oat", "dex2oat", "--out", "out", "--guest"]
def launch(cmd, **kw):
    if cmd[0] in ("vm", "dex2oat"):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"], output=b"at startup\n")
    return subprocess.CompletedProcess(cmd, 0, "", "")

with tempfile.TemporaryDirectory() as d, contextlib.chdir(d):
    fixture()
    missing = []
    for module, opts, log in [(boot, gen, "out/dex2oat.log"), (vm, args, "work/dalvikvm.log")]:
        try:
            assert run(module, opts, launch) != 0
        except subprocess.TimeoutExpired:
            pass
        if not Path(log).exists() or "at startup" not in Path(log).read_text():
            missing.append(log)
    assert not missing, missing
