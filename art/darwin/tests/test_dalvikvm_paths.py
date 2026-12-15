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
def launch(cmd, **kw):
    if "cwd" in kw:
        dex = Path(kw["cwd"]) / cmd[cmd.index("-cp") + 1]
        assert dex.is_file(), "the VM cannot see the DEX produced by d8"
    elif "--output" in cmd:
        (Path(cmd[cmd.index("--output") + 1]) / "classes.dex").write_bytes(b"test")
    return subprocess.CompletedProcess(cmd, 0, "Hello from ART on Darwin" + vm.EXPECTED, "")

with tempfile.TemporaryDirectory() as d, contextlib.chdir(d):
    fixture()
    assert run(vm, args, launch) == 0
