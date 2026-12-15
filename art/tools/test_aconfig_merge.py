# SPDX-License-Identifier: GPL-3.0-or-later
import subprocess, sys, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    (base / "release_configs").mkdir()
    (base / "release_configs/test.textproto").write_text('name: "test"\n')
    decls = []
    for name in ("first", "second"):
        path = base / (name + ".aconfig")
        path.write_text('package: "example.flags"\n'
                        f'flag {{ name: "{name}" namespace: "demo" description: "demo" bug: "1" }}\n')
        decls.append(path)
    subprocess.run([sys.executable, "art/tools/gen-aconfig.py",
                    "--release-root", base, "--release", "test",
                    "--out", base / "gen", *decls], check=True)
    h = (base / "gen/example_flags.h").read_text()
    emitted = [name for name in ("first", "second")
               if f"bool example_flags_{name}(void);" in h]
    assert emitted == ["first", "second"], emitted
