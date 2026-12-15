# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import runpy, tempfile
Blueprint = runpy.run_path('art/tools/blueprint.py')['Blueprint']
with tempfile.TemporaryDirectory() as d:
    f = Path(d) / 'Android.bp'
    f.write_text('''
cc_library {
    name: "fixture",
    srcs: ["base.cc"] + select((arch(), os()), {
        ("x86", "android"): ["special.cc"],
        (default, default): ["common.cc"],
    }),
}
''')
    srcs = Blueprint(f).property('fixture', 'srcs')
    assert srcs == ['base.cc', 'common.cc'], srcs
