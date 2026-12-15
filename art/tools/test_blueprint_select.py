# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the ART source-list reader using local Blueprint files."""
import tempfile
import unittest
from pathlib import Path

from blueprint import Blueprint


class SelectTest(unittest.TestCase):
    def sources(self, expression):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'Android.bp'
            path.write_text('common = ["common.cc"]\n'
                            'cc_library { name: "fixture", srcs: ' + expression + ', }\n')
            return Blueprint(path).property('fixture', 'srcs')

    def test_two_conditions_with_prefix(self):
        expr = '''["base.cc"] + select((arch(), os()), {
            ("x86", "android"): ["special.cc"],
            (default, default): common,
        })'''
        self.assertEqual(self.sources(expr), ['base.cc', 'common.cc'])

    def test_scalar_default_and_concatenation(self):
        expr = '''select(soong_config_variable("namespace", "key"), {
            "default": ["literal.cc"], default: common,
        }) + ["tail.cc"]'''
        self.assertEqual(self.sources(expr), ['common.cc', 'tail.cc'])

    def test_nested_commas_and_partial_defaults(self):
        expr = '''select((arch(), soong_config_variable("n", "k"), os(),), {
            (default, "name,with,commas", default): ["partial.cc"],
            (default, default, default,): common + ["tail.cc"],
        },)'''
        self.assertEqual(self.sources(expr), ['common.cc', 'tail.cc'])

    def test_invalid_or_ambiguous_selects(self):
        for cases, error in [
            ('default: []', 'needs 2 elements'),
            ('(default,default,default): []', 'needs 2 elements'),
            ('(default,"android"): []', 'no all-default case'),
            ('(default,default): [], (default,default): common', 'duplicate select key'),
            ('(default,,default): []', 'empty select tuple'),
        ]:
            with self.subTest(cases=cases), self.assertRaisesRegex(ValueError, error):
                self.sources('select((arch(), os()), {' + cases + '})')


if __name__ == '__main__':
    unittest.main()
