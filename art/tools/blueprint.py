#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read the literal/list/object/select subset of pinned Android.bp build descriptions.

This is not a Soong replacement: unknown source expressions fail explicitly.
The independent CMake recipe selects platform/default branches deliberately.
"""
import json
from pathlib import Path
import re

TOKEN = re.compile(r'\s+|//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|[A-Za-z_][A-Za-z_0-9]*|[0-9]+|\+=|[{}\[\]():,@+=-]')


class Blueprint:
    def __init__(self, path):
        self.path = Path(path)
        source = self.path.read_text()
        self.tokens = []
        position = 0
        for match in TOKEN.finditer(source):
            if match.start() != position:
                raise ValueError(f'{path}: unsupported input at {position}: {source[position:match.start()]!r}')
            position = match.end()
            t = match.group()
            if not t.isspace() and not t.startswith(('//', '/*')):
                self.tokens.append(t)
        if source[position:].strip():
            raise ValueError(f'{path}: unsupported trailing input')
        self.index = 0
        self.variables = {}
        self.modules = {}
        while self.index < len(self.tokens):
            kind = self.pop()
            if self.peek() in ('=', '+='):
                op = self.pop()
                value = self.expression()
                self.variables[kind] = ('add', self.variables[kind], value) if op == '+=' else value
            else:
                data = self.object()
                if 'name' in data:
                    name = self.resolve(data['name'])
                    if name in self.modules:
                        old_kind = self.modules[name]['_kind']
                        if old_kind == kind:
                            raise ValueError(f'{path}: duplicate {kind} module {name}')
                        # Soong has separate cc/NDK namespaces; liblog declares both.
                        if old_kind.startswith('cc_') and not kind.startswith('cc_'):
                            continue
                        if not (kind.startswith('cc_') and not old_kind.startswith('cc_')):
                            raise ValueError(f'{path}: ambiguous native module {name}: {old_kind}, {kind}')
                    self.modules[name] = data | {'_kind': kind}

    def peek(self):
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def pop(self, expected=None):
        t = self.peek()
        if t is None or (expected is not None and t != expected):
            raise ValueError(f'{self.path}: expected {expected}, got {t} at token {self.index}')
        self.index += 1
        return t

    def object(self):
        self.pop('{')
        result = {}
        while self.peek() != '}':
            key = self.pop()
            self.pop(':')
            if key in result:
                raise ValueError(f'{self.path}: duplicate key {key}')
            result[key] = self.expression()
            if self.peek() != '}':
                self.pop(',')
        self.pop('}')
        return result

    def expression(self):
        value = self.value()
        while self.peek() == '+':
            self.pop('+')
            value = ('add', value, self.value())
        return value

    def value(self):
        if self.peek() == '{':
            return self.object()
        if self.peek() == '[':
            self.pop('[')
            result = []
            while self.peek() != ']':
                result.append(self.expression())
                if self.peek() != ']':
                    self.pop(',')
            self.pop(']')
            return result
        if self.peek() == 'select' and self.tokens[self.index + 1] == '(':
            return self.select()
        t = self.pop()
        if t.startswith('"'):
            return json.loads(t)
        if t in ('true', 'false'):
            return t == 'true'
        if t.isdigit():
            return int(t)
        if t == '-':
            return -int(self.pop())
        return ('var', t)

    def balanced(self, stop):
        """Return the tokens up to `stop` at nesting depth zero, as text."""
        depth, text = 0, []
        while depth or self.peek() not in stop:
            t = self.pop()
            depth += t in '([{'
            depth -= t in ')]}'
            text.append(t)
        return ''.join(text)

    def select_parts(self, stop):
        """Keep commas inside calls or strings separate from tuple separators."""
        if self.peek() != '(':
            part = self.balanced((stop,))
            if not part:
                raise ValueError(f'{self.path}: empty select part')
            return (part,)
        self.pop('(')
        parts = []
        while self.peek() != ')':
            part = self.balanced((',', ')'))
            if not part:
                raise ValueError(f'{self.path}: empty select tuple element')
            parts.append(part)
            if self.peek() != ')':
                self.pop(',')
        self.pop(')')
        if len(parts) < 2:
            raise ValueError(f'{self.path}: select tuple needs at least two elements')
        return tuple(parts)

    def select(self):
        # Soong's select(condition, {case: value, ...}). This reader builds a
        # fixed configuration, so it takes the `default` case.
        self.pop('select')
        self.pop('(')
        condition = self.select_parts(',')
        self.pop(',')
        self.pop('{')
        cases = {}
        while self.peek() != '}':
            key = self.select_parts(':')
            if len(key) != len(condition):
                raise ValueError(f'{self.path}: select key {key} needs {len(condition)} elements')
            if key in cases:
                raise ValueError(f'{self.path}: duplicate select key {key}')
            self.pop(':')
            cases[key] = self.expression()
            if self.peek() != '}':
                self.pop(',')
        self.pop('}')
        if self.peek() == ',':
            self.pop(',')
        self.pop(')')
        return ('select', condition, cases)

    def resolve(self, value, active=()):
        if isinstance(value, tuple):
            if value[0] == 'select':
                _, condition, cases = value
                fallback = ('default',) * len(condition)
                if fallback not in cases:
                    raise ValueError(f'{self.path}: select {condition} has no all-default case')
                return self.resolve(cases[fallback], active)
            if value[0] == 'add':
                return self.resolve(value[1], active) + self.resolve(value[2], active)
            _, name = value
            if name in active or name not in self.variables:
                raise ValueError(f'{self.path}: unresolved/cyclic variable {name}')
            return self.resolve(self.variables[name], active + (name,))
        if isinstance(value, list):
            return [self.resolve(x, active) for x in value]
        if isinstance(value, dict):
            return {k: self.resolve(v, active) for k, v in value.items()}
        return value

    def property(self, name, key, branches=()):
        data = self.modules[name]
        values = list(self.resolve(data.get(key, [])))
        for branch in branches:
            node = data
            for part in branch.split('.'):
                node = node.get(part, {})
            values.extend(self.resolve(node.get(key, [])))
        return list(dict.fromkeys(values))


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', type=Path)
    parser.add_argument('module')
    parser.add_argument('--property', default='srcs')
    parser.add_argument('--branch', action='append', default=[])
    args = parser.parse_args()
    print(json.dumps(Blueprint(args.file).property(args.module, args.property, args.branch), indent=2))
