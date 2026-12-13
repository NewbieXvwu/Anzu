#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Expand pinned AOSP assembler macros and adapt object-format spelling only.

This does NOT implement Apple argument packing or high-heap object semantics.
Those require separate reviewed patches/tests. No ELF code is run or produced:
Clang's assembler text streamer expands the ELF-style source to normalized text.
Original source notices remain in the generated file and provenance receipt.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

TOKEN = re.compile(r'(?<![\w.$])([A-Za-z_][\w.$]*)(?![\w.$])')

def convert(text):
    globals = set(re.findall(r'^\s*\.(?:globl|global|hidden|extern)\s+([\w.$]+)', text, re.M))
    labels = set(re.findall(r'^([\w.$]+):', text, re.M))
    # LLVM's expanded text drops .extern directives; direct calls still name
    # external runtime/libm entrypoints. Local branch labels must remain local.
    refs = re.findall(r'^\s*(?:bl|b(?:\.[a-z]+)?)\s+([\w.$]+)\s*$', text, re.M)
    refs += re.findall(r'^\s*adrp\s+\w+,\s*([\w.$]+)\s*$', text, re.M)
    globals.update(r for r in refs if r not in labels or not r.startswith('.L'))
    names = {s: '_' + s for s in globals}
    # Mach-O local labels start with L, not .L. Keep them temporary so references
    # inside ADR/jump tables resolve in one atom, not as linker-visible symbols.
    names.update({s: s[1:] for s in labels if s.startswith('.L')})
    # Use a broader token pattern for local labels too.
    text = re.sub(r'(?<![\w.$])([.A-Za-z_][\w.$]*)(?![\w.$])',
                  lambda m: names.get(m[0], m[0]), text)
    text = re.sub(r'^\s*\.(type|size)\s+.*$', '', text, flags=re.M)
    text = re.sub(r'\.hidden\b', '.private_extern', text)
    text = re.sub(r'(?m)^(\s*adrp\s+\w+,\s*)([\w.$]+)\s*$', r'\1\2@PAGE', text)
    text = re.sub(r':lo12:([\w.$]+)', r'\1@PAGEOFF', text)
    # Apple's assembler rejects a symbol label inside a CFI frame unless it is
    # an alternate entry. Upstream puts some there: the read-barrier
    # introspection entries and every function's "_end" marker.
    lines, in_frame = [], False
    for line in text.split('\n'):
        if line.strip() == '.cfi_startproc':
            in_frame = True
        elif line.strip() == '.cfi_endproc':
            in_frame = False
        elif in_frame and re.match(r'^_[\w.$]+:', line):
            lines.append('.alt_entry ' + line.split(':', 1)[0])
        lines.append(line)
    text = '\n'.join(lines)
    if ':lo12:' in text or ':pg_' in text or re.search(r'^\s*\.(type|size|hidden|section)\b', text, re.M):
        raise ValueError('unhandled ELF assembler directive/relocation')
    return '.text\n' + text, sorted(globals)

def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--clang',required=True)
    p.add_argument('--source',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    p.add_argument('--include',action='append',default=[])
    p.add_argument('--define',action='append',default=[])
    args=p.parse_args()
    args.output.parent.mkdir(parents=True,exist_ok=True)
    raw=args.output.with_suffix('.preprocessed.s')
    expanded=args.output.with_suffix('.expanded.s')
    subprocess.run([args.clang,'-E','-P','-x','assembler-with-cpp',
                    *[f'-D{x}' for x in args.define if x],
                    *[f'-I{x}' for x in args.include],str(args.source),'-o',str(raw)],check=True)
    subprocess.run([args.clang,'-cc1as','-triple','aarch64-linux-gnu','-filetype','asm',
                    str(raw),'-o',str(expanded)],check=True)
    result,symbols=convert(expanded.read_text())
    notice=args.source.read_text().split('*/',1)[0]+'*/\n'
    args.output.write_text(notice+'// Generated object-format adaptation; ABI validation is separate.\n'+result)
    args.output.with_suffix('.provenance.json').write_text(json.dumps({
        'source':str(args.source),'source_sha256':digest(args.source),
        'output_sha256':digest(args.output),'expanded_sha256':digest(expanded),
        'generator_sha256':digest(Path(__file__)),'symbols':symbols,
        'executed_elf':False,'abi_validated':False},indent=2)+'\n')
if __name__=='__main__':main()
