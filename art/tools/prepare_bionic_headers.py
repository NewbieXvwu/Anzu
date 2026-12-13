#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Copy bionic's ELF and Linux UAPI declarations that Darwin builds include.

ART includes <elf.h>, <linux/membarrier.h> and <linux/userfaultfd.h>. Only
declarations are taken: the Linux auxiliary-vector header is left out, and
<linux/types.h> becomes fixed-width typedefs, so no Linux libc types reach a
Darwin translation unit. The calls themselves fail at run time on Darwin.

Adapted from art-darwin (https://github.com/tiann/art-darwin) for Android 17.
"""
import argparse
from pathlib import Path

FILES = {
    'elf.h': 'libc/include/elf.h',
    'apple_elf/elf_common.h': 'libc/include/bits/elf_common.h',
    'apple_elf/linux_elf.h': 'libc/kernel/uapi/linux/elf.h',
    'apple_elf/elf-em.h': 'libc/kernel/uapi/linux/elf-em.h',
    'linux/membarrier.h': 'libc/kernel/uapi/linux/membarrier.h',
    'linux/userfaultfd.h': 'libc/kernel/uapi/linux/userfaultfd.h',
}
REPLACE = {
    '#include <bits/auxvec.h>': '// Linux auxiliary-vector declarations are not used on Darwin.',
    '#include <bits/elf_common.h>': '#include "apple_elf/elf_common.h"',
    '#include <linux/elf.h>': '#include "apple_elf/linux_elf.h"',
    '#include <linux/elf-em.h>': '#include "apple_elf/elf-em.h"',
    '#include <linux/types.h>': '''#include <stdint.h>
typedef uint8_t __u8; typedef int8_t __s8;
typedef uint16_t __u16; typedef int16_t __s16;
typedef uint32_t __u32; typedef int32_t __s32;
typedef uint64_t __u64; typedef int64_t __s64;''',
}

parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
parser.add_argument('bionic', type=Path)
parser.add_argument('output', type=Path)
args = parser.parse_args()
for dest, relative in FILES.items():
    text = (args.bionic / relative).read_text()
    for old, new in REPLACE.items():
        text = text.replace(old, new)
    target = args.output / dest
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists() or target.read_text() != text:
        target.write_text(text)
