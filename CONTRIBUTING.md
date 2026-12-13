# Contributing

## License

Anzu is under the GNU GPL, version 3 or later ([LICENSE](LICENSE)). What you
contribute is under the same licence. Every source file starts with:

```
// SPDX-License-Identifier: GPL-3.0-or-later
```

(`#` instead of `//` in scripts.) A file taken from another project keeps that
project's licence and SPDX line; only code under a GPL-3.0-compatible licence
may come in: Apache-2.0 (AOSP, art-darwin), MIT, BSD, GPL-2.0-or-later (such
as Husk's and Kernarium's own code), LGPL-3.0, GPL-3.0.

**No GPL-2.0-only code.** The Linux kernel and QEMU are GPL-2.0-only, which
GPL-3.0 cannot include. Nothing from them is copied, linked or vendored. Check
the SPDX line of every file you take from a project that sits near the kernel:
Kernarium, for one, mixes its own GPL-2.0-or-later code with files derived
from the kernel.

## Reading other code

Read whatever helps, the Linux kernel included. Then write Anzu's version from
the behaviour you understood, in Anzu's own structure:

- Reimplement semantics, not files. Do not port GPL-2.0-only code function by
  function, or keep its structure, names and comments.
- The system-call interface itself is not covered by the kernel's licence.
  Take UAPI numbers, structures and constants from bionic's cleaned headers
  (`libc/kernel/uapi` in AOSP's bionic), never from the kernel tree.
- Twoyi is closed source: nothing is extracted from its app or binaries.

## Android images

Google's emulator images are not redistributable. Never commit anything
unpacked from one: libraries, jars, boot images, configuration. Tests use
synthetic inputs, or skip when a locally unpacked image is absent.

## Changes

Keep commits small and self-contained, with a message that says what changed
and why. Before pushing:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
